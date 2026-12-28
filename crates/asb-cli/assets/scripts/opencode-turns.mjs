import { createHash, createHmac } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, openSync, fsyncSync, closeSync, renameSync } from 'node:fs';
import { dirname } from 'node:path';

const source = 'opencode-step-finish-v1';
const maxTurns = 4096;
const maxTools = 64;
const maxOperations = 65536;

async function monotonicClock() {
  if (!globalThis.Bun) return () => process.hrtime.bigint();
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)) {
    throw new Error('OpenCode turn clock requires 64-bit Linux');
  }
  // Bun's process.hrtime is relative to its process, not CLOCK_MONOTONIC.
  const ffi = await import('bun:ffi');
  const library = ffi.dlopen('libc.so.6', {
    clock_gettime: {args:['i32', 'ptr'], returns:'i32'},
  });
  const timespec = new Uint8Array(16);
  const view = new DataView(timespec.buffer);
  return () => {
    if (library.symbols.clock_gettime(1, ffi.ptr(timespec)) !== 0) throw new Error('CLOCK_MONOTONIC unavailable');
    const seconds = view.getBigInt64(0, true), nanos = view.getBigInt64(8, true);
    if (seconds < 0n || nanos < 0n || nanos >= 1000000000n) throw new Error('invalid CLOCK_MONOTONIC');
    return seconds * 1000000000n + nanos;
  };
}

function clockEvidence() {
  const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
  const lines = readFileSync('/proc/self/timens_offsets', 'utf8').split('\n')
    .map(line => line.trim().split(/\s+/)).filter(fields => fields[0] === 'monotonic');
  if (lines.length !== 1 || lines[0].length !== 3) throw new Error('monotonic offset unavailable');
  const seconds = BigInt(lines[0][1]).toString(), nanos = BigInt(lines[0][2]).toString();
  const s = Number(seconds), n = Number(nanos);
  if (!Number.isSafeInteger(s) || !Number.isSafeInteger(n) || n < 0 || n >= 1e9) throw new Error('invalid monotonic offset');
  return {
    clock_domain: createHash('sha256').update(`asb-turn-monotonic-v1\0${boot}\0${seconds}\0${nanos}`).digest('hex'),
    kernel_monotonic_offset_seconds: s,
    kernel_monotonic_offset_nanos: n,
    kernel_monotonic_boot_domain: createHash('sha256').update(`asb-turn-boot-v1\0${boot}`).digest('hex'),
  };
}

function toolKind(name) {
  if (['read', 'grep', 'glob', 'list'].includes(name)) return 'filesystem.read';
  if (['write', 'edit', 'apply_patch'].includes(name)) return 'filesystem.write';
  if (['bash', 'shell'].includes(name)) return 'process.execute';
  if (['webfetch', 'websearch'].includes(name)) return 'network.request';
  if (name === 'task') return 'agent.delegate';
  return 'tool.call';
}

export function createTurnObserver(destination, clock = clockEvidence, now = () => process.hrtime.bigint(), keyText, hookDiagnostic = false) {
  const evidence = clock();
  const hookKey = /^[0-9a-f]{64}$/.test(keyText || '') ? Buffer.from(keyText, 'hex') : undefined;
  const hookRecords = [], hookActive = new Map(), hookSeen = new Set();
  let hookObserved = 0, hookDropped = 0, hookInvalid = 0, hookAmbiguous = 0;
  let hookWriteFailed = false;
  let hookWritePending = false;
  const hookLimit = 1024, hookIncrement = value => Math.min(Number.MAX_SAFE_INTEGER, value + 1);
  function ownDataValue(input, name) {
    if (!input || typeof input !== 'object') return undefined;
    const descriptor = Object.getOwnPropertyDescriptor(input, name);
    return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
  }
  function observeHook(kind, input) {
    try {
      hookObserved = hookIncrement(hookObserved);
      const session = ownDataValue(input, 'sessionID'), call = ownDataValue(input, 'callID');
      if (!hookKey || typeof session !== 'string' || typeof call !== 'string'
          || !session || !call || Buffer.byteLength(session, 'utf8') > 256 || Buffer.byteLength(call, 'utf8') > 256) {
        hookInvalid = hookIncrement(hookInvalid); return;
      }
      const id = createHmac('sha256', hookKey).update('opencode-hook-v1\0').update(JSON.stringify([session, call])).digest('hex');
      if (hookRecords.length >= hookLimit) { hookDropped = hookIncrement(hookDropped); return; }
      let ordinal;
      if (kind === 'before') {
        if (hookSeen.has(id)) { hookAmbiguous = hookIncrement(hookAmbiguous); return; }
        ordinal = hookSeen.size + 1;
        hookSeen.add(id); hookActive.set(id, ordinal);
      } else {
        ordinal = hookActive.get(id);
        if (ordinal === undefined) { hookAmbiguous = hookIncrement(hookAmbiguous); return; }
        hookActive.delete(id);
      }
      let time = null;
      try { time = timestamp(); } catch {}
      hookRecords.push({kind, operation:ordinal, timestamp_ns:time});
    } catch { hookInvalid = hookIncrement(hookInvalid); }
    finally {
      if (root && !hookWritePending) {
        hookWritePending = true;
        setImmediate(() => {
          hookWritePending = false;
          try { write(); }
          catch { hookWriteFailed = true; }
        });
      }
    }
  }
  function hookDocument() {
    return {schema_version:1, source:'opencode-tool-hook-callback-v1',
      clock:'CLOCK_MONOTONIC', clock_domain:evidence.clock_domain,
      timestamp_origin:'adapter-callback-observed', causal_ownership:'unknown',
      process_generation:'unknown', completeness:'unknown', observed:hookObserved,
      dropped:hookDropped, invalid:hookInvalid, ambiguous:hookAmbiguous,
      active:hookActive.size, records:hookRecords, write_failed:hookWriteFailed};
  }
  let root, active, valid = true, ended = false, finishes = 0;
  const turns = [], operations = [];
  const sessions = new Map();
  let sessionValid = true, sessionTurns = 0;
  let markerSessionAmbiguous = false;
  // Marker evidence is optional and cannot change the turn stream.
  const markers = [], markerTools = new Map(), markerCompleted = new Map();
  const markerTimes = [];
  const markerBindings = [];
  const childEvents = [], childBindings = [], childTools = new Map();
  let childSequence = 0, childToolNumber = 0, childIncomplete = false, childOverflow = false;
  function childEvent(session, turn, kind, operation) {
    childSequence++;
    if (childEvents.length >= 4096) { childOverflow = true; return; }
    let time;
    try { time = timestamp(); } catch { childIncomplete = true; }
    childEvents.push({sequence:childSequence, session, turn, kind,
      ...(operation ? {operation} : {}), timestamp_ns:time ?? null});
  }
  function childDocument() {
    return {schema_version:1, source:'opencode-plugin-child-callback-v1', clock:'CLOCK_MONOTONIC', ...evidence,
      timestamp_origin:'adapter-callback-observed', causal_ownership:'unproven',
      quality:childIncomplete || childOverflow || childTools.size || !sessionValid || [...sessions.values()].some(s => s.id !== 1 && !s.completed) ? 'incomplete' : 'observed',
      observed_sequences:childSequence, overflow:childOverflow, events:childEvents, bindings:childBindings};
  }
  let markerTimeValid = true;
  let markerSequence = 0, markerTurn, markerAnomalies = 0, markerOverflow = false, markerNextTool = 0;
  function marker(kind, turn, operation, reason) {
    markerSequence++;
    if (markers.length >= 4096) { markerOverflow = true; return; }
    markers.push({sequence:markerSequence, kind, ...(turn === undefined ? {} : {turn}),
      ...(operation === undefined ? {} : {operation}), ...(reason === undefined ? {} : {reason})});
    try {
      const time = timestamp();
      if (markerTimes.length && time < markerTimes.at(-1)) markerTimeValid = false;
      markerTimes.push(time);
    } catch { markerTimeValid = false; markerTimes.push(null); }
  }
  function markerAnomaly(reason) { markerAnomalies++; marker('anomaly', markerTurn, undefined, reason); }
  const validPrivateId = id => typeof id === 'string' && Buffer.byteLength(id, 'utf8') > 0 && Buffer.byteLength(id, 'utf8') <= 256;
  function markerDocument() {
    return {schema_version:1, source:'opencode-plugin-lifecycle-v1',
      completed:ended && valid && sessionValid && !markerSessionAmbiguous && !markerTurn && !markerTools.size && !markerAnomalies && !markerOverflow && markers.at(-1)?.kind === 'turn-end',
      observed_sequences:markerSequence, overflow:markerOverflow, anomaly_count:markerAnomalies,
      active_tools:markerTools.size, markers};
  }
  function markerTimingDocument() {
    return {schema_version:1, source:'opencode-plugin-lifecycle-v1', clock:'CLOCK_MONOTONIC', ...evidence,
      session_scope:'primary-session-only', timestamp_origin:'adapter-callback-observed', causal_ownership:'unproven',
      quality:markerTimeValid && markerDocument().completed ? 'complete-callback-stream' : 'incomplete',
      timestamps:markerTimes, bindings:markerBindings, binding_quality:'partial'};
  }
  function markerTool(part) {
    const id = part?.id, status = part?.state?.status;
    if (!validPrivateId(id) || !validPrivateId(part.messageID) || !validPrivateId(part.tool)
        || (part.callID !== undefined && !validPrivateId(part.callID))) {
      markerAnomaly('tool-start-missing-id'); return;
    }
    const previous = markerCompleted.get(id);
    if (previous) {
      if (previous.status !== status || previous.tool !== part.tool || previous.message !== part.messageID || previous.call !== part.callID)
        markerAnomaly('tool-state-regression');
      return;
    }
    if (!markerTurn || !active || part.messageID !== active.message) { markerAnomaly('tool-start-outside-turn'); return; }
    let tool = markerTools.get(id);
    if (tool && (tool.tool !== part.tool || tool.message !== part.messageID || tool.call !== part.callID)) {
      markerAnomaly('tool-identity-changed'); return;
    }
    if (!tool && (markerTools.size >= maxTools || markerCompleted.size >= maxOperations)) { markerAnomaly('too-many-active-tools'); return; }
    if (!tool) {
      tool = {tool:part.tool, message:part.messageID, call:part.callID, status:undefined, operation:undefined};
      markerTools.set(id, tool);
    }
    if (status === 'pending') {
      if (tool.status && tool.status !== 'pending') markerAnomaly('tool-state-regression');
      else tool.status = status;
    } else if (status === 'running') {
      if (tool.status !== 'running') {
        tool.status = status;
        tool.operation = `tool-${++markerNextTool}`;
        marker('tool-start', markerTurn, tool.operation);
      }
    } else if (status === 'completed' || status === 'error') {
      if (tool.status !== 'running') markerAnomaly('tool-end-without-running');
      else marker('tool-end', markerTurn, tool.operation);
      markerTools.delete(id);
      markerCompleted.set(id, {...tool, status});
    } else markerAnomaly('tool-state-regression');
  }
  const key = /^[0-9a-f]{64}$/.test(keyText || '') ? Buffer.from(keyText, 'hex') : undefined;
  const completedTools = new Set();
  function callDigest(id) {
    if (!key || typeof id !== 'string' || Buffer.byteLength(id, 'utf8') === 0 || Buffer.byteLength(id, 'utf8') > 256) return undefined;
    return createHmac('sha256', key).update(id, 'utf8').digest('hex');
  }
  const timestamp = () => {
    const value = now();
    if (value <= 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('invalid timestamp');
    return Number(value);
  };
  function write(completed = ended) {
    const boundaries = {schema_version:1, clock:'CLOCK_MONOTONIC', ...evidence,
      completed:completed && valid && !active, turn_end_events:finishes, total_turns:turns.length,
      turns:turns.map(({finish_reason:_, ...turn}) => turn)};
    mkdirSync(dirname(destination), {recursive:true, mode:0o700});
    const temporary = `${destination}.${process.pid}.tmp`;
    const timeline = sessions.size ? {schema_version:1, source, clock:'CLOCK_MONOTONIC', clock_domain:evidence.clock_domain,
      sessions:[...sessions.values()].map(s => ({id:s.id, parent:s.parent, completed:s.id === 1 ? boundaries.completed : sessionValid && s.completed && !s.active,
        turns:s.id === 1 ? boundaries.turns : s.turns}))} : undefined;
    writeFileSync(temporary, JSON.stringify({turn_boundaries:boundaries, semantic_operations:operations, semantic_markers:markerDocument(), semantic_marker_timing:markerTimingDocument(),
      ...(hookDiagnostic ? {tool_hook_diagnostic:hookDocument()} : {}),
      ...(timeline ? {session_timeline:timeline, delegated_semantic_callbacks:childDocument()} : {})}), {mode:0o600});
    const fd = openSync(temporary, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(temporary, destination);
  }
  function observeSession(event) {
    if (!sessionValid) return;
    try {
      const p = event.properties;
      if (event.type === 'session.created') {
        const info = p?.info;
        if (!info || typeof info.id !== 'string' || !info.id || sessions.has(info.id) || sessions.size >= 1024) throw new Error('invalid session');
        const parent = info.parentID == null ? null : sessions.get(info.parentID)?.id;
        if ((sessions.size === 0 && parent !== null) || (sessions.size > 0 && !parent)) throw new Error('unknown parent');
        sessions.set(info.id, {id:sessions.size + 1, parent, completed:false, failed:false, terminal:false, turns:[], active:undefined, pending:new Set(), tools:new Set(), semanticTools:0});
      } else if (event.type === 'session.status') {
        const s = sessions.get(p.sessionID);
        if (s && s.id !== 1) s.completed = p?.status?.type === 'idle' && !s.failed && s.terminal && !s.active && !s.pending.size;
      } else if (event.type === 'session.error') {
        const s = sessions.get(p?.sessionID);
        if (s && s.id !== 1) { s.completed = false; s.failed = true; }
      } else if (event.type === 'message.part.updated') {
        const part = p?.part, s = sessions.get(part?.sessionID);
        if (!s) {
          if (part?.sessionID && ['step-start', 'step-finish'].includes(part.type)) throw new Error('unobserved session');
          return;
        }
        if (s.id === 1) return;
        if (p.sessionID !== undefined && p.sessionID !== part.sessionID) throw new Error('inconsistent session');
        if (part.type === 'step-start') {
          if (s.active || typeof part.messageID !== 'string' || !part.messageID || turns.length + (active ? 1 : 0) + ++sessionTurns > maxTurns) throw new Error('invalid child step');
          s.active = {message:part.messageID, start:timestamp()};
          s.semanticTools = 0;
          childEvent(s.id, s.turns.length + 1, 'turn-start');
          s.completed = false;
          s.terminal = false;
        } else if (part.type === 'tool') {
          if (typeof part.id !== 'string' || !part.id || !s.active || part.messageID !== s.active.message) throw new Error('invalid child tool');
          if (s.tools.has(part.id)) return;
          const toolKey = `${s.id}\0${part.id}`;
          const status = part.state?.status;
          if (status === 'running' && !childTools.has(toolKey)) {
            if (childTools.size >= 4096) childIncomplete = true;
            else {
              const operation = `child-tool-${++childToolNumber}`;
              childTools.set(toolKey, {operation, turn:s.turns.length + 1, message:part.messageID});
              childEvent(s.id, s.turns.length + 1, 'tool-start', operation);
            }
          } else if (['completed', 'error'].includes(status)) {
            const tool = childTools.get(toolKey);
            if (!tool || tool.turn !== s.turns.length + 1 || tool.message !== part.messageID) childIncomplete = true;
            else {
              childEvent(s.id, tool.turn, 'tool-end', tool.operation);
              if (childBindings.length < 2048) childBindings.push({session:s.id, turn:tool.turn, operation:tool.operation,
                semantic_operation:`session-${s.id}-turn-${tool.turn}-tool-${++s.semanticTools}`});
              else childOverflow = true;
              childTools.delete(toolKey);
            }
          }
          if (['pending', 'running'].includes(part.state?.status)) s.pending.add(part.id);
          else if (['completed', 'error'].includes(part.state?.status)) { s.pending.delete(part.id); s.tools.add(part.id); }
          else throw new Error('unknown child tool state');
          if (s.pending.size + s.tools.size > maxOperations) throw new Error('too many child tools');
        } else if (part.type === 'step-finish') {
          if (!s.active || s.active.message !== part.messageID || s.pending.size || typeof part.reason !== 'string' || !part.reason) throw new Error('invalid child finish');
          const end = timestamp();
          if (end <= s.active.start) throw new Error('invalid child interval');
          s.turns.push({index:s.turns.length + 1, start_ns:s.active.start, end_ns:end});
          childEvent(s.id, s.turns.length, 'turn-end');
          s.active = undefined;
          s.terminal = ['stop', 'length'].includes(part.reason);
          if (!s.terminal && part.reason !== 'tool-calls') s.failed = true;
        }
      }
    } catch { sessionValid = false; }
  }
  function handle(event) {
    if (!valid || ended || !event || typeof event !== 'object') return;
    const p = event.properties;
    if (event.type === 'session.created') {
      const info = p?.info;
      if (info?.parentID) markerSessionAmbiguous = true;
      if (info && (info.parentID === undefined || info.parentID === null)) {
        if (root || typeof info.id !== 'string' || !info.id) throw new Error('ambiguous root session');
        root = info.id;
      } else if (info && (typeof info.parentID !== 'string' || !info.parentID)) {
        throw new Error('invalid parent session');
      }
      return;
    }
    if (event.type === 'session.error' && p?.sessionID === root) throw new Error('root session failed');
    if (event.type === 'session.status' && p?.sessionID === root && p?.status?.type === 'idle') {
      ended = true;
      if (active || !turns.length || !['stop', 'length'].includes(turns.at(-1).finish_reason)) throw new Error('incomplete step at session end');
      const rootSession = sessions.get(root);
      if (rootSession) rootSession.completed = true;
      write(true);
      return;
    }
    if (event.type !== 'message.part.updated') return;
    const part = p?.part;
    if (!part || part.sessionID !== root) return;
    if (p.sessionID !== undefined && p.sessionID !== part.sessionID) throw new Error('inconsistent session');
    if (part.type === 'step-start') {
      if (turns.length + sessionTurns >= maxTurns) sessionValid = false;
      if (active || turns.length >= maxTurns || typeof part.messageID !== 'string' || !part.messageID) throw new Error('invalid step start');
      active = {message:part.messageID, start:timestamp(), tools:new Map(), pending:new Set()};
      markerTurn = turns.length + 1;
      marker('turn-start', markerTurn);
      write();
    } else if (part.type === 'tool') {
      markerTool(part);
      if (typeof part.id !== 'string' || !part.id || typeof part.tool !== 'string' || !part.tool) throw new Error('invalid tool identity');
      if (completedTools.has(part.id)) return;
      if (!active || part.messageID !== active.message) throw new Error('tool outside a step');
      if (['completed', 'error'].includes(part.state?.status)) {
        active.pending.delete(part.id);
        active.tools.set(part.id, {kind:toolKind(part.tool), digest:callDigest(part.callID)});
        completedTools.add(part.id);
      } else if (['pending', 'running'].includes(part.state?.status)) {
        if (active.tools.has(part.id)) throw new Error('tool result regressed');
        active.pending.add(part.id);
      } else throw new Error('unknown tool state');
      if (active.tools.size > maxTools) throw new Error('too many tool results');
    } else if (part.type === 'step-finish') {
      if (!active || active.message !== part.messageID || active.pending.size || typeof part.reason !== 'string' || !part.reason || operations.length + 2 + active.tools.size > maxOperations) throw new Error('invalid step finish');
      const end = timestamp(), index = turns.length + 1;
      if (end <= active.start) throw new Error('invalid step interval');
      if (markerTools.size) markerAnomaly('turn-end-with-active-tools');
      marker('turn-end', markerTurn);
      markerTurn = undefined;
      finishes++;
      turns.push({index, start_ns:active.start, end_ns:end, tool_calls:active.tools.size, finish_reason:part.reason});
      const id = `turn-${index}`;
      operations.push({id, turn:index, parent:null, kind:'agent.turn', source});
      operations.push({id:`${id}-model`, turn:index, parent:id, kind:'model.response', source});
      let ordinal = 0;
      for (const [partId, {kind, digest}] of active.tools) {
        const semantic = `${id}-tool-${++ordinal}`;
        operations.push({id:semantic, turn:index, parent:id, kind, source, ...(digest ? {proxy_call_id_sha256:digest, native_call_id_sha256:digest} : {})});
        const markerOperation = markerCompleted.get(partId)?.operation;
        if (markerOperation && markerBindings.length < 2048) markerBindings.push({marker_operation:markerOperation, semantic_operation:semantic, turn:index});
      }
      active = undefined;
      write();
    }
  }
  return {...(hookDiagnostic ? {
    'tool.execute.before': async input => { observeHook('before', input); },
    'tool.execute.after': async input => { observeHook('after', input); },
  } : {}), event({event}) {
    const markerWasAmbiguous = markerSessionAmbiguous;
    if (event?.type === 'session.created' && event.properties?.info?.parentID) markerSessionAmbiguous = true;
    if (event?.type === 'message.part.updated' && event.properties?.part?.sessionID
        && root && event.properties.part.sessionID !== root
        && ['step-start', 'step-finish', 'tool'].includes(event.properties.part.type)) markerSessionAmbiguous = true;
    if (ended && event?.type === 'session.status' && event.properties?.sessionID === root
        && event.properties?.status?.type !== 'idle') sessionValid = false;
    if (ended && event?.type === 'message.part.updated' && event.properties?.part?.sessionID === root
        && event.properties.part.type === 'step-start') sessionValid = false;
    if (ended && event?.type === 'session.error' && event.properties?.sessionID === root)
      markerAnomaly('invalid-session-lifecycle');
    if (ended && event?.type === 'message.part.updated' && event.properties?.part?.sessionID === root) {
      const part = event.properties.part;
      if (part.type === 'tool') {
        if (event.properties.sessionID !== undefined && event.properties.sessionID !== root)
          markerAnomaly('invalid-session-lifecycle');
        else markerTool(part);
      } else if (part.type === 'step-finish') markerAnomaly('invalid-session-lifecycle');
    }
    if (event && typeof event === 'object') observeSession(event);
    try { handle(event); if (ended || (!markerWasAmbiguous && markerSessionAmbiguous)) write(); }
    catch { valid = false; markerAnomaly('invalid-session-lifecycle'); try { write(); } catch {} }
    return Promise.resolve();
  }};
}

export default async function () {
  const destination = process.env.ASB_OPENCODE_TURNS_PATH;
  if (!destination) throw new Error('OpenCode turn evidence destination is unavailable');
  const key = process.env.ASB_OPENCODE_CALL_JOIN_KEY;
  const hookDiagnostic = process.env.ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC === '1';
  delete process.env.ASB_OPENCODE_CALL_JOIN_KEY;
  delete process.env.ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC;
  return createTurnObserver(destination, clockEvidence, await monotonicClock(), key, hookDiagnostic);
}
