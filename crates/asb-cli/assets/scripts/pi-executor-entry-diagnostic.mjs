// Pi bash executor entry is diagnostic evidence, not a causal or task witness.
import { createHash, createHmac } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERSION = '0.73.1';
const SOURCE_SHA256 = 'da95655ac2fbcd0e775570764b6e15f332d104adef67eb9d94b4056d3b7fd3df';
const ENTRY = '        async execute(_toolCallId, { command, timeout }, signal, onUpdate, _ctx) {';
const LOCAL_OPS = '    const ops = options?.operations ?? createLocalBashOperations({ shellPath: options?.shellPath });';
const LOCAL_CALL = 'const result = await ops.exec(spawnContext.command, spawnContext.cwd, {';
const LOCAL_EXEC = 'exec: (command, cwd, { onData, signal, timeout, env }) => {';
const SPAWN = '                const child = spawn(shell, [...args, command], {';
const SPAWN_CALL_END = '                    stdio: ["ignore", "pipe", "pipe"],\n                });';
const SPAWN_RETURN = '                if (child.pid)\n                    trackDetachedChildPid(child.pid);';
const SYMBOL = Symbol.for('asb.pi.executor-entry-diagnostic.v1');
const GUARD = "try { globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')]?.observe(_toolCallId); } catch {}";
const LAUNCH_GUARD = "try { if (typeof asbObserveLaunch === 'function') asbObserveLaunch(child.pid); } catch {}";
const SPAWN_BEGIN = "                let asbLaunchToken;\n                try { asbLaunchToken = globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')]?.beginLaunch(asbCallId); } catch {}";
const SPAWN_ERROR = "\n                } catch (asbSpawnError) {\n                    try { globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')]?.cancelLaunch(asbLaunchToken); } catch {}\n                    throw asbSpawnError;\n                }";
const SPAWN_END = "                try { globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')]?.endLaunch(asbLaunchToken, child.pid); } catch {}";
const MAX_RECORDS = 2048;

export function transformExecutor(source, codingVersion, coreVersion) {
  try {
    if (typeof source !== 'string' || codingVersion !== VERSION || coreVersion !== VERSION ||
        createHash('sha256').update(source, 'utf8').digest('hex') !== SOURCE_SHA256) return source;
    for (const needle of [ENTRY, LOCAL_OPS, LOCAL_CALL, LOCAL_EXEC, SPAWN, SPAWN_CALL_END, SPAWN_RETURN]) {
      const index = source.indexOf(needle);
      if (index < 0 || index !== source.lastIndexOf(needle)) return source;
    }
    return source
      .replace(ENTRY, `${ENTRY}\n            ${GUARD}`)
      .replace(LOCAL_OPS, '    const asbCustomOps = options?.operations;\n    const asbLocalOps = asbCustomOps == null;\n    const ops = asbCustomOps ?? createLocalBashOperations({ shellPath: options?.shellPath });')
      .replace(LOCAL_CALL, "const asbExec = asbLocalOps ? (command, cwd, options) => ops.exec(command, cwd, options, _toolCallId) : (command, cwd, options) => ops.exec(command, cwd, options);\n                    const result = await asbExec(spawnContext.command, spawnContext.cwd, {")
      .replace(LOCAL_EXEC,
        "exec: (command, cwd, { onData, signal, timeout, env }, asbCallId = undefined) => {\n            const asbObserveLaunch = (pid) => globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')]?.observeLaunch(asbCallId, pid);")
      .replace(SPAWN, `${SPAWN_BEGIN}\n                let child;\n                try {\n${SPAWN.replace('const child', 'child')}`)
      .replace(SPAWN_CALL_END, `${SPAWN_CALL_END}${SPAWN_ERROR}`)
      .replace(SPAWN_RETURN, `${SPAWN_END}\n                ${LAUNCH_GUARD}\n${SPAWN_RETURN}`);
  } catch { return source; }
}

// Only bounded keyed identities are held in memory; no IDs, arguments or keys
// enter the summary. Saturating counters do not grow with a pathological run.
export function createExecutorDiagnostic(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new TypeError('invalid diagnostic key');
  const secret = Buffer.from(key), records = [], launches = [], brackets = [], active = new Map();
  let state = 'unsupported', dropped = 0, unknown = 0, errors = 0;
  let launchDropped = 0, launchUnknown = 0, launchErrors = 0;
  let bracketDropped = 0, bracketUnknown = 0, bracketErrors = 0, nextToken = 0;
  const increment = value => Math.min(Number.MAX_SAFE_INTEGER, value + 1);
  const observer = Object.freeze({
    observe(id) {
      try {
        if (typeof id !== 'string' || !id || Buffer.byteLength(id, 'utf8') > 256) { unknown = increment(unknown); return; }
        if (records.length >= MAX_RECORDS) { dropped = increment(dropped); return; }
        records.push(createHmac('sha256', secret).update(id, 'utf8').digest('hex'));
      } catch { errors = increment(errors); }
    },
    observeLaunch(id, pid) {
      try {
        if (typeof id !== 'string' || !id || Buffer.byteLength(id, 'utf8') > 256 ||
            !Number.isSafeInteger(pid) || pid <= 0) { launchUnknown = increment(launchUnknown); return; }
        if (launches.length >= MAX_RECORDS) { launchDropped = increment(launchDropped); return; }
        launches.push(createHmac('sha256', secret).update(id, 'utf8').digest('hex'));
      } catch { launchErrors = increment(launchErrors); }
    },
    // Keep this channel private and bounded. A bracket and a PID are not a
    // process-generation witness and are never included in the summary.
    beginLaunch(id) {
      try {
        if (typeof id !== 'string' || !id || Buffer.byteLength(id, 'utf8') > 256) { bracketUnknown = increment(bracketUnknown); return undefined; }
        if (brackets.length + active.size >= MAX_RECORDS || nextToken >= Number.MAX_SAFE_INTEGER) { bracketDropped = increment(bracketDropped); return undefined; }
        const digest = createHmac('sha256', secret).update(id, 'utf8').digest('hex');
        const begin = process.hrtime.bigint();
        if (begin <= 0n) { bracketUnknown = increment(bracketUnknown); return undefined; }
        const token = ++nextToken;
        active.set(token, {digest, begin});
        return token;
      } catch { bracketErrors = increment(bracketErrors); return undefined; }
    },
    endLaunch(token, pid) {
      try {
        const entry = active.get(token);
        if (!entry) { bracketUnknown = increment(bracketUnknown); return; }
        active.delete(token);
        const end = process.hrtime.bigint();
        if (!Number.isSafeInteger(pid) || pid <= 0 || end <= entry.begin) { bracketUnknown = increment(bracketUnknown); return; }
        brackets.push({digest:entry.digest, pid, begin:entry.begin, end});
      } catch { active.delete(token); bracketErrors = increment(bracketErrors); }
    },
    cancelLaunch(token) {
      try {
        if (active.delete(token)) bracketUnknown = increment(bracketUnknown);
      } catch { bracketErrors = increment(bracketErrors); }
    },
    bracketSnapshot() { return {state, brackets:brackets.map(entry => ({...entry})),
      pending:active.size, dropped:bracketDropped, unknown:bracketUnknown, errors:bracketErrors}; },
    snapshot() { return {state, records:records.slice(), dropped, unknown, errors,
      launches:launches.slice(), launchDropped, launchUnknown, launchErrors}; },
  });
  return {observer, activate() { state = 'active'; }};
}

// Unsupported files, versions, loader errors and existing observers are left
// untouched. Importantly, the replay bootstrap never invokes this function.
export function installExecutorDiagnostic(bundle, keyText, global = globalThis) {
  try {
    if (!/^[0-9a-f]{64}$/.test(keyText || '') || Object.hasOwn(global, SYMBOL)) return undefined;
    const scope = dirname(dirname(dirname(fileURLToPath(bundle))));
    const coreVersion = JSON.parse(readFileSync(join(scope, 'pi-agent-core/package.json'), 'utf8')).version;
    const codingVersion = JSON.parse(readFileSync(join(scope, 'pi-coding-agent/package.json'), 'utf8')).version;
    if (codingVersion !== VERSION || coreVersion !== VERSION) return undefined;
    const file = realpathSync(resolve(scope, 'pi-coding-agent/dist/core/tools/bash.js'));
    const url = pathToFileURL(file).href;
    const diagnostic = createExecutorDiagnostic(Buffer.from(keyText, 'hex'));
    Object.defineProperty(global, SYMBOL, {value:diagnostic.observer, writable:false, configurable:false});
    return (candidate, loaded) => {
      try {
        if (candidate !== url || loaded.source == null) return loaded;
        const source = loaded.source.toString();
        const transformed = transformExecutor(source, codingVersion, coreVersion);
        if (transformed === source) return loaded;
        diagnostic.activate();
        return {...loaded, source:transformed};
      } catch { return loaded; }
    };
  } catch { return undefined; }
}
