import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createTurnObserver } from '../assets/scripts/opencode-turns.mjs';

const root = mkdtempSync(join(tmpdir(), 'asb-opencode-turns-'));
try {
  let time = 10n;
  const clock = () => ({clock_domain:'a'.repeat(64), kernel_monotonic_offset_seconds:0,
    kernel_monotonic_offset_nanos:0, kernel_monotonic_boot_domain:'b'.repeat(64)});
  const create = (name, key) => {
    const path = join(root, name);
    const observer = createTurnObserver(path, clock, () => time++, key);
    const emit = (type, properties) => observer.event({event:{type, properties}});
    const part = value => emit('message.part.updated', {part:{sessionID:'root', messageID:'m1', ...value}});
    const read = () => JSON.parse(readFileSync(path, 'utf8'));
    emit('session.created', {info:{id:'root'}});
    return {emit, part, read};
  };
  const good = create('good.json');
  good.emit('session.created', {info:{id:'child', parentID:'root'}});
  good.part({type:'step-start'});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-start'}});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'child-private-a', tool:'bash', state:{status:'running'}}});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'child-private-b', tool:'read', state:{status:'running'}}});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'child-private-b', tool:'read', state:{status:'completed'}}});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'child-private-a', tool:'bash', state:{status:'completed'}}});
  good.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-finish', reason:'stop'}});
  good.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  good.part({type:'tool', id:'tool1', tool:'bash', state:{status:'running'}});
  good.part({type:'tool', id:'tool1', tool:'bash', state:{status:'completed'}});
  good.part({type:'step-finish', reason:'tool-calls'});
  good.part({type:'step-start', messageID:'m2'});
  good.part({type:'step-finish', messageID:'m2', reason:'stop'});
  good.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  const result = good.read();
  assert.equal(result.turn_boundaries.completed, true);
  assert.equal(result.turn_boundaries.turn_end_events, 2);
  assert.equal(result.turn_boundaries.turns[0].tool_calls, 1);
  assert.equal(result.semantic_operations[2].kind, 'process.execute');
  assert.equal(result.session_timeline.sessions.length, 2);
  assert.equal(result.session_timeline.sessions[1].parent, 1);
  assert.equal(result.session_timeline.sessions[1].completed, true);
  assert(result.session_timeline.sessions[1].turns[0].start_ns > result.turn_boundaries.turns[0].start_ns);
  assert(result.session_timeline.sessions[1].turns[0].end_ns < result.turn_boundaries.turns[0].end_ns);
  assert(!JSON.stringify(result.session_timeline).includes('child'));
  assert(!JSON.stringify(result.session_timeline).includes('root'));
  assert(!JSON.stringify(result).includes('root'));
  assert.equal(result.semantic_markers.completed, false); // delegated session is not flattened
  assert.equal(result.semantic_marker_timing.quality, 'incomplete');
  const child = result.delegated_semantic_callbacks;
  assert.equal(child.quality, 'observed');
  assert.deepEqual(child.events.map(event => event.kind), ['turn-start','tool-start','tool-start','tool-end','tool-end','turn-end']);
  assert(child.events.every(event => event.session === 2 && event.turn === 1));
  assert.deepEqual(child.bindings.map(binding => binding.operation), ['child-tool-2','child-tool-1']);
  assert(!JSON.stringify(child).includes('child-private'));

  const orphanChild = create('orphan-child.json');
  orphanChild.emit('session.created', {info:{id:'child', parentID:'root'}});
  orphanChild.part({type:'step-start'});
  orphanChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'step-start'}});
  orphanChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'tool', id:'orphan', tool:'read', state:{status:'completed'}}});
  orphanChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'step-finish', reason:'stop'}});
  orphanChild.part({type:'step-finish', reason:'stop'});
  orphanChild.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(orphanChild.read().delegated_semantic_callbacks.quality, 'incomplete');
  assert.deepEqual(orphanChild.read().delegated_semantic_callbacks.bindings, []);

  const activeChild = create('active-child.json');
  activeChild.emit('session.created', {info:{id:'child', parentID:'root'}});
  activeChild.part({type:'step-start'});
  activeChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'step-start'}});
  activeChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'tool', id:'private-active', tool:'read', state:{status:'running'}}});
  activeChild.part({type:'step-finish', reason:'stop'});
  activeChild.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  const activeResult = activeChild.read();
  assert.equal(activeResult.session_timeline.sessions[1].turns.length, 0);
  assert.equal(activeResult.delegated_semantic_callbacks.quality, 'incomplete');
  assert.deepEqual(activeResult.delegated_semantic_callbacks.events.map(event => event.kind), ['turn-start', 'tool-start']);
  assert(!JSON.stringify(activeResult.delegated_semantic_callbacks).includes('private-active'));

  const invalidChild = create('invalid-child-prefix.json');
  invalidChild.emit('session.created', {info:{id:'child', parentID:'root'}});
  invalidChild.part({type:'step-start'});
  invalidChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'step-start'}});
  invalidChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'m', type:'tool', id:'private-active', tool:'read', state:{status:'running'}}});
  invalidChild.emit('session.created', {info:{id:'private-bad-child', parentID:'missing'}});
  invalidChild.part({type:'step-finish', reason:'stop'});
  invalidChild.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  const invalidResult = invalidChild.read();
  assert.equal(invalidResult.session_timeline.sessions.length, 2);
  assert.equal(invalidResult.session_timeline.sessions[1].completed, false);
  assert.equal(invalidResult.delegated_semantic_callbacks.quality, 'incomplete');
  assert.deepEqual(invalidResult.delegated_semantic_callbacks.events.map(event => event.kind), ['turn-start', 'tool-start']);
  assert(!JSON.stringify(invalidResult).includes('private-active'));
  assert(!JSON.stringify(invalidResult).includes('private-bad-child'));

  const lifecycle = create('lifecycle.json');
  lifecycle.part({type:'step-start'});
  const update = (id, status, extra = {}) => lifecycle.part({type:'tool', id, callID:`call-${id}`, tool:'bash', state:{status, input:'private-input', output:'private-output'}, ...extra});
  update('private-a', 'pending');
  update('private-a', 'running');
  update('private-a', 'running'); // repeated update is not another start
  update('private-b', 'running'); // pending is optional
  update('private-b', 'error');
  update('private-a', 'completed');
  update('private-a', 'completed');
  lifecycle.part({type:'step-finish', reason:'stop'});
  lifecycle.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  const observed = lifecycle.read().semantic_markers;
  assert.equal(observed.completed, true);
  assert.deepEqual(observed.markers.map(m => m.kind), ['turn-start','tool-start','tool-start','tool-end','tool-end','turn-end']);
  assert.deepEqual(observed.markers.filter(m => m.operation).map(m => m.operation), ['tool-1','tool-2','tool-2','tool-1']);
  assert(!JSON.stringify(observed).includes('private'));
  const timing = lifecycle.read().semantic_marker_timing;
  assert.equal(timing.quality, 'complete-callback-stream');
  assert.equal(timing.timestamps.length, observed.markers.length);
  assert(timing.timestamps.every((value, index, list) => value > 0 && (!index || value >= list[index - 1])));
  assert.equal(timing.causal_ownership, 'unproven');
  assert.deepEqual(timing.bindings, [
    {marker_operation:'tool-2', semantic_operation:'turn-1-tool-1', turn:1},
    {marker_operation:'tool-1', semantic_operation:'turn-1-tool-2', turn:1},
  ]);
  assert(!JSON.stringify(timing).includes('private'));

  const duplicate = create('late-duplicate.json');
  const terminal = {type:'tool', id:'private-id', callID:'private-call', tool:'bash', state:{status:'completed'}};
  duplicate.part({type:'step-start'});
  duplicate.part({...terminal, state:{status:'running'}});
  duplicate.part(terminal);
  duplicate.part({type:'step-finish', reason:'tool-calls'});
  duplicate.part(terminal); // Repeated terminal update between steps.
  duplicate.part({type:'step-start', messageID:'m2'});
  duplicate.part(terminal); // Repeated terminal update during a later step.
  duplicate.part({type:'step-finish', messageID:'m2', reason:'stop'});
  duplicate.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  duplicate.part(terminal); // Repeated terminal update after idle.
  assert.equal(duplicate.read().semantic_markers.completed, true);
  assert.equal(duplicate.read().semantic_markers.anomaly_count, 0);

  for (const [name, change] of [
    ['state', {state:{status:'error'}}], ['regression', {state:{status:'running'}}],
    ['tool', {tool:'read'}], ['message', {messageID:'other'}], ['call', {callID:'other'}],
    ['new-id', {id:'other'}],
  ]) {
    const changed = create(`late-${name}.json`);
    changed.part({type:'step-start'});
    changed.part({...terminal, state:{status:'running'}});
    changed.part(terminal);
    changed.part({type:'step-finish', reason:'stop'});
    changed.emit('session.status', {sessionID:'root', status:{type:'idle'}});
    changed.part({...terminal, ...change});
    assert.equal(changed.read().turn_boundaries.completed, true, name);
    assert.equal(changed.read().semantic_markers.completed, false, name);
    assert(changed.read().semantic_markers.anomaly_count > 0, name);
    assert(!JSON.stringify(changed.read().semantic_markers).includes('private'));
  }
  for (const name of ['root-error', 'child-created', 'step-finish']) {
    const lateEvent = create(`late-event-${name}.json`);
    lateEvent.part({type:'step-start'});
    lateEvent.part({type:'step-finish', reason:'stop'});
    lateEvent.emit('session.status', {sessionID:'root', status:{type:'idle'}});
    if (name === 'root-error') lateEvent.emit('session.error', {sessionID:'root'});
    if (name === 'child-created') lateEvent.emit('session.created', {info:{id:'child', parentID:'root'}});
    if (name === 'step-finish') lateEvent.part({type:'step-finish', reason:'stop'});
    assert.equal(lateEvent.read().turn_boundaries.completed, true, name);
    assert.equal(lateEvent.read().semantic_markers.completed, false, name);
  }
  const markerOverflow = create('marker-overflow.json');
  for (let index = 0; index < 2050; index++) {
    markerOverflow.part({type:'step-start', messageID:`message-${index}`});
    markerOverflow.part({type:'step-finish', messageID:`message-${index}`, reason:index === 2049 ? 'stop' : 'tool-calls'});
  }
  markerOverflow.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(markerOverflow.read().semantic_markers.overflow, true);
  assert.equal(markerOverflow.read().semantic_markers.completed, false);
  assert.equal(markerOverflow.read().semantic_markers.markers.length, 4096);
  for (const [name, statuses] of [['orphan',['completed']], ['pending-only',['pending','completed']], ['regression',['running','pending','completed']]]) {
    const invalid = create(`${name}-markers.json`);
    invalid.part({type:'step-start'});
    for (const status of statuses) invalid.part({type:'tool', id:'secret-id', tool:'read', state:{status}});
    invalid.part({type:'step-finish', reason:'stop'});
    invalid.emit('session.status', {sessionID:'root', status:{type:'idle'}});
    assert.equal(invalid.read().semantic_markers.completed, false, name);
    assert(invalid.read().semantic_markers.anomaly_count > 0, name);
    assert(!JSON.stringify(invalid.read().semantic_markers).includes('secret-id'));
  }
  const unfinishedMarkers = create('unfinished-markers.json');
  unfinishedMarkers.part({type:'step-start'});
  unfinishedMarkers.part({type:'tool', id:'secret', tool:'read', state:{status:'running'}});
  unfinishedMarkers.part({type:'step-finish', reason:'stop'});
  assert.equal(unfinishedMarkers.read().semantic_markers.completed, false);

  const key = '2a'.repeat(32);
  const keyed = create('keyed.json', key);
  keyed.part({type:'step-start'});
  keyed.part({type:'tool', id:'part-private', callID:'call-private', tool:'bash', state:{status:'running'}});
  keyed.part({type:'tool', id:'part-private', callID:'call-private', tool:'bash', state:{status:'completed'}});
  keyed.part({type:'tool', id:'part-missing', tool:'read', state:{status:'completed'}});
  keyed.part({type:'tool', id:'part-large', callID:'x'.repeat(257), tool:'read', state:{status:'completed'}});
  keyed.part({type:'step-finish', reason:'stop'});
  keyed.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  const keyedResult = keyed.read();
  const expected = createHmac('sha256', Buffer.from(key, 'hex')).update('call-private').digest('hex');
  assert.equal(keyedResult.semantic_operations[2].proxy_call_id_sha256, expected);
  assert.equal(keyedResult.semantic_operations[2].native_call_id_sha256, expected);
  assert.equal(keyedResult.semantic_operations[3].proxy_call_id_sha256, undefined);
  assert.equal(keyedResult.semantic_operations[3].native_call_id_sha256, undefined);
  assert.equal(keyedResult.semantic_operations[4].proxy_call_id_sha256, undefined);
  assert(!JSON.stringify(keyedResult).includes('call-private'));
  const noKey = create('invalid-key.json', 'invalid');
  noKey.part({type:'step-start'});
  noKey.part({type:'tool', id:'part', callID:'call-private', tool:'read', state:{status:'completed'}});
  noKey.part({type:'step-finish', reason:'stop'});
  noKey.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(noKey.read().semantic_operations[2].proxy_call_id_sha256, undefined);

  const hookPath = join(root, 'hook-diagnostic.json');
  const hooks = createTurnObserver(hookPath, clock, () => time++, key, true);
  assert.equal(typeof hooks['tool.execute.before'], 'function');
  const inputA = {sessionID:'private-session', callID:'private-call-a', tool:'bash'};
  const inputB = {sessionID:'private-session', callID:'private-call-b', tool:'read'};
  const output = {args:{secret:'private-arguments'}};
  await Promise.all([hooks['tool.execute.before'](inputA, output), hooks['tool.execute.before'](inputB, output)]);
  await hooks['tool.execute.after'](inputB, {output:'private-output'});
  await hooks['tool.execute.after'](inputA, {output:'private-output'});
  await hooks['tool.execute.before'](inputA, output); // duplicate identity is not reused
  await hooks['tool.execute.after']({sessionID:'private-session', callID:'missing'}, output);
  await hooks['tool.execute.before'](Object.defineProperty({}, 'sessionID', {get() { throw Error('private-error'); }}), output);
  assert.deepEqual(output, {args:{secret:'private-arguments'}});
  hooks.event({event:{type:'session.created', properties:{info:{id:'root'}}}});
  hooks.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m1', type:'step-start'}}}});
  hooks.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m1', type:'step-finish', reason:'stop'}}}});
  hooks.event({event:{type:'session.status', properties:{sessionID:'root', status:{type:'idle'}}}});
  const hookDocument = JSON.parse(readFileSync(hookPath, 'utf8')).tool_hook_diagnostic;
  assert.deepEqual(hookDocument.records.map(record => [record.kind, record.operation]),
    [['before',1], ['before',2], ['after',2], ['after',1]]);
  assert.equal(hookDocument.ambiguous, 2);
  assert.equal(hookDocument.invalid, 1);
  assert.equal(hookDocument.active, 0);
  assert.equal(hookDocument.completeness, 'unknown');
  assert.equal(hookDocument.causal_ownership, 'unknown');
  assert.equal(hookDocument.write_failed, false);
  assert.equal(hookDocument.observed, hookDocument.records.length + hookDocument.dropped + hookDocument.invalid + hookDocument.ambiguous);
  assert(!JSON.stringify(hookDocument).includes('private'));
  assert(!JSON.stringify(hookDocument).includes(key));

  // Callbacks arriving after the final session event must still be persisted.
  const latePath = join(root, 'hook-late.json');
  const lateHooks = createTurnObserver(latePath, clock, () => time++, key, true);
  lateHooks.event({event:{type:'session.created', properties:{info:{id:'root'}}}});
  lateHooks.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m', type:'step-start'}}}});
  lateHooks.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m', type:'step-finish', reason:'stop'}}}});
  lateHooks.event({event:{type:'session.status', properties:{sessionID:'root', status:{type:'idle'}}}});
  await lateHooks['tool.execute.before'](inputA);
  await lateHooks['tool.execute.after'](inputA);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(JSON.parse(readFileSync(latePath, 'utf8')).tool_hook_diagnostic.observed, 2);
  let getterCalls = 0;
  await lateHooks['tool.execute.before']({get sessionID() { getterCalls++; return 's'; }, callID:'c'});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(getterCalls, 0);
  assert.equal(JSON.parse(readFileSync(latePath, 'utf8')).tool_hook_diagnostic.invalid, 1);

  // A transient publication failure never rejects the hook and is retained on recovery.
  const failedPath = join(root, 'hook-failure.json');
  const failed = createTurnObserver(failedPath, clock, () => time++, key, true);
  failed.event({event:{type:'session.created', properties:{info:{id:'root'}}}});
  failed.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m', type:'step-start'}}}});
  const failureTemp = `${failedPath}.${process.pid}.tmp`;
  mkdirSync(failureTemp);
  await assert.doesNotReject(failed['tool.execute.before'](inputA));
  await new Promise(resolve => setImmediate(resolve));
  rmdirSync(failureTemp);
  await failed['tool.execute.after'](inputA);
  await new Promise(resolve => setImmediate(resolve));
  const recovered = JSON.parse(readFileSync(failedPath, 'utf8')).tool_hook_diagnostic;
  assert.equal(recovered.write_failed, true);
  assert.equal(recovered.observed, 2);

  const noHookKeyPath = join(root, 'hook-no-key.json');
  const noHookKey = createTurnObserver(noHookKeyPath, clock, () => time++, undefined, true);
  await noHookKey['tool.execute.before'](inputA, output);
  noHookKey.event({event:{type:'session.created', properties:{info:{id:'root'}}}});
  noHookKey.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m', type:'step-start'}}}});
  assert.equal(JSON.parse(readFileSync(noHookKeyPath, 'utf8')).tool_hook_diagnostic.invalid, 1);
  const disabledHooks = createTurnObserver(join(root, 'hooks-disabled.json'), clock, () => time++, key);
  assert.equal(disabledHooks['tool.execute.before'], undefined);

  const overflowPath = join(root, 'hook-overflow.json');
  const overflow = createTurnObserver(overflowPath, clock, () => time++, key, true);
  for (let index = 0; index < 1025; index++) await overflow['tool.execute.before']({sessionID:'s', callID:`c${index}`}, output);
  overflow.event({event:{type:'session.created', properties:{info:{id:'root'}}}});
  overflow.event({event:{type:'message.part.updated', properties:{part:{sessionID:'root', messageID:'m', type:'step-start'}}}});
  const overflowDocument = JSON.parse(readFileSync(overflowPath, 'utf8')).tool_hook_diagnostic;
  assert.equal(overflowDocument.records.length, 1024);
  assert.equal(overflowDocument.dropped, 1);
  assert.equal(overflowDocument.observed, overflowDocument.records.length + overflowDocument.dropped + overflowDocument.invalid + overflowDocument.ambiguous);

  // OpenCode composes plugin hooks; the diagnostic never mutates replay inputs.
  for (const mode of ['record', 'replay']) {
    const calls = [];
    const replayHook = async (input, value) => { calls.push([mode, input.callID, value]); };
    await hooks['tool.execute.before'](inputB, output);
    await replayHook(inputB, output);
    assert.equal(calls[0][1], inputB.callID);
    assert.equal(calls[0][2], output);
  }
  const incomplete = create('incomplete.json');
  incomplete.part({type:'step-start'});
  incomplete.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(incomplete.read().turn_boundaries.completed, false);

  const pending = create('pending.json');
  pending.part({type:'step-start'});
  pending.part({type:'tool', id:'tool1', tool:'read', state:{status:'running'}});
  pending.part({type:'step-finish', reason:'stop'});
  assert.equal(pending.read().turn_boundaries.completed, false);

  const invalidParent = create('invalid-parent.json');
  invalidParent.emit('session.created', {info:{id:'child', parentID:'missing'}});
  invalidParent.part({type:'step-start'});
  invalidParent.part({type:'step-finish', reason:'stop'});
  invalidParent.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(invalidParent.read().turn_boundaries.completed, true);
  assert.equal(invalidParent.read().session_timeline.sessions.length, 1);
  assert.equal(invalidParent.read().delegated_semantic_callbacks.quality, 'incomplete');

  const childIncomplete = create('child-incomplete.json');
  childIncomplete.emit('session.created', {info:{id:'child', parentID:'root'}});
  childIncomplete.part({type:'step-start'});
  childIncomplete.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-start'}});
  childIncomplete.part({type:'step-finish', reason:'stop'});
  childIncomplete.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(childIncomplete.read().session_timeline.sessions[1].completed, false);

  const childEvents = (test, reason = 'stop') => {
    test.emit('session.created', {info:{id:'child', parentID:'root'}});
    test.part({type:'step-start'});
    test.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-start'}});
    test.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-finish', reason}});
  };
  const finishRoot = test => {
    test.part({type:'step-finish', reason:'stop'});
    test.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  };
  const errored = create('child-error.json');
  childEvents(errored);
  errored.emit('session.error', {sessionID:'child'});
  errored.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  finishRoot(errored);
  assert.equal(errored.read().session_timeline.sessions[1].completed, false);
  const failedFinish = create('child-failed-finish.json');
  childEvents(failedFinish, 'error');
  failedFinish.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  finishRoot(failedFinish);
  assert.equal(failedFinish.read().session_timeline.sessions[1].completed, false);
  const busyAgain = create('child-busy.json');
  childEvents(busyAgain);
  busyAgain.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  busyAgain.emit('session.status', {sessionID:'child', status:{type:'busy'}});
  finishRoot(busyAgain);
  assert.equal(busyAgain.read().session_timeline.sessions[1].completed, false);
  const late = create('child-late.json');
  childEvents(late);
  finishRoot(late);
  late.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  assert.equal(late.read().session_timeline.sessions[1].completed, true);
  assert.equal(late.read().turn_boundaries.completed, true);
  const unknown = create('child-unknown.json');
  unknown.part({type:'step-start'});
  unknown.emit('message.part.updated', {part:{sessionID:'unknown', messageID:'child', type:'step-start'}});
  finishRoot(unknown);
  assert.equal(unknown.read().delegated_semantic_callbacks.quality, 'incomplete');
  assert.equal(unknown.read().turn_boundaries.completed, true);

  const pendingChild = create('child-pending-tool.json');
  pendingChild.emit('session.created', {info:{id:'child', parentID:'root'}});
  pendingChild.part({type:'step-start'});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-start'}});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'t', state:{status:'running'}}});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-finish', reason:'stop'}});
  pendingChild.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  finishRoot(pendingChild);
  assert.equal(pendingChild.read().delegated_semantic_callbacks.quality, 'incomplete');
  const lateRootError = create('late-root-error.json');
  childEvents(lateRootError);
  finishRoot(lateRootError);
  lateRootError.emit('session.error', {sessionID:'root'});
  assert.equal(lateRootError.read().turn_boundaries.completed, true);
  assert.equal(lateRootError.read().session_timeline.sessions[0].completed, true);
  const resumedRoot = create('resumed-root.json');
  childEvents(resumedRoot);
  finishRoot(resumedRoot);
  resumedRoot.part({type:'step-start', messageID:'m2'});
  assert.equal(resumedRoot.read().delegated_semantic_callbacks.quality, 'incomplete');
  const resumedStatus = create('resumed-status.json');
  childEvents(resumedStatus);
  finishRoot(resumedStatus);
  resumedStatus.emit('session.status', {sessionID:'root', status:{type:'busy'}});
  assert.equal(resumedStatus.read().delegated_semantic_callbacks.quality, 'incomplete');
  const limit = create('child-limit.json');
  limit.emit('session.created', {info:{id:'child', parentID:'root'}});
  limit.part({type:'step-start'});
  for (let i = 0; i < 4096; i++) {
    limit.emit('message.part.updated', {part:{sessionID:'child', messageID:`c${i}`, type:'step-start'}});
    limit.emit('message.part.updated', {part:{sessionID:'child', messageID:`c${i}`, type:'step-finish', reason:'stop'}});
  }
  finishRoot(limit);
  assert.equal(limit.read().delegated_semantic_callbacks.quality, 'incomplete');

  const overlap = create('overlap.json');
  overlap.part({type:'step-start'});
  overlap.part({type:'step-start'});
  assert.equal(overlap.read().turn_boundaries.completed, false);

  const mismatchedSession = create('mismatched-session.json');
  mismatchedSession.emit('message.part.updated', {sessionID:'other', part:{sessionID:'root', messageID:'m1', type:'step-start'}});
  assert.equal(mismatchedSession.read().turn_boundaries.completed, false);

  const missingMessage = create('missing-message.json');
  missingMessage.part({type:'step-start', messageID:''});
  assert.equal(missingMessage.read().turn_boundaries.completed, false);

  const missingReason = create('missing-reason.json');
  missingReason.part({type:'step-start'});
  missingReason.part({type:'step-finish'});
  assert.equal(missingReason.read().turn_boundaries.completed, false);
} finally {
  rmSync(root, {recursive:true, force:true});
}
