import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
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
  assert.equal(keyedResult.semantic_operations[3].proxy_call_id_sha256, undefined);
  assert.equal(keyedResult.semantic_operations[4].proxy_call_id_sha256, undefined);
  assert(!JSON.stringify(keyedResult).includes('call-private'));
  const noKey = create('invalid-key.json', 'invalid');
  noKey.part({type:'step-start'});
  noKey.part({type:'tool', id:'part', callID:'call-private', tool:'read', state:{status:'completed'}});
  noKey.part({type:'step-finish', reason:'stop'});
  noKey.emit('session.status', {sessionID:'root', status:{type:'idle'}});
  assert.equal(noKey.read().semantic_operations[2].proxy_call_id_sha256, undefined);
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
  assert.equal(invalidParent.read().session_timeline, undefined);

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
  assert.equal(unknown.read().session_timeline, undefined);
  assert.equal(unknown.read().turn_boundaries.completed, true);

  const pendingChild = create('child-pending-tool.json');
  pendingChild.emit('session.created', {info:{id:'child', parentID:'root'}});
  pendingChild.part({type:'step-start'});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-start'}});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'tool', id:'t', state:{status:'running'}}});
  pendingChild.emit('message.part.updated', {part:{sessionID:'child', messageID:'child', type:'step-finish', reason:'stop'}});
  pendingChild.emit('session.status', {sessionID:'child', status:{type:'idle'}});
  finishRoot(pendingChild);
  assert.equal(pendingChild.read().session_timeline, undefined);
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
  assert.equal(resumedRoot.read().session_timeline, undefined);
  const resumedStatus = create('resumed-status.json');
  childEvents(resumedStatus);
  finishRoot(resumedStatus);
  resumedStatus.emit('session.status', {sessionID:'root', status:{type:'busy'}});
  assert.equal(resumedStatus.read().session_timeline, undefined);
  const limit = create('child-limit.json');
  limit.emit('session.created', {info:{id:'child', parentID:'root'}});
  limit.part({type:'step-start'});
  for (let i = 0; i < 4096; i++) {
    limit.emit('message.part.updated', {part:{sessionID:'child', messageID:`c${i}`, type:'step-start'}});
    limit.emit('message.part.updated', {part:{sessionID:'child', messageID:`c${i}`, type:'step-finish', reason:'stop'}});
  }
  finishRoot(limit);
  assert.equal(limit.read().session_timeline, undefined);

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
