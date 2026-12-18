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
