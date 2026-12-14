import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createTurnObserver } from '../assets/scripts/opencode-turns.mjs';

const root = mkdtempSync(join(tmpdir(), 'asb-opencode-turns-'));
try {
  let time = 10n;
  const clock = () => ({clock_domain:'a'.repeat(64), kernel_monotonic_offset_seconds:0,
    kernel_monotonic_offset_nanos:0, kernel_monotonic_boot_domain:'b'.repeat(64)});
  const create = name => {
    const path = join(root, name);
    const observer = createTurnObserver(path, clock, () => time++);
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
