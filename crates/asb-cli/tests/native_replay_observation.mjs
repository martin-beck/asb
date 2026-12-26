import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { brokerDiagnosticFrame, createReplayObserver, replayObservationFrames, MAX_REPLAY_OBSERVATIONS, MAX_REPLAY_OBSERVATION_BYTES,
  writeReplayObservation } from '../assets/scripts/native-replay-observation.mjs';
import { ReplaySession } from '../assets/scripts/native-tool-session.mjs';

const key = '2a'.repeat(32);
const hmac = id => createHmac('sha256', Buffer.from(key, 'hex')).update(id).digest('hex');
assert.equal(createReplayObserver('pi', 'bad', 'exact'), undefined);
for (const agent of ['pi', 'opencode']) {
  const observer = createReplayObserver(agent, key, 'responses');
  const message = id => agent === 'pi' ? {request:{call_id:id}} : {observation:{call_id:id}};
  const events = [0, 1].map(ordinal => ({ordinal, request:{tool:`tool-${ordinal}`}, outcome:{ok:true,value:ordinal}}));
  const session = new ReplaySession(events);
  const second = session.reserve(events[1].request, observer.capture(message('second')));
  const first = session.reserve(events[0].request, observer.capture(message(agent === 'pi' ? 'first|item' : 'first')));
  assert.deepEqual(await Promise.all([first.release(),second.release()]), [0,1]);
  session.finish();
  const result = observer.finish(2);
  assert.deepEqual(result.entries, [{ordinal:0,digest:hmac(agent === 'pi' ? 'first|item' : 'first')},{ordinal:1,digest:hmac('second')}]);
  assert(!JSON.stringify(result).includes(key));
  assert(!JSON.stringify(result).includes('first'));
  const sequenced = createReplayObserver(agent, key, 'exact');
  const sequencedEvents = [
    {ordinal:0, request:{tool:'zero'}, outcome:{ok:true,value:0}, snapshot_sequence:3},
    {ordinal:1, request:{tool:'one'}, outcome:{ok:true,value:1}, snapshot_sequence:2},
  ];
  const calls = [];
  const sequencedSession = new ReplaySession(sequencedEvents, async event => {
    calls.push(event.ordinal);
    return event.snapshot_sequence;
  });
  const zero = sequencedSession.reserve(sequencedEvents[0].request, sequenced.capture(message('zero')));
  const one = sequencedSession.reserve(sequencedEvents[1].request, sequenced.capture(message('one')));
  assert.deepEqual(await Promise.all([zero.release(), one.release()]), [0,1]);
  sequencedSession.finish();
  assert.deepEqual(calls, [1,0]);
  assert.deepEqual(sequenced.finish(2).entries.map(({ordinal, snapshot_sequence}) => ({ordinal,snapshot_sequence})), [
    {ordinal:0,snapshot_sequence:3}, {ordinal:1,snapshot_sequence:2},
  ]);
  const attempt = `asb-${'a'.repeat(32)}`;
  const diagnostic = brokerDiagnosticFrame(sequenced.finish(2), attempt);
  assert.deepEqual(JSON.parse(diagnostic), {schema_version:1, attempt, agent, exchanges:[
    {ordinal:0,snapshot_sequence:3}, {ordinal:1,snapshot_sequence:2},
  ]});
  assert(!diagnostic.toString().includes(hmac('zero')));
  assert(!diagnostic.toString().includes('zero'));
  assert.equal(brokerDiagnosticFrame({...sequenced.finish(2), overflow:true}, attempt), undefined);
  assert.equal(brokerDiagnosticFrame({...sequenced.finish(2), overflow:undefined}, attempt), undefined);
  assert.equal(brokerDiagnosticFrame(sequenced.finish(2), 'wrong'), undefined);
  const invalid = createReplayObserver(agent, key, 'exact');
  const invalidAssignment = invalid.capture(message('invalid'));
  invalidAssignment(0);
  invalidAssignment.applied(1, 2);
  invalidAssignment.applied(0, 1);
  invalidAssignment.applied(0, Number.MAX_SAFE_INTEGER + 1);
  assert.equal(invalid.finish(1).entries[0].snapshot_sequence, undefined);
  const missing = createReplayObserver(agent, key, 'exact');
  missing.capture(message(undefined))(0);
  assert.equal(missing.finish(1).entries[0].digest, null);
  for (let i=1; i<MAX_REPLAY_OBSERVATIONS; i++) missing.capture(message(`call-${i}`))(i);
  const maximum = missing.finish(MAX_REPLAY_OBSERVATIONS);
  assert.equal(maximum.overflow, false);
  assert.equal(maximum.entries.length, 2729);
  assert(Buffer.byteLength(JSON.stringify(maximum) + '\n') <= MAX_REPLAY_OBSERVATION_BYTES);
  missing.capture(message('overflow'))(MAX_REPLAY_OBSERVATIONS);
  assert.equal(missing.finish(MAX_REPLAY_OBSERVATIONS + 1).overflow, true);
}
const pi = createReplayObserver('pi', key, 'responses');
pi.capture({request:{call_id:'malformed|multiple|parts'}})(0);
assert.equal(pi.finish(1).entries[0].digest, hmac('malformed|multiple|parts'));
const distinct = createReplayObserver('pi', key, 'responses');
distinct.capture({request:{call_id:'same|first'}})(0);
distinct.capture({request:{call_id:'same|second'}})(1);
assert.notEqual(distinct.finish(2).entries[0].digest, distinct.finish(2).entries[1].digest);
for (const count of [0,64,65,2048,MAX_REPLAY_OBSERVATIONS]) {
  const observer = createReplayObserver('pi', key, 'exact');
  for (let i=0;i<count;i++) {
    const assignment = observer.capture({request:{call_id:`item-${i}`}});
    assignment(i);
    assignment.applied(i, Number.MAX_SAFE_INTEGER);
  }
  const frames = replayObservationFrames(observer.finish(count));
  assert.equal(frames.length, Math.ceil(count / 64) + 1);
  assert(frames.every(frame => frame.length <= 16 * 1024));
  assert(frames.reduce((sum, frame) => sum + frame.length, 0) <= MAX_REPLAY_OBSERVATION_BYTES);
  const end = JSON.parse(frames.at(-1));
  assert.equal(end.kind,'end');
  assert.equal(end.pages,frames.length - 1);
}
const frame = Buffer.alloc(65536, 1);
let output = [];
let calls = 0;
assert.equal(await writeReplayObservation(3, frame, (_fd, bytes, offset, length) => {
  if (calls++ === 0) throw Object.assign(new Error('retry'), {code:'EAGAIN'});
  const count = Math.min(length, 777);
  output.push(bytes.subarray(offset, offset + count));
  return count;
}, async () => {}), true);
assert.deepEqual(Buffer.concat(output), frame);
assert.equal(await writeReplayObservation(3, frame, () => 0, async () => {}), false);
assert.equal(await writeReplayObservation(3, frame, () => {
  throw Object.assign(new Error('closed'), {code:'EPIPE'});
}, async () => {}), false);
assert.equal(await writeReplayObservation(3, Buffer.alloc(MAX_REPLAY_OBSERVATION_BYTES + 1),
  () => { throw new Error('must not write'); }, async () => {}), false);
assert.equal(await writeReplayObservation(3, frame, () => {
  throw Object.assign(new Error('blocked'), {code:'EAGAIN'});
}, async () => new Promise(resolve => setTimeout(resolve, 2)), 5), false);
console.log('Native replay identity observations passed');
