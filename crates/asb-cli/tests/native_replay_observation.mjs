import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createReplayObserver } from '../assets/scripts/native-replay-observation.mjs';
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
  const missing = createReplayObserver(agent, key, 'exact');
  missing.capture(message(undefined))(0);
  assert.equal(missing.finish(1).entries[0].digest, null);
  for (let i=1; i<65; i++) missing.capture(message('repeated'))(i);
  assert.equal(missing.finish(65).overflow, true);
}
const pi = createReplayObserver('pi', key, 'responses');
pi.capture({request:{call_id:'malformed|multiple|parts'}})(0);
assert.equal(pi.finish(1).entries[0].digest, hmac('malformed|multiple|parts'));
const distinct = createReplayObserver('pi', key, 'responses');
distinct.capture({request:{call_id:'same|first'}})(0);
distinct.capture({request:{call_id:'same|second'}})(1);
assert.notEqual(distinct.finish(2).entries[0].digest, distinct.finish(2).entries[1].digest);
console.log('Native replay identity observations passed');
