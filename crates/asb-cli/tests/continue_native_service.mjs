import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { createServer } from 'node:net';
import { brokerRequest } from '../assets/scripts/native-tool-broker.mjs';
import { encodeSidecar } from '../assets/scripts/native-tool-sidecar.mjs';

const root = mkdtempSync(join(tmpdir(), 'asb-continue-service-'));
const service = fileURLToPath(new URL('../assets/scripts/native-tool-service.mjs', import.meta.url));
try {
  const program = join(root, 'bundle.mjs');
  writeFileSync(program, 'fixture bundle');
  for (const settled of [true, false]) {
    const socket = join(root, `${settled}.sock`), destination = join(root, `${settled}.jsonl`);
    const child = spawn(process.execPath, [service, socket, program, destination], { stdio: ['pipe', 'pipe', 'ignore'] });
    const exited = once(child, 'exit');
    assert.equal((await once(child.stdout, 'data'))[0].toString(), 'READY\n');
    const { token } = await brokerRequest(socket, { op: 'start', request: { tool: 'Read' } });
    await brokerRequest(socket, { op: 'finish', token, outcome: { ok: true, value: 'fixture' } });
    child.stdin.end(settled ? 'S\n' : '');
    const [code] = await exited;
    assert.equal(code, settled ? 0 : 1);
    assert.equal(existsSync(destination), settled);
    if (settled) {
      const bytes = readFileSync(destination, 'utf8');
      assert.match(bytes, /"event":"launch"/);
      assert.doesNotMatch(bytes, /workspace_effect/);
    }
  }
  {
    const socket = join(root, 'invalid.sock'), destination = join(root, 'invalid.jsonl');
    const child = spawn(process.execPath, [service, socket, program, destination], {stdio:['pipe','pipe','pipe']});
    const exited = once(child, 'exit');
    assert.equal((await once(child.stdout, 'data'))[0].toString(), 'READY\n');
    const first = await brokerRequest(socket, {op:'start', request:{tool:'Read'}});
    await brokerRequest(socket, {op:'invalidate', token:first.token});
    const second = await brokerRequest(socket, {op:'start', request:{tool:'Read'}});
    await brokerRequest(socket, {op:'invalidate', token:second.token});
    child.stdin.end('S\n');
    assert.notEqual((await exited)[0], 0);
    assert.equal(existsSync(destination), false);
  }
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  const archive = join(root, 'archive.tar'), sidecar = join(root, 'sidecar.jsonl');
  writeFileSync(archive, 'snapshot');
  writeFileSync(sidecar, encodeSidecar([{ordinal:0,request:{tool:'Read'},outcome:{ok:true,value:'replayed'}}], digest('fixture bundle'), digest('snapshot')));
  const markerPath = join(root, 'marker.sock');
  const marker = createServer(client => client.once('data', data => { assert.equal(data.toString(),'tool-end:continue-0\n'); client.end('1\n'); }));
  await new Promise(resolve => marker.listen(markerPath, resolve));
  const replaySocket = join(root, 'replay.sock');
  const replay = spawn(process.execPath, [service, replaySocket, program, sidecar, archive, markerPath], {stdio:['pipe','pipe','ignore']});
  const replayExit = once(replay,'exit');
  assert.equal((await once(replay.stdout,'data'))[0].toString(),'READY\n');
  assert.equal((await brokerRequest(replaySocket,{op:'invoke',request:{tool:'Read'}})).value,'replayed');
  replay.stdin.end('S\n');
  assert.equal((await replayExit)[0],0);
  {
    const observed = spawn(process.execPath, [service, join(root,'observed.sock'), program, sidecar, archive, markerPath], {
      stdio:['pipe','pipe','ignore','pipe'],
      env:{...process.env, ASB_NATIVE_REPLAY_OBSERVATION_FD:'3', ASB_NATIVE_REPLAY_OBSERVATION_DEV:'0', ASB_NATIVE_REPLAY_OBSERVATION_INO:'0'},
    });
    const observationExit = once(observed,'exit');
    assert.equal((await once(observed.stdout,'data'))[0].toString(),'READY\n');
    assert.equal((await brokerRequest(join(root,'observed.sock'),{op:'invoke',request:{tool:'Read'}})).value,'replayed');
    observed.stdin.end('S\n');
    assert.equal((await observationExit)[0],0, 'a mismatched optional descriptor must not change replay');
  }
  await new Promise(resolve => marker.close(resolve));
  const byDigest = spawn(process.execPath,[service,join(root,'digest.sock'),program,sidecar,`sha256:${digest('snapshot')}`,markerPath],{stdio:['pipe','pipe','ignore']});
  const digestExit = once(byDigest,'exit');
  assert.equal((await once(byDigest.stdout,'data'))[0].toString(),'READY\n');
  // No request was replayed, so settlement must reject the incomplete tape.
  byDigest.stdin.end('S\n');
  assert.notEqual((await digestExit)[0],0);
  writeFileSync(archive,'different snapshot');
  const mismatch = spawn(process.execPath,[service,join(root,'bad.sock'),program,sidecar,archive,markerPath],{stdio:['ignore','ignore','ignore']});
  assert.notEqual((await once(mismatch,'exit'))[0],0);
  console.log('Continue recording service checks passed');
} finally { rmSync(root, { recursive: true, force: true }); }
