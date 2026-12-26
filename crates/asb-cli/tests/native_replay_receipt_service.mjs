import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brokerRequest } from '../assets/scripts/native-tool-broker.mjs';
import { encodeSidecar } from '../assets/scripts/native-tool-sidecar.mjs';

const root=mkdtempSync(join(tmpdir(),'asb-receipt-service-'));
// Node silently truncates long Unix socket addresses. Pin the private test
// directory and use a short alias that also resolves in the service child.
const rootFd=process.platform === 'linux' ? openSync(root, 'r') : undefined;
const socketRoot=rootFd === undefined ? root : `/proc/${process.pid}/fd/${rootFd}`;
try {
  const service=fileURLToPath(new URL('../assets/scripts/native-tool-service.mjs',import.meta.url));
  const program=join(root,'bundle'), archive=join(root,'archive'), sidecar=join(root,'sidecar');
  const marker=join(socketRoot,'marker.sock'), socket=join(socketRoot,'broker.sock');
  const digest=value=>createHash('sha256').update(value).digest('hex');
  writeFileSync(program,'bundle'); writeFileSync(archive,'archive');
  const agent=process.env.ASB_NATIVE_TOOL_AGENT || 'opencode';
  const count=Number(process.env.ASB_RECEIPT_FIXTURE_COUNT || 1);
  const request=i=>count === 1 ? {tool:'read'} : {tool:'read',index:i,...(agent === 'pi' ? {call_id:`private-call-${i}`} : {})};
  const callId=i=>count === 1 ? 'private-call' : `private-call-${i}`;
  writeFileSync(sidecar,encodeSidecar(Array.from({length:count},(_,i)=>({ordinal:i,request:request(i),outcome:{ok:true,value:'value'}})),digest('bundle'),digest('archive'),agent));
  let sequence=2;
  const duplicateSequence=process.env.ASB_RECEIPT_DUPLICATE_SEQUENCE === '1';
  const server=createServer(client=>client.once('data',()=>client.end(`${duplicateSequence ? 2 : sequence++}\n`)));
  await new Promise(resolve=>server.listen(marker,resolve));
  const fd=Number(process.env.ASB_NATIVE_REPLAY_OBSERVATION_FD);
  const child=spawn(process.execPath,[service,socket,program,sidecar,archive,marker],{stdio:['pipe','pipe','inherit',fd],env:{...process.env,ASB_NATIVE_REPLAY_OBSERVATION_FD:'3'}});
  const exited=once(child,'exit');
  assert.equal((await once(child.stdout,'data'))[0].toString(),'READY\n');
  for (let i=0;i<count;i++) assert.equal((await brokerRequest(socket,{op:'invoke',request:request(i),observation:{call_id:callId(i)}})).value,'value');
  child.stdin.end('S\n'); assert.equal((await exited)[0],0);
  await new Promise(resolve=>server.close(resolve));
  process.stdout.write('READY\n');
  for await (const ignored of process.stdin) { break; }
} finally {
  if (rootFd !== undefined) closeSync(rootFd);
  rmSync(root,{recursive:true,force:true});
}
