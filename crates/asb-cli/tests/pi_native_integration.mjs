import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, unlinkSync, rmSync, openSync, closeSync } from 'node:fs';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { once } from 'node:events';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { NativeToolBroker } from '../assets/scripts/native-tool-broker.mjs';
import { replayEffects } from '../assets/scripts/native-snapshot-boundary.mjs';
import { encodeSidecar, decodeSidecar } from '../assets/scripts/native-tool-sidecar.mjs';
import { encodePiNativeResult, decodePiNativeResult } from '../assets/scripts/pi-native-result.mjs';
import { createHash } from 'node:crypto';

const actualRoot = mkdtempSync(join(tmpdir(), 'asb-pi-native-'));
const directory = process.platform === 'linux' ? openSync(actualRoot,'r') : null;
const root = directory === null ? actualRoot : `/proc/${process.pid}/fd/${directory}`;
try {
  const absentDetails={content:[{type:'text',text:'absent'}]};
  assert.throws(()=>decodePiNativeResult(absentDetails),/predates exact result-shape encoding/);
  const decodedAbsent=decodePiNativeResult(encodePiNativeResult(absentDetails));
  assert.ok(!Object.hasOwn(decodedAbsent,'details'));
  const ownUndefined={content:[{type:'text',text:'owned'}],details:undefined};
  const encodedUndefined=encodePiNativeResult(ownUndefined);
  assert.notStrictEqual(encodedUndefined,ownUndefined);
  const decodedUndefined=decodePiNativeResult(encodedUndefined);
  assert.ok(Object.hasOwn(decodedUndefined,'details'));
  assert.strictEqual(decodedUndefined.details,undefined);
  let httpRequests=0;
  const upstream=createHttpServer((_request,response)=>{httpRequests++;response.end('done');});
  await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
  const fixtureUrl=`http://127.0.0.1:${upstream.address().port}/`;
  const bundle=join(root,'agent-loop.mjs'), entry=join(root,'client.mjs'), effect=join(root,'effect'), markerPath=join(root,'marker.sock'), socket=join(root,'broker.sock');
  writeFileSync(bundle,`import {writeFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
async function executePreparedToolCall(prepared, signal, emit) {
    const updateEvents = [];
    try {
        const result = await prepared.tool.execute(prepared.toolCall.id, prepared.args, signal, (partialResult) => {
            updateEvents.push(Promise.resolve(emit(partialResult)));
        });
        await Promise.all(updateEvents);
        return { result, isError: false };
    } catch(error) { throw error; }
}
export const result = await executePreparedToolCall({toolCall:{id:'one',name:'bash'},args:{command:'fixture'},tool:{execute:async()=>{const text=execFileSync(process.execPath,['-e','fetch(process.env.FIXTURE_URL).then(r=>r.text()).then(t=>process.stdout.write(t))'],{encoding:'utf8'}).repeat(16384);writeFileSync(process.env.FIXTURE_EFFECT,'live');return {content:[{type:'text',text}],details:undefined}}}},null,()=>{});
const provider=await fetch(process.env.ASB_PI_PROVIDER_BASE_URL+'/responses',{method:'POST',headers:{'content-type':'application/json','x-fixture-mode':process.env.ASB_NATIVE_MODE},body:JSON.stringify({input:[{output:result.result.content[0].text}]})});
if(!provider.ok)throw new Error('fixture provider rejected the native result');
`);
  writeFileSync(entry,`import {result} from './agent-loop.mjs'; if(result.result.content[0].text.length!==65536||!result.result.content[0].text.startsWith('done')||!Object.hasOwn(result.result,'details')||result.result.details!==undefined)process.exit(3);`);
  const markers=[];
  let replayEffectCount=0;
  const marker=createServer(client=>client.once('data',data=>{const message=data.toString().trim();markers.push(message);if(message==='tool-end:pi-0')replayEffectCount++;client.end(message.startsWith('tool-end:')?'2\n':'1\n');}));
  await new Promise(resolve=>marker.listen(markerPath,resolve));
  const bootstrap=fileURLToPath(new URL('../assets/scripts/pi-native-bootstrap.mjs',import.meta.url));
  const controls=[];
  let recordedOutput, replayRequests=0;
  const provider=createHttpServer(async (request,response)=>{let body='';for await(const chunk of request)body+=chunk;if(request.url==='/v1/__asb_native_tool_consumed'){assert.equal(replayEffectCount>=controls.length+1,true,'provider acknowledgement must follow the replay snapshot effect');controls.push(JSON.parse(body));response.writeHead(204);response.end();return;}assert.equal(request.url,'/v1/responses');const payload=JSON.parse(body);const output=payload?.input?.[0]?.output;assert.equal(typeof output,'string');if(request.headers['x-fixture-mode']==='record'){assert.equal(recordedOutput,undefined);recordedOutput=output;}else{replayRequests++;assert.equal(controls.length>=replayRequests,true,'replay provider request preceded native ordering acknowledgement');assert.equal(output,recordedOutput,'replay provider request must retain the complete recorded native result');}response.writeHead(204);response.end();});
  await new Promise(resolve=>provider.listen(0,'127.0.0.1',resolve));
  const providerBase=`http://127.0.0.1:${provider.address().port}/v1`;
  for (const mode of ['record','replay']) {
    const missingMarker=spawn(process.execPath,[entry],{cwd:root,env:{PATH:process.env.PATH||'',NODE_OPTIONS:`--import=${JSON.stringify(bootstrap)}`,ASB_NATIVE_BUNDLE:bundle,ASB_NATIVE_MODE:mode,ASB_NATIVE_SOCKET:socket,ASB_PI_PROVIDER_BASE_URL:providerBase,FIXTURE_EFFECT:effect},stdio:['ignore','ignore','pipe']});
    let missingMarkerError='';missingMarker.stderr.on('data',chunk=>missingMarkerError+=chunk);
    const [missingMarkerCode]=await once(missingMarker,'exit');
    assert.notEqual(missingMarkerCode,0);
    assert.match(missingMarkerError,/requires the bundle, broker and snapshot marker/);
    assert.equal(existsSync(effect),false,'missing snapshot marker must stop the native tool');
  }
  async function run(mode,events=[],socketPath=socket) {
    const broker=new NativeToolBroker(mode,events,replayEffects(markerPath,'pi'),{agent:'pi'});await broker.listen(socketPath);
    const child=spawn(process.execPath,[entry],{cwd:root,env:{PATH:process.env.PATH||'',NODE_OPTIONS:`--import=${JSON.stringify(bootstrap)}`,ASB_NATIVE_BUNDLE:bundle,ASB_NATIVE_MODE:mode,ASB_NATIVE_SOCKET:socketPath,ASB_NATIVE_MARKER:markerPath,ASB_PI_PROVIDER_BASE_URL:providerBase,FIXTURE_EFFECT:effect,FIXTURE_URL:fixtureUrl},stdio:['ignore','ignore','pipe']});
    let stderr='';child.stderr.on('data',chunk=>stderr+=chunk);
    const [code]=await once(child,'exit');assert.equal(code,0,stderr);
    return broker.finish();
  }
  const events=await run('record');assert.equal(events.length,1);assert.equal(events[0].request.call_id,'one');assert.ok(existsSync(effect));unlinkSync(effect);
  assert.equal(recordedOutput.length,65536);
  const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
  const sidecar=encodeSidecar(events,hash(readFileSync(bundle)),hash('snapshot'),'pi');
  assert.equal(decodeSidecar(sidecar,'pi').exchanges.length,1);
  assert.throws(()=>decodeSidecar(sidecar,'continue'),/lifecycle/);
  assert.equal(httpRequests,1,'record must actually contact the fixture service');
  await new Promise(resolve=>upstream.close(resolve));
  await Promise.all(Array.from({length:4},(_,replica)=>
    run('replay',decodeSidecar(sidecar,'pi').exchanges,join(root,`broker-${replica}.sock`))));
  // Prior Pi recordings did not contain call IDs; preserve their replay.
  const legacy=decodeSidecar(sidecar,'pi').exchanges.map(event=>{const copy=structuredClone(event);delete copy.request.call_id;return copy;});
  await run('replay',legacy,join(root,'legacy.sock'));
  assert.equal(existsSync(effect),false,'replay must not execute the tool');
  assert.equal(httpRequests,1,'replay must not contact the fixture service');
  assert.deepEqual(controls,[0,0,0,0,0].map(ordinal=>({agent:'pi',ordinal})));
  assert.equal(replayRequests,5);
  // The opt-in must be a no-op on unsupported source in recording and all replay.
  for (const mode of ['record','replay']) {
    const probe=join(root, `diagnostic-probe-${mode}.mjs`);
    writeFileSync(probe, `if (globalThis[Symbol.for('asb.pi.executor-entry-diagnostic.v1')] !== undefined) process.exit(4);`);
    const child=spawn(process.execPath,[probe],{cwd:root,env:{PATH:process.env.PATH||'',NODE_OPTIONS:`--import=${JSON.stringify(bootstrap)}`,ASB_NATIVE_BUNDLE:bundle,ASB_NATIVE_MODE:mode,ASB_NATIVE_SOCKET:socket,ASB_NATIVE_MARKER:markerPath,ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC:'1',ASB_PI_CALL_JOIN_KEY:'2a'.repeat(32)},stdio:['ignore','ignore','pipe']});
    let stderr=''; child.stderr.on('data',chunk=>stderr+=chunk);
    const [code]=await once(child,'exit'); assert.equal(code,0,stderr);
  }
  assert.match(markers[0],/^tool-begin:pi-0:\d+:\d+$/);
  assert.match(markers[1],/^tool-end:pi-0:\d+:\d+$/);
  assert.equal(markers[2],'tool-end:pi-0');
  await new Promise(resolve=>marker.close(resolve));
  await new Promise(resolve=>provider.close(resolve));
  console.log('Pi native record and replay fixture passed');
} finally { if(directory!==null)closeSync(directory);rmSync(actualRoot,{recursive:true,force:true}); }
