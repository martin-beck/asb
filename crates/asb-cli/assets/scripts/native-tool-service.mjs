// Adapter-owned recording service, launched as a sibling of the agent by its
// process owner. Only the owner sends S after agent descendants have stopped.
import { createReadStream, fstatSync, writeSync, closeSync } from 'node:fs';
import { chmod, open, readFile, readdir, unlink } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { connect } from 'node:net';
import { NativeToolBroker } from './native-tool-broker.mjs';
import { sealPendingBroker, replayBroker } from './native-tool-custody.mjs';
import { replayEffects } from './native-snapshot-boundary.mjs';
import { brokerDiagnosticFrame, createReplayObserver, replayObservationFrames, writeReplayObservation } from './native-replay-observation.mjs';

const [socket, program, target, archive, marker] = process.argv.slice(2);
const agent = process.env.ASB_NATIVE_TOOL_AGENT || 'continue';
const observationText = process.env.ASB_NATIVE_REPLAY_OBSERVATION_FD;
const observationDev = process.env.ASB_NATIVE_REPLAY_OBSERVATION_DEV;
const observationIno = process.env.ASB_NATIVE_REPLAY_OBSERVATION_INO;
const observationKey = process.env.ASB_NATIVE_REPLAY_OBSERVATION_KEY;
const observationFormat = process.env.ASB_NATIVE_REPLAY_OBSERVATION_FORMAT;
const diagnosticPort = process.env.ASB_BROKER_DIAGNOSTIC_PORT;
const diagnosticAttempt = process.env.ASB_BROKER_DIAGNOSTIC_ATTEMPT;
delete process.env.ASB_NATIVE_REPLAY_OBSERVATION_FD;
delete process.env.ASB_NATIVE_REPLAY_OBSERVATION_DEV;
delete process.env.ASB_NATIVE_REPLAY_OBSERVATION_INO;
delete process.env.ASB_NATIVE_REPLAY_OBSERVATION_KEY;
delete process.env.ASB_NATIVE_REPLAY_OBSERVATION_FORMAT;
delete process.env.ASB_BROKER_DIAGNOSTIC_PORT;
delete process.env.ASB_BROKER_DIAGNOSTIC_ATTEMPT;
let observationFd;
try {
  if (/^[0-9]{1,6}$/.test(observationText || '') && Number(observationText) >= 3 &&
      /^[0-9]{1,20}$/.test(observationDev || '') && /^[0-9]{1,20}$/.test(observationIno || '')) {
    const fd = Number(observationText);
    const state = fstatSync(fd, {bigint:true});
    if (state.isSocket() && state.dev === BigInt(observationDev) && state.ino === BigInt(observationIno)) observationFd = fd;
  }
} catch { /* Optional evidence never changes replay. */ }
const replayObserver = observationFd === undefined ? undefined : createReplayObserver(agent, observationKey, observationFormat);
async function observeSettledReplay(count) {
  if (observationFd === undefined) return;
  try {
    const receipt = replayObserver?.finish(count);
    const frame = receipt && brokerDiagnosticFrame(receipt, diagnosticAttempt);
    if (frame && /^[0-9]{1,5}$/.test(diagnosticPort || '') && Number(diagnosticPort) > 0 && Number(diagnosticPort) <= 65535) {
      // Do not wait for, or retry, this unverified optional diagnostic.
      try {
        const channel = connect({host:'127.0.0.1', port:Number(diagnosticPort)});
        channel.setTimeout(500, () => channel.destroy());
        channel.on('error', () => channel.destroy());
        channel.once('connect', () => channel.end(frame));
      } catch { /* The existing observation channel remains independent. */ }
    }
    const frames = receipt && replayObservationFrames(receipt);
    if (frames) {
      const deadline = performance.now() + 1000;
      for (const frame of frames) {
        const remaining = deadline - performance.now();
        if (remaining <= 0 || !await writeReplayObservation(observationFd, frame, writeSync,
          () => new Promise(resolve => setTimeout(resolve, 5)), remaining)) break;
      }
    }
  } catch { /* Full, closed or unavailable observation channels are ignored. */ }
  try { closeSync(observationFd); } catch { /* Already closed. */ }
  observationFd = undefined;
}
if (!/^[a-z][a-z0-9-]{0,31}$/.test(agent)) throw new Error('native tool service agent is invalid');
const mode = process.argv.length === 5 ? 'record' : process.argv.length === 7 ? 'replay' : '';
if (!socket || !program || !target || !mode || (mode === 'replay' && (!archive || !marker))) throw new Error('Native tool native service configuration is incomplete');
async function digest(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}
const programSha256 = await digest(program);
const snapshotSha256 = mode === 'replay' && archive.startsWith('sha256:') ? archive.slice(7) : mode === 'replay' ? await digest(archive) : '';
if (mode === 'replay' && !/^[a-f0-9]{64}$/.test(snapshotSha256)) throw new Error('Native tool replay snapshot digest is invalid');
const broker = mode === 'record' ? new NativeToolBroker('record', [], undefined, {agent}) : replayBroker(await readFile(target), {
  programSha256, workspaceEffectSha256: snapshotSha256, applyEffects: replayEffects(marker, agent), agent,
  observeReplay: replayObserver && (message => replayObserver.capture(message)),
});
await broker.listen(socket);
if (agent === 'claude-code') await chmod(socket, 0o666);
let webService;
const webPlan = process.env.ASB_CLAUDE_WEB_PLAN;
const webEvidence = process.env.ASB_CLAUDE_WEB_EVIDENCE;
const webReady = process.env.ASB_CLAUDE_WEB_READY;
if (webPlan || webEvidence || webReady) {
  if (agent !== 'claude-code' || mode !== 'replay' || Boolean(webPlan) === Boolean(webEvidence) || !webReady || !process.env.ASB_CLAUDE_WEB_RUNTIME)
    throw new Error('Claude WebFetch replay service configuration is incomplete');
  let plan;
  if (webPlan) plan = JSON.parse(await readFile(webPlan, 'utf8'));
  else {
    const {decodeSidecar} = await import('./native-tool-sidecar.mjs');
    const {planWebFetchReplay} = await import('./claude-webfetch-tape.mjs');
    const exchanges = decodeSidecar(await readFile(target), 'claude-code').exchanges;
    const evidence = JSON.parse(await readFile(webEvidence, 'utf8'));
    plan = planWebFetchReplay(exchanges, evidence);
  }
  const {startWebFetchReplayService} = await import('./claude-webfetch-service.mjs');
  webService = await startWebFetchReplayService({runtime: process.env.ASB_CLAUDE_WEB_RUNTIME, plan});
  try {
    const file = await open(webReady, 'wx', 0o644);
    try { await file.writeFile(JSON.stringify({address: webService.address, certPath: webService.certPath})); await file.sync(); }
    finally { await file.close(); }
    await chmod(webReady, 0o644);
  } catch (error) { await webService.abort().catch(() => {}); throw error; }
}
process.stdout.write('READY\n');
try {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
    if (chunks.reduce((sum, item) => sum + item.length, 0) > 2) throw new Error('Native tool service settlement request is invalid');
  }
  if (Buffer.concat(chunks).toString() !== 'S\n') throw new Error('Native tool service stopped without process-tree settlement');
  if (agent === 'claude-code') {
    const state = process.env.ASB_NATIVE_HOOK_STATE;
    if (!state || (await readdir(state)).length) throw new Error('Claude native hook state is missing or unfinished');
  }
  const settlementModule = process.env.ASB_NATIVE_SETTLEMENT_MODULE;
  if (settlementModule) {
    const {settlePending} = await import(settlementModule);
    if (typeof settlePending !== 'function') throw new Error('Native tool settlement extension is invalid');
    await settlePending({directory:process.env.ASB_NATIVE_SETTLEMENT_DIRECTORY, socket, marker:process.env.ASB_NATIVE_SETTLEMENT_MARKER, mode, broker});
  }
  if (mode === 'record') {
    const pending = await sealPendingBroker(broker, { programSha256, agent });
    const file = await open(target, 'wx', 0o600);
    try { await file.writeFile(pending); await file.sync(); } finally { await file.close(); }
  } else {
    await broker.finish();
    await observeSettledReplay(broker.session.nextCompletion);
  }
  if (webService) await webService.finish();
} catch (error) {
  await broker.abort().catch(() => {});
  if (webService) await webService.abort().catch(() => {});
  throw error;
} finally {
  if (webReady) await unlink(webReady).catch(() => {});
}
