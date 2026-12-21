// Opt-in local fixture against an already installed Pi 0.73.1 SDK.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createServer as createSocketServer } from 'node:net';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPiSdkTurnPrototype } from '../assets/scripts/pi-sdk-turn-prototype.mjs';
import { runPiSdkBoundaryPrototype } from '../assets/scripts/pi-sdk-boundary-prototype.mjs';

if (process.argv[2] === 'wrapper') {
  const sdk = await import(pathToFileURL(process.env.ASB_TEST_PI_INDEX));
  const options = {
    cwd: process.cwd(), agentDir: process.env.PI_CODING_AGENT_DIR,
    model: 'fixture', prompt: 'fixture task', noExtensions: true,
  };
  const result = process.env.ASB_TEST_PI_BOUNDARY_SOCKET
    ? await runPiSdkBoundaryPrototype(sdk, options, { path: process.env.ASB_TEST_PI_BOUNDARY_SOCKET,
      nonce: Buffer.alloc(16, 7) })
    : await runPiSdkTurnPrototype(sdk, options, async boundary => {
    process.stderr.write(`BOUNDARY ${boundary.kind}:${boundary.turn}\n`);
    process.stdin.resume();
    setImmediate(() => process.stderr.write(`WAITING ${boundary.kind}:${boundary.turn}\n`));
    await once(process.stdin, 'data');
    });
  process.exitCode = result.exitCode;
} else {
  const index = process.env.ASB_TEST_PI_INDEX;
  if (!index) throw new Error('ASB_TEST_PI_INDEX must name an installed Pi SDK index.js');
  if (process.env.ASB_TEST_PI_CLOSE_BEFORE_ACK === '1' && process.env.ASB_TEST_PI_SOCKET !== '1') {
    throw new Error('ASB_TEST_PI_CLOSE_BEFORE_ACK requires ASB_TEST_PI_SOCKET=1');
  }
  if (process.env.ASB_TEST_PI_ENTRY === '1' && process.env.ASB_TEST_PI_SOCKET !== '1') {
    throw new Error('ASB_TEST_PI_ENTRY requires ASB_TEST_PI_SOCKET=1');
  }
  const root = mkdtempSync(join(tmpdir(), 'asb-pi-sdk-'));
  const requests = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => { body += chunk; });
    request.on('end', () => {
      requests.push({ method: request.method, url: request.url, body: JSON.parse(body) });
      response.writeHead(200, { 'content-type': 'text/event-stream', 'connection': 'close' });
      response.end('data: ' + JSON.stringify({ id: 'fixture', object: 'chat.completion.chunk',
        created: 1, model: 'fixture', choices: [{ index: 0, delta: { role: 'assistant', content: 'fixture answer' }, finish_reason: 'stop' }] })
        + '\n\ndata: [DONE]\n\n');
    });
  });
  await new Promise(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const config = join(root, 'config');
  mkdirSync(config);
  writeFileSync(join(config, 'settings.json'), JSON.stringify({ compaction: { enabled: false },
    retry: { enabled: false, provider: { maxRetries: 0 } } }));
  writeFileSync(join(config, 'models.json'), JSON.stringify({ providers: { asb: {
    baseUrl: `http://127.0.0.1:${server.address().port}/v1`, api: 'openai-completions', apiKey: 'fixture',
    models: [{ id: 'fixture', name: 'fixture', reasoning: false, input: ['text'],
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 8192, maxTokens: 1024 }],
  } } }));
  const env = { PATH: process.env.PATH, HOME: root, PI_CODING_AGENT_DIR: config,
    PI_SKIP_VERSION_CHECK: '1', ASB_TEST_PI_INDEX: resolve(index) };
  const boundaryPath = join(root, 'boundary.sock');
  const boundaryRequests = [];
  const boundarySockets = new Set();
  let releaseBoundary, closeBoundary;
  const boundaryServer = createSocketServer({ allowHalfOpen: true }, socket => {
    boundarySockets.add(socket);
    socket.on('close', () => boundarySockets.delete(socket));
    let request = Buffer.alloc(0);
    socket.on('data', chunk => {
      request = Buffer.concat([request, chunk]);
      if (request.length !== 40) return;
      boundaryRequests.push(request);
      releaseBoundary = () => { const ack = Buffer.from(request); ack[5] = 2; socket.end(ack); };
      closeBoundary = () => socket.destroy();
      child.stderr.emit('data', Buffer.from(`WAITING ${request[6] === 1 ? 'begin' : 'end'}:${Number(request.readBigUInt64BE(32))}\n`));
    });
  });
  if (process.env.ASB_TEST_PI_SOCKET === '1') {
    boundaryServer.listen(boundaryPath);
    await once(boundaryServer, 'listening');
    env.ASB_TEST_PI_BOUNDARY_SOCKET = boundaryPath;
  }
  const entry = resolve(dirname(process.argv[1]), '../assets/scripts/pi-sdk-boundary-entry.mjs');
  const childArgs = process.env.ASB_TEST_PI_ENTRY === '1'
    ? [entry, resolve(index), root, config, 'fixture', boundaryPath, '07'.repeat(16)]
    : [process.argv[1], 'wrapper'];
  const child = spawn(process.execPath, childArgs, { cwd: root, env, stdio: ['pipe', 'pipe', 'pipe'] });
  if (process.env.ASB_TEST_PI_ENTRY === '1') child.stdin.end('fixture task');
  let stdout = '', stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk; });
  child.stderr.on('data', chunk => { stderr += chunk; });
  const childExit = once(child, 'exit');
  const timeout = setTimeout(() => child.kill('SIGKILL'), 30000);
  try {
    await new Promise((resolveBoundary, rejectBoundary) => {
      const cleanup = () => { child.stderr.off('data', onData); child.off('exit', onExit); child.off('error', onError); };
      const onData = () => { if (stderr.includes('WAITING begin:1')) { cleanup(); resolveBoundary(); } };
      const onExit = () => { cleanup(); rejectBoundary(new Error(`Pi exited before its boundary: ${stderr}`)); };
      const onError = error => { cleanup(); rejectBoundary(error); };
      child.stderr.on('data', onData);
      child.once('exit', onExit);
      child.once('error', onError);
      onData();
    });
    assert.deepEqual(requests, [], 'Pi contacted the provider before boundary acknowledgement');
    if (process.env.ASB_TEST_PI_FAIL_BEFORE_ACK === '1') throw new Error('forced pre-ack failure');
    if (env.ASB_TEST_PI_BOUNDARY_SOCKET && process.env.ASB_TEST_PI_CLOSE_BEFORE_ACK === '1') {
      closeBoundary();
      const [code] = await childExit;
      assert.notEqual(code, 0, 'Pi accepted a disconnected boundary peer');
      assert.deepEqual(requests, [], 'Pi contacted the provider after boundary failure');
      console.log('installed Pi SDK rejects boundary disconnect');
      process.exitCode = 0;
    } else {
    if (env.ASB_TEST_PI_BOUNDARY_SOCKET) releaseBoundary();
    else child.stdin.write('ack-begin\n');
    await new Promise((resolveBoundary, rejectBoundary) => {
      const cleanup = () => { child.stderr.off('data', onData); child.off('exit', onExit); child.off('error', onError); };
      const onData = () => { if (stderr.includes('WAITING end:1')) { cleanup(); resolveBoundary(); } };
      const onExit = () => { cleanup(); rejectBoundary(new Error(`Pi exited before end boundary: ${stderr}`)); };
      const onError = error => { cleanup(); rejectBoundary(error); };
      child.stderr.on('data', onData);
      child.once('exit', onExit);
      child.once('error', onError);
      onData();
    });
    assert.equal(requests.length, 1);
    assert.equal(child.exitCode, null, 'Pi completed before turn-end acknowledgement');
    if (env.ASB_TEST_PI_BOUNDARY_SOCKET) releaseBoundary();
    else child.stdin.end('ack-end\n');
    const [code] = await childExit;
    assert.equal(code, 0, stderr);
    assert.equal(requests.length, 1);
    assert.equal(`${requests[0].method} ${requests[0].url}`, 'POST /v1/chat/completions');
    assert.match(stdout, /fixture answer/);
    if (env.ASB_TEST_PI_BOUNDARY_SOCKET) {
      assert.deepEqual(boundaryRequests.map(frame => [frame[6], Number(frame.readBigUInt64BE(24))]), [[1, 1], [2, 2]]);
    } else assert.match(stderr, /BOUNDARY end:1/);
    const stockEnv = { ...env, PI_CODING_AGENT_DIR: join(root, 'stock-config') };
    mkdirSync(stockEnv.PI_CODING_AGENT_DIR);
    writeFileSync(join(stockEnv.PI_CODING_AGENT_DIR, 'models.json'),
      JSON.stringify({ providers: { asb: { baseUrl: `http://127.0.0.1:${server.address().port}/v1`,
        api: 'openai-completions', apiKey: 'fixture', models: [{ id: 'fixture', name: 'fixture',
          reasoning: false, input: ['text'], cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          contextWindow: 8192, maxTokens: 1024 }] } } }));
    writeFileSync(join(stockEnv.PI_CODING_AGENT_DIR, 'settings.json'),
      JSON.stringify({ compaction: { enabled: false }, retry: { enabled: false, provider: { maxRetries: 0 } } }));
    const cli = join(dirname(index), 'cli.js');
    const stock = spawn(process.execPath, [cli, '--provider', 'asb', '--model', 'fixture',
      '--print', '--mode', 'text', '--no-extensions', 'fixture task'],
    { cwd: root, env: stockEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    let stockOut = '', stockErr = '';
    const stockTimeout = setTimeout(() => stock.kill('SIGKILL'), 30000);
    stock.stdout.on('data', chunk => { stockOut += chunk; });
    stock.stderr.on('data', chunk => { stockErr += chunk; });
    const [stockCode] = await once(stock, 'exit');
    clearTimeout(stockTimeout);
    assert.equal(stockCode, 0, stockErr);
    assert.equal(stockOut, stdout);
    assert.equal(requests.length, 2);
    assert.deepEqual(requests[0].body.tools, requests[1].body.tools);
    assert.deepEqual(requests[0].body.messages, requests[1].body.messages);
    console.log(process.env.ASB_TEST_PI_ENTRY === '1'
      ? 'installed Pi SDK boundary entry passed' : 'installed Pi SDK direct turn subscriber passed');
    }
  } finally {
    clearTimeout(timeout);
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await childExit.catch(() => {});
    for (const socket of boundarySockets) socket.destroy();
    if (boundaryServer.listening) await new Promise(resolveClose => boundaryServer.close(resolveClose));
    await new Promise(resolveClose => server.close(resolveClose));
    if (!process.env.ASB_TEST_KEEP_PI_FIXTURE) rmSync(root, { recursive: true, force: true });
    else console.error(`retained fixture: ${root}`);
  }
}
