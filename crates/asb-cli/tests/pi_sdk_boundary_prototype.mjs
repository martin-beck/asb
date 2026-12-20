import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createBoundaryClient } from '../assets/scripts/pi-sdk-boundary-prototype.mjs';

const directory = mkdtempSync(join(tmpdir(), 'asb-pi-boundary-'));
const path = join(directory, 'socket');
const nonce = Buffer.alloc(16, 7);
let response = (request, socket) => {
  const ack = Buffer.from(request);
  ack[5] = 2;
  socket.end(ack);
};
let requests = [], pending;
const sockets = new Set();
const server = createServer({ allowHalfOpen: true }, socket => {
  sockets.add(socket);
  socket.on('close', () => sockets.delete(socket));
  socket.on('error', error => { if (error.code !== 'ECONNRESET' && error.code !== 'EPIPE') throw error; });
  let bytes = Buffer.alloc(0);
  socket.on('data', chunk => {
    bytes = Buffer.concat([bytes, chunk]);
    if (bytes.length !== 40) return;
    requests.push(bytes);
    pending = socket;
    response(bytes, socket);
  });
});
server.listen(path);
await once(server, 'listening');
try {
  assert.throws(() => createBoundaryClient({ path, nonce: Buffer.alloc(16) }), /identifier/);
  const client = createBoundaryClient({ path, nonce });
  await client({ kind: 'begin', turn: 1 });
  await client({ kind: 'end', turn: 1 });
  await client({ kind: 'begin', turn: 2 });
  await client({ kind: 'end', turn: 2 });
  assert.deepEqual(requests.map(frame => [frame[6], Number(frame.readBigUInt64BE(24)),
    Number(frame.readBigUInt64BE(32))]), [[1, 1, 1], [2, 2, 1], [1, 3, 2], [2, 4, 2]]);
  assert(requests.every(frame => frame.subarray(8, 24).equals(nonce)));

  for (const corrupt of [frame => { frame[5] = 3; }, frame => { frame[8] ^= 1; },
    frame => { frame[31] ^= 1; }, frame => { frame[39] ^= 1; }]) {
    response = (request, socket) => { const ack = Buffer.from(request); ack[5] = 2; corrupt(ack); socket.end(ack); };
    const bad = createBoundaryClient({ path, nonce });
    await assert.rejects(bad({ kind: 'begin', turn: 1 }), /invalid acknowledgement/);
    await assert.rejects(bad({ kind: 'begin', turn: 1 }), /out-of-order/);
  }
  response = (request, socket) => socket.end(Buffer.concat([Buffer.from(request), Buffer.alloc(1)]));
  await assert.rejects(createBoundaryClient({ path, nonce })({ kind: 'begin', turn: 1 }), /oversized/);
  response = (request, socket) => {
    const ack = Buffer.from(request); ack[5] = 2;
    socket.write(ack.subarray(0, 17));
    setImmediate(() => socket.end(ack.subarray(17)));
  };
  await createBoundaryClient({ path, nonce })({ kind: 'begin', turn: 1 });
  response = (request, socket) => {
    const ack = Buffer.from(request); ack[5] = 2;
    socket.write(ack.subarray(0, 17));
    setImmediate(() => socket.end());
  };
  await assert.rejects(createBoundaryClient({ path, nonce })({ kind: 'begin', turn: 1 }), /before complete acknowledgement/);
  response = (request, socket) => {
    const ack = Buffer.from(request); ack[5] = 2;
    socket.write(ack);
    setImmediate(() => socket.end(Buffer.from([0])));
  };
  await assert.rejects(createBoundaryClient({ path, nonce })({ kind: 'begin', turn: 1 }), /oversized/);
  let observedAck;
  const ackSent = new Promise(resolve => { observedAck = resolve; });
  response = (request, socket) => {
    const ack = Buffer.from(request); ack[5] = 2;
    socket.write(ack, observedAck);
  };
  const eofAbort = new AbortController();
  const awaitingEof = createBoundaryClient({ path, nonce, signal: eofAbort.signal });
  const eofWait = awaitingEof({ kind: 'begin', turn: 1 });
  await ackSent;
  eofAbort.abort();
  await assert.rejects(eofWait, /cancelled/);
  response = (request, socket) => {
    const ack = Buffer.from(request); ack[5] = 2;
    socket.write(ack);
    setImmediate(() => socket.end());
  };
  await createBoundaryClient({ path, nonce })({ kind: 'begin', turn: 1 });
  response = () => null;
  const abort = new AbortController();
  const cancelled = createBoundaryClient({ path, nonce, signal: abort.signal });
  const wait = cancelled({ kind: 'begin', turn: 1 });
  await new Promise(resolve => setImmediate(resolve));
  abort.abort();
  await assert.rejects(wait, /cancelled/);

  const turnAbort = new AbortController();
  const turnCancelled = createBoundaryClient({ path, nonce });
  const turnWait = turnCancelled({ kind: 'begin', turn: 1 }, turnAbort.signal);
  turnAbort.abort();
  await assert.rejects(turnWait, /cancelled/);

  const racing = createBoundaryClient({ path, nonce });
  const first = racing({ kind: 'begin', turn: 1 });
  await assert.rejects(racing({ kind: 'begin', turn: 1 }), /concurrent/);
  await assert.rejects(first, /invalidated/);
  pending?.destroy();
  console.log('Pi SDK boundary protocol fixture passed');
} finally {
  for (const socket of sockets) socket.destroy();
  await new Promise(resolve => server.close(resolve));
  rmSync(directory, { recursive: true });
}
