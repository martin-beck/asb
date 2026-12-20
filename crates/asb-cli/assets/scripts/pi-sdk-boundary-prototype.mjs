// Experimental Pi SDK transport. ASB does not launch this in production.
// Each boundary uses a separate Pi-to-coordinator connection; this is not the
// persistent collector channel. An ACK is not collector or causality proof.
import { createConnection } from 'node:net';
import { runPiSdkTurnPrototype } from './pi-sdk-turn-prototype.mjs';

const SIZE = 40;
const error = message => new Error(`Pi boundary: ${message}`);

export function createBoundaryClient({ path, nonce, signal }) {
  if (typeof path !== 'string' || !path || !Buffer.isBuffer(nonce) || nonce.length !== 16
      || nonce.every(byte => byte === 0)) throw error('invalid socket path or attempt identifier');
  const identity = Buffer.from(nonce);
  let next = 1, turn = 1, active = false, busy = false, failed = false;
  let cancelPending;

  return async (boundary, turnSignal) => {
    if (failed || busy || !boundary || boundary.turn !== turn || turn > 4096
        || boundary.kind !== (active ? 'end' : 'begin')) {
      failed = true;
      cancelPending?.();
      throw error('concurrent, duplicate or out-of-order boundary');
    }
    busy = true;
    const request = Buffer.alloc(SIZE);
    request.write('ASBC', 0, 'ascii');
    request[4] = 1; request[5] = 1; request[6] = active ? 2 : 1;
    identity.copy(request, 8);
    request.writeBigUInt64BE(BigInt(next), 24);
    request.writeBigUInt64BE(BigInt(turn), 32);
    try {
      await new Promise((resolve, reject) => {
        if (signal?.aborted || turnSignal?.aborted) return reject(error('cancelled'));
        const socket = createConnection(path);
        let response = Buffer.alloc(0), done = false;
        const finish = failure => {
          if (done) return;
          done = true;
          signal?.removeEventListener('abort', abort);
          turnSignal?.removeEventListener('abort', abort);
          cancelPending = undefined;
          socket.destroy();
          if (failure) reject(failure); else resolve();
        };
        const abort = () => finish(error('cancelled'));
        cancelPending = () => finish(error('session invalidated'));
        signal?.addEventListener('abort', abort, { once: true });
        turnSignal?.addEventListener('abort', abort, { once: true });
        socket.on('error', () => finish(error('socket failed')));
        socket.on('close', () => finish(error('socket closed before acknowledgement and EOF')));
        // The coordinator terminates its response with EOF. This makes the
        // complete frame observable without a timing-based quiet period.
        socket.on('connect', () => socket.end(request));
        socket.on('data', chunk => {
          if (response.length + chunk.length > SIZE) return finish(error('oversized acknowledgement'));
          response = Buffer.concat([response, chunk]);
          if (response.length !== SIZE) return;
          const expected = Buffer.from(request);
          expected[5] = 2;
          if (!response.equals(expected)) return finish(error('invalid acknowledgement'));
        });
        socket.on('end', () => {
          if (response.length !== SIZE) return finish(error('socket closed before complete acknowledgement'));
          finish();
        });
      });
      next += 1;
      if (active) turn += 1;
      active = !active;
    } catch (failure) {
      failed = true;
      throw failure;
    } finally {
      busy = false;
    }
  };
}

// This adapter is intentionally not wired into the production Pi launcher.
export function runPiSdkBoundaryPrototype(sdk, options, transport) {
  return runPiSdkTurnPrototype(sdk, options, createBoundaryClient(transport));
}
