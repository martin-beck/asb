// Shared native-tool mapping onto the workload-owned snapshot marker protocol.
// The broker ordinal identifies the same native invocation during replay.
import { connect } from 'node:net';
import { readlinkSync } from 'node:fs';

const connectionErrors = new Set(['ENOENT', 'ECONNREFUSED', 'EACCES', 'EPERM', 'ECONNRESET', 'ETIMEDOUT']);
let reports = 0;

function connectionFailure(error) {
  const code = connectionErrors.has(error?.code) ? error.code : 'unknown';
  if (reports++ < 8) {
    try { process.stderr.write(`ASB native snapshot connection failure: ${code}\n`); } catch { /* preserve the original failure */ }
  }
  return new Error(`Native tool snapshot boundary is unavailable (${code})`);
}

function identity() {
  if (process.platform !== 'linux') return `${process.pid}:${process.pid}`;
  const match = readlinkSync('/proc/thread-self').match(/^(\d+)\/task\/(\d+)$/);
  if (!match) throw new Error('Native tool cannot identify the snapshot marker thread');
  return `${match[1]}:${match[2]}`;
}

export function snapshotBoundary(path, mode, action, ordinal, agent = 'continue') {
  if (!path) return Promise.resolve();
  if (!['record', 'replay'].includes(mode) || !['begin', 'end'].includes(action) ||
      !Number.isSafeInteger(ordinal) || ordinal < 0 || !/^[a-z][a-z0-9-]{0,31}$/.test(agent)) throw new TypeError('native snapshot boundary is invalid');
  const suffix = mode === 'record' ? `:${identity()}` : '';
  const message = `tool-${action}:${agent}-${ordinal}${suffix}\n`;
  return new Promise((resolve, reject) => {
    const socket = connect(path);
    let response = '';
    socket.setEncoding('utf8');
    socket.once('connect', () => socket.write(message));
    socket.on('data', chunk => {
      response += chunk;
      if (response.length > 32) { socket.destroy(); reject(new Error('Native tool snapshot boundary response is too large')); return; }
      if (response.includes('\n')) {
        const line = response.slice(0, response.indexOf('\n')).trim();
        socket.end();
        if (/^\d+$/.test(line) && Number.isSafeInteger(Number(line))) resolve(Number(line));
        else reject(new Error('Native tool snapshot boundary was rejected'));
      }
    });
    socket.once('error', error => reject(connectionFailure(error)));
    socket.once('end', () => { if (!response.includes('\n')) reject(new Error('Native tool snapshot boundary ended early')); });
  });
}

export function recordBoundaries(path, agent = 'continue') {
  return {
    begin: (_request, ordinal) => snapshotBoundary(path, 'record', 'begin', ordinal, agent),
    end: (_request, ordinal) => snapshotBoundary(path, 'record', 'end', ordinal, agent),
  };
}

export function replayEffects(path, agent = 'continue') {
  return event => snapshotBoundary(path, 'replay', 'end', event.ordinal, agent);
}
