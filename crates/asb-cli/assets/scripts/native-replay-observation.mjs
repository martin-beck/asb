// Optional identity evidence. Never persist raw tool IDs or the attempt key.
import { createHmac } from 'node:crypto';

// Match the maximum number of exchanges representable by native-tool-sidecar.
export const MAX_REPLAY_OBSERVATIONS = Math.floor((8192 - 4) / 3);
export const MAX_REPLAY_OBSERVATION_BYTES = 512 * 1024;
export const REPLAY_OBSERVATION_PAGE_ENTRIES = 64;

export function replayObservationFrames(receipt) {
  const frames = [];
  for (let offset = 0; offset < receipt.entries.length; offset += REPLAY_OBSERVATION_PAGE_ENTRIES) {
    frames.push({schema_version:3, kind:'page', index:frames.length,
      entries:receipt.entries.slice(offset, offset + REPLAY_OBSERVATION_PAGE_ENTRIES)});
  }
  frames.push({schema_version:3, kind:'end', pages:frames.length, agent:receipt.agent,
    completed_exchanges:receipt.completed_exchanges, overflow:receipt.overflow});
  return frames.map(frame => Buffer.from(JSON.stringify(frame) + '\n'));
}

// Diagnostic transport contains no call identifiers, arguments, or outputs.
// It remains an unauthenticated guest assertion even when the host owns the
// receiving socket and the attempt identifier matches.
export function brokerDiagnosticFrame(receipt, attempt) {
  if (!/^asb-[a-f0-9]{32}$/.test(attempt || '') ||
      !['pi', 'opencode'].includes(receipt?.agent) || receipt.overflow !== false ||
      !Number.isSafeInteger(receipt.completed_exchanges) ||
      !Array.isArray(receipt.entries) || receipt.completed_exchanges !== receipt.entries.length ||
      receipt.entries.length > MAX_REPLAY_OBSERVATIONS) return undefined;
  if (receipt.entries.some(item => !item || typeof item !== 'object')) return undefined;
  const exchanges = receipt.entries.map(({ordinal, snapshot_sequence}) => ({ordinal, snapshot_sequence}));
  if (exchanges.some((item, index) => item.ordinal !== index ||
      !Number.isSafeInteger(item.snapshot_sequence) || item.snapshot_sequence < 2) ||
      new Set(exchanges.map(item => item.snapshot_sequence)).size !== exchanges.length) return undefined;
  return Buffer.from(JSON.stringify({schema_version:1, attempt, agent:receipt.agent, exchanges}) + '\n');
}

// This channel is optional and nonblocking. Bound its settlement delay and
// never accept a partial frame as evidence.
export async function writeReplayObservation(fd, frame, write, wait, timeoutMs = 1000) {
  if (!Buffer.isBuffer(frame) || frame.length > MAX_REPLAY_OBSERVATION_BYTES) return false;
  const deadline = performance.now() + timeoutMs;
  let offset = 0;
  while (offset < frame.length && performance.now() < deadline) {
    try {
      const count = write(fd, frame, offset, Math.min(16384, frame.length - offset));
      if (!Number.isInteger(count) || count <= 0 || count > frame.length - offset) return false;
      offset += count;
    } catch (error) {
      if (error?.code === 'EINTR') continue;
      if (error?.code !== 'EAGAIN' && error?.code !== 'EWOULDBLOCK') return false;
      await wait();
    }
  }
  return offset === frame.length;
}

export function createReplayObserver(agent, keyText, format) {
  if (!['pi', 'opencode'].includes(agent) || !/^[0-9a-f]{64}$/.test(keyText || '') || !['exact', 'responses'].includes(format)) return undefined;
  const key = Buffer.from(keyText, 'hex');
  const entries = [];
  let overflow = false;
  return {
    capture(message) {
      const id = agent === 'pi' ? message.request?.call_id : message.observation?.call_id;
      let digest = null;
      if (typeof id === 'string' && Buffer.byteLength(id, 'utf8') > 0 && Buffer.byteLength(id, 'utf8') <= 256) {
        digest = createHmac('sha256', key).update(id, 'utf8').digest('hex');
      }
      let entry;
      const assignment = ordinal => {
        if (entries.length >= MAX_REPLAY_OBSERVATIONS) { overflow = true; return; }
        entry = {ordinal, digest};
        entries.push(entry);
      };
      // This is the broker's observation of a socket reply, not proof of the
      // reply's origin or that kernel activity belongs to this operation.
      assignment.applied = (ordinal, sequence) => {
        if (entry?.ordinal === ordinal && Number.isSafeInteger(sequence) && sequence >= 2) {
          entry.snapshot_sequence = sequence;
        }
      };
      return assignment;
    },
    finish(completed) { return {schema_version:2, agent, completed_exchanges:completed, overflow, entries}; },
  };
}
