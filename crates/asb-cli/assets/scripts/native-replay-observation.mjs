// Optional identity evidence. Never persist raw tool IDs or the attempt key.
import { createHmac } from 'node:crypto';

export function createReplayObserver(agent, keyText, format) {
  if (!['pi', 'opencode'].includes(agent) || !/^[0-9a-f]{64}$/.test(keyText || '') || !['exact', 'responses'].includes(format)) return undefined;
  const key = Buffer.from(keyText, 'hex');
  const entries = [];
  let overflow = false;
  return {
    capture(message) {
      let id = agent === 'pi' ? message.request?.call_id : message.observation?.call_id;
      let digest = null;
      if (typeof id === 'string' && Buffer.byteLength(id, 'utf8') > 0 && Buffer.byteLength(id, 'utf8') <= 256) {
        if (agent === 'pi' && format === 'responses' && id.includes('|')) {
          const parts = id.split('|');
          id = parts.length === 2 && parts[0] && parts[1] ? parts[0] : undefined;
        }
        if (id) digest = createHmac('sha256', key).update(id, 'utf8').digest('hex');
      }
      return ordinal => {
        if (entries.length >= 64) { overflow = true; return; }
        entries.push({ordinal, digest});
      };
    },
    finish(completed) { return {schema_version:2, agent, completed_exchanges:completed, overflow, entries}; },
  };
}
