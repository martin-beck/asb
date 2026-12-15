// Shared native exchange routing; adapters define request and delegation semantics.
import { brokerRequest } from './native-tool-broker.mjs';
import { encodeThrown } from './native-tool-session.mjs';

export function createNativeDispatcher(mode, socket, {
  isDelegation = () => false,
  toRequest,
  encodeResult = value => value,
  decodeResult = value => value,
  invokeRecorded = (_token, invoke) => invoke(),
  afterReplay,
  begin = async () => {},
  end = async () => {},
  snapshotOrder = false,
} = {}) {
  if (!['record', 'replay'].includes(mode) || typeof socket !== 'string' || !socket ||
      typeof isDelegation !== 'function' || typeof toRequest !== 'function' || typeof encodeResult !== 'function' || typeof decodeResult !== 'function' || typeof invokeRecorded !== 'function' || (afterReplay !== undefined && typeof afterReplay !== 'function') || typeof begin !== 'function' || typeof end !== 'function' || typeof snapshotOrder !== 'boolean') {
    throw new TypeError('native dispatcher configuration is invalid');
  }
  return async (call, context, invoke) => {
    if (typeof invoke !== 'function') throw new TypeError('Native tool native tool invocation is invalid');
    if (isDelegation(call, context)) return invoke();
    const request = toRequest(call, context);
    if (mode === 'replay') {
      if (!afterReplay) return decodeResult((await brokerRequest(socket, { op: 'invoke', request })).value);
      const {token} = await brokerRequest(socket, {op:'reserve', request});
      const {ordinal} = await brokerRequest(socket, {op:'inspect', token});
      // Releasing the reservation waits for the ordered snapshot effect.  Do
      // not let the provider relay advance until the agent-visible workspace
      // and its recorded tool result are both ready.
      const {value} = await brokerRequest(socket, {op:'release', token});
      await afterReplay(ordinal);
      return decodeResult(value);
    }
    const { token } = await brokerRequest(socket, { op: 'start', request });
    // A failed boundary leaves workspace effects unaccounted for. Invalidate
    // the exchange and release its pending token before propagating failure.
    const boundary = async action => {
      try { return await action(request, token); }
      catch (error) {
        await brokerRequest(socket, { op: 'invalidate', token });
        throw error;
      }
    };
    const finishBoundary = async () => {
      const sequence = await boundary(end);
      if (snapshotOrder && (!Number.isSafeInteger(sequence) || sequence < 2)) {
        await brokerRequest(socket, { op: 'invalidate', token });
        throw new Error('Native tool snapshot completion sequence is invalid');
      }
      return sequence;
    };
    await boundary(begin);
    let value;
    try { value = await invokeRecorded(token, invoke); }
    catch (error) {
      let outcome;
      try {
        outcome = error instanceof Error ? { ok: false, name: error.name, message: error.message } : { ok: false, thrown: encodeThrown(error) };
      } catch {
        await brokerRequest(socket, { op: 'invalidate', token }).catch(() => {});
        throw error;
      }
      const sequence = await finishBoundary();
      await brokerRequest(socket, { op: 'finish', token, outcome, ...(snapshotOrder ? { snapshot_sequence: sequence } : {}) });
      throw error;
    }
    const sequence = await finishBoundary();
    let outcome;
    try {
      outcome = JSON.parse(JSON.stringify({ ok: true, value: encodeResult(value) }));
      if (!Object.hasOwn(outcome, 'value')) throw new TypeError('Native tool result is not representable as JSON');
    } catch (error) {
      // Do not leave an open exchange when a result cannot be represented.
      // The recording is invalid, but the caller still sees its original error.
      await brokerRequest(socket, { op: 'invalidate', token }).catch(() => {});
      throw error;
    }
    await brokerRequest(socket, { op: 'finish', token, outcome, ...(snapshotOrder ? { snapshot_sequence: sequence } : {}) });
    return value;
  };
}
