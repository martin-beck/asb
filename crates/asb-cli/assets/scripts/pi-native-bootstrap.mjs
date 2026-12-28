import { registerHooks } from 'node:module';
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createNativeDispatcher } from './native-tool-dispatch.mjs';
import { recordBoundaries } from './native-snapshot-boundary.mjs';
import { transformPiDispatch } from './pi-native-transform.mjs';
import { installFetchDiagnostic } from './pi-fetch-diagnostic.mjs';
import { decodePiNativeResult, encodePiNativeResult } from './pi-native-result.mjs';
import { installExecutorDiagnostic } from './pi-executor-entry-diagnostic.mjs';

const { ASB_NATIVE_BUNDLE: bundle, ASB_NATIVE_MODE: mode, ASB_NATIVE_SOCKET: socket, ASB_NATIVE_MARKER: marker } = process.env;
if (!bundle || !socket || !marker || !['record','replay'].includes(mode)) throw new Error('Pi native bootstrap requires the bundle, broker and snapshot marker');
const replayBase = process.env.ASB_PI_PROVIDER_BASE_URL;
installFetchDiagnostic();
const expected = pathToFileURL(realpathSync(bundle)).href;
const executorDiagnostic = mode === 'record' && process.env.ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC === '1'
  ? installExecutorDiagnostic(expected, process.env.ASB_PI_CALL_JOIN_KEY) : undefined;
const dispatch = createNativeDispatcher(mode, socket, {
  toRequest: prepared => ({ tool: prepared.toolCall.name, args: prepared.args,
    ...(typeof prepared.toolCall.id === 'string' && prepared.toolCall.id ? {call_id: prepared.toolCall.id} : {}) }),
  encodeResult: encodePiNativeResult,
  decodeResult: decodePiNativeResult,
  ...recordBoundaries(marker, 'pi'),
  snapshotOrder: true,
  ...(mode === 'replay' ? { afterReplay: async ordinal => {
    if (!replayBase) throw new Error('Pi replay provider endpoint is missing');
    const response = await fetch(`${replayBase.replace(/\/+$/, '')}/__asb_native_tool_consumed`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ agent: 'pi', ordinal }),
    });
    if (!response.ok) throw new Error(`Pi replay could not settle provider tool ordering (HTTP ${response.status})`);
  }} : {}),
});
globalThis[Symbol.for('asb.pi.nativeDispatch.v1')] = (prepared, invoke) => dispatch(prepared, null, invoke);
registerHooks({load(url, context, nextLoad) {
  const loaded = nextLoad(url, context);
  if (url !== expected) return executorDiagnostic?.(url, loaded) ?? loaded;
  if (loaded.source == null) throw new Error('Pi native dispatch source is unavailable');
  return { ...loaded, source: transformPiDispatch(loaded.source.toString()) };
}});
