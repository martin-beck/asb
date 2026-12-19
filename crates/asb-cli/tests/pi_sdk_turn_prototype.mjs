import assert from 'node:assert/strict';
import { runPiSdkTurnPrototype } from '../assets/scripts/pi-sdk-turn-prototype.mjs';

function fixture() {
  const observed = [];
  const signal = new AbortController().signal;
  let listener;
  const session = {
    agent: { subscribe(callback) { listener = callback; return () => { observed.push('unsubscribed'); }; } },
    thinkingLevel: 'high', setThinkingLevel(value) { observed.push(`thinking:${value}`); },
  };
  const sdk = {
    VERSION: '0.73.1',
    SettingsManager: { create: () => ({ getSessionDir: () => '/session' }) },
    SessionManager: { create: (cwd, dir) => ({ cwd, dir }) },
    createAgentSessionServices: async options => {
      observed.push(options);
      return { diagnostics: [], resourceLoader: { getExtensions: () => ({ errors: [] }) },
        modelRegistry: { find: (provider, id) => provider === 'asb' && id === 'fixture' ? { id } : undefined } };
    },
    createAgentSessionFromServices: async options => { observed.push(options); return { session }; },
    createAgentSessionRuntime: async (factory, options) => ({ ...await factory(options) }),
    runPrintMode: async (_runtime, options) => {
      observed.push(options);
      await listener({ type: 'turn_start' }, signal);
      observed.push('tool');
      await listener({ type: 'turn_end' }, signal);
      observed.push('after-end');
      return 0;
    },
  };
  return { sdk, observed, signal };
}

const options = { cwd: '/project', agentDir: '/agent', model: 'fixture', prompt: 'task',
  extensions: ['/summary.mjs', '/tools.ts'], noExtensions: true, noBuiltinTools: true, thinking: 'high' };
const { sdk, observed } = fixture();
let release, releaseEnd, firstBoundary, endBoundary;
const entered = new Promise(resolve => { firstBoundary = resolve; });
const endEntered = new Promise(resolve => { endBoundary = resolve; });
const pending = runPiSdkTurnPrototype(sdk, options, async boundary => {
  observed.push(`${boundary.kind}:${boundary.turn}`);
  if (boundary.kind === 'begin') {
    firstBoundary();
    await new Promise(resolve => { release = resolve; });
  } else {
    endBoundary();
    await new Promise(resolve => { releaseEnd = resolve; });
  }
});
await entered;
assert(!observed.includes('tool'), 'tool execution passed the unacknowledged turn start');
release();
await endEntered;
assert(!observed.includes('after-end'), 'agent execution passed the unacknowledged turn end');
releaseEnd();
assert.deepEqual(await pending, { exitCode: 0, completedTurns: 1 });
assert.deepEqual(observed.filter(value => typeof value === 'string'),
  ['thinking:high', 'begin:1', 'tool', 'end:1', 'after-end', 'unsubscribed']);
assert.deepEqual(observed[0].resourceLoaderOptions,
  { additionalExtensionPaths: options.extensions, noExtensions: true });
assert.equal(observed[1].noTools, 'builtin');
assert.deepEqual(observed.find(value => value?.mode === 'text'), { mode: 'text', initialMessage: 'task' });

const failed = fixture();
await assert.rejects(runPiSdkTurnPrototype(failed.sdk, options, async () => { throw new Error('disconnected'); }),
  /disconnected|boundary evidence is incomplete/);
assert(failed.observed.includes('unsubscribed'));
const failedEnd = fixture();
await assert.rejects(runPiSdkTurnPrototype(failedEnd.sdk, options, async boundary => {
  if (boundary.kind === 'end') throw new Error('end disconnected');
}), /end disconnected|boundary evidence is incomplete/);
assert(failedEnd.observed.includes('tool'));
assert(failedEnd.observed.includes('unsubscribed'));
const cancelled = fixture();
await assert.rejects(runPiSdkTurnPrototype(cancelled.sdk, options, async (_boundary, signal) => {
  assert.equal(signal, cancelled.signal);
  throw new Error('cancelled');
}), /cancelled|boundary evidence is incomplete/);
assert(!cancelled.observed.includes('tool'));
assert(cancelled.observed.includes('unsubscribed'));
await assert.rejects(runPiSdkTurnPrototype({ ...sdk, VERSION: 'future' }, options, async () => {}), /version/);
await assert.rejects(runPiSdkTurnPrototype(sdk, { ...options, model: 'unknown' }, async () => {}), /model/);
await assert.rejects(runPiSdkTurnPrototype(sdk, options), /acknowledgement/);
console.log('Pi SDK turn prototype fixture passed');
