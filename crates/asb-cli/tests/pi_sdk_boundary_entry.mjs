import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { readPrompt, runBoundaryEntry } from '../assets/scripts/pi-sdk-boundary-entry.mjs';

const args = ['/sdk/index.js', '/workspace', '/config', 'model', '/socket', '07'.repeat(16)];
const prompt = 'task';
const sdk = {};
let calls = 0;
const dependencies = {
  loadSdk: async index => { assert.equal(index, args[0]); return sdk; },
  run: async (actualSdk, options, transport) => {
    calls += 1;
    assert.equal(actualSdk, sdk);
    assert.deepEqual(options, { cwd: args[1], agentDir: args[2], model: args[3], prompt });
    assert.equal(transport.path, args[4]);
    assert.deepEqual(transport.nonce, Buffer.alloc(16, 7));
    return { exitCode: 0, completedTurns: 1 };
  },
};
assert.deepEqual(await runBoundaryEntry(args, prompt, dependencies), { exitCode: 0, completedTurns: 1 });
for (const bad of [args.slice(1), ['relative', ...args.slice(1)],
  [...args.slice(0, 3), '', ...args.slice(4)], [...args.slice(0, 5), '00'.repeat(16)],
  [...args.slice(0, 5), 'invalid']]) {
  await assert.rejects(runBoundaryEntry(bad, prompt, dependencies));
}
await assert.rejects(runBoundaryEntry(args, '', dependencies));
assert.equal(await readPrompt(Readable.from([Buffer.from('ta'), Buffer.from('sk')])), prompt);
await assert.rejects(readPrompt(Readable.from([Buffer.alloc(1024 * 1024 + 1)])), /limit/);
await assert.rejects(readPrompt(Readable.from([Buffer.from([0xff])])));
assert.equal(calls, 1);
console.log('Pi SDK boundary entry fixture passed');
