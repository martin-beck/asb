// Test-only fake SDK. The socket client and Rust coordinator are real prototypes.
import { runPiSdkBoundaryPrototype } from '../assets/scripts/pi-sdk-boundary-prototype.mjs';

const controller = new AbortController();
let listener;
const session = { agent: { subscribe(callback) { listener = callback; return () => {}; } } };
const sdk = {
  VERSION: '0.73.1',
  SettingsManager: { create: () => ({ getSessionDir: () => '/fixture' }) },
  SessionManager: { create: () => ({}) },
  createAgentSessionServices: async () => ({ diagnostics: [],
    resourceLoader: { getExtensions: () => ({ errors: [] }) },
    modelRegistry: { find: () => ({}) } }),
  createAgentSessionFromServices: async () => ({ session }),
  createAgentSessionRuntime: async (factory, options) => factory(options),
  runPrintMode: async () => {
    for (let turn = 1; turn <= 2; turn++) {
      await listener({ type: 'turn_start' }, controller.signal);
      process.stdout.write(`TOOL ${turn}\n`);
      await listener({ type: 'turn_end' }, controller.signal);
      process.stdout.write(`DONE ${turn}\n`);
    }
    return 0;
  },
};

// Rust writes one byte only after both fake collectors have received the request.
process.stdin.once('data', () => controller.abort());
process.stdin.resume();
try {
  await runPiSdkBoundaryPrototype(sdk,
    { cwd: '/fixture', agentDir: '/fixture', model: 'fixture', prompt: 'fixture' },
    { path: process.argv[2], nonce: Buffer.alloc(16, 7) });
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
} finally {
  process.stdin.pause();
}
