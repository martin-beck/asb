// Test-only installed Pi SDK and loopback provider. No external service is used.
import { mkdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { runPiSdkBoundaryPrototype } from '../assets/scripts/pi-sdk-boundary-prototype.mjs';

const [root, socket, index] = process.argv.slice(2);
if (!root || !socket || !index) throw new Error('fixture requires root, socket and installed SDK index');
const controlWrite = process.stdout.write.bind(process.stdout);
const commands = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
async function command(expected) {
  const { value, done } = await commands.next();
  if (done || value !== expected) throw new Error(`expected ${expected} command`);
}
const config = join(root, 'config');
mkdirSync(config);
let requests = 0;
const server = createServer((request, response) => {
  request.resume();
  request.on('end', async () => {
    try {
      if (++requests > 2 || request.method !== 'POST' || request.url !== '/v1/chat/completions') {
        throw new Error('unexpected provider request');
      }
      controlWrite(`REQUEST ${requests}\n`);
      const toolCommand = 'printf "%s %s\\n" "$$" "$PPID" > "$ASB_FIXTURE_IDENTITY.tmp"; mv "$ASB_FIXTURE_IDENTITY.tmp" "$ASB_FIXTURE_IDENTITY"; read -r line < "$ASB_FIXTURE_FIFO"; test "$line" = continue; read -r _ < /dev/null || true';
      const delta = requests === 1
        ? { role: 'assistant', tool_calls: [{ index: 0, id: 'fixture-call', type: 'function',
          function: { name: 'bash', arguments: JSON.stringify({ command: toolCommand }) } }] }
        : { role: 'assistant', content: 'fixture answer' };
      response.writeHead(200, { 'content-type': 'text/event-stream', connection: 'close' });
      response.end('data: ' + JSON.stringify({ id: 'fixture', object: 'chat.completion.chunk',
        created: 1, model: 'fixture', choices: [{ index: 0, delta,
          finish_reason: requests === 1 ? 'tool_calls' : 'stop' }] })
        + '\n\ndata: [DONE]\n\n');
    } catch (error) {
      response.destroy(error);
      process.stderr.write(`${error.message}\n`);
      process.exitCode = 1;
    }
  });
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
writeFileSync(join(config, 'settings.json'), JSON.stringify({ compaction: { enabled: false },
  retry: { enabled: false, provider: { maxRetries: 0 } } }));
writeFileSync(join(config, 'models.json'), JSON.stringify({ providers: { asb: {
  baseUrl: `http://127.0.0.1:${server.address().port}/v1`, api: 'openai-completions', apiKey: 'fixture',
  models: [{ id: 'fixture', name: 'fixture', reasoning: false, input: ['text'],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 8192, maxTokens: 1024 }],
} } }));
process.stdout.write('READY\n');
await command('START');
const sdk = await import(pathToFileURL(index));
// Print-mode output must not corrupt the fixture control protocol.
process.stdout.write = process.stderr.write.bind(process.stderr);
const result = await runPiSdkBoundaryPrototype(sdk, {
  cwd: root, agentDir: config, model: 'fixture', prompt: 'fixture task', noExtensions: true,
}, { path: socket, nonce: Buffer.alloc(16, 7) });
process.stdout.write = controlWrite;
if (result.exitCode !== 0 || result.completedTurns !== 2 || requests !== 2) {
  throw new Error('unexpected SDK result');
}
process.stdout.write('RESULT 2 2\n');
await command('EXIT');
await new Promise(resolve => server.close(resolve));
commands.return();
