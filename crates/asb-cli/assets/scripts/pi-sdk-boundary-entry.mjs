// Dormant adapter entry point. ASB does not select this for normal runs.
import { isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPiSdkBoundaryPrototype } from './pi-sdk-boundary-prototype.mjs';

const PROMPT_LIMIT = 1024 * 1024;

export async function readPrompt(input) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of input) {
    const data = Buffer.from(chunk);
    bytes += data.length;
    if (bytes > PROMPT_LIMIT) throw new Error('Pi boundary prompt exceeds limit');
    chunks.push(data);
  }
  const prompt = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  if (!prompt) throw new Error('Pi boundary prompt is empty');
  return prompt;
}

export async function runBoundaryEntry(args, prompt, { loadSdk, run } = {}) {
  if (!Array.isArray(args) || args.length !== 6) throw new Error('Pi boundary entry requires six arguments');
  const [index, cwd, agentDir, model, socket, attempt] = args;
  if (![index, cwd, agentDir, socket].every(value => typeof value === 'string' && isAbsolute(value))) {
    throw new Error('Pi boundary paths must be absolute');
  }
  if (typeof model !== 'string' || !model || typeof prompt !== 'string' || !prompt) {
    throw new Error('Pi boundary model and prompt must not be empty');
  }
  if (typeof attempt !== 'string' || !/^[0-9a-f]{32}$/.test(attempt) || /^0+$/.test(attempt)) {
    throw new Error('Pi boundary attempt identifier is invalid');
  }
  const sdk = await (loadSdk ?? (path => import(pathToFileURL(path).href)))(index);
  return (run ?? runPiSdkBoundaryPrototype)(sdk, { cwd, agentDir, model, prompt },
    { path: socket, nonce: Buffer.from(attempt, 'hex') });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = await runBoundaryEntry(process.argv.slice(2), await readPrompt(process.stdin));
    process.exitCode = result.exitCode;
  } catch {
    // Inputs and downstream errors may contain prompts, paths or credentials.
    process.stderr.write('Pi boundary entry failed; synchronized execution unavailable\n');
    process.exitCode = 1;
  }
}
