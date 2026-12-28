// Offline source/observer checks. An installed Pi test is opt-in.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createExecutorDiagnostic, installExecutorDiagnostic, transformExecutor } from '../assets/scripts/pi-executor-entry-diagnostic.mjs';

const root = mkdtempSync(join(tmpdir(), 'asb-pi-entry-'));
const key = Buffer.alloc(32, 7);
try {
  const symbol = Symbol.for('asb.pi.executor-entry-diagnostic.v1');
  const diagnostic = createExecutorDiagnostic(key);
  diagnostic.observer.observe('private-call-id');
  diagnostic.observer.observe({id:'invalid'});
  for (let i = 0; i < 2048; i++) diagnostic.observer.observe(`call-${i}`);
  const snapshot = diagnostic.observer.snapshot();
  assert.equal(snapshot.state, 'unsupported');
  assert.equal(snapshot.records.length, 2048);
  assert.equal(snapshot.dropped, 1);
  assert.equal(snapshot.unknown, 1);
  assert(!JSON.stringify(snapshot).includes('private-call-id'));
  const saved = Buffer.byteLength;
  try { Buffer.byteLength = () => { throw new Error('injected'); }; diagnostic.observer.observe('call'); }
  finally { Buffer.byteLength = saved; }
  assert.equal(diagnostic.observer.snapshot().errors, 1);
  diagnostic.observer.observeLaunch('private-launch', 12345);
  diagnostic.observer.observeLaunch('private-invalid', undefined);
  for (let i = 0; i < 2048; i++) diagnostic.observer.observeLaunch(`launch-${i}`, 12345);
  const launchSnapshot = diagnostic.observer.snapshot();
  assert.equal(launchSnapshot.launches.length, 2048);
  assert.equal(launchSnapshot.launchDropped, 1);
  assert.equal(launchSnapshot.launchUnknown, 1);
  assert(!JSON.stringify(launchSnapshot).includes('private-launch'));
  assert(!JSON.stringify(launchSnapshot).includes('12345'));
  try { Buffer.byteLength = () => { throw new Error('injected'); }; diagnostic.observer.observeLaunch('call', 1); }
  finally { Buffer.byteLength = saved; }
  assert.equal(diagnostic.observer.snapshot().launchErrors, 1);
  const token = diagnostic.observer.beginLaunch('private-bracket');
  diagnostic.observer.endLaunch(token, 998877);
  const bracket = diagnostic.observer.bracketSnapshot();
  assert.equal(bracket.brackets.length, 1);
  assert.equal(bracket.brackets[0].pid, 998877);
  assert(bracket.brackets[0].begin < bracket.brackets[0].end);
  assert(!JSON.stringify(diagnostic.observer.snapshot()).includes('998877'));
  assert(!JSON.stringify(diagnostic.observer.snapshot()).includes('private-bracket'));
  diagnostic.observer.endLaunch(token, 998877);
  assert.equal(diagnostic.observer.bracketSnapshot().unknown, 1);
  const unfinished = diagnostic.observer.beginLaunch('unfinished');
  assert.equal(diagnostic.observer.bracketSnapshot().pending, 1);
  diagnostic.observer.endLaunch(unfinished, undefined);
  assert.equal(diagnostic.observer.bracketSnapshot().unknown, 2);
  const cancelled = diagnostic.observer.beginLaunch('cancelled');
  diagnostic.observer.cancelLaunch(cancelled);
  assert.equal(diagnostic.observer.bracketSnapshot().pending, 0);
  assert.equal(diagnostic.observer.bracketSnapshot().unknown, 3);
  try { Buffer.byteLength = () => { throw new Error('injected'); }; diagnostic.observer.beginLaunch('call'); }
  finally { Buffer.byteLength = saved; }
  assert.equal(diagnostic.observer.bracketSnapshot().errors, 1);
  const bounded = createExecutorDiagnostic(key).observer;
  for (let i = 0; i < 2048; i++) bounded.beginLaunch(`pending-${i}`);
  assert.equal(bounded.beginLaunch('overflow'), undefined);
  assert.equal(bounded.bracketSnapshot().dropped, 1);
  assert.throws(() => createExecutorDiagnostic(Buffer.alloc(31)), /invalid/);
  const source = 'export const untouched = 1;';
  assert.equal(transformExecutor(source, '0.73.1', '0.73.1'), source);
  assert.equal(transformExecutor(source, '0.73.2', '0.73.1'), source);
  const scope = join(root, 'node_modules/@mariozechner');
  mkdirSync(join(scope, 'pi-agent-core/dist'), {recursive:true});
  mkdirSync(join(scope, 'pi-coding-agent/dist/core/tools'), {recursive:true});
  writeFileSync(join(scope, 'pi-agent-core/package.json'), JSON.stringify({version:'0.73.1'}));
  writeFileSync(join(scope, 'pi-coding-agent/package.json'), JSON.stringify({version:'0.73.1'}));
  const bundle = pathToFileURL(join(scope, 'pi-agent-core/dist/agent-loop.js')).href;
  const bash = join(scope, 'pi-coding-agent/dist/core/tools/bash.js');
  writeFileSync(bash, source);
  const nonExecutableShell = join(root, 'non-executable-shell');
  writeFileSync(nonExecutableShell, 'not executable');
  chmodSync(nonExecutableShell, 0o600);
  assert.equal(installExecutorDiagnostic(bundle, 'invalid', {}), undefined);
  const global = {};
  const hook = installExecutorDiagnostic(bundle, key.toString('hex'), global);
  assert.equal(typeof hook, 'function');
  const loaded = {format:'module', source};
  assert.strictEqual(hook(pathToFileURL(bash).href, loaded), loaded);
  assert.strictEqual(hook('file:///unrelated', loaded), loaded);
  assert.equal(global[symbol].snapshot().state, 'unsupported');
  assert.equal(installExecutorDiagnostic(bundle, key.toString('hex'), global), undefined);
  const throwing = {get source() { throw new Error('injected loader failure'); }};
  assert.strictEqual(hook(pathToFileURL(bash).href, throwing), throwing);
  writeFileSync(join(scope, 'pi-coding-agent/package.json'), JSON.stringify({version:'0.73.2'}));
  assert.equal(installExecutorDiagnostic(bundle, key.toString('hex'), {}), undefined);
  assert.equal(installExecutorDiagnostic('file:///missing', key.toString('hex'), {}), undefined);

  if (process.env.ASB_TEST_PI_ROOT) {
    const installedRoot = resolve(process.env.ASB_TEST_PI_ROOT);
    const coding = JSON.parse(readFileSync(join(installedRoot, 'pi-coding-agent/package.json'), 'utf8'));
    const core = JSON.parse(readFileSync(join(installedRoot, 'pi-agent-core/package.json'), 'utf8'));
    const file = join(installedRoot, 'pi-coding-agent/dist/core/tools/bash.js');
    const installed = readFileSync(file, 'utf8');
    assert.equal(createHash('sha256').update(installed).digest('hex'), 'da95655ac2fbcd0e775570764b6e15f332d104adef67eb9d94b4056d3b7fd3df');
    const transformed = transformExecutor(installed, coding.version, core.version);
    assert.notEqual(transformed, installed);
    assert.equal(transformExecutor(installed + '\n', coding.version, core.version), installed + '\n');
    assert.equal(transformExecutor(installed, '0.73.2', core.version), installed);
    assert.equal(transformExecutor(installed, coding.version, '0.73.2'), installed);
    assert.equal(transformExecutor(transformed, coding.version, core.version), transformed);
    const url = pathToFileURL(file).href;
    const baseline = await import(url);
    const realHook = installExecutorDiagnostic(pathToFileURL(join(installedRoot, 'pi-agent-core/dist/agent-loop.js')).href, key.toString('hex'));
    assert.equal(typeof realHook, 'function');
    const hooks = registerHooks({load(specifier, context, next) {
      const loaded = next(specifier, context);
      if (specifier !== `${url}?entry-test`) return loaded;
      return realHook(url, loaded);
    }});
    try {
      const instrumented = await import(`${url}?entry-test`);
      for (const [module, id] of [[baseline, 'baseline'], [instrumented, 'private-call-id']]) {
        const result = await module.createBashToolDefinition(root, {}).execute(id, {command:'printf asb-pi-entry'}, undefined, undefined, undefined);
        assert.equal(result.content[0].text, 'asb-pi-entry');
      }
      const observed = globalThis[symbol].snapshot();
      assert.equal(observed.state, 'active');
      assert.equal(observed.records.length, 1);
      assert.equal(observed.launches.length, 1);
      assert.equal(observed.launches[0], observed.records[0]);
      const observedBracket = globalThis[symbol].bracketSnapshot();
      assert.equal(observedBracket.brackets.length, 1);
      assert.equal(observedBracket.brackets[0].digest, observed.records[0]);
      assert(observedBracket.brackets[0].pid > 0);
      assert(observedBracket.brackets[0].begin < observedBracket.brackets[0].end);
      assert.equal(observedBracket.pending, 0);
      assert(!JSON.stringify(observed).includes('private-call-id'));
      const command = 'sleep 0.02; printf concurrent';
      const concurrent = await Promise.all(['one', 'two', 'three'].map(id =>
        instrumented.createBashToolDefinition(root, {}).execute(id, {command}, undefined, undefined, undefined)));
      assert.deepEqual(concurrent.map(result => result.content[0].text), ['concurrent', 'concurrent', 'concurrent']);
      const concurrentSnapshot = globalThis[symbol].snapshot();
      assert.deepEqual(concurrentSnapshot.launches.slice(1).sort(), concurrentSnapshot.records.slice(1).sort());
      assert.equal(globalThis[symbol].bracketSnapshot().brackets.length, 4);
      const fast = await instrumented.createBashToolDefinition(root, {}).execute('short', {command:'true'}, undefined, undefined, undefined);
      assert.equal(fast.content[0].text, '(no output)');
      assert.equal(globalThis[symbol].snapshot().launches.length, 5);
      for (const module of [baseline, instrumented]) {
        const failed = module.createBashToolDefinition(root, {});
        await assert.rejects(failed.execute('exit-failure', {command:'exit 7'}, undefined, undefined, undefined), /Command exited with code 7/);
        const nonexistent = module.createBashToolDefinition(join(root, 'missing'), {});
        await assert.rejects(nonexistent.execute('missing-cwd', {command:'true'}, undefined, undefined, undefined), /Working directory does not exist/);
        const noShell = module.createBashToolDefinition(root, {shellPath:nonExecutableShell});
        await assert.rejects(noShell.execute('missing-shell', {command:'true'}, undefined, undefined, undefined), /EACCES/);
      }
      assert.equal(globalThis[symbol].snapshot().launches.length, 6);
      assert.equal(globalThis[symbol].snapshot().launchUnknown, 1);
      assert.equal(globalThis[symbol].bracketSnapshot().unknown, 1);
      assert.equal(globalThis[symbol].bracketSnapshot().pending, 0);
      const spawnError = await Promise.all([baseline, instrumented].map(async module => {
        try {
          await module.createBashToolDefinition(root, {})
            .execute('sync-spawn-failure', {command:'bad\0command'}, undefined, undefined, undefined);
          assert.fail('spawn accepted a NUL in argv');
        } catch (error) { return {name:error.name, code:error.code, message:error.message}; }
      }));
      assert.deepEqual(spawnError[1], spawnError[0]);
      assert.equal(globalThis[symbol].bracketSnapshot().pending, 0);
      assert.equal(globalThis[symbol].bracketSnapshot().unknown, 2);
      for (const module of [baseline, instrumented]) {
        const abort = new AbortController();
        abort.abort();
        await assert.rejects(module.createBashToolDefinition(root, {})
          .execute('cancelled', {command:'sleep 10'}, abort.signal, undefined, undefined), /Command aborted/);
      }
      assert.equal(globalThis[symbol].snapshot().launches.length, 7);
      const options = {get operations() { return {exec(_command, _cwd, options) {
        assert.deepEqual(Object.keys(options).sort(), ['env', 'onData', 'signal', 'timeout']);
        assert.equal(arguments.length, 3);
        return Promise.resolve({exitCode:0});
      }}; }};
      assert.equal((await instrumented.createBashToolDefinition(root, options)
        .execute('custom', {command:'true'}, undefined, undefined, undefined)).content[0].text, '(no output)');
      assert.equal(globalThis[symbol].snapshot().launches.length, 7);
      let getterReads = 0;
      const observedOptions = {get operations() { getterReads++; return undefined; }};
      baseline.createBashToolDefinition(root, observedOptions);
      const baselineReads = getterReads;
      getterReads = 0;
      instrumented.createBashToolDefinition(root, observedOptions);
      assert.equal(getterReads, baselineReads);
      assert.equal(instrumented.createLocalBashOperations().exec.length, baseline.createLocalBashOperations().exec.length);
      const failure = new Error('original executor failure');
      const tool = instrumented.createBashToolDefinition(root, {operations:{exec() { throw failure; }}});
      await assert.rejects(tool.execute('failure-id', {command:'true'}, undefined, undefined, undefined), error => error === failure);
      assert.equal(globalThis[symbol].snapshot().launches.length, 7);
    } finally { hooks.deregister(); }
  }
  console.log('Pi executor entry diagnostic checks passed');
} finally { rmSync(root, {recursive:true, force:true}); }
