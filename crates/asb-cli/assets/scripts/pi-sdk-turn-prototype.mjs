// Experimental SDK host. ASB does not launch this module in production.
// The injected acknowledge function is a test seam, not a collector protocol.
export async function runPiSdkTurnPrototype(sdk, options, acknowledge) {
  if (sdk.VERSION !== '0.73.1') throw new Error('Pi SDK prototype requires version 0.73.1');
  if (typeof acknowledge !== 'function') throw new Error('boundary acknowledgement is required');
  const { cwd, agentDir, model, prompt, thinking, extensions = [],
    noExtensions = false, noBuiltinTools = false } = options;
  if (![cwd, agentDir, model, prompt].every(value => typeof value === 'string' && value.length)) {
    throw new Error('cwd, agentDir, model and prompt are required');
  }
  if (!Array.isArray(extensions) || extensions.some(path => typeof path !== 'string')) {
    throw new Error('extension paths must be strings');
  }

  const settings = sdk.SettingsManager.create(cwd, agentDir);
  const sessionManager = sdk.SessionManager.create(cwd, settings.getSessionDir());
  let created = false;
  let activeTurn = 0;
  let completedTurns = 0;
  let boundaryFailure;
  let unsubscribe;

  const createRuntime = async ({ cwd: currentCwd, agentDir: currentAgentDir,
    sessionManager: currentManager, sessionStartEvent }) => {
    // The prototype cannot safely carry a logical stream across replacement.
    if (created) throw new Error('Pi SDK prototype does not support session replacement');
    created = true;
    const services = await sdk.createAgentSessionServices({
      cwd: currentCwd, agentDir: currentAgentDir,
      resourceLoaderOptions: { additionalExtensionPaths: extensions, noExtensions },
    });
    const diagnostics = [...services.diagnostics,
      ...services.resourceLoader.getExtensions().errors.map(error => ({ type: 'error', message: error.error }))];
    if (diagnostics.some(diagnostic => diagnostic.type === 'error')) {
      throw new Error('Pi SDK resource loading failed');
    }
    const selected = services.modelRegistry.find('asb', model);
    if (!selected) throw new Error('configured ASB Pi model was not found');
    const result = await sdk.createAgentSessionFromServices({
      services, sessionManager: currentManager, sessionStartEvent, model: selected,
      ...(thinking ? { thinkingLevel: thinking } : {}),
      ...(noBuiltinTools ? { noTools: 'builtin' } : {}),
    });
    if (thinking) result.session.setThinkingLevel(result.session.thinkingLevel);
    unsubscribe = result.session.agent.subscribe(async (event, signal) => {
      if (event.type !== 'turn_start' && event.type !== 'turn_end') return;
      try {
        if (event.type === 'turn_start') {
          if (activeTurn) throw new Error('overlapping Pi turn');
          activeTurn = completedTurns + 1;
          await acknowledge({ kind: 'begin', turn: activeTurn }, signal);
        } else {
          if (!activeTurn) throw new Error('Pi turn ended without a start');
          await acknowledge({ kind: 'end', turn: activeTurn }, signal);
          completedTurns = activeTurn;
          activeTurn = 0;
        }
      } catch (error) {
        boundaryFailure = error;
        throw error;
      }
    });
    return { ...result, services, diagnostics };
  };

  const runtime = await sdk.createAgentSessionRuntime(createRuntime, { cwd, agentDir, sessionManager });
  try {
    const exitCode = await sdk.runPrintMode(runtime, { mode: 'text', initialMessage: prompt });
    if (boundaryFailure || activeTurn || !completedTurns) {
      throw new Error('Pi turn boundary evidence is incomplete', { cause: boundaryFailure });
    }
    return { exitCode, completedTurns };
  } finally {
    unsubscribe?.();
  }
}
