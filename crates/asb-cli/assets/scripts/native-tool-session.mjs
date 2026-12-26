// Native tool-specific native dispatch ordering. Storage and cross-process routing
// are supplied by the caller; this module never starts a tool during replay.
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  throw new TypeError('Native tool tool exchange is not representable as JSON');
}
function clone(value) { return JSON.parse(canonical(value)); }
export function normalizeRequest(value) { return clone(value); }
export function encodeThrown(value) {
  if (value === undefined) return { kind: 'undefined' };
  if (typeof value === 'bigint') return { kind: 'bigint', value: String(value) };
  return { kind: 'json', value: clone(value) };
}
export function decodeThrown(value) {
  if (value?.kind === 'undefined' && Object.keys(value).length === 1) return undefined;
  if (value?.kind === 'bigint' && Object.keys(value).length === 2 && typeof value.value === 'string' && /^-?(0|[1-9][0-9]*)$/.test(value.value)) return BigInt(value.value);
  if (value?.kind === 'json' && Object.keys(value).length === 2 && Object.hasOwn(value, 'value')) return clone(value.value);
  throw new TypeError('Native tool thrown value is invalid');
}

export class RecordingSession {
  constructor({agent} = {}) { this.next = 0; this.completed = []; this.active = new Set(); this.closed = false; this.invalid = false; this.pi = agent === 'pi'; this.invalidIdentity = false; }
  async invoke(request, execute) {
    if (this.closed || typeof execute !== 'function') throw new Error('Native tool recording session is unavailable');
    const normalized = clone(request);
    // Keep the tool running, but refuse to publish a new Pi recording that
    // cannot distinguish its tool calls on replay.
    if (this.pi && (typeof normalized.call_id !== 'string' || !normalized.call_id)) this.invalidIdentity = true;
    const ordinal = this.next++;
    this.active.add(ordinal);
    let value;
    try {
      value = await execute();
    } catch (error) {
      try {
        const outcome = error instanceof Error ? { ok: false, name: error.name, message: error.message } : { ok: false, thrown: encodeThrown(error) };
        this.completed.push({ ordinal, request: normalized, outcome });
      } catch (encodingError) { this.invalid = true; throw encodingError; }
      throw error;
    } finally { this.active.delete(ordinal); }
    try {
      this.completed.push({ ordinal, request: normalized, outcome: { ok: true, value: clone(value) } });
    } catch (error) { this.invalid = true; throw error; }
    return value;
  }
  preview() {
    if (this.invalidIdentity) throw new Error('Pi native recording lacks stable tool call identities');
    if (this.closed || this.invalid || this.active.size) throw new Error('Native tool recording has unfinished tool calls');
    return clone(this.completed);
  }
  finish() { const events = this.preview(); this.closed = true; return events; }
  abort() { this.invalid = true; this.closed = true; }
}

export class ReplaySession {
  constructor(events, applyEffects = async () => {}, {agent} = {}) {
    this.events = clone(events);
    if (!Array.isArray(this.events) || typeof applyEffects !== 'function') throw new TypeError('Native tool replay input is invalid');
    this.pi = agent === 'pi';
    // Historical Pi sidecars have no call identity. Only this adapter can
    // remove the newly introduced field when matching those old recordings.
    const identities = this.events.map(event => Object.hasOwn(event.request || {}, 'call_id'));
    if (this.pi && identities.some(Boolean) && !identities.every(Boolean)) {
      throw new Error('Pi native replay has inconsistent tool call identities');
    }
    if (this.pi && identities.some(Boolean) && this.events.some(event => typeof event.request.call_id !== 'string' || !event.request.call_id)) {
      throw new Error('Pi native replay has invalid tool call identities');
    }
    this.legacyPi = this.pi && !identities.some(Boolean);
    this.byDispatch = [...this.events].sort((a, b) => a.ordinal - b.ordinal);
    if (this.byDispatch.some((event, index) => event.ordinal !== index || !event.request || !event.outcome ||
        typeof event.outcome.ok !== 'boolean' ||
        (event.outcome.ok && !Object.hasOwn(event.outcome, 'value')) ||
        (!event.outcome.ok && !Object.hasOwn(event.outcome, 'thrown') && (typeof event.outcome.name !== 'string' || typeof event.outcome.message !== 'string')))) {
      throw new Error('Native tool replay events are incomplete');
    }
    for (const event of this.byDispatch) if (!event.outcome.ok && Object.hasOwn(event.outcome, 'thrown')) decodeThrown(event.outcome.thrown);
    const sequenced = this.events.filter(event => Object.hasOwn(event, 'snapshot_sequence'));
    if (sequenced.length && (sequenced.length !== this.events.length ||
        sequenced.some(event => !Number.isSafeInteger(event.snapshot_sequence) || event.snapshot_sequence < 2))) {
      throw new Error('Native tool replay snapshot order is incomplete');
    }
    this.byEffect = sequenced.length ? [...this.events].sort((a,b) => a.snapshot_sequence - b.snapshot_sequence) : this.events;
    if (sequenced.length && this.byEffect.some((event,index) => event.snapshot_sequence !== index + 2)) {
      throw new Error('Native tool replay snapshot order is incomplete');
    }
    this.applyEffects = applyEffects;
    this.nextDispatch = 0;
    this.nextCompletion = 0;
    this.nextEffect = 0;
    this.pending = [];
    this.assigned = new Map();
    this.draining = false;
    this.closed = false;
  }
  // Reserve dispatch order now, but apply recorded effects only when the
  // adapter signals that its corresponding native completion hook has fired.
  reserve(request, observeAssignment) {
    if (this.closed) throw new Error('Native tool replay session is closed');
    let key;
    try {
      let selected = request;
      if (this.legacyPi && request && Object.getPrototypeOf(request) === Object.prototype && Object.hasOwn(request, 'call_id')) {
        selected = {...request};
        delete selected.call_id;
      }
      key = canonical(selected);
    } catch (error) { this.abort(error); throw error; }
    // Concurrent identical legacy calls (or repeated call IDs) cannot be
    // assigned to distinct recorded outcomes without inventing an identity.
    if (this.pi && [...this.pending, ...this.assigned.values()].some(item => item.key === key)) {
      const error = new Error('Pi native replay has ambiguous concurrent tool call identities');
      this.abort(error);
      throw error;
    }
    const available = this.byDispatch.slice(this.nextDispatch).filter(event => canonical(event.request) === key).length;
    const queued = this.pending.filter(item => item.key === key).length;
    if (queued >= available) {
      const error = new Error('Native tool replay has no matching remaining tool request');
      this.abort(error);
      throw error;
    }
    let item, assign, rejectAssignment, identify, rejectIdentity;
    const assignment = new Promise((resolve, reject) => { assign = resolve; rejectAssignment = reject; });
    const identity = new Promise((resolve, reject) => { identify = resolve; rejectIdentity = reject; });
    // One-step consumers do not inspect assignments; cancellation is still
    // observed even when no caller requests this early view.
    assignment.catch(() => {});
    identity.catch(() => {});
    const outcome = new Promise((resolve, reject) => {
      item = { key, resolve, reject, assign, rejectAssignment, identify, rejectIdentity, observeAssignment, released: false, applied: false };
      this.pending.push(item);
    });
    this.drain().catch(error => this.abort(error));
    return { outcome, assignment, identity, release: () => {
      if (this.closed || item.released) throw new Error('Native tool replay reservation is unavailable');
      item.released = true;
      this.drain().catch(error => this.abort(error));
      return outcome;
    }};
  }
  invoke(request, observeAssignment) {
    try { return this.reserve(request, observeAssignment).release(); }
    catch (error) { return Promise.reject(error); }
  }
  async drain() {
    if (this.draining || this.closed) return;
    this.draining = true;
    try {
      while (!this.closed) {
        while (this.nextDispatch < this.byDispatch.length) {
          const expected = this.byDispatch[this.nextDispatch];
          const index = this.pending.findIndex(item => item.key === canonical(expected.request));
          if (index < 0) break;
          const item = this.pending.splice(index, 1)[0];
          this.assigned.set(expected.ordinal, item);
          this.nextDispatch++;
          try { item.observeAssignment?.(expected.ordinal); } catch { /* Optional evidence cannot interrupt replay. */ }
          item.assign(clone(expected.outcome));
          item.identify(expected.ordinal);
        }
        const event = this.events[this.nextCompletion];
        const item = event && this.assigned.get(event.ordinal);
        if (item?.applied) {
          this.assigned.delete(event.ordinal);
          this.nextCompletion++;
          if (event.outcome.ok) item.resolve(clone(event.outcome.value));
          else if (Object.hasOwn(event.outcome, 'thrown')) item.reject(decodeThrown(event.outcome.thrown));
          else { const error = new Error(event.outcome.message); error.name = event.outcome.name; item.reject(error); }
          continue;
        }
        const effect = this.byEffect[this.nextEffect];
        const target = effect && this.assigned.get(effect.ordinal);
        if (!target || !target.released) break;
        const sequence = await this.applyEffects(clone(effect));
        try { target.observeAssignment?.applied?.(effect.ordinal, sequence); } catch { /* Optional evidence cannot interrupt replay. */ }
        target.applied = true;
        this.nextEffect++;
      }
    } finally { this.draining = false; }
  }
  abort(error = new Error('Native tool replay was cancelled')) {
    this.closed = true;
    for (const item of [...this.pending, ...this.assigned.values()]) { item.rejectAssignment(error); item.rejectIdentity(error); item.reject(error); }
    this.pending.length = 0;
    this.assigned.clear();
  }
  finish() {
    if (this.closed || this.pending.length || this.assigned.size || this.nextCompletion !== this.events.length || this.nextEffect !== this.events.length) {
      throw new Error('Native tool replay left tool calls incomplete');
    }
    this.closed = true;
  }
}
