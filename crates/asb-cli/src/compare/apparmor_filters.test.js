const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const script = fs.readFileSync(process.argv[2], 'utf8');

function render(search, page) {
  const controls = Object.fromEntries(['window', 'turn', 'audit', 'unassigned'].map(name =>
    [`${name}-filter`, {value: '', checked: false, addEventListener(type, callback) { this[type] = callback; }}]));
  const link = {href: 'file:///report/next.html'};
  const rawCrossing = {dataset: {turns: '1,2', phaseTurns: '1,2', unassigned: 'true', phaseUnassigned: 'true', audit: 'true'}};
  const edge = {dataset: {turns: '', phaseTurns: '1', unassigned: 'true', phaseUnassigned: 'false', audit: 'true'}};
  const unavailable = {dataset: {turns: '', phaseTurns: '', unassigned: 'true', phaseUnassigned: 'true', audit: 'false'}};
  rawCrossing.dataset.allocatedTurns = ''; rawCrossing.dataset.allocatedUnassignedTurns = '1,2'; rawCrossing.dataset.allocatedUnassigned = 'true';
  edge.dataset.allocatedTurns = '1'; edge.dataset.allocatedUnassignedTurns = ''; edge.dataset.allocatedUnassigned = 'false';
  unavailable.dataset.allocatedTurns = ''; unavailable.dataset.allocatedUnassignedTurns = ''; unavailable.dataset.allocatedUnassigned = 'true';
  const gap = {dataset: {turns: '', phaseTurns: '', allocatedTurns: '1', allocatedUnassignedTurns: '', unassigned: 'true', phaseUnassigned: 'true', allocatedUnassigned: 'false', audit: 'false'}};
  const rows = [rawCrossing, edge, unavailable, gap];
  const pageRow = {
    dataset: {turns: '1,2', auditTurns: '1,2', unassignedTurns: '1,2', unassignedAuditTurns: '1,2',
      auditCount: '2', unassignedCount: '3', unassignedAuditCount: '2', phaseTurns: '1,2',
      phaseAuditTurns: '1,2', phaseUnassignedTurns: '1,2', phaseUnassignedAuditTurns: '1,2',
      phaseUnassignedCount: '2', phaseUnassignedAuditCount: '1', allocatedTurns: '1,2',
      allocatedAuditTurns: '1,2', allocatedUnassignedTurns: '1,2', allocatedUnassignedAuditTurns: '1,2',
      allocatedUnassignedCount: '2', allocatedUnassignedAuditCount: '1'},
    querySelector() { return link; },
  };
  const document = {
    getElementById(id) { return controls[id]; },
    querySelectorAll(selector) {
      if (selector === '#event-pages li') return page ? [pageRow] : [];
      if (selector === '#event-rows tr') return page ? [] : rows;
      if (selector === 'a.apparmor-navigation') return page ? [] : [link];
      throw new Error(selector);
    },
  };
  vm.runInNewContext(script, {document, location: {search}, URL, URLSearchParams});
  return {controls, rows, pageRow, link};
}

let state = render('?window=phase&turn=1&audit=1&unassigned=1', false);
assert.deepEqual(state.rows.map(row => row.hidden), [false, true, true, true]);
assert.match(state.link.href, /window=phase/);
assert.match(state.link.href, /turn=1/);
assert.match(state.link.href, /unassigned=1/);
state.controls['unassigned-filter'].checked = false;
state.controls['unassigned-filter'].change();
assert.deepEqual(state.rows.map(row => row.hidden), [false, false, true, true]);
assert.doesNotMatch(state.link.href, /unassigned=/);
state.controls['window-filter'].value = 'raw';
state.controls['window-filter'].change();
assert.deepEqual(state.rows.map(row => row.hidden), [false, true, true, true]);
assert.doesNotMatch(state.link.href, /window=/);

state = render('?window=phase&turn=1&audit=1&unassigned=1', true);
assert.equal(state.pageRow.hidden, false);
const next = new URL(state.link.href);
assert.equal(next.searchParams.get('window'), 'phase');
assert.equal(next.searchParams.get('turn'), '1');
assert.equal(next.searchParams.get('audit'), '1');
assert.equal(next.searchParams.get('unassigned'), '1');
state.controls['turn-filter'].value = '3';
state.controls['turn-filter'].input();
assert.equal(state.pageRow.hidden, true);
state = render('?window=invalid', false);
assert.equal(state.controls['window-filter'].value, 'raw');
state = render('?window=allocated&turn=1', false);
assert.deepEqual(state.rows.map(row => row.hidden), [true, false, true, false]);
assert.match(state.link.href, /window=allocated/);
state.controls['unassigned-filter'].checked = true;
state.controls['unassigned-filter'].change();
assert.deepEqual(state.rows.map(row => row.hidden), [false, true, true, true]);
state = render('?window=allocated&turn=2', true);
state.pageRow.dataset.allocatedTurns = '1';
state.pageRow.dataset.allocatedUnassignedTurns = '1,2';
state.controls['turn-filter'].input();
assert.equal(state.pageRow.hidden, true);
state.controls['unassigned-filter'].checked = true;
state.controls['unassigned-filter'].change();
assert.equal(state.pageRow.hidden, false);
