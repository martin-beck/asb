(() => {
  const view = document.getElementById('window-filter');
  const turn = document.getElementById('turn-filter');
  const audit = document.getElementById('audit-filter');
  const unassigned = document.getElementById('unassigned-filter');
  const params = new URLSearchParams(location.search);
  view.value = ['phase', 'allocated'].includes(params.get('window')) ? params.get('window') : 'raw';
  turn.value = params.get('turn') || '';
  audit.checked = params.get('audit') === '1';
  unassigned.checked = params.get('unassigned') === '1';

  function updateLink(link) {
    const url = new URL(link.href);
    for (const [name, value] of [
      ['window', view.value === 'raw' ? '' : view.value],
      ['turn', turn.value],
      ['audit', audit.checked ? '1' : ''],
      ['unassigned', unassigned.checked ? '1' : ''],
    ]) {
      if (value) url.searchParams.set(name, value);
      else url.searchParams.delete(name);
    }
    link.href = url.href;
  }

  function update() {
    const phase = view.value === 'phase';
    const allocated = view.value === 'allocated';
    document.querySelectorAll('#event-pages li').forEach(row => {
      const data = row.dataset;
      let turns;
      let count = null;
      if (unassigned.checked) {
        turns = allocated
          ? (audit.checked ? data.allocatedUnassignedAuditTurns : data.allocatedUnassignedTurns)
          : phase
          ? (audit.checked ? data.phaseUnassignedAuditTurns : data.phaseUnassignedTurns)
          : (audit.checked ? data.unassignedAuditTurns : data.unassignedTurns);
        count = allocated
          ? (audit.checked ? data.allocatedUnassignedAuditCount : data.allocatedUnassignedCount)
          : phase
          ? (audit.checked ? data.phaseUnassignedAuditCount : data.phaseUnassignedCount)
          : (audit.checked ? data.unassignedAuditCount : data.unassignedCount);
      } else {
        turns = allocated
          ? (audit.checked ? data.allocatedAuditTurns : data.allocatedTurns)
          : phase
          ? (audit.checked ? data.phaseAuditTurns : data.phaseTurns)
          : (audit.checked ? data.auditTurns : data.turns);
        if (audit.checked) count = data.auditCount;
      }
      row.hidden = count === '0' || (turn.value !== '' && !turns.split(',').includes(turn.value));
      updateLink(row.querySelector('a'));
    });
    document.querySelectorAll('#event-rows tr').forEach(row => {
      const turns = allocated
        ? (unassigned.checked ? row.dataset.allocatedUnassignedTurns : row.dataset.allocatedTurns)
        : phase ? row.dataset.phaseTurns : row.dataset.turns;
      const isUnassigned = allocated ? row.dataset.allocatedUnassigned : phase ? row.dataset.phaseUnassigned : row.dataset.unassigned;
      row.hidden = (turn.value !== '' && !turns.split(',').includes(turn.value)) ||
        (audit.checked && row.dataset.audit !== 'true') ||
        (unassigned.checked && isUnassigned !== 'true');
    });
    document.querySelectorAll('a.apparmor-navigation').forEach(updateLink);
  }

  view.addEventListener('change', update);
  turn.addEventListener('input', update);
  audit.addEventListener('change', update);
  unassigned.addEventListener('change', update);
  update();
})();
