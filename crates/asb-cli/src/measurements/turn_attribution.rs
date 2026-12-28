//! Conservative associations for already validated, same-clock observations.
//!
//! Callers must verify
//! provenance, task generations, capture completeness and scope membership;
//! structural checks here do not establish any of those facts. Neither an
//! association nor a supervisor apply observation establishes causality.
//! An observed agent event may be temporally associated when aggregate capture
//! or lifecycle coverage is partial or unavailable. The associated value
//! retains both statuses: it is not evidence that the capture, task ancestry,
//! set of events, or set of operations is complete. Input turn windows and
//! the observed event itself must still be independently validated. Missing or
//! unqualified turn boundaries, clock, attempt, task identity, or agent scope
//! must never be represented as valid inputs. A supervisor apply association
//! preserves the separately validated marker and event quality; neither status
//! establishes stream completeness or causal ownership.

use std::collections::{BTreeMap, BTreeSet};

const MAX_WINDOWS: usize = 4096;
const MAX_PROCESS_GENERATIONS: usize = 256;
const MAX_PROCESS_TURN_ASSOCIATIONS: usize = 1024;
const MAX_LIFECYCLE_RECORDS: usize = 256;
const MAX_LIFECYCLE_PER_KIND: usize = MAX_LIFECYCLE_RECORDS / 2;

/// Collector-observed task generations. A generation prevents a plain PID
/// reuse from being mistaken for continuity; it does not establish a role.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(crate) struct LifecycleTask {
    pub(crate) tgid: u32,
    pub(crate) tid: u32,
    pub(crate) start_ticks: u64,
    pub(crate) task_start_boottime_ns: Option<u64>,
    pub(crate) process_start_boottime_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum LifecycleRecord {
    Fork {
        parent: LifecycleTask,
        child: LifecycleTask,
        timestamp_kernel_monotonic_ns: u64,
    },
    Exit {
        task: LifecycleTask,
        timestamp_kernel_monotonic_ns: u64,
    },
}

/// Bounded raw lifecycle observations, not reconstructed ancestry or turns.
#[derive(Default)]
pub(crate) struct LifecycleEvidence {
    forks: Vec<LifecycleRecord>,
    exits: Vec<LifecycleRecord>,
    observed_forks: u64,
    observed_exits: u64,
    missing_generation_records: u64,
    unretained_forks: u64,
    unretained_exits: u64,
}

impl LifecycleEvidence {
    pub(crate) fn observe(&mut self, record: LifecycleRecord) {
        let task_missing = |task: LifecycleTask| {
            task.task_start_boottime_ns.is_none() || task.process_start_boottime_ns.is_none()
        };
        let (missing, records, unretained) = match record {
            LifecycleRecord::Fork { parent, child, .. } => {
                self.observed_forks += 1;
                (
                    task_missing(parent) || task_missing(child),
                    &mut self.forks,
                    &mut self.unretained_forks,
                )
            }
            LifecycleRecord::Exit { task, .. } => {
                self.observed_exits += 1;
                (
                    task_missing(task),
                    &mut self.exits,
                    &mut self.unretained_exits,
                )
            }
        };
        self.missing_generation_records += u64::from(missing);
        if records.len() < MAX_LIFECYCLE_PER_KIND {
            records.push(record);
        } else {
            *unretained += 1;
        }
    }

    pub(crate) fn add_unretained_exits(&mut self, count: u64) {
        self.observed_exits = self.observed_exits.saturating_add(count);
        self.unretained_exits = self.unretained_exits.saturating_add(count);
    }

    pub(crate) fn document(&self, quality: serde_json::Value) -> serde_json::Value {
        let records = self.forks.iter().chain(&self.exits).collect::<Vec<_>>();
        serde_json::json!({"schema_version":1,"status":"unverified-diagnostic",
            "scope":"unverified diagnostic sample only; not usable for attribution, ancestry or cross-run joins",
            "clock":"kernel-monotonic","exec_events":"unavailable",
            "attempt_identity":"unknown","boot_identity":"unknown","pid_namespace":"unknown",
            "capture_identity":"unknown","join_qualification":"unavailable",
            "roles":"unknown","causal_ownership":"unknown",
            "quality":quality,"limit":MAX_LIFECYCLE_RECORDS,
            "selection":"first 128 observed per kind; grouped by kind, not chronological",
            "observed_forks":self.observed_forks,"observed_exits":self.observed_exits,
            "missing_generation_records":self.missing_generation_records,
            "unretained_forks":self.unretained_forks,"unretained_exits":self.unretained_exits,
            "records":records})
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Attempt(pub(crate) [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Clock(pub(crate) [u8; 16]);

/// A task generation, not merely a reusable process or thread identifier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Task {
    pub(crate) tgid: u32,
    pub(crate) tid: u32,
    pub(crate) leader_start_boottime_ns: u64,
    pub(crate) task_start_boottime_ns: u64,
}

impl Task {
    fn valid(self) -> bool {
        self.tgid != 0
            && self.tid != 0
            && self.leader_start_boottime_ns != 0
            && self.task_start_boottime_ns != 0
            && (self.tgid != self.tid
                || self.leader_start_boottime_ns == self.task_start_boottime_ns)
    }

    pub(crate) fn from_actor(actor: &serde_json::Value) -> Option<Self> {
        Self::from_parts(
            u32::try_from(actor.get("pid")?.as_u64()?).ok()?,
            u32::try_from(actor.get("tid")?.as_u64()?).ok()?,
            actor.get("process_start_boottime_ns")?.as_u64()?,
            actor.get("start_boottime_ns")?.as_u64()?,
        )
    }

    pub(crate) fn from_parts(
        tgid: u32,
        tid: u32,
        leader_start_boottime_ns: u64,
        task_start_boottime_ns: u64,
    ) -> Option<Self> {
        let task = Self {
            tgid,
            tid,
            leader_start_boottime_ns,
            task_start_boottime_ns,
        };
        task.valid().then_some(task)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Interval {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl Interval {
    fn valid(self) -> bool {
        self.start <= self.end
    }

    // Equality is ambiguous: independently produced records at the same
    // timestamp do not establish which one preceded the other.
    fn strictly_contains(self, other: Self) -> bool {
        self.start < other.start && other.end < self.end
    }

    #[cfg(test)]
    fn intersects(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct TurnId {
    pub(crate) session: u64,
    pub(crate) turn: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TurnWindow {
    pub(crate) id: TurnId,
    pub(crate) interval: Interval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MarkerPhase {
    Begin,
    Completed,
    Failed,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Marker {
    pub(crate) attempt: Attempt,
    pub(crate) clock: Clock,
    pub(crate) ordinal: u64,
    pub(crate) sequence: u64,
    pub(crate) task: Task,
    pub(crate) timestamp: u64,
    pub(crate) phase: MarkerPhase,
}

/// The caller must establish the broker-to-semantic mapping independently.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ApplyOperation {
    pub(crate) turn: TurnId,
    pub(crate) operation: u64,
    pub(crate) begin: Marker,
    pub(crate) end: Marker,
    /// Aggregate quality of the independently validated marker stream.
    pub(crate) capture: EvidenceStatus,
    pub(crate) lifecycle: EvidenceStatus,
    /// Proof that no unobserved conflicting marker interval affects this pair.
    pub(crate) marker_completeness: MarkerCompleteness,
}

/// A validated interval that can block an association but cannot supply one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AmbiguousApply {
    pub(crate) begin: Marker,
    pub(crate) end: Marker,
}

#[derive(Clone, Copy)]
enum ApplyWindow {
    Qualified(usize),
    Ambiguous,
}

/// A producer must independently validate this evidence; marker-pair syntax
/// or the absence of observed duplicates cannot establish completeness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MarkerCompleteness {
    Verified,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputError {
    InvalidIdentity,
    TooManyWindows,
    InvalidTurn,
    DuplicateTurn,
    InvalidMarkerPair,
    AttemptMismatch,
    ClockMismatch,
    UnknownTurn,
    DuplicateOperation,
    DuplicateOrdinal,
    DuplicateSequence,
}

/// Status is supplied by the upstream capture validator; absence is not success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EvidenceStatus {
    Complete,
    Incomplete,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    Agent,
    Supervisor,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Event {
    pub(crate) attempt: Attempt,
    pub(crate) clock: Clock,
    pub(crate) interval: Interval,
    pub(crate) task: Option<Task>,
    /// Scope membership must be independently generation-qualified.
    pub(crate) scope: Scope,
    pub(crate) capture: EvidenceStatus,
    pub(crate) lifecycle: EvidenceStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unattributed {
    NotApplicable,
    AttemptMismatch,
    ClockMismatch,
    InvalidInterval,
    MissingTask,
    InvalidTask,
    UnknownScope,
    NoWindow,
    Boundary,
    OverlappingWindows,
    AmbiguousApply,
    FailedApply,
    UnverifiedMarkerCompleteness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Association<T> {
    Associated(T),
    Unattributed(Unattributed),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApplyObservation {
    pub(crate) turn: TurnId,
    pub(crate) operation: u64,
    pub(crate) ordinal: u64,
    pub(crate) sequence: u64,
    /// Marker-stream and event-stream quality must remain distinct.
    pub(crate) marker_capture: EvidenceStatus,
    pub(crate) marker_lifecycle: EvidenceStatus,
    pub(crate) event_capture: EvidenceStatus,
    pub(crate) event_lifecycle: EvidenceStatus,
}

/// A timestamp-only match for one retained observation. These status labels
/// describe aggregate evidence and never establish complete event coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TemporalObservation {
    pub(crate) turn: TurnId,
    pub(crate) capture: EvidenceStatus,
    pub(crate) lifecycle: EvidenceStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Classification {
    /// Only a temporal association, not proof that the turn caused the event.
    pub(crate) temporal: Association<TemporalObservation>,
    /// Only the supervisor's apply window, not the agent's tool execution.
    pub(crate) supervisor_apply: Association<ApplyObservation>,
}

pub(crate) struct Classifier {
    attempt: Attempt,
    clock: Clock,
    turns: WindowIndex<TurnId>,
    operations: BTreeMap<Task, WindowIndex<ApplyWindow>>,
    qualified: Vec<ApplyOperation>,
}

/// Sorted starts and a max-end tree allow us to stop after two intersections.
/// The zero sentinel is safe for empty subtrees because subtree bounds are
/// checked independently; timestamps themselves may legitimately be zero.
pub(super) struct WindowIndex<T> {
    windows: Vec<(Interval, T)>,
    tree: Vec<u64>,
    leaves: usize,
}

struct Search {
    eligible: usize,
    minimum_end: u64,
    found: [Option<usize>; 2],
    count: usize,
}

impl<T: Copy> WindowIndex<T> {
    pub(super) fn new(mut windows: Vec<(Interval, T)>) -> Self {
        windows.sort_unstable_by_key(|(interval, _)| (interval.start, interval.end));
        let leaves = windows.len().next_power_of_two();
        let mut tree = vec![0; leaves * 2];
        for (index, (interval, _)) in windows.iter().enumerate() {
            tree[leaves + index] = interval.end;
        }
        for index in (1..leaves).rev() {
            tree[index] = tree[index * 2].max(tree[index * 2 + 1]);
        }
        Self {
            windows,
            tree,
            leaves,
        }
    }

    pub(super) fn classify(&self, event: Interval) -> Association<T> {
        let eligible = self
            .windows
            .partition_point(|(window, _)| window.start <= event.end);
        let mut search = Search {
            eligible,
            minimum_end: event.start,
            found: [None, None],
            count: 0,
        };
        self.find_intersections(1, 0, self.leaves, &mut search);
        match search.found {
            [None, _] => Association::Unattributed(Unattributed::NoWindow),
            [Some(_), Some(_)] => Association::Unattributed(Unattributed::OverlappingWindows),
            [Some(index), None] => {
                let (window, value) = self.windows[index];
                if window.strictly_contains(event) {
                    Association::Associated(value)
                } else {
                    Association::Unattributed(Unattributed::Boundary)
                }
            }
        }
    }

    fn find_intersections(&self, node: usize, left: usize, right: usize, search: &mut Search) {
        if search.count == 2 || left >= search.eligible || self.tree[node] < search.minimum_end {
            return;
        }
        if right - left == 1 {
            search.found[search.count] = Some(left);
            search.count += 1;
            return;
        }
        let middle = left + (right - left) / 2;
        self.find_intersections(node * 2, left, middle, search);
        self.find_intersections(node * 2 + 1, middle, right, search);
    }
}

impl Classifier {
    /// Each supplied turn and marker pair must already be independently
    /// validated by its producer. Aggregate coverage can remain unknown; this
    /// function checks structural consistency, not provenance or completeness.
    pub(crate) fn new(
        attempt: Attempt,
        clock: Clock,
        turns: Vec<TurnWindow>,
        operations: Vec<ApplyOperation>,
    ) -> Result<Self, InputError> {
        Self::with_ambiguities(attempt, clock, turns, operations, Vec::new())
    }

    pub(crate) fn with_ambiguities(
        attempt: Attempt,
        clock: Clock,
        turns: Vec<TurnWindow>,
        operations: Vec<ApplyOperation>,
        ambiguities: Vec<AmbiguousApply>,
    ) -> Result<Self, InputError> {
        if attempt.0 == [0; 16] || clock.0 == [0; 16] {
            return Err(InputError::InvalidIdentity);
        }
        if turns.len() > MAX_WINDOWS
            || operations.len().saturating_add(ambiguities.len()) > MAX_WINDOWS
        {
            return Err(InputError::TooManyWindows);
        }
        let mut turn_ids = BTreeSet::new();
        for turn in &turns {
            if turn.id.session == 0 || turn.id.turn == 0 || turn.interval.start >= turn.interval.end
            {
                return Err(InputError::InvalidTurn);
            }
            if !turn_ids.insert(turn.id) {
                return Err(InputError::DuplicateTurn);
            }
        }
        let mut semantic_ids = BTreeSet::new();
        let mut ordinals = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        for operation in &operations {
            let begin = operation.begin;
            let end = operation.end;
            if begin.attempt != attempt || end.attempt != attempt {
                return Err(InputError::AttemptMismatch);
            }
            if begin.clock != clock || end.clock != clock {
                return Err(InputError::ClockMismatch);
            }
            if begin.phase != MarkerPhase::Begin
                || !matches!(end.phase, MarkerPhase::Completed | MarkerPhase::Failed)
                || !(2..=9_007_199_254_740_991).contains(&begin.sequence)
                || operation.operation == 0
                || begin.ordinal != end.ordinal
                || begin.sequence != end.sequence
                || !begin.task.valid()
                || begin.task != end.task
                || begin.timestamp >= end.timestamp
            {
                return Err(InputError::InvalidMarkerPair);
            }
            if !turn_ids.contains(&operation.turn) {
                return Err(InputError::UnknownTurn);
            }
            if !semantic_ids.insert((operation.turn, operation.operation)) {
                return Err(InputError::DuplicateOperation);
            }
            if !ordinals.insert(begin.ordinal) {
                return Err(InputError::DuplicateOrdinal);
            }
            if !sequences.insert(begin.sequence) {
                return Err(InputError::DuplicateSequence);
            }
        }
        for ambiguity in &ambiguities {
            let begin = ambiguity.begin;
            let end = ambiguity.end;
            if begin.attempt != attempt || end.attempt != attempt {
                return Err(InputError::AttemptMismatch);
            }
            if begin.clock != clock || end.clock != clock {
                return Err(InputError::ClockMismatch);
            }
            if begin.phase != MarkerPhase::Begin
                || !matches!(end.phase, MarkerPhase::Completed | MarkerPhase::Failed)
                || !(2..=9_007_199_254_740_991).contains(&begin.sequence)
                || begin.ordinal != end.ordinal
                || begin.sequence != end.sequence
                || !begin.task.valid()
                || begin.task != end.task
                || begin.timestamp >= end.timestamp
            {
                return Err(InputError::InvalidMarkerPair);
            }
            if !ordinals.insert(begin.ordinal) {
                return Err(InputError::DuplicateOrdinal);
            }
            if !sequences.insert(begin.sequence) {
                return Err(InputError::DuplicateSequence);
            }
        }
        let turns = WindowIndex::new(
            turns
                .into_iter()
                .map(|turn| (turn.interval, turn.id))
                .collect(),
        );
        let mut by_task: BTreeMap<Task, Vec<(Interval, ApplyWindow)>> = BTreeMap::new();
        for (index, operation) in operations.iter().enumerate() {
            by_task.entry(operation.begin.task).or_default().push((
                Interval {
                    start: operation.begin.timestamp,
                    end: operation.end.timestamp,
                },
                ApplyWindow::Qualified(index),
            ));
        }
        for ambiguity in ambiguities {
            by_task.entry(ambiguity.begin.task).or_default().push((
                Interval {
                    start: ambiguity.begin.timestamp,
                    end: ambiguity.end.timestamp,
                },
                ApplyWindow::Ambiguous,
            ));
        }
        let operations_data = operations;
        let operations = by_task
            .into_iter()
            .map(|(task, windows)| (task, WindowIndex::new(windows)))
            .collect();
        Ok(Self {
            attempt,
            clock,
            turns,
            operations,
            qualified: operations_data,
        })
    }

    /// Classifies one event without retaining it. Each indexed lookup has
    /// logarithmic cost, even with heavily overlapping windows.
    pub(crate) fn classify(&self, event: Event) -> Classification {
        let problem = if event.attempt != self.attempt {
            Some(Unattributed::AttemptMismatch)
        } else if event.clock != self.clock {
            Some(Unattributed::ClockMismatch)
        } else if !event.interval.valid() {
            Some(Unattributed::InvalidInterval)
        } else if event.task.is_none() {
            Some(Unattributed::MissingTask)
        } else if !event.task.is_some_and(Task::valid) {
            Some(Unattributed::InvalidTask)
        } else if event.scope == Scope::Unknown {
            Some(Unattributed::UnknownScope)
        } else {
            None
        };
        if let Some(reason) = problem {
            return Classification {
                temporal: Association::Unattributed(reason),
                supervisor_apply: Association::Unattributed(reason),
            };
        }
        match event.scope {
            Scope::Agent => Classification {
                temporal: match self.turns.classify(event.interval) {
                    Association::Associated(turn) => Association::Associated(TemporalObservation {
                        turn,
                        capture: event.capture,
                        lifecycle: event.lifecycle,
                    }),
                    Association::Unattributed(reason) => Association::Unattributed(reason),
                },
                supervisor_apply: Association::Unattributed(Unattributed::NotApplicable),
            },
            Scope::Supervisor => {
                let result = event
                    .task
                    .and_then(|task| self.operations.get(&task))
                    .map_or(Association::Unattributed(Unattributed::NoWindow), |index| {
                        index.classify(event.interval)
                    });
                let supervisor_apply = match result {
                    Association::Associated(ApplyWindow::Ambiguous) => {
                        Association::Unattributed(Unattributed::AmbiguousApply)
                    }
                    Association::Associated(ApplyWindow::Qualified(index))
                        if self.qualified[index].marker_completeness
                            != MarkerCompleteness::Verified =>
                    {
                        Association::Unattributed(Unattributed::UnverifiedMarkerCompleteness)
                    }
                    Association::Associated(ApplyWindow::Qualified(index))
                        if self.qualified[index].end.phase == MarkerPhase::Completed =>
                    {
                        let op = self.qualified[index];
                        Association::Associated(ApplyObservation {
                            turn: op.turn,
                            operation: op.operation,
                            ordinal: op.begin.ordinal,
                            sequence: op.begin.sequence,
                            marker_capture: op.capture,
                            marker_lifecycle: op.lifecycle,
                            event_capture: event.capture,
                            event_lifecycle: event.lifecycle,
                        })
                    }
                    Association::Associated(_) => {
                        Association::Unattributed(Unattributed::FailedApply)
                    }
                    Association::Unattributed(reason) => Association::Unattributed(reason),
                };
                Classification {
                    temporal: Association::Unattributed(Unattributed::NotApplicable),
                    supervisor_apply,
                }
            }
            Scope::Unknown => unreachable!("unknown scope was rejected"),
        }
    }
}

/// A bounded aggregate of same-clock temporal observations. This deliberately
/// does not assign operations or infer ownership from a process tree.
pub(crate) struct SessionCounter {
    windows: WindowIndex<TurnId>,
    session_source: String,
    counts: BTreeMap<TurnId, u64>,
    hook_counts: BTreeMap<(TurnId, u16), u64>,
    observed: u64,
    outside: u64,
    boundary: u64,
    ambiguous: u64,
    invalid: u64,
    incomplete_session_uncertain: u64,
    incomplete_sessions: bool,
    process: ProcessObservations,
}

pub(crate) const PHASE_NAMES: [&str; 10] = [
    "turn",
    "inter-turn",
    "before-first-turn",
    "after-last-turn",
    "startup",
    "teardown",
    "boundary-crossing",
    "outside-execution",
    "session-uncertain",
    "unknown",
];

pub(crate) const TURN_PARTITION_UNKNOWN: [&str; 9] = [
    "invalid-clock-or-interval",
    "missing-task-generation",
    "incomplete-session",
    "overlapping-session-windows",
    "boundary-crossing",
    "outside-turn-windows",
    "outside-execution",
    "unknown-context",
    "capture-loss-or-unknown",
];

/// Reported transport loss only; zero does not establish capture completeness.
#[derive(Clone, Copy)]
pub(crate) enum CaptureLoss {
    NoneReported,
    Reported,
    Unknown,
}

/// A primary-turn phase is an accounting context, not a causal or task owner.
pub(crate) struct PhaseTaskCounter {
    timeline: super::turns::ContextTimeline,
    domain: String,
    sessions: WindowIndex<TurnId>,
    incomplete_sessions: bool,
    observed: u64,
    phases: [u64; PHASE_NAMES.len()],
    generations: BTreeMap<ProcessGeneration, [u64; PHASE_NAMES.len()]>,
    unknown_identity: u64,
    unretained: u64,
    overflowed: bool,
    partition_turns: BTreeMap<TurnId, u64>,
    partition_unknown: [u64; TURN_PARTITION_UNKNOWN.len()],
}

impl PhaseTaskCounter {
    pub(crate) fn new(
        boundaries: &super::turns::Boundaries,
        sessions: &super::turns::SessionTimeline,
        execution: Option<&super::turns::EdgeAttributionEnvelope>,
    ) -> Option<Self> {
        let windows = sessions.observed_temporal_windows(boundaries).ok()?;
        if windows.len() > MAX_WINDOWS {
            return None;
        }
        Some(Self {
            timeline: super::turns::ContextTimeline::new(boundaries, execution.cloned())?,
            domain: boundaries.clock_domain.clone(),
            sessions: WindowIndex::new(windows.into_iter().map(|w| (w.interval, w.id)).collect()),
            incomplete_sessions: sessions.incomplete_sessions(),
            observed: 0,
            phases: [0; PHASE_NAMES.len()],
            generations: BTreeMap::new(),
            unknown_identity: 0,
            unretained: 0,
            overflowed: false,
            partition_turns: BTreeMap::new(),
            partition_unknown: [0; TURN_PARTITION_UNKNOWN.len()],
        })
    }

    pub(crate) fn observe(&mut self, start: Option<u64>, end: Option<u64>, task: Option<Task>) {
        let phase = start
            .zip(end)
            .filter(|(start, end)| *start > 0 && start < end)
            .map(|(start, end)| {
                let context = self.timeline.classify(&self.domain, start, end);
                let session = self.sessions.classify(Interval { start, end });
                if self.incomplete_sessions
                    || matches!(
                        session,
                        Association::Unattributed(Unattributed::OverlappingWindows)
                    )
                {
                    "session-uncertain"
                } else if matches!(session, Association::Unattributed(Unattributed::Boundary)) {
                    "boundary-crossing"
                } else if matches!(session, Association::Associated(id) if id.session != 1) {
                    "session-uncertain"
                } else {
                    match context.phase {
                        "execution-boundary-crossing" => "boundary-crossing",
                        name if PHASE_NAMES.contains(&name) => name,
                        _ => "unknown",
                    }
                }
            })
            .unwrap_or("unknown");
        let index = PHASE_NAMES
            .iter()
            .position(|name| *name == phase)
            .unwrap_or(PHASE_NAMES.len() - 1);
        let Some(observed) = self.observed.checked_add(1) else {
            self.overflowed = true;
            return;
        };
        self.observed = observed;
        self.phases[index] += 1;

        // Partition retained observations exactly once. A task generation is
        // only an observed identity, not proof of ancestry or causal ownership.
        let interval = start
            .zip(end)
            .filter(|(start, end)| *start > 0 && start < end);
        let partition = match interval {
            None => Err(0),
            Some(_) if task.is_none_or(|task| !task.valid()) => Err(1),
            Some(_) if self.incomplete_sessions => Err(2),
            Some((start, end)) => {
                let context = self.timeline.classify(&self.domain, start, end);
                match self.sessions.classify(Interval { start, end }) {
                    Association::Unattributed(Unattributed::OverlappingWindows) => Err(3),
                    Association::Unattributed(Unattributed::Boundary) => Err(4),
                    _ if matches!(
                        context.phase,
                        "boundary-crossing" | "execution-boundary-crossing"
                    ) =>
                    {
                        Err(4)
                    }
                    _ if context.phase == "outside-execution" => Err(6),
                    Association::Associated(turn) => Ok(turn),
                    Association::Unattributed(Unattributed::NoWindow) => Err(5),
                    Association::Unattributed(_) => Err(7),
                }
            }
        };
        match partition {
            Ok(turn) => *self.partition_turns.entry(turn).or_default() += 1,
            Err(reason) => self.partition_unknown[reason] += 1,
        }
        let Some(task) = task.filter(|task| task.valid()) else {
            self.unknown_identity += 1;
            return;
        };
        let key = ProcessGeneration {
            pid: task.tgid,
            start_boottime_ns: task.leader_start_boottime_ns,
        };
        if !self.generations.contains_key(&key) && self.generations.len() >= MAX_PROCESS_GENERATIONS
        {
            self.unretained += 1;
            return;
        }
        let counts = self
            .generations
            .entry(key)
            .or_insert([0; PHASE_NAMES.len()]);
        counts[index] += 1;
    }

    pub(crate) fn document(&self) -> serde_json::Value {
        if self.overflowed {
            return serde_json::json!({"schema_version":1,"status":"unavailable",
                "reason":"phase accounting overflow"});
        }
        let phases = |counts: &[u64; PHASE_NAMES.len()]| -> BTreeMap<&str, u64> {
            PHASE_NAMES.into_iter().zip(*counts).collect()
        };
        let rows: Vec<_> = self.generations.iter().map(|(key, counts)| serde_json::json!({
            "pid":key.pid, "process_start_boottime_ns":key.start_boottime_ns, "phases":phases(counts)
        })).collect();
        serde_json::json!({"schema_version":1,"status":"temporal-accounting",
            "scope":"retained primary-session phase context by observed process generation; not causal ownership",
            "causal_ownership":"unknown", "session_scope":"primary-session",
            "incomplete_sessions":self.incomplete_sessions, "observed":self.observed,
            "phases":phases(&self.phases), "unknown_identity":self.unknown_identity,
            "unretained_generation_events":self.unretained, "generations":rows})
    }

    pub(crate) fn partition_document(&self, loss: CaptureLoss) -> serde_json::Value {
        if self.overflowed {
            return serde_json::json!({"schema_version":1,"status":"unavailable",
                "reason":"turn observation accounting overflow"});
        }
        let (quality, retain) = match loss {
            CaptureLoss::NoneReported => ("no-reported-loss", true),
            CaptureLoss::Reported => ("reported-loss", false),
            CaptureLoss::Unknown => ("loss-unknown", false),
        };
        let mut unknown = self.partition_unknown;
        if !retain {
            unknown[8] = self.partition_turns.values().copied().sum();
        }
        let rows: Vec<_> = self.partition_turns.iter().filter(|_| retain).map(|(turn, count)| {
            serde_json::json!({"session":turn.session,"turn":turn.turn,"events":count})
        }).collect();
        let unknown: BTreeMap<_, _> = TURN_PARTITION_UNKNOWN.into_iter().zip(unknown).collect();
        serde_json::json!({"schema_version":1,"status":"temporal-partition",
            "scope":"retained agent-tree intervals; unique session timing and recorded task generation are not causal ownership or complete coverage",
            "capture_loss":quality,"observed":self.observed,"by_session_turn":rows,
            "unknown":unknown})
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ProcessGeneration {
    pid: u32,
    start_boottime_ns: u64,
}

#[derive(Default)]
struct ProcessCounts {
    observed: u64,
    outside: u64,
    other: u64,
    turns: BTreeMap<TurnId, u64>,
    root_witness: bool,
}

#[derive(Default)]
struct ProcessObservations {
    generations: BTreeMap<ProcessGeneration, ProcessCounts>,
    associations: usize,
    unknown_identity: u64,
    unretained: u64,
    root_pid_generations: std::collections::BTreeSet<u64>,
}

impl ProcessObservations {
    fn observe(
        &mut self,
        task: Option<Task>,
        root: Option<super::ProcessIdentity>,
        hz: Option<u64>,
        association: Association<TurnId>,
    ) {
        let Some(task) = task.filter(|task| task.valid()) else {
            self.unknown_identity += 1;
            return;
        };
        let key = ProcessGeneration {
            pid: task.tgid,
            start_boottime_ns: task.leader_start_boottime_ns,
        };
        if root.is_some_and(|root| root.pid == task.tgid) && self.root_pid_generations.len() < 2 {
            self.root_pid_generations
                .insert(task.leader_start_boottime_ns);
        }
        if !self.generations.contains_key(&key) && self.generations.len() >= MAX_PROCESS_GENERATIONS
        {
            self.unretained += 1;
            return;
        }
        let entry = self.generations.entry(key).or_default();
        entry.observed += 1;
        if task.tid == task.tgid
            && root.is_some_and(|root| root.pid == task.tgid)
            && let (Some(root), Some(hz)) = (root, hz.filter(|hz| *hz != 0))
            && u128::from(task.leader_start_boottime_ns) * u128::from(hz) / 1_000_000_000
                == u128::from(root.start_time_ticks)
        {
            entry.root_witness = true;
        }
        match association {
            Association::Associated(turn) => {
                if !entry.turns.contains_key(&turn)
                    && self.associations == MAX_PROCESS_TURN_ASSOCIATIONS
                {
                    entry.other += 1;
                } else {
                    if !entry.turns.contains_key(&turn) {
                        self.associations += 1;
                    }
                    *entry.turns.entry(turn).or_default() += 1;
                }
            }
            Association::Unattributed(Unattributed::NoWindow) => entry.outside += 1,
            _ => entry.other += 1,
        }
    }

    fn document(&self) -> serde_json::Value {
        let root_count = self
            .generations
            .values()
            .filter(|entry| entry.root_witness)
            .count();
        let rows: Vec<_> = self
            .generations
            .iter()
            .map(|(key, entry)| {
                let turns: Vec<_> = entry.turns.iter().map(|(id, count)|
                serde_json::json!({"session":id.session,"turn":id.turn,"events":count})).collect();
                serde_json::json!({"pid":key.pid,"process_start_boottime_ns":key.start_boottime_ns,
                "role":if entry.root_witness && root_count == 1 && self.root_pid_generations.len() == 1 && self.unretained == 0 && self.unknown_identity == 0 {
                    "capture-root-tick-match"
                } else { "unknown" },
                "events":entry.observed,"outside_observed_windows":entry.outside,
                "other_or_unretained":entry.other,"by_session_turn":turns})
            })
            .collect();
        serde_json::json!({"schema_version":1,"status":"observed-partial",
            "scope":"same captured process generation; tick-matched root is not an authenticated or causal identity",
            "capture_and_ancestry":"unqualified","causal_ownership":"unknown",
            "limits":{"generations":MAX_PROCESS_GENERATIONS,"turn_associations":MAX_PROCESS_TURN_ASSOCIATIONS},
            "unknown_identity":self.unknown_identity,"unretained_generation_events":self.unretained,
            "root_identity_ambiguous":root_count != 1 || self.root_pid_generations.len() != 1 || self.unretained != 0 || self.unknown_identity != 0,
            "generations":rows})
    }
}

impl SessionCounter {
    pub(crate) fn new(
        boundaries: &super::turns::Boundaries,
        sessions: &super::turns::SessionTimeline,
    ) -> Result<Self, String> {
        boundaries.validate(Some(boundaries.total_turns))?;
        let windows = sessions.observed_temporal_windows(boundaries)?;
        if windows.len() > MAX_WINDOWS {
            return Err("session turn windows exceed the observation bound".into());
        }
        Ok(Self {
            session_source: sessions.temporal_source().to_owned(),
            windows: WindowIndex::new(
                windows
                    .into_iter()
                    .map(|turn| (turn.interval, turn.id))
                    .collect(),
            ),
            counts: BTreeMap::new(),
            hook_counts: BTreeMap::new(),
            observed: 0,
            outside: 0,
            boundary: 0,
            ambiguous: 0,
            invalid: 0,
            incomplete_session_uncertain: 0,
            incomplete_sessions: sessions.incomplete_sessions(),
            process: ProcessObservations::default(),
        })
    }

    pub(crate) fn observe(&mut self, start: Option<u64>, end: Option<u64>) {
        self.observe_hook(start, end, None);
    }

    pub(crate) fn observe_hook(&mut self, start: Option<u64>, end: Option<u64>, hook: Option<u16>) {
        self.observe_process(start, end, hook, None, None, None);
    }

    pub(crate) fn observe_process(
        &mut self,
        start: Option<u64>,
        end: Option<u64>,
        hook: Option<u16>,
        task: Option<Task>,
        root: Option<super::ProcessIdentity>,
        hz: Option<u64>,
    ) {
        self.observed += 1;
        let Some((start, end)) = start.zip(end).filter(|(start, end)| start < end) else {
            self.invalid += 1;
            self.process.observe(
                task,
                root,
                hz,
                Association::Unattributed(Unattributed::InvalidInterval),
            );
            return;
        };
        let association = self.windows.classify(Interval { start, end });
        self.process.observe(
            task,
            root,
            hz,
            if self.incomplete_sessions && matches!(association, Association::Associated(_)) {
                Association::Unattributed(Unattributed::OverlappingWindows)
            } else {
                association
            },
        );
        match association {
            Association::Associated(_) if self.incomplete_sessions => {
                self.incomplete_session_uncertain += 1
            }
            Association::Associated(turn) => {
                *self.counts.entry(turn).or_default() += 1;
                if let Some(hook) = hook {
                    *self.hook_counts.entry((turn, hook)).or_default() += 1;
                }
            }
            Association::Unattributed(Unattributed::NoWindow) => self.outside += 1,
            Association::Unattributed(Unattributed::Boundary) => self.boundary += 1,
            Association::Unattributed(Unattributed::OverlappingWindows) => self.ambiguous += 1,
            Association::Unattributed(_) => self.invalid += 1,
        }
    }

    pub(crate) fn document(&self, collector: &str) -> serde_json::Value {
        let counts: Vec<_> = self.counts.iter().map(|(turn, count)| {
            let hooks: Vec<_> = self.hook_counts.range((*turn, 0)..=(*turn, u16::MAX))
                .map(|((_, hook), count)| serde_json::json!({"hook_id":hook,"events":count}))
                .collect();
            serde_json::json!({"session":turn.session,"turn":turn.turn,"events":count,"hooks":hooks})
        }).collect();
        serde_json::json!({
            "schema_version":1,"collector":collector,"status":"temporal-observation",
            "scope":"captured hook intervals; temporal overlap is not causal ownership",
            "quality":"capture and lifecycle completeness are not established; consult collector evidence",
            "window_scope":"unique only among completed observed session windows; missing sessions remain unknown",
            "incomplete_sessions":self.incomplete_sessions,
            "session_source":self.session_source,
            "observed":self.observed,"by_session_turn":counts,
            "outside_observed_windows":self.outside,"boundary":self.boundary,
            "overlapping_windows":self.ambiguous,"invalid_clock_or_interval":self.invalid,
            "incomplete_session_uncertain":self.incomplete_session_uncertain,
        })
    }

    pub(crate) fn process_document(&self) -> serde_json::Value {
        let process = self.process.document();
        if serde_json::to_vec(&process).is_ok_and(|bytes| bytes.len() <= 128 * 1024) {
            process
        } else {
            serde_json::json!({"schema_version":1,"status":"unavailable",
                "reason":"process summary size limit exceeded"})
        }
    }
}

#[cfg(test)]
fn classify_windows<T: Copy>(
    event: Interval,
    windows: impl Iterator<Item = (Interval, T)>,
) -> Association<T> {
    let mut intersecting = windows.filter(|(window, _)| window.intersects(event));
    let Some((window, id)) = intersecting.next() else {
        return Association::Unattributed(Unattributed::NoWindow);
    };
    if intersecting.next().is_some() {
        return Association::Unattributed(Unattributed::OverlappingWindows);
    }
    if window.strictly_contains(event) {
        Association::Associated(id)
    } else {
        Association::Unattributed(Unattributed::Boundary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_evidence_distinguishes_pid_generations_and_reports_bounds() {
        let task = |birth| LifecycleTask {
            tgid: 42,
            tid: 42,
            start_ticks: 1,
            task_start_boottime_ns: Some(birth),
            process_start_boottime_ns: Some(birth),
        };
        let mut evidence = LifecycleEvidence::default();
        evidence.observe(LifecycleRecord::Fork {
            parent: task(10),
            child: task(20),
            timestamp_kernel_monotonic_ns: 30,
        });
        evidence.observe(LifecycleRecord::Exit {
            task: task(20),
            timestamp_kernel_monotonic_ns: 40,
        });
        evidence.observe(LifecycleRecord::Fork {
            parent: task(10),
            child: task(50),
            timestamp_kernel_monotonic_ns: 60,
        });
        for _ in 0..MAX_LIFECYCLE_RECORDS {
            evidence.observe(LifecycleRecord::Exit {
                task: LifecycleTask {
                    process_start_boottime_ns: None,
                    ..task(50)
                },
                timestamp_kernel_monotonic_ns: 70,
            });
        }
        evidence.add_unretained_exits(2);
        let document = evidence.document(serde_json::json!({"transport_losses":[0,1]}));
        assert_eq!(
            document["records"][0]["child"]["task_start_boottime_ns"],
            20
        );
        assert_eq!(
            document["records"][1]["child"]["task_start_boottime_ns"],
            50
        );
        assert_eq!(
            document["missing_generation_records"],
            MAX_LIFECYCLE_RECORDS
        );
        assert_eq!(document["unretained_exits"], 131);
        assert_eq!(document["exec_events"], "unavailable");
        assert_eq!(document["causal_ownership"], "unknown");
        assert_eq!(document["quality"]["transport_losses"][1], 1);
    }

    #[test]
    fn lifecycle_diagnostic_balances_high_volume_and_reports_per_kind_loss() {
        let task = LifecycleTask {
            tgid: 1,
            tid: 1,
            start_ticks: 1,
            task_start_boottime_ns: Some(1),
            process_start_boottime_ns: Some(1),
        };
        let mut evidence = LifecycleEvidence::default();
        for index in 0..10_000 {
            evidence.observe(LifecycleRecord::Fork {
                parent: task,
                child: task,
                timestamp_kernel_monotonic_ns: index + 1,
            });
        }
        for index in 0..400 {
            evidence.observe(LifecycleRecord::Exit {
                task,
                timestamp_kernel_monotonic_ns: index + 1,
            });
        }
        let document = evidence.document(serde_json::json!({"transport_losses":[1]}));
        let rows = document["records"].as_array().unwrap();
        assert_eq!(rows.len(), 256);
        assert_eq!(rows.iter().filter(|row| row["kind"] == "fork").count(), 128);
        assert_eq!(rows.iter().filter(|row| row["kind"] == "exit").count(), 128);
        assert_eq!(document["unretained_forks"], 9_872);
        assert_eq!(document["unretained_exits"], 272);
        assert_eq!(document["status"], "unverified-diagnostic");
        assert_eq!(document["join_qualification"], "unavailable");

        let mut interleaved = LifecycleEvidence::default();
        for index in 0..400 {
            interleaved.observe(LifecycleRecord::Fork {
                parent: task,
                child: task,
                timestamp_kernel_monotonic_ns: 2 * index + 1,
            });
            interleaved.observe(LifecycleRecord::Exit {
                task,
                timestamp_kernel_monotonic_ns: 2 * index + 2,
            });
        }
        let other = interleaved.document(serde_json::json!({}));
        assert_eq!(other["records"].as_array().unwrap().len(), 256);
        assert_eq!(other["unretained_forks"], 272);
        assert_eq!(other["unretained_exits"], 272);
        assert_eq!(other["records"][127]["kind"], "fork");
        assert_eq!(other["records"][128]["kind"], "exit");
    }

    #[test]
    fn process_generation_observations_keep_reuse_unknown_and_bound_coverage() {
        let root = super::super::ProcessIdentity {
            pid: 7,
            start_time_ticks: 100,
        };
        let task = Task::from_parts(7, 7, 1_000_000_000, 1_000_000_000).unwrap();
        let child = Task::from_parts(8, 8, 1_100_000_000, 1_100_000_000).unwrap();
        let turn = TurnId {
            session: 1,
            turn: 1,
        };
        let mut counts = ProcessObservations::default();
        counts.observe(
            Some(task),
            Some(root),
            Some(100),
            Association::Associated(turn),
        );
        counts.observe(
            Some(task),
            Some(root),
            Some(100),
            Association::Unattributed(Unattributed::NoWindow),
        );
        counts.observe(
            Some(child),
            Some(root),
            Some(100),
            Association::Associated(turn),
        );
        let doc = counts.document();
        assert_eq!(doc["unknown_identity"], 0);
        assert_eq!(doc["generations"][0]["role"], "capture-root-tick-match");
        assert_eq!(doc["generations"][0]["outside_observed_windows"], 1);
        assert_eq!(doc["generations"][0]["by_session_turn"][0]["events"], 1);
        assert_eq!(doc["generations"][1]["role"], "unknown");
        assert_eq!(doc["causal_ownership"], "unknown");

        counts.observe(
            None,
            Some(root),
            Some(100),
            Association::Unattributed(Unattributed::NoWindow),
        );
        assert_eq!(counts.document()["generations"][0]["role"], "unknown");

        let same_tick_reuse = Task::from_parts(7, 7, 1_000_000_001, 1_000_000_001).unwrap();
        counts.observe(
            Some(same_tick_reuse),
            Some(root),
            Some(100),
            Association::Associated(turn),
        );
        let doc = counts.document();
        assert_eq!(doc["root_identity_ambiguous"], true);
        assert!(
            doc["generations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["role"] == "unknown")
        );

        for i in 0..MAX_PROCESS_GENERATIONS {
            let task = Task::from_parts(
                1000 + i as u32,
                1000 + i as u32,
                10 + i as u64,
                10 + i as u64,
            )
            .unwrap();
            counts.observe(Some(task), None, None, Association::Associated(turn));
        }
        let doc = counts.document();
        assert_eq!(
            doc["generations"].as_array().unwrap().len(),
            MAX_PROCESS_GENERATIONS
        );
        assert_eq!(doc["unretained_generation_events"], 3);
    }

    #[test]
    fn process_root_generation_is_unknown_when_only_thread_has_different_generation() {
        let root = super::super::ProcessIdentity {
            pid: 7,
            start_time_ticks: 100,
        };
        let leader = Task::from_parts(7, 7, 1_000_000_000, 1_000_000_000).unwrap();
        let other_thread = Task::from_parts(7, 8, 1_000_000_001, 1_200_000_000).unwrap();
        let mut counts = ProcessObservations::default();
        for task in [leader, other_thread] {
            counts.observe(
                Some(task),
                Some(root),
                Some(100),
                Association::Unattributed(Unattributed::NoWindow),
            );
        }
        let document = counts.document();
        assert_eq!(document["root_identity_ambiguous"], true);
        assert!(
            document["generations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["role"] == "unknown")
        );
    }

    #[test]
    fn process_task_identity_requires_both_consistent_generations() {
        for value in [
            serde_json::json!({"pid":1,"tid":1,"start_boottime_ns":1}),
            serde_json::json!({"pid":1,"tid":1,"start_boottime_ns":1,"process_start_boottime_ns":2}),
            serde_json::json!({"pid":0,"tid":1,"start_boottime_ns":1,"process_start_boottime_ns":2}),
        ] {
            assert!(Task::from_actor(&value).is_none());
        }
    }

    #[test]
    fn process_observation_bounds_turn_associations_without_dropping_counts() {
        let task = Task::from_parts(7, 7, 1, 1).unwrap();
        let mut counts = ProcessObservations::default();
        for index in 1..=MAX_PROCESS_TURN_ASSOCIATIONS + 1 {
            counts.observe(
                Some(task),
                None,
                None,
                Association::Associated(TurnId {
                    session: 1,
                    turn: index as u64,
                }),
            );
        }
        let row = &counts.document()["generations"][0];
        assert_eq!(
            row["by_session_turn"].as_array().unwrap().len(),
            MAX_PROCESS_TURN_ASSOCIATIONS
        );
        assert_eq!(row["other_or_unretained"], 1);
        assert_eq!(row["events"], MAX_PROCESS_TURN_ASSOCIATIONS + 1);
    }

    #[test]
    fn process_session_counter_does_not_assign_incomplete_or_boundary_events() {
        let boundaries: super::super::turns::Boundaries =
            serde_json::from_value(serde_json::json!({
                "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":20}]
            }))
            .unwrap();
        let sessions = super::super::turns::SessionTimeline::pi_root(&boundaries);
        let mut counter = SessionCounter::new(&boundaries, &sessions).unwrap();
        let task = Task::from_parts(7, 7, 1, 1).unwrap();
        counter.observe_process(Some(11), Some(12), None, Some(task), None, None);
        counter.observe_process(Some(20), Some(21), None, Some(task), None, None);
        counter.observe_process(Some(22), Some(23), None, Some(task), None, None);
        counter.observe_process(None, None, None, None, None, None);
        let document = counter.document("apparmor");
        assert_eq!(document["observed"], 4);
        assert_eq!(document["boundary"], 1);
        assert_eq!(document["outside_observed_windows"], 1);
        assert_eq!(document["invalid_clock_or_interval"], 1);
        let process = counter.process_document();
        assert_eq!(process["generations"][0]["by_session_turn"][0]["events"], 1);
        assert_eq!(process["generations"][0]["outside_observed_windows"], 1);
        assert_eq!(process["generations"][0]["other_or_unretained"], 1);
        assert_eq!(process["unknown_identity"], 1);
    }

    #[test]
    fn phase_task_accounting_reconciles_temporal_intervals_and_generations() {
        let boundaries: super::super::turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":30,"end_ns":40}]
        })).unwrap();
        let sessions = super::super::turns::SessionTimeline::pi_root(&boundaries);
        let mut phases = PhaseTaskCounter::new(&boundaries, &sessions, None).unwrap();
        let first = Task::from_parts(7, 7, 1, 1).unwrap();
        let reused = Task::from_parts(7, 7, 2, 2).unwrap();
        for (start, end, task) in [
            (Some(1), Some(2), Some(first)),
            (Some(11), Some(12), Some(first)),
            (Some(20), Some(21), Some(first)),
            (Some(22), Some(23), Some(reused)),
            (Some(41), Some(42), Some(reused)),
            (None, None, None),
        ] {
            phases.observe(start, end, task);
        }
        let doc = phases.document();
        assert_eq!(doc["observed"], 6);
        assert_eq!(doc["phases"]["before-first-turn"], 1);
        assert_eq!(doc["phases"]["turn"], 1);
        assert_eq!(doc["phases"]["boundary-crossing"], 1);
        assert_eq!(doc["phases"]["inter-turn"], 1);
        assert_eq!(doc["phases"]["after-last-turn"], 1);
        assert_eq!(doc["phases"]["unknown"], 1);
        assert_eq!(doc["unknown_identity"], 1);
        assert_eq!(doc["generations"].as_array().unwrap().len(), 2);
        assert_eq!(doc["causal_ownership"], "unknown");
        phases.observed = u64::MAX;
        phases.observe(Some(11), Some(12), Some(first));
        assert_eq!(phases.document()["status"], "unavailable");
    }

    #[test]
    fn phase_task_accounting_bounds_generations_and_preserves_incomplete_uncertainty() {
        let boundaries: super::super::turns::Boundaries =
            serde_json::from_value(serde_json::json!({
                "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":20}]
            }))
            .unwrap();
        let sessions: super::super::turns::SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"pi-extension-turn-end-v1","clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"sessions":[
                {"id":1,"parent":null,"completed":true,"turns":[{"index":1,"start_ns":10,"end_ns":20}]},
                {"id":2,"parent":1,"completed":false,"turns":[]}
            ]
        })).unwrap();
        let mut phases = PhaseTaskCounter::new(&boundaries, &sessions, None).unwrap();
        for pid in 1..=MAX_PROCESS_GENERATIONS as u32 + 1 {
            phases.observe(Some(11), Some(12), Task::from_parts(pid, pid, 1, 1));
        }
        let doc = phases.document();
        assert_eq!(
            doc["phases"]["session-uncertain"],
            MAX_PROCESS_GENERATIONS + 1
        );
        assert_eq!(
            doc["generations"].as_array().unwrap().len(),
            MAX_PROCESS_GENERATIONS
        );
        assert_eq!(doc["unretained_generation_events"], 1);
    }

    #[test]
    fn phase_task_accounting_keeps_delegation_and_execution_edges_distinct() {
        let boundaries: super::super::turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":30,"end_ns":40}]
        })).unwrap();
        let sessions: super::super::turns::SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"opencode-step-finish-v1","clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"sessions":[
                {"id":1,"parent":null,"completed":true,"turns":[
                    {"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":30,"end_ns":40}]},
                {"id":2,"parent":1,"completed":true,"turns":[
                    {"index":1,"start_ns":12,"end_ns":16},{"index":2,"start_ns":22,"end_ns":25}]}
            ]
        })).unwrap();
        let execution = super::super::turns::EdgeAttributionEnvelope {
            source: "asb-controller-execution-phase-v1".into(),
            start_ns: 5,
            end_ns: 50,
        };
        let mut phases = PhaseTaskCounter::new(&boundaries, &sessions, Some(&execution)).unwrap();
        let task = Task::from_parts(7, 7, 1, 1);
        for (start, end) in [
            (1, 2),
            (4, 6),
            (6, 7),
            (13, 14),
            (17, 18),
            (23, 24),
            (26, 27),
            (41, 42),
            (51, 52),
        ] {
            phases.observe(Some(start), Some(end), task);
        }
        let doc = phases.document();
        assert_eq!(doc["observed"], 9);
        assert_eq!(doc["phases"]["outside-execution"], 2);
        assert_eq!(doc["phases"]["boundary-crossing"], 1);
        assert_eq!(doc["phases"]["startup"], 1);
        assert_eq!(doc["phases"]["session-uncertain"], 2);
        assert_eq!(doc["phases"]["turn"], 1);
        assert_eq!(doc["phases"]["inter-turn"], 1);
        assert_eq!(doc["phases"]["teardown"], 1);
        assert_eq!(doc["causal_ownership"], "unknown");
    }

    #[test]
    fn turn_observation_partition_is_generic_conservative_and_count_conserving() {
        let boundaries: super::super::turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":30,"end_ns":40}]
        })).unwrap();
        for source in ["pi-extension-turn-end-v1", "opencode-step-finish-v1"] {
            let sessions: super::super::turns::SessionTimeline = serde_json::from_value(serde_json::json!({
                "schema_version":1,"source":source,"clock":"CLOCK_MONOTONIC",
                "clock_domain":"a".repeat(64),"sessions":[
                    {"id":1,"parent":null,"completed":true,"turns":[
                        {"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":30,"end_ns":40}]},
                    {"id":2,"parent":1,"completed":true,"turns":[
                        {"index":1,"start_ns":12,"end_ns":16},{"index":2,"start_ns":22,"end_ns":25}]}
                ]
            })).unwrap();
            let execution = super::super::turns::EdgeAttributionEnvelope {
                source: "asb-controller-execution-phase-v1".into(),
                start_ns: 5,
                end_ns: 50,
            };
            let mut counter =
                PhaseTaskCounter::new(&boundaries, &sessions, Some(&execution)).unwrap();
            let first = Task::from_parts(7, 7, 1, 1);
            let reused = Task::from_parts(7, 7, 2, 2);
            for (start, end, task) in [
                (Some(17), Some(18), first),  // uniquely observed root turn
                (Some(23), Some(24), reused), // uniquely observed delegated turn
                (Some(13), Some(14), first),  // overlapping sessions
                (Some(19), Some(21), first),  // crossing
                (Some(17), Some(18), None),   // missing generation
                (Some(6), Some(7), first),    // startup
                (Some(41), Some(42), first),  // teardown
                (Some(51), Some(52), first),  // outside execution
                (None, None, first),          // clock unavailable
            ] {
                counter.observe(start, end, task);
            }
            let doc = counter.partition_document(CaptureLoss::NoneReported);
            assert_eq!(doc["observed"], 9);
            assert_eq!(doc["by_session_turn"].as_array().unwrap().len(), 2);
            assert_eq!(doc["unknown"]["overlapping-session-windows"], 1);
            assert_eq!(doc["unknown"]["boundary-crossing"], 1);
            assert_eq!(doc["unknown"]["missing-task-generation"], 1);
            assert_eq!(doc["unknown"]["outside-turn-windows"], 2);
            assert_eq!(doc["unknown"]["outside-execution"], 1);
            assert_eq!(doc["unknown"]["invalid-clock-or-interval"], 1);
            for loss in [CaptureLoss::Reported, CaptureLoss::Unknown] {
                let doc = counter.partition_document(loss);
                assert!(doc["by_session_turn"].as_array().unwrap().is_empty());
                assert_eq!(doc["unknown"]["capture-loss-or-unknown"], 2);
            }
        }
    }

    #[test]
    fn turn_observation_partition_does_not_assign_incomplete_sessions() {
        let boundaries: super::super::turns::Boundaries =
            serde_json::from_value(serde_json::json!({
                "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":20}]
            }))
            .unwrap();
        let sessions: super::super::turns::SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"pi-extension-turn-end-v1","clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"sessions":[
                {"id":1,"parent":null,"completed":true,"turns":[{"index":1,"start_ns":10,"end_ns":20}]},
                {"id":2,"parent":1,"completed":false,"turns":[]}
            ]
        })).unwrap();
        let mut counter = PhaseTaskCounter::new(&boundaries, &sessions, None).unwrap();
        counter.observe(Some(11), Some(12), Task::from_parts(7, 7, 1, 1));
        let doc = counter.partition_document(CaptureLoss::NoneReported);
        assert_eq!(doc["unknown"]["incomplete-session"], 1);
        assert!(doc["by_session_turn"].as_array().unwrap().is_empty());
    }

    fn random(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        *seed
    }

    const ATTEMPT: Attempt = Attempt([1; 16]);
    const CLOCK: Clock = Clock([2; 16]);
    const TURN: TurnId = TurnId {
        session: 1,
        turn: 1,
    };
    const TASK: Task = Task {
        tgid: 100,
        tid: 101,
        leader_start_boottime_ns: 10,
        task_start_boottime_ns: 11,
    };

    fn turn() -> TurnWindow {
        TurnWindow {
            id: TURN,
            interval: Interval {
                start: 10,
                end: 100,
            },
        }
    }

    fn operation() -> ApplyOperation {
        let begin = Marker {
            attempt: ATTEMPT,
            clock: CLOCK,
            ordinal: 0,
            sequence: 2,
            task: TASK,
            timestamp: 30,
            phase: MarkerPhase::Begin,
        };
        ApplyOperation {
            turn: TURN,
            operation: 1,
            begin,
            end: Marker {
                timestamp: 40,
                phase: MarkerPhase::Completed,
                ..begin
            },
            capture: EvidenceStatus::Complete,
            lifecycle: EvidenceStatus::Complete,
            marker_completeness: MarkerCompleteness::Verified,
        }
    }

    fn event(scope: Scope, start: u64, end: u64) -> Event {
        Event {
            attempt: ATTEMPT,
            clock: CLOCK,
            interval: Interval { start, end },
            task: Some(TASK),
            scope,
            capture: EvidenceStatus::Complete,
            lifecycle: EvidenceStatus::Complete,
        }
    }

    fn classifier(turns: Vec<TurnWindow>, ops: Vec<ApplyOperation>) -> Classifier {
        Classifier::new(ATTEMPT, CLOCK, turns, ops).unwrap()
    }

    #[test]
    fn associations_are_distinct_and_adapter_neutral() {
        for session in [1, 2] {
            // Pi and OpenCode can use independent session IDs.
            let id = TurnId { session, turn: 1 };
            let mut t = turn();
            t.id = id;
            let mut op = operation();
            op.turn = id;
            let c = classifier(vec![t], vec![op]);
            assert_eq!(
                c.classify(event(Scope::Agent, 32, 33)),
                Classification {
                    temporal: Association::Associated(TemporalObservation {
                        turn: id,
                        capture: EvidenceStatus::Complete,
                        lifecycle: EvidenceStatus::Complete,
                    }),
                    supervisor_apply: Association::Unattributed(Unattributed::NotApplicable),
                }
            );
            assert_eq!(
                c.classify(event(Scope::Supervisor, 32, 33)),
                Classification {
                    temporal: Association::Unattributed(Unattributed::NotApplicable),
                    supervisor_apply: Association::Associated(ApplyObservation {
                        turn: id,
                        operation: 1,
                        ordinal: 0,
                        sequence: 2,
                        marker_capture: EvidenceStatus::Complete,
                        marker_lifecycle: EvidenceStatus::Complete,
                        event_capture: EvidenceStatus::Complete,
                        event_lifecycle: EvidenceStatus::Complete,
                    }),
                }
            );
        }
    }

    #[test]
    fn turn_boundaries_overlap_and_late_events_are_not_assigned() {
        let c = classifier(vec![turn()], vec![operation()]);
        for (start, end, reason) in [
            (9, 9, Unattributed::NoWindow),
            (10, 11, Unattributed::Boundary),
            (99, 100, Unattributed::Boundary),
            (99, 101, Unattributed::Boundary),
            (101, 102, Unattributed::NoWindow),
        ] {
            assert_eq!(
                c.classify(event(Scope::Agent, start, end)).temporal,
                Association::Unattributed(reason)
            );
        }
        let mut other = turn();
        other.id.turn = 2;
        other.interval = Interval { start: 20, end: 35 };
        let c = classifier(vec![turn(), other], vec![]);
        // Partial overlap is also ambiguous, even if one window fully contains the event.
        assert_eq!(
            c.classify(event(Scope::Agent, 32, 36)).temporal,
            Association::Unattributed(Unattributed::OverlappingWindows)
        );
    }

    #[test]
    fn apply_requires_exact_task_generation_and_unambiguous_interval() {
        let c = classifier(vec![turn()], vec![operation()]);
        for (start, end, reason) in [
            (30, 31, Unattributed::Boundary),
            (39, 40, Unattributed::Boundary),
            (41, 42, Unattributed::NoWindow),
        ] {
            assert_eq!(
                c.classify(event(Scope::Supervisor, start, end))
                    .supervisor_apply,
                Association::Unattributed(reason)
            );
        }
        for task in [
            Task {
                task_start_boottime_ns: 12,
                ..TASK
            },
            Task {
                leader_start_boottime_ns: 12,
                ..TASK
            },
            Task { tid: 102, ..TASK },
            Task { tgid: 102, ..TASK },
        ] {
            let mut e = event(Scope::Supervisor, 32, 33);
            e.task = Some(task);
            assert_eq!(
                c.classify(e).supervisor_apply,
                Association::Unattributed(Unattributed::NoWindow)
            );
        }
        let mut op = operation();
        op.operation = 2;
        op.begin.ordinal = 1;
        op.end.ordinal = 1;
        op.begin.sequence = 3;
        op.end.sequence = 3;
        op.begin.timestamp = 25;
        op.end.timestamp = 32;
        let c = classifier(vec![turn()], vec![operation(), op]);
        assert_eq!(
            c.classify(event(Scope::Supervisor, 31, 33))
                .supervisor_apply,
            Association::Unattributed(Unattributed::OverlappingWindows)
        );
    }

    #[test]
    fn failed_apply_is_not_reported_as_success() {
        let mut op = operation();
        op.end.phase = MarkerPhase::Failed;
        let c = classifier(vec![turn()], vec![op]);
        assert_eq!(
            c.classify(event(Scope::Supervisor, 32, 33))
                .supervisor_apply,
            Association::Unattributed(Unattributed::FailedApply)
        );
    }

    #[test]
    fn missing_and_conflicting_evidence_is_never_associated() {
        let c = classifier(vec![turn()], vec![operation()]);
        let base = event(Scope::Agent, 32, 33);
        let cases = [
            (
                Event {
                    attempt: Attempt([9; 16]),
                    ..base
                },
                Unattributed::AttemptMismatch,
            ),
            (
                Event {
                    clock: Clock([9; 16]),
                    ..base
                },
                Unattributed::ClockMismatch,
            ),
            (
                Event {
                    interval: Interval { start: 33, end: 32 },
                    ..base
                },
                Unattributed::InvalidInterval,
            ),
            (Event { task: None, ..base }, Unattributed::MissingTask),
            (
                Event {
                    task: Some(Task { tid: 0, ..TASK }),
                    ..base
                },
                Unattributed::InvalidTask,
            ),
            (
                Event {
                    scope: Scope::Unknown,
                    ..base
                },
                Unattributed::UnknownScope,
            ),
        ];
        for (e, expected) in cases {
            assert_eq!(
                c.classify(e),
                Classification {
                    temporal: Association::Unattributed(expected),
                    supervisor_apply: Association::Unattributed(expected),
                }
            );
        }
    }

    #[test]
    fn temporal_and_supervisor_matches_preserve_each_partial_quality() {
        let c = classifier(vec![turn()], vec![operation()]);
        for capture in [
            EvidenceStatus::Complete,
            EvidenceStatus::Incomplete,
            EvidenceStatus::Unavailable,
        ] {
            for lifecycle in [
                EvidenceStatus::Complete,
                EvidenceStatus::Incomplete,
                EvidenceStatus::Unavailable,
            ] {
                let agent = Event {
                    capture,
                    lifecycle,
                    ..event(Scope::Agent, 32, 33)
                };
                assert_eq!(
                    c.classify(agent).temporal,
                    Association::Associated(TemporalObservation {
                        turn: TURN,
                        capture,
                        lifecycle,
                    })
                );
                let supervisor = Event {
                    scope: Scope::Supervisor,
                    ..agent
                };
                assert_eq!(
                    c.classify(supervisor).supervisor_apply,
                    Association::Associated(ApplyObservation {
                        turn: TURN,
                        operation: 1,
                        ordinal: 0,
                        sequence: 2,
                        marker_capture: EvidenceStatus::Complete,
                        marker_lifecycle: EvidenceStatus::Complete,
                        event_capture: capture,
                        event_lifecycle: lifecycle,
                    })
                );
                let boundary = Event {
                    interval: Interval { start: 10, end: 12 },
                    ..agent
                };
                assert_eq!(
                    c.classify(boundary).temporal,
                    Association::Unattributed(Unattributed::Boundary)
                );
                let missing = Event {
                    task: None,
                    ..agent
                };
                assert_eq!(
                    c.classify(missing).temporal,
                    Association::Unattributed(Unattributed::MissingTask)
                );
                let wrong_clock = Event {
                    clock: Clock([8; 16]),
                    ..agent
                };
                assert_eq!(
                    c.classify(wrong_clock).temporal,
                    Association::Unattributed(Unattributed::ClockMismatch)
                );
            }
        }
    }

    #[test]
    fn partial_marker_and_event_quality_are_independent_and_not_promoted() {
        for marker_capture in [
            EvidenceStatus::Complete,
            EvidenceStatus::Incomplete,
            EvidenceStatus::Unavailable,
        ] {
            for marker_lifecycle in [
                EvidenceStatus::Complete,
                EvidenceStatus::Incomplete,
                EvidenceStatus::Unavailable,
            ] {
                for event_capture in [
                    EvidenceStatus::Complete,
                    EvidenceStatus::Incomplete,
                    EvidenceStatus::Unavailable,
                ] {
                    for event_lifecycle in [
                        EvidenceStatus::Complete,
                        EvidenceStatus::Incomplete,
                        EvidenceStatus::Unavailable,
                    ] {
                        let op = ApplyOperation {
                            capture: marker_capture,
                            lifecycle: marker_lifecycle,
                            ..operation()
                        };
                        let c = classifier(vec![turn()], vec![op]);
                        let e = Event {
                            capture: event_capture,
                            lifecycle: event_lifecycle,
                            ..event(Scope::Supervisor, 32, 33)
                        };
                        assert_eq!(
                            c.classify(e).supervisor_apply,
                            Association::Associated(ApplyObservation {
                                turn: TURN,
                                operation: 1,
                                ordinal: 0,
                                sequence: 2,
                                marker_capture,
                                marker_lifecycle,
                                event_capture,
                                event_lifecycle,
                            })
                        );
                        assert_eq!(
                            c.classify(Event {
                                interval: Interval { start: 30, end: 33 },
                                ..e
                            })
                            .supervisor_apply,
                            Association::Unattributed(Unattributed::Boundary)
                        );
                        assert_eq!(
                            c.classify(Event {
                                task: Some(Task { tid: 102, ..TASK }),
                                ..e
                            })
                            .supervisor_apply,
                            Association::Unattributed(Unattributed::NoWindow)
                        );
                        assert_eq!(
                            c.classify(Event {
                                clock: Clock([8; 16]),
                                ..e
                            })
                            .supervisor_apply,
                            Association::Unattributed(Unattributed::ClockMismatch)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn classifier_rejects_pair_without_independent_marker_completeness() {
        let op = ApplyOperation {
            capture: EvidenceStatus::Incomplete,
            marker_completeness: MarkerCompleteness::Unavailable,
            ..operation()
        };
        let c = classifier(vec![turn()], vec![op]);
        assert_eq!(
            c.classify(event(Scope::Supervisor, 32, 33))
                .supervisor_apply,
            Association::Unattributed(Unattributed::UnverifiedMarkerCompleteness)
        );
    }

    #[test]
    fn partial_quality_does_not_hide_overlapping_turns_or_ambiguous_scope() {
        let mut other = turn();
        other.id.turn = 2;
        other.interval = Interval { start: 20, end: 35 };
        let c = classifier(vec![turn(), other], vec![]);
        let partial = Event {
            capture: EvidenceStatus::Incomplete,
            lifecycle: EvidenceStatus::Unavailable,
            ..event(Scope::Agent, 32, 33)
        };
        assert_eq!(
            c.classify(partial).temporal,
            Association::Unattributed(Unattributed::OverlappingWindows)
        );
        assert_eq!(
            c.classify(Event {
                scope: Scope::Unknown,
                ..partial
            })
            .temporal,
            Association::Unattributed(Unattributed::UnknownScope)
        );
    }

    #[test]
    fn malformed_pairs_conflicts_and_unmapped_operations_are_rejected() {
        let check = |op, error| {
            assert!(
                matches!(Classifier::new(ATTEMPT, CLOCK, vec![turn()], vec![op]), Err(e) if e == error)
            )
        };
        let mut op = operation();
        op.end.task.task_start_boottime_ns += 1;
        check(op, InputError::InvalidMarkerPair);
        let mut op = operation();
        op.end.sequence += 1;
        check(op, InputError::InvalidMarkerPair);
        let mut op = operation();
        op.begin.sequence = 1;
        op.end.sequence = 1;
        check(op, InputError::InvalidMarkerPair);
        let mut op = operation();
        op.end.phase = MarkerPhase::Begin;
        check(op, InputError::InvalidMarkerPair);
        let mut op = operation();
        op.end.timestamp = op.begin.timestamp;
        check(op, InputError::InvalidMarkerPair);
        let mut op = operation();
        op.end.attempt = Attempt([3; 16]);
        check(op, InputError::AttemptMismatch);
        let mut op = operation();
        op.end.clock = Clock([3; 16]);
        check(op, InputError::ClockMismatch);
        let mut op = operation();
        op.turn.turn = 2;
        check(op, InputError::UnknownTurn);
        assert!(matches!(
            Classifier::new(ATTEMPT, CLOCK, vec![turn(), turn()], vec![]),
            Err(InputError::DuplicateTurn)
        ));
        assert!(matches!(
            Classifier::new(ATTEMPT, CLOCK, vec![turn()], vec![operation(), operation()]),
            Err(InputError::DuplicateOperation)
        ));
        let mut op = operation();
        op.operation = 2;
        assert!(matches!(
            Classifier::new(ATTEMPT, CLOCK, vec![turn()], vec![operation(), op]),
            Err(InputError::DuplicateOrdinal)
        ));
        op.begin.ordinal = 2;
        op.end.ordinal = 2;
        assert!(matches!(
            Classifier::new(ATTEMPT, CLOCK, vec![turn()], vec![operation(), op]),
            Err(InputError::DuplicateSequence)
        ));
    }

    #[test]
    fn empty_and_bounded_inputs_are_supported() {
        let c = classifier(vec![], vec![]);
        assert_eq!(
            c.classify(event(Scope::Agent, 1, 1)).temporal,
            Association::Unattributed(Unattributed::NoWindow)
        );
        let turns = (1..=MAX_WINDOWS)
            .map(|id| TurnWindow {
                id: TurnId {
                    session: 1,
                    turn: id as u64,
                },
                interval: Interval {
                    start: id as u64 * 3,
                    end: id as u64 * 3 + 2,
                },
            })
            .collect::<Vec<_>>();
        let c = classifier(turns.clone(), vec![]);
        assert_eq!(
            c.classify(event(Scope::Agent, 4, 4)).temporal,
            Association::Associated(TemporalObservation {
                turn: TurnId {
                    session: 1,
                    turn: 1
                },
                capture: EvidenceStatus::Complete,
                lifecycle: EvidenceStatus::Complete,
            })
        );
        let mut too_many = turns;
        too_many.push(turn());
        assert!(matches!(
            Classifier::new(ATTEMPT, CLOCK, too_many, vec![]),
            Err(InputError::TooManyWindows)
        ));
    }

    #[test]
    fn index_matches_linear_reference_for_randomized_permutations() {
        let mut seed = 0x1397_5628_u64;
        for size in [0, 1, 2, 3, 7, 64, 255, 4096] {
            let mut windows = (0..size)
                .map(|index| {
                    let start = random(&mut seed) % 4096;
                    let end = start + random(&mut seed) % 100;
                    (Interval { start, end }, index)
                })
                .collect::<Vec<_>>();
            for index in (1..windows.len()).rev() {
                let other = random(&mut seed) as usize % (index + 1);
                windows.swap(index, other);
            }
            let index = WindowIndex::new(windows.clone());
            for _ in 0..5000 {
                let start = random(&mut seed) % 4200;
                let end = start + random(&mut seed) % 40;
                let event = Interval { start, end };
                assert_eq!(
                    index.classify(event),
                    classify_windows(event, windows.iter().copied()),
                    "size {size}, event {event:?}"
                );
            }
        }
        let windows = vec![
            (Interval { start: 0, end: 0 }, 1),
            (
                Interval {
                    start: u64::MAX - 1,
                    end: u64::MAX,
                },
                2,
            ),
        ];
        let index = WindowIndex::new(windows.clone());
        for event in [
            Interval { start: 0, end: 0 },
            Interval {
                start: 0,
                end: u64::MAX,
            },
            Interval {
                start: u64::MAX,
                end: u64::MAX,
            },
        ] {
            assert_eq!(
                index.classify(event),
                classify_windows(event, windows.iter().copied())
            );
        }
    }

    #[test]
    fn index_handles_600000_events_and_4096_windows() {
        let windows = (0..4096)
            .map(|id| {
                (
                    Interval {
                        start: id * 10,
                        end: id * 10 + 9,
                    },
                    id,
                )
            })
            .collect();
        let index = WindowIndex::new(windows);
        let started = std::time::Instant::now();
        let mut matched = 0;
        for i in 0..600_000 {
            let start = (i % 4096) * 10 + 1;
            if matches!(
                index.classify(Interval {
                    start,
                    end: start + 1
                }),
                Association::Associated(_)
            ) {
                matched += 1;
            }
        }
        eprintln!("600000 events / 4096 windows: {:?}", started.elapsed());
        assert_eq!(matched, 600_000);
    }
}
