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
        })
    }

    pub(crate) fn observe(&mut self, start: Option<u64>, end: Option<u64>) {
        self.observe_hook(start, end, None);
    }

    pub(crate) fn observe_hook(&mut self, start: Option<u64>, end: Option<u64>, hook: Option<u16>) {
        self.observed += 1;
        let Some((start, end)) = start.zip(end).filter(|(start, end)| start < end) else {
            self.invalid += 1;
            return;
        };
        match self.windows.classify(Interval { start, end }) {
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
