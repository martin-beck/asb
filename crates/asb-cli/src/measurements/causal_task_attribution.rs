//! Unwired, bounded operation/task join prototype; input qualification is external.
//!
//! This module neither establishes provenance nor proves capture completeness.
//! A caller must first qualify attempt, clock, operation binding, task generation,
//! explicit launch edges, exclusive execution context and ordering. Absence of a reported loss is not proof
//! that the evidence stream is complete. Results are provisional until `finish`
//! succeeds; a later loss invalidates all earlier results in the same stream.
//! Ordinary ancestry, callback timing, and reused worker threads are not launch
//! evidence. No collector, adapter, or report currently consumes this module.

use super::turn_attribution::{Attempt, Clock, Task, TurnId};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ACTIVE_OPERATIONS: usize = 4096;
const MAX_ACTIVE_TASKS: usize = 8192;
const MAX_USED_IDS: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct OperationId(pub(crate) u64);

/// Distinguishes actual agent execution from snapshot replay's effect application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutionKind {
    AgentTool,
    SupervisorApply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Operation {
    pub(crate) id: OperationId,
    pub(crate) turn: TurnId,
    pub(crate) kind: ExecutionKind,
}

/// All producers must report in a qualified common order. Sequence numbers
/// are unique, strictly increasing and start at one; timestamps can tie.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Envelope {
    pub(crate) attempt: Attempt,
    pub(crate) clock: Clock,
    pub(crate) sequence: u64,
    pub(crate) timestamp: u64,
}

/// A claim supplied by an independently qualified producer, not proof created
/// by this module. `Exclusive` must cover all synchronous and asynchronous work
/// on the exact task generation until the operation ends, including callbacks
/// already queued by earlier operations. No production producer exists yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContextWitness {
    Exclusive,
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Record {
    /// An actual execution-boundary witness, not an adapter callback.
    Begin {
        operation: Operation,
        task: Task,
        context: ContextWitness,
    },
    /// A separately witnessed, operation-specific launch, not merely a fork.
    Launch {
        operation: OperationId,
        parent: Task,
        child: Task,
        context: ContextWitness,
    },
    End {
        operation: OperationId,
        task: Task,
    },
    Exit {
        task: Task,
    },
    /// A collector or witness stream reported loss or a coverage gap.
    Loss,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unknown {
    InvalidIdentity,
    EnvelopeMismatch,
    SequenceGap,
    TimeRegression,
    Loss,
    Capacity,
    InvalidTransition,
    MissingTask,
    AmbiguousTask,
    UnqualifiedContext,
    UnresolvedTask,
    CrossesBoundary,
    Unsettled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Association {
    Witnessed(Operation),
    Unknown(Unknown),
}

#[derive(Clone, Copy)]
struct ActiveOperation {
    operation: Operation,
    initiating_task: Task,
    start: u64,
}

struct TaskState {
    operations: BTreeSet<OperationId>,
    /// Ended work may continue asynchronously on this generation until exit.
    unresolved: bool,
    context: ContextWitness,
    /// The latest membership boundary, including overlaps that have ended.
    boundary: u64,
    /// An end or exit may occur after a hook at the same timestamp; without a
    /// separate tie-break witness, earlier results at that timestamp are unsafe.
    last_event_end: Option<u64>,
}

/// Holds bounded live state and never stores hook events or published output.
pub(crate) struct Classifier {
    attempt: Attempt,
    clock: Clock,
    last_sequence: u64,
    last_timestamp: u64,
    active: BTreeMap<OperationId, ActiveOperation>,
    tasks: BTreeMap<Task, TaskState>,
    exited_tasks: BTreeSet<Task>,
    used_ids: BTreeSet<OperationId>,
    invalid: Option<Unknown>,
}

fn valid_task(task: Task) -> bool {
    task.tgid != 0
        && task.tid != 0
        && task.leader_start_boottime_ns != 0
        && task.task_start_boottime_ns != 0
        && (task.tgid != task.tid || task.leader_start_boottime_ns == task.task_start_boottime_ns)
}

impl Classifier {
    pub(crate) fn new(attempt: Attempt, clock: Clock) -> Result<Self, Unknown> {
        if attempt.0 == [0; 16] || clock.0 == [0; 16] {
            return Err(Unknown::InvalidIdentity);
        }
        Ok(Self {
            attempt,
            clock,
            last_sequence: 0,
            last_timestamp: 0,
            active: BTreeMap::new(),
            tasks: BTreeMap::new(),
            exited_tasks: BTreeSet::new(),
            used_ids: BTreeSet::new(),
            invalid: None,
        })
    }

    fn fail<T>(&mut self, reason: Unknown) -> Result<T, Unknown> {
        let reason = *self.invalid.get_or_insert(reason);
        Err(reason)
    }

    fn advance(&mut self, envelope: Envelope) -> Result<(), Unknown> {
        if let Some(reason) = self.invalid {
            return Err(reason);
        }
        if envelope.attempt != self.attempt || envelope.clock != self.clock {
            return self.fail(Unknown::EnvelopeMismatch);
        }
        if self.last_sequence.checked_add(1) != Some(envelope.sequence) {
            return self.fail(Unknown::SequenceGap);
        }
        if envelope.timestamp < self.last_timestamp {
            return self.fail(Unknown::TimeRegression);
        }
        self.last_sequence = envelope.sequence;
        self.last_timestamp = envelope.timestamp;
        Ok(())
    }

    fn tied_event(&self, task: Task, timestamp: u64) -> bool {
        self.tasks
            .get(&task)
            .is_some_and(|state| state.last_event_end == Some(timestamp))
    }

    pub(crate) fn observe(&mut self, envelope: Envelope, record: Record) -> Result<(), Unknown> {
        self.advance(envelope)?;
        match record {
            Record::Loss => self.fail(Unknown::Loss),
            Record::Begin {
                operation,
                task,
                context,
            } => {
                if !valid_task(task)
                    || operation.id.0 == 0
                    || operation.turn.session == 0
                    || operation.turn.turn == 0
                {
                    return self.fail(Unknown::InvalidIdentity);
                }
                if self.used_ids.contains(&operation.id) {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.exited_tasks.contains(&task) {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.tied_event(task, envelope.timestamp) {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.active.len() >= MAX_ACTIVE_OPERATIONS
                    || self.used_ids.len() >= MAX_USED_IDS
                    || (!self.tasks.contains_key(&task) && self.tasks.len() >= MAX_ACTIVE_TASKS)
                {
                    return self.fail(Unknown::Capacity);
                }
                self.used_ids.insert(operation.id);
                self.active.insert(
                    operation.id,
                    ActiveOperation {
                        operation,
                        initiating_task: task,
                        start: envelope.timestamp,
                    },
                );
                let state = self.tasks.entry(task).or_insert_with(|| TaskState {
                    operations: BTreeSet::new(),
                    unresolved: false,
                    context,
                    boundary: envelope.timestamp,
                    last_event_end: None,
                });
                if !state.operations.is_empty() || state.unresolved {
                    state.unresolved = true;
                }
                if state.context != context {
                    state.context = ContextWitness::Unavailable;
                }
                state.operations.insert(operation.id);
                state.boundary = envelope.timestamp;
                Ok(())
            }
            Record::Launch {
                operation,
                parent,
                child,
                context,
            } => {
                if !valid_task(parent) || !valid_task(child) || parent == child {
                    return self.fail(Unknown::InvalidIdentity);
                }
                if !self.active.contains_key(&operation)
                    || !self.tasks.get(&parent).is_some_and(|state| {
                        !state.unresolved
                            && state.context == ContextWitness::Exclusive
                            && state.operations.len() == 1
                            && state.operations.contains(&operation)
                    })
                    || self.tasks.contains_key(&child)
                    || self.exited_tasks.contains(&child)
                {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.tasks.len() >= MAX_ACTIVE_TASKS {
                    return self.fail(Unknown::Capacity);
                }
                self.tasks.insert(
                    child,
                    TaskState {
                        operations: BTreeSet::from([operation]),
                        unresolved: false,
                        context,
                        boundary: envelope.timestamp,
                        last_event_end: None,
                    },
                );
                Ok(())
            }
            Record::End { operation, task } => {
                if !self.active.get(&operation).is_some_and(|entry| {
                    entry.initiating_task == task && entry.start < envelope.timestamp
                }) {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.tasks.values().any(|state| {
                    state.operations.contains(&operation)
                        && state.last_event_end == Some(envelope.timestamp)
                }) {
                    return self.fail(Unknown::InvalidTransition);
                }
                self.active.remove(&operation);
                for state in self.tasks.values_mut() {
                    if state.operations.remove(&operation) {
                        state.boundary = envelope.timestamp;
                        state.unresolved = true;
                    }
                }
                Ok(())
            }
            Record::Exit { task } => {
                if !valid_task(task)
                    || !self.tasks.contains_key(&task)
                    || self
                        .active
                        .values()
                        .any(|entry| entry.initiating_task == task)
                {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.tied_event(task, envelope.timestamp) {
                    return self.fail(Unknown::InvalidTransition);
                }
                if self.exited_tasks.len() >= MAX_USED_IDS {
                    return self.fail(Unknown::Capacity);
                }
                self.tasks.remove(&task);
                self.exited_tasks.insert(task);
                Ok(())
            }
        }
    }

    /// The ordered input must place an event before any later task boundary,
    /// with its envelope timestamp equal to the hook exit timestamp. Equality
    /// with the immediately preceding boundary remains ambiguous.
    pub(crate) fn classify(
        &mut self,
        envelope: Envelope,
        task: Task,
        start: u64,
        end: u64,
    ) -> Association {
        if let Err(reason) = self.advance(envelope) {
            return Association::Unknown(reason);
        }
        if !valid_task(task) {
            return Association::Unknown(Unknown::InvalidIdentity);
        }
        if start >= end || end != envelope.timestamp {
            return Association::Unknown(Unknown::CrossesBoundary);
        }
        let Some(state) = self.tasks.get(&task) else {
            return Association::Unknown(Unknown::MissingTask);
        };
        if state.unresolved {
            return Association::Unknown(Unknown::UnresolvedTask);
        }
        if state.operations.len() != 1 {
            return Association::Unknown(Unknown::AmbiguousTask);
        }
        if state.context != ContextWitness::Exclusive {
            return Association::Unknown(Unknown::UnqualifiedContext);
        }
        let entry = &self.active[state.operations.first().expect("one operation")];
        if start <= entry.start || start <= state.boundary {
            return Association::Unknown(Unknown::CrossesBoundary);
        }
        let operation = entry.operation;
        self.tasks
            .get_mut(&task)
            .expect("task is retained")
            .last_event_end = Some(end);
        Association::Witnessed(operation)
    }

    /// This validates only protocol settlement, not external provenance or losslessness.
    pub(crate) fn finish(self, expected_sequence: u64) -> Result<(), Unknown> {
        if let Some(reason) = self.invalid {
            return Err(reason);
        }
        if !self.active.is_empty() || self.last_sequence != expected_sequence {
            return Err(Unknown::Unsettled);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATTEMPT: Attempt = Attempt([1; 16]);
    const CLOCK: Clock = Clock([2; 16]);

    fn task(pid: u32) -> Task {
        Task {
            tgid: pid,
            tid: pid,
            leader_start_boottime_ns: u64::from(pid),
            task_start_boottime_ns: u64::from(pid),
        }
    }
    fn operation(id: u64, turn: u64, kind: ExecutionKind) -> Operation {
        Operation {
            id: OperationId(id),
            turn: TurnId { session: 1, turn },
            kind,
        }
    }
    fn envelope(sequence: u64, timestamp: u64) -> Envelope {
        Envelope {
            attempt: ATTEMPT,
            clock: CLOCK,
            sequence,
            timestamp,
        }
    }
    fn classifier() -> Classifier {
        Classifier::new(ATTEMPT, CLOCK).unwrap()
    }

    #[test]
    fn pi_and_opencode_share_operation_and_supervisor_classification() {
        // These are protocol fixtures, not installed-agent qualification.
        for kind in [ExecutionKind::AgentTool, ExecutionKind::SupervisorApply] {
            let mut c = classifier();
            let op = operation(1, 1, kind);
            c.observe(
                envelope(1, 10),
                Record::Begin {
                    operation: op,
                    task: task(10),
                    context: ContextWitness::Exclusive,
                },
            )
            .unwrap();
            assert_eq!(
                c.classify(envelope(2, 20), task(10), 11, 20),
                Association::Witnessed(op)
            );
            c.observe(
                envelope(3, 21),
                Record::End {
                    operation: op.id,
                    task: task(10),
                },
            )
            .unwrap();
            assert_eq!(c.finish(3), Ok(()));
        }
    }

    #[test]
    fn explicit_launch_carries_operation_only_to_the_exact_child_generation() {
        let mut c = classifier();
        let op = operation(1, 1, ExecutionKind::AgentTool);
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 20),
            Record::Launch {
                operation: op.id,
                parent: task(10),
                child: task(20),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(3, 22), task(20), 19, 22),
            Association::Unknown(Unknown::CrossesBoundary)
        );
        assert_eq!(
            c.classify(envelope(4, 25), task(20), 21, 25),
            Association::Witnessed(op)
        );
        let mut reused = task(20);
        reused.leader_start_boottime_ns += 1;
        reused.task_start_boottime_ns += 1;
        assert_eq!(
            c.classify(envelope(5, 28), reused, 26, 28),
            Association::Unknown(Unknown::MissingTask)
        );
        c.observe(envelope(6, 29), Record::Exit { task: task(20) })
            .unwrap();
        c.observe(
            envelope(7, 30),
            Record::End {
                operation: op.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(c.finish(7), Ok(()));
    }

    #[test]
    fn overlapping_operations_and_events_crossing_overlap_are_unknown() {
        let mut c = classifier();
        let one = operation(1, 1, ExecutionKind::AgentTool);
        let two = operation(2, 2, ExecutionKind::AgentTool);
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: one,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 15),
            Record::Begin {
                operation: two,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(3, 17), task(10), 16, 17),
            Association::Unknown(Unknown::UnresolvedTask)
        );
        c.observe(
            envelope(4, 20),
            Record::End {
                operation: two.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(5, 25), task(10), 14, 25),
            Association::Unknown(Unknown::UnresolvedTask)
        );
        assert_eq!(
            c.classify(envelope(6, 27), task(10), 21, 27),
            Association::Unknown(Unknown::UnresolvedTask)
        );
        c.observe(
            envelope(7, 30),
            Record::End {
                operation: one.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(c.finish(7), Ok(()));
    }

    #[test]
    fn loss_invalidates_prior_provisional_results_and_missing_tail_fails_settlement() {
        let mut c = classifier();
        let op = operation(1, 1, ExecutionKind::AgentTool);
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(2, 20), task(10), 11, 20),
            Association::Witnessed(op)
        );
        assert_eq!(c.observe(envelope(3, 21), Record::Loss), Err(Unknown::Loss));
        assert_eq!(c.finish(3), Err(Unknown::Loss));
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 20),
            Record::End {
                operation: op.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(c.finish(3), Err(Unknown::Unsettled));
    }

    #[test]
    fn mismatch_gap_regression_and_invalid_launch_poison_stream() {
        let op = operation(1, 1, ExecutionKind::AgentTool);
        let mut c = classifier();
        assert_eq!(
            c.observe(
                Envelope {
                    attempt: Attempt([9; 16]),
                    ..envelope(1, 10)
                },
                Record::Begin {
                    operation: op,
                    task: task(10),
                    context: ContextWitness::Exclusive
                }
            ),
            Err(Unknown::EnvelopeMismatch)
        );
        assert_eq!(c.finish(0), Err(Unknown::EnvelopeMismatch));
        let mut c = classifier();
        assert_eq!(
            c.observe(envelope(2, 10), Record::Loss),
            Err(Unknown::SequenceGap)
        );
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.observe(envelope(2, 9), Record::Loss),
            Err(Unknown::TimeRegression)
        );
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.observe(
                envelope(2, 11),
                Record::Launch {
                    operation: op.id,
                    parent: task(99),
                    child: task(20),
                    context: ContextWitness::Exclusive
                }
            ),
            Err(Unknown::InvalidTransition)
        );
    }

    #[test]
    fn delayed_hook_and_zero_identity_cannot_be_attributed() {
        assert!(matches!(
            Classifier::new(Attempt([0; 16]), CLOCK),
            Err(Unknown::InvalidIdentity)
        ));
        assert!(matches!(
            Classifier::new(ATTEMPT, Clock([0; 16])),
            Err(Unknown::InvalidIdentity)
        ));
        let mut c = classifier();
        let op = operation(1, 1, ExecutionKind::AgentTool);
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(2, 20), task(10), 11, 19),
            Association::Unknown(Unknown::CrossesBoundary)
        );
        assert_eq!(
            c.classify(envelope(3, 21), task(0), 11, 21),
            Association::Unknown(Unknown::InvalidIdentity)
        );
        c.observe(
            envelope(4, 22),
            Record::End {
                operation: op.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(c.finish(4), Ok(()));
    }

    #[test]
    fn same_timestamp_end_or_exit_invalidates_provisional_observation() {
        let op = operation(1, 1, ExecutionKind::AgentTool);
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(2, 20), task(10), 11, 20),
            Association::Witnessed(op)
        );
        assert_eq!(
            c.observe(
                envelope(3, 20),
                Record::End {
                    operation: op.id,
                    task: task(10)
                }
            ),
            Err(Unknown::InvalidTransition)
        );
        assert_eq!(c.finish(3), Err(Unknown::InvalidTransition));

        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 12),
            Record::Launch {
                operation: op.id,
                parent: task(10),
                child: task(20),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(3, 20), task(20), 13, 20),
            Association::Witnessed(op)
        );
        assert_eq!(
            c.observe(envelope(4, 20), Record::Exit { task: task(20) }),
            Err(Unknown::InvalidTransition)
        );
    }

    #[test]
    fn child_work_after_parent_operation_end_is_not_assigned() {
        let op = operation(1, 1, ExecutionKind::AgentTool);
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 12),
            Record::Launch {
                operation: op.id,
                parent: task(10),
                child: task(20),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(3, 20),
            Record::End {
                operation: op.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(4, 25), task(20), 21, 25),
            Association::Unknown(Unknown::UnresolvedTask)
        );
        assert_eq!(c.finish(4), Ok(()));
    }

    #[test]
    fn detached_child_reuse_and_prior_scheduled_callback_remain_unresolved() {
        let first = operation(1, 1, ExecutionKind::AgentTool);
        let later = operation(2, 2, ExecutionKind::AgentTool);
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: first,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 12),
            Record::Launch {
                operation: first.id,
                parent: task(10),
                child: task(20),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(3, 20),
            Record::End {
                operation: first.id,
                task: task(10),
            },
        )
        .unwrap();
        c.observe(
            envelope(4, 25),
            Record::Begin {
                operation: later,
                task: task(20),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        // Could be a delayed callback from the previous operation.
        assert_eq!(
            c.classify(envelope(5, 30), task(20), 26, 30),
            Association::Unknown(Unknown::UnresolvedTask)
        );
        c.observe(
            envelope(6, 31),
            Record::End {
                operation: later.id,
                task: task(20),
            },
        )
        .unwrap();
        c.observe(envelope(7, 32), Record::Exit { task: task(20) })
            .unwrap();
        assert_eq!(c.finish(7), Ok(()));
    }

    #[test]
    fn exclusive_context_is_required_and_launch_cannot_upgrade_unknown_parent() {
        let op = operation(1, 1, ExecutionKind::AgentTool);
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Unavailable,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(2, 15), task(10), 11, 15),
            Association::Unknown(Unknown::UnqualifiedContext)
        );
        assert_eq!(
            c.observe(
                envelope(3, 20),
                Record::Launch {
                    operation: op.id,
                    parent: task(10),
                    child: task(20),
                    context: ContextWitness::Exclusive
                }
            ),
            Err(Unknown::InvalidTransition)
        );
        assert_eq!(c.finish(3), Err(Unknown::InvalidTransition));

        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 12),
            Record::Launch {
                operation: op.id,
                parent: task(10),
                child: task(20),
                context: ContextWitness::Unavailable,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(3, 15), task(20), 13, 15),
            Association::Unknown(Unknown::UnqualifiedContext)
        );
    }

    #[test]
    fn task_exit_clears_unresolved_state_but_a_new_generation_is_required() {
        let first = operation(1, 1, ExecutionKind::AgentTool);
        let later = operation(2, 2, ExecutionKind::AgentTool);
        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: first,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 20),
            Record::End {
                operation: first.id,
                task: task(10),
            },
        )
        .unwrap();
        c.observe(envelope(3, 21), Record::Exit { task: task(10) })
            .unwrap();
        let mut replacement = task(10);
        replacement.task_start_boottime_ns += 1;
        replacement.leader_start_boottime_ns += 1;
        c.observe(
            envelope(4, 22),
            Record::Begin {
                operation: later,
                task: replacement,
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        assert_eq!(
            c.classify(envelope(5, 25), replacement, 23, 25),
            Association::Witnessed(later)
        );
        c.observe(
            envelope(6, 30),
            Record::End {
                operation: later.id,
                task: replacement,
            },
        )
        .unwrap();
        assert_eq!(c.finish(6), Ok(()));

        let mut c = classifier();
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: first,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 20),
            Record::End {
                operation: first.id,
                task: task(10),
            },
        )
        .unwrap();
        c.observe(envelope(3, 21), Record::Exit { task: task(10) })
            .unwrap();
        assert_eq!(
            c.observe(
                envelope(4, 22),
                Record::Begin {
                    operation: later,
                    task: task(10),
                    context: ContextWitness::Exclusive
                }
            ),
            Err(Unknown::InvalidTransition)
        );
    }

    #[test]
    fn bounds_and_id_reuse_fail_closed() {
        let mut c = classifier();
        let op = operation(1, 1, ExecutionKind::AgentTool);
        c.observe(
            envelope(1, 10),
            Record::Begin {
                operation: op,
                task: task(10),
                context: ContextWitness::Exclusive,
            },
        )
        .unwrap();
        c.observe(
            envelope(2, 20),
            Record::End {
                operation: op.id,
                task: task(10),
            },
        )
        .unwrap();
        assert_eq!(
            c.observe(
                envelope(3, 30),
                Record::Begin {
                    operation: op,
                    task: task(10),
                    context: ContextWitness::Exclusive
                }
            ),
            Err(Unknown::InvalidTransition)
        );
        let mut c = classifier();
        for id in 1..=MAX_ACTIVE_OPERATIONS as u64 {
            c.observe(
                envelope(id, id),
                Record::Begin {
                    operation: operation(id, 1, ExecutionKind::AgentTool),
                    task: task(id as u32),
                    context: ContextWitness::Exclusive,
                },
            )
            .unwrap();
        }
        let id = MAX_ACTIVE_OPERATIONS as u64 + 1;
        assert_eq!(
            c.observe(
                envelope(id, id),
                Record::Begin {
                    operation: operation(id, 1, ExecutionKind::AgentTool),
                    task: task(id as u32),
                    context: ContextWitness::Exclusive,
                }
            ),
            Err(Unknown::Capacity)
        );
    }
}
