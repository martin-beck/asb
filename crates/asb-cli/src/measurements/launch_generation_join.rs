//! Bounded provisional join of a launch bracket to one collector's fork stream.
//!
//! This is not a producer, a completed attribution, or proof of provenance.
//! The caller must independently qualify attempt, clock, PID namespace, stream
//! scope, completeness, operation binding and loss handling. Current Pi
//! brackets are private process-local observations; no production caller can
//! supply that qualification. In particular a returned PID is not a generation.
//! Results do not establish successful exec, asynchronous ownership, or a turn.

use super::turn_attribution::{Attempt, Clock, Task};

const MAX_FORKS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Collector {
    AppArmor,
    Landlock,
}

/// A separate producer must bind these fields to the actual attempt, source,
/// full collector capture and its independently verified quality. There is no
/// production constructor: task-writable observations cannot self-qualify.
pub(super) struct Qualification {
    attempt: Attempt,
    clock: Clock,
    collector: Collector,
    parent: Task,
    operation: u64,
}

pub(super) struct Bracket {
    pub(super) attempt: Attempt,
    pub(super) clock: Clock,
    pub(super) operation: u64,
    pub(super) parent: Task,
    pub(super) child_pid: u32,
    pub(super) begin_ns: u64,
    pub(super) end_ns: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Fork {
    pub(super) sequence: u64,
    pub(super) parent: Task,
    pub(super) child: Task,
    pub(super) timestamp_ns: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Unavailable {
    MissingQualification,
    IdentityMismatch,
    InvalidBracket,
    InvalidStream,
    Capacity,
    Ambiguous,
    NoMatch,
}

fn valid(task: Task) -> bool {
    task.tgid != 0
        && task.tid != 0
        && task.task_start_boottime_ns != 0
        && task.leader_start_boottime_ns != 0
        && (task.tgid != task.tid || task.task_start_boottime_ns == task.leader_start_boottime_ns)
}

/// Returns only the generation observed between strictly ordered endpoints.
/// This relationship is provisional; even qualified inputs cannot prove that
/// the child executed the target shell or that its work belongs to a turn.
pub(super) fn join(
    bracket: &Bracket,
    collector: Collector,
    forks: &[Fork],
    qualification: Option<&Qualification>,
) -> Result<Task, Unavailable> {
    let qualification = qualification.ok_or(Unavailable::MissingQualification)?;
    if qualification.attempt.0 == [0; 16]
        || qualification.clock.0 == [0; 16]
        || bracket.attempt != qualification.attempt
        || bracket.clock != qualification.clock
        || collector != qualification.collector
        || bracket.operation != qualification.operation
        || bracket.parent != qualification.parent
    {
        return Err(Unavailable::IdentityMismatch);
    }
    if !valid(bracket.parent)
        || bracket.operation == 0
        || bracket.child_pid == 0
        || bracket.begin_ns == 0
        || bracket.begin_ns >= bracket.end_ns
    {
        return Err(Unavailable::InvalidBracket);
    }
    if forks.len() > MAX_FORKS {
        return Err(Unavailable::Capacity);
    }
    let mut previous = 0;
    let mut candidate = None;
    for fork in forks {
        if fork.sequence <= previous
            || fork.timestamp_ns == 0
            || fork.parent.tgid == 0
            || fork.parent.tid == 0
            || fork.child.tgid == 0
            || fork.child.tid == 0
        {
            return Err(Unavailable::InvalidStream);
        }
        previous = fork.sequence;
        if fork.parent.tgid == bracket.parent.tgid
            && fork.parent.tid == bracket.parent.tid
            && fork.child.tgid == bracket.child_pid
            && fork.child.tid == bracket.child_pid
            && bracket.begin_ns <= fork.timestamp_ns
            && fork.timestamp_ns <= bracket.end_ns
        {
            // Tied timestamps and multiple generations cannot be ordered
            // safely against observations from a different transport.
            if !valid(fork.parent)
                || !valid(fork.child)
                || fork.parent != bracket.parent
                || fork.timestamp_ns == bracket.begin_ns
                || fork.timestamp_ns == bracket.end_ns
            {
                return Err(Unavailable::Ambiguous);
            }
            if candidate.replace(fork.child).is_some() {
                return Err(Unavailable::Ambiguous);
            }
        }
    }
    candidate.ok_or(Unavailable::NoMatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(pid: u32, birth: u64) -> Task {
        Task {
            tgid: pid,
            tid: pid,
            leader_start_boottime_ns: birth,
            task_start_boottime_ns: birth,
        }
    }

    fn fixture() -> (Bracket, Qualification, Fork) {
        let parent = task(10, 5);
        let attempt = Attempt([1; 16]);
        let clock = Clock([2; 16]);
        let bracket = Bracket {
            attempt,
            clock,
            operation: 1,
            parent,
            child_pid: 20,
            begin_ns: 100,
            end_ns: 200,
        };
        let qualification = Qualification {
            attempt,
            clock,
            collector: Collector::AppArmor,
            parent,
            operation: 1,
        };
        let fork = Fork {
            sequence: 1,
            parent,
            child: task(20, 50),
            timestamp_ns: 150,
        };
        (bracket, qualification, fork)
    }

    #[test]
    fn unique_generation_requires_independent_qualification() {
        let (bracket, quality, fork) = fixture();
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[fork], None),
            Err(Unavailable::MissingQualification)
        );
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[fork], Some(&quality)),
            Ok(fork.child)
        );
        assert_eq!(
            join(&bracket, Collector::Landlock, &[fork], Some(&quality)),
            Err(Unavailable::IdentityMismatch)
        );
    }

    #[test]
    fn rejects_foreign_and_unordered_or_ambiguous_evidence() {
        let (mut bracket, quality, fork) = fixture();
        bracket.clock = Clock([9; 16]);
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[fork], Some(&quality)),
            Err(Unavailable::IdentityMismatch)
        );
        bracket.clock = quality.clock;
        let mut tied = fork;
        tied.timestamp_ns = bracket.begin_ns;
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[tied], Some(&quality)),
            Err(Unavailable::Ambiguous)
        );
        let mut duplicate = fork;
        duplicate.sequence = 2;
        duplicate.child = task(20, 51);
        assert_eq!(
            join(
                &bracket,
                Collector::AppArmor,
                &[fork, duplicate],
                Some(&quality)
            ),
            Err(Unavailable::Ambiguous)
        );
        duplicate.sequence = 1;
        assert_eq!(
            join(
                &bracket,
                Collector::AppArmor,
                &[fork, duplicate],
                Some(&quality)
            ),
            Err(Unavailable::InvalidStream)
        );
        duplicate.sequence = 2;
        duplicate.parent = task(11, 6);
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[duplicate], Some(&quality)),
            Err(Unavailable::NoMatch)
        );
        duplicate.parent = task(10, 99);
        assert_eq!(
            join(
                &bracket,
                Collector::AppArmor,
                &[fork, duplicate],
                Some(&quality)
            ),
            Err(Unavailable::Ambiguous)
        );
        duplicate.parent = quality.parent;
        duplicate.parent.leader_start_boottime_ns = 0;
        assert_eq!(
            join(
                &bracket,
                Collector::AppArmor,
                &[fork, duplicate],
                Some(&quality)
            ),
            Err(Unavailable::Ambiguous)
        );
    }

    #[test]
    fn invalid_identity_limits_and_missing_generation_fail_closed() {
        let (mut bracket, quality, mut fork) = fixture();
        bracket.end_ns = bracket.begin_ns;
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[fork], Some(&quality)),
            Err(Unavailable::InvalidBracket)
        );
        bracket.end_ns = 200;
        fork.child.task_start_boottime_ns = 0;
        assert_eq!(
            join(&bracket, Collector::AppArmor, &[fork], Some(&quality)),
            Err(Unavailable::Ambiguous)
        );
        assert_eq!(
            join(
                &bracket,
                Collector::AppArmor,
                &vec![fork; MAX_FORKS + 1],
                Some(&quality)
            ),
            Err(Unavailable::Capacity)
        );
    }
}
