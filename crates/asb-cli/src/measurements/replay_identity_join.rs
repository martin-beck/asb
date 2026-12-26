//! Unwired replay evidence join. Structural agreement is not provenance.
//!
//! The controller has no qualified producer of `ControllerEvidence` yet. A
//! future producer must bind the broker correspondence, supervisor generation,
//! collector stream and clock independently of task-writable artifacts. The
//! join does not establish tool causation, descendant coverage or completeness.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::turn_attribution::{
    AmbiguousApply, ApplyOperation, Attempt, Clock, EvidenceStatus, Marker, MarkerPhase, Task,
    TurnId,
};
use super::turns::{NativeReplayIdentity, validate_native_replay_identity_pages};
use crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS;

const MAX_MARKERS: usize = MAX_REPLAY_OBSERVATIONS * 2;

/// Each instance represents one collector stream, never a merged stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Collector {
    AppArmor,
    Landlock,
}

#[derive(Clone, Debug)]
struct BrokerAssignment {
    ordinal: u64,
    sequence: u64,
    semantic_id: String,
    turn: TurnId,
    /// Produced independently of the lossy marker stream, or unknown.
    marker_completeness: MarkerCompleteness,
}

/// A producer must independently establish that no conflicting marker
/// interval was missed around this pair, including a wholly dropped pair.
/// There is deliberately no production constructor for that evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MarkerCompleteness {
    Unavailable,
    IndependentlyVerified,
}

/// This type deliberately has no production constructor or deserializer.
/// Future construction requires an independently reviewed custody contract.
pub(super) struct ControllerEvidence {
    attempt: Attempt,
    clock: Clock,
    collector: Collector,
    supervisor_tgid: u32,
    supervisor_generation: u64,
    assignments: Vec<BrokerAssignment>,
    /// Broker-observed exchanges without a unique semantic identity.
    unrelated_ordinals: BTreeSet<u64>,
    /// The separately validated collector capture and lifecycle receipts.
    /// These describe aggregate coverage, not the integrity of a marker pair.
    capture: EvidenceStatus,
    lifecycle: EvidenceStatus,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ObservedMarker {
    /// Collector-local frame sequence, not the broker snapshot sequence.
    pub(super) transport_sequence: u64,
    pub(super) marker: Marker,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum JoinError {
    MissingControllerEvidence,
    InvalidControllerEvidence,
    InvalidIdentity,
    TooManyMarkers,
    WrongCollector,
    InvalidTransportOrder,
    UnknownMarker,
    UnresolvedMarkerScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Unavailable {
    MissingSequence,
    IdentityMismatch,
    FailedApply,
    UnverifiedMarkerCompleteness,
}

#[derive(Debug)]
pub(super) struct QualifiedApply {
    /// Preserves the existing semantic ID; no call arguments or raw IDs.
    pub(super) semantic_id: String,
    /// The nonzero handle is local to this result and is not provenance.
    pub(super) operation: ApplyOperation,
}

#[derive(Debug)]
pub(super) struct AssignmentResult {
    pub(super) ordinal: u64,
    pub(super) result: Result<QualifiedApply, Unavailable>,
}

#[derive(Debug)]
pub(super) struct JoinedApplies {
    pub(super) assignments: Vec<AssignmentResult>,
    pub(super) ambiguities: Vec<AmbiguousApply>,
}

/// Validates the existing paged format but does not authenticate its contents.
pub(super) fn read_identity(
    directory: &Path,
    document: &serde_json::Value,
) -> Result<Option<NativeReplayIdentity>, String> {
    validate_native_replay_identity_pages(directory, document)?
        .map(|value| {
            serde_json::from_value(value).map_err(|_| "invalid identity projection".into())
        })
        .transpose()
}

/// Returns assigned results and all independently scoped ambiguity windows.
/// Missing or malformed intervals invalidate this collector stream. Aggregate capture and
/// lifecycle uncertainty does not authorize malformed pairs or missing
/// custody; it accompanies every retained result. Results are not causal.
pub(super) fn join(
    identity: &NativeReplayIdentity,
    collector: Collector,
    markers: &[ObservedMarker],
    evidence: Option<&ControllerEvidence>,
) -> Result<JoinedApplies, JoinError> {
    let evidence = evidence.ok_or(JoinError::MissingControllerEvidence)?;
    if !identity.valid() {
        return Err(JoinError::InvalidIdentity);
    }
    if markers.len() > MAX_MARKERS {
        return Err(JoinError::TooManyMarkers);
    }
    if collector != evidence.collector {
        return Err(JoinError::WrongCollector);
    }
    if evidence.attempt.0 == [0; 16]
        || evidence.clock.0 == [0; 16]
        || evidence.supervisor_tgid == 0
        || evidence.supervisor_generation == 0
        || evidence.assignments.len() > MAX_REPLAY_OBSERVATIONS
        || evidence.unrelated_ordinals.len() > MAX_REPLAY_OBSERVATIONS
        || evidence.assignments.len() + evidence.unrelated_ordinals.len() > MAX_REPLAY_OBSERVATIONS
    {
        return Err(JoinError::InvalidControllerEvidence);
    }

    let mut trusted = BTreeMap::new();
    let mut sequences = BTreeSet::new();
    let mut semantic_ids = BTreeSet::new();
    for assignment in &evidence.assignments {
        if !(2..=9_007_199_254_740_991).contains(&assignment.sequence)
            || assignment.turn.session == 0
            || assignment.turn.turn == 0
            || assignment.semantic_id.is_empty()
            || assignment.semantic_id.len() > 128
            || !assignment
                .semantic_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !sequences.insert(assignment.sequence)
            || !semantic_ids.insert(&assignment.semantic_id)
            || evidence.unrelated_ordinals.contains(&assignment.ordinal)
            || trusted.insert(assignment.ordinal, assignment).is_some()
        {
            return Err(JoinError::InvalidControllerEvidence);
        }
    }
    let mut observed = BTreeMap::<u64, Vec<Marker>>::new();
    let mut previous = 0;
    for item in markers {
        if item.transport_sequence <= previous {
            return Err(JoinError::InvalidTransportOrder);
        }
        previous = item.transport_sequence;
        if !trusted.contains_key(&item.marker.ordinal)
            && !evidence.unrelated_ordinals.contains(&item.marker.ordinal)
        {
            return Err(JoinError::UnknownMarker);
        }
        observed
            .entry(item.marker.ordinal)
            .or_default()
            .push(item.marker);
    }
    let published: BTreeMap<_, _> = identity
        .join_assignments()
        .map(|(ordinal, id, turn, sequence)| (ordinal, (id, turn, sequence)))
        .collect();
    let mut pairs = BTreeMap::new();
    let mut observed_sequences = BTreeSet::new();
    for ordinal in trusted
        .keys()
        .copied()
        .chain(evidence.unrelated_ordinals.iter().copied())
    {
        let pair = observed
            .get(&ordinal)
            .ok_or(JoinError::UnresolvedMarkerScope)?;
        if pair.len() != 2 {
            return Err(JoinError::UnresolvedMarkerScope);
        }
        let (begin, end) = (pair[0], pair[1]);
        if begin.attempt != evidence.attempt
            || end.attempt != evidence.attempt
            || begin.clock != evidence.clock
            || end.clock != evidence.clock
            || begin.phase != MarkerPhase::Begin
            || !matches!(end.phase, MarkerPhase::Completed | MarkerPhase::Failed)
            || !(2..=9_007_199_254_740_991).contains(&begin.sequence)
            || begin.sequence != end.sequence
            || !observed_sequences.insert(begin.sequence)
            || begin.task != end.task
            || !valid_task(begin.task, evidence)
            || begin.timestamp >= end.timestamp
        {
            return Err(JoinError::UnresolvedMarkerScope);
        }
        if trusted
            .get(&ordinal)
            .is_some_and(|assignment| assignment.sequence != begin.sequence)
        {
            return Err(JoinError::UnresolvedMarkerScope);
        }
        pairs.insert(ordinal, (begin, end));
    }
    let mut ambiguities = Vec::new();
    for ordinal in &evidence.unrelated_ordinals {
        let (begin, end) = pairs[ordinal];
        ambiguities.push(AmbiguousApply { begin, end });
    }
    let mut results = Vec::with_capacity(trusted.len());
    for (index, (&ordinal, assignment)) in trusted.iter().enumerate() {
        let (begin, end) = pairs[&ordinal];
        let result = (|| {
            let &(id, turn, sequence) = published
                .get(&ordinal)
                .ok_or(Unavailable::IdentityMismatch)?;
            let sequence = sequence.ok_or(Unavailable::MissingSequence)?;
            if id != assignment.semantic_id
                || turn != assignment.turn.turn
                || sequence != assignment.sequence
            {
                return Err(Unavailable::IdentityMismatch);
            }
            if end.phase == MarkerPhase::Failed {
                return Err(Unavailable::FailedApply);
            }
            if assignment.marker_completeness != MarkerCompleteness::IndependentlyVerified {
                return Err(Unavailable::UnverifiedMarkerCompleteness);
            }
            Ok(QualifiedApply {
                semantic_id: assignment.semantic_id.clone(),
                operation: ApplyOperation {
                    turn: assignment.turn,
                    operation: index as u64 + 1,
                    begin,
                    end,
                    capture: evidence.capture,
                    lifecycle: evidence.lifecycle,
                    marker_completeness: super::turn_attribution::MarkerCompleteness::Verified,
                },
            })
        })();
        if result.is_err() {
            ambiguities.push(AmbiguousApply { begin, end });
        }
        results.push(AssignmentResult { ordinal, result });
    }
    Ok(JoinedApplies {
        assignments: results,
        ambiguities,
    })
}

fn valid_task(task: Task, evidence: &ControllerEvidence) -> bool {
    task.tgid == evidence.supervisor_tgid
        && task.tid != 0
        && task.leader_start_boottime_ns == evidence.supervisor_generation
        && task.task_start_boottime_ns != 0
        && (task.tgid != task.tid || task.leader_start_boottime_ns == task.task_start_boottime_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(
        count: usize,
    ) -> (
        NativeReplayIdentity,
        ControllerEvidence,
        Vec<ObservedMarker>,
    ) {
        let attempt = Attempt([1; 16]);
        let clock = Clock([2; 16]);
        let task = Task {
            tgid: 9,
            tid: 10,
            leader_start_boottime_ns: 20,
            task_start_boottime_ns: 21,
        };
        let mut assignments = Vec::new();
        let mut published = Vec::new();
        let mut markers = Vec::new();
        for ordinal in 0..count as u64 {
            let sequence = ordinal + 2;
            let semantic_id = format!("turn-1-tool-{ordinal}");
            assignments.push(BrokerAssignment {
                ordinal,
                sequence,
                semantic_id: semantic_id.clone(),
                turn: TurnId {
                    session: 1,
                    turn: 1,
                },
                marker_completeness: MarkerCompleteness::IndependentlyVerified,
            });
            published.push(serde_json::json!({"ordinal":ordinal,"semantic_operation":semantic_id,"turn":1,"broker_observed_snapshot_sequence":sequence}));
            for (phase, offset) in [(MarkerPhase::Begin, 1), (MarkerPhase::Completed, 2)] {
                markers.push(ObservedMarker {
                    transport_sequence: ordinal * 2 + offset,
                    marker: Marker {
                        attempt,
                        clock,
                        ordinal,
                        sequence,
                        task,
                        timestamp: ordinal * 10 + offset,
                        phase,
                    },
                });
            }
        }
        let identity = serde_json::from_value(serde_json::json!({"schema_version":1,"agent":"pi","completed_exchanges":count,"overflow":false,"assigned":published,"unassigned_count":0})).unwrap();
        (
            identity,
            ControllerEvidence {
                attempt,
                clock,
                collector: Collector::AppArmor,
                supervisor_tgid: 9,
                supervisor_generation: 20,
                assignments,
                unrelated_ordinals: BTreeSet::new(),
                capture: EvidenceStatus::Complete,
                lifecycle: EvidenceStatus::Complete,
            },
            markers,
        )
    }

    #[test]
    fn zero_ordinal_and_many_pairs_preserve_semantic_ids() {
        for count in [0, 1, 64, 65, MAX_REPLAY_OBSERVATIONS] {
            let (identity, evidence, markers) = fixture(count);
            let result = join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
            assert_eq!(result.assignments.len(), count);
            assert!(result.ambiguities.is_empty());
            for (index, item) in result.assignments.iter().enumerate() {
                let qualified = item.result.as_ref().unwrap();
                assert_eq!(qualified.semantic_id, format!("turn-1-tool-{index}"));
                assert_eq!(qualified.operation.operation, index as u64 + 1);
                assert_eq!(qualified.operation.begin.ordinal, index as u64);
            }
        }
    }

    #[test]
    fn missing_or_failed_pairs_withhold_the_stream() {
        let (identity, evidence, mut markers) = fixture(3);
        markers[3].marker.phase = MarkerPhase::Failed;
        markers.pop();
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::UnresolvedMarkerScope
        );
    }

    #[test]
    fn rejects_missing_custody_and_global_stream_faults() {
        let (identity, mut evidence, mut markers) = fixture(1);
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, None).unwrap_err(),
            JoinError::MissingControllerEvidence
        );
        assert_eq!(
            join(&identity, Collector::Landlock, &markers, Some(&evidence)).unwrap_err(),
            JoinError::WrongCollector
        );
        markers[1].transport_sequence = 1;
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::InvalidTransportOrder
        );
        markers[1].transport_sequence = 2;
        markers[1].marker.ordinal = 7;
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::UnknownMarker
        );
        evidence.assignments.push(evidence.assignments[0].clone());
        assert_eq!(
            join(&identity, Collector::AppArmor, &[], Some(&evidence)).unwrap_err(),
            JoinError::InvalidControllerEvidence
        );
    }

    #[test]
    fn rejects_each_marker_identity_and_duplicate() {
        let (identity, evidence, markers) = fixture(1);
        for mutate in 0..8 {
            let mut bad = markers.clone();
            match mutate {
                0 => bad[1].marker.attempt = Attempt([3; 16]),
                1 => bad[1].marker.clock = Clock([3; 16]),
                2 => bad[1].marker.sequence += 1,
                3 => bad[1].marker.task.tid += 1,
                4 => bad[1].marker.task.task_start_boottime_ns += 1,
                5 => bad[1].marker.task.leader_start_boottime_ns += 1,
                6 => bad[1].marker.timestamp = bad[0].marker.timestamp,
                _ => bad[1].marker.phase = MarkerPhase::Begin,
            }
            assert_eq!(
                join(&identity, Collector::AppArmor, &bad, Some(&evidence)).unwrap_err(),
                JoinError::UnresolvedMarkerScope
            );
        }
        let mut duplicate = markers.clone();
        duplicate.push(ObservedMarker {
            transport_sequence: 3,
            marker: markers[1].marker,
        });
        assert_eq!(
            join(&identity, Collector::AppArmor, &duplicate, Some(&evidence)).unwrap_err(),
            JoinError::UnresolvedMarkerScope
        );
    }

    #[test]
    fn task_writable_identity_cannot_replace_broker_correspondence() {
        let (identity, mut evidence, markers) = fixture(1);
        evidence.assignments[0].semantic_id = "different-operation".into();
        let joined = join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
        assert_eq!(
            joined.assignments[0].result.as_ref().unwrap_err(),
            &Unavailable::IdentityMismatch
        );
        assert_eq!(joined.ambiguities.len(), 1);
        evidence.assignments[0].semantic_id = "turn-1-tool-0".into();
        evidence.assignments[0].turn.turn = 2;
        let joined = join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
        assert_eq!(
            joined.assignments[0].result.as_ref().unwrap_err(),
            &Unavailable::IdentityMismatch
        );
        assert_eq!(joined.ambiguities.len(), 1);
    }

    #[test]
    fn opencode_identity_uses_same_generic_join() {
        let (_, evidence, markers) = fixture(1);
        let identity: NativeReplayIdentity = serde_json::from_value(serde_json::json!({
            "schema_version":1,"agent":"opencode","completed_exchanges":1,"overflow":false,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-0","turn":1,"broker_observed_snapshot_sequence":2}],
            "unassigned_count":0
        })).unwrap();
        assert!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence))
                .unwrap()
                .assignments[0]
                .result
                .is_ok()
        );
    }

    #[test]
    fn unrelated_exchange_requires_independent_witness_and_scope() {
        let (identity, mut evidence, mut markers) = fixture(1);
        let mut unrelated = markers[0];
        unrelated.transport_sequence = 3;
        unrelated.marker.ordinal = 7;
        markers.push(unrelated);
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::UnknownMarker
        );
        evidence.unrelated_ordinals.insert(7);
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::UnresolvedMarkerScope
        );
        markers[2].marker.attempt = Attempt([3; 16]);
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::UnresolvedMarkerScope
        );
    }

    #[test]
    fn independently_supplied_quality_is_preserved_for_each_pair() {
        let (identity, mut evidence, markers) = fixture(1);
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
                evidence.capture = capture;
                evidence.lifecycle = lifecycle;
                evidence.assignments[0].marker_completeness =
                    MarkerCompleteness::IndependentlyVerified;
                let result =
                    join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
                let operation = result.assignments[0].result.as_ref().unwrap().operation;
                assert_eq!(
                    (operation.capture, operation.lifecycle),
                    (capture, lifecycle)
                );
                assert_eq!(
                    join(&identity, Collector::AppArmor, &markers, None).unwrap_err(),
                    JoinError::MissingControllerEvidence
                );
                let mut malformed = markers.clone();
                malformed[1].transport_sequence = malformed[0].transport_sequence;
                assert_eq!(
                    join(&identity, Collector::AppArmor, &malformed, Some(&evidence)).unwrap_err(),
                    JoinError::InvalidTransportOrder
                );
                malformed = markers.clone();
                malformed[1].marker.sequence += 1;
                assert_eq!(
                    join(&identity, Collector::AppArmor, &malformed, Some(&evidence)).unwrap_err(),
                    JoinError::UnresolvedMarkerScope
                );
            }
        }
    }

    #[test]
    fn partial_quality_does_not_authorize_ambiguous_pairs_or_correspondence() {
        let (identity, mut evidence, markers) = fixture(2);
        evidence.capture = EvidenceStatus::Incomplete;
        evidence.lifecycle = EvidenceStatus::Unavailable;
        let mut bad = markers.clone();
        bad[1].marker.phase = MarkerPhase::Failed;
        bad.pop();
        assert_eq!(
            join(&identity, Collector::AppArmor, &bad, Some(&evidence)).unwrap_err(),
            JoinError::UnresolvedMarkerScope
        );
        evidence.assignments[0].sequence = evidence.assignments[1].sequence;
        assert_eq!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
            JoinError::InvalidControllerEvidence
        );
    }

    #[test]
    fn marker_loss_cannot_hide_a_conflicting_pair_without_independent_integrity() {
        let (identity, mut evidence, markers) = fixture(1);
        assert!(
            join(&identity, Collector::AppArmor, &markers, Some(&evidence))
                .unwrap()
                .assignments[0]
                .result
                .is_ok()
        );
        for quality in [
            EvidenceStatus::Complete,
            EvidenceStatus::Incomplete,
            EvidenceStatus::Unavailable,
        ] {
            evidence.capture = quality;
            evidence.assignments[0].marker_completeness = MarkerCompleteness::Unavailable;
            let joined = join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
            assert_eq!(
                joined.assignments[0].result.as_ref().unwrap_err(),
                &Unavailable::UnverifiedMarkerCompleteness
            );
            assert_eq!(joined.ambiguities.len(), 1);
            evidence.assignments[0].marker_completeness = MarkerCompleteness::IndependentlyVerified;
            assert!(
                join(&identity, Collector::AppArmor, &markers, Some(&evidence))
                    .unwrap()
                    .assignments[0]
                    .result
                    .is_ok()
            );
            let mut duplicate = markers.clone();
            duplicate.push(ObservedMarker {
                transport_sequence: 3,
                marker: markers[0].marker,
            });
            assert_eq!(
                join(&identity, Collector::AppArmor, &duplicate, Some(&evidence)).unwrap_err(),
                JoinError::UnresolvedMarkerScope
            );
        }
    }

    #[test]
    fn rejected_or_unrelated_intervals_block_only_their_own_scope() {
        use super::super::turn_attribution::{
            Association, Classifier, Event, Interval, Scope, TurnWindow, Unattributed,
        };
        for quality in [EvidenceStatus::Complete, EvidenceStatus::Incomplete] {
            for case in 0..3 {
                let (identity, mut evidence, mut markers) = fixture(2);
                evidence.capture = quality;
                for assignment in &mut evidence.assignments {
                    assignment.marker_completeness = MarkerCompleteness::IndependentlyVerified;
                }
                markers[0].marker.timestamp = 10;
                markers[1].marker.timestamp = 40;
                markers[2].marker.timestamp = 20;
                markers[3].marker.timestamp = 30;
                match case {
                    0 => {
                        evidence.assignments.pop();
                        evidence.unrelated_ordinals.insert(1);
                    }
                    1 => markers[3].marker.phase = MarkerPhase::Failed,
                    _ => evidence.assignments[1].semantic_id = "different-operation".into(),
                }
                let joined =
                    join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
                assert_eq!(joined.ambiguities.len(), 1);
                let operations = joined
                    .assignments
                    .into_iter()
                    .filter_map(|item| item.result.ok().map(|value| value.operation))
                    .collect();
                let classifier = Classifier::with_ambiguities(
                    evidence.attempt,
                    evidence.clock,
                    vec![TurnWindow {
                        id: TurnId {
                            session: 1,
                            turn: 1,
                        },
                        interval: Interval { start: 0, end: 100 },
                    }],
                    operations,
                    joined.ambiguities,
                )
                .unwrap();
                let event = Event {
                    attempt: evidence.attempt,
                    clock: evidence.clock,
                    task: Some(markers[0].marker.task),
                    scope: Scope::Supervisor,
                    capture: quality,
                    lifecycle: EvidenceStatus::Incomplete,
                    interval: Interval { start: 22, end: 23 },
                };
                assert_eq!(
                    classifier.classify(event).supervisor_apply,
                    Association::Unattributed(Unattributed::OverlappingWindows)
                );
                assert!(matches!(
                    classifier
                        .classify(Event {
                            interval: Interval { start: 12, end: 13 },
                            ..event
                        })
                        .supervisor_apply,
                    Association::Associated(_)
                ));
                assert_eq!(
                    classifier
                        .classify(Event {
                            interval: Interval { start: 10, end: 12 },
                            ..event
                        })
                        .supervisor_apply,
                    Association::Unattributed(Unattributed::Boundary)
                );
                assert_eq!(
                    classifier
                        .classify(Event {
                            task: Some(Task {
                                tid: 99,
                                ..markers[0].marker.task
                            }),
                            ..event
                        })
                        .supervisor_apply,
                    Association::Unattributed(Unattributed::NoWindow)
                );
            }
        }
        let (identity, evidence, markers) = fixture(1);
        let operations = join(&identity, Collector::AppArmor, &markers, Some(&evidence))
            .unwrap()
            .assignments
            .into_iter()
            .map(|item| item.result.unwrap().operation)
            .collect();
        let classifier = Classifier::new(
            evidence.attempt,
            evidence.clock,
            vec![TurnWindow {
                id: TurnId {
                    session: 1,
                    turn: 1,
                },
                interval: Interval { start: 0, end: 100 },
            }],
            operations,
        )
        .unwrap();
        let marker = markers[0].marker;
        let event = Event {
            attempt: evidence.attempt,
            clock: evidence.clock,
            task: Some(marker.task),
            scope: Scope::Supervisor,
            capture: EvidenceStatus::Complete,
            lifecycle: EvidenceStatus::Complete,
            interval: Interval { start: 1, end: 2 },
        };
        // Equality at either boundary is never credited.
        assert!(matches!(
            classifier.classify(event).supervisor_apply,
            super::super::turn_attribution::Association::Unattributed(_)
        ));
    }

    #[test]
    fn unrelated_and_failed_pairs_on_another_task_do_not_block_target() {
        use super::super::turn_attribution::{
            Association, Classifier, Event, Interval, Scope, TurnWindow, Unattributed,
        };
        for unrelated in [false, true] {
            let (identity, mut evidence, mut markers) = fixture(2);
            for marker in &mut markers[0..2] {
                marker.marker.timestamp += 9;
            }
            for marker in &mut markers[2..4] {
                marker.marker.task.tid = 11;
                marker.marker.task.task_start_boottime_ns = 22;
            }
            markers[1].marker.timestamp = 40;
            markers[2].marker.timestamp = 20;
            markers[3].marker.timestamp = 30;
            if unrelated {
                evidence.assignments.pop();
                evidence.unrelated_ordinals.insert(1);
            } else {
                markers[3].marker.phase = MarkerPhase::Failed;
            }
            let joined = join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap();
            assert_eq!(joined.ambiguities.len(), 1);
            let operations = joined
                .assignments
                .into_iter()
                .filter_map(|item| item.result.ok().map(|value| value.operation))
                .collect();
            let classifier = Classifier::with_ambiguities(
                evidence.attempt,
                evidence.clock,
                vec![TurnWindow {
                    id: TurnId {
                        session: 1,
                        turn: 1,
                    },
                    interval: Interval { start: 0, end: 100 },
                }],
                operations,
                joined.ambiguities,
            )
            .unwrap();
            let event = Event {
                attempt: evidence.attempt,
                clock: evidence.clock,
                task: Some(markers[0].marker.task),
                scope: Scope::Supervisor,
                capture: EvidenceStatus::Complete,
                lifecycle: EvidenceStatus::Incomplete,
                interval: Interval { start: 22, end: 23 },
            };
            assert!(matches!(
                classifier.classify(event).supervisor_apply,
                Association::Associated(_)
            ));
            assert_eq!(
                classifier
                    .classify(Event {
                        task: Some(markers[2].marker.task),
                        ..event
                    })
                    .supervisor_apply,
                Association::Unattributed(Unattributed::AmbiguousApply)
            );
        }
    }

    #[test]
    fn unrelated_missing_or_foreign_marker_pairs_withhold_stream() {
        for case in 0..4 {
            let (identity, mut evidence, mut markers) = fixture(2);
            evidence.assignments.pop();
            evidence.unrelated_ordinals.insert(1);
            match case {
                0 => {
                    markers.truncate(2);
                }
                1 => {
                    markers.pop();
                }
                2 => {
                    markers[2].marker.attempt = Attempt([3; 16]);
                }
                _ => {
                    markers[3].marker.clock = Clock([3; 16]);
                }
            }
            assert_eq!(
                join(&identity, Collector::AppArmor, &markers, Some(&evidence)).unwrap_err(),
                JoinError::UnresolvedMarkerScope
            );
        }
    }
}
