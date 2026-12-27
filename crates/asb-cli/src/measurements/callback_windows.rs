//! Bounded projection of adapter callbacks, not execution or causal evidence.
//!
//! Inputs are attempt-local validated adapter observations. Clock and attempt
//! identity must also be checked against any later collector observation by its
//! consumer. Incomplete streams never establish that an observed window was the
//! only active tool, even when no other retained window overlaps it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::turns::{
    Boundaries, DelegatedCallbacks, SemanticMarkerTiming, SemanticMarkers, SemanticOperation,
    SessionTimeline, validate_semantic_operations,
};

/// A bounded, run-bound copy of the validated callback sources needed for
/// report-time revalidation. It contains no tool arguments or native IDs.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    schema_version: u8,
    publication: String,
    operations: Vec<SemanticOperation>,
    markers: Option<SemanticMarkers>,
    timing: Option<SemanticMarkerTiming>,
    delegated: Option<DelegatedCallbacks>,
}

impl Evidence {
    pub(crate) const MAX_BYTES: usize = 1024 * 1024;

    pub(crate) fn new(
        publication: &str,
        operations: &[SemanticOperation],
        markers: Option<&SemanticMarkers>,
        timing: Option<&SemanticMarkerTiming>,
        delegated: Option<&DelegatedCallbacks>,
    ) -> Self {
        let mut operations = operations.to_vec();
        for operation in &mut operations {
            operation.proxy_call_id_sha256 = None;
            operation.native_call_id_sha256 = None;
        }
        Self {
            schema_version: 1,
            publication: publication.into(),
            operations,
            markers: markers.cloned(),
            timing: timing.cloned(),
            delegated: delegated.cloned(),
        }
    }

    pub(crate) fn validated_projection(
        &self,
        publication: &str,
        boundaries: &Boundaries,
        sessions: &SessionTimeline,
    ) -> Option<Projection> {
        if self.schema_version != 1
            || self.publication != publication
            || self.operations.iter().any(|operation| {
                operation.proxy_call_id_sha256.is_some()
                    || operation.native_call_id_sha256.is_some()
            })
        {
            return None;
        }
        let projection = project(
            boundaries,
            sessions,
            &self.operations,
            self.markers.as_ref(),
            self.timing.as_ref(),
            self.delegated.as_ref(),
        )
        .ok()?;
        (projection.primary_quality != Quality::Unavailable
            || projection.delegated_quality != Quality::Unavailable)
            .then_some(projection)
    }
}

/// A callback-observed interval, not an actual tool execution boundary.
#[allow(dead_code)] // Integration with a collector consumer is a separate step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CallbackWindow {
    pub(crate) session: u64,
    pub(crate) turn: u64,
    pub(crate) operation: String,
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
}

/// Per-source quality is retained separately; unavailable is not an empty stream.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Quality {
    Observed,
    Partial,
    Unavailable,
}

/// The clock domain applies to every window in this attempt-local projection.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct Projection {
    pub(crate) clock_domain: String,
    pub(crate) primary_quality: Quality,
    pub(crate) delegated_quality: Quality,
    pub(crate) windows: Vec<CallbackWindow>,
    sessions: BTreeSet<u64>,
}

#[cfg(test)]
pub(crate) fn fixture_projection(start_ns: u64, end_ns: u64) -> Projection {
    Projection {
        clock_domain: "fixture".into(),
        primary_quality: Quality::Partial,
        delegated_quality: Quality::Unavailable,
        windows: vec![CallbackWindow {
            session: 1,
            turn: 1,
            operation: "turn-1-tool-1".into(),
            start_ns,
            end_ns,
        }],
        sessions: BTreeSet::from([1]),
    }
}

/// A separate producer must establish delegation coverage for this attempt.
/// Existing adapter timelines alone cannot construct this proof.
#[allow(dead_code)] // No production consumer has established this contract yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionCoverage {
    Unavailable,
    IndependentlyVerified,
}

/// This classification is temporal only and does not assert causal ownership.
#[allow(dead_code)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Classification<'a> {
    Observed(&'a CallbackWindow),
    Ambiguous,
    Unavailable,
    Outside,
}

/// Candidate counts are temporal observations, not ownership or exhaustive coverage.
pub(crate) struct CandidateCounter {
    windows: super::turn_attribution::WindowIndex<usize>,
    projection: Projection,
    counts: BTreeMap<usize, u64>,
    observed: u64,
    outside: u64,
    boundary: u64,
    overlap: u64,
    invalid: u64,
    active_turn: u64,
    completed_turns: BTreeSet<(u64, u64)>,
}

impl CandidateCounter {
    pub(crate) fn new(projection: &Projection, sessions: &SessionTimeline) -> Self {
        use super::turn_attribution::{Interval, WindowIndex};
        Self {
            windows: WindowIndex::new(
                projection
                    .windows
                    .iter()
                    .enumerate()
                    .map(|(index, window)| {
                        (
                            Interval {
                                start: window.start_ns,
                                end: window.end_ns,
                            },
                            index,
                        )
                    })
                    .collect(),
            ),
            projection: projection.clone(),
            counts: BTreeMap::new(),
            observed: 0,
            outside: 0,
            boundary: 0,
            overlap: 0,
            invalid: 0,
            active_turn: 0,
            completed_turns: projection
                .windows
                .iter()
                .filter_map(|window| {
                    sessions
                        .contains_turn(window.session, window.turn)
                        .then_some((window.session, window.turn))
                })
                .collect(),
        }
    }

    /// Omit oversized optional rows without discarding the collector summary.
    pub(crate) fn bounded_document(&self) -> serde_json::Value {
        let document = self.document();
        if serde_json::to_vec(&document).is_ok_and(|bytes| bytes.len() <= 384 * 1024) {
            document
        } else {
            serde_json::json!({"schema_version":1,"status":"unavailable"})
        }
    }

    pub(crate) fn observe(&mut self, start: Option<u64>, end: Option<u64>) -> Result<(), String> {
        use super::turn_attribution::{Association, Interval, Unattributed};
        self.observed = self
            .observed
            .checked_add(1)
            .ok_or("callback count overflow")?;
        let Some((start, end)) = start
            .zip(end)
            .filter(|(start, end)| *start > 0 && start < end)
        else {
            self.invalid = self
                .invalid
                .checked_add(1)
                .ok_or("callback count overflow")?;
            return Ok(());
        };
        let slot = match self.windows.classify(Interval { start, end }) {
            Association::Associated(index)
                if self.completed_turns.contains(&(
                    self.projection.windows[index].session,
                    self.projection.windows[index].turn,
                )) =>
            {
                self.counts.entry(index).or_default()
            }
            Association::Associated(_) => &mut self.active_turn,
            Association::Unattributed(Unattributed::NoWindow) => &mut self.outside,
            Association::Unattributed(Unattributed::Boundary) => &mut self.boundary,
            Association::Unattributed(Unattributed::OverlappingWindows) => &mut self.overlap,
            Association::Unattributed(_) => &mut self.invalid,
        };
        *slot = slot.checked_add(1).ok_or("callback count overflow")?;
        Ok(())
    }

    pub(crate) fn document(&self) -> serde_json::Value {
        let quality = |value| match value {
            Quality::Observed => "observed",
            Quality::Partial => "partial",
            Quality::Unavailable => "unavailable",
        };
        let rows: Vec<_> = self.counts.iter().map(|(index, events)| {
            let window = &self.projection.windows[*index];
            serde_json::json!({"session":window.session,"turn":window.turn,"operation":window.operation,"events":events})
        }).collect();
        serde_json::json!({"schema_version":1,"status":"candidate-temporal-observation",
            "interpretation":"Observed callback overlap only; not causal ownership or complete delegation coverage.",
            "delegation_coverage":"unknown", "primary_quality":quality(self.projection.primary_quality),
            "delegated_quality":quality(self.projection.delegated_quality),
            "observed":self.observed,"candidates":rows,"outside_observed_windows":self.outside,
            "boundary":self.boundary,"overlapping_windows":self.overlap,"invalid_clock_or_interval":self.invalid,
            "incomplete_turn":self.active_turn})
    }
}

#[allow(dead_code)]
impl Projection {
    /// Classify a point within one session. This point-only interface must not
    /// be used for interval-valued events. The caller must independently verify
    /// attempt and process scope; adapter callbacks do not establish ownership.
    pub(crate) fn classify(
        &self,
        clock_domain: &str,
        session: u64,
        timestamp_ns: u64,
        session_coverage: SessionCoverage,
    ) -> Classification<'_> {
        // Callback streams do not establish which task or delegated session
        // produced a kernel event. Any concurrent window is therefore a
        // conflict even when it belongs to a different observed session.
        let quality = if session == 1 {
            self.primary_quality
        } else {
            self.delegated_quality
        };
        if clock_domain != self.clock_domain
            || !self.sessions.contains(&session)
            || timestamp_ns == 0
            || quality == Quality::Unavailable
        {
            return Classification::Unavailable;
        }
        if session_coverage != SessionCoverage::IndependentlyVerified {
            return Classification::Ambiguous;
        }
        if self.sessions.len() > 1
            && (self.primary_quality != Quality::Observed
                || self.delegated_quality != Quality::Observed)
        {
            return Classification::Ambiguous;
        }
        let mut matches = self
            .windows
            .iter()
            .filter(|window| window.start_ns <= timestamp_ns && timestamp_ns <= window.end_ns);
        let Some(first) = matches.next() else {
            return if quality == Quality::Observed {
                Classification::Outside
            } else {
                Classification::Unavailable
            };
        };
        if first.session != session
            || matches.next().is_some()
            || quality != Quality::Observed
            || timestamp_ns == first.start_ns
            || timestamp_ns == first.end_ns
        {
            Classification::Ambiguous
        } else {
            Classification::Observed(first)
        }
    }
}

/// Projects independently validated primary and delegated callbacks. Bad or
/// missing evidence disables only its source; no raw agent IDs are exposed.
#[allow(dead_code)]
pub(crate) fn project(
    boundaries: &Boundaries,
    sessions: &SessionTimeline,
    operations: &[SemanticOperation],
    markers: Option<&SemanticMarkers>,
    timing: Option<&SemanticMarkerTiming>,
    delegated: Option<&DelegatedCallbacks>,
) -> Result<Projection, &'static str> {
    if boundaries.validate(Some(boundaries.total_turns)).is_err()
        || sessions.validate(boundaries).is_err()
        || validate_semantic_operations(operations, boundaries).is_err()
    {
        return Err("invalid turn, session or semantic operation evidence");
    }
    let mut result = Projection {
        clock_domain: boundaries.clock_domain.clone(),
        primary_quality: Quality::Unavailable,
        delegated_quality: Quality::Unavailable,
        windows: Vec::new(),
        sessions: sessions.observed_session_ids(),
    };
    let expected_source = match sessions.temporal_source() {
        "pi-extension-turn-end-v1" => "pi-extension-lifecycle-v1",
        "opencode-step-finish-v1" => "opencode-plugin-lifecycle-v1",
        _ => return Err("unsupported session source"),
    };
    if let Some((markers, timing)) = markers.zip(timing)
        && markers.source_name() == expected_source
        && markers.valid()
        && markers.reconciles(boundaries)
        && timing.valid(markers, boundaries, operations)
    {
        // "partial" is the adapter's valid binding-quality label, not a
        // completeness assertion. The inventory is checked separately below.
        result.primary_quality = if markers.completed
            && !markers.overflow
            && timing.quality == "complete-callback-stream"
            && timing.binding_quality == "partial"
        {
            Quality::Observed
        } else {
            Quality::Partial
        };
        let bindings: BTreeMap<_, _> = timing
            .bindings
            .iter()
            .map(|b| (b.marker_operation.as_str(), b))
            .collect();
        let mut active = BTreeMap::new();
        let mut completed = BTreeSet::new();
        for (marker, timestamp) in markers.markers.iter().zip(&timing.timestamps) {
            let Some(id) = marker.operation.as_deref() else {
                continue;
            };
            match marker.kind.as_str() {
                "tool-start" => {
                    if active.insert(id, (marker.turn, *timestamp)).is_some()
                        || completed.contains(id)
                    {
                        result.primary_quality = Quality::Partial;
                    }
                }
                "tool-end" => {
                    let Some((turn, start)) = active.remove(id) else {
                        result.primary_quality = Quality::Partial;
                        continue;
                    };
                    if !completed.insert(id) {
                        result.primary_quality = Quality::Partial;
                        continue;
                    }
                    if let (Some(binding), Some(turn), Some(start_ns), Some(end_ns)) =
                        (bindings.get(id), turn, start, *timestamp)
                        && marker.turn == Some(turn)
                        && binding.turn == turn
                        && start_ns < end_ns
                    {
                        if boundaries.turns.iter().any(|entry| {
                            entry.index == turn
                                && entry.start_ns <= start_ns
                                && end_ns <= entry.end_ns
                        }) {
                            result.windows.push(CallbackWindow {
                                session: 1,
                                turn,
                                operation: binding.semantic_operation.clone(),
                                start_ns,
                                end_ns,
                            });
                        } else {
                            result.primary_quality = Quality::Partial;
                        }
                    } else {
                        result.primary_quality = Quality::Partial;
                    }
                }
                _ => {
                    result.primary_quality = Quality::Partial;
                }
            }
        }
        if !active.is_empty() || completed.len() != bindings.len() {
            result.primary_quality = Quality::Partial;
        }
        if timing.bindings.len() != result.windows.len() {
            result.primary_quality = Quality::Partial;
        }
    }
    if let Some(callbacks) = delegated
        && sessions.temporal_source() == "opencode-step-finish-v1"
        && callbacks.valid(boundaries, sessions)
    {
        result.delegated_quality = if callbacks.quality == "observed" && !callbacks.overflow {
            Quality::Observed
        } else {
            Quality::Partial
        };
        let bindings: BTreeMap<_, _> = callbacks
            .bindings
            .iter()
            .map(|b| (b.operation.as_str(), b))
            .collect();
        let mut active = BTreeMap::new();
        let mut completed = BTreeSet::new();
        for event in &callbacks.events {
            let Some(id) = event.operation.as_deref() else {
                continue;
            };
            match event.kind.as_str() {
                "tool-start" => {
                    active.insert(id, (event.session, event.turn, event.timestamp_ns));
                }
                "tool-end" => {
                    let Some((session, turn, start)) = active.remove(id) else {
                        result.delegated_quality = Quality::Partial;
                        continue;
                    };
                    completed.insert(id);
                    if let (Some(binding), Some(start_ns), Some(end_ns)) =
                        (bindings.get(id), start, event.timestamp_ns)
                        && binding.session == session
                        && binding.turn == turn
                        && start_ns < end_ns
                    {
                        if !sessions.contains_turn(session, turn) {
                            result.delegated_quality = Quality::Partial;
                        }
                        result.windows.push(CallbackWindow {
                            session,
                            turn,
                            operation: binding.semantic_operation.clone(),
                            start_ns,
                            end_ns,
                        });
                    } else {
                        result.delegated_quality = Quality::Partial;
                    }
                }
                _ => {
                    result.delegated_quality = Quality::Partial;
                }
            }
        }
        if !active.is_empty() || completed.len() != bindings.len() {
            result.delegated_quality = Quality::Partial;
        }
    }
    Ok(result)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn primary(
        source: &str,
    ) -> (
        Boundaries,
        SessionTimeline,
        Vec<SemanticOperation>,
        Value,
        Value,
    ) {
        let boundaries: Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"completed":true,
            "turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":100,"end_ns":200,"tool_calls":1}]
        })).unwrap();
        let session_source = if source == "pi-extension-lifecycle-v1" {
            "pi-extension-turn-end-v1"
        } else {
            "opencode-step-finish-v1"
        };
        let sessions: SessionTimeline = serde_json::from_value(json!({"schema_version":1,"source":session_source,
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"sessions":[{"id":1,"parent":null,"completed":true,"turns":boundaries.turns}]})).unwrap();
        let operations: Vec<SemanticOperation> = serde_json::from_value(json!([
            {"id":"turn-1","turn":1,"parent":null,"kind":"agent.turn","source":session_source},
            {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":session_source},
            {"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"process.execute","source":session_source}
        ])).unwrap();
        let markers = json!({"schema_version":1,"source":source,"completed":true,"observed_sequences":4,
        "overflow":false,"anomaly_count":0,"active_tools":0,"markers":[
            {"sequence":1,"kind":"turn-start","turn":1},
            {"sequence":2,"kind":"tool-start","turn":1,"operation":"tool-1"},
            {"sequence":3,"kind":"tool-end","turn":1,"operation":"tool-1"},
            {"sequence":4,"kind":"turn-end","turn":1}
        ]});
        let timing = json!({"schema_version":1,"source":source,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"session_scope":"primary-session-only",
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven",
            "quality":"complete-callback-stream","timestamps":[101,120,180,199],
            "bindings":[{"marker_operation":"tool-1","semantic_operation":"turn-1-tool-1","turn":1}],"binding_quality":"partial"});
        (boundaries, sessions, operations, markers, timing)
    }

    pub(crate) fn report_fixture(publication: &str) -> (Value, Value, Value, Value) {
        let (boundaries, mut sessions, operations, markers, timing) =
            primary("opencode-plugin-lifecycle-v1");
        let mut session_document = serde_json::to_value(&sessions).unwrap();
        session_document["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":2,"parent":1,"completed":false,
            "turns":[{"index":1,"start_ns":110,"end_ns":140}]}));
        session_document["publication"] = publication.into();
        sessions = serde_json::from_value(session_document.clone()).unwrap();
        let delegated: DelegatedCallbacks = serde_json::from_value(json!({"schema_version":1,
            "source":"opencode-plugin-child-callback-v1","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"timestamp_origin":"adapter-callback-observed",
            "causal_ownership":"unproven","quality":"incomplete","observed_sequences":7,"overflow":false,
            "events":[{"sequence":1,"session":2,"turn":1,"kind":"turn-start","timestamp_ns":111},
                {"sequence":2,"session":2,"turn":1,"kind":"tool-start","operation":"child-tool-1","timestamp_ns":115},
                {"sequence":3,"session":2,"turn":1,"kind":"tool-end","operation":"child-tool-1","timestamp_ns":125},
                {"sequence":4,"session":2,"turn":1,"kind":"turn-end","timestamp_ns":140},
                {"sequence":5,"session":2,"turn":2,"kind":"turn-start","timestamp_ns":185},
                {"sequence":6,"session":2,"turn":2,"kind":"tool-start","operation":"child-tool-2","timestamp_ns":190},
                {"sequence":7,"session":2,"turn":2,"kind":"tool-end","operation":"child-tool-2","timestamp_ns":195}],
            "bindings":[{"session":2,"turn":1,"operation":"child-tool-1","semantic_operation":"session-2-turn-1-tool-1"},
                {"session":2,"turn":2,"operation":"child-tool-2","semantic_operation":"session-2-turn-2-tool-2"}]})).unwrap();
        let markers = serde_json::from_value(markers).unwrap();
        let timing = serde_json::from_value(timing).unwrap();
        let evidence = Evidence::new(
            publication,
            &operations,
            Some(&markers),
            Some(&timing),
            Some(&delegated),
        );
        let projection = evidence
            .validated_projection(publication, &boundaries, &sessions)
            .unwrap();
        let mut counter = CandidateCounter::new(&projection, &sessions);
        counter.observe(Some(116), Some(117)).unwrap();
        counter.observe(Some(191), Some(192)).unwrap();
        (
            serde_json::to_value(boundaries).unwrap(),
            session_document,
            serde_json::to_value(evidence).unwrap(),
            counter.document(),
        )
    }

    fn run(source: &str, change: impl FnOnce(&mut Value, &mut Value)) -> Projection {
        let (boundaries, sessions, operations, mut markers, mut timing) = primary(source);
        change(&mut markers, &mut timing);
        project(
            &boundaries,
            &sessions,
            &operations,
            Some(&serde_json::from_value(markers).unwrap()),
            Some(&serde_json::from_value(timing).unwrap()),
            None,
        )
        .unwrap()
    }

    #[test]
    fn both_adapters_project_only_valid_callback_windows() {
        for source in ["pi-extension-lifecycle-v1", "opencode-plugin-lifecycle-v1"] {
            let result = run(source, |_, _| {});
            assert_eq!(result.primary_quality, Quality::Observed);
            assert_eq!(
                result.classify(&"a".repeat(64), 1, 150, SessionCoverage::Unavailable),
                Classification::Ambiguous
            );
            assert!(matches!(
                result.classify(
                    &"a".repeat(64),
                    1,
                    150,
                    SessionCoverage::IndependentlyVerified
                ),
                Classification::Observed(_)
            ));
            assert_eq!(
                result.classify(
                    &"a".repeat(64),
                    1,
                    120,
                    SessionCoverage::IndependentlyVerified
                ),
                Classification::Ambiguous
            );
            assert_eq!(
                result.classify(
                    &"a".repeat(64),
                    1,
                    110,
                    SessionCoverage::IndependentlyVerified
                ),
                Classification::Outside
            );
            assert_eq!(
                result.classify(
                    &"b".repeat(64),
                    1,
                    150,
                    SessionCoverage::IndependentlyVerified
                ),
                Classification::Unavailable
            );
            assert_eq!(
                result.classify(
                    &"a".repeat(64),
                    2,
                    150,
                    SessionCoverage::IndependentlyVerified
                ),
                Classification::Unavailable
            );
        }
    }

    #[test]
    fn candidate_counts_are_observational_bounded_and_partitioned() {
        for source in ["pi-extension-lifecycle-v1", "opencode-plugin-lifecycle-v1"] {
            let mut projection = run(source, |_, _| {});
            projection.primary_quality = Quality::Partial;
            projection.windows.push(CallbackWindow {
                session: 2,
                turn: 1,
                operation: "session-2-turn-1-tool-1".into(),
                start_ns: 150,
                end_ns: 170,
            });
            let (_, sessions, _, _, _) = primary(source);
            let mut counter = CandidateCounter::new(&projection, &sessions);
            for (start, end) in [
                (Some(125), Some(130)),
                (Some(120), Some(130)),
                (Some(155), Some(160)),
                (Some(190), Some(195)),
                (None, Some(140)),
            ] {
                counter.observe(start, end).unwrap();
            }
            let document = counter.document();
            assert_eq!(document["observed"], 5);
            assert_eq!(document["candidates"][0]["events"], 1);
            assert_eq!(document["boundary"], 1);
            assert_eq!(document["overlapping_windows"], 1);
            assert_eq!(document["outside_observed_windows"], 1);
            assert_eq!(document["invalid_clock_or_interval"], 1);
            assert_eq!(document["primary_quality"], "partial");
            assert_eq!(document["delegation_coverage"], "unknown");
        }
    }

    #[test]
    fn active_child_callback_stays_unassigned_and_preserves_completed_candidates() {
        let (_, _, _, document) = report_fixture("current");
        assert_eq!(document["observed"], 2);
        assert_eq!(
            document["candidates"][0]["operation"],
            "session-2-turn-1-tool-1"
        );
        assert_eq!(document["candidates"][0]["events"], 1);
        assert_eq!(document["incomplete_turn"], 1);
        assert_eq!(document["delegated_quality"], "partial");
    }

    #[test]
    fn oversized_optional_candidates_do_not_replace_collector_summary() {
        let (_, sessions, _, _, _) = primary("pi-extension-lifecycle-v1");
        let mut projection = run("pi-extension-lifecycle-v1", |_, _| {});
        projection.windows = (0..4096)
            .map(|index| CallbackWindow {
                session: 1,
                turn: 1,
                operation: "x".repeat(128),
                start_ns: index * 3 + 1,
                end_ns: index * 3 + 3,
            })
            .collect();
        let mut counter = CandidateCounter::new(&projection, &sessions);
        for index in 0..4096 {
            counter.counts.insert(index, 1);
        }
        assert_eq!(counter.bounded_document()["status"], "unavailable");
    }

    #[test]
    fn root_only_adapters_do_not_prove_delegation_coverage() {
        for source in ["pi-extension-lifecycle-v1", "opencode-plugin-lifecycle-v1"] {
            let result = run(source, |_, _| {});
            assert_eq!(
                result.classify(&"a".repeat(64), 1, 150, SessionCoverage::Unavailable),
                Classification::Ambiguous
            );
            assert_eq!(
                result.classify(&"a".repeat(64), 1, 110, SessionCoverage::Unavailable),
                Classification::Ambiguous
            );
        }
    }

    #[test]
    fn omitted_turns_and_wrong_tool_counts_disable_primary_projection() {
        for source in ["pi-extension-lifecycle-v1", "opencode-plugin-lifecycle-v1"] {
            let (mut boundaries, _, operations, markers, timing) = primary(source);
            boundaries.turns[0].tool_calls = Some(2);
            let mut two_operations = operations.clone();
            let mut second = operations[2].clone();
            second.id = "turn-1-tool-2".into();
            two_operations.push(second);
            let sessions = if source.starts_with("pi-") {
                SessionTimeline::pi_root(&boundaries)
            } else {
                let mut value =
                    serde_json::to_value(SessionTimeline::pi_root(&boundaries)).unwrap();
                value["source"] = "opencode-step-finish-v1".into();
                serde_json::from_value(value).unwrap()
            };
            assert_eq!(
                project(
                    &boundaries,
                    &sessions,
                    &two_operations,
                    Some(&serde_json::from_value(markers.clone()).unwrap()),
                    Some(&serde_json::from_value(timing.clone()).unwrap()),
                    None
                )
                .unwrap()
                .primary_quality,
                Quality::Unavailable
            );
            boundaries.turns[0].tool_calls = Some(1);
            boundaries.turns.push(super::super::turns::Turn {
                index: 2,
                start_ns: 210,
                end_ns: 300,
                tool_calls: Some(0),
            });
            boundaries.total_turns = 2;
            boundaries.turn_end_events = 2;
            let mut session = serde_json::to_value(SessionTimeline::pi_root(&boundaries)).unwrap();
            if source.starts_with("opencode") {
                session["source"] = "opencode-step-finish-v1".into();
            }
            let mut complete_operations = operations.clone();
            complete_operations.extend(serde_json::from_value::<Vec<SemanticOperation>>(json!([
                {"id":"turn-2","turn":2,"parent":null,"kind":"agent.turn","source":if source.starts_with("pi-") {"pi-extension-turn-end-v1"} else {"opencode-step-finish-v1"}},
                {"id":"turn-2-model","turn":2,"parent":"turn-2","kind":"model.response","source":if source.starts_with("pi-") {"pi-extension-turn-end-v1"} else {"opencode-step-finish-v1"}}
            ])).unwrap());
            assert_eq!(
                project(
                    &boundaries,
                    &serde_json::from_value(session).unwrap(),
                    &complete_operations,
                    Some(&serde_json::from_value(markers).unwrap()),
                    Some(&serde_json::from_value(timing).unwrap()),
                    None
                )
                .unwrap()
                .primary_quality,
                Quality::Unavailable
            );
        }
    }

    #[test]
    fn absent_bindings_do_not_hide_observed_tool_callbacks() {
        let result = run("opencode-plugin-lifecycle-v1", |_, timing| {
            timing["bindings"] = json!([])
        });
        assert_eq!(result.primary_quality, Quality::Partial);
        assert!(result.windows.is_empty());
        assert_eq!(
            result.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Unavailable
        );
    }

    #[test]
    fn incomplete_overflow_and_duplicate_callbacks_stay_partial() {
        let overflow = run("opencode-plugin-lifecycle-v1", |markers, timing| {
            markers["completed"] = false.into();
            markers["overflow"] = true.into();
            markers["observed_sequences"] = 5.into();
            timing["quality"] = "incomplete".into();
        });
        assert_eq!(overflow.primary_quality, Quality::Partial);
        assert_eq!(
            overflow.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        let duplicate = run("opencode-plugin-lifecycle-v1", |markers, timing| {
            markers["completed"] = false.into();
            markers["observed_sequences"] = 5.into();
            markers["markers"][3] =
                json!({"sequence":4,"kind":"tool-end","turn":1,"operation":"tool-1"});
            markers["markers"]
                .as_array_mut()
                .unwrap()
                .push(json!({"sequence":5,"kind":"turn-end","turn":1}));
            timing["quality"] = "incomplete".into();
            timing["timestamps"] = json!([101, 120, 180, 181, 199]);
        });
        assert_eq!(duplicate.primary_quality, Quality::Partial);
        assert_eq!(
            duplicate.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
    }

    #[test]
    fn incomplete_missing_or_malformed_evidence_never_claims_unique_window() {
        let partial = run("opencode-plugin-lifecycle-v1", |markers, timing| {
            markers["completed"] = false.into();
            timing["quality"] = "incomplete".into();
        });
        assert_eq!(partial.primary_quality, Quality::Partial);
        assert_eq!(
            partial.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        assert_eq!(
            partial.classify(
                &"a".repeat(64),
                1,
                110,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Unavailable
        );
        let invalid = run("pi-extension-lifecycle-v1", |_, timing| {
            timing["kernel_monotonic_boot_domain"] = "c".repeat(64).into()
        });
        assert_eq!(invalid.primary_quality, Quality::Unavailable);
        let (boundaries, sessions, operations, _, _) = primary("pi-extension-lifecycle-v1");
        assert_eq!(
            project(&boundaries, &sessions, &operations, None, None, None)
                .unwrap()
                .primary_quality,
            Quality::Unavailable
        );
    }

    #[test]
    fn overlap_and_boundary_are_never_unique() {
        let mut projection = run("pi-extension-lifecycle-v1", |_, _| {});
        projection.windows.push(CallbackWindow {
            session: 1,
            turn: 1,
            operation: "turn-1-tool-2".into(),
            start_ns: 140,
            end_ns: 160,
        });
        assert_eq!(
            projection.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        assert!(matches!(
            projection.classify(
                &"a".repeat(64),
                1,
                130,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Observed(_)
        ));
    }

    #[test]
    fn observed_overlap_is_detected_from_adapter_markers() {
        let (mut boundaries, _, mut operations, mut markers, mut timing) =
            primary("pi-extension-lifecycle-v1");
        boundaries.turns[0].tool_calls = Some(2);
        let sessions = SessionTimeline::pi_root(&boundaries);
        let mut second = operations[2].clone();
        second.id = "turn-1-tool-2".into();
        operations.push(second);
        markers["observed_sequences"] = 6.into();
        markers["markers"] = json!([
            {"sequence":1,"kind":"turn-start","turn":1},
            {"sequence":2,"kind":"tool-start","turn":1,"operation":"tool-1"},
            {"sequence":3,"kind":"tool-start","turn":1,"operation":"tool-2"},
            {"sequence":4,"kind":"tool-end","turn":1,"operation":"tool-2"},
            {"sequence":5,"kind":"tool-end","turn":1,"operation":"tool-1"},
            {"sequence":6,"kind":"turn-end","turn":1}
        ]);
        timing["timestamps"] = json!([101, 120, 140, 160, 180, 199]);
        timing["bindings"] = json!([
            {"marker_operation":"tool-1","semantic_operation":"turn-1-tool-1","turn":1},
            {"marker_operation":"tool-2","semantic_operation":"turn-1-tool-2","turn":1}
        ]);
        let projection = project(
            &boundaries,
            &sessions,
            &operations,
            Some(&serde_json::from_value(markers).unwrap()),
            Some(&serde_json::from_value(timing).unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(projection.primary_quality, Quality::Observed);
        assert_eq!(
            projection.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        assert!(matches!(
            projection.classify(
                &"a".repeat(64),
                1,
                130,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Observed(_)
        ));
    }

    #[test]
    fn delegated_session_windows_are_separate_and_partial_when_incomplete() {
        let (boundaries, _, operations, markers, timing) = primary("opencode-plugin-lifecycle-v1");
        let mut session_document = json!({"schema_version":1,"source":"opencode-step-finish-v1",
        "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"sessions":[
            {"id":1,"parent":null,"completed":true,"turns":boundaries.turns},
            {"id":2,"parent":1,"completed":true,"turns":[{"index":1,"start_ns":110,"end_ns":190}]}
        ]});
        let mut callbacks = json!({"schema_version":1,"source":"opencode-plugin-child-callback-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"timestamp_origin":"adapter-callback-observed",
            "causal_ownership":"unproven","quality":"observed","observed_sequences":4,"overflow":false,
            "events":[{"sequence":1,"session":2,"turn":1,"kind":"turn-start","timestamp_ns":111},
                {"sequence":2,"session":2,"turn":1,"kind":"tool-start","operation":"child-tool-1","timestamp_ns":130},
                {"sequence":3,"session":2,"turn":1,"kind":"tool-end","operation":"child-tool-1","timestamp_ns":170},
                {"sequence":4,"session":2,"turn":1,"kind":"turn-end","timestamp_ns":190}],
            "bindings":[{"session":2,"turn":1,"operation":"child-tool-1","semantic_operation":"session-2-turn-1-tool-1"}]});
        let evaluate = |sessions: Value, callbacks: Value| {
            project(
                &boundaries,
                &serde_json::from_value(sessions).unwrap(),
                &operations,
                Some(&serde_json::from_value(markers.clone()).unwrap()),
                Some(&serde_json::from_value(timing.clone()).unwrap()),
                Some(&serde_json::from_value(callbacks).unwrap()),
            )
            .unwrap()
        };
        let observed = evaluate(session_document.clone(), callbacks.clone());
        assert_eq!(observed.delegated_quality, Quality::Observed);
        assert_eq!(
            observed.classify(
                &"a".repeat(64),
                2,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        assert_eq!(
            observed.classify(
                &"a".repeat(64),
                1,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        assert!(matches!(
            observed.classify(
                &"a".repeat(64),
                1,
                125,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Observed(_)
        ));
        callbacks["quality"] = "incomplete".into();
        session_document["sessions"][1]["completed"] = false.into();
        let partial = evaluate(session_document, callbacks.clone());
        assert_eq!(partial.delegated_quality, Quality::Partial);
        assert_eq!(
            partial.classify(
                &"a".repeat(64),
                2,
                150,
                SessionCoverage::IndependentlyVerified
            ),
            Classification::Ambiguous
        );
        callbacks["kernel_monotonic_boot_domain"] = "c".repeat(64).into();
        assert_eq!(evaluate(json!({"schema_version":1,"source":"opencode-step-finish-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"sessions":[
                {"id":1,"parent":null,"completed":true,"turns":boundaries.turns},
                {"id":2,"parent":1,"completed":false,"turns":[{"index":1,"start_ns":110,"end_ns":190}]}]}), callbacks).delegated_quality, Quality::Unavailable);
    }
}
