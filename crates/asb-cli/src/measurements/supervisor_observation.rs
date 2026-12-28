//! Unqualified replay supervisor observations and bounded hook totals.
//!
//! The marker stream and guest broker are not authenticated, and live attach
//! cannot prove completeness. These counts describe observed intervals only;
//! they do not prove that a turn caused an event or cover agent tool execution.

use super::turn_attribution::{Association, Interval, Task, Unattributed, WindowIndex};
use super::turns::NativeReplayIdentity;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_MARKERS: usize = 8_192;
const MAX_EVENTS: usize = 65_536;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// A separate controller transport can detect inconsistent observed pairs, but
/// does not authenticate their producer or establish complete capture.
pub(crate) fn apply_receipt_consistency(receipt: &Value, join: &Value) -> Value {
    let unavailable = || json!({"status":"unavailable", "scope":"unverified diagnostic; not proof of completeness or causality"});
    if receipt["schema_version"] != 1
        || receipt["status"] != "observed-unverified"
        || receipt["origin"] != "unverified"
        || receipt["completeness"] != "unverified"
        || receipt["causal_attribution"] != false
        || receipt["terminal_received"] != true
        || receipt["eof"] != true
        || receipt["dropped"] != 0
        || receipt["invalid"] != false
        || receipt["unmatched_begins"] != 0
        || !valid_streamed_partition(join)
    {
        return unavailable();
    }
    let Some(events) = receipt["events"]
        .as_array()
        .filter(|events| events.len() <= MAX_MARKERS)
    else {
        return unavailable();
    };
    if receipt["received"].as_u64() != Some(events.len() as u64) {
        return unavailable();
    }
    let mut active = BTreeMap::<u64, Option<u64>>::new();
    let mut seen = BTreeSet::new();
    let mut completed = BTreeSet::new();
    let mut completed_without_ordinal = 0usize;
    for event in events {
        if !event.as_object().is_some_and(|object| {
            object.len() == 4
                && ["phase", "snapshot_sequence", "ordinal_candidate", "outcome"]
                    .iter()
                    .all(|key| object.contains_key(*key))
        }) {
            return unavailable();
        }
        let Some(sequence) = event["snapshot_sequence"]
            .as_u64()
            .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))
        else {
            return unavailable();
        };
        let ordinal = match &event["ordinal_candidate"] {
            Value::Null => None,
            value => match value.as_u64().filter(|n| *n <= MAX_SAFE_INTEGER) {
                Some(value) => Some(value),
                None => return unavailable(),
            },
        };
        match event["phase"].as_str() {
            Some("begin") if event["outcome"].is_null() && seen.insert(sequence) => {
                active.insert(sequence, ordinal);
            }
            Some("end") if active.remove(&sequence) == Some(ordinal) => {
                match event["outcome"].as_str() {
                    Some("completed") => {
                        if let Some(ordinal) = ordinal {
                            completed.insert((ordinal, sequence));
                        } else {
                            completed_without_ordinal += 1;
                        }
                    }
                    Some("failed") => (),
                    _ => return unavailable(),
                }
            }
            _ => return unavailable(),
        }
    }
    if !active.is_empty() {
        return unavailable();
    }
    let Some(operations) = join["operations"].as_array() else {
        return unavailable();
    };
    let observed: BTreeSet<_> = operations
        .iter()
        .filter_map(|row| {
            row["ordinal"]
                .as_u64()
                .zip(row["snapshot_sequence"].as_u64())
        })
        .collect();
    let matching = observed.intersection(&completed).count();
    json!({"status":if observed.is_empty() { "no-observed-operations" } else if matching == observed.len() { "observed-operations-matched-unverified" } else { "observed-operations-unmatched-unverified" },
        "scope":"previously recorded unverified comparison, not revalidated against the receipt at report time; not proof of completeness or causality",
        "observed_operations":observed.len(), "matching_operations":matching,
        "unmatched_operations":observed.len() - matching, "receipt_completed_operations":completed.len(),
        "receipt_without_observed_hooks":completed.len() - matching,
        "receipt_completed_without_ordinal":completed_without_ordinal})
}

pub(crate) fn valid_apply_receipt_consistency(value: &Value, join: &Value) -> bool {
    match value["status"].as_str() {
        Some("unavailable") => true,
        Some(
            status @ ("no-observed-operations"
            | "observed-operations-matched-unverified"
            | "observed-operations-unmatched-unverified"),
        ) => {
            let Some(rows) = join["operations"].as_array() else {
                return false;
            };
            let observed: BTreeSet<_> = rows
                .iter()
                .filter_map(|row| {
                    row["ordinal"]
                        .as_u64()
                        .zip(row["snapshot_sequence"].as_u64())
                })
                .collect();
            let (
                Some(count),
                Some(matching),
                Some(unmatched),
                Some(receipt),
                Some(without_hooks),
                Some(without_ordinal),
            ) = (
                value["observed_operations"].as_u64(),
                value["matching_operations"].as_u64(),
                value["unmatched_operations"].as_u64(),
                value["receipt_completed_operations"].as_u64(),
                value["receipt_without_observed_hooks"].as_u64(),
                value["receipt_completed_without_ordinal"].as_u64(),
            )
            else {
                return false;
            };
            count == observed.len() as u64
                && receipt
                    .checked_add(without_ordinal)
                    .is_some_and(|total| total <= (MAX_MARKERS / 2) as u64)
                && matching <= receipt
                && matching.checked_add(unmatched) == Some(count)
                && matching.checked_add(without_hooks) == Some(receipt)
                && match status {
                    "no-observed-operations" => count == 0,
                    "observed-operations-matched-unverified" => count > 0 && unmatched == 0,
                    "observed-operations-unmatched-unverified" => count > 0 && unmatched > 0,
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Validate the public bounded partition before retaining or rendering it.
pub(crate) fn valid_streamed_partition(value: &Value) -> bool {
    let Some(quality) = value["marker_quality"].as_str() else {
        return false;
    };
    let Some(rows) = value["assigned"].as_array() else {
        return false;
    };
    let Some(unmatched) = value["unmatched"].as_object() else {
        return false;
    };
    let Some(observed) = value["observed"].as_u64() else {
        return false;
    };
    if value["status"] != "partial"
        || !matches!(
            quality,
            "unqualified-live-attach" | "recorded-loss" | "not-recorded"
        )
        || (quality != "unqualified-live-attach" && !rows.is_empty())
        || rows.len() > 16_384
        || unmatched.len() > 5
    {
        return false;
    }
    let mut total = 0u64;
    let mut assigned = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        let (Some(turn), Some(hook), Some(count)) = (
            row["turn"].as_u64(),
            row["hook"].as_u64(),
            row["count"].as_u64(),
        ) else {
            return false;
        };
        if turn == 0
            || count == 0
            || hook > super::MAX_SUPERVISOR_HOOK_KIND as u64
            || !seen.insert((turn, hook))
        {
            return false;
        }
        let Some(next) = total.checked_add(count) else {
            return false;
        };
        total = next;
        assigned.insert((turn, hook), count);
    }
    if let Some(operations) = value.get("operations") {
        let Some(operations) = operations.as_array().filter(|rows| rows.len() <= 16_384) else {
            return false;
        };
        let mut per_turn = BTreeMap::<(u64, u64), u64>::new();
        let mut seen = BTreeSet::new();
        let mut ordinals = BTreeMap::new();
        let mut sequences = BTreeMap::new();
        for row in operations {
            let (Some(turn), Some(ordinal), Some(sequence), Some(hook), Some(count)) = (
                row["turn"].as_u64(),
                row["ordinal"].as_u64(),
                row["snapshot_sequence"].as_u64(),
                row["hook"].as_u64(),
                row["count"].as_u64(),
            ) else {
                return false;
            };
            if turn == 0
                || !(2..=MAX_SAFE_INTEGER).contains(&sequence)
                || ordinal > MAX_SAFE_INTEGER
                || count == 0
                || hook > super::MAX_SUPERVISOR_HOOK_KIND as u64
                || !seen.insert((turn, ordinal, sequence, hook))
            {
                return false;
            }
            if ordinals
                .insert(ordinal, (turn, sequence))
                .is_some_and(|previous| previous != (turn, sequence))
                || sequences
                    .insert(sequence, (turn, ordinal))
                    .is_some_and(|previous| previous != (turn, ordinal))
            {
                return false;
            }
            let entry = per_turn.entry((turn, hook)).or_default();
            let Some(sum) = entry.checked_add(count) else {
                return false;
            };
            *entry = sum;
        }
        if per_turn != assigned {
            return false;
        }
    }
    for (reason, count) in unmatched {
        if !matches!(
            reason.as_str(),
            "marker-unavailable-or-loss"
                | "unbound-or-failed-apply"
                | "boundary"
                | "overlapping-apply-windows"
                | "outside-observed-apply"
        ) {
            return false;
        }
        let Some(next) = count.as_u64().and_then(|value| total.checked_add(value)) else {
            return false;
        };
        total = next;
    }
    total == observed
}

/// Extract bounded counts only after validating the existing detailed receipt.
pub(crate) fn receipt_hook_distribution(
    version: u64,
    target_pid: u32,
    receipt: &Value,
) -> Option<(u64, BTreeMap<u64, u64>)> {
    match version {
        3 => {
            let totals = &receipt["hook_totals"];
            if !super::valid_supervisor_hook_counts(totals) {
                return None;
            }
            let counts = totals["counts"]
                .as_array()?
                .iter()
                .map(|row| Some((row["hook_id"].as_u64()?, row["count"].as_u64()?)))
                .collect::<Option<BTreeMap<_, _>>>()?;
            Some((totals["observed"].as_u64()?, counts))
        }
        2 => {
            let collector: Collector = serde_json::from_value(receipt.clone()).ok()?;
            let summary = summarize_collector(2, target_pid, collector, None, None).ok()?;
            if summary["status"] != "partial" {
                return None;
            }
            let events = receipt["events"].as_array()?;
            if events.len() > MAX_EVENTS {
                return None;
            }
            let mut counts = BTreeMap::<u64, u64>::new();
            let mut previous = 0;
            for value in events {
                let event: super::SupervisorHookObservation =
                    serde_json::from_value(value.clone()).ok()?;
                if !event.valid()
                    || usize::from(event.hook_id) > super::MAX_SUPERVISOR_HOOK_KIND
                    || event.sequence <= previous
                {
                    return None;
                }
                previous = event.sequence;
                let count = counts.entry(u64::from(event.hook_id)).or_default();
                *count = count.checked_add(1)?;
            }
            Some((u64::try_from(events.len()).ok()?, counts))
        }
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u8,
    scope: String,
    target: Target,
    collectors: BTreeMap<String, Collector>,
    #[serde(default)]
    settlement_status: Option<String>,
    #[serde(default)]
    controller_attempt: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pid: u32,
    start_time_ticks: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collector {
    status: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    quality: Option<String>,
    #[serde(default)]
    hook_quality: Option<String>,
    #[serde(default)]
    markers: Option<Vec<Marker>>,
    #[serde(default)]
    events: Option<Vec<Event>>,
    #[serde(default)]
    hook_totals: Option<Value>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    sequence: u64,
    attempt_hi: u64,
    attempt_lo: u64,
    ordinal: u64,
    operation: u64,
    phase: u64,
    generation: u64,
    leader_generation: u64,
    monotonic_ns: u64,
    pid: u32,
    tid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    sequence: u64,
    pid: u32,
    tid: u32,
    generation: u64,
    leader_generation: u64,
    hook_id: u16,
    entry_ns: u64,
    exit_ns: u64,
}

fn task(pid: u32, tid: u32, leader_generation: u64, generation: u64) -> Option<Task> {
    (pid != 0
        && tid != 0
        && leader_generation != 0
        && generation != 0
        && (pid != tid || generation == leader_generation))
        .then_some(Task {
            tgid: pid,
            tid,
            leader_start_boottime_ns: leader_generation,
            task_start_boottime_ns: generation,
        })
}

fn unavailable(reason: &str) -> Value {
    json!({"status":"unavailable", "reason":reason})
}

/// Interpret an already size-bounded optional capture without assuming attempt binding.
#[cfg(test)]
pub(crate) fn summarize(value: &Value, identity: Option<&NativeReplayIdentity>) -> Value {
    summarize_with_attempt(value, identity, None)
}

/// Compare attempt-local identifiers as observations, not authentication.
pub(crate) fn summarize_with_attempt(
    value: &Value,
    identity: Option<&NativeReplayIdentity>,
    run_attempt: Option<&str>,
) -> Value {
    if let Some(object) = value.as_object()
        && object.len() == 2
        && value["status"] == "unavailable"
        && let Some(reason) = value["reason"].as_str().filter(|reason| {
            matches!(
                *reason,
                "observation-size-limit"
                    | "unavailable-service-failed"
                    | "unavailable-cleanup-unconfirmed"
                    | "unavailable-settlement-timeout"
                    | "unavailable-malformed-event"
                    | "unavailable-startup-or-disabled"
                    | "unavailable-ack-backpressure"
                    | "unavailable-stop-signal"
            )
        })
    {
        return unavailable(reason);
    }
    let Ok(capture) = serde_json::from_value::<Capture>(value.clone()) else {
        return unavailable("invalid observation schema");
    };
    if !matches!(capture.schema_version, 1..=3)
        || capture.scope != "live-attach-unqualified"
        || capture.settlement_status.as_deref().is_some_and(|status| {
            !matches!(
                status,
                "settled-unqualified"
                    | "unavailable-service-failed"
                    | "unavailable-cleanup-unconfirmed"
                    | "unavailable-settlement-timeout"
            )
        })
        || capture.target.pid == 0
        || capture.target.start_time_ticks == 0
        || capture.collectors.len() != 2
        || !capture.collectors.contains_key("apparmor")
        || !capture.collectors.contains_key("landlock")
    {
        return unavailable("invalid capture scope or target");
    }
    let attempt = capture
        .controller_attempt
        .as_deref()
        .filter(|value| Some(*value) == run_attempt)
        .filter(|_| capture.settlement_status.as_deref() == Some("settled-unqualified"))
        .and_then(parse_attempt);
    let mut summaries = serde_json::Map::new();
    for (name, collector) in capture.collectors {
        let summary = summarize_collector(
            capture.schema_version,
            capture.target.pid,
            collector,
            identity,
            attempt,
        )
        .unwrap_or_else(unavailable);
        summaries.insert(name, summary);
    }
    json!({"status":"partial", "settlement_status":capture.settlement_status, "collectors":summaries})
}

pub(super) fn parse_attempt(value: &str) -> Option<(u64, u64)> {
    let hex = value.strip_prefix("asb-")?;
    if hex.len() != 32 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let hi = u64::from_str_radix(&hex[..16], 16).ok()?;
    let lo = u64::from_str_radix(&hex[16..], 16).ok()?;
    (hi != 0 || lo != 0).then_some((hi, lo))
}

fn summarize_collector(
    version: u8,
    target_pid: u32,
    collector: Collector,
    identity: Option<&NativeReplayIdentity>,
    attempt: Option<(u64, u64)>,
) -> Result<Value, &'static str> {
    if collector.status == "unavailable" {
        return if collector.quality.is_none()
            && collector.hook_quality.is_none()
            && collector.markers.is_none()
            && collector.events.is_none()
            && collector.hook_totals.is_none()
            && collector
                .reason
                .as_deref()
                .is_none_or(|reason| reason == "observation-size-limit")
        {
            Err(if collector.reason.is_some() {
                "observation-size-limit"
            } else {
                "collector observation unavailable"
            })
        } else {
            Err("invalid unavailable collector observation")
        };
    }
    if collector.status != "observed"
        || !matches!(
            collector.quality.as_deref(),
            Some("unqualified-live-attach" | "unavailable-recorded-loss" | "not-recorded")
        )
    {
        return Err("invalid collector observation status");
    }
    if collector.reason.is_some()
        || (version >= 2
            && !matches!(
                collector.hook_quality.as_deref(),
                Some("unqualified-live-attach" | "unavailable-recorded-loss")
            ))
    {
        return Err("invalid collector hook quality");
    }
    if version == 3 {
        if collector.markers.is_some() || collector.events.is_some() {
            return Err("invalid streamed hook totals schema");
        }
        let totals = collector.hook_totals.ok_or("hook totals unavailable")?;
        if !super::valid_supervisor_hook_counts(&totals) {
            return Err("invalid streamed hook totals");
        }
        let observed = totals["observed"].as_u64().ok_or("invalid hook total")?;
        let reason = if collector.quality.as_deref() == Some("unavailable-recorded-loss") {
            "marker-loss"
        } else if collector.quality.as_deref() == Some("not-recorded") {
            "marker-unavailable"
        } else {
            "attempt-binding-unavailable"
        };
        let unmatched = BTreeMap::from([(reason, observed)]);
        return Ok(json!({"status":"partial", "quality":collector.quality,
            "hook_quality":collector.hook_quality,"observed":observed,"assigned":[],
            "hook_totals":totals["counts"],"unmatched":unmatched}));
    }
    if collector.hook_totals.is_some() {
        return Err("unexpected streamed hook totals");
    }
    let markers = collector.markers.ok_or("marker stream unavailable")?;
    if markers.len() > MAX_MARKERS {
        return Err("marker stream exceeds its bound");
    }
    let events = collector.events.ok_or("hook observations not recorded")?;
    if version != 2 || events.len() > MAX_EVENTS {
        return Err("hook observations unavailable or exceed their bound");
    }
    if collector.quality.as_deref() == Some("unavailable-recorded-loss") {
        let mut sequences = BTreeSet::new();
        let mut previous = 0;
        for marker in &markers {
            if task(
                marker.pid,
                marker.tid,
                marker.leader_generation,
                marker.generation,
            )
            .is_none()
                || marker.pid != target_pid
                || marker.sequence <= previous
                || !sequences.insert(marker.sequence)
                || (marker.attempt_hi == 0 && marker.attempt_lo == 0)
                || marker.ordinal > MAX_SAFE_INTEGER
                || marker.operation == 0
                || marker.operation > MAX_SAFE_INTEGER
                || !(1..=3).contains(&marker.phase)
                || marker.monotonic_ns == 0
            {
                return Err("invalid marker observation under marker loss");
            }
            previous = marker.sequence;
        }
        let mut previous = 0;
        for event in &events {
            if task(
                event.pid,
                event.tid,
                event.leader_generation,
                event.generation,
            )
            .is_none()
                || event.sequence <= previous
                || !sequences.insert(event.sequence)
                || event.entry_ns == 0
                || event.entry_ns > event.exit_ns
            {
                return Err("invalid hook observation under marker loss");
            }
            previous = event.sequence;
        }
        return Ok(json!({"status":"partial", "quality":collector.quality,
            "hook_quality":collector.hook_quality, "observed":events.len(), "assigned":[],
            "unmatched":{"marker-loss":events.len()}}));
    }
    let identity = identity.filter(|identity| identity.valid());
    if collector.quality.as_deref() == Some("not-recorded") {
        return Err("marker capture unavailable");
    }
    // Agent-side correspondence is an observation, not an authenticated claim.
    let assignments: BTreeMap<_, _> = identity
        .into_iter()
        .flat_map(NativeReplayIdentity::join_assignments)
        .filter_map(|(ordinal, _, turn, sequence)| {
            sequence.map(|sequence| (ordinal, (turn, sequence)))
        })
        .collect();
    let mut assignment_sequences = BTreeSet::new();
    let assignments = if assignments
        .values()
        .all(|(_, sequence)| assignment_sequences.insert(*sequence))
    {
        assignments
    } else {
        BTreeMap::new()
    };
    let mut marker_validator = super::replay_marker::Validator::default();
    let mut active = BTreeMap::<u64, Marker>::new();
    let mut ordinals = BTreeSet::new();
    let mut windows = BTreeMap::<Task, Vec<(Interval, Option<u64>)>>::new();
    let mut sequences = BTreeSet::new();
    for marker in markers {
        let marker_task = task(
            marker.pid,
            marker.tid,
            marker.leader_generation,
            marker.generation,
        )
        .ok_or("invalid marker task identity")?;
        if marker.pid != target_pid
            || marker.sequence == 0
            || !sequences.insert(marker.sequence)
            || (marker.attempt_hi == 0 && marker.attempt_lo == 0)
            || marker.ordinal > MAX_SAFE_INTEGER
            || marker.operation == 0
            || marker.operation > MAX_SAFE_INTEGER
            || !(1..=3).contains(&marker.phase)
            || marker.monotonic_ns == 0
        {
            return Err("invalid marker identity or sequence");
        }
        let raw = super::replay_marker::Marker {
            sequence: marker.sequence,
            attempt_hi: marker.attempt_hi,
            attempt_lo: marker.attempt_lo,
            ordinal: marker.ordinal,
            operation: marker.operation,
            phase: marker.phase,
            generation: marker.generation,
            leader_generation: marker.leader_generation,
            monotonic_ns: marker.monotonic_ns,
            pid: marker.pid,
            tid: marker.tid,
        };
        marker_validator
            .observe(&raw)
            .map_err(|_| "invalid marker pairing")?;
        if marker.phase == 1 {
            if !ordinals.insert(marker.ordinal) {
                return Err("duplicate marker ordinal");
            }
            active.insert(marker.operation, marker);
        } else {
            let begin = active
                .remove(&marker.operation)
                .ok_or("missing marker begin")?;
            if begin.monotonic_ns >= marker.monotonic_ns {
                return Err("invalid marker interval");
            }
            // Failed, foreign or unmapped operations remain ambiguity-only windows.
            let turn = (marker.phase == 2
                && attempt == Some((marker.attempt_hi, marker.attempt_lo)))
            .then(|| assignments.get(&marker.ordinal))
            .flatten()
            .and_then(|(turn, sequence)| (*sequence == marker.operation).then_some(*turn));
            windows.entry(marker_task).or_default().push((
                Interval {
                    start: begin.monotonic_ns,
                    end: marker.monotonic_ns,
                },
                turn,
            ));
        }
    }
    marker_validator
        .finish()
        .map_err(|_| "incomplete marker stream")?;
    let windows: BTreeMap<_, _> = windows
        .into_iter()
        .map(|(task, windows)| (task, WindowIndex::new(windows)))
        .collect();
    let mut assigned = BTreeMap::<(u64, u16), u64>::new();
    let mut unmatched = BTreeMap::<&str, u64>::new();
    for event in &events {
        let event_task = task(
            event.pid,
            event.tid,
            event.leader_generation,
            event.generation,
        )
        .ok_or("invalid hook task identity")?;
        if event.sequence == 0
            || !sequences.insert(event.sequence)
            || event.entry_ns == 0
            || event.entry_ns > event.exit_ns
        {
            return Err("invalid or duplicate hook observation");
        }
        let interval = Interval {
            start: event.entry_ns,
            end: event.exit_ns,
        };
        let result = if collector.quality.as_deref() == Some("unavailable-recorded-loss") {
            Association::Unattributed(Unattributed::UnverifiedMarkerCompleteness)
        } else {
            windows
                .get(&event_task)
                .map(|index| index.classify(interval))
                .unwrap_or(Association::Unattributed(Unattributed::NoWindow))
        };
        let reason = match result {
            Association::Associated(Some(turn)) => {
                *assigned.entry((turn, event.hook_id)).or_default() += 1;
                continue;
            }
            Association::Associated(None) => "attempt-binding-unavailable",
            Association::Unattributed(Unattributed::NoWindow) => "outside-observed-window",
            Association::Unattributed(Unattributed::Boundary) => "boundary",
            Association::Unattributed(Unattributed::OverlappingWindows) => "overlapping-windows",
            Association::Unattributed(Unattributed::UnverifiedMarkerCompleteness) => "marker-loss",
            Association::Unattributed(_) => "unavailable",
        };
        *unmatched.entry(reason).or_default() += 1;
    }
    let rows: Vec<_> = assigned
        .into_iter()
        .map(|((turn, hook_id), count)| json!({"turn":turn,"hook_id":hook_id,"count":count}))
        .collect();
    Ok(
        json!({"status":"partial", "quality":collector.quality, "hook_quality":collector.hook_quality, "observed":events.len(), "assigned":rows, "unmatched":unmatched}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_receipt_reconciliation_is_bounded_and_unverified() {
        let join = json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":2,"assigned":[{"turn":1,"hook":7,"count":2}],"unmatched":{},
            "operations":[{"turn":1,"ordinal":0,"snapshot_sequence":2,"hook":7,"count":2}]});
        let receipt = json!({"schema_version":1,"status":"observed-unverified","origin":"unverified",
            "completeness":"unverified","causal_attribution":false,"terminal_received":true,"eof":true,
            "dropped":0,"invalid":false,"unmatched_begins":0,"received":2,"events":[
                {"phase":"begin","snapshot_sequence":2,"ordinal_candidate":0,"outcome":null},
                {"phase":"end","snapshot_sequence":2,"ordinal_candidate":0,"outcome":"completed"}]});
        let result = apply_receipt_consistency(&receipt, &join);
        assert_eq!(result["status"], "observed-operations-matched-unverified");
        assert_eq!(result["matching_operations"], 1);
        assert_eq!(result["receipt_without_observed_hooks"], 0);
        assert_eq!(result["receipt_completed_without_ordinal"], 0);
        assert!(valid_apply_receipt_consistency(&result, &join));
        let mut extra = receipt.clone();
        extra["received"] = json!(4);
        extra["events"].as_array_mut().unwrap().extend([
            json!({"phase":"begin","snapshot_sequence":3,"ordinal_candidate":1,"outcome":null}),
            json!({"phase":"end","snapshot_sequence":3,"ordinal_candidate":1,"outcome":"completed"}),
        ]);
        let result = apply_receipt_consistency(&extra, &join);
        assert_eq!(result["status"], "observed-operations-matched-unverified");
        assert_eq!(result["receipt_without_observed_hooks"], 1);
        assert!(valid_apply_receipt_consistency(&result, &join));
        let mut unknown = extra.clone();
        unknown["received"] = json!(6);
        unknown["events"].as_array_mut().unwrap().extend([
            json!({"phase":"begin","snapshot_sequence":4,"ordinal_candidate":null,"outcome":null}),
            json!({"phase":"end","snapshot_sequence":4,"ordinal_candidate":null,"outcome":"completed"}),
        ]);
        let unknown_result = apply_receipt_consistency(&unknown, &join);
        assert_eq!(unknown_result["receipt_completed_operations"], 2);
        assert_eq!(unknown_result["receipt_without_observed_hooks"], 1);
        assert_eq!(unknown_result["receipt_completed_without_ordinal"], 1);
        assert!(valid_apply_receipt_consistency(&unknown_result, &join));
        let mut malformed_unknown = unknown_result.clone();
        malformed_unknown["receipt_completed_without_ordinal"] = json!(MAX_MARKERS);
        assert!(!valid_apply_receipt_consistency(&malformed_unknown, &join));
        malformed_unknown
            .as_object_mut()
            .unwrap()
            .remove("receipt_completed_without_ordinal");
        assert!(!valid_apply_receipt_consistency(&malformed_unknown, &join));
        let mut tampered = result.clone();
        tampered["receipt_without_observed_hooks"] = json!(0);
        assert!(!valid_apply_receipt_consistency(&tampered, &join));
        let empty_join = json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":0,"assigned":[],"unmatched":{},"operations":[]});
        let empty_result = apply_receipt_consistency(&extra, &empty_join);
        assert_eq!(empty_result["status"], "no-observed-operations");
        assert_eq!(empty_result["receipt_without_observed_hooks"], 2);
        assert!(valid_apply_receipt_consistency(&empty_result, &empty_join));
        let mut bad = receipt.clone();
        bad["events"][1]["outcome"] = json!("failed");
        let result = apply_receipt_consistency(&bad, &join);
        assert_eq!(result["status"], "observed-operations-unmatched-unverified");
        assert_eq!(result["unmatched_operations"], 1);
        assert!(valid_apply_receipt_consistency(&result, &join));
        for field in ["terminal_received", "eof"] {
            let mut bad = receipt.clone();
            bad[field] = json!(false);
            assert_eq!(
                apply_receipt_consistency(&bad, &join)["status"],
                "unavailable"
            );
        }
        for (field, value) in [
            ("dropped", json!(1)),
            ("received", json!(1)),
            ("invalid", json!(true)),
        ] {
            let mut bad = receipt.clone();
            bad[field] = value;
            assert_eq!(
                apply_receipt_consistency(&bad, &join)["status"],
                "unavailable"
            );
        }
        let mut bad = receipt.clone();
        bad["events"][1]["ordinal_candidate"] = json!(1);
        assert_eq!(
            apply_receipt_consistency(&bad, &join)["status"],
            "unavailable"
        );
        let mut bad = join.clone();
        bad["operations"][0]["count"] = json!(1);
        assert!(!valid_streamed_partition(&bad));
    }

    #[test]
    fn streamed_totals_remain_unassigned_and_preserve_loss() {
        let mut data = capture();
        data["schema_version"] = json!(3);
        data["collectors"]["apparmor"] = json!({"status":"observed",
            "quality":"unavailable-recorded-loss","hook_quality":"unavailable-recorded-loss",
            "hook_totals":{"observed":100001,"counts":[{"hook_id":7,"count":100001}]}});
        let report = summarize(&data, Some(&identity()));
        assert_eq!(report["collectors"]["apparmor"]["observed"], 100001);
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["marker-loss"],
            100001
        );
        assert_eq!(report["collectors"]["apparmor"]["assigned"], json!([]));
        assert_eq!(
            report["collectors"]["apparmor"]["hook_quality"],
            "unavailable-recorded-loss"
        );
        data["collectors"]["apparmor"]["hook_totals"]["counts"][0]["count"] = json!(3);
        assert_eq!(
            summarize(&data, Some(&identity()))["collectors"]["apparmor"]["status"],
            "unavailable"
        );
    }

    fn identity() -> NativeReplayIdentity {
        serde_json::from_value(json!({"schema_version":1,"agent":"pi","completed_exchanges":1,"overflow":false,"unassigned_count":0,"assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-0","turn":1,"broker_observed_snapshot_sequence":2}]})).unwrap()
    }

    fn capture() -> Value {
        json!({"schema_version":2,"scope":"live-attach-unqualified","settlement_status":"settled-unqualified","target":{"pid":42,"start_time_ticks":100},"collectors":{
            "apparmor":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach","markers":[
                {"sequence":1,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":1,"generation":10,"leader_generation":10,"monotonic_ns":100,"pid":42,"tid":42},
                {"sequence":3,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":2,"generation":10,"leader_generation":10,"monotonic_ns":200,"pid":42,"tid":42}
            ],"events":[
                {"sequence":2,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":7,"entry_ns":120,"exit_ns":130},
                {"sequence":4,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":7,"entry_ns":200,"exit_ns":210},
                {"sequence":5,"pid":43,"tid":43,"generation":11,"leader_generation":11,"hook_id":8,"entry_ns":120,"exit_ns":130}
            ]},"landlock":{"status":"unavailable"}}})
    }

    #[test]
    fn observed_correspondence_requires_matching_attempt_and_sequence_for_both_agents() {
        let attempt = "asb-00000000000000010000000000000002";
        for agent in ["pi", "opencode"] {
            let mut raw = serde_json::to_value(identity()).unwrap();
            raw["agent"] = json!(agent);
            let identity: NativeReplayIdentity = serde_json::from_value(raw.clone()).unwrap();
            let mut data = capture();
            data["controller_attempt"] = json!(attempt);
            let observed = summarize_with_attempt(&data, Some(&identity), Some(attempt));
            assert_eq!(
                observed["collectors"]["apparmor"]["assigned"],
                json!([{"turn":1,"hook_id":7,"count":1}])
            );
            assert_eq!(
                observed["collectors"]["apparmor"]["unmatched"]["boundary"],
                1
            );
            for other in [
                None,
                Some("asb-00000000000000010000000000000003"),
                Some("bad"),
            ] {
                let result = summarize_with_attempt(&data, Some(&identity), other);
                assert_eq!(result["collectors"]["apparmor"]["assigned"], json!([]));
            }
            data["settlement_status"] = json!("unavailable-settlement-timeout");
            assert_eq!(
                summarize_with_attempt(&data, Some(&identity), Some(attempt))["collectors"]["apparmor"]
                    ["assigned"],
                json!([])
            );
            data["settlement_status"] = json!("settled-unqualified");
            for marker in data["collectors"]["apparmor"]["markers"]
                .as_array_mut()
                .unwrap()
            {
                marker["attempt_lo"] = json!(3);
            }
            assert_eq!(
                summarize_with_attempt(&data, Some(&identity), Some(attempt))["collectors"]["apparmor"]
                    ["assigned"],
                json!([])
            );
            for marker in data["collectors"]["apparmor"]["markers"]
                .as_array_mut()
                .unwrap()
            {
                marker["attempt_lo"] = json!(2);
            }
            raw["assigned"][0]["broker_observed_snapshot_sequence"] = json!(3);
            let wrong: NativeReplayIdentity = serde_json::from_value(raw).unwrap();
            assert_eq!(
                summarize_with_attempt(&data, Some(&wrong), Some(attempt))["collectors"]["apparmor"]
                    ["assigned"],
                json!([])
            );
            data["collectors"]["apparmor"]["quality"] = json!("unavailable-recorded-loss");
            assert_eq!(
                summarize_with_attempt(&data, Some(&identity), Some(attempt))["collectors"]["apparmor"]
                    ["unmatched"]["marker-loss"],
                3
            );
        }
    }

    #[test]
    fn conflicting_unmapped_or_failed_window_prevents_observed_correspondence() {
        let attempt = "asb-00000000000000010000000000000002";
        for phase in [2, 3] {
            let mut data = capture();
            data["controller_attempt"] = json!(attempt);
            let markers = data["collectors"]["apparmor"]["markers"]
                .as_array_mut()
                .unwrap();
            let mut begin = markers[0].clone();
            let mut end = markers[1].clone();
            begin["sequence"] = json!(2);
            begin["ordinal"] = json!(1);
            begin["operation"] = json!(3);
            begin["monotonic_ns"] = json!(110);
            end["sequence"] = json!(4);
            end["ordinal"] = json!(1);
            end["operation"] = json!(3);
            end["phase"] = json!(phase);
            end["monotonic_ns"] = json!(190);
            markers.insert(1, begin);
            markers.push(end);
            for (index, event) in data["collectors"]["apparmor"]["events"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .enumerate()
            {
                event["sequence"] = json!(index + 5);
            }
            let result = summarize_with_attempt(&data, Some(&identity()), Some(attempt));
            assert_eq!(result["collectors"]["apparmor"]["assigned"], json!([]));
            assert_eq!(
                result["collectors"]["apparmor"]["unmatched"]["overlapping-windows"],
                1
            );
        }
    }

    #[test]
    fn summarizes_strict_same_task_intervals_and_keeps_unmatched() {
        let report = summarize(&capture(), Some(&identity()));
        let apparmor = &report["collectors"]["apparmor"];
        assert_eq!(apparmor["observed"], 3);
        assert_eq!(apparmor["assigned"], json!([]));
        assert_eq!(apparmor["unmatched"]["attempt-binding-unavailable"], 1);
        assert_eq!(apparmor["unmatched"]["boundary"], 1);
        assert_eq!(apparmor["unmatched"]["outside-observed-window"], 1);
        assert_eq!(report["collectors"]["landlock"]["status"], "unavailable");
    }

    #[test]
    fn failed_and_unmapped_pairs_are_not_assigned() {
        let mut data = capture();
        data["collectors"]["apparmor"]["markers"][1]["phase"] = json!(3);
        let report = summarize(&data, Some(&identity()));
        assert_eq!(report["collectors"]["apparmor"]["assigned"], json!([]));
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["attempt-binding-unavailable"],
            1
        );
        data["collectors"]["apparmor"]["markers"][1]["phase"] = json!(2);
        for marker in data["collectors"]["apparmor"]["markers"]
            .as_array_mut()
            .unwrap()
        {
            marker["operation"] = json!(3);
        }
        let report = summarize(&data, Some(&identity()));
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["attempt-binding-unavailable"],
            1
        );
    }

    #[test]
    fn opencode_identity_and_recorded_loss_remain_partial() {
        let mut data = capture();
        data["collectors"]["apparmor"]["quality"] = json!("unavailable-recorded-loss");
        let mut identity = serde_json::to_value(identity()).unwrap();
        identity["agent"] = json!("opencode");
        let identity: NativeReplayIdentity = serde_json::from_value(identity).unwrap();
        let report = summarize(&data, Some(&identity));
        assert_eq!(report["collectors"]["apparmor"]["status"], "partial");
        assert_eq!(
            report["collectors"]["apparmor"]["quality"],
            "unavailable-recorded-loss"
        );
        assert_eq!(report["collectors"]["apparmor"]["assigned"], json!([]));
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["marker-loss"],
            3
        );
    }

    #[test]
    fn cross_attempt_same_ordinal_and_sequence_never_assigns() {
        let mut data = capture();
        for marker in data["collectors"]["apparmor"]["markers"]
            .as_array_mut()
            .unwrap()
        {
            marker["attempt_hi"] = json!(999);
            marker["attempt_lo"] = json!(888);
        }
        let result = summarize(&data, Some(&identity()));
        assert_eq!(result["collectors"]["apparmor"]["assigned"], json!([]));
        assert_eq!(
            result["collectors"]["apparmor"]["unmatched"]["attempt-binding-unavailable"],
            1
        );
    }

    #[test]
    fn recorded_marker_loss_never_assigns_even_with_surviving_pair() {
        let mut data = capture();
        data["collectors"]["apparmor"]["quality"] = json!("unavailable-recorded-loss");
        let result = summarize(&data, Some(&identity()));
        assert_eq!(result["collectors"]["apparmor"]["assigned"], json!([]));
        assert_eq!(
            result["collectors"]["apparmor"]["unmatched"]["marker-loss"],
            3
        );
        data["collectors"]["apparmor"]["events"][0]["sequence"] = json!(1);
        assert_eq!(
            summarize(&data, Some(&identity()))["collectors"]["apparmor"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn marker_and_hook_bounds_fail_closed() {
        let mut data = capture();
        let marker = data["collectors"]["apparmor"]["markers"][0].clone();
        data["collectors"]["apparmor"]["markers"] = json!(vec![marker; MAX_MARKERS + 1]);
        assert_eq!(
            summarize(&data, Some(&identity()))["collectors"]["apparmor"]["reason"],
            "marker stream exceeds its bound"
        );
        let mut data = capture();
        let event = data["collectors"]["apparmor"]["events"][0].clone();
        data["collectors"]["apparmor"]["events"] = json!(vec![event; MAX_EVENTS + 1]);
        assert_eq!(
            summarize(&data, Some(&identity()))["collectors"]["apparmor"]["reason"],
            "hook observations unavailable or exceed their bound"
        );
    }

    #[test]
    fn overlapping_pairs_do_not_assign_even_when_one_is_mapped() {
        let mut data = capture();
        let markers = data["collectors"]["apparmor"]["markers"]
            .as_array_mut()
            .unwrap();
        let mut begin = markers[0].clone();
        let mut end = markers[1].clone();
        begin["sequence"] = json!(2);
        begin["ordinal"] = json!(1);
        begin["operation"] = json!(3);
        begin["monotonic_ns"] = json!(110);
        end["sequence"] = json!(4);
        end["ordinal"] = json!(1);
        end["operation"] = json!(3);
        end["monotonic_ns"] = json!(190);
        markers.insert(1, begin);
        markers.push(end);
        let events = data["collectors"]["apparmor"]["events"]
            .as_array_mut()
            .unwrap();
        for (index, event) in events.iter_mut().enumerate() {
            event["sequence"] = json!(index + 5);
        }
        let report = summarize(&data, Some(&identity()));
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["overlapping-windows"],
            1
        );
        assert_eq!(report["collectors"]["apparmor"]["assigned"], json!([]));
    }

    #[test]
    fn rejects_bad_pairs_duplicate_frames_and_missing_identity() {
        for index in 0..4 {
            let mut data = capture();
            match index {
                0 => data["collectors"]["apparmor"]["markers"][1]["attempt_hi"] = json!(99),
                1 => data["collectors"]["apparmor"]["events"][0]["sequence"] = json!(1),
                2 => data["collectors"]["apparmor"]["markers"]
                    .as_array_mut()
                    .unwrap()
                    .pop()
                    .map(|_| ())
                    .unwrap(),
                _ => data["collectors"]["apparmor"]["events"][0]["private_path"] = json!("secret"),
            }
            assert_ne!(
                summarize(&data, Some(&identity()))["collectors"]["apparmor"]["status"],
                "partial"
            );
        }
        assert_eq!(
            summarize(&capture(), None)["collectors"]["apparmor"]["assigned"],
            json!([])
        );
    }

    #[test]
    fn old_marker_only_capture_is_unavailable_not_zero() {
        let mut data = capture();
        data["schema_version"] = json!(1);
        data["collectors"]["apparmor"]
            .as_object_mut()
            .unwrap()
            .remove("events");
        let report = summarize(&data, Some(&identity()));
        assert_eq!(report["collectors"]["apparmor"]["status"], "unavailable");
        assert_eq!(
            report["collectors"]["apparmor"]["reason"],
            "hook observations not recorded"
        );
    }
}
