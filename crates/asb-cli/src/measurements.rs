//! Optional, file-backed measurements for a benchmark run.
//!
//! Measurement collection is deliberately opt-in.  The default run path does
//! not inspect the host or start any auxiliary process.  When enabled, every
//! result is written as bounded JSON so later processing never has to parse
//! terminal output.

use crate::collectors;
pub(crate) mod analysis;
mod arm_clock;
#[cfg(any(test, target_os = "linux"))]
#[allow(dead_code)] // Infrastructure only; no production caller has been qualified.
mod boundary_coordinator;
pub(crate) mod capture_consistency;
mod cohort;
#[cfg(target_os = "linux")]
mod collector_channel_launcher;
mod execution_window;
#[cfg(target_os = "linux")]
pub(crate) mod marker_descriptor;
#[cfg(target_os = "linux")]
pub(crate) const MAX_SUPERVISOR_OBSERVATION_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_SUPERVISOR_HOOK_EVENTS: usize = 65_536;
pub(crate) const MAX_SUPERVISOR_HOOK_KIND: usize = 81;

/// Bounded totals of validated wire events; they do not imply turn ownership.
#[derive(Clone, Debug, Default)]
pub(crate) struct SupervisorHookCounts {
    counts: BTreeMap<u16, u64>,
    total: u64,
}

impl SupervisorHookCounts {
    pub(crate) fn observe(&mut self, event: &SupervisorHookObservation) -> Result<(), String> {
        if !event.valid() || usize::from(event.hook_id) > MAX_SUPERVISOR_HOOK_KIND {
            return Err("invalid supervisor hook identity or interval".into());
        }
        let count = self.counts.entry(event.hook_id).or_default();
        *count = count
            .checked_add(1)
            .ok_or("supervisor hook count overflow")?;
        self.total = self
            .total
            .checked_add(1)
            .ok_or("supervisor hook count overflow")?;
        Ok(())
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        let counts: Vec<_> = self
            .counts
            .iter()
            .map(|(hook_id, count)| serde_json::json!({"hook_id":hook_id,"count":count}))
            .collect();
        serde_json::json!({"observed":self.total,"counts":counts})
    }
}

/// Validate bounded totals before accepting their optional transport.
pub(crate) fn valid_supervisor_hook_counts(value: &serde_json::Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let Some(observed) = value["observed"].as_u64() else {
        return false;
    };
    let Some(rows) = value["counts"].as_array() else {
        return false;
    };
    if object.len() != 2 || rows.len() > MAX_SUPERVISOR_HOOK_KIND + 1 {
        return false;
    }
    let mut previous = None;
    let mut sum = 0u64;
    for row in rows {
        let (Some(row_object), Some(id), Some(count)) = (
            row.as_object(),
            row["hook_id"].as_u64(),
            row["count"].as_u64(),
        ) else {
            return false;
        };
        if row_object.len() != 2
            || id > MAX_SUPERVISOR_HOOK_KIND as u64
            || count == 0
            || previous.is_some_and(|prior| id <= prior)
        {
            return false;
        }
        let Some(next) = sum.checked_add(count) else {
            return false;
        };
        previous = Some(id);
        sum = next;
    }
    sum == observed
}

#[cfg(target_os = "linux")]
pub(crate) fn unavailable_supervisor_temporal_observations(
    reason: &'static str,
) -> [serde_json::Value; 2] {
    std::array::from_fn(|index| {
        serde_json::json!({
            "schema_version":1,"collector":(["apparmor", "landlock"][index]),
            "status":"unavailable", "reason":reason
        })
    })
}

#[cfg(target_os = "linux")]
fn ensure_supervisor_status_fits(record: &mut serde_json::Value) {
    if record.get("supervisor_temporal_observations").is_none()
        || crate::evidence::json_bytes(record).is_ok_and(|bytes| bytes.len() <= 1024 * 1024)
    {
        return;
    }
    let unavailable = unavailable_supervisor_temporal_observations("summary size limit exceeded");
    record["supervisor_temporal_observations"] = serde_json::json!({
        "apparmor": unavailable[0], "landlock": unavailable[1]
    });
    if crate::evidence::json_bytes(record).map_or(true, |bytes| bytes.len() > 1024 * 1024) {
        record["supervisor_temporal_observations"] = serde_json::json!({
            "apparmor": {"status":"unavailable"},
            "landlock": {"status":"unavailable"}
        });
    }
    if crate::evidence::json_bytes(record).map_or(true, |bytes| bytes.len() > 1024 * 1024) {
        record
            .as_object_mut()
            .unwrap()
            .remove("supervisor_temporal_observations");
    }
}

#[cfg(target_os = "linux")]
fn attach_supervisor_temporal_observations(
    record: &mut serde_json::Value,
    observations: Option<&[serde_json::Value; 2]>,
) {
    let Some(observations) = observations else {
        return;
    };
    record["supervisor_temporal_observations"] = serde_json::json!({
        "apparmor": observations[0], "landlock": observations[1]
    });
    ensure_supervisor_status_fits(record);
}

pub(crate) type SupervisorObservations = (
    Vec<replay_marker::Marker>,
    Vec<SupervisorHookObservation>,
    &'static str,
    &'static str,
);

/// Path-free observed hook interval, using boot-time task generations.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisorHookObservation {
    pub sequence: u64,
    pub pid: u32,
    pub tid: u32,
    pub generation: u64,
    pub leader_generation: u64,
    pub hook_id: u16,
    pub entry_ns: u64,
    pub exit_ns: u64,
}

impl SupervisorHookObservation {
    pub(crate) fn valid(&self) -> bool {
        self.sequence > 0
            && self.pid > 0
            && self.tid > 0
            && self.generation > 0
            && self.leader_generation > 0
            && (self.pid != self.tid || self.generation == self.leader_generation)
            && self.entry_ns > 0
            && self.entry_ns <= self.exit_ns
    }
}
pub(crate) mod phase_alignment;
mod producer;
#[cfg(target_os = "linux")]
pub(crate) use producer::with_supervisor_compression;
/// A marker or hook in its original collector wire order.
#[cfg(target_os = "linux")]
pub(crate) enum SupervisorStreamRecord<'a> {
    Marker(&'a replay_marker::Marker),
    Launch(&'a replay_marker::Launch),
    ChildLaunch(&'a replay_marker::ChildLaunch),
    LaunchNonce(&'a replay_marker::LaunchNonce),
    Hook(&'a SupervisorHookObservation),
    Lifecycle(&'a SupervisorLifecycleObservation),
}

/// Collector-observed lifecycle identity; zero leader generation means unknown.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(crate) struct SupervisorLifecycleObservation {
    pub sequence: u64,
    pub fork: bool,
    pub parent_pid: u32,
    pub parent_tid: u32,
    pub parent_generation: u64,
    pub parent_leader_generation: u64,
    pub child_pid: u32,
    pub child_tid: u32,
    pub child_generation: u64,
    pub child_leader_generation: u64,
    pub timestamp_ns: u64,
}

pub(crate) mod replay_marker;
pub(crate) mod supervisor_observation;
#[cfg(target_os = "linux")]
pub(crate) mod supervisor_stream;
#[cfg(target_os = "linux")]
pub(crate) use producer::StartupFailureStopGuard;
#[cfg(target_os = "linux")]
pub(crate) use producer::{current_startup_owner, record_current_custody_failure};
#[derive(Clone, Copy)]
pub(crate) enum ConstructorInterruption {
    Preflight,
    Settled,
}
thread_local! {
    static CONSTRUCTOR_INTERRUPTED: std::cell::Cell<Option<ConstructorInterruption>> = const { std::cell::Cell::new(None) };
}
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_STARTUP_SETTLEMENT_BUDGET: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn set_test_startup_settlement_budget(budget: Option<Duration>) {
    TEST_STARTUP_SETTLEMENT_BUDGET.with(|slot| slot.set(budget));
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn successful_run_fixture() -> RunMeasurement<'static> {
    lifecycle_fault_tests::successful_run_fixture()
}

pub(crate) fn take_constructor_interruption() -> Option<ConstructorInterruption> {
    CONSTRUCTOR_INTERRUPTED.with(|state| state.replace(None))
}
#[cfg(target_os = "linux")]
pub(crate) use collector_channel_launcher::entry as collector_channel_launch;
#[cfg(target_os = "linux")]
pub(crate) use producer::MarkerHandoffFailure;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use producer::StartupObservation;
#[cfg(target_os = "linux")]
pub(crate) use producer::StartupPoll;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use producer::{
    inject_admission_cleanup_failure, inject_before_principal_pause, inject_early_capture_failure,
    inject_principal_exit_pause, inject_worker_spawn_failure, pause_test_principal_exit,
};
pub(crate) mod callback_windows;
#[allow(dead_code)] // Unwired prototype; qualified evidence producers do not yet exist.
pub(crate) mod causal_task_attribution;
#[allow(dead_code)] // Experimental join; controller-owned provenance is not yet available.
pub(crate) mod replay_identity_join;
mod snapshot;
#[allow(dead_code)] // Standalone infrastructure; real evidence is not yet wired or qualified.
pub(crate) mod turn_attribution;
pub(crate) mod turns;
pub(crate) use execution_window::monotonic_ns;
pub(crate) use producer::MAX_PROCESS_STOP_BUDGET;
pub(crate) use producer::MAX_STREAM_BYTES as MAX_PRODUCER_STREAM_BYTES;
pub(crate) use producer::command as producer_command;
#[cfg(target_os = "linux")]
pub(crate) use producer::natural_command;
pub(crate) use producer::{Completion as ProducerCompletion, Policy as ProducerPolicy, Producer};
#[cfg(test)]
use snapshot::ProcessTreeSnapshot;
pub(crate) use snapshot::{SnapshotCommand, bounded_command, bounded_version};
#[cfg(test)]
mod coverage_tests;
pub use cohort::ExecutionCohort;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Child;
use std::process::{Command, Stdio};
use std::rc::Rc;
#[cfg(any(test, target_os = "linux"))]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CAPTURE: usize = 256 * 1024;
static NEXT_TRACE_ID: AtomicU64 = AtomicU64::new(0);

pub use crate::usage::TokenUsage;

/// Wall-clock and process-accounting measurements for one benchmark component.
///
/// Values that cannot be observed portably are left `null`; ASB never infers
/// network or I/O time from a residual wall-clock duration.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ComponentTiming {
    pub wall_ms: u128,
    pub cpu_user_ms: Option<f64>,
    pub cpu_system_ms: Option<f64>,
    pub cpu_accounting_source: Option<String>,
    pub io_wait_ms: Option<f64>,
    pub scheduler_wait_ms: Option<f64>,
    pub network_wait_ms: Option<f64>,
}

/// A PID is reusable; samplers bind it to one kernel process generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TargetLiveness {
    Alive,
    Exited,
    Unknown,
}

impl ProcessIdentity {
    pub(crate) fn read(pid: u32) -> Option<Self> {
        Self::read_at(Path::new("/proc"), pid)
    }

    fn read_at(proc: &Path, pid: u32) -> Option<Self> {
        Self::record_at(proc, pid).map(|(identity, _)| identity)
    }

    fn record_at(proc: &Path, pid: u32) -> Option<(Self, u32)> {
        let mut stat = String::new();
        File::open(proc.join(pid.to_string()).join("stat"))
            .ok()?
            .take(65537)
            .read_to_string(&mut stat)
            .ok()?;
        if stat.len() > 65536 || stat.split_whitespace().next()?.parse::<u32>().ok()? != pid {
            return None;
        }
        let fields = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .collect::<Vec<_>>();
        if matches!(*fields.first()?, "Z" | "X" | "x") {
            return None;
        }
        let start_time_ticks = fields.get(19)?.parse().ok()?;
        let parent = fields.get(1)?.parse().ok()?;
        (start_time_ticks > 0).then_some((
            Self {
                pid,
                start_time_ticks,
            },
            parent,
        ))
    }

    pub(crate) fn matches(self) -> bool {
        self.matches_at(Path::new("/proc"))
    }

    pub(crate) fn parent(self) -> Option<Self> {
        let (observed, parent) = Self::record_at(Path::new("/proc"), self.pid)?;
        if observed != self {
            return None;
        }
        let parent = Self::read(parent)?;
        self.matches().then_some(parent)
    }

    fn matches_at(self, proc: &Path) -> bool {
        Self::read_at(proc, self.pid) == Some(self)
    }

    pub(crate) fn liveness_at(self, proc: &Path) -> TargetLiveness {
        let path = proc.join(self.pid.to_string()).join("stat");
        let mut stat = String::new();
        let mut file = match File::open(path) {
            Ok(file) => file,
            // Proc visibility, including hidepid and mount replacement, cannot
            // by itself prove the measured process exited.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return TargetLiveness::Unknown;
            }
            Err(_) => return TargetLiveness::Unknown,
        };
        if (&mut file).take(65537).read_to_string(&mut stat).is_err()
            || stat.len() > 65536
            || stat
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                != Some(self.pid)
        {
            return TargetLiveness::Unknown;
        }
        let Some((_, fields)) = stat.rsplit_once(')') else {
            return TargetLiveness::Unknown;
        };
        let fields = fields.split_whitespace().collect::<Vec<_>>();
        let Some(start_ticks) = fields
            .get(19)
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
        else {
            return TargetLiveness::Unknown;
        };
        if start_ticks != self.start_time_ticks {
            return TargetLiveness::Exited;
        }
        match fields.first().copied() {
            Some("Z" | "X" | "x") => TargetLiveness::Exited,
            Some(_) => TargetLiveness::Alive,
            None => TargetLiveness::Unknown,
        }
    }

    pub(crate) fn in_tree(self, root: Self) -> bool {
        self.in_tree_at(root, Path::new("/proc"))
    }

    fn in_tree_at(self, root: Self, proc: &Path) -> bool {
        if !root.matches_at(proc) {
            return false;
        }
        let mut current = self;
        let mut seen = BTreeSet::new();
        for _ in 0..512 {
            if !seen.insert(current.pid) {
                return false;
            }
            let Some((observed, parent)) = Self::record_at(proc, current.pid) else {
                return false;
            };
            if observed != current {
                return false;
            }
            if current == root {
                return self.matches_at(proc) && root.matches_at(proc);
            }
            let Some(identity) = Self::read_at(proc, parent) else {
                return false;
            };
            current = identity;
        }
        false
    }
}

#[allow(dead_code)]
pub(crate) type TreeSnapshotArguments = Box<dyn Fn(&[u32]) -> SnapshotCommand + Send>;

#[derive(Debug, Serialize)]
struct ComponentMeasurements {
    schema_version: u32,
    clock_ticks_per_second: Option<u64>,
    components: BTreeMap<String, ComponentTiming>,
}

/// Stable names used in generated configuration files and downstream tools.
pub fn available_collectors() -> Vec<String> {
    collectors::all()
        .iter()
        .map(|collector| collector.id().to_owned())
        .collect()
}

/// Collectors selected when a user does not explicitly choose measurements.
///
/// Adapters declare whether they belong to the default set. Heavy profiling
/// and optional privileged collectors remain discoverable and explicitly
/// selectable. `--measure all` includes every registered collector.
pub fn default_collectors() -> Vec<String> {
    collectors::all()
        .iter()
        .filter(|collector| collector.default_enabled())
        .map(|collector| collector.id().to_owned())
        .collect()
}

/// Concise descriptions for human-facing collector discovery.
pub fn collector_description(id: &str) -> Option<&'static str> {
    collectors::find(id).map(|collector| collector.description())
}

#[derive(Debug, Clone, Serialize)]
pub struct RunMeasurement<'a> {
    /// Validated supervisor observation; neither completeness nor causality is implied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) supervisor_observation: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) approximate_replay: bool,
    /// Replay transports selected for this attempt; not a completeness claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) replay_selection: Option<crate::runner::ReplaySelection>,
    /// Guest-attested consumption of the selected native tool stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_replay_consumed: Option<bool>,
    /// Exact runtime identity inputs; independently usable without a run log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) planning: Option<&'a crate::planning::ResolvedPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) effective_budgets: Option<crate::planning::EffectiveBudgets>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) execution: Option<&'a crate::runner::campaign::ExecutionIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) recording: Option<&'a crate::runner::recording::Evidence>,
    #[serde(flatten)]
    pub(crate) observation: crate::process_termination::Observation,
    pub(crate) execution_plan_fingerprint: Option<&'a str>,
    pub(crate) module: Option<&'a crate::workloads::contracts::ModuleDescriptor>,
    pub(crate) benchmark_outcome: Option<&'a crate::workloads::outcome::BenchmarkOutcome>,
    pub replica_index: Option<usize>,
    pub execution_cohort: Option<&'a ExecutionCohort>,
    pub schema_version: u32,
    pub run_id: String,
    pub(crate) status: crate::runner::disposition::RunStatus,
    pub success: bool,
    pub process_success: bool,
    pub workload_success: Option<bool>,
    pub workload_resource_disposition: Option<crate::workloads::ResourceDisposition>,
    pub workload_artifacts: &'a [PathBuf],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub(crate) ignored_failures: &'a [crate::runner::disposition::RunFailure],
    pub(crate) failure_kind: Option<crate::runner::disposition::FailureKind>,
    pub failure_reason: Option<&'a str>,
    pub success_rate: Option<f64>,
    pub adapter_smoke_success: Option<bool>,
    pub agent: &'a str,
    pub workload: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<&'a crate::workloads::TaskIdentity>,
    pub workload_evaluation: &'a str,
    pub workload_baseline_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_baseline: Option<&'a crate::workloads::BaselineEvidence>,
    pub workload_failure: Option<&'a crate::workloads::EvaluationFailure>,
    pub provider: &'a str,
    pub model: &'a str,
    pub elapsed_ms: u128,
    pub exit_code: Option<i32>,
    pub token_usage: TokenUsage,
    pub steps: Option<u64>,
    /// Number of structured tool-call events retained in tool-calls.json.
    ///
    /// A replay that did not validate cannot establish which prefix of the
    /// cassette was served, so it must remain unavailable rather than being
    /// presented as zero calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_count: Option<usize>,
    #[serde(skip)]
    pub(crate) tool_calls: &'a [crate::proxy::tool_calls::ToolCall],
    pub started_unix_ms: u128,
}

impl RunMeasurement<'_> {
    fn accept_supervisor_observation(
        &mut self,
        observation: Option<serde_json::Value>,
        session_temporal_publication: &str,
    ) {
        // Sweep checkpoint recovery has a 1 MiB run-record limit. Optional
        // evidence must never make an otherwise valid run exceed that limit.
        self.supervisor_observation = None;
        let Some(observation) = observation else {
            return;
        };
        self.supervisor_observation = bound_supervisor_observation(observation, |candidate| {
            let mut record = self.clone();
            record.supervisor_observation = Some(candidate.clone());
            run_measurement_record(&record, session_temporal_publication)
                .and_then(|record| crate::evidence::json_bytes(&record))
                .is_ok_and(|bytes| bytes.len() <= 1024 * 1024)
        });
    }
}

fn run_measurement_record(
    measurement: &RunMeasurement<'_>,
    session_temporal_publication: &str,
) -> Result<serde_json::Value, String> {
    let mut record = serde_json::to_value(measurement).map_err(|error| error.to_string())?;
    record
        .as_object_mut()
        .ok_or("measurement is not an object")?
        .insert(
            "session_temporal_publication".into(),
            serde_json::Value::String(session_temporal_publication.to_owned()),
        );
    Ok(record)
}

/// Retain the largest useful subset, preferring the smaller collector when
/// only one can fit. Each candidate is measured in its actual enclosing record.
fn bound_supervisor_observation(
    value: serde_json::Value,
    mut fits: impl FnMut(&serde_json::Value) -> bool,
) -> Option<serde_json::Value> {
    if fits(&value) {
        return Some(value);
    }
    let unavailable =
        serde_json::json!({"status":"unavailable", "reason":"observation-size-limit"});
    let mut candidates = Vec::new();
    for (discard, retain) in [("apparmor", "landlock"), ("landlock", "apparmor")] {
        let Some((observed, size)) = value
            .get("collectors")
            .and_then(|items| items.get(retain))
            .and_then(|item| {
                serde_json::to_vec(item).ok().map(|bytes| {
                    (
                        item.get("status").and_then(serde_json::Value::as_str)
                            != Some("unavailable"),
                        bytes.len(),
                    )
                })
            })
        else {
            continue;
        };
        let mut candidate = value.clone();
        if let Some(item) = candidate
            .get_mut("collectors")
            .and_then(|items| items.get_mut(discard))
        {
            *item = unavailable.clone();
            if fits(&candidate) {
                candidates.push(((observed, size), candidate));
            }
        }
    }
    if let Some((_, candidate)) = candidates.into_iter().max_by_key(|(size, _)| *size) {
        return Some(candidate);
    }
    let mut candidate = value;
    for name in ["apparmor", "landlock"] {
        if let Some(item) = candidate
            .get_mut("collectors")
            .and_then(|items| items.get_mut(name))
        {
            *item = unavailable.clone();
        }
    }
    if fits(&candidate) {
        Some(candidate)
    } else if fits(&unavailable) {
        Some(unavailable)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn bound_supervisor_transport(value: serde_json::Value) -> serde_json::Value {
    bound_supervisor_observation(value, |candidate| {
        serde_json::to_vec(candidate)
            .is_ok_and(|bytes| bytes.len() <= MAX_SUPERVISOR_OBSERVATION_BYTES)
    })
    .unwrap_or_else(
        || serde_json::json!({"status":"unavailable", "reason":"observation-size-limit"}),
    )
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn supervisor_transport_overflow_preserves_other_collector_and_reason() {
    for (large, small) in [("apparmor", "landlock"), ("landlock", "apparmor")] {
        let mut value = serde_json::json!({"schema_version":2,"collectors":{
            "apparmor":{"status":"observed"},"landlock":{"status":"observed"}}});
        value["collectors"][large]["events"] =
            serde_json::json!("x".repeat(MAX_SUPERVISOR_OBSERVATION_BYTES));
        let bounded = bound_supervisor_transport(value);
        assert_eq!(
            bounded["collectors"][large]["reason"],
            "observation-size-limit"
        );
        assert_eq!(bounded["collectors"][small]["status"], "observed");
        assert!(serde_json::to_vec(&bounded).unwrap().len() <= MAX_SUPERVISOR_OBSERVATION_BYTES);
    }
}

#[test]
fn supervisor_overflow_selects_collector_against_actual_record_budget() {
    let limit = 1024;
    let observation = |apparmor: usize, landlock: usize| {
        serde_json::json!({"schema_version":2,"collectors":{
        "apparmor":{"status":"observed","events":"x".repeat(apparmor)},
        "landlock":{"status":"observed","events":"x".repeat(landlock)}}})
    };
    let bound = |value, metadata: usize| {
        bound_supervisor_observation(value, |candidate| {
            crate::evidence::json_bytes(&serde_json::json!({"metadata":"m".repeat(metadata),"supervisor_observation":candidate}))
            .is_ok_and(|bytes| bytes.len() <= limit)
        })
    };
    for (large, small) in [("apparmor", "landlock"), ("landlock", "apparmor")] {
        let mut value = observation(10, 10);
        value["collectors"][large]["events"] = serde_json::json!("x".repeat(limit));
        let selected = bound(value, 20).unwrap();
        assert_eq!(
            selected["collectors"][large]["reason"],
            "observation-size-limit"
        );
        assert_eq!(selected["collectors"][small]["status"], "observed");
    }
    let both = bound(observation(limit, limit), 20).unwrap();
    assert_eq!(
        both["collectors"]["apparmor"]["reason"],
        "observation-size-limit"
    );
    assert_eq!(
        both["collectors"]["landlock"]["reason"],
        "observation-size-limit"
    );
    let either = bound(observation(350, 250), 180).unwrap();
    assert_eq!(either["collectors"]["apparmor"]["status"], "observed");
    assert_eq!(
        either["collectors"]["landlock"]["reason"],
        "observation-size-limit"
    );
    for (available, missing) in [("apparmor", "landlock"), ("landlock", "apparmor")] {
        let mut value = observation(0, 0);
        value["collectors"][missing] =
            serde_json::json!({"status":"unavailable", "reason":"a".repeat(800)});
        let selected = bound(value, 350).unwrap();
        assert_eq!(selected["collectors"][available]["status"], "observed");
        assert_eq!(
            selected["collectors"][missing]["reason"],
            "observation-size-limit"
        );
    }
    assert!(bound(observation(10, 10), limit).is_none());
}

#[derive(Serialize)]
struct ToolCallMeasurements<'a> {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
    availability: &'static str,
    calls: &'a [crate::proxy::tool_calls::ToolCall],
}

#[derive(Debug, Serialize)]
struct CollectorResult {
    #[serde(flatten)]
    observation: crate::process_termination::Observation,
    schema_version: u32,
    collector: String,
    status: String,
    exit_code: Option<i32>,
    exit_signal: Option<i32>,
    elapsed_ms: u128,
    stdout: String,
    stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_lifecycle: Option<CollectorFinalLifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact: Option<String>,
    /// Parsed, stable metrics. Raw stdout/stderr remain available for detail,
    /// but comparison must consume this bounded machine-readable map instead.
    metrics: BTreeMap<String, f64>,
    /// Bounded samples emitted by collectors that support interval output.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    series: BTreeMap<String, Vec<f64>>,
    /// Declared unit for this adapter's observed series samples.
    series_timestamp_unit: collectors::TimeUnit,
    /// Timestamp in the declared unit for each observed series sample.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    series_timestamps: BTreeMap<String, Vec<f64>>,
}

/// Recorded producer facts, not a proof of kernel event completeness.
#[derive(Debug, Serialize)]
struct CollectorFinalLifecycle {
    schema_version: u32,
    interruption_requested: Option<bool>,
    interruption_acknowledged: Option<bool>,
    stop_preceded_terminal_observation: Option<bool>,
    collector_guardian_cleanup_confirmed: Option<bool>,
    producer_capture_complete: bool,
    producer_pipe_buffer_drain: &'static str,
    probe_detach: &'static str,
    kernel_ring_drain: &'static str,
    kernel_callback_quiescence: &'static str,
    measured_process_tree_settlement: &'static str,
}

impl CollectorFinalLifecycle {
    fn from_completion(completion: &ProducerCompletion) -> Self {
        Self {
            schema_version: 1,
            interruption_requested: completion.interruption_requested_evidence,
            interruption_acknowledged: completion.interruption_acknowledged_evidence,
            stop_preceded_terminal_observation: completion.stop_preceded_terminal_observation,
            collector_guardian_cleanup_confirmed: completion.guardian_cleanup_confirmed,
            producer_capture_complete: completion.capture_complete,
            producer_pipe_buffer_drain: if completion.capture_complete
                && completion.guardian_cleanup_confirmed == Some(true)
            {
                "observed"
            } else {
                "unconfirmed"
            },
            probe_detach: "unverified",
            kernel_ring_drain: "unverified",
            kernel_callback_quiescence: "unknown",
            measured_process_tree_settlement: "unknown",
        }
    }
}

#[derive(Serialize)]
struct LifecycleRecord {
    sequence: usize,
    elapsed_us: u128,
    event: collectors::LifecycleEvent,
}

pub(crate) struct Collector {
    pub(crate) name: String,
    pub(crate) adapter: &'static dyn collectors::CollectorAdapter,
    pub(crate) producer: Producer,
    pub(crate) started: Instant,
    pub(crate) captures: [crate::evidence::Capture; 2],
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn reserve_collector_captures(
    captures: &mut [crate::evidence::Capture; 2],
    quota: u64,
) -> Result<(), String> {
    reserve_capture_limits(captures, [quota; 2])
}

#[cfg(target_os = "linux")]
fn reserve_capture_limits(
    captures: &mut [crate::evidence::Capture; 2],
    limits: [u64; 2],
) -> Result<(), String> {
    for index in 0..captures.len() {
        if let Err(error) = captures[index].reserve_empty(limits[index]) {
            let rollback = captures[..index]
                .iter_mut()
                .filter_map(|capture| capture.release_reservation().err())
                .collect::<Vec<_>>();
            return if rollback.is_empty() {
                Err(error)
            } else {
                Err(format!(
                    "{error}; unused capture reservation rollback failed: {}; preserve owned files",
                    rollback.join("; ")
                ))
            };
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn release_confirmed_capture_reservations(
    captures: &mut [crate::evidence::Capture; 2],
    completion: &ProducerCompletion,
) -> Vec<String> {
    if completion.guardian_cleanup_confirmed != Some(true) {
        return Vec::new();
    }
    captures
        .iter_mut()
        .filter_map(|capture| capture.release_reservation().err())
        .collect()
}

#[cfg(target_os = "linux")]
fn release_reservations_after_receipt(
    receipt: std::sync::Arc<std::sync::atomic::AtomicBool>,
    captures: [crate::evidence::Capture; 2],
    owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
) {
    let custody = std::sync::Arc::new(std::sync::Mutex::new(Some((captures, owner))));
    let worker = custody.clone();
    if let Err(error) = std::thread::Builder::new()
        .name("asb-reservation-custody".into())
        .spawn(move || {
            while !receipt.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
            if let Some((mut captures, _owner)) = worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                for capture in &mut captures {
                    if let Err(error) = capture.release_reservation() {
                        eprintln!("asb: {error}");
                    }
                }
            }
        })
    {
        eprintln!(
            "asb: cannot start late supervisor reservation cleanup: {error}; reservations and directory owner retained"
        );
        std::mem::forget(custody);
    }
}

#[cfg(target_os = "linux")]
fn failed_reserved_spawn(
    error: String,
    custody: producer::SpawnCustody,
    mut captures: [crate::evidence::Capture; 2],
) -> String {
    let raw = format!(
        "{} and {}",
        captures[0].path().display(),
        captures[1].path().display()
    );
    if custody.safe_to_release {
        let errors: Vec<_> = captures
            .iter_mut()
            .filter_map(|capture| capture.release_reservation().err())
            .collect();
        return if errors.is_empty() {
            format!(
                "{error}; no producer remains; unused reservations released; raw captures retained at {raw}"
            )
        } else {
            format!(
                "{error}; reservation release failed: {}; raw captures retained at {raw}",
                errors.join("; ")
            )
        };
    }
    if let Some(receipt) = custody.receipt {
        release_reservations_after_receipt(receipt, captures, producer::current_startup_owner());
    }
    format!(
        "{error}; raw captures and reservations retained at {raw}; producer startup did not establish quiescence"
    )
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(crate) static TEST_RESERVATION_RELEASE_FAILURE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}
impl Collector {
    /// Opt-in infrastructure only. The caller must complete its adapter's
    /// ordinary readiness checks before registering this collector in Session.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn spawn_with_boundary_channel(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        mut command: Command,
        route: crate::launch::CommandRoute,
        captures: [crate::evidence::Capture; 2],
        startup_timeout: Duration,
        policy: ProducerPolicy,
    ) -> Result<Self, String> {
        let files = [captures[0].writer()?, captures[1].writer()?];
        let producer = Producer::spawn_with_owned_channel(
            &mut command,
            route,
            policy,
            files,
            None,
            Some(startup_timeout),
            Path::new(""),
        )?;
        Ok(Self {
            name: name.into(),
            adapter,
            producer,
            started: Instant::now(),
            captures,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn spawn_with_boundary_channel_reserved(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        mut command: Command,
        route: crate::launch::CommandRoute,
        mut captures: [crate::evidence::Capture; 2],
        startup_timeout: Duration,
        policy: ProducerPolicy,
    ) -> Result<Self, String> {
        let files = [captures[0].writer()?, captures[1].writer()?];
        // Validate the carrier before allocation, while failure proves that
        // no guardian or producer has been launched.
        route
            .clone()
            .validate_gate(&mut command)
            .map_err(|error| error.to_string())?;
        Producer::validate_policy(policy)?;
        let channel = Producer::prepare_owned_channel()?;
        reserve_capture_limits(
            &mut captures,
            producer::supervisor_capture_reservations(policy),
        )?;
        let mut custody = producer::SpawnCustody::default();
        let producer = match Producer::spawn_with_prepared_owned_channel(
            &mut command,
            route,
            policy,
            files,
            startup_timeout,
            channel,
            &mut custody,
        ) {
            Ok(producer) => producer,
            Err(error) => return Err(failed_reserved_spawn(error, custody, captures)),
        };
        Ok(Self {
            name: name.into(),
            adapter,
            producer,
            started: Instant::now(),
            captures,
        })
    }
    fn stop_before_with_owner(
        &mut self,
        deadline: Instant,
        owner: std::sync::Arc<crate::output_lock::OutputLock>,
    ) -> ProducerCompletion {
        self.stop_before_with_owner_mode(deadline, owner, false)
    }

    fn stop_before_with_owner_mode(
        &mut self,
        deadline: Instant,
        owner: std::sync::Arc<crate::output_lock::OutputLock>,
        defer_reservation_release: bool,
    ) -> ProducerCompletion {
        #[cfg(not(target_os = "linux"))]
        let _ = defer_reservation_release;
        let completion = self.producer.stop_before_with_owner(deadline, Some(owner));
        #[cfg(target_os = "linux")]
        let completion = {
            let mut completion = completion;
            let errors = if defer_reservation_release {
                Vec::new()
            } else {
                release_confirmed_capture_reservations(&mut self.captures, &completion)
            };
            for error in errors {
                completion.capture_complete = false;
                completion.error = Some(match completion.error {
                    Some(existing) => format!("{existing}; {error}"),
                    None => error,
                });
            }
            #[cfg(test)]
            TEST_RESERVATION_RELEASE_FAILURE.with(|fault| {
                let matches = fault.borrow().as_deref() == Some(&self.name);
                if matches {
                    fault.borrow_mut().take();
                    completion.capture_complete = false;
                    completion.error = Some(format!(
                        "{}; cannot release unused raw capture reservation: injected failure",
                        completion
                            .error
                            .as_deref()
                            .unwrap_or("collector capture failed")
                    ));
                }
            });
            completion
        };
        completion
    }

    pub(crate) fn stop_optional_before(
        &mut self,
        deadline: Instant,
        owner: std::sync::Arc<crate::output_lock::OutputLock>,
    ) -> ProducerCompletion {
        self.stop_before_with_owner(deadline, owner)
    }
    pub(crate) fn spawn(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        command: Command,
        route: crate::launch::CommandRoute,
        captures: [crate::evidence::Capture; 2],
    ) -> Result<Self, String> {
        Self::spawn_with_dependency(name, adapter, command, route, captures, None)
    }

    pub(crate) fn spawn_with_startup_timeout(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        command: Command,
        route: crate::launch::CommandRoute,
        captures: [crate::evidence::Capture; 2],
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        Self::spawn_with_startup_timeout_and_policy(
            name,
            adapter,
            command,
            route,
            captures,
            startup_timeout,
            adapter.producer_policy(name),
        )
    }

    pub(crate) fn spawn_with_startup_timeout_and_policy(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        mut command: Command,
        route: crate::launch::CommandRoute,
        captures: [crate::evidence::Capture; 2],
        startup_timeout: Duration,
        policy: ProducerPolicy,
    ) -> Result<Self, String> {
        let files = [captures[0].writer()?, captures[1].writer()?];
        let producer = Producer::spawn_with_dependency_and_startup_timeout(
            &mut command,
            route,
            policy,
            files,
            None,
            Some(startup_timeout),
        )?;
        Ok(Self {
            name: name.into(),
            adapter,
            producer,
            started: Instant::now(),
            captures,
        })
    }

    /// Reserve the exact admitted raw files only after both writer clones are
    /// ready. An error after producer admission preserves the reservations,
    /// because the asynchronous guardian may still own the writers.
    pub(crate) fn spawn_with_startup_timeout_and_policy_reserved(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        mut command: Command,
        route: crate::launch::CommandRoute,
        mut captures: [crate::evidence::Capture; 2],
        startup_timeout: Duration,
        policy: ProducerPolicy,
    ) -> Result<Self, String> {
        let files = [captures[0].writer()?, captures[1].writer()?];
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                name,
                adapter,
                command,
                route,
                captures,
                startup_timeout,
                policy,
                files,
            );
            return Err("AppArmor capture reservation requires Linux".into());
        }
        #[cfg(target_os = "linux")]
        {
            route
                .clone()
                .validate_gate(&mut command)
                .map_err(|error| error.to_string())?;
            Producer::validate_policy(policy)?;
            reserve_capture_limits(
                &mut captures,
                producer::supervisor_capture_reservations(policy),
            )?;
            if crate::interruption::requested() {
                let rollback = captures
                    .iter_mut()
                    .filter_map(|capture| capture.release_reservation().err())
                    .collect::<Vec<_>>();
                return Err(if rollback.is_empty() {
                    "collector cancelled before producer admission; empty raw captures retained"
                        .into()
                } else {
                    format!(
                        "collector cancelled before producer admission; empty raw captures retained; reservation rollback failed: {}",
                        rollback.join("; ")
                    )
                });
            }
            let mut custody = producer::SpawnCustody::default();
            let producer = match Producer::spawn_with_reserved_custody(
                &mut command,
                route,
                policy,
                files,
                startup_timeout,
                &mut custody,
            ) {
                Ok(producer) => producer,
                Err(error) => return Err(failed_reserved_spawn(error, custody, captures)),
            };
            Ok(Self {
                name: name.into(),
                adapter,
                producer,
                started: Instant::now(),
                captures,
            })
        }
    }
    pub(crate) fn spawn_with_dependency(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        mut command: Command,
        route: crate::launch::CommandRoute,
        captures: [crate::evidence::Capture; 2],
        dependency: Option<std::sync::Arc<dyn Send + Sync>>,
    ) -> Result<Self, String> {
        let files = [captures[0].writer()?, captures[1].writer()?];
        let producer = Producer::spawn_with_dependency(
            &mut command,
            route,
            adapter.producer_policy(name),
            files,
            dependency,
        )?;
        Ok(Self {
            name: name.into(),
            adapter,
            producer,
            started: Instant::now(),
            captures,
        })
    }
    pub(crate) fn startup_failure(
        mut self,
        reason: String,
        owner: std::sync::Arc<crate::output_lock::OutputLock>,
        settlement_budget: Option<Duration>,
    ) -> (String, ProducerCompletion) {
        let deadline =
            Instant::now() + settlement_budget.unwrap_or_else(|| self.producer.stop_budget());
        let completion = self.stop_before_with_owner(deadline, owner);
        let diagnostic = self.captures[1]
            .startup_diagnostic(4096)
            .unwrap_or_else(|error| format!("cannot read collector diagnostic: {error}"));
        let reason = if diagnostic.trim().is_empty() {
            reason
        } else {
            format!("{reason}; collector stderr: {diagnostic}")
        };
        let raw = format!(
            "raw captures retained at {} and {}",
            self.captures[0].path().display(),
            self.captures[1].path().display()
        );
        let error = match &completion.error {
            Some(cleanup) => format!("{reason}; {cleanup}; {raw}"),
            None => format!("{reason}; {raw}"),
        };
        (error, completion)
    }
    /// Optional collectors can fail after their process and capture worker have
    /// been admitted but before they observe the measured target. Treat that
    /// as an unavailable collector, rather than discovering it only during
    /// finalization after a benchmark may already have been graded.
    pub(crate) fn startup_exit(&mut self) -> Result<Option<String>, String> {
        #[cfg(target_os = "linux")]
        if let Some(error) = self.producer.early_failure() {
            return Ok(Some(format!(
                "collector capture failed during startup: {error}; cleanup remains pending"
            )));
        }
        self.producer.poll().map(|completion| {
            completion.and_then(|completion| {
                // A collector such as perf may legitimately produce a bounded
                // capture and exit before the measured process does. Preserve
                // that completed capture for normal adapter processing. Only
                // surface an abnormal principal exit (or an incomplete capture)
                // as startup unavailability.
                if let Some(error) = completion.error {
                    return Some(format!(
                        "collector capture failed during startup: {error}; principal exit: {:?}",
                        completion.exit
                    ));
                }
                completion
                    .exit
                    .is_some_and(|status| !status.success())
                    .then(|| {
                        format!(
                            "collector principal exited during startup: {:?}",
                            completion.exit
                        )
                    })
            })
        })
    }
    pub(crate) fn startup_diagnostic(&self, limit: usize) -> Result<String, String> {
        self.captures[1].startup_diagnostic(limit)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fixture(
        name: &str,
        adapter: &'static dyn collectors::CollectorAdapter,
        captures: [crate::evidence::Capture; 2],
    ) -> Self {
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch.arg("-I").arg("-S").arg("-u").arg("-c").arg("import signal,sys\nsignal.signal(signal.SIGINT,lambda *_: sys.exit(0))\nprint('ASB_FIXTURE_READY',flush=True)\nsignal.pause()\n");
        let (command, route) = producer_command(&mut launch).unwrap();
        let mut collector = Self::spawn(name, adapter, command, route, captures).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !collector.captures[0]
            .startup_diagnostic(4096)
            .unwrap()
            .contains("ASB_FIXTURE_READY")
        {
            assert!(collector.producer.poll().unwrap().is_none());
            assert!(
                Instant::now() < deadline,
                "owned fixture did not become ready"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        collector
    }
}

struct StoppedCollector {
    collector: Collector,
    completion: producer::Completion,
    elapsed_ms: u128,
}

/// Independent, path-free input to optional supervisor projection workers.
#[cfg(target_os = "linux")]
pub(crate) struct SupervisorProjection {
    captures: [Option<crate::evidence::Capture>; 2],
    _directory_owner: std::sync::Arc<crate::output_lock::OutputLock>,
}

#[cfg(target_os = "linux")]
impl SupervisorProjection {
    fn marker_observations(&mut self, target: ProcessIdentity) -> serde_json::Value {
        let mut results = serde_json::Map::new();
        let mut detailed = serde_json::Map::new();
        for (index, name) in ["apparmor", "landlock"].iter().enumerate() {
            let result = (|| -> Result<_, String> {
                let capture = self.captures[index]
                    .as_mut()
                    .ok_or("collector settlement unavailable")?;
                capture.freeze()?;
                let detail = match *name {
                    "apparmor" => collectors::adapters::apparmor::supervisor_marker_observations(
                        std::io::BufReader::with_capacity(256 * 1024, capture.supervisor_reader()?), target,
                    ),
                    "landlock" => collectors::adapters::landlock::implementation::supervisor_marker_observations(
                        std::io::BufReader::with_capacity(256 * 1024, capture.supervisor_reader()?), target,
                    ),
                    _ => unreachable!(),
                };
                let totals = match *name {
                    "apparmor" => collectors::adapters::apparmor::supervisor_hook_totals(
                        std::io::BufReader::with_capacity(256 * 1024, capture.supervisor_reader()?),
                        target,
                    )?,
                    "landlock" => {
                        collectors::adapters::landlock::implementation::supervisor_hook_totals(
                            std::io::BufReader::with_capacity(
                                256 * 1024,
                                capture.supervisor_reader()?,
                            ),
                            target,
                        )?
                    }
                    _ => unreachable!(),
                };
                capture.verify_stopped()?;
                Ok((detail, totals))
            })();
            match result {
                Ok((detail, totals)) => {
                    detailed.insert((*name).into(), detail.ok().map_or_else(
                        || serde_json::json!({"status":"unavailable", "reason":"observation-size-limit"}),
                        |(markers, events, quality, hook_quality)| serde_json::json!({
                            "status":"observed", "quality":quality, "hook_quality":hook_quality,
                            "markers":markers, "events":events
                        }),
                    ));
                    results.insert((*name).into(), totals);
                }
                Err(error) => {
                    if error == "supervisor hook observation limit exceeded"
                        || error == "supervisor marker observation limit exceeded"
                    {
                        results.insert((*name).into(), serde_json::json!({"status":"unavailable", "reason":"observation-size-limit"}));
                    } else {
                        results.insert((*name).into(), serde_json::json!({"status":"unavailable"}));
                    }
                    detailed.insert((*name).into(), serde_json::json!({"status":"unavailable"}));
                }
            }
        }
        let full = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified","target":target,"collectors":detailed});
        if ["apparmor", "landlock"]
            .iter()
            .all(|name| full["collectors"][name]["reason"] != "observation-size-limit")
            && serde_json::to_vec(&full).is_ok_and(|bytes| bytes.len() <= 256 * 1024)
        {
            return full;
        }
        serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":target,"collectors":results})
    }

    fn timed_stream(
        &mut self,
        target: ProcessIdentity,
        output: &mut marker_descriptor::SectionWriter<'_>,
    ) -> Result<(), String> {
        supervisor_stream::header(output, target)?;
        let capacity = output.capacity();
        for (index, name) in ["apparmor", "landlock"].iter().enumerate() {
            supervisor_stream::section(output, index as u8, |output| {
                let capture = self.captures[index]
                    .as_mut()
                    .ok_or("supervisor collector settlement unavailable")?;
                capture.verify_stopped()?;
                let mut emit = |record: SupervisorStreamRecord<'_>| match record {
                    SupervisorStreamRecord::Hook(event) => {
                        supervisor_stream::event(output, index as u8, event)
                    }
                    SupervisorStreamRecord::Marker(marker) => {
                        supervisor_stream::marker(output, index as u8, marker)
                    }
                    SupervisorStreamRecord::Launch(launch) => {
                        supervisor_stream::launch(output, index as u8, launch)
                    }
                    SupervisorStreamRecord::ChildLaunch(child) => {
                        supervisor_stream::child_launch(output, index as u8, child)
                    }
                    SupervisorStreamRecord::LaunchNonce(nonce) => {
                        supervisor_stream::launch_nonce(output, index as u8, nonce)
                    }
                    SupervisorStreamRecord::Lifecycle(lifecycle) => {
                        supervisor_stream::lifecycle(output, index as u8, lifecycle)
                    }
                };
                let totals = match *name {
                    "apparmor" => collectors::adapters::apparmor::supervisor_mixed_stream(
                        std::io::BufReader::with_capacity(256 * 1024, capture.supervisor_reader()?),
                        target,
                        &mut emit,
                    )?,
                    "landlock" => {
                        collectors::adapters::landlock::implementation::supervisor_mixed_stream(
                            std::io::BufReader::with_capacity(
                                256 * 1024,
                                capture.supervisor_reader()?,
                            ),
                            target,
                            &mut emit,
                        )?
                    }
                    _ => unreachable!(),
                };
                capture.verify_stopped()?;
                supervisor_stream::collector_end(output, index as u8, &totals)?;
                Ok(())
            })?;
        }
        output.set_limit(capacity)?;
        supervisor_stream::end(output)
    }

    pub(crate) fn marker_bounded(
        mut self,
        target: ProcessIdentity,
        deadline: Instant,
    ) -> Result<(serde_json::Value, Self), String> {
        supervisor_stream::project_bounded(deadline, move || {
            let observation = self.marker_observations(target);
            (observation, self)
        })
    }

    #[cfg(test)]
    pub(crate) fn stream_bounded(
        mut self,
        target: ProcessIdentity,
        deadline: Instant,
    ) -> Result<std::fs::File, String> {
        supervisor_stream::project_bounded(deadline, move || {
            marker_descriptor::sealed_section_stream_until(
                supervisor_stream::MAX_BYTES,
                deadline,
                |output| self.timed_stream(target, output),
            )
        })?
    }

    pub(crate) fn disk_stream_bounded(
        mut self,
        target: ProcessIdentity,
        directory: PathBuf,
        deadline: Instant,
    ) -> Result<std::fs::File, String> {
        supervisor_stream::project_bounded(deadline, move || {
            marker_descriptor::disk_section_stream_until(
                &directory,
                supervisor_stream::spool_limit()?,
                deadline,
                |output| self.timed_stream(target, output),
            )
        })?
    }
}

/// A measurement session owns all optional collector processes for one run.
// Keep directory ownership while a timed-out worker still owns its captures.
fn retain_owner_until_worker_exit<T: Send + 'static>(
    handle: std::thread::JoinHandle<T>,
    owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
) {
    if let Some(owner) = owner {
        let fallback = owner.clone();
        if std::thread::Builder::new()
            .name("asb-measurement-custody".into())
            .spawn(move || {
                let _ = handle.join();
                drop(owner);
            })
            .is_err()
        {
            // If a custody thread cannot start, retain ownership rather than
            // allowing another run to write while the worker is still active.
            std::mem::forget(fallback);
        }
    }
}

pub(crate) fn retain_owner_until_custody(
    receipt: std::sync::Arc<std::sync::atomic::AtomicBool>,
    owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
) {
    if let Some(owner) = owner {
        let fallback = owner.clone();
        if std::thread::Builder::new()
            .name("asb-measurement-custody".into())
            .spawn(move || {
                while !receipt.load(std::sync::atomic::Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                drop(owner);
            })
            .is_err()
        {
            std::mem::forget(fallback);
        }
    }
}

pub struct Session {
    adapters: Vec<&'static dyn collectors::CollectorAdapter>,
    pub(crate) dir: PathBuf,
    pub(crate) session_temporal_publication: String,
    pub(crate) capture_attempt: Option<String>,
    pub(crate) agent_temporal_observations: BTreeMap<String, serde_json::Value>,
    pub(crate) agent_temporal_timeline: Option<turns::SessionTimeline>,
    pub(crate) _directory_owner: std::sync::Arc<crate::output_lock::OutputLock>,
    pub(crate) project_root: Option<PathBuf>,
    pub(crate) tool_dir: Option<PathBuf>,
    standalone: bool,
    #[cfg(target_os = "linux")]
    supervisor_capture: bool,
    pub(crate) cgroup_parent: Option<PathBuf>,
    started_unix_ms: u128,
    pub(crate) collectors: Vec<Collector>,
    #[cfg(target_os = "linux")]
    attach_peer_stop_requests: Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    #[cfg(target_os = "linux")]
    attach_peer_observations: Vec<(
        PathBuf,
        String,
        &'static dyn collectors::CollectorAdapter,
        producer::StartupObservation,
    )>,
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) test_before_startup_cleanup: Option<Box<dyn FnOnce()>>,
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) test_health_failure: bool,
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) test_before_health_receipt: Option<Box<dyn FnOnce()>>,
    pub(crate) last_collector_health_failure: Option<(String, String)>,
    #[cfg(target_os = "linux")]
    pub(crate) boundary_channels_requested: bool,
    #[cfg(target_os = "linux")]
    pub(crate) replay_marker_descriptor: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    pub(crate) supervisor_observation: Option<serde_json::Value>,
    #[cfg(target_os = "linux")]
    pub(crate) supervisor_stream: Option<supervisor_stream::ReservedStream>,
    #[cfg(target_os = "linux")]
    pub(crate) supervisor_stream_target: Option<ProcessIdentity>,
    #[cfg(target_os = "linux")]
    pub(crate) supervisor_temporal_observations: Option<[serde_json::Value; 2]>,
    #[cfg(target_os = "linux")]
    boundary_handshake_incomplete: bool,
    #[cfg(target_os = "linux")]
    boundary_handshake_attempted: bool,
    #[cfg(target_os = "linux")]
    boundary_publication_attempted: bool,
    boundary_publication_failure: Option<String>,
    stopped_collectors: Vec<StoppedCollector>,
    states: collectors::CollectorStates,
    shared_artifacts: BTreeMap<collectors::SharedArtifact, PathBuf>,
    run_started: bool,
    run_failed: bool,
    run_finishing: bool,
    lifecycle_started: Instant,
    #[cfg(target_os = "linux")]
    supervisor_settlement_deadline: Option<Instant>,
    #[cfg(all(test, target_os = "linux"))]
    test_supervisor_finalization_hook: Option<Box<dyn FnOnce() + Send>>,
    lifecycle: Vec<LifecycleRecord>,
    #[cfg(test)]
    pub(crate) test_attach_failure: bool,
    #[cfg(test)]
    pub(crate) test_event_failure: Option<collectors::LifecycleEvent>,
    #[cfg(test)]
    pub(crate) test_collector_cleanup_unconfirmed: bool,
    pub(crate) trace_id: String,
    sudo_collectors: BTreeSet<String>,
    component_starts: BTreeMap<String, Instant>,
    component_timings: BTreeMap<String, ComponentTiming>,
    process_identity: Option<ProcessIdentity>,
    measurement_guardian: Option<ProcessIdentity>,
    pub(crate) replay_observer:
        Option<collectors::adapters::landlock::implementation::replay_observer::Observer>,
    #[cfg(test)]
    snapshot_execution_started: Arc<AtomicBool>,
    execution_window: Rc<RefCell<execution_window::Window>>,
    incomplete_collectors: BTreeMap<String, String>,
    unconfirmed_collector_invalidation: bool,
    unconfirmed_startup_custody: Option<String>,
    #[cfg(target_os = "linux")]
    pub(crate) admission_custody_failure: Arc<std::sync::Mutex<Option<String>>>,
    unconfirmed_boundary_capture_custody: bool,
    startup_ignored: Vec<String>,
    ignore_collector_failures: bool,
    startup_interrupted: bool,
    clock_ticks_per_second: Option<u64>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // An early runner error (for example, an incomplete replay cassette)
        // must not orphan process-scoped collectors. `finish` takes ownership
        // of the collector list, so this only handles paths that return before
        // normal finalization.
        self.request_execution_and_staged_stop();
        if self.run_started && !self.run_finishing && !self.run_failed {
            let _ = self.event(collectors::LifecycleEvent::RunFailed);
        }
        for adapter in self.adapters.clone() {
            adapter.request_staged_stop(self);
        }
        for adapter in self.adapters.clone() {
            adapter.admit_staged_for_settlement(self);
        }
        // Each producer owns its single stop operation and fallback custody.
        // Dropping one failed producer cannot bypass its siblings.
        let deadline = Instant::now()
            + self
                .collectors
                .iter()
                .map(|collector| collector.producer.stop_budget())
                .max()
                .unwrap_or_default();
        for collector in &self.collectors {
            collector.producer.request_stop();
        }
        for collector in &mut self.collectors {
            let completion =
                collector.stop_before_with_owner(deadline, self._directory_owner.clone());
            if let Some(message) = collector_drop_diagnostic(collector, &completion) {
                eprintln!("{message}");
            }
        }
        self.collectors.clear();
        if let Some(mut observer) = self.replay_observer.take() {
            observer.finish();
        }
        #[cfg(target_os = "linux")]
        if self.supervisor_capture {
            // Stopped captures remain raw if startup or optional projection
            // did not complete; never publish from Drop in this mode.
            return;
        }
        if self.run_started && !self.run_finishing {
            let _ = write_json(&self.dir.join("lifecycle.json"), &self.lifecycle);
        }
    }
}

fn collector_drop_diagnostic(
    collector: &Collector,
    completion: &ProducerCompletion,
) -> Option<String> {
    completion.error.as_ref().map(|error| {
        format!(
            "collector {} cleanup during session drop: {error}; raw captures retained at {} and {}",
            collector.name,
            collector.captures[0].path().display(),
            collector.captures[1].path().display()
        )
    })
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/unit/measurement_lifecycle_faults.rs"]
mod lifecycle_fault_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/unit/collector_custody.rs"]
mod collector_custody_tests;

fn drop_process_summaries_when_oversized(record: &mut serde_json::Value) {
    if !crate::evidence::json_bytes(record).is_ok_and(|bytes| bytes.len() <= 1024 * 1024)
        && let Some(summaries) = record
            .get_mut("agent_temporal_observations")
            .and_then(serde_json::Value::as_object_mut)
    {
        for summary in summaries.values_mut() {
            if summary.get("process_generations").is_some() {
                summary["process_generations"] = serde_json::json!({"schema_version":1,
                    "status":"unavailable","reason":"process summary size limit exceeded"});
            }
            if summary.get("process_lifecycle").is_some() {
                summary["process_lifecycle"] = serde_json::json!({"schema_version":1,
                    "status":"unavailable","reason":"process summary size limit exceeded"});
            }
            if summary.get("phase_task_accounting").is_some() {
                summary["phase_task_accounting"] = serde_json::json!({"schema_version":1,
                    "status":"unavailable","reason":"process summary size limit exceeded"});
            }
        }
    }
}

#[cfg(test)]
#[test]
fn oversized_process_summary_preserves_existing_temporal_evidence() {
    let mut record = serde_json::json!({"agent_temporal_observations":{"apparmor":{
        "observed":1,"process_generations":{"data":"x".repeat(1024 * 1024)},
        "process_lifecycle":{"records":[1]},"phase_task_accounting":{"observed":1}}}});
    drop_process_summaries_when_oversized(&mut record);
    assert_eq!(
        record["agent_temporal_observations"]["apparmor"]["observed"],
        1
    );
    assert_eq!(
        record["agent_temporal_observations"]["apparmor"]["process_generations"]["status"],
        "unavailable"
    );
    assert_eq!(
        record["agent_temporal_observations"]["apparmor"]["process_lifecycle"]["status"],
        "unavailable"
    );
    assert_eq!(
        record["agent_temporal_observations"]["apparmor"]["phase_task_accounting"]["status"],
        "unavailable"
    );
    let mut small = serde_json::json!({"agent_temporal_observations":{"landlock":{
        "process_generations":{"observed":1}}}});
    let original = small.clone();
    drop_process_summaries_when_oversized(&mut small);
    assert_eq!(small, original);
}

impl Session {
    fn invalidate_agent_temporal_observations(&mut self) {
        self.agent_temporal_timeline = None;
        if self.agent_temporal_observations.is_empty() {
            for collector in ["apparmor", "landlock"] {
                self.agent_temporal_observations
                    .insert(collector.into(), serde_json::Value::Null);
            }
        }
        for value in self.agent_temporal_observations.values_mut() {
            *value = serde_json::json!({"schema_version":1,"status":"unavailable",
                "reason":"turn publication failed"});
        }
    }
    /// Detect a failed capture while the measured workload is still running.
    /// Polling leaves the producer's terminal receipt in place for settlement.
    pub(crate) fn check_collector_health(&mut self) -> Result<(), String> {
        self.check_collector_health_before_failure(&mut || {})
    }

    pub(crate) fn check_collector_health_before_failure(
        &mut self,
        before_failure: &mut dyn FnMut(),
    ) -> Result<(), String> {
        self.check_collector_health_impl(before_failure, true)
    }

    pub(crate) fn check_collector_health_deferred(
        &mut self,
        before_failure: &mut dyn FnMut(),
    ) -> Result<(), String> {
        self.check_collector_health_impl(before_failure, false)
    }

    pub(crate) fn check_startup_collector_health(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        for (directory, name, _, observation) in &self.attach_peer_observations {
            if let Some(reason) = observation.failure() {
                return Err(format!(
                    "{}: {name} collector failed during startup: {reason}",
                    directory.display()
                ));
            }
        }
        if self.ignore_collector_failures {
            return Ok(());
        }
        for collector in &mut self.collectors {
            if !collector.adapter.must_run_during_execution(&collector.name) {
                continue;
            }
            match collector.producer.startup_poll() {
                Ok(None) => (),
                Ok(Some(completion)) => {
                    return Err(format!(
                        "{} collector exited during startup: {:?}; {}",
                        collector.name,
                        completion.exit,
                        completion.error.unwrap_or_default()
                    ));
                }
                Err(error) => {
                    return Err(format!(
                        "{} collector failed during startup: {error}",
                        collector.name
                    ));
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn check_interrupted_startup_collector_health(&mut self) -> Result<bool, String> {
        let mut pending = false;
        for (directory, name, adapter, observation) in &self.attach_peer_observations {
            if let Some(error) = observation.capture_failure() {
                return Err(format!(
                    "{}: {name} collector failed during interruption: {error}",
                    directory.display()
                ));
            }
            if observation.stop_preceded_exit() == Some(false) {
                return Err(format!(
                    "{}: {name} collector exited before the interruption stop",
                    directory.display()
                ));
            }
            if let Some(completion) = observation.terminal() {
                if completion.stop_preceded_terminal_observation != Some(true)
                    || !completion.interruption_requested
                    || !completion.interruption_acknowledged
                    || completion.guardian_cleanup_confirmed != Some(true)
                    || !completion.capture_complete
                    || completion.error.is_some()
                    || !adapter.accepts_termination(name, &completion)
                {
                    return Err(format!(
                        "{}: {name} collector did not settle cleanly during interruption: {:?}; {:?}",
                        directory.display(),
                        completion.exit,
                        completion.error
                    ));
                }
            } else {
                pending = true;
            }
        }
        for collector in &mut self.collectors {
            if !collector.adapter.must_run_during_execution(&collector.name) {
                continue;
            }
            if !self.standalone && !collector.adapter.stop_at_execution_end() {
                match collector.producer.startup_state()? {
                    StartupPoll::Running => continue,
                    StartupPoll::PrincipalExited => {
                        return Err(format!(
                            "{} whole-run collector exited during interruption",
                            collector.name
                        ));
                    }
                    StartupPoll::CaptureFailed(error) => {
                        return Err(format!(
                            "{} whole-run collector failed during interruption: {error}",
                            collector.name
                        ));
                    }
                    StartupPoll::Complete(completion) => {
                        return Err(format!(
                            "{} whole-run collector exited during interruption: {:?}; {:?}",
                            collector.name, completion.exit, completion.error
                        ));
                    }
                }
            }
            match collector.producer.startup_state()? {
                StartupPoll::Running | StartupPoll::PrincipalExited => pending = true,
                StartupPoll::CaptureFailed(error) => {
                    return Err(format!(
                        "{} collector failed during interruption: {error}",
                        collector.name
                    ));
                }
                StartupPoll::Complete(completion) => {
                    if completion.stop_preceded_terminal_observation != Some(true)
                        || !completion.interruption_requested
                        || !completion.interruption_acknowledged
                        || completion.guardian_cleanup_confirmed != Some(true)
                        || !completion.capture_complete
                        || completion.error.is_some()
                        || !collector
                            .adapter
                            .accepts_termination(&collector.name, &completion)
                    {
                        return Err(format!(
                            "{} collector failed during interruption: {:?}; {:?}",
                            collector.name, completion.exit, completion.error
                        ));
                    }
                }
            }
        }
        Ok(pending)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn startup_settlement_budget(&self) -> Duration {
        self.collectors
            .iter()
            .map(|collector| collector.producer.stop_budget())
            .max()
            .unwrap_or_default()
            .max(
                self.attach_peer_observations
                    .iter()
                    .map(|(_, _, _, observation)| observation.stop_budget())
                    .max()
                    .unwrap_or_default(),
            )
    }

    pub(crate) fn ignores_collector_failures(&self) -> bool {
        self.ignore_collector_failures
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn record_unconfirmed_startup_custody(&mut self, reason: String) {
        match &mut self.unconfirmed_startup_custody {
            Some(existing) => {
                existing.push_str("; ");
                existing.push_str(&reason);
            }
            None => self.unconfirmed_startup_custody = Some(reason),
        }
    }

    pub(crate) fn startup_custody_unconfirmed(&self) -> bool {
        self.startup_custody_error().is_some()
    }

    fn startup_custody_error(&self) -> Option<String> {
        let error = self.unconfirmed_startup_custody.clone();
        #[cfg(target_os = "linux")]
        {
            let admission = self
                .admission_custody_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            match (error, admission) {
                (Some(error), Some(admission)) => Some(format!("{error}; {admission}")),
                (Some(error), None) => Some(error),
                (None, admission) => admission,
            }
        }
        #[cfg(not(target_os = "linux"))]
        error
    }

    pub(crate) fn account_startup_custody(
        &mut self,
        name: &str,
        completion: &ProducerCompletion,
        detail: &str,
    ) {
        if completion.guardian_cleanup_confirmed != Some(true) {
            let reason = format!("{name} collector startup custody unconfirmed: {detail}");
            #[cfg(target_os = "linux")]
            self.record_unconfirmed_startup_custody(reason);
            #[cfg(not(target_os = "linux"))]
            {
                self.unconfirmed_startup_custody = Some(reason);
            }
        }
    }

    pub(crate) fn poll_owned_producer(
        &mut self,
        name: &str,
        producer: &mut Producer,
    ) -> Result<Option<ProducerCompletion>, String> {
        let result = producer.poll_with_owner(Some(self._directory_owner.clone()))?;
        if let Some(completion) = &result {
            self.account_startup_custody(name, completion, "offline producer settlement");
        }
        Ok(result)
    }

    pub(crate) fn stop_owned_producer(
        &mut self,
        name: &str,
        producer: &mut Producer,
    ) -> ProducerCompletion {
        self.stop_owned_producer_before(name, producer, Instant::now() + producer.stop_budget())
    }

    pub(crate) fn stop_owned_producer_before(
        &mut self,
        name: &str,
        producer: &mut Producer,
        deadline: Instant,
    ) -> ProducerCompletion {
        let completion =
            producer.stop_before_with_owner(deadline, Some(self._directory_owner.clone()));
        self.account_startup_custody(name, &completion, "offline producer settlement");
        completion
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn retain_failed_startup_dependency(
        &mut self,
        mut collector: Collector,
        reason: String,
        incomplete: bool,
    ) -> Result<(), String> {
        let deadline = Instant::now() + collector.producer.stop_budget();
        let mut completion =
            collector.stop_before_with_owner(deadline, self._directory_owner.clone());
        let mut errors = Vec::new();
        if completion.guardian_cleanup_confirmed != Some(true)
            || !completion.capture_complete
            || completion.error.is_some()
        {
            errors.push("collector cleanup or capture remains unconfirmed".to_owned());
        } else {
            for capture in &collector.captures {
                if let Err(error) = capture.verify_retained_path() {
                    errors.push(error);
                }
            }
        }
        if !errors.is_empty() {
            completion.capture_complete = false;
            completion.error = Some(errors.join("; "));
        }
        if incomplete {
            self.incomplete_collectors
                .insert(collector.name.clone(), reason.clone());
        }
        if incomplete {
            self.startup_ignored.push(reason.clone());
        }
        let elapsed_ms = collector.started.elapsed().as_millis();
        self.stopped_collectors.push(StoppedCollector {
            collector,
            completion,
            elapsed_ms,
        });
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!("{reason}; {}", errors.join("; ")))
        }
    }

    #[cfg(test)]
    pub(crate) fn set_ignore_collector_failures_for_test(&mut self, value: bool) {
        self.ignore_collector_failures = value;
    }

    fn check_collector_health_impl(
        &mut self,
        before_failure: &mut dyn FnMut(),
        publish_failure: bool,
    ) -> Result<(), String> {
        #[cfg(all(test, target_os = "linux"))]
        if self.test_health_failure {
            before_failure();
            if publish_failure && let Some(before_receipt) = self.test_before_health_receipt.take()
            {
                before_receipt();
            }
            return Err("fixture collector health failure".into());
        }
        if self.ignore_collector_failures {
            return Ok(());
        }
        for collector in &mut self.collectors {
            #[cfg(target_os = "linux")]
            if let Some(cause) = collector.producer.early_failure() {
                before_failure();
                let error = format!(
                    "{} collector failed during execution: {cause}; collector cleanup remains pending; raw capture retained",
                    collector.name
                );
                self.last_collector_health_failure = Some((collector.name.clone(), error.clone()));
                if publish_failure {
                    write_json(&self.dir.join("collector-failure.json"), &serde_json::json!({"schema_version":1,"collector":collector.name,"reason":error,"cleanup":"pending","raw_captures_retained":true}))
                        .map_err(|publication| format!("{error}; cannot publish collector failure receipt: {publication}"))?;
                }
                return Err(error);
            }
            if let Some(completion) = collector.producer.poll()? {
                let cause = if let Some(error) = completion.error {
                    Some(error)
                } else if !completion.capture_complete {
                    Some("capture became incomplete; raw capture retained".into())
                } else if collector.adapter.must_run_during_execution(&collector.name)
                    && !(completion.stop_preceded_terminal_observation == Some(true)
                        && completion.interruption_requested
                        && completion.interruption_acknowledged)
                {
                    Some(format!(
                        "continuous producer ended without an observed execution-end stop request: {:?}; target/collector exit ordering is unconfirmed; raw capture retained",
                        completion.exit
                    ))
                } else if !collector
                    .adapter
                    .accepts_termination(&collector.name, &completion)
                    && !collector.adapter.allows_failed_termination(&collector.name)
                {
                    Some(format!(
                        "producer exited unsuccessfully: {:?}; raw capture retained",
                        completion.exit
                    ))
                } else {
                    None
                };
                if let Some(cause) = cause {
                    let error = format!(
                        "{} collector failed during execution: {cause}",
                        collector.name
                    );
                    before_failure();
                    self.last_collector_health_failure =
                        Some((collector.name.clone(), error.clone()));
                    #[cfg(all(test, target_os = "linux"))]
                    if publish_failure
                        && let Some(before_receipt) = self.test_before_health_receipt.take()
                    {
                        before_receipt();
                    }
                    if publish_failure {
                        write_json(&self.dir.join("collector-failure.json"), &serde_json::json!({"schema_version":1,"collector":collector.name,"reason":error,"raw_captures_retained":true}))
                            .map_err(|publication| format!("{error}; cannot publish collector failure receipt: {publication}"))?;
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn set_test_adapters(
        &mut self,
        adapters: Vec<&'static dyn collectors::CollectorAdapter>,
    ) {
        self.adapters = adapters;
    }
    #[cfg(test)]
    pub(crate) fn restore_test_execution_phase(&mut self, document: &serde_json::Value) {
        self.execution_window
            .borrow_mut()
            .restore_test_phase(document);
    }
    pub fn started_unix_ms(&self) -> u128 {
        self.started_unix_ms
    }
    /// Start a session and write the host description.  Collectors are enabled
    /// only by explicit ASB_MEASURE_* variables, keeping CI deterministic.
    /// Start with the stable collector names from a generated configuration.
    /// An empty list means environment-only opt-in, useful for tests and
    /// hand-written configurations.
    #[cfg(test)]
    pub fn start_with_collectors(
        dir: &Path,
        selected: &[String],
        tool_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let project_root = crate::project::load(dir).ok().map(|(root, _)| root);
        Self::start_with_adapters(
            dir,
            selected,
            tool_dir,
            None,
            collectors::all().to_vec(),
            false,
            project_root.as_deref(),
        )
    }

    /// Use exactly the negotiated adapter set. Later environment changes cannot
    /// activate an adapter omitted from the saved plan.
    /// Project authority is explicit; output paths never select capabilities.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with_resolved_collectors_and_parent(
        project_root: &Path,
        dir: &Path,
        selected: &[String],
        active: &[String],
        tool_dir: Option<&Path>,
        cgroup_parent: Option<&Path>,
        ignore_collector: bool,
        standalone: bool,
        standalone_options: collectors::StandaloneOptions,
    ) -> Result<Self, String> {
        Self::start_with_resolved_collectors_and_failure_hook(
            project_root,
            dir,
            selected,
            active,
            tool_dir,
            cgroup_parent,
            ignore_collector,
            standalone,
            standalone_options,
            &mut || {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with_resolved_collectors_and_failure_hook(
        project_root: &Path,
        dir: &Path,
        selected: &[String],
        active: &[String],
        tool_dir: Option<&Path>,
        cgroup_parent: Option<&Path>,
        ignore_collector: bool,
        standalone: bool,
        standalone_options: collectors::StandaloneOptions,
        before_failed_cleanup: &mut dyn FnMut(),
    ) -> Result<Self, String> {
        let adapters = active
            .iter()
            .map(|name| {
                collectors::find(name).ok_or_else(|| format!("unknown resolved collector {name}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::start_with_adapters_policy(
            dir,
            selected,
            tool_dir,
            cgroup_parent,
            adapters,
            false,
            Some(project_root),
            ignore_collector,
            standalone,
            standalone_options,
            before_failed_cleanup,
        )
    }

    pub(crate) fn start_in_execution_namespace(
        dir: &Path,
        selected: &[String],
    ) -> Result<Self, String> {
        if selected.is_empty() || selected.len() > 32 {
            return Err("invalid execution-namespace collector selection".into());
        }
        let mut adapters = Vec::new();
        for name in selected {
            let adapter = collectors::find(name)
                .filter(|adapter| adapter.prefers_execution_namespace())
                .ok_or("collector cannot run in the execution namespace")?;
            if adapters
                .iter()
                .any(|existing: &&dyn collectors::CollectorAdapter| existing.id() == adapter.id())
            {
                return Err("duplicate execution-namespace collector selection".into());
            }
            adapters.push(adapter);
        }
        Self::start_with_adapters(dir, selected, None, None, adapters, true, None)
    }

    fn start_with_adapters(
        dir: &Path,
        selected: &[String],
        tool_dir: Option<&Path>,
        cgroup_parent: Option<&Path>,
        adapters: Vec<&'static dyn collectors::CollectorAdapter>,
        _namespace_only: bool,
        project_root: Option<&Path>,
    ) -> Result<Self, String> {
        Self::start_with_adapters_policy(
            dir,
            selected,
            tool_dir,
            cgroup_parent,
            adapters,
            _namespace_only,
            project_root,
            false,
            false,
            collectors::StandaloneOptions::default(),
            &mut || {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_adapters_policy(
        dir: &Path,
        selected: &[String],
        tool_dir: Option<&Path>,
        cgroup_parent: Option<&Path>,
        mut adapters: Vec<&'static dyn collectors::CollectorAdapter>,
        _namespace_only: bool,
        project_root: Option<&Path>,
        ignore_collector: bool,
        standalone: bool,
        standalone_options: collectors::StandaloneOptions,
        before_failed_cleanup: &mut dyn FnMut(),
    ) -> Result<Self, String> {
        CONSTRUCTOR_INTERRUPTED.with(|state| state.set(None));
        let selected = collectors::expand_dependencies(selected);
        fs::create_dir_all(dir).map_err(|e| {
            format!(
                "cannot create measurements directory {}: {e}; inspect access with `namei -l '{}'`",
                dir.display(),
                shell_quote(&dir.to_string_lossy())
            )
        })?;
        // Distinct configured names can resolve to the same physical output
        // directory. Hold one owner through collector teardown and publication
        // so separate runs or symlinked replicas cannot replace each other's
        // measurements.
        let physical_dir = fs::canonicalize(dir).map_err(|error| {
            format!(
                "cannot resolve measurements directory {}: {error}",
                dir.display()
            )
        })?;
        let directory_owner = crate::output_lock::OutputLock::acquire(
            &physical_dir.join(".asb-measurement-session.lock"),
            "another measurement session owns this directory; choose a separate measurements directory",
        )?;
        check_measurement_directory(dir)?;
        // Bind optional observations to this session's normal run record.
        // No additional publication is required to start a benchmark.
        let publication =
            crate::workloads::TaskIdentity::local("session-temporal", None).attempt_id;
        let unavailable = if ignore_collector {
            collectors::unavailable_preflight(&adapters, &selected, tool_dir)
        } else {
            Vec::new()
        };
        adapters.retain(|adapter| !unavailable.iter().any(|(name, _)| *name == adapter.id()));
        let selected: Vec<_> = selected
            .into_iter()
            .filter(|selection| {
                !unavailable.iter().any(|(name, _)| {
                    collectors::find(name)
                        .is_some_and(|adapter| adapter.accepts_selection(selection))
                })
            })
            .collect();
        for (name, failure) in &unavailable {
            write_unavailable(
                &dir.join(format!("{name}.json")),
                name,
                failure.reason.clone(),
            )?;
        }
        if !unavailable.is_empty() {
            let events: Vec<_> = unavailable
                .iter()
                .map(|(name, failure)| {
                    serde_json::json!({
                        "collector": name,
                        "kind": "collector_error",
                        "reason": failure.reason,
                        "ignored": true,
                        "severity": "warning",
                    })
                })
                .collect();
            write_json(
                &dir.join("collector-startup.json"),
                &serde_json::json!({
                    "schema_version": 1,
                    "stage": "before-collector-probe",
                    "events": events,
                }),
            )?;
        }
        // Privilege and tracefs checks must complete before any agent process
        // is prepared. This prevents a partially measured benchmark run.
        let (sudo_collectors, states) = preflight_collectors(
            project_root,
            dir,
            &selected,
            tool_dir,
            &adapters,
            standalone,
            &standalone_options,
        )
        .map_err(|failure| match failure {
            PreflightFailure::Interrupted(error) => {
                CONSTRUCTOR_INTERRUPTED
                    .with(|state| state.set(Some(ConstructorInterruption::Preflight)));
                error
            }
            PreflightFailure::Failed(error) => error,
        })?;
        let started_unix_ms = unix_ms();
        let mut session = Self {
            adapters,
            dir: dir.to_path_buf(),
            session_temporal_publication: publication,
            capture_attempt: None,
            agent_temporal_observations: BTreeMap::new(),
            agent_temporal_timeline: None,
            _directory_owner: std::sync::Arc::new(directory_owner),
            project_root: project_root.map(Path::to_path_buf),
            tool_dir: tool_dir.map(Path::to_path_buf),
            standalone,
            #[cfg(target_os = "linux")]
            supervisor_capture: standalone_options.supervisor_capture,
            replay_observer: None,
            cgroup_parent: cgroup_parent.map(Path::to_path_buf),
            started_unix_ms,
            collectors: Vec::new(),
            #[cfg(target_os = "linux")]
            attach_peer_stop_requests: Vec::new(),
            #[cfg(target_os = "linux")]
            attach_peer_observations: Vec::new(),
            #[cfg(all(test, target_os = "linux"))]
            test_before_startup_cleanup: None,
            #[cfg(all(test, target_os = "linux"))]
            test_health_failure: false,
            #[cfg(all(test, target_os = "linux"))]
            test_before_health_receipt: None,
            last_collector_health_failure: None,
            #[cfg(target_os = "linux")]
            boundary_channels_requested: false,
            #[cfg(target_os = "linux")]
            replay_marker_descriptor: None,
            #[cfg(target_os = "linux")]
            supervisor_observation: None,
            #[cfg(target_os = "linux")]
            supervisor_stream: None,
            #[cfg(target_os = "linux")]
            supervisor_stream_target: None,
            #[cfg(target_os = "linux")]
            supervisor_temporal_observations: None,
            #[cfg(target_os = "linux")]
            boundary_handshake_incomplete: false,
            #[cfg(target_os = "linux")]
            boundary_handshake_attempted: false,
            #[cfg(target_os = "linux")]
            boundary_publication_attempted: false,
            boundary_publication_failure: None,
            stopped_collectors: Vec::new(),
            states,
            shared_artifacts: BTreeMap::new(),
            run_started: false,
            #[cfg(target_os = "linux")]
            supervisor_settlement_deadline: None,
            #[cfg(all(test, target_os = "linux"))]
            test_supervisor_finalization_hook: None,
            run_failed: false,
            run_finishing: false,
            lifecycle_started: Instant::now(),
            lifecycle: Vec::new(),
            #[cfg(test)]
            test_attach_failure: false,
            #[cfg(test)]
            test_event_failure: None,
            #[cfg(test)]
            test_collector_cleanup_unconfirmed: false,
            trace_id: format!(
                "{}-{}",
                std::process::id(),
                NEXT_TRACE_ID.fetch_add(1, Ordering::Relaxed)
            ),
            sudo_collectors,
            component_starts: BTreeMap::new(),
            component_timings: BTreeMap::new(),
            process_identity: None,
            measurement_guardian: None,
            #[cfg(test)]
            snapshot_execution_started: Arc::new(AtomicBool::new(false)),
            execution_window: Rc::new(RefCell::new(execution_window::Window::default())),
            incomplete_collectors: BTreeMap::new(),
            unconfirmed_collector_invalidation: false,
            unconfirmed_startup_custody: None,
            #[cfg(target_os = "linux")]
            admission_custody_failure: Arc::new(std::sync::Mutex::new(None)),
            unconfirmed_boundary_capture_custody: false,
            startup_ignored: unavailable
                .into_iter()
                .map(|(name, failure)| {
                    format!("{name} collector was not started: {}", failure.reason)
                })
                .collect(),
            ignore_collector_failures: ignore_collector,
            startup_interrupted: false,
            clock_ticks_per_second: clock_ticks_per_second(),
        };
        for collector in session.adapters.clone() {
            #[cfg(target_os = "linux")]
            let _failure_stops = session.startup_failure_stop_scope();
            if let Err(error) = collector.configure(&mut session, &selected) {
                before_failed_cleanup();
                return Err(session.construction_failure(error, standalone));
            }
        }
        for collector in session.adapters.clone() {
            #[cfg(target_os = "linux")]
            let _failure_stops = session.startup_failure_stop_scope();
            if let Err(error) = collector.start(&mut session) {
                before_failed_cleanup();
                return Err(session.construction_failure(error, standalone));
            }
        }
        Ok(session)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn start_with_test_preflight_adapter(
        dir: &Path,
        adapter: &'static dyn collectors::CollectorAdapter,
    ) -> Result<Self, String> {
        Self::start_with_adapters_policy(
            dir,
            &[],
            None,
            None,
            vec![adapter],
            false,
            None,
            false,
            true,
            collectors::StandaloneOptions::default(),
            &mut || {},
        )
    }

    fn construction_failure(self, error: String, standalone: bool) -> String {
        if !standalone {
            return error;
        }
        self.request_standalone_stop();
        #[cfg(target_os = "linux")]
        if self.supervisor_capture {
            // Startup is optional for replay. Signal all workers and transfer
            // their existing custody without waiting for report publication.
            self.retain_unprocessed_supervisor();
            return format!("{error}; supervisor startup capture retained without publication");
        }
        let interrupted = self.startup_interrupted;
        let mut errors = vec![error];
        if let Err(error) = self.finish_standalone() {
            errors.push(error);
        } else if interrupted {
            CONSTRUCTOR_INTERRUPTED.with(|state| state.set(Some(ConstructorInterruption::Settled)));
        }
        errors.join("; ")
    }

    pub(crate) fn take_startup_ignored(&mut self) -> Vec<String> {
        std::mem::take(&mut self.startup_ignored)
    }

    /// Add a private fixture hook without a production registry/config surface.
    #[cfg(test)]
    pub(crate) fn add_test_adapter(&mut self, adapter: &'static dyn collectors::CollectorAdapter) {
        self.adapters.push(adapter);
    }

    /// Dispatch every hook and stop scoped capture even when a hook fails.
    pub(crate) fn event(&mut self, event: collectors::LifecycleEvent) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        let _failure_stops = self.startup_failure_stop_scope();
        if matches!(event, collectors::LifecycleEvent::RunFailed) {
            self.request_execution_and_staged_stop();
        }
        if matches!(
            event,
            collectors::LifecycleEvent::AgentExecuteEnd | collectors::LifecycleEvent::RunFailed
        ) && let Some(observer) = &self.replay_observer
        {
            observer.request_stop();
        }
        let mut errors = Vec::new();
        #[cfg(test)]
        if self.test_event_failure == Some(event) {
            errors.push(format!("fixture collector event failure: {event:?}"));
        }
        let elapsed_us = self.lifecycle_started.elapsed().as_micros();
        // Timestamp the event before potentially slow collector shutdown or
        // processing, so their overhead cannot become agent execution time.
        self.record_component_event(event);
        match event {
            collectors::LifecycleEvent::AgentExecuteBegin => {
                #[cfg(test)]
                self.snapshot_execution_started
                    .store(true, Ordering::Release);
                self.execution_window.borrow_mut().begin_execution_phase()
            }
            collectors::LifecycleEvent::AgentExecuteEnd => self.execution_window.borrow_mut().end(),
            collectors::LifecycleEvent::RunFailed => self
                .execution_window
                .borrow_mut()
                .invalidate_if_incomplete(),
            collectors::LifecycleEvent::AgentWaitFailed
            | collectors::LifecycleEvent::AgentAttachFailed
            | collectors::LifecycleEvent::AgentSpawnFailed => {
                self.execution_window.borrow_mut().invalidate()
            }
            _ => {}
        }

        for collector in self.adapters.clone() {
            if let Err(error) = collector.lifecycle_event(self, event) {
                errors.push(error);
            }
        }
        if matches!(
            event,
            collectors::LifecycleEvent::AgentExecuteEnd | collectors::LifecycleEvent::RunFailed
        ) && let Err(error) = self.stop_collector_processes(true)
        {
            errors.push(error);
        }
        if self.lifecycle.len() < 256 {
            self.lifecycle.push(LifecycleRecord {
                sequence: self.lifecycle.len(),
                elapsed_us,
                event,
            });
        } else {
            errors.push("too many benchmark lifecycle events".into());
        }
        match event {
            collectors::LifecycleEvent::RunStarted => self.run_started = true,
            collectors::LifecycleEvent::RunFailed => self.run_failed = true,
            _ => {}
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn record_component_event(&mut self, event: collectors::LifecycleEvent) {
        let now = Instant::now();
        match event {
            collectors::LifecycleEvent::PhaseBegin(phase) => {
                self.component_starts.insert(phase.name().to_owned(), now);
            }
            collectors::LifecycleEvent::PhaseEnd(phase)
            | collectors::LifecycleEvent::PhaseFailed(phase) => {
                self.finish_component(phase.name(), now);
            }
            collectors::LifecycleEvent::AgentExecuteBegin => {
                self.component_starts.insert("agent.execute".into(), now);
            }
            collectors::LifecycleEvent::AgentExecuteEnd => {
                self.finish_component("agent.execute", now);
            }
            _ => {}
        }
    }

    fn finish_component(&mut self, name: &str, now: Instant) {
        let Some(started) = self.component_starts.remove(name) else {
            return;
        };
        self.component_timings
            .entry(name.to_owned())
            .or_default()
            .wall_ms = now.duration_since(started).as_millis();
    }

    /// A collector may derive a post-execution record from an observed
    /// lifecycle component, but cannot turn a missing boundary into a
    /// zero-duration measurement.
    pub(crate) fn component_timing(&self, name: &str) -> Option<&ComponentTiming> {
        self.component_timings.get(name)
    }

    /// Shared observation for collector-owned analysis; never derives a window
    /// from dispatch admission, controller lifetime or wall-clock timestamps.
    pub(crate) fn execution_window_document(&self) -> serde_json::Value {
        self.execution_window.borrow().document()
    }

    /// The isolated lifecycle starts after the guest acknowledged resume.
    pub(crate) fn mark_isolated_post_resume(&self) {
        self.execution_window
            .borrow_mut()
            .mark_isolated_post_resume();
    }

    #[cfg(test)]
    pub(crate) fn execution_window_clock_available() -> bool {
        execution_window::clock_domain().is_some()
    }

    /// Native caller requests this immediately before releasing the generation-bound
    /// actual principal. No direct/container/ASB guardian fallback exists.
    pub(crate) fn native_execution_sampler(&self) -> Option<execution_window::Sampler> {
        self.measurement_guardian?;
        execution_window::Sampler::new(
            self.execution_window.clone(),
            self.process_identity?,
            self.collectors
                .iter()
                .any(|collector| collector.name == "arm-spe"),
        )
    }

    /// Project-local tool root selected by the resolved execution plan.
    pub(crate) fn tool_directory(&self) -> Option<&Path> {
        self.tool_dir.as_deref()
    }

    fn write_component_measurements(&self) -> Result<(), String> {
        // RunMeasurement.elapsed_ms is execution-only (guest-observed for
        // isolated workloads). The total must cover preparation, execution,
        // grading and cleanup on the same clock as the component events.
        // Freeze at RunFinishing so collector/report post-processing does not
        // inflate the measured lifecycle. Sessions without that event retain
        // an honest elapsed-session fallback.
        let total_wall_ms = self
            .lifecycle
            .iter()
            .rev()
            .find(|record| record.event == collectors::LifecycleEvent::RunFinishing)
            .map_or_else(
                || self.lifecycle_started.elapsed().as_millis(),
                |record| record.elapsed_us / 1_000,
            );
        let mut components = self.component_timings.clone();
        components.insert(
            "run.total".into(),
            ComponentTiming {
                wall_ms: total_wall_ms,
                ..ComponentTiming::default()
            },
        );
        write_json(
            &self.dir.join("components.json"),
            &ComponentMeasurements {
                schema_version: 1,
                clock_ticks_per_second: self.clock_ticks_per_second,
                components,
            },
        )
    }

    pub(crate) fn record_cpu_accounting(&mut self, user_usec: u64, system_usec: u64, source: &str) {
        let timing = self
            .component_timings
            .entry("agent.execute".into())
            .or_default();
        timing.cpu_user_ms = Some(user_usec as f64 / 1_000.0);
        timing.cpu_system_ms = Some(system_usec as f64 / 1_000.0);
        timing.cpu_accounting_source = Some(source.into());
    }

    /// Record the CPU collector's Linux `/proc` fallback without exposing the
    /// sampling implementation to orchestration or other adapters.
    pub(crate) fn record_process_tree_accounting(
        &mut self,
        user_ticks: u64,
        system_ticks: u64,
        io_delay_ticks: Option<u64>,
        runqueue_ns: u64,
    ) {
        let timing = self
            .component_timings
            .entry("agent.execute".into())
            .or_default();
        if let Some(hz) = self.clock_ticks_per_second {
            timing.cpu_user_ms = Some(user_ticks as f64 * 1_000.0 / hz as f64);
            timing.cpu_system_ms = Some(system_ticks as f64 * 1_000.0 / hz as f64);
            timing.cpu_accounting_source = Some("proc-sampling".into());
            timing.io_wait_ms = io_delay_ticks.map(|ticks| ticks as f64 * 1_000.0 / hz as f64);
        }
        timing.scheduler_wait_ms = Some(runqueue_ns as f64 / 1_000_000.0);
    }

    /// Import already-scoped `/proc` accounting from an isolated execution
    /// namespace. The namespace collector owns process discovery; the host
    /// must not substitute its launch relay for the agent process tree.
    pub(crate) fn import_process_tree_accounting(
        &mut self,
        cpu_user_ms: Option<f64>,
        cpu_system_ms: Option<f64>,
        io_wait_ms: Option<f64>,
        scheduler_wait_ms: Option<f64>,
    ) {
        let timing = self
            .component_timings
            .entry("agent.execute".into())
            .or_default();
        timing.cpu_user_ms = cpu_user_ms;
        timing.cpu_system_ms = cpu_system_ms;
        timing.io_wait_ms = io_wait_ms;
        timing.scheduler_wait_ms = scheduler_wait_ms;
        timing.cpu_accounting_source = cpu_user_ms
            .zip(cpu_system_ms)
            .map(|_| "proc-sampling-execution-namespace".into());
    }

    /// Return process-tree sampler totals when cgroup delegation is absent.
    pub(crate) fn sampled_cpu_accounting(&self) -> Option<(f64, f64)> {
        let timing = self.component_timings.get("agent.execute")?;
        Some((timing.cpu_user_ms?, timing.cpu_system_ms?))
    }

    pub(crate) fn clock_ticks_per_second(&self) -> Option<u64> {
        self.clock_ticks_per_second
    }

    /// No observed CPU at sampling resolution is not proof that a short
    /// isolated execution consumed zero CPU. Keep missing totals missing.
    pub(crate) fn suppress_unobserved_sampled_cpu(&mut self) {
        if let Some(timing) = self.component_timings.get_mut("agent.execute")
            && matches!(
                timing.cpu_accounting_source.as_deref(),
                Some("proc-sampling" | "proc-sampling-execution-namespace")
            )
            && timing.cpu_user_ms == Some(0.0)
            && timing.cpu_system_ms == Some(0.0)
        {
            timing.cpu_user_ms = None;
            timing.cpu_system_ms = None;
            timing.io_wait_ms = None;
            timing.scheduler_wait_ms = None;
            timing.cpu_accounting_source = None;
        }
    }

    pub(crate) fn cgroup_parent(&self) -> Option<&Path> {
        self.cgroup_parent.as_deref()
    }

    pub(crate) fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub(crate) fn state<T: Default + 'static>(&mut self) -> Rc<RefCell<T>> {
        self.states.state::<T>()
    }

    pub(crate) fn existing_state<T: 'static>(&self) -> Option<Rc<RefCell<T>>> {
        self.states.get::<T>()
    }

    pub(crate) fn set_artifact(&mut self, kind: collectors::SharedArtifact, path: PathBuf) {
        self.shared_artifacts.insert(kind, path);
    }

    pub(crate) fn remove_artifact(&mut self, kind: collectors::SharedArtifact) {
        self.shared_artifacts.remove(&kind);
    }

    pub(crate) fn artifact(&self, kind: collectors::SharedArtifact) -> Option<&Path> {
        self.shared_artifacts.get(&kind).map(PathBuf::as_path)
    }

    pub(crate) fn agent_launch_prepared(&mut self, target: &crate::launch::TargetLaunch) {
        for collector in self.adapters.clone() {
            collector.agent_launch_prepared(self, target);
        }
    }

    /// Record the PID returned by the exact direct agent launch.  Unlike a
    /// later /proc discovery, this preserves launch provenance for clients
    /// that intentionally rewrite argv after exec.
    pub(crate) fn agent_process_spawned(&mut self, pid: u32) -> Result<(), String> {
        for collector in self.adapters.clone() {
            collector.agent_process_spawned(self, pid)?;
        }
        Ok(())
    }

    pub(crate) fn execution_namespace_collectors(&mut self) -> Vec<String> {
        self.adapters
            .clone()
            .into_iter()
            .filter(|adapter| {
                adapter.prefers_execution_namespace() && adapter.execution_namespace_requested(self)
            })
            .map(|adapter| adapter.id().into())
            .collect()
    }

    pub(crate) fn export_execution_namespace_state(
        &mut self,
    ) -> Result<BTreeMap<String, serde_json::Value>, String> {
        self.event(collectors::LifecycleEvent::AgentExecuteEnd)?;
        let mut result = BTreeMap::new();
        for adapter in self.adapters.clone() {
            if adapter.prefers_execution_namespace() && adapter.execution_namespace_requested(self)
            {
                result.insert(
                    adapter.id().into(),
                    adapter.export_execution_namespace_state(self)?,
                );
            }
        }
        Ok(result)
    }

    pub(crate) fn import_execution_namespace_state(
        &mut self,
        values: &BTreeMap<String, serde_json::Value>,
    ) -> Result<(), String> {
        for adapter in self.adapters.clone() {
            if adapter.prefers_execution_namespace()
                && adapter.execution_namespace_requested(self)
                && let Some(value) = values.get(adapter.id())
            {
                adapter.import_execution_namespace_state(self, value)?;
            }
        }
        Ok(())
    }

    pub(crate) fn measurement_target(&self) -> Option<ProcessIdentity> {
        self.process_identity
    }
    #[cfg(test)]
    pub(crate) fn set_test_measurement_target(&mut self, target: ProcessIdentity) {
        self.process_identity = Some(target);
    }
    pub(crate) fn measurement_guardian(&self) -> Option<ProcessIdentity> {
        self.measurement_guardian
    }

    pub(crate) fn enable_replay_observer(&mut self) {
        self.replay_observer = Some(
            collectors::adapters::landlock::implementation::replay_observer::Observer::new(
                &self.dir,
                self._directory_owner.clone(),
                #[cfg(target_os = "linux")]
                self.admission_custody_failure.clone(),
            ),
        );
    }

    pub(crate) fn collector_sudo_approved(&self, name: &str) -> bool {
        self.sudo_collectors.contains(name)
    }

    fn attach_replay_observer(&mut self, root: ProcessIdentity) {
        if let Some(mut observer) = self.replay_observer.take() {
            observer.attach(self, root);
            self.replay_observer = Some(observer);
        }
    }

    pub(crate) fn release_replay_observer(&self) {
        if let Some(observer) = &self.replay_observer {
            observer.release();
        }
    }

    /// Attach collectors to the selected child after it has been spawned.
    pub fn attach_pid(&mut self, pid: u32) -> Result<(), String> {
        self.measurement_guardian = None;
        self.process_identity = ProcessIdentity::read(pid);
        self.attach_collectors(pid)
    }

    pub(crate) fn attach_existing(&mut self, root: ProcessIdentity) -> Result<(), String> {
        if !root.matches() {
            return Err("attached process identity changed before collection".into());
        }
        self.measurement_guardian = None;
        self.process_identity = Some(root);
        self.standalone = true;
        #[cfg(target_os = "linux")]
        let _failure_stops = producer::StartupFailureStopGuard::install(
            self.attach_peer_stop_requests
                .iter()
                .cloned()
                .chain(self.standalone_stop_request_handles())
                .collect(),
            self._directory_owner.clone(),
            self.admission_custody_failure.clone(),
        );
        self.attach_collectors(root.pid)?;
        if !root.matches() {
            return Err("attached process identity changed during collection startup".into());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_attach_peer_stop_requests(
        &mut self,
        requests: Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) {
        self.attach_peer_stop_requests = requests;
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_attach_peer_observations(
        &mut self,
        observations: Vec<(
            PathBuf,
            String,
            &'static dyn collectors::CollectorAdapter,
            producer::StartupObservation,
        )>,
    ) {
        self.attach_peer_observations = observations;
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn startup_observations(
        &self,
    ) -> Vec<(
        PathBuf,
        String,
        &'static dyn collectors::CollectorAdapter,
        producer::StartupObservation,
    )> {
        self.collectors
            .iter()
            .filter(|collector| collector.adapter.must_run_during_execution(&collector.name))
            .filter_map(|collector| {
                collector.producer.startup_observation().map(|observation| {
                    (
                        self.dir.clone(),
                        collector.name.clone(),
                        collector.adapter,
                        observation,
                    )
                })
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn standalone_stop_request_handles(
        &self,
    ) -> Vec<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.collectors
            .iter()
            .filter_map(|collector| collector.producer.stop_request_handle())
            .chain(
                self.adapters
                    .iter()
                    .flat_map(|adapter| adapter.staged_stop_handles(self)),
            )
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn startup_stop_request_handles(&self) -> Vec<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.collectors
            .iter()
            .filter(|collector| self.standalone || collector.adapter.stop_at_execution_end())
            .filter_map(|collector| collector.producer.stop_request_handle())
            .chain(
                self.adapters
                    .iter()
                    .flat_map(|adapter| adapter.staged_stop_handles(self)),
            )
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn register_startup_collector_stop(collector: &Collector) {
        if let Some(request) = collector.producer.stop_request_handle() {
            producer::register_startup_failure_stop(request);
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn startup_failure_stop_scope(&self) -> impl Drop + use<> {
        producer::StartupFailureStopGuard::install(
            self.attach_peer_stop_requests
                .iter()
                .cloned()
                .chain(self.startup_stop_request_handles())
                .collect(),
            self._directory_owner.clone(),
            self.admission_custody_failure.clone(),
        )
    }

    pub(crate) fn collector_startup_failure(
        &mut self,
        collector: Collector,
        reason: String,
    ) -> String {
        #[cfg(target_os = "linux")]
        producer::request_startup_failure_stops();
        #[cfg(target_os = "linux")]
        for request in &self.attach_peer_stop_requests {
            request.store(true, std::sync::atomic::Ordering::Release);
        }
        if self.standalone {
            self.request_standalone_stop();
        } else {
            self.request_execution_and_staged_stop();
        }
        #[cfg(all(test, target_os = "linux"))]
        if let Some(before_cleanup) = self.test_before_startup_cleanup.take() {
            before_cleanup();
        }
        self.optional_collector_startup_failure(collector, reason)
    }

    pub(crate) fn optional_collector_startup_failure(
        &mut self,
        collector: Collector,
        reason: String,
    ) -> String {
        #[cfg(target_os = "linux")]
        if self.supervisor_capture {
            return self.supervisor_startup_failure(collector, reason, false);
        }
        let name = collector.name.clone();
        #[cfg(all(test, target_os = "linux"))]
        let settlement_budget = TEST_STARTUP_SETTLEMENT_BUDGET.with(std::cell::Cell::get);
        #[cfg(not(all(test, target_os = "linux")))]
        let settlement_budget = None;
        let (error, completion) =
            collector.startup_failure(reason, self._directory_owner.clone(), settlement_budget);
        self.account_startup_custody(&name, &completion, &error);
        if self.startup_custody_unconfirmed() {
            #[cfg(target_os = "linux")]
            self.request_scoped_startup_stops();
            #[cfg(not(target_os = "linux"))]
            self.request_execution_and_staged_stop();
        }
        error
    }

    pub(crate) fn interrupted_collector_startup(
        &mut self,
        collector: Collector,
        reason: &str,
    ) -> String {
        #[cfg(target_os = "linux")]
        if self.supervisor_capture {
            return self.supervisor_startup_failure(collector, reason.to_owned(), true);
        }
        #[cfg(all(test, target_os = "linux"))]
        if let Some(before_stop) = self.test_before_startup_cleanup.take() {
            before_stop();
        }
        #[cfg(target_os = "linux")]
        self.request_scoped_startup_stops();
        let mut collector = collector;
        collector.producer.request_stop();
        let deadline = Instant::now()
            + collector.producer.stop_budget().max({
                #[cfg(target_os = "linux")]
                {
                    self.startup_settlement_budget()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Duration::ZERO
                }
            });
        #[cfg(target_os = "linux")]
        let mut peer_failure = None;
        #[cfg(target_os = "linux")]
        loop {
            let pending = match self.check_interrupted_startup_collector_health() {
                Ok(pending) => pending,
                Err(error) => {
                    peer_failure.get_or_insert(error);
                    false
                }
            };
            if (collector.producer.worker_finished() && !pending) || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let completion = collector.stop_before_with_owner(deadline, self._directory_owner.clone());
        let raw = format!(
            "raw captures retained at {} and {}",
            collector.captures[0].path().display(),
            collector.captures[1].path().display()
        );
        self.account_startup_custody(&collector.name, &completion, &raw);
        #[cfg(target_os = "linux")]
        {
            match self.check_interrupted_startup_collector_health() {
                Err(error) => {
                    peer_failure.get_or_insert(error);
                }
                Ok(true) => {
                    peer_failure.get_or_insert("peer collector settlement remains pending".into());
                }
                Ok(false) => (),
            }
            if let Some(error) = peer_failure {
                return format!("{reason}; {error}; {raw}");
            }
        }
        if completion.guardian_cleanup_confirmed == Some(true)
            && completion.capture_complete
            && completion.error.is_none()
            && completion.stop_preceded_terminal_observation == Some(true)
            && completion.interruption_requested
            && completion.interruption_acknowledged
            && collector
                .adapter
                .accepts_termination(&collector.name, &completion)
        {
            self.startup_interrupted = true;
            format!("{reason}; {raw}")
        } else {
            format!(
                "{reason}; collector termination or cleanup is unconfirmed: exit={:?}, prior_stop={:?}, interruption_requested={}, interruption_acknowledged={}, error={:?}; {raw}",
                completion.exit,
                completion.stop_preceded_terminal_observation,
                completion.interruption_requested,
                completion.interruption_acknowledged,
                completion.error
            )
        }
    }

    #[cfg(target_os = "linux")]
    fn supervisor_startup_failure(
        &mut self,
        mut collector: Collector,
        reason: String,
        interrupted: bool,
    ) -> String {
        self.request_scoped_startup_stops();
        collector.producer.request_stop();
        let name = collector.name.clone();
        let raw = format!(
            "raw captures retained at {} and {}",
            collector.captures[0].path().display(),
            collector.captures[1].path().display()
        );
        // Producer settlement transfers a live worker and directory lock to
        // its custody keeper. Only a confirmed stop permits bounded cleanup;
        // diagnostics remain untouched on this optional startup path.
        let completion = collector.stop_before_with_owner_mode(
            Instant::now(),
            self._directory_owner.clone(),
            true,
        );
        self.account_startup_custody(&name, &completion, &raw);
        if interrupted
            && completion.guardian_cleanup_confirmed == Some(true)
            && completion.capture_complete
            && completion.error.is_none()
            && completion.stop_preceded_terminal_observation == Some(true)
            && completion.interruption_requested
            && completion.interruption_acknowledged
            && collector.adapter.accepts_termination(&name, &completion)
        {
            self.startup_interrupted = true;
        }
        if completion.guardian_cleanup_confirmed == Some(true)
            || completion.eventual_custody_receipt().is_some()
        {
            let previous = std::mem::take(&mut self.stopped_collectors);
            self.stopped_collectors.push(StoppedCollector {
                collector,
                completion: completion.clone(),
                elapsed_ms: 0,
            });
            self.release_unprocessed_reservations();
            self.stopped_collectors.extend(previous);
        }
        format!(
            "{reason}; optional supervisor startup cleanup {}; {raw}",
            if completion.guardian_cleanup_confirmed == Some(true) {
                "settled"
            } else {
                "unconfirmed"
            }
        )
    }

    pub(crate) fn take_startup_interrupted(&mut self) -> bool {
        std::mem::take(&mut self.startup_interrupted)
    }

    pub(crate) fn mark_startup_interrupted(&mut self) {
        self.startup_interrupted = true;
    }

    pub(crate) fn check_startup_interruption(&mut self) -> Result<(), String> {
        self.check_startup_collector_health()?;
        if let Err(error) = crate::interruption::check() {
            self.mark_startup_interrupted();
            return Err(error.to_string());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn request_scoped_startup_stops(&self) {
        producer::request_startup_failure_stops();
        if self.standalone {
            self.request_standalone_stop();
        } else {
            self.request_execution_and_staged_stop();
        }
    }

    /// Native collectors observe the actual stopped agent under our owned
    /// guardian, not the ASB guardian's accounting/capture/cleanup activity.
    pub(crate) fn attach_native_principal(
        &mut self,
        root: ProcessIdentity,
        guardian: ProcessIdentity,
    ) -> Result<(), String> {
        let gate = ProcessIdentity::record_at(Path::new("/proc"), guardian.pid);
        let principal = ProcessIdentity::record_at(Path::new("/proc"), root.pid);
        if gate != Some((guardian, std::process::id())) || principal != Some((root, guardian.pid)) {
            return Err(
                "native measurement target is not the bound principal under ASB's owned guardian"
                    .into(),
            );
        }
        self.process_identity = Some(root);
        self.measurement_guardian = Some(guardian);
        self.attach_replay_observer(root);
        write_json(
            &self.dir.join("measurement-target.json"),
            &serde_json::json!({
                "schema_version":1,"scope":"agent-process-tree","source":"owned-stopped-native-principal",
                "root":{"pid":root.pid,"start_time_ticks":root.start_time_ticks},
                "excluded_guardian":{"pid":guardian.pid,"start_time_ticks":guardian.start_time_ticks},
                "excluded_controller_pid":std::process::id()
            }),
        )?;
        self.attach_collectors(root.pid)?;
        if !root.matches() || !guardian.matches() {
            return Err("native measurement identity changed during attachment".into());
        }
        Ok(())
    }

    fn attach_collectors(&mut self, pid: u32) -> Result<(), String> {
        #[cfg(test)]
        if self.test_attach_failure {
            return Err("injected collector attachment failure".into());
        }
        for collector in self.adapters.clone() {
            if collector.requires_pid() {
                #[cfg(target_os = "linux")]
                let _failure_stops = self.startup_failure_stop_scope();
                collector.attach_pid(self, pid)?;
            }
        }
        Ok(())
    }

    /// Attach only after the owning execution adapter proves host identity.
    pub(crate) fn attach_isolated_pid(
        &mut self,
        pid: u32,
        start_time_ticks: u64,
    ) -> Result<(), String> {
        let root = ProcessIdentity {
            pid,
            start_time_ticks,
        };
        if !root.matches() {
            return Err("isolated process identity changed before collector attachment".into());
        }
        self.measurement_guardian = None;
        self.process_identity = Some(root);
        self.attach_replay_observer(root);
        for collector in self.adapters.clone() {
            if collector.requires_pid() {
                if !root.matches() {
                    return Err("isolated process exited during collector attachment".into());
                }
                #[cfg(target_os = "linux")]
                let _failure_stops = self.startup_failure_stop_scope();
                collector.attach_isolated_pid(self, pid)?;
            }
        }
        Ok(())
    }

    /// Activate scoped observation only after the remote workload has proved
    /// its stopped target actually resumed. Binding above deliberately does
    /// not sample the cohort's launch or collector rendezvous interval.
    pub(crate) fn activate_isolated_collectors(
        &mut self,
        pid: u32,
        start_time_ticks: u64,
    ) -> Result<(), String> {
        let root = ProcessIdentity {
            pid,
            start_time_ticks,
        };
        if self.process_identity != Some(root) || !root.matches() {
            return Err("isolated process identity changed before collector activation".into());
        }
        for collector in self.adapters.clone() {
            if collector.requires_pid() {
                if !root.matches() {
                    return Err("isolated process exited during collector activation".into());
                }
                #[cfg(target_os = "linux")]
                let _failure_stops = self.startup_failure_stop_scope();
                collector.activate_isolated_pid(self, pid)?;
            }
        }
        Ok(())
    }

    /// Finish collectors and write the run record and aggregate summary.
    pub fn finish<'a>(mut self, mut measurement: RunMeasurement<'a>) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        let _failure_stops = self.startup_failure_stop_scope();
        let mut errors = Vec::new();
        let mut observe = |result: Result<(), String>| {
            if let Err(error) = result {
                errors.push(error);
            }
        };
        observe(self.stop_collector_processes(false));
        if let Some(mut observer) = self.replay_observer.take() {
            observer.finish();
        }
        observe(self.process_stopped_collectors());
        if self.unconfirmed_boundary_capture_custody || self.boundary_publication_failure.is_some()
        {
            measurement.status = crate::runner::disposition::RunStatus::Failed;
            measurement.success = false;
            measurement.failure_kind =
                Some(crate::runner::disposition::FailureKind::CollectorError);
            measurement.failure_reason = Some("collector boundary evidence finalization failed");
            measurement.success_rate = None;
        }
        observe(write_json(
            &self.dir.join("tool-calls.json"),
            &ToolCallMeasurements {
                schema_version: 1,
                count: measurement.tool_call_count,
                availability: if measurement.tool_call_count.is_some() {
                    "observed"
                } else {
                    "unavailable"
                },
                calls: measurement.tool_calls,
            },
        ));
        if self.run_started {
            observe(write_json(
                &self.dir.join("lifecycle.json"),
                &self.lifecycle,
            ));
        }
        for adapter in self.adapters.clone() {
            observe(adapter.finish(&mut self));
        }
        observe(self.write_component_measurements());
        let turns_result = turns::publish_with_artifacts(
            &mut self,
            measurement.steps,
            measurement.tool_calls,
            measurement.workload_artifacts,
        );
        #[cfg(target_os = "linux")]
        if turns_result.is_err() && self.supervisor_temporal_observations.is_some() {
            self.supervisor_temporal_observations = Some(
                unavailable_supervisor_temporal_observations("turn publication failed"),
            );
        }
        if turns_result.is_err() {
            self.invalidate_agent_temporal_observations();
        }
        observe(turns_result);
        observe(write_json(
            &self.dir.join("execution-window.json"),
            &self.execution_window_document(),
        ));
        let analysis = analysis::publish(&self.dir, self.component_timing("agent.execute"));
        if let Err(error) = &analysis {
            observe(Err(error.clone()));
        }
        for adapter in self.adapters.clone() {
            observe(adapter.after_analysis(&mut self, analysis.as_ref().ok()));
        }
        if let Some(error) = self.startup_custody_error() {
            observe(Err(error));
            measurement.status = crate::runner::disposition::RunStatus::Failed;
            measurement.success = false;
            measurement.failure_kind =
                Some(crate::runner::disposition::FailureKind::CollectorError);
            measurement.failure_reason = Some("collector startup cleanup is unconfirmed");
            measurement.success_rate = None;
        }
        // Publish the required run record last: until this commits, new
        // optional summaries cannot match the previously committed run.
        #[cfg(target_os = "linux")]
        measurement.accept_supervisor_observation(
            self.supervisor_observation.take(),
            &self.session_temporal_publication,
        );
        match self.write_run_measurement(&measurement) {
            Ok(()) => {
                measurement.supervisor_observation = None;
                observe(
                    self.summary_measurement_record(&measurement)
                        .and_then(|record| {
                            crate::workloads::summary::update_summary(&self.dir, record)
                        }),
                );
            }
            Err(error) => observe(Err(error)),
        }
        // Every explicit publication has been attempted. Drop must not silently
        // retry a failed/unconfirmed lifecycle commit or rewrite its evidence.
        self.run_finishing = true;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Ask all producers to stop without waiting for capture processing.
    pub(crate) fn request_standalone_stop(&self) {
        for collector in &self.collectors {
            collector.producer.request_stop();
        }
        for adapter in &self.adapters {
            adapter.request_staged_stop(self);
        }
    }

    fn request_execution_and_staged_stop(&self) {
        for collector in &self.collectors {
            if collector.adapter.stop_at_execution_end() {
                collector.producer.request_stop();
            }
        }
        for adapter in &self.adapters {
            adapter.request_staged_stop(self);
        }
    }

    /// Copy quiesced handles without filesystem reads; workers freeze and verify them.
    #[cfg(target_os = "linux")]
    pub(crate) fn supervisor_projection(&self) -> SupervisorProjection {
        let captures = std::array::from_fn(|index| {
            let name = ["apparmor", "landlock"][index];
            let mut matching = self
                .stopped_collectors
                .iter()
                .filter(|item| item.collector.name == name);
            let item = matching.next()?;
            if matching.next().is_some()
                || !item.completion.capture_complete
                || item.completion.guardian_cleanup_confirmed != Some(true)
                || item.completion.error.is_some()
            {
                return None;
            }
            if self.supervisor_settlement_deadline.is_some() {
                item.collector.captures[0]
                    .duplicate_reserved_quiesced()
                    .ok()
            } else {
                item.collector.captures[0].duplicate_quiesced().ok()
            }
        });
        SupervisorProjection {
            captures,
            _directory_owner: self._directory_owner.clone(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn supervisor_stream_budget(&self) -> Duration {
        // Captures are frozen in a bounded worker, so their size is not yet
        // known without potentially blocking filesystem I/O here.
        supervisor_stream::processing_budget()
    }

    /// Evidence must not be consumed while any producer's custody is unresolved.
    #[cfg(target_os = "linux")]
    pub(crate) fn supervisor_capture_settled(&self) -> bool {
        self.collectors.is_empty()
            && self.stopped_collectors.iter().all(|item| {
                item.completion.guardian_cleanup_confirmed == Some(true)
                    && item.completion.capture_complete
                    && item.completion.error.is_none()
            })
    }

    /// Limit collector shutdown to the controller's optional observation budget.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_supervisor_settlement_deadline(&mut self, deadline: Instant) {
        self.supervisor_settlement_deadline = Some(deadline);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn supervisor_settlement_deadline(&self) -> Result<Instant, String> {
        self.supervisor_settlement_deadline
            .ok_or_else(|| "supervisor settlement deadline unavailable".into())
    }

    /// Settle all standalone producers before projecting their captures.
    #[cfg(target_os = "linux")]
    pub(crate) fn settle_supervisor_collectors(&mut self) -> Result<(), String> {
        self.stop_collector_processes(false)
    }

    /// Retain stopped captures untouched when optional projection cannot finish.
    #[cfg(target_os = "linux")]
    pub(crate) fn retain_unprocessed_supervisor(mut self) {
        // Never retry lifecycle/report publication from Drop. Outstanding
        // producer cleanup keeps its own custody; raw paths are not consumed.
        self.run_started = false;
        self.run_finishing = true;
        for mut collector in std::mem::take(&mut self.collectors) {
            collector.producer.request_stop();
            // Transfer unfinished producers to their existing custody keeper
            // without waiting or touching the filesystem on this path.
            let completion = collector.stop_before_with_owner_mode(
                Instant::now(),
                self._directory_owner.clone(),
                true,
            );
            self.stopped_collectors.push(StoppedCollector {
                collector,
                completion,
                elapsed_ms: 0,
            });
        }
        self.release_unprocessed_reservations();
    }

    #[cfg(target_os = "linux")]
    fn release_unprocessed_reservations(&mut self) {
        let stopped = std::mem::take(&mut self.stopped_collectors);
        let (ready, pending): (Vec<_>, Vec<_>) = stopped
            .into_iter()
            .partition(|item| item.completion.guardian_cleanup_confirmed == Some(true));
        for item in pending {
            let Some(receipt) = item.completion.eventual_custody_receipt() else {
                continue;
            };
            release_reservations_after_receipt(
                receipt,
                item.collector.captures,
                Some(self._directory_owner.clone()),
            );
        }
        if ready.is_empty() {
            return;
        }
        let owner = self._directory_owner.clone();
        let deadline = Instant::now() + Duration::from_secs(1);
        if let Err((error, returned)) =
            supervisor_stream::cleanup_bounded(deadline, ready, move |mut stopped| {
                let _owner = owner;
                for item in &mut stopped {
                    for error in release_confirmed_capture_reservations(
                        &mut item.collector.captures,
                        &item.completion,
                    ) {
                        eprintln!("asb: {error}");
                    }
                }
            })
        {
            if let Some(stopped) = returned {
                for item in &stopped {
                    for capture in &item.collector.captures {
                        eprintln!(
                            "asb: unused reservation may remain at {}; preserve capture until cleanup can be retried",
                            capture.path().display()
                        );
                    }
                }
                self.stopped_collectors = stopped;
            }
            eprintln!(
                "asb: unused supervisor capture reservation cleanup unconfirmed: {error}; preserve raw captures"
            );
        }
    }

    /// Validate and release supervisor-only captures within the shared deadline.
    /// A timed-out worker retains both the exact captures and their directory lock.
    #[cfg(target_os = "linux")]
    pub(crate) fn finish_supervisor_capture(mut self) -> Result<(), String> {
        self.run_started = false;
        self.run_finishing = true;
        let deadline = match self.supervisor_settlement_deadline() {
            Ok(deadline) => deadline,
            Err(error) => {
                self.release_unprocessed_reservations();
                return Err(error);
            }
        };
        let target = match self.measurement_target() {
            Some(target) => target,
            None => {
                self.release_unprocessed_reservations();
                return Err("supervisor target unavailable".into());
            }
        };
        if !self.supervisor_capture_settled()
            || self.stopped_collectors.is_empty()
            || self.stopped_collectors.iter().any(|item| {
                !matches!(item.collector.name.as_str(), "apparmor" | "landlock")
                    || self
                        .stopped_collectors
                        .iter()
                        .filter(|other| other.collector.name == item.collector.name)
                        .count()
                        != 1
            })
        {
            self.release_unprocessed_reservations();
            return Err("supervisor collector settlement or selection unavailable".into());
        }
        let apparmor_ready =
            collectors::adapters::apparmor::supervisor_finalization_ready(&mut self, target);
        let landlock_ready =
            collectors::adapters::landlock::implementation::supervisor_finalization_ready(
                &mut self,
            );
        let stopped = std::mem::take(&mut self.stopped_collectors);
        let owner = self._directory_owner.clone();
        #[cfg(test)]
        let hook = self.test_supervisor_finalization_hook.take();
        match supervisor_stream::project_bounded_owned(deadline, stopped, move |mut stopped| {
            let _owner = owner;
            let mut errors = Vec::new();
            for item in &mut stopped {
                errors.extend(release_confirmed_capture_reservations(
                    &mut item.collector.captures,
                    &item.completion,
                ));
            }
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            for item in &mut stopped {
                if !item.completion.capture_complete
                    || item.completion.guardian_cleanup_confirmed != Some(true)
                    || item.completion.error.is_some()
                {
                    errors.push(format!(
                        "{} collector settlement unavailable",
                        item.collector.name
                    ));
                    continue;
                }
                let result = (|| -> Result<(), String> {
                    for capture in &mut item.collector.captures {
                        capture.freeze()?;
                    }
                    let capture = &item.collector.captures[0];
                    let observation = match item.collector.name.as_str() {
                        "apparmor" => {
                            apparmor_ready.as_ref().map_err(Clone::clone)?;
                            collectors::adapters::apparmor::supervisor_hook_totals(
                                capture.supervisor_reader()?,
                                target,
                            )?
                        }
                        "landlock" => {
                            landlock_ready.as_ref().map_err(Clone::clone)?;
                            collectors::adapters::landlock::implementation::supervisor_hook_totals(
                                capture.supervisor_reader()?,
                                target,
                            )?
                        }
                        _ => return Err("unexpected supervisor collector".into()),
                    };
                    if observation["hook_quality"] == "unavailable-recorded-loss" {
                        return Err("supervisor capture recorded integrity losses".into());
                    }
                    for capture in &item.collector.captures {
                        capture.verify_stopped()?;
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    errors.push(format!(
                        "{} supervisor finalization: {error}",
                        item.collector.name
                    ));
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; "))
            }
        }) {
            Ok(result) => result,
            Err((error, Some(stopped))) => {
                self.stopped_collectors = stopped;
                self.release_unprocessed_reservations();
                Err(error)
            }
            Err((error, None)) => Err(error),
        }
    }

    /// Settle collectors without creating benchmark or agent-turn records.
    pub(crate) fn finish_standalone(self) -> Result<(), String> {
        self.finish_standalone_inner(false)
    }

    /// Publish probe failures discovered while settling collectors as lifecycle failures.
    pub(crate) fn finish_attachment_probe(self) -> Result<(), String> {
        self.finish_standalone_inner(true)
    }

    fn finish_standalone_inner(mut self, probe: bool) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        let _failure_stops = self.startup_failure_stop_scope();
        let mut errors = Vec::new();
        if let Err(error) = self.stop_collector_processes(false) {
            errors.push(error);
        }
        if let Some(mut observer) = self.replay_observer.take() {
            observer.finish();
        }
        if let Err(error) = self.process_stopped_collectors() {
            errors.push(error);
        }
        for adapter in self.adapters.clone() {
            if let Err(error) = adapter.finish(&mut self) {
                errors.push(error);
            }
        }
        if let Some(error) = self.startup_custody_error() {
            errors.push(error);
        }
        if probe && crate::interruption::requested() {
            errors.push("attachment probe interrupted during finalization".into());
        }
        if probe
            && !errors.is_empty()
            && !self.run_failed
            && let Err(error) = self.event(collectors::LifecycleEvent::RunFailed)
        {
            errors.push(error);
        }
        let lifecycle_written = if self.run_started {
            match write_json(&self.dir.join("lifecycle.json"), &self.lifecycle) {
                Ok(()) => true,
                Err(error) => {
                    errors.push(error);
                    false
                }
            }
        } else {
            false
        };
        if probe && lifecycle_written && crate::interruption::requested() && !self.run_failed {
            errors.push("attachment probe interrupted during lifecycle publication".into());
            if let Err(error) = self.event(collectors::LifecycleEvent::RunFailed) {
                errors.push(error);
            }
            if self.run_started
                && let Err(error) = write_json(&self.dir.join("lifecycle.json"), &self.lifecycle)
            {
                errors.push(error);
            }
        }
        self.run_finishing = true;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Finish optional collectors, retaining their failures in durable run
    /// evidence. Publication failures and unconfirmed producer cleanup remain
    /// fatal: an ignored measurement cannot imply safe ownership or a record.
    pub(crate) fn finish_ignoring_collector_failures<'a>(
        mut self,
        mut measurement: RunMeasurement<'a>,
    ) -> Result<Vec<String>, String> {
        #[cfg(target_os = "linux")]
        let _failure_stops = self.startup_failure_stop_scope();
        let mut errors = Vec::new();
        if let Err(error) = self.stop_collector_processes(false) {
            errors.push(error);
        }
        if let Some(mut observer) = self.replay_observer.take() {
            observer.finish();
        }
        let cleanup_unconfirmed = self.stopped_collectors.iter().any(|stopped| {
            let completion = &stopped.completion;
            completion.guardian_cleanup_confirmed == Some(false)
                || (!completion.capture_complete
                    && completion.guardian_cleanup_confirmed != Some(true))
        });
        #[cfg(test)]
        let cleanup_unconfirmed = cleanup_unconfirmed || self.test_collector_cleanup_unconfirmed;
        if let Err(error) = self.process_stopped_collectors() {
            errors.push(error);
        }
        let mut observe = |result: Result<(), String>| {
            if let Err(error) = result {
                errors.push(error);
            }
        };
        for adapter in self.adapters.clone() {
            observe(adapter.finish(&mut self));
        }
        observe(self.write_component_measurements());
        let turns_result = turns::publish_with_artifacts(
            &mut self,
            measurement.steps,
            measurement.tool_calls,
            measurement.workload_artifacts,
        );
        #[cfg(target_os = "linux")]
        if turns_result.is_err() && self.supervisor_temporal_observations.is_some() {
            self.supervisor_temporal_observations = Some(
                unavailable_supervisor_temporal_observations("turn publication failed"),
            );
        }
        if turns_result.is_err() {
            self.invalidate_agent_temporal_observations();
        }
        observe(turns_result);
        observe(write_json(
            &self.dir.join("execution-window.json"),
            &self.execution_window_document(),
        ));
        let analysis = analysis::publish(&self.dir, self.component_timing("agent.execute"));
        if let Err(error) = &analysis {
            observe(Err(error.clone()));
        }
        for adapter in self.adapters.clone() {
            observe(adapter.after_analysis(&mut self, analysis.as_ref().ok()));
        }
        let custody_error = self.startup_custody_error();
        let cleanup_unconfirmed = cleanup_unconfirmed || custody_error.is_some();
        if let Some(error) = custody_error {
            observe(Err(error));
        }
        self.run_finishing = true;
        if cleanup_unconfirmed || self.unconfirmed_collector_invalidation {
            // Cleanup uncertainty remains a fatal custody failure, but it must
            // still publish a terminal record. Without one, comparison cannot
            // distinguish this failed attempt from an absent measurement and
            // a cohort can silently lose a selected replica.
            measurement.status = crate::runner::disposition::RunStatus::Failed;
            measurement.success = false;
            measurement.failure_kind =
                Some(crate::runner::disposition::FailureKind::CollectorError);
            let reason = if cleanup_unconfirmed {
                "collector cleanup is unconfirmed"
            } else {
                "collector evidence invalidation is unconfirmed"
            };
            measurement.failure_reason = Some(reason);
            measurement.success_rate = None;
            let custody_error = format!("{reason}; {}", errors.join("; "));
            #[cfg(target_os = "linux")]
            measurement.accept_supervisor_observation(
                self.supervisor_observation.take(),
                &self.session_temporal_publication,
            );
            let record = self.run_measurement_record(&measurement)?;
            self.write_bounded_run_record(record)?;
            measurement.supervisor_observation = None;
            crate::workloads::summary::update_summary(
                &self.dir,
                self.summary_measurement_record(&measurement)?,
            )?;
            return Err(custody_error);
        }
        if self.boundary_publication_failure.is_some() || self.unconfirmed_boundary_capture_custody
        {
            measurement.status = crate::runner::disposition::RunStatus::Failed;
            measurement.success = false;
            measurement.failure_kind =
                Some(crate::runner::disposition::FailureKind::CollectorError);
            measurement.failure_reason = Some("collector boundary evidence finalization failed");
            measurement.success_rate = None;
            #[cfg(target_os = "linux")]
            measurement.accept_supervisor_observation(
                self.supervisor_observation.take(),
                &self.session_temporal_publication,
            );
            let record = self.run_measurement_record(&measurement)?;
            self.write_bounded_run_record(record)?;
            measurement.supervisor_observation = None;
            crate::workloads::summary::update_summary(
                &self.dir,
                self.summary_measurement_record(&measurement)?,
            )?;
            let failure = self.boundary_publication_failure.as_deref().unwrap_or("");
            return Err(format!(
                "collector boundary evidence finalization failed: {failure}; {}",
                errors.join("; ")
            ));
        }
        write_json(
            &self.dir.join("tool-calls.json"),
            &ToolCallMeasurements {
                schema_version: 1,
                count: measurement.tool_call_count,
                availability: if measurement.tool_call_count.is_some() {
                    "observed"
                } else {
                    "unavailable"
                },
                calls: measurement.tool_calls,
            },
        )?;
        if self.run_started {
            write_json(&self.dir.join("lifecycle.json"), &self.lifecycle)?;
        }
        let mut record = self.run_measurement_record(&measurement)?;
        if !errors.is_empty() {
            let events = record
                .as_object_mut()
                .ok_or("measurement is not an object")?
                .entry("ignored_failures")
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .ok_or("ignored failures are not an array")?;
            for error in &errors {
                events.push(serde_json::json!({"kind":"collector_error", "reason":error, "ignored":true, "severity":"warning"}));
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(observation) = self.supervisor_observation.take() {
            if let Some(bounded) = bound_supervisor_observation(observation, |candidate| {
                record["supervisor_observation"] = candidate.clone();
                crate::evidence::json_bytes(&record).is_ok_and(|bytes| bytes.len() <= 1024 * 1024)
            }) {
                record["supervisor_observation"] = bounded;
            } else {
                record
                    .as_object_mut()
                    .unwrap()
                    .remove("supervisor_observation");
            }
        }
        self.write_bounded_run_record(record.clone())?;
        if let Some(record) = record.as_object_mut() {
            record.remove("supervisor_observation");
            record.remove("supervisor_temporal_observations");
            record.remove("agent_temporal_observations");
            record.remove("agent_temporal_schema");
            record.remove("agent_temporal_timeline");
        }
        crate::workloads::summary::update_summary(&self.dir, record)?;
        Ok(errors)
    }

    fn run_measurement_record(
        &self,
        measurement: &RunMeasurement<'_>,
    ) -> Result<serde_json::Value, String> {
        let mut record = run_measurement_record(measurement, &self.session_temporal_publication)?;
        #[cfg(target_os = "linux")]
        attach_supervisor_temporal_observations(
            &mut record,
            self.supervisor_temporal_observations.as_ref(),
        );
        record["agent_temporal_schema"] = serde_json::json!(1);
        if !self.agent_temporal_observations.is_empty() {
            record["agent_temporal_observations"] =
                serde_json::json!(&self.agent_temporal_observations);
            if let Some(timeline) = &self.agent_temporal_timeline {
                record["agent_temporal_timeline"] = serde_json::json!(timeline);
            }
        }
        Ok(record)
    }

    fn write_run_measurement(&self, measurement: &RunMeasurement<'_>) -> Result<(), String> {
        self.write_bounded_run_record(self.run_measurement_record(measurement)?)
    }

    fn summary_measurement_record(
        &self,
        measurement: &RunMeasurement<'_>,
    ) -> Result<serde_json::Value, String> {
        let mut record = self.run_measurement_record(measurement)?;
        if let Some(object) = record.as_object_mut() {
            object.remove("supervisor_temporal_observations");
            object.remove("agent_temporal_observations");
            object.remove("agent_temporal_schema");
            object.remove("agent_temporal_timeline");
        }
        Ok(record)
    }

    fn write_bounded_run_record(&self, mut record: serde_json::Value) -> Result<(), String> {
        drop_process_summaries_when_oversized(&mut record);
        if !crate::evidence::json_bytes(&record).is_ok_and(|bytes| bytes.len() <= 1024 * 1024)
            && let Some(object) = record.as_object_mut()
            && object.contains_key("agent_temporal_observations")
        {
            object.insert("agent_temporal_observations".into(), serde_json::json!({
                    "apparmor":{"schema_version":1,"collector":"apparmor","status":"unavailable","reason":"summary size limit exceeded"},
                    "landlock":{"schema_version":1,"collector":"landlock","status":"unavailable","reason":"summary size limit exceeded"}
                }));
            object.remove("agent_temporal_timeline");
        }
        if crate::evidence::json_bytes(&record).is_ok_and(|bytes| bytes.len() > 1024 * 1024)
            && let Some(object) = record.as_object_mut()
        {
            object.remove("supervisor_observation");
        }
        #[cfg(target_os = "linux")]
        ensure_supervisor_status_fits(&mut record);
        if crate::evidence::json_bytes(&record).is_ok_and(|bytes| bytes.len() > 1024 * 1024)
            && let Some(object) = record.as_object_mut()
        {
            object.remove("supervisor_temporal_observations");
        }
        if crate::evidence::json_bytes(&record).is_ok_and(|bytes| bytes.len() > 1024 * 1024)
            && let Some(object) = record.as_object_mut()
        {
            object.remove("agent_temporal_observations");
        }
        write_json(&self.dir.join("run.json"), &record)
    }

    fn stop_collector_processes(&mut self, execution_only: bool) -> Result<(), String> {
        let finished_at = Instant::now();
        let mut errors = Vec::new();
        for adapter in self.adapters.clone() {
            adapter.request_staged_stop(self);
        }
        for adapter in self.adapters.clone() {
            adapter.admit_staged_for_settlement(self);
        }
        #[cfg(target_os = "linux")]
        if self.boundary_channels_requested && self.boundary_handshake_incomplete {
            let reason = "collector boundary handshake is incomplete or failed".to_owned();
            if !self.boundary_publication_attempted {
                self.boundary_publication_attempted = true;
                if let Err(error) = write_json(
                    &self.dir.join("collector-boundary.json"),
                    &serde_json::json!({"schema_version":1,"status":"unavailable","reason":reason}),
                ) {
                    self.boundary_publication_failure = Some(format!(
                        "cannot publish unavailable collector boundary status: {error}"
                    ));
                }
            }
            if let Some(error) = &self.boundary_publication_failure {
                errors.push(error.clone());
            }
            for name in ["landlock", "apparmor"] {
                self.incomplete_collectors
                    .entry(name.to_owned())
                    .or_insert_with(|| reason.clone());
            }
        }
        let (collectors, remaining) = std::mem::take(&mut self.collectors)
            .into_iter()
            .partition::<Vec<_>, _>(|collector| {
                !execution_only || collector.adapter.stop_at_execution_end()
            });
        self.collectors = remaining;
        let deadline = Instant::now()
            + collectors
                .iter()
                .map(|collector| collector.producer.stop_budget())
                .max()
                .unwrap_or_default();
        #[cfg(target_os = "linux")]
        let deadline = self
            .supervisor_settlement_deadline
            .map_or(deadline, |limit| deadline.min(limit));

        for collector in &collectors {
            collector.producer.request_stop();
        }
        for mut collector in collectors {
            #[cfg(target_os = "linux")]
            let defer_reservation_release = self.supervisor_settlement_deadline.is_some();
            #[cfg(not(target_os = "linux"))]
            let defer_reservation_release = false;
            let mut completion = collector.stop_before_with_owner_mode(
                deadline,
                self._directory_owner.clone(),
                defer_reservation_release,
            );
            if (execution_only || self.run_started)
                && completion.capture_complete
                && collector.adapter.must_run_during_execution(&collector.name)
                && !(completion.stop_preceded_terminal_observation == Some(true)
                    && completion.interruption_requested
                    && completion.interruption_acknowledged)
            {
                completion.capture_complete = false;
                completion.error = Some("continuous producer ended before its execution-end stop was observed; target/collector exit ordering is unconfirmed; raw capture retained".into());
            }
            if completion.capture_complete
                && !collector
                    .adapter
                    .accepts_termination(&collector.name, &completion)
                && !collector.adapter.allows_failed_termination(&collector.name)
            {
                completion.capture_complete = false;
                completion.error = Some(format!(
                    "collector principal terminated unexpectedly: {:?}",
                    completion.exit
                ));
            }
            if let Some(error) = &completion.error {
                errors.push(format!(
                    "cannot finish {} collector: {error}",
                    collector.name
                ));
                self.incomplete_collectors
                    .insert(collector.name.clone(), error.clone());
            }
            let elapsed_ms = finished_at.duration_since(collector.started).as_millis();
            self.stopped_collectors.push(StoppedCollector {
                collector,
                completion,
                elapsed_ms,
            });
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    // Reporting remains after workload evaluation: optional export errors
    // must never cancel a completed agent before the official grader runs.
    fn process_stopped_collectors(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        let _failure_stops = self.startup_failure_stop_scope();
        let mut errors = Vec::new();
        for StoppedCollector {
            mut collector,
            completion,
            elapsed_ms,
        } in std::mem::take(&mut self.stopped_collectors)
        {
            // Some adapters can turn a complete failed process exit into an
            // unavailable result. Let that adapter inspect the stopped files,
            // but retain those files afterward: a failed capture is evidence,
            // not a successful collector result eligible for consumption.
            let failed_termination = completion.capture_complete
                && !collector
                    .adapter
                    .accepts_termination(&collector.name, &completion)
                && collector.adapter.allows_failed_termination(&collector.name);
            // Admission owns exact source handles, not post-exit pathnames.
            let captures = &mut collector.captures;
            #[cfg(target_os = "linux")]
            let boundary_requested = self.boundary_channels_requested
                && self.boundary_handshake_incomplete
                && matches!(collector.name.as_str(), "landlock" | "apparmor");
            #[cfg(not(target_os = "linux"))]
            let boundary_requested = false;
            let boundary_settled =
                boundary_requested && completion.guardian_cleanup_confirmed == Some(true);
            let boundary_incomplete = boundary_settled && completion.capture_complete;
            let producer_incomplete = self.incomplete_collectors.contains_key(&collector.name)
                || !completion.capture_complete
                || completion.guardian_cleanup_confirmed == Some(false);
            let mut read_failed = producer_incomplete;
            let mut boundary_custody_failed = false;
            // An unfinished worker can still own these exact writer handles.
            // Neither freeze nor parse that evidence as a stopped capture.
            if !producer_incomplete || boundary_settled {
                for capture in captures.iter_mut() {
                    if let Err(error) = capture.freeze() {
                        read_failed = true;
                        boundary_custody_failed |= boundary_settled;
                        errors.push(error);
                    }
                }
            }
            let mut diagnostic =
                |capture: &crate::evidence::Capture| match capture.diagnostic(MAX_CAPTURE) {
                    Ok(text) => text,
                    Err(error) => {
                        read_failed = true;
                        errors.push(error);
                        String::new()
                    }
                };
            let stdout = if producer_incomplete || !collector.adapter.retain_stdout_diagnostic() {
                String::new()
            } else {
                diagnostic(&captures[0])
            };
            let mut stderr = if producer_incomplete {
                String::new()
            } else {
                diagnostic(&captures[1])
            };
            if let Some(error) = self.incomplete_collectors.get(&collector.name) {
                stderr = bounded(format!("{error}\n{stderr}").as_bytes());
            }
            let context = collectors::ProcessContext::from_completion(
                &collector.name,
                &completion,
                [&stdout, &stderr],
                [&captures[0], &captures[1]],
            );
            let processing_attempted = !read_failed;
            let (mut data, processed) = if boundary_incomplete {
                let mut data = collectors::ProcessData::from_output(&context);
                data.status = "unavailable".into();
                (data, false)
            } else {
                match if read_failed {
                    Err("producer capture is incomplete".into())
                } else {
                    collector.adapter.process(self, &context)
                } {
                    Ok(data) => (data, true),
                    Err(error) => {
                        errors.push(format!(
                            "collector {} result processing failed: {error}",
                            collector.name
                        ));
                        read_failed |= collector.adapter.retain_raw_on_processing_failure();
                        let mut data = collectors::ProcessData::from_output(&context);
                        data.status = "failed".into();
                        stderr = bounded(
                            format!("collector result processing failed: {error}\n{stderr}")
                                .as_bytes(),
                        );
                        (data, false)
                    }
                }
            };
            for capture in captures
                .iter()
                .filter(|_| !producer_incomplete || boundary_settled)
            {
                let verification = if boundary_settled {
                    capture.verify_retained_path()
                } else {
                    capture.verify_stopped()
                };
                if let Err(error) = verification {
                    read_failed = true;
                    boundary_custody_failed |= boundary_settled;
                    errors.push(error);
                }
            }
            if boundary_custody_failed {
                self.unconfirmed_boundary_capture_custody = true;
                stderr = bounded(format!(
                    "retained raw capture custody cannot be confirmed; inspect the finalization errors and preserve all remaining evidence\n{stderr}"
                ).as_bytes());
            }
            if processing_attempted
                && (!processed || read_failed)
                && let Err(error) = collector
                    .adapter
                    .invalidate_processed_capture_named(self, &collector.name)
            {
                self.unconfirmed_collector_invalidation = true;
                errors.push(format!(
                    "collector {} evidence invalidation failed: {error}",
                    collector.name
                ));
            }
            read_failed |= failed_termination;
            if read_failed
                && (!boundary_incomplete || boundary_custody_failed || failed_termination)
            {
                data.status = "failed".into();
            }
            if read_failed {
                data.metrics.clear();
                data.series.clear();
                data.timestamps.clear();
            }
            let result = CollectorResult {
                observation: completion
                    .exit
                    .map(crate::process_termination::Observation::observed)
                    .unwrap_or_default(),
                schema_version: 1,
                collector: collector.name.clone(),
                status: data.status,
                exit_code: completion.exit.and_then(|status| status.code()),
                exit_signal: completion.exit.and_then(|status| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::ExitStatusExt;
                        status.signal()
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = status;
                        None
                    }
                }),
                elapsed_ms,
                stdout,
                stderr,
                final_lifecycle: matches!(collector.name.as_str(), "landlock" | "apparmor")
                    .then(|| CollectorFinalLifecycle::from_completion(&completion)),
                artifact: data.artifact,
                metrics: data.metrics,
                series: data.series,
                series_timestamps: data.timestamps,
                series_timestamp_unit: collector.adapter.series_timestamp_unit(),
            };
            if let Err(error) =
                write_json(&self.dir.join(format!("{}.json", collector.name)), &result)
            {
                errors.push(format!("{error}; raw capture cleanup skipped; inspect {} and {}; do not repeat execution to repair reporting",captures[0].path().display(),captures[1].path().display()));
            } else if !read_failed && !collector.adapter.retain_raw_on_success() {
                for capture in captures.iter() {
                    if let Err(error) = capture.consume() {
                        errors.push(error);
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    #[cfg(test)]
    pub(crate) fn start_tree_snapshot(
        &mut self,
        name: &str,
        enabled: bool,
        executable: &Path,
        pid: u32,
        arguments: TreeSnapshotArguments,
    ) -> Result<(), String> {
        if !enabled {
            return Ok(());
        }
        let captures = [
            crate::evidence::Capture::create(&self.dir.join(format!("{name}.stdout")))?,
            crate::evidence::Capture::create(&self.dir.join(format!("{name}.stderr")))?,
        ];
        let sampler = ProcessTreeSnapshot::start(
            self.process_identity
                .or_else(|| ProcessIdentity::read(pid))
                .ok_or("process-tree sampler target has exited")?,
            executable.to_path_buf(),
            arguments,
            Arc::clone(&self.snapshot_execution_started),
            captures[0].writer()?,
            captures[1].writer()?,
        )
        .ok_or_else(|| format!("cannot start {name} process-tree sampler"))?;
        self.collectors.push(Collector {
            name: name.into(),
            adapter: collectors::find(name).expect("registered collector"),
            producer: Producer::snapshot(sampler),
            started: Instant::now(),
            captures,
        });
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn command(&self, name: &str) -> Command {
        let executable = self.executable(name);
        if self.sudo_collectors.contains(name) {
            let mut command = Command::new("sudo");
            command.args(["-n", "--"]).arg(executable);
            return command;
        }
        Command::new(executable)
    }

    pub(crate) fn collector_command(
        &self,
        name: &str,
    ) -> Result<(Command, crate::launch::CommandRoute), String> {
        let executable = self.executable(name);
        let mut launch = if self.sudo_collectors.contains(name) {
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(executable);
            launch
        } else {
            crate::launch::ProcessLaunch::new(executable)
        };
        producer::command(&mut launch)
    }

    /// Prepare an owned control channel without changing ordinary collector
    /// launches. This route is dormant until a boundary-aware caller opts in.
    #[cfg(target_os = "linux")]
    pub(crate) fn boundary_collector_command(
        &self,
        name: &str,
    ) -> Result<(Command, crate::launch::CommandRoute), String> {
        let runtime = snapshot::runtime().map_err(|error| error.to_string())?;
        let executable = self.executable(name);
        if !executable.is_absolute() {
            return Err(format!(
                "boundary collector {name} requires an absolute project-local helper path"
            ));
        }
        let mut launch = if self.sudo_collectors.contains(name) {
            // /proc/self/exe would name sudo after privilege escalation.
            let privileged_runtime = if runtime == std::path::Path::new("/proc/self/exe") {
                std::env::current_exe().map_err(|error| error.to_string())?
            } else {
                runtime
            };
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(privileged_runtime);
            launch
        } else {
            crate::launch::ProcessLaunch::new(runtime)
        };
        launch.arg("__asb-collector-channel").arg(executable);
        producer::command(&mut launch)
    }

    /// Marker mode passes its socket through sudo as stdin directly to the
    /// authorized helper, without elevating the ASB executable.
    #[cfg(target_os = "linux")]
    pub(crate) fn replay_marker_collector_command(
        &self,
        name: &str,
    ) -> Result<(Command, crate::launch::CommandRoute), String> {
        let executable = self.executable(name);
        if !executable.is_absolute() {
            return Err(format!(
                "replay marker collector {name} requires an absolute project-local helper path"
            ));
        }
        self.collector_command(name)
    }

    /// A collector adapter may retry its own target-specific probe through an
    /// already configured passwordless sudo route. Generic orchestration never
    /// decides which collector needs elevation.
    pub(crate) fn enable_passwordless_sudo_collector(&mut self, name: &str) -> bool {
        if self.sudo_collectors.contains(name) {
            return true;
        }
        if !passwordless_sudo_available() {
            return false;
        }
        self.sudo_collectors.insert(name.into());
        true
    }

    fn executable(&self, name: &str) -> PathBuf {
        if let Some(tool_dir) = &self.tool_dir {
            let binary = tool_binary_name(name);
            for local in [
                tool_dir.join(name).join("bin").join(binary),
                // Python support tools are deliberately isolated in a
                // project-local virtual environment.  Resolve their console
                // scripts just like native tool `bin` entries rather than
                // falling through to an unrelated host PATH executable.
                tool_dir.join(name).join("venv").join("bin").join(binary),
                tool_dir.join("bin").join(binary),
            ] {
                if local.is_file() {
                    return local;
                }
            }
        }
        PathBuf::from(tool_binary_name(name))
    }
}

fn check_measurement_directory(dir: &Path) -> Result<(), String> {
    let path = dir.join(format!(
        ".asb-write-probe-{}-{}",
        std::process::id(),
        NEXT_TRACE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => {
            drop(file);
            fs::remove_file(&path).map_err(|error| {
                format!(
                    "cannot remove ASB's measurement write probe in {}: {error}",
                    dir.display()
                )
            })?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "cannot write to measurements directory {}: {error}. Check parent-directory access; if you own the directory, run `chmod u+rwx -- '{}'` and retry.",
            dir.display(),
            shell_quote(&dir.to_string_lossy())
        )),
        Err(error) => Err(format!(
            "cannot write to measurements directory {}: {error}; check disk space, mount state, and access",
            dir.display()
        )),
    }
}

pub(crate) fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    crate::evidence::write_json(path, value)
}

#[cfg(test)]
#[path = "../tests/unit/measurement_publication.rs"]
pub(crate) mod publication_tests;
pub(crate) fn write_unavailable(path: &Path, collector: &str, error: String) -> Result<(), String> {
    write_json(
        path,
        &CollectorResult {
            observation: Default::default(),
            schema_version: 1,
            collector: collector.into(),
            status: "unavailable".into(),
            exit_code: None,
            exit_signal: None,
            elapsed_ms: 0,
            stdout: String::new(),
            stderr: error,
            final_lifecycle: None,
            artifact: None,
            metrics: BTreeMap::new(),
            series: BTreeMap::new(),
            series_timestamps: BTreeMap::new(),
            series_timestamp_unit: collectors::find(collector)
                .map(|a| a.series_timestamp_unit())
                .unwrap_or_default(),
        },
    )
}

/// Explain a startup failure for a collector that the benchmark explicitly
/// requested.  Such a failure must stop the attempt before agent execution;
/// silently publishing an unavailable result would make the requested
/// measurement set ambiguous.
pub(crate) fn configured_collector_start_error(collector: &str, tool: &str, error: &str) -> String {
    format!(
        "configured collector `{collector}` could not start: {error}\nWhat to do: inspect `{collector}.stderr` in the benchmark measurements directory; run `asb tool install {tool}` if the executable is missing; then run `asb init` to review the required host settings. Remove `{collector}` from `[measurements].collectors` only when you intentionally do not want that measurement."
    )
}

pub(crate) fn escape_svg(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(crate) fn safe_svg_name(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '-'
            }
        })
        .collect()
}

pub(crate) fn tool_binary_name(name: &str) -> &str {
    crate::tools::find(name)
        .and_then(|tool| tool.executable())
        .unwrap_or(name)
}

pub(crate) fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("artifact")
        .to_owned()
}

pub(crate) fn parse_float(value: &str) -> Option<f64> {
    value
        .trim_matches(|character: char| {
            !character.is_ascii_digit() && character != '.' && character != '-'
        })
        .parse()
        .ok()
}

pub(crate) fn measurement_interval_ms() -> u64 {
    std::env::var("ASB_MEASURE_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1_000)
        .clamp(100, 60_000)
}

pub(crate) fn bounded(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_CAPTURE)]).into_owned()
}
pub(crate) fn env_true(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

/// Probe privileged collectors before the benchmark starts. A direct probe is
/// preferred; only collectors that actually fail the probe are retried with
/// existing non-interactive sudo. ASB never creates or modifies a sudoers
/// rule; perf still reports an explicit host-policy remediation if neither
/// route can use its required events.
enum PreflightFailure {
    Interrupted(String),
    Failed(String),
}

fn preflight_collectors(
    project_root: Option<&Path>,
    measurement_dir: &Path,
    selected: &[String],
    tool_dir: Option<&Path>,
    adapters: &[&'static dyn collectors::CollectorAdapter],
    standalone: bool,
    standalone_options: &collectors::StandaloneOptions,
) -> Result<(BTreeSet<String>, collectors::CollectorStates), PreflightFailure> {
    let mut sudo_collectors = BTreeSet::new();
    let mut states = collectors::CollectorStates::default();
    let mut context = collectors::PreflightContext {
        standalone,
        standalone_options,
        project_root,
        measurement_dir,
        selected,
        tool_dir,
        sudo_collectors: &mut sudo_collectors,
        states: &mut states,
    };
    for collector in adapters {
        crate::interruption::check()
            .map_err(|error| PreflightFailure::Interrupted(error.to_string()))?;
        collector
            .preflight(&mut context)
            .map_err(PreflightFailure::Failed)?;
    }
    crate::interruption::check()
        .map_err(|error| PreflightFailure::Interrupted(error.to_string()))?;
    Ok((sudo_collectors, states))
}

pub(crate) fn passwordless_sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub(crate) fn resolve_executable(tool_dir: Option<&Path>, name: &str) -> PathBuf {
    if let Some(tool_dir) = tool_dir {
        let binary = tool_binary_name(name);
        for local in [
            tool_dir.join(name).join("bin").join(binary),
            tool_dir.join(name).join("venv").join("bin").join(binary),
            tool_dir.join("bin").join(binary),
        ] {
            if local.is_file() {
                return local;
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join(tool_binary_name(name));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(tool_binary_name(name))
}

pub(crate) fn passwordless_sudo_error(name: &str, executable: &Path) -> String {
    let command = sudoers_repair_command(name, executable);
    format!(
        "{name} collector needs elevated access, but its direct probe failed and passwordless sudo is unavailable.\nWhat to do: ask the host administrator to configure the necessary non-interactive access for `{}`; edit and validate a policy with:\n  {command}\nGranting unrestricted sudo access to a tracing program can allow arbitrary privileged operations. ASB does not modify sudoers or prompt for a password.",
        executable.display()
    )
}

fn sudoers_repair_command(name: &str, _executable: &Path) -> String {
    let file = format!("/etc/sudoers.d/asb-{name}");
    format!("sudo visudo -f {file}")
}

fn shell_quote(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// Return the root process and every live descendant, including descendants
/// created after the collector attached.  Process-scoped collectors must use
/// this tree rather than a single PID so bridge/agent helper processes are not
/// silently omitted while unrelated host processes remain excluded.
pub(crate) fn process_tree_pids(root: u32) -> Vec<u32> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return vec![root];
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(parent) = parse_process_parent(&stat) else {
            continue;
        };
        children.entry(parent).or_default().push(pid);
    }
    descendant_pids(root, &children)
}

fn descendant_pids(root: u32, children: &BTreeMap<u32, Vec<u32>>) -> Vec<u32> {
    let mut tree = vec![root];
    let mut seen = BTreeSet::from([root]);
    let mut index = 0;
    while index < tree.len() {
        let pid = tree[index];
        if let Some(descendants) = children.get(&pid) {
            for descendant in descendants {
                if seen.insert(*descendant) {
                    tree.push(*descendant);
                }
            }
        }
        index += 1;
    }
    tree.sort_unstable();
    tree.dedup();
    tree
}

fn parse_process_parent(stat: &str) -> Option<u32> {
    let (_, rest) = stat.rsplit_once(')')?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    fields.get(1)?.parse().ok()
}

fn clock_ticks_per_second() -> Option<u64> {
    let output = Command::new("getconf")
        .arg("CLK_TCK")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_finalization_publishes_late_failures_and_interruptions() {
        struct FailingFinish(bool);
        impl collectors::CollectorAdapter for FailingFinish {
            fn id(&self) -> &'static str {
                "probe-finish-fixture"
            }
            fn finish(&self, _: &mut Session) -> Result<(), String> {
                if self.0 {
                    crate::interruption::request_for_test();
                    Ok(())
                } else {
                    Err("fixture finalization failure".into())
                }
            }
        }
        static FAILURE: FailingFinish = FailingFinish(false);
        static INTERRUPTION: FailingFinish = FailingFinish(true);
        for adapter in [&FAILURE, &INTERRUPTION] {
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-probe-finalization-",
            )
            .unwrap();
            let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
            session.add_test_adapter(adapter);
            session
                .event(collectors::LifecycleEvent::RunStarted)
                .unwrap();
            session
                .event(collectors::LifecycleEvent::RunFinishing)
                .unwrap();
            assert!(session.finish_attachment_probe().is_err());
            crate::interruption::clear_for_test();
            let lifecycle: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join("lifecycle.json")).unwrap()).unwrap();
            assert_eq!(
                lifecycle.as_array().unwrap().last().unwrap()["event"]["kind"],
                "run_failed"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn streamed_supervisor_hook_totals_are_bounded_and_exact() {
        let event = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 10,
            leader_generation: 10,
            hook_id: 7,
            entry_ns: 1,
            exit_ns: 2,
        };
        let mut totals = SupervisorHookCounts::default();
        for _ in 0..100_001 {
            totals.observe(&event).unwrap();
        }
        let output = totals.json();
        assert!(valid_supervisor_hook_counts(&output));
        assert_eq!(output["observed"], 100_001);
        assert_eq!(
            output["counts"],
            serde_json::json!([{"hook_id":7,"count":100001}])
        );
        let mut invalid = output.clone();
        invalid["counts"][0]["count"] = serde_json::json!(100_000);
        assert!(!valid_supervisor_hook_counts(&invalid));
        invalid = output.clone();
        invalid["counts"][0]["path"] = serde_json::json!("secret");
        assert!(!valid_supervisor_hook_counts(&invalid));
        invalid = output.clone();
        invalid["counts"] =
            serde_json::json!([{"hook_id":7,"count":1},{"hook_id":7,"count":100000}]);
        assert!(!valid_supervisor_hook_counts(&invalid));
        let mut invalid_event = event;
        invalid_event.hook_id = (MAX_SUPERVISOR_HOOK_KIND + 1) as u16;
        assert!(totals.observe(&invalid_event).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_supervisor_publication_never_expands_run_past_limit() {
        let mut run = serde_json::json!({"payload":"x".repeat(1024 * 1024 - 30)});
        let original = run.clone();
        let summaries = [
            serde_json::json!({"status":"unavailable"}),
            serde_json::json!({"status":"unavailable"}),
        ];
        attach_supervisor_temporal_observations(&mut run, Some(&summaries));
        assert_eq!(run, original);
        let mut small = serde_json::json!({});
        attach_supervisor_temporal_observations(&mut small, Some(&summaries));
        assert_eq!(
            small["supervisor_temporal_observations"]["apparmor"],
            summaries[0]
        );
        let mut bounded = serde_json::json!({});
        let oversized = [
            serde_json::json!({"payload":"x".repeat(1024 * 1024)}),
            serde_json::json!({"status":"unavailable"}),
        ];
        attach_supervisor_temporal_observations(&mut bounded, Some(&oversized));
        for collector in ["apparmor", "landlock"] {
            let observation = &bounded["supervisor_temporal_observations"][collector];
            assert_eq!(observation["status"], "unavailable");
            assert_eq!(observation["reason"], "summary size limit exceeded");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_supervisor_observations_are_not_repeated_in_aggregate_summary() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-summary-bound-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.supervisor_temporal_observations = Some([
            serde_json::json!({"collector":"apparmor", "status":"unavailable"}),
            serde_json::json!({"collector":"landlock", "status":"unavailable"}),
        ]);
        let measurement = publication_tests::fixture_measurement();
        let run = session.run_measurement_record(&measurement).unwrap();
        let summary = session.summary_measurement_record(&measurement).unwrap();
        assert!(run.get("supervisor_temporal_observations").is_some());
        assert!(summary.get("supervisor_temporal_observations").is_none());
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_supervisor_handoff_remains_unavailable_in_committed_run() {
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-missing-handoff-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        session.supervisor_temporal_observations =
            Some(unavailable_supervisor_temporal_observations(
                "supervisor stream admission or handoff unavailable",
            ));
        session
            .finish(publication_tests::fixture_measurement())
            .unwrap();
        let run: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("run.json")).unwrap()).unwrap();
        for collector in ["apparmor", "landlock"] {
            assert_eq!(
                run["supervisor_temporal_observations"][collector]["status"],
                "unavailable"
            );
            assert_eq!(
                run["supervisor_temporal_observations"][collector]["reason"],
                "supervisor stream admission or handoff unavailable"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_finalization_reports_lifecycle_publication_failures() {
        use crate::evidence::{FaultPoint, tests::Scope};
        for point in [FaultPoint::FileSync, FaultPoint::DirectorySync] {
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-probe-publication-")
                    .unwrap();
            let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
            session
                .event(collectors::LifecycleEvent::RunStarted)
                .unwrap();
            session
                .event(collectors::LifecycleEvent::RunFinishing)
                .unwrap();
            let fault = Scope::new(root.join("lifecycle.json"), Some(point), vec![]);
            let error = session.finish_attachment_probe().unwrap_err();
            assert_eq!(fault.hits(), 1);
            if point == FaultPoint::FileSync {
                assert!(error.contains("not published"), "{error}");
                assert!(!root.join("lifecycle.json").exists());
            } else {
                assert!(error.contains("durability is unconfirmed"), "{error}");
                assert!(root.join("lifecycle.json").exists());
            }
            drop(fault);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_turn_publication_marks_supervisor_observations_unavailable() {
        use crate::evidence::{FaultPoint, tests::Scope};
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-turn-failure-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.supervisor_temporal_observations = Some([
            serde_json::json!({"collector":"apparmor", "status":"partial"}),
            serde_json::json!({"collector":"landlock", "status":"partial"}),
        ]);
        let fault = Scope::new(
            root.join("agent-turns.json"),
            Some(FaultPoint::FileSync),
            vec![],
        );
        assert!(
            session
                .finish(publication_tests::fixture_measurement())
                .is_err()
        );
        assert_eq!(fault.hits(), 1);
        drop(fault);
        let run: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("run.json")).unwrap()).unwrap();
        for collector in ["apparmor", "landlock"] {
            let observation = &run["supervisor_temporal_observations"][collector];
            assert_eq!(observation["status"], "unavailable");
            assert_eq!(observation["reason"], "turn publication failed");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn no_security_collector_retry_stamps_new_temporal_schema() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-no-security-retry-")
                .unwrap();
        let stale = serde_json::json!({"publication":"old","status":"temporal-observation"});
        fs::write(
            root.join("apparmor-session-temporal.json"),
            stale.to_string(),
        )
        .unwrap();
        let session = Session::start_with_collectors(&root, &[], None).unwrap();
        session
            .finish(publication_tests::fixture_measurement())
            .unwrap();
        let run: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("run.json")).unwrap()).unwrap();
        assert_eq!(run["agent_temporal_schema"], 1);
        assert!(run.get("agent_temporal_observations").is_none());
        assert_eq!(
            fs::read_to_string(root.join("apparmor-session-temporal.json")).unwrap(),
            stale.to_string()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn run_commit_follows_real_security_adapter_and_failure_does_not_update_summary() {
        use crate::evidence::{FaultPoint, tests::Scope};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-run-commit-order-")
                .unwrap();
        let run_path = root.join("run.json");
        let summary_path = root.join("summary.json");
        let old_run = br#"{"session_temporal_publication":"old"}"#;
        let old_summary = br#"{"runs":[],"sentinel":"old"}"#;
        fs::write(&run_path, old_run).unwrap();
        fs::write(&summary_path, old_summary).unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.add_test_adapter(collectors::find("landlock").unwrap());
        let token = session.session_temporal_publication.clone();
        let fault = Scope::new(run_path.clone(), Some(FaultPoint::FileSync), vec![]);
        assert!(
            session
                .finish(publication_tests::fixture_measurement())
                .is_err()
        );
        assert_eq!(fault.hits(), 1);
        drop(fault);
        assert_eq!(fs::read(&run_path).unwrap(), old_run);
        assert_eq!(fs::read(&summary_path).unwrap(), old_summary);

        let mut retry = Session::start_with_collectors(&root, &[], None).unwrap();
        retry.add_test_adapter(collectors::find("landlock").unwrap());
        let retry_token = retry.session_temporal_publication.clone();
        assert_ne!(token, retry_token);
        retry
            .finish(publication_tests::fixture_measurement())
            .unwrap();
        let run: serde_json::Value = serde_json::from_slice(&fs::read(&run_path).unwrap()).unwrap();
        let summary: serde_json::Value =
            serde_json::from_slice(&fs::read(&summary_path).unwrap()).unwrap();
        assert_eq!(run["session_temporal_publication"], retry_token);
        assert_eq!(
            summary["runs"][0]["session_temporal_publication"],
            retry_token
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preflight_preserves_failure_when_interrupted_during_adapter_check() {
        struct InterruptedFailure;
        impl collectors::CollectorAdapter for InterruptedFailure {
            fn id(&self) -> &'static str {
                "interrupted-failure"
            }
            fn preflight(&self, _: &mut collectors::PreflightContext<'_>) -> Result<(), String> {
                crate::interruption::request_for_test();
                Err("independent preflight failure".into())
            }
        }
        static ADAPTER: InterruptedFailure = InterruptedFailure;
        let result = preflight_collectors(
            None,
            Path::new("."),
            &[],
            None,
            &[&ADAPTER],
            true,
            &collectors::StandaloneOptions::default(),
        );
        crate::interruption::clear_for_test();
        assert!(
            matches!(result, Err(PreflightFailure::Failed(error)) if error == "independent preflight failure")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preflight_reports_interruption_before_starting_collectors() {
        crate::interruption::request_for_test();
        let result = preflight_collectors(
            None,
            Path::new("."),
            &[],
            None,
            &[],
            true,
            &collectors::StandaloneOptions::default(),
        );
        crate::interruption::clear_for_test();
        assert!(matches!(result, Err(PreflightFailure::Interrupted(_))));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_observations_do_not_claim_missing_collectors() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-observation-",
        )
        .unwrap();
        let session = Session::start_with_collectors(&root, &[], None).unwrap();
        let target = ProcessIdentity::read(std::process::id()).unwrap();
        let (value, projection) = session
            .supervisor_projection()
            .marker_bounded(target, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(value["scope"], "live-attach-unqualified");
        assert_eq!(value["collectors"]["apparmor"]["status"], "unavailable");
        assert_eq!(value["collectors"]["landlock"]["status"], "unavailable");
        drop(projection);
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn timed_out_supervisor_projection_retains_raw_and_owner_without_publication() {
        if std::env::var_os("ASB_TEST_RETAIN_PROJECTION").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::tests::timed_out_supervisor_projection_retains_raw_and_owner_without_publication"])
                .env("ASB_TEST_RETAIN_PROJECTION", "1")
                .status().unwrap();
            assert!(status.success());
            return;
        }
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-projection-continuation-",
        )
        .unwrap();
        let session = Session::start_with_collectors(&root, &[], None).unwrap();
        let raw = root.join("retained.raw");
        fs::write(&raw, b"original evidence").unwrap();
        let projection = session.supervisor_projection();
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let start = Instant::now();
        let result =
            supervisor_stream::project_bounded(start + Duration::from_millis(100), move || {
                let _projection = projection;
                entered.send(()).unwrap();
                release_rx.recv().unwrap();
            });
        assert!(result.is_err());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        session.retain_unprocessed_supervisor();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(fs::read(&raw).unwrap(), b"original evidence");
        assert!(!root.join("lifecycle.json").exists());
        assert!(!root.join("measurements.json").exists());
        let lock = root.join(".asb-measurement-session.lock");
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                drop(owner);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_execution_end_uses_shared_settlement_deadline() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "deadline-fixture"
            }
            fn requires_pid(&self) -> bool {
                true
            }
        }
        static FIXTURE: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-stop-budget-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("deadline-fixture", &FIXTURE, captures));
        session.set_supervisor_settlement_deadline(Instant::now());
        let start = Instant::now();
        let error = session
            .event(collectors::LifecycleEvent::AgentExecuteEnd)
            .unwrap_err();
        assert!(error.contains("deadline"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(session.collectors.is_empty());
        assert!(!session.stopped_collectors[0].completion.capture_complete);
        assert!(!session.supervisor_capture_settled());
        session.retain_unprocessed_supervisor();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_whole_run_settlement_honors_expired_deadline() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "deadline-whole-run"
            }
        }
        static FIXTURE: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-whole-run-budget-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("deadline-whole-run", &FIXTURE, captures));
        session.set_supervisor_settlement_deadline(Instant::now());
        let start = Instant::now();
        let error = session.settle_supervisor_collectors().unwrap_err();
        assert!(error.contains("deadline"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(session.collectors.is_empty());
        assert!(!session.stopped_collectors[0].completion.capture_complete);
        assert!(!session.supervisor_capture_settled());
        session.retain_unprocessed_supervisor();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_supervisor_finalization_retains_capture_owner_until_worker_exits() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
        }
        static FIXTURE: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-finalize-stall-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.set_test_measurement_target(ProcessIdentity::read(std::process::id()).unwrap());
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("landlock", &FIXTURE, captures));
        session.set_supervisor_settlement_deadline(Instant::now() + Duration::from_secs(3));
        session.settle_supervisor_collectors().unwrap();
        assert!(session.supervisor_capture_settled());
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        session.test_supervisor_finalization_hook = Some(Box::new(move || {
            entered.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        session.set_supervisor_settlement_deadline(Instant::now() + Duration::from_millis(100));
        let start = Instant::now();
        assert!(
            session
                .finish_supervisor_capture()
                .unwrap_err()
                .contains("deadline")
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let lock = root.join(".asb-measurement-session.lock");
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        assert!(root.join("stdout").exists());
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                drop(owner);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_startup_failure_returns_without_reading_or_finalizing_captures() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
        }
        static FIXTURE: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-startup-")
                .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.supervisor_capture = true;
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let collector = Collector::fixture("landlock", &FIXTURE, captures);
        let start = Instant::now();
        let error = session.collector_startup_failure(collector, "injected startup failure".into());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(error.contains("injected startup failure"));
        assert!(error.contains("raw captures retained"));
        assert!(!error.contains("collector stderr"));
        assert!(root.join("stdout").exists());
        assert!(!root.join("landlock.json").exists());
        let error = session.construction_failure(error, true);
        assert!(error.contains("without publication"));
        let lock = root.join(".asb-measurement-session.lock");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                drop(owner);
                break;
            }
            assert!(Instant::now() < deadline, "startup custody did not settle");
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_supervisor_startup_preserves_raw_capture_and_returns_promptly() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "apparmor"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
        }
        static FIXTURE: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-interrupted-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.supervisor_capture = true;
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let collector = Collector::fixture("apparmor", &FIXTURE, captures);
        let start = Instant::now();
        let error = session.interrupted_collector_startup(collector, "interrupted");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(error.contains("raw captures retained"));
        assert!(root.join("stdout").exists());
        assert!(!root.join("apparmor.json").exists());
        session.construction_failure(error, true);
        let lock = root.join(".asb-measurement-session.lock");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                drop(owner);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "interrupted custody did not settle"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_stream_rejects_capture_mutated_after_marker_projection() {
        use std::io::Read;
        if std::env::var_os("ASB_TEST_CHANGED_PROJECTION").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::tests::supervisor_stream_rejects_capture_mutated_after_marker_projection"])
                .env("ASB_TEST_CHANGED_PROJECTION", "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-projection-change-")
                .unwrap();
        let capture_path = root.join("capture");
        let capture = crate::evidence::Capture::create(&capture_path).unwrap();
        let mut writer = capture.writer().unwrap();
        writer.write_all(b"not a valid capture").unwrap();
        let owner = std::sync::Arc::new(
            crate::output_lock::OutputLock::acquire(&root.join("lock"), "busy").unwrap(),
        );
        let projection = SupervisorProjection {
            captures: [Some(capture.duplicate_quiesced().unwrap()), None],
            _directory_owner: owner,
        };
        let target = ProcessIdentity::read(std::process::id()).unwrap();
        let (_, projection) = projection
            .marker_bounded(target, Instant::now() + Duration::from_secs(2))
            .unwrap();
        writer.write_all(b" changed").unwrap();
        let mut stream = projection
            .stream_bounded(target, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert_eq!(&bytes[20..], &[4, 0, 4, 1, 3]);
        drop(stream);
        drop(writer);
        drop(capture);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reservation_release_requires_confirmed_custody_even_after_capture_failure() {
        use std::os::unix::fs::MetadataExt;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-collector-reservation-custody-",
        )
        .unwrap();
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
        let mut failure = ProducerCompletion::test_failed("quota failure");
        assert!(release_confirmed_capture_reservations(&mut captures, &failure).is_empty());
        assert!(std::fs::metadata(root.join("stdout")).unwrap().blocks() * 512 >= 1024 * 1024);
        failure.guardian_cleanup_confirmed = Some(false);
        assert!(release_confirmed_capture_reservations(&mut captures, &failure).is_empty());
        assert!(std::fs::metadata(root.join("stderr")).unwrap().blocks() * 512 >= 1024 * 1024);
        failure.guardian_cleanup_confirmed = Some(true);
        assert!(release_confirmed_capture_reservations(&mut captures, &failure).is_empty());
        assert_eq!(std::fs::metadata(root.join("stdout")).unwrap().blocks(), 0);
        assert_eq!(std::fs::metadata(root.join("stderr")).unwrap().blocks(), 0);
        drop(captures);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_stored_quota_failure_preserves_capture_and_releases_confirmed_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-stored-limit-").unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let mut launch = crate::launch::ProcessLaunch::new("/bin/sh");
        launch
            .arg("-c")
            .arg("head -c 262144 /dev/urandom; sleep 30");
        let (command, route) = producer::command(&mut launch).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let mut collector = producer::with_supervisor_compression(Some((32, 8192)), || {
            Collector::spawn_with_startup_timeout_and_policy_reserved(
                "landlock",
                &ADAPTER,
                command,
                route,
                captures,
                Duration::from_secs(5),
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
            )
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let completion = loop {
            if let Some(completion) = collector.producer.poll().unwrap() {
                break completion;
            }
            assert!(
                Instant::now() < deadline,
                "producer did not settle after stored quota failure"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(!completion.capture_complete);
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(
            completion
                .error
                .as_deref()
                .is_some_and(|error| error.contains("reserved storage")),
            "{:?}",
            completion.error
        );
        let retained = fs::read(root.join("stdout")).unwrap();
        assert!(!retained.is_empty() && retained.len() <= 8192);
        assert!(fs::metadata(root.join("stderr")).unwrap().blocks() * 512 >= 1024 * 1024);
        session.stopped_collectors.push(StoppedCollector {
            collector,
            completion,
            elapsed_ms: 0,
        });
        session.retain_unprocessed_supervisor();
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::metadata(root.join("stderr")).unwrap().blocks() != 0 {
            assert!(
                Instant::now() < deadline,
                "confirmed reservation was not released"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::read(root.join("stdout")).unwrap(), retained);
        let lock = root.join(".asb-measurement-session.lock");
        while crate::output_lock::OutputLock::acquire(&lock, "busy").is_err() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_failed_projection_releases_only_settled_reservations() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "reservation-fixture"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-failed-projection-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        for (name, custody) in [("confirmed", Some(true)), ("unknown", None)] {
            let mut captures = [
                crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
                crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
            ];
            reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
            captures[0]
                .writer()
                .unwrap()
                .write_all(b"evidence")
                .unwrap();
            let mut completion = ProducerCompletion::test_failed("projection failed");
            completion.guardian_cleanup_confirmed = custody;
            session.stopped_collectors.push(StoppedCollector {
                collector: Collector {
                    name: name.into(),
                    adapter: &ADAPTER,
                    producer: Producer::observed(completion.clone()),
                    started: Instant::now(),
                    captures,
                },
                completion,
                elapsed_ms: 0,
            });
        }
        session.retain_unprocessed_supervisor();
        for name in ["confirmed", "unknown"] {
            assert_eq!(
                fs::read(root.join(format!("{name}.stdout"))).unwrap(),
                b"evidence"
            );
        }
        assert_eq!(
            fs::metadata(root.join("confirmed.stderr"))
                .unwrap()
                .blocks(),
            0
        );
        assert!(fs::metadata(root.join("unknown.stderr")).unwrap().blocks() * 512 >= 1024 * 1024);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_rejected_finalization_releases_confirmed_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        for case in ["no-deadline", "no-target", "expired"] {
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-supervisor-rejected-",
            )
            .unwrap();
            let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
            let mut captures = [
                crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
                crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
            ];
            reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
            let mut completion = ProducerCompletion::test_failed("fixture");
            completion.guardian_cleanup_confirmed = Some(true);
            completion.capture_complete = true;
            completion.error = None;
            session.stopped_collectors.push(StoppedCollector {
                collector: Collector {
                    name: "landlock".into(),
                    adapter: &ADAPTER,
                    producer: Producer::observed(completion.clone()),
                    started: Instant::now(),
                    captures,
                },
                completion,
                elapsed_ms: 0,
            });
            if case != "no-deadline" {
                session.set_supervisor_settlement_deadline(if case == "expired" {
                    Instant::now()
                } else {
                    Instant::now() + Duration::from_secs(2)
                });
            }
            if case == "expired" {
                session.set_test_measurement_target(
                    ProcessIdentity::read(std::process::id()).unwrap(),
                );
            }
            assert!(session.finish_supervisor_capture().is_err(), "{case}");
            for name in ["stdout", "stderr"] {
                assert_eq!(
                    fs::metadata(root.join(name)).unwrap().blocks(),
                    0,
                    "{case}: {name}"
                );
            }
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_confirmed_startup_failure_releases_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-startup-release-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        session.supervisor_capture = true;
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
        let mut completion = ProducerCompletion::test_failed("startup failure");
        completion.guardian_cleanup_confirmed = Some(true);
        let collector = Collector {
            name: "landlock".into(),
            adapter: &ADAPTER,
            producer: Producer::observed(completion),
            started: Instant::now(),
            captures,
        };
        let error = session.collector_startup_failure(collector, "failed".into());
        assert!(error.contains("settled"));
        assert_eq!(fs::metadata(root.join("stdout")).unwrap().blocks(), 0);
        assert_eq!(fs::metadata(root.join("stderr")).unwrap().blocks(), 0);
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_invalid_spawn_route_does_not_reserve_or_launch() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-invalid-route-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (_, route) = launch.native(None);
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let error = match Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            Command::new("/bin/true"),
            route,
            captures,
            Duration::from_secs(1),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: None,
            },
        ) {
            Ok(_) => panic!("ungated route must fail"),
            Err(error) => error,
        };
        assert!(error.contains("gated launch route"), "{error}");
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_channel_failure_does_not_reserve_or_launch() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-channel-failure-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (command, route) = launch.native(Some(Path::new("/bin/true")));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        producer::TEST_CHANNEL_PAIR_FAILURE.with(|fault| fault.set(true));
        let result = Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(1),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: None,
            },
        );
        assert!(matches!(result, Err(error) if error.contains("injected owned channel failure")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_invalid_policy_does_not_reserve_or_launch() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-invalid-policy-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (command, route) = launch.native(Some(Path::new("/bin/true")));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let result = Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(1),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::ZERO),
            },
        );
        assert!(matches!(result, Err(error) if error.contains("invalid collector capture policy")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_gate_spawn_error_releases_allocated_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-gate-spawn-")
                .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (command, route) = launch.native(Some(Path::new("/missing-asb-test-gate")));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let result = Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(5),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(1)),
            },
        );
        assert!(matches!(result, Err(error) if error.contains("unused reservations released")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_worker_spawn_failure_releases_confirmed_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-worker-spawn-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let runtime = snapshot::runtime().unwrap();
        let (command, route) = launch.native(Some(&runtime));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        producer::inject_worker_spawn_failure(reached.clone(), release);
        let result = Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(5),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(1)),
            },
        );
        assert!(reached.load(std::sync::atomic::Ordering::Acquire));
        assert!(matches!(result, Err(error) if error.contains("unused reservations released")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_ordinary_gate_spawn_error_releases_allocated_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "apparmor"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-ordinary-gate-spawn-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (command, route) = launch.native(Some(Path::new("/missing-asb-test-gate")));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let result = Collector::spawn_with_startup_timeout_and_policy_reserved(
            "apparmor",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(5),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(1)),
            },
        );
        assert!(matches!(result, Err(error) if error.contains("unused reservations released")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_ordinary_worker_spawn_failure_releases_confirmed_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "apparmor"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-ordinary-worker-spawn-",
        )
        .unwrap();
        let launch = crate::launch::ProcessLaunch::new("/bin/true");
        let runtime = snapshot::runtime().unwrap();
        let (command, route) = launch.native(Some(&runtime));
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        producer::inject_worker_spawn_failure(reached.clone(), release);
        let result = Collector::spawn_with_startup_timeout_and_policy_reserved(
            "apparmor",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(5),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(1)),
            },
        );
        assert!(reached.load(std::sync::atomic::Ordering::Acquire));
        assert!(matches!(result, Err(error) if error.contains("unused reservations released")));
        for name in ["stdout", "stderr"] {
            assert_eq!(fs::metadata(root.join(name)).unwrap().blocks(), 0);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_late_custody_releases_reservations_after_settlement() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-late-reservation-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
        captures[0]
            .writer()
            .unwrap()
            .write_all(b"evidence")
            .unwrap();
        let receipt = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completion =
            ProducerCompletion::test_failed("delayed").with_custody_receipt(receipt.clone());
        session.stopped_collectors.push(StoppedCollector {
            collector: Collector {
                name: "landlock".into(),
                adapter: &ADAPTER,
                producer: Producer::observed(completion.clone()),
                started: Instant::now(),
                captures,
            },
            completion,
            elapsed_ms: 0,
        });
        session.retain_unprocessed_supervisor();
        assert!(fs::metadata(root.join("stderr")).unwrap().blocks() * 512 >= 1024 * 1024);
        let lock = root.join(".asb-measurement-session.lock");
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        receipt.store(true, std::sync::atomic::Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(3);
        while fs::metadata(root.join("stderr")).unwrap().blocks() != 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fs::read(root.join("stdout")).unwrap(), b"evidence");
        while crate::output_lock::OutputLock::acquire(&lock, "busy").is_err() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_real_producer_delayed_custody_releases_reservations() {
        use std::os::unix::fs::MetadataExt;
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-real-late-")
                .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let mut launch = crate::launch::ProcessLaunch::new("/bin/sh");
        launch.arg("-c").arg("printf ready; sleep 0.3");
        let (command, route) = producer::command(&mut launch).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let mut collector = Collector::spawn_with_boundary_channel_reserved(
            "landlock",
            &ADAPTER,
            command,
            route,
            captures,
            Duration::from_secs(5),
            ProducerPolicy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(2)),
            },
        )
        .unwrap();
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        producer::pause_test_principal_exit(&collector.producer, reached.clone(), release.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fs::read(root.join("stdout")).unwrap().starts_with(b"ready") {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        while !reached.load(std::sync::atomic::Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let completion = collector.stop_before_with_owner_mode(
            Instant::now(),
            session._directory_owner.clone(),
            true,
        );
        assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
        assert!(completion.eventual_custody_receipt().is_some());
        session.stopped_collectors.push(StoppedCollector {
            collector,
            completion,
            elapsed_ms: 0,
        });
        session.retain_unprocessed_supervisor();
        assert!(fs::metadata(root.join("stderr")).unwrap().blocks() * 512 >= 1024 * 1024);
        release.store(true, std::sync::atomic::Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(10);
        while fs::metadata(root.join("stderr")).unwrap().blocks() != 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fs::read(root.join("stdout")).unwrap().starts_with(b"ready"));
        let lock = root.join(".asb-measurement-session.lock");
        while crate::output_lock::OutputLock::acquire(&lock, "busy").is_err() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_drop_releases_only_confirmed_reservations_and_preserves_capture_bytes() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;

        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "reservation-fixture"
            }
        }
        static ADAPTER: Fixture = Fixture;

        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-collector-drop-reservation-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        for (name, custody) in [
            ("confirmed", Some(true)),
            ("unknown", None),
            ("unconfirmed", Some(false)),
        ] {
            let mut captures = [
                crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
                crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
            ];
            reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
            captures[0]
                .writer()
                .unwrap()
                .write_all(b"preserved evidence")
                .unwrap();
            let mut completion = ProducerCompletion::test_failed("capture failed");
            completion.guardian_cleanup_confirmed = custody;
            session.collectors.push(Collector {
                name: name.into(),
                adapter: &ADAPTER,
                producer: Producer::observed(completion),
                started: Instant::now(),
                captures,
            });
        }
        drop(session);

        for name in ["confirmed", "unknown", "unconfirmed"] {
            assert_eq!(
                fs::read(root.join(format!("{name}.stdout"))).unwrap(),
                b"preserved evidence"
            );
            assert_eq!(
                fs::metadata(root.join(format!("{name}.stderr")))
                    .unwrap()
                    .len(),
                0
            );
        }
        assert!(
            fs::metadata(root.join("confirmed.stdout"))
                .unwrap()
                .blocks()
                * 512
                < 1024 * 1024
        );
        assert_eq!(
            fs::metadata(root.join("confirmed.stderr"))
                .unwrap()
                .blocks(),
            0
        );
        for name in ["unknown", "unconfirmed"] {
            for stream in ["stdout", "stderr"] {
                assert!(
                    fs::metadata(root.join(format!("{name}.{stream}")))
                        .unwrap()
                        .blocks()
                        * 512
                        >= 1024 * 1024
                );
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_diagnostic_reports_release_failure_and_retained_paths() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "reservation-fixture"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-drop-release-error-")
                .unwrap();
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        reserve_collector_captures(&mut captures, 1024 * 1024).unwrap();
        let mut completion = ProducerCompletion::test_failed(
            "cannot release unused raw capture reservation: injected failure",
        );
        completion.guardian_cleanup_confirmed = Some(true);
        let collector = Collector {
            name: "apparmor".into(),
            adapter: &ADAPTER,
            producer: Producer::observed(completion.clone()),
            started: Instant::now(),
            captures,
        };
        let diagnostic = collector_drop_diagnostic(&collector, &completion).unwrap();
        assert!(diagnostic.contains("cannot release unused raw capture reservation"));
        assert!(diagnostic.contains(&root.join("stdout").display().to_string()));
        assert!(diagnostic.contains(&root.join("stderr").display().to_string()));
        assert!(root.join("stdout").exists() && root.join("stderr").exists());
        drop(collector);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn final_lifecycle_distinguishes_producer_facts_from_kernel_completeness() {
        use std::os::unix::process::ExitStatusExt;
        let mut completion =
            ProducerCompletion::test_completed(std::process::ExitStatus::from_raw(0))
                .with_interruption(true, true)
                .with_stop_observation(Some(true));
        completion.guardian_cleanup_confirmed = Some(true);
        let evidence =
            serde_json::to_value(CollectorFinalLifecycle::from_completion(&completion)).unwrap();
        assert_eq!(evidence["interruption_requested"], true);
        assert_eq!(evidence["interruption_acknowledged"], true);
        assert_eq!(evidence["stop_preceded_terminal_observation"], true);
        assert_eq!(evidence["collector_guardian_cleanup_confirmed"], true);
        assert_eq!(evidence["producer_pipe_buffer_drain"], "observed");
        assert_eq!(evidence["probe_detach"], "unverified");
        assert_eq!(evidence["kernel_ring_drain"], "unverified");
        assert_eq!(evidence["kernel_callback_quiescence"], "unknown");
        assert_eq!(evidence["measured_process_tree_settlement"], "unknown");
        completion.capture_complete = false;
        let evidence =
            serde_json::to_value(CollectorFinalLifecycle::from_completion(&completion)).unwrap();
        assert_eq!(evidence["producer_pipe_buffer_drain"], "unconfirmed");
        completion.capture_complete = true;
        completion.guardian_cleanup_confirmed = None;
        let evidence =
            serde_json::to_value(CollectorFinalLifecycle::from_completion(&completion)).unwrap();
        assert_eq!(
            evidence["collector_guardian_cleanup_confirmed"],
            serde_json::Value::Null
        );
        assert_eq!(evidence["producer_pipe_buffer_drain"], "unconfirmed");
    }

    #[test]
    fn failed_final_lifecycle_keeps_unconfirmed_states() {
        let completion = ProducerCompletion::test_failed("pump failed");
        let evidence =
            serde_json::to_value(CollectorFinalLifecycle::from_completion(&completion)).unwrap();
        assert!(evidence["interruption_requested"].is_null());
        assert!(evidence["interruption_acknowledged"].is_null());
        assert_eq!(evidence["producer_capture_complete"], false);
        assert_eq!(
            evidence["collector_guardian_cleanup_confirmed"],
            serde_json::Value::Null
        );
        assert_eq!(evidence["producer_pipe_buffer_drain"], "unconfirmed");
        assert_eq!(evidence["kernel_callback_quiescence"], "unknown");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn standalone_stop_requests_all_sessions_before_settlement() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "stop-broadcast-fixture"
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-stop-broadcast-")
            .unwrap();
        let mut sessions = Vec::new();
        let mut handles = Vec::new();
        for index in 0..2 {
            let directory = root.join(index.to_string());
            let mut session = Session::start_with_collectors(&directory, &[], None).unwrap();
            let captures = [
                crate::evidence::Capture::create(&directory.join("fixture.stdout")).unwrap(),
                crate::evidence::Capture::create(&directory.join("fixture.stderr")).unwrap(),
            ];
            let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
            launch.arg("30");
            let (command, route) = producer::command(&mut launch).unwrap();
            let collector =
                Collector::spawn("stop-broadcast-fixture", &ADAPTER, command, route, captures)
                    .unwrap();
            handles.push(collector.producer.stop_request_handle().unwrap());
            session.collectors.push(collector);
            sessions.push(session);
        }
        for session in &sessions {
            session.request_standalone_stop();
        }
        assert!(handles.iter().all(|handle| handle.load(Ordering::Acquire)));
        for session in sessions {
            // These deliberately minimal fixtures do not promise a graceful flush.
            let _ = session.finish_standalone();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn final_lifecycle_session_receipt_reaches_comparison_report() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "landlock"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn process(
                &self,
                _: &mut Session,
                context: &collectors::ProcessContext<'_>,
            ) -> Result<collectors::ProcessData, String> {
                Ok(collectors::ProcessData::from_output(context))
            }
        }
        static ADAPTER: Fixture = Fixture;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-lifecycle-report-")
                .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        let mut session = Session::start_with_collectors(&measurements, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&measurements.join("landlock.stdout")).unwrap(),
            crate::evidence::Capture::create(&measurements.join("landlock.stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("landlock", &ADAPTER, captures));
        session.stop_collector_processes(false).unwrap();
        session.process_stopped_collectors().unwrap();
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(measurements.join("landlock.json")).unwrap()).unwrap();
        assert_eq!(receipt["final_lifecycle"]["interruption_requested"], true);
        assert_eq!(
            receipt["final_lifecycle"]["interruption_acknowledged"],
            true
        );
        drop(session);
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        crate::compare::run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let html =
            fs::read_to_string(root.join("results/sweep-comparison/landlock-analysis-report.html"))
                .unwrap();
        assert!(html.contains("interruption requested: yes; acknowledged: yes"));
        assert!(html.contains(
            "Buffered producer pipe drain: observed after collector guardian settlement"
        ));
        assert!(html.contains("Kernel callback quiescence: unknown"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn aliased_measurement_directories_cannot_have_simultaneous_sessions() {
        use std::os::unix::fs::symlink;
        const CHILD: &str = "ASB_MEASUREMENT_ALIAS_CHILD";
        let start = |path: &Path| {
            Session::start_with_adapters(path, &[], None, None, Vec::new(), false, None)
        };
        if let Some(root) = std::env::var_os(CHILD) {
            assert!(start(&PathBuf::from(root).join("second")).is_err());
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "asb-measurement-alias-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(root.join("actual")).unwrap();
        symlink(root.join("actual"), root.join("first")).unwrap();
        symlink(root.join("actual"), root.join("second")).unwrap();
        let first = start(&root.join("first")).unwrap();
        let second = start(&root.join("second"));
        assert!(
            second.is_err(),
            "aliased replicas must not share a measurement session"
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "measurements::tests::aliased_measurement_directories_cannot_have_simultaneous_sessions"])
            .env(CHILD, &root)
            .output()
            .unwrap();
        assert!(output.status.success(), "child contention check failed");
        drop(first);
        drop(start(&root.join("second")).unwrap());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn timed_out_worker_keeps_directory_owned_until_it_exits() {
        let root = std::env::temp_dir().join(format!(
            "asb-measurement-custody-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let lock = root.join("lock");
        let owner =
            std::sync::Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            wait.recv().unwrap();
        });
        retain_owner_until_worker_exit(worker, Some(owner.clone()));
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        release.send(()).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Ok(lock) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                drop(lock);
                break;
            }
            assert!(Instant::now() < deadline, "worker custody did not release");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }
    use crate::usage::{
        from_sources as token_usage_from_sources, steps_from_agent as steps_from_sources,
    };
    use std::io::Write;

    fn process_fixture(proc: &Path, pid: u32, parent: u32, start: u64, state: &str) {
        fs::create_dir_all(proc.join(pid.to_string())).unwrap();
        let mut fields = vec!["0".to_owned(); 40];
        fields[0] = state.into();
        fields[1] = parent.to_string();
        fields[19] = start.to_string();
        fs::write(
            proc.join(pid.to_string()).join("stat"),
            format!("{pid} (agent (nested) name) {}", fields.join(" ")),
        )
        .unwrap();
    }

    #[test]
    fn process_generation_and_ancestry_reject_reuse_exit_reparenting_and_cycles() {
        let proc = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("proc-identities", None).attempt_id);
        process_fixture(&proc, 1, 0, 1, "S");
        process_fixture(&proc, 10, 1, 100, "T");
        process_fixture(&proc, 20, 10, 200, "S");
        let root = ProcessIdentity::read_at(&proc, 10).unwrap();
        let child = ProcessIdentity::read_at(&proc, 20).unwrap();
        assert!(child.in_tree_at(root, &proc));
        assert!(root.in_tree_at(root, &proc));
        // A recycled PID is not the original process, even if its new parent
        // has the same PID. Moving a live task outside the tree also excludes it.
        process_fixture(&proc, 20, 10, 201, "S");
        assert!(!child.matches_at(&proc));
        assert!(!child.in_tree_at(root, &proc));
        process_fixture(&proc, 20, 1, 200, "S");
        assert!(child.matches_at(&proc));
        assert!(!child.in_tree_at(root, &proc));
        for state in ["Z", "X", "x"] {
            process_fixture(&proc, 20, 10, 200, state);
            assert!(!child.matches_at(&proc));
        }
        process_fixture(&proc, 20, 21, 200, "S");
        process_fixture(&proc, 21, 20, 210, "S");
        assert!(!child.in_tree_at(root, &proc));
        process_fixture(&proc, 20, 10, 200, "S");
        process_fixture(&proc, 10, 1, 101, "T");
        assert!(!child.in_tree_at(root, &proc));
        fs::remove_file(proc.join("10/stat")).unwrap();
        assert!(!root.matches_at(&proc));
        process_fixture(&proc, 20, 10, 0, "S");
        assert!(ProcessIdentity::read_at(&proc, 20).is_none());
        fs::write(proc.join("20/stat"), "partial").unwrap();
        assert!(ProcessIdentity::read_at(&proc, 20).is_none());
        fs::remove_dir_all(proc).unwrap();
    }

    #[test]
    fn unobserved_sampled_cpu_is_unknown_but_exact_zero_cgroup_totals_are_preserved() {
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("sampled-zero", None).attempt_id);
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        for (source, expected) in [("proc-sampling", None), ("cgroup-v2", Some(0.0))] {
            session.component_timings.insert(
                "agent.execute".into(),
                ComponentTiming {
                    cpu_user_ms: Some(0.0),
                    cpu_system_ms: Some(0.0),
                    cpu_accounting_source: Some(source.into()),
                    ..ComponentTiming::default()
                },
            );
            session.suppress_unobserved_sampled_cpu();
            assert_eq!(
                session.component_timings["agent.execute"].cpu_user_ms,
                expected
            );
            assert_eq!(
                session.component_timings["agent.execute"].cpu_system_ms,
                expected
            );
        }
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unavailable_tool_calls_are_not_serialized_as_zero() {
        let document = serde_json::to_value(ToolCallMeasurements {
            schema_version: 1,
            count: None,
            availability: "unavailable",
            calls: &[],
        })
        .expect("tool-call evidence serializes");
        assert!(document.get("count").is_none());
        assert_eq!(document["availability"], "unavailable");
        assert_eq!(document["calls"], serde_json::json!([]));
    }

    #[test]
    fn isolated_collectors_activate_only_after_effective_release() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Fixture;
        static BINDINGS: AtomicUsize = AtomicUsize::new(0);
        static ACTIVATIONS: AtomicUsize = AtomicUsize::new(0);
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "isolated-activation-fixture"
            }
            fn requires_pid(&self) -> bool {
                true
            }
            fn attach_isolated_pid(&self, _: &mut Session, _: u32) -> Result<(), String> {
                BINDINGS.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn activate_isolated_pid(&self, _: &mut Session, _: u32) -> Result<(), String> {
                ACTIVATIONS.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        static FIXTURE: Fixture = Fixture;

        BINDINGS.store(0, Ordering::SeqCst);
        ACTIVATIONS.store(0, Ordering::SeqCst);
        let directory = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("isolated-activation", None).attempt_id);
        let mut session = Session::start_with_collectors(&directory, &[], None).unwrap();
        session.add_test_adapter(&FIXTURE);
        let root = ProcessIdentity::read(std::process::id()).unwrap();
        session
            .attach_isolated_pid(root.pid, root.start_time_ticks)
            .unwrap();
        assert_eq!(BINDINGS.load(Ordering::SeqCst), 1);
        assert_eq!(ACTIVATIONS.load(Ordering::SeqCst), 0);
        session
            .activate_isolated_collectors(root.pid, root.start_time_ticks)
            .unwrap();
        assert_eq!(ACTIVATIONS.load(Ordering::SeqCst), 1);
        drop(session);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn early_continuous_exit_fails_but_oneshot_does_not() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::process::ExitStatusExt;

        struct Fixture(bool);
        impl CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "lifetime-fixture"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                self.0
            }
        }
        static CONTINUOUS: Fixture = Fixture(true);
        static ONESHOT: Fixture = Fixture(false);
        for (adapter, target_exited, should_fail) in [
            (&CONTINUOUS, false, true),
            (&ONESHOT, false, false),
            (&CONTINUOUS, true, true),
        ] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-collector-lifetime-",
            )
            .unwrap();
            let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
            let captures = [
                crate::evidence::Capture::create(&dir.join("lifetime.stdout")).unwrap(),
                crate::evidence::Capture::create(&dir.join("lifetime.stderr")).unwrap(),
            ];
            let mut collector = Collector::fixture(adapter.id(), adapter, captures);
            collector.producer = Producer::completed(std::process::ExitStatus::from_raw(0));
            session.collectors.push(collector);
            session.process_identity = Some(if target_exited {
                ProcessIdentity {
                    pid: u32::MAX,
                    start_time_ticks: 1,
                }
            } else {
                ProcessIdentity::read(std::process::id()).unwrap()
            });
            let result = session.check_collector_health();
            assert_eq!(result.is_err(), should_fail, "{result:?}");
            if should_fail {
                assert!(result.unwrap_err().contains("continuous producer ended"));
                let receipt: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("collector-failure.json")).unwrap())
                        .unwrap();
                assert!(
                    receipt["reason"]
                        .as_str()
                        .unwrap()
                        .contains("continuous producer ended")
                );
            }
            drop(session);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn execution_end_checks_terminal_order_even_after_target_disappears() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::process::ExitStatusExt;

        struct Continuous;
        impl CollectorAdapter for Continuous {
            fn id(&self) -> &'static str {
                "ordered-fixture"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                true
            }
            fn requires_pid(&self) -> bool {
                true
            }
        }
        static ADAPTER: Continuous = Continuous;
        for (observed, requested, acknowledged, should_succeed) in [
            (Some(true), true, true, true),
            (Some(true), false, false, false),
            (Some(true), true, false, false),
            (Some(false), true, true, false),
            (None, true, true, false),
        ] {
            let dir =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-collector-order-")
                    .unwrap();
            let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
            let captures = [
                crate::evidence::Capture::create(&dir.join("collector.stdout")).unwrap(),
                crate::evidence::Capture::create(&dir.join("collector.stderr")).unwrap(),
            ];
            let mut collector = Collector::fixture(ADAPTER.id(), &ADAPTER, captures);
            collector.producer = Producer::observed(
                ProducerCompletion::test_completed(std::process::ExitStatus::from_raw(0))
                    .with_stop_observation(observed)
                    .with_interruption(requested, acknowledged),
            );
            session.collectors.push(collector);
            session.process_identity = Some(ProcessIdentity {
                pid: u32::MAX,
                start_time_ticks: 1,
            });
            let result = session.event(collectors::LifecycleEvent::AgentExecuteEnd);
            assert_eq!(result.is_ok(), should_succeed, "{observed:?}: {result:?}");
            if let Err(error) = result {
                assert!(error.contains("ordering is unconfirmed"), "{error}");
            }
            drop(session);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn full_run_collector_cannot_hide_early_exit_at_final_settlement() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::process::ExitStatusExt;
        struct FullRun;
        impl CollectorAdapter for FullRun {
            fn id(&self) -> &'static str {
                "full-run-order-fixture"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                true
            }
            fn stop_at_execution_end(&self) -> bool {
                false
            }
        }
        static ADAPTER: FullRun = FullRun;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-full-run-order-")
            .unwrap();
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&dir.join("collector.stdout")).unwrap(),
            crate::evidence::Capture::create(&dir.join("collector.stderr")).unwrap(),
        ];
        let mut collector = Collector::fixture(ADAPTER.id(), &ADAPTER, captures);
        collector.producer = Producer::observed(
            ProducerCompletion::test_completed(std::process::ExitStatus::from_raw(0))
                .with_stop_observation(Some(false)),
        );
        session.collectors.push(collector);
        session.run_started = true;
        let error = session.stop_collector_processes(false).unwrap_err();
        assert!(error.contains("ordering is unconfirmed"), "{error}");
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn continuous_collector_adapters_declare_lifetime_policy() {
        for name in [
            "apparmor",
            "landlock",
            "landlock-filesystem-diagnostic",
            "bpftrace",
            "perf",
            "perfetto",
            "arm-spe",
        ] {
            assert!(
                collectors::find(name)
                    .unwrap()
                    .must_run_during_execution(name),
                "{name}"
            );
        }
        assert!(
            collectors::find("perf")
                .unwrap()
                .must_run_during_execution("perf-symbol-custody")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exited_or_unreadable_target_never_hides_a_capture_failure() {
        use crate::collectors::CollectorAdapter;
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-collector-error-target-",
        )
        .unwrap();
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let adapter = &crate::collectors::adapters::apparmor::ADAPTER;
        let captures = [
            crate::evidence::Capture::create(&dir.join("failed.stdout")).unwrap(),
            crate::evidence::Capture::create(&dir.join("failed.stderr")).unwrap(),
        ];
        let mut collector = Collector::fixture(adapter.id(), adapter, captures);
        collector.producer = Producer::observed(ProducerCompletion::test_failed("quota exhausted"));
        session.collectors.push(collector);
        session.process_identity = Some(ProcessIdentity {
            pid: u32::MAX,
            start_time_ticks: 1,
        });
        assert!(
            session
                .check_collector_health()
                .unwrap_err()
                .contains("quota exhausted")
        );
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn target_liveness_distinguishes_exit_from_unreadable_or_malformed_stat() {
        let proc =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-target-liveness-")
                .unwrap();
        let target = ProcessIdentity {
            pid: 123,
            start_time_ticks: 7,
        };
        assert_eq!(target.liveness_at(&proc), TargetLiveness::Unknown);
        fs::create_dir(proc.join("123")).unwrap();
        fs::write(proc.join("123/stat"), "not a proc stat").unwrap();
        assert_eq!(target.liveness_at(&proc), TargetLiveness::Unknown);
        fs::remove_file(proc.join("123/stat")).unwrap();
        fs::create_dir(proc.join("123/stat")).unwrap();
        assert_eq!(target.liveness_at(&proc), TargetLiveness::Unknown);
        fs::remove_dir(proc.join("123/stat")).unwrap();
        fs::write(
            proc.join("123/stat"),
            format!("123 (fixture) R {}7", "0 ".repeat(18)),
        )
        .unwrap();
        assert_eq!(target.liveness_at(&proc), TargetLiveness::Alive);
        fs::write(
            proc.join("123/stat"),
            format!("123 (fixture) Z {}7", "0 ".repeat(18)),
        )
        .unwrap();
        assert_eq!(target.liveness_at(&proc), TargetLiveness::Exited);
        fs::remove_dir_all(proc).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn interrupted_cross_root_observation_distinguishes_independent_exit() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "cross-root-fixture"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                true
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(5)),
                }
            }
        }
        static FIXTURE: Fixture = Fixture;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-cross-root-interrupt-")
                .unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("peer.stderr")).unwrap(),
        ];
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch.arg("-I").arg("-S").arg("-u").arg("-c").arg("import os,signal,sys,time\nsignal.signal(signal.SIGUSR1,lambda *_:sys.exit(7))\nprint(f'ready {os.getpid()}',flush=True)\nwhile True: time.sleep(.01)");
        let (command, route) = producer_command(&mut launch).unwrap();
        let mut collector =
            Collector::spawn("cross-root-fixture", &FIXTURE, command, route, captures).unwrap();
        let ready = Instant::now() + Duration::from_secs(10);
        while !collector.captures[0]
            .startup_diagnostic(1024)
            .unwrap()
            .contains('\n')
            && Instant::now() < ready
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = collector.captures[0].startup_diagnostic(1024).unwrap();
        let ready_line = output
            .split_once('\n')
            .expect("fixture did not publish a complete readiness line")
            .0;
        let pid = ready_line
            .strip_prefix("ready ")
            .expect("invalid fixture readiness line")
            .parse::<u32>()
            .unwrap();
        let observation = collector.producer.startup_observation().unwrap();
        let mut session = Session::start_with_collectors(&root.join("other"), &[], None).unwrap();
        session.set_attach_peer_observations(vec![(
            root.clone(),
            collector.name.clone(),
            &FIXTURE,
            observation.clone(),
        )]);
        assert!(session.startup_settlement_budget() >= Duration::from_secs(35));
        assert!(session.check_startup_collector_health().is_ok());
        assert!(
            std::process::Command::new("kill")
                .arg("-USR1")
                .arg(pid.to_string())
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while observation.stop_preceded_exit().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(observation.stop_preceded_exit(), Some(false));
        collector.producer.request_stop();
        let error = session
            .check_interrupted_startup_collector_health()
            .unwrap_err();
        assert!(error.contains("exited before"), "{error}");
        let _ = collector.producer.stop();
        drop(session);
        scope.wait_finished();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn interrupted_cross_root_rejects_nonzero_exit_after_stop() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "cross-root-nonzero"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                true
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(5)),
                }
            }
        }
        static FIXTURE: Fixture = Fixture;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-cross-root-nonzero-")
                .unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("peer.stderr")).unwrap(),
        ];
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch.arg("-I").arg("-S").arg("-u").arg("-c").arg("import signal,sys\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(7))\nprint('ready',flush=True)\nsignal.pause()");
        let (command, route) = producer_command(&mut launch).unwrap();
        let mut collector =
            Collector::spawn("cross-root-nonzero", &FIXTURE, command, route, captures).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !collector.captures[0]
            .startup_diagnostic(1024)
            .unwrap()
            .contains("ready")
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let observation = collector.producer.startup_observation().unwrap();
        let mut session = Session::start_with_collectors(&root.join("other"), &[], None).unwrap();
        session.set_attach_peer_observations(vec![(
            root.clone(),
            collector.name.clone(),
            &FIXTURE,
            observation.clone(),
        )]);
        collector.producer.request_stop();
        while observation.terminal().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let error = session
            .check_interrupted_startup_collector_health()
            .unwrap_err();
        assert!(error.contains("did not settle cleanly"), "{error}");
        let _ = collector.producer.stop();
        drop(session);
        scope.wait_finished();
        fs::remove_dir_all(root).unwrap();
    }

    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    #[cfg(target_os = "linux")]
    fn execution_end_finalizes_only_scoped_collectors_before_grading() {
        use crate::collectors::CollectorAdapter;
        struct Fixture(bool);
        impl collectors::CollectorAdapter for Fixture {
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn id(&self) -> &'static str {
                if self.0 {
                    "execution-fixture"
                } else {
                    "whole-run-fixture"
                }
            }
            fn requires_pid(&self) -> bool {
                self.0
            }
            fn process(
                &self,
                _: &mut Session,
                context: &collectors::ProcessContext<'_>,
            ) -> Result<collectors::ProcessData, String> {
                assert!(context.stderr_reader().is_ok());
                if self.0 {
                    std::thread::sleep(Duration::from_millis(150));
                }
                Ok(collectors::ProcessData::from_output(context))
            }
        }
        static SCOPED: Fixture = Fixture(true);
        static WHOLE: Fixture = Fixture(false);
        for end in [
            collectors::LifecycleEvent::AgentExecuteEnd,
            collectors::LifecycleEvent::RunFailed,
        ] {
            let dir = std::env::temp_dir()
                .join(crate::workloads::TaskIdentity::local("collector-boundary", None).attempt_id);
            let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
            session
                .event(collectors::LifecycleEvent::RunStarted)
                .unwrap();
            session
                .event(collectors::LifecycleEvent::AgentExecuteBegin)
                .unwrap();
            for adapter in [&SCOPED, &WHOLE] {
                let stdout_path = dir.join(format!("{}.stdout", adapter.id()));
                let stderr_path = dir.join(format!("{}.stderr", adapter.id()));
                let captures = [
                    crate::evidence::Capture::create(&stdout_path).unwrap(),
                    crate::evidence::Capture::create(&stderr_path).unwrap(),
                ];
                captures[0]
                    .writer()
                    .unwrap()
                    .write_all(b"bounded fixture counter\n")
                    .unwrap();
                session
                    .collectors
                    .push(Collector::fixture(adapter.id(), adapter, captures));
            }
            session.event(end).unwrap();
            assert_eq!(session.collectors.len(), 1);
            assert!(session.collectors[0].producer.poll().unwrap().is_none());
            assert_eq!(session.stopped_collectors.len(), 1);
            assert_eq!(
                session.stopped_collectors[0]
                    .completion
                    .guardian_cleanup_confirmed,
                Some(true)
            );
            assert!(!dir.join("execution-fixture.json").exists());
            assert!(!dir.join("whole-run-fixture.json").exists());
            let recorded_end = session.lifecycle.last().unwrap().elapsed_us;
            // Simulate grading after the safe execution boundary. Reporting
            // and its deliberately slow processor run only after that phase.
            std::thread::sleep(Duration::from_millis(150));
            session.stop_collector_processes(false).unwrap();
            session.process_stopped_collectors().unwrap();
            assert!(session.lifecycle_started.elapsed().as_micros() >= recorded_end + 100_000);
            if end == collectors::LifecycleEvent::AgentExecuteEnd {
                assert!(
                    session.lifecycle_started.elapsed().as_millis()
                        >= session.component_timings["agent.execute"].wall_ms + 100
                );
            }
            // Final session processing must not process an already finalized
            // execution collector again or replace its retained report.
            fs::write(dir.join("execution-fixture.json"), "preserved").unwrap();
            session.stop_collector_processes(false).unwrap();
            session.process_stopped_collectors().unwrap();
            assert!(session.collectors.is_empty());
            assert!(dir.join("whole-run-fixture.json").is_file());
            for name in ["execution-fixture", "whole-run-fixture"] {
                assert!(!dir.join(format!("{name}.stdout")).exists());
                assert!(!dir.join(format!("{name}.stderr")).exists());
            }
            assert_eq!(
                fs::read_to_string(dir.join("execution-fixture.json")).unwrap(),
                "preserved"
            );
            drop(session);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn specialized_analysis_and_binary_collector_result_are_not_overwritten() {
        struct Fixture;
        impl collectors::CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "binary-fixture"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn retain_stdout_diagnostic(&self) -> bool {
                false
            }
            fn process(
                &self,
                session: &mut Session,
                context: &collectors::ProcessContext<'_>,
            ) -> Result<collectors::ProcessData, String> {
                let mut bytes = Vec::new();
                context
                    .stdout_reader()?
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                assert!(
                    bytes
                        .windows(17)
                        .any(|window| window == b"ASB_FIXTURE_READY")
                );
                write_json(
                    &session.dir.join("binary-fixture-analysis.json"),
                    &serde_json::json!({"coverage":"validated"}),
                )?;
                Ok(collectors::ProcessData::from_output(context))
            }
        }
        static FIXTURE: Fixture = Fixture;
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("collector-analysis", None).attempt_id);
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&dir.join("binary-fixture.stdout")).unwrap(),
            crate::evidence::Capture::create(&dir.join("binary-fixture.stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("binary-fixture", &FIXTURE, captures));
        session.stop_collector_processes(false).unwrap();
        session.process_stopped_collectors().unwrap();
        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("binary-fixture.json")).unwrap()).unwrap();
        let analysis: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("binary-fixture-analysis.json")).unwrap())
                .unwrap();
        assert_eq!(result["status"], "completed");
        assert_eq!(result["stdout"], "");
        assert_eq!(analysis["coverage"], "validated");
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn changed_capture_invalidates_derived_state_and_keeps_raw_evidence() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static INVALIDATED: AtomicBool = AtomicBool::new(false);
        struct Mutating;
        impl collectors::CollectorAdapter for Mutating {
            fn id(&self) -> &'static str {
                "mutating-fixture"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn process(
                &self,
                session: &mut Session,
                context: &collectors::ProcessContext<'_>,
            ) -> Result<collectors::ProcessData, String> {
                fs::OpenOptions::new()
                    .append(true)
                    .open(session.dir.join("mutating-fixture.stdout"))
                    .and_then(|mut file| file.write_all(b"changed"))
                    .map_err(|error| error.to_string())?;
                Ok(collectors::ProcessData::from_output(context))
            }
            fn invalidate_processed_capture(&self, _: &mut Session) -> Result<(), String> {
                INVALIDATED.store(true, Ordering::SeqCst);
                Ok(())
            }
        }
        static MUTATING: Mutating = Mutating;
        INVALIDATED.store(false, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(
            crate::workloads::TaskIdentity::local("collector-mutated-capture", None).attempt_id,
        );
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&dir.join("mutating-fixture.stdout")).unwrap(),
            crate::evidence::Capture::create(&dir.join("mutating-fixture.stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("mutating-fixture", &MUTATING, captures));
        session.stop_collector_processes(false).unwrap();
        assert!(
            session
                .process_stopped_collectors()
                .unwrap_err()
                .contains("changed after stop")
        );
        assert!(INVALIDATED.load(Ordering::SeqCst));
        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("mutating-fixture.json")).unwrap()).unwrap();
        assert_eq!(result["status"], "failed");
        assert!(dir.join("mutating-fixture.stdout").is_file());
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn settled_perf_capture_authorizes_only_verified_flamegraph_data() {
        use crate::collectors::{CollectorAdapter, ProcessContext, ProcessData, SharedArtifact};
        use std::os::unix::fs::PermissionsExt;

        struct FixtureDir(PathBuf);
        impl Drop for FixtureDir {
            fn drop(&mut self) {
                let lock = self.0.join(".asb-measurement-session.lock");
                if let Ok(_owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
        }
        struct PerfFixture;
        impl CollectorAdapter for PerfFixture {
            fn id(&self) -> &'static str {
                "perf"
            }
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 4096,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn process(
                &self,
                session: &mut Session,
                context: &ProcessContext<'_>,
            ) -> Result<ProcessData, String> {
                crate::collectors::find("perf")
                    .unwrap()
                    .process(session, context)
            }
            fn retain_raw_on_processing_failure(&self) -> bool {
                true
            }
            fn invalidate_processed_capture_named(
                &self,
                session: &mut Session,
                name: &str,
            ) -> Result<(), String> {
                crate::collectors::find("perf")
                    .unwrap()
                    .invalidate_processed_capture_named(session, name)
            }
        }
        static PERF: PerfFixture = PerfFixture;
        for (mutate, production, reject) in [
            (false, false, None),
            (true, false, None),
            (false, true, None),
            (false, true, Some("before-stop")),
            (false, true, Some("after-stop")),
        ] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-perf-authorization-",
            )
            .unwrap();
            let _fixture_dir = FixtureDir(dir.clone());
            let tools = dir.join("tools");
            for (tool, name, script) in [
                ("perf", "perf", if mutate {
                    format!("#!/bin/sh\nprintf changed >> {:?}\nprintf 'recognizable-sample\\n'\n", dir.join("perf.stdout"))
                } else {
                    "#!/bin/sh\nprintf 'recognizable-sample\\n'\n".to_owned()
                }),
                ("flamegraph", "stackcollapse-perf.pl", "#!/bin/sh\nread sample\n[ \"$sample\" = recognizable-sample ] || exit 4\nprintf 'recognizable;sample 1\\n'\n".to_owned()),
                ("flamegraph", "flamegraph", "#!/bin/sh\nread sample\n[ \"$sample\" = 'recognizable;sample 1' ] || exit 5\nprintf '<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\\n'\n".to_owned()),
            ] {
                let path = tools.join(tool).join("bin").join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                crate::write_test_file(&dir, &path, script).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
            session.tool_dir = Some(tools);
            let data = dir.join("perf.data");
            fs::write(&data, b"synthetic recording").unwrap();
            session.set_artifact(SharedArtifact::StackSamples, data);
            let captures = [
                crate::evidence::Capture::create(&dir.join("perf.stdout")).unwrap(),
                crate::evidence::Capture::create(&dir.join("perf.stderr")).unwrap(),
            ];
            let adapter: &'static dyn CollectorAdapter = if production {
                crate::collectors::find("perf").unwrap()
            } else {
                &PERF
            };
            if production {
                let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
                let script = match reject {
                    Some("before-stop") => {
                        "import os,signal,time\nprint('ASB_FIXTURE_READY',flush=True)\ntime.sleep(.1)\nos.kill(os.getpid(),signal.SIGTERM)\n"
                    }
                    Some("after-stop") => {
                        "import signal,sys\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(9))\nprint('ASB_FIXTURE_READY',flush=True)\nsignal.pause()\n"
                    }
                    _ => {
                        "import os,signal,time\ndef stop(*_):\n signal.signal(signal.SIGINT,signal.SIG_DFL)\n os.kill(os.getpid(),signal.SIGINT)\nsignal.signal(signal.SIGINT,stop)\nprint('ASB_FIXTURE_READY',flush=True)\nsignal.pause()\n"
                    }
                };
                launch.arg("-I").arg("-S").arg("-u").arg("-c").arg(script);
                let (command, route) = producer_command(&mut launch).unwrap();
                let collector = Collector::spawn_with_startup_timeout_and_policy(
                    "perf",
                    adapter,
                    command,
                    route,
                    captures,
                    Duration::from_secs(5),
                    ProducerPolicy {
                        stream_bytes: 4096,
                        graceful: Some(Duration::from_secs(2)),
                    },
                )
                .unwrap();
                session.collectors.push(collector);
                let collector = session.collectors.last_mut().unwrap();
                let deadline = Instant::now() + Duration::from_secs(8);
                while !collector.captures[0]
                    .startup_diagnostic(4096)
                    .unwrap()
                    .contains("ASB_FIXTURE_READY")
                {
                    assert!(collector.producer.poll().unwrap().is_none());
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                if reject == Some("before-stop") {
                    let deadline = Instant::now() + Duration::from_secs(8);
                    while collector.producer.poll().unwrap().is_none() {
                        assert!(Instant::now() < deadline);
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            } else {
                session
                    .collectors
                    .push(Collector::fixture("perf", adapter, captures));
            }
            let stopped = session.stop_collector_processes(production);
            assert_eq!(
                stopped.is_err(),
                reject == Some("before-stop"),
                "{stopped:?}"
            );
            if production && reject != Some("before-stop") {
                use std::os::unix::process::ExitStatusExt;
                let completion = &session.stopped_collectors[0].completion;
                assert!(completion.interruption_requested);
                assert!(completion.interruption_acknowledged);
                assert_eq!(completion.stop_preceded_terminal_observation, Some(true));
                if reject == Some("after-stop") {
                    assert_eq!(completion.exit.unwrap().code(), Some(9));
                } else {
                    assert_eq!(completion.exit.unwrap().signal(), Some(libc::SIGINT));
                }
            }
            let result = session.process_stopped_collectors();
            assert_eq!(
                result.is_err(),
                mutate || reject == Some("before-stop"),
                "{result:?}"
            );
            assert_eq!(
                session
                    .artifact(SharedArtifact::ValidatedStackSamples)
                    .is_none(),
                mutate || reject.is_some()
            );
            session.write_flamegraph().unwrap();
            let status: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("flamegraph.json")).unwrap()).unwrap();
            assert_eq!(
                status["status"],
                if mutate || reject.is_some() {
                    "unavailable"
                } else {
                    "completed"
                }
            );
            if reject == Some("after-stop") {
                let perf: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("perf.json")).unwrap()).unwrap();
                assert_eq!(perf["status"], "failed");
            }
            if !mutate && reject.is_none() {
                assert_eq!(
                    fs::read_to_string(dir.join("flamegraph.folded")).unwrap(),
                    "recognizable;sample 1\n"
                );
            }
            drop(session);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn failing_optional_collector_processing_does_not_preempt_grading() {
        struct Failing;
        impl collectors::CollectorAdapter for Failing {
            fn producer_policy(&self, _: &str) -> ProducerPolicy {
                ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(1)),
                }
            }
            fn id(&self) -> &'static str {
                "failing-export"
            }
            fn requires_pid(&self) -> bool {
                true
            }
            fn process(
                &self,
                _: &mut Session,
                context: &collectors::ProcessContext<'_>,
            ) -> Result<collectors::ProcessData, String> {
                assert!(context.stderr_reader().is_ok());
                Err("fixture SVG export failed".into())
            }
        }
        static FAILING: Failing = Failing;
        let dir = std::env::temp_dir().join(
            crate::workloads::TaskIdentity::local("collector-export-failure", None).attempt_id,
        );
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let stdout_path = dir.join("failing-export.stdout");
        let stderr_path = dir.join("failing-export.stderr");
        let captures = [
            crate::evidence::Capture::create(&stdout_path).unwrap(),
            crate::evidence::Capture::create(&stderr_path).unwrap(),
        ];
        captures[0]
            .writer()
            .unwrap()
            .write_all(b"bounded counter\n")
            .unwrap();
        session
            .collectors
            .push(Collector::fixture("failing-export", &FAILING, captures));
        session
            .event(collectors::LifecycleEvent::AgentExecuteEnd)
            .unwrap();
        assert!(!dir.join("failing-export.json").exists());
        assert!(session.collectors.is_empty());
        assert_eq!(
            session.stopped_collectors[0]
                .completion
                .guardian_cleanup_confirmed,
            Some(true)
        );
        // Evaluation can complete before the intentionally failing export is
        // even invoked. Its report must fail honestly, not erase that grade.
        fs::write(dir.join("official-grade.json"), "{\"resolved\":true}").unwrap();
        let error = session.process_stopped_collectors().unwrap_err();
        assert!(error.contains("fixture SVG export failed"));
        let result: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("failing-export.json")).unwrap())
                .unwrap();
        assert_eq!(result["status"], "failed");
        assert!(!dir.join("failing-export.stdout").exists());
        assert!(!dir.join("failing-export.stderr").exists());
        assert!(
            result["stderr"]
                .as_str()
                .unwrap()
                .contains("fixture SVG export failed")
        );
        assert_eq!(
            fs::read_to_string(dir.join("official-grade.json")).unwrap(),
            "{\"resolved\":true}"
        );
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn component_total_without_finishing_event_uses_session_clock() {
        let dir = std::env::temp_dir().join(format!("asb-component-total-{}", unix_ms()));
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        session.lifecycle_started = Instant::now() - Duration::from_secs(3);
        session.write_component_measurements().unwrap();
        let components: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("components.json")).unwrap())
                .unwrap();
        assert!(
            components["components"]["run.total"]["wall_ms"]
                .as_u64()
                .unwrap()
                >= 3_000
        );
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writes_machine_readable_run_and_summary() {
        struct LateProducer;
        impl collectors::CollectorAdapter for LateProducer {
            fn id(&self) -> &'static str {
                "test-late-counter-producer"
            }
            fn finish(&self, session: &mut Session) -> Result<(), String> {
                let quality = |n| serde_json::json!({"observed_integer_count":n,"observed_rows":1,"unavailable_rows":0,"unknown_quality_rows":0,"known_event_runtime_ns":1000,"min_running_pct":100,"max_running_pct":100});
                for (name, value) in [
                    (
                        "perf-stat-plan",
                        serde_json::json!({"schema_version":1,"scope":"agent-process-tree","root":{"pid":42,"start_time_ticks":7},"excluded_controller_pid":1,"inherit":true,"system_wide":false,"counter_mode":"unscaled-observed","groups":["{cycles,instructions}"]}),
                    ),
                    (
                        "perf-stat-quality",
                        serde_json::json!({"schema_version":1,"counter_mode":"unscaled-observed","events":{"cycles":quality(100),"instructions":quality(200)}}),
                    ),
                    ("perf-stat", serde_json::json!({"status":"completed"})),
                ] {
                    write_json(&session.dir.join(format!("{name}.json")), &value)?;
                }
                Ok(())
            }
        }
        struct NormalizedConsumer;
        impl collectors::CollectorAdapter for NormalizedConsumer {
            fn id(&self) -> &'static str {
                "test-normalized-counter-consumer"
            }
            fn finish(&self, session: &mut Session) -> Result<(), String> {
                assert!(!session.dir.join("perf-stat-plan.json").exists());
                Ok(())
            }
            fn after_analysis(
                &self,
                session: &mut Session,
                analysis: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let analysis = analysis.expect("current analysis");
                assert_eq!(analysis["counter_groups"][0]["instructions_per_cycle"], 2.0);
                let saved: serde_json::Value = serde_json::from_slice(
                    &fs::read(session.dir.join("bottlenecks.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(analysis, &saved);
                write_json(&session.dir.join("normalized-consumer.json"), analysis)
            }
        }
        static PRODUCER: LateProducer = LateProducer;
        static CONSUMER: NormalizedConsumer = NormalizedConsumer;
        let dir = std::env::temp_dir().join(format!("asb-measure-{}", unix_ms()));
        let mut session = Session::start_with_collectors(&dir, &[], None).expect("session");
        session.adapters.insert(0, &CONSUMER);
        session.adapters.push(&PRODUCER);
        session
            .event(collectors::LifecycleEvent::RunStarted)
            .unwrap();
        session
            .event(collectors::LifecycleEvent::PhaseBegin(
                collectors::LifecyclePhase::WorkloadPreparation,
            ))
            .unwrap();
        session
            .event(collectors::LifecycleEvent::PhaseEnd(
                collectors::LifecyclePhase::WorkloadPreparation,
            ))
            .unwrap();
        let tool_calls = vec![crate::proxy::tool_calls::ToolCall {
            ordinal: 1,
            source: "llmtape.provider_response",
            kind: "function_call".into(),
            name: Some("read_file".into()),
            id: Some("call-1".into()),
            arguments_present: true,
            response_observed_unix_ms: Some(10),
            execution_duration_ms: Some(3),
            classes: vec!["filesystem.read".into()],
        }];
        let run = RunMeasurement {
            supervisor_observation: None,
            approximate_replay: false,
            ignored_failures: &[],
            replay_selection: None,
            native_replay_consumed: None,
            planning: None,
            effective_budgets: None,
            execution: None,
            recording: None,
            observation: Default::default(),
            workload_resource_disposition: None,
            workload_artifacts: &[],
            execution_plan_fingerprint: None,
            module: None,
            benchmark_outcome: None,
            replica_index: None,
            execution_cohort: None,
            schema_version: 1,
            run_id: "test".into(),
            status: crate::runner::disposition::RunStatus::Completed,
            success: true,
            process_success: true,
            workload_success: Some(true),
            failure_kind: None,
            failure_reason: None,
            success_rate: Some(1.0),
            adapter_smoke_success: None,
            agent: "a",
            workload: "w",
            task: None,
            workload_evaluation: "bundled-fixture",
            workload_baseline_passed: Some(false),
            workload_baseline: None,
            workload_failure: None,
            provider: "p",
            model: "m",
            elapsed_ms: 2,
            exit_code: Some(0),
            token_usage: TokenUsage::default(),
            steps: Some(1),
            tool_call_count: Some(tool_calls.len()),
            tool_calls: &tool_calls,
            started_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        };
        let mut bounded_run = run.clone();
        bounded_run.accept_supervisor_observation(
            Some(serde_json::json!({"oversize": "x".repeat(1024 * 1024)})),
            &session.session_temporal_publication,
        );
        assert_eq!(
            bounded_run.supervisor_observation.as_ref().unwrap()["reason"],
            "observation-size-limit"
        );
        let mut bounded_run = run.clone();
        bounded_run.accept_supervisor_observation(Some(serde_json::json!({"schema_version":2,"collectors":{"apparmor":{"events":"x".repeat(1024 * 1024)},"landlock":{"status":"observed"}}})), &session.session_temporal_publication);
        let bounded = bounded_run.supervisor_observation.as_ref().unwrap();
        assert_eq!(
            bounded["collectors"]["apparmor"]["reason"],
            "observation-size-limit"
        );
        assert_eq!(bounded["collectors"]["landlock"]["status"], "observed");
        assert!(crate::evidence::json_bytes(&bounded_run).is_ok());
        let mut bounded_run = run.clone();
        bounded_run.accept_supervisor_observation(Some(serde_json::json!({"schema_version":2,"collectors":{"apparmor":{"status":"observed"},"landlock":{"events":"x".repeat(1024 * 1024)}}})), &session.session_temporal_publication);
        let bounded = bounded_run.supervisor_observation.as_ref().unwrap();
        assert_eq!(
            bounded["collectors"]["landlock"]["reason"],
            "observation-size-limit"
        );
        assert_eq!(bounded["collectors"]["apparmor"]["status"], "observed");
        let mut near_limit = run.clone();
        near_limit.supervisor_observation =
            Some(serde_json::json!({"schema_version":2,"collectors":{
                "apparmor":{"status":"observed","events":""},
                "landlock":{"status":"observed"}
            }}));
        let base_len = crate::evidence::json_bytes(&near_limit).unwrap().len();
        near_limit.supervisor_observation.as_mut().unwrap()["collectors"]["apparmor"]["events"] =
            serde_json::json!("x".repeat(1024 * 1024 - base_len));
        assert_eq!(
            crate::evidence::json_bytes(&near_limit).unwrap().len(),
            1024 * 1024
        );
        assert!(
            crate::evidence::json_bytes(&session.run_measurement_record(&near_limit).unwrap())
                .unwrap()
                .len()
                > 1024 * 1024
        );
        let observation = near_limit.supervisor_observation.take();
        near_limit
            .accept_supervisor_observation(observation, &session.session_temporal_publication);
        session.write_run_measurement(&near_limit).unwrap();
        let written = fs::read(dir.join("run.json")).unwrap();
        assert!(written.len() <= 1024 * 1024);
        let written: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(
            written["supervisor_observation"]["collectors"]["apparmor"]["reason"],
            "observation-size-limit"
        );
        assert_eq!(
            written["supervisor_observation"]["collectors"]["landlock"]["status"],
            "observed"
        );
        session
            .event(collectors::LifecycleEvent::RunFinishing)
            .unwrap();
        // Deliberately distinct deterministic lifecycle and execution clocks:
        // exporting components must not replace total time with the 2ms run
        // metric or include any later collector/report finalization delay.
        session.lifecycle.last_mut().unwrap().elapsed_us = 7_500_000;
        #[cfg(target_os = "linux")]
        {
            session.supervisor_observation =
                Some(serde_json::json!({"scope":"live-attach-unqualified"}));
        }
        session.finish(run.clone()).expect("finish");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("summary.json")).unwrap()).unwrap();
        assert_eq!(parsed["success_rate"], 1.0);
        let recorded: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("run.json")).unwrap()).unwrap();
        assert_eq!(recorded["elapsed_ms"], 2);
        assert_eq!(recorded["tool_call_count"], 1);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                recorded["supervisor_observation"]["scope"],
                "live-attach-unqualified"
            );
            assert!(parsed.get("supervisor_observation").is_none());
            assert!(!dir.join("supervisor-marker-observation.json").exists());
        }
        let tool_calls: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("tool-calls.json")).unwrap())
                .unwrap();
        assert_eq!(tool_calls["count"], 1);
        assert_eq!(tool_calls["availability"], "observed");
        assert_eq!(tool_calls["calls"][0]["name"], "read_file");
        assert!(tool_calls["calls"][0].get("id").is_none());
        assert!(!recorded.to_string().contains("call-1"));
        let components: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("components.json")).unwrap())
                .unwrap();
        assert!(components["components"]["workload.prepare"]["wall_ms"].is_number());
        assert_eq!(components["components"]["run.total"]["wall_ms"], 7_500);
        let analysis: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("bottlenecks.json")).unwrap()).unwrap();
        assert_eq!(analysis["engine"], "asb-resource-analysis-v1");
        assert_eq!(analysis["counter_groups"][0]["instructions_per_cycle"], 2.0);
        assert!(dir.join("normalized-consumer.json").is_file());
        assert_eq!(analysis["observations"][0]["unit"], "ms");
        assert_eq!(analysis["findings"].as_array().unwrap().len(), 3);

        // Custody uncertainty is fatal, but comparison still needs a terminal
        // record instead of treating the attempt as absent.
        let failed_dir = std::env::temp_dir().join(format!("asb-measure-failed-{}", unix_ms()));
        let mut failed_session =
            Session::start_with_collectors(&failed_dir, &[], None).expect("failed session");
        failed_session.test_collector_cleanup_unconfirmed = true;
        let error = failed_session
            .finish_ignoring_collector_failures(run.clone())
            .expect_err("unconfirmed cleanup is fatal");
        assert!(error.contains("collector cleanup is unconfirmed"));
        let failed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(failed_dir.join("run.json")).unwrap())
                .unwrap();
        assert_eq!(failed["status"], "failed");
        assert_eq!(failed["failure_kind"], "collector_error");
        assert_eq!(failed["failure_reason"], "collector cleanup is unconfirmed");
        assert_eq!(failed["success"], false);
        assert_eq!(failed["process_success"], true);
        #[cfg(target_os = "linux")]
        {
            for (ignore_failures, grade) in
                [(false, true), (true, true), (false, false), (true, false)]
            {
                let boundary_dir = crate::fixture_namespace::allocate(
                    &std::env::temp_dir(),
                    "asb-measure-boundary-",
                )
                .unwrap();
                let mut boundary_session =
                    Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                // Preserve the original benchmark disposition and workload grade.
                crate::workloads::summary::update_summary(
                    &boundary_dir,
                    serde_json::to_value(&run).unwrap(),
                )
                .unwrap();
                boundary_session.boundary_channels_requested = true;
                boundary_session.boundary_handshake_incomplete = true;
                use super::boundary_coordinator::session::tests::{
                    ADAPTER, APPARMOR, channel_collector, time_out_handshake,
                };
                boundary_session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
                boundary_session
                    .collectors
                    .push(channel_collector(&boundary_dir, &ADAPTER));
                boundary_session
                    .collectors
                    .push(channel_collector(&boundary_dir, &APPARMOR));
                time_out_handshake(&mut boundary_session);
                let mut graded_run = run.clone();
                graded_run.workload_success = Some(grade);
                if ignore_failures {
                    boundary_session
                        .finish_ignoring_collector_failures(graded_run)
                        .unwrap();
                } else {
                    boundary_session.finish(graded_run).unwrap();
                }
                let failed: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("run.json")).unwrap())
                        .unwrap();
                let boundary: serde_json::Value = serde_json::from_slice(
                    &fs::read(boundary_dir.join("collector-boundary.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(boundary["status"], "unavailable");
                for name in ["landlock", "apparmor"] {
                    let collector: serde_json::Value = serde_json::from_slice(
                        &fs::read(boundary_dir.join(format!("{name}.json"))).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(collector["status"], "unavailable");
                    assert!(boundary_dir.join(format!("{name}.stdout")).is_file());
                    assert!(boundary_dir.join(format!("{name}.stderr")).is_file());
                }
                use std::os::unix::fs::MetadataExt;
                assert!(
                    fs::metadata(boundary_dir.join("apparmor.stdout"))
                        .unwrap()
                        .blocks()
                        * 512
                        < 1024 * 1024
                );
                assert_eq!(
                    fs::metadata(boundary_dir.join("apparmor.stderr"))
                        .unwrap()
                        .blocks(),
                    0
                );
                assert_eq!(failed["status"], serde_json::to_value(run.status).unwrap());
                assert_eq!(failed["success"], run.success);
                assert_eq!(failed["workload_success"], grade);
                let summary: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("summary.json")).unwrap())
                        .unwrap();
                assert_eq!(summary["runs"].as_array().unwrap().len(), 2);
                assert_eq!(
                    summary["runs"][1]["status"],
                    serde_json::to_value(run.status).unwrap()
                );
                assert_eq!(summary["success_count"], if grade { 2 } else { 1 });
                assert_eq!(summary["failure_count"], if grade { 0 } else { 1 });
                assert_eq!(summary["success_rate"], if grade { 1.0 } else { 0.5 });
                let _ = fs::remove_dir_all(boundary_dir);
            }
            for ignore_failures in [false, true] {
                for (replace, failed_producer) in [(false, false), (true, false), (true, true)] {
                    use super::boundary_coordinator::session::tests::{
                        ADAPTER, APPARMOR, channel_collector, channel_collector_with_exit,
                        time_out_handshake,
                    };
                    let boundary_dir = crate::fixture_namespace::allocate(
                        &std::env::temp_dir(),
                        "asb-boundary-capture-custody-",
                    )
                    .unwrap();
                    let mut session =
                        Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                    session.boundary_channels_requested = true;
                    session.boundary_handshake_incomplete = true;
                    session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
                    session
                        .collectors
                        .push(channel_collector(&boundary_dir, &ADAPTER));
                    session.collectors.push(channel_collector_with_exit(
                        &boundary_dir,
                        &APPARMOR,
                        if failed_producer { 1 } else { 0 },
                    ));
                    time_out_handshake(&mut session);
                    let stopped = session.stop_collector_processes(false);
                    if failed_producer {
                        assert!(stopped.is_err());
                    } else {
                        stopped.unwrap();
                    }
                    let capture = boundary_dir.join("apparmor.stdout");
                    let saved = boundary_dir.join("apparmor.saved");
                    if replace {
                        fs::rename(&capture, &saved).unwrap();
                        fs::write(&capture, b"foreign evidence").unwrap();
                    } else {
                        fs::remove_file(&capture).unwrap();
                    }
                    let error = if ignore_failures {
                        session
                            .finish_ignoring_collector_failures(run.clone())
                            .unwrap_err()
                    } else {
                        session.finish(run.clone()).unwrap_err()
                    };
                    assert!(
                        error.contains("retained raw capture custody cannot be confirmed"),
                        "{error}"
                    );
                    let record: serde_json::Value =
                        serde_json::from_slice(&fs::read(boundary_dir.join("run.json")).unwrap())
                            .unwrap();
                    assert_eq!(record["workload_success"], run.workload_success.unwrap());
                    assert_eq!(record["success"], false);
                    assert_eq!(record["status"], "failed");
                    assert_eq!(record["failure_kind"], "collector_error");
                    assert!(record["success_rate"].is_null());
                    let collector: serde_json::Value = serde_json::from_slice(
                        &fs::read(boundary_dir.join("apparmor.json")).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(collector["status"], "failed");
                    assert!(
                        collector["stderr"]
                            .as_str()
                            .unwrap()
                            .contains("custody cannot be confirmed")
                    );
                    if replace {
                        assert_eq!(fs::read(&capture).unwrap(), b"foreign evidence");
                        assert!(fs::read(&saved).unwrap().starts_with(b"READY\n"));
                    } else {
                        assert!(!capture.exists());
                    }
                    fs::remove_dir_all(boundary_dir).unwrap();
                }
                let boundary_dir = crate::fixture_namespace::allocate(
                    &std::env::temp_dir(),
                    "asb-boundary-publication-failure-",
                )
                .unwrap();
                let mut session = Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                session.boundary_channels_requested = true;
                session.boundary_handshake_incomplete = true;
                fs::create_dir(boundary_dir.join("collector-boundary.json")).unwrap();
                let error = if ignore_failures {
                    session
                        .finish_ignoring_collector_failures(run.clone())
                        .unwrap_err()
                } else {
                    session.finish(run.clone()).unwrap_err()
                };
                assert!(error.contains("cannot publish unavailable collector boundary status"));
                assert!(boundary_dir.join("collector-boundary.json").is_dir());
                let record: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("run.json")).unwrap())
                        .unwrap();
                assert_eq!(record["workload_success"], true);
                assert_eq!(record["status"], "failed");
                assert_eq!(record["success"], false);
                fs::remove_dir_all(boundary_dir).unwrap();
            }
            for ignore_failures in [false, true] {
                use super::boundary_coordinator::session::tests::{
                    ADAPTER, APPARMOR_ALLOWS_FAILURE, channel_collector,
                    channel_collector_with_exit, time_out_handshake,
                };
                let boundary_dir = crate::fixture_namespace::allocate(
                    &std::env::temp_dir(),
                    "asb-boundary-allowed-producer-failure-",
                )
                .unwrap();
                let mut session = Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                session.boundary_channels_requested = true;
                session.boundary_handshake_incomplete = true;
                session.set_test_adapters(vec![&ADAPTER, &APPARMOR_ALLOWS_FAILURE]);
                session
                    .collectors
                    .push(channel_collector(&boundary_dir, &ADAPTER));
                session.collectors.push(channel_collector_with_exit(
                    &boundary_dir,
                    &APPARMOR_ALLOWS_FAILURE,
                    1,
                ));
                time_out_handshake(&mut session);
                if ignore_failures {
                    session
                        .finish_ignoring_collector_failures(run.clone())
                        .unwrap();
                } else {
                    session.finish(run.clone()).unwrap();
                }
                let collector: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("apparmor.json")).unwrap())
                        .unwrap();
                assert_eq!(collector["status"], "failed");
                assert_eq!(collector["exit_code"], 1);
                assert!(boundary_dir.join("apparmor.stdout").is_file());
                fs::remove_dir_all(boundary_dir).unwrap();
            }
            for ignore_failures in [false, true] {
                for point in [
                    crate::evidence::FaultPoint::RenameOutcome,
                    crate::evidence::FaultPoint::DirectorySync,
                ] {
                    let boundary_dir = crate::fixture_namespace::allocate(
                        &std::env::temp_dir(),
                        "asb-boundary-ambiguous-publication-",
                    )
                    .unwrap();
                    let mut session =
                        Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                    session.boundary_channels_requested = true;
                    session.boundary_handshake_incomplete = true;
                    let path = boundary_dir.join("collector-boundary.json");
                    let scope =
                        crate::evidence::tests::Scope::new(path.clone(), Some(point), vec![]);
                    let error = session
                        .event(collectors::LifecycleEvent::AgentExecuteEnd)
                        .unwrap_err();
                    assert!(
                        error.contains("publication") || error.contains("published"),
                        "{error}"
                    );
                    assert_eq!(scope.hits(), 1);
                    let published = fs::read(&path).unwrap();
                    let failure = if ignore_failures {
                        session
                            .finish_ignoring_collector_failures(run.clone())
                            .unwrap_err()
                    } else {
                        session.finish(run.clone()).unwrap_err()
                    };
                    assert!(
                        failure.contains("cannot publish unavailable collector boundary status"),
                        "{failure}"
                    );
                    assert_eq!(scope.hits(), 1);
                    assert_eq!(fs::read(&path).unwrap(), published);
                    let record: serde_json::Value =
                        serde_json::from_slice(&fs::read(boundary_dir.join("run.json")).unwrap())
                            .unwrap();
                    assert_eq!(record["status"], "failed");
                    assert_eq!(record["workload_success"], true);
                    drop(scope);
                    fs::remove_dir_all(boundary_dir).unwrap();
                }
            }
            for ignore_failures in [false, true] {
                let boundary_dir = crate::fixture_namespace::allocate(
                    &std::env::temp_dir(),
                    "asb-boundary-early-publication-failure-",
                )
                .unwrap();
                let mut session = Session::start_with_collectors(&boundary_dir, &[], None).unwrap();
                session.boundary_channels_requested = true;
                session.boundary_handshake_incomplete = true;
                fs::create_dir(boundary_dir.join("collector-boundary.json")).unwrap();
                assert!(
                    session
                        .event(collectors::LifecycleEvent::AgentExecuteEnd)
                        .is_err()
                );
                fs::remove_dir(boundary_dir.join("collector-boundary.json")).unwrap();
                let error = if ignore_failures {
                    session
                        .finish_ignoring_collector_failures(run.clone())
                        .unwrap_err()
                } else {
                    session.finish(run.clone()).unwrap_err()
                };
                assert!(
                    error.contains("cannot publish unavailable collector boundary status"),
                    "{error}"
                );
                let record: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("run.json")).unwrap())
                        .unwrap();
                assert_eq!(record["status"], "failed");
                assert_eq!(record["success"], false);
                assert_eq!(record["workload_success"], true);
                assert_eq!(record["failure_kind"], "collector_error");
                assert!(record["success_rate"].is_null());
                let summary: serde_json::Value =
                    serde_json::from_slice(&fs::read(boundary_dir.join("summary.json")).unwrap())
                        .unwrap();
                assert_eq!(summary["runs"][0]["status"], "failed");
                assert_eq!(summary["runs"][0]["workload_success"], true);
                fs::remove_dir_all(boundary_dir).unwrap();
            }
        }
        let _ = fs::remove_dir_all(failed_dir);
        let _ = fs::remove_dir_all(dir);
    }

    /// Exercise a retained, real dual-collector fixture without requiring the
    /// privileged collector on the test host. The fixture directory contains
    /// the original stopped apparmor.stdout and landlock.stdout captures.
    #[cfg(target_os = "linux")]
    #[test]
    fn real_supervisor_capture_reaches_compare_report() {
        let Some(capture_dir) = std::env::var_os("ASB_TEST_SUPERVISOR_CAPTURE") else {
            eprintln!(
                "skipped: set ASB_TEST_SUPERVISOR_CAPTURE to the retained fixture measurements directory"
            );
            return;
        };
        let capture_dir = PathBuf::from(capture_dir);
        let target: serde_json::Value =
            serde_json::from_slice(&fs::read(capture_dir.join("measurement-target.json")).unwrap())
                .unwrap();
        let target = ProcessIdentity {
            pid: u32::try_from(target["pid"].as_u64().unwrap()).unwrap(),
            start_time_ticks: target["start_time_ticks"].as_u64().unwrap(),
        };
        let apparmor = collectors::adapters::apparmor::supervisor_marker_observations(
            fs::File::open(capture_dir.join("apparmor.stdout")).unwrap(),
            target,
        )
        .unwrap();
        let landlock =
            collectors::adapters::landlock::implementation::supervisor_marker_observations(
                fs::File::open(capture_dir.join("landlock.stdout")).unwrap(),
                target,
            )
            .unwrap();
        let mut items = serde_json::Map::new();
        for (name, (markers, events, quality, hook_quality)) in
            [("apparmor", apparmor), ("landlock", landlock)]
        {
            assert!(!markers.is_empty(), "{name} must contain real markers");
            assert!(!events.is_empty(), "{name} must contain real hooks");
            items.insert(
                name.into(),
                serde_json::json!({"status":"observed", "quality":quality,
                "hook_quality":hook_quality, "markers":markers, "events":events}),
            );
        }
        let observation = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified",
            "settlement_status":"settled-unqualified","target":target,"collectors":items});
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-real-supervisor-report-",
        )
        .unwrap();
        // Exercise the same stopped capture -> sealed mixed stream -> bounded
        // summary path used by the production supervisor projection.
        let captured = ["apparmor", "landlock"].map(|name| {
            let path = root.join(format!("{name}.owned"));
            let mut capture = crate::evidence::Capture::create(&path).unwrap();
            let mut writer = capture.writer().unwrap();
            std::io::copy(
                &mut fs::File::open(capture_dir.join(format!("{name}.stdout"))).unwrap(),
                &mut writer,
            )
            .unwrap();
            drop(writer);
            capture.freeze().unwrap();
            Some(capture)
        });
        let owner = std::sync::Arc::new(
            crate::output_lock::OutputLock::acquire(&root.join("stream-lock"), "busy").unwrap(),
        );
        let projection = SupervisorProjection {
            captures: captured,
            _directory_owner: owner,
        };
        let clock = turns::current_monotonic_clock_evidence().unwrap();
        let boundaries = turns::Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: turns::clock_domain().unwrap(),
            kernel_monotonic_offset_seconds: Some(clock.offset_seconds),
            kernel_monotonic_offset_nanos: Some(clock.offset_nanos),
            kernel_monotonic_boot_domain: Some(clock.boot_domain.clone()),
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 1,
            total_turns: 1,
            turns: vec![turns::Turn {
                index: 1,
                start_ns: 1,
                end_ns: u64::MAX - 1,
                tool_calls: None,
            }],
        };
        let measurements = root.join("sweep-results/000-0/measurements");
        let mut session = Session::start_with_collectors(&measurements, &[], None).unwrap();
        session.supervisor_observation = Some(observation.clone());
        session.restore_test_execution_phase(&serde_json::json!({
            "clock_domain":boundaries.clock_domain,"start_bound_ns":1,"exit_bound_ns":u64::MAX,
            "phase_clock_begin":clock,"phase_clock_end":clock}));
        {
            let state = session.state::<turns::State>();
            let mut state = state.borrow_mut();
            state.sessions = Some(turns::SessionTimeline::pi_root(&boundaries));
            state.boundaries = Some(boundaries);
            state.operations = serde_json::from_value(serde_json::json!([
                {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
                {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"}
            ])).unwrap();
        }
        let permit = supervisor_stream::StreamPermit::acquire_for_test();
        let stream = projection
            .stream_bounded(target, Instant::now() + Duration::from_secs(30))
            .unwrap();
        session.supervisor_stream = Some(supervisor_stream::ReservedStream::new(stream, permit));
        session.supervisor_stream_target = Some(target);
        let run = RunMeasurement {
            supervisor_observation: None,
            approximate_replay: false,
            ignored_failures: &[],
            replay_selection: None,
            native_replay_consumed: None,
            planning: None,
            effective_budgets: None,
            execution: None,
            recording: None,
            observation: Default::default(),
            workload_resource_disposition: None,
            workload_artifacts: &[],
            execution_plan_fingerprint: None,
            module: None,
            benchmark_outcome: None,
            replica_index: None,
            execution_cohort: None,
            schema_version: 1,
            run_id: "fixture".into(),
            status: crate::runner::disposition::RunStatus::Completed,
            success: true,
            process_success: true,
            workload_success: Some(true),
            failure_kind: None,
            failure_reason: None,
            success_rate: Some(1.0),
            adapter_smoke_success: None,
            agent: "fixture",
            workload: "bug-fix",
            task: None,
            workload_evaluation: "bundled-fixture",
            workload_baseline_passed: Some(false),
            workload_baseline: None,
            workload_failure: None,
            provider: "fixture",
            model: "fixture",
            elapsed_ms: 10,
            exit_code: Some(0),
            token_usage: TokenUsage::default(),
            steps: Some(1),
            tool_call_count: None,
            tool_calls: &[],
            started_unix_ms: 1,
        };
        session.finish(run).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(measurements.join("run.json")).unwrap()).unwrap();
        assert_eq!(saved["supervisor_observation"], observation);
        for name in ["apparmor", "landlock"] {
            let item = &saved["supervisor_temporal_observations"][name];
            assert_ne!(item["status"], "unavailable", "{item}");
            let joined = &item["replay_apply_observation"];
            assert_eq!(joined["status"], "partial", "{item}");
            assert!(joined["observed"].as_u64().unwrap() > 0);
            assert_eq!(joined["assigned"], serde_json::json!([]));
            assert_eq!(
                joined["observed"].as_u64().unwrap(),
                joined["unmatched"]
                    .as_object()
                    .unwrap()
                    .values()
                    .map(|value| value.as_u64().unwrap())
                    .sum::<u64>()
            );
        }
        let summary =
            super::supervisor_observation::summarize(&saved["supervisor_observation"], None);
        for name in ["apparmor", "landlock"] {
            assert_eq!(summary["collectors"][name]["status"], "partial");
            assert_eq!(
                summary["collectors"][name]["assigned"],
                serde_json::json!([])
            );
            let observed = summary["collectors"][name]["observed"].as_u64().unwrap();
            let unmatched: u64 = summary["collectors"][name]["unmatched"]
                .as_object()
                .unwrap()
                .values()
                .map(|value| value.as_u64().unwrap())
                .sum();
            assert_eq!(observed, unmatched, "{name} count conservation");
        }
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        crate::compare::run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let html =
            fs::read_to_string(root.join("results/sweep-comparison/landlock-analysis-report.html"))
                .unwrap();
        assert!(html.contains("settled-unqualified"));
        assert!(html.contains("Unmatched observations"));
        assert!(html.contains("Replay apply interval observations"));
        assert!(html.contains("unqualified-live-attach"));
        assert!(!html.contains("start_time_ticks"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mixed_replay_assignment_survives_run_publication_and_report() {
        fn capture(version: u16, first_hook: u16, hook_count: u16) -> Vec<u8> {
            fn frame(version: u16, kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
                let mut bytes = vec![0; 32 + body.len()];
                bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
                bytes[4..6].copy_from_slice(&version.to_le_bytes());
                bytes[6..8].copy_from_slice(&kind.to_le_bytes());
                bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
                bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
                bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
                bytes[32..].copy_from_slice(body);
                bytes
            }
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[4..8].copy_from_slice(&1u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = frame(version, 1, 1, &identity);
            for index in 0..hook_count {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&(first_hook + index).to_le_bytes());
                receipt[2] = 1;
                bytes.extend(frame(version, 4, u64::from(index) + 2, &receipt));
            }
            let mut sequence = u64::from(hook_count) + 2;
            let marker_kind = if version == 24 { 7 } else { 6 };
            let mut marker = [0u8; 80];
            for (index, value) in [
                0x4153_4252u64,
                1,
                2,
                0,
                2,
                1,
                1_230_000_000,
                1_230_000_000,
                10,
            ]
            .into_iter()
            .enumerate()
            {
                marker[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
            }
            marker[72..76].copy_from_slice(&42u32.to_le_bytes());
            marker[76..80].copy_from_slice(&42u32.to_le_bytes());
            bytes.extend(frame(version, marker_kind, sequence, &marker));
            sequence += 1;
            let mut hook = [0u8; 96];
            hook[0..2].copy_from_slice(&7u16.to_le_bytes());
            hook[4..8].copy_from_slice(&42u32.to_le_bytes());
            hook[8..12].copy_from_slice(&42u32.to_le_bytes());
            hook[16..24].copy_from_slice(&123u64.to_le_bytes());
            hook[24..32].copy_from_slice(&11u64.to_le_bytes());
            hook[32..40].copy_from_slice(&12u64.to_le_bytes());
            hook[80..88].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            hook[88..96].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            bytes.extend(frame(version, 2, sequence, &hook));
            sequence += 1;
            marker[40..48].copy_from_slice(&2u64.to_le_bytes());
            marker[64..72].copy_from_slice(&15u64.to_le_bytes());
            bytes.extend(frame(version, marker_kind, sequence, &marker));
            sequence += 1;
            let mut final_body = vec![0u8; if version == 24 { 104 } else { 56 }];
            final_body[if version == 24 { 40 } else { 48 }] = 1;
            bytes.extend(frame(version, 3, sequence, &final_body));
            bytes
        }
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-mixed-assignment-")
                .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        let mut session = Session::start_with_collectors(&measurements, &[], None).unwrap();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let attempt = "asb-00000000000000010000000000000002";
        let captured = [("apparmor", 24, 0, 82), ("landlock", 7, 1, 33)].map(
            |(name, version, first_hook, hook_count)| {
                let owned =
                    crate::evidence::Capture::create(&root.join(format!("{name}.owned"))).unwrap();
                let mut writer = owned.writer().unwrap();
                std::io::Write::write_all(&mut writer, &capture(version, first_hook, hook_count))
                    .unwrap();
                drop(writer);
                Some(owned)
            },
        );
        let projection = SupervisorProjection {
            captures: captured,
            _directory_owner: std::sync::Arc::new(
                crate::output_lock::OutputLock::acquire(&root.join("stream-lock"), "busy").unwrap(),
            ),
        };
        let (mut observation, projection) = projection
            .marker_bounded(target, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(observation["schema_version"], 2);
        for collector in ["apparmor", "landlock"] {
            assert_eq!(
                observation["collectors"][collector]["status"], "observed",
                "{collector}: {observation}"
            );
            assert_eq!(
                observation["collectors"][collector]["events"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                observation["collectors"][collector]["markers"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
        }
        observation["settlement_status"] = "settled-unqualified".into();
        observation["controller_attempt"] = attempt.into();
        session.supervisor_observation = Some(observation);
        let clock = turns::current_monotonic_clock_evidence().unwrap();
        let boundaries = turns::Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: turns::clock_domain().unwrap(),
            kernel_monotonic_offset_seconds: Some(clock.offset_seconds),
            kernel_monotonic_offset_nanos: Some(clock.offset_nanos),
            kernel_monotonic_boot_domain: Some(clock.boot_domain.clone()),
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 1,
            total_turns: 1,
            turns: vec![turns::Turn {
                index: 1,
                start_ns: 10,
                end_ns: 20,
                tool_calls: Some(1),
            }],
        };
        session.restore_test_execution_phase(&serde_json::json!({"clock_domain":boundaries.clock_domain,
            "start_bound_ns":1,"exit_bound_ns":40,"phase_clock_begin":clock,"phase_clock_end":clock}));
        {
            let state = session.state::<turns::State>();
            let mut state = state.borrow_mut();
            state.sessions = Some(turns::SessionTimeline::pi_root(&boundaries));
            state.boundaries = Some(boundaries);
            state.operations = serde_json::from_value(serde_json::json!([
                {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
                {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
                {"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"tool.call","source":"pi-extension-turn-end-v1"}
            ])).unwrap();
            state.replay_observation = Some(serde_json::from_value(serde_json::json!({"schema_version":1,"agent":"pi",
                "completed_exchanges":1,"overflow":false,"unassigned_count":0,"assigned":[{"ordinal":0,
                "semantic_operation":"turn-1-tool-1","turn":1,"broker_observed_snapshot_sequence":2}]})).unwrap());
            state.replay_attempt = Some(attempt.into());
        }
        let stream = projection
            .stream_bounded(target, Instant::now() + Duration::from_secs(5))
            .unwrap();
        session.supervisor_stream = Some(supervisor_stream::ReservedStream::new(
            stream,
            supervisor_stream::StreamPermit::acquire_for_test(),
        ));
        session.supervisor_stream_target = Some(target);
        let task = crate::workloads::TaskIdentity {
            workload: "bug-fix".into(),
            task_id: "fixture".into(),
            attempt_id: attempt.into(),
            dataset: None,
        };
        let mut run = publication_tests::fixture_measurement();
        run.replica_index = None;
        run.task = Some(&task);
        run.steps = Some(1);
        run.replay_selection = Some(crate::runner::ReplaySelection {
            provider_replay: true,
            tools: crate::runner::ReplayToolSelection::NativeSnapshot,
            mcp_replay: false,
        });
        run.native_replay_consumed = Some(true);
        session.finish(run).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(measurements.join("run.json")).unwrap()).unwrap();
        for collector in ["apparmor", "landlock"] {
            assert_eq!(
                saved["supervisor_temporal_observations"][collector]["replay_apply_observation"]["assigned"],
                serde_json::json!([{"turn":1,"hook":7,"count":1}])
            );
        }
        fs::write(root.join("sweep.toml"), "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let html =
            fs::read_to_string(root.join("results/sweep-comparison/landlock-analysis-report.html"))
                .unwrap();
        let collector_section = |html: &str, label: &str| -> String {
            let heading = format!(
                "<summary>{label} supervisor observed session timing (recorded, unverified)</summary>"
            );
            html.split_once(&heading)
                .unwrap()
                .1
                .split("</details>")
                .next()
                .unwrap()
                .to_string()
        };
        for label in ["AppArmor", "Landlock"] {
            let section = collector_section(&html, label);
            let section = section
                .split_once("<h4>Replay apply interval observations</h4>")
                .unwrap()
                .1
                .split("</table>")
                .next()
                .unwrap();
            assert!(
                section.contains("<td>1</td><td>7</td><td>1</td>"),
                "{section}"
            );
            assert!(!section.contains("unavailable or invalid"));
        }
        assert!(!html.contains("start_time_ticks"));
        for collector in ["apparmor", "landlock"] {
            let mut mismatched = saved.clone();
            mismatched["supervisor_observation"]["collectors"][collector]["events"][0]["hook_id"] =
                8.into();
            crate::evidence::write_json(&measurements.join("run.json"), &mismatched).unwrap();
            crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new())
                .unwrap();
            let report = fs::read_to_string(
                root.join("results/sweep-comparison/landlock-analysis-report.html"),
            )
            .unwrap();
            let label = if collector == "apparmor" {
                "AppArmor"
            } else {
                "Landlock"
            };
            let other = if collector == "apparmor" {
                "Landlock"
            } else {
                "AppArmor"
            };
            assert!(
                collector_section(&report, label)
                    .contains("Replay apply interval observations unavailable or invalid."),
                "{collector}"
            );
            let other_section = collector_section(&report, other);
            let other_section = other_section
                .split_once("<h4>Replay apply interval observations</h4>")
                .unwrap()
                .1
                .split("</table>")
                .next()
                .unwrap();
            assert!(
                other_section.contains("<td>1</td><td>7</td><td>1</td>"),
                "{collector}"
            );
            assert_eq!(
                report
                    .matches("<h4>Replay apply interval observations</h4>")
                    .count(),
                1,
                "{collector}"
            );
            assert_eq!(
                report
                    .matches("Replay apply interval observations unavailable or invalid.")
                    .count(),
                1,
                "{collector}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_openrouter_usage_details_from_agent_json() {
        let usage = token_usage_from_sources(
            "openrouter",
            "opencode",
            r#"{"type":"step_finish","part":{"tokens":{"input":80,"output":30,"cache":{"read":40,"write":0}}}}"#,
            "",
            None,
        );
        assert_eq!(usage.input_tokens, Some(120));
        assert_eq!(usage.output_tokens, Some(30));
        assert_eq!(usage.cached_tokens, Some(40));
        assert_eq!(usage.total_tokens, Some(150));
        assert_eq!(usage.source.as_deref(), Some("agent-output"));
    }

    #[test]
    fn parses_cli2key_text_aliases_and_derives_total() {
        let usage = token_usage_from_sources(
            "cli2key",
            "codex",
            "input_tokens=8 output_tokens=5 cached_tokens=2",
            "",
            None,
        );
        assert_eq!(usage.input_tokens, Some(8));
        assert_eq!(usage.output_tokens, Some(5));
        assert_eq!(usage.cached_tokens, Some(2));
        assert_eq!(usage.total_tokens, Some(13));
        assert_eq!(usage.source.as_deref(), Some("agent-output"));
    }

    #[test]
    fn parses_human_agent_token_summary() {
        let usage = token_usage_from_sources("cli2key", "codex", "tokens used\n42,567\n", "", None);
        assert_eq!(usage.total_tokens, Some(42_567));
        assert_eq!(usage.source.as_deref(), Some("agent-output"));
        let prefixed =
            token_usage_from_sources("cli2key", "codex", "info: tokens used\n1,234\n", "", None);
        assert_eq!(prefixed.total_tokens, Some(1234));
    }

    #[test]
    fn other_agents_task_output_does_not_become_codex_usage() {
        let usage = token_usage_from_sources("cli2key", "goose", "tokens used\n42,567\n", "", None);
        assert!(
            !usage.any(),
            "task output was mistaken for usage: {usage:?}"
        );
    }

    #[test]
    fn other_agents_task_output_does_not_become_opencode_usage() {
        let usage = token_usage_from_sources(
            "cli2key",
            "goose",
            r#"{"tokens":{"input":10,"output":20}}"#,
            "",
            None,
        );
        assert!(
            !usage.any(),
            "task output was mistaken for usage: {usage:?}"
        );
    }

    #[test]
    fn opencode_typed_step_usage_remains_available() {
        let usage = token_usage_from_sources(
            "cli2key",
            "opencode",
            r#"{"type":"step_finish","part":{"tokens":{"input":10,"output":20,"cache":{"read":3,"write":2}}}}"#,
            "",
            None,
        );
        assert_eq!(usage.input_tokens, Some(15));
        assert_eq!(usage.output_tokens, Some(20));
        assert_eq!(usage.cached_tokens, Some(3));
        assert_eq!(usage.total_tokens, Some(35));
        let legacy = token_usage_from_sources(
            "cli2key",
            "opencode",
            r#"{"tokens":{"input":"1200","output":44,"cache":{"read":"900"},"total":"1244"}}"#,
            "",
            None,
        );
        assert!(!legacy.any());
        let jsonl = token_usage_from_sources(
            "cli2key",
            "opencode",
            "{\"type\":\"step_finish\",\"part\":{\"tokens\":{\"input\":10,\"output\":2}}}\n{\"type\":\"step_finish\",\"part\":{\"tokens\":{\"input\":20,\"output\":3}}}\n",
            "",
            None,
        );
        assert_eq!(jsonl.input_tokens, Some(30));
        assert_eq!(jsonl.output_tokens, Some(5));
        assert_eq!(jsonl.total_tokens, Some(35));
    }

    #[test]
    fn parses_usage_events_emitted_by_each_supported_agent_family() {
        let cases = [
            (
                "codex",
                r#"response.completed {"usage":{"input_tokens":7,"output_tokens":3,"total_tokens":10}}"#,
                7,
                3,
                10,
            ),
            (
                "qwen-code",
                r#"{"type":"result","stats":{"total_tokens":10,"input_tokens":7,"output_tokens":3,"cached":2}}"#,
                7,
                3,
                10,
            ),
            (
                "workbuddy",
                r#"{"type":"result","usage":{"inputTokens":7,"outputTokens":3,"totalTokens":10}}"#,
                7,
                3,
                10,
            ),
            (
                "openjiuwen",
                r#"{"type":"llm_usage","payload":{"usage_metadata":{"input_tokens":7,"output_tokens":3,"total_tokens":10}}}"#,
                7,
                3,
                10,
            ),
            (
                "claude-code",
                r#"{"type":"result","usage":{"input_tokens":17,"output_tokens":4,"cache_read_input_tokens":2,"total_tokens":21}}"#,
                17,
                4,
                21,
            ),
            (
                "goose",
                r#"{"messages":[],"metadata":{"input_tokens":19,"output_tokens":6,"total_tokens":25}}"#,
                19,
                6,
                25,
            ),
            (
                "cline",
                r#"{"type":"run_result","usage":{"inputTokens":23,"outputTokens":8,"cachedTokens":3,"totalTokens":31}}"#,
                23,
                8,
                31,
            ),
        ];
        for (agent, output, input, response, total) in cases {
            let usage = token_usage_from_sources("cli2key", agent, output, "", None);
            assert_eq!(usage.input_tokens, Some(input), "{agent} input");
            assert_eq!(usage.output_tokens, Some(response), "{agent} output");
            assert_eq!(usage.total_tokens, Some(total), "{agent} total");
        }
    }

    #[test]
    fn mini_swe_stdout_does_not_supply_untrusted_token_usage() {
        let usage = token_usage_from_sources(
            "cli2key",
            "mini-swe",
            r#"{"usage":{"input_tokens":182398,"output_tokens":4189,"total_tokens":116}}"#,
            "",
            None,
        );
        assert_eq!(usage.input_tokens, None);
        assert_eq!(usage.output_tokens, None);
        assert_eq!(usage.total_tokens, None);
    }

    #[test]
    fn parses_provider_usage_metadata_and_agent_raw_usage_shapes() {
        let cases = [
            (
                "workbuddy",
                r#"[{"type":"result","rawUsage":{"inputTokens":21,"outputTokens":5,"totalTokens":26,"inputTokensDetails":{"cached_tokens":3}}}]"#,
            ),
            (
                "openjiuwen",
                r#"{"type":"llm_usage","payload":{"usage_metadata":{"input_tokens":41,"output_tokens":9,"cache_read_tokens":6,"total_tokens":50}}}"#,
            ),
        ];
        for (agent, output) in cases {
            let usage = token_usage_from_sources("anthropic", agent, output, "", None);
            assert_eq!(
                usage.input_tokens,
                Some(if agent == "workbuddy" {
                    21
                } else if agent == "openhands" {
                    31
                } else {
                    41
                }),
                "{agent} input"
            );
            assert_eq!(
                usage.output_tokens,
                Some(if agent == "workbuddy" {
                    5
                } else if agent == "openhands" {
                    7
                } else {
                    9
                }),
                "{agent} output"
            );
            assert_eq!(
                usage.cached_tokens,
                Some(if agent == "workbuddy" {
                    3
                } else if agent == "openhands" {
                    4
                } else {
                    6
                }),
                "{agent} cached"
            );
            assert_eq!(
                usage.total_tokens,
                Some(if agent == "workbuddy" {
                    26
                } else if agent == "openhands" {
                    38
                } else {
                    50
                }),
                "{agent} total"
            );
        }
    }

    #[test]
    fn counts_observed_completions_without_inventing_a_fallback() {
        let output = r#"{"type":"run_result","iterations":2}"#;
        assert_eq!(steps_from_sources("cline", output, ""), Some(2));
        assert_eq!(steps_from_sources("codex", "completed", ""), None);
        assert_eq!(steps_from_sources("codex", "", ""), None);
    }

    #[test]
    fn reads_usage_from_a_recorded_cassette() {
        let path = std::env::temp_dir().join(format!("asb-usage-cassette-{}", unix_ms()));
        fs::write(
            &path,
            r#"{"request":{},"response":{"body":"{\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":3,\"total_tokens\":5}}"}}"#,
        )
        .expect("cassette writes");
        let usage = token_usage_from_sources("cli2key", "codex", "", "", Some(&path));
        assert_eq!(usage.input_tokens, Some(2));
        assert_eq!(usage.output_tokens, Some(3));
        assert_eq!(usage.total_tokens, Some(5));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn process_tree_includes_nested_helpers_but_not_unrelated_processes() {
        let children = BTreeMap::from([(10, vec![11, 12]), (11, vec![13]), (99, vec![100])]);
        assert_eq!(descendant_pids(10, &children), vec![10, 11, 12, 13]);
    }

    #[test]
    fn parses_process_parent_from_proc_stat_with_spaces_in_command() {
        assert_eq!(parse_process_parent("42 (agent helper) S 7 8 9"), Some(7));
    }

    #[test]
    fn bpftrace_is_available_but_not_part_of_default_measurements() {
        assert!(
            available_collectors()
                .iter()
                .any(|collector| collector == "bpftrace")
        );
        assert!(
            !default_collectors()
                .iter()
                .any(|collector| collector == "bpftrace")
        );
        assert!(
            !default_collectors()
                .iter()
                .any(|collector| collector == "agentsysperf:l1-resource"),
            "the optional AgentSysPerf runtime is intentionally large and must be explicitly selected"
        );
    }

    #[test]
    fn resolves_project_local_python_console_scripts() {
        let root = std::env::temp_dir().join(format!("asb-python-tool-{}", unix_ms()));
        let executable = root.join("agentsysperf/venv/bin/agentsysperf");
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::write(&executable, "fixture").unwrap();
        assert_eq!(resolve_executable(Some(&root), "agentsysperf"), executable);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn configured_collector_start_errors_are_actionable() {
        let error = configured_collector_start_error("perf", "perf", "permission denied");
        assert!(error.contains("configured collector `perf` could not start"));
        assert!(error.contains("perf.stderr"));
        assert!(error.contains("asb tool install perf"));
        assert!(error.contains("asb init"));
    }
}
