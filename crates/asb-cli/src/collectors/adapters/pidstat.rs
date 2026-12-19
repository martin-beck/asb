//! Shared direct process-tree sampling for the CPU and I/O adapters.

use super::process_accounting::{Sample, SeriesSampler, TimedSample};
use crate::collectors::LifecycleEvent;
use crate::measurements::{self, ProcessIdentity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

mod parsing;
pub(super) use parsing::{Samples, parse_columns, parse_samples};

#[derive(Default)]
pub(super) struct State {
    clock_domain: Option<String>,
    pub(super) cpu_enabled: bool,
    pub(super) io_enabled: bool,
    sampler: Option<SeriesSampler>,
    samples: Option<Vec<TimedSample>>,
    io_sampler: Option<SeriesSampler>,
    io_samples: Option<Vec<TimedSample>>,
    cgroup_io_sampler: Option<super::kernel_pressure::capture::Sampler>,
    cgroup_io_capture: Option<super::kernel_pressure::capture::Capture>,
    cgroup_io_scope: Option<&'static str>,
    cgroup_io_reason: Option<String>,
    reason: Option<String>,
    io_reason: Option<String>,
    task_delayacct_enabled: bool,
    isolated: bool,
    imported_cpu: Option<TurnCpuCapture>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TurnCpuCapture {
    clock_domain: Option<String>,
    #[serde(default)]
    intervals_observed: Option<usize>,
    intervals: Vec<TurnCpuInterval>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TurnCpuInterval {
    start_ns: u64,
    end_ns: u64,
    current_read_start_ns: u64,
    user_ms: f64,
    system_ms: f64,
    scheduler_wait_ms: f64,
    io_wait_ms: Option<f64>,
}

pub(super) fn isolate(session: &mut measurements::Session) {
    session.state::<State>().borrow_mut().isolated = true;
}

pub(super) fn export_turn_cpu(session: &mut measurements::Session) -> TurnCpuCapture {
    settle(session);
    let hz = session.clock_ticks_per_second().filter(|hz| *hz > 0);
    let state = session.state::<State>();
    let state = state.borrow();
    if let Some(imported) = &state.imported_cpu {
        return imported.clone();
    }
    if state.isolated {
        return TurnCpuCapture::default();
    }
    TurnCpuCapture {
        clock_domain: state.clock_domain.clone(),
        intervals_observed: Some(state.samples.as_deref().map_or(0, <[_]>::len)),
        intervals: state
            .samples
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|sample| {
                let (start_ns, end_ns) = sample.interval_ns?;
                let hz = hz? as f64;
                Some(TurnCpuInterval {
                    start_ns,
                    end_ns,
                    current_read_start_ns: sample.current_read_start_ns?,
                    user_ms: sample.delta.user_ticks as f64 * 1000.0 / hz,
                    system_ms: sample.delta.system_ticks as f64 * 1000.0 / hz,
                    scheduler_wait_ms: sample.delta.runqueue_ns as f64 / 1e6,
                    io_wait_ms: state
                        .task_delayacct_enabled
                        .then_some(sample.delta.io_delay_ticks as f64 * 1000.0 / hz),
                })
            })
            .take(4096)
            .collect(),
    }
}

pub(super) fn import_turn_cpu(
    session: &mut measurements::Session,
    capture: TurnCpuCapture,
) -> Result<(), String> {
    let domain_valid = capture
        .clock_domain
        .as_ref()
        .is_some_and(|domain| domain.len() == 64 && domain.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut previous_end = 0;
    let mut previous_read_start = None;
    if capture.intervals.len() > 4096
        || capture
            .intervals_observed
            .is_some_and(|count| count < capture.intervals.len())
        || (!capture.intervals.is_empty() && !domain_valid)
        || capture.intervals.iter().any(|sample| {
            let invalid = sample.start_ns == 0
                || sample.end_ns <= sample.start_ns
                || sample.end_ns <= previous_end
                || sample.current_read_start_ns <= sample.start_ns
                || sample.current_read_start_ns >= sample.end_ns
                || previous_read_start.is_some_and(|previous| sample.start_ns != previous)
                || [
                    Some(sample.user_ms),
                    Some(sample.system_ms),
                    Some(sample.scheduler_wait_ms),
                    sample.io_wait_ms,
                ]
                .into_iter()
                .flatten()
                .any(|v| !v.is_finite() || v < 0.0);
            previous_end = sample.end_ns;
            previous_read_start = Some(sample.current_read_start_ns);
            invalid
        })
    {
        return Err("invalid execution-namespace timed CPU intervals".into());
    }
    session.state::<State>().borrow_mut().imported_cpu = Some(capture);
    Ok(())
}

pub(super) fn activate(session: &mut measurements::Session, pid: u32) {
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    if !state.cpu_enabled && !state.io_enabled {
        return;
    }
    let root = session
        .measurement_target()
        .or_else(|| ProcessIdentity::read(pid));
    state.task_delayacct_enabled = super::process_accounting::task_delayacct_enabled();
    if state.cpu_enabled && state.sampler.is_none() && state.samples.is_none() {
        state.sampler = root.and_then(|root| {
            SeriesSampler::start_cpu(root, measurements::measurement_interval_ms())
        });
        if state.sampler.is_none() {
            state.reason = Some("cannot start direct /proc CPU process-tree sampler".into());
        }
    }
    state.clock_domain = measurements::turns::clock_domain();
}

pub(super) fn turn_observations(
    session: &mut measurements::Session,
    boundaries: &measurements::turns::Boundaries,
) -> Vec<measurements::turns::Observation> {
    let capture = export_turn_cpu(session);
    let Some(domain) = capture.clock_domain.as_deref() else {
        return Vec::new();
    };
    capture
        .intervals
        .iter()
        .flat_map(|sample| {
            let (start, end) = (sample.start_ns, sample.end_ns);
            let Some(turn) = boundaries.interval_turn(domain, start, end) else {
                return Vec::new();
            };
            [
                ("cpu_user_ms", Some(sample.user_ms)),
                ("cpu_system_ms", Some(sample.system_ms)),
                ("scheduler_wait_ms", Some(sample.scheduler_wait_ms)),
                ("io_wait_ms", sample.io_wait_ms),
            ]
            .into_iter()
            .filter_map(|(metric, value)| {
                Some(measurements::turns::Observation {
                    turn,
                    metric: metric.into(),
                    start_ns: start,
                    end_ns: end,
                    value: value?,
                    unit: measurements::turns::Unit::Milliseconds,
                    semantics: measurements::turns::Semantics::Delta,
                })
            })
            .collect::<Vec<_>>()
        })
        .collect()
}

pub(super) fn turn_source(session: &mut measurements::Session) -> measurements::turns::Source {
    let capture = export_turn_cpu(session);
    let state = session.state::<State>();
    let state = state.borrow();
    measurements::turns::Source {
        source: "direct-procfs-process-tree".into(),
        scope: "verified-agent-process-tree".into(),
        clock_domain: capture.clock_domain,
        intervals_observed: capture
            .intervals_observed
            .unwrap_or(capture.intervals.len()),
        events_observed: None,
        classification: None,
        reason: if state.isolated && state.imported_cpu.is_none() {
            Some("guest timed process-tree CPU intervals unavailable; host launch-relay samples are excluded".into())
        } else if capture
            .intervals_observed
            .is_some_and(|count| count > capture.intervals.len())
        {
            Some("The 4096-interval per-turn retention budget was reached; discarded tail intervals remain unattributed.".into())
        } else {
            state.reason.clone()
        },
    }
}

pub(super) fn io_turn_observations(
    session: &mut measurements::Session,
    boundaries: &measurements::turns::Boundaries,
) -> Vec<measurements::turns::Observation> {
    settle(session);
    let ticks_per_second = session.clock_ticks_per_second().filter(|hz| *hz > 0);
    let state = session.state::<State>();
    let state = state.borrow();
    if let Some(capture) = state.cgroup_io_capture.as_ref() {
        return capture
            .turn_observations(boundaries)
            .into_iter()
            .filter(|observation| observation.metric.starts_with("io."))
            .collect();
    }
    if state.isolated {
        return Vec::new();
    }
    let Some(domain) = state.clock_domain.as_deref() else {
        return Vec::new();
    };
    state
        .io_samples
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|sample| {
            let Some((start, end)) = sample.interval_ns else {
                return Vec::new();
            };
            let Some(turn) = boundaries.interval_turn(domain, start, end) else {
                return Vec::new();
            };
            [
                (
                    "io_read_bytes",
                    Some(sample.delta.read_bytes as f64),
                    measurements::turns::Unit::Bytes,
                ),
                (
                    "io_write_bytes",
                    Some(sample.delta.write_bytes as f64),
                    measurements::turns::Unit::Bytes,
                ),
                (
                    "io_cancelled_write_bytes",
                    Some(sample.delta.cancelled_write_bytes as f64),
                    measurements::turns::Unit::Bytes,
                ),
                (
                    "io_wait_ms",
                    state
                        .task_delayacct_enabled
                        .then(|| {
                            ticks_per_second
                                .map(|hz| sample.delta.io_delay_ticks as f64 * 1000.0 / hz as f64)
                        })
                        .flatten(),
                    measurements::turns::Unit::Milliseconds,
                ),
            ]
            .into_iter()
            .filter_map(|(metric, value, unit)| {
                Some(measurements::turns::Observation {
                    turn,
                    metric: metric.into(),
                    start_ns: start,
                    end_ns: end,
                    value: value?,
                    unit,
                    semantics: measurements::turns::Semantics::Delta,
                })
            })
            .collect::<Vec<_>>()
        })
        .collect()
}

pub(super) fn io_turn_source(session: &mut measurements::Session) -> measurements::turns::Source {
    let state = session.state::<State>();
    let state = state.borrow();
    if let Some(capture) = state.cgroup_io_capture.as_ref() {
        return capture.turn_source(
            state.cgroup_io_scope.unwrap_or("unknown"),
            "verified-cgroup-v2-io",
            false,
        );
    }
    if state.isolated {
        return measurements::turns::Source {
            reason: Some("guest direct process-tree I/O intervals are unavailable; host launch-relay samples are excluded".into()),
            ..Default::default()
        };
    }
    let samples = state.io_samples.as_deref().unwrap_or_default();
    measurements::turns::Source {
        source: "direct-procfs-process-tree".into(),
        scope: "verified-agent-process-tree".into(),
        clock_domain: state.clock_domain.clone(),
        intervals_observed: samples.len(),
        events_observed: None,
        classification: None,
        reason: state.io_reason.clone(),
    }
}

pub(super) fn lifecycle(session: &mut measurements::Session, event: LifecycleEvent) {
    if event == LifecycleEvent::AgentExecuteBegin {
        activate_cgroup_io(session);
        activate_direct_io(session);
    }
    if matches!(
        event,
        LifecycleEvent::AgentExecuteEnd | LifecycleEvent::RunFailed
    ) {
        settle(session);
    }
}

/// Start the direct sampler only after cgroup-v2 capture proved unavailable.
/// The fallback starts at the agent execution boundary, which is the earliest
/// interval that can be associated with an adapter turn.
fn activate_direct_io(session: &mut measurements::Session) {
    let enabled = {
        let state = session.state::<State>();
        let state = state.borrow();
        state.io_enabled
            && state.cgroup_io_sampler.is_none()
            && state.cgroup_io_capture.is_none()
            && state.io_sampler.is_none()
            && state.io_samples.is_none()
    };
    if !enabled {
        return;
    }
    let root = session.measurement_target();
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    state.io_sampler = root
        .and_then(|root| SeriesSampler::start_io(root, measurements::measurement_interval_ms()));
    if state.io_sampler.is_none() {
        state.io_reason = Some("cannot start direct /proc I/O process-tree sampler".into());
    }
}

pub(super) fn write_cpu(session: &mut measurements::Session) -> Result<(), String> {
    settle(session);
    let state = session.state::<State>();
    let state = state.borrow();
    if !state.cpu_enabled {
        return Ok(());
    }
    let (metrics, series, timestamps) = state
        .imported_cpu
        .as_ref()
        .map(cpu_capture_values)
        .or_else(|| {
            state.samples.as_deref().and_then(|samples| {
                session
                    .clock_ticks_per_second()
                    .map(|hz| cpu_values(samples, hz))
            })
        })
        .unwrap_or_default();
    write_result(
        session,
        "mpstat",
        ResultData {
            source: "direct-procfs-process-tree",
            scope: "verified-agent-process-tree",
            reason: state.reason.clone(),
            metrics,
            series,
            timestamps,
            unavailable: BTreeMap::new(),
        },
    )
}

pub(super) fn write_io(session: &mut measurements::Session) -> Result<(), String> {
    settle(session);
    let state = session.state::<State>();
    let state = state.borrow();
    if !state.io_enabled {
        return Ok(());
    }
    let mut result = if let Some(capture) = state.cgroup_io_capture.as_ref() {
        let cgroup = super::kernel_pressure::capture::io_throughput(capture);
        let mut unavailable = cgroup.unavailable;
        unavailable.insert(
            "process.io.cancelled_write_kib_per_s".into(),
            "verified cgroup-v2 io.stat does not expose cancelled-write bytes".into(),
        );
        unavailable.insert(
            "process.io.delay_ticks".into(),
            "verified cgroup-v2 io.stat does not expose per-task I/O delay ticks".into(),
        );
        ResultData {
            source: "verified-cgroup-v2-io",
            scope: state
                .cgroup_io_scope
                .unwrap_or("verified-cgroup-v2-execution"),
            reason: state.cgroup_io_reason.clone(),
            metrics: cgroup.metrics,
            series: cgroup.series,
            timestamps: cgroup.timestamps,
            unavailable,
        }
    } else {
        let (metrics, series, timestamps) = state
            .io_samples
            .as_deref()
            .map(|samples| io_values(samples, state.task_delayacct_enabled))
            .unwrap_or_default();
        ResultData {
            source: "direct-procfs-process-tree",
            scope: "verified-agent-process-tree",
            reason: state.io_reason.clone(),
            metrics,
            series,
            timestamps,
            unavailable: BTreeMap::new(),
        }
    };
    if result.source == "direct-procfs-process-tree" && !state.task_delayacct_enabled {
        let delayacct_reason = "kernel.task_delayacct is disabled or unreadable; process.io.delay_ticks is unavailable. Run `asb init --configure-host` and approve kernel.task_delayacct=1 before the next benchmark.";
        match &mut result.reason {
            Some(reason) => {
                reason.push(' ');
                reason.push_str(delayacct_reason);
            }
            None => result.reason = Some(delayacct_reason.into()),
        }
    }
    write_result(session, "iostat", result)
}

fn activate_cgroup_io(session: &mut measurements::Session) {
    let enabled = {
        let state = session.state::<State>();
        let state = state.borrow();
        state.io_enabled && state.cgroup_io_sampler.is_none() && state.cgroup_io_capture.is_none()
    };
    if !enabled {
        return;
    }
    let Some(scope) = super::cpu_accounting::pressure_scope(session) else {
        return;
    };
    let (path, scope) = match scope {
        super::cpu_accounting::PressureScope::ExclusiveAgent(path) => {
            (path, "exclusive-agent-process-tree")
        }
        super::cpu_accounting::PressureScope::OwnedContainer(path) => {
            (path, "owned-container-execution")
        }
    };
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    match super::kernel_pressure::capture::Sampler::start(
        path,
        measurements::measurement_interval_ms(),
    ) {
        Ok(sampler) => {
            state.cgroup_io_sampler = Some(sampler);
            state.cgroup_io_scope = Some(scope);
        }
        Err(reason) => state.cgroup_io_reason = Some(reason),
    }
}

/// Finalization can be reached without an execution-end lifecycle event when
/// an adapter fails early. Settle here too so the other shared collector sees
/// the same bounded sample set and the sampling thread is never left behind.
fn settle(session: &mut measurements::Session) {
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    if let Some(sampler) = state.sampler.take() {
        state.samples = sampler.stop();
        if state.samples.is_none() {
            state.reason = Some("direct /proc sampler did not settle".into());
        }
    }
    if let Some(sampler) = state.io_sampler.take() {
        state.io_samples = sampler.stop();
        if state.io_samples.is_none() {
            state.io_reason = Some("direct /proc I/O sampler did not settle".into());
        }
    }
    if let Some(sampler) = state.cgroup_io_sampler.take() {
        match sampler.stop() {
            Ok(capture) => state.cgroup_io_capture = Some(capture),
            Err(reason) => state.cgroup_io_reason = Some(reason),
        }
    }
}

type Values = (
    BTreeMap<String, f64>,
    BTreeMap<String, Vec<f64>>,
    BTreeMap<String, Vec<f64>>,
);

struct ResultData {
    source: &'static str,
    scope: &'static str,
    reason: Option<String>,
    metrics: BTreeMap<String, f64>,
    series: BTreeMap<String, Vec<f64>>,
    timestamps: BTreeMap<String, Vec<f64>>,
    unavailable: BTreeMap<String, String>,
}

fn cpu_values(samples: &[TimedSample], ticks_per_second: u64) -> Values {
    values(samples, |sample, seconds| {
        let scale = 100.0 / ticks_per_second as f64 / seconds;
        [
            ("process.cpu.user_pct", sample.user_ticks as f64 * scale),
            ("process.cpu.system_pct", sample.system_ticks as f64 * scale),
            (
                "process.cpu.total_pct",
                (sample.user_ticks + sample.system_ticks) as f64 * scale,
            ),
        ]
    })
}

fn cpu_capture_values(capture: &TurnCpuCapture) -> Values {
    let mut series: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut timestamps: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let origin = capture
        .intervals
        .first()
        .map_or(0, |sample| sample.start_ns);
    for sample in &capture.intervals {
        let milliseconds = (sample.end_ns - sample.start_ns) as f64 / 1e6;
        for (name, value) in [
            ("process.cpu.user_pct", sample.user_ms),
            ("process.cpu.system_pct", sample.system_ms),
            ("process.cpu.total_pct", sample.user_ms + sample.system_ms),
        ] {
            series
                .entry(name.into())
                .or_default()
                .push(value / milliseconds * 100.0);
            timestamps
                .entry(name.into())
                .or_default()
                .push((sample.end_ns - origin) as f64 / 1e6);
        }
    }
    let metrics = series
        .iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(key, values)| {
            (
                key.clone(),
                values.iter().sum::<f64>() / values.len() as f64,
            )
        })
        .collect();
    (metrics, series, timestamps)
}

fn io_values(samples: &[TimedSample], task_delayacct_enabled: bool) -> Values {
    let mut result = values(samples, |sample, seconds| {
        [
            (
                "process.io.read_kib_per_s",
                sample.read_bytes as f64 / 1024.0 / seconds,
            ),
            (
                "process.io.write_kib_per_s",
                sample.write_bytes as f64 / 1024.0 / seconds,
            ),
            (
                "process.io.cancelled_write_kib_per_s",
                sample.cancelled_write_bytes as f64 / 1024.0 / seconds,
            ),
        ]
    });
    if task_delayacct_enabled {
        let (metrics, series, timestamps) = values(samples, |sample, _| {
            [("process.io.delay_ticks", sample.io_delay_ticks as f64)]
        });
        result.0.extend(metrics);
        result.1.extend(series);
        result.2.extend(timestamps);
    }
    result
}

fn values<const N: usize>(
    samples: &[TimedSample],
    fields: impl Fn(Sample, f64) -> [(&'static str, f64); N],
) -> Values {
    let mut series = BTreeMap::new();
    let mut timestamps = BTreeMap::new();
    let mut totals = BTreeMap::<String, (f64, usize)>::new();
    let mut previous = Duration::ZERO;
    for sample in samples {
        let seconds = sample.elapsed.saturating_sub(previous).as_secs_f64();
        previous = sample.elapsed;
        if seconds <= f64::EPSILON {
            continue;
        }
        for (name, value) in fields(sample.delta, seconds) {
            series
                .entry(name.into())
                .or_insert_with(Vec::new)
                .push(value);
            timestamps
                .entry(name.into())
                .or_insert_with(Vec::new)
                .push(sample.elapsed.as_secs_f64() * 1_000.0);
            let entry = totals.entry(name.into()).or_default();
            entry.0 += value;
            entry.1 += 1;
        }
    }
    let metrics = totals
        .into_iter()
        .filter_map(|(name, (sum, count))| (count > 0).then_some((name, sum / count as f64)))
        .collect();
    (metrics, series, timestamps)
}

fn write_result(
    session: &measurements::Session,
    collector: &str,
    result: ResultData,
) -> Result<(), String> {
    measurements::write_json(
        &session.dir.join(format!("{collector}.json")),
        &serde_json::json!({
            "schema_version": 1,
            "collector": collector,
            "status": if result.metrics.is_empty() { "unavailable" } else if result.unavailable.is_empty() { "completed" } else { "partial" },
            "source": result.source,
            "scope": result.scope,
            "reason": result.reason,
            "metrics": result.metrics,
            "series": result.series,
            "series_timestamps": result.timestamps,
            "series_timestamp_unit": "milliseconds",
            "unavailable": result.unavailable,
        }),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn turn_cpu_uses_guest_intervals_and_never_the_isolated_host_relay() {
        use super::*;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/turn-cpu-tests")
            .join(crate::tools::runtime::unique_id());
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let boundaries: measurements::turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"total_turns":2,"turn_end_events":2,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":20,"end_ns":40}]
        })).unwrap();
        // Even plausible same-clock host samples cannot establish guest scope.
        session.state::<State>().borrow_mut().clock_domain = Some("a".repeat(64));
        session.state::<State>().borrow_mut().samples = Some(vec![TimedSample {
            elapsed: Duration::from_secs(1),
            delta: Sample {
                user_ticks: 99,
                ..Default::default()
            },
            interval_ns: Some((11, 18)),
            current_read_start_ns: Some(17),
        }]);
        isolate(&mut session);
        assert!(turn_observations(&mut session, &boundaries).is_empty());
        let capture: TurnCpuCapture = serde_json::from_value(serde_json::json!({
            "clock_domain":"a".repeat(64),"intervals":[
                {"start_ns":11,"current_read_start_ns":17,"end_ns":18,"user_ms":2.0,"system_ms":1.0,"scheduler_wait_ms":0.0,"io_wait_ms":null},
                {"start_ns":17,"current_read_start_ns":21,"end_ns":22,"user_ms":100.0,"system_ms":100.0,"scheduler_wait_ms":100.0,"io_wait_ms":100.0},
                {"start_ns":21,"current_read_start_ns":34,"end_ns":35,"user_ms":3.0,"system_ms":0.0,"scheduler_wait_ms":0.0,"io_wait_ms":4.0}
            ]
        })).unwrap();
        import_turn_cpu(&mut session, capture.clone()).unwrap();
        let observations = turn_observations(&mut session, &boundaries);
        assert_eq!(observations.len(), 7);
        assert_eq!(
            observations
                .iter()
                .filter(|o| o.metric == "cpu_user_ms")
                .map(|o| o.value)
                .sum::<f64>(),
            5.0
        );
        assert_eq!(
            observations
                .iter()
                .filter(|o| o.metric == "io_wait_ms")
                .count(),
            1
        );
        let mut wrong = capture.clone();
        wrong.clock_domain = Some("b".repeat(64));
        import_turn_cpu(&mut session, wrong).unwrap();
        assert!(turn_observations(&mut session, &boundaries).is_empty());
        let mut duplicate = capture.clone();
        duplicate.intervals[1] = duplicate.intervals[0].clone();
        assert!(import_turn_cpu(&mut session, duplicate).is_err());
        let mut unlinked = capture.clone();
        unlinked.intervals[1].start_ns = 16;
        assert!(import_turn_cpu(&mut session, unlinked).is_err());
        let mut malformed = capture;
        malformed.intervals[0].end_ns = 0;
        assert!(import_turn_cpu(&mut session, malformed).is_err());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn turn_cpu_retention_discloses_discarded_tail_intervals() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/turn-cpu-tests")
            .join(crate::tools::runtime::unique_id());
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.state::<State>().borrow_mut().samples = Some(
            (0..5000)
                .map(|i| TimedSample {
                    elapsed: Duration::from_secs(i + 1),
                    delta: Sample::default(),
                    interval_ns: Some((10 + 2 * i, 13 + 2 * i)),
                    current_read_start_ns: Some(12 + 2 * i),
                })
                .collect(),
        );
        session.state::<State>().borrow_mut().clock_domain = Some("a".repeat(64));
        let capture = export_turn_cpu(&mut session);
        assert_eq!(capture.intervals.len(), 4096);
        assert_eq!(capture.intervals_observed, Some(5000));
        import_turn_cpu(&mut session, capture).unwrap();
        assert_eq!(turn_source(&mut session).intervals_observed, 5000);
        assert!(
            turn_source(&mut session)
                .reason
                .unwrap()
                .contains("discarded tail")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }
    use super::*;
    use crate::collectors::CollectorAdapter;
    use crate::measurements::Session;
    use std::fs;

    fn sample(seconds: u64, delta: Sample) -> TimedSample {
        TimedSample {
            elapsed: Duration::from_secs(seconds),
            delta,
            interval_ns: None,
            current_read_start_ns: None,
        }
    }

    #[test]
    fn direct_proc_cpu_samples_publish_rates_and_timestamps() {
        let (metrics, series, timestamps) = cpu_values(
            &[sample(
                2,
                Sample {
                    user_ticks: 100,
                    system_ticks: 50,
                    ..Sample::default()
                },
            )],
            100,
        );
        assert_eq!(metrics["process.cpu.user_pct"], 50.0);
        assert_eq!(metrics["process.cpu.system_pct"], 25.0);
        assert_eq!(metrics["process.cpu.total_pct"], 75.0);
        assert_eq!(series["process.cpu.total_pct"], vec![75.0]);
        assert_eq!(timestamps["process.cpu.total_pct"], vec![2_000.0]);
    }

    #[test]
    fn direct_proc_io_samples_publish_throughput_and_delay() {
        let (metrics, series, timestamps) = io_values(
            &[sample(
                2,
                Sample {
                    read_bytes: 2_048,
                    write_bytes: 1_024,
                    cancelled_write_bytes: 512,
                    io_delay_ticks: 7,
                    ..Sample::default()
                },
            )],
            true,
        );
        assert_eq!(metrics["process.io.read_kib_per_s"], 1.0);
        assert_eq!(metrics["process.io.write_kib_per_s"], 0.5);
        assert_eq!(metrics["process.io.cancelled_write_kib_per_s"], 0.25);
        assert_eq!(metrics["process.io.delay_ticks"], 7.0);
        assert_eq!(series["process.io.delay_ticks"], vec![7.0]);
        assert_eq!(timestamps["process.io.delay_ticks"], vec![2_000.0]);
    }

    #[test]
    fn disabled_task_delayacct_omits_iostat_delay_ticks() {
        let (metrics, series, timestamps) = io_values(
            &[sample(
                2,
                Sample {
                    read_bytes: 2_048,
                    io_delay_ticks: 7,
                    ..Sample::default()
                },
            )],
            false,
        );
        assert_eq!(metrics["process.io.read_kib_per_s"], 1.0);
        assert!(!metrics.contains_key("process.io.delay_ticks"));
        assert!(!series.contains_key("process.io.delay_ticks"));
        assert!(!timestamps.contains_key("process.io.delay_ticks"));
    }

    #[test]
    fn direct_proc_io_turns_require_a_complete_same_clock_interval() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-iostat-turn-").unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        let boundaries: measurements::turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"total_turns":2,"turn_end_events":2,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":20,"end_ns":40}]
        }))
        .unwrap();
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.clock_domain = Some("a".repeat(64));
            state.io_samples = Some(vec![
                TimedSample {
                    elapsed: Duration::from_secs(1),
                    delta: Sample {
                        read_bytes: 1_024,
                        write_bytes: 2_048,
                        cancelled_write_bytes: 512,
                        ..Sample::default()
                    },
                    interval_ns: Some((11, 18)),
                    current_read_start_ns: Some(17),
                },
                TimedSample {
                    elapsed: Duration::from_secs(2),
                    delta: Sample {
                        read_bytes: 8_192,
                        ..Sample::default()
                    },
                    interval_ns: Some((19, 22)),
                    current_read_start_ns: Some(21),
                },
            ]);
        }
        let observations = io_turn_observations(&mut session, &boundaries);
        assert_eq!(observations.len(), 3);
        assert!(observations.iter().all(|observation| observation.turn == 1));
        assert_eq!(
            observations
                .iter()
                .find(|observation| observation.metric == "io_write_bytes")
                .unwrap()
                .value,
            2_048.0
        );
        assert!(
            observations
                .iter()
                .all(|observation| observation.unit == measurements::turns::Unit::Bytes)
        );
        let mut wrong_clock = boundaries.clone();
        wrong_clock.clock_domain = "b".repeat(64);
        assert!(io_turn_observations(&mut session, &wrong_clock).is_empty());
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn direct_proc_io_never_uses_cpu_only_default_bytes() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-iostat-empty-").unwrap();
        let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.io_enabled = true;
            state.samples = Some(vec![sample(
                1,
                Sample {
                    user_ticks: 100,
                    ..Sample::default()
                },
            )]);
        }
        write_io(&mut session).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("iostat.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "unavailable");
        assert!(report["metrics"].as_object().unwrap().is_empty());
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn iostat_publishes_verified_cgroup_throughput_without_process_zeroes() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-iostat-").unwrap();
        let cgroup = root.join("cgroup");
        fs::create_dir(&cgroup).unwrap();
        fs::write(
            cgroup.join("io.stat"),
            "8:0 rbytes=1024 wbytes=2048 rios=1 wios=2\n",
        )
        .unwrap();
        let sampler =
            super::super::kernel_pressure::capture::Sampler::start(cgroup, 60_000).unwrap();
        fs::write(
            root.join("cgroup/io.stat"),
            "8:0 rbytes=3072 wbytes=10240 rios=4 wios=6\n",
        )
        .unwrap();
        let capture = sampler.stop().unwrap();
        let selected = ["iostat".into()];
        let mut session = Session::start_with_collectors(&root, &selected, None).unwrap();
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.io_enabled = true;
            state.cgroup_io_capture = Some(capture);
            state.cgroup_io_scope = Some("owned-container-execution");
        }
        write_io(&mut session).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("iostat.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "partial");
        assert_eq!(report["source"], "verified-cgroup-v2-io");
        assert_eq!(report["scope"], "owned-container-execution");
        assert!(
            report["metrics"]["container.io.read_kib_per_s"]
                .as_f64()
                .is_some_and(|value| value > 0.0)
        );
        assert!(
            report["metrics"]["container.io.write_kib_per_s"]
                .as_f64()
                .is_some_and(|value| value > 0.0)
        );
        assert!(report["metrics"].get("process.io.read_kib_per_s").is_none());
        assert!(
            report["unavailable"]["process.io.cancelled_write_kib_per_s"]
                .as_str()
                .unwrap()
                .contains("does not expose")
        );
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_direct_sampler_publishes_cpu_and_io_results() {
        let dir = std::env::temp_dir().join(format!(
            "asb-direct-procfs-{}",
            crate::tools::runtime::unique_id()
        ));
        let selected = ["mpstat".into(), "iostat".into()];
        let mut session = Session::start_with_collectors(&dir, &selected, None).unwrap();
        session.attach_pid(std::process::id()).unwrap();
        session.event(LifecycleEvent::AgentExecuteBegin).unwrap();
        fs::write(dir.join("direct-procfs-io.bin"), vec![0_u8; 4_096]).unwrap();
        session.event(LifecycleEvent::AgentExecuteEnd).unwrap();
        super::super::mpstat::ADAPTER.finish(&mut session).unwrap();
        super::super::iostat::ADAPTER.finish(&mut session).unwrap();
        for collector in ["mpstat", "iostat"] {
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join(format!("{collector}.json"))).unwrap())
                    .unwrap();
            assert_eq!(report["status"], "completed");
            assert_eq!(report["source"], "direct-procfs-process-tree");
            assert!(
                report["metrics"]
                    .as_object()
                    .is_some_and(|metrics| !metrics.is_empty())
            );
            assert!(report["series_timestamps"].is_object());
            if collector == "iostat" {
                assert!(
                    report["metrics"]["process.io.write_kib_per_s"]
                        .as_f64()
                        .is_some_and(|value| value.is_finite() && value >= 0.0)
                );
            }
        }
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }
}
