//! Pressure observations from the CPU collector's exclusive agent-tree leaf.
//! A whole-container or host PSI file is never an isolation fallback.
pub(crate) mod capture;
#[cfg(test)]
mod tests;

use crate::collectors::{CollectorAdapter, LifecycleEvent, ReportCommand, TargetScope};
use crate::measurements::{self, Session};
use capture::{Capture, Sampler};

pub(super) struct KernelPressure;
pub(super) static ADAPTER: KernelPressure = KernelPressure;

#[derive(Default)]
struct State {
    enabled: bool,
    sampler: Option<Sampler>,
    capture: Option<Capture>,
    reason: Option<String>,
    execution_ended: bool,
    execution_begun: bool,
    target: Option<measurements::ProcessIdentity>,
    scope: PressureScope,
}

#[derive(Clone, Copy, Default)]
enum PressureScope {
    #[default]
    AgentProcessTree,
    OwnedContainerExecution,
}

const MAX_PRESSURE_INTERVAL_MS: u64 = 60_000;

// Keep the pressure sampler on the same bounded, user-configured cadence as
// the other time-series collectors.  A separate one-second cap made the
// documented 100--60000 ms setting ineffective for this collector and can
// materially perturb high-concurrency measurements.
fn pressure_interval_ms(configured_interval_ms: u64) -> u64 {
    configured_interval_ms.clamp(100, MAX_PRESSURE_INTERVAL_MS)
}

impl PressureScope {
    fn scope(self) -> &'static str {
        match self {
            Self::AgentProcessTree => "agent-process-tree",
            Self::OwnedContainerExecution => "owned-container-execution",
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::AgentProcessTree => "exclusive-owned-cgroup",
            Self::OwnedContainerExecution => "verified-owned-container-cgroup",
        }
    }
}

fn start_capture(session: &mut Session) {
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    if !state.enabled || !state.execution_begun || state.execution_ended || state.sampler.is_some()
    {
        return;
    }
    state.reason = Some("No verified agent or owned-container cgroup is available; host pressure is excluded. Use a delegated native cgroup-v2 scope for agent pressure measurements.".into());
    state.target = session.measurement_target().filter(|root| root.matches());
    if state.target.is_some()
        && let Some(scope) = super::cpu_accounting::pressure_scope(session)
    {
        let (path, scope) = match scope {
            super::cpu_accounting::PressureScope::ExclusiveAgent(path) => {
                (path, PressureScope::AgentProcessTree)
            }
            super::cpu_accounting::PressureScope::OwnedContainer(path) => {
                (path, PressureScope::OwnedContainerExecution)
            }
        };
        match Sampler::start(
            path,
            pressure_interval_ms(measurements::measurement_interval_ms()),
        ) {
            Ok(sampler) => {
                state.sampler = Some(sampler);
                state.reason = None;
                state.scope = scope;
            }
            Err(reason) => state.reason = Some(reason),
        }
    }
}

impl CollectorAdapter for KernelPressure {
    fn turn_source(&self, session: &mut Session) -> measurements::turns::Source {
        let state = session.state::<State>();
        let state = state.borrow();
        state
            .capture
            .as_ref()
            .map(|capture| capture.turn_source(state.scope.scope(), state.scope.source(), true))
            .unwrap_or_else(|| measurements::turns::Source {
                scope: state.scope.scope().into(),
                source: state.scope.source().into(),
                reason: state
                    .reason
                    .clone()
                    .or(Some("no settled pressure capture".into())),
                ..Default::default()
            })
    }
    fn turn_observations(
        &self,
        session: &mut Session,
        boundaries: &measurements::turns::Boundaries,
    ) -> Vec<measurements::turns::Observation> {
        session
            .state::<State>()
            .borrow()
            .capture
            .as_ref()
            .map(|capture| capture.turn_observations(boundaries))
            .unwrap_or_default()
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "read <verified-cgroup>/{cpu,memory,io}.pressure every <interval-ms>",
            scope: "exclusive agent cgroup or verified execution container",
        }
    }
    fn series_timestamp_unit(&self) -> crate::collectors::TimeUnit {
        crate::collectors::TimeUnit::Seconds
    }
    fn id(&self) -> &'static str {
        "kernel-pressure"
    }
    fn description(&self) -> &'static str {
        "agent-only CPU, memory and I/O pressure time series"
    }
    fn target_scope(&self, _: &str) -> TargetScope {
        TargetScope::AgentProcess
    }
    fn dependencies(&self) -> &'static [&'static str] {
        &["cpu-accounting"]
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn estimated_disk_mib(&self) -> u64 {
        16
    }
    fn configure(&self, session: &mut Session, selected: &[String]) -> Result<(), String> {
        session.state::<State>().borrow_mut().enabled =
            crate::collectors::selected_or_environment(self.id(), selected);
        Ok(())
    }
    fn attach_pid(&self, session: &mut Session, _: u32) -> Result<(), String> {
        // Ordinary native execution emits begin before spawn; cohort execution
        // emits it after attachment. Capture needs both boundaries, in either order.
        start_capture(session);
        Ok(())
    }
    fn lifecycle_event(&self, session: &mut Session, event: LifecycleEvent) -> Result<(), String> {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if !state.enabled {
            return Ok(());
        }
        match event {
            LifecycleEvent::AgentExecuteBegin => {
                if state.execution_begun || state.execution_ended {
                    return Err("kernel-pressure received a repeated execution boundary".into());
                }
                state.execution_begun = true;
            }
            LifecycleEvent::AgentExecuteEnd | LifecycleEvent::RunFailed => {
                state.execution_ended = true;
                if let Some(sampler) = state.sampler.take() {
                    match sampler.stop() {
                        Ok(capture) => state.capture = Some(capture),
                        Err(reason) => state.reason = Some(reason),
                    }
                }
            }
            _ => {}
        }
        drop(state);
        if event == LifecycleEvent::AgentExecuteBegin {
            start_capture(session);
        }
        Ok(())
    }
    fn finish(&self, session: &mut Session) -> Result<(), String> {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if !state.enabled {
            return Ok(());
        }
        // Finalization is not an execution boundary: never include grading if
        // the caller failed to dispatch AgentExecuteEnd/RunFailed.
        if let Some(sampler) = state.sampler.take() {
            drop(sampler);
            state.capture = None;
            state.reason =
                Some("Agent execution end was not observed; pressure capture is incomplete".into());
        }
        let (mut report, mut summary) =
            capture::report(state.capture.as_ref(), state.reason.as_deref(), state.scope);
        let target = state.target.map(
            |root| serde_json::json!({"pid":root.pid,"start_time_ticks":root.start_time_ticks}),
        );
        report["target"] = serde_json::json!(target);
        summary["target"] = serde_json::json!(target);
        measurements::write_json(&session.dir.join("kernel-pressure.json"), &report)?;
        measurements::write_json(&session.dir.join("kernel-pressure-summary.json"), &summary)
    }
}
