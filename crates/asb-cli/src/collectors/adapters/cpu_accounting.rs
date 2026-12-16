//! Optional accounting in an exclusive, delegated cgroup-v2 leaf. The process
//! gate is moved before it starts the agent; all descendants inherit the leaf.
use crate::collectors::adapters::process_accounting::Sampler;
use crate::collectors::{CollectorAdapter, LifecycleEvent, PreflightContext, ReportCommand};
use crate::measurements::{self, Session};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) struct CpuAccounting;
pub(super) static ADAPTER: CpuAccounting = CpuAccounting;

#[derive(Default)]
struct State {
    selected: bool,
    leaf: Option<Leaf>,
    reason: Option<String>,
    isolated: bool,
    external: Option<ExternalCounter>,
    external_reason: Option<String>,
    fallback_sampler: Option<Sampler>,
    task_delayacct_enabled: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct NamespaceSample {
    schema_version: u8,
    cpu_user_ms: Option<f64>,
    cpu_system_ms: Option<f64>,
    io_wait_ms: Option<f64>,
    scheduler_wait_ms: Option<f64>,
    #[serde(default)]
    turn_cpu: Option<super::pidstat::TurnCpuCapture>,
}

struct ExternalCounter {
    path: PathBuf,
    initial: (u64, u64),
    final_delta: Option<(u64, u64)>,
}

/// A pressure-accounting scope whose ownership was established by the workload
/// adapter.  Docker execution containers are narrower than the host but can
/// include the workload relay, so callers must publish that distinction.
pub(super) enum PressureScope {
    /// ASB created a leaf containing only the stopped agent gate and descendants.
    ExclusiveAgent(PathBuf),
    /// The verified, ASB-owned Docker execution container.
    OwnedContainer(PathBuf),
}

impl ExternalCounter {
    fn finish(&mut self) -> Result<(), String> {
        self.final_delta = None;
        let final_value = read_cpu_stat(&self.path.join("cpu.stat"))?;
        self.final_delta = Some((
            final_value
                .0
                .checked_sub(self.initial.0)
                .ok_or("container CPU counter decreased")?,
            final_value
                .1
                .checked_sub(self.initial.1)
                .ok_or("container CPU counter decreased")?,
        ));
        Ok(())
    }
}

struct Leaf {
    path: PathBuf,
}

/// Return the narrowest verified cgroup available for pressure collection.
///
/// This intentionally never returns a host or arbitrary parent cgroup.  A
/// Docker container is reported distinctly because it can include container
/// runtime helpers in addition to the agent process tree.
pub(super) fn pressure_scope(session: &mut Session) -> Option<PressureScope> {
    let state = session.state::<State>();
    let state = state.borrow();
    if let Some(leaf) = state.leaf.as_ref() {
        return Some(PressureScope::ExclusiveAgent(leaf.path.clone()));
    }
    state
        .isolated
        .then(|| state.external.as_ref().map(|counter| counter.path.clone()))
        .flatten()
        .map(PressureScope::OwnedContainer)
}

impl Drop for Leaf {
    fn drop(&mut self) {
        // Never delete recursively, kill tasks, or move a surviving process.
        let _ = fs::remove_dir(&self.path);
    }
}

impl CollectorAdapter for CpuAccounting {
    fn turn_source(&self, session: &mut Session) -> measurements::turns::Source {
        super::pidstat::turn_source(session)
    }
    fn turn_observations(
        &self,
        session: &mut Session,
        boundaries: &measurements::turns::Boundaries,
    ) -> Vec<measurements::turns::Observation> {
        super::pidstat::turn_observations(session, boundaries)
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "read <exclusive-cgroup>/{cpu.stat,memory.current,memory.peak}",
            scope: "ASB-owned agent cgroup or verified execution container",
        }
    }
    fn description(&self) -> &'static str {
        "process-tree CPU time and scheduler accounting"
    }
    fn prefers_execution_namespace(&self) -> bool {
        true
    }

    fn execution_namespace_requested(&self, session: &mut Session) -> bool {
        session.state::<State>().borrow().selected
    }

    fn export_execution_namespace_state(
        &self,
        session: &mut Session,
    ) -> Result<serde_json::Value, String> {
        let timing = session
            .component_timing("agent.execute")
            .cloned()
            .unwrap_or_default();
        serde_json::to_value(NamespaceSample {
            schema_version: 1,
            cpu_user_ms: timing.cpu_user_ms,
            cpu_system_ms: timing.cpu_system_ms,
            io_wait_ms: timing.io_wait_ms,
            scheduler_wait_ms: timing.scheduler_wait_ms,
            turn_cpu: Some(super::pidstat::export_turn_cpu(session)),
        })
        .map_err(|_| "cannot encode execution-namespace CPU accounting".into())
    }

    fn import_execution_namespace_state(
        &self,
        session: &mut Session,
        value: &serde_json::Value,
    ) -> Result<(), String> {
        let sample: NamespaceSample = serde_json::from_value(value.clone())
            .map_err(|_| "invalid execution-namespace CPU accounting")?;
        let finite_nonnegative =
            |value: Option<f64>| value.is_none_or(|number| number.is_finite() && number >= 0.0);
        if sample.schema_version != 1
            || !finite_nonnegative(sample.cpu_user_ms)
            || !finite_nonnegative(sample.cpu_system_ms)
            || !finite_nonnegative(sample.io_wait_ms)
            || !finite_nonnegative(sample.scheduler_wait_ms)
            || sample.cpu_user_ms.is_some() != sample.cpu_system_ms.is_some()
        {
            return Err("inconsistent execution-namespace CPU accounting".into());
        }
        if let Some(capture) = sample.turn_cpu {
            super::pidstat::import_turn_cpu(session, capture)?;
        }
        session.import_process_tree_accounting(
            sample.cpu_user_ms,
            sample.cpu_system_ms,
            sample.io_wait_ms,
            sample.scheduler_wait_ms,
        );
        Ok(())
    }
    fn target_scope(&self, backend: &str) -> crate::collectors::TargetScope {
        if backend == "local-docker" {
            crate::collectors::TargetScope::Container
        } else {
            crate::collectors::TargetScope::AgentProcess
        }
    }
    fn id(&self) -> &'static str {
        "cpu-accounting"
    }
    fn environment_flag(&self) -> Option<&'static str> {
        None
    }
    fn tool_id(&self) -> Option<&'static str> {
        None
    }
    fn requires_pid(&self) -> bool {
        true
    }

    fn configure(&self, session: &mut Session, selected: &[String]) -> Result<(), String> {
        session.state::<State>().borrow_mut().selected =
            crate::collectors::selected_or_environment(self.id(), selected);
        Ok(())
    }
    fn preflight(&self, _: &mut PreflightContext<'_>) -> Result<(), String> {
        Ok(())
    }

    #[cfg(any(target_os = "linux", test))]
    fn host_settings(&self) -> &'static [(&'static str, &'static str, &'static str)] {
        &[(
            "kernel.task_delayacct",
            "1",
            "process-tree block-I/O wait accounting",
        )]
    }

    fn attach_pid(&self, session: &mut Session, pid: u32) -> Result<(), String> {
        session
            .state::<super::pidstat::State>()
            .borrow_mut()
            .cpu_enabled = true;
        super::pidstat::activate(session, pid);
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        match attach(pid, session.cgroup_parent(), session.measurement_guardian()) {
            Ok(leaf) => state.leaf = Some(leaf),
            Err(reason) => state.reason = Some(reason),
        }
        start_fallback_sampler(session, &mut state, pid);
        Ok(())
    }

    fn finish(&self, session: &mut Session) -> Result<(), String> {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        stop_fallback_sampler(session, &mut state);
        let mut values = None;
        let mut source = "proc-sampling";
        let mut cleanup = "not_created";
        if let Some(leaf) = state.leaf.take() {
            let populated = fs::read_to_string(leaf.path.join("cgroup.events"))
                .is_ok_and(|text| text.lines().any(|line| line.trim() == "populated 0"));
            match read_cpu_stat(&leaf.path.join("cpu.stat")) {
                Ok(_) if !populated => {
                    state.reason = Some("agent accounting cgroup still has live tasks or unreadable membership; final CPU totals are unavailable".into());
                }
                Ok(cpu) => {
                    session.record_cpu_accounting(cpu.0, cpu.1, "cgroup-v2");
                    values = Some(cpu);
                    source = "cgroup-v2";
                }
                Err(error) => state.reason = Some(error),
            }
            cleanup = if fs::remove_dir(&leaf.path).is_ok() {
                "removed"
            } else {
                "retained_busy_or_inaccessible"
            };
        }
        if values.is_none()
            && let Some((user_ms, system_ms)) = session.sampled_cpu_accounting()
        {
            if state.isolated && user_ms == 0.0 && system_ms == 0.0 {
                session.suppress_unobserved_sampled_cpu();
                state.reason = Some("No agent-tree CPU activity was observed at the sampling resolution; CPU totals are unavailable, not zero. Container cgroup membership was preserved.".into());
            } else {
                values = Some(((user_ms * 1_000.0) as u64, (system_ms * 1_000.0) as u64));
            }
        }
        let container_values = state
            .external
            .as_ref()
            .and_then(|counter| counter.final_delta);
        let mut metrics = serde_json::Map::new();
        if let Some((user, system)) = values {
            metrics.insert(
                "cpu_user_ms".into(),
                serde_json::json!(user as f64 / 1000.0),
            );
            metrics.insert(
                "cpu_system_ms".into(),
                serde_json::json!(system as f64 / 1000.0),
            );
        }
        if let Some((user, system)) = container_values {
            metrics.insert(
                "container_cpu_user_ms".into(),
                serde_json::json!(user as f64 / 1000.0),
            );
            metrics.insert(
                "container_cpu_system_ms".into(),
                serde_json::json!(system as f64 / 1000.0),
            );
        }
        measurements::write_json(
            &session.dir.join("cpu-accounting.json"),
            &serde_json::json!({
                "schema_version": 1, "collector": "cpu-accounting",
                "status": if metrics.is_empty() { "unavailable" } else { "completed" },
                "source": if container_values.is_some() { "read-only-container-cgroup-and-optional-agent-sampling" } else { source },
                "reason": state.reason,
                "remediation": if source == "proc-sampling" && !state.isolated { Some("Run ASB inside a delegated cgroup-v2 scope or set ASB_CGROUP_PARENT to an existing writable delegated cgroup; process-tree sampling was used as the fallback.") } else { None },
                "cleanup": cleanup,
                "metrics": if metrics.is_empty() { serde_json::Value::Null } else { serde_json::Value::Object(metrics) },
                "container_scope": if state.isolated { Some("whole-owned-container-including-runtime-relay-and-background-services; not agent-only CPU") } else { None },
                "container_accounting_reason": state.external_reason,
            }),
        )
    }

    fn attach_isolated_pid(&self, session: &mut Session, _pid: u32) -> Result<(), String> {
        super::pidstat::isolate(session);
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        state.isolated = true;
        state.reason = Some("Container cgroup membership is preserved; agent-tree CPU accounting uses process sampling, which can miss short-lived processes. Container-wide counters must not be reported as agent-only CPU.".into());
        Ok(())
    }

    fn activate_isolated_pid(&self, session: &mut Session, pid: u32) -> Result<(), String> {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        match external_counter(pid) {
            Ok(counter) => state.external = Some(counter),
            Err(reason) => state.external_reason = Some(reason),
        }
        // The workload starts this collector in the guest execution namespace,
        // where the bound PID is the actual agent tree. Sampling the host-side
        // launch relay would publish a different scope.
        if !state.selected {
            start_fallback_sampler(session, &mut state, pid);
        }
        Ok(())
    }

    fn lifecycle_event(&self, session: &mut Session, event: LifecycleEvent) -> Result<(), String> {
        super::pidstat::lifecycle(session, event);
        if matches!(
            event,
            LifecycleEvent::AgentExecuteEnd | LifecycleEvent::RunFailed
        ) {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            if let Some(sample) = state.fallback_sampler.take().and_then(Sampler::stop) {
                session.record_process_tree_accounting(
                    sample.user_ticks,
                    sample.system_ticks,
                    state
                        .task_delayacct_enabled
                        .then_some(sample.io_delay_ticks),
                    sample.runqueue_ns,
                );
            }
            if let Some(counter) = state.external.as_mut()
                && let Err(reason) = counter.finish()
            {
                state.external_reason = Some(reason);
            }
        }
        Ok(())
    }
}

fn start_fallback_sampler(session: &Session, state: &mut State, pid: u32) {
    if state.fallback_sampler.is_none() {
        state.task_delayacct_enabled = super::process_accounting::task_delayacct_enabled();
        if !state.task_delayacct_enabled {
            append_reason(
                &mut state.reason,
                "kernel.task_delayacct is disabled or unreadable; process-tree I/O wait is unavailable. Run `asb init --configure-host` and approve kernel.task_delayacct=1 before the next benchmark.",
            );
        }
        state.fallback_sampler = session
            .measurement_target()
            .or_else(|| measurements::ProcessIdentity::read(pid))
            .and_then(|root| Sampler::start(root, measurements::measurement_interval_ms()));
    }
}

fn stop_fallback_sampler(session: &mut Session, state: &mut State) {
    if let Some(sample) = state.fallback_sampler.take().and_then(Sampler::stop) {
        session.record_process_tree_accounting(
            sample.user_ticks,
            sample.system_ticks,
            state
                .task_delayacct_enabled
                .then_some(sample.io_delay_ticks),
            sample.runqueue_ns,
        );
    }
}

fn append_reason(reason: &mut Option<String>, detail: &str) {
    match reason {
        Some(reason) if reason.contains(detail) => {}
        Some(reason) => {
            reason.push(' ');
            reason.push_str(detail);
        }
        None => *reason = Some(detail.into()),
    }
}

fn external_counter(pid: u32) -> Result<ExternalCounter, String> {
    // Identity/ownership was established by the execution adapter. This
    // adapter observes the existing membership, never cgroup.procs writes.
    let membership = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|error| format!("cannot read existing container cgroup: {error}"))?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or("container has no readable unified cgroup membership")?;
    if !relative.starts_with('/') || relative.split('/').any(|part| matches!(part, "." | "..")) {
        return Err("invalid existing container cgroup path".into());
    }
    let root = Path::new("/sys/fs/cgroup");
    let path = fs::canonicalize(root.join(relative.trim_start_matches('/')))
        .map_err(|error| format!("cannot resolve existing container cgroup: {error}"))?;
    if !path.starts_with(root) || path == root {
        return Err("container cgroup is not a distinct cgroup-v2 scope".into());
    }
    let initial = read_cpu_stat(&path.join("cpu.stat"))?;
    Ok(ExternalCounter {
        path,
        initial,
        final_delta: None,
    })
}

fn read_cpu_stat(path: &Path) -> Result<(u64, u64), String> {
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(4097).read_to_string(&mut text))
        .map_err(|e| format!("cannot read cgroup CPU accounting: {e}"))?;
    if text.len() > 4096 {
        return Err("cgroup CPU accounting exceeds 4096 bytes".into());
    }
    parse_cpu_stat(&text)
        .ok_or_else(|| "cgroup CPU accounting lacks valid user_usec/system_usec counters".into())
}

fn parse_cpu_stat(text: &str) -> Option<(u64, u64)> {
    let mut user = None;
    let mut system = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match fields.next()? {
            "user_usec" => {
                if user.is_some() {
                    return None;
                }
                user = Some(fields.next()?.parse().ok()?);
            }
            "system_usec" => {
                if system.is_some() {
                    return None;
                }
                system = Some(fields.next()?.parse().ok()?);
            }
            _ => {}
        }
    }
    Some((user?, system?))
}

fn attach(
    pid: u32,
    configured_parent: Option<&Path>,
    guardian: Option<measurements::ProcessIdentity>,
) -> Result<Leaf, String> {
    if !cfg!(target_os = "linux") {
        return Err("cgroup-v2 accounting requires Linux".into());
    }
    let root = Path::new("/sys/fs/cgroup");
    let parent = if let Some(parent) = configured_parent {
        parent.to_path_buf()
    } else if let Some(parent) = std::env::var_os("ASB_CGROUP_PARENT") {
        PathBuf::from(parent)
    } else {
        let membership = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or("no unified cgroup-v2 membership")?;
        root.join(relative.trim_start_matches('/'))
    };
    let parent =
        fs::canonicalize(parent).map_err(|e| format!("cannot resolve delegated cgroup: {e}"))?;
    if !parent.starts_with(root) || !parent.join("cgroup.controllers").is_file() {
        return Err(
            "ASB_CGROUP_PARENT must identify a cgroup-v2 directory under /sys/fs/cgroup".into(),
        );
    }
    // An unpaused process may already have escaped descendants. Only the
    // runner's direct, stopped gate child can establish complete accounting.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let status =
            fs::read_to_string(format!("/proc/{pid}/status")).map_err(|e| e.to_string())?;
        let ppid = status
            .lines()
            .find_map(|s| s.strip_prefix("PPid:"))
            .and_then(|s| s.trim().parse::<u32>().ok());
        let expected_parent = match guardian {
            Some(guardian) if guardian.matches() => guardian.pid,
            Some(_) => return Err("CPU accounting guardian generation changed".into()),
            None => std::process::id(),
        };
        if ppid != Some(expected_parent) {
            return Err(
                "CPU accounting requires the verified stopped agent under its owned parent".into(),
            );
        }
        if status
            .lines()
            .any(|s| s.starts_with("State:") && s.split_whitespace().nth(1) == Some("T"))
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err("CPU accounting gate was not stopped before agent execution".into());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let path = parent.join(format!("asb-{}-{pid}-{nonce}", std::process::id()));
    fs::create_dir(&path)
        .map_err(|e| format!("cannot create delegated CPU accounting cgroup: {e}"))?;
    let leaf = Leaf { path };
    if read_cpu_stat(&leaf.path.join("cpu.stat"))? != (0, 0) {
        return Err("new accounting cgroup is not empty".into());
    }
    OpenOptions::new()
        .write(true)
        .open(leaf.path.join("cgroup.procs"))
        .and_then(|mut file| file.write_all(format!("{pid}\n").as_bytes()))
        .map_err(|e| {
            format!("cannot attach the stopped agent gate to its accounting cgroup: {e}")
        })?;
    Ok(leaf)
}

#[cfg(test)]
#[path = "../../../tests/unit/cpu_accounting.rs"]
mod boundary_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_stat_rejects_missing_duplicate_and_invalid_counters() {
        assert_eq!(
            parse_cpu_stat("usage_usec 15\nuser_usec 12\nsystem_usec 3\n"),
            Some((12, 3))
        );
        assert_eq!(parse_cpu_stat("user_usec 0\nsystem_usec 0\n"), Some((0, 0)));
        for text in [
            "user_usec 10",
            "user_usec x\nsystem_usec 1",
            "user_usec 1\nuser_usec 2\nsystem_usec 3",
        ] {
            assert_eq!(parse_cpu_stat(text), None);
        }
    }

    #[test]
    fn disabled_task_delayacct_is_unavailable_not_zero() {
        let dir = std::env::temp_dir().join(
            crate::workloads::TaskIdentity::local("task-delayacct-disabled", None).attempt_id,
        );
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        session.record_process_tree_accounting(10, 5, None, 3);
        let timing = session.component_timing("agent.execute").unwrap();
        assert_eq!(timing.io_wait_ms, None);
        assert_eq!(timing.scheduler_wait_ms, Some(0.000_003));
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enabled_task_delayacct_retains_measured_zero() {
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("task-delayacct-enabled", None).attempt_id);
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        session.record_process_tree_accounting(10, 5, Some(0), 3);
        assert_eq!(
            session
                .component_timing("agent.execute")
                .unwrap()
                .io_wait_ms,
            Some(0.0)
        );
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exclusive_pressure_capture_accepts_both_native_boundary_orders_and_freezes_before_grading() {
        for begin_before_attach in [true, false] {
            let dir =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pressure-order-")
                    .unwrap();
            let leaf = dir.join("fixture-leaf");
            fs::create_dir(&leaf).unwrap();
            fs::write(leaf.join("memory.current"), "10").unwrap();
            let mut session =
                Session::start_with_collectors(&dir, &["kernel-pressure".into()], None).unwrap();
            if begin_before_attach {
                session.event(LifecycleEvent::AgentExecuteBegin).unwrap();
            }
            // Inject only the CPU owner's leaf; kernel-pressure still resolves
            // its scope through the real ownership API and attachment callbacks.
            session.state::<State>().borrow_mut().leaf = Some(Leaf { path: leaf.clone() });
            session.attach_pid(std::process::id()).unwrap();
            if !begin_before_attach {
                session.event(LifecycleEvent::AgentExecuteBegin).unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
            session.event(LifecycleEvent::AgentExecuteEnd).unwrap();
            fs::write(leaf.join("memory.current"), "999999").unwrap();
            super::super::kernel_pressure::ADAPTER
                .finish(&mut session)
                .unwrap();
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("kernel-pressure.json")).unwrap())
                    .unwrap();
            assert_eq!(
                report["status"], "partial",
                "begin_before_attach={begin_before_attach}"
            );
            assert_eq!(report["metrics"]["memory.current_bytes"], 10.0);
            assert_eq!(
                report["series"]["kernel-pressure.memory.current_bytes"][0],
                10.0
            );
            assert_eq!(report["target"]["pid"], std::process::id());
            drop(session);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn unavailable_accounting_keeps_sampled_values() {
        let dir = std::env::temp_dir().join(format!("asb-cgroup-fallback-{}", std::process::id()));
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        session.state::<State>().borrow_mut().reason = Some("fixture: no delegation".into());
        ADAPTER.finish(&mut session).unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("cpu-accounting.json")).unwrap()).unwrap();
        assert_eq!(json["status"], "unavailable");
        assert!(json["metrics"].is_null());
        assert_eq!(json["cleanup"], "not_created");
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn lifecycle_stops_fallback_sampler_without_waiting_for_its_interval() {
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("cpu-fallback-lifecycle", None).attempt_id);
        // A dedicated child prevents unrelated parallel tests' descendants from
        // entering the sampled tree and invalidating its initial snapshot.
        let child = ChildGuard(
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let mut session =
            Session::start_with_collectors(&dir, &["cpu-accounting".into()], None).unwrap();
        // The lifecycle test exercises fallback sampling, not cgroup setup.
        session.cgroup_parent = Some(dir.join("no-delegated-cgroup"));
        session.attach_pid(child.0.id()).unwrap();
        assert!(session.state::<State>().borrow().fallback_sampler.is_some());
        session.event(LifecycleEvent::AgentExecuteBegin).unwrap();
        session.event(LifecycleEvent::AgentExecuteEnd).unwrap();
        assert!(session.state::<State>().borrow().fallback_sampler.is_none());
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn isolated_binding_defers_fallback_sampling_without_creating_a_cgroup_leaf() {
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("isolated-cpu", None).attempt_id);
        let mut session = Session::start_with_collectors(&dir, &[], None).unwrap();
        let pid = std::process::id();
        // Binding must not move the target, create a cgroup, or begin the
        // fallback sampler before the workload proves effective release.
        ADAPTER.attach_isolated_pid(&mut session, pid).unwrap();
        assert!(session.state::<State>().borrow().leaf.is_none());
        assert!(session.state::<State>().borrow().fallback_sampler.is_none());
        ADAPTER.activate_isolated_pid(&mut session, pid).unwrap();
        assert!(session.state::<State>().borrow().fallback_sampler.is_some());
        ADAPTER
            .lifecycle_event(&mut session, LifecycleEvent::AgentExecuteEnd)
            .unwrap();
        ADAPTER.finish(&mut session).unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("cpu-accounting.json")).unwrap()).unwrap();
        assert_eq!(value["cleanup"], "not_created");
        assert!(value["remediation"].is_null());
        // Sampling can record short-lived local CPU activity on one host and
        // none on another. Both paths retain an unavailable diagnostic; the
        // isolation invariant is that no container cgroup was created.
        assert!(
            value["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty())
        );
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn isolated_execution_imports_guest_process_tree_accounting() {
        let dir = std::env::temp_dir().join(format!(
            "asb-cpu-namespace-import-{}",
            crate::workloads::TaskIdentity::local("cpu-namespace-import", None).attempt_id
        ));
        let selected = vec!["cpu-accounting".to_owned()];
        let mut host = Session::start_with_collectors(&dir, &selected, None).unwrap();
        assert!(ADAPTER.execution_namespace_requested(&mut host));
        ADAPTER
            .attach_isolated_pid(&mut host, std::process::id())
            .unwrap();
        ADAPTER
            .activate_isolated_pid(&mut host, std::process::id())
            .unwrap();
        assert!(host.state::<State>().borrow().fallback_sampler.is_none());

        ADAPTER
            .import_execution_namespace_state(
                &mut host,
                &serde_json::json!({
                    "schema_version": 1,
                    "cpu_user_ms": 12.5,
                    "cpu_system_ms": 3.25,
                    "io_wait_ms": 7.0,
                    "scheduler_wait_ms": 1.5,
                }),
            )
            .unwrap();
        let timing = host.component_timing("agent.execute").unwrap();
        assert_eq!(timing.cpu_user_ms, Some(12.5));
        assert_eq!(timing.cpu_system_ms, Some(3.25));
        assert_eq!(timing.io_wait_ms, Some(7.0));
        assert_eq!(timing.scheduler_wait_ms, Some(1.5));
        assert_eq!(
            timing.cpu_accounting_source.as_deref(),
            Some("proc-sampling-execution-namespace")
        );
        ADAPTER.finish(&mut host).unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("cpu-accounting.json")).unwrap()).unwrap();
        assert_eq!(value["metrics"]["cpu_user_ms"], 12.5);
        assert_eq!(value["metrics"]["cpu_system_ms"], 3.25);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn execution_namespace_accounting_rejects_inconsistent_values() {
        let dir = std::env::temp_dir().join(format!(
            "asb-cpu-namespace-invalid-{}",
            crate::workloads::TaskIdentity::local("cpu-namespace-invalid", None).attempt_id
        ));
        let selected = vec!["cpu-accounting".to_owned()];
        let mut host = Session::start_with_collectors(&dir, &selected, None).unwrap();
        for invalid in [
            serde_json::json!({"schema_version": 2, "cpu_user_ms": 1.0, "cpu_system_ms": 1.0, "io_wait_ms": 0.0, "scheduler_wait_ms": 0.0}),
            serde_json::json!({"schema_version": 1, "cpu_user_ms": 1.0, "cpu_system_ms": null, "io_wait_ms": 0.0, "scheduler_wait_ms": 0.0}),
            serde_json::json!({"schema_version": 1, "cpu_user_ms": 1.0, "cpu_system_ms": 1.0, "io_wait_ms": -1.0, "scheduler_wait_ms": 0.0}),
        ] {
            assert!(
                ADAPTER
                    .import_execution_namespace_state(&mut host, &invalid)
                    .is_err()
            );
        }
        drop(host);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn isolated_zero_namespace_sample_remains_unavailable() {
        let dir = std::env::temp_dir().join(format!(
            "asb-cpu-namespace-zero-{}",
            crate::workloads::TaskIdentity::local("cpu-namespace-zero", None).attempt_id
        ));
        let selected = vec!["cpu-accounting".to_owned()];
        let mut host = Session::start_with_collectors(&dir, &selected, None).unwrap();
        ADAPTER
            .attach_isolated_pid(&mut host, std::process::id())
            .unwrap();
        ADAPTER
            .import_execution_namespace_state(
                &mut host,
                &serde_json::json!({
                    "schema_version": 1,
                    "cpu_user_ms": 0.0,
                    "cpu_system_ms": 0.0,
                    "io_wait_ms": 0.0,
                    "scheduler_wait_ms": 0.0,
                }),
            )
            .unwrap();
        ADAPTER.finish(&mut host).unwrap();
        let timing = host.component_timing("agent.execute").unwrap();
        assert!(timing.cpu_user_ms.is_none());
        assert!(timing.cpu_system_ms.is_none());
        assert!(timing.io_wait_ms.is_none());
        assert!(timing.scheduler_wait_ms.is_none());
        assert!(timing.cpu_accounting_source.is_none());
        drop(host);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn container_counters_are_read_only_separate_and_frozen_before_grading() {
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("container-cpu", None).attempt_id);
        fs::create_dir_all(dir.join("existing-cgroup")).unwrap();
        let path = dir.join("existing-cgroup");
        fs::write(path.join("cpu.stat"), "user_usec 100\nsystem_usec 20\n").unwrap();
        let mut session =
            Session::start_with_collectors(&dir.join("measurements"), &[], None).unwrap();
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.isolated = true;
            state.external = Some(ExternalCounter {
                path: path.clone(),
                initial: (100, 20),
                final_delta: None,
            });
        }
        fs::write(path.join("cpu.stat"), "user_usec 300\nsystem_usec 90\n").unwrap();
        ADAPTER
            .lifecycle_event(&mut session, LifecycleEvent::AgentExecuteEnd)
            .unwrap();
        // Grading/environment cleanup happens later and must not inflate the
        // recorded agent-execution interval's whole-container counters.
        fs::write(
            path.join("cpu.stat"),
            "user_usec 99999\nsystem_usec 88888\n",
        )
        .unwrap();
        ADAPTER.finish(&mut session).unwrap();
        let value: serde_json::Value = serde_json::from_slice(
            &fs::read(dir.join("measurements/cpu-accounting.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["metrics"]["container_cpu_user_ms"], 0.2);
        assert_eq!(value["metrics"]["container_cpu_system_ms"], 0.07);
        assert!(value["metrics"].get("cpu_user_ms").is_none());
        assert!(!path.join("cgroup.procs").exists());
        let mut counter = ExternalCounter {
            path: path.clone(),
            initial: (100000, 100000),
            final_delta: Some((1, 1)),
        };
        assert!(counter.finish().is_err());
        assert!(counter.final_delta.is_none());
        drop(session);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cleanup_never_removes_files_in_a_populated_directory() {
        let dir = std::env::temp_dir().join(format!("asb-cgroup-cleanup-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("fixture"), "retained").unwrap();
        drop(Leaf { path: dir.clone() });
        assert_eq!(fs::read_to_string(dir.join("fixture")).unwrap(), "retained");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a delegated cgroup-v2 scope and python3; no provider or host configuration changes"]
    fn live_cgroup_captures_short_lived_children_and_cleans_up() {
        use std::process::{Child, Command};
        struct Guard(Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Guard(Command::new("sh").args(["-c", "kill -STOP $$; for i in 1 2 3; do python3 -c 'import time; end=time.process_time()+0.05; exec(\"while time.process_time() < end: pass\")' || exit 1; done"]).spawn().unwrap());
        let leaf = attach(child.0.id(), None, None)
            .expect("run this test under systemd-run --user --scope -p Delegate=yes");
        let path = leaf.path.clone();
        assert_eq!(read_cpu_stat(&path.join("cpu.stat")).unwrap(), (0, 0));
        assert!(
            Command::new("kill")
                .args(["-CONT", &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert!(child.0.wait().unwrap().success());
        let (user, system) = read_cpu_stat(&path.join("cpu.stat")).unwrap();
        assert!(
            user + system >= 100_000,
            "CPU accounting must retain exited children: {user} + {system}"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs::remove_dir(&path).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!path.exists(), "accounting leaf must be cleaned up");
        drop(leaf);
    }
}
