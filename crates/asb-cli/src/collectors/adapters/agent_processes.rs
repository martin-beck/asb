//! Memory observes the verified agent tree; worker census matches its entry point.
use crate::collectors::{CollectorAdapter, GraphSection, LifecycleEvent, ReportCommand};
use crate::measurements::{self, Session};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(super) struct AgentProcesses<const MEMORY: bool>;

#[derive(Default)]
struct State<const MEMORY: bool> {
    selected: bool,
    memory: bool,
    workers: bool,
    identity: Option<Identity>,
    root: Option<measurements::ProcessIdentity>,
    scope_failure: Option<&'static str>,
    sampler: Option<Sampler>,
    totals: Totals,
    isolated: bool,
    imported: Option<NamespaceSample>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct NamespaceSample {
    schema_version: u32,
    identity_available: bool,
    distinct_processes: u64,
    peak_rss_kib: u64,
    samples: u64,
    incomplete: bool,
    sampling_interval_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_failure: Option<String>,
    #[serde(default)]
    turn_gauges: Vec<TurnGauge>,
    #[serde(default)]
    turn_clock_domain: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnGauge {
    start_ns: u64,
    end_ns: u64,
    rss_bytes: u64,
    workers: u64,
}

#[derive(Clone)]
struct Identity {
    executable: PathBuf,
    interpreter: Option<PathBuf>,
    runtime_arguments: Option<(String, String)>,
}

fn executable_matches(proc: &Path, executable: &Path) -> bool {
    if fs::read_link(proc.join("exe")).is_ok_and(|path| path == executable) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        if proc.parent() != Some(Path::new("/proc")) {
            return false;
        }
        let Some(pid) = proc
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|v| v.parse().ok())
        else {
            return false;
        };
        executable_observation(pid)
            .is_some_and(|value| value.path == executable.as_os_str().as_bytes())
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[derive(Default)]
struct Totals {
    turn_gauges: Vec<TurnGauge>,
    turn_clock_domain: Option<String>,
    seen: BTreeSet<(u32, u64)>,
    admitted: BTreeSet<(u32, u64)>,
    declared: BTreeSet<(u32, u64)>,
    peak_rss_kib: u64,
    samples: u64,
    incomplete: bool,
    excluded_images: Vec<ProcessImage>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ProcessImage(u64, u64);

#[cfg(target_os = "linux")]
#[derive(serde::Serialize, serde::Deserialize)]
struct ExecutableObservation {
    path: Vec<u8>,
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
fn direct_executable(pid: u32) -> Option<ExecutableObservation> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let executable = fs::read_link(&path).ok()?;
    let metadata = fs::metadata(&path).ok()?;
    let confirm = fs::metadata(&path).ok()?;
    if fs::read_link(&path).ok()? != executable
        || (metadata.dev(), metadata.ino()) != (confirm.dev(), confirm.ino())
    {
        return None;
    }
    let path = executable.as_os_str().as_bytes();
    (path.len() <= 4096).then(|| ExecutableObservation {
        path: path.to_vec(),
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

/// Private, unprivileged subprocess entry; the kernel still enforces proc access.
#[cfg(target_os = "linux")]
pub(crate) fn proc_exe_entry(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    use std::io::Write;
    let Some(pid) = args
        .first()
        .and_then(|s| s.to_str())
        .and_then(|s| s.parse::<u32>().ok())
    else {
        return std::process::ExitCode::from(2);
    };
    if args.len() != 1 {
        return std::process::ExitCode::from(2);
    }
    let Some(observation) = direct_executable(pid) else {
        return std::process::ExitCode::from(1);
    };
    if serde_json::to_writer(std::io::stdout().lock(), &observation).is_err()
        || std::io::stdout().flush().is_err()
    {
        return std::process::ExitCode::from(1);
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn executable_observation(pid: u32) -> Option<ExecutableObservation> {
    #[cfg(test)]
    if let Some(helper) = std::env::var_os("ASB_TEST_OBSERVER_BINARY") {
        return executable_observation_with(pid, Path::new(&helper));
    }
    executable_observation_with(pid, &crate::process_gate::executable().ok()?)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // geteuid has no pointer arguments or side effects.
fn executable_observation_with(pid: u32, helper: &Path) -> Option<ExecutableObservation> {
    use std::os::unix::process::CommandExt;
    if let Some(value) = direct_executable(pid) {
        return Some(value);
    }
    // An isolated guest can run its agent under a different UID. Docker's
    // default capabilities do not let root inspect that process's exe link.
    // The helper has the target's credentials and runs outside its tree.
    let identity = measurements::ProcessIdentity::read(pid)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let ids = |name: &str| -> Option<u32> {
        let line = status.lines().find_map(|line| line.strip_prefix(name))?;
        let mut values = line.split_whitespace().map(str::parse::<u32>);
        let real = values.next()?.ok()?;
        let effective = values.next()?.ok()?;
        let saved = values.next()?.ok()?;
        (real == effective && effective == saved).then_some(real)
    };
    let uid = ids("Uid:")?;
    let gid = ids("Gid:")?;
    // Only the privileged namespace controller may change helper identity.
    if unsafe { libc::geteuid() } != 0 || uid == 0 {
        return None;
    }
    let mut command = std::process::Command::new(helper);
    command
        .arg("__asb-proc-exe")
        .arg(pid.to_string())
        .env_clear()
        .uid(uid)
        .gid(gid);
    let bytes = bounded_observer_output(&mut command, Duration::from_secs(2))?;
    if !identity.matches() {
        return None;
    }
    let result: ExecutableObservation = serde_json::from_slice(&bytes).ok()?;
    (result.path.len() <= 4096).then_some(result)
}

#[cfg(target_os = "linux")]
fn bounded_observer_output(
    command: &mut std::process::Command,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.by_ref().take(16385).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if std::time::Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let bytes = reader.join().ok()??;
    if !status.is_some_and(|status| status.success()) || bytes.len() > 16384 {
        return None;
    }
    Some(bytes)
}
impl ProcessImage {
    fn read(pid: u32) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let observation = executable_observation(pid)?;
            Some(Self(observation.device, observation.inode))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            None
        }
    }
}

struct Sampler {
    control: mpsc::Sender<Control>,
    thread: Option<JoinHandle<Totals>>,
}

enum Control {
    Admit((u32, u64)),
    Stop,
}

impl Sampler {
    fn finish(mut self) -> Totals {
        let _ = self.control.send(Control::Stop);
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_else(|| Totals {
                incomplete: true,
                ..Totals::default()
            })
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        let _ = self.control.send(Control::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A tree-memory target must be below this controller and distinct from its
/// guardian. Executable names are irrelevant to this generation-bound scope.
fn memory_root(
    root: Option<measurements::ProcessIdentity>,
    guardian: Option<measurements::ProcessIdentity>,
) -> Option<measurements::ProcessIdentity> {
    let controller = measurements::ProcessIdentity::read(std::process::id())?;
    root.filter(|root| {
        root.matches() && *root != controller && Some(*root) != guardian && root.in_tree(controller)
    })
}

impl<const MEMORY: bool> CollectorAdapter for AgentProcesses<MEMORY> {
    fn turn_source(&self, session: &mut Session) -> measurements::turns::Source {
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        let (domain, count, retained) = state
            .imported
            .as_ref()
            .map(|sample| {
                (
                    sample.turn_clock_domain.clone(),
                    sample.samples as usize,
                    sample.turn_gauges.len(),
                )
            })
            .unwrap_or((
                state.totals.turn_clock_domain.clone(),
                state.totals.samples as usize,
                state.totals.turn_gauges.len(),
            ));
        let mut reasons = Vec::new();
        if let Some(reason) = state
            .imported
            .as_ref()
            .and_then(|sample| sample.scope_failure.clone())
            .or_else(|| state.scope_failure.map(str::to_owned))
        {
            reasons.push(reason);
        }
        if !MEMORY {
            reasons.push("Sampled lower bound of additional matching OS entry points; fork-without-exec workers, different wrappers, short-lived processes and logical in-process subagents can be missed. Tools are excluded.".into());
        }
        if count > retained {
            reasons.push(format!("{} of {count} samples have no retained turn gauge because clock or interval evidence was unavailable or the 4096-read retention limit was reached.", count - retained));
        }
        measurements::turns::Source {
            source: "generation-verified-procfs-gauges".into(),
            scope: if MEMORY {
                "verified-agent-process-tree"
            } else {
                "selected-agent-entry-point-only"
            }
            .into(),
            clock_domain: domain,
            intervals_observed: count,
            events_observed: None,
            classification: None,
            reason: (!reasons.is_empty()).then(|| reasons.join(" ")),
        }
    }
    fn turn_observations(
        &self,
        session: &mut Session,
        boundaries: &measurements::turns::Boundaries,
    ) -> Vec<measurements::turns::Observation> {
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        if state.scope_failure.is_some()
            || state.totals.incomplete
            || state
                .imported
                .as_ref()
                .is_some_and(|sample| sample.incomplete)
        {
            return Vec::new();
        }
        let (domain, gauges) = state
            .imported
            .as_ref()
            .map(|sample| {
                (
                    sample.turn_clock_domain.as_deref(),
                    sample.turn_gauges.as_slice(),
                )
            })
            .unwrap_or((
                state.totals.turn_clock_domain.as_deref(),
                state.totals.turn_gauges.as_slice(),
            ));
        let Some(domain) = domain else {
            return Vec::new();
        };
        gauges
            .iter()
            .filter_map(|gauge| {
                let turn = boundaries.interval_turn(domain, gauge.start_ns, gauge.end_ns)?;
                Some(measurements::turns::Observation {
                    turn,
                    metric: if MEMORY { "rss_bytes" } else { "workers" }.into(),
                    start_ns: gauge.start_ns,
                    end_ns: gauge.end_ns,
                    value: if MEMORY {
                        gauge.rss_bytes as f64
                    } else {
                        gauge.workers as f64
                    },
                    unit: if MEMORY {
                        measurements::turns::Unit::Bytes
                    } else {
                        measurements::turns::Unit::Count
                    },
                    semantics: measurements::turns::Semantics::Gauge,
                })
            })
            .collect()
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: if MEMORY {
                "read /proc/<agent-tree-pid>/{status,statm} every <interval-ms>"
            } else {
                "enumerate /proc descendants of <agent-root-pid> every <interval-ms>"
            },
            scope: "verified agent process tree",
        }
    }
    fn description(&self) -> &'static str {
        if MEMORY {
            "selected agent process-tree memory usage"
        } else {
            "selected agent process-tree worker census"
        }
    }
    fn prefers_execution_namespace(&self) -> bool {
        true
    }

    fn execution_namespace_requested(&self, session: &mut Session) -> bool {
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        if MEMORY { state.memory } else { state.workers }
    }

    fn export_execution_namespace_state(
        &self,
        session: &mut Session,
    ) -> Result<serde_json::Value, String> {
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        serde_json::to_value(NamespaceSample {
            schema_version: 1,
            identity_available: if MEMORY {
                state.root.is_some()
            } else {
                state.identity.is_some()
            },
            distinct_processes: state.totals.seen.len() as u64,
            peak_rss_kib: state.totals.peak_rss_kib,
            samples: state.totals.samples,
            incomplete: state.totals.incomplete || state.scope_failure.is_some(),
            sampling_interval_ms: measurements::measurement_interval_ms(),
            scope_failure: state.scope_failure.map(str::to_owned),
            turn_gauges: state.totals.turn_gauges.clone(),
            turn_clock_domain: state.totals.turn_clock_domain.clone(),
        })
        .map_err(|_| "cannot encode agent-process observations".into())
    }

    fn import_execution_namespace_state(
        &self,
        session: &mut Session,
        value: &serde_json::Value,
    ) -> Result<(), String> {
        let sample: NamespaceSample = serde_json::from_value(value.clone())
            .map_err(|_| "invalid execution-namespace agent-process observations")?;
        if sample.schema_version != 1
            || sample.turn_gauges.len() > 4096
            || sample.turn_gauges.len() as u64 > sample.samples
            || sample.turn_gauges.iter().any(|gauge| gauge.start_ns == 0 || gauge.end_ns <= gauge.start_ns || gauge.workers > 100_000)
            || sample.turn_gauges.windows(2).any(|pair|pair[1].start_ns < pair[0].end_ns)
            || (!sample.turn_gauges.is_empty() && sample.turn_clock_domain.is_none())
            || sample.turn_clock_domain.as_ref().is_some_and(|domain| domain.len() != 64 || !domain.bytes().all(|b| b.is_ascii_hexdigit()))
            || !(100..=60000).contains(&sample.sampling_interval_ms)
            || sample.distinct_processes > 100000
            || (sample.samples == 0 && sample.distinct_processes != 0)
            || (!sample.identity_available && sample.distinct_processes != 0)
            || sample.scope_failure.as_deref().is_some_and(|reason| !sample.incomplete || !matches!(reason,
                "Agent memory requires the live generation-bound agent root below ASB, excluding ASB, its ancestors and the owned guardian."
                | "Agent process root changed after sampler attachment; no mixed-scope metrics are published."
                | "Cannot establish the owning ASB process images; agent memory remains unavailable."
            ))
        {
            return Err("inconsistent execution-namespace agent-process observations".into());
        }
        session.state::<State<MEMORY>>().borrow_mut().imported = Some(sample);
        Ok(())
    }

    fn attach_isolated_pid(&self, session: &mut Session, _pid: u32) -> Result<(), String> {
        // The execution namespace owns entry-point resolution and proc access.
        // Do not guess container paths or escalate host /proc permissions.
        session.state::<State<MEMORY>>().borrow_mut().isolated = true;
        Ok(())
    }
    fn activate_isolated_pid(&self, _session: &mut Session, _pid: u32) -> Result<(), String> {
        // Isolated executions import their agent-process observations from the
        // execution namespace; host-side activation would widen that scope.
        Ok(())
    }
    fn id(&self) -> &'static str {
        if MEMORY {
            "agent-memory"
        } else {
            "agent-workers"
        }
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some(if MEMORY {
            "ASB_MEASURE_AGENT_MEMORY"
        } else {
            "ASB_MEASURE_AGENT_WORKERS"
        })
    }
    fn requires_pid(&self) -> bool {
        true
    }

    fn configure(&self, session: &mut Session, selected: &[String]) -> Result<(), String> {
        if crate::collectors::selected_or_environment(self.id(), selected) {
            let state = session.state::<State<MEMORY>>();
            let mut state = state.borrow_mut();
            state.selected = true;
            if MEMORY {
                state.memory = true;
            } else {
                state.workers = true;
            }
        }
        Ok(())
    }

    fn agent_launch(&self, session: &mut Session, program: &str, args: &[String]) {
        let state = session.state::<State<MEMORY>>();
        let mut state = state.borrow_mut();
        if state.selected {
            state.identity = Identity::resolve(program, args);
        }
    }

    fn agent_launch_prepared(&self, session: &mut Session, target: &crate::launch::TargetLaunch) {
        let state = session.state::<State<MEMORY>>();
        let mut state = state.borrow_mut();
        if state.selected {
            // env_clear is intentionally opaque in std::Command. A bare
            // executable with no explicit PATH has no proven identity here.
            // Execution still uses std's real child environment unchanged.
            let args = target
                .args
                .iter()
                .map(|arg| arg.to_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>();
            state.identity = target.program.to_str().and_then(|program| {
                if Path::new(program).components().count() == 1 && target.path.is_none() {
                    return None;
                }
                Identity::resolve_in(
                    program,
                    args.as_deref()?,
                    target.path.as_deref(),
                    target.cwd.as_deref(),
                )
            });
        }
    }

    fn attach_pid(&self, session: &mut Session, pid: u32) -> Result<(), String> {
        let root = session
            .measurement_target()
            .filter(|root| root.pid == pid && root.matches());
        let guardian = session.measurement_guardian();
        let state = session.state::<State<MEMORY>>();
        let mut state = state.borrow_mut();
        if !state.selected || !cfg!(target_os = "linux") || state.scope_failure.is_some() {
            return Ok(());
        }
        if MEMORY && memory_root(root, guardian).is_none() {
            state.scope_failure = Some(
                "Agent memory requires the live generation-bound agent root below ASB, excluding ASB, its ancestors and the owned guardian.",
            );
            if let Some(sampler) = state.sampler.take() {
                state.totals = sampler.finish();
            }
            return Ok(());
        }
        if state.sampler.is_some() {
            if state.root != root {
                state.scope_failure = Some(
                    "Agent process root changed after sampler attachment; no mixed-scope metrics are published.",
                );
                if let Some(sampler) = state.sampler.take() {
                    state.totals = sampler.finish();
                }
            }
            return Ok(());
        }
        if let Some(root) = root
            && (MEMORY || state.identity.is_some())
        {
            let identity = state.identity.clone();
            let excluded_images = if MEMORY {
                let parent = root.parent();
                let Some(images) = parent.and_then(|parent| {
                    Some(vec![
                        ProcessImage::read(parent.pid)?,
                        ProcessImage::read(std::process::id())?,
                    ])
                }) else {
                    state.scope_failure = Some(
                        "Cannot establish the owning ASB process images; agent memory remains unavailable.",
                    );
                    return Ok(());
                };
                images
            } else {
                Vec::new()
            };
            let (control, receiver) = mpsc::channel();
            let interval = Duration::from_millis(measurements::measurement_interval_ms());
            state.root = Some(root);
            state.sampler = Some(Sampler {
                control,
                thread: Some(thread::spawn(move || {
                    let mut totals = Totals {
                        excluded_images,
                        ..Totals::default()
                    };
                    loop {
                        if !root.matches() {
                            return totals;
                        }
                        totals.sample(root, identity.as_ref(), MEMORY);
                        match receiver.recv_timeout(interval) {
                            Err(mpsc::RecvTimeoutError::Timeout) => (),
                            Ok(Control::Admit(process)) => {
                                totals.declared.insert(process);
                            }
                            Ok(Control::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                                return totals;
                            }
                        }
                    }
                })),
            });
        }
        Ok(())
    }

    fn agent_process_spawned(&self, session: &mut Session, pid: u32) -> Result<(), String> {
        let process = measurements::ProcessIdentity::read(pid)
            .ok_or_else(|| "cannot identify the direct agent process".to_owned())?;
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        if state.selected
            && state.identity.is_some()
            && let Some(sampler) = &state.sampler
        {
            // `pid` is returned by Command::spawn for the exact launch that
            // the collector resolved before execution.  Keep that provenance
            // through clients such as Pi that change argv after startup, but
            // never grant the same exemption to subsequently discovered tools.
            sampler
                .control
                .send(Control::Admit((process.pid, process.start_time_ticks)))
                .map_err(|_| "agent-process sampler stopped before launch".to_owned())?;
        }
        Ok(())
    }

    fn lifecycle_event(&self, session: &mut Session, event: LifecycleEvent) -> Result<(), String> {
        if matches!(
            event,
            LifecycleEvent::AgentExecuteEnd | LifecycleEvent::RunFailed
        ) {
            let state = session.state::<State<MEMORY>>();
            let mut state = state.borrow_mut();
            if let Some(sampler) = state.sampler.take() {
                state.totals = sampler.finish();
            }
        }
        Ok(())
    }

    fn finish(&self, session: &mut Session) -> Result<(), String> {
        self.lifecycle_event(session, LifecycleEvent::AgentExecuteEnd)?;
        let state = session.state::<State<MEMORY>>();
        let state = state.borrow();
        if (MEMORY && !state.memory) || (!MEMORY && !state.workers) {
            return Ok(());
        }
        let (seen, samples, peak_rss_kib, incomplete, identity_available) =
            match state.imported.as_ref() {
                Some(sample) => (
                    sample.distinct_processes,
                    sample.samples,
                    sample.peak_rss_kib,
                    sample.incomplete,
                    sample.identity_available,
                ),
                None => (
                    state.totals.seen.len() as u64,
                    state.totals.samples,
                    state.totals.peak_rss_kib,
                    state.totals.incomplete || state.scope_failure.is_some(),
                    if MEMORY {
                        state.root.is_some()
                    } else {
                        state.identity.is_some()
                    },
                ),
            };
        let available = identity_available && samples > 0 && seen > 0;
        let reason = if !cfg!(target_os = "linux") {
            Some("Agent process sampling requires Linux /proc.")
        } else if state.scope_failure.is_some() {
            state.scope_failure
        } else if let Some(reason) = state
            .imported
            .as_ref()
            .and_then(|sample| sample.scope_failure.as_deref())
        {
            Some(reason)
        } else if state.isolated && state.imported.is_none() {
            Some("Isolated execution did not return the requested agent-process observations.")
        } else if !identity_available {
            Some(if MEMORY {
                "No verified agent process root was attached."
            } else {
                "Cannot resolve the selected agent executable."
            })
        } else if !available {
            Some(
                "No matching agent process was observed; the run may be shorter than the sampling interval or use a different launcher entry point.",
            )
        } else if incomplete {
            Some(
                "Agent process accounting was incomplete (unreadable process data or observation limit); metrics are omitted.",
            )
        } else {
            None
        };
        let metrics = if !available || incomplete {
            serde_json::json!({})
        } else if MEMORY {
            serde_json::json!({ "peak_rss_mib": peak_rss_kib as f64 / 1024.0 })
        } else {
            serde_json::json!({ "spawned_worker_count": seen.saturating_sub(1) })
        };
        measurements::write_json(
            &session.dir.join(format!("{}.json", self.id())),
            &serde_json::json!({
                "schema_version": 1, "collector": self.id(),
                "status": if state.scope_failure.is_some() { "unavailable" } else if incomplete { "incomplete" } else if available { "observed" } else { "unavailable" },
                "reason": reason,
                "source": if state.isolated { "execution-namespace-linux-proc-sampling" } else { "linux-proc-sampling" }, "scope": if MEMORY { "selected-agent-process-tree" } else { "selected-agent-entry-point-only" },
                "sampling_interval_ms": state.imported.as_ref().map_or_else(measurements::measurement_interval_ms, |sample| sample.sampling_interval_ms),
                "samples": samples,
                "limitations": if MEMORY { "Sampled lower bound over the verified selected-agent process tree: short-lived processes can be missed. RSS includes shared pages per matching process, not unique physical memory. Sampling waits for a non-ASB application image; known ASB controller/parent images and unrelated host tasks are excluded." } else { "Sampled lower bound: short-lived processes can be missed. New process identities require an observed exec; fork-without-exec workers are unclassified because inherited agent identity cannot distinguish them from pending tool launches. Workers are additional OS processes with the same executable or script entry point, not logical subagents within one process. Tools and the ASB gate are excluded. RSS includes shared pages per matching process, not unique physical memory. Different wrapper entry points are not inferred." },
                "metrics": metrics
            }),
        )
    }

    fn graph_section(&self, name: &str) -> Option<GraphSection> {
        name.starts_with(&format!("metric-{}.", self.id())).then_some(if MEMORY {
            GraphSection { title: "Agent memory", description: "Sampled peak aggregate RSS (MiB) of the verified agent process tree, including its tool subprocesses. ASB and unrelated host tasks are excluded; shared pages may be counted in multiple processes." }
        } else {
            GraphSection { title: "Agent workers", description: "Observed additional agent OS processes per execution, excluding the primary agent and tool subprocesses. Sampling may miss short-lived workers; logical subagents inside one process are not measured." }
        })
    }
}

impl Identity {
    fn resolve(program: &str, args: &[String]) -> Option<Self> {
        Self::resolve_in(program, args, std::env::var_os("PATH").as_deref(), None)
    }

    fn resolve_in(
        program: &str,
        args: &[String],
        path: Option<&std::ffi::OsStr>,
        cwd: Option<&Path>,
    ) -> Option<Self> {
        let executable = resolve_executable_in(program, path, cwd)?;
        let name = executable.file_name()?.to_str()?;
        // A prepared adapter can invoke an interpreter rather than an agent
        // script directly. Never identify all Node/Python/shell tasks as agents.
        if name.starts_with("python")
            || matches!(
                name,
                "node"
                    | "nodejs"
                    | "bun"
                    | "deno"
                    | "sh"
                    | "bash"
                    | "dash"
                    | "zsh"
                    | "perl"
                    | "ruby"
            )
        {
            let first = args.first()?;
            if matches!(first.as_str(), "-c" | "-e" | "--eval" | "-m") {
                return Some(Self {
                    executable,
                    interpreter: None,
                    runtime_arguments: Some((first.clone(), args.get(1)?.clone())),
                });
            }
            if first.starts_with('-') {
                return None;
            }
            return Some(Self {
                executable: fs::canonicalize(if Path::new(first).is_absolute() {
                    PathBuf::from(first)
                } else {
                    cwd.unwrap_or(Path::new(".")).join(first)
                })
                .ok()?,
                interpreter: Some(executable),
                runtime_arguments: None,
            });
        }
        let prefix = read_bounded(&executable, 4096).ok()?;
        let interpreter = if prefix.starts_with(b"#!") {
            let line = std::str::from_utf8(prefix.split(|byte| *byte == b'\n').next()?).ok()?;
            let mut words = line[2..].split_whitespace();
            let first = words.next()?;
            let command = if Path::new(first).file_name()? == "env" {
                words.find(|word| !word.starts_with('-'))?
            } else {
                first
            };
            Some(resolve_executable_in(command, path, cwd)?)
        } else {
            None
        };
        Some(Self {
            executable,
            interpreter,
            runtime_arguments: None,
        })
    }

    fn matches_sample(&self, proc: &Path, admitted: bool) -> bool {
        // Admission requires the exact launch entry point. Once this PID/start
        // lifetime was observed, argv is no longer identity: clients may rename
        // their process title. Keep checking its executable and tree membership
        // (the latter at both ends of the sample) rather than admitting every
        // process using the same interpreter.
        if admitted {
            let executable = self.interpreter.as_ref().unwrap_or(&self.executable);
            return executable_matches(proc, executable);
        }
        self.matches(proc)
    }

    fn matches(&self, proc: &Path) -> bool {
        if let Some((flag, entry)) = &self.runtime_arguments {
            if !executable_matches(proc, &self.executable) {
                return false;
            }
            let Ok(args) = read_bounded(&proc.join("cmdline"), 64 * 1024) else {
                return false;
            };
            let mut args = args.split(|byte| *byte == 0).skip(1);
            return args.next() == Some(flag.as_bytes()) && args.next() == Some(entry.as_bytes());
        }
        let Some(interpreter) = &self.interpreter else {
            return executable_matches(proc, &self.executable);
        };
        if !executable_matches(proc, interpreter) {
            return false;
        }
        // Match the interpreter's entry point, never an arbitrary later argument
        // (which might be an agent prompt mentioning its own executable).
        let Ok(args) = read_bounded(&proc.join("cmdline"), 64 * 1024) else {
            return false;
        };
        let Some(entry) = args.split(|byte| *byte == 0).nth(1) else {
            return false;
        };
        // Do not mistake `node -e SCRIPT`, `python -c SCRIPT`, or option
        // values for an entry point. Unrecognized interpreter launch forms
        // are deliberately not guessed.
        if entry.is_empty() || entry.starts_with(b"-") {
            return false;
        }
        let Ok(entry) = std::str::from_utf8(entry) else {
            return false;
        };
        let path = Path::new(entry);
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            let Ok(cwd) = fs::read_link(proc.join("cwd")) else {
                return false;
            };
            cwd.join(path)
        };
        fs::canonicalize(path).is_ok_and(|path| path == self.executable)
    }
}

impl Totals {
    fn matches_process(
        &mut self,
        proc: &Path,
        generation: (u32, u64),
        identity: &Identity,
    ) -> bool {
        if identity.matches_sample(
            proc,
            self.admitted.contains(&generation) || self.declared.contains(&generation),
        ) {
            true
        } else {
            self.admitted.remove(&generation);
            false
        }
    }

    fn sample(
        &mut self,
        root: measurements::ProcessIdentity,
        identity: Option<&Identity>,
        process_tree_memory: bool,
    ) {
        let read_before = measurements::monotonic_ns();
        if self.turn_clock_domain.is_none() {
            self.turn_clock_domain = measurements::turns::clock_domain();
        }
        if !root.matches() {
            self.admitted.clear();
            return;
        }
        if process_tree_memory && self.excluded_images.is_empty() {
            return;
        }
        // A supervisor may remain the gated root. Anchor memory to the
        // declared client, not to unrelated siblings below that supervisor.
        let application_root = if process_tree_memory
            && ProcessImage::read(root.pid)
                .is_none_or(|image| self.excluded_images.contains(&image))
        {
            let Some(identity) = identity else { return };
            let matches: Vec<_> = measurements::process_tree_pids(root.pid)
                .into_iter()
                .filter_map(measurements::ProcessIdentity::read)
                .filter(|candidate| candidate.in_tree(root))
                .filter(|candidate| {
                    identity.matches(&PathBuf::from(format!("/proc/{}", candidate.pid)))
                })
                .collect();
            if matches.len() != 1 {
                return;
            }
            matches[0]
        } else {
            root
        };
        let mut rss = 0u64;
        let mut observed = BTreeSet::new();
        for pid in measurements::process_tree_pids(application_root.pid) {
            let Some(generation) = measurements::ProcessIdentity::read(pid) else {
                continue;
            };
            if !generation.in_tree(application_root) || !application_root.in_tree(root) {
                continue;
            }
            let proc = PathBuf::from(format!("/proc/{pid}"));
            let key = (pid, generation.start_time_ticks);
            if process_tree_memory
                && ProcessImage::read(pid).is_none_or(|image| self.excluded_images.contains(&image))
            {
                continue;
            }
            if !process_tree_memory
                && !identity.is_some_and(|identity| self.matches_process(&proc, key, identity))
            {
                continue;
            }
            let Some((start, resident)) = process_memory(&proc) else {
                // A task can exit (or become a short-lived zombie) between
                // identity and RSS reads.  That race is normal for sampled
                // process accounting; treat it as a missed lower-bound sample
                // rather than making an otherwise valid run incomplete.  The
                // explicit observation cap below remains the hard incomplete
                // condition.
                continue;
            };
            if generation.start_time_ticks != start
                || !generation.in_tree(application_root)
                || !application_root.in_tree(root)
                || (!process_tree_memory
                    && !identity.is_some_and(|identity| self.matches_process(&proc, key, identity)))
            {
                continue;
            }
            // Bound memory usage even for pathological long runs.
            if self.seen.len() + observed.len() >= 100_000 && !self.seen.contains(&(pid, start)) {
                self.incomplete = true;
                continue;
            }
            observed.insert((pid, start));
            rss = rss.saturating_add(resident);
        }
        // Admission is current observation state, not the historical worker
        // census. Missing, reparented, reused or changed-executable tasks must
        // qualify their entry point again if they later reappear.
        self.admitted = observed.clone();
        if !observed.is_empty() && application_root.in_tree(root) {
            self.record_turn_gauge(
                read_before,
                measurements::monotonic_ns(),
                rss,
                observed.len(),
            );
            self.seen.extend(observed);
            self.samples += 1;
            self.peak_rss_kib = self.peak_rss_kib.max(rss);
        }
    }

    fn record_turn_gauge(
        &mut self,
        start: Option<u64>,
        end: Option<u64>,
        rss: u64,
        workers: usize,
    ) {
        if self.turn_clock_domain.is_some()
            && self.turn_gauges.len() < 4096
            && let Some((start_ns, end_ns)) = start.zip(end)
            && start_ns > 0
            && end_ns > start_ns
        {
            self.turn_gauges.push(TurnGauge {
                start_ns,
                end_ns,
                rss_bytes: rss.saturating_mul(1024),
                workers: workers.saturating_sub(1) as u64,
            });
        }
    }
}

fn resolve_executable_in(
    program: &str,
    path: Option<&std::ffi::OsStr>,
    cwd: Option<&Path>,
) -> Option<PathBuf> {
    let path = if program.contains('/') {
        if Path::new(program).is_absolute() {
            PathBuf::from(program)
        } else {
            cwd.unwrap_or(Path::new(".")).join(program)
        }
    } else {
        std::env::split_paths(path?)
            .map(|dir| {
                if dir.is_absolute() {
                    dir.join(program)
                } else {
                    cwd.unwrap_or(Path::new(".")).join(dir).join(program)
                }
            })
            .find(|path| path.is_file())?
    };
    fs::canonicalize(path).ok()
}

fn read_bounded(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

fn process_memory(proc: &Path) -> Option<(u64, u64)> {
    let stat = String::from_utf8(read_bounded(&proc.join("stat"), 4096).ok()?).ok()?;
    // Field 22 is start time; comm can contain spaces and closing parentheses.
    let fields = stat.rsplit_once(')')?.1.split_whitespace();
    let flags: u64 = fields.clone().nth(6)?.parse().ok()?;
    // Linux PF_FORKNOEXEC: a newly forked tool still exposes its parent's
    // executable/argv until exec. Never admit that inherited identity. The
    // flag clears at exec; the caller then rechecks identity and generation.
    // Fork-only workers remain an explicitly unclassified lower bound.
    if flags & 0x40 != 0 {
        return None;
    }
    let start = fields.clone().nth(19)?.parse().ok()?;
    let status = String::from_utf8(read_bounded(&proc.join("status"), 65536).ok()?).ok()?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some((start, rss))
}

#[cfg(test)]
mod tests {
    #[test]
    fn turn_gauges_require_a_proven_clock_and_nonempty_interval() {
        let mut totals = super::Totals::default();
        totals.record_turn_gauge(Some(10), Some(20), 2, 1);
        assert!(totals.turn_gauges.is_empty());
        totals.turn_clock_domain = Some("a".repeat(64));
        totals.record_turn_gauge(Some(10), Some(10), 2, 1);
        totals.record_turn_gauge(Some(20), Some(10), 2, 1);
        totals.record_turn_gauge(Some(0), Some(10), 2, 1);
        totals.record_turn_gauge(None, Some(20), 2, 1);
        assert!(totals.turn_gauges.is_empty());
        totals.record_turn_gauge(Some(10), Some(20), 2, 2);
        assert_eq!(totals.turn_gauges.len(), 1);
        assert_eq!(totals.turn_gauges[0].rss_bytes, 2048);
        assert_eq!(totals.turn_gauges[0].workers, 1);
    }

    #[test]
    fn turn_gauges_import_preserves_scope_and_excludes_invalid_or_incomplete_reads() {
        use super::*;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/turn-gauge-tests")
            .join(crate::tools::runtime::unique_id());
        let mut host = Session::start_with_collectors(
            &root,
            &["agent-workers".into(), "agent-memory".into()],
            None,
        )
        .unwrap();
        let boundaries:measurements::turns::Boundaries=serde_json::from_value(serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"completed":true,"total_turns":1,"turn_end_events":1,"turns":[{"index":1,"start_ns":10,"end_ns":20}]})).unwrap();
        let valid = serde_json::json!({"schema_version":1,"identity_available":true,"sampling_interval_ms":100,"distinct_processes":1,"peak_rss_kib":2,"samples":2,"incomplete":false,"turn_clock_domain":"a".repeat(64),"turn_gauges":[{"start_ns":11,"end_ns":12,"rss_bytes":2048,"workers":0},{"start_ns":19,"end_ns":21,"rss_bytes":9999,"workers":3}]});
        let memory = AgentProcesses::<true>;
        let workers = AgentProcesses::<false>;
        for adapter in [
            &memory as &dyn CollectorAdapter,
            &workers as &dyn CollectorAdapter,
        ] {
            adapter
                .import_execution_namespace_state(&mut host, &valid)
                .unwrap();
            let observations = adapter.turn_observations(&mut host, &boundaries);
            assert_eq!(observations.len(), 1);
            assert_eq!(
                observations[0].semantics,
                measurements::turns::Semantics::Gauge
            );
        }
        assert_eq!(
            memory.turn_source(&mut host).scope,
            "verified-agent-process-tree"
        );
        assert_eq!(
            workers.turn_source(&mut host).scope,
            "selected-agent-entry-point-only"
        );
        assert_eq!(
            workers.turn_observations(&mut host, &boundaries)[0].value,
            0.0
        );
        let mut incomplete = valid.clone();
        incomplete["incomplete"] = true.into();
        memory
            .import_execution_namespace_state(&mut host, &incomplete)
            .unwrap();
        assert!(memory.turn_observations(&mut host, &boundaries).is_empty());
        let mut dropped = valid.clone();
        dropped["turn_gauges"] = serde_json::json!([]);
        dropped["turn_clock_domain"] = serde_json::Value::Null;
        for adapter in [&memory as &dyn CollectorAdapter, &workers] {
            adapter
                .import_execution_namespace_state(&mut host, &dropped)
                .unwrap();
            let reason = adapter.turn_source(&mut host).reason.unwrap();
            assert!(reason.contains("2 of 2 samples have no retained turn gauge"));
            if adapter.id() == "agent-workers" {
                assert!(reason.contains("Sampled lower bound"));
            }
        }
        for invalid in [serde_json::json!(null), serde_json::json!("bad-clock")] {
            let mut changed = valid.clone();
            changed["turn_clock_domain"] = invalid;
            assert!(
                memory
                    .import_execution_namespace_state(&mut host, &changed)
                    .is_err()
            );
        }
        let mut invalid = valid.clone();
        invalid["turn_gauges"][0]["end_ns"] = 0.into();
        assert!(
            memory
                .import_execution_namespace_state(&mut host, &invalid)
                .is_err()
        );
        let mut capped = valid.clone();
        capped["samples"] = 5000.into();
        capped["turn_gauges"]=serde_json::Value::Array((0..4096).map(|i|serde_json::json!({"start_ns":11+2*i,"end_ns":12+2*i,"rss_bytes":2048,"workers":0})).collect());
        memory
            .import_execution_namespace_state(&mut host, &capped)
            .unwrap();
        assert_eq!(memory.turn_source(&mut host).intervals_observed, 5000);
        assert!(
            memory
                .turn_source(&mut host)
                .reason
                .unwrap()
                .contains("904 of 5000 samples have no retained turn gauge")
        );
        drop(host);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[ignore = "requires root and ASB_TEST_OBSERVER_BINARY inside a container"]
    #[cfg(target_os = "linux")]
    fn namespace_collectors_sample_the_unprivileged_agent() {
        use std::os::unix::process::CommandExt;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-uid-sample-").unwrap();
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("10").uid(65534).gid(65534);
        let target = crate::launch::TargetLaunch::direct(&command);
        let child = FixtureChild(command.spawn().unwrap());
        let mut capture = super::Session::start_in_execution_namespace(
            &root.join("capture"),
            &["agent-memory".into(), "agent-workers".into()],
        )
        .unwrap();
        capture.agent_launch_prepared(&target);
        capture.attach_pid(child.0.id()).unwrap();
        capture.agent_process_spawned(child.0.id()).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        let observations = capture.export_execution_namespace_state().unwrap();
        assert!(
            observations["agent-memory"]["identity_available"]
                .as_bool()
                .unwrap(),
            "memory: {}",
            observations["agent-memory"]
        );
        assert!(
            observations["agent-memory"]["samples"].as_u64().unwrap() > 0,
            "memory: {}",
            observations["agent-memory"]
        );
        assert!(
            observations["agent-workers"]["samples"].as_u64().unwrap() > 0,
            "workers: {}",
            observations["agent-workers"]
        );
        drop(capture);
        drop(child);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[ignore = "requires root, an unprivileged UID, and ASB_TEST_OBSERVER_BINARY"]
    #[cfg(target_os = "linux")]
    fn executable_observer_reads_different_uid_with_real_helper() {
        use std::os::unix::process::CommandExt;
        let helper = std::env::var_os("ASB_TEST_OBSERVER_BINARY").expect("observer binary");
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("10")
            .uid(65534)
            .gid(65534)
            .spawn()
            .expect("spawn unprivileged process");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let pid = child.id();
        assert!(
            super::direct_executable(pid).is_none(),
            "test requires default container ptrace restrictions"
        );
        let observation = super::executable_observation_with(pid, std::path::Path::new(&helper));
        let _ = child.kill();
        child.wait().unwrap();
        let observation = observation.expect("same-UID helper observation");
        assert!(observation.path.ends_with(b"/sleep"));
        assert_ne!(observation.inode, 0);
        assert!(super::executable_observation_with(pid, std::path::Path::new(&helper)).is_none());
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn executable_observer_kills_and_reaps_a_stalled_helper() {
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("3");
        let start = std::time::Instant::now();
        assert!(
            super::bounded_observer_output(&mut command, std::time::Duration::from_millis(50))
                .is_none()
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn executable_observer_checks_real_process_and_rejects_invalid_requests() {
        let own = super::executable_observation(std::process::id()).unwrap();
        assert!(!own.path.is_empty());
        assert_ne!(own.inode, 0);
        assert!(super::executable_observation(u32::MAX).is_none());
        assert_eq!(super::proc_exe_entry(&[]), std::process::ExitCode::from(2));
        assert_eq!(
            super::proc_exe_entry(&["1".into(), "extra".into()]),
            std::process::ExitCode::from(2)
        );
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Bounded, async-signal-safe owned-child pre-exec fixture.
    fn inherited_pre_exec_identity_never_enters_the_worker_census() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::{net::UnixStream, process::CommandExt};
        let (mut pid_reader, pid_writer) = UnixStream::pair().unwrap();
        let (mut release_writer, release_reader) = UnixStream::pair().unwrap();
        pid_reader
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        release_reader
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let inherited =
            Identity::resolve(std::env::current_exe().unwrap().to_str().unwrap(), &[]).unwrap();
        let mut command = std::process::Command::new("/bin/cat");
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // Only async-signal-safe syscalls in the owned child's pre-exec hook.
        unsafe {
            command.pre_exec(move || {
                let pid = libc::getpid();
                if libc::write(
                    pid_writer.as_raw_fd(),
                    (&pid as *const libc::pid_t).cast(),
                    std::mem::size_of_val(&pid),
                ) != std::mem::size_of_val(&pid) as isize
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                let mut release = 0u8;
                if libc::read(
                    release_reader.as_raw_fd(),
                    (&mut release as *mut u8).cast(),
                    1,
                ) != 1
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
        }
        let spawning = std::thread::spawn(move || command.spawn());
        let mut bytes = [0u8; std::mem::size_of::<libc::pid_t>()];
        pid_reader.read_exact(&mut bytes).unwrap();
        let pid = libc::pid_t::from_ne_bytes(bytes) as u32;
        let root = measurements::ProcessIdentity::read(pid).unwrap();
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let mut totals = Totals::default();
        let mut memory = Totals {
            excluded_images: vec![ProcessImage::read(std::process::id()).unwrap()],
            ..Totals::default()
        };
        let before = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(
                inherited.matches_sample(&proc, false),
                "fixture must expose matching inherited identity"
            );
            for _ in 0..5 {
                totals.sample(root, Some(&inherited), false);
            }
            assert!(totals.seen.is_empty());
            assert!(totals.admitted.is_empty());
            assert_eq!(totals.peak_rss_kib, 0);
            memory.sample(root, None, true);
            assert!(
                memory.seen.is_empty(),
                "pre-exec ASB image must not enter agent memory"
            );
            assert_eq!(memory.peak_rss_kib, 0);
        }));
        release_writer.write_all(&[1]).unwrap();
        let mut child = spawning.join().unwrap().unwrap();
        let after = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            totals.sample(root, Some(&inherited), false);
            assert!(
                totals.seen.is_empty(),
                "tool exec must not retain inherited admission"
            );
            memory.sample(root, None, true);
            assert_eq!(
                memory.seen.len(),
                1,
                "actual post-exec agent image must qualify without entry-point resolution"
            );
            assert!(memory.peak_rss_kib > 0);
            let actual = Identity::resolve("/bin/cat", &[]).unwrap();
            totals.sample(root, Some(&actual), false);
            assert_eq!(
                totals.seen.len(),
                1,
                "post-exec selected entry point must still qualify"
            );
        }));
        let _ = child.kill();
        child.wait().unwrap();
        before.unwrap();
        after.unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_scope_accounts_for_the_verified_execution_tree() {
        use std::process::{Command, Stdio};
        let spawn = || {
            Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut agent = spawn();
        let mut sibling = spawn();
        let root = measurements::ProcessIdentity::read(agent.id()).unwrap();
        let unrelated = Identity::resolve("/bin/false", &[]).unwrap();
        let mut totals = Totals {
            excluded_images: vec![ProcessImage::read(std::process::id()).unwrap()],
            ..Totals::default()
        };

        let assertions = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            totals.sample(root, Some(&unrelated), true);
            assert_eq!(totals.samples, 1);
            assert_eq!(totals.seen.len(), 1);
            assert!(totals.seen.contains(&(root.pid, root.start_time_ticks)));
            assert!(
                totals
                    .seen
                    .iter()
                    .all(|(pid, _)| *pid != sibling.id() && *pid != std::process::id())
            );
            assert!(totals.peak_rss_kib > 0);
        }));
        for child in [&mut agent, &mut sibling] {
            let _ = child.kill();
            child.wait().unwrap();
        }
        assertions.unwrap();
    }

    #[cfg(target_os = "linux")]
    struct FixtureChild(std::process::Child);
    #[cfg(target_os = "linux")]
    impl Drop for FixtureChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn opaque_launcher_keeps_owned_tree_memory_without_guessing_worker_identity() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-opaque-memory-")
            .unwrap();
        let script = root.join("opaque-agent");
        fs::write(&script, "#!/usr/bin/env sh\nexec /bin/cat\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let mut command = Command::new(&script);
        command.stdin(Stdio::piped()).stdout(Stdio::null());
        let target = crate::launch::TargetLaunch::direct(&command);
        assert!(target.path.is_none(), "no explicit PATH proof");
        let child = FixtureChild(command.spawn().unwrap());
        let selected = vec!["agent-memory".into(), "agent-workers".into()];
        let mut capture =
            Session::start_in_execution_namespace(&root.join("capture"), &selected).unwrap();
        capture.agent_launch_prepared(&target);
        assert!(capture.state::<State<true>>().borrow().identity.is_none());
        assert!(capture.state::<State<false>>().borrow().identity.is_none());
        capture.attach_pid(child.0.id()).unwrap();
        AgentProcesses::<true>.finish(&mut capture).unwrap();
        AgentProcesses::<false>.finish(&mut capture).unwrap();
        let read = |name| {
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(root.join("capture").join(name)).unwrap(),
            )
            .unwrap()
        };
        let memory = read("agent-memory.json");
        assert_eq!(memory["status"], "observed");
        assert!(memory["metrics"]["peak_rss_mib"].as_f64().unwrap() > 0.0);
        let worker = read("agent-workers.json");
        assert_eq!(worker["status"], "unavailable");
        assert!(worker["metrics"].as_object().unwrap().is_empty());
        let exported = capture.export_execution_namespace_state().unwrap();
        assert_eq!(exported["agent-memory"]["identity_available"], true);
        assert_eq!(exported["agent-memory"]["distinct_processes"], 1);
        assert_eq!(exported["agent-workers"]["identity_available"], false);
        drop(capture);
        drop(child);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_samples_application_below_an_excluded_supervisor() {
        use std::process::{Command, Stdio};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-memory-")
                .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "collectors::adapters::agent_processes::tests::supervisor_fixture_entry",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let mut child = FixtureChild(command.spawn().unwrap());
        let mut capture =
            Session::start_in_execution_namespace(&root.join("capture"), &["agent-memory".into()])
                .unwrap();
        let client = crate::launch::TargetLaunch::direct(&Command::new("/bin/sleep"));
        capture.agent_launch_prepared(&client);
        capture.attach_pid(child.0.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
            // Samples are owned by the sampler until it is stopped; allow the
            // fixture time to start before final collection.
            if measurements::process_tree_pids(child.0.id()).len() >= 3 {
                break;
            }
        }
        // Take an explicit sample after both children exist; the background
        // sampler is exercised separately and may run late under test load.
        let process = measurements::ProcessIdentity::read(child.0.id()).unwrap();
        let identity = capture.state::<State<true>>().borrow().identity.clone();
        let mut sample = Totals {
            excluded_images: vec![ProcessImage::read(std::process::id()).unwrap()],
            ..Totals::default()
        };
        sample.sample(process, identity.as_ref(), true);
        assert_eq!(
            sample.seen.len(),
            1,
            "unrelated sibling must not be included"
        );
        assert!(sample.peak_rss_kib > 0);
        AgentProcesses::<true>.finish(&mut capture).unwrap();
        drop(capture);
        drop(child.0.stdin.take());
        let _ = child.0.wait();
        drop(child);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "subprocess fixture for supervised process-tree sampling"]
    #[cfg(target_os = "linux")]
    fn supervisor_fixture_entry() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut unrelated = std::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        child.kill().unwrap();
        child.wait().unwrap();
        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_rejects_asb_ancestors_guardians_and_root_rebinding() {
        use std::process::{Command, Stdio};
        let spawn = || {
            FixtureChild(
                Command::new("/bin/cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        };
        let first = spawn();
        let second = spawn();
        let controller = measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let root_identity = measurements::ProcessIdentity::read(first.0.id()).unwrap();
        assert!(memory_root(Some(controller), None).is_none());
        assert!(memory_root(controller.parent(), None).is_none());
        assert!(memory_root(Some(root_identity), Some(root_identity)).is_none());
        assert_eq!(memory_root(Some(root_identity), None), Some(root_identity));
        for (name, rebind) in [("self", false), ("rebind", true)] {
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                &format!("asb-memory-{name}-"),
            )
            .unwrap();
            let mut capture =
                Session::start_with_collectors(&root, &["agent-memory".into()], None).unwrap();
            if rebind {
                capture.attach_pid(first.0.id()).unwrap();
                capture.attach_pid(second.0.id()).unwrap();
                capture.attach_pid(first.0.id()).unwrap();
            } else {
                capture.attach_pid(controller.pid).unwrap();
            }
            assert!(capture.state::<State<true>>().borrow().sampler.is_none());
            AgentProcesses::<true>.finish(&mut capture).unwrap();
            let result: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join("agent-memory.json")).unwrap()).unwrap();
            assert_eq!(result["status"], "unavailable");
            assert!(result["metrics"].as_object().unwrap().is_empty());
            assert!(result["reason"].as_str().unwrap().contains(if rebind {
                "root changed"
            } else {
                "excluding ASB"
            }));
            drop(capture);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn prepared_launch_uses_child_path_and_working_directory_for_entry_point_resolution() {
        let root = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("prepared-entry", None).attempt_id);
        fs::create_dir_all(root.join("runtime")).unwrap();
        fs::create_dir_all(root.join("workspace")).unwrap();
        fs::write(root.join("runtime/node"), "fixture runtime").unwrap();
        fs::write(root.join("workspace/client.js"), "#!/usr/bin/env node\n").unwrap();
        let path = root.join("runtime");
        let script = Identity::resolve_in(
            "client.js",
            &[],
            Some(path.as_os_str()),
            Some(&root.join("workspace")),
        );
        assert!(
            script.is_none(),
            "bare executable names must be resolved through PATH, not cwd"
        );
        let script = Identity::resolve_in(
            "./client.js",
            &[],
            Some(path.as_os_str()),
            Some(&root.join("workspace")),
        )
        .unwrap();
        assert_eq!(
            script.interpreter.unwrap(),
            fs::canonicalize(path.join("node")).unwrap()
        );
        let direct = Identity::resolve_in(
            "node",
            &["client.js".into(), "private-prompt".into()],
            Some(path.as_os_str()),
            Some(&root.join("workspace")),
        )
        .unwrap();
        assert_eq!(
            direct.executable,
            fs::canonicalize(root.join("workspace/client.js")).unwrap()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_target_does_not_guess_host_path_or_identify_the_gate_as_the_agent() {
        use std::os::unix::fs::PermissionsExt;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/agent-identity-fixtures")
            .join(crate::workloads::TaskIdentity::local("target-view", None).attempt_id);
        fs::create_dir_all(root.join("bin")).unwrap();
        let client = root.join("bin/fixture-client");
        fs::write(&client, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
        let mut session =
            Session::start_in_execution_namespace(&root.join("capture"), &["agent-workers".into()])
                .unwrap();
        let launch = crate::launch::ProcessLaunch::new("fixture-client");
        let (mut command, route) = launch.native(Some(Path::new("/not-the-client-asb-gate")));
        command.env_clear();
        session.agent_launch_prepared(&route.target(&command));
        assert!(session.state::<State<false>>().borrow().identity.is_none());
        command.env("PATH", root.join("bin"));
        session.agent_launch_prepared(&route.target(&command));
        assert_eq!(
            session
                .state::<State<false>>()
                .borrow()
                .identity
                .as_ref()
                .unwrap()
                .executable,
            fs::canonicalize(client).unwrap()
        );
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn namespace_capture_exports_only_bounded_aggregates_and_imports_through_owner() {
        let root = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("namespace-capture", None).attempt_id);
        let selected = vec!["agent-workers".into()];
        let mut capture =
            Session::start_in_execution_namespace(&root.join("guest"), &selected).unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("private-prompt-fixture")
            .env("PRIVATE_KEY", "private-key-fixture");
        capture.agent_launch_prepared(&crate::launch::TargetLaunch::direct(&command));
        capture.attach_pid(std::process::id()).unwrap();
        let exported = capture.export_execution_namespace_state().unwrap();
        assert_eq!(exported.len(), 1);
        assert!(exported.contains_key("agent-workers"));
        let serialized = serde_json::to_string(&exported).unwrap();
        assert!(!serialized.contains("private-prompt"));
        assert!(!serialized.contains("private-key"));
        assert!(!serialized.contains("executable"));
        assert!(serialized.len() < 1024);
        let mut host = Session::start_with_collectors(&root.join("host"), &selected, None).unwrap();
        let adapter = AgentProcesses::<false>;
        adapter
            .attach_isolated_pid(&mut host, std::process::id())
            .unwrap();
        host.import_execution_namespace_state(&exported).unwrap();
        adapter.finish(&mut host).unwrap();
        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("host/agent-workers.json")).unwrap())
                .unwrap();
        assert_eq!(result["source"], "execution-namespace-linux-proc-sampling");
        assert_eq!(result["status"], "observed");
        assert_eq!(
            result["sampling_interval_ms"],
            exported["agent-workers"]["sampling_interval_ms"]
        );
        assert!(
            !root.join("guest/system.json").exists(),
            "guest capture must not run host collectors"
        );
        assert!(!root.join("guest/cpu-accounting.json").exists());
        drop(host);
        drop(capture);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn namespace_capture_rejects_host_only_collectors_duplicates_and_malformed_counts() {
        let root = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("namespace-invalid", None).attempt_id);
        assert!(Session::start_in_execution_namespace(&root, &["perf".into()]).is_err());
        assert!(
            Session::start_in_execution_namespace(
                &root,
                &["agent-workers".into(), "agent-workers".into()]
            )
            .is_err()
        );
        let mut host =
            Session::start_with_collectors(&root, &["agent-workers".into()], None).unwrap();
        let adapter = AgentProcesses::<false>;
        let valid = serde_json::json!({"schema_version":1,"identity_available":true,"sampling_interval_ms":1000,
            "distinct_processes":1,"peak_rss_kib":1024,"samples":2,"incomplete":false});
        for (key, value) in [
            ("schema_version", serde_json::json!(2)),
            ("identity_available", serde_json::json!(false)),
            ("distinct_processes", serde_json::json!(100001)),
            ("samples", serde_json::json!(0)),
            ("sampling_interval_ms", serde_json::json!(0)),
            ("sampling_interval_ms", serde_json::json!(90000)),
            ("private_prompt", serde_json::json!("must-not-import")),
            ("scope_failure", serde_json::json!("PRIVATE_REQUEST")),
        ] {
            let mut changed = valid.clone();
            changed[key] = value;
            assert!(
                adapter
                    .import_execution_namespace_state(&mut host, &changed)
                    .is_err()
            );
        }
        let mut valid_failure = valid.clone();
        valid_failure["incomplete"] = serde_json::json!(true);
        valid_failure["scope_failure"] = serde_json::json!("PRIVATE_REQUEST");
        assert!(
            adapter
                .import_execution_namespace_state(&mut host, &valid_failure)
                .is_err()
        );
        valid_failure["scope_failure"] = serde_json::json!(
            "Agent process root changed after sampler attachment; no mixed-scope metrics are published."
        );
        adapter
            .import_execution_namespace_state(&mut host, &valid_failure)
            .unwrap();
        drop(host);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_identity_does_not_match_an_unrelated_process() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let identity = Identity {
            executable: PathBuf::from("/not/the/selected/agent"),
            interpreter: None,
            runtime_arguments: None,
        };
        assert!(!identity.matches(Path::new("/proc/self")));
        let identity =
            Identity::resolve(std::env::current_exe().unwrap().to_str().unwrap(), &[]).unwrap();
        assert!(identity.matches(Path::new("/proc/self")));
        assert!(process_memory(Path::new("/proc/self")).unwrap().1 > 0);
    }

    #[cfg(unix)]
    #[test]
    fn script_match_requires_both_interpreter_and_exact_entry_point() {
        use std::os::unix::fs::symlink;
        let root =
            std::env::temp_dir().join(format!("asb-process-identity-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let script = root.join("agent.js");
        fs::write(&script, "fixture").unwrap();
        let executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let identity = Identity {
            executable: fs::canonicalize(&script).unwrap(),
            interpreter: Some(executable.clone()),
            runtime_arguments: None,
        };
        symlink(&executable, root.join("exe")).unwrap();
        fs::write(
            root.join("cmdline"),
            format!("runtime\0{}\0--prompt\0", script.display()),
        )
        .unwrap();
        assert!(identity.matches(&root));
        fs::write(
            root.join("cmdline"),
            format!("runtime\0-e\0{}\0", script.display()),
        )
        .unwrap();
        assert!(!identity.matches(&root));
        fs::write(
            root.join("cmdline"),
            format!("runtime\0tool.js\0{}\0", script.display()),
        )
        .unwrap();
        assert!(!identity.matches(&root));
        fs::remove_file(root.join("exe")).unwrap();
        symlink("/not/the/interpreter", root.join("exe")).unwrap();
        fs::write(root.join("cmdline"), format!("cat\0{}\0", script.display())).unwrap();
        assert!(!identity.matches(&root));
        assert!(
            !identity.matches_sample(&root, true),
            "an admitted PID must still use its selected interpreter"
        );
        let mut totals = Totals::default();
        let generation = (123, 456);
        totals.seen.insert(generation);
        totals.admitted.insert(generation);
        assert!(!totals.matches_process(&root, generation, &identity));
        assert!(!totals.admitted.contains(&generation));
        assert!(totals.seen.contains(&generation));
        fs::remove_file(root.join("exe")).unwrap();
        symlink(&executable, root.join("exe")).unwrap();
        fs::write(root.join("cmdline"), b"runtime\0unrelated-script.js\0").unwrap();
        assert!(identity.matches_sample(&root, true));
        assert!(
            !totals.matches_process(&root, generation, &identity),
            "returning to the same interpreter cannot inherit historical admission"
        );
        let inline = Identity {
            executable,
            interpreter: None,
            runtime_arguments: Some(("-c".into(), "agent_launcher()".into())),
        };
        fs::write(
            root.join("cmdline"),
            b"python\0-c\0agent_launcher()\0prompt\0",
        )
        .unwrap();
        assert!(inline.matches(&root));
        fs::write(root.join("cmdline"), b"python\0-c\0tool_call()\0").unwrap();
        assert!(!inline.matches(&root));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn admitted_agent_remains_sampled_after_title_change_without_admitting_other_node_tasks() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Child, Command, Stdio};
        struct OwnedChild(Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let root = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("renamed-agent", None).attempt_id);
        fs::create_dir_all(&root).unwrap();
        let script = root.join("agent.js");
        fs::write(&script, "setTimeout(() => process.exit(3), 10000); console.log('ready'); process.stdin.on('data', () => { process.title = 'renamed-agent'; console.log('renamed'); });").unwrap();
        let identity = Identity::resolve("node", &[script.to_string_lossy().into_owned()])
            .expect("Node is required by the offline replay tests");
        let mut agent = OwnedChild(
            Command::new("node")
                .arg(&script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut output = BufReader::new(agent.0.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        let generation = measurements::ProcessIdentity::read(agent.0.id()).unwrap();
        let mut totals = Totals::default();
        agent
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"rename\n")
            .unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "renamed");
        assert!(!identity.matches(&PathBuf::from(format!("/proc/{}", agent.0.id()))));
        // Pi can rewrite argv before the one-second sampler sees it. The PID
        // returned by the exact direct launch is the only permitted admission
        // path in that case; a later matching Node process is still excluded.
        totals
            .declared
            .insert((generation.pid, generation.start_time_ticks));
        totals.sample(generation, Some(&identity), false);
        assert_eq!(totals.samples, 1);
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(100));
            totals.sample(generation, Some(&identity), false);
        }
        assert_eq!(
            totals.samples, 21,
            "sampling must continue beyond the initial title change"
        );
        assert_eq!(totals.seen.len(), 1);
        let other = OwnedChild(
            Command::new("node")
                .args(["-e", "setTimeout(() => {}, 10000)"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let other_generation = measurements::ProcessIdentity::read(other.0.id()).unwrap();
        totals.sample(other_generation, Some(&identity), false);
        assert_eq!(
            totals.samples, 21,
            "same interpreter is not sufficient for initial admission"
        );
        assert_eq!(totals.seen.len(), 1);
        agent.0.kill().unwrap();
        agent.0.wait().unwrap();
        totals.sample(generation, Some(&identity), false);
        assert_eq!(
            totals.samples, 21,
            "an exited PID lifetime cannot add observations"
        );
        drop(other);
        drop(agent);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stopping_sampler_does_not_wait_for_a_long_sampling_interval() {
        let (control, receiver) = mpsc::channel();
        let sampler = Sampler {
            control,
            thread: Some(thread::spawn(move || {
                let _ = receiver.recv_timeout(Duration::from_secs(60));
                Totals::default()
            })),
        };
        let start = std::time::Instant::now();
        assert!(sampler.finish().seen.is_empty());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
