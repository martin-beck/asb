//! Collector-independent ownership and capture facts, never metric/tool policy.
#[cfg(test)]
use super::snapshot::ProcessTreeSnapshot;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU32;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod owned_channel;

#[cfg(target_os = "linux")]
use owned_channel::OwnedChannel;

#[cfg(test)]
#[derive(Clone)]
struct Fault {
    kind: &'static str,
    reached: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}
#[cfg(all(test, target_os = "linux"))]
type TestExitPause = Arc<std::sync::Mutex<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>>>;
#[cfg(test)]
thread_local! {
    static FAULT: std::cell::RefCell<Option<Fault>> = const { std::cell::RefCell::new(None) };
}
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static WORKER_SPAWN_FAULT: std::cell::RefCell<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static STARTUP_STATE_FAULT: std::cell::RefCell<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static ADMISSION_CLEANUP_FAULT: std::cell::RefCell<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static MARKER_ADMISSION_FAULT: std::cell::RefCell<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static MARKER_SENT_FAULT: std::cell::RefCell<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static CUSTODY_SPAWN_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "linux")]
thread_local! {
    static STARTUP_FAILURE_STOP_REQUESTS: std::cell::RefCell<Option<Vec<Arc<AtomicBool>>>> = const { std::cell::RefCell::new(None) };
    static STARTUP_CUSTODY: std::cell::RefCell<Option<StartupCustody>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct StartupCustody {
    owner: Arc<crate::output_lock::OutputLock>,
    failure: Arc<std::sync::Mutex<Option<String>>>,
}

#[cfg(target_os = "linux")]
pub(crate) struct StartupFailureStopGuard {
    previous_requests: Option<Vec<Arc<AtomicBool>>>,
    previous_custody: Option<StartupCustody>,
}

#[cfg(target_os = "linux")]
impl StartupFailureStopGuard {
    pub(crate) fn install(
        requests: Vec<Arc<AtomicBool>>,
        owner: Arc<crate::output_lock::OutputLock>,
        failure: Arc<std::sync::Mutex<Option<String>>>,
    ) -> Self {
        let previous_requests = STARTUP_FAILURE_STOP_REQUESTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            let previous = slot.take();
            let mut active = previous.clone().unwrap_or_default();
            active.extend(requests);
            *slot = Some(active);
            previous
        });
        let previous_custody = STARTUP_CUSTODY
            .with(|slot| slot.borrow_mut().replace(StartupCustody { owner, failure }));
        Self {
            previous_requests,
            previous_custody,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for StartupFailureStopGuard {
    fn drop(&mut self) {
        STARTUP_FAILURE_STOP_REQUESTS
            .with(|slot| *slot.borrow_mut() = self.previous_requests.take());
        STARTUP_CUSTODY.with(|slot| *slot.borrow_mut() = self.previous_custody.take());
    }
}

#[cfg(target_os = "linux")]
pub(super) fn request_startup_failure_stops() {
    STARTUP_FAILURE_STOP_REQUESTS.with(|slot| {
        for request in slot.borrow().iter().flatten() {
            request.store(true, Ordering::Release);
        }
    });
}

#[cfg(target_os = "linux")]
pub(super) fn register_startup_failure_stop(request: Arc<AtomicBool>) {
    STARTUP_FAILURE_STOP_REQUESTS.with(|slot| {
        if let Some(requests) = slot.borrow_mut().as_mut() {
            requests.push(request);
        }
    });
}

#[cfg(target_os = "linux")]
pub(crate) fn current_startup_owner() -> Option<Arc<crate::output_lock::OutputLock>> {
    STARTUP_CUSTODY.with(|slot| slot.borrow().as_ref().map(|context| context.owner.clone()))
}

#[cfg(target_os = "linux")]
pub(crate) fn record_current_custody_failure(reason: String) {
    STARTUP_CUSTODY.with(|slot| {
        if let Some(context) = slot.borrow().as_ref() {
            *context
                .failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
        }
    });
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn inject_worker_spawn_failure(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    WORKER_SPAWN_FAULT.with(|slot| *slot.borrow_mut() = Some((reached, release)));
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn inject_admission_cleanup_failure(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    ADMISSION_CLEANUP_FAULT.with(|slot| *slot.borrow_mut() = Some((reached, release)));
}

#[cfg(test)]
pub(super) fn inject_delayed_capture_cleanup(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    FAULT.with(|slot| {
        *slot.borrow_mut() = Some(Fault {
            kind: "read",
            reached,
            release,
        });
    });
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn inject_early_capture_failure(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    inject_delayed_capture_cleanup(reached, release);
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn inject_principal_exit_pause(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    FAULT.with(|slot| {
        *slot.borrow_mut() = Some(Fault {
            kind: "principal-exit",
            reached,
            release,
        })
    });
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn inject_before_principal_pause(reached: Arc<AtomicBool>, release: Arc<AtomicBool>) {
    FAULT.with(|slot| {
        *slot.borrow_mut() = Some(Fault {
            kind: "before-principal",
            reached,
            release,
        })
    });
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn pause_test_principal_exit(
    producer: &Producer,
    reached: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
) {
    if let Some(Active::Process(process)) = producer.active.as_ref() {
        *process.test_exit_pause.lock().unwrap() = Some((reached, release));
    }
}

#[derive(Clone)]
pub(crate) struct Completion {
    pub exit: Option<ExitStatus>,
    pub guardian_cleanup_confirmed: Option<bool>,
    pub capture_complete: bool,
    pub interruption_requested: bool,
    pub interruption_acknowledged: bool,
    pub interruption_requested_evidence: Option<bool>,
    pub interruption_acknowledged_evidence: Option<bool>,
    pub error: Option<String>,
    pub(crate) stop_preceded_terminal_observation: Option<bool>,
    pub(crate) cancelled_before_principal: bool,
    custody_receipt: Option<Arc<AtomicBool>>,
    both_pipe_eofs_observed: bool,
    pump_joined: bool,
}

/// Each producer pipe returned EOF during the pump, which subsequently flushed
/// and joined after guardian settlement. These observations need not be
/// simultaneous and do not prove durable absence of writers: a pipe may be
/// reopened through procfs. They do not authorize capture publication or prove
/// collection, parsing, lifecycle, or capture-path completeness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PipeEofObservation {
    BothObservedDuringPump,
    Unavailable,
}

impl Completion {
    #[cfg(target_os = "linux")]
    pub(crate) fn eventual_custody_receipt(&self) -> Option<Arc<AtomicBool>> {
        self.custody_receipt.clone()
    }
    #[allow(dead_code)] // Prerequisite for the separately reviewed supervisor path.
    pub(crate) fn pipe_eof_observation(&self) -> PipeEofObservation {
        if self.pump_joined && self.both_pipe_eofs_observed {
            PipeEofObservation::BothObservedDuringPump
        } else {
            PipeEofObservation::Unavailable
        }
    }

    fn failed(exit: Option<ExitStatus>, reason: impl Into<String>) -> Self {
        Self {
            exit,
            guardian_cleanup_confirmed: None,
            capture_complete: false,
            interruption_requested: false,
            interruption_acknowledged: false,
            interruption_requested_evidence: None,
            interruption_acknowledged_evidence: None,
            error: Some(reason.into()),
            stop_preceded_terminal_observation: None,
            cancelled_before_principal: false,
            custody_receipt: None,
            both_pipe_eofs_observed: false,
            pump_joined: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn test_failed(reason: &str) -> Self {
        Self::failed(None, reason)
    }
    #[cfg(test)]
    pub fn test_completed(exit: ExitStatus) -> Self {
        Self {
            exit: Some(exit),
            guardian_cleanup_confirmed: None,
            capture_complete: true,
            interruption_requested: false,
            interruption_acknowledged: false,
            interruption_requested_evidence: Some(false),
            interruption_acknowledged_evidence: Some(false),
            error: None,
            stop_preceded_terminal_observation: None,
            cancelled_before_principal: false,
            custody_receipt: None,
            both_pipe_eofs_observed: false,
            pump_joined: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn with_stop_observation(mut self, before: Option<bool>) -> Self {
        self.stop_preceded_terminal_observation = before;
        self
    }
    #[cfg(test)]
    pub(crate) fn with_interruption(mut self, requested: bool, acknowledged: bool) -> Self {
        self.interruption_requested = requested;
        self.interruption_acknowledged = acknowledged;
        self.interruption_requested_evidence = Some(requested);
        self.interruption_acknowledged_evidence = Some(acknowledged);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_custody_receipt(mut self, receipt: Arc<AtomicBool>) -> Self {
        self.guardian_cleanup_confirmed = Some(false);
        self.capture_complete = false;
        self.custody_receipt = Some(receipt);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_cancelled_before_principal(mut self, cleanup_confirmed: bool) -> Self {
        self.cancelled_before_principal = true;
        self.guardian_cleanup_confirmed = Some(cleanup_confirmed);
        self
    }
}

pub(crate) const MAX_STREAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Output and graceful-flush policy is supplied by the owning adapter.
#[derive(Clone, Copy)]
pub(crate) struct Policy {
    pub stream_bytes: u64,
    pub graceful: Option<Duration>,
}

#[cfg(target_os = "linux")]
thread_local! {
    static SUPERVISOR_COMPRESSION: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

/// Scope compression to one producer admission, without changing ordinary
/// collector policies or any concurrent admission on another thread.
#[cfg(target_os = "linux")]
pub(crate) fn with_supervisor_compression<T>(
    config: Option<(u64, u64)>,
    action: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<(u64, u64)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SUPERVISOR_COMPRESSION.with(|value| value.set(self.0));
        }
    }
    let previous = SUPERVISOR_COMPRESSION.with(|value| value.replace(config));
    let _restore = Restore(previous);
    action()
}

#[cfg(target_os = "linux")]
pub(super) fn supervisor_capture_reservations(policy: Policy) -> [u64; 2] {
    let stored = SUPERVISOR_COMPRESSION
        .with(std::cell::Cell::get)
        .map_or(policy.stream_bytes, |(_, stored)| stored);
    [stored, policy.stream_bytes]
}

pub(crate) fn command(
    launch: &mut crate::launch::ProcessLaunch,
) -> Result<(Command, crate::launch::CommandRoute), String> {
    if crate::tools::host_executable(std::path::Path::new(&launch.program)).is_none() {
        return Err(format!(
            "collector executable is missing or not executable: {}",
            launch.program.to_string_lossy()
        ));
    }
    #[cfg(target_os = "linux")]
    return Ok(launch.native(Some(
        &super::snapshot::runtime().map_err(|error| error.to_string())?,
    )));
    #[cfg(not(target_os = "linux"))]
    Ok(launch.native(None))
}

#[cfg(target_os = "linux")]
pub(crate) fn natural_command(
    launch: &mut crate::launch::ProcessLaunch,
) -> Result<(Command, crate::launch::CommandRoute), String> {
    command(launch)
}

pub(crate) struct Producer {
    active: Option<Active>,
    completion: Option<Completion>,
    #[cfg(target_os = "linux")]
    channel: Option<OwnedChannel>,
    #[cfg(target_os = "linux")]
    retain_marker_channel: bool,
}

#[derive(Clone, Copy)]
enum SpawnMode {
    Ordinary,
    #[cfg(target_os = "linux")]
    OwnedChannel,
    #[cfg(target_os = "linux")]
    RetryBusyExecutable,
}

#[cfg(target_os = "linux")]
pub(super) struct PreparedOwnedChannel(OwnedChannel, std::process::Stdio);

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct SpawnCustody {
    pub(super) safe_to_release: bool,
    pub(super) receipt: Option<Arc<AtomicBool>>,
}

#[cfg(target_os = "linux")]
pub(crate) enum StartupPoll {
    Running,
    PrincipalExited,
    CaptureFailed(String),
    Complete(Completion),
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) enum MarkerHandoffFailure {
    Interrupted,
    Failed(String),
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct StartupObservation {
    principal_state: Arc<AtomicU32>,
    early_failure: Arc<std::sync::Mutex<Option<EarlyFailure>>>,
    completion: Arc<std::sync::Mutex<Option<Completion>>>,
    stop_budget: Duration,
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct EarlyFailure {
    reason: String,
    cancelled_before_principal: bool,
}

#[cfg(target_os = "linux")]
impl StartupObservation {
    pub(crate) fn stop_budget(&self) -> Duration {
        self.stop_budget
    }
    pub(crate) fn terminal(&self) -> Option<Completion> {
        self.completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    pub(crate) fn stop_preceded_exit(&self) -> Option<bool> {
        match self.principal_state.load(Ordering::Acquire) {
            1 => Some(false),
            u32::MAX => Some(true),
            _ => None,
        }
    }
    pub(crate) fn capture_failure(&self) -> Option<String> {
        self.early_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|failure| failure.reason.clone())
    }
    pub(crate) fn failure(&self) -> Option<String> {
        if let Some(error) = self.capture_failure() {
            return Some(format!("capture failed: {error}; cleanup remains pending"));
        }
        if matches!(self.principal_state.load(Ordering::Acquire), 1 | u32::MAX) {
            if let Some(error) = self.capture_failure() {
                return Some(format!("capture failed: {error}; cleanup remains pending"));
            }
            return Some("collector principal exited; cleanup remains pending".into());
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn inject_test_failure(&self) {
        *self.early_failure.lock().unwrap() = Some(EarlyFailure {
            reason: "injected capture failure".into(),
            cancelled_before_principal: false,
        });
    }
}

enum Active {
    #[cfg(target_os = "linux")]
    Process(Process),
    #[cfg(test)]
    Snapshot(ProcessTreeSnapshot),
}
impl Producer {
    #[cfg(target_os = "linux")]
    pub(super) fn validate_policy(policy: Policy) -> Result<(), String> {
        let maximum = SUPERVISOR_COMPRESSION
            .with(std::cell::Cell::get)
            .map_or(MAX_STREAM_BYTES, |_| {
                super::supervisor_stream::MAX_DECODED_BYTES
            });
        if policy.stream_bytes == 0
            || policy.stream_bytes > maximum
            || policy
                .graceful
                .is_some_and(|grace| grace.is_zero() || grace > MAX_GRACEFUL_STOP_BUDGET)
        {
            return Err("invalid collector capture policy".into());
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn snapshot(snapshot: ProcessTreeSnapshot) -> Self {
        Self {
            active: Some(Active::Snapshot(snapshot)),
            completion: None,
            #[cfg(target_os = "linux")]
            channel: None,
            #[cfg(target_os = "linux")]
            retain_marker_channel: false,
        }
    }
    pub fn spawn_with_dependency(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        dependency: Option<Arc<dyn Send + Sync>>,
    ) -> Result<Self, String> {
        Self::spawn_with_dependency_and_startup_timeout(
            command, route, policy, files, dependency, None,
        )
    }

    pub(crate) fn spawn_with_dependency_and_startup_timeout(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        dependency: Option<Arc<dyn Send + Sync>>,
        startup_timeout: Option<Duration>,
    ) -> Result<Self, String> {
        Self::spawn_inner(
            command,
            route,
            policy,
            files,
            dependency,
            startup_timeout,
            SpawnMode::Ordinary,
            #[cfg(target_os = "linux")]
            (None, None),
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn spawn_with_reserved_custody(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        startup_timeout: Duration,
        custody: &mut SpawnCustody,
    ) -> Result<Self, String> {
        Self::spawn_inner(
            command,
            route,
            policy,
            files,
            None,
            Some(startup_timeout),
            SpawnMode::Ordinary,
            (None, Some(custody)),
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn spawn_with_busy_exec_retry(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
    ) -> Result<Self, String> {
        Self::spawn_inner(
            command,
            route,
            policy,
            files,
            None,
            None,
            SpawnMode::RetryBusyExecutable,
            (None, None),
        )
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Explicit opt-in; no production caller until qualified.
    pub(crate) fn spawn_with_owned_channel(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        dependency: Option<Arc<dyn Send + Sync>>,
        startup_timeout: Option<Duration>,
        _helper: &std::path::Path,
    ) -> Result<Self, String> {
        Self::spawn_inner(
            command,
            route,
            policy,
            files,
            dependency,
            startup_timeout,
            SpawnMode::OwnedChannel,
            (None, None),
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn prepare_owned_channel() -> Result<PreparedOwnedChannel, String> {
        #[cfg(test)]
        if TEST_CHANNEL_PAIR_FAILURE.with(|fault| fault.replace(false)) {
            return Err("injected owned channel failure".into());
        }
        OwnedChannel::pair()
            .map(|(parent, child)| PreparedOwnedChannel(parent, child))
            .map_err(|error| error.to_string())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn spawn_with_prepared_owned_channel(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        startup_timeout: Duration,
        channel: PreparedOwnedChannel,
        custody: &mut SpawnCustody,
    ) -> Result<Self, String> {
        Self::spawn_inner(
            command,
            route,
            policy,
            files,
            None,
            Some(startup_timeout),
            SpawnMode::OwnedChannel,
            (Some(channel), Some(custody)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_inner(
        command: &mut Command,
        route: crate::launch::CommandRoute,
        policy: Policy,
        files: [File; 2],
        dependency: Option<Arc<dyn Send + Sync>>,
        startup_timeout: Option<Duration>,
        mode: SpawnMode,
        #[cfg(target_os = "linux")] prepared: (
            Option<PreparedOwnedChannel>,
            Option<&mut SpawnCustody>,
        ),
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let (prepared_channel, mut custody) = prepared;
            if let Some(custody) = custody.as_deref_mut() {
                custody.safe_to_release = true;
            }
            let request_channel = matches!(mode, SpawnMode::OwnedChannel);
            let retry_busy_exec = matches!(mode, SpawnMode::RetryBusyExecutable);
            // Privileged launchers may suppress forwarding a targeted SIGINT
            // when the sender and their child share a process group.
            command.env("ASB_GATE_SEPARATE_PRINCIPAL_GROUP", "1");
            Self::validate_policy(policy)?;
            let channel = if request_channel {
                let PreparedOwnedChannel(parent, child) = match prepared_channel {
                    Some(channel) => channel,
                    None => Self::prepare_owned_channel()?,
                };
                command.stdin(child);
                command.env(crate::process_gate::COLLECTOR_CHANNEL_STDIN, "1");
                Some(parent)
            } else {
                command.stdin(std::process::Stdio::null());
                command.env_remove(crate::process_gate::COLLECTOR_CHANNEL_STDIN);
                None
            };
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let gate = route.validate_gate(command).and_then(|validated| {
                let admission = if retry_busy_exec {
                    crate::process_gate::Admission::with_natural_descendants(validated)
                } else if request_channel {
                    crate::process_gate::Admission::with_measured_principal_control(validated)
                } else {
                    crate::process_gate::Admission::with_principal_control(validated)
                };
                admission
                    .map(|admission| {
                        if retry_busy_exec {
                            admission.with_busy_exec_retry()
                        } else {
                            admission
                        }
                    })
                    .and_then(|admission| match startup_timeout {
                        Some(timeout) => admission.spawn_with_startup_timeout(timeout),
                        None => admission.spawn(),
                    })
            });
            // Command retains configured Stdio after spawn, including on failure.
            // Only the spawned guardian and its principal may keep the peer.
            if request_channel {
                command.stdin(std::process::Stdio::null());
                command.env_remove(crate::process_gate::COLLECTOR_CHANNEL_STDIN);
            }
            let gate = gate.map_err(|error| error.to_string())?;
            if let Some(custody) = custody.as_deref_mut() {
                custody.safe_to_release = false;
            }
            let stopped = Arc::new(AtomicBool::new(false));
            let request = Arc::clone(&stopped);
            let principal_state = Arc::new(AtomicU32::new(0));
            let worker_principal_state = Arc::clone(&principal_state);
            let early_failure = Arc::new(std::sync::Mutex::new(None));
            let worker_early_failure = Arc::clone(&early_failure);
            let completion = Arc::new(std::sync::Mutex::new(None));
            let worker_completion = Arc::clone(&completion);
            #[cfg(test)]
            let test_exit_pause = Arc::new(std::sync::Mutex::new(None));
            #[cfg(test)]
            let worker_exit_pause = Arc::clone(&test_exit_pause);
            let measured_principal = request_channel || retry_busy_exec;
            let natural_descendants = retry_busy_exec;
            let supervisor_compressed = SUPERVISOR_COMPRESSION.with(std::cell::Cell::get);
            let id = gate.id();
            let pending_gate = Arc::new(std::sync::Mutex::new(Some(gate)));
            let worker_gate = Arc::clone(&pending_gate);
            #[cfg(test)]
            let fault = FAULT.with(|fault| fault.borrow_mut().take());
            let worker = move || {
                #[cfg(test)]
                if let Some(fault) = &fault
                    && fault.kind == "worker-panic"
                {
                    fault.reached.store(true, Ordering::Release);
                    while !fault.release.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    panic!("injected outer capture worker panic");
                }
                let result = capture(
                    worker_gate
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                        .expect("collector gate is assigned once"),
                    files,
                    policy,
                    supervisor_compressed,
                    &request,
                    dependency,
                    (
                        measured_principal,
                        natural_descendants,
                        &worker_principal_state,
                    ),
                    &worker_early_failure,
                    #[cfg(test)]
                    &worker_exit_pause,
                    #[cfg(test)]
                    fault,
                );
                *worker_completion
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result.clone());
                result
            };
            #[cfg(test)]
            let spawn_fault = WORKER_SPAWN_FAULT.with(|slot| slot.borrow_mut().take());
            #[cfg(test)]
            let handle = if spawn_fault.is_some() {
                drop(worker);
                Err(io::Error::other("injected collector worker spawn failure"))
            } else {
                std::thread::Builder::new()
                    .name("asb-collector-producer".into())
                    .spawn(worker)
            };
            #[cfg(not(test))]
            let handle = std::thread::Builder::new()
                .name("asb-collector-producer".into())
                .spawn(worker);
            let handle = match handle {
                Ok(handle) => handle,
                Err(error) => {
                    request_startup_failure_stops();
                    #[cfg(test)]
                    if let Some((reached, release)) = spawn_fault {
                        reached.store(true, Ordering::Release);
                        while !release.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    let mut gate = pending_gate
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                        .expect("failed worker retains collector gate");
                    #[cfg(test)]
                    let cleanup_fault =
                        ADMISSION_CLEANUP_FAULT.with(|slot| slot.borrow_mut().take());
                    let deadline = Instant::now() + GUARDIAN_SETTLEMENT_BUDGET;
                    #[cfg(test)]
                    let cleanup = if cleanup_fault.is_some() {
                        gate.cancel_unadmitted_inject_observation_error()
                            .expect("fixture collector gate remains unadmitted")
                            .err()
                    } else {
                        None
                    };
                    #[cfg(not(test))]
                    let cleanup: Option<io::Error> = None;
                    let cleanup =
                        cleanup.or_else(|| match gate.cancel_unadmitted_until(deadline) {
                            Some(result) => result.err(),
                            None => {
                                let _ = gate.request_cancel();
                                loop {
                                    match gate.try_wait() {
                                        Ok(Some(_)) => break None,
                                        Ok(None) if Instant::now() < deadline => {
                                            std::thread::sleep(Duration::from_millis(5));
                                        }
                                        Ok(None) => {
                                            break Some(io::Error::other(
                                                "collector guardian cleanup deadline exceeded",
                                            ));
                                        }
                                        Err(error) => break Some(error),
                                    }
                                }
                            }
                        });
                    if cleanup.is_none()
                        && let Some(custody) = custody.as_deref_mut()
                    {
                        custody.safe_to_release = true;
                    }
                    if let Some(cleanup) = &cleanup {
                        let context = STARTUP_CUSTODY.with(|slot| slot.borrow().clone());
                        if let Some(context) = context {
                            let receipt = gate.retain_until_reaped();
                            if let Some(custody) = custody {
                                custody.receipt = receipt.clone();
                            }
                            let mut failure = context
                                .failure
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            *failure = Some(format!(
                                "collector worker admission cleanup unconfirmed: {cleanup}"
                            ));
                            drop(failure);
                            if let Some(receipt) = receipt {
                                #[cfg(test)]
                                if let Some((reached, release)) = cleanup_fault {
                                    let actual = receipt;
                                    let held = Arc::new(AtomicBool::new(false));
                                    let published = held.clone();
                                    std::thread::spawn(move || {
                                        reached.store(true, Ordering::Release);
                                        while !release.load(Ordering::Acquire)
                                            || !actual.load(Ordering::Acquire)
                                        {
                                            std::thread::sleep(Duration::from_millis(5));
                                        }
                                        published.store(true, Ordering::Release);
                                    });
                                    super::retain_owner_until_custody(held, Some(context.owner));
                                } else {
                                    super::retain_owner_until_custody(receipt, Some(context.owner));
                                }
                                #[cfg(not(test))]
                                super::retain_owner_until_custody(receipt, Some(context.owner));
                            } else {
                                std::mem::forget(context.owner);
                            }
                        }
                    }
                    return Err(match cleanup {
                        Some(cleanup) => format!(
                            "cannot start collector capture worker: {error}; unadmitted guardian cleanup is unconfirmed: {cleanup}"
                        ),
                        None => format!(
                            "cannot start collector capture worker: {error}; unadmitted guardian cleanup completed"
                        ),
                    });
                }
            };
            Ok(Self {
                active: Some(Active::Process(Process {
                    id,
                    stop: stopped,
                    handle: Some(handle),
                    policy,
                    principal_state,
                    early_failure,
                    completion,
                    #[cfg(test)]
                    test_exit_pause,
                })),
                completion: None,
                channel,
                retain_marker_channel: false,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                command,
                route,
                policy,
                files,
                dependency,
                startup_timeout,
                mode,
            );
            Err("owned collector process capture requires Linux native gate supervision".into())
        }
    }
    pub fn poll(&mut self) -> Result<Option<Completion>, String> {
        self.poll_with_owner(None)
    }

    pub(crate) fn poll_with_owner(
        &mut self,
        owner: Option<Arc<crate::output_lock::OutputLock>>,
    ) -> Result<Option<Completion>, String> {
        if let Some(completion) = &self.completion {
            if let Some(owner) = owner {
                if let Some(receipt) = &completion.custody_receipt {
                    super::retain_owner_until_custody(Arc::clone(receipt), Some(owner));
                } else if completion.guardian_cleanup_confirmed != Some(true) {
                    std::mem::forget(owner);
                }
            }
            return Ok(Some(completion.clone()));
        }
        #[cfg(target_os = "linux")]
        if let Some(Active::Process(process)) = self.active.as_ref()
            && process
                .handle
                .as_ref()
                .is_none_or(|handle| handle.is_finished())
        {
            return Ok(Some(self.stop_before_with_owner(
                Instant::now() + self.stop_budget(),
                owner,
            )));
        }
        Ok(None)
    }

    pub(crate) fn startup_poll(&mut self) -> Result<Option<Completion>, String> {
        #[cfg(target_os = "linux")]
        {
            match self.startup_state()? {
                StartupPoll::Running => Ok(None),
                StartupPoll::PrincipalExited => {
                    Err("collector principal exited; cleanup remains pending".into())
                }
                StartupPoll::CaptureFailed(error) => Err(format!(
                    "collector capture failed during startup: {error}; cleanup remains pending"
                )),
                StartupPoll::Complete(completion) => Ok(Some(completion)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        self.poll()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn startup_state(&mut self) -> Result<StartupPoll, String> {
        if self.worker_finished() {
            return self
                .poll()
                .map(|completion| completion.map_or(StartupPoll::Running, StartupPoll::Complete));
        }
        if let Some(error) = self.early_failure() {
            return Ok(StartupPoll::CaptureFailed(error));
        }
        #[cfg(test)]
        if let Some((reached, release)) = STARTUP_STATE_FAULT.with(|slot| slot.borrow_mut().take())
        {
            reached.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if self.startup_observation().is_some_and(|observation| {
            matches!(
                observation.principal_state.load(Ordering::Acquire),
                1 | u32::MAX
            )
        }) {
            if let Some(error) = self.early_failure() {
                return Ok(StartupPoll::CaptureFailed(error));
            }
            return Ok(StartupPoll::PrincipalExited);
        }
        Ok(StartupPoll::Running)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn startup_observation(&self) -> Option<StartupObservation> {
        match self.active.as_ref() {
            Some(Active::Process(process)) => Some(StartupObservation {
                principal_state: Arc::clone(&process.principal_state),
                early_failure: Arc::clone(&process.early_failure),
                completion: Arc::clone(&process.completion),
                stop_budget: process.policy.graceful.unwrap_or_default()
                    + GUARDIAN_SETTLEMENT_BUDGET,
            }),
            #[cfg(test)]
            Some(Active::Snapshot(_)) => None,
            None => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn early_failure(&self) -> Option<String> {
        match self.active.as_ref() {
            Some(Active::Process(process)) => process
                .early_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|failure| failure.reason.clone()),
            #[cfg(test)]
            Some(Active::Snapshot(_)) => None,
            None => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn independent_early_failure(&self) -> bool {
        match self.active.as_ref() {
            Some(Active::Process(process)) => process
                .early_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|failure| !failure.cancelled_before_principal),
            #[cfg(test)]
            Some(Active::Snapshot(_)) => false,
            None => false,
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn inject_test_early_failure(&self) {
        if let Some(Active::Process(process)) = self.active.as_ref() {
            *process.early_failure.lock().unwrap() = Some(EarlyFailure {
                reason: "injected capture failure".into(),
                cancelled_before_principal: false,
            });
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Explicit opt-in; no production caller until qualified.
    fn channel_available(&mut self) -> Result<(), String> {
        if self.poll()?.is_some()
            || matches!(self.active.as_ref(), Some(Active::Process(process)) if process.stop.load(Ordering::Acquire))
        {
            if !self.retain_marker_channel {
                self.channel.take();
            }
            return Err("collector producer is stopped or stopping".into());
        }
        match self.active.as_ref() {
            Some(Active::Process(process)) => match process.principal_state.load(Ordering::Acquire)
            {
                0 => return Err("collector principal admission is pending".into()),
                1 | u32::MAX => {
                    if !self.retain_marker_channel {
                        self.channel.take();
                    }
                    return Err("collector principal has exited".into());
                }
                _ => {}
            },
            #[cfg(test)]
            Some(Active::Snapshot(_)) => return Err("collector channel is unavailable".into()),
            None => return Err("collector channel is unavailable".into()),
        }
        self.channel
            .as_ref()
            .ok_or("collector channel is unavailable")?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Infrastructure only; no production caller has been qualified.
    pub(crate) fn channel_poll_fd(&mut self) -> Result<std::os::fd::RawFd, String> {
        self.channel_available()?;
        Ok(self.channel.as_ref().expect("checked channel").raw_fd())
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Marker startup remains opt-in until integration is qualified.
    pub(crate) fn channel_send_marker(
        &mut self,
        marker: std::os::fd::BorrowedFd<'_>,
        check_health: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), MarkerHandoffFailure> {
        let deadline = Instant::now() + Duration::from_secs(15);
        self.retain_marker_channel = true;
        loop {
            check_health().map_err(MarkerHandoffFailure::Failed)?;
            self.startup_poll()
                .map_err(MarkerHandoffFailure::Failed)?
                .map_or(Ok(()), |completion| {
                    Err(MarkerHandoffFailure::Failed(format!(
                        "collector exited during marker handoff: {:?}; {:?}",
                        completion.exit, completion.error
                    )))
                })?;
            if crate::interruption::requested() {
                self.request_stop();
                return Err(MarkerHandoffFailure::Interrupted);
            }
            #[cfg(test)]
            if let Some((reached, release)) =
                MARKER_ADMISSION_FAULT.with(|slot| slot.borrow_mut().take())
            {
                reached.store(true, Ordering::Release);
                while !release.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            match self.channel_available() {
                Ok(()) => break,
                Err(error)
                    if error == "collector principal admission is pending"
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    check_health().map_err(MarkerHandoffFailure::Failed)?;
                    if crate::interruption::requested() {
                        if let Some(failure) = self.early_failure() {
                            return Err(MarkerHandoffFailure::Failed(failure));
                        }
                        if let Some(completion) =
                            self.startup_poll().map_err(MarkerHandoffFailure::Failed)?
                        {
                            return Err(MarkerHandoffFailure::Failed(format!(
                                "collector exited during marker handoff: {:?}; {:?}",
                                completion.exit, completion.error
                            )));
                        }
                        self.request_stop();
                        return Err(MarkerHandoffFailure::Interrupted);
                    }
                    return Err(MarkerHandoffFailure::Failed(error));
                }
            }
        }
        let observation = self.startup_observation();
        let mut failure = None;
        let mut check = || -> io::Result<()> {
            if let Err(error) = check_health() {
                failure = Some(error);
                return Err(io::Error::other(
                    "collector peer failed during marker handoff",
                ));
            }
            if let Some(reason) = observation.as_ref().and_then(StartupObservation::failure) {
                failure = Some(reason);
                return Err(io::Error::other("collector failed during marker handoff"));
            }
            Ok(())
        };
        let result = self
            .channel
            .as_mut()
            .expect("checked channel")
            .send_marker(marker, deadline, &mut check);
        if let Some(error) = failure {
            return Err(MarkerHandoffFailure::Failed(error));
        }
        #[cfg(test)]
        if result.is_ok()
            && let Some((reached, release)) =
                MARKER_SENT_FAULT.with(|slot| slot.borrow_mut().take())
        {
            reached.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::Interrupted)
            && crate::interruption::requested()
        {
            // Avoid manufacturing a protocol EOF before stopping the helper.
            self.request_stop();
            return Err(MarkerHandoffFailure::Interrupted);
        }
        if self.channel_available().is_err() {
            return Err(MarkerHandoffFailure::Failed(
                "collector marker handoff outcome is ambiguous; channel retained until settlement"
                    .into(),
            ));
        }
        result.map_err(|error| {
            if error.kind() == io::ErrorKind::Interrupted && crate::interruption::requested() {
                MarkerHandoffFailure::Interrupted
            } else {
                MarkerHandoffFailure::Failed(format!(
                    "collector marker handoff failed; channel retained until settlement: {error}"
                ))
            }
        })?;
        Ok(())
    }

    /// Nonblocking transport only; receipt does not prove event ordering or turn ownership.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn channel_write(&mut self, data: &[u8]) -> Result<usize, String> {
        self.channel_available()?;
        let result = self.channel.as_mut().expect("checked channel").write(data);
        if self.channel_available().is_err() {
            self.channel.take();
            return Err("collector channel write outcome is ambiguous; channel closed and must not be retried".into());
        }
        match result {
            Ok(count) => Ok(count),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(format!("collector channel write pending: {error}"))
            }
            Err(error) => {
                self.channel.take();
                Err(format!(
                    "collector channel write failed; channel closed: {error}"
                ))
            }
        }
    }

    /// Once the last boundary is acknowledged, forbid further writes before
    /// waiting for the helper's terminal receipt. EOF alone is not a receipt.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn channel_close_writes(&mut self) -> Result<(), String> {
        self.channel_available()?;
        let result = self
            .channel
            .as_mut()
            .expect("checked channel")
            .close_writes();
        if self.channel_available().is_err() {
            self.channel.take();
            return Err("collector channel close outcome is ambiguous; channel closed and must not be retried".into());
        }
        if let Err(error) = result {
            self.channel.take();
            return Err(format!(
                "collector channel close failed; channel closed: {error}"
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) fn channel_read(&mut self, data: &mut [u8]) -> Result<usize, String> {
        self.channel_available()?;
        let result = self.channel.as_mut().expect("checked channel").read(data);
        if self.channel_available().is_err() {
            self.channel.take();
            return Err("collector channel read outcome is ambiguous; channel closed and must not be retried".into());
        }
        match result {
            Ok(count) => Ok(count),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(format!("collector channel read pending: {error}"))
            }
            Err(error) => {
                self.channel.take();
                Err(format!("collector channel read failed: {error}"))
            }
        }
    }
    pub fn stop(&mut self) -> Completion {
        #[cfg(target_os = "linux")]
        if !self.retain_marker_channel {
            self.channel.take();
        }
        self.stop_before(Instant::now() + self.stop_budget())
    }
    pub fn request_stop(&self) {
        match self.active.as_ref() {
            #[cfg(target_os = "linux")]
            Some(Active::Process(process)) => process.stop.store(true, Ordering::Release),
            #[cfg(test)]
            Some(Active::Snapshot(snapshot)) => snapshot.request_stop(),
            None => {}
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn stop_request_handle(&self) -> Option<Arc<AtomicBool>> {
        match self.active.as_ref() {
            Some(Active::Process(process)) => Some(process.stop.clone()),
            #[cfg(test)]
            Some(Active::Snapshot(_)) => None,
            None => None,
        }
    }
    pub fn stop_budget(&self) -> Duration {
        match self.active.as_ref() {
            #[cfg(target_os = "linux")]
            Some(Active::Process(process)) => {
                process.policy.graceful.unwrap_or_default() + GUARDIAN_SETTLEMENT_BUDGET
            }
            #[cfg(test)]
            Some(Active::Snapshot(_)) => ProcessTreeSnapshot::stop_budget(),
            None => Duration::from_secs(6),
        }
    }
    pub fn stop_before(&mut self, deadline: Instant) -> Completion {
        self.stop_before_with_owner(deadline, None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn worker_finished(&self) -> bool {
        match self.active.as_ref() {
            Some(Active::Process(process)) => process
                .handle
                .as_ref()
                .is_none_or(|handle| handle.is_finished()),
            #[cfg(test)]
            Some(Active::Snapshot(_)) => true,
            None => true,
        }
    }
    pub(crate) fn stop_before_with_owner(
        &mut self,
        deadline: Instant,
        owner: Option<Arc<crate::output_lock::OutputLock>>,
    ) -> Completion {
        #[cfg(target_os = "linux")]
        if !self.retain_marker_channel {
            self.channel.take();
        }
        if let Some(completion) = &self.completion {
            if let Some(owner) = owner {
                if let Some(receipt) = &completion.custody_receipt {
                    super::retain_owner_until_custody(Arc::clone(receipt), Some(owner));
                } else if completion.guardian_cleanup_confirmed != Some(true) {
                    std::mem::forget(owner);
                }
            }
            return completion.clone();
        }
        let completion = match self.active.take() {
            #[cfg(target_os = "linux")]
            Some(Active::Process(mut process)) => {
                process.settle_before(deadline, owner, self.channel.take())
            }
            #[cfg(test)]
            Some(Active::Snapshot(snapshot)) => {
                match snapshot.stop_before_with_owner(deadline, owner) {
                    Ok(()) => Completion {
                        exit: None,
                        guardian_cleanup_confirmed: None,
                        capture_complete: true,
                        interruption_requested: false,
                        interruption_acknowledged: false,
                        interruption_requested_evidence: None,
                        interruption_acknowledged_evidence: None,
                        error: None,
                        stop_preceded_terminal_observation: None,
                        cancelled_before_principal: false,
                        custody_receipt: None,
                        both_pipe_eofs_observed: false,
                        pump_joined: false,
                    },
                    Err(error) => Completion::failed(None, error),
                }
            }
            None => Completion::failed(
                None,
                "collector ownership already transferred; settlement unconfirmed",
            ),
        };
        #[cfg(target_os = "linux")]
        self.channel.take();
        self.completion = Some(completion.clone());
        completion
    }
    #[cfg(test)]
    pub fn completed(exit: ExitStatus) -> Self {
        Self::observed(Completion::test_completed(exit))
    }
    #[cfg(test)]
    pub fn observed(completion: Completion) -> Self {
        Self {
            active: None,
            completion: Some(completion),
            #[cfg(target_os = "linux")]
            channel: None,
            #[cfg(target_os = "linux")]
            retain_marker_channel: false,
        }
    }
    #[cfg(any(test, target_os = "linux"))]
    pub fn id(&self) -> Option<u32> {
        match self.active.as_ref() {
            #[cfg(target_os = "linux")]
            Some(Active::Process(process)) => Some(process.id),
            _ => None,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(super) static TEST_CHANNEL_PAIR_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
impl Drop for Producer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(target_os = "linux")]
struct Process {
    id: u32,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<Completion>>,
    policy: Policy,
    principal_state: Arc<AtomicU32>,
    early_failure: Arc<std::sync::Mutex<Option<EarlyFailure>>>,
    completion: Arc<std::sync::Mutex<Option<Completion>>>,
    #[cfg(test)]
    test_exit_pause: TestExitPause,
}

#[cfg(target_os = "linux")]
const PRINCIPAL_EXIT_GUARDIAN_GRACE: Duration = Duration::from_secs(8);
// The guardian must still prove quiescence and the pipes must drain before a
// result can publish. This only gives a dense host enough bounded time to
// schedule that cleanup after the principal has already exited.
const MAX_GRACEFUL_STOP_BUDGET: Duration = Duration::from_secs(900);
const GUARDIAN_SETTLEMENT_BUDGET: Duration = Duration::from_secs(30);

/// Maximum configured process collector stop budget, including its guardian.
pub(crate) const MAX_PROCESS_STOP_BUDGET: Duration =
    Duration::from_secs(MAX_GRACEFUL_STOP_BUDGET.as_secs() + GUARDIAN_SETTLEMENT_BUDGET.as_secs());

#[cfg(target_os = "linux")]
impl Process {
    fn settle_before(
        &mut self,
        deadline: Instant,
        owner: Option<Arc<crate::output_lock::OutputLock>>,
        channel: Option<OwnedChannel>,
    ) -> Completion {
        self.stop.store(true, Ordering::Release);
        let Some(handle) = self.handle.take() else {
            retain_unproven_capture_resources(owner, channel);
            return Completion::failed(None, "collector worker custody is unconfirmed");
        };
        while !handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if !handle.is_finished() {
            let receipt = retain_capture_worker_custody(handle, owner, channel);
            let mut completion = Completion::failed(
                None,
                "collector settlement deadline exceeded; existing worker retains guardian and raw capture custody",
            );
            completion.guardian_cleanup_confirmed = Some(false);
            completion.custody_receipt = Some(receipt);
            return completion;
        }
        let mut completion = match handle.join() {
            Ok(completion) => completion,
            Err(_) => {
                retain_unproven_capture_resources(owner, channel);
                return Completion::failed(
                    None,
                    "collector capture worker panicked; capture completeness unconfirmed",
                );
            }
        };
        completion.pump_joined = true;
        if completion.guardian_cleanup_confirmed != Some(true)
            && completion.custody_receipt.is_none()
        {
            retain_unproven_capture_resources(owner, channel);
            return completion;
        }
        if let Some(receipt) = &completion.custody_receipt {
            retain_capture_receipt_custody(Arc::clone(receipt), owner, channel);
        }
        completion
    }
}

#[cfg(all(test, target_os = "linux"))]
static UNPROVEN_CAPTURE_TEST_DROPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(target_os = "linux")]
fn retain_unproven_capture_resources(
    owner: Option<Arc<crate::output_lock::OutputLock>>,
    channel: Option<OwnedChannel>,
) {
    #[cfg(test)]
    UNPROVEN_CAPTURE_TEST_DROPS.fetch_add(1, Ordering::Release);
    std::mem::forget((owner, channel));
}

#[cfg(target_os = "linux")]
fn retain_capture_worker_custody(
    handle: std::thread::JoinHandle<Completion>,
    owner: Option<Arc<crate::output_lock::OutputLock>>,
    channel: Option<OwnedChannel>,
) -> Arc<AtomicBool> {
    let receipt = Arc::new(AtomicBool::new(false));
    let settled = Arc::clone(&receipt);
    let custody = Arc::new(std::sync::Mutex::new(Some((handle, owner, channel))));
    let transfer = Arc::clone(&custody);
    let task = move || {
        if let Some((handle, owner, channel)) = transfer.lock().unwrap().take() {
            let completion = match handle.join() {
                Ok(completion) => completion,
                Err(_) => {
                    retain_unproven_capture_resources(owner, channel);
                    return;
                }
            };
            if completion.guardian_cleanup_confirmed != Some(true)
                && completion.custody_receipt.is_none()
            {
                retain_unproven_capture_resources(owner, channel);
                return;
            }
            if let Some(receipt) = completion.custody_receipt {
                while !receipt.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            drop(channel);
            drop(owner);
            settled.store(true, Ordering::Release);
        }
    };
    #[cfg(test)]
    let spawn = if CUSTODY_SPAWN_FAULT.with(|fault| fault.replace(false)) {
        drop(task);
        Err(io::Error::other("injected custody worker spawn failure"))
    } else {
        std::thread::Builder::new()
            .name("asb-measurement-custody".into())
            .spawn(task)
    };
    #[cfg(not(test))]
    let spawn = std::thread::Builder::new()
        .name("asb-measurement-custody".into())
        .spawn(task);
    if spawn.is_err() {
        std::mem::forget(custody);
    }
    receipt
}

#[cfg(target_os = "linux")]
fn retain_capture_receipt_custody(
    receipt: Arc<AtomicBool>,
    owner: Option<Arc<crate::output_lock::OutputLock>>,
    channel: Option<OwnedChannel>,
) {
    let custody = Arc::new(std::sync::Mutex::new(Some((owner, channel))));
    let transfer = Arc::clone(&custody);
    if std::thread::Builder::new()
        .name("asb-measurement-custody".into())
        .spawn(move || {
            while !receipt.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(transfer.lock().unwrap().take());
        })
        .is_err()
    {
        std::mem::forget(custody);
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn capture(
    mut gate: crate::process_gate::ManagedGate,
    mut files: [File; 2],
    policy: Policy,
    supervisor_compressed: Option<(u64, u64)>,
    stop: &AtomicBool,
    dependency: Option<Arc<dyn Send + Sync>>,
    principal: (bool, bool, &AtomicU32),
    early_failure: &std::sync::Mutex<Option<EarlyFailure>>,
    #[cfg(test)] test_exit_pause: &std::sync::Mutex<Option<(Arc<AtomicBool>, Arc<AtomicBool>)>>,
    #[cfg(test)] fault: Option<Fault>,
) -> Completion {
    let (measured_principal, natural_descendants, principal_state) = principal;
    // A principal exit proves the collector itself is no longer producing.
    // Its gate must still publish quiescence before any raw capture is trusted,
    // but a guardian that lingers after that exit can otherwise consume the
    // whole settlement budget under a dense cohort.
    let mut exit = None;
    let mut cleanup_confirmed = false;
    let mut out = gate.take_stdout();
    let mut err = gate.take_stderr();
    let mut pipe_eof = [false; 2];
    let mut pipes_nonblocking = false;
    let mut interruption_requested = false;
    let mut interruption_requested_evidence = Some(false);
    let mut interruption_in_progress = false;
    let mut stop_preceded_terminal_observation = None;
    let mut cancelled_before_principal = false;
    let mut compressed = None;
    #[cfg(test)]
    let mut injected = false;
    #[cfg(test)]
    if let Some(fault) = &fault
        && fault.kind == "before-principal"
    {
        fault.reached.store(true, Ordering::Release);
        while !fault.release.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // Gate, files and dependency live outside the unwind scope. A broken pump
    // cannot release a service while its producer's tree is still uncertain.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
        let out = out.as_mut().ok_or("missing collector stdout pipe")?;
        let err = err.as_mut().ok_or("missing collector stderr pipe")?;
        super::snapshot::nonblocking(out)
            .and_then(|()| super::snapshot::nonblocking(err))
            .map_err(|error| error.to_string())?;
        pipes_nonblocking = true;
        if stop.load(Ordering::Acquire) || crate::interruption::requested() {
            cancelled_before_principal = true;
            return Err("collector cancelled before principal admission".into());
        }
        #[cfg(test)]
        if fault.as_ref().is_some_and(|fault| fault.kind == "unadmitted-observation") {
            return Err("injected failure before collector admission".into());
        }
        if measured_principal {
            let Some(principal) = gate.start_measured_principal_when(|| !stop.load(Ordering::Acquire) && !crate::interruption::requested()).map_err(|error| error.to_string())? else {
                cancelled_before_principal = true;
                return Err("collector cancelled before principal admission".into());
            };
            if stop.load(Ordering::Acquire) || crate::interruption::requested() {
                cancelled_before_principal = true;
                return Err("collector cancelled before principal admission".into());
            }
            if !gate.resume_measured_principal_when(principal, || !stop.load(Ordering::Acquire) && !crate::interruption::requested()).map_err(|error| error.to_string())? {
                cancelled_before_principal = true;
                return Err("collector cancelled before principal admission".into());
            }
            principal_state.store(principal, Ordering::Release);
        } else if !gate.resume_when(|| !stop.load(Ordering::Acquire) && !crate::interruption::requested()).map_err(|error| error.to_string())? {
            cancelled_before_principal = true;
            return Err("collector cancelled before principal admission".into());
        }
        let mut lengths = [0, 0];
        let mut grace = None;
        let mut stopped = false;
        let mut drain = None;
        let mut principal_exit_observed = None;
        let mut guardian_cancel_requested = false;
        loop {
            #[cfg(test)]
            if let Some(fault) = &fault
                && fault.kind == "before-stop"
                && stop.load(Ordering::Acquire)
            {
                fault.reached.store(true, Ordering::Release);
                while !fault.release.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            let stop_requested_before_poll = stop.load(Ordering::Acquire);
            if drain.is_none() {
                let observed = gate.try_wait();
                exit = gate.principal_exit().map(|principal| principal.status());
                if observed.map_err(|error| error.to_string())?.is_some() {
                    cleanup_confirmed = true;
                    drain = Some(Instant::now());
                }
            }
            if drain.is_some() && exit.is_none() {
                exit = gate
                    .refresh_principal_exit()
                    .map_err(|error| error.to_string())?
                    .map(|principal| principal.status());
            }
            if exit.is_some() && principal_exit_observed.is_none() {
                principal_state.store(if stop_requested_before_poll { u32::MAX } else { 1 }, Ordering::Release);
                principal_exit_observed = Some(Instant::now());
                stop_preceded_terminal_observation = Some(stop_requested_before_poll);
                #[cfg(test)]
                if let Some((reached, release)) = test_exit_pause.lock().unwrap().take() {
                    reached.store(true, Ordering::Release);
                    while !release.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                #[cfg(test)]
                if let Some(fault) = &fault
                    && fault.kind == "principal-exit"
                {
                    fault.reached.store(true, Ordering::Release);
                    while !fault.release.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            if stop.load(Ordering::Acquire) && !stopped && drain.is_none() {
                stopped = true;
                if let Some(duration) = policy.graceful {
                    let deadline = Instant::now() + duration;
                    if exit.is_none() {
                        // A failed write may have sent a partial control frame.
                        interruption_requested_evidence = None;
                        interruption_in_progress = true;
                        #[cfg(test)]
                        if fault.as_ref().is_some_and(|fault| fault.kind == "interrupt-write") {
                            return Err("injected partial interruption write".into());
                        }
                        gate.interrupt_principal(deadline).map_err(|error| {
                            format!("collector principal interruption failed: {error}")
                        })?;
                        interruption_in_progress = false;
                        interruption_requested = true;
                        interruption_requested_evidence = Some(true);
                    }
                    grace = Some(deadline);
                } else {
                    return Err("collector was cancelled without a graceful flush contract; raw capture retained".into());
                }
            }
            if stopped && drain.is_none() && exit.is_none() {
                exit = gate
                    .refresh_principal_exit()
                    .map_err(|error| error.to_string())?
                    .map(|principal| principal.status());
                if exit.is_some() && principal_exit_observed.is_none() {
                    principal_exit_observed = Some(Instant::now());
                    stop_preceded_terminal_observation = Some(true);
                    principal_state.store(u32::MAX, Ordering::Release);
                    #[cfg(test)]
                    if let Some((reached, release)) = test_exit_pause.lock().unwrap().take() {
                        reached.store(true, Ordering::Release);
                        while !release.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    #[cfg(test)]
                    if let Some(fault) = &fault
                        && fault.kind == "principal-exit"
                    {
                        fault.reached.store(true, Ordering::Release);
                        while !fault.release.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            }
            if drain.is_none() && grace.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err("collector graceful flush deadline exceeded; forced cancellation cannot prove complete capture".into());
            }
            if drain.is_none()
                && !natural_descendants
                && !guardian_cancel_requested
                && exit.is_some()
                && guardian_cancellation_due(stopped, principal_exit_observed)
            {
                // Preserve the existing proof boundary: this only asks the
                // owned guardian to finish after its direct principal is
                // known exited. An explicit stop must not spend its bounded
                // parent-settlement budget on an additional passive grace:
                // the principal is already gone, and `try_wait` must still
                // observe guardian quiescence plus a fully drained pump
                // before this producer can publish any collector result.
                gate.request_cancel().map_err(|error| {
                    format!(
                        "collector guardian did not settle after confirmed principal exit: {error}"
                    )
                })?;
                guardian_cancel_requested = true;
            }
            let mut drained = [false; 2];
            for (index, pipe) in [
                (0, &mut *out as &mut dyn Read),
                (1, &mut *err as &mut dyn Read),
            ] {
                drained[index] = if let (0, Some((prefix_bytes, stored_limit))) = (index, supervisor_compressed) {
                    pump_compressed(
                        pipe,
                        &mut files[index],
                        &mut compressed,
                        &mut lengths[index],
                        &mut pipe_eof[index],
                        policy.stream_bytes,
                        stored_limit,
                        grace,
                        prefix_bytes,
                    )?
                } else {
                    pump(
                        pipe,
                        &mut files[index],
                        &mut lengths[index],
                        &mut pipe_eof[index],
                        policy.stream_bytes,
                        grace,
                    )?
                };
            }
            #[cfg(test)]
            if !injected && lengths.iter().any(|length| *length > 0)
                && let Some(fault) = &fault
                && fault.kind != "principal-exit"
                && fault.kind != "before-stop"
            {
                injected = true;
                fault.reached.store(true, Ordering::Release);
                match fault.kind {
                    "read" => return Err("cannot read collector capture: injected offline read error".into()),
                    "cleanup-observation" => {
                        return Err("cannot read collector capture: injected cleanup observation error".into());
                    }
                    "panic" => panic!("injected offline pump panic"),
                    _ => {}
                }
            }
            // Guardian quiescence is the ownership proof. A duplicate writer
            // outside that proven tree can keep the OS pipe open forever, so
            // require each pipe's currently buffered bytes to be drained, not
            // EOF from an unowned descriptor.
            if drain.is_some() && exit.is_none() && drained.iter().all(|drained| *drained) {
                return Err(
                    "collector principal did not start before guardian exit; raw capture retained"
                        .into(),
                );
            }
            if drain.is_some() && exit.is_some() && drained.iter().all(|drained| *drained) {
                if natural_descendants && gate.guardian_failed() {
                    return Err("collector descendant observation failed; raw capture retained".into());
                }
                if supervisor_compressed.is_some() {
                    let encoder = compressed.as_mut().ok_or("supervisor capture ended before its readiness prefix")?;
                    encoder.try_finish().map_err(|error| format!("cannot finish compressed supervisor capture: {error}"))?;
                    drop(compressed.take());
                }
                for file in &mut files {
                    file.flush()
                        .map_err(|error| format!("cannot flush collector capture: {error}"))?;
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    })).unwrap_or_else(|_| {
        // A panic can occur before a partially completed control operation is
        // reflected in local state. Preserve any positive observation only.
        if !interruption_requested {
            interruption_requested_evidence = None;
        }
        interruption_in_progress = true;
        Err("collector capture pump panicked; raw capture retained".into())
    });
    match outcome {
        Ok(()) => Completion {
            exit,
            guardian_cleanup_confirmed: Some(cleanup_confirmed),
            capture_complete: true,
            interruption_requested,
            interruption_acknowledged: gate.interruption_acknowledged(),
            interruption_requested_evidence,
            interruption_acknowledged_evidence: Some(gate.interruption_acknowledged()),
            error: None,
            stop_preceded_terminal_observation,
            cancelled_before_principal: false,
            custody_receipt: None,
            both_pipe_eofs_observed: cleanup_confirmed && pipe_eof.into_iter().all(|eof| eof),
            pump_joined: false,
        },
        Err(error) => {
            *early_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(EarlyFailure {
                reason: error.clone(),
                cancelled_before_principal,
            });
            // The gzip encoder owns a duplicate capture writer. Drop it before
            // releasing either capture reservation or reporting quiescence.
            drop(compressed.take());
            principal_state.store(1, Ordering::Release);
            // Do not hand only the child to the generic reaper: capture files
            // and producer dependencies have the same proof-aware lifetime.
            // Parent settlement is bounded independently; this existing worker
            // conservatively retains custody on protocol uncertainty.
            #[cfg(test)]
            if let Some(fault) = &fault {
                fault.reached.store(true, Ordering::Release);
                if fault.kind != "cleanup-observation" && fault.kind != "unadmitted-observation" {
                    while !fault.release.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            let cleanup_deadline = Instant::now() + GUARDIAN_SETTLEMENT_BUDGET;
            #[cfg(test)]
            let unadmitted = if fault
                .as_ref()
                .is_some_and(|fault| fault.kind == "unadmitted-observation")
            {
                gate.cancel_unadmitted_inject_observation_error()
            } else {
                gate.cancel_unadmitted_until(cleanup_deadline)
            };
            #[cfg(not(test))]
            let unadmitted = gate.cancel_unadmitted_until(cleanup_deadline);
            let never_admitted = unadmitted.is_some();
            let mut cleanup_error = match unadmitted {
                Some(Ok(_)) => {
                    cleanup_confirmed = true;
                    None
                }
                Some(Err(error)) => Some(format!(
                    "cannot settle unadmitted collector guardian: {error}"
                )),
                None => gate.request_cancel().err().map(|error| {
                    format!("cannot request collector guardian cancellation: {error}")
                }),
            };
            while !cleanup_confirmed && cleanup_error.is_none() && Instant::now() < cleanup_deadline
            {
                if pipes_nonblocking {
                    // Failed capture is not repaired by a later prefix. Drain
                    // only to avoid blocking guardian diagnostics/teardown;
                    // retained raw files remain explicitly incomplete.
                    for pipe in [
                        out.as_mut().map(|pipe| pipe as &mut dyn Read),
                        err.as_mut().map(|pipe| pipe as &mut dyn Read),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        let mut discard = [0; 4096];
                        for _ in 0..16 {
                            if !matches!(pipe.read(&mut discard), Ok(count) if count > 0) {
                                break;
                            }
                        }
                    }
                }
                #[cfg(test)]
                let observed = if fault
                    .as_ref()
                    .is_some_and(|fault| fault.kind == "cleanup-observation")
                {
                    Err(std::io::Error::other("injected guardian observation error"))
                } else {
                    gate.try_wait()
                };
                #[cfg(not(test))]
                let observed = gate.try_wait();
                match observed {
                    Ok(Some(_)) => cleanup_confirmed = true,
                    Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                    Err(observation) => {
                        cleanup_error = Some(format!(
                            "cannot observe collector guardian cleanup: {observation}"
                        ));
                    }
                }
            }
            exit = gate
                .principal_exit()
                .map(|principal| principal.status())
                .or(exit);
            let mut completion = Completion::failed(exit, error);
            completion.cancelled_before_principal = cancelled_before_principal;
            completion.guardian_cleanup_confirmed = Some(cleanup_confirmed);
            completion.interruption_requested = interruption_requested;
            completion.interruption_acknowledged = gate.interruption_acknowledged();
            completion.interruption_requested_evidence = interruption_requested_evidence;
            completion.interruption_acknowledged_evidence = if gate.interruption_acknowledged() {
                Some(true)
            } else if interruption_requested_evidence == Some(false) && !interruption_in_progress {
                Some(false)
            } else {
                None
            };
            if !cleanup_confirmed {
                let cleanup_error = cleanup_error.unwrap_or_else(|| {
                    "collector guardian cleanup did not settle within the bounded capture custody budget"
                        .into()
                });
                completion.error = Some(format!(
                    "{}; {cleanup_error}; raw capture retained",
                    completion
                        .error
                        .as_deref()
                        .unwrap_or("collector capture failed")
                ));
                let receipt = if gate.quiescence_confirmed() {
                    Arc::new(AtomicBool::new(true))
                } else if never_admitted {
                    gate.retain_until_reaped()
                        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)))
                } else {
                    gate.retain_until_quiescent()
                };
                retain_failed_capture_until_quiescent(
                    Arc::clone(&receipt),
                    files,
                    out,
                    err,
                    dependency,
                    pipes_nonblocking,
                );
                completion.custody_receipt = Some(receipt);
            }
            completion
        }
    }
}

#[cfg(target_os = "linux")]
fn retain_failed_capture_until_quiescent(
    receipt: Arc<AtomicBool>,
    files: [File; 2],
    out: Option<std::process::ChildStdout>,
    err: Option<std::process::ChildStderr>,
    dependency: Option<Arc<dyn Send + Sync>>,
    pipes_nonblocking: bool,
) {
    let resources = (files, out, err, dependency);
    let (sender, receiver) = std::sync::mpsc::sync_channel::<(
        [File; 2],
        Option<std::process::ChildStdout>,
        Option<std::process::ChildStderr>,
        Option<Arc<dyn Send + Sync>>,
    )>(0);
    if std::thread::Builder::new()
        .name("asb-collector-capture-custody".into())
        .spawn(move || {
            let Ok((files, mut out, mut err, dependency)) = receiver.recv() else {
                return;
            };
            while !receipt.load(Ordering::Acquire) {
                if pipes_nonblocking {
                    for pipe in [
                        out.as_mut().map(|pipe| pipe as &mut dyn Read),
                        err.as_mut().map(|pipe| pipe as &mut dyn Read),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        let mut discard = [0; 4096];
                        for _ in 0..16 {
                            if !matches!(pipe.read(&mut discard), Ok(count) if count > 0) {
                                break;
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            drop((files, out, err, dependency));
        })
        .is_ok()
    {
        if let Err(resources) = sender.send(resources) {
            std::mem::forget(resources);
        }
    } else {
        // A capture failure must never release resources while its exact gate
        // is still in wait-only custody. Retain rather than risk reuse.
        std::mem::forget(resources);
    }
}

#[cfg(target_os = "linux")]
fn guardian_cancellation_due(stopped: bool, principal_exit_observed: Option<Instant>) -> bool {
    stopped
        || principal_exit_observed
            .is_some_and(|observed| observed.elapsed() >= PRINCIPAL_EXIT_GUARDIAN_GRACE)
}

#[cfg(target_os = "linux")]
type CompressedCapture = flate2::write::GzEncoder<LimitedCapture>;

#[cfg(target_os = "linux")]
struct LimitedCapture {
    file: File,
    stored: u64,
    limit: u64,
}

#[cfg(target_os = "linux")]
impl Write for LimitedCapture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit.saturating_sub(self.stored) {
            return Err(io::Error::other(
                "compressed supervisor capture exceeds its reserved storage",
            ));
        }
        let written = self.file.write(bytes)?;
        self.stored += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)] // Mirrors the bounded producer pump with a format prefix.
fn pump_compressed(
    reader: &mut dyn Read,
    file: &mut File,
    encoder: &mut Option<CompressedCapture>,
    length: &mut u64,
    eof: &mut bool,
    limit: u64,
    stored_limit: u64,
    deadline: Option<Instant>,
    prefix_bytes: u64,
) -> Result<bool, String> {
    use super::supervisor_stream::write_capture_magic;
    for _ in 0..16 {
        if *eof || deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        let mut buffer = [0; 4096];
        match reader.read(&mut buffer) {
            Ok(0) => {
                *eof = true;
                return Ok(true);
            }
            Ok(count) => {
                let previous = *length;
                *length = length
                    .checked_add(count as u64)
                    .ok_or("supervisor capture byte count overflow")?;
                if *length > limit {
                    return Err(format!(
                        "collector capture exceeded its {limit}-byte quota; raw capture retained; increase the collector quota or reduce event volume and retry"
                    ));
                }
                let plain = prefix_bytes.saturating_sub(previous).min(count as u64) as usize;
                if plain != 0 && previous.saturating_add(plain as u64) > stored_limit {
                    return Err("supervisor readiness prefix exceeds its reserved storage".into());
                }
                file.write_all(&buffer[..plain])
                    .map_err(|error| error.to_string())?;
                if *length >= prefix_bytes && encoder.is_none() {
                    if prefix_bytes.saturating_add(8) > stored_limit {
                        return Err("supervisor capture header exceeds its reserved storage".into());
                    }
                    write_capture_magic(file).map_err(|error| error.to_string())?;
                    *encoder = Some(flate2::write::GzEncoder::new(
                        LimitedCapture {
                            file: file.try_clone().map_err(|error| error.to_string())?,
                            stored: prefix_bytes + 8,
                            limit: stored_limit,
                        },
                        flate2::Compression::fast(),
                    ));
                }
                if plain < count {
                    encoder
                        .as_mut()
                        .ok_or("supervisor compressor unavailable")?
                        .write_all(&buffer[plain..count])
                        .map_err(|error| {
                            format!("cannot write compressed supervisor capture: {error}")
                        })?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            Err(error) => return Err(format!("cannot read collector capture: {error}")),
        }
    }
    Ok(*eof)
}

#[cfg(target_os = "linux")]
fn pump(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    length: &mut u64,
    eof: &mut bool,
    limit: u64,
    deadline: Option<Instant>,
) -> Result<bool, String> {
    for _ in 0..16 {
        if *eof {
            break;
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        let mut buffer = [0; 4096];
        match reader.read(&mut buffer) {
            Ok(0) => {
                *eof = true;
                return Ok(true);
            }
            Ok(count) => {
                *length = length.checked_add(count as u64).ok_or_else(|| {
                    "collector capture byte count overflow; raw capture retained".to_owned()
                })?;
                if *length > limit {
                    return Err(format!(
                        "collector capture exceeded its {limit}-byte quota; raw capture retained; increase the collector quota or reduce event volume and retry"
                    ));
                }
                writer
                    .write_all(&buffer[..count])
                    .map_err(|error| format!("cannot write collector capture: {error}; raw capture retained; free disk space or correct filesystem permissions and retry"))?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            Err(error) => return Err(format!("cannot read collector capture: {error}")),
        }
    }
    Ok(*eof)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn compressed_supervisor_capture_remains_drained_after_eof() {
        let fixture = Fixture::new();
        let mut file = File::create(fixture.path.join("compressed-eof")).unwrap();
        let mut reader = &b"prefix-tail"[..];
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        for _ in 0..2 {
            assert!(
                pump_compressed(
                    &mut reader,
                    &mut file,
                    &mut encoder,
                    &mut length,
                    &mut eof,
                    1024,
                    1024,
                    None,
                    6,
                )
                .unwrap()
            );
            assert!(eof);
        }
        encoder.as_mut().unwrap().try_finish().unwrap();
        drop(encoder);
        let stored = std::fs::read(fixture.path.join("compressed-eof")).unwrap();
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 6)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, b"prefix-tail");
    }

    #[test]
    fn compressed_supervisor_capture_round_trips_and_preserves_startup() {
        let fixture = Fixture::new();
        let path = fixture.path.join("compressed");
        let mut file = File::create(&path).unwrap();
        let input = vec![b'x'; 200_000];
        let mut reader = &input[..];
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        while !eof {
            pump_compressed(
                &mut reader,
                &mut file,
                &mut encoder,
                &mut length,
                &mut eof,
                250_000,
                250_000,
                None,
                4096,
            )
            .unwrap();
        }
        assert_eq!(&std::fs::read(&path).unwrap()[..4096], &input[..4096]);
        encoder.as_mut().unwrap().try_finish().unwrap();
        drop(encoder);
        let stored = std::fs::read(&path).unwrap();
        assert!(stored.len() < input.len());
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 4096)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, input);
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&stored[..4096], 4096).is_err()
        );
        let mut corrupted = stored.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&corrupted[..], 4096)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
        let mut trailing = stored;
        trailing.extend_from_slice(b"bad");
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&trailing[..], 4096)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
        let empty_member =
            crate::measurements::supervisor_stream::compressed_fixture(&input[..4096], 4096);
        trailing.truncate(trailing.len() - 3);
        trailing.extend_from_slice(&empty_member[4104..]);
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&trailing[..], 4096)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn compressed_supervisor_capture_preserves_raw_and_storage_quotas() {
        let fixture = Fixture::new();
        let mut file = File::create(fixture.path.join("quota")).unwrap();
        let input = vec![b'x'; 8192];
        let mut reader = &input[..];
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        let error = loop {
            match pump_compressed(
                &mut reader,
                &mut file,
                &mut encoder,
                &mut length,
                &mut eof,
                5000,
                5000,
                None,
                4096,
            ) {
                Ok(_) if !eof => continue,
                Err(error) => break error,
                _ => panic!("expected raw quota failure"),
            }
        };
        assert!(error.contains("5000-byte quota"));
        let mut bounded = LimitedCapture {
            file: File::create(fixture.path.join("stored")).unwrap(),
            stored: 0,
            limit: 3,
        };
        assert!(bounded.write_all(b"four").is_err());

        let mut reader = &b"12345678"[..];
        let mut file = File::create(fixture.path.join("prefix")).unwrap();
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        let error = pump_compressed(
            &mut reader,
            &mut file,
            &mut encoder,
            &mut length,
            &mut eof,
            100,
            4,
            None,
            8,
        )
        .unwrap_err();
        assert!(error.contains("prefix exceeds its reserved storage"));
        assert_eq!(
            std::fs::metadata(fixture.path.join("prefix"))
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn compressed_supervisor_separates_decoded_and_stored_limits() {
        let fixture = Fixture::new();
        let input = vec![b'x'; 200_000];
        let mut reader = &input[..];
        let mut file = File::create(fixture.path.join("separate")).unwrap();
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        while !eof {
            pump_compressed(
                &mut reader,
                &mut file,
                &mut encoder,
                &mut length,
                &mut eof,
                250_000,
                16_384,
                None,
                4096,
            )
            .unwrap();
        }
        encoder.as_mut().unwrap().try_finish().unwrap();
        drop(encoder);
        let stored = std::fs::read(fixture.path.join("separate")).unwrap();
        assert!(stored.len() <= 16_384);
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 4096)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, input);

        let mut noisy = vec![0u8; 100_000];
        let mut state = 0x1234_5678u32;
        for byte in &mut noisy {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        let mut reader = &noisy[..];
        let mut file = File::create(fixture.path.join("noisy")).unwrap();
        let mut encoder = None;
        let mut length = 0;
        let mut eof = false;
        let result = loop {
            match pump_compressed(
                &mut reader,
                &mut file,
                &mut encoder,
                &mut length,
                &mut eof,
                200_000,
                8192,
                None,
                4096,
            ) {
                Ok(_) if !eof => continue,
                Ok(_) => {
                    break encoder
                        .as_mut()
                        .unwrap()
                        .try_finish()
                        .map_err(|e| e.to_string());
                }
                Err(error) => break Err(error),
            }
        };
        assert!(result.unwrap_err().contains("reserved storage"));
        drop(encoder);
        assert!(std::fs::metadata(fixture.path.join("noisy")).unwrap().len() <= 8192);

        let policy = Policy {
            stream_bytes: 4096,
            graceful: None,
        };
        assert_eq!(supervisor_capture_reservations(policy), [4096, 4096]);
        with_supervisor_compression(Some((32, 1024)), || {
            assert_eq!(supervisor_capture_reservations(policy), [1024, 4096]);
        });
        assert_eq!(supervisor_capture_reservations(policy), [4096, 4096]);
    }

    #[test]
    fn supervisor_decoded_policy_has_distinct_bounded_limit() {
        let policy = Policy {
            stream_bytes: MAX_STREAM_BYTES + 1,
            graceful: None,
        };
        assert!(Producer::validate_policy(policy).is_err());
        with_supervisor_compression(Some((4096, 1024 * 1024)), || {
            assert!(Producer::validate_policy(policy).is_ok());
            assert!(
                Producer::validate_policy(Policy {
                    stream_bytes: super::super::supervisor_stream::MAX_DECODED_BYTES + 1,
                    graceful: None,
                })
                .is_err()
            );
        });
        assert!(Producer::validate_policy(policy).is_err());
    }

    #[test]
    fn compressed_supervisor_capture_real_producer_keeps_stderr_and_settles() {
        let fixture = Fixture::new();
        let mut producer = with_supervisor_compression(Some((4096, 1024 * 1024)), || {
            fixture.spawn(
                "import sys,time\nsys.stdout.write('r'*4096+'x'*100000)\nsys.stdout.flush()\nsys.stderr.write('diagnostic\\n')\nsys.stderr.flush()\ntime.sleep(30)",
                None,
                false,
            )
        });
        until(|| std::fs::metadata(fixture.path.join("stdout")).is_ok_and(|m| m.len() >= 4096));
        assert_eq!(
            &std::fs::read(fixture.path.join("stdout")).unwrap()[..4096],
            &[b'r'; 4096]
        );
        until(|| {
            std::fs::read(fixture.path.join("stderr")).is_ok_and(|bytes| bytes == b"diagnostic\n")
        });
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        let stored = std::fs::read(fixture.path.join("stdout")).unwrap();
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 4096)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, [vec![b'r'; 4096], vec![b'x'; 100000]].concat());
    }

    #[test]
    fn compressed_supervisor_capture_landlock_short_stream_settles() {
        let fixture = Fixture::new();
        let mut producer = with_supervisor_compression(Some((1376, 1024 * 1024)), || {
            fixture.spawn(
                "import sys,time\nsys.stdout.write('r'*1376+'short-final')\nsys.stdout.flush()\ntime.sleep(30)",
                None,
                false,
            )
        });
        until(|| std::fs::metadata(fixture.path.join("stdout")).is_ok_and(|m| m.len() >= 1376));
        assert_eq!(
            &std::fs::read(fixture.path.join("stdout")).unwrap()[..1376],
            &[b'r'; 1376]
        );
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        let stored = std::fs::read(fixture.path.join("stdout")).unwrap();
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 1376)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(
            decoded,
            [vec![b'r'; 1376], b"short-final".to_vec()].concat()
        );
        assert!(
            crate::measurements::supervisor_stream::capture_reader(
                &stored[..stored.len() - 1],
                1376
            )
            .unwrap()
            .read_to_end(&mut Vec::new())
            .is_err()
        );
        let mut corrupt = stored;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&corrupt[..], 1376)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn compressed_supervisor_capture_apparmor_short_stream_settles() {
        let fixture = Fixture::new();
        let mut producer = with_supervisor_compression(Some((3336, 1024 * 1024)), || {
            fixture.spawn(
                "import sys,time\nsys.stdout.write('r'*3336+'short-final')\nsys.stdout.flush()\ntime.sleep(30)",
                None,
                false,
            )
        });
        until(|| std::fs::metadata(fixture.path.join("stdout")).is_ok_and(|m| m.len() >= 3336));
        assert_eq!(
            &std::fs::read(fixture.path.join("stdout")).unwrap()[..3336],
            &[b'r'; 3336]
        );
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        let stored = std::fs::read(fixture.path.join("stdout")).unwrap();
        let mut decoded = Vec::new();
        crate::measurements::supervisor_stream::capture_reader(&stored[..], 3336)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(
            decoded,
            [vec![b'r'; 3336], b"short-final".to_vec()].concat()
        );
        assert!(
            crate::measurements::supervisor_stream::capture_reader(
                &stored[..stored.len() - 1],
                3336
            )
            .unwrap()
            .read_to_end(&mut Vec::new())
            .is_err()
        );
        let mut corrupt = stored;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(
            crate::measurements::supervisor_stream::capture_reader(&corrupt[..], 3336)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn quota_failure_identifies_the_actual_limit_and_retains_prefix() {
        let mut reader = &b"12345678"[..];
        let mut output = Vec::new();
        let mut length = 0;
        let mut eof = false;
        let error = pump(&mut reader, &mut output, &mut length, &mut eof, 4, None).unwrap_err();
        assert!(error.contains("4-byte quota"));
        assert!(error.contains("raw capture retained"));
        assert!(output.is_empty());
    }

    #[test]
    fn unsolicited_clean_collector_exit_has_no_prior_stop_witness() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn("print('done', flush=True)", None, false);
        let mut completion = None;
        until(|| {
            completion = producer.poll().unwrap();
            completion.is_some()
        });
        let completion = completion.unwrap();
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert_eq!(completion.stop_preceded_terminal_observation, Some(false));
    }

    #[test]
    fn startup_observes_principal_exit_without_claiming_guardian_settlement() {
        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "principal-exit",
                reached: Arc::clone(&reached),
                release: Arc::clone(&release),
            });
        });
        let mut producer = fixture.spawn("print('READY', flush=True)", None, false);
        until(|| reached.load(Ordering::Acquire));
        assert!(!producer.worker_finished());
        let error = producer.startup_poll().err();
        release.store(true, Ordering::Release);
        assert!(error.unwrap().contains("principal exited"));
        let completion = producer.stop();
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
    }

    #[test]
    fn typed_startup_poll_catches_exit_during_observation() {
        let fixture = Fixture::new();
        let path = fixture.path.join("release-principal");
        let script = format!(
            "import os,time\nprint('READY',flush=True)\nwhile not os.path.exists({:?}): time.sleep(.005)",
            path.to_string_lossy()
        );
        let mut producer = fixture.spawn(&script, None, false);
        until(|| {
            std::fs::read(fixture.path.join("stdout")).is_ok_and(|data| data.starts_with(b"READY"))
        });
        let observation = producer.startup_observation().unwrap();
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        STARTUP_STATE_FAULT
            .with(|slot| *slot.borrow_mut() = Some((reached.clone(), release.clone())));
        let observer = std::thread::spawn(move || {
            until(|| reached.load(Ordering::Acquire));
            std::fs::write(path, b"exit").unwrap();
            until(|| observation.failure().is_some());
            release.store(true, Ordering::Release);
        });
        let result = producer.startup_state().unwrap();
        observer.join().unwrap();
        assert!(matches!(result, StartupPoll::PrincipalExited));
        producer.stop();
    }

    #[test]
    fn real_producer_quota_failure_is_observable_and_preserves_capture() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn(
            "import sys,time\nsys.stdout.write('x' * 2097152)\nsys.stdout.flush()\ntime.sleep(30)",
            None,
            false,
        );
        let mut completion = None;
        until(|| {
            completion = producer.poll().unwrap();
            completion.is_some()
        });
        let completion = completion.unwrap();
        assert!(!completion.capture_complete);
        assert!(completion.error.unwrap().contains("1048576-byte quota"));
        assert!(fixture.path.join("stdout").is_file());
        assert!(
            std::fs::metadata(fixture.path.join("stdout"))
                .unwrap()
                .len()
                <= 1048576
        );
    }

    struct Fixture {
        path: PathBuf,
        release: Arc<AtomicBool>,
        sentinel: std::process::Child,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::var_os("ASB_TEST_COLLECTOR_FIXTURE_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../target/collector-producer-fixtures")
                });
            let path =
                root.join(crate::workloads::TaskIdentity::local("producer", None).attempt_id);
            std::fs::create_dir_all(&path).unwrap();
            Self {
                path,
                release: Arc::new(AtomicBool::new(false)),
                sentinel: std::process::Command::new("/bin/sleep")
                    .arg("30")
                    .spawn()
                    .unwrap(),
            }
        }
        fn spawn(
            &self,
            script: &str,
            dependency: Option<Arc<dyn Send + Sync>>,
            full: bool,
        ) -> Producer {
            let mut launch = crate::launch::ProcessLaunch::new("python3");
            launch.arg("-I").arg("-S").arg("-u").arg("-c").arg(script);
            let (mut command, route) = super::command(&mut launch).unwrap();
            Producer::spawn_with_dependency(
                &mut command,
                route,
                Policy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
                [
                    if full {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open("/dev/full")
                            .unwrap()
                    } else {
                        File::create(self.path.join("stdout")).unwrap()
                    },
                    File::create(self.path.join("stderr")).unwrap(),
                ],
                dependency,
            )
            .unwrap()
        }

        fn spawn_channel(&self, script: &str) -> Producer {
            let mut launch = crate::launch::ProcessLaunch::new("python3");
            launch.arg("-I").arg("-S").arg("-u").arg("-c").arg(script);
            let (mut command, route) = super::command(&mut launch).unwrap();
            Producer::spawn_with_owned_channel(
                &mut command,
                route,
                Policy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
                [
                    File::create(self.path.join("stdout")).unwrap(),
                    File::create(self.path.join("stderr")).unwrap(),
                ],
                None,
                None,
                &crate::tools::host_executable(Path::new("python3")).unwrap(),
            )
            .unwrap()
        }

        fn spawn_channel_launcher(&self, elevated: bool) -> Producer {
            let runtime = super::super::snapshot::runtime().unwrap();
            let python = crate::tools::host_executable(Path::new("python3")).unwrap();
            let mut launch = if elevated {
                let mut launch = crate::launch::ProcessLaunch::new("sudo");
                launch.arg("-n").arg("--").arg(&runtime);
                launch
            } else {
                crate::launch::ProcessLaunch::new(&runtime)
            };
            let script = "import os,sys,time\nf=int(sys.argv[-1]); assert sys.argv[-2]=='--boundary-fd' and f>=3\nassert os.read(0,1)==b''\nprint('READY',flush=True)\nassert os.read(f,1)==b'Q'\nos.write(f,b'R')\nassert os.read(f,1)==b''\nos.write(f,b'T')\nprint('TERMINAL',flush=True)\ntime.sleep(2)";
            launch
                .arg("__asb-collector-channel")
                .arg(&python)
                .arg("-I")
                .arg("-S")
                .arg("-u")
                .arg("-c")
                .arg(script);
            let (mut command, route) = super::command(&mut launch).unwrap();
            Producer::spawn_with_owned_channel(
                &mut command,
                route,
                Policy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
                [
                    File::create(self.path.join("stdout")).unwrap(),
                    File::create(self.path.join("stderr")).unwrap(),
                ],
                None,
                None,
                &python,
            )
            .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.release.store(true, Ordering::Release);
            let _ = self.sentinel.kill();
            let _ = self.sentinel.wait();
            // Capture evidence is intentionally retained for failed assertions.
        }
    }
    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "owned producer fixture timed out"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    struct Dependency(Arc<AtomicUsize>);
    impl Drop for Dependency {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn marker_handoff_observes_interruption_and_peer_failure_while_blocked() {
        use std::os::fd::AsFd;

        for interrupted in [false, true] {
            let fixture = Fixture::new();
            let mut producer =
                fixture.spawn_channel("import time\nprint('READY',flush=True)\ntime.sleep(30)");
            until(|| {
                std::fs::read(fixture.path.join("stdout"))
                    .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
            });
            let data = [0u8; 8192];
            loop {
                match producer.channel_write(&data) {
                    Ok(_) => (),
                    Err(error) if error.contains("pending") => break,
                    result => panic!("cannot fill marker channel: {result:?}"),
                }
            }
            let request = Arc::new(AtomicBool::new(false));
            let _scope = crate::interruption::ScopedRequest::install(request.clone());
            let peer_failed = Arc::new(AtomicBool::new(false));
            let peer = peer_failed.clone();
            let marker = File::open("/dev/null").unwrap();
            let start = Instant::now();
            let result = producer.channel_send_marker(marker.as_fd(), &mut || {
                if start.elapsed() >= Duration::from_millis(100) {
                    if interrupted {
                        request.store(true, Ordering::Release);
                    } else {
                        peer.store(true, Ordering::Release);
                    }
                }
                if peer.load(Ordering::Acquire) {
                    Err("injected peer capture failure".into())
                } else {
                    Ok(())
                }
            });
            assert!(start.elapsed() < Duration::from_secs(2));
            match result {
                Err(MarkerHandoffFailure::Interrupted) if interrupted => (),
                Err(MarkerHandoffFailure::Failed(error)) if !interrupted => {
                    assert!(error.contains("injected peer capture failure"));
                }
                other => panic!("unexpected marker outcome: {other:?}"),
            }
            request.store(false, Ordering::Release);
            assert!(producer.stop().guardian_cleanup_confirmed == Some(true));
        }
    }

    #[test]
    fn marker_interruption_before_principal_retains_unconfirmed_capture() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "before-principal",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let marker_path = fixture.path.join("principal-ran");
        let script = format!(
            "from pathlib import Path\nPath({:?}).touch()\n",
            marker_path.to_str().unwrap()
        );
        let mut producer = fixture.spawn_channel(&script);
        until(|| reached.load(Ordering::Acquire));
        let request = Arc::new(AtomicBool::new(true));
        let _scope = crate::interruption::ScopedRequest::install(request.clone());
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Interrupted)
        ));
        producer.request_stop();
        fixture.release.store(true, Ordering::Release);
        let completion = producer.stop();
        assert_eq!(
            completion.error.as_deref(),
            Some("collector cancelled before principal admission")
        );
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(!completion.capture_complete);
        assert!(completion.cancelled_before_principal);
        assert!(!marker_path.exists());
    }

    #[test]
    fn marker_interruption_during_channel_admission_stays_typed() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import signal,socket,sys\nsignal.signal(signal.SIGINT,lambda *_: sys.exit(0))\nprint('READY',flush=True)\nsocket.socket(fileno=0).recvmsg(1,1024)\nprint('CHANNEL_CLOSED',flush=True)\nsys.exit(2)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        MARKER_ADMISSION_FAULT.with(|slot| {
            *slot.borrow_mut() = Some((reached.clone(), release.clone()));
        });
        let request = Arc::new(AtomicBool::new(false));
        let _scope = crate::interruption::ScopedRequest::install(request.clone());
        let observer = std::thread::spawn(move || {
            until(|| reached.load(Ordering::Acquire));
            request.store(true, Ordering::Release);
            release.store(true, Ordering::Release);
        });
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Interrupted)
        ));
        observer.join().unwrap();
        let completion = producer.stop();
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert_eq!(completion.exit.and_then(|status| status.code()), Some(0));
        assert!(
            !std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(b"CHANNEL_CLOSED".len())
                .any(|bytes| bytes == b"CHANNEL_CLOSED")
        );
    }

    #[test]
    fn marker_stop_after_successful_send_keeps_channel_until_helper_stops() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import signal,socket,sys\nsignal.signal(signal.SIGINT,lambda *_: sys.exit(0))\ns=socket.socket(fileno=0)\nprint('READY',flush=True)\ns.recvmsg(1,1024)\nprint('RECEIVED',flush=True)\nif not s.recv(1): print('CHANNEL_CLOSED',flush=True); sys.exit(2)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        MARKER_SENT_FAULT.with(|slot| {
            *slot.borrow_mut() = Some((reached.clone(), release.clone()));
        });
        let request = Arc::new(AtomicBool::new(false));
        let _scope = crate::interruption::ScopedRequest::install(request.clone());
        let stop = producer.stop_request_handle().unwrap();
        let received_path = fixture.path.join("stdout");
        let observer = std::thread::spawn(move || {
            until(|| reached.load(Ordering::Acquire));
            until(|| {
                std::fs::read(&received_path).is_ok_and(|bytes| {
                    bytes
                        .windows(b"RECEIVED\n".len())
                        .any(|part| part == b"RECEIVED\n")
                })
            });
            request.store(true, Ordering::Release);
            stop.store(true, Ordering::Release);
            release.store(true, Ordering::Release);
        });
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Failed(error)) if error.contains("ambiguous")
        ));
        observer.join().unwrap();
        let completion = producer.stop();
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert_eq!(completion.exit.and_then(|status| status.code()), Some(0));
        assert!(
            !std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(b"CHANNEL_CLOSED".len())
                .any(|bytes| bytes == b"CHANNEL_CLOSED")
        );
    }

    #[test]
    fn marker_channel_survives_worker_settlement_timeout() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "before-stop",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let mut producer = fixture.spawn_channel(
            "import signal,socket,sys\nsignal.signal(signal.SIGINT,lambda *_: sys.exit(0))\nprint('READY',flush=True)\nsocket.socket(fileno=0).recvmsg(1,1024)\nprint('CHANNEL_CLOSED',flush=True)\nsys.exit(2)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        let _scope = crate::interruption::ScopedRequest::install(Arc::new(AtomicBool::new(true)));
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Interrupted)
        ));
        until(|| reached.load(Ordering::Acquire));
        let observation = producer.startup_observation().unwrap();
        let lock = fixture.path.join("timeout-owner.lock");
        let owner =
            Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
        let completion = producer.stop_before_with_owner(Instant::now(), Some(owner.clone()));
        assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
        assert!(completion.custody_receipt.is_some());
        producer.stop_before_with_owner(Instant::now(), Some(owner.clone()));
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(b"CHANNEL_CLOSED".len())
                .any(|bytes| bytes == b"CHANNEL_CLOSED")
        );
        fixture.release.store(true, Ordering::Release);
        until(|| observation.completion.lock().unwrap().is_some());
        assert_eq!(
            observation
                .completion
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .guardian_cleanup_confirmed,
            Some(true)
        );
        assert!(
            !std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(b"CHANNEL_CLOSED".len())
                .any(|bytes| bytes == b"CHANNEL_CLOSED")
        );
        until(|| {
            completion
                .custody_receipt
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire)
        });
        until(|| crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_ok());
    }

    #[test]
    fn marker_channel_and_owner_survive_worker_panic() {
        use std::os::fd::AsFd;

        for timed_out in [false, true] {
            let retained_before = UNPROVEN_CAPTURE_TEST_DROPS.load(Ordering::Acquire);
            let fixture = Fixture::new();
            let reached = Arc::new(AtomicBool::new(false));
            FAULT.with(|slot| {
                *slot.borrow_mut() = Some(Fault {
                    kind: "worker-panic",
                    reached: reached.clone(),
                    release: fixture.release.clone(),
                });
            });
            let mut producer = fixture.spawn_channel("raise SystemExit(99)");
            until(|| reached.load(Ordering::Acquire));
            let _scope =
                crate::interruption::ScopedRequest::install(Arc::new(AtomicBool::new(true)));
            let marker = File::open("/dev/null").unwrap();
            assert!(matches!(
                producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
                Err(MarkerHandoffFailure::Interrupted)
            ));
            let (mut probe, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            probe.set_nonblocking(true).unwrap();
            producer.channel = Some(OwnedChannel::from_test_stream(peer));
            let lock = fixture.path.join("owner.lock");
            let owner =
                Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
            if !timed_out {
                fixture.release.store(true, Ordering::Release);
                until(|| producer.worker_finished());
            }
            let result = producer.stop_before_with_owner(Instant::now(), Some(owner.clone()));
            assert!(!result.capture_complete);
            fixture.release.store(true, Ordering::Release);
            until(|| UNPROVEN_CAPTURE_TEST_DROPS.load(Ordering::Acquire) > retained_before);
            if timed_out {
                assert!(
                    !result
                        .custody_receipt
                        .as_ref()
                        .unwrap()
                        .load(Ordering::Acquire)
                );
            }
            drop(owner);
            let mut byte = [0];
            assert_eq!(
                probe.read(&mut byte).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
        }
    }

    #[test]
    fn ownerless_panic_poll_retains_later_session_owner() {
        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "worker-panic",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let mut producer = fixture.spawn_channel("raise SystemExit(99)");
        until(|| reached.load(Ordering::Acquire));
        fixture.release.store(true, Ordering::Release);
        until(|| producer.worker_finished());
        let completion = producer.startup_poll().unwrap().unwrap();
        assert!(completion.error.as_deref().unwrap().contains("panicked"));
        let lock = fixture.path.join("later-owner.lock");
        let owner =
            Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
        producer.stop_before_with_owner(Instant::now(), Some(owner.clone()));
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
    }

    #[test]
    fn cached_unconfirmed_completion_retains_later_session_owner() {
        let fixture = Fixture::new();
        let lock = fixture.path.join("unconfirmed-owner.lock");
        let owner =
            Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
        let mut producer = Producer::observed(Completion::failed(None, "unconfirmed"));
        producer.poll_with_owner(Some(owner.clone())).unwrap();
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
    }

    #[test]
    fn background_custody_receipt_waits_for_guardian_proof() {
        let fixture = Fixture::new();
        let guardian = Arc::new(AtomicBool::new(false));
        let worker_guardian = guardian.clone();
        let handle = std::thread::spawn(move || {
            let mut completion = Completion::failed(None, "pending guardian");
            completion.guardian_cleanup_confirmed = Some(false);
            completion.custody_receipt = Some(worker_guardian);
            completion
        });
        let lock = fixture.path.join("guardian-owner.lock");
        let owner =
            Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
        let (mut probe, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        probe.set_nonblocking(true).unwrap();
        let receipt = retain_capture_worker_custody(
            handle,
            Some(owner.clone()),
            Some(OwnedChannel::from_test_stream(peer)),
        );
        drop(owner);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!receipt.load(Ordering::Acquire));
        assert_eq!(
            probe.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
        guardian.store(true, Ordering::Release);
        until(|| receipt.load(Ordering::Acquire));
        until(|| crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_ok());
        assert_eq!(probe.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn custody_worker_spawn_failure_keeps_receipt_false_and_resources() {
        let fixture = Fixture::new();
        let handle = std::thread::spawn(|| Completion::failed(None, "unconfirmed"));
        let lock = fixture.path.join("spawn-owner.lock");
        let owner =
            Arc::new(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").unwrap());
        let (mut probe, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        probe.set_nonblocking(true).unwrap();
        CUSTODY_SPAWN_FAULT.with(|fault| fault.set(true));
        let receipt = retain_capture_worker_custody(
            handle,
            Some(owner.clone()),
            Some(OwnedChannel::from_test_stream(peer)),
        );
        drop(owner);
        assert!(!receipt.load(Ordering::Acquire));
        assert_eq!(
            probe.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(crate::output_lock::OutputLock::acquire_retained(&lock, "busy").is_err());
    }

    #[test]
    fn interrupted_marker_handoff_keeps_channel_open_until_helper_stops() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import signal,socket,sys\nsignal.signal(signal.SIGINT,lambda *_: sys.exit(0))\nprint('READY',flush=True)\nsocket.socket(fileno=0).recvmsg(1,1024)\nprint('CHANNEL_CLOSED',flush=True)\nsys.exit(2)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        let request = Arc::new(AtomicBool::new(true));
        let _scope = crate::interruption::ScopedRequest::install(request);
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Interrupted)
        ));
        let completion = producer.stop();
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert_eq!(completion.exit.and_then(|status| status.code()), Some(0));
        assert!(
            !std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(b"CHANNEL_CLOSED".len())
                .any(|bytes| bytes == b"CHANNEL_CLOSED")
        );
    }

    #[test]
    fn interrupted_marker_records_default_sigint_before_handler() {
        use std::os::fd::AsFd;
        use std::os::unix::process::ExitStatusExt;

        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import signal,socket\nsignal.signal(signal.SIGINT,signal.SIG_DFL)\nprint('READY',flush=True)\nsocket.socket(fileno=0).recvmsg(1,1024)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        let _scope = crate::interruption::ScopedRequest::install(Arc::new(AtomicBool::new(true)));
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Interrupted)
        ));
        let completion = producer.stop();
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(completion.capture_complete);
        assert!(completion.interruption_requested);
        assert!(completion.interruption_acknowledged);
        assert_eq!(completion.stop_preceded_terminal_observation, Some(true));
        assert_eq!(
            completion.exit.and_then(|status| status.signal()),
            Some(libc::SIGINT)
        );
    }

    #[test]
    fn marker_handoff_peer_failure_wins_over_pending_interruption() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "before-principal",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let mut producer = fixture.spawn_channel("raise SystemExit(99)");
        until(|| reached.load(Ordering::Acquire));
        let _scope = crate::interruption::ScopedRequest::install(Arc::new(AtomicBool::new(true)));
        let marker = File::open("/dev/null").unwrap();
        match producer.channel_send_marker(marker.as_fd(), &mut || {
            Err("independent peer failure".into())
        }) {
            Err(MarkerHandoffFailure::Failed(error)) => {
                assert!(error.contains("independent peer failure"));
            }
            other => panic!("unexpected marker outcome: {other:?}"),
        }
        producer.request_stop();
        fixture.release.store(true, Ordering::Release);
        assert_eq!(producer.stop().guardian_cleanup_confirmed, Some(true));
    }

    #[test]
    fn interrupted_marker_does_not_hide_independent_helper_failure() {
        use std::os::fd::AsFd;

        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import sys,time\nprint('READY',flush=True)\ntime.sleep(.1)\nsys.exit(9)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|bytes| bytes.starts_with(b"READY\n"))
        });
        until(|| {
            producer
                .startup_observation()
                .is_some_and(|observation| observation.stop_preceded_exit() == Some(false))
        });
        let _scope = crate::interruption::ScopedRequest::install(Arc::new(AtomicBool::new(true)));
        let marker = File::open("/dev/null").unwrap();
        assert!(matches!(
            producer.channel_send_marker(marker.as_fd(), &mut || Ok(())),
            Err(MarkerHandoffFailure::Failed(_))
        ));
        assert_eq!(producer.stop().guardian_cleanup_confirmed, Some(true));
    }

    #[test]
    fn owned_channel_is_bound_to_admitted_collector_and_cancels() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import os,signal,time\nprint('READY',flush=True)\nwhile True:\n b=os.read(0,1)\n if not b: break\n os.write(0,b.upper())\n",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        assert_eq!(producer.channel_write(b"a").unwrap(), 1);
        let mut reply = [0];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match producer.channel_read(&mut reply) {
                Ok(1) => break,
                Err(error) if error.contains("read pending") && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => panic!("collector reply failed: {result:?}"),
            }
        }
        assert_eq!(reply, *b"A");
        producer.request_stop();
        assert!(
            producer
                .channel_write(b"b")
                .unwrap_err()
                .contains("stopped or stopping")
        );
        producer.stop();
        assert!(producer.channel_read(&mut reply).is_err());
    }

    #[test]
    fn polling_requires_a_live_owned_channel() {
        let fixture = Fixture::new();
        let mut producer =
            fixture.spawn_channel("import os\nprint('READY',flush=True)\nwhile os.read(0,1): pass");
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        assert!(producer.channel_poll_fd().is_ok());
        producer.request_stop();
        assert!(producer.channel_poll_fd().is_err());
        producer.stop();
        assert!(producer.channel_poll_fd().is_err());
    }

    #[test]
    fn channel_is_not_available_for_unconfigured_or_exited_producers() {
        let fixture = Fixture::new();
        let mut plain = fixture.spawn("import time; time.sleep(30)", None, false);
        assert!(plain.channel_poll_fd().is_err());
        assert!(plain.channel_write(b"x").is_err());
        plain.stop();

        let fixture = Fixture::new();
        let mut exited = fixture.spawn_channel("print('EXITING',flush=True)");
        until(|| exited.poll().is_ok_and(|result| result.is_some()));
        assert!(exited.channel_write(b"x").is_err());
    }

    #[test]
    fn terminal_write_error_invalidates_the_channel() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel(
            "import socket,time\ns=socket.socket(fileno=0)\ns.shutdown(socket.SHUT_RD)\nprint('READY',flush=True)\ntime.sleep(30)",
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        assert!(
            producer
                .channel_write(b"x")
                .unwrap_err()
                .contains("channel closed")
        );
        assert!(producer.channel.is_none());
        assert!(producer.channel_write(b"x").is_err());
        producer.stop();
    }

    #[test]
    fn write_backpressure_keeps_the_channel_available() {
        let fixture = Fixture::new();
        let mut producer =
            fixture.spawn_channel("import time\nprint('READY',flush=True)\ntime.sleep(30)");
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        let data = [0; 65536];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match producer.channel_write(&data) {
                Ok(count) if count > 0 => {}
                Err(error) if error.contains("write pending") => break,
                result => panic!("unexpected channel write result: {result:?}"),
            }
            assert!(
                Instant::now() < deadline,
                "channel did not apply backpressure"
            );
        }
        assert!(producer.channel.is_some());
        producer.stop();
    }

    #[test]
    fn principal_closing_channel_releases_inherited_endpoints() {
        let fixture = Fixture::new();
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg("import os,time\nos.close(0)\nprint('CLOSED',flush=True)\ntime.sleep(30)");
        let (mut command, route) = super::command(&mut launch).unwrap();
        let mut producer = Producer::spawn_with_owned_channel(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(2)),
            },
            [
                File::create(fixture.path.join("stdout")).unwrap(),
                File::create(fixture.path.join("stderr")).unwrap(),
            ],
            None,
            None,
            &crate::tools::host_executable(Path::new("python3")).unwrap(),
        )
        .unwrap();
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(6).any(|window| window == b"CLOSED"))
        });
        // Keep the original Command alive to catch its retained Stdio copy.
        let mut byte = [0];
        assert_eq!(producer.channel_read(&mut byte).unwrap(), 0);
        assert_eq!(
            command.get_program(),
            super::super::snapshot::runtime().unwrap()
        );
        producer.stop();
    }

    fn exercise_managed_launcher(elevated: bool) {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn_channel_launcher(elevated);
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        assert_eq!(producer.channel_write(b"Q").unwrap(), 1);
        let mut reply = [0];
        read_managed_reply(&mut producer, &mut reply);
        assert_eq!(reply, *b"R");
        producer.channel_close_writes().unwrap();
        read_managed_reply(&mut producer, &mut reply);
        assert_eq!(reply, *b"T");
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(8).any(|window| window == b"TERMINAL"))
        });
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
    }

    fn read_managed_reply(producer: &mut Producer, reply: &mut [u8]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match producer.channel_read(reply) {
                Ok(1) => return,
                Err(error) if error.contains("read pending") && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => panic!("managed collector reply failed: {result:?}"),
            }
        }
    }

    #[test]
    fn managed_guardian_launcher_uses_dedicated_channel() {
        exercise_managed_launcher(false);
    }

    #[test]
    #[ignore = "requires local passwordless sudo; run explicitly in a disposable environment"]
    fn managed_guardian_sudo_launcher_uses_dedicated_channel() {
        exercise_managed_launcher(true);
    }

    pub(crate) fn validate_landlock_fixture_capture(capture: &[u8]) -> Result<(), String> {
        crate::collectors::adapters::landlock::implementation::validate_complete_fixture_capture(
            capture,
        )
    }

    #[test]
    fn landlock_fixture_rejects_lost_or_malformed_capture() {
        let mut capture = Vec::new();
        let mut append = |kind: u16, body: &[u8], sequence: u64| {
            capture.extend_from_slice(&0x4153_4c4cu32.to_ne_bytes());
            capture.extend_from_slice(&2u16.to_ne_bytes());
            capture.extend_from_slice(&kind.to_ne_bytes());
            capture.extend_from_slice(&(32u32 + body.len() as u32).to_ne_bytes());
            capture.extend_from_slice(&0u32.to_ne_bytes());
            capture.extend_from_slice(&sequence.to_ne_bytes());
            capture.extend_from_slice(&1u64.to_ne_bytes());
            capture.extend_from_slice(body);
        };
        append(1, &[], 1);
        for id in 1u16..=33 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_ne_bytes());
            receipt[2] = 1;
            append(4, &receipt, u64::from(id) + 1);
        }
        append(3, &[0; 48], 35);
        assert!(validate_landlock_fixture_capture(&capture).is_ok());
        for index in 0..5 {
            let mut lost = capture.clone();
            let at = lost.len() - 48 + index * 8;
            lost[at] = 1;
            assert!(validate_landlock_fixture_capture(&lost).is_err());
        }
        assert!(validate_landlock_fixture_capture(&capture[..capture.len() - 1]).is_err());
        for diagnostics in [1u64, 1 << 10, (1 << 63) | 1, (1 << 63) | (1 << 10)] {
            let mut invalid = capture.clone();
            let start = invalid.len() - 8;
            invalid[start..].copy_from_slice(&diagnostics.to_ne_bytes());
            assert!(validate_landlock_fixture_capture(&invalid).is_err());
        }
        let mut versioned = capture.clone();
        let start = versioned.len() - 8;
        versioned[start..].copy_from_slice(&(1u64 << 63).to_ne_bytes());
        assert!(validate_landlock_fixture_capture(&versioned).is_ok());
        let mut duplicate = capture.clone();
        duplicate[32 + 16] = 1;
        assert!(validate_landlock_fixture_capture(&duplicate).is_err());

        let mut v6 = Vec::new();
        let mut append_v6 = |kind: u16, body: &[u8], sequence: u64| {
            v6.extend_from_slice(&0x4153_4c4cu32.to_le_bytes());
            v6.extend_from_slice(&6u16.to_le_bytes());
            v6.extend_from_slice(&kind.to_le_bytes());
            v6.extend_from_slice(&(32u32 + body.len() as u32).to_le_bytes());
            v6.extend_from_slice(&0u32.to_le_bytes());
            v6.extend_from_slice(&sequence.to_le_bytes());
            v6.extend_from_slice(&100u64.to_le_bytes());
            v6.extend_from_slice(body);
        };
        let mut target = [0u8; 24];
        target[..4].copy_from_slice(&42u32.to_le_bytes());
        target[8..16].copy_from_slice(&123u64.to_le_bytes());
        target[16..24].copy_from_slice(&100u64.to_le_bytes());
        append_v6(1, &target, 1);
        for id in 1u16..=33 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            append_v6(4, &receipt, u64::from(id) + 1);
        }
        let mut fork = [0u8; 80];
        for (offset, value) in [(0, 1u32), (4, 42), (8, 42), (12, 43), (16, 43)] {
            fork[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (24, 123u64),
            (32, 124),
            (40, 1_230_000_000),
            (48, 1_240_000_000),
            (56, 1_230_000_000),
            (64, 1_240_000_000),
            (72, 20),
        ] {
            fork[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        append_v6(5, &fork, 35);
        let mut final_receipt = [0u8; 56];
        final_receipt[48..56].copy_from_slice(&1u64.to_le_bytes());
        append_v6(3, &final_receipt, 36);
        assert!(validate_landlock_fixture_capture(&v6).is_ok());
        let mut lost = v6.clone();
        let final_body = lost.len() - 56;
        lost[final_body] = 1;
        assert!(validate_landlock_fixture_capture(&lost).is_err());
        let mut bad_lifecycle = v6.clone();
        let fork_body = 32 + 24 + 33 * (32 + 8) + 32;
        bad_lifecycle[fork_body + 48..fork_body + 56].fill(0);
        assert!(validate_landlock_fixture_capture(&bad_lifecycle).is_err());
        assert!(validate_landlock_fixture_capture(&v6[..v6.len() - 1]).is_err());
    }

    #[test]
    #[ignore = "requires a disposable Linux KVM guest, real Landlock helper/object, and passwordless sudo"]
    fn managed_real_landlock_boundary_channel() {
        use std::path::PathBuf;
        let helper = PathBuf::from(
            std::env::var_os("ASB_TEST_LANDLOCK_HELPER").expect("ASB_TEST_LANDLOCK_HELPER"),
        );
        let object = PathBuf::from(
            std::env::var_os("ASB_TEST_LANDLOCK_OBJECT").expect("ASB_TEST_LANDLOCK_OBJECT"),
        );
        let runtime = super::super::snapshot::runtime().unwrap();
        let fixture = Fixture::new();
        let mut launch = if std::env::var_os("ASB_TEST_LANDLOCK_DIRECT").is_some() {
            crate::launch::ProcessLaunch::new(&runtime)
        } else {
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(&runtime);
            launch
        };
        launch
            .arg("__asb-collector-channel")
            .arg(&helper)
            .arg(&object)
            .arg(std::process::id().to_string());
        let (mut command, route) = super::command(&mut launch).unwrap();
        let mut producer = Producer::spawn_with_owned_channel(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(5)),
            },
            [
                File::create(fixture.path.join("stdout")).unwrap(),
                File::create(fixture.path.join("stderr")).unwrap(),
            ],
            None,
            None,
            &helper,
        )
        .unwrap();
        // Header and all 33 hook receipts must be visible before the first request.
        until(|| {
            std::fs::metadata(fixture.path.join("stdout")).is_ok_and(|m| m.len() >= 32 + 33 * 40)
        });
        for sequence in 1u64..=2 {
            let mut frame = [0u8; 40];
            frame[..4].copy_from_slice(b"ASBC");
            frame[4] = 1;
            frame[5] = 1;
            frame[6] = sequence as u8;
            frame[8..24].fill(7);
            frame[24..32].copy_from_slice(&sequence.to_be_bytes());
            frame[32..40].copy_from_slice(&1u64.to_be_bytes());
            assert_eq!(producer.channel_write(&frame).unwrap(), frame.len());
            frame[5] = 2;
            let mut reply = [0u8; 40];
            let mut used = 0;
            let deadline = Instant::now() + Duration::from_secs(10);
            while used < reply.len() {
                match producer.channel_read(&mut reply[used..]) {
                    Ok(0) => panic!("premature boundary EOF"),
                    Ok(count) => used += count,
                    Err(error) if error.contains("read pending") && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("boundary read failed: {error}"),
                }
            }
            assert_eq!(reply, frame);
        }
        producer.channel_close_writes().unwrap();
        let mut reply = [0u8; 1];
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match producer.channel_read(&mut reply) {
                Ok(0) => break,
                Err(error) if error.contains("read pending") && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                result => panic!("boundary close failed: {result:?}"),
            }
        }
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(
            completion.exit.is_some_and(|status| status.success()),
            "{:?}",
            completion.exit
        );
        assert_eq!(completion.stop_preceded_terminal_observation, Some(true));
        let capture = std::fs::read(fixture.path.join("stdout")).unwrap();
        validate_landlock_fixture_capture(&capture).expect("valid complete Landlock capture");
    }

    #[test]
    fn collector_principal_has_distinct_process_group_and_flushes() {
        let fixture = Fixture::new();
        let script = "import os,signal,time\nassert os.getpgrp() != os.getpgid(os.getppid())\nassert 'ASB_GATE_SEPARATE_PRINCIPAL_GROUP' not in os.environ\ndef stop(*_):\n print('FLUSHED',flush=True)\n raise SystemExit(0)\nsignal.signal(signal.SIGINT,stop)\nprint('READY',flush=True)\nwhile True: time.sleep(.01)\n";
        let mut producer = fixture.spawn(script, None, false);
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        let completion = producer.stop();
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert_eq!(completion.stop_preceded_terminal_observation, Some(true));
        assert!(completion.interruption_acknowledged);
        assert!(
            std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(7)
                .any(|window| window == b"FLUSHED")
        );
    }

    #[test]
    fn settlement_budget_includes_the_bounded_graceful_shutdown() {
        let long = Policy {
            stream_bytes: 1024,
            graceful: Some(Duration::from_secs(300)),
        };
        let process = Process {
            id: 1,
            stop: Arc::new(AtomicBool::new(false)),
            handle: None,
            policy: long,
            principal_state: Arc::new(AtomicU32::new(0)),
            early_failure: Arc::new(std::sync::Mutex::new(None)),
            completion: Arc::new(std::sync::Mutex::new(None)),
            test_exit_pause: Arc::new(std::sync::Mutex::new(None)),
        };
        let producer = Producer {
            active: Some(Active::Process(process)),
            completion: None,
            channel: None,
            retain_marker_channel: false,
        };
        assert_eq!(producer.stop_budget(), Duration::from_secs(330));
    }

    #[test]
    fn explicit_stop_cancels_a_guardian_once_principal_exit_is_confirmed() {
        let just_observed = Instant::now();
        assert!(guardian_cancellation_due(true, Some(just_observed)));
        assert!(!guardian_cancellation_due(false, Some(just_observed)));
        assert!(guardian_cancellation_due(
            false,
            Some(just_observed - PRINCIPAL_EXIT_GUARDIAN_GRACE),
        ));
    }

    #[test]
    #[ignore = "requires passwordless sudo and a working local bpftrace"]
    fn real_sudo_bpftrace_gracefully_flushes_under_process_gate() {
        let fixture = Fixture::new();
        let bpftrace = std::env::var_os("ASB_TEST_BPFTRACE").expect("set ASB_TEST_BPFTRACE");
        let mut launch = crate::launch::ProcessLaunch::new("sudo");
        launch.arg("-n").arg(bpftrace).arg("-B").arg("line").arg("-e")
            .arg("BEGIN { printf(\"READY\\n\"); } interval:s:30 { exit(); } END { printf(\"FLUSHED\\n\"); }");
        let (mut command, route) = super::command(&mut launch).unwrap();
        let mut producer = Producer::spawn_with_dependency(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(5)),
            },
            [
                File::create(fixture.path.join("stdout")).unwrap(),
                File::create(fixture.path.join("stderr")).unwrap(),
            ],
            None,
        )
        .unwrap();
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        });
        std::thread::sleep(Duration::from_secs(15));
        let started = Instant::now();
        let completion = producer.stop_before(Instant::now() + Duration::from_secs(45));
        eprintln!(
            "elapsed={:?} complete={} cleanup={:?} requested={} acknowledged={} error={:?}",
            started.elapsed(),
            completion.capture_complete,
            completion.guardian_cleanup_confirmed,
            completion.interruption_requested,
            completion.interruption_acknowledged,
            completion.error
        );
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert!(
            std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .windows(7)
                .any(|window| window == b"FLUSHED")
        );
    }

    #[test]
    fn timed_out_producer_retains_measurement_directory_until_settled() {
        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "read",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let lock = fixture.path.join("directory.lock");
        let owner = Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
        let mut producer = fixture.spawn(
            "import signal\nprint('READY',flush=True)\nsignal.pause()\n",
            None,
            false,
        );
        until(|| reached.load(Ordering::Acquire));
        let completion = producer.stop_before_with_owner(
            Instant::now() + Duration::from_millis(30),
            Some(owner.clone()),
        );
        assert!(!completion.capture_complete);
        assert_eq!(completion.interruption_requested_evidence, None);
        assert_eq!(completion.interruption_acknowledged_evidence, None);
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        fixture.release.store(true, Ordering::Release);
        until(|| crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok());
    }

    #[test]
    fn interrupted_control_write_keeps_interruption_evidence_unknown() {
        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "interrupt-write",
                reached: Arc::clone(&reached),
                release: Arc::clone(&fixture.release),
            });
        });
        let mut producer = fixture.spawn(
            "import signal\nprint('READY',flush=True)\nsignal.pause()\n",
            None,
            false,
        );
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.starts_with(b"READY\n"))
        });
        producer.request_stop();
        until(|| reached.load(Ordering::Acquire));
        fixture.release.store(true, Ordering::Release);
        let completion = producer.stop();
        assert!(
            completion
                .error
                .as_deref()
                .unwrap()
                .contains("partial interruption")
        );
        assert_eq!(completion.interruption_requested_evidence, None);
        assert_eq!(completion.interruption_acknowledged_evidence, None);
    }

    #[test]
    fn graceful_flush_drains_both_pipes_before_complete_capture() {
        let fixture = Fixture::new();
        let script = "import signal,sys\ndef done(*_):\n sys.stdout.write('O'*196608);sys.stdout.flush()\n sys.stderr.write('E'*196608);sys.stderr.flush()\n sys.exit(7)\nsignal.signal(signal.SIGINT,done)\nprint('READY',flush=True)\nsignal.pause()\n";
        let mut producer = fixture.spawn(script, None, false);
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.starts_with(b"READY\n"))
        });
        let completion = producer.stop();
        assert_eq!(completion.exit.and_then(|status| status.code()), Some(7));
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(completion.capture_complete, "{:?}", completion.error);
        assert_eq!(completion.interruption_requested_evidence, Some(true));
        assert_eq!(completion.interruption_acknowledged_evidence, Some(true));
        assert_eq!(
            std::fs::read(fixture.path.join("stdout")).unwrap().len(),
            196614
        );
        assert_eq!(
            std::fs::read(fixture.path.join("stderr")).unwrap().len(),
            196608
        );
        assert!(producer.stop().capture_complete);
    }

    #[test]
    fn pipe_eof_requires_guardian_and_both_pipe_eofs() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn("print('done', flush=True)", None, false);
        let mut observed = None;
        until(|| {
            observed = producer.poll().unwrap();
            observed.is_some()
        });
        let completed = observed.unwrap();
        assert_eq!(completed.guardian_cleanup_confirmed, Some(true));
        assert_eq!(
            completed.pipe_eof_observation(),
            PipeEofObservation::BothObservedDuringPump
        );
        assert_eq!(
            producer.stop().pipe_eof_observation(),
            PipeEofObservation::BothObservedDuringPump
        );
    }

    #[test]
    fn pipe_eof_does_not_confuse_temporary_drain_with_eof() {
        use std::os::unix::net::UnixStream;

        let (mut reader, writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut output = Vec::new();
        let mut length = 0;
        let mut eof = false;
        assert!(pump(&mut reader, &mut output, &mut length, &mut eof, 1024, None).unwrap());
        assert!(!eof, "a live writer must not be reported as EOF");
        drop(writer);
        assert!(pump(&mut reader, &mut output, &mut length, &mut eof, 1024, None).unwrap());
        assert!(eof);
    }

    #[test]
    #[allow(unsafe_code)]
    fn pipe_eof_does_not_prevent_procfs_writer_reopening() {
        use std::os::fd::{AsRawFd, FromRawFd};

        let mut descriptors = [-1; 2];
        // SAFETY: pipe2 initializes both descriptors on success; each is owned
        // by exactly one File below.
        assert_eq!(
            unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        let mut reader = unsafe { File::from_raw_fd(descriptors[0]) };
        let writer = unsafe { File::from_raw_fd(descriptors[1]) };
        drop(writer);
        let mut output = Vec::new();
        let mut length = 0;
        let mut eof = false;
        assert!(pump(&mut reader, &mut output, &mut length, &mut eof, 1024, None).unwrap());
        assert!(eof);
        let mut reopened = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", reader.as_raw_fd()))
            .unwrap();
        reopened.write_all(b"later").unwrap();
        let mut bytes = [0; 5];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"later");
    }

    #[test]
    fn pipe_eof_is_unavailable_when_external_writer_survives_guardian() {
        use std::process::{Command, Stdio};

        struct Holder(std::process::Child);
        impl Drop for Holder {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }

        let fixture = Fixture::new();
        let socket = format!(
            "asb-holder-{}",
            crate::workloads::TaskIdentity::local("producer", None).attempt_id
        );
        let listening = fixture.path.join("holder-listening");
        let ready = fixture.path.join("holder-ready");
        let errors = fixture.path.join("holder-stderr");
        let script = "import array,os,socket,sys\ns=socket.socket(socket.AF_UNIX);s.bind('\\0'+sys.argv[1]);s.listen(1);open(sys.argv[2],'w').close()\nc,_=s.accept();_,a,_,_=c.recvmsg(1,socket.CMSG_SPACE(array.array('i').itemsize))\nf=array.array('i');f.frombytes(a[0][2][:f.itemsize]);open(sys.argv[3],'w').close()\nsys.stdin.buffer.read(1);os.close(f[0])\n";
        let mut holder = Holder(
            Command::new("python3")
                .args(["-I", "-S", "-u", "-c", script])
                .arg(&socket)
                .arg(&listening)
                .arg(&ready)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(File::create(&errors).unwrap())
                .spawn()
                .unwrap(),
        );
        let wait_for = |holder: &mut Holder, phase: &str, condition: &mut dyn FnMut() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !condition() {
                let status = holder.0.try_wait().unwrap();
                assert!(
                    status.is_none() && Instant::now() < deadline,
                    "external writer fixture failed during {phase}: {status:?}; stderr: {}",
                    std::fs::read_to_string(&errors).unwrap_or_default()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        wait_for(&mut holder, "socket setup", &mut || listening.exists());
        let sender = format!(
            "import array,socket\ns=socket.socket(socket.AF_UNIX);s.connect('\\0'+{socket:?})\ns.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[1]))])\nprint('sent',flush=True)\n"
        );
        let mut producer = fixture.spawn(&sender, None, false);
        wait_for(&mut holder, "descriptor handoff", &mut || ready.exists());
        let mut observed = None;
        wait_for(&mut holder, "producer settlement", &mut || {
            observed = producer.poll().unwrap();
            observed.is_some()
        });
        let completed = observed.unwrap();
        assert!(completed.capture_complete, "{:?}", completed.error);
        assert_eq!(completed.guardian_cleanup_confirmed, Some(true));
        assert_eq!(
            completed.pipe_eof_observation(),
            PipeEofObservation::Unavailable
        );
        drop(holder.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = holder.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if Instant::now() >= deadline {
                panic!("external writer fixture did not exit");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn pipe_eof_is_unavailable_for_pump_failure_and_timeout() {
        let fixture = Fixture::new();
        let mut failed = fixture.spawn("print('write', flush=True)", None, true);
        let mut observed = None;
        until(|| {
            observed = failed.poll().unwrap();
            observed.is_some()
        });
        assert_eq!(
            observed.unwrap().pipe_eof_observation(),
            PipeEofObservation::Unavailable
        );

        let fixture = Fixture::new();
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::clone(&fixture.release);
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "read",
                reached: Arc::clone(&reached),
                release,
            })
        });
        let mut delayed = fixture.spawn("print('ready', flush=True)", None, false);
        until(|| reached.load(Ordering::Acquire));
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire_retained(
                &fixture.path.join("owner.lock"),
                "fixture owns capture",
            )
            .unwrap(),
        );
        let completion = delayed.stop_before_with_owner(Instant::now(), Some(owner));
        assert_eq!(
            completion.pipe_eof_observation(),
            PipeEofObservation::Unavailable
        );
        fixture.release.store(true, Ordering::Release);
    }

    #[test]
    fn pipe_eof_remains_unavailable_when_cancelled_before_admission() {
        let fixture = Fixture::new();
        let mut producer = fixture.spawn("import time; time.sleep(30)", None, false);
        let completion = producer.stop_before(Instant::now());
        assert_eq!(
            completion.pipe_eof_observation(),
            PipeEofObservation::Unavailable
        );
    }

    #[test]
    fn failed_pump_retains_dependency_beyond_parent_wait_until_guardian_quiescence() {
        for kind in ["read", "write", "panic"] {
            let mut fixture = Fixture::new();
            let reached = Arc::new(AtomicBool::new(false));
            FAULT.with(|slot| {
                *slot.borrow_mut() = Some(Fault {
                    kind,
                    reached: Arc::clone(&reached),
                    release: Arc::clone(&fixture.release),
                })
            });
            let drops = Arc::new(AtomicUsize::new(0));
            let dependency = Arc::new(Dependency(Arc::clone(&drops)));
            let mut producer = fixture.spawn(
                "import signal\nprint('READY',flush=True)\nsignal.pause()\n",
                Some(dependency),
                kind == "write",
            );
            until(|| reached.load(Ordering::Acquire));
            let lock = fixture.path.join("directory.lock");
            let owner = Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
            let completion = producer.stop_before_with_owner(
                Instant::now() + Duration::from_millis(30),
                Some(Arc::clone(&owner)),
            );
            assert!(!completion.capture_complete);
            assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
            assert_eq!(
                drops.load(Ordering::Acquire),
                0,
                "{kind}: dependency released before proof"
            );
            assert!(fixture.sentinel.try_wait().unwrap().is_none());
            drop(owner);
            assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
            fixture.release.store(true, Ordering::Release);
            until(|| {
                drops.load(Ordering::Acquire) == 1
                    && crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok()
            });
            // Parent's unknown result remains immutable after late settlement.
            assert_eq!(producer.stop().guardian_cleanup_confirmed, Some(false));
            assert!(fixture.sentinel.try_wait().unwrap().is_none());
        }
    }

    #[test]
    fn failed_capture_observation_handoffs_resources_without_stalling_the_producer() {
        let fixture = Fixture::new();
        let lock = fixture.path.join("directory.lock");
        let owner = Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "cleanup-observation",
                reached: Arc::clone(&reached),
                release: Arc::clone(&fixture.release),
            });
        });
        let drops = Arc::new(AtomicUsize::new(0));
        let mut producer = fixture.spawn(
            "import signal,sys,time\ndef stop(*_):\n sys.stdout.write('X'*262144);sys.stdout.flush();raise SystemExit(0)\nsignal.signal(signal.SIGTERM,stop)\nprint('READY',flush=True)\nwhile True: time.sleep(.01)\n",
            Some(Arc::new(Dependency(Arc::clone(&drops)))),
            false,
        );
        until(|| reached.load(Ordering::Acquire));
        let mut polled = None;
        until(|| {
            polled = producer.poll().unwrap();
            polled.is_some()
        });
        let polled = polled.expect("failed capture must settle");
        assert!(!polled.capture_complete);
        let started = Instant::now();
        let completion = producer.stop_before_with_owner(
            Instant::now() + Duration::from_millis(250),
            Some(Arc::clone(&owner)),
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!completion.capture_complete);
        assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
        assert!(
            completion
                .error
                .as_deref()
                .is_some_and(|error| error.contains("cannot observe collector guardian cleanup"))
        );
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        assert_eq!(drops.load(Ordering::Acquire), 0);
        until(|| {
            drops.load(Ordering::Acquire) == 1
                && crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok()
        });
    }

    #[test]
    fn unadmitted_reap_failure_releases_resources_after_exact_reap() {
        let fixture = Fixture::new();
        let lock = fixture.path.join("unadmitted-owner.lock");
        let owner = Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
        let reached = Arc::new(AtomicBool::new(false));
        FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Fault {
                kind: "unadmitted-observation",
                reached: reached.clone(),
                release: fixture.release.clone(),
            });
        });
        let drops = Arc::new(AtomicUsize::new(0));
        let mut producer = fixture.spawn(
            "raise AssertionError('must not execute')",
            Some(Arc::new(Dependency(drops.clone()))),
            false,
        );
        let completion = loop {
            if let Some(completion) = producer.poll_with_owner(Some(owner.clone())).unwrap() {
                break completion;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(reached.load(Ordering::Acquire));
        assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
        drop(owner);
        until(|| {
            drops.load(Ordering::Acquire) == 1
                && crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok()
        });
        assert!(!completion.capture_complete);
    }

    #[test]
    fn pump_read_errors_and_write_zero_cannot_validate_a_prefix() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("synthetic read fault"))
            }
        }
        struct Zero;
        impl Write for Zero {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        struct Empty;
        impl Read for Empty {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
        let mut count = 0;
        let mut eof = false;
        assert!(
            pump(
                &mut Broken,
                &mut Vec::new(),
                &mut count,
                &mut eof,
                4096,
                None
            )
            .unwrap_err()
            .contains("synthetic read fault")
        );
        assert!(
            pump(
                &mut &b"prefix"[..],
                &mut Zero,
                &mut count,
                &mut eof,
                4096,
                None
            )
            .unwrap_err()
            .contains("cannot write collector capture")
        );
        assert!(!eof);
        assert!(
            pump(
                &mut Empty,
                &mut Vec::new(),
                &mut count,
                &mut eof,
                4096,
                None
            )
            .unwrap()
        );
    }

    #[test]
    fn missing_executable_and_invalid_route_fail_before_principal_admission() {
        let mut fixture = Fixture::new();
        let missing = fixture.path.join("missing-tool");
        let mut launch = crate::launch::ProcessLaunch::new(&missing);
        let error = super::command(&mut launch).err().unwrap();
        assert!(error.contains("missing or not executable"));
        assert!(error.contains(missing.to_str().unwrap()));
        assert!(std::fs::read_dir(&fixture.path).unwrap().next().is_none());

        let mut launch = crate::launch::ProcessLaunch::new("/bin/sh");
        launch.arg("-c").arg("exit 99");
        let (_, route) = super::command(&mut launch).unwrap();
        let mut replaced = Command::new("/bin/false");
        let drops = Arc::new(AtomicUsize::new(0));
        let result = Producer::spawn_with_dependency(
            &mut replaced,
            route,
            Policy {
                stream_bytes: 1024,
                graceful: None,
            },
            [
                File::create(fixture.path.join("stdout")).unwrap(),
                File::create(fixture.path.join("stderr")).unwrap(),
            ],
            Some(Arc::new(Dependency(Arc::clone(&drops)))),
        );
        assert!(result.err().unwrap().contains("no longer matches"));
        assert_eq!(drops.load(Ordering::Acquire), 1);
        assert!(fixture.sentinel.try_wait().unwrap().is_none());
    }

    #[test]
    fn executable_removed_after_precheck_is_actual_failed_capture_not_unavailable_success() {
        use std::os::unix::fs::PermissionsExt;
        let mut fixture = Fixture::new();
        let executable = fixture.path.join("producer");
        std::fs::write(&executable, "#!/bin/sh\nprintf 'must not run'\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut launch = crate::launch::ProcessLaunch::new(&executable);
        let (mut command, route) = super::command(&mut launch).unwrap();
        std::fs::remove_file(&executable).unwrap();
        let mut producer = Producer::spawn_with_dependency(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024,
                graceful: Some(Duration::from_secs(1)),
            },
            [
                File::create(fixture.path.join("stdout")).unwrap(),
                File::create(fixture.path.join("stderr")).unwrap(),
            ],
            None,
        )
        .unwrap();
        let mut completion = None;
        until(|| {
            completion = producer.poll().unwrap();
            completion.is_some()
        });
        let completion = completion.unwrap();
        assert!(!completion.capture_complete);
        assert!(
            completion.exit.is_none(),
            "no principal exit may be invented for failed exec"
        );
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(
            completion
                .error
                .as_deref()
                .is_some_and(|error| error.contains("principal did not start"))
        );
        let diagnostic = std::fs::read_to_string(fixture.path.join("stderr")).unwrap();
        assert!(diagnostic.contains("No such file"), "{diagnostic}");
        assert!(
            std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .is_empty()
        );
        assert!(fixture.sentinel.try_wait().unwrap().is_none());
    }

    #[test]
    fn real_grace_expiry_retains_dependency_after_parent_deadline_without_fault_hooks() {
        let mut fixture = Fixture::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let mut producer = fixture.spawn(
            "import signal\nsignal.signal(signal.SIGINT,signal.SIG_IGN)\nprint('READY',flush=True)\nsignal.pause()\n",
            Some(Arc::new(Dependency(Arc::clone(&drops)))), false);
        until(|| {
            std::fs::read(fixture.path.join("stdout"))
                .is_ok_and(|data| data.starts_with(b"READY\n"))
        });
        let started = Instant::now();
        let completion = producer.stop_before(started + Duration::from_millis(30));
        assert!(started.elapsed() < Duration::from_millis(600));
        assert!(!completion.capture_complete);
        assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
        assert_eq!(drops.load(Ordering::Acquire), 0);
        assert!(fixture.sentinel.try_wait().unwrap().is_none());
        until(|| drops.load(Ordering::Acquire) == 1);
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "dependency released before real grace expired"
        );
        assert_eq!(producer.stop().guardian_cleanup_confirmed, Some(false));
        assert!(
            std::fs::read(fixture.path.join("stdout"))
                .unwrap()
                .starts_with(b"READY\n")
        );
        assert!(fixture.sentinel.try_wait().unwrap().is_none());
    }
}
