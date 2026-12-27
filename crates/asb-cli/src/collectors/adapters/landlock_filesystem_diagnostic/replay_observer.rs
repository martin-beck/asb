//! Best-effort replay observation, independent of configured collector gates.
use super::{CORE_ADAPTER, core_protocol, inventory, network_observation};
use crate::measurements::{self, Collector, ProcessIdentity};
use serde_json::{Value, json};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// The shared process gate accepts startup deadlines only from 5 to 60 seconds.
const STARTUP: Duration = Duration::from_secs(5);
const STOP: Duration = Duration::from_secs(3);
// Detaching fentry BPF links can wait for an RCU tasks grace period.
const PRODUCER_GRACE: Duration = Duration::from_secs(60);
const PENDING: u8 = 0;
const READY: u8 = 1;
const RELEASED: u8 = 2;
const RELEASED_READY: u8 = 3;

#[derive(Default)]
struct StopState {
    requested: bool,
    producer: Option<Arc<AtomicBool>>,
}

pub(crate) struct Observer {
    collector: Option<Collector>,
    target: Option<ProcessIdentity>,
    reason: &'static str,
    detail: Option<String>,
    output: PathBuf,
    owner: Arc<crate::output_lock::OutputLock>,
    #[cfg(target_os = "linux")]
    custody_failure: Arc<Mutex<Option<String>>>,
    attach_finished: bool,
    release: Arc<AtomicU8>,
    stop: Arc<Mutex<StopState>>,
    abandon: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<Observer>>,
}

impl Observer {
    pub(crate) fn new(
        output: &Path,
        owner: Arc<crate::output_lock::OutputLock>,
        #[cfg(target_os = "linux")] custody_failure: Arc<Mutex<Option<String>>>,
    ) -> Self {
        Self {
            collector: None,
            target: None,
            reason: "not-started",
            detail: None,
            output: output.into(),
            owner,
            #[cfg(target_os = "linux")]
            custody_failure,
            attach_finished: false,
            release: Arc::new(AtomicU8::new(PENDING)),
            stop: Arc::new(Mutex::new(StopState::default())),
            abandon: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            worker: None,
        }
    }

    /// Called only after root identity verification and before release. Failure
    /// is deliberately not returned to the workload's launch gate.
    pub(crate) fn attach(&mut self, session: &mut measurements::Session, target: ProcessIdentity) {
        if self.target.is_some() {
            self.reason = "multiple-targets-unavailable";
            return;
        }
        self.target = Some(target);
        let tools = session.tool_directory().map(Path::to_path_buf);
        let sudo = session.collector_sudo_approved("landlock-core");
        let mut worker = Self::new(
            &self.output,
            self.owner.clone(),
            #[cfg(target_os = "linux")]
            self.custody_failure.clone(),
        );
        worker.release = self.release.clone();
        worker.stop = self.stop.clone();
        worker.abandon = self.abandon.clone();
        self.reason = "attachment-pending";
        match std::thread::Builder::new()
            .name("asb-replay-observer".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                let _custody = measurements::StartupFailureStopGuard::install(
                    Vec::new(),
                    worker.owner.clone(),
                    worker.custody_failure.clone(),
                );
                worker.catch_attachment_panic(|worker| {
                    worker.attach_inner(tools.as_deref(), sudo, target);
                });
                worker
            }) {
            Ok(handle) => self.worker = Some(handle),
            Err(_) => self.reason = "observer-worker-unavailable",
        }
    }

    fn catch_attachment_panic(&mut self, attach: impl FnOnce(&mut Self)) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| attach(self))).is_err() {
            self.reason = "observer-worker-panicked";
            if let Some(mut collector) = self.collector.take() {
                collector.producer.request_stop();
                let _completion =
                    collector.stop_optional_before(Instant::now() + STOP, self.owner.clone());
                #[cfg(target_os = "linux")]
                if _completion.guardian_cleanup_confirmed != Some(true) {
                    *self
                        .custody_failure
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()) =
                        Some("replay observer producer cleanup unconfirmed after panic".into());
                }
            }
        }
    }

    fn attach_inner(&mut self, tools: Option<&Path>, sudo: bool, target: ProcessIdentity) {
        if self.target.is_some() {
            self.reason = "multiple-targets-unavailable";
            return;
        }
        self.target = Some(target);
        if !target.matches() {
            self.reason = "target-identity-unavailable";
            return;
        }
        let Some(tools) = tools else {
            self.reason = "tool-directory-unavailable";
            return;
        };
        let root = tools.join("landlock-core");
        let executable = root.join("bin/landlock-core");
        let object = root.join("landlock_core.bpf.o");
        if !executable.is_file() || !object.is_file() {
            self.reason = "helper-unavailable";
            return;
        }
        if crate::tools::landlock_core::require_current_sources(&root).is_err() {
            self.reason = "helper-build-unverified";
            return;
        }
        // Reuse only a sudo route already approved during collector preflight.
        // Otherwise try ambient capabilities without prompting or probing sudo.
        let mut launch = if sudo {
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(executable);
            launch
        } else {
            crate::launch::ProcessLaunch::new(executable)
        };
        launch.arg(object).arg(target.pid.to_string());
        let Ok((command, route)) = measurements::producer_command(&mut launch) else {
            self.reason = "producer-route-unavailable";
            return;
        };
        let captures = (|| {
            Some([
                crate::evidence::Capture::create(&self.output.join("replay-observer.stdout"))
                    .ok()?,
                crate::evidence::Capture::create(&self.output.join("replay-observer.stderr"))
                    .ok()?,
            ])
        })();
        let Some(captures) = captures else {
            self.reason = "capture-unavailable";
            return;
        };
        let policy = measurements::ProducerPolicy {
            stream_bytes: 64 * 1024 * 1024,
            graceful: Some(PRODUCER_GRACE),
        };
        let collector = match Collector::spawn_with_startup_timeout_and_policy(
            "replay-observer",
            &CORE_ADAPTER,
            command,
            route,
            captures,
            STARTUP,
            policy,
        ) {
            Ok(collector) => collector,
            Err(error) => {
                self.reason = "producer-unavailable";
                #[cfg(test)]
                {
                    self.detail = Some(error.chars().take(512).collect());
                }
                #[cfg(not(test))]
                let _ = error;
                return;
            }
        };
        self.collector = Some(collector);
        self.observe_started_collector(target);
    }

    fn observe_started_collector(&mut self, target: ProcessIdentity) {
        #[cfg(target_os = "linux")]
        if let Some(request) = self
            .collector
            .as_ref()
            .and_then(|collector| collector.producer.stop_request_handle())
        {
            let mut stop = self.stop.lock().unwrap_or_else(|error| error.into_inner());
            if stop.requested {
                request.store(true, Ordering::Release);
            }
            stop.producer = Some(request);
        }
        let deadline = Instant::now() + STARTUP;
        loop {
            if !target.matches() {
                self.reason = "target-changed-during-attachment";
                break;
            }
            let collector = self
                .collector
                .as_mut()
                .expect("observer owns admitted collector");
            match collector.producer.poll_with_owner(Some(self.owner.clone())) {
                Ok(None) => (),
                _ => {
                    self.reason = "producer-exited-during-attachment";
                    break;
                }
            }
            match collector.captures[0]
                .startup_bytes(4096)
                .and_then(|bytes| core_protocol::startup_ready(&bytes))
            {
                Ok(true) if target.matches() => {
                    let stopped = std::fs::read_to_string(format!("/proc/{}/status", target.pid))
                        .ok()
                        .is_some_and(|status| {
                            status.lines().any(|line| {
                                line.starts_with("State:")
                                    && matches!(line.split_whitespace().nth(1), Some("T" | "t"))
                            })
                        });
                    if !stopped || !target.matches() || !self.mark_ready() {
                        self.reason = "attachment-after-release";
                    } else {
                        self.reason = "attached";
                        self.attach_finished = true;
                    }
                    break;
                }
                Ok(true) => {
                    self.reason = "target-changed-during-attachment";
                    break;
                }
                Ok(false) => (),
                Err(_) => {
                    self.reason = "attachment-receipt-unavailable";
                    break;
                }
            }
            if Instant::now() >= deadline {
                self.reason = "attachment-timeout";
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if self.reason != "attached" {
            self.collector
                .as_ref()
                .expect("observer owns admitted collector")
                .producer
                .request_stop();
        }
    }

    pub(crate) fn release(&self) {
        let _ =
            self.release
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| match state {
                    PENDING => Some(RELEASED),
                    READY => Some(RELEASED_READY),
                    _ => None,
                });
    }

    /// Request capture shutdown at the execution boundary without waiting for it.
    pub(crate) fn request_stop(&self) {
        let mut stop = self.stop.lock().unwrap_or_else(|error| error.into_inner());
        stop.requested = true;
        if let Some(producer) = &stop.producer {
            producer.store(true, Ordering::Release);
        }
    }

    fn mark_ready(&self) -> bool {
        self.release
            .compare_exchange(PENDING, READY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn stop_requested_for_test(&self) -> bool {
        self.stop.lock().unwrap().requested
    }

    #[cfg(test)]
    pub(crate) fn ready_for_test(&self) -> bool {
        matches!(self.release.load(Ordering::Acquire), READY | RELEASED_READY)
    }

    pub(crate) fn finish(&mut self) {
        self.release();
        self.request_stop();
        if let Some(worker) = self.worker.take() {
            let deadline = Instant::now() + STARTUP + STOP;
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if worker.is_finished() {
                match worker.join() {
                    Ok(mut worker) => {
                        if self.reason == "multiple-targets-unavailable" {
                            worker.reason = self.reason;
                        }
                        worker.finish();
                    }
                    Err(_) => {
                        let _ = measurements::write_json(
                            &self.output.join("replay-agent-network-observation.json"),
                            &unavailable("observer-worker-panicked"),
                        );
                    }
                }
                return;
            }
            self.abandon
                .store(true, std::sync::atomic::Ordering::Release);
            #[cfg(target_os = "linux")]
            {
                *self
                    .custody_failure
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) =
                    Some("replay observer worker settlement unconfirmed".into());
            }
            let _ = measurements::write_json(
                &self.output.join("replay-agent-network-observation.json"),
                &unavailable("observer-worker-settlement-unavailable"),
            );
            // The already-running worker owns the output lock and producer.
            // Dropping its handle detaches it; it cannot change the receipt.
            return;
        }
        let mut receipt = unavailable(if self.reason == "attached" {
            "capture-or-settlement-unavailable"
        } else {
            self.reason
        });
        if let Some(detail) = &self.detail {
            receipt["detail"] = json!(detail);
        }
        if let Some(mut collector) = self.collector.take() {
            collector.producer.request_stop();
            let completion = collector.stop_optional_before(
                Instant::now() + collector.producer.stop_budget(),
                self.owner.clone(),
            );
            #[cfg(target_os = "linux")]
            if completion.guardian_cleanup_confirmed != Some(true) {
                *self
                    .custody_failure
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) =
                    Some("replay observer producer cleanup unconfirmed".into());
            }
            if self.reason == "attached" {
                if !completion.capture_complete
                    || completion.guardian_cleanup_confirmed != Some(true)
                    || completion.error.is_some()
                {
                    receipt["reason"] = json!("producer-settlement-unavailable");
                    #[cfg(test)]
                    {
                        receipt["detail"] = json!(format!(
                            "capture_complete={}, guardian_cleanup={:?}, error={:?}",
                            completion.capture_complete,
                            completion.guardian_cleanup_confirmed,
                            completion.error
                        ));
                    }
                } else if !continuous_capture_valid(&completion) {
                    receipt["reason"] = json!("producer-ended-before-requested-stop");
                } else if let Err(error) = collector.captures[0].freeze() {
                    receipt["reason"] = json!("capture-freeze-unavailable");
                    #[cfg(test)]
                    {
                        receipt["detail"] = json!(error);
                    }
                    #[cfg(not(test))]
                    let _ = error;
                } else {
                    match self.analyze(&collector.captures[0]) {
                        Ok(value) => receipt = value,
                        Err(error) => {
                            receipt["reason"] = json!("capture-analysis-unavailable");
                            #[cfg(test)]
                            {
                                receipt["detail"] = json!(error);
                            }
                            #[cfg(not(test))]
                            let _ = error;
                        }
                    }
                }
            }
        }
        let _ = measurements::write_json(
            &self.output.join("replay-agent-network-observation.json"),
            &receipt,
        );
    }

    fn analyze(&self, capture: &crate::evidence::Capture) -> Result<Value, String> {
        let inventory = inventory::Inventory::bundled()?;
        let mut observation = network_observation::NetworkObservation::default();
        let stream = core_protocol::visit(BufReader::new(capture.reader()?), |event| {
            if let Some(usage) = event.usage(&inventory)? {
                usage.validate(&inventory)?;
                observation.observe(&usage);
            }
            Ok(())
        })?;
        capture.verify_stopped()?;
        let hooks = stream
            .hooks
            .iter()
            .filter(|hook| (19..=21).contains(&hook.hook_id))
            .map(|hook| {
                let name = match hook.hook_id {
                    19 => "socket_bind",
                    20 => "socket_connect",
                    21 => "socket_sendmsg",
                    _ => unreachable!(),
                };
                let state = match hook.status {
                    core_protocol::HookStatus::Attached => {
                        super::coverage::HookQualification::Attached
                    }
                    core_protocol::HookStatus::Unsupported => {
                        super::coverage::HookQualification::Unsupported
                    }
                    core_protocol::HookStatus::AttachFailed => {
                        super::coverage::HookQualification::AttachFailed
                    }
                    core_protocol::HookStatus::VerifierRejected => {
                        super::coverage::HookQualification::VerifierRejected
                    }
                };
                Ok(super::coverage::HookCoverage {
                    hook: name.into(),
                    state,
                    generic_probe: None,
                    generic_probe_status: None,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let integrity = super::coverage::Integrity {
            ring_buffer_drops: Some(stream.integrity.ring_buffer_drops),
            correlation_overflows: Some(stream.integrity.correlation_overflows),
            unmatched_entries: Some(stream.integrity.unmatched_entries),
            lifecycle_gaps: Some(stream.integrity.lifecycle_gaps),
            reader_truncations: Some(stream.integrity.reader_truncations),
            admission_precedes_execution: false,
            root_clock_proven: false,
            reader_drained: false,
            classification_complete: false,
        };
        let coverage = super::coverage::Coverage::new(
            ["socket_bind", "socket_connect", "socket_sendmsg"],
            hooks,
            integrity,
            "shutdown boundary not independently proven",
        );
        let mut receipt = observation.receipt(&coverage);
        receipt["source"] = json!("best-effort-landlock-core");
        receipt["ready_before_asb_release_marker"] = json!(self.attach_finished);
        receipt["pre_release_attachment"] = Value::Null;
        receipt["pre_release_attachment_reason"] =
            json!("stopped-state sample is not an owned-stop proof");
        receipt["shutdown_boundary"] = json!("unproven");
        Ok(receipt)
    }
}

fn continuous_capture_valid(completion: &measurements::ProducerCompletion) -> bool {
    completion.stop_preceded_terminal_observation == Some(true)
        && completion.interruption_requested
        && completion.interruption_acknowledged
        && completion.exit.is_some_and(|status| status.success())
}

impl Drop for Observer {
    fn drop(&mut self) {
        if (self.abandon.load(std::sync::atomic::Ordering::Acquire) || std::thread::panicking())
            && let Some(mut collector) = self.collector.take()
        {
            collector.producer.request_stop();
            let _completion =
                collector.stop_optional_before(Instant::now() + STOP, self.owner.clone());
            #[cfg(target_os = "linux")]
            if _completion.guardian_cleanup_confirmed != Some(true) {
                *self
                    .custody_failure
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) =
                    Some("replay observer producer cleanup unconfirmed during unwind".into());
            }
        }
    }
}

fn unavailable(reason: &str) -> Value {
    json!({"schema_version":1,"status":"unavailable","reason":reason,
        "scope":"verified-agent-tree","hooks":null,"integrity":null,
        "proxy_roots":"unobserved","offline_proof":false})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[cfg(unix)]
    #[test]
    fn observation_requires_live_producer_until_controlled_stop() {
        use std::os::unix::process::ExitStatusExt;
        let success = std::process::ExitStatus::from_raw(0);
        let valid = measurements::ProducerCompletion::test_completed(success)
            .with_stop_observation(Some(true))
            .with_interruption(true, true);
        assert!(continuous_capture_valid(&valid));
        assert!(!continuous_capture_valid(
            &valid.clone().with_stop_observation(Some(false))
        ));
        assert!(!continuous_capture_valid(
            &valid.clone().with_stop_observation(None)
        ));
        assert!(!continuous_capture_valid(
            &valid.clone().with_interruption(false, true)
        ));
        assert!(!continuous_capture_valid(
            &valid.clone().with_interruption(true, false)
        ));
        let failure = measurements::ProducerCompletion::test_completed(
            std::process::ExitStatus::from_raw(1 << 8),
        )
        .with_stop_observation(Some(true))
        .with_interruption(true, true);
        assert!(!continuous_capture_valid(&failure));
    }

    #[test]
    fn boundary_stop_reaches_late_or_existing_producer() {
        for request_first in [true, false] {
            let directory = Directory::new();
            let owner = Arc::new(
                crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
            );
            let observer = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
            let producer = Arc::new(AtomicBool::new(false));
            if request_first {
                observer.request_stop();
            }
            {
                let mut state = observer.stop.lock().unwrap();
                if state.requested {
                    producer.store(true, Ordering::Release);
                }
                state.producer = Some(producer.clone());
            }
            if !request_first {
                observer.request_stop();
            }
            assert!(producer.load(Ordering::Acquire));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observer_worker_admission_failure_preserves_custody_and_session_failure() {
        let scope = crate::process_cleanup::test_support::Scope::new();
        let directory = Directory::new();
        let mut session =
            measurements::Session::start_with_collectors(&directory.0, &[], None).unwrap();
        let owner = session._directory_owner.clone();
        let failure = session.admission_custody_failure.clone();
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let worker_reached = reached.clone();
        let worker_release = release.clone();
        let mut observer = Observer::new(&directory.0, owner.clone(), failure.clone());
        let mut worker = Observer::new(&directory.0, owner, failure);
        worker.stop = observer.stop.clone();
        worker.release = observer.release.clone();
        worker.abandon = observer.abandon.clone();
        observer.worker = Some(std::thread::spawn(move || {
            let _custody = measurements::StartupFailureStopGuard::install(
                Vec::new(),
                worker.owner.clone(),
                worker.custody_failure.clone(),
            );
            measurements::inject_worker_spawn_failure(
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(true)),
            );
            measurements::inject_admission_cleanup_failure(worker_reached, worker_release);
            let captures = [
                crate::evidence::Capture::create(&worker.output.join("injected.stdout")).unwrap(),
                crate::evidence::Capture::create(&worker.output.join("injected.stderr")).unwrap(),
            ];
            let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
            launch.arg("30");
            let (command, route) = measurements::producer_command(&mut launch).unwrap();
            assert!(
                Collector::spawn("replay-observer", &CORE_ADAPTER, command, route, captures)
                    .is_err()
            );
            worker.reason = "producer-unavailable";
            worker
        }));
        session.replay_observer = Some(observer);
        assert!(
            session
                .finish_standalone()
                .unwrap_err()
                .contains("admission cleanup unconfirmed")
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(reached.load(Ordering::Acquire));
        assert!(measurements::Session::start_with_collectors(&directory.0, &[], None).is_err());
        release.store(true, Ordering::Release);
        scope.wait_finished();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(session) =
                measurements::Session::start_with_collectors(&directory.0, &[], None)
            {
                drop(session);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "observer custody did not release output lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observer_panic_after_admission_retains_custody_until_worker_finishes() {
        let scope = crate::process_cleanup::test_support::Scope::new();
        let directory = Directory::new();
        let mut session =
            measurements::Session::start_with_collectors(&directory.0, &[], None).unwrap();
        let mut observer = Observer::new(
            &directory.0,
            session._directory_owner.clone(),
            session.admission_custody_failure.clone(),
        );
        let mut worker = Observer::new(
            &directory.0,
            session._directory_owner.clone(),
            session.admission_custody_failure.clone(),
        );
        worker.stop = observer.stop.clone();
        worker.release = observer.release.clone();
        worker.abandon = observer.abandon.clone();
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let worker_reached = reached.clone();
        let worker_release = release.clone();
        observer.worker = Some(std::thread::spawn(move || {
            let captures = [
                crate::evidence::Capture::create(&worker.output.join("panic.stdout")).unwrap(),
                crate::evidence::Capture::create(&worker.output.join("panic.stderr")).unwrap(),
            ];
            let collector = Collector::fixture("replay-observer", &CORE_ADAPTER, captures);
            measurements::pause_test_principal_exit(
                &collector.producer,
                worker_reached,
                worker_release,
            );
            worker.collector = Some(collector);
            worker.catch_attachment_panic(|_| panic!("injected observer panic"));
            worker
        }));
        session.replay_observer = Some(observer);
        let error = session.finish_standalone().unwrap_err();
        assert!(error.contains("cleanup unconfirmed"), "{error}");
        assert!(reached.load(Ordering::Acquire));
        assert!(measurements::Session::start_with_collectors(&directory.0, &[], None).is_err());
        release.store(true, Ordering::Release);
        scope.wait_finished();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(session) =
                measurements::Session::start_with_collectors(&directory.0, &[], None)
            {
                drop(session);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "observer panic retained output lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/replay-observer-fixtures")
                .join(crate::workloads::TaskIdentity::local("observer", None).attempt_id);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(0x4153_4c4cu32.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(((32 + body.len()) as u32).to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(body);
        bytes
    }

    fn stream(unsupported_connect: bool, lost_events: bool) -> Vec<u8> {
        let mut bytes = frame(1, 1, &[]);
        let mut sequence = 1;
        for id in 1u16..=33 {
            sequence += 1;
            let mut hook = [0; 8];
            hook[..2].copy_from_slice(&id.to_le_bytes());
            hook[2] = if id == 20 && unsupported_connect {
                2
            } else {
                1
            };
            bytes.extend(frame(4, sequence, &hook));
        }
        let mut final_receipt = [0; 48];
        if lost_events {
            final_receipt[..8].copy_from_slice(&1u64.to_le_bytes());
        }
        bytes.extend(frame(3, sequence + 1, &final_receipt));
        bytes
    }

    #[test]
    fn valid_capture_is_partial_and_unsupported_hooks_never_claim_zero() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        observer.attach_finished = true;
        let mut capture = crate::evidence::Capture::create(&directory.0.join("capture")).unwrap();
        capture
            .writer()
            .unwrap()
            .write_all(&stream(true, false))
            .unwrap();
        capture.freeze().unwrap();
        let result = observer.analyze(&capture).unwrap();
        assert_eq!(result["status"], "partial");
        assert_eq!(result["hooks"][0]["observed_events"], 0);
        assert_eq!(result["hooks"][1]["status"], "unsupported");
        assert!(result["hooks"][1]["observed_events"].is_null());
        assert!(result["pre_release_attachment"].is_null());
        assert_eq!(result["ready_before_asb_release_marker"], true);
        assert_eq!(result["integrity"]["admission_precedes_execution"], false);
        assert_eq!(result["integrity"]["reader_drained"], false);
        assert_eq!(result["host_relay"], "unobserved");
        assert_eq!(result["offline_proof"], false);
    }

    #[test]
    fn incomplete_or_lossy_capture_never_produces_counts() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let observer = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        for (index, bytes) in [stream(false, true), {
            let mut truncated = stream(false, false);
            truncated.truncate(truncated.len() - 3);
            truncated
        }]
        .into_iter()
        .enumerate()
        {
            let mut capture =
                crate::evidence::Capture::create(&directory.0.join(format!("capture-{index}")))
                    .unwrap();
            capture.writer().unwrap().write_all(&bytes).unwrap();
            capture.freeze().unwrap();
            assert!(observer.analyze(&capture).is_err());
        }
    }

    #[test]
    fn readiness_and_release_have_a_single_nonblocking_order() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let ready_first = Observer::new(&directory.0, owner.clone(), Arc::new(Mutex::new(None)));
        assert!(ready_first.mark_ready());
        ready_first.release();
        ready_first.release();
        assert_eq!(ready_first.release.load(Ordering::Acquire), RELEASED_READY);
        assert!(!ready_first.mark_ready());

        let released_first = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        released_first.release();
        assert!(!released_first.mark_ready());
        released_first.release();
        assert_eq!(released_first.release.load(Ordering::Acquire), RELEASED);
    }

    #[test]
    fn concurrent_readiness_and_release_have_one_winner() {
        for _ in 0..256 {
            let directory = Directory::new();
            let owner = Arc::new(
                crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
            );
            let observer = Observer::new(&directory.0, owner.clone(), Arc::new(Mutex::new(None)));
            let mut worker = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
            worker.release = observer.release.clone();
            let start = Arc::new(std::sync::Barrier::new(2));
            let worker_start = start.clone();
            let handle = std::thread::spawn(move || {
                worker_start.wait();
                worker.mark_ready()
            });
            start.wait();
            observer.release();
            let ready = handle.join().unwrap();
            assert_eq!(
                observer.release.load(Ordering::Acquire),
                if ready { RELEASED_READY } else { RELEASED }
            );
        }
    }

    #[test]
    fn pending_worker_cannot_delay_release_and_keeps_custody() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        let mut worker = Observer::new(
            &directory.0,
            observer.owner.clone(),
            observer.custody_failure.clone(),
        );
        worker.release = observer.release.clone();
        let (ready, proceed) = std::sync::mpsc::channel();
        observer.worker = Some(std::thread::spawn(move || {
            proceed.recv().unwrap();
            worker.reason = if !worker.mark_ready() {
                "attachment-after-release"
            } else {
                "attached"
            };
            worker
        }));
        let started = Instant::now();
        observer.release();
        assert!(started.elapsed() < Duration::from_millis(100));
        ready.send(()).unwrap();
        observer.finish();
        let receipt: Value = serde_json::from_slice(
            &std::fs::read(directory.0.join("replay-agent-network-observation.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["reason"], "attachment-after-release");
        assert!(receipt["hooks"].is_null());
        assert_eq!(receipt["offline_proof"], false);
    }

    #[test]
    fn abandoned_worker_does_not_replace_the_unavailable_receipt() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner.clone(), Arc::new(Mutex::new(None)));
        let mut worker = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        worker.release = observer.release.clone();
        worker.abandon = observer.abandon.clone();
        let (resume, wait) = std::sync::mpsc::channel();
        let (finished, completed) = std::sync::mpsc::channel();
        observer.worker = Some(std::thread::spawn(move || {
            wait.recv().unwrap();
            assert!(!worker.mark_ready());
            finished.send(()).unwrap();
            worker
        }));
        observer.release();
        observer.abandon.store(true, Ordering::Release);
        let handle = observer.worker.take().unwrap();
        measurements::write_json(
            &directory.0.join("replay-agent-network-observation.json"),
            &unavailable("observer-worker-settlement-unavailable"),
        )
        .unwrap();
        resume.send(()).unwrap();
        completed.recv().unwrap();
        drop(handle.join().unwrap());
        let receipt: Value = serde_json::from_slice(
            &std::fs::read(directory.0.join("replay-agent-network-observation.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["reason"], "observer-worker-settlement-unavailable");
    }

    #[test]
    fn joined_attachment_worker_transfers_the_receipt_to_its_owner() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner.clone(), Arc::new(Mutex::new(None)));
        let mut worker = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        worker.release = observer.release.clone();
        worker.reason = "fixture-worker-result";
        observer.worker = Some(std::thread::spawn(move || worker));
        observer.finish();
        let receipt: Value = serde_json::from_slice(
            &std::fs::read(directory.0.join("replay-agent-network-observation.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["reason"], "fixture-worker-result");
        assert_eq!(receipt["offline_proof"], false);
    }

    #[test]
    fn multiple_targets_override_joined_worker_receipt() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner.clone(), Arc::new(Mutex::new(None)));
        let mut worker = Observer::new(&directory.0, owner, Arc::new(Mutex::new(None)));
        worker.reason = "attached";
        observer.reason = "multiple-targets-unavailable";
        observer.worker = Some(std::thread::spawn(move || worker));

        observer.finish();
        let receipt: Value = serde_json::from_slice(
            &std::fs::read(directory.0.join("replay-agent-network-observation.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["status"], "unavailable");
        assert_eq!(receipt["reason"], "multiple-targets-unavailable");
        assert!(receipt["hooks"].is_null());
        assert_eq!(receipt["offline_proof"], false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observer_startup_budget_is_accepted_by_the_process_gate() {
        let directory = Directory::new();
        let mut launch = crate::launch::ProcessLaunch::new("/bin/true");
        let (command, route) = measurements::producer_command(&mut launch).unwrap();
        let captures = [
            crate::evidence::Capture::create(&directory.0.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&directory.0.join("stderr")).unwrap(),
        ];
        let mut collector = Collector::spawn_with_startup_timeout_and_policy(
            "replay-observer-budget-fixture",
            &CORE_ADAPTER,
            command,
            route,
            captures,
            STARTUP,
            measurements::ProducerPolicy {
                stream_bytes: 4096,
                graceful: Some(STOP),
            },
        )
        .unwrap();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        collector.producer.request_stop();
        let completion = collector.stop_optional_before(Instant::now() + STOP, owner);
        assert_ne!(completion.guardian_cleanup_confirmed, Some(false));
    }
}
