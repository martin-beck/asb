//! Common execution/evaluation protocol for workload-owned official engines.
use super::task_protocol::{
    AgentRequest, CompletedExecution, CompletedGrade, EventKind, PrivateInput, ReadyTask, Request,
};
use crate::workloads::controller::{Controller, ControllerCommand, decode_base64};
use crate::workloads::session::{
    BaselineEvidence, ExecutionContext, ExecutionResult, PreparationContext, ResourceDisposition,
    ResourceSettlement, TaskInvocation,
};
use crate::workloads::{Evaluation, TaskIdentity, WorkloadSession};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::time::{Duration, Instant};

const CANCELLATION_TIMEOUT: Duration = Duration::from_secs(240);
// The guest enforces the agent budget itself and needs time to stop its
// process tree and return the timeout result to this controller.
const AGENT_COMPLETION_ALLOWANCE: Duration = Duration::from_secs(60);
const AGENT_TRANSPORT_ALLOWANCE: Duration = Duration::from_secs(1820);
const EVALUATION_TIMEOUT_SECONDS: u64 = crate::planning::DEFAULT_EVALUATION_SECONDS;
const EVALUATION_PROTOCOL_ALLOWANCE: Duration = Duration::from_secs(30);
const INSPECTION_TIMEOUT: Duration = Duration::from_secs(60);
const RETAINED_GRADING_TIMEOUT: Duration = Duration::from_secs(1980);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(180);
const INITIAL_MATERIAL_TIMEOUT: Duration = Duration::from_secs(600);
const COHORT_IDLE_ALLOWANCE: Duration = Duration::from_secs(120);
const WORKLOAD_READY_TIMEOUT: Duration =
    Duration::from_secs(crate::planning::DEFAULT_ENVIRONMENT_PREPARATION_SECONDS);
const RESUME_ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// The guest serializes Docker gate release while a cohort starts, preventing
/// a daemon control-plane burst. Allow every additional selected peer a small,
/// bounded turn in that queue before classifying its acknowledgement as lost.
const RESUME_ACK_QUEUE_ALLOWANCE_PER_MEMBER: Duration = Duration::from_secs(2);
const TARGET_VERIFICATION_RETRY: Duration = Duration::from_secs(30);
const PROGRESS_POLL: Duration = Duration::from_millis(250);
const PROGRESS_TRANSCRIPT_LIMIT: usize = 8 * 1024 * 1024;
const MAX_PRIVATE_REPLAY_INPUT: u64 = 64 * 1024 * 1024;
#[cfg(target_os = "linux")]
fn supervisor_settlement_budget() -> Duration {
    crate::measurements::supervisor_stream::processing_budget()
        .saturating_add(Duration::from_secs(60))
}

#[cfg(target_os = "linux")]
struct SupervisorCollector {
    gate: crate::process_gate::ManagedGate,
    input: Option<std::process::ChildStdin>,
    marker_input: Option<std::os::unix::net::UnixStream>,
    _pidfd: std::os::fd::OwnedFd,
    owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
    target: crate::measurements::ProcessIdentity,
    spool_limit: u64,
    observation: Option<Value>,
    stream: Option<crate::measurements::supervisor_stream::ReservedStream>,
}

#[cfg(target_os = "linux")]
fn valid_supervisor_spool(fd: std::os::fd::BorrowedFd<'_>, limit: u64) -> bool {
    limit > 0
        && limit <= crate::measurements::supervisor_stream::MAX_SPOOL_BYTES
        && i64::try_from(limit).is_ok_and(|bound| {
            crate::measurements::marker_descriptor::validate_disk_stream(fd, bound).is_ok()
        })
}

#[cfg(target_os = "linux")]
fn receive_supervisor_snapshot(
    channel: &std::os::unix::net::UnixStream,
    expected: crate::measurements::ProcessIdentity,
    deadline: Instant,
) -> std::io::Result<Option<Value>> {
    use std::os::fd::AsFd;
    let fd = crate::measurements::marker_descriptor::receive_until(channel.as_fd(), deadline)?;
    crate::measurements::marker_descriptor::validate_sealed(
        fd.as_fd(),
        crate::measurements::MAX_SUPERVISOR_OBSERVATION_BYTES as i64,
    )?;
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take((crate::measurements::MAX_SUPERVISOR_OBSERVATION_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > crate::measurements::MAX_SUPERVISOR_OBSERVATION_BYTES {
        return Ok(None);
    }
    Ok(serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(|value| valid_supervisor_observation(value, expected)))
}

#[cfg(target_os = "linux")]
fn supervisor_ready(value: &Value, expected: crate::measurements::ProcessIdentity) -> bool {
    let plain = json!({"schema_version":1,"status":"ready","pid":expected.pid,"start_time_ticks":expected.start_time_ticks,"collectors":["apparmor","landlock"],"scope":"live-attach-unqualified"});
    let mut marker = plain.clone();
    marker["marker_observer"] = json!("attached-unqualified");
    *value == plain || *value == marker
}

#[cfg(target_os = "linux")]
fn valid_supervisor_observation(
    value: &Value,
    expected: crate::measurements::ProcessIdentity,
) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let version = value["schema_version"].as_u64();
    if object.len() != 4
        || !matches!(version, Some(1..=3))
        || value["scope"] != "live-attach-unqualified"
        || value["target"]
            != json!({"pid":expected.pid,"start_time_ticks":expected.start_time_ticks})
    {
        return false;
    }
    let Some(collectors) = value["collectors"].as_object() else {
        return false;
    };
    collectors.len() == 2
        && ["apparmor", "landlock"].iter().all(|name| {
            let Some(item) = collectors.get(*name).and_then(Value::as_object) else {
                return false;
            };
            if item.get("status") == Some(&json!("unavailable")) {
                return item.len() == 1
                    || (item.len() == 2
                        && item.get("reason") == Some(&json!("observation-size-limit")));
            }
            let quality = item.get("quality").and_then(Value::as_str);
            if version == Some(3) {
                return item.len() == 4
                    && item.get("status") == Some(&json!("observed"))
                    && matches!(
                        quality,
                        Some(
                            "not-recorded"
                                | "unavailable-recorded-loss"
                                | "unqualified-live-attach"
                        )
                    )
                    && matches!(
                        item.get("hook_quality").and_then(Value::as_str),
                        Some("unavailable-recorded-loss" | "unqualified-live-attach")
                    )
                    && item
                        .get("hook_totals")
                        .is_some_and(crate::measurements::valid_supervisor_hook_counts);
            }
            let mut sequences = std::collections::BTreeSet::new();
            item.len() == if version == Some(2) { 5 } else { 3 }
                && item.get("status") == Some(&json!("observed"))
                && (version == Some(1)
                    || (item
                        .get("hook_quality")
                        .and_then(Value::as_str)
                        .is_some_and(|quality| {
                            matches!(
                                quality,
                                "unavailable-recorded-loss" | "unqualified-live-attach"
                            )
                        })
                        && item
                            .get("events")
                            .and_then(Value::as_array)
                            .is_some_and(|events| {
                                if events.len() > crate::measurements::MAX_SUPERVISOR_HOOK_EVENTS {
                                    return false;
                                }
                                let mut previous = 0;
                                events.iter().all(|value| {
                                    serde_json::from_value::<
                                        crate::measurements::SupervisorHookObservation,
                                    >(value.clone())
                                    .is_ok_and(|event| {
                                        let ordered = event.sequence > previous;
                                        previous = event.sequence;
                                        ordered && event.valid() && sequences.insert(event.sequence)
                                    })
                                })
                            })))
                && item
                    .get("markers")
                    .and_then(Value::as_array)
                    .is_some_and(|markers| {
                        if markers.len() > 8192 {
                            return false;
                        }
                        if quality == Some("not-recorded") && !markers.is_empty() {
                            return false;
                        }
                        let mut validator =
                            crate::measurements::replay_marker::Validator::default();
                        let mut previous = 0;
                        markers.iter().all(|value| {
                            serde_json::from_value::<crate::measurements::replay_marker::Marker>(
                                value.clone(),
                            )
                            .is_ok_and(|marker| {
                                let ordered = marker.sequence > previous;
                                previous = marker.sequence;
                                ordered
                                    && sequences.insert(marker.sequence)
                                    && marker.pid == expected.pid
                                    && marker.tid > 0
                                    && marker.generation > 0
                                    && marker.leader_generation > 0
                                    && marker.monotonic_ns > 0
                                    && marker.operation > 0
                                    && marker.operation <= 9_007_199_254_740_991
                                    && marker.ordinal <= 9_007_199_254_740_991
                                    && (marker.pid != marker.tid
                                        || marker.generation == marker.leader_generation)
                                    && (1..=3).contains(&marker.phase)
                                    && (marker.attempt_hi != 0 || marker.attempt_lo != 0)
                                    && (quality == Some("unavailable-recorded-loss")
                                        || validator.observe(&marker).is_ok())
                            })
                        }) && (quality == Some("unavailable-recorded-loss")
                            || validator.finish().is_ok())
                    })
                && quality.is_some_and(|quality| {
                    matches!(
                        quality,
                        "not-recorded" | "unavailable-recorded-loss" | "unqualified-live-attach"
                    )
                })
        })
}

fn optional_supervisor_token(event: &Value) -> Option<&str> {
    event["token"]
        .as_str()
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn optional_supervisor_timeout(event: &Value, deadline: Instant) -> Option<Instant> {
    let remaining = event["timeout_ms"].as_u64().filter(|v| *v <= 5_000)?;
    Some(deadline.min(Instant::now() + Duration::from_millis(remaining.saturating_sub(100))))
}

#[cfg(target_os = "linux")]
fn retain_supervisor_owner(
    gate: &mut crate::process_gate::ManagedGate,
    owner: std::sync::Arc<crate::output_lock::OutputLock>,
) {
    gate.retain_until_reaped();
    // A wait-only reap does not prove that a detached capture writer drained.
    // Keep ownership for the rest of this process; never publish this capture.
    std::mem::forget(owner);
}

#[cfg(target_os = "linux")]
fn cancel_supervisor_start(
    gate: &mut crate::process_gate::ManagedGate,
    owner: std::sync::Arc<crate::output_lock::OutputLock>,
) {
    match gate.cancel_optional_start_until(Instant::now()) {
        Some(Ok(_)) => (),
        Some(Err(error)) => {
            eprintln!("asb: optional supervisor cancellation unconfirmed: {error}");
            retain_supervisor_owner(gate, owner);
        }
        None => retain_supervisor_owner(gate, owner),
    }
}

#[cfg(target_os = "linux")]
impl SupervisorCollector {
    fn retain_owner(&mut self) {
        if let Some(owner) = self.owner.take() {
            retain_supervisor_owner(&mut self.gate, owner);
        } else {
            self.gate.retain_until_reaped();
        }
    }

    fn settle(&mut self, deadline: Instant) -> &'static str {
        drop(self.input.take());
        if let Some(channel) = self.marker_input.as_ref() {
            let stopped =
                channel.set_nonblocking(true).is_ok() && (&*channel).write_all(b"X").is_ok();
            if !stopped {
                let _ = self.gate.request_cancel();
                self.marker_input.take();
                self.retain_owner();
                return "unavailable-stop-signal";
            }
        }
        // The small receipt remains useful even when spool admission fails.
        let mut received = None;
        let mut stream = None;
        let mut admitted = false;
        // The producer waits for admission before constructing its spool.
        let mut permit = self
            .marker_input
            .as_ref()
            .and_then(|_| crate::measurements::supervisor_stream::StreamPermit::try_acquire());
        loop {
            if received.is_none()
                && let Some(channel) = self.marker_input.as_ref()
            {
                let poll_deadline = deadline.min(Instant::now() + Duration::from_millis(1));
                match receive_supervisor_snapshot(channel, self.target, poll_deadline) {
                    Ok(value) => {
                        received = value;
                        if received.is_some() {
                            admitted = permit.is_some()
                                && self.marker_input.as_ref().is_some_and(|channel| {
                                    channel.set_nonblocking(true).is_ok()
                                        && (&*channel).write_all(b"S").is_ok()
                                });
                            if !admitted {
                                permit.take();
                                self.marker_input.take();
                            }
                        }
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::TimedOut
                            || error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        self.marker_input.take();
                    }
                }
            }
            if received.is_some()
                && stream.is_none()
                && permit.is_some()
                && let Some(channel) = self.marker_input.as_ref()
            {
                use std::os::fd::AsFd;
                let poll_deadline = deadline.min(Instant::now() + Duration::from_millis(1));
                if let Ok(fd) = crate::measurements::marker_descriptor::receive_until(
                    channel.as_fd(),
                    poll_deadline,
                ) && valid_supervisor_spool(fd.as_fd(), self.spool_limit)
                {
                    stream = Some(
                        crate::measurements::supervisor_stream::ReservedStream::disk(
                            std::fs::File::from(fd),
                            permit.take().expect("stream permit held"),
                            self.spool_limit,
                        ),
                    );
                    self.marker_input.take();
                }
            }
            match self.gate.try_wait() {
                Ok(Some(status)) if status.success() => {
                    if received.is_none()
                        && let Some(channel) = self.marker_input.as_ref()
                    {
                        received = receive_supervisor_snapshot(
                            channel,
                            self.target,
                            Instant::now() + Duration::from_millis(1),
                        )
                        .ok()
                        .flatten();
                        // The service has exited; no producer can construct a
                        // new stream even when a late receipt was queued.
                        permit.take();
                    }
                    if received.is_some()
                        && stream.is_none()
                        && permit.is_some()
                        && let Some(channel) = self.marker_input.as_ref()
                    {
                        use std::os::fd::AsFd;
                        if let Ok(fd) = crate::measurements::marker_descriptor::receive_until(
                            channel.as_fd(),
                            Instant::now() + Duration::from_millis(1),
                        ) && valid_supervisor_spool(fd.as_fd(), self.spool_limit)
                        {
                            stream = Some(
                                crate::measurements::supervisor_stream::ReservedStream::disk(
                                    std::fs::File::from(fd),
                                    permit.take().expect("stream permit held"),
                                    self.spool_limit,
                                ),
                            );
                        }
                    }
                    self.marker_input.take();
                    self.observation = received;
                    self.stream = stream;
                    return "settled-unqualified";
                }
                Ok(Some(_)) => {
                    self.observation = received;
                    return "unavailable-service-failed";
                }
                Err(_) => {
                    self.observation = received;
                    if let Some(permit) = permit.take().filter(|_| admitted) {
                        crate::measurements::supervisor_stream::retain_unconfirmed(permit);
                    }
                    if let Some(stream) = stream.take() {
                        stream.retain_unconfirmed();
                    }
                    self.retain_owner();
                    return "unavailable-cleanup-unconfirmed";
                }
                Ok(None) if Instant::now() >= deadline || crate::interruption::requested() => {
                    self.observation = received;
                    let _ = self.gate.request_cancel();
                    // A blocked producer may still hold its spool after the
                    // deadline. Do not reissue its budget in this process.
                    if let Some(permit) = permit.take().filter(|_| admitted) {
                        crate::measurements::supervisor_stream::retain_unconfirmed(permit);
                    }
                    if let Some(stream) = stream.take() {
                        stream.retain_unconfirmed();
                    }
                    self.retain_owner();
                    return "unavailable-settlement-timeout";
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    #[allow(unsafe_code)] // Owned pidfd and initialized poll descriptor remain live for each syscall.
    fn start(
        project: &Path,
        capture: &Path,
        owner: std::sync::Arc<crate::output_lock::OutputLock>,
        event: &Value,
        deadline: Instant,
        marker: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> Result<Self, String> {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::OpenOptionsExt;
        use std::process::Stdio;

        let spool_limit = crate::measurements::supervisor_stream::spool_limit()? as u64;
        crate::measurements::supervisor_stream::validate_capture_space(capture, spool_limit)?;

        let pid = event["pid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 1)
            .ok_or("invalid supervisor PID")?;
        let ticks = event["start_time_ticks"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or("invalid supervisor generation")?;
        let expected = crate::measurements::ProcessIdentity {
            pid,
            start_time_ticks: ticks,
        };
        if crate::measurements::ProcessIdentity::read(pid) != Some(expected) {
            return Err("supervisor generation changed".into());
        }
        // The socket peer was pinned by the task controller; retain an
        // independent kernel handle throughout the collector lifetime.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        if fd < 0 {
            return Err("cannot pin supervisor process".into());
        }
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        if crate::measurements::ProcessIdentity::read(pid) != Some(expected) {
            return Err("supervisor generation changed".into());
        }
        let log = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(capture.join("supervisor-collector.log"))
            .map_err(|_| "cannot create supervisor collector log")?;
        let mut launch = crate::launch::ProcessLaunch::new(runtime_binary()?);
        launch
            .arg("__asb-supervisor-collect")
            .arg(project)
            .arg(capture.join("supervisor-collectors"))
            .arg(pid.to_string())
            .arg(ticks.to_string());
        if marker.is_some() {
            launch.arg("--marker-channel");
        }
        let gate_executable =
            crate::process_gate::executable().map_err(|_| "supervisor guardian unavailable")?;
        let (mut command, route) = launch.native(Some(&gate_executable));
        command.env(
            crate::measurements::supervisor_stream::SPOOL_QUOTA_ENV,
            (spool_limit / (1024 * 1024)).to_string(),
        );
        let (mut marker_input, child_socket) = if marker.is_some() {
            let (parent, child) = std::os::unix::net::UnixStream::pair()
                .map_err(|_| "cannot create marker service channel")?;
            (Some(parent), Some(child))
        } else {
            (None, None)
        };
        if let Some(child) = child_socket {
            command.stdin(Stdio::from(OwnedFd::from(child)));
        } else {
            command.stdin(Stdio::piped());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::from(log));
        crate::process_gate::retain_install_locks(&mut command, &[owner.raw_fd()])
            .map_err(|_| "cannot retain supervisor capture ownership")?;
        let validated = route
            .validate_gate(&mut command)
            .map_err(|_| "invalid supervisor guardian route")?;
        let admission = crate::process_gate::Admission::with_workload_controller(validated)
            .map_err(|_| "cannot establish supervisor guardian custody")?;
        let mut gate = admission
            .spawn()
            .map_err(|_| "cannot start supervisor guardian")?;
        let mut input = gate.take_stdin();
        let Some(mut stdout) = gate.take_stdout() else {
            drop(input.take());
            cancel_supervisor_start(&mut gate, owner);
            return Err("missing supervisor readiness stream".into());
        };
        if !matches!(
            gate.resume_before(deadline, crate::interruption::requested),
            Ok(true)
        ) {
            drop(input.take());
            cancel_supervisor_start(&mut gate, owner);
            return Err("supervisor guardian did not start before deadline".into());
        }
        if let (Some(channel), Some(marker)) = (marker_input.as_ref(), marker)
            && crate::measurements::marker_descriptor::send_sealed_until(
                channel.as_fd(),
                marker,
                deadline,
            )
            .is_err()
        {
            drop(marker_input.take());
            let _ = gate.request_cancel();
            retain_supervisor_owner(&mut gate, owner);
            return Err("supervisor marker descriptor handoff failed".into());
        }
        if crate::interruption::requested() {
            drop(input.take());
            drop(marker_input.take());
            let _ = gate.request_cancel();
            retain_supervisor_owner(&mut gate, owner);
            return Err("supervisor collector startup interrupted".into());
        }
        let result =
            Self::await_readiness(&mut stdout, &pidfd, expected, deadline, marker.is_some());
        if let Err(error) = result {
            drop(input.take());
            drop(marker_input.take());
            let _ = gate.request_cancel();
            retain_supervisor_owner(&mut gate, owner);
            return Err(error);
        }
        if !matches!(gate.try_wait(), Ok(None)) {
            drop(input.take());
            drop(marker_input.take());
            let _ = gate.request_cancel();
            retain_supervisor_owner(&mut gate, owner);
            return Err("supervisor collector exited after readiness".into());
        }
        Ok(Self {
            gate,
            input,
            marker_input,
            _pidfd: pidfd,
            owner: Some(owner),
            target: expected,
            spool_limit,
            observation: None,
            stream: None,
        })
    }

    #[allow(unsafe_code)] // Polls owned descriptors for a bounded readiness frame.
    fn await_readiness(
        stdout: &mut std::process::ChildStdout,
        pidfd: &std::os::fd::OwnedFd,
        expected: crate::measurements::ProcessIdentity,
        deadline: Instant,
        require_marker: bool,
    ) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        let mut ready = Vec::new();
        (|| -> Result<(), String> {
            while ready.len() < 4096 {
                if crate::interruption::requested() {
                    return Err("supervisor collector startup interrupted".into());
                }
                let millis = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(100) as i32;
                if millis == 0 {
                    return Err("supervisor collector startup timed out".into());
                }
                let mut poll = [
                    libc::pollfd {
                        fd: stdout.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: pidfd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let result =
                    unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as libc::nfds_t, millis) };
                if result == 0 {
                    continue;
                }
                if result < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err("supervisor readiness poll failed".into());
                }
                if poll[1].revents != 0 {
                    return Err("supervisor exited during collector startup".into());
                }
                let mut byte = [0];
                if stdout
                    .read(&mut byte)
                    .map_err(|_| "supervisor readiness read failed")?
                    != 1
                {
                    return Err("supervisor collector exited before readiness".into());
                }
                if byte[0] == b'\n' {
                    break;
                }
                ready.push(byte[0]);
            }
            if ready.len() == 4096 {
                return Err("supervisor readiness exceeds limit".into());
            }
            let value: Value =
                serde_json::from_slice(&ready).map_err(|_| "invalid supervisor readiness")?;
            if !supervisor_ready(&value, expected)
                || require_marker && value["marker_observer"] != "attached-unqualified"
                || crate::measurements::ProcessIdentity::read(expected.pid) != Some(expected)
            {
                return Err("supervisor collector readiness does not match".into());
            }
            Ok(())
        })()
    }
}

#[cfg(target_os = "linux")]
fn supervisor_capture_quarantine(
    project: &Path,
) -> Result<(PathBuf, std::sync::Arc<crate::output_lock::OutputLock>), String> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = project.join(".asb").join("supervisor-captures");
    std::fs::create_dir_all(&parent).map_err(|_| "cannot create supervisor capture quarantine")?;
    let path = parent.join(TaskIdentity::local("supervisor-capture", None).attempt_id);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| "cannot create unique supervisor capture quarantine")?;
    let owner = crate::output_lock::OutputLock::acquire_retained(
        &path.join(".owner.lock"),
        "supervisor capture is still owned",
    )?;
    Ok((path, std::sync::Arc::new(owner)))
}

#[cfg(target_os = "linux")]
impl Drop for SupervisorCollector {
    fn drop(&mut self) {
        drop(self.input.take());
        drop(self.marker_input.take());
        // EOF asks for natural settlement. The guardian watches the caller's
        // death independently and retains descendant custody until quiescent.
        if self.gate.try_wait().ok().flatten().is_none() {
            self.retain_owner();
        }
    }
}

fn activated_response_deadline(now: Instant, agent_timeout: Duration) -> Instant {
    now + agent_timeout + AGENT_COMPLETION_ALLOWANCE
}

fn post_settlement_response_deadline(now: Instant) -> Instant {
    #[cfg(test)]
    if let Some(allowance) = TEST_POST_SETTLEMENT_ALLOWANCE.with(std::cell::Cell::get) {
        return now + allowance;
    }
    now + AGENT_COMPLETION_ALLOWANCE
}

#[cfg(test)]
thread_local! {
    static TEST_POST_SETTLEMENT_ALLOWANCE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Keep checks for one short-lived Docker target ordered without forcing
/// independently owned targets through a bounded shard queue. Weak entries
/// are discarded as soon as no verification still owns their lock.
static STOPPED_TARGET_VERIFICATION: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, std::sync::Weak<std::sync::Mutex<()>>>>,
> = std::sync::OnceLock::new();

fn stopped_target_verification_lock(
    event: &Value,
) -> Result<std::sync::Arc<std::sync::Mutex<()>>, String> {
    let container_id = event["target"]["container_id"]
        .as_str()
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        // Production validates target identity before this helper. Keep older
        // unit-level protocol probes serialized without granting them a
        // per-container concurrency identity.
        .unwrap_or("<unidentified-target>");
    let mut locks = STOPPED_TARGET_VERIFICATION
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .map_err(|_| "stopped target verification synchronization failed".to_string())?;
    locks.retain(|_, lock| lock.strong_count() != 0);
    Ok(match locks.entry(container_id.to_owned()) {
        std::collections::btree_map::Entry::Occupied(entry) => entry
            .get()
            .upgrade()
            .expect("active verification lock must be upgradeable"),
        std::collections::btree_map::Entry::Vacant(entry) => {
            let lock = std::sync::Arc::new(std::sync::Mutex::new(()));
            entry.insert(std::sync::Arc::downgrade(&lock));
            lock
        }
    })
}

/// Keep a paused target's verified identity adjacent to collector attachment.
///
/// A cohort launch rendezvous may wait for many peers. Enter it only after
/// this replica has attached its collectors, while the target is still stopped.
/// The separate collector rendezvous remains the only authority to resume a
/// target.
fn attach_target_before_launch<T>(
    launch: Option<&dyn crate::workloads::session::LaunchReadiness>,
    collector_ready: Option<&dyn crate::workloads::session::LaunchReadiness>,
    attach: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let attached = attach()?;
    if let Some(launch) = launch {
        launch.ready()?;
    }
    // The final collector deadline starts only after every selected peer has
    // reached the shared launch rendezvous with a verified stopped target.
    // `ready` below remains the final Resume barrier.
    if let Some(collector_ready) = collector_ready {
        collector_ready.arm()?;
    }
    Ok(attached)
}

fn resume_ack_timeout(cohort_size: usize) -> Duration {
    let queued_members = cohort_size.saturating_sub(1).min(u32::MAX as usize) as u32;
    RESUME_ACK_TIMEOUT
        .saturating_add(RESUME_ACK_QUEUE_ALLOWANCE_PER_MEMBER.saturating_mul(queued_members))
}

fn effective_resume_deadline(
    now: Instant,
    execution_deadline: Instant,
    cohort_size: usize,
) -> Instant {
    execution_deadline.max(now + resume_ack_timeout(cohort_size))
}

/// A Docker exec target can be announced just before all of its host `/proc`
/// details are coherent.  Retry only the known local-publication observations
/// while the target remains stopped; malformed controller identity is never
/// retried or admitted.
fn verify_stopped_target_until(
    event: &Value,
    deadline: Instant,
    mut verify: impl FnMut(&Value) -> Result<super::target::LocalTarget, String>,
) -> Result<super::target::LocalTarget, String> {
    let retry_deadline = deadline.min(Instant::now() + TARGET_VERIFICATION_RETRY);
    let verification = stopped_target_verification_lock(event)?;
    let _verification = verification
        .lock()
        .map_err(|_| "stopped target verification synchronization failed")?;
    loop {
        match verify(event) {
            Ok(target) => return Ok(target),
            Err(error)
                if super::target::retryable_verification_error(&error)
                    && Instant::now() < retry_deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    }
}

/// `/proc` can briefly omit a just-published stopped Docker exec under dense
/// host pressure. Retry only before `Session::attach_isolated_pid` has bound
/// any collector state; later attachment failures are not safe to repeat.
fn attach_stopped_target_until(
    deadline: Instant,
    mut attach: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let retry_deadline = deadline.min(Instant::now() + TARGET_VERIFICATION_RETRY);
    loop {
        match attach() {
            Ok(()) => return Ok(()),
            Err(error)
                if error == "isolated process identity changed before collector attachment"
                    && Instant::now() < retry_deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    }
}

fn preparation_seconds(workload: &str, configured: Option<u64>) -> u64 {
    configured
        .or_else(|| super::preparation_default_seconds(workload))
        .unwrap_or(WORKLOAD_READY_TIMEOUT.as_secs())
}

/// Resolve experimental snapshot tools from the project first, then PATH.
fn snapshot_auxiliary_tools(
    enabled: bool,
    tools_root: &Path,
    project_root: &Path,
    search: Option<&std::ffi::OsStr>,
) -> Result<std::collections::BTreeMap<String, PathBuf>, String> {
    let mut tools = std::collections::BTreeMap::new();
    if !enabled {
        return Ok(tools);
    }
    for (name, directory) in [
        ("btrfs", "btrfs"),
        ("mkfs.btrfs", "btrfs"),
        ("rsync", "rsync"),
    ] {
        let local = tools_root.join(directory).join("bin").join(name);
        let executable = if crate::executables::is_executable(&local) {
            Some(local)
        } else {
            crate::tools::host_executable_in_at(Path::new(name), search, tools_root)
        };
        let executable = executable.ok_or_else(|| format!(
            "snapshot workspace needs `{name}`; install btrfs-progs and rsync in the project environment"
        ))?;
        tools.insert(name.into(), executable);
    }
    let python = crate::python_runtime::project_python(project_root);
    if !crate::executables::is_executable(&python) {
        return Err(
            "snapshot workspace needs the project-local Python runtime; run `asb init` and retry"
                .into(),
        );
    }
    let python = std::fs::canonicalize(&python)
        .map_err(|_| "snapshot project Python could not be resolved".to_owned())?;
    if !python.is_file() {
        return Err("snapshot project Python is not a regular executable".into());
    }
    tools.insert("python3".into(), python);
    Ok(tools)
}

fn workload_tool_mode(mode: Option<crate::tape::Mode>) -> &'static str {
    match mode {
        Some(crate::tape::Mode::Record) => "record",
        Some(crate::tape::Mode::Replay) => "replay",
        None => "none",
    }
}

fn controller_command(program: impl AsRef<std::ffi::OsStr>) -> Result<ControllerCommand, String> {
    let mut command = ControllerCommand::new(program)?;
    command.current_dir(crate::project::network_invocation_dir());
    Ok(command)
}

const TASK_SERVER_INITIAL_IDLE_TIMEOUT_ENV: &str = "ASB_TASK_SERVER_INITIAL_IDLE_TIMEOUT_SECONDS";
const TASK_SERVER_DEFAULT_INITIAL_IDLE_SECONDS: u64 = 900;
// Keep in sync with MAX_IDLE_TIMEOUT in asb_task_server.py.
const TASK_SERVER_MAX_IDLE_SECONDS: u64 = 7 * 24 * 60 * 60;

fn task_server_initial_idle_seconds(preparation_seconds: u64) -> Result<u64, String> {
    let seconds = preparation_seconds.max(TASK_SERVER_DEFAULT_INITIAL_IDLE_SECONDS);
    if seconds > TASK_SERVER_MAX_IDLE_SECONDS {
        return Err("workload preparation exceeds the task server idle timeout limit".into());
    }
    Ok(seconds)
}

fn task_server_admission_idle_seconds(
    preparation_seconds: u64,
    admission_idle: Option<Duration>,
) -> Result<u64, String> {
    let initial = task_server_initial_idle_seconds(preparation_seconds)?;
    let Some(admission) = admission_idle else {
        return Ok(initial);
    };
    let seconds = admission
        .as_secs()
        .checked_add(u64::from(admission.subsec_nanos() != 0))
        .and_then(|seconds| seconds.checked_add(COHORT_IDLE_ALLOWANCE.as_secs()))
        .filter(|seconds| *seconds <= TASK_SERVER_MAX_IDLE_SECONDS)
        .ok_or("workload admission exceeds the task server idle timeout limit")?;
    Ok(initial.max(seconds))
}

/// Reserve both independently bounded settlement barriers and the maximum
/// permitted collector stop budget: a collector may attach after dispatch.
/// Adapter hooks and proxy shutdown can still exceed this conservative lease;
/// the guest's idle deadline remains bounded if that happens.
fn task_server_settlement_idle_seconds(
    preparation_seconds: u64,
    agent_timeout: Duration,
) -> Result<u64, String> {
    let initial = task_server_initial_idle_seconds(preparation_seconds)?;
    let execution = agent_timeout
        .as_secs()
        .checked_add(u64::from(agent_timeout.subsec_nanos() != 0))
        .ok_or("agent timeout exceeds the task server idle timeout limit")?;
    let barrier = crate::planning::BatchAdmissionPolicy::current()
        .launch_timeout()
        .as_secs();
    let seconds = preparation_seconds
        .checked_add(execution)
        .and_then(|seconds| seconds.checked_add(barrier.checked_mul(2)?))
        .and_then(|seconds| {
            seconds.checked_add(crate::measurements::MAX_PROCESS_STOP_BUDGET.as_secs())
        })
        .and_then(|seconds| seconds.checked_add(COHORT_IDLE_ALLOWANCE.as_secs()))
        .filter(|seconds| *seconds <= TASK_SERVER_MAX_IDLE_SECONDS)
        .ok_or("workload settlement exceeds the task server idle timeout limit")?;
    Ok(seconds.max(initial))
}

const GUEST_ENVIRONMENT_VARS: &[&str] = &[
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "socks_proxy",
    "SOCKS_PROXY",
    "no_proxy",
    "NO_PROXY",
    "NPM_CONFIG_OFFLINE",
    "ASB_MEASURE_INTERVAL_MS",
];

/// Build the intentionally small environment projection for a workload guest.
/// Adapter declarations add only non-secret invocation controls; credentials
/// continue to travel exclusively in the negotiated connection.
fn guest_environment(
    agent: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> serde_json::Map<String, Value> {
    let adapter_vars = crate::agents::find(agent)
        .map(|adapter| adapter.forwarded_invocation_environment_vars())
        .unwrap_or_default();
    GUEST_ENVIRONMENT_VARS
        .iter()
        .copied()
        .chain(adapter_vars.iter().copied())
        .filter_map(|name| lookup(name).map(|value| (name.into(), Value::String(value))))
        .collect()
}

fn append_progress_transcript(transcript: &mut Vec<u8>, bytes: &[u8]) {
    let remaining = PROGRESS_TRANSCRIPT_LIMIT.saturating_sub(transcript.len());
    transcript.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
}

/// Project paths/proxies cross the workload boundary, host capabilities do not.
fn guest_project_configuration(project: &crate::project::ProjectConfig) -> Result<String, String> {
    #[derive(serde::Serialize)]
    struct GuestProject<'a> {
        tools_dir: &'static str,
        workloads_dir: &'static str,
        workspace_dir: &'static str,
        proxy: &'a crate::project::NetworkProxy,
    }
    toml::to_string(&GuestProject {
        tools_dir: ".asb-tools",
        workloads_dir: "workloads",
        workspace_dir: "workspace",
        proxy: &project.proxy,
    })
    .map_err(|_| "cannot encode guest project configuration".into())
}

/// A workload guest cannot dereference host campaign paths.  Replay aliases
/// are mounted directly beneath this private directory, including each
/// replica's `replay-N.jsonl` and its adjacent local-tool transcript.
fn guest_tape_cassette(path: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "tape cassette has no filename for workload guest".to_owned())?;
    Ok(Some(Path::new("/opt/asb-private").join(name)))
}

/// Move an adapter-owned workspace capsule across the guest boundary without
/// interpreting its bytes.  The remote layer only verifies host custody and
/// supplies a fixed private target; the selected adapter owns the format and
/// effects of that payload.
fn stage_native_capsule(
    capsule: Option<crate::workloads::session::NativeCapsule<'_>>,
    artifact_output: &Path,
    private_inputs: &mut Vec<PrivateInput>,
) -> Result<crate::agents::driver::GuestCapsule, String> {
    match capsule {
        Some(crate::workloads::session::NativeCapsule::Record(destination)) => {
            if destination.as_os_str().is_empty() {
                return Err("guest native capsule destination is invalid".into());
            }
            Ok(crate::agents::driver::GuestCapsule {
                mode: crate::agents::driver::GuestCapsuleMode::Record,
                export: Some(crate::agents::driver::GuestCapsuleExport {
                    target: "native-capsule.zip".into(),
                }),
            })
        }
        Some(crate::workloads::session::NativeCapsule::Replay(source)) => {
            let metadata = std::fs::symlink_metadata(source)
                .map_err(|_| "guest native capsule replay is unavailable".to_owned())?;
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() > 16 * 1024 * 1024
            {
                return Err("guest native capsule replay is invalid or exceeds its bound".into());
            }
            let staged = artifact_output.join("native-capsule.zip");
            let mut input = std::fs::File::open(source)
                .map_err(|_| "guest native capsule replay is unavailable".to_owned())?;
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staged)
                .map_err(|error| format!("cannot stage guest native capsule replay: {error}"))?;
            let mut hash = Sha256::new();
            let mut length = 0u64;
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let read = input
                    .read(&mut buffer)
                    .map_err(|_| "guest native capsule replay is unavailable".to_owned())?;
                if read == 0 {
                    break;
                }
                length += read as u64;
                if length > metadata.len() {
                    return Err("guest native capsule replay changed before staging".into());
                }
                output.write_all(&buffer[..read]).map_err(|error| {
                    format!("cannot stage guest native capsule replay: {error}")
                })?;
                hash.update(&buffer[..read]);
            }
            if length != metadata.len() {
                return Err("guest native capsule replay changed before staging".into());
            }
            private_inputs.push(PrivateInput {
                source: staged,
                target: "native-capsule.zip".into(),
                bytes: length,
                sha256: format!("{:x}", hash.finalize()),
            });
            Ok(crate::agents::driver::GuestCapsule {
                mode: crate::agents::driver::GuestCapsuleMode::Replay,
                export: Some(crate::agents::driver::GuestCapsuleExport {
                    target: "native-capsule.zip".into(),
                }),
            })
        }
        None => Ok(crate::agents::driver::GuestCapsule::default()),
    }
}

fn local_tool_sidecar(path: &Path) -> Result<PathBuf, String> {
    replay_sidecar(path, "local-tools", "jsonl")
}

fn tool_protocol_sidecar(path: &Path) -> Result<PathBuf, String> {
    replay_sidecar(path, "tool-protocol", "json")
}

fn deterministic_manifest_sidecar(path: &Path) -> Result<PathBuf, String> {
    replay_sidecar(path, "determinism-manifest", "json")
}

fn native_trace_sidecar(path: &Path) -> Result<PathBuf, String> {
    replay_sidecar(path, "native-trace", "jsonl")
}

fn replay_sidecar(path: &Path, stem: &str, extension: &str) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "replay cassette has no valid private filename".to_owned())?;
    let suffix = name
        .strip_prefix("replay")
        .and_then(|suffix| suffix.strip_suffix(".jsonl"))
        .ok_or_else(|| "replay cassette has an unexpected private filename".to_owned())?;
    let parent = path
        .parent()
        .ok_or_else(|| "replay cassette has no private directory".to_owned())?;
    Ok(parent.join(format!("{stem}{suffix}.{extension}")))
}

// The adapter derives only the private evidence it needs from the selected
// model track; the generic guest transport does not interpret its contents.
fn stage_adapter_replay_evidence(
    adapter: &dyn crate::agents::AgentAdapter,
    track: Option<&Path>,
    replay: bool,
    artifact_output: &Path,
    inputs: &mut Vec<PrivateInput>,
) -> Result<(), String> {
    if !replay {
        return Ok(());
    }
    let Some(track) = track else {
        return Ok(());
    };
    let Some(bytes) = adapter
        .guest_replay_evidence(track)
        .map_err(|error| format!("cannot prepare adapter replay evidence: {error}"))?
    else {
        return Ok(());
    };
    if bytes.len() as u64 > MAX_PRIVATE_REPLAY_INPUT {
        return Err("adapter replay evidence exceeds its size limit".into());
    }
    let directory = artifact_output.join("adapter-private");
    std::fs::create_dir_all(&directory)
        .map_err(|_| "cannot allocate adapter replay evidence".to_owned())?;
    let source = directory.join("adapter-model-evidence.json");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&source)
        .map_err(|_| "cannot create fresh adapter replay evidence".to_owned())?;
    file.write_all(&bytes)
        .map_err(|_| "cannot write adapter replay evidence".to_owned())?;
    file.sync_all()
        .map_err(|_| "cannot settle adapter replay evidence".to_owned())?;
    inputs.push(PrivateInput {
        source,
        target: "adapter-model-evidence.json".into(),
        bytes: bytes.len() as u64,
        sha256: crate::cassette::digest(&bytes),
    });
    Ok(())
}

fn replay_private_inputs(
    path: Option<&Path>,
    replay: bool,
    mcp_servers: &[crate::benchmark::McpServerConfig],
    mcp_replay: bool,
) -> Result<Vec<PrivateInput>, String> {
    if !replay {
        return Ok(Vec::new());
    }
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let local_tools = local_tool_sidecar(path)?;
    let tool_protocol = tool_protocol_sidecar(path)?;
    let manifest = deterministic_manifest_sidecar(path)?;
    let native_trace = native_trace_sidecar(path)?;
    let mut inputs = Vec::new();
    // Replay extensions are adapter-owned. A sealed record only stages the
    // sidecars it actually published, so a provider-tape-only adapter remains
    // replayable without pretending it supports local-tool, deterministic, or
    // native execution replay.
    let mut stage = |source: PathBuf,
                     description: &str,
                     limit: u64,
                     target_override: Option<&str>|
     -> Result<(), String> {
        let metadata = std::fs::symlink_metadata(&source)
            .map_err(|_| format!("{description} is unavailable"))?;
        if !metadata.file_type().is_file() || metadata.len() > limit {
            return Err(format!(
                "{description} is invalid or exceeds its size limit"
            ));
        }
        let mut file =
            std::fs::File::open(&source).map_err(|_| format!("{description} is unavailable"))?;
        let mut hash = Sha256::new();
        let mut length = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|_| format!("{description} is unavailable"))?;
            if read == 0 {
                break;
            }
            length += read as u64;
            if length > metadata.len() {
                return Err(format!("{description} changed while preparing guest input"));
            }
            hash.update(&buffer[..read]);
        }
        if length != metadata.len() {
            return Err(format!("{description} changed while preparing guest input"));
        }
        let target = target_override.map(str::to_owned).unwrap_or(
            source
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("{description} has no filename"))?
                .to_owned(),
        );
        inputs.push(PrivateInput {
            source,
            target,
            bytes: length,
            sha256: format!("{:x}", hash.finalize()),
        });
        Ok(())
    };
    for (source, description) in [
        (local_tools, "sealed local-tool replay transcript"),
        (tool_protocol, "sealed local-tool protocol identity"),
        (manifest, "sealed deterministic replay manifest"),
    ] {
        match std::fs::symlink_metadata(&source) {
            Ok(_) => stage(source, description, MAX_PRIVATE_REPLAY_INPUT, None)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(format!("{description} is unavailable")),
        }
    }
    match std::fs::symlink_metadata(&native_trace) {
        Ok(_) => {
            let bytes = std::fs::read(&native_trace)
                .map_err(|_| "sealed native replay trace is unavailable".to_owned())?;
            crate::agents::native_trace::canonicalize(&bytes)
                .map_err(|_| "sealed native replay trace is malformed".to_owned())?;
            stage(
                native_trace,
                "sealed native replay trace",
                MAX_PRIVATE_REPLAY_INPUT,
                None,
            )?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("sealed native replay trace is unavailable".into()),
    }
    if mcp_replay {
        for server in mcp_servers {
            let source = crate::agents::mcp_relay::replay_bundle_path(path, &server.id)
                .map_err(|error| error.to_string())?;
            stage(
                source,
                "sealed MCP relay sidecar",
                MAX_PRIVATE_REPLAY_INPUT,
                None,
            )?;
        }
    }
    let snapshots = replay_sidecar(path, "workspace-snapshots", "tar")?;
    match std::fs::symlink_metadata(&snapshots) {
        Ok(_) => stage(
            snapshots,
            "sealed workspace snapshot archive",
            crate::cassette::Limits::default().max_artifact_bytes,
            Some("workspace-snapshots.tar"),
        )?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("sealed workspace snapshot archive is unavailable".into()),
    }
    Ok(inputs)
}

pub(crate) fn prefetch(context: &super::PreflightContext<'_>) -> Result<(), crate::Error> {
    let tools = crate::project::resolve(context.project_root, &context.project_config.tools_dir);
    crate::install::guest_bootstrap(context.agent, context.project_root, &tools, context.offline)?;
    Ok(())
}

pub(crate) fn verify_retained(
    tool_id: &str,
    module: &str,
    context: &super::recovery::RetainedOutcomeContext<'_>,
) -> Result<(), crate::Error> {
    let recovery = &context.recovery;
    recovery
        .reference
        .validate_location(recovery.project_root)?;
    let tool = crate::project::resolve(recovery.project_root, &recovery.project_config.tools_dir)
        .join(tool_id);
    require_sdk(&tool, &recovery.reference.workload)?;
    let mut command =
        controller_command(tool.join("venv/bin/python")).map_err(crate::Error::Run)?;
    command
        .arg(tool.join("asb_retained.py"))
        .arg("--module")
        .arg(module)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stderr(std::process::Stdio::null());
    let mut controller = Controller::spawn(&mut command).map_err(crate::Error::Run)?;
    let deadline = Instant::now() + INSPECTION_TIMEOUT;
    controller.limit_cleanup_to(deadline);
    controller
        .send(
            &json!({"reference":recovery.reference,"summary":context.summary}),
            deadline,
        )
        .map_err(crate::Error::Run)?;
    let result = controller.receive(deadline).map_err(crate::Error::Run)?;
    if result["ok"] != true
        || result["scope"] != "retained-artifact-consistency-not-historical-attestation"
    {
        let reason = result["reason"]
            .as_str()
            .filter(|reason| reason.len() <= 512 && !reason.chars().any(char::is_control))
            .unwrap_or(
                "retained upstream artifacts do not establish a consistent completed outcome",
            );
        return Err(crate::Error::Input(format!(
            "cannot reconcile retained outcome: {reason}; inspect {} and preserve the original records rather than repeating the task",
            recovery.reference.artifacts.display()
        )));
    }
    controller
        .complete_response(deadline)
        .map_err(crate::Error::Run)
}

pub(crate) fn inspect_grade(
    tool_id: &str,
    module: &str,
    context: &super::recovery::RecoveryContext<'_>,
    runtime: &std::path::Path,
) -> Result<Value, crate::Error> {
    retained_grade_request(tool_id, module, context, runtime, None)
}

pub(crate) fn grade_retained(
    tool_id: &str,
    module: &str,
    context: &super::recovery::RecoveryContext<'_>,
    runtime: &std::path::Path,
    catalog: &std::path::Path,
) -> Result<Value, crate::Error> {
    retained_grade_request(tool_id, module, context, runtime, Some(catalog))
}

fn retained_grade_request(
    tool_id: &str,
    module: &str,
    context: &super::recovery::RecoveryContext<'_>,
    runtime: &std::path::Path,
    grading_catalog: Option<&std::path::Path>,
) -> Result<Value, crate::Error> {
    context.reference.validate_location(context.project_root)?;
    let tool = crate::project::resolve(context.project_root, &context.project_config.tools_dir)
        .join(tool_id);
    require_sdk(&tool, &context.reference.workload)?;
    let mut command =
        controller_command(tool.join("venv/bin/python")).map_err(crate::Error::Run)?;
    command
        .arg(runtime.join("asb_retained.py"))
        .args([
            "--module",
            module,
            if grading_catalog.is_some() {
                "--grade"
            } else {
                "--inspect-grade"
            },
        ])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stderr(std::process::Stdio::null());
    let mut controller = Controller::spawn(&mut command).map_err(crate::Error::Run)?;
    let deadline = Instant::now()
        + if grading_catalog.is_some() {
            RETAINED_GRADING_TIMEOUT
        } else {
            INSPECTION_TIMEOUT
        };
    controller.limit_cleanup_to(deadline);
    controller
        .send(
            &json!({"reference":context.reference,"catalog":grading_catalog}),
            deadline,
        )
        .map_err(crate::Error::Run)?;
    let report = controller.receive(deadline).map_err(crate::Error::Run)?;
    if report["ok"] == false {
        let error_class = report["error_class"]
            .as_str()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
            .unwrap_or("unknown_error");
        let fallback = format!(
            "retained official grade is missing or inconsistent ({error_class}); inspect preserved artifacts"
        );
        let reason = report["reason"]
            .as_str()
            .filter(|reason| reason.len() <= 512 && !reason.chars().any(char::is_control))
            .unwrap_or(&fallback);
        return Err(crate::Error::Input(format!(
            "cannot {} retained grade: {reason}; no agent was run",
            if grading_catalog.is_some() {
                "complete"
            } else {
                "inspect"
            }
        )));
    }
    controller
        .complete_response(deadline)
        .map_err(crate::Error::Run)?;
    validate_inspected_grade(&report, context.reference)?;
    Ok(report)
}

/// Private support copies must not replace an active worker's installed SDK helpers.
pub(crate) struct InspectionRuntime(pub(crate) PathBuf);

impl InspectionRuntime {
    pub(crate) fn new(project_root: &std::path::Path) -> Result<Self, crate::Error> {
        let path = project_root.join(".asb").join(format!(
            "grade-inspection-{}",
            TaskIdentity::local("inspection", None).attempt_id
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(crate::io_error)?;
        Ok(Self(path))
    }
}

impl Drop for InspectionRuntime {
    fn drop(&mut self) {
        // Only the unique directory successfully created by this guard.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn validate_inspected_grade(
    report: &Value,
    reference: &super::recovery::AttemptReference,
) -> Result<(), crate::Error> {
    let invalid = || {
        crate::Error::Input("retained grade inspection returned an invalid or mismatched report; no outcome was imported".into())
    };
    let task: TaskIdentity =
        serde_json::from_value(report["task"].clone()).map_err(|_| invalid())?;
    let baseline: BaselineEvidence =
        serde_json::from_value(report["workload_baseline"].clone()).map_err(|_| invalid())?;
    let evidence = report["evidence"].as_object().ok_or_else(invalid)?;
    let mut evidence_bytes = 0u64;
    if evidence.is_empty() || evidence.len() > 256 {
        return Err(invalid());
    }
    for (relative, item) in evidence {
        if relative.is_empty()
            || relative.len() > 4096
            || relative.starts_with('/')
            || relative.contains('\\')
            || relative
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || item["sha256"].as_str().is_none_or(|hash| {
                hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        {
            return Err(invalid());
        }
        evidence_bytes = evidence_bytes
            .checked_add(item["bytes"].as_u64().ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        if evidence_bytes > 512 * 1024 * 1024 {
            return Err(invalid());
        }
    }
    if report["schema_version"] != 1
        || report["scope"] != "retained-official-grade-not-execution-recovery"
        || task.workload != reference.workload
        || task.task_id != reference.task_id
        || Some(&reference.dataset) != task.dataset.as_ref()
        || task.attempt_id.len() != 36
        || !task.attempt_id.starts_with("asb-")
        || !task.attempt_id[4..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || !baseline.supports_evaluation(super::SavedEvaluationKind::Known(
            super::KnownEvaluationKind::UpstreamHarness,
        ))
        || report["workload_evaluation"] != super::KnownEvaluationKind::UpstreamHarness.as_str()
        || report["workload_success"].as_bool().is_none()
        || !matches!(
            report["recorded_cleanup"].as_str(),
            Some("removed" | "stopped-preserved")
        )
        || [
            "process_success",
            "exit_code",
            "elapsed_ms",
            "token_usage",
            "steps",
        ]
        .iter()
        .any(|field| !report.get(field).is_some_and(Value::is_null))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn runtime_inputs(
    tool: &str,
    context: &crate::runtime_inputs::Context<'_>,
) -> Result<Vec<crate::runtime_inputs::Dependency>, crate::Error> {
    use crate::runtime_inputs::Dependency;
    use std::path::Path;
    // This controller owns the Python SDK and Docker CLI transport, not
    // benchmark dispatch or the selected agent/provider implementation.
    let mut inputs = vec![
        Dependency::Python {
            path: context.tool_root(tool).join("venv/bin/python"),
            site: true,
        },
        Dependency::program("docker"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        for path in [
            ".docker/config.json",
            ".docker/contexts",
            ".docker/cli-plugins",
        ] {
            inputs.push(Dependency::file(Path::new(&home).join(path)));
        }
    }
    for path in [
        "/usr/libexec/docker/cli-plugins",
        "/usr/local/lib/docker/cli-plugins",
        "/usr/lib/docker/cli-plugins",
    ] {
        inputs.push(Dependency::file(path));
    }
    Ok(inputs)
}

struct Session {
    snapshot: bool,
    evaluation_seconds: u64,
    preparation_seconds: u64,
    task_default_execution_seconds: f64,
    process_lifetime: super::session::ProcessLifetime,
    controller: Controller,
    invocation: TaskInvocation,
    baseline: BaselineEvidence,
    initial_material: Result<MaterialIdentities, String>,
    guest_workspace: String,
    agent_timeout: Duration,
    measurement_active: bool,
    preparation_active: bool,
    resume_ack_deadline: Option<Instant>,
    resume_exec_id: Option<Value>,
    resume_target: Option<super::target::LocalTarget>,
    resume_target_sha256: Option<String>,
    cleanup_attempted: bool,
    completed_grade: Option<CompletedGrade>,
    settlement: Option<ResourceSettlement>,
    artifacts: PathBuf,
    supervisor_diagnostic: Option<&'static str>,
    #[cfg(target_os = "linux")]
    supervisor_observation: Option<Value>,
    #[cfg(target_os = "linux")]
    supervisor_stream: Option<crate::measurements::supervisor_stream::ReservedStream>,
    #[cfg(target_os = "linux")]
    supervisor_stream_target: Option<crate::measurements::ProcessIdentity>,
    #[cfg(target_os = "linux")]
    supervisor_collector: Option<SupervisorCollector>,
    #[cfg(target_os = "linux")]
    marker_transport: Option<std::os::unix::net::UnixStream>,
}

pub(crate) fn require_sdk(root: &std::path::Path, workload: &str) -> Result<(), crate::Error> {
    if !root.join("venv/bin/python").is_file() {
        return Err(crate::Error::Input(format!(
            "the official evaluator for `{workload}` is not installed; run `asb workload install {workload}` before starting the benchmark"
        )));
    }
    Ok(())
}

pub(crate) fn recover(
    tool_id: &str,
    context: &super::recovery::RecoveryContext<'_>,
) -> Result<Value, crate::Error> {
    context.reference.validate_location(context.project_root)?;
    let tools = crate::project::resolve(context.project_root, &context.project_config.tools_dir);
    let tool = tools.join(tool_id);
    require_sdk(&tool, &context.reference.workload)?;
    if !tool.join("asb_resources.py").is_file() {
        return Err(crate::Error::Input("the installed workload recovery helper is missing; reinstall the workload before recovery".into()));
    }
    let mut command =
        controller_command(tool.join("venv/bin/python")).map_err(crate::Error::Run)?;
    command
        .arg(tool.join("asb_resources.py"))
        .arg("--quiesce")
        .arg(&context.reference.artifacts)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stderr(std::process::Stdio::null());
    crate::project::apply_network_proxy(&mut command, context.project_root)?;
    let mut controller = Controller::spawn(&mut command).map_err(crate::Error::Run)?;
    let deadline = Instant::now() + RECOVERY_TIMEOUT;
    controller.limit_cleanup_to(deadline);
    let report = controller.receive(deadline).map_err(crate::Error::Run)?;
    if report["ok"] == false {
        let reason = if report["error_class"] == "RecoveryError" {
            report["reason"]
                .as_str()
                .filter(|reason| reason.len() <= 512 && !reason.contains(['\n', '\r']))
        } else {
            None
        };
        return Err(crate::Error::Run(format!(
            "workload recovery failed: {}",
            reason.unwrap_or(
                "Docker resource inspection or access failed; run `docker info` and inspect the retained attempt journal"
            )
        )));
    }
    controller
        .complete_response(deadline)
        .map_err(crate::Error::Run)?;
    let attempt = report["attempt"].as_str().filter(|attempt| {
        attempt.len() == 36
            && attempt.starts_with("asb-")
            && attempt[4..].bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    if report["schema_version"] != 1
        || attempt.is_none()
        || report["scope"] != "observed-resource-quiescence-not-a-retry-receipt"
        || report["resources"].as_array().is_none_or(|resources| {
            resources.len() > 64
                || resources.iter().any(|resource| {
                    !matches!(
                        resource["status"].as_str(),
                        Some("absent" | "preserved" | "stopped-preserved")
                    ) || !matches!(
                        resource["kind"].as_str(),
                        Some("containers" | "networks" | "volumes" | "images")
                    ) || resource["name"].as_str().is_none_or(|name| {
                        name.len() > 255 || attempt.is_none_or(|attempt| !name.contains(attempt))
                    }) || (resource["kind"] == "images"
                        && resource["status"] != "absent"
                        && resource["image_id"].as_str().is_none_or(|identity| {
                            identity.strip_prefix("sha256:").is_none_or(|hash| {
                                hash.len() != 64
                                    || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                            })
                        }))
                })
        })
    {
        return Err(crate::Error::Run(
            "workload recovery returned an invalid bounded report".into(),
        ));
    }
    Ok(report)
}

pub(crate) fn launch(
    tool_id: &str,
    helper: &str,
    operation: Option<&str>,
    workload: &str,
    dataset: super::session::DatasetIdentity,
    context: &PreparationContext<'_>,
) -> Result<Box<dyn WorkloadSession>, String> {
    launch_inner(
        tool_id, helper, operation, workload, dataset, context, false,
    )
}

/// Adapter opt-in: the workload helper must pass and verify this CPU set for
/// every container it creates before starting task work.
pub(crate) fn launch_with_cpu_allocation(
    tool_id: &str,
    helper: &str,
    operation: Option<&str>,
    workload: &str,
    dataset: super::session::DatasetIdentity,
    context: &PreparationContext<'_>,
) -> Result<Box<dyn WorkloadSession>, String> {
    launch_inner(tool_id, helper, operation, workload, dataset, context, true)
}

#[cfg(target_os = "linux")]
fn optional_marker_transport(
    enabled: bool,
    pair: impl FnOnce() -> std::io::Result<(
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )>,
) -> (
    Option<std::os::unix::net::UnixStream>,
    Option<std::os::unix::net::UnixStream>,
) {
    if enabled && let Ok((parent, child)) = pair() {
        (Some(parent), Some(child))
    } else {
        (None, None)
    }
}

#[allow(unsafe_code)] // Only the private socket's close-on-exec flag changes in the child.
fn launch_inner(
    tool_id: &str,
    helper: &str,
    operation: Option<&str>,
    workload: &str,
    dataset: super::session::DatasetIdentity,
    context: &PreparationContext<'_>,
    supports_cpu_allocation: bool,
) -> Result<Box<dyn WorkloadSession>, String> {
    if context.cpu_allocation.is_some() && !supports_cpu_allocation {
        return Err(
            "this workload does not yet support verified managed-container CPU placement".into(),
        );
    }
    let task = context
        .trial
        .ok_or("select an official instance ID in setup before running this benchmark")?;
    if context.trial_set.is_some() {
        crate::workloads::selected_trial(
            workload,
            task,
            context.trial_set,
            context.workload_directory,
        )?;
    }
    let project_root = context.project_root;
    let tool = context.tool_root(tool_id);
    let attempts = project_root.join(".asb/attempts");
    std::fs::create_dir_all(&attempts).map_err(|error| error.to_string())?;
    let preparation_id = TaskIdentity::local(workload, Some(task)).attempt_id;
    let artifacts =
        std::path::absolute(attempts.join(&preparation_id)).map_err(|error| error.to_string())?;
    let reference = super::recovery::AttemptReference {
        schema_version: 1,
        preparation_id,
        workload: workload.into(),
        task_id: task.into(),
        dataset: dataset.clone(),
        artifacts: artifacts.clone(),
    };
    reference
        .validate_location(project_root)
        .map_err(|error| error.to_string())?;
    super::recovery::remember(context.workspace, &reference).map_err(|error| error.to_string())?;
    if let Some(observer) = context.on_allocation {
        observer(&reference)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let error_log = options
        .open(artifacts.with_extension("controller.log"))
        .map_err(|error| error.to_string())?;
    let preparation_seconds =
        preparation_seconds(workload, context.budgets.environment_preparation_seconds);
    let mut command = controller_command(tool.join("venv/bin/python"))?;
    let admission_idle = context
        .admission_idle_deadline
        .map(|deadline| {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or("workload admission deadline exceeded")
        })
        .transpose()?;
    let initial_idle_seconds =
        task_server_admission_idle_seconds(preparation_seconds, admission_idle)?;
    command.env(
        TASK_SERVER_INITIAL_IDLE_TIMEOUT_ENV,
        initial_idle_seconds.to_string(),
    );
    if let Some(cpus) = context.cpu_allocation {
        let mask = crate::runtime::affinity::AffinityMask::new(cpus)?;
        mask.prepare_command(&mut command)
            .map_err(|error| format!("cannot prepare workload controller CPU affinity: {error}"))?;
        command.env(
            "ASB_CPU_ALLOCATION",
            cpus.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
    } else {
        command.env_remove("ASB_CPU_ALLOCATION");
    }
    command.env(
        "ASB_APPARMOR_COMPLAIN_CONTAINER",
        if context.apparmor_complain { "1" } else { "0" },
    );
    command.stderr(error_log);
    if let Some(expected) = context.expected_material_sha256 {
        command.env("ASB_EXPECTED_MATERIAL_SHA256", expected);
    } else {
        command.env_remove("ASB_EXPECTED_MATERIAL_SHA256");
    }
    command.env(
        "ASB_RETAIN_RECORDED_MATERIAL",
        if context.retain_recorded_material {
            "1"
        } else {
            "0"
        },
    );
    command.env(
        "ASB_WORKLOAD_TOOL_MODE",
        workload_tool_mode(context.tool_mode),
    );
    let snapshot = context.native_snapshot_replay
        || context.native_snapshot_record
        || std::env::var_os("ASB_EXPERIMENTAL_SNAPSHOT").as_deref()
            == Some(std::ffi::OsStr::new("1"));
    command.env(
        "ASB_EXPERIMENTAL_SNAPSHOT",
        if snapshot { "1" } else { "0" },
    );
    if let Some(roots) = std::env::var_os("ASB_EXPERIMENTAL_SNAPSHOT_ROOTS") {
        command.env("ASB_EXPERIMENTAL_SNAPSHOT_ROOTS", roots);
    }
    if let Some(root) = std::env::var_os("ASB_EXPERIMENTAL_SNAPSHOT_STORAGE_ROOT") {
        command.env("ASB_EXPERIMENTAL_SNAPSHOT_STORAGE_ROOT", root);
    }
    if std::env::var_os("ASB_EXPERIMENTAL_SNAPSHOT_CUSTODY").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        command.env("ASB_EXPERIMENTAL_SNAPSHOT_CUSTODY", "1");
    }
    if std::env::var_os("ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        command.env("ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED", "1");
    }
    if std::env::var_os("ASB_EXPERIMENTAL_REPLAY_MARKER").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        command.env("ASB_EXPERIMENTAL_REPLAY_MARKER", "1");
    }
    command.arg(tool.join(helper));
    if let Some(operation) = operation {
        command.arg(operation);
    }
    command
        .arg("--catalog")
        .arg(
            context
                .workload_directory
                .join(workload)
                .join("catalog.json"),
        )
        .arg("--task")
        .arg(task)
        .arg("--artifacts")
        .arg(&artifacts)
        .env("PYTHONDONTWRITEBYTECODE", "1");
    crate::project::apply_network_proxy(&mut command, project_root)
        .map_err(|error| error.to_string())?;
    #[cfg(target_os = "linux")]
    let (mut marker_transport, mut marker_child) = optional_marker_transport(
        snapshot
            && context.native_snapshot_replay
            && std::env::var_os("ASB_EXPERIMENTAL_REPLAY_MARKER").as_deref()
                == Some(std::ffi::OsStr::new("1")),
        std::os::unix::net::UnixStream::pair,
    );
    #[cfg(target_os = "linux")]
    if let Some(child) = marker_child.as_ref() {
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::process::CommandExt;
        let fd = child.as_raw_fd();
        if let Ok(identity) = crate::process_gate::marker_channel_environment(child.as_fd()) {
            command.env(crate::process_gate::CONTROLLER_MARKER_FD, identity);
            unsafe {
                command.pre_exec(move || {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        // Failed optional inheritance is detected by the guardian.
                        let _ = libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }
        } else {
            marker_transport = None;
            marker_child = None;
        }
    }
    let mut controller = Controller::spawn(&mut command)?;
    #[cfg(target_os = "linux")]
    drop(marker_child);
    let prepared = (|| -> Result<_, String> {
        let ready =
            controller.receive(Instant::now() + Duration::from_secs(preparation_seconds))?;
        let ready = ReadyTask::decode(&ready, workload, task, &dataset)?;
        let initial_material = if context.verify_initial_material {
            Ok(request_initial_material(&mut controller)?)
        } else {
            Err("initial material identity was not requested for this legacy execution".into())
        };
        Ok((ready, initial_material))
    })();
    let (
        ReadyTask {
            identity,
            prompt,
            guest_workspace,
            baseline,
            agent_timeout,
        },
        initial_material,
    ) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            return Err(match controller.cancel(CANCELLATION_TIMEOUT) {
                Ok(_) => error,
                Err(cleanup) => format!("{error}; workload cancellation cleanup failed: {cleanup}"),
            });
        }
    };
    Ok(Box::new(Session {
        snapshot,
        evaluation_seconds: context
            .budgets
            .evaluation_seconds
            .unwrap_or(EVALUATION_TIMEOUT_SECONDS),
        preparation_seconds,
        task_default_execution_seconds: agent_timeout,
        process_lifetime: super::adapters::find(workload)
            .ok_or("workload adapter disappeared before execution")?
            .process_lifetime(),
        controller,
        invocation: TaskInvocation {
            identity,
            input: prompt.into(),
            workspace: context.workspace.to_path_buf(),
        },
        baseline,
        initial_material,
        guest_workspace,
        agent_timeout: context
            .budgets
            .execution_seconds
            .map(Duration::from_secs)
            .unwrap_or_else(|| Duration::from_secs_f64(agent_timeout)),
        measurement_active: false,
        preparation_active: false,
        resume_ack_deadline: None,
        resume_exec_id: None,
        resume_target: None,
        resume_target_sha256: None,
        cleanup_attempted: false,
        completed_grade: None,
        settlement: None,
        artifacts,
        supervisor_diagnostic: None,
        #[cfg(target_os = "linux")]
        supervisor_observation: None,
        #[cfg(target_os = "linux")]
        supervisor_stream: None,
        #[cfg(target_os = "linux")]
        supervisor_stream_target: None,
        #[cfg(target_os = "linux")]
        supervisor_collector: None,
        #[cfg(target_os = "linux")]
        marker_transport,
    }))
}

fn request_initial_material(controller: &mut Controller) -> Result<MaterialIdentities, String> {
    request_initial_material_until(controller, Instant::now() + INITIAL_MATERIAL_TIMEOUT)
}

fn request_initial_material_until(
    controller: &mut Controller,
    deadline: Instant,
) -> Result<MaterialIdentities, String> {
    controller.send(
        &Request::InitialMaterial {
            binary: &runtime_binary()?,
        }
        .value()?,
        deadline,
    )?;
    let response = controller.receive(deadline)?;
    if EventKind::of(&response) != Some(EventKind::InitialMaterial) {
        return Err(
            "official workload did not establish prepared material coverage; no agent was started"
                .into(),
        );
    }
    validate_initial_material(&response["material"])
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MaterialIdentities {
    primary: String,
    legacy: Option<String>,
}

fn validate_initial_material(value: &Value) -> Result<MaterialIdentities, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Material {
        schema_version: u32,
        scope: String,
        sha256: String,
        #[serde(default)]
        legacy_sha256: Option<String>,
    }
    let invalid = || {
        "official prepared material identity has an unsupported schema, scope or digest".to_owned()
    };
    let material: Material = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
    if material.schema_version != 1
        || material.scope != "prepared-workload-material-v1"
        || material.sha256.len() != 64
        || !valid_material_digest(&material.sha256)
        || material
            .legacy_sha256
            .as_deref()
            .is_some_and(|digest| !valid_material_digest(digest))
    {
        return Err(invalid());
    }
    Ok(MaterialIdentities {
        primary: material.sha256,
        legacy: material.legacy_sha256,
    })
}

fn valid_material_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Session {
    fn supervisor_diagnostic(&mut self, status: &'static str) {
        // Optional observation must not publish stale evidence after session teardown.
        if self.supervisor_diagnostic != Some(status) {
            self.supervisor_diagnostic = Some(status);
        }
    }

    #[cfg(target_os = "linux")]
    fn transfer_supervisor_stream(&mut self, session: &mut crate::measurements::Session) {
        session.supervisor_stream = self.supervisor_stream.take();
        session.supervisor_stream_target = self.supervisor_stream_target.take();
        if session.supervisor_stream.is_none()
            && let Some(status) = self.supervisor_diagnostic
        {
            let reason = if status == "settled-unqualified" {
                "supervisor stream admission or handoff unavailable"
            } else {
                "supervisor collector unavailable"
            };
            session.supervisor_temporal_observations =
                Some(crate::measurements::unavailable_supervisor_temporal_observations(reason));
        }
    }

    #[cfg(target_os = "linux")]
    fn settle_supervisor_collector(&mut self, deadline: Instant) {
        if let Some(mut collector) = self.supervisor_collector.take() {
            let status = collector.settle(deadline);
            if let Some(mut observation) = collector.observation.take() {
                observation["settlement_status"] = json!(status);
                self.supervisor_observation = Some(observation);
            }
            if status == "settled-unqualified" {
                self.supervisor_stream = collector.stream.take();
                self.supervisor_stream_target =
                    self.supervisor_stream.as_ref().map(|_| collector.target);
            }
            self.supervisor_diagnostic(status);
        }
    }

    fn cancel(&mut self) -> Result<ResourceDisposition, String> {
        self.controller.request_cancel();
        #[cfg(target_os = "linux")]
        self.settle_supervisor_collector(Instant::now());
        if let Some(settlement) = &self.settlement {
            return Ok(settlement.disposition);
        }
        self.cleanup_attempted = true;
        let disposition = self.controller.cancel(CANCELLATION_TIMEOUT)?;
        self.settlement = Some(ResourceSettlement {
            disposition,
            diagnostic: None,
        });
        Ok(disposition)
    }

    fn begin_agent_preparation(
        &mut self,
        context: &mut ExecutionContext<'_>,
    ) -> Result<(), String> {
        // Launch admission belongs to resume_measured_target: only a verified,
        // still-stopped target may arrive at the shared release barrier.
        // Preparation itself must not consume a launch-gate arrival.
        if let Some(session) = context.measurements.as_deref_mut() {
            session.event(crate::collectors::LifecycleEvent::PhaseBegin(
                crate::collectors::LifecyclePhase::AgentPreparation,
            ))?;
            self.preparation_active = true;
        }
        Ok(())
    }

    fn run(
        &mut self,
        context: &mut ExecutionContext<'_>,
        output: &mut dyn std::io::Write,
    ) -> Result<ExecutionResult, String> {
        // Record isolated provenance before any preparation or acknowledgement
        // can fail; an absent phase must not become a native execution bound.
        if let Some(session) = context.measurements.as_deref() {
            session.mark_isolated_post_resume();
        }
        let connection = context
            .connection
            .ok_or("isolated execution needs a negotiated API connection")?;
        self.begin_agent_preparation(context)?;
        let prepared = PreparedBootstrap::prepare(context)?;
        self.run_prepared(context, output, connection, prepared)
    }

    fn run_prepared(
        &mut self,
        context: &mut ExecutionContext<'_>,
        output: &mut dyn std::io::Write,
        connection: &crate::endpoint::Connection,
        prepared: PreparedBootstrap,
    ) -> Result<ExecutionResult, String> {
        let preparation = context
            .launch
            .map(|launch| launch.remaining())
            .transpose()?
            .unwrap_or_default();
        let allowance = if context.launch.is_some() {
            Duration::from_secs(20)
        } else {
            AGENT_TRANSPORT_ALLOWANCE
        };
        let now = Instant::now();
        let deadline = now + preparation + self.agent_timeout + allowance;
        let dispatch_deadline = if context.launch.is_some() {
            now + preparation
        } else {
            deadline
        };
        self.dispatch_agent(context, connection, prepared, dispatch_deadline)?;
        self.receive_execution(context, output, deadline)
    }

    fn dispatch_agent(
        &mut self,
        context: &mut ExecutionContext<'_>,
        connection: &crate::endpoint::Connection,
        prepared: PreparedBootstrap,
        deadline: Instant,
    ) -> Result<(), String> {
        let PreparedBootstrap {
            binary,
            tools_root,
            installation: bootstrap,
        } = prepared;
        let mut config = context.config.clone();
        config.workspace = self.guest_workspace.clone();
        config.concurrency = 1;
        let apparmor_complain = context
            .measurements
            .as_deref_mut()
            .is_some_and(|session| session.apparmor_enabled());
        let namespace_collectors = context
            .measurements
            .as_deref_mut()
            .map(|session| session.execution_namespace_collectors())
            .unwrap_or_default();
        let environment = guest_environment(&context.config.agent, |name| std::env::var(name).ok());
        let tape_cassette = guest_tape_cassette(context.tape_cassette)?;
        let tool_tape_cassette = guest_tape_cassette(context.tool_tape_cassette)?;
        let mcp_tape_cassette = guest_tape_cassette(context.mcp_tape_cassette)?;
        let artifact_output = self.artifacts.join("guest-artifacts");
        std::fs::create_dir_all(&artifact_output)
            .map_err(|error| format!("cannot allocate guest artifact export directory: {error}"))?;
        let mut private_inputs = replay_private_inputs(
            context.mcp_tape_cassette.or(context.tool_tape_cassette),
            context.tool_replay || context.mcp_mode == Some(crate::tape::Mode::Replay),
            &context.config.mcp_servers,
            context.mcp_mode == Some(crate::tape::Mode::Replay),
        )?;
        let capsule = stage_native_capsule(
            context.native_capsule(),
            &artifact_output,
            &mut private_inputs,
        )?;
        let native_tool_launch = context
            .native_tool()
            .map(|(launch, source)| {
                launch
                    .validate_staged(source)
                    .map_err(|error| format!("sealed native tool sidecar is invalid: {error}"))?;
                let bytes = std::fs::read(source)
                    .map_err(|_| "sealed native tool sidecar is unavailable".to_owned())?;
                private_inputs.push(PrivateInput {
                    source: source.to_path_buf(),
                    target: "native-tool-sidecar.jsonl".into(),
                    bytes: bytes.len() as u64,
                    sha256: crate::cassette::digest(&bytes),
                });
                Ok::<crate::cassette::NativeToolLaunch, String>(launch.clone())
            })
            .transpose()?;
        // Adapter extensions may require a tiny static helper inside the guest
        // runtime.  Stage declared opaque bytes without interpreting their
        // protocol; the adapter alone selects the guest-relative target.
        let adapter = crate::agents::find(&context.config.agent)
            .ok_or_else(|| "selected agent has no installation adapter".to_owned())?;
        stage_adapter_replay_evidence(
            adapter,
            context.tape_cassette,
            context.tool_replay && native_tool_launch.is_some(),
            &artifact_output,
            &mut private_inputs,
        )?;
        for asset in adapter.guest_private_assets() {
            let target = std::path::Path::new(asset.target);
            if target.is_absolute()
                || target.components().any(|part| {
                    matches!(
                        part,
                        std::path::Component::ParentDir | std::path::Component::RootDir
                    )
                })
            {
                return Err("adapter guest asset has an unsafe target".into());
            }
            let source = artifact_output.join("adapter-private").join(target);
            let parent = source
                .parent()
                .ok_or_else(|| "adapter guest asset has no parent".to_owned())?;
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("cannot stage adapter guest asset: {error}"))?;
            std::fs::write(&source, asset.bytes)
                .map_err(|error| format!("cannot stage adapter guest asset: {error}"))?;
            private_inputs.push(PrivateInput {
                source,
                target: asset.target.into(),
                bytes: asset.bytes.len() as u64,
                sha256: crate::cassette::digest(asset.bytes),
            });
        }
        let payload = AgentRequest {
            binary: &binary,
            project_root: context.project_root,
            preparation_seconds: context
                .launch
                .map(|launch| launch.remaining().map(|remaining| remaining.as_secs_f64()))
                .transpose()?,
            timeout: self.agent_timeout.as_secs_f64(),
            idle_timeout_seconds: task_server_settlement_idle_seconds(
                self.preparation_seconds,
                self.agent_timeout,
            )?,
            tools_root: &tools_root,
            bootstrap: &bootstrap,
            measure_target: context.measurements.is_some(),
            observe_snapshot_supervisor: std::env::var_os("ASB_EXPERIMENTAL_REPLAY_MARKER")
                .as_deref()
                == Some(std::ffi::OsStr::new("1"))
                && self.snapshot
                && context.tool_replay
                && context.tool_tape_cassette.is_some(),
            project_configuration: guest_project_configuration(context.project_config)?,
            environment,
            network: std::env::var("ASB_BENCHMARK_NETWORK").ok(),
            artifact_output: &artifact_output,
            private_inputs,
            auxiliary_tools: snapshot_auxiliary_tools(
                self.snapshot && context.tool_tape_cassette.is_some(),
                &tools_root,
                context.project_root,
                std::env::var_os("PATH").as_deref(),
            )?,
            request: json!({"observation_key":context.observation_key,"process_lifetime":self.process_lifetime,"config":config,"connection":connection,"prompt":self.invocation.input.instructions,"timeout_seconds":self.agent_timeout.as_secs_f64(),"max_steps":context.max_steps,
                "project_root":"/opt/asb-project","runtime_dir":"/opt/asb-private","run_dir":"/opt/asb-private/attempt","replay":context.replay,
                "tape_cassette":tape_cassette,
                "tool_replay":context.tool_replay,
                "ignore_tool_mismatch":context.ignore_tool_mismatch,
                "ignore_mcp_mismatch":context.ignore_mcp_mismatch,
                "tool_tape_cassette":tool_tape_cassette,
                "mcp_mode":context.mcp_mode,
                "mcp_tape_cassette":mcp_tape_cassette,
                "native_tool_launch":native_tool_launch,
                "capsule":capsule,
                "namespace_collectors":namespace_collectors,
                "apparmor_complain":apparmor_complain}),
        };
        self.controller.send(
            &Request::Agent {
                payload: Box::new(payload),
            }
            .value()?,
            deadline,
        )
    }

    fn receive_execution(
        &mut self,
        context: &mut ExecutionContext<'_>,
        output: &mut dyn std::io::Write,
        mut deadline: Instant,
    ) -> Result<ExecutionResult, String> {
        let mut collector_errors = Vec::new();
        let mut output_error = None;
        let mut launched = false;
        let mut preparation_failed = false;
        let mut execution_ended = false;
        let mut progress_stdout = Vec::new();
        loop {
            if self.measurement_active
                && let Some(session) = context.measurements.as_deref_mut()
            {
                session.check_collector_health()?;
            }
            let response_deadline = self
                .resume_ack_deadline
                .map_or(deadline, |ack| ack.min(deadline));
            let poll_deadline = response_deadline.min(Instant::now() + PROGRESS_POLL);
            let event = self
                .controller
                .receive_until(poll_deadline)
                .map_err(|error| {
                    output_error.as_ref().map_or_else(
                        || error.clone(),
                        |presentation| format!("{error}; {presentation}"),
                    )
                })?;
            let Some(event) = event else {
                if self.resume_ack_deadline.is_some() && Instant::now() >= response_deadline {
                    return Err(
                        "isolated execution did not report accepted release before effective resume verification deadline".into(),
                    );
                }
                if Instant::now() >= deadline {
                    let error = "workload controller exceeded its response deadline";
                    return Err(output_error.as_ref().map_or_else(
                        || error.into(),
                        |presentation| format!("{error}; {presentation}"),
                    ));
                }
                if launched && let Some(progress) = context.progress.as_deref_mut() {
                    progress.update(&progress_stdout, &[]);
                }
                continue;
            };
            if execution_ended
                && !matches!(
                    EventKind::of(&event),
                    Some(EventKind::Output | EventKind::Completed | EventKind::SnapshotSupervisor)
                )
            {
                return Err("isolated execution returned an event after execution ended".into());
            }
            match EventKind::of(&event) {
                Some(EventKind::SnapshotSupervisor) => {
                    // This is optional diagnostic evidence. Ignore malformed
                    // or unsolicited frames; the guest's own waiter expires.
                    let Some(token) = optional_supervisor_token(&event) else {
                        self.supervisor_diagnostic("unavailable-malformed-event");
                        continue;
                    };
                    let startup = optional_supervisor_timeout(&event, deadline);
                    let mut status = "unavailable";
                    #[cfg(target_os = "linux")]
                    let marker = startup
                        .filter(|_| {
                            !launched
                                && self.snapshot
                                && context.tool_replay
                                && self.supervisor_collector.is_none()
                                && std::env::var_os("ASB_EXPERIMENTAL_REPLAY_MARKER").as_deref()
                                    == Some(std::ffi::OsStr::new("1"))
                        })
                        .and_then(|deadline| {
                            use std::os::fd::AsFd;
                            self.marker_transport.take().and_then(|socket| {
                                crate::measurements::marker_descriptor::receive_until(
                                    socket.as_fd(),
                                    deadline,
                                )
                                .ok()
                            })
                        });
                    #[cfg(target_os = "linux")]
                    if let Some(startup) = startup.filter(|_| {
                        !launched
                            && self.snapshot
                            && context.tool_replay
                            && std::env::var_os("ASB_EXPERIMENTAL_REPLAY_MARKER").as_deref()
                                == Some(std::ffi::OsStr::new("1"))
                            && self.supervisor_collector.is_none()
                    }) && marker.is_some()
                        && startup > Instant::now()
                        && !crate::interruption::requested()
                        && let Ok((capture, owner)) =
                            supervisor_capture_quarantine(context.project_root)
                        && let Ok(collector) = SupervisorCollector::start(
                            context.project_root,
                            &capture,
                            owner,
                            &event,
                            startup,
                            marker.as_ref().map(std::os::fd::AsFd::as_fd),
                        )
                    {
                        self.supervisor_collector = Some(collector);
                        status = "ready";
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = startup;
                    if status == "unavailable" {
                        self.supervisor_diagnostic("unavailable-startup-or-disabled");
                    }
                    if crate::interruption::requested() {
                        return Err("ASB interruption requested controlled workload cleanup".into());
                    }
                    #[cfg(unix)]
                    if !self
                        .controller
                        .send_optional(&Request::SupervisorAck { token, status }.value()?)?
                    {
                        #[cfg(target_os = "linux")]
                        self.settle_supervisor_collector(Instant::now());
                        self.supervisor_diagnostic("unavailable-ack-backpressure");
                    }
                }
                Some(EventKind::Paused) => {
                    if launched {
                        return Err("isolated execution returned a second launch target".into());
                    }
                    self.resume_measured_target(context, &event, deadline)?;
                    if let Some(resume_deadline) = self.resume_ack_deadline {
                        // Cohort release happens before agent execution. Its
                        // bounded queue must not consume the selected agent
                        // execution budget.
                        deadline = deadline.max(resume_deadline);
                    }
                    launched = true;
                    // Recording and replay can be silent until the first
                    // provider response. Show the same immediate live frame
                    // as a native run, then let the timed polling refresh it.
                    if let Some(progress) = context.progress.as_deref_mut() {
                        progress.update(&progress_stdout, &[]);
                    }
                }
                Some(EventKind::ReleaseAccepted) => {
                    self.activate_measured_target(context, &event, deadline)?;
                }
                Some(EventKind::ActivationAccepted) => {
                    self.verify_effective_resume(context, &event)?;
                    // The guest enforces the selected execution allowance;
                    // do not race its bounded cleanup and result transport.
                    deadline = activated_response_deadline(Instant::now(), self.agent_timeout);
                }
                Some(EventKind::PreparationFailed) => {
                    preparation_failed = true;
                    // The task emits its bounded error immediately after this
                    // marker. Keep its controller open until that error is
                    // received; aborting peers here closes the controller pipe
                    // and turns the original failure into a disconnect.
                    deadline = deadline.min(Instant::now() + CANCELLATION_TIMEOUT);
                }
                Some(EventKind::Output) => {
                    self.require_resume_acknowledged()?;
                    let bytes = decode_base64(&event["data"])?;
                    append_progress_transcript(&mut progress_stdout, &bytes);
                    if launched && let Some(progress) = context.progress.as_deref_mut() {
                        progress.update(&progress_stdout, &[]);
                    }
                    if context.show_output
                        && output_error.is_none()
                        && let Err(error) = output.write_all(&bytes).and_then(|()| output.flush())
                    {
                        output_error = Some(format!("cannot write agent output: {error}"));
                    }
                }
                Some(EventKind::ExecutionEnded) => {
                    self.require_resume_acknowledged()?;
                    execution_ended = true;
                    if let Some(session) = context.measurements.as_deref_mut() {
                        if !self.measurement_active {
                            return Err(
                                "isolated execution ended without an active measured target".into(),
                            );
                        }
                        for event in [
                            crate::collectors::LifecycleEvent::AgentExecuteEnd,
                            crate::collectors::LifecycleEvent::AgentExited,
                        ] {
                            if let Err(error) = session.event(event) {
                                collector_errors.push(error);
                            }
                        }
                        self.measurement_active = false;
                    }
                    // The agent has ended. Collector settlement is separate
                    // from the guest execution budget and may take minutes;
                    // allow bounded result transport after it completes.
                    deadline = post_settlement_response_deadline(Instant::now());
                }
                Some(EventKind::Completed) => {
                    self.require_resume_acknowledged()?;
                    if preparation_failed {
                        return Err("isolated preparation failed before shared launch; inspect private task artifacts".into());
                    }
                    if context.launch.is_some() && !launched {
                        return Err("isolated execution omitted shared launch readiness".into());
                    }
                    #[cfg(target_os = "linux")]
                    self.settle_supervisor_collector(
                        Instant::now() + supervisor_settlement_budget(),
                    );
                    let mut result = self.completed_execution(context, &event)?;
                    result.collector_errors.extend(collector_errors);
                    result.output_error = output_error;
                    return Ok(result);
                }
                _ => return Err("unexpected isolated execution event".into()),
            }
        }
    }

    fn resume_measured_target(
        &mut self,
        context: &mut ExecutionContext<'_>,
        event: &Value,
        deadline: Instant,
    ) -> Result<(), String> {
        let mut verified_target = None;
        self.resume_target = None;
        if context.launch.is_some() {
            let target = &event["target"];
            let valid_hex = |value: &Value| {
                value.as_str().is_some_and(|text| {
                    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            };
            if !valid_hex(&target["container_id"])
                || !valid_hex(&target["exec_id"])
                || !target["namespace_pid"]
                    .as_u64()
                    .is_some_and(|pid| pid > 1 && pid <= u32::MAX as u64)
                || !matches!(
                    target["pid_scope"].as_str(),
                    Some("docker-daemon-host" | "container-namespace")
                )
            {
                let error = "isolated launch gate returned invalid stopped-target identity";
                if let Some(session) = context.measurements.as_deref_mut() {
                    write_launch_gate_failure(session, error, "target-identity")?;
                }
                return Err(error.into());
            }
        }
        if let Some(session) = context.measurements.as_deref_mut() {
            use crate::collectors::LifecycleEvent as Event;
            if self.measurement_active {
                return Err("isolated execution returned a second measurement target".into());
            }
            let (target, target_sha256) =
                match attach_target_before_launch(context.launch, context.collector_ready, || {
                    let target = match verify_stopped_target_until(
                        &event["target"],
                        deadline,
                        super::target::verify,
                    ) {
                        Ok(target) => target,
                        Err(error) => {
                            write_target_verification_failure(session, &error)?;
                            return Err(error);
                        }
                    };
                    let target_evidence = json!({
                        "schema_version":1,"scope":"verified-local-isolated-process-tree",
                        "host_pid":target.pid,"namespace_pid":target.namespace_pid,
                        "start_time_ticks":target.start_time_ticks,"cgroup":target.cgroup,
                        "cgroup_membership":"preserved"
                    });
                    let target_sha256 = target_evidence_digest(&target_evidence)?;
                    crate::measurements::write_json(
                        &session.dir.join("execution-target.json"),
                        &target_evidence,
                    )?;
                    session.verify_apparmor_launch(target.pid)?;
                    if let Err(error) = attach_stopped_target_until(deadline, || {
                        session.attach_isolated_pid(target.pid, target.start_time_ticks)
                    }) {
                        session.event(Event::AgentAttachFailed)?;
                        return Err(error);
                    }
                    write_cohort_release_receipt(session, &target_sha256, "collector_attached")?;
                    Ok((target, target_sha256))
                }) {
                    Ok(target) => target,
                    Err(error) => {
                        write_launch_gate_failure(session, &error, "target-attachment")?;
                        return Err(error);
                    }
                };
            self.resume_target = Some(target);
            verified_target = Some(target_sha256);
        } else if let Some(launch) = context.launch {
            launch.ready()?;
            if let Some(collector_ready) = context.collector_ready {
                collector_ready.arm()?;
            }
        }
        if let Some(session) = context.measurements.as_deref_mut() {
            use crate::collectors::LifecycleEvent as Event;
            let phase_end = Event::PhaseEnd(crate::collectors::LifecyclePhase::AgentPreparation);
            if let Err(error) = session.event(phase_end) {
                write_launch_gate_failure(session, &error, "lifecycle")?;
                return Err(error);
            }
            self.preparation_active = false;
            for event in [Event::MeasurementsReady, Event::AgentSpawn] {
                if let Err(error) = session.event(event) {
                    write_launch_gate_failure(session, &error, "lifecycle")?;
                    return Err(error);
                }
            }
        }
        // The target remains stopped through collector binding. Resume is the
        // final common release: every admitted peer now has an equivalent
        // verified target and a bound collector set. Capture activation waits
        // for the workload-owned effective-release acknowledgement below.
        if let Some(collector_ready) = context.collector_ready
            && let Err(error) = collector_ready.ready()
        {
            if let Some(session) = context.measurements.as_deref_mut() {
                write_launch_gate_failure(session, &error, "collector-release")?;
            }
            return Err(error);
        }
        if let (Some(session), Some(target_sha256)) = (
            context.measurements.as_deref_mut(),
            verified_target.as_ref(),
        ) {
            write_cohort_release_receipt(session, target_sha256, "collector_released")?;
        }
        if let Some(session) = context.measurements.as_deref() {
            session.release_replay_observer();
        }
        if let Err(error) = self.controller.send(
            &Request::Resume {
                exec_id: &event["target"]["exec_id"],
            }
            .value()?,
            deadline,
        ) {
            if let Some(session) = context.measurements.as_deref_mut() {
                write_launch_gate_failure(session, &error, "resume-dispatch")?;
            }
            return Err(error);
        }
        if let (Some(session), Some(target_sha256)) = (
            context.measurements.as_deref_mut(),
            verified_target.as_ref(),
        ) {
            write_cohort_release_receipt(session, target_sha256, "resume_sent")?;
        }
        self.resume_ack_deadline = Some(effective_resume_deadline(
            Instant::now(),
            deadline,
            context.config.concurrency,
        ));
        self.resume_exec_id = Some(event["target"]["exec_id"].clone());
        self.resume_target_sha256 = verified_target;
        Ok(())
    }

    fn require_resume_acknowledged(&self) -> Result<(), String> {
        if self.resume_ack_deadline.is_some() {
            return Err(
                "isolated target emitted execution data before effective resume acknowledgement"
                    .into(),
            );
        }
        Ok(())
    }

    fn verify_effective_resume(
        &mut self,
        context: &mut ExecutionContext<'_>,
        event: &Value,
    ) -> Result<(), String> {
        self.verify_effective_resume_with(
            context,
            event,
            super::target::verify_resumed,
            crate::interruption::requested,
        )
    }

    fn activate_measured_target(
        &mut self,
        context: &mut ExecutionContext<'_>,
        event: &Value,
        deadline: Instant,
    ) -> Result<(), String> {
        let expected = self
            .resume_exec_id
            .as_ref()
            .ok_or("isolated execution accepted collector activation without a pending target")?;
        if event["exec_id"] != *expected {
            return Err(
                "isolated execution accepted collector activation for a different target".into(),
            );
        }
        if let Some(session) = context.measurements.as_deref_mut() {
            let target = self
                .resume_target
                .as_ref()
                .ok_or("isolated execution lost its verified target before collector activation")?;
            session.activate_isolated_collectors(target.pid, target.start_time_ticks)?;
            if let Some(target_sha256) = self.resume_target_sha256.as_ref() {
                write_cohort_release_receipt(session, target_sha256, "collector_activated")?;
            }
        }
        self.controller
            .send(&Request::Activate { exec_id: expected }.value()?, deadline)?;
        Ok(())
    }

    fn verify_effective_resume_with(
        &mut self,
        context: &mut ExecutionContext<'_>,
        event: &Value,
        verify: impl Fn(&super::target::LocalTarget) -> Result<(), String>,
        interrupted: impl Fn() -> bool,
    ) -> Result<(), String> {
        let expected = self
            .resume_exec_id
            .as_ref()
            .ok_or("isolated execution accepted release without a pending target")?;
        if event["exec_id"] != *expected {
            return Err("isolated execution accepted release for a different target".into());
        }
        let deadline = self
            .resume_ack_deadline
            .ok_or("isolated execution accepted release without a pending deadline")?;
        if let Some(target) = self.resume_target.as_ref() {
            loop {
                match verify(target) {
                    Ok(()) => break,
                    Err(_) if interrupted() => {
                        return Err("ASB interruption requested controlled workload cleanup".into());
                    }
                    Err(_error) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        // The activation acknowledgement proves the workload released the
        // inner application gate after host collectors were armed.
        if let Some(session) = context.measurements.as_deref_mut() {
            use crate::collectors::LifecycleEvent as Event;
            session.mark_isolated_post_resume();
            session.event(Event::AgentExecuteBegin)?;
            self.measurement_active = true;
            session.event(Event::AgentStarted)?;
        }
        self.resume_exec_id.take();
        self.resume_ack_deadline.take();
        self.resume_target.take();
        if let (Some(session), Some(target_sha256)) = (
            context.measurements.as_deref_mut(),
            self.resume_target_sha256.take(),
        ) {
            write_cohort_release_receipt(session, &target_sha256, "resume_acknowledged")?;
        }
        Ok(())
    }

    fn completed_execution(
        &mut self,
        context: &mut ExecutionContext<'_>,
        event: &Value,
    ) -> Result<ExecutionResult, String> {
        if self.measurement_active {
            return Err("isolated execution omitted its completion boundary".into());
        }
        let completed = CompletedExecution::decode_with_artifacts(
            event,
            self.process_lifetime,
            Some(&self.artifacts.join("guest-artifacts")),
        )?;
        let collector_errors = context
            .measurements
            .as_deref_mut()
            .and_then(|session| {
                session
                    .import_execution_namespace_state(&completed.metadata().namespace_collectors)
                    .err()
            })
            .into_iter()
            .collect();
        let mut result = completed.into_execution()?;
        if self.snapshot && context.tool_tape_cassette.is_some() && !context.tool_replay {
            let archive = self.artifacts.join("snapshot-streams.tar");
            if !archive.is_file() {
                return Err("snapshot stream archive is missing from controller artifacts".into());
            }
            result.metadata.snapshot_artifact = Some(archive);
        }
        result.collector_errors = collector_errors;
        Ok(result)
    }

    fn settle_execution(
        &mut self,
        context: &mut ExecutionContext<'_>,
        mut result: Result<ExecutionResult, String>,
    ) -> Result<ExecutionResult, String> {
        if let Err(error) = &result {
            abort_launch_boundaries(context, error);
            self.controller.request_cancel();
            #[cfg(target_os = "linux")]
            self.settle_supervisor_collector(Instant::now());
        }
        #[cfg(target_os = "linux")]
        if result.is_ok() {
            self.settle_supervisor_collector(Instant::now() + supervisor_settlement_budget());
        }
        #[cfg(target_os = "linux")]
        if self.supervisor_observation.is_none()
            && let Some(status) = self.supervisor_diagnostic
        {
            self.supervisor_observation = Some(json!({"status":"unavailable", "reason":status}));
        }
        #[cfg(target_os = "linux")]
        if let (Some(observation), Some(session)) = (
            self.supervisor_observation.take(),
            context.measurements.as_deref_mut(),
        ) {
            let mut observation = observation;
            if observation.get("schema_version").is_some() {
                observation["controller_attempt"] = json!(self.invocation.identity.attempt_id);
            }
            session.supervisor_observation = Some(observation);
        }
        #[cfg(target_os = "linux")]
        if let Some(session) = context.measurements.as_deref_mut() {
            self.transfer_supervisor_stream(session);
        }
        if result.is_err() && self.preparation_active {
            self.preparation_active = false;
            if let Some(session) = context.measurements.as_deref_mut() {
                let _ = session.event(crate::collectors::LifecycleEvent::PhaseFailed(
                    crate::collectors::LifecyclePhase::AgentPreparation,
                ));
            }
        }
        if result.is_err() && self.measurement_active {
            self.measurement_active = false;
            if let Some(session) = context.measurements.as_deref_mut() {
                let _ = session.event(crate::collectors::LifecycleEvent::AgentExecuteEnd);
                let _ = session.event(crate::collectors::LifecycleEvent::AgentWaitFailed);
            }
        }
        if let Err(error) = &mut result
            && let Err(cleanup) = self.cancel()
        {
            error.push_str(&format!(
                "; workload cancellation cleanup failed: {cleanup}"
            ));
        }
        result
    }
}

fn write_cohort_release_receipt(
    session: &crate::measurements::Session,
    target_sha256: &str,
    stage: &'static str,
) -> Result<(), String> {
    crate::measurements::write_json(
        &session.dir.join(format!("cohort-{stage}.json")),
        &json!({
            "schema_version": 1,
            "kind": "cohort_release",
            "stage": stage,
            "scope": "verified-local-isolated-process-tree",
            "execution_target_sha256": target_sha256,
        }),
    )
}

fn target_evidence_digest(target: &Value) -> Result<String, String> {
    crate::evidence::json_bytes(target).map(|bytes| crate::cassette::digest(&bytes))
}

/// Stable, non-sensitive classification for a stopped-target observation.
/// Never persist the verifier's text: it may contain an implementation detail
/// while the category is sufficient to repair admission behavior.
fn target_verification_code(error: &str) -> &'static str {
    match error {
        "isolated target is not proven to belong to this host; remote Docker measurement is not supported"
        | "isolated target driver identity is invalid"
        | "isolated measurement target has invalid identity fields" => "host-identity",
        "isolated target lacks namespace PID evidence"
        | "isolated target has invalid namespace PID evidence"
        | "invalid isolated process start time"
        | "isolated target is stale, not stopped, or does not match this host PID namespace" => {
            "namespace-identity"
        }
        "isolated measurement requires identifiable cgroup-v2 membership"
        | "isolated target does not match its owned container cgroup or changed during verification"
        | "isolated driver does not belong to its owned container" => "container-cgroup",
        "isolated target candidate scan exceeded its deadline"
        | "isolated target candidate scan exceeded its bound"
        | "isolated target process tree exceeds its bound"
        | "isolated target task list is invalid"
        | "isolated target children list is invalid"
        | "isolated stopped target identity is ambiguous"
        | "cannot identify the stopped agent under its owned driver"
        | "isolated driver changed during target resolution" => "candidate-resolution",
        _ => "other",
    }
}

/// Stable, non-sensitive classification for any shared launch-gate rejection.
/// This covers the wire-identity check which precedes target verification and
/// admission failures raised while binding the collector set.
fn launch_gate_failure_code(error: &str) -> &'static str {
    match error {
        "isolated launch gate returned invalid stopped-target identity" => {
            "invalid-target-identity"
        }
        "shared launch preparation deadline exceeded"
        | "replica failed before shared launch readiness" => "shared-readiness",
        _ => target_verification_code(error),
    }
}

fn write_target_verification_failure(
    session: &crate::measurements::Session,
    error: &str,
) -> Result<(), String> {
    crate::measurements::write_json(
        &session.dir.join("target-verification-failure.json"),
        &json!({
            "schema_version": 1,
            "scope": "isolated-target-verification-failure-v1",
            "failure_code": target_verification_code(error),
        }),
    )
}

fn write_launch_gate_failure(
    session: &crate::measurements::Session,
    error: &str,
    stage: &'static str,
) -> Result<(), String> {
    crate::measurements::write_json(
        &session.dir.join("launch-gate-failure.json"),
        &json!({
            "schema_version": 1,
            "scope": "isolated-launch-gate-failure-v1",
            "failure_code": launch_gate_failure_code(error),
            "stage": stage,
        }),
    )
}

fn abort_launch_boundaries(context: &ExecutionContext<'_>, error: &str) {
    // Controller errors are already bounded protocol diagnostics. Keep a
    // finite summary for peers without carrying an unbounded failure through
    // the shared batch state.
    let mut end = error.len().min(512);
    while end > 0 && !error.is_char_boundary(end) {
        end -= 1;
    }
    let reason = format!(
        "replica failed before shared launch readiness: {}",
        &error[..end]
    );
    if let Some(launch) = context.launch {
        launch.abort_with_reason(&reason);
    }
    if let Some(collector_ready) = context.collector_ready {
        collector_ready.abort_with_reason(&reason);
    }
}

/// Installation preparation is complete before protocol execution begins.
/// This is private data, never a CLI/configuration bypass for prefetch checks.
struct PreparedBootstrap {
    binary: PathBuf,
    tools_root: PathBuf,
    installation: crate::install::GuestBootstrap,
}

impl PreparedBootstrap {
    fn prepare(context: &ExecutionContext<'_>) -> Result<Self, String> {
        let binary = runtime_binary()?;
        let tools_root =
            crate::project::resolve(context.project_root, &context.project_config.tools_dir);
        let installation = crate::install::guest_bootstrap(
            &context.config.agent,
            context.project_root,
            &tools_root,
            context.replay,
        )
        .map_err(|error| {
            format!("cannot prepare selected agent installation artifacts: {error}")
        })?;
        Ok(Self {
            binary,
            tools_root,
            installation,
        })
    }
}

fn runtime_binary() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("ASB_GUEST_BINARY") {
        return Ok(PathBuf::from(path));
    }
    // Pin the actual running executable, even if an update atomically replaces
    // its pathname while the SDK prepares the task. Numeric PID is essential:
    // /proc/self/exe would refer to the Python controller when it reads it.
    #[cfg(target_os = "linux")]
    return Ok(PathBuf::from(format!("/proc/{}/exe", std::process::id())));
    #[cfg(not(target_os = "linux"))]
    std::env::current_exe().map_err(|_| "cannot find portable ASB runtime".into())
}

impl WorkloadSession for Session {
    fn prepare_snapshot_replay(&self) -> Result<(), String> {
        if self.snapshot {
            Ok(())
        } else {
            Err("the workload session did not provision a snapshot replay backend".into())
        }
    }

    fn uses_isolated_guest(&self) -> bool {
        true
    }

    fn initial_material_sha256(&self) -> Result<String, String> {
        self.initial_material
            .clone()
            .map(|material| material.primary)
    }
    fn legacy_initial_material_sha256(&self) -> Result<Option<String>, String> {
        self.initial_material
            .clone()
            .map(|material| material.legacy)
    }
    fn cancel_prepared(&mut self) -> Result<(), String> {
        self.cancel().map(|_| ())
    }
    fn effective_budgets(&self) -> crate::planning::EffectiveBudgets {
        crate::planning::EffectiveBudgets {
            environment_preparation_seconds: Some(self.preparation_seconds),
            agent_preparation_seconds: None,
            execution_seconds: Some(self.agent_timeout.as_secs_f64()),
            evaluation_seconds: Some(self.evaluation_seconds),
            task_default_execution_seconds: Some(self.task_default_execution_seconds),
        }
    }
    fn checkpoint_evidence(&self) -> Vec<PathBuf> {
        vec![self.artifacts.clone()]
    }
    fn finish(&mut self) -> Result<ResourceSettlement, String> {
        if let Some(settlement) = &self.settlement {
            return Ok(settlement.clone());
        }
        let Some(_grade) = self.completed_grade.take() else {
            self.cancel()?;
            return self
                .settlement
                .clone()
                .ok_or("workload settlement was not confirmed".into());
        };
        self.cleanup_attempted = true;
        match self.controller.finish(CANCELLATION_TIMEOUT) {
            Ok(settlement) => {
                self.settlement = Some(settlement.clone());
                Ok(settlement)
            }
            Err(error) => match self.cancel() {
                Ok(disposition) => {
                    let settlement = ResourceSettlement {
                        disposition,
                        diagnostic: Some(error),
                    };
                    self.settlement = Some(settlement.clone());
                    Ok(settlement)
                }
                Err(cleanup) => Err(format!(
                    "{error}; workload cancellation cleanup failed: {cleanup}"
                )),
            },
        }
    }
    fn finish_ignored_evaluation(&mut self) -> Result<ResourceSettlement, String> {
        if let Some(settlement) = &self.settlement {
            return Ok(settlement.clone());
        }
        self.cleanup_attempted = true;
        let settlement = self.controller.finish(CANCELLATION_TIMEOUT)?;
        self.settlement = Some(settlement.clone());
        Ok(settlement)
    }
    fn invocation(&self) -> &TaskInvocation {
        &self.invocation
    }
    fn evaluation_kind(&self) -> super::KnownEvaluationKind {
        super::KnownEvaluationKind::UpstreamHarness
    }
    fn baseline_passed(&self) -> Option<bool> {
        None
    }
    fn baseline_evidence(&self) -> BaselineEvidence {
        self.baseline.clone()
    }
    fn execute(
        &mut self,
        context: &mut ExecutionContext<'_>,
        output: &mut dyn std::io::Write,
    ) -> Option<Result<ExecutionResult, String>> {
        let result = self.run(context, output);
        Some(self.settle_execution(context, result))
    }
    fn evaluate(&mut self, _response: &str) -> Result<Evaluation, String> {
        self.completed_grade = None;
        let event = self.controller.request(
            Request::Evaluate {
                timeout: self.evaluation_seconds,
            }
            .value()?,
            EventKind::Evaluated,
            Duration::from_secs(self.evaluation_seconds) + EVALUATION_PROTOCOL_ALLOWANCE,
        )?;
        let grade = CompletedGrade::decode(&event, &self.invocation.identity)?;
        let evaluation = grade.evaluation();
        self.completed_grade = Some(grade);
        Ok(evaluation)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Preparation can succeed before provider/proxy setup fails. Those
        // callers never reach execute/finish; still give the owner its full
        // bounded teardown budget instead of the controller's kill fallback.
        // Explicit paths report failures; Drop cannot replace a caller error.
        if !self.cleanup_attempted {
            let _ = self.cancel();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/remote.rs"]
mod coverage_tests;

#[cfg(test)]
#[path = "../../tests/unit/remote_execution.rs"]
mod execution_tests;

#[cfg(test)]
mod tests {
    use crate::workloads::session::LaunchReadiness;

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_marker_socket_failure_does_not_block_replay() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let called = AtomicBool::new(false);
        let pair = super::optional_marker_transport(false, || {
            called.store(true, Ordering::Relaxed);
            Err(std::io::Error::other("unexpected call"))
        });
        assert!(pair.0.is_none() && pair.1.is_none());
        assert!(!called.load(Ordering::Relaxed));
        let pair = super::optional_marker_transport(true, || {
            Err(std::io::Error::from_raw_os_error(libc::EMFILE))
        });
        assert!(pair.0.is_none() && pair.1.is_none());
        let pair = super::optional_marker_transport(true, std::os::unix::net::UnixStream::pair);
        assert!(pair.0.is_some() && pair.1.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Operates only on descriptors owned by this opt-in fixture.
    fn real_controller_supervisor_marker_collectors_guest_fixture() {
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::process::CommandExt;
        use std::time::{Duration, Instant};

        let Some(root) = std::env::var_os("ASB_CONTROLLER_MARKER_FIXTURE") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let project = std::env::var_os("ASB_CONTROLLER_MARKER_PROJECT")
            .map(std::path::PathBuf::from)
            .expect("fixture project must be set");
        assert!(root.is_absolute() && project.is_absolute());
        std::fs::create_dir(&root).expect("fixture output must be new");
        let source = root.join("marker.c");
        let marker = root.join("marker.so");
        std::fs::write(
            &source,
            include_bytes!("../../assets/benchmarks/asb_replay_kernel_marker.c"),
        )
        .unwrap();
        let compiled = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&marker)
            .arg(&source)
            .status()
            .expect("marker fixture compiler must start");
        assert!(compiled.success());
        let target = root.join("target.py");
        std::fs::write(
            &target,
            include_bytes!("../../tests/fixtures/snapshot_controller_marker_target.py"),
        )
        .unwrap();

        let mut command = super::ControllerCommand::new("python3").unwrap();
        command.arg("-u").arg(&target).arg(&marker);
        let (parent, child) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd = child.as_raw_fd();
        command.env(
            crate::process_gate::CONTROLLER_MARKER_FD,
            crate::process_gate::marker_channel_environment(child.as_fd()).unwrap(),
        );
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut controller = super::Controller::spawn(&mut command).unwrap();
        drop(child);
        let event = controller
            .receive(Instant::now() + Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            super::EventKind::of(&event),
            Some(super::EventKind::SnapshotSupervisor)
        );
        let descriptor = crate::measurements::marker_descriptor::receive_until(
            parent.as_fd(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(descriptor.as_raw_fd(), &mut stat) }, 0);
        assert_eq!(event["device"].as_u64(), Some(stat.st_dev));
        assert_eq!(event["inode"].as_u64(), Some(stat.st_ino));
        let invalid_capture = root.join("invalid-capture");
        std::fs::create_dir(&invalid_capture).unwrap();
        let invalid_owner = std::sync::Arc::new(
            crate::output_lock::OutputLock::acquire_retained(
                &invalid_capture.join(".owner.lock"),
                "fixture capture is owned",
            )
            .unwrap(),
        );
        let invalid = std::fs::File::open("/dev/null").unwrap();
        let started = Instant::now();
        assert!(
            super::SupervisorCollector::start(
                &project,
                &invalid_capture,
                invalid_owner,
                &event,
                started + Duration::from_secs(3),
                Some(invalid.as_fd()),
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        let cancelled_capture = root.join("cancelled-capture");
        std::fs::create_dir(&cancelled_capture).unwrap();
        let cancelled_owner = std::sync::Arc::new(
            crate::output_lock::OutputLock::acquire_retained(
                &cancelled_capture.join(".owner.lock"),
                "fixture capture is owned",
            )
            .unwrap(),
        );
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        crate::interruption::request_from_for_test(cancel);
        let started = Instant::now();
        let cancelled = super::SupervisorCollector::start(
            &project,
            &cancelled_capture,
            cancelled_owner,
            &event,
            started + Duration::from_secs(3),
            Some(descriptor.as_fd()),
        );
        crate::interruption::clear_for_test();
        assert!(cancelled.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
        let capture = root.join("capture");
        std::fs::create_dir(&capture).unwrap();
        // The window below is a synthetic fixture interval, not an agent turn.
        let report = root.join("report-fixture");
        let measurements = report.join("sweep-results/000-one/measurements");
        std::fs::create_dir_all(&measurements).unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&measurements, &[], None).unwrap();
        session.mark_isolated_post_resume();
        session
            .event(crate::collectors::LifecycleEvent::AgentExecuteBegin)
            .unwrap();
        let turn_start = crate::measurements::monotonic_ns().unwrap();
        let owner = std::sync::Arc::new(
            crate::output_lock::OutputLock::acquire_retained(
                &capture.join(".owner.lock"),
                "fixture capture is owned",
            )
            .unwrap(),
        );
        let mut collector = super::SupervisorCollector::start(
            &project,
            &capture,
            owner,
            &event,
            Instant::now() + Duration::from_secs(120),
            Some(descriptor.as_fd()),
        )
        .expect("both supervisor marker collectors must attach");
        assert!(
            controller
                .send_optional(
                    &super::Request::SupervisorAck {
                        token: event["token"].as_str().unwrap(),
                        status: "ready",
                    }
                    .value()
                    .unwrap()
                )
                .unwrap()
        );
        let completed = controller
            .receive(Instant::now() + Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            super::EventKind::of(&completed),
            Some(super::EventKind::Completed)
        );
        let turn_end = crate::measurements::monotonic_ns().unwrap();
        session
            .event(crate::collectors::LifecycleEvent::AgentExecuteEnd)
            .unwrap();
        let settlement_started = Instant::now();
        assert_eq!(
            collector.settle(settlement_started + Duration::from_secs(30)),
            "settled-unqualified"
        );
        assert!(settlement_started.elapsed() < Duration::from_secs(30));
        let observations = collector
            .observation
            .as_ref()
            .expect("settled supervisor must hand off its bounded observation");
        assert_eq!(observations["schema_version"], 2);
        for name in ["apparmor", "landlock"] {
            assert_eq!(
                observations["collectors"][name]["status"], "observed",
                "{name} settlement must be available"
            );
            assert_eq!(
                observations["collectors"][name]["quality"],
                "unqualified-live-attach"
            );
            let markers = observations["collectors"][name]["markers"]
                .as_array()
                .unwrap();
            assert_eq!(markers.len(), 2);
            let events = observations["collectors"][name]["events"]
                .as_array()
                .unwrap();
            assert!(!events.is_empty());
            assert!(events.iter().all(|event| event.get("path").is_none()));
        }
        let clock = crate::measurements::turns::current_monotonic_clock_evidence().unwrap();
        let boundaries = crate::measurements::turns::Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: crate::measurements::turns::clock_domain().unwrap(),
            kernel_monotonic_offset_seconds: Some(clock.offset_seconds),
            kernel_monotonic_offset_nanos: Some(clock.offset_nanos),
            kernel_monotonic_boot_domain: Some(clock.boot_domain),
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 1,
            total_turns: 1,
            turns: vec![crate::measurements::turns::Turn {
                index: 1,
                start_ns: turn_start,
                end_ns: turn_end,
                tool_calls: None,
            }],
        };
        {
            let state = session.state::<crate::measurements::turns::State>();
            let mut state = state.borrow_mut();
            state.sessions = Some(crate::measurements::turns::SessionTimeline::pi_root(
                &boundaries,
            ));
            state.boundaries = Some(boundaries);
        }
        session.supervisor_stream = Some(collector.stream.take().expect("sealed stream handoff"));
        session.supervisor_stream_target = Some(collector.target);
        let mut measurement = crate::measurements::publication_tests::fixture_measurement();
        measurement.agent = "pi";
        measurement.workload = "bug-fix";
        measurement.steps = Some(1);
        measurement.replica_index = None;
        session
            .finish(measurement)
            .expect("publish synthetic measurement");
        let run: serde_json::Value =
            serde_json::from_slice(&std::fs::read(measurements.join("run.json")).unwrap()).unwrap();
        for name in ["apparmor", "landlock"] {
            let summary = &run["supervisor_temporal_observations"][name];
            assert_eq!(summary["status"], "temporal-observation");
            assert!(summary["observed"].as_u64().unwrap() > 0);
            assert_eq!(summary["capture_quality"]["live_attach"], true);
            assert_eq!(summary["capture_quality"]["reader_drained"], false);
            assert!(summary["by_session_turn"].as_array().unwrap().iter().any(
                |turn| turn["session"] == 1
                    && turn["turn"] == 1
                    && turn["events"].as_u64().is_some_and(|count| count > 0)
            ));
        }
        std::fs::write(
            report.join("one.toml"),
            "agent='pi'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        std::fs::write(report.join("sweep.toml"), "configs=['one.toml']\n").unwrap();
        crate::compare::run(report.join("sweep.toml").to_str().unwrap(), &mut Vec::new())
            .expect("generate synthetic fixture report");
        let html = std::fs::read_to_string(
            report.join("results/sweep-comparison/landlock-analysis-report.html"),
        )
        .unwrap();
        for label in ["AppArmor supervisor", "Landlock supervisor"] {
            assert!(html.contains(&format!(
                "{label} observed session timing (recorded, unverified)"
            )));
        }
        assert!(html.contains("do not establish causal ownership"));
        controller.finish(Duration::from_secs(15)).unwrap();

        let pid = event["pid"].as_u64().unwrap();
        let directory = capture
            .join("supervisor-collectors")
            .join(format!("pid-{pid}"));
        let mut common_generation = None;
        for (name, kind, versions) in [
            ("apparmor", 7u16, &[24u16, 25, 26][..]),
            ("landlock", 6u16, &[7u16][..]),
        ] {
            let raw = std::fs::read(
                directory
                    .join("measurements")
                    .join(format!("{name}.stdout")),
            )
            .unwrap();
            let mut offset = 0;
            let mut phases = Vec::new();
            let mut generation = None;
            while offset < raw.len() {
                assert!(raw.len() - offset >= 32, "truncated {name} frame");
                let header = &raw[offset..];
                let u16_at = |n| u16::from_le_bytes(header[n..n + 2].try_into().unwrap());
                let u32_at = |n| u32::from_le_bytes(header[n..n + 4].try_into().unwrap());
                let u64_at = |n| u64::from_le_bytes(header[n..n + 8].try_into().unwrap());
                let length = u32_at(8) as usize;
                assert_eq!(u32_at(0), 0x4153_4c4c);
                assert!(length >= 32 && offset + length <= raw.len());
                if u16_at(6) == kind {
                    assert!(versions.contains(&u16_at(4)));
                    assert_eq!(length, 112);
                    assert_eq!(
                        (u64_at(40), u64_at(48), u64_at(56), u64_at(64)),
                        (42, 43, 0, 7)
                    );
                    assert_eq!((u32_at(104), u32_at(108)), (pid as u32, pid as u32));
                    assert_ne!(u64_at(80), 0);
                    assert_eq!(u64_at(80), u64_at(88));
                    if let Some(previous) = generation {
                        assert_eq!(previous, u64_at(80));
                    }
                    generation = Some(u64_at(80));
                    phases.push(u64_at(72));
                }
                offset += length;
            }
            assert_eq!(phases, [1, 2], "{name} must observe the exact marker pair");
            let generation = generation.unwrap();
            if let Some(previous) = common_generation {
                assert_eq!(previous, generation, "collector generations must agree");
            }
            common_generation = Some(generation);
            let page_dir = directory.join("measurements").join(if name == "apparmor" {
                "apparmor-event-details"
            } else {
                "landlock-hook-details"
            });
            let mut matching_hook = false;
            for entry in std::fs::read_dir(page_dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().and_then(|value| value.to_str()) != Some("json") {
                    continue;
                }
                let page: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
                for event in page["events"].as_array().unwrap() {
                    if event["actor"]["pid"].as_u64() == Some(pid)
                        && event["actor"]["tid"].as_u64() == Some(pid)
                        && event["actor"]["process_start_boottime_ns"].as_u64() == Some(generation)
                        && event["actor"]["start_boottime_ns"].as_u64() == Some(generation)
                        && (event["hook"] == "file_open" || event["dispatcher"] == "file_open")
                    {
                        matching_hook = true;
                    }
                }
            }
            assert!(
                matching_hook,
                "{name} must observe file_open for the exact marker task"
            );
        }
        println!(
            "fixture capture: {} (live attach unqualified; no causal claim)",
            capture.display()
        );
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)] // Pin only the current test process for the fixture.
    pub(super) fn supervisor_fixture(script: &str) -> super::SupervisorCollector {
        use std::os::fd::FromRawFd;
        use std::process::Stdio;

        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch.arg("-u").arg("-c").arg(script);
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        let input = gate.take_stdin();
        gate.resume().unwrap();
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) as i32 };
        assert!(fd >= 0);
        super::SupervisorCollector {
            gate,
            input,
            marker_input: None,
            _pidfd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            owner: None,
            target: crate::measurements::ProcessIdentity::read(std::process::id()).unwrap(),
            spool_limit: 1024 * 1024,
            observation: None,
            stream: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_spool_descriptor_must_fit_admitted_bound() {
        use std::io::Write;
        use std::os::fd::AsFd;
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = crate::measurements::marker_descriptor::disk_section_stream_until(
            &directory,
            8,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            |output| {
                output
                    .write_all(b"abcdefgh")
                    .map_err(|error| error.to_string())
            },
        )
        .unwrap();
        assert!(super::valid_supervisor_spool(file.as_fd(), 8));
        assert!(!super::valid_supervisor_spool(file.as_fd(), 7));
        assert!(!super::valid_supervisor_spool(file.as_fd(), 0));
        assert!(!super::valid_supervisor_spool(file.as_fd(), u64::MAX));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_collector_settlement_waits_for_eof_and_bounds_stalls() {
        let mut cooperative = supervisor_fixture("import sys; sys.stdin.buffer.read()");
        assert_eq!(
            cooperative.settle(std::time::Instant::now() + std::time::Duration::from_secs(8)),
            "settled-unqualified"
        );
        let mut stalled =
            supervisor_fixture("import sys,time; sys.stdin.buffer.read(); time.sleep(60)");
        assert_eq!(
            stalled.settle(std::time::Instant::now() + std::time::Duration::from_millis(100)),
            "unavailable-settlement-timeout"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_supervisor_pre_admission_stall_releases_permit() {
        if std::env::var_os("ASB_TEST_PRE_ADMISSION_STALL_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "workloads::remote::tests::managed_supervisor_pre_admission_stall_releases_permit",
                ])
                .env("ASB_TEST_PRE_ADMISSION_STALL_CHILD", "1")
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "supervisor fixture failed: {status}");
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("supervisor fixture did not exit");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let mut stalled =
            supervisor_fixture("import sys,time; sys.stdin.buffer.read(); time.sleep(60)");
        let (receiver, _sender) = std::os::unix::net::UnixStream::pair().unwrap();
        stalled.marker_input = Some(receiver);
        assert_eq!(
            stalled.settle(std::time::Instant::now() + std::time::Duration::from_millis(100)),
            "unavailable-settlement-timeout"
        );
        assert!(stalled.observation.is_none());
        assert!(crate::measurements::supervisor_stream::StreamPermit::try_acquire().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_supervisor_retains_receipt_when_stream_build_stalls() {
        use std::os::fd::AsFd;
        if std::env::var_os("ASB_TEST_STALLED_SUPERVISOR_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "workloads::remote::tests::managed_supervisor_retains_receipt_when_stream_build_stalls",
                ])
                .env("ASB_TEST_STALLED_SUPERVISOR_CHILD", "1")
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "stalled supervisor child failed: {status}"
                    );
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("stalled supervisor child did not exit");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let mut stalled =
            supervisor_fixture("import sys,time; sys.stdin.buffer.read(); time.sleep(60)");
        let (receiver, sender) = std::os::unix::net::UnixStream::pair().unwrap();
        let target = stalled.target;
        let receipt = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified",
            "target":{"pid":target.pid,"start_time_ticks":target.start_time_ticks},
            "collectors":{"apparmor":{"status":"unavailable"},"landlock":{"status":"unavailable"}}});
        let bytes = serde_json::to_vec(&receipt).unwrap();
        let snapshot =
            crate::measurements::marker_descriptor::sealed_snapshot(&bytes, 8192).unwrap();
        crate::measurements::marker_descriptor::send_snapshot_until(
            sender.as_fd(),
            snapshot.as_fd(),
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            8192,
        )
        .unwrap();
        stalled.marker_input = Some(receiver);
        let started = std::time::Instant::now();
        assert_eq!(
            stalled.settle(started + std::time::Duration::from_millis(100)),
            "unavailable-settlement-timeout"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(stalled.observation, Some(receipt));
        assert!(stalled.stream.is_none());
        assert!(crate::measurements::supervisor_stream::StreamPermit::try_acquire().is_none());
        use std::io::Read;
        let mut admission = [0];
        (&sender).read_exact(&mut admission).unwrap();
        assert_eq!(admission, [b'X']);
        (&sender).read_exact(&mut admission).unwrap();
        assert_eq!(admission, [b'S']);
        drop(sender);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_supervisor_retains_permit_after_stream_handoff_stalls() {
        use std::os::fd::AsFd;
        if std::env::var_os("ASB_TEST_HANDED_OFF_SUPERVISOR_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "workloads::remote::tests::managed_supervisor_retains_permit_after_stream_handoff_stalls",
                ])
                .env("ASB_TEST_HANDED_OFF_SUPERVISOR_CHILD", "1")
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "supervisor fixture failed: {status}");
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("supervisor fixture did not exit");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let mut stalled =
            supervisor_fixture("import sys,time; sys.stdin.buffer.read(); time.sleep(60)");
        let (receiver, sender) = std::os::unix::net::UnixStream::pair().unwrap();
        let target = stalled.target;
        let receipt = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified",
            "target":{"pid":target.pid,"start_time_ticks":target.start_time_ticks},
            "collectors":{"apparmor":{"status":"unavailable"},"landlock":{"status":"unavailable"}}});
        let receipt = crate::measurements::marker_descriptor::sealed_snapshot(
            &serde_json::to_vec(&receipt).unwrap(),
            8192,
        )
        .unwrap();
        crate::measurements::marker_descriptor::send_snapshot_until(
            sender.as_fd(),
            receipt.as_fd(),
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            8192,
        )
        .unwrap();
        let stream =
            crate::measurements::marker_descriptor::sealed_snapshot(b"stream", 8192).unwrap();
        crate::measurements::marker_descriptor::send_snapshot_until(
            sender.as_fd(),
            stream.as_fd(),
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            8192,
        )
        .unwrap();
        stalled.marker_input = Some(receiver);
        assert_eq!(
            stalled.settle(std::time::Instant::now() + std::time::Duration::from_millis(200)),
            "unavailable-settlement-timeout"
        );
        assert!(
            stalled.marker_input.is_none(),
            "stream descriptor was not received"
        );
        assert!(crate::measurements::supervisor_stream::StreamPermit::try_acquire().is_none());
        assert!(
            stream.metadata().is_ok(),
            "peer still retains its descriptor"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_supervisor_retains_stream_permit_until_descendant_quiesces() {
        use std::os::fd::OwnedFd;
        use std::process::Stdio;

        if std::env::var_os("ASB_TEST_FAILED_SUPERVISOR_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "workloads::remote::tests::failed_supervisor_retains_stream_permit_until_descendant_quiesces"])
                .env("ASB_TEST_FAILED_SUPERVISOR_CHILD", "1")
                .spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(25);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "supervisor fixture failed: {status}");
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("supervisor fixture timed out");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let (parent, child) = std::os::unix::net::UnixStream::pair().unwrap();
        let target = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let receipt = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified",
            "target":target,"collectors":{"apparmor":{"status":"unavailable"},"landlock":{"status":"unavailable"}}});
        let script = format!(
            r#"import array,fcntl,os,signal,socket,time
s=socket.socket(fileno=0)
def getbyte():
 while True:
  try: return s.recv(1)
  except BlockingIOError: time.sleep(0.005)
def send(data):
 fd=os.memfd_create('fixture',os.MFD_ALLOW_SEALING)
 os.write(fd,data)
 fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
 ro=os.open('/proc/self/fd/'+str(fd),os.O_RDONLY)
 s.sendmsg([b'M'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[ro]))])
 return fd
send({payload:?}.encode())
assert getbyte()==b'X'
assert getbyte()==b'S'
fd=send(b'stream')
r,w=os.pipe()
if os.fork()==0:
 os.close(r)
 signal.signal(signal.SIGTERM,signal.SIG_IGN)
 os.write(w,b'R')
 os.close(w)
 os.write(1,b'R')
 time.sleep(20)
 os._exit(0)
os.close(w)
assert os.read(r,1)==b'R'
os._exit(1)
"#,
            payload = receipt.to_string()
        );
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch.arg("-u").arg("-c").arg(script);
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::from(OwnedFd::from(child)))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        let mut ready = gate.take_stdout().unwrap();
        gate.resume().unwrap();
        let mut collector = supervisor_fixture("import sys; sys.stdin.buffer.read()");
        let _ = collector.settle(Instant::now() + Duration::from_secs(8));
        collector.gate = gate;
        collector.input = None;
        collector.marker_input = Some(parent);
        collector.observation = None;
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let status = collector.settle(Instant::now() + Duration::from_secs(12));
            tx.send(status).unwrap();
        });
        use std::io::Read;
        let mut byte = [0u8; 1];
        ready.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'R']);
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "guardian exited before descendant cleanup"
        );
        assert!(crate::measurements::supervisor_stream::StreamPermit::try_acquire().is_none());
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(12)).unwrap(),
            "unavailable-service-failed"
        );
        worker.join().unwrap();
        assert!(crate::measurements::supervisor_stream::StreamPermit::try_acquire().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_supervisor_stream_is_published_as_unavailable() {
        for (status, reason) in [
            (None, None),
            (
                Some("settled-unqualified"),
                Some("supervisor stream admission or handoff unavailable"),
            ),
            (
                Some("unavailable-settlement-timeout"),
                Some("supervisor collector unavailable"),
            ),
        ] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-missing-supervisor-stream-",
            )
            .unwrap();
            let mut measurements =
                crate::measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
            let mut workload = session(&[], false);
            workload.supervisor_diagnostic = status;
            workload.transfer_supervisor_stream(&mut measurements);
            match reason {
                None => assert!(measurements.supervisor_temporal_observations.is_none()),
                Some(reason) => {
                    let observations = measurements
                        .supervisor_temporal_observations
                        .as_ref()
                        .unwrap();
                    for observation in observations {
                        assert_eq!(observation["status"], "unavailable");
                        assert_eq!(observation["reason"], reason);
                    }
                }
            }
            drop(workload);
            drop(measurements);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_observation_schema_rejects_wrong_scope_target_and_extra_data() {
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let good = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":100},"collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","markers":[]},"landlock":{"status":"unavailable"}}});
        assert!(super::valid_supervisor_observation(&good, target));
        for (field, value) in [
            ("scope", serde_json::json!("complete")),
            (
                "target",
                serde_json::json!({"pid":42,"start_time_ticks":101}),
            ),
            ("extra", serde_json::json!(true)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(!super::valid_supervisor_observation(&bad, target));
        }
        let mut bad = good.clone();
        bad["collectors"]["apparmor"]["markers"] = serde_json::json!(vec![0; 8193]);
        assert!(!super::valid_supervisor_observation(&bad, target));
        bad = good.clone();
        bad["collectors"]["landlock"]["raw"] = serde_json::json!("private");
        assert!(!super::valid_supervisor_observation(&bad, target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_observation_keeps_individual_markers_and_explicit_loss() {
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let begin = serde_json::json!({"sequence":5,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":7,"phase":1,"generation":10,"leader_generation":10,"monotonic_ns":11,"pid":42,"tid":42});
        let mut end = begin.clone();
        end["sequence"] = serde_json::json!(6);
        end["phase"] = serde_json::json!(2);
        end["monotonic_ns"] = serde_json::json!(12);
        let mut observation = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":100},"collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","markers":[begin.clone(),end.clone()]},"landlock":{"status":"unavailable"}}});
        assert!(super::valid_supervisor_observation(&observation, target));
        observation["collectors"]["apparmor"]["markers"] = serde_json::json!([end.clone()]);
        assert!(!super::valid_supervisor_observation(&observation, target));
        observation["collectors"]["apparmor"]["quality"] =
            serde_json::json!("unavailable-recorded-loss");
        assert!(super::valid_supervisor_observation(&observation, target));
        observation["collectors"]["apparmor"]["markers"] =
            serde_json::json!([end.clone(), begin.clone()]);
        assert!(!super::valid_supervisor_observation(&observation, target));
        observation["collectors"]["apparmor"]["quality"] = serde_json::json!("not-recorded");
        observation["collectors"]["apparmor"]["markers"] = serde_json::json!([begin]);
        assert!(!super::valid_supervisor_observation(&observation, target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_hook_observation_v2_rejects_bad_identity_order_and_private_fields() {
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let event = serde_json::json!({"sequence":5,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":1,"entry_ns":20,"exit_ns":21});
        let good = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified","target":target,"collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach","markers":[],"events":[event.clone()]},"landlock":{"status":"unavailable"}}});
        assert!(super::valid_supervisor_observation(&good, target));
        let mut bad = good.clone();
        bad["collectors"]["apparmor"]["events"][0]["path"] = serde_json::json!("private");
        assert!(!super::valid_supervisor_observation(&bad, target));
        bad = good.clone();
        bad["collectors"]["apparmor"]["events"][0]["generation"] = serde_json::json!(11);
        assert!(!super::valid_supervisor_observation(&bad, target));
        bad = good.clone();
        bad["collectors"]["apparmor"]["events"] = serde_json::json!([event.clone(), event]);
        assert!(!super::valid_supervisor_observation(&bad, target));
        bad = good.clone();
        bad["collectors"]["apparmor"]["quality"] = serde_json::json!("unavailable-recorded-loss");
        bad["collectors"]["apparmor"]["markers"] = serde_json::json!([{"sequence":5,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":7,"phase":1,"generation":10,"leader_generation":10,"monotonic_ns":11,"pid":42,"tid":42}]);
        assert!(!super::valid_supervisor_observation(&bad, target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_streamed_totals_reject_inconsistent_and_private_fields() {
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let good = serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":target,
            "collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach",
                "hook_quality":"unavailable-recorded-loss","hook_totals":{"observed":100001,"counts":[{"hook_id":7,"count":100001}]}},
                "landlock":{"status":"unavailable"}}});
        assert!(super::valid_supervisor_observation(&good, target));
        let mut bad = good.clone();
        bad["collectors"]["apparmor"]["hook_totals"]["counts"][0]["count"] = serde_json::json!(3);
        assert!(!super::valid_supervisor_observation(&bad, target));
        bad = good;
        bad["collectors"]["apparmor"]["hook_totals"]["private"] = serde_json::json!("secret");
        assert!(!super::valid_supervisor_observation(&bad, target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_settlement_receives_sealed_observation_from_real_child() {
        if std::env::var_os("ASB_TEST_SUPERVISOR_RECEIPT_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "workloads::remote::tests::supervisor_settlement_receives_sealed_observation_from_real_child"])
                .env("ASB_TEST_SUPERVISOR_RECEIPT_CHILD", "1")
                .status().unwrap();
            assert!(status.success());
            return;
        }
        use std::os::fd::OwnedFd;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let (parent, child) = std::os::unix::net::UnixStream::pair().unwrap();
        let target = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let observation = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified","target":target,"collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","markers":[]},"landlock":{"status":"unavailable"}}});
        let script = format!(
            r#"import array,fcntl,os,socket,sys
s=socket.socket(fileno=0)
assert s.recv(1)==b'X'
fd=os.memfd_create('observation',os.MFD_ALLOW_SEALING)
os.write(fd,{payload:?}.encode())
fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
ro=os.open('/proc/self/fd/'+str(fd),os.O_RDONLY)
s.sendmsg([b'M'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[ro]))])
assert s.recv(1)==b'S'
fd2=os.open(os.path.dirname({binary:?}), os.O_TMPFILE|os.O_RDWR, 0o600)
os.write(fd2,b'timed evidence')
ro2=os.open('/proc/self/fd/'+str(fd2),os.O_RDONLY)
os.close(fd2)
s.sendmsg([b'M'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[ro2]))])
"#,
            payload = observation.to_string(),
            binary = binary.to_string_lossy()
        );
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch.arg("-u").arg("-c").arg(script);
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::from(OwnedFd::from(child)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        gate.resume().unwrap();
        let mut collector = supervisor_fixture("import sys; sys.stdin.buffer.read()");
        let _ = collector.settle(Instant::now() + Duration::from_secs(8));
        collector.gate = gate;
        collector.input = None;
        collector.marker_input = Some(parent);
        collector.observation = None;
        assert_eq!(
            collector.settle(Instant::now() + Duration::from_secs(8)),
            "settled-unqualified"
        );
        assert_eq!(collector.observation, Some(observation));
        assert!(collector.stream.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_settlement_handles_closed_stop_channel_without_failing_run() {
        let mut collector = supervisor_fixture("import sys; sys.stdin.buffer.read()");
        let (parent, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(peer);
        collector.marker_input = Some(parent);
        assert_eq!(
            collector.settle(Instant::now() + Duration::from_secs(2)),
            "unavailable-stop-signal"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_settlement_retains_receipt_when_service_stalls() {
        if std::env::var_os("ASB_TEST_SUPERVISOR_STALL_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "workloads::remote::tests::supervisor_settlement_retains_receipt_when_service_stalls"])
                .env("ASB_TEST_SUPERVISOR_STALL_CHILD", "1")
                .status().unwrap();
            assert!(status.success());
            return;
        }
        use std::os::fd::OwnedFd;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let (parent, child) = std::os::unix::net::UnixStream::pair().unwrap();
        let target = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let observation = serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified","target":target,"collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","markers":[]},"landlock":{"status":"unavailable"}}});
        let script = format!(
            r#"import array,fcntl,os,socket,time
s=socket.socket(fileno=0)
assert s.recv(1)==b'X'
fd=os.memfd_create('observation',os.MFD_ALLOW_SEALING)
os.write(fd,{payload:?}.encode())
fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
ro=os.open('/proc/self/fd/'+str(fd),os.O_RDONLY)
s.sendmsg([b'M'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[ro]))])
assert s.recv(1)==b'S'
time.sleep(60)
"#,
            payload = observation.to_string()
        );
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch.arg("-u").arg("-c").arg(script);
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::from(OwnedFd::from(child)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        gate.resume().unwrap();
        let mut collector = supervisor_fixture("import sys; sys.stdin.buffer.read()");
        let _ = collector.settle(Instant::now() + Duration::from_secs(8));
        collector.gate = gate;
        collector.input = None;
        collector.marker_input = Some(parent);
        collector.observation = None;
        assert_eq!(
            collector.settle(Instant::now() + Duration::from_secs(2)),
            "unavailable-settlement-timeout"
        );
        assert_eq!(collector.observation, Some(observation));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Signal only the pidfd-pinned process created by this fixture.
    fn supervisor_noncooperative_timeout_retains_guardian_custody() {
        use std::os::fd::{AsRawFd, FromRawFd};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/remote-supervisor-stall")
            .join(crate::workloads::TaskIdentity::local("stall", None).attempt_id);
        std::fs::create_dir_all(&root).unwrap();
        let ready = root.join("ready");
        let script = format!(
            "import os,signal,time; from pathlib import Path; signal.signal(signal.SIGTERM,signal.SIG_IGN); Path({:?}).write_text(str(os.getpid())); time.sleep(20)",
            ready.to_str().unwrap()
        );
        let mut collector = supervisor_fixture(&script);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let pid: u32 = std::fs::read_to_string(&ready).unwrap().parse().unwrap();
        let guardian = collector.gate.id();
        let identity = crate::measurements::ProcessIdentity::read(pid).unwrap();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        assert!(raw >= 0);
        let principal = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        assert_eq!(
            crate::measurements::ProcessIdentity::read(pid),
            Some(identity)
        );
        assert_eq!(
            collector.settle(std::time::Instant::now() + std::time::Duration::from_millis(100)),
            "unavailable-settlement-timeout"
        );
        assert!(std::path::Path::new(&format!("/proc/{guardian}")).exists());
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    principal.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            0
        );
        let mut poll = libc::pollfd {
            fd: principal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 5000) }, 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Pin the current test process while exercising readiness.
    fn supervisor_readiness_parser_rejects_malformed_and_stalled_producers() {
        use std::os::fd::FromRawFd;
        use std::process::{Command, Stdio};
        let expected = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, expected.pid, 0) as i32 };
        assert!(fd >= 0);
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        for (script, reason) in [
            (
                "print('not-json',flush=True)",
                "invalid supervisor readiness",
            ),
            (
                "import sys,time; sys.stdout.write('{'); sys.stdout.flush(); time.sleep(2)",
                "startup timed out",
            ),
        ] {
            let mut child = Command::new("/usr/bin/python3")
                .args(["-u", "-c", script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut output = child.stdout.take().unwrap();
            let start = std::time::Instant::now();
            let error = super::SupervisorCollector::await_readiness(
                &mut output,
                &pidfd,
                expected,
                start + std::time::Duration::from_millis(250),
                false,
            )
            .unwrap_err();
            assert!(error.contains(reason), "{error}");
            assert!(start.elapsed() < std::time::Duration::from_secs(2));
            if child.try_wait().unwrap().is_none() {
                child.kill().unwrap();
            }
            child.wait().unwrap();
        }
    }

    #[test]
    fn optional_supervisor_tokens_reject_malformed_without_failing_protocol() {
        assert_eq!(
            super::optional_supervisor_token(
                &super::json!({"token":"0123456789abcdef0123456789abcdef"})
            ),
            Some("0123456789abcdef0123456789abcdef")
        );
        for value in [
            super::json!({}),
            super::json!({"token":5}),
            super::json!({"token":"short"}),
            super::json!({"token":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}),
        ] {
            assert!(super::optional_supervisor_token(&value).is_none());
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        for value in [
            super::json!({}),
            super::json!({"timeout_ms":"5"}),
            super::json!({"timeout_ms":5001}),
        ] {
            assert!(super::optional_supervisor_timeout(&value, deadline).is_none());
        }
        assert!(
            super::optional_supervisor_timeout(&super::json!({"timeout_ms":5000}), deadline)
                .unwrap()
                < deadline
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_capture_owner_is_retained_after_uncertain_cleanup() {
        let project = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("capture-fixture", None).attempt_id);
        std::fs::create_dir(&project).unwrap();
        let (capture, owner) = super::supervisor_capture_quarantine(&project).unwrap();
        let lock = capture.join(".owner.lock");
        let mut collector = supervisor_fixture(
            "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(.8)",
        );
        collector.owner = Some(owner);
        let _ = collector.settle(std::time::Instant::now());
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        drop(collector);
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_capture_death_fixture() {
        use std::process::Stdio;
        let Some(root) = std::env::var_os("ASB_SUPERVISOR_CAPTURE_DEATH") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let owner =
            crate::output_lock::OutputLock::acquire_retained(&root.join("owner.lock"), "busy")
                .unwrap();
        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch.arg("-c").arg("import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(60)").arg(root.join("ready"));
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::process_gate::retain_install_locks(&mut command, &[owner.raw_fd()]).unwrap();
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        gate.resume().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Signal only direct descendants of this test's fixture.
    fn supervisor_capture_lock_survives_controller_death() {
        use std::process::{Command, Stdio};
        struct Cleanup {
            parent: std::process::Child,
            stopped: Vec<i32>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.parent.kill();
                let _ = self.parent.wait();
                for pid in &self.stopped {
                    unsafe {
                        libc::kill(*pid, libc::SIGCONT);
                    }
                }
            }
        }
        let root = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("supervisor-death", None).attempt_id);
        std::fs::create_dir(&root).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "workloads::remote::tests::supervisor_capture_death_fixture",
                "--nocapture",
            ])
            .env("ASB_SUPERVISOR_CAPTURE_DEATH", &root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut cleanup = Cleanup {
            parent: child,
            stopped: Vec::new(),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !root.join("ready").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let tasks = std::path::PathBuf::from(format!("/proc/{}/task", cleanup.parent.id()));
        let guardians: Vec<i32> = std::fs::read_dir(tasks)
            .unwrap()
            .flatten()
            .flat_map(|task| {
                std::fs::read_to_string(task.path().join("children"))
                    .unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(guardians.len(), 1);
        let guardian = guardians[0];
        assert_eq!(unsafe { libc::kill(guardian, libc::SIGSTOP) }, 0);
        cleanup.stopped.push(guardian);
        let children =
            std::fs::read_to_string(format!("/proc/{guardian}/task/{guardian}/children")).unwrap();
        for pid in children
            .split_whitespace()
            .filter_map(|s| s.parse::<i32>().ok())
        {
            if unsafe { libc::kill(pid, libc::SIGSTOP) } == 0 {
                cleanup.stopped.push(pid);
            }
        }
        cleanup.parent.kill().unwrap();
        cleanup.parent.wait().unwrap();
        assert!(crate::output_lock::OutputLock::acquire(&root.join("owner.lock"), "busy").is_err());
        for pid in cleanup.stopped.drain(..).rev() {
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if crate::output_lock::OutputLock::acquire(&root.join("owner.lock"), "busy").is_ok() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)] // Pin only this fixture's current process.
    fn supervisor_readiness_interrupts_promptly() {
        use std::os::fd::FromRawFd;
        use std::process::{Command, Stdio};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let expected = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, expected.pid, 0) as i32 };
        assert!(fd >= 0);
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let mut child = Command::new("/usr/bin/python3")
            .args(["-u", "-c", "import time; time.sleep(5)"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = child.stdout.take().unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        crate::interruption::request_from_for_test(Arc::clone(&flag));
        let signal = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            flag.store(true, Ordering::Release);
        });
        let start = std::time::Instant::now();
        let error = super::SupervisorCollector::await_readiness(
            &mut output,
            &pidfd,
            expected,
            start + std::time::Duration::from_secs(3),
            false,
        )
        .unwrap_err();
        crate::interruption::clear_for_test();
        signal.join().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(error.contains("interrupted"), "{error}");
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_unadmitted_deadline_hands_off_without_starting_principal() {
        use std::process::Stdio;
        let binary = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/remote-supervisor-startup")
            .join(crate::workloads::TaskIdentity::local("startup", None).attempt_id);
        std::fs::create_dir_all(&root).unwrap();
        let marker = root.join("must-not-start");
        let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
        launch
            .arg("-c")
            .arg("import pathlib,sys; pathlib.Path(sys.argv[1]).touch()")
            .arg(&marker);
        let (mut command, route) = launch.native(Some(&binary));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut gate = crate::process_gate::Admission::with_workload_controller(
            route.validate_gate(&mut command).unwrap(),
        )
        .unwrap()
        .spawn()
        .unwrap();
        drop(gate.take_stdin());
        let start = std::time::Instant::now();
        let _ = gate.cancel_unadmitted_until(start);
        let receipt = gate.retain_until_reaped();
        drop(gate);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        if let Some(receipt) = receipt {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !receipt.load(std::sync::atomic::Ordering::Acquire) {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert!(!marker.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_readiness_rejects_wrong_generation_scope_and_collector_set() {
        use super::{json, supervisor_ready};
        let expected = crate::measurements::ProcessIdentity {
            pid: 123,
            start_time_ticks: 456,
        };
        let ready = json!({"schema_version":1,"status":"ready","pid":123,"start_time_ticks":456,"collectors":["apparmor","landlock"],"scope":"live-attach-unqualified"});
        assert!(supervisor_ready(&ready, expected));
        let mut marker = ready.clone();
        marker["marker_observer"] = json!("attached-unqualified");
        assert!(supervisor_ready(&marker, expected));
        marker["marker_observer"] = json!("complete");
        assert!(!supervisor_ready(&marker, expected));
        for (field, value) in [
            ("start_time_ticks", json!(457)),
            ("scope", json!("complete")),
            ("collectors", json!(["apparmor"])),
        ] {
            let mut changed = ready.clone();
            changed[field] = value;
            assert!(!supervisor_ready(&changed, expected));
        }
    }

    #[test]
    fn activated_response_deadline_allows_guest_cleanup_without_changing_agent_budget() {
        let start = std::time::Instant::now();
        let budget = std::time::Duration::from_secs(1800);
        let response_deadline = super::activated_response_deadline(start, budget);
        assert_eq!(
            response_deadline - start,
            budget + super::AGENT_COMPLETION_ALLOWANCE
        );
        assert!(response_deadline > start + budget);
        assert!(response_deadline < start + budget + std::time::Duration::from_secs(61));
    }

    #[test]
    fn runtime_inputs_do_not_declare_an_unexecuted_sudo_binary() {
        let project = crate::project::ProjectConfig::default();
        let inputs = super::runtime_inputs(
            "swebench",
            &crate::runtime_inputs::Context {
                root: std::path::Path::new("/fixture"),
                invocation_dir: std::path::Path::new("/fixture"),
                project: &project,
            },
        )
        .unwrap();
        assert!(!inputs.iter().any(|input| {
            matches!(
                input,
                crate::runtime_inputs::Dependency::Program { path, .. } if path == "sudo"
            )
        }));
    }

    struct OrderedLaunch<'a> {
        events: &'a std::cell::RefCell<Vec<&'static str>>,
        name: &'static str,
    }

    impl crate::workloads::session::LaunchReadiness for OrderedLaunch<'_> {
        fn ready(&self) -> Result<(), String> {
            self.events.borrow_mut().push(self.name);
            Ok(())
        }

        fn abort(&self) {
            self.events.borrow_mut().push("abort");
        }

        fn arm(&self) -> Result<(), String> {
            self.events.borrow_mut().push("collector-arm");
            Ok(())
        }

        fn remaining(&self) -> Result<std::time::Duration, String> {
            Ok(std::time::Duration::from_secs(1))
        }
    }

    #[test]
    fn paused_target_attaches_collectors_before_shared_launch_rendezvous() {
        let events = std::cell::RefCell::new(Vec::new());
        let launch = OrderedLaunch {
            events: &events,
            name: "launch",
        };
        let collector_ready = OrderedLaunch {
            events: &events,
            name: "collector-ready",
        };
        super::attach_target_before_launch(Some(&launch), Some(&collector_ready), || {
            events.borrow_mut().push("attached");
            Ok(())
        })
        .unwrap();
        collector_ready.ready().unwrap();
        assert_eq!(
            *events.borrow(),
            ["attached", "launch", "collector-arm", "collector-ready"]
        );
    }

    #[test]
    fn stopped_target_verification_retries_only_transient_local_observations() {
        let target = serde_json::json!({"target": {"container_id": "f".repeat(64)}});
        let attempts = std::cell::Cell::new(0);
        let result = super::verify_stopped_target_until(
            &target,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            |_| {
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err("cannot identify the stopped agent under its owned driver".into())
                } else {
                    Ok(crate::workloads::target::LocalTarget {
                        pid: 2,
                        namespace_pid: 2,
                        start_time_ticks: 1,
                        cgroup: std::path::PathBuf::from("/sys/fs/cgroup/fixture"),
                    })
                }
            },
        )
        .unwrap();
        assert_eq!(attempts.get(), 2);
        assert_eq!(result.pid, 2);

        let attempts = std::cell::Cell::new(0);
        let error = super::verify_stopped_target_until(
            &target,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            |_| {
                attempts.set(attempts.get() + 1);
                Err("isolated measurement target has invalid identity fields".into())
            },
        )
        .unwrap_err();
        assert_eq!(
            error,
            "isolated measurement target has invalid identity fields"
        );
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn stopped_target_attachment_retries_only_before_collector_state_can_change() {
        let attempts = std::cell::Cell::new(0);
        super::attach_stopped_target_until(
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            || {
                attempts.set(attempts.get() + 1);
                (attempts.get() == 1)
                    .then_some(
                        "isolated process identity changed before collector attachment".into(),
                    )
                    .map_or(Ok(()), Err)
            },
        )
        .unwrap();
        assert_eq!(attempts.get(), 2);

        let error = super::attach_stopped_target_until(
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            || Err("isolated process exited during collector attachment".into()),
        )
        .unwrap_err();
        assert_eq!(error, "isolated process exited during collector attachment");
    }

    #[test]
    fn stopped_target_verification_allows_distinct_owned_containers_to_progress_together() {
        let first = serde_json::json!({"target": {"container_id": "a".repeat(64)}});
        let second = serde_json::json!({"target": {"container_id": "b".repeat(64)}});
        let first_lock = super::stopped_target_verification_lock(&first).unwrap();
        let second_lock = super::stopped_target_verification_lock(&second).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&first_lock, &second_lock));
        drop((first_lock, second_lock));

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let verify = |event: serde_json::Value, barrier: std::sync::Arc<std::sync::Barrier>| {
            std::thread::spawn(move || {
                super::verify_stopped_target_until(
                    &event,
                    std::time::Instant::now() + std::time::Duration::from_secs(1),
                    |_| {
                        barrier.wait();
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        Ok(crate::workloads::target::LocalTarget {
                            pid: 2,
                            namespace_pid: 2,
                            start_time_ticks: 1,
                            cgroup: std::path::PathBuf::from("/sys/fs/cgroup/fixture"),
                        })
                    },
                )
            })
        };
        let first = verify(first, barrier.clone());
        let second = verify(second, barrier);
        assert!(first.join().unwrap().is_ok());
        assert!(second.join().unwrap().is_ok());
    }

    #[test]
    fn stopped_target_verification_failure_codes_are_stable_and_non_sensitive() {
        assert_eq!(
            super::target_verification_code(
                "isolated target does not match its owned container cgroup or changed during verification"
            ),
            "container-cgroup"
        );
        assert_eq!(
            super::target_verification_code("isolated stopped target identity is ambiguous"),
            "candidate-resolution"
        );
        assert_eq!(
            super::target_verification_code("secret detail must not be persisted"),
            "other"
        );
        assert_eq!(
            super::launch_gate_failure_code(
                "isolated launch gate returned invalid stopped-target identity"
            ),
            "invalid-target-identity"
        );
        assert_eq!(
            super::launch_gate_failure_code("replica failed before shared launch readiness"),
            "shared-readiness"
        );
    }

    #[test]
    fn controller_uses_workload_preparation_default_and_explicit_override() {
        assert_eq!(super::preparation_seconds("swe-bench", None), 7_320);
        assert_eq!(
            super::preparation_seconds("swe-bench-verified", None),
            7_320
        );
        assert_eq!(super::preparation_seconds("swe-bench", Some(120)), 120);
        assert_eq!(
            super::preparation_seconds("unknown", None),
            super::WORKLOAD_READY_TIMEOUT.as_secs()
        );
    }
    #[test]
    fn real_claude_replay_evidence_opt_in() {
        let Some(track) = std::env::var_os("ASB_TEST_CLAUDE_TRACK") else {
            return;
        };
        let output = std::env::var_os("ASB_TEST_CLAUDE_EVIDENCE_ROOT")
            .expect("explicit evidence output is required");
        let root = std::path::PathBuf::from(output);
        std::fs::create_dir(&root).expect("evidence output must be fresh");
        let mut inputs = Vec::new();
        super::stage_adapter_replay_evidence(
            crate::agents::find("claude-code").unwrap(),
            Some(std::path::Path::new(&track)),
            true,
            &root,
            &mut inputs,
        )
        .unwrap();
        assert_eq!(inputs.len(), 1);
        assert!(inputs[0].bytes > 2);
    }

    #[test]
    fn stages_only_adapter_owned_replay_evidence() {
        let root = std::env::temp_dir().join(format!(
            "asb-adapter-evidence-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let track = root.join("replay.jsonl");
        let fixture = serde_json::json!({"request":{"body":{"messages":[{"role":"user","content":"\nWeb page content:\n---\nfixture"}],"tools":[]}}});
        std::fs::write(&track, format!("{fixture}\n")).unwrap();
        let claude = crate::agents::find("claude-code").unwrap();
        let other = crate::agents::find("codex").unwrap();
        let mut inputs = Vec::new();
        super::stage_adapter_replay_evidence(claude, Some(&track), false, &root, &mut inputs)
            .unwrap();
        super::stage_adapter_replay_evidence(other, Some(&track), true, &root, &mut inputs)
            .unwrap();
        assert!(inputs.is_empty());
        super::stage_adapter_replay_evidence(claude, Some(&track), true, &root, &mut inputs)
            .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].target, "adapter-model-evidence.json");
        let bytes = std::fs::read(&inputs[0].source).unwrap();
        assert_eq!(inputs[0].sha256, crate::cassette::digest(&bytes));
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 1);
        assert!(
            super::stage_adapter_replay_evidence(claude, Some(&track), true, &root, &mut inputs)
                .is_err()
        );
        assert_eq!(std::fs::read(&inputs[0].source).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn all_workload_controller_routes_inherit_the_invocation_directory() {
        let root = std::env::temp_dir().join(format!(
            "asb-controller-cwd-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let _scope = crate::project::network_project_at(&root, &root);
        let mut command = super::controller_command("python3").unwrap();
        command.args([
            "-u",
            "-c",
            "import json,os; print(json.dumps({'cwd':os.getcwd()}),flush=True)",
        ]);
        let mut controller = super::Controller::spawn(&mut command).unwrap();
        let event = controller
            .receive(std::time::Instant::now() + std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(event["cwd"], root.to_str().unwrap());
        drop(controller);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn task_server_initial_idle_covers_bounded_cohort_preparation() {
        assert_eq!(super::task_server_initial_idle_seconds(120).unwrap(), 900);
        assert_eq!(
            super::task_server_initial_idle_seconds(7_320).unwrap(),
            7_320
        );
        assert_eq!(
            super::task_server_initial_idle_seconds(86_400).unwrap(),
            86_400
        );
        assert!(super::task_server_initial_idle_seconds(u64::MAX).is_err());
    }

    #[test]
    fn task_server_idle_reserves_collector_and_both_cohort_barriers() {
        use std::time::Duration;
        let calculate = super::task_server_settlement_idle_seconds;
        let barrier = crate::planning::BatchAdmissionPolicy::current()
            .launch_timeout()
            .as_secs();
        let collector = crate::measurements::MAX_PROCESS_STOP_BUDGET.as_secs();
        assert_eq!(collector, 930);
        assert_eq!(
            calculate(1, Duration::from_millis(1)).unwrap(),
            1 + 1 + 2 * barrier + collector + 120
        );
        assert_eq!(
            calculate(86_400, Duration::from_secs(86_400)).unwrap(),
            172_800 + 2 * barrier + collector + 120
        );
        assert!(calculate(u64::MAX, Duration::from_secs(1)).is_err());
        assert!(calculate(1, Duration::from_secs(u64::MAX)).is_err());
        assert!(calculate(86_400, Duration::from_secs(u64::MAX - 1)).is_err());
    }

    #[test]
    fn task_server_initial_idle_covers_maximum_admission_and_rejects_overflow() {
        use std::time::Duration;
        let policy = crate::planning::BatchAdmissionPolicy::current();
        let material = policy
            .material_timeout_for(crate::benchmark::MAX_CONCURRENCY)
            .unwrap();
        let admission = material + policy.launch_timeout() + policy.collector_timeout();
        let lease = super::task_server_admission_idle_seconds(900, Some(admission)).unwrap();
        assert_eq!(lease, 64 * 7200 + 2 * 7200 + 120);
        assert_eq!(
            super::task_server_admission_idle_seconds(900, None).unwrap(),
            900
        );
        assert!(
            super::task_server_admission_idle_seconds(900, Some(Duration::from_secs(u64::MAX)))
                .is_err()
        );
        assert!(
            super::task_server_admission_idle_seconds(900, Some(Duration::from_secs(604_800)))
                .is_err()
        );
    }

    #[test]
    fn initial_material_protocol_preserves_only_known_bounded_local_diagnostics() {
        for event in [
            serde_json::json!({"event":"initial-material","material":{"schema_version":1,"scope":"prepared-workload-material-v1","sha256":"a".repeat(64)}}),
            serde_json::json!({"event":"error","error_class":"ExecutionError","reason":"mounted prepared material requires explicit coverage"}),
            serde_json::json!({"event":"error","error_class":"SdkError","reason":"secret-body-must-not-leak"}),
        ] {
            let script = "import json,sys\nassert json.loads(sys.stdin.readline())['op']=='initial-material'\nprint(sys.argv[1],flush=True)\nassert not sys.stdin.readline()\nprint(json.dumps(dict(event='closed',cleanup='stopped-preserved')),flush=True)\n";
            let mut command = ControllerCommand::new("python3").unwrap();
            command.args(["-u", "-c", script, &event.to_string()]);
            let mut controller = super::Controller::spawn(&mut command).unwrap();
            let result = super::request_initial_material(&mut controller);
            if event["event"] == "initial-material" {
                assert_eq!(result.unwrap().primary, "a".repeat(64));
            } else {
                let error = result.unwrap_err();
                if event["error_class"] == "ExecutionError" {
                    assert!(error.contains("mounted prepared material requires explicit coverage"));
                }
                assert!(!error.contains("secret-body-must-not-leak"));
            }
            controller
                .cancel(std::time::Duration::from_secs(3))
                .unwrap();
        }
    }

    #[test]
    fn prepared_material_requires_exact_scope_schema_digest_and_no_unknown_fields() {
        let original = serde_json::json!({"schema_version":1,"scope":"prepared-workload-material-v1","sha256":"a".repeat(64)});
        assert_eq!(
            super::validate_initial_material(&original).unwrap().primary,
            "a".repeat(64)
        );
        for (key, value) in [
            ("schema_version", serde_json::json!(2)),
            ("scope", serde_json::json!("image-only-v1")),
            ("sha256", serde_json::json!("A".repeat(64))),
            ("secret", serde_json::json!("must-not-appear-in-errors")),
        ] {
            let mut changed = original.clone();
            changed[key] = value;
            let error = super::validate_initial_material(&changed).unwrap_err();
            assert!(!error.contains("must-not-appear"));
        }
        let mut with_legacy = original.clone();
        with_legacy["legacy_sha256"] = serde_json::json!("c".repeat(64));
        assert_eq!(
            super::validate_initial_material(&with_legacy)
                .unwrap()
                .legacy,
            Some("c".repeat(64))
        );
        with_legacy["legacy_sha256"] = serde_json::json!("invalid");
        assert!(super::validate_initial_material(&with_legacy).is_err());
        assert!(super::validate_initial_material(&serde_json::Value::Null).is_err());
    }

    use super::*;

    #[cfg(unix)]
    #[test]
    fn snapshot_tools_prefer_project_then_path_and_report_missing() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "asb-snapshot-tools-{}",
            crate::tools::runtime::unique_id()
        ));
        let tools = root.join("tools");
        let project = root.join("project");
        let host = root.join("host");
        std::fs::create_dir_all(tools.join("btrfs/bin")).unwrap();
        std::fs::create_dir_all(project.join(".asb/python/venv/bin")).unwrap();
        std::fs::create_dir_all(&host).unwrap();
        for path in [
            tools.join("btrfs/bin/btrfs"),
            project.join(".asb/python/venv/bin/python3.12"),
            host.join("btrfs"),
            host.join("mkfs.btrfs"),
            host.join("rsync"),
            host.join("python3"),
        ] {
            std::fs::write(&path, b"fixture").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::os::unix::fs::symlink("python3.12", project.join(".asb/python/venv/bin/python"))
            .unwrap();
        assert!(
            snapshot_auxiliary_tools(false, &tools, &project, None)
                .unwrap()
                .is_empty()
        );
        let selected =
            snapshot_auxiliary_tools(true, &tools, &project, Some(host.as_os_str())).unwrap();
        assert_eq!(selected["btrfs"], tools.join("btrfs/bin/btrfs"));
        assert_eq!(selected["rsync"], host.join("rsync"));
        assert_eq!(
            selected["python3"],
            project.join(".asb/python/venv/bin/python3.12")
        );
        assert_eq!(selected.len(), 4);
        std::fs::remove_file(host.join("rsync")).unwrap();
        assert!(
            snapshot_auxiliary_tools(true, &tools, &project, Some(host.as_os_str()))
                .unwrap_err()
                .contains("rsync")
        );
        std::fs::write(host.join("rsync"), b"fixture").unwrap();
        std::fs::set_permissions(host.join("rsync"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::remove_file(project.join(".asb/python/venv/bin/python")).unwrap();
        assert!(
            snapshot_auxiliary_tools(true, &tools, &project, Some(host.as_os_str()))
                .unwrap_err()
                .contains("project-local Python")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn workload_tool_intent_covers_all_modes() {
        assert_eq!(workload_tool_mode(None), "none");
        assert_eq!(
            workload_tool_mode(Some(crate::tape::Mode::Record)),
            "record"
        );
        assert_eq!(
            workload_tool_mode(Some(crate::tape::Mode::Replay)),
            "replay"
        );
    }

    #[test]
    fn guest_tape_projection_uses_private_alias_and_preserves_replica_suffix() {
        assert_eq!(
            guest_tape_cassette(Some(Path::new("/host/campaign/batch-1/replay.jsonl"))).unwrap(),
            Some(PathBuf::from("/opt/asb-private/replay.jsonl"))
        );
        assert_eq!(
            guest_tape_cassette(Some(Path::new("/host/campaign/batch-1/replay-3.jsonl"))).unwrap(),
            Some(PathBuf::from("/opt/asb-private/replay-3.jsonl"))
        );
        assert_eq!(guest_tape_cassette(None).unwrap(), None);
        assert!(guest_tape_cassette(Some(Path::new("/"))).is_err());
    }

    #[test]
    fn guest_capsule_staging_copies_and_hashes_multiple_chunks() {
        let root = std::env::temp_dir().join(format!(
            "asb-guest-capsule-stream-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("source");
        let artifacts = root.join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        let data = vec![43u8; 200_001];
        std::fs::write(&source, &data).unwrap();
        let mut inputs = Vec::new();
        stage_native_capsule(
            Some(crate::workloads::session::NativeCapsule::Replay(&source)),
            &artifacts,
            &mut inputs,
        )
        .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].bytes, data.len() as u64);
        assert_eq!(inputs[0].sha256, crate::cassette::digest(&data));
        assert_eq!(std::fs::read(&inputs[0].source).unwrap(), data);
        assert!(
            stage_native_capsule(
                Some(crate::workloads::session::NativeCapsule::Replay(&source)),
                &artifacts,
                &mut Vec::new()
            )
            .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_guest_capsule_replays_stage_independent_copies() {
        let root = std::env::temp_dir().join(format!(
            "asb-guest-capsule-parallel-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("source");
        let bytes = vec![37u8; 200_001];
        std::fs::write(&source, &bytes).unwrap();
        let handles: Vec<_> = (0..4)
            .map(|index| {
                let source = source.clone();
                let artifacts = root.join(format!("replica-{index}"));
                std::fs::create_dir(&artifacts).unwrap();
                std::thread::spawn(move || {
                    let mut inputs = Vec::new();
                    stage_native_capsule(
                        Some(crate::workloads::session::NativeCapsule::Replay(&source)),
                        &artifacts,
                        &mut inputs,
                    )
                    .unwrap();
                    inputs.pop().unwrap().source
                })
            })
            .collect();
        let staged: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for path in &staged {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        std::fs::write(&staged[0], b"replica mutation").unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
        for path in &staged[1..] {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_hashes_multiple_chunks() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-stream-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let data = vec![42u8; 200_001];
        std::fs::write(root.join("local-tools.jsonl"), &data).unwrap();
        let inputs =
            replay_private_inputs(Some(&root.join("replay.jsonl")), true, &[], false).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].bytes, data.len() as u64);
        assert_eq!(inputs[0].sha256, crate::cassette::digest(&data));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_snapshot_input_follows_replica_and_is_stream_hashed() {
        let root = std::env::temp_dir().join(format!(
            "asb-snapshot-replay-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let data = vec![42u8; 200_001];
        std::fs::write(root.join("workspace-snapshots-concurrency-3.tar"), &data).unwrap();
        let inputs = replay_private_inputs(
            Some(&root.join("replay-concurrency-3.jsonl")),
            true,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].target, "workspace-snapshots.tar");
        assert_eq!(inputs[0].sha256, crate::cassette::digest(&data));
        assert!(
            replay_private_inputs(
                Some(&root.join("replay-concurrency-2.jsonl")),
                true,
                &[],
                false
            )
            .unwrap()
            .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_preserves_the_replica_sidecar_identity() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-private-input-{}",
            crate::tools::runtime::unique_id()
        ));
        let batch = root.join("batch-1");
        std::fs::create_dir_all(&batch).unwrap();
        std::fs::write(batch.join("replay-2.jsonl"), b"provider tape\n").unwrap();
        std::fs::write(batch.join("local-tools-2.jsonl"), b"{}\n").unwrap();
        std::fs::write(batch.join("tool-protocol-2.json"), b"protocol\n").unwrap();
        std::fs::write(batch.join("determinism-manifest-2.json"), b"{}\n").unwrap();
        std::fs::write(batch.join("native-trace-2.jsonl"), b"").unwrap();
        let inputs =
            replay_private_inputs(Some(&batch.join("replay-2.jsonl")), true, &[], false).unwrap();
        assert_eq!(inputs.len(), 4);
        assert_eq!(inputs[0].target, "local-tools-2.jsonl");
        assert_eq!(inputs[0].bytes, 3);
        assert_eq!(inputs[0].sha256, crate::cassette::digest(b"{}\n"));
        assert_eq!(inputs[1].target, "tool-protocol-2.json");
        assert_eq!(inputs[1].sha256, crate::cassette::digest(b"protocol\n"));
        assert_eq!(inputs[2].target, "determinism-manifest-2.json");
        assert_eq!(inputs[3].target, "native-trace-2.jsonl");
        assert_eq!(inputs[3].bytes, 0);
        assert!(
            replay_private_inputs(Some(&batch.join("replay-2.jsonl")), false, &[], false)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_allows_recordings_without_determinism_extension() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-private-input-no-determinism-{}",
            crate::tools::runtime::unique_id()
        ));
        let batch = root.join("batch-1");
        std::fs::create_dir_all(&batch).unwrap();
        std::fs::write(batch.join("replay.jsonl"), b"provider tape\n").unwrap();
        std::fs::write(batch.join("local-tools.jsonl"), b"{}\n").unwrap();

        let inputs =
            replay_private_inputs(Some(&batch.join("replay.jsonl")), true, &[], false).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].target, "local-tools.jsonl");
        assert!(
            replay_private_inputs(Some(&batch.join("replay.jsonl")), false, &[], false)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_stages_each_declared_mcp_relay_sidecar() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-mcp-input-{}",
            crate::tools::runtime::unique_id()
        ));
        let batch = root.join("batch");
        std::fs::create_dir_all(&batch).unwrap();
        let replay = batch.join("replay.jsonl");
        std::fs::write(&replay, b"provider tape\n").unwrap();
        let relay = crate::agents::mcp_relay::empty_bundle().unwrap();
        std::fs::write(batch.join("mcp-relay-filesystem.jsonl"), &relay).unwrap();
        let servers = [crate::benchmark::McpServerConfig {
            id: "filesystem".into(),
            program: "fixture-mcp".into(),
            args: Vec::new(),
        }];
        let inputs = replay_private_inputs(Some(&replay), true, &servers, true).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].target, "mcp-relay-filesystem.jsonl");
        assert_eq!(inputs[0].sha256, crate::cassette::digest(&relay));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_allows_provider_tape_only_recordings() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-private-input-tape-only-{}",
            crate::tools::runtime::unique_id()
        ));
        let batch = root.join("batch-1");
        std::fs::create_dir_all(&batch).unwrap();
        std::fs::write(batch.join("replay.jsonl"), b"provider tape\n").unwrap();

        assert!(
            replay_private_inputs(Some(&batch.join("replay.jsonl")), true, &[], false)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replay_private_input_rejects_symlinked_tool_protocol() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-private-protocol-symlink-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("identity.json"), b"{}\n").unwrap();
        std::os::unix::fs::symlink(root.join("identity.json"), root.join("tool-protocol.json"))
            .unwrap();
        let error = match replay_private_inputs(Some(&root.join("replay.jsonl")), true, &[], false)
        {
            Ok(_) => panic!("symlinked protocol identity must be rejected"),
            Err(error) => error,
        };
        assert!(error.contains("sealed local-tool protocol identity"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_private_input_rejects_malformed_native_trace() {
        let root = std::env::temp_dir().join(format!(
            "asb-replay-private-input-malformed-native-trace-{}",
            crate::tools::runtime::unique_id()
        ));
        let batch = root.join("batch-1");
        std::fs::create_dir_all(&batch).unwrap();
        std::fs::write(batch.join("replay.jsonl"), b"provider tape\n").unwrap();
        std::fs::write(batch.join("native-trace.jsonl"), b"{}\n").unwrap();

        let error = match replay_private_inputs(Some(&batch.join("replay.jsonl")), true, &[], false)
        {
            Ok(_) => panic!("malformed native trace must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error, "sealed native replay trace is malformed");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn guest_environment_forwards_only_selected_adapter_invocation_settings() {
        let values = std::collections::BTreeMap::from([
            ("ASB_CODEX_SANDBOX_MODE", "danger-full-access"),
            ("CLAUDE_CODE_MAX_OUTPUT_TOKENS", "65536"),
            ("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1"),
            ("ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC", "1"),
            ("HTTPS_PROXY", "http://proxy.invalid:8443"),
            ("UNRELATED_HOST_VALUE", "must-not-cross"),
        ]);
        let lookup = |name: &str| values.get(name).map(|value| value.to_string());
        let codex = guest_environment("codex", lookup);
        assert_eq!(
            codex["ASB_CODEX_SANDBOX_MODE"],
            Value::String("danger-full-access".into())
        );
        assert_eq!(
            codex["HTTPS_PROXY"],
            Value::String("http://proxy.invalid:8443".into())
        );
        assert!(codex.get("UNRELATED_HOST_VALUE").is_none());

        let opencode = guest_environment("opencode", lookup);
        assert!(opencode.get("ASB_CODEX_SANDBOX_MODE").is_none());
        assert!(opencode.get("CLAUDE_CODE_MAX_OUTPUT_TOKENS").is_none());
        assert_eq!(opencode["ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC"], "1");
        assert_eq!(opencode["HTTPS_PROXY"], codex["HTTPS_PROXY"]);
        let claude = guest_environment("claude-code", lookup);
        assert_eq!(
            claude["CLAUDE_CODE_MAX_OUTPUT_TOKENS"],
            Value::String("65536".into())
        );
        assert!(claude.get("ASB_CODEX_SANDBOX_MODE").is_none());
        assert!(claude.get("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC").is_none());
        assert!(claude.get("ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC").is_none());
        let pi = guest_environment("pi", lookup);
        assert_eq!(pi["ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC"], "1");
        assert!(pi.get("ASB_OPENCODE_TOOL_HOOK_DIAGNOSTIC").is_none());
    }

    #[test]
    fn guest_project_projection_excludes_host_capabilities_and_survives_proxy_rewrite() {
        use std::io::Write;
        use std::process::Stdio;
        for instances in [
            Vec::new(),
            vec!["asb-host-only-0".into(), "asb-host-only-1".into()],
        ] {
            let host = crate::project::ProjectConfig {
                tools_dir: "host-tools".into(),
                workloads_dir: "host-workloads".into(),
                workspace_dir: "host-workspace".into(),
                cgroup_parent: Some("/host-only/cgroup".into()),
                perfetto_instances: instances.clone(),
                installation: crate::project::InstallationConfig::default(),
                replay: crate::project::ReplayConfig::default(),
                proxy: crate::project::NetworkProxy {
                    http: Some("http://localhost:1234/proxy".into()),
                    ..Default::default()
                },
            };
            let encoded = guest_project_configuration(&host).unwrap();
            let table: toml::Value = toml::from_str(&encoded).unwrap();
            assert_eq!(table.as_table().unwrap().len(), 4);
            assert!(table.get("perfetto_instances").is_none());
            assert!(table.get("cgroup_parent").is_none());
            let source = r#"
import sys,tomllib
from types import SimpleNamespace
sys.path.insert(0,sys.argv[1])
from asb_relay import forward_request
configuration=sys.stdin.read()
targets=[]
def start(values):
    targets.extend(values)
    return SimpleNamespace(ports=[2345])
result=forward_request({'project_configuration':configuration,'environment':{},'request':{'connection':{'base_url':'http://localhost:1234/v1'}}},start)
assert targets == [('localhost',1234)]
assert result['request']['connection']['base_url'] == 'http://localhost:2345/v1'
assert tomllib.loads(result['project_configuration'])['proxy']['http'] == 'http://localhost:2345/proxy'
sys.stdout.write(result['project_configuration'])
"#;
            let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/benchmarks");
            let mut child = Command::new("python3")
                .args(["-I", "-S", "-B", "-c", source])
                .arg(assets)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(encoded.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let guest: crate::project::ProjectConfig =
                toml::from_str(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
            assert_eq!(guest.tools_dir, ".asb-tools");
            assert_eq!(guest.workloads_dir, "workloads");
            assert_eq!(guest.workspace_dir, "workspace");
            assert_eq!(guest.cgroup_parent, None);
            assert!(guest.perfetto_instances.is_empty());
            assert_eq!(host.perfetto_instances, instances);
            assert_eq!(host.cgroup_parent.as_deref(), Some("/host-only/cgroup"));
        }
    }

    #[test]
    fn inspected_grade_requires_bound_identity_and_explicitly_unknown_execution() {
        let reference = super::super::recovery::AttemptReference {
            schema_version: 1,
            preparation_id: "a-b-c".into(),
            workload: "fixture".into(),
            task_id: "original-task".into(),
            dataset: super::super::session::DatasetIdentity {
                source: "fixture/dataset".into(),
                revision: "b".repeat(40),
                split: "test".into(),
            },
            artifacts: "unused".into(),
        };
        let original = json!({"schema_version":1,"scope":"retained-official-grade-not-execution-recovery",
            "task":{"workload":reference.workload,"task_id":reference.task_id,"dataset":reference.dataset,"attempt_id":format!("asb-{}","a".repeat(32))},
            "workload_baseline":{"kind":"upstream-task-definition","base_commit":"b".repeat(40)},
            "workload_evaluation":"upstream-harness","workload_success":false,"recorded_cleanup":"stopped-preserved",
            "evidence":{"task.json":{"sha256":"d".repeat(64),"bytes":100}},
            "process_success":null,"exit_code":null,"elapsed_ms":null,"token_usage":null,"steps":null});
        validate_inspected_grade(&original, &reference).unwrap();
        for evidence in [
            json!(null),
            json!({}),
            json!({"../task.json":{"sha256":"d".repeat(64),"bytes":1}}),
            json!({"/task.json":{"sha256":"d".repeat(64),"bytes":1}}),
            json!({"task.json":{"sha256":"bad","bytes":1}}),
            json!({"task.json":{"sha256":"d".repeat(64),"bytes":-1}}),
            json!({"task.json":{"sha256":"d".repeat(64),"bytes":513 * 1024 * 1024}}),
        ] {
            let mut forged = original.clone();
            forged["evidence"] = evidence;
            assert!(validate_inspected_grade(&forged, &reference).is_err());
        }
        for field in [
            "process_success",
            "exit_code",
            "elapsed_ms",
            "token_usage",
            "steps",
        ] {
            let mut forged = original.clone();
            forged[field] = json!(0);
            assert!(
                validate_inspected_grade(&forged, &reference).is_err(),
                "{field}"
            );
            forged.as_object_mut().unwrap().remove(field);
            assert!(
                validate_inspected_grade(&forged, &reference).is_err(),
                "missing {field}"
            );
        }
        for (field, value) in [
            ("scope", json!("complete")),
            ("workload_success", Value::Null),
            ("recorded_cleanup", json!("pending")),
            ("workload_evaluation", json!("adapter-smoke")),
        ] {
            let mut forged = original.clone();
            forged[field] = value;
            assert!(
                validate_inspected_grade(&forged, &reference).is_err(),
                "{field}"
            );
        }
        let mut forged = original.clone();
        forged["task"]["task_id"] = json!("another-task");
        assert!(validate_inspected_grade(&forged, &reference).is_err());
        forged = original.clone();
        forged["task"]["attempt_id"] = json!("invalid");
        assert!(validate_inspected_grade(&forged, &reference).is_err());
        forged = original;
        forged["workload_baseline"] = json!({"kind":"unavailable"});
        assert!(validate_inspected_grade(&forged, &reference).is_err());
    }

    fn session(results: &[Value], completed: bool) -> Session {
        let script = format!(
            "import json,sys\nresults=json.loads(sys.argv[1])\nprint(json.dumps(dict(event='ready')),flush=True)\nfor result in results:\n request=json.loads(sys.stdin.readline())\n assert request['op']=='evaluate'\n print(json.dumps(dict(event='evaluated',result=result)),flush=True)\nlast=sys.stdin.readline()\nassert bool(last)=={completed}\nif last: assert json.loads(last)['op']=='close'\nprint(json.dumps(dict(event='closed',cleanup='removed' if last else 'stopped-preserved')),flush=True)\n",
            completed = if completed { "True" } else { "False" },
        );
        let mut command = ControllerCommand::new("python3").unwrap();
        command.args([
            "-u",
            "-c",
            &script,
            &serde_json::to_string(results).unwrap(),
        ]);
        let mut controller = Controller::spawn(&mut command).unwrap();
        controller
            .receive(Instant::now() + Duration::from_secs(3))
            .unwrap();
        Session {
            snapshot: false,
            initial_material: Err("fixture has no captured initial material".into()),
            evaluation_seconds: EVALUATION_TIMEOUT_SECONDS,
            preparation_seconds: WORKLOAD_READY_TIMEOUT.as_secs(),
            task_default_execution_seconds: 1.0,
            process_lifetime: super::super::session::ProcessLifetime::Quiesce,
            controller,
            invocation: TaskInvocation {
                identity: TaskIdentity::local("fixture", Some("original-task")),
                input: "fixture issue".into(),
                workspace: "fixture-workspace".into(),
            },
            baseline: BaselineEvidence::UpstreamTaskDefinition {
                base_commit: "a".repeat(40),
            },
            guest_workspace: "/task".into(),
            agent_timeout: Duration::from_secs(1),
            measurement_active: false,
            preparation_active: false,
            resume_ack_deadline: None,
            resume_exec_id: None,
            resume_target: None,
            resume_target_sha256: None,
            cleanup_attempted: false,
            completed_grade: None,
            settlement: None,
            artifacts: "retained-attempt".into(),
            supervisor_diagnostic: None,
            #[cfg(target_os = "linux")]
            supervisor_observation: None,
            #[cfg(target_os = "linux")]
            supervisor_stream: None,
            #[cfg(target_os = "linux")]
            supervisor_stream_target: None,
            #[cfg(target_os = "linux")]
            supervisor_collector: None,
            #[cfg(target_os = "linux")]
            marker_transport: None,
        }
    }

    fn result(outcome: &str, resolved: Value) -> Value {
        json!({"workload":"fixture", "task_id":"original-task", "dataset":null,
               "outcome":outcome, "resolved":resolved})
    }

    #[test]
    fn only_matching_completed_grades_allow_destructive_session_finish() {
        for (outcome, resolved) in [
            ("resolved", true),
            ("unresolved", false),
            ("empty_submission", false),
        ] {
            let mut task = session(&[result(outcome, json!(resolved))], true);
            assert!(task.evaluate("").is_ok());
            assert!(task.completed_grade.is_some());
            task.finish().unwrap();
            assert!(task.completed_grade.is_none());
        }
        let mut wrong_task = result("resolved", json!(true));
        wrong_task["task_id"] = json!("another-task");
        for invalid in [
            result("evaluation_error", json!(false)),
            result("resolved", json!(false)),
            result("unresolved", json!(true)),
            result("resolved", Value::Null),
            wrong_task,
        ] {
            let mut task = session(&[invalid], false);
            assert!(task.evaluate("").is_err());
            assert!(task.completed_grade.is_none());
            let settlement = task.finish();
            assert!(
                settlement.is_ok(),
                "confirmed preservation is not uncertain cleanup: {settlement:?}"
            );
            assert!(task.cleanup_attempted);
            let settlement = settlement.unwrap();
            assert_eq!(
                settlement.disposition,
                ResourceDisposition::StoppedPreserved
            );
            assert!(settlement.diagnostic.is_none());
            assert_eq!(
                task.finish().unwrap(),
                settlement,
                "settled finish must not repeat cancellation"
            );
        }
    }

    #[test]
    fn ignored_evaluation_finish_uses_the_explicit_normal_close_path() {
        let mut task = session(&[], true);
        assert!(task.completed_grade.is_none());

        let settlement = task.finish_ignored_evaluation().unwrap();
        assert_eq!(settlement.disposition, ResourceDisposition::Removed);
        assert!(settlement.diagnostic.is_none());
    }

    #[test]
    fn later_evaluator_failure_cannot_reuse_an_earlier_grade_to_delete_work() {
        let mut task = session(
            &[
                result("unresolved", json!(false)),
                result("evaluation_error", json!(false)),
            ],
            false,
        );
        assert!(task.evaluate("").is_ok());
        assert!(task.completed_grade.is_some());
        assert!(task.evaluate("").is_err());
        assert!(task.completed_grade.is_none());
        assert!(
            task.finish().is_ok(),
            "later evaluator failure must preserve without authorizing removal"
        );
    }

    #[test]
    fn failed_close_keeps_its_diagnostic_after_confirmed_cached_preservation() {
        let mut task = session(&[], false);
        let script = "import json,sys\nprint(json.dumps(dict(event='ready')),flush=True)\nassert json.loads(sys.stdin.readline())['op']=='close'\nprint(json.dumps(dict(event='error',error_class='ExecutionError',reason='fixture close failure')),flush=True)\nassert sys.stdin.read()==''\nprint(json.dumps(dict(event='closed',cleanup='stopped-preserved')),flush=True)\nsys.exit(1)\n";
        let mut command = ControllerCommand::new("python3").unwrap();
        command.args(["-u", "-c", script]);
        task.controller = Controller::spawn(&mut command).unwrap();
        task.controller
            .receive(Instant::now() + Duration::from_secs(3))
            .unwrap();
        task.completed_grade = Some(
            CompletedGrade::decode(
                &json!({"event":"evaluated","result":result("unresolved", json!(false))}),
                &task.invocation.identity,
            )
            .unwrap(),
        );
        let settled = task.finish().unwrap();
        assert_eq!(settled.disposition, ResourceDisposition::StoppedPreserved);
        assert!(
            settled
                .diagnostic
                .as_ref()
                .unwrap()
                .contains("fixture close failure")
        );
        assert_eq!(task.finish().unwrap(), settled);
        assert_eq!(
            task.cancel().unwrap(),
            ResourceDisposition::StoppedPreserved
        );
        assert_eq!(task.finish().unwrap(), settled);
    }
}
