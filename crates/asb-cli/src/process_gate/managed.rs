//! Owned, proof-aware gate custody. A process exit alone is not tree quiescence.
use super::receipt::{self, Receiver};
use crate::process_cleanup::OwnedReaper;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::time::{Duration, Instant};

const STARTUP: Duration = Duration::from_secs(5);
// A measured principal can be preceded by bounded guest setup (for example
// a project-local runtime handoff).  Under a large replay cohort that setup
// can legitimately exceed the short guardian-admission window, while still
// being far below the benchmark execution budget.
const MEASURED_PRINCIPAL_STARTUP: Duration = Duration::from_secs(60);
const CLEANUP: Duration = Duration::from_secs(6);

/// Create fallback custody and the private channel before admitting a child.
pub(crate) struct Admission<'a> {
    receiver: Receiver,
    writer: UnixStream,
    control: Option<(super::control::Parent, UnixStream)>,
    keeper: OwnedReaper,
    command: &'a mut Command,
    observation_only: bool,
    role: &'static str,
    diagnostic_program: &'static str,
}

impl<'a> Admission<'a> {
    pub(crate) fn new(validated: crate::launch::ValidatedGate<'a>) -> io::Result<Self> {
        Self::prepare(validated, false, "command")
    }

    pub(crate) fn with_principal_control(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        Self::prepare(validated, true, "controlled-principal")
    }

    pub(crate) fn with_busy_exec_retry(self) -> Self {
        self.command.env(
            super::RETRY_BUSY_EXEC,
            if self.role == "natural-descendants" {
                "measured"
            } else {
                "direct"
            },
        );
        self
    }

    /// Request a second, actual-principal gate for agent-only collectors.
    pub(crate) fn with_measured_principal(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::prepare(validated, true, "measured-principal")?;
        admission.command.env(super::MEASURE_PRINCIPAL, "1");
        admission
            .control
            .as_mut()
            .expect("controlled gate")
            .0
            .expect_principal();
        admission.observation_only = true;
        Ok(admission)
    }

    /// Request an externally measured principal and retain the private
    /// interruption capability for a foreground command.
    pub(crate) fn with_measured_principal_control(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::prepare(validated, true, "controlled-measured-principal")?;
        admission.command.env(super::MEASURE_PRINCIPAL, "1");
        admission
            .control
            .as_mut()
            .expect("controlled gate")
            .0
            .expect_principal();
        Ok(admission)
    }

    /// Observe the complete descendant lifetime without terminating live children.
    pub(crate) fn with_natural_descendants(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::with_measured_principal_control(validated)?;
        admission.role = "natural-descendants";
        admission.command.env(super::NATURAL_DESCENDANTS, "1");
        use std::os::unix::process::CommandExt;
        unsafe {
            admission.command.pre_exec(|| {
                let mut signals = std::mem::zeroed::<libc::sigset_t>();
                libc::sigemptyset(&mut signals);
                libc::sigaddset(&mut signals, libc::SIGTERM);
                if libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(admission)
    }

    /// Keep a diagnostic principal in the measured launcher after resume.
    pub(crate) fn with_probe_principal(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::with_natural_descendants(validated)?;
        admission.command.env(super::PROBE_PRINCIPAL, "1");
        admission
            .control
            .as_mut()
            .expect("controlled gate")
            .0
            .expect_probe_principal();
        Ok(admission)
    }

    pub(crate) fn with_principal_observation(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::prepare(validated, true, "observed-principal")?;
        admission.observation_only = true;
        Ok(admission)
    }

    /// A cancelled workload controller must finish stopping its owned guest.
    pub(crate) fn with_workload_controller(
        validated: crate::launch::ValidatedGate<'a>,
    ) -> io::Result<Self> {
        let mut admission = Self::with_principal_observation(validated)?;
        admission.role = "workload-controller";
        admission.command.env(super::WORKLOAD_CLEANUP, "1");
        Ok(admission)
    }

    fn prepare(
        validated: crate::launch::ValidatedGate<'a>,
        controlled: bool,
        role: &'static str,
    ) -> io::Result<Self> {
        let (command, diagnostic_program) = validated.into_parts();
        command.env_remove(super::MEASURE_PRINCIPAL);
        command.env_remove(super::PROBE_PRINCIPAL);
        command.env_remove(super::PROBE_WITNESS_FD);
        command.env_remove(super::WORKLOAD_CLEANUP);
        command.env_remove(super::NATURAL_DESCENDANTS);
        command.env_remove(super::RETRY_BUSY_EXEC);
        command.env_remove(super::ORIGINAL_TERM_BLOCKED);
        let keeper = OwnedReaper::new("asb-gate-custody").map_err(io::Error::other)?;
        let (receiver, writer) = Receiver::pair()?;
        let fd = writer.as_raw_fd();
        command.env(receipt::ENV_FD, fd.to_string());
        super::install_receipt(command, fd);
        let control = if controlled {
            let (parent, peer) = super::control::Parent::pair()?;
            let fd = peer.as_raw_fd();
            command.env(super::control::ENV_FD, fd.to_string());
            super::install_receipt(command, fd);
            Some((parent, peer))
        } else {
            // Ordinary gates must never adopt a stale inherited control FD.
            command.env_remove(super::control::ENV_FD);
            None
        };
        Ok(Self {
            receiver,
            writer,
            control,
            keeper,
            command,
            observation_only: false,
            role,
            diagnostic_program,
        })
    }

    pub(crate) fn spawn(self) -> io::Result<ManagedGate> {
        self.spawn_with_startup_timeout(STARTUP)
    }

    /// Use a bounded startup allowance when an owned principal must enter a
    /// kernel-serialized initialization path before it can publish its gate
    /// receipt. Ordinary launches retain the short default through `spawn`.
    pub(crate) fn spawn_with_startup_timeout(
        self,
        startup_timeout: Duration,
    ) -> io::Result<ManagedGate> {
        if !(STARTUP..=MEASURED_PRINCIPAL_STARTUP).contains(&startup_timeout) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "process gate startup timeout must be between 5 and 60 seconds",
            ));
        }
        if self.role == "natural-descendants" {
            let mut current = unsafe { std::mem::zeroed::<libc::sigset_t>() };
            let result =
                unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut current) };
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result));
            }
            if unsafe { libc::sigismember(&current, libc::SIGTERM) } == 1 {
                self.command.env(super::ORIGINAL_TERM_BLOCKED, "1");
            }
        }
        let child = self.command.spawn()?;
        let Self {
            receiver,
            writer,
            keeper,
            control,
            observation_only,
            role,
            diagnostic_program,
            ..
        } = self;
        drop(writer);
        let control = control.map(|(parent, peer)| {
            drop(peer);
            parent
        });
        Ok(ManagedGate {
            child: Some(child),
            receiver,
            keeper,
            admitted: false,
            complete: None,
            observed: None,
            startup_deadline: Instant::now() + startup_timeout,
            control,
            observation_only,
            role,
            diagnostic_program,
            #[cfg(test)]
            readiness_delay: None,
        })
    }
}

pub(crate) struct ManagedGate {
    child: Option<Child>,
    receiver: Receiver,
    keeper: OwnedReaper,
    admitted: bool,
    complete: Option<ExitStatus>,
    observed: Option<ExitStatus>,
    startup_deadline: Instant,
    control: Option<super::control::Parent>,
    observation_only: bool,
    role: &'static str,
    diagnostic_program: &'static str,
    #[cfg(test)]
    readiness_delay: Option<Duration>,
}

#[cfg(test)]
thread_local! {
    static PROOF_WORKER_SPAWN_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn inject_proof_worker_spawn_failure() {
    PROOF_WORKER_SPAWN_FAULT.set(true);
}

impl ManagedGate {
    #[cfg(test)]
    pub(crate) fn lose_receipt_for_test(&self) {
        self.receiver.shut_read_for_test();
    }
    pub(crate) fn id(&self) -> u32 {
        self.child.as_ref().expect("owned gate").id()
    }

    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut()?.stdout.take()
    }

    pub(crate) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut()?.stdin.take()
    }

    pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut()?.stderr.take()
    }

    pub(crate) fn resume(&mut self) -> io::Result<()> {
        self.resume_when(|| true).map(|_| ())
    }

    /// Check an operation's cancellation/deadline after readiness, immediately
    /// before CONT. A false condition retains the stopped guardian in custody.
    pub(crate) fn resume_when(
        &mut self,
        continue_operation: impl FnOnce() -> bool,
    ) -> io::Result<bool> {
        self.wait_stopped()?;
        if !continue_operation() {
            return Ok(false);
        }
        if unsafe { libc::kill(self.id() as i32, libc::SIGCONT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }

    /// Admit an optional operation only while its caller's budget remains.
    pub(crate) fn resume_before(
        &mut self,
        deadline: Instant,
        interrupted: impl Fn() -> bool,
    ) -> io::Result<bool> {
        self.wait_stopped_before(Some(deadline), &interrupted)?;
        if Instant::now() >= deadline || interrupted() {
            return Ok(false);
        }
        if unsafe { libc::kill(self.id() as i32, libc::SIGCONT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }

    /// Resume the guardian, then wait for its exact direct principal to stop
    /// before exec. The caller may attach collectors and externally resume it.
    pub(crate) fn start_measured_principal(&mut self) -> io::Result<u32> {
        self.start_measured_principal_when(|| true)?
            .ok_or_else(|| io::Error::other("unconditional principal startup cancelled"))
    }

    pub(crate) fn start_measured_principal_when(
        &mut self,
        continue_operation: impl Fn() -> bool,
    ) -> io::Result<Option<u32>> {
        self.wait_stopped()?;
        if self.role == "natural-descendants" && !self.receiver.natural_supported {
            return Err(io::Error::other(
                "runtime gate does not support natural descendant observation",
            ));
        }
        if !self.resume_when(&continue_operation)? {
            return Ok(None);
        }
        let deadline = Instant::now() + MEASURED_PRINCIPAL_STARTUP;
        loop {
            if !continue_operation() {
                return Ok(None);
            }
            let gate = self.id();
            let control = self
                .control
                .as_mut()
                .ok_or_else(|| io::Error::other("measured principal control is missing"))?;
            control.poll(gate)?;
            if let Some(pid) = control.principal {
                let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
                let mut stopped = false;
                let mut parent = None;
                for line in status.lines() {
                    if line.starts_with("State:") {
                        stopped = line.split_whitespace().nth(1) == Some("T");
                    }
                    if let Some(value) = line.strip_prefix("PPid:") {
                        parent = value.trim().parse::<u32>().ok();
                    }
                }
                if stopped && parent == Some(gate) {
                    return Ok(Some(pid));
                }
                if parent != Some(gate) {
                    return Err(io::Error::other("measured principal changed parent"));
                }
            }
            if self
                .child
                .as_mut()
                .expect("owned gate")
                .try_wait()?
                .is_some()
            {
                return Err(io::Error::other(
                    "guardian exited before principal readiness",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "measured principal readiness deadline exceeded",
                ));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Resume only this guardian's proven stopped principal, using a pidfd so
    /// an exit/PID-reuse race cannot signal an unrelated process.
    pub(crate) fn resume_measured_principal(&mut self, pid: u32) -> io::Result<()> {
        self.resume_measured_principal_when(pid, || true)
            .map(|_| ())
    }

    pub(crate) fn resume_measured_principal_when(
        &mut self,
        pid: u32,
        continue_operation: impl FnOnce() -> bool,
    ) -> io::Result<bool> {
        use std::os::fd::{FromRawFd, OwnedFd};
        let gate = self.id();
        let control = self
            .control
            .as_mut()
            .ok_or_else(|| io::Error::other("measured principal control is missing"))?;
        control.poll(gate)?;
        if control.principal != Some(pid) || control.exited.is_some() {
            return Err(io::Error::other(
                "measured principal differs from guardian custody",
            ));
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pidfd_open returns a newly owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        let parent = status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .and_then(|p| p.trim().parse::<u32>().ok());
        let stopped = status
            .lines()
            .any(|l| l.starts_with("State:") && l.split_whitespace().nth(1) == Some("T"));
        if parent != Some(gate) || !stopped {
            return Err(io::Error::other(
                "measured principal is not stopped under its owned guardian",
            ));
        }
        if !continue_operation() {
            return Ok(false);
        }
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGCONT,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }

    /// Establish current-ABI custody without admitting the application. This
    /// is also revalidated before CONT after any shared launch rendezvous.
    pub(crate) fn wait_stopped(&mut self) -> io::Result<()> {
        self.wait_stopped_before(None, || false)
    }

    fn wait_stopped_before(
        &mut self,
        requested_deadline: Option<Instant>,
        interrupted: impl Fn() -> bool,
    ) -> io::Result<()> {
        #[cfg(test)]
        if let Some(delay) = self.readiness_delay.take() {
            std::thread::sleep(delay);
        }
        let deadline = match (self.admitted, requested_deadline) {
            (false, Some(deadline)) => Some(self.startup_deadline.min(deadline)),
            (false, None) => Some(self.startup_deadline),
            (true, deadline) => Some(deadline.unwrap_or_else(|| Instant::now() + STARTUP)),
        };
        loop {
            if interrupted() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "gate admission interrupted",
                ));
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(incompatible(
                    "no valid Hello and stopped readiness before deadline",
                ));
            }
            self.receiver.poll(self.id()).map_err(incompatible)?;
            let id = self.id();
            if let Some(control) = self.control.as_mut() {
                control.poll(id).map_err(incompatible)?;
            }
            if let Some(status) = self.child.as_mut().expect("owned gate").try_wait()? {
                self.observed = Some(status);
                return Err(incompatible("gate exited before admission"));
            }
            if self.receiver.hello && self.control.as_ref().is_none_or(|control| control.ready) {
                let status = std::fs::read_to_string(format!("/proc/{}/status", self.id()))?;
                if status.lines().any(|line| {
                    line.starts_with("State:") && line.split_whitespace().nth(1) == Some("T")
                }) {
                    // From here this current-ABI gate owns all cleanup. Never
                    // send KILL to it, even if CONT or a later receipt fails.
                    self.admitted = true;
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.complete {
            return Ok(Some(status));
        }
        if self.child.is_none() {
            return Err(io::Error::other(
                "native gate retained in wait-only custody; cleanup is unconfirmed",
            ));
        }
        self.receiver.poll(self.id())?;
        let id = self.id();
        if let Some(control) = self.control.as_mut() {
            control.observe(id, false);
        }
        let status = match self.observed {
            Some(status) => Some(status),
            None => self.child.as_mut().expect("owned gate").try_wait()?,
        };
        self.observed = status;
        if let Some(status) = status {
            // Child exit synchronizes its final write, but a prior nonblocking
            // read may have raced it. Poll once more; never wait for EOF, which
            // may be held by a duplicated descriptor in a protocol fixture.
            self.receiver.poll(self.id())?;
            let id = self.id();
            if let Some(control) = self.control.as_mut() {
                // The guardian's exit proves it flushed its control stream,
                // but the final principal-exit frame can become readable just
                // after the pre-wait poll above. Consume it before final
                // observation: `observe(..., true)` deliberately marks a
                // missing exit as malformed, so doing that first permanently
                // discards a valid frame delivered in this settlement turn.
                // This is optional observation. Keep the independently
                // verified guardian receipt authoritative even when the
                // private observation stream is malformed; `observe` records
                // that condition below without invalidating base cleanup.
                let _ = control.poll(id);
                control.observe(id, true);
            }
            let code = self.receiver.quiescent.ok_or_else(|| io::Error::other(format!(
                "native gate exited without a quiescence receipt; descendant cleanup is unconfirmed; role={} program={} gate_pid={} exit={status:?}",
                self.role, self.diagnostic_program, self.id()
            )))?;
            if status.code() != Some(i32::from(code)) {
                return Err(io::Error::other(
                    "native gate exit disagrees with quiescence receipt",
                ));
            }
            self.complete = Some(status);
        }
        Ok(status)
    }

    #[cfg(test)]
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub(crate) fn stop(&mut self) -> io::Result<ExitStatus> {
        self.stop_before(Instant::now() + CLEANUP)
    }

    /// A caller with an existing cleanup budget must not gain a fresh six
    /// seconds during transfer/Drop. Admitted guardians remain wait-only.
    pub(crate) fn stop_until(&mut self, deadline: Instant) -> io::Result<ExitStatus> {
        self.stop_before(deadline)
    }

    /// Request cancellation without surrendering proof-aware custody. Only an
    /// established current-ABI guardian may receive this fixed protocol signal.
    /// The caller must retain this gate until `try_wait` confirms quiescence.
    pub(crate) fn request_cancel(&mut self) -> io::Result<()> {
        if self.complete.is_some() || self.observed.is_some() {
            return Ok(());
        }
        if !self.admitted {
            self.wait_stopped()?;
        }
        for signal in [libc::SIGTERM, libc::SIGCONT] {
            if unsafe { libc::kill(self.id() as i32, signal) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub(crate) fn cancel_unadmitted_until(
        &mut self,
        deadline: Instant,
    ) -> Option<io::Result<ExitStatus>> {
        (!self.admitted).then(|| self.stop_starting_before(deadline, Child::try_wait, false))
    }

    /// Kill an unknown, never-admitted launcher without waiting or resuming it.
    /// The caller must subsequently confirm its exact reap.
    pub(crate) fn cancel_unadmitted_now(&mut self) -> Option<io::Result<()>> {
        if self.admitted {
            return None;
        }
        if self.complete.is_some() || self.observed.is_some() {
            return Some(Ok(()));
        }
        Some(
            self.child
                .as_mut()
                .ok_or_else(|| io::Error::other("startup gate no longer owned"))
                .and_then(Child::kill),
        )
    }

    #[cfg(test)]
    pub(crate) fn cancel_unadmitted_inject_observation_error(
        &mut self,
    ) -> Option<io::Result<ExitStatus>> {
        (!self.admitted).then(|| {
            self.stop_starting_before(
                Instant::now() + CLEANUP,
                |_| {
                    Err(io::Error::other(
                        "injected startup cleanup observation failure",
                    ))
                },
                false,
            )
        })
    }

    /// Cancel optional startup without waiting beyond the caller's budget.
    /// An admitted stopped guardian must be continued to process cancellation.
    pub(crate) fn cancel_optional_start_until(
        &mut self,
        deadline: Instant,
    ) -> Option<io::Result<ExitStatus>> {
        if self.admitted {
            match self.request_cancel() {
                Ok(()) => None,
                Err(error) => Some(Err(error)),
            }
        } else {
            self.cancel_unadmitted_until(deadline)
        }
    }

    pub(crate) fn guardian_failed(&self) -> bool {
        self.receiver.guardian_failed
    }

    /// True only after an admitted guardian's matching quiescence receipt and
    /// exit status have both been validated.
    pub(crate) fn quiescence_confirmed(&self) -> bool {
        self.admitted && self.complete.is_some() && self.receiver.quiescent.is_some()
    }

    /// A request acknowledgement is not completion. Callers still need the
    /// existing guardian exit plus quiescence proof before parsing captures.
    pub(crate) fn interrupt_principal(&mut self, deadline: Instant) -> io::Result<()> {
        if self.observation_only
            || !self.admitted
            || self.complete.is_some()
            || self.observed.is_some()
        {
            return Err(io::Error::other(
                "principal interruption requires a live admitted controlled gate",
            ));
        }
        let id = self.id();
        let control = self
            .control
            .as_mut()
            .ok_or_else(|| io::Error::other("gate has no principal-control capability"))?;
        control.poll(id)?;
        control.interrupt(deadline)
    }

    pub(crate) fn principal_exit(&self) -> Option<super::control::PrincipalExit> {
        self.control.as_ref().and_then(|control| control.exited)
    }

    /// Drain a final principal-control frame after the guardian has settled.
    /// The child exit makes the stream finite, but a nonblocking poll may have
    /// raced the final frame by one scheduler turn.
    pub(crate) fn refresh_principal_exit(
        &mut self,
    ) -> io::Result<Option<super::control::PrincipalExit>> {
        let id = self
            .child
            .as_ref()
            .ok_or_else(|| {
                io::Error::other("gate retained in wait-only custody; principal exit unavailable")
            })?
            .id();
        if let Some(control) = self.control.as_mut() {
            control.poll(id)?;
            return Ok(control.exited);
        }
        Ok(None)
    }

    pub(crate) fn principal_observation(&self) -> crate::process_termination::Observation {
        self.control.as_ref().map_or_else(
            crate::process_termination::Observation::default,
            super::control::Parent::observation,
        )
    }

    pub(crate) fn interruption_acknowledged(&self) -> bool {
        self.control
            .as_ref()
            .is_some_and(|control| control.acknowledged)
    }

    /// Transfer a live guardian to wait-only custody and return a receipt for
    /// its exact reap. Callers retaining capture resources can use the receipt
    /// to preserve their own proof-aware lifetime without blocking a worker.
    pub(crate) fn retain_until_reaped(
        &mut self,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.child
            .take()
            .map(|child| self.keeper.adopt_wait_only_with_receipt(child))
    }

    /// Retain the complete guardian until its matching quiescence proof is
    /// observed. A reaped guardian without that proof cannot release owners.
    pub(crate) fn retain_until_quiescent(self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let proven = Arc::new(AtomicBool::new(false));
        let receipt = Arc::clone(&proven);
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Self>(0);
        #[cfg(test)]
        let inject_failure = PROOF_WORKER_SPAWN_FAULT.replace(false);
        #[cfg(not(test))]
        let inject_failure = false;
        let worker = if inject_failure {
            Err(io::Error::other(
                "injected proof custody worker spawn failure",
            ))
        } else {
            std::thread::Builder::new()
                .name("asb-gate-proof-custody".into())
                .spawn(move || {
                    let Ok(mut gate) = receiver.recv() else {
                        return;
                    };
                    loop {
                        match gate.try_wait() {
                            Ok(Some(_)) if gate.quiescence_confirmed() => {
                                receipt.store(true, Ordering::Release);
                                return;
                            }
                            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                            _ => return,
                        }
                    }
                })
        };
        if worker.is_err() {
            std::mem::forget(self);
        } else if let Err(error) = sender.send(self) {
            std::mem::forget(error.0);
        }
        proven
    }

    fn stop_before(&mut self, deadline: Instant) -> io::Result<ExitStatus> {
        if let Some(status) = self.complete {
            return Ok(status);
        }
        if self.child.is_none() {
            return Err(io::Error::other(
                "native gate retained in wait-only custody; cleanup is unconfirmed",
            ));
        }
        if !self.admitted {
            return self.stop_starting_before(deadline, Child::try_wait, true);
        } else {
            loop {
                match self.try_wait() {
                    Ok(Some(status)) => return Ok(status),
                    Ok(None) => {}
                    Err(error) => {
                        if self.observed.is_none() {
                            unsafe {
                                libc::kill(self.id() as i32, libc::SIGTERM);
                                libc::kill(self.id() as i32, libc::SIGCONT);
                            }
                        }
                        self.handoff();
                        return Err(io::Error::other(format!(
                            "{error}; gate retained in wait-only custody"
                        )));
                    }
                }
                unsafe {
                    libc::kill(self.id() as i32, libc::SIGTERM);
                    libc::kill(self.id() as i32, libc::SIGCONT);
                }
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        self.handoff();
        Err(io::Error::other(
            "native gate cleanup deadline exceeded; descendant cleanup is unconfirmed; gate retained in wait-only custody",
        ))
    }

    fn handoff(&mut self) {
        if let Some(child) = self.child.take() {
            self.keeper.adopt_wait_only(child);
        }
    }

    fn stop_starting_before(
        &mut self,
        deadline: Instant,
        mut poll: impl FnMut(&mut Child) -> io::Result<Option<ExitStatus>>,
        handoff_on_failure: bool,
    ) -> io::Result<ExitStatus> {
        // Never TERM or CONT an unknown/legacy stopped launcher. Its watcher
        // may translate TERM into CONT and thereby launch work.
        if let Some(status) = self.observed {
            self.complete = Some(status);
            return Ok(status);
        }
        let child = self.child.as_mut().expect("owned startup gate");
        let _ = child.kill();
        loop {
            match poll(child) {
                Ok(Some(status)) => {
                    self.complete = Some(status);
                    return Ok(status);
                }
                Ok(None) => {}
                Err(error) => {
                    if handoff_on_failure {
                        self.handoff();
                        return Err(io::Error::other(format!(
                            "cannot confirm startup gate cleanup: {error}; gate retained in wait-only custody"
                        )));
                    }
                    return Err(io::Error::other(format!(
                        "cannot confirm startup gate cleanup: {error}"
                    )));
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if handoff_on_failure {
            self.handoff();
            return Err(io::Error::other(
                "startup gate cleanup deadline exceeded; gate retained in wait-only custody",
            ));
        }
        Err(io::Error::other("startup gate cleanup deadline exceeded"))
    }
}

impl Drop for ManagedGate {
    fn drop(&mut self) {
        let pid = self.child.as_ref().map(Child::id);
        if self.child.is_some()
            && self.complete.is_none()
            && let Err(error) = self.stop()
        {
            eprintln!(
                "asb process gate cleanup: role={} gate_pid={pid:?} admitted={} observed_exit={:?}: {error}",
                self.role, self.admitted, self.observed
            );
        }
    }
}

fn incompatible(reason: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "ASB process gate ABI is incompatible: {reason}; rebuild ASB and use the current ASB runtime"
    ))
}

#[cfg(test)]
mod tests;
