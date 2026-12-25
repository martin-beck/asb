//! Lifetime binding for the exclusive native gate, including its stopped phase.
#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

static CANCELLED: AtomicBool = AtomicBool::new(false);
static CANCELLATION_FD: AtomicI32 = AtomicI32::new(-1);
static CHILD_EVENT_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn cancel(_: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
    let value = 1_u64;
    // Nonblocking eventfd write is async-signal-safe. Wake the separate child
    // even when cancellation races with the gate entering SIGSTOP.
    unsafe {
        libc::write(
            CANCELLATION_FD.load(Ordering::Relaxed),
            (&value as *const u64).cast(),
            std::mem::size_of_val(&value),
        );
    }
}

extern "C" fn child_event(_: libc::c_int) {
    let value = 1_u64;
    // A ptrace stop is reported as SIGCHLD.  The exclusive gate consumes the
    // corresponding wait status; this handler only makes its descriptor poll
    // wake without a timer or a syscall-sampling thread.
    unsafe {
        libc::write(
            CHILD_EVENT_FD.load(Ordering::Relaxed),
            (&value as *const u64).cast(),
            std::mem::size_of_val(&value),
        );
    }
}

pub(super) struct Owner {
    process: OwnedFd,
    cancellation: OwnedFd,
    child_events: OwnedFd,
    watcher_done: OwnedFd,
    watcher: libc::pid_t,
}

struct TraceState {
    root: libc::pid_t,
    tracees: BTreeMap<libc::pid_t, u64>,
    newborn: BTreeSet<libc::pid_t>,
    exited: BTreeSet<u64>,
    started: bool,
    pending_interrupt: bool,
    root_status: Option<std::process::ExitStatus>,
}

impl TraceState {
    fn new(root: libc::pid_t) -> Self {
        Self {
            root,
            tracees: BTreeMap::from([(root, crate::agents::native_trace::ROOT_PROCESS)]),
            newborn: BTreeSet::new(),
            exited: BTreeSet::new(),
            started: false,
            pending_interrupt: false,
            root_status: None,
        }
    }

    fn request_interrupt_before_start(&mut self) -> bool {
        if self.started {
            false
        } else {
            self.pending_interrupt = true;
            true
        }
    }

    fn admit_or_interrupt(&mut self, newly_requested: bool) -> bool {
        self.started = true;
        self.pending_interrupt || newly_requested
    }

    fn remove_terminal(&mut self, pid: libc::pid_t) -> u64 {
        self.tracees.remove(&pid).expect("known terminal tracee")
    }
}

impl Owner {
    pub(super) fn bind(receipt_fd: Option<i32>, control_fd: Option<i32>) -> io::Result<Self> {
        let parent = unsafe { libc::getppid() };
        let expected = match std::env::var("ASB_GATE_OWNER_PID") {
            Ok(value) => value
                .parse::<libc::pid_t>()
                .map_err(|_| io::Error::other("invalid native gate owner identity"))?,
            Err(std::env::VarError::NotPresent) => parent,
            Err(_) => return Err(io::Error::other("invalid native gate owner identity")),
        };
        // The gate executable is still single threaded at this point.
        unsafe { std::env::remove_var("ASB_GATE_OWNER_PID") };
        if expected <= 1 || parent != expected {
            return Err(io::Error::other("native gate owner already exited"));
        }
        let process = pin(expected)?;
        let mut owner = Self {
            process,
            cancellation: event()?,
            child_events: event()?,
            watcher_done: event()?,
            watcher: -1,
        };
        if unsafe { libc::getppid() } != expected || owner.cancelled()? {
            return Err(io::Error::other("native gate owner exited during binding"));
        }
        // This handler belongs only to the exclusive gate executable, never
        // the shared runner or the client (exec resets caught dispositions).
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = cancel as *const () as usize;
        CANCELLATION_FD.store(owner.cancellation.as_raw_fd(), Ordering::Relaxed);
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        owner.install_child_waker()?;
        owner.watcher = owner.start_waker(receipt_fd, control_fd)?;
        Ok(owner)
    }

    pub(super) fn cancelled(&self) -> io::Result<bool> {
        if CANCELLED.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let mut descriptor = libc::pollfd {
            fd: self.process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(CANCELLED.load(Ordering::Relaxed))
            } else {
                Err(error)
            };
        }
        Ok(descriptor.revents != 0)
    }

    /// Once the externally measured principal is resumed, it waits on the
    /// trace readiness descriptor until lifecycle tracing is attached.
    pub(super) fn wait_for_principal_resume(
        &self,
        child: &mut std::process::Child,
        mut control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if self.cancelled()? {
                return Err(io::Error::other(
                    "native gate owner exited during principal admission",
                ));
            }
            if child.try_wait()?.is_some() {
                return Err(io::Error::other(
                    "measured principal exited before trace admission",
                ));
            }
            match control.as_mut().map(|control| control.take_interrupt()) {
                Some(Ok(true)) => return Ok(false),
                Some(Err(_)) => control = None,
                _ => {}
            }
            let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
            let state = status
                .lines()
                .find(|line| line.starts_with("State:"))
                .and_then(|line| line.split_whitespace().nth(1));
            match state {
                Some("T") => (),
                Some(_) => return Ok(true),
                None => return Err(io::Error::other("measured principal state is unavailable")),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "measured principal was not resumed",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn interrupt_before_trace(
        &self,
        child: &mut std::process::Child,
        mut control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<std::process::ExitStatus> {
        let principal = pin(child.id() as libc::pid_t)?;
        self.interrupt_principal(&principal, control.as_deref_mut())?;
        // A stopped measured launcher must run to receive its pending signal.
        if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGCONT) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        self.finish_interrupted_launcher(child, &principal, control)
    }

    fn finish_interrupted_launcher(
        &self,
        child: &mut std::process::Child,
        principal: &OwnedFd,
        mut control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<std::process::ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                if let Some(control) = control.as_mut() {
                    control.exited(status)?;
                }
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                principal.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        self.wait(child, control)
    }

    fn wait_for_trace_launcher(
        &self,
        child: &mut std::process::Child,
        principal: &OwnedFd,
        started: &OwnedFd,
        mut control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut descriptors = [
            libc::pollfd {
                fd: self.process.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.cancellation.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: principal.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: started.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control.as_ref().map_or(-1, |control| control.descriptor()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            if self.cancelled()? {
                return Err(io::Error::other(
                    "native gate owner exited during trace admission",
                ));
            }
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!(
                    "native trace launcher exited before readiness: {status}"
                )));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native trace launcher readiness deadline exceeded",
                ));
            }
            let timeout = remaining.as_millis().min(i32::MAX as u128) as i32;
            let result = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    timeout.max(1),
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if self.cancelled()? {
                return Err(io::Error::other(
                    "native gate owner exited during trace admission",
                ));
            }
            if descriptors[4].revents != 0 {
                match control.as_mut().map(|control| control.take_interrupt()) {
                    Some(Ok(true)) => {
                        return Ok(false);
                    }
                    Some(Err(_)) => {
                        control = None;
                        descriptors[4].fd = -1;
                    }
                    _ => {}
                }
            }
            if descriptors[3].revents & libc::POLLIN != 0 {
                let mut value = 0_u64;
                let read = unsafe {
                    libc::read(
                        started.as_raw_fd(),
                        (&mut value as *mut u64).cast(),
                        std::mem::size_of_val(&value),
                    )
                };
                if read == std::mem::size_of_val(&value) as isize && value == 1 {
                    return Ok(true);
                }
                return Err(io::Error::other("invalid native trace launcher readiness"));
            }
        }
    }

    pub(super) fn wait(
        &self,
        child: &mut std::process::Child,
        mut control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<std::process::ExitStatus> {
        let principal = pin(child.id() as libc::pid_t)?;
        let mut descriptors = [
            libc::pollfd {
                fd: self.process.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.cancellation.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: principal.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control.as_ref().map_or(-1, |control| control.descriptor()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            if self.cancelled()? {
                return Err(io::Error::other(
                    "native gate execution cancelled or owner exited",
                ));
            }
            if let Some(status) = child.try_wait()? {
                if let Some(control) = control.as_mut() {
                    control.exited(status).map_err(|error| {
                        io::Error::other(format!(
                            "cannot deliver final controlled principal exit: {error}"
                        ))
                    })?;
                }
                return Ok(status);
            }
            let interrupt = match control.as_mut().map(|control| control.take_interrupt()) {
                Some(Ok(interrupt)) => interrupt,
                Some(Err(_)) => {
                    control = None;
                    descriptors[3].fd = -1;
                    false
                }
                None => false,
            };
            if interrupt {
                // Only the exact directly owned principal pinned before this
                // wait can receive this fixed operation. The guardian remains
                // uncancelled to permit graceful target flush and quiescence.
                // A pidfd signal can succeed for an unreaped zombie. Only an
                // unreadable exit fd proves this exact child was still live
                // after the interruption request was received.
                self.interrupt_principal(&principal, control.as_deref_mut())?;
            }
            // No sampling thread or busy polling is added to the measured
            // interval. Principal exit, owner exit and cancellation all wake
            // this process through kernel descriptors.
            if unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    -1,
                )
            } < 0
            {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    /// Wait for a client launched under ptrace lifecycle observation.
    ///
    /// The gate stays the only reaper.  Unlike `PTRACE_SYSCALL`, the target is
    /// stopped only at process lifecycle transitions, so this has no
    /// per-syscall cost in the measured interval.  Kernel PIDs remain solely
    /// in this short-lived table; the durable trace contains trace-local IDs.
    pub(super) fn wait_traced(
        &self,
        child: &mut std::process::Child,
        mut control: Option<&mut super::control::ChildControl>,
        trace: &mut crate::agents::native_trace::GateWriter,
        ready: &super::TraceReadiness,
        root_executable: Option<crate::agents::native_trace::Blob>,
    ) -> io::Result<std::process::ExitStatus> {
        let root = child.id() as libc::pid_t;
        let principal = pin(root)?;
        if !self.wait_for_trace_launcher(
            child,
            &principal,
            &ready.started,
            control.as_deref_mut(),
        )? {
            self.interrupt_principal(&principal, control.as_deref_mut())?;
            return self.finish_interrupted_launcher(child, &principal, control);
        }
        attach_lifecycle_trace(root)?;
        #[cfg(test)]
        ATTACH_READY.with(|slot| {
            if let Some(sender) = slot.borrow_mut().take() {
                sender.send(()).unwrap();
            }
        });
        let mut state = TraceState::new(root);
        let mut descriptors = [
            libc::pollfd {
                fd: self.process.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.cancellation.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.child_events.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control.as_ref().map_or(-1, |control| control.descriptor()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        #[cfg(test)]
        let mut defer_initial_stop = true;
        loop {
            if self.cancelled()? {
                let _ = self.abort_tracees(
                    &mut state,
                    trace,
                    &ready.release,
                    &root_executable,
                    &principal,
                );
                return Err(io::Error::other(
                    "native gate execution cancelled or owner exited",
                ));
            }
            #[cfg(test)]
            let defer = defer_initial_stop && test_defer_attach_stop();
            #[cfg(test)]
            if defer {
                descriptors[2].fd = -1;
            }
            #[cfg(not(test))]
            let defer = false;
            let next = if defer {
                Ok(None)
            } else {
                self.take_trace_events(
                    &mut state,
                    trace,
                    &ready.release,
                    &root_executable,
                    &principal,
                    &mut control,
                )
            };
            let next = match next {
                Ok(next) => next,
                Err(error) => {
                    let _ = self.abort_tracees(
                        &mut state,
                        trace,
                        &ready.release,
                        &root_executable,
                        &principal,
                    );
                    return Err(error);
                }
            };
            if let Some(status) = next {
                if let Some(control) = control.as_mut() {
                    control.exited(status).map_err(|error| {
                        io::Error::other(format!(
                            "cannot deliver final controlled principal exit: {error}"
                        ))
                    })?;
                }
                return Ok(status);
            }
            let interrupt = match control.as_mut().map(|control| control.take_interrupt()) {
                Some(Ok(interrupt)) => interrupt,
                Some(Err(_)) => {
                    control = None;
                    descriptors[3].fd = -1;
                    false
                }
                None => false,
            };
            if interrupt && !state.request_interrupt_before_start() {
                self.interrupt_principal(&principal, control.as_deref_mut())?;
            }
            #[cfg(test)]
            if defer && interrupt {
                defer_initial_stop = false;
                descriptors[2].fd = self.child_events.as_raw_fd();
                ATTACH_INTERRUPT_CONSUMED.with(|slot| {
                    if let Some(sender) = slot.borrow_mut().take() {
                        sender.send(()).unwrap();
                    }
                });
                continue;
            }
            // `SIGCHLD` writes child_events for every ptrace transition. This
            // blocks until a real lifecycle, ownership, or control event—no
            // periodic timeout is used.
            if unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    -1,
                )
            } < 0
            {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            if descriptors[2].revents != 0 {
                drain_event(&self.child_events)?;
            }
        }
    }

    fn take_trace_events(
        &self,
        state: &mut TraceState,
        trace: &mut crate::agents::native_trace::GateWriter,
        ready: &OwnedFd,
        root_executable: &Option<crate::agents::native_trace::Blob>,
        principal: &OwnedFd,
        control: &mut Option<&mut super::control::ChildControl>,
    ) -> io::Result<Option<std::process::ExitStatus>> {
        loop {
            if state.tracees.is_empty() {
                return Ok(state.root_status.take());
            }
            // Wait only for established tracees. A newborn may stop before
            // its parent's fork event is consumed; waiting for arbitrary
            // children would consume that stop before it can be associated.
            // Adopted children remain for the existing descendant cleanup.
            let Some((pid, status)) = wait_known_tracee(&state.tracees)? else {
                return Ok(None);
            };
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                let process = state.remove_terminal(pid);
                if state.exited.insert(process) {
                    record(
                        trace,
                        process,
                        crate::agents::native_trace::Operation::ProcessExit,
                        None,
                    )?;
                }
                if pid == state.root {
                    if !state.started {
                        return Err(io::Error::other(
                            "native trace principal exited before lifecycle observation started",
                        ));
                    }
                    state.root_status = Some(std::process::ExitStatus::from_raw(status));
                }
                continue;
            }
            let process = state.tracees[&pid];
            if !libc::WIFSTOPPED(status) {
                continue;
            }
            let signal = libc::WSTOPSIG(status);
            let event = status >> 16;
            if !state.started && pid == state.root && signal == libc::SIGSTOP && event == 0 {
                if self.cancelled()? {
                    return Err(io::Error::other(
                        "native gate execution cancelled before trace release",
                    ));
                }
                set_lifecycle_options(pid)?;
                record_with_request(
                    trace,
                    process,
                    crate::agents::native_trace::Operation::ProcessStart,
                    None,
                    root_executable.clone(),
                )?;
                let interrupt = if state.pending_interrupt {
                    true
                } else {
                    match control.as_mut().map(|control| control.take_interrupt()) {
                        Some(Ok(value)) => value,
                        Some(Err(_)) => {
                            *control = None;
                            false
                        }
                        None => false,
                    }
                };
                // Admission is committed at this control read. An interrupt
                // observed here stops the launcher; a later request is handled
                // as an interrupt of the admitted principal.
                if state.admit_or_interrupt(interrupt) {
                    self.interrupt_principal(principal, control.as_deref_mut())?;
                    // The launcher has not executed user code. Terminate it
                    // even if its inherited SIGINT mask or disposition would
                    // otherwise leave it blocked on the release descriptor.
                    let result = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            principal.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        )
                    };
                    if result != 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::ESRCH) {
                            return Err(error);
                        }
                    }
                    if let Err(error) = ptrace_continue(pid, 0)
                        && error.raw_os_error() != Some(libc::ESRCH)
                    {
                        return Err(error);
                    }
                    continue;
                }
                ptrace_continue(pid, 0)?;
                if self.cancelled()? {
                    return Err(io::Error::other(
                        "native gate execution cancelled before trace release",
                    ));
                }
                release_trace_launcher(ready)?;
                continue;
            }
            // The kernel reports the first stop of an inherited tracee with
            // architecture- and timing-dependent encodings (SIGSTOP,
            // PTRACE_EVENT_STOP, or a plain SIGTRAP). The lightweight
            // lifecycle backend intentionally records only the causal fork,
            // so detach at that first stop before interpreting an event or
            // forwarding any internal signal to the helper.
            if state.newborn.remove(&pid) {
                ptrace_detach(pid)?;
                state.tracees.remove(&pid);
                continue;
            }
            match event {
                libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE => {
                    let child = ptrace_event_pid(pid)?;
                    if state.tracees.contains_key(&child) {
                        return Err(io::Error::other(
                            "native trace reused a live child identity",
                        ));
                    }
                    let child_process = next_process_id(&state.tracees)?;
                    state.tracees.insert(child, child_process);
                    state.newborn.insert(child);
                    record(
                        trace,
                        child_process,
                        crate::agents::native_trace::Operation::ProcessFork,
                        Some(process),
                    )?;
                    ptrace_continue(pid, 0)?;
                }
                libc::PTRACE_EVENT_EXEC => {
                    record(
                        trace,
                        process,
                        crate::agents::native_trace::Operation::ProcessExec,
                        None,
                    )?;
                    ptrace_continue(pid, 0)?;
                }
                libc::PTRACE_EVENT_EXIT => {
                    if state.exited.insert(process) {
                        record(
                            trace,
                            process,
                            crate::agents::native_trace::Operation::ProcessExit,
                            None,
                        )?;
                    }
                    ptrace_continue(pid, 0)?;
                }
                _ => ptrace_continue(pid, signal)?,
            }
        }
    }

    fn interrupt_principal(
        &self,
        principal: &OwnedFd,
        control: Option<&mut super::control::ChildControl>,
    ) -> io::Result<()> {
        #[cfg(test)]
        test_interrupt_barrier();
        let live = principal_live_at_interrupt(principal);
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                principal.as_raw_fd(),
                libc::SIGINT,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result == 0 && live {
            if let Some(control) = control {
                let _ = control.acknowledge();
            }
            Ok(())
        } else if result == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn abort_tracees(
        &self,
        state: &mut TraceState,
        trace: &mut crate::agents::native_trace::GateWriter,
        ready: &OwnedFd,
        root_executable: &Option<crate::agents::native_trace::Blob>,
        principal: &OwnedFd,
    ) -> io::Result<()> {
        for pid in state.tracees.keys().copied() {
            // SIGKILL is not a replay policy decision: the gate itself is
            // already being cancelled. It makes an actively traced task enter
            // the same ptrace exit path which the sole gate reaps below.
            if pid == state.root {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        principal.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                };
            } else {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        while !state.tracees.is_empty() {
            if self
                .take_trace_events(state, trace, ready, root_executable, principal, &mut None)?
                .is_some()
            {
                break;
            }
            let mut descriptor = libc::pollfd {
                fd: self.child_events.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut descriptor, 1, -1) } < 0
                && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                return Err(io::Error::last_os_error());
            }
            if descriptor.revents != 0 {
                drain_event(&self.child_events)?;
            }
        }
        Ok(())
    }

    fn install_child_waker(&self) -> io::Result<()> {
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = child_event as *const () as usize;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        CHILD_EVENT_FD.store(self.child_events.as_raw_fd(), Ordering::Relaxed);
        if unsafe { libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) } < 0 {
            CHILD_EVENT_FD.store(-1, Ordering::Relaxed);
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn start_waker(
        &self,
        receipt_fd: Option<i32>,
        control_fd: Option<i32>,
    ) -> io::Result<libc::pid_t> {
        let gate = pin(std::process::id() as libc::pid_t)?;
        // A stopped process cannot run a watchdog thread. This tiny exclusive
        // child survives SIGSTOP of the gate, pins both process identities and
        // repeats SIGCONT after owner death, closing the check-before-stop
        // race. The gate remains the sole subreaper and cleanup authority.
        // Only async-signal-safe syscalls run after fork in the child.
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(io::Error::last_os_error());
        }
        if child == 0 {
            unsafe {
                // fork does not honor CLOEXEC. Only the gate may author proofs;
                // its wake-only child must not retain the protocol socket.
                if let Some(fd) = receipt_fd {
                    libc::close(fd);
                }
                if let Some(fd) = control_fd {
                    libc::close(fd);
                }
                libc::close(self.child_events.as_raw_fd());
                for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                    // A terminal/owner-group signal must not kill the only
                    // process able to wake a stopped gate. Normal completion
                    // explicitly releases this watcher before tree cleanup.
                    libc::signal(signal, libc::SIG_IGN);
                }
                for fd in 0..=2 {
                    libc::close(fd);
                }
                let mut descriptors = [
                    libc::pollfd {
                        fd: self.process.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: gate.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.cancellation.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.watcher_done.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                loop {
                    let result = libc::poll(descriptors.as_mut_ptr(), 4, -1);
                    if result < 0 {
                        continue;
                    }
                    if descriptors[1].revents != 0 || descriptors[3].revents != 0 {
                        libc::_exit(0);
                    }
                    if descriptors[0].revents != 0 || descriptors[2].revents != 0 {
                        break;
                    }
                }
                let mut finished = [descriptors[1], descriptors[3]];
                loop {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        gate.as_raw_fd(),
                        libc::SIGCONT,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                    if libc::poll(finished.as_mut_ptr(), 2, 25) > 0 {
                        libc::_exit(0);
                    }
                }
            }
        }
        Ok(child)
    }

    pub(super) fn stop_waker(&self) {
        let value = 1_u64;
        unsafe {
            libc::write(
                self.watcher_done.as_raw_fd(),
                (&value as *const u64).cast(),
                8,
            );
        }
    }

    pub(super) fn watcher_id(&self) -> u32 {
        self.watcher as u32
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop_waker();
        CANCELLATION_FD.store(-1, Ordering::Relaxed);
        CHILD_EVENT_FD.store(-1, Ordering::Relaxed);
    }
}

fn record(
    trace: &mut crate::agents::native_trace::GateWriter,
    process: u64,
    operation: crate::agents::native_trace::Operation,
    parent_process: Option<u64>,
) -> io::Result<()> {
    trace
        .record_event(process, operation, parent_process)
        .map_err(|error| io::Error::other(error.to_string()))
}

fn record_with_request(
    trace: &mut crate::agents::native_trace::GateWriter,
    process: u64,
    operation: crate::agents::native_trace::Operation,
    parent_process: Option<u64>,
    request: Option<crate::agents::native_trace::Blob>,
) -> io::Result<()> {
    trace
        .record_event_with_request(process, operation, parent_process, request)
        .map_err(|error| io::Error::other(error.to_string()))
}

fn wait_known_tracee(
    tracees: &BTreeMap<libc::pid_t, u64>,
) -> io::Result<Option<(libc::pid_t, libc::c_int)>> {
    for &pid in tracees.keys() {
        let mut status = 0;
        let observed = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::__WALL) };
        if observed == pid {
            return Ok(Some((pid, status)));
        }
        if observed < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(error);
        }
    }
    Ok(None)
}

fn next_process_id(tracees: &BTreeMap<libc::pid_t, u64>) -> io::Result<u64> {
    tracees
        .values()
        .copied()
        .max()
        .unwrap_or(crate::agents::native_trace::ROOT_PROCESS)
        .checked_add(1)
        .ok_or_else(|| io::Error::other("native trace process identifier overflow"))
}

fn attach_lifecycle_trace(pid: libc::pid_t) -> io::Result<()> {
    let attached = unsafe {
        libc::ptrace(
            libc::PTRACE_ATTACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if attached != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_lifecycle_options(pid: libc::pid_t) -> io::Result<()> {
    let options = libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_TRACEEXIT;
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            options as usize as *mut libc::c_void,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn release_trace_launcher(ready: &OwnedFd) -> io::Result<()> {
    let value = 1_u64;
    let result = unsafe {
        libc::write(
            ready.as_raw_fd(),
            (&value as *const u64).cast::<libc::c_void>(),
            std::mem::size_of_val(&value),
        )
    };
    if result == std::mem::size_of_val(&value) as isize {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn ptrace_event_pid(pid: libc::pid_t) -> io::Result<libc::pid_t> {
    let mut child: libc::c_ulong = 0;
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETEVENTMSG,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            (&mut child as *mut libc::c_ulong).cast::<libc::c_void>(),
        )
    };
    if result != 0 || child == 0 || child > libc::pid_t::MAX as libc::c_ulong {
        return Err(io::Error::last_os_error());
    }
    Ok(child as libc::pid_t)
}

fn ptrace_continue(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            signal as usize as *mut libc::c_void,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn ptrace_detach(pid: libc::pid_t) -> io::Result<()> {
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_DETACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn drain_event(event: &OwnedFd) -> io::Result<()> {
    loop {
        let mut value = 0_u64;
        let result = unsafe {
            libc::read(
                event.as_raw_fd(),
                (&mut value as *mut u64).cast::<libc::c_void>(),
                std::mem::size_of_val(&value),
            )
        };
        if result == std::mem::size_of_val(&value) as isize {
            continue;
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            return Ok(());
        }
        return if result == 0 {
            Err(io::Error::other("native trace child event channel closed"))
        } else {
            Err(io::Error::last_os_error())
        };
    }
}

fn event() -> io::Result<OwnedFd> {
    let descriptor = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    }
}

fn pin(pid: libc::pid_t) -> io::Result<OwnedFd> {
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor as i32) })
    }
}

fn principal_live_at_interrupt(principal: &OwnedFd) -> bool {
    let mut descriptor = libc::pollfd {
        fd: principal.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor is one initialized pollfd and the fd is owned.
    unsafe { libc::poll(&mut descriptor, 1, 0) == 0 }
}

#[cfg(test)]
fn test_interrupt_barrier() {
    INTERRUPT_TEST_BARRIER.with(|slot| {
        if let Some((entered, release)) = slot.borrow_mut().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(10)).unwrap();
        }
    });
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_TEST_BARRIER: std::cell::RefCell<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>> = const { std::cell::RefCell::new(None) };
    static DEFER_ATTACH_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static ATTACH_READY: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
    static ATTACH_INTERRUPT_CONSUMED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn test_defer_attach_stop() -> bool {
    DEFER_ATTACH_STOP.with(std::cell::Cell::get)
}

#[cfg(test)]
mod wait_tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};

    #[test]
    fn interrupt_consumed_before_attach_stop_is_retained_until_admission() {
        let mut state = TraceState::new(123);
        assert!(state.request_interrupt_before_start());
        assert!(state.pending_interrupt);
        assert!(state.admit_or_interrupt(false));
        assert!(!state.request_interrupt_before_start());
    }

    #[test]
    fn terminal_tracee_is_removed_before_a_fallible_exit_record() {
        let mut state = TraceState::new(123);
        let process = state.remove_terminal(123);
        let record_result: io::Result<()> = Err(io::Error::other("injected trace write failure"));
        assert!(record_result.is_err());
        assert_eq!(process, crate::agents::native_trace::ROOT_PROCESS);
        assert!(!state.tracees.contains_key(&123));
    }

    #[test]
    fn interrupt_before_attach_stop_is_settled_without_client_release() {
        use crate::agents::native_trace::{GateWriter, Operation, Transcript};
        use std::os::fd::AsRawFd;

        const ISOLATED: &str = "ASB_TRACE_ATTACH_STOP_ISOLATED";
        if std::env::var_os(ISOLATED).is_none() {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "process_gate::owner::wait_tests::interrupt_before_attach_stop_is_settled_without_client_release",
                    "--nocapture",
                ])
                .env(ISOLATED, "1");
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut isolated = KillOnDrop(command.spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = isolated.0.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "isolated attach-stop test failed: {status}"
                    );
                    return;
                }
                if Instant::now() >= deadline {
                    // This process group contains only the isolated test and
                    // the fixture it spawned.
                    let result = unsafe { libc::kill(-(isolated.0.id() as i32), libc::SIGKILL) };
                    let error = (result != 0).then(io::Error::last_os_error);
                    let _ = isolated.0.wait();
                    panic!(
                        "isolated attach-stop test exceeded its deadline; group kill: {error:?}"
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        for blocked in [false, true] {
            let (mut parent, socket) = super::super::control::Parent::pair().unwrap();
            let mut control =
                super::super::control::ChildControl::from_test_socket(socket).unwrap();
            control.ready().unwrap();
            parent.poll(std::process::id()).unwrap();
            let (signal_sent, received) = std::sync::mpsc::channel();
            let (consumed, acknowledged) = std::sync::mpsc::channel();
            let requester = std::thread::spawn(move || {
                received.recv_timeout(Duration::from_secs(5)).unwrap();
                parent
                    .interrupt(Instant::now() + Duration::from_secs(5))
                    .unwrap();
                acknowledged.recv_timeout(Duration::from_secs(5)).unwrap();
                parent
            });
            let mut command = Command::new("/usr/bin/python3");
            let readiness = super::super::prepare_trace_readiness(&mut command).unwrap();
            let release_fd = readiness.release.as_raw_fd();
            let started_fd = readiness.started.as_raw_fd();
            command.arg("-c").arg("import os,struct,sys\nr=int(sys.argv[1]); s=int(sys.argv[2])\nos.write(s,struct.pack('Q',1))\nos.read(r,8)\nopen(sys.argv[3],'w').write('client started')\n")
                .arg(release_fd.to_string())
                .arg(started_fd.to_string());
            let path = std::env::temp_dir().join(format!(
                "asb-trace-attach-barrier-{}-{blocked}",
                std::process::id()
            ));
            let marker = path.with_extension("marker");
            command.arg(&marker);
            unsafe {
                command.pre_exec(move || {
                    if blocked {
                        let mut signals = std::mem::zeroed::<libc::sigset_t>();
                        libc::sigemptyset(&mut signals);
                        libc::sigaddset(&mut signals, libc::SIGINT);
                        if libc::sigprocmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut()) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let mut child = KillOnDrop(command.spawn().unwrap());
            let owner = Owner {
                process: pin(std::process::id() as libc::pid_t).unwrap(),
                cancellation: event().unwrap(),
                child_events: event().unwrap(),
                watcher_done: event().unwrap(),
                watcher: -1,
            };
            owner.install_child_waker().unwrap();
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            let mut trace = GateWriter::for_test(file);
            DEFER_ATTACH_STOP.with(|defer| defer.set(true));
            ATTACH_READY.with(|slot| *slot.borrow_mut() = Some(signal_sent));
            ATTACH_INTERRUPT_CONSUMED.with(|slot| *slot.borrow_mut() = Some(consumed));
            let status = owner
                .wait_traced(
                    &mut child.0,
                    Some(&mut control),
                    &mut trace,
                    &readiness,
                    None,
                )
                .unwrap();
            DEFER_ATTACH_STOP.with(|defer| defer.set(false));
            let mut parent = requester.join().unwrap();
            parent.poll(std::process::id()).unwrap();
            assert!(parent.acknowledged);
            assert_eq!(
                parent.exited,
                Some(crate::process_termination::ProcessTermination::Signal(
                    libc::SIGKILL
                ))
            );
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            assert!(!marker.exists());
            drop(trace);
            let transcript = Transcript::decode(&std::fs::read(&path).unwrap()).unwrap();
            assert!(
                transcript
                    .events()
                    .iter()
                    .any(|event| event.operation == Operation::ProcessStart)
            );
            assert!(
                !transcript
                    .events()
                    .iter()
                    .any(|event| event.operation == Operation::ProcessExec)
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn interrupt_consumed_before_unreaped_exit_never_acknowledges() {
        {
            let child = KillOnDrop(Command::new("/bin/sleep").arg("30").spawn().unwrap());
            let principal = pin(child.0.id() as libc::pid_t).unwrap();
            let (mut parent, socket) = super::super::control::Parent::pair().unwrap();
            let mut control =
                super::super::control::ChildControl::from_test_socket(socket).unwrap();
            control.ready().unwrap();
            parent.poll(std::process::id()).unwrap();
            parent
                .interrupt(Instant::now() + Duration::from_secs(2))
                .unwrap();
            assert!(control.take_interrupt().unwrap());
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let pid = child.0.id();
            let worker = std::thread::spawn(move || {
                INTERRUPT_TEST_BARRIER
                    .with(|slot| *slot.borrow_mut() = Some((entered_tx, release_rx)));
                let owner = Owner {
                    process: pin(std::process::id() as libc::pid_t).unwrap(),
                    cancellation: event().unwrap(),
                    child_events: event().unwrap(),
                    watcher_done: event().unwrap(),
                    watcher: -1,
                };
                owner
                    .interrupt_principal(&principal, Some(&mut control))
                    .unwrap();
            });
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
                if status.lines().any(|line| {
                    line.starts_with("State:") && line.split_whitespace().nth(1) == Some("Z")
                }) {
                    break;
                }
                assert!(Instant::now() < deadline, "principal did not exit");
                std::thread::sleep(Duration::from_millis(5));
            }
            release_tx.send(()).unwrap();
            worker.join().unwrap();
            parent.poll(std::process::id()).unwrap();
            assert!(!parent.acknowledged);
        }
    }

    #[test]
    fn pidfd_liveness_rejects_an_unreaped_zombie() {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let principal = pin(child.id() as libc::pid_t).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while principal_live_at_interrupt(&principal) {
            assert!(Instant::now() < deadline, "child did not exit");
            std::thread::sleep(Duration::from_millis(1));
        }
        // Linux may report successful signaling of this unreaped zombie;
        // readiness, not that return value, determines the liveness witness.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                principal.as_raw_fd(),
                libc::SIGINT,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        assert!(!principal_live_at_interrupt(&principal));
        child.wait().unwrap();
    }

    #[test]
    fn lost_known_child_is_an_error_not_a_silent_retry() {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-c", "pass"])
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        child.wait().unwrap();
        let error = wait_known_tracee(&BTreeMap::from([(pid, 1)])).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn known_pid_scan_does_not_consume_early_unregistered_ptrace_stop() {
        let mut early = Command::new("/usr/bin/python3")
            .args(["-c", "import ctypes,os,signal; assert ctypes.CDLL(None).ptrace(0,0,0,0)==0; os.kill(os.getpid(),signal.SIGSTOP)"])
            .spawn().unwrap();
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    early.id(),
                    &mut info,
                    libc::WSTOPPED | libc::WNOWAIT,
                )
            },
            0
        );
        let mut known = Command::new("/usr/bin/python3")
            .args(["-c", "pass"])
            .spawn()
            .unwrap();
        let pids = BTreeMap::from([(known.id() as libc::pid_t, 1)]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (pid, status) = loop {
            if let Some(event) = wait_known_tracee(&pids).unwrap() {
                break event;
            }
            assert!(Instant::now() < deadline, "known child did not exit");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(pid, known.id() as libc::pid_t);
        assert!(libc::WIFEXITED(status));
        let mut early_status = 0;
        assert_eq!(
            unsafe {
                libc::waitpid(
                    early.id() as libc::pid_t,
                    &mut early_status,
                    libc::__WALL | libc::WNOHANG,
                )
            },
            early.id() as libc::pid_t
        );
        assert!(libc::WIFSTOPPED(early_status));
        early.kill().unwrap();
        let _ = early.wait();
        let _ = known.wait();
    }
}
