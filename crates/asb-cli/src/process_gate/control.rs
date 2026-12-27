//! Optional private principal control. Ordinary gate receipts are unchanged.
#![allow(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

pub(super) const ENV_FD: &str = "ASB_GATE_CONTROL_FD";
const MAGIC: &[u8; 8] = b"ASBCTRL1";
const FRAME: usize = 16;
const READY: u8 = 1;
const INTERRUPT: u8 = 2;
const ACK: u8 = 3;
const EXITED: u8 = 4;
const PRINCIPAL: u8 = 5;
const CONTROL_WRITE_DEADLINE: Duration = Duration::from_millis(100);
// The final exit status is required to interpret a controlled collector's
// completed raw capture. Dense cohorts can delay the parent long enough to
// exceed the short request/ack write budget, so give this one final frame a
// separate bounded delivery window before the guardian exits.
const EXITED_WRITE_DEADLINE: Duration = Duration::from_secs(5);

#[cfg(test)]
std::thread_local! { static INTERRUPT_NEXT_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

fn invalid() -> io::Error {
    io::Error::other("invalid or out-of-order private gate control protocol")
}
fn frame(kind: u8, detail: u8, value: u32) -> [u8; FRAME] {
    let mut bytes = [0; FRAME];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8] = kind;
    bytes[9] = detail;
    bytes[12..].copy_from_slice(&value.to_le_bytes());
    bytes
}
fn decode(bytes: &[u8]) -> io::Result<(u8, u8, u32)> {
    if bytes.len() != FRAME || &bytes[..8] != MAGIC || bytes[10..12] != [0, 0] {
        return Err(invalid());
    }
    Ok((
        bytes[8],
        bytes[9],
        u32::from_le_bytes(bytes[12..].try_into().map_err(|_| invalid())?),
    ))
}
fn write_frame(socket: &mut UnixStream, bytes: &[u8; FRAME], deadline: Instant) -> io::Result<()> {
    let mut written = 0;
    while written < FRAME {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "private gate control write deadline exceeded",
            ));
        }
        match socket.write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "private gate control write stopped",
                ));
            }
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(
                Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())),
            ),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Exact principal termination, not the guardian's synthetic exit code.
pub(crate) type PrincipalExit = crate::process_termination::ProcessTermination;

pub(super) struct Parent {
    socket: UnixStream,
    pending: Vec<u8>,
    frames: usize,
    pub ready: bool,
    expect_principal: bool,
    expect_probe_principal: bool,
    pub principal: Option<u32>,
    requested: bool,
    pub acknowledged: bool,
    pub exited: Option<PrincipalExit>,
    failed: bool,
}
impl Parent {
    pub fn pair() -> io::Result<(Self, UnixStream)> {
        let (parent, child) = UnixStream::pair()?;
        for socket in [&parent, &child] {
            socket.set_nonblocking(true)?;
            if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((
            Self {
                socket: parent,
                pending: Vec::new(),
                frames: 0,
                ready: false,
                expect_principal: false,
                expect_probe_principal: false,
                principal: None,
                requested: false,
                acknowledged: false,
                exited: None,
                failed: false,
            },
            child,
        ))
    }
    pub fn expect_principal(&mut self) {
        self.expect_principal = true;
    }
    pub fn expect_probe_principal(&mut self) {
        self.expect_probe_principal = true;
    }
    pub fn interrupt(&mut self, deadline: Instant) -> io::Result<()> {
        if !self.ready || self.requested || self.exited.is_some() {
            return Err(invalid());
        }
        // Once any bytes might have been written this request is never retried.
        self.requested = true;
        write_frame(&mut self.socket, &frame(INTERRUPT, 0, 0), deadline)
    }
    pub fn poll(&mut self, gate: u32) -> io::Result<()> {
        let mut buffer = [0; FRAME * 4 + 1];
        let mut closed = false;
        loop {
            #[cfg(test)]
            let read = if INTERRUPT_NEXT_READ.replace(false) {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                self.socket.read(&mut buffer)
            };
            #[cfg(not(test))]
            let read = self.socket.read(&mut buffer);
            match read {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(count) => {
                    if self.pending.len() + count > FRAME * 4 {
                        return Err(invalid());
                    }
                    self.pending.extend_from_slice(&buffer[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        if closed && !self.pending.len().is_multiple_of(FRAME) {
            return Err(invalid());
        }
        while self.pending.len() >= (self.frames + 1) * FRAME {
            let (kind, detail, value) =
                decode(&self.pending[self.frames * FRAME..(self.frames + 1) * FRAME])?;
            match kind {
                READY if !self.ready && self.frames == 0 && detail == 0 && value == gate => {
                    self.ready = true
                }
                PRINCIPAL
                    if self.ready
                        && self.expect_principal
                        && self.principal.is_none()
                        && self.exited.is_none()
                        && detail == u8::from(self.expect_probe_principal)
                        && value > 1
                        && value != gate =>
                {
                    self.principal = Some(value);
                }
                ACK if self.ready
                    && self.requested
                    && !self.acknowledged
                    && self.exited.is_none()
                    && detail == 0
                    && value == 0 =>
                {
                    self.acknowledged = true
                }
                EXITED if self.ready && self.exited.is_none() => {
                    self.exited = Some(match (detail, value) {
                        (0, 0..=255) => PrincipalExit::Code(value as i32),
                        (1, 1..=127) => PrincipalExit::Signal(value as i32),
                        _ => return Err(invalid()),
                    });
                }
                _ => return Err(invalid()),
            }
            self.frames += 1;
        }
        Ok(())
    }

    pub fn observe(&mut self, gate: u32, finished: bool) {
        #[cfg(test)]
        if observation_fault::active() {
            self.failed = true;
            self.exited = None;
        }
        if !self.failed {
            self.failed = self.poll(gate).is_err()
                || finished
                    && (self.pending.len() != self.frames * FRAME
                        || self.exited.is_none()
                        || (self.expect_principal && self.principal.is_none()));
            if self.failed {
                self.exited = None;
            }
        }
    }

    pub fn observation(&self) -> crate::process_termination::Observation {
        if self.failed {
            crate::process_termination::Observation::malformed()
        } else {
            crate::process_termination::Observation {
                process_termination: self.exited,
                process_termination_diagnostic: None,
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod observation_fault {
    static SHARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    std::thread_local! { static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub(crate) fn active() -> bool {
        ACTIVE.get() || SHARED.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Used only inside an isolated one-test subprocess owning all workers.
    pub(crate) struct SharedScope;
    impl SharedScope {
        pub(crate) fn enter() -> Self {
            assert!(!SHARED.swap(true, std::sync::atomic::Ordering::SeqCst));
            Self
        }
    }
    impl Drop for SharedScope {
        fn drop(&mut self) {
            SHARED.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    pub(crate) struct Scope;
    impl Scope {
        pub(crate) fn enter() -> Self {
            assert!(!ACTIVE.replace(true));
            Self
        }
    }
    impl Drop for Scope {
        fn drop(&mut self) {
            ACTIVE.set(false);
        }
    }
}

pub(super) struct ChildControl {
    socket: UnixStream,
    request: Vec<u8>,
    requested: bool,
}
impl ChildControl {
    #[cfg(test)]
    pub(super) fn from_test_socket(socket: UnixStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            request: Vec::new(),
            requested: false,
        })
    }

    pub fn from_environment() -> io::Result<Option<Self>> {
        let value = std::env::var_os(ENV_FD);
        unsafe { std::env::remove_var(ENV_FD) };
        let Some(value) = value else {
            return Ok(None);
        };
        let fd = value
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|fd| *fd >= 3)
            .ok_or_else(invalid)?;
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { UnixStream::from_raw_fd(fd) };
        let identity: std::os::fd::OwnedFd = socket.try_clone()?.into();
        let metadata = std::fs::File::from(identity).metadata()?;
        if !metadata.file_type().is_socket() {
            return Err(invalid());
        }
        socket.set_nonblocking(true)?;
        Ok(Some(Self {
            socket,
            request: Vec::new(),
            requested: false,
        }))
    }
    pub fn descriptor(&self) -> i32 {
        self.socket.as_raw_fd()
    }
    fn send(&mut self, bytes: [u8; FRAME]) -> io::Result<()> {
        write_frame(
            &mut self.socket,
            &bytes,
            Instant::now() + CONTROL_WRITE_DEADLINE,
        )
    }
    pub fn ready(&mut self) -> io::Result<()> {
        self.send(frame(READY, 0, std::process::id()))
    }
    pub fn principal(&mut self, pid: u32) -> io::Result<()> {
        self.send_principal(pid, false)
    }
    pub fn probe_principal(&mut self, pid: u32) -> io::Result<()> {
        self.send_principal(pid, true)
    }
    fn send_principal(&mut self, pid: u32, probe: bool) -> io::Result<()> {
        if pid <= 1 {
            return Err(invalid());
        }
        self.send(frame(PRINCIPAL, u8::from(probe), pid))
    }
    pub fn acknowledge(&mut self) -> io::Result<()> {
        self.send(frame(ACK, 0, 0))
    }
    pub fn exited(&mut self, status: ExitStatus) -> io::Result<()> {
        let (detail, value) = if let Some(code) = status.code() {
            (0, code as u32)
        } else if let Some(signal) = status.signal() {
            (1, signal as u32)
        } else {
            return Err(invalid());
        };
        write_frame(
            &mut self.socket,
            &frame(EXITED, detail, value),
            Instant::now() + EXITED_WRITE_DEADLINE,
        )
    }
    pub fn take_interrupt(&mut self) -> io::Result<bool> {
        let mut buffer = [0; FRAME + 1];
        loop {
            match self.socket.read(&mut buffer) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "private gate control owner disconnected",
                    ));
                }
                Ok(count) => {
                    if self.requested || self.request.len() + count > FRAME {
                        return Err(invalid());
                    }
                    self.request.extend_from_slice(&buffer[..count]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if self.request.len() != FRAME {
            return Ok(false);
        }
        if decode(&self.request)? != (INTERRUPT, 0, 0) {
            return Err(invalid());
        }
        self.request.clear();
        self.requested = true;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probe_principal_requires_explicit_guardian_capability() {
        for (detail, accepted) in [(0, false), (1, true), (2, false)] {
            let (mut parent, mut peer) = Parent::pair().unwrap();
            parent.expect_principal();
            parent.expect_probe_principal();
            peer.write_all(&frame(READY, 0, 42)).unwrap();
            peer.write_all(&frame(PRINCIPAL, detail, 43)).unwrap();
            assert_eq!(parent.poll(42).is_ok(), accepted);
            assert_eq!(parent.principal, accepted.then_some(43));
        }
    }

    #[test]
    fn legacy_guardian_frame_never_admits_its_stopped_principal() {
        use std::process::Command;
        let mut child = Command::new("/bin/sh")
            .args(["-c", "kill -STOP $$; exit 99"])
            .spawn()
            .unwrap();
        super::super::wait_stopped(&mut child).unwrap();
        let (mut parent, mut guardian) = Parent::pair().unwrap();
        parent.expect_principal();
        parent.expect_probe_principal();
        guardian
            .write_all(&frame(READY, 0, std::process::id()))
            .unwrap();
        guardian
            .write_all(&frame(PRINCIPAL, 0, child.id()))
            .unwrap();
        assert!(parent.poll(std::process::id()).is_err());
        assert_eq!(parent.principal, None);
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
        assert!(
            status
                .lines()
                .any(|line| line.starts_with("State:")
                    && line.split_whitespace().nth(1) == Some("T"))
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }
    #[test]
    fn measured_principal_frame_is_opt_in_unique_and_precedes_exit() {
        let (mut parent, mut peer) = Parent::pair().unwrap();
        peer.write_all(&frame(READY, 0, 42)).unwrap();
        peer.write_all(&frame(PRINCIPAL, 0, 43)).unwrap();
        assert!(
            parent.poll(42).is_err(),
            "unsolicited principal must be rejected"
        );

        let (mut parent, mut peer) = Parent::pair().unwrap();
        parent.expect_principal();
        peer.write_all(&frame(READY, 0, 42)).unwrap();
        peer.write_all(&frame(PRINCIPAL, 0, 43)).unwrap();
        parent.poll(42).unwrap();
        assert_eq!(parent.principal, Some(43));
        peer.write_all(&frame(PRINCIPAL, 0, 44)).unwrap();
        assert!(
            parent.poll(42).is_err(),
            "duplicate principal must be rejected"
        );

        let (mut parent, mut peer) = Parent::pair().unwrap();
        parent.expect_principal();
        peer.write_all(&frame(READY, 0, 42)).unwrap();
        peer.write_all(&frame(EXITED, 0, 0)).unwrap();
        parent.observe(42, true);
        assert_eq!(
            parent.observation(),
            crate::process_termination::Observation::malformed()
        );
    }

    #[test]
    fn interrupted_final_control_read_retries_before_classifying_exit() {
        let (mut parent, mut peer) = Parent::pair().unwrap();
        peer.write_all(&frame(READY, 0, 42)).unwrap();
        parent.poll(42).unwrap();
        peer.write_all(&frame(EXITED, 0, 7)).unwrap();
        INTERRUPT_NEXT_READ.set(true);
        parent.observe(42, true);
        assert_eq!(
            parent.observation().process_termination,
            Some(PrincipalExit::Code(7))
        );
    }
    #[test]
    fn finalization_rejects_partial_or_missing_exit_without_waiting_for_eof() {
        for payload in [
            vec![],
            frame(EXITED, 0, 7)[..7].to_vec(),
            [frame(EXITED, 0, 7).as_slice(), b"partial"].concat(),
        ] {
            let (mut parent, mut peer) = Parent::pair().unwrap();
            let held_writer = peer.try_clone().unwrap();
            peer.write_all(&frame(READY, 0, 42)).unwrap();
            parent.poll(42).unwrap();
            peer.write_all(&payload).unwrap();
            parent.observe(42, true);
            assert_eq!(
                parent.observation(),
                crate::process_termination::Observation::malformed()
            );
            drop(held_writer);
        }
    }
    #[test]
    fn final_exit_frame_waits_past_standard_control_deadline_for_backpressure() {
        let (mut reader, socket) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut child = ChildControl {
            socket,
            request: Vec::new(),
            requested: false,
        };
        let filler = [0_u8; 4096];
        loop {
            match child.socket.write(&filler) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("cannot fill control socket: {error}"),
            }
        }
        let (release, wait_for_release) = std::sync::mpsc::channel();
        let drain = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let mut buffer = [0_u8; 8192];
            assert!(reader.read(&mut buffer).unwrap() > 0);
            wait_for_release.recv().unwrap();
        });
        let started = Instant::now();
        child
            .exited(ExitStatus::from_raw(0))
            .expect("final exit status must survive temporary backpressure");
        assert!(started.elapsed() >= CONTROL_WRITE_DEADLINE);
        release.send(()).unwrap();
        drain.join().unwrap();
    }
    #[test]
    fn capability_ack_and_exit_are_distinct_bounded_ordered_facts() {
        let (mut parent, mut peer) = Parent::pair().unwrap();
        let ready = frame(READY, 0, 42);
        peer.write_all(&ready[..3]).unwrap();
        parent.poll(42).unwrap();
        assert!(!parent.ready);
        peer.write_all(&ready[3..]).unwrap();
        parent.poll(42).unwrap();
        assert!(parent.ready);
        parent
            .interrupt(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut command = [0; FRAME];
        peer.read_exact(&mut command).unwrap();
        assert_eq!(decode(&command).unwrap(), (INTERRUPT, 0, 0));
        peer.write_all(&frame(ACK, 0, 0)).unwrap();
        parent.poll(42).unwrap();
        assert!(parent.acknowledged);
        assert!(parent.exited.is_none());
        peer.write_all(&frame(EXITED, 1, libc::SIGINT as u32))
            .unwrap();
        parent.poll(42).unwrap();
        assert_eq!(parent.exited.unwrap().status().signal(), Some(libc::SIGINT));
        assert!(
            parent
                .interrupt(Instant::now() + Duration::from_secs(1))
                .is_err()
        );
    }
    #[test]
    fn malformed_duplicate_late_and_unowned_frames_never_become_completion() {
        for payload in [
            frame(READY, 0, 99).to_vec(),
            frame(ACK, 0, 0).to_vec(),
            [frame(READY, 0, 42), frame(READY, 0, 42)].concat(),
            [frame(READY, 0, 42), frame(EXITED, 2, 0)].concat(),
            vec![0; FRAME * 3 + 1],
        ] {
            let (mut parent, mut peer) = Parent::pair().unwrap();
            peer.write_all(&payload).unwrap();
            assert!(parent.poll(42).is_err());
            assert!(parent.exited.is_none());
        }
        let (mut parent, _peer) = Parent::pair().unwrap();
        assert!(parent.interrupt(Instant::now()).is_err());
    }
    #[test]
    fn child_accepts_one_fragmented_fixed_request_and_rejects_duplicate_or_owner_loss() {
        let (mut parent, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut child = ChildControl {
            socket: peer,
            request: Vec::new(),
            requested: false,
        };
        let request = frame(INTERRUPT, 0, 0);
        parent.write_all(&request[..7]).unwrap();
        assert!(!child.take_interrupt().unwrap());
        parent.write_all(&request[7..]).unwrap();
        assert!(child.take_interrupt().unwrap());
        assert!(!child.take_interrupt().unwrap());
        parent.write_all(&request).unwrap();
        assert!(child.take_interrupt().is_err());
        drop(parent);
        // Parallel process fixtures can briefly inherit a writer between fork
        // and exec despite CLOEXEC. Require actual owner-channel EOF within a
        // fixed bound, not an immediate scheduler-dependent observation.
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match child.take_interrupt() {
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
                    break;
                }
                Ok(false) => {
                    assert!(Instant::now() < deadline, "owner channel did not close");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(true) => panic!("owner loss admitted another interruption"),
            }
        }
    }
    #[test]
    fn elapsed_write_budget_and_truncated_reply_are_not_success() {
        let (mut parent, mut peer) = Parent::pair().unwrap();
        peer.write_all(&frame(READY, 0, 42)).unwrap();
        parent.poll(42).unwrap();
        assert_eq!(
            parent.interrupt(Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(
            parent
                .interrupt(Instant::now() + Duration::from_secs(1))
                .is_err()
        );
        let (mut parent, mut peer) = Parent::pair().unwrap();
        peer.write_all(&frame(READY, 0, 42)[..8]).unwrap();
        drop(peer);
        // As in the neighboring owner-loss fixture, a parallel fork can retain
        // the CLOEXEC peer briefly. Require observed EOF, never immediate EOF.
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let result = parent.poll(42);
            assert!(!parent.ready, "a truncated reply must never become READY");
            if result.is_err() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "truncated reply did not reach EOF"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!parent.ready);
    }
}
