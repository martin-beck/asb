//! Offline fixture joining the Pi socket prototype to two simulated collectors.
//! This is not a production bridge or evidence of collector causality.

use super::transport::{Driver, FRAME_BYTES, Message, decode, encode};
use super::{BoundaryKind, Status, Unavailable};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(30);

struct FixtureRoot {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    directory: std::fs::File,
}

impl FixtureRoot {
    fn new(parent: &std::path::Path) -> io::Result<Self> {
        let path = crate::fixture_namespace::allocate(parent, "asb-pi-coordinator-")?;
        #[cfg(target_os = "linux")]
        let directory = match std::fs::File::open(&path) {
            Ok(directory) => directory,
            Err(error) => {
                let _ = std::fs::remove_dir(&path);
                return Err(error);
            }
        };
        Ok(Self {
            path,
            #[cfg(target_os = "linux")]
            directory,
        })
    }

    fn socket(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            PathBuf::from(format!(
                "/proc/{}/fd/{}/socket",
                std::process::id(),
                self.directory.as_raw_fd()
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.path.join("socket")
        }
    }
}

impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.path.join("socket"));
        let _ = std::fs::remove_dir(&self.path);
    }
}

struct FixtureChild(Arc<Mutex<Child>>);

impl FixtureChild {
    fn wait(&self) -> io::Result<std::process::ExitStatus> {
        loop {
            if let Some(status) = self.0.lock().unwrap().try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(target_os = "linux")]
struct CombinedFixtureChild {
    gate: crate::process_gate::ManagedGate,
    principal: u32,
    unconfirmed: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(target_os = "linux")]
impl CombinedFixtureChild {
    fn new(
        launch: &crate::launch::ProcessLaunch,
        configure: impl FnOnce(&mut Command),
        unconfirmed: Arc<std::sync::atomic::AtomicBool>,
    ) -> io::Result<Self> {
        let runtime = crate::measurements::snapshot::runtime()?;
        let (mut command, route) = launch.native(Some(&runtime));
        configure(&mut command);
        let mut gate = crate::process_gate::Admission::with_measured_principal_control(
            route.validate_gate(&mut command)?,
        )?
        .spawn()?;
        let principal = gate.start_measured_principal()?;
        gate.resume_measured_principal(principal)?;
        Ok(Self {
            gate,
            principal,
            unconfirmed,
        })
    }

    fn cleanup(&mut self, timeout: Duration) -> io::Result<()> {
        match self.gate.stop_until(Instant::now() + timeout) {
            Ok(_) => Ok(()),
            Err(error) => {
                self.unconfirmed
                    .store(true, std::sync::atomic::Ordering::Release);
                Err(error)
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for CombinedFixtureChild {
    fn drop(&mut self) {
        let _ = self.cleanup(Duration::from_secs(2));
    }
}

impl Drop for FixtureChild {
    fn drop(&mut self) {
        let mut child = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

struct Watchdog {
    done: mpsc::Sender<()>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Watchdog {
    fn new(child: Arc<Mutex<Child>>, cancel: UnixStream, timeout: Duration) -> Self {
        let (done, receiver) = mpsc::channel();
        let thread = thread::spawn(move || {
            if matches!(
                receiver.recv_timeout(timeout),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = cancel.shutdown(std::net::Shutdown::Both);
                let mut child = child.lock().unwrap_or_else(|error| error.into_inner());
                let _ = child.kill();
            }
        });
        Self {
            done,
            thread: Some(thread),
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let _ = self.done.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct CollectorThreads {
    release: Option<mpsc::Sender<()>>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Drop for CollectorThreads {
    fn drop(&mut self) {
        self.release.take();
        let mut failed = false;
        for thread in self.threads.drain(..) {
            failed |= thread.join().is_err();
        }
        if failed && !thread::panicking() {
            panic!("collector fixture thread failed");
        }
    }
}

#[allow(unsafe_code)] // poll waits on the listener descriptor in this test fixture.
fn accept_child(
    listener: &UnixListener,
    child: &FixtureChild,
    timeout: Duration,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((socket, _)) => return Ok(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if let Some(status) = child.0.lock().unwrap().try_wait()? {
            return Err(io::Error::other(format!(
                "Pi fixture exited before connecting: {status}"
            )));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Pi fixture did not connect",
            ));
        }
        let mut fd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Poll briefly only to notice process exit promptly; it never grants a boundary.
        let timeout_ms =
            remaining.min(Duration::from_millis(100)).as_millis().max(1) as libc::c_int;
        // SAFETY: fd is an initialized pollfd and remains live for the call.
        let result = unsafe { libc::poll(&mut fd, 1, timeout_ms) };
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // Poll is a bounded fail-safe, never a boundary receipt.
fn accept_combined(
    listener: &UnixListener,
    child: &mut CombinedFixtureChild,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + FIXTURE_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((socket, _)) => return Ok(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if let Some(status) = child.gate.try_wait()? {
            return Err(io::Error::other(format!(
                "Pi fixture exited before connecting: {status}"
            )));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut fd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd is initialized and its listener remains alive during poll.
        let result = unsafe {
            libc::poll(
                &mut fd,
                1,
                remaining.min(Duration::from_millis(100)).as_millis().max(1) as i32,
            )
        };
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires installed Pi, both real helpers and BPF objects in a disposable KVM guest"]
#[allow(unsafe_code)] // A nonblocking poll checks the fixture control pipe.
fn installed_pi_and_real_dual_collector_handshake() {
    let unconfirmed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        installed_pi_and_real_dual_collector_handshake_inner(Arc::clone(&unconfirmed));
    }));
    assert!(
        !unconfirmed.load(std::sync::atomic::Ordering::Acquire),
        "Pi fixture tree cleanup is unconfirmed; guardian custody retained"
    );
    if let Err(failure) = result {
        std::panic::resume_unwind(failure);
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn installed_pi_and_real_dual_collector_handshake_inner(
    unconfirmed: Arc<std::sync::atomic::AtomicBool>,
) {
    use crate::measurements::producer::{Policy, command};
    use std::fs::File;

    let evidence = PathBuf::from(std::env::var_os("ASB_TEST_COLLECTOR_FIXTURE_ROOT").unwrap())
        .join(format!("pi-dual-{}", std::process::id()));
    std::fs::create_dir(&evidence).unwrap();
    let fifo = evidence.join("tool-fifo");
    let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the C string is terminated and the owned fixture path is new.
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let socket_root = FixtureRoot::new(&std::env::temp_dir()).unwrap();
    let listener = UnixListener::bind(socket_root.socket()).unwrap();
    let fixture = std::env::var_os("ASB_TEST_PI_DUAL_FIXTURE").map_or_else(
        || {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pi_sdk_dual_collector_fixture.mjs")
        },
        PathBuf::from,
    );
    let node = std::env::var_os("ASB_TEST_NODE").unwrap_or_else(|| "node".into());
    let mut pi_launch = crate::launch::ProcessLaunch::new(node);
    pi_launch
        .arg(fixture)
        .arg(&evidence)
        .arg(socket_root.socket())
        .arg(std::env::var_os("ASB_TEST_PI_INDEX").unwrap());
    let mut child = CombinedFixtureChild::new(
        &pi_launch,
        |command| {
            command
                .env("HOME", &evidence)
                .env("PI_SKIP_VERSION_CHECK", "1")
                .env("ASB_FIXTURE_IDENTITY", evidence.join("tool-identity"))
                .env("ASB_FIXTURE_FIFO", &fifo)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(File::create(evidence.join("pi.stderr")).unwrap());
        },
        unconfirmed,
    )
    .unwrap();
    let mut input = child.gate.take_stdin().unwrap();
    let mut output = BufReader::new(child.gate.take_stdout().unwrap());
    let root_pid = child.principal;
    let root_identity = (
        root_pid,
        super::transport::tests::fixture_start_ticks(root_pid).unwrap(),
    );
    let (cancel, cancel_peer) = UnixStream::pair().unwrap();
    let _watchdog =
        super::transport::tests::FixtureWatchdog::start(cancel_peer, Duration::from_secs(120));
    let line = |child: &mut CombinedFixtureChild,
                output: &mut BufReader<std::process::ChildStdout>| {
        super::transport::tests::fixture_line_with(
            || child.gate.try_wait(),
            output,
            FIXTURE_TIMEOUT,
        )
        .unwrap()
    };
    eprintln!("Pi dual collector evidence: {}", evidence.display());
    assert_eq!(line(&mut child, &mut output).trim(), "READY");
    let runtime = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("asb");
    let mut producers = Vec::new();
    for (name, helper_var, object_var) in [
        (
            "landlock",
            "ASB_TEST_LANDLOCK_HELPER",
            "ASB_TEST_LANDLOCK_OBJECT",
        ),
        (
            "apparmor",
            "ASB_TEST_APPARMOR_HELPER",
            "ASB_TEST_APPARMOR_OBJECT",
        ),
    ] {
        let helper = PathBuf::from(std::env::var_os(helper_var).unwrap());
        let object = PathBuf::from(std::env::var_os(object_var).unwrap());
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
            .arg(root_pid.to_string());
        let (mut cmd, route) = command(&mut launch).unwrap();
        let producer = crate::measurements::Producer::spawn_with_owned_channel(
            &mut cmd,
            route,
            Policy {
                stream_bytes: 8 * 1024 * 1024,
                graceful: Some(Duration::from_secs(5)),
            },
            [
                File::create(evidence.join(format!("{name}.stdout"))).unwrap(),
                File::create(evidence.join(format!("{name}.stderr"))).unwrap(),
            ],
            None,
            Some(Duration::from_secs(20)),
            &helper,
        )
        .unwrap();
        assert_eq!(
            super::transport::tests::fixture_start_ticks(root_pid).unwrap(),
            root_identity.1,
            "Pi principal identity changed during collector attachment"
        );
        producers.push((name, producer));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    for (name, count) in [("landlock", 33), ("apparmor", 82)] {
        let path = evidence.join(format!("{name}.stdout"));
        while !std::fs::metadata(&path).is_ok_and(|metadata| metadata.len() >= 32 + count * 40) {
            assert!(
                Instant::now() < deadline,
                "{name} startup receipts unavailable"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let prefix = std::fs::read(path).unwrap();
        let ready = if name == "landlock" {
            crate::collectors::adapters::landlock::implementation::boundary_fixture_ready(&prefix)
        } else {
            crate::collectors::adapters::apparmor::boundary_fixture_ready(&prefix)
        };
        assert!(ready.unwrap(), "{name} startup receipts incomplete");
    }
    let mut driver = Driver::with_producers([7; 16], producers, cancel).unwrap();
    writeln!(input, "START").unwrap();
    input.flush().unwrap();
    let mut controlled_child = None;
    for sequence in 1u64..=4 {
        let mut client = accept_combined(&listener, &mut child)
            .unwrap_or_else(|error| panic!("boundary {sequence} connection failed: {error}"));
        client.set_read_timeout(Some(FIXTURE_TIMEOUT)).unwrap();
        client.set_write_timeout(Some(FIXTURE_TIMEOUT)).unwrap();
        let mut frame = [0; FRAME_BYTES];
        client.read_exact(&mut frame).unwrap();
        let mut end = [0];
        assert_eq!(client.read(&mut end).unwrap(), 0);
        let (boundary, message) = decode(&frame).unwrap();
        assert_eq!(message, Message::Request);
        assert_eq!(boundary.sequence, sequence);
        assert_eq!(boundary.turn, sequence.div_ceil(2));
        assert_eq!(
            boundary.kind,
            if sequence % 2 == 1 {
                BoundaryKind::Begin
            } else {
                BoundaryKind::End
            }
        );
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        loop {
            match driver.drive() {
                Status::Pending { .. } => continue,
                status => {
                    assert_eq!(status, Status::Ready);
                    break;
                }
            }
        }
        client
            .write_all(&encode(boundary, Message::Observed))
            .unwrap();
        drop(client);
        if sequence == 1 || sequence == 3 {
            assert_eq!(
                line(&mut child, &mut output).trim(),
                format!("REQUEST {}", sequence.div_ceil(2))
            );
        }
        if sequence == 1 {
            let deadline = Instant::now() + FIXTURE_TIMEOUT;
            let identity_path = evidence.join("tool-identity");
            while !identity_path.exists() {
                assert!(
                    child.gate.try_wait().unwrap().is_none(),
                    "Pi exited before its tool launched"
                );
                assert!(Instant::now() < deadline, "Pi tool identity unavailable");
                thread::sleep(Duration::from_millis(5));
            }
            let identity = std::fs::read_to_string(identity_path).unwrap();
            let mut identity = identity.split_whitespace();
            let pid: u32 = identity.next().unwrap().parse().unwrap();
            let parent: u32 = identity.next().unwrap().parse().unwrap();
            assert!(
                identity.next().is_none(),
                "unexpected Pi tool identity fields"
            );
            assert_eq!(parent, root_pid, "Pi tool was not a direct child");
            controlled_child = Some((
                pid,
                super::transport::tests::fixture_start_ticks(pid).unwrap(),
            ));
            // FIFO admission waits for the shell's reader; the deadline only fails stalls.
            use std::os::unix::fs::OpenOptionsExt;
            let deadline = Instant::now() + FIXTURE_TIMEOUT;
            let mut writer = loop {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo)
                {
                    Ok(writer) => break writer,
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                        assert!(
                            child.gate.try_wait().unwrap().is_none(),
                            "Pi exited before its FIFO read"
                        );
                        assert!(Instant::now() < deadline, "Pi tool FIFO reader unavailable");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("cannot open Pi tool FIFO: {error}"),
                }
            };
            writeln!(writer, "continue").unwrap();
        }
    }
    assert_eq!(line(&mut child, &mut output).trim(), "RESULT 2 2");
    assert_eq!(driver.close_producer_writes(), Status::Finished);
    assert_eq!(driver.await_producer_eof(), Status::Finished);
    for (name, completion) in driver.stop_producers() {
        assert!(
            completion.capture_complete,
            "{name}: {:?}",
            completion.error
        );
        assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
        assert!(completion.exit.is_some_and(|status| status.success()));
    }
    writeln!(input, "EXIT").unwrap();
    input.flush().unwrap();
    drop(input);
    let deadline = Instant::now() + FIXTURE_TIMEOUT;
    loop {
        if let Some(status) = child.gate.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Pi fixture exit deadline exceeded"
        );
        thread::sleep(Duration::from_millis(5));
    }
    child.cleanup(Duration::from_secs(2)).unwrap();
    let children = [controlled_child.unwrap()];
    let landlock = std::fs::read(evidence.join("landlock.stdout")).unwrap();
    crate::measurements::producer::tests::validate_landlock_fixture_capture(&landlock).unwrap();
    let landlock_events =
        crate::collectors::adapters::landlock::implementation::validate_boundary_fixture(
            &landlock, &children,
        )
        .unwrap();
    let apparmor = std::fs::read(evidence.join("apparmor.stdout")).unwrap();
    let apparmor_events = crate::collectors::adapters::apparmor::validate_boundary_fixture(
        &apparmor,
        root_identity,
        &children,
    )
    .unwrap();
    eprintln!(
        "root={root_identity:?} children={children:?} landlock_events={landlock_events} apparmor_events={apparmor_events}"
    );
}

#[derive(Clone, Copy)]
enum Scenario {
    Success,
    Missing,
    Partial,
    Cancel,
    Unknown,
    Failed,
}

fn collector(
    mut socket: UnixStream,
    index: usize,
    scenario: Scenario,
    ready: mpsc::Sender<usize>,
    release: mpsc::Receiver<()>,
) {
    for sequence in 1u64..=4 {
        let mut frame = [0; FRAME_BYTES];
        if socket.read_exact(&mut frame).is_err() {
            return;
        }
        let (boundary, message) = decode(&frame).unwrap();
        assert_eq!(message, Message::Request);
        assert_eq!(boundary.sequence, sequence);
        assert_eq!(
            boundary.kind,
            if sequence % 2 == 1 {
                BoundaryKind::Begin
            } else {
                BoundaryKind::End
            }
        );
        ready.send(index).unwrap();
        if index == 1 && sequence == 1 {
            if release.recv().is_err() {
                return;
            }
            if matches!(scenario, Scenario::Missing) {
                return;
            }
            if matches!(scenario, Scenario::Partial) {
                let reply = encode(boundary, Message::Observed);
                let _ = socket.write_all(&reply[..13]);
                return;
            }
            if matches!(scenario, Scenario::Cancel) {
                // Wait for explicit driver cancellation/closure, not a timer.
                let mut byte = [0];
                let _ = socket.read(&mut byte);
                return;
            }
        }
        let reply = encode(
            boundary,
            match (index, scenario) {
                (1, Scenario::Unknown) => Message::Unknown,
                (1, Scenario::Failed) => Message::Failed,
                _ => Message::Observed,
            },
        );
        if socket.write_all(&reply[..13]).is_err() || socket.write_all(&reply[13..]).is_err() {
            return;
        }
    }
    let mut byte = [0];
    let _ = socket.read(&mut byte);
}

fn exercise(scenario: Scenario) {
    let root = FixtureRoot::new(&std::env::temp_dir()).unwrap();
    let path = root.socket();
    let listener = UnixListener::bind(&path).unwrap();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/pi_sdk_coordinator_fixture.mjs");
    let mut child = Command::new("node")
        .arg(fixture)
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let child = FixtureChild(Arc::new(Mutex::new(child)));
    let (a, a_peer) = UnixStream::pair().unwrap();
    let (b, b_peer) = UnixStream::pair().unwrap();
    let (cancel, mut cancel_peer) = UnixStream::pair().unwrap();
    let _watchdog = Watchdog::new(
        Arc::clone(&child.0),
        cancel_peer.try_clone().unwrap(),
        FIXTURE_TIMEOUT,
    );
    let (ready_send, ready_receive) = mpsc::channel();
    let (_release_a, release_a) = mpsc::channel();
    let (release_b, release_b_receive) = mpsc::channel();
    let a_thread = thread::spawn({
        let ready = ready_send.clone();
        move || collector(a_peer, 0, scenario, ready, release_a)
    });
    let b_thread =
        thread::spawn(move || collector(b_peer, 1, scenario, ready_send, release_b_receive));
    let collectors = CollectorThreads {
        release: Some(release_b),
        threads: vec![a_thread, b_thread],
    };
    // Drop the driver sockets before joining the collector threads on unwind.
    let mut driver = Driver::new([7; 16], vec![("landlock", a), ("apparmor", b)], cancel).unwrap();

    for sequence in 1u64..=4 {
        let mut client = accept_child(&listener, &child, FIXTURE_TIMEOUT).unwrap();
        client.set_read_timeout(Some(FIXTURE_TIMEOUT)).unwrap();
        client.set_write_timeout(Some(FIXTURE_TIMEOUT)).unwrap();
        let mut frame = [0; FRAME_BYTES];
        client.read_exact(&mut frame).unwrap();
        let mut end = [0];
        assert_eq!(client.read(&mut end).unwrap(), 0);
        let (boundary, message) = decode(&frame).unwrap();
        assert_eq!(message, Message::Request);
        assert_eq!(boundary.sequence, sequence);
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        let status = loop {
            let status = driver.drive();
            let Status::Pending { waiting, .. } = &status else {
                break status;
            };
            if sequence == 1 && waiting.len() == 1 && waiting.contains("apparmor") {
                let received = [
                    ready_receive.recv_timeout(FIXTURE_TIMEOUT).unwrap(),
                    ready_receive.recv_timeout(FIXTURE_TIMEOUT).unwrap(),
                ];
                assert!(received.contains(&0) && received.contains(&1));
                collectors.release.as_ref().unwrap().send(()).unwrap();
                if matches!(scenario, Scenario::Cancel) {
                    input.write_all(b"x").unwrap();
                    cancel_peer.write_all(b"x").unwrap();
                }
                break loop {
                    let status = driver.drive();
                    if !matches!(status, Status::Pending { .. }) {
                        break status;
                    }
                };
            }
        };
        if !matches!(scenario, Scenario::Success) {
            assert_eq!(
                status,
                Status::Unavailable(match scenario {
                    Scenario::Missing => Unavailable::MissingReceipt,
                    Scenario::Partial => Unavailable::MissingReceipt,
                    Scenario::Cancel => Unavailable::Cancelled,
                    Scenario::Unknown => Unavailable::UnknownReceipt,
                    Scenario::Failed => Unavailable::CollectorFailed,
                    Scenario::Success => unreachable!(),
                })
            );
            drop(client);
            break;
        }
        assert_eq!(status, Status::Ready);
        client
            .write_all(&encode(boundary, Message::Observed))
            .unwrap();
        drop(client);
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let expected = if sequence % 2 == 1 { "TOOL" } else { "DONE" };
        assert_eq!(line.trim(), format!("{expected} {}", sequence.div_ceil(2)));
    }
    if matches!(scenario, Scenario::Success) {
        assert_eq!(driver.finish_fixture(), Status::Finished);
    }
    drop(driver);
    drop(input);
    let status = child.wait().unwrap();
    assert_eq!(status.success(), matches!(scenario, Scenario::Success));
}

#[test]
#[cfg(target_os = "linux")]
fn fixture_socket_works_with_long_temporary_parent() {
    let parent = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-long-").unwrap();
    let long_parent = parent.join("a".repeat(100));
    std::fs::create_dir(&long_parent).unwrap();
    let root = FixtureRoot::new(&long_parent).unwrap();
    let path = root.path.clone();
    assert!(path.join("socket").as_os_str().len() > 108);
    let listener = UnixListener::bind(root.socket()).unwrap();
    let _client = UnixStream::connect(root.socket()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    assert!(path.join("socket").exists());
    drop(listener);
    drop(root);
    assert!(!path.exists());
    std::fs::remove_dir(&long_parent).unwrap();
    std::fs::remove_dir(&parent).unwrap();
}

#[test]
fn dead_pi_child_is_detected_and_fixture_is_removed() {
    let root = FixtureRoot::new(&std::env::temp_dir()).unwrap();
    let path = root.path.clone();
    let socket = root.socket();
    let listener = UnixListener::bind(&socket).unwrap();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/pi_sdk_coordinator_fixture.mjs");
    let child = FixtureChild(Arc::new(Mutex::new(
        Command::new("node")
            .arg(fixture)
            .arg(socket)
            .env("NODE_OPTIONS", "--not-a-real-flag")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )));
    let error = accept_child(&listener, &child, Duration::from_secs(5)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Pi fixture exited before connecting")
    );
    drop(child);
    drop(listener);
    drop(root);
    assert!(!path.exists());
}

#[test]
fn watchdog_stops_stalled_child_and_signals_driver() {
    let child = FixtureChild(Arc::new(Mutex::new(
        Command::new("node")
            .args(["-e", "setInterval(() => {}, 1000)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )));
    let (mut driver, cancel) = UnixStream::pair().unwrap();
    driver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let watchdog = Watchdog::new(Arc::clone(&child.0), cancel, Duration::from_millis(100));
    let mut byte = [0];
    assert_eq!(driver.read(&mut byte).unwrap(), 0);
    assert!(!child.wait().unwrap().success());
    drop(watchdog);
}

#[cfg(target_os = "linux")]
#[test]
#[allow(unsafe_code)] // Create a private FIFO for the blocked-descendant fixture.
fn combined_fixture_child_failure_and_stall_cleanup() {
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-child-").unwrap();
    let pid_path = root.join("child-pid");
    let fifo = root.join("blocked-fifo");
    let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the C string is terminated and the owned fixture path is new.
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let mut launch = crate::launch::ProcessLaunch::new("python3");
    launch.arg("-I").arg("-S").arg("-c").arg(
        "import os,subprocess,sys,time\np=subprocess.Popen(['sh','-c','exec cat < \"$1\"','sh',sys.argv[2]])\ntmp=sys.argv[1]+'.tmp'\nwith open(tmp,'w') as f: f.write(str(p.pid))\nos.replace(tmp,sys.argv[1])\nwhile True: time.sleep(1)",
    ).arg(&pid_path).arg(&fifo);
    let unconfirmed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let child = CombinedFixtureChild::new(
        &launch,
        |command| {
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        },
        Arc::clone(&unconfirmed),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pid_path.exists() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    let pid: u32 = std::fs::read_to_string(&pid_path).unwrap().parse().unwrap();
    assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
    use std::os::unix::fs::OpenOptionsExt;
    let deadline = Instant::now() + Duration::from_secs(5);
    let _writer = loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
        {
            Ok(writer) => break writer,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                assert!(
                    Instant::now() < deadline,
                    "blocked descendant did not open FIFO"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("cannot open fixture FIFO: {error}"),
        }
    };
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _owned = child;
        panic!("forced fixture failure");
    }));
    assert!(unwind.is_err());
    assert!(!unconfirmed.load(std::sync::atomic::Ordering::Acquire));
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    std::fs::remove_file(pid_path).unwrap();
    std::fs::remove_file(fifo).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn unwinding_joins_collector_and_removes_fixture() {
    let root = FixtureRoot::new(&std::env::temp_dir()).unwrap();
    let path = root.path.clone();
    let listener = UnixListener::bind(root.socket()).unwrap();
    let (a, a_peer) = UnixStream::pair().unwrap();
    let (b, b_peer) = UnixStream::pair().unwrap();
    let (cancel, _cancel_peer) = UnixStream::pair().unwrap();
    let (ready, _ready_receive) = mpsc::channel();
    let (release, release_receive) = mpsc::channel();
    let worker =
        thread::spawn(move || collector(b_peer, 1, Scenario::Success, ready, release_receive));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _collectors = CollectorThreads {
            release: Some(release),
            threads: vec![worker],
        };
        let _driver = Driver::new([7; 16], vec![("landlock", a), ("apparmor", b)], cancel).unwrap();
        let _a_peer = a_peer;
        panic!("exercise failure cleanup");
    }));
    assert!(result.is_err());
    drop(listener);
    drop(root);
    assert!(!path.exists());
}

#[test]
fn pi_sdk_two_collector_handshake_and_failure_paths() {
    for scenario in [
        Scenario::Success,
        Scenario::Missing,
        Scenario::Partial,
        Scenario::Cancel,
        Scenario::Unknown,
        Scenario::Failed,
    ] {
        exercise(scenario);
    }
}
