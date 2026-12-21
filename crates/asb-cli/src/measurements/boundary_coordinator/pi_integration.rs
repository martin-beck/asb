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
