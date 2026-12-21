//! Dormant Pi-owned launch specification for a future boundary lifecycle.
//!
//! This module neither starts a coordinator nor enables the SDK path. The
//! caller must own the socket, cancellation and collector lifetimes.

use std::path::{Path, PathBuf};

use crate::launch::ProcessLaunch;

pub(super) struct Settings<'a> {
    pub node: &'a Path,
    pub entry: &'a Path,
    pub sdk_index: &'a Path,
    pub workspace: &'a Path,
    pub agent_dir: &'a Path,
    pub model: &'a str,
    pub socket: &'a Path,
    pub attempt: [u8; 16],
}

pub(super) struct Prepared {
    pub launch: ProcessLaunch,
    pub workspace: PathBuf,
}

/// Build explicit argv only; secrets remain in the ordinary prepared process
/// environment and are never included in the bridge arguments.
pub(super) fn prepare(settings: Settings<'_>) -> Result<Prepared, &'static str> {
    for path in [
        settings.node,
        settings.entry,
        settings.sdk_index,
        settings.workspace,
        settings.agent_dir,
        settings.socket,
    ] {
        if !path.is_absolute() || path.as_os_str().is_empty() {
            return Err("Pi boundary paths must be absolute");
        }
    }
    if settings.model.is_empty() {
        return Err("Pi boundary model must not be empty");
    }
    if settings.attempt.iter().all(|byte| *byte == 0) {
        return Err("Pi boundary attempt identifier must not be zero");
    }
    let mut launch = ProcessLaunch::new(settings.node);
    launch
        .arg(settings.entry)
        .arg(settings.sdk_index)
        .arg(settings.workspace)
        .arg(settings.agent_dir)
        .arg(settings.model)
        .arg(settings.socket)
        .arg(hex_attempt(settings.attempt));
    Ok(Prepared {
        launch,
        workspace: settings.workspace.to_owned(),
    })
}

fn hex_attempt(attempt: [u8; 16]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(32);
    for byte in attempt {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn settings() -> Settings<'static> {
        Settings {
            node: Path::new("/node"),
            entry: Path::new("/bridge.mjs"),
            sdk_index: Path::new("/sdk/index.js"),
            workspace: Path::new("/workspace"),
            agent_dir: Path::new("/config"),
            model: "model",
            socket: Path::new("/run/boundary.sock"),
            attempt: [7; 16],
        }
    }

    #[test]
    fn explicit_launch_keeps_arguments_separate() {
        let prepared = prepare(settings()).unwrap();
        let command = prepared.launch.direct();
        assert_eq!(command.get_program(), OsStr::new("/node"));
        assert_eq!(prepared.workspace, Path::new("/workspace"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "/bridge.mjs",
                "/sdk/index.js",
                "/workspace",
                "/config",
                "model",
                "/run/boundary.sock",
                "07070707070707070707070707070707",
            ]
            .map(OsStr::new)
        );
    }

    #[test]
    fn rejects_relative_paths_empty_input_and_zero_attempt() {
        let mut value = settings();
        value.socket = Path::new("relative");
        assert!(prepare(value).is_err());
        let mut value = settings();
        value.model = "";
        assert!(prepare(value).is_err());
        let mut value = settings();
        value.attempt = [0; 16];
        assert!(prepare(value).is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod process_tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Child, ExitStatus, Stdio};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(30);
    const SDK: &str = r#"
export const VERSION = '0.73.1';
export const SettingsManager = { create: () => ({ getSessionDir: () => '/session' }) };
export const SessionManager = { create: () => ({}) };
let listener;
export async function createAgentSessionServices() {
  return { diagnostics: [], resourceLoader: { getExtensions: () => ({ errors: [] }) },
    modelRegistry: { find: (provider, id) => provider === 'asb' && id === 'fixture' ? { id } : undefined } };
}
export async function createAgentSessionFromServices() {
  return { session: { agent: { subscribe(callback) { listener = callback; return () => {}; } } } };
}
export async function createAgentSessionRuntime(factory, options) { return await factory(options); }
export async function runPrintMode(_runtime, options) {
  if (options.initialMessage !== 'fixture task') throw new Error('unexpected stdin');
  await listener({ type: 'turn_start' });
  await listener({ type: 'turn_end' });
  return 0;
}
"#;

    struct Fixture {
        root: PathBuf,
        _directory: File,
        listener: UnixListener,
        socket: PathBuf,
        unconfirmed: Arc<AtomicBool>,
    }

    impl Fixture {
        fn new() -> Self {
            let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-launch-")
                .expect("allocate exclusive fixture root");
            let directory = File::open(&root).expect("open fixture root");
            // Proc-fd avoids UNIX socket length limits even under a long CI TMPDIR.
            let socket = PathBuf::from(format!(
                "/proc/{}/fd/{}/socket",
                std::process::id(),
                directory.as_raw_fd()
            ));
            let listener = UnixListener::bind(&socket).expect("bind coordinator socket");
            listener.set_nonblocking(true).unwrap();
            fs::write(root.join("sdk.mjs"), SDK).unwrap();
            Self {
                root,
                _directory: directory,
                listener,
                socket,
                unconfirmed: Arc::new(AtomicBool::new(false)),
            }
        }

        fn spawn(&self, prompt: &[u8]) -> OwnedChild {
            let node = crate::tools::host_executable(Path::new("node"))
                .expect("node is required for Pi SDK fixture");
            let entry = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("assets/scripts/pi-sdk-boundary-entry.mjs");
            let prepared = prepare(Settings {
                node: &node,
                entry: &entry,
                sdk_index: &self.root.join("sdk.mjs"),
                workspace: &self.root,
                agent_dir: &self.root,
                model: "fixture",
                socket: &self.socket,
                attempt: [7; 16],
            })
            .unwrap();
            let mut command = prepared.launch.direct();
            command
                .current_dir(&prepared.workspace)
                .env("HOME", &self.root)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child = OwnedChild::spawn(&mut command, Arc::clone(&self.unconfirmed));
            let mut stdin = child.child().stdin.take().expect("piped prompt");
            stdin.write_all(prompt).expect("write prompt");
            drop(stdin);
            child
        }

        fn receive(&self, child: &mut OwnedChild, expected_kind: u8, sequence: u64) -> UnixStream {
            let deadline = Instant::now() + TIMEOUT;
            let mut stream = loop {
                match self.listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            child.child().try_wait().unwrap().is_none(),
                            "Pi exited before boundary"
                        );
                        assert!(Instant::now() < deadline, "Pi boundary timed out");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept boundary: {error}"),
                }
            };
            stream.set_write_timeout(Some(TIMEOUT)).unwrap();
            let frame = read_request(&mut stream, deadline).expect("complete boundary request");
            let mut expected = [0; 40];
            expected[..4].copy_from_slice(b"ASBC");
            expected[4..7].copy_from_slice(&[1, 1, expected_kind]);
            expected[8..24].fill(7);
            expected[24..32].copy_from_slice(&sequence.to_be_bytes());
            expected[32..40].copy_from_slice(&1_u64.to_be_bytes());
            assert_eq!(frame, expected);
            stream
        }
    }

    fn read_request(stream: &mut UnixStream, deadline: Instant) -> io::Result<[u8; 40]> {
        let mut frame = [0; 40];
        let mut used = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "boundary request deadline exceeded",
                ));
            }
            stream.set_read_timeout(Some(remaining))?;
            let mut trailing = [0];
            let target = if used < frame.len() {
                &mut frame[used..]
            } else {
                &mut trailing
            };
            match stream.read(target) {
                Ok(0) if used == frame.len() => return Ok(frame),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete boundary frame",
                    ));
                }
                Ok(_) if used == frame.len() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing boundary data",
                    ));
                }
                Ok(count) => used += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "boundary request deadline exceeded",
                    ));
                }
                Err(error) => return Err(error),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if !self.unconfirmed.load(Ordering::Acquire) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    struct OwnedChild {
        child: Option<Child>,
        keeper: crate::process_cleanup::OwnedReaper,
        unconfirmed: Arc<AtomicBool>,
    }

    impl OwnedChild {
        fn spawn(command: &mut std::process::Command, unconfirmed: Arc<AtomicBool>) -> Self {
            let keeper = crate::process_cleanup::OwnedReaper::new("pi-entry-fixture")
                .expect("establish fixture child custody");
            Self {
                child: Some(command.spawn().expect("start prepared Pi entry")),
                keeper,
                unconfirmed,
            }
        }

        fn child(&mut self) -> &mut Child {
            self.child.as_mut().expect("fixture child in custody")
        }

        fn wait(&mut self) -> ExitStatus {
            let deadline = Instant::now() + TIMEOUT;
            loop {
                if let Some(status) = self.child().try_wait().unwrap() {
                    return status;
                }
                assert!(Instant::now() < deadline, "Pi entry did not exit");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn stop_with(
            &mut self,
            timeout: Duration,
            mut observe: impl FnMut(&mut Child) -> io::Result<Option<ExitStatus>>,
        ) -> io::Result<()> {
            let Some(mut child) = self.child.take() else {
                return Ok(());
            };
            match observe(&mut child) {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {}
                Err(error) => {
                    self.unconfirmed.store(true, Ordering::Release);
                    self.keeper.adopt_wait_only(child);
                    return Err(io::Error::other(format!(
                        "fixture cleanup unconfirmed; exact child retained: {error}"
                    )));
                }
            }
            let signal = child.kill();
            let deadline = Instant::now() + timeout;
            loop {
                match observe(&mut child) {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    result => {
                        self.unconfirmed.store(true, Ordering::Release);
                        self.keeper.adopt_wait_only(child);
                        return Err(io::Error::other(format!(
                            "fixture cleanup unconfirmed; exact child retained: observation={result:?}; signal={signal:?}"
                        )));
                    }
                }
            }
        }
    }

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.stop_with(Duration::from_secs(5), Child::try_wait);
        }
    }

    fn acknowledge(mut stream: UnixStream, kind: u8, sequence: u64) {
        let mut frame = [0; 40];
        frame[..4].copy_from_slice(b"ASBC");
        frame[4..7].copy_from_slice(&[1, 2, kind]);
        frame[8..24].fill(7);
        frame[24..32].copy_from_slice(&sequence.to_be_bytes());
        frame[32..40].copy_from_slice(&1_u64.to_be_bytes());
        stream.write_all(&frame).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    }

    #[test]
    fn request_deadline_covers_slow_fragments_and_eof() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for _ in 0..40 {
                if writer.write_all(&[1]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let error = read_request(&mut reader, start + Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(reader);
        sender.join().unwrap();

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&[1; 40]).unwrap();
        let error =
            read_request(&mut reader, Instant::now() + Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn request_rejects_short_or_trailing_frames() {
        for bytes in [&[1; 39][..], &[1; 41][..]] {
            let (mut reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(bytes).unwrap();
            writer.shutdown(std::net::Shutdown::Write).unwrap();
            let error =
                read_request(&mut reader, Instant::now() + Duration::from_secs(1)).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    fn prepared_entry_consumes_prompt_eof_and_exchanges_both_boundaries() {
        let fixture = Fixture::new();
        let mut child = fixture.spawn(b"fixture task");
        acknowledge(fixture.receive(&mut child, 1, 1), 1, 1);
        acknowledge(fixture.receive(&mut child, 2, 2), 2, 2);
        assert!(child.wait().success());
    }

    #[test]
    fn prepared_entry_fails_when_coordinator_cancels_pending_boundary() {
        let fixture = Fixture::new();
        let mut child = fixture.spawn(b"fixture task");
        drop(fixture.receive(&mut child, 1, 1));
        assert!(!child.wait().success());
        assert!(
            matches!(fixture.listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn prepared_entry_rejects_empty_prompt_after_stdin_eof() {
        let fixture = Fixture::new();
        let mut child = fixture.spawn(b"");
        assert!(!child.wait().success());
        assert!(
            matches!(fixture.listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn fixture_cleanup_observation_error_retains_child_and_directory() {
        let fixture = Fixture::new();
        let root = fixture.root.clone();
        let mut child = fixture.spawn(b"fixture task");
        let pid = child.child().id();
        let error = child
            .stop_with(Duration::from_millis(10), |_| {
                Err(io::Error::other("injected observation failure"))
            })
            .unwrap_err();
        assert!(error.to_string().contains("cleanup unconfirmed"));
        assert!(fixture.unconfirmed.load(Ordering::Acquire));
        drop(child);
        drop(fixture);
        assert!(root.exists());
        // The socket peer was never acknowledged; dropping the listener
        // causes the retained child to exit without an external signal.
        let deadline = Instant::now() + TIMEOUT;
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                Instant::now() < deadline,
                "retained fixture child did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fixture_cleanup_timeout_retains_directory_and_wait_only_custody() {
        let fixture = Fixture::new();
        let root = fixture.root.clone();
        let mut child = fixture.spawn(b"fixture task");
        let pid = child.child().id();
        let error = child.stop_with(Duration::ZERO, |_| Ok(None)).unwrap_err();
        assert!(error.to_string().contains("cleanup unconfirmed"));
        assert!(fixture.unconfirmed.load(Ordering::Acquire));
        drop(child);
        drop(fixture);
        assert!(root.exists());
        let deadline = Instant::now() + TIMEOUT;
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                Instant::now() < deadline,
                "retained fixture child did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
