//! Dormant ownership bridge for explicitly selected managed producers.
//!
//! This does not start an agent, verify helper readiness, or establish that a
//! boundary receipt represents kernel quiescence. It is not wired into runs.

use super::transport::Driver;
use super::{Boundary, Status};
use crate::measurements::{Producer, ProducerCompletion, ProducerPolicy};
use std::collections::BTreeSet;
use std::fs::File;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Startup {
    producers: Vec<(String, Producer)>,
    owner: Arc<crate::output_lock::OutputLock>,
}

struct SpawnSpec<'a> {
    name: &'a str,
    command: &'a mut Command,
    route: crate::launch::CommandRoute,
    policy: ProducerPolicy,
    files: [File; 2],
    dependency: Option<Arc<dyn Send + Sync>>,
    timeout: Option<Duration>,
    helper: &'a Path,
}

impl Startup {
    fn new(owner: Arc<crate::output_lock::OutputLock>) -> Self {
        Self {
            producers: Vec::new(),
            owner,
        }
    }

    fn spawn(&mut self, spec: SpawnSpec<'_>) -> Result<(), String> {
        let SpawnSpec {
            name,
            command,
            route,
            policy,
            files,
            dependency,
            timeout,
            helper,
        } = spec;
        if !matches!(name, "landlock" | "apparmor")
            || self.producers.iter().any(|(existing, _)| existing == name)
        {
            return Err("invalid or duplicate managed collector".into());
        }
        let producer = Producer::spawn_with_owned_channel(
            command, route, policy, files, dependency, timeout, helper,
        )?;
        self.producers.push((name.to_owned(), producer));
        Ok(())
    }

    fn into_driver(
        mut self,
        nonce: [u8; 16],
        cancel: UnixStream,
    ) -> Result<ManagedAttempt, &'static str> {
        let names = self
            .producers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        validate_selection(nonce, &names)?;
        let coordinator = super::Coordinator::new(nonce, &names)?;
        cancel
            .set_nonblocking(true)
            .map_err(|_| "invalid cancellation channel")?;
        let producers = std::mem::take(&mut self.producers);
        // All fallible construction checks have already passed while Startup
        // retained the output owner and each producer.
        let driver = Driver::with_prevalidated_producers(coordinator, producers, cancel);
        Ok(ManagedAttempt {
            driver,
            owner: Arc::clone(&self.owner),
            settled: false,
        })
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        let deadline = Instant::now()
            + self
                .producers
                .iter()
                .map(|(_, p)| p.stop_budget())
                .max()
                .unwrap_or_default();
        for (_, producer) in &self.producers {
            producer.request_stop();
        }
        for (_, producer) in &mut self.producers {
            let _ = producer.stop_before_with_owner(deadline, Some(Arc::clone(&self.owner)));
        }
    }
}

struct ManagedAttempt {
    driver: Driver<'static>,
    owner: Arc<crate::output_lock::OutputLock>,
    settled: bool,
}

struct Settlement {
    // Protocol closure and producer custody are independent evidence. A caller
    // must inspect both before claiming a complete collector result.
    protocol: Status,
    producers: Vec<(String, ProducerCompletion)>,
}

impl ManagedAttempt {
    fn request(&mut self, boundary: Boundary) -> Status {
        self.driver.request(boundary)
    }
    fn drive(&mut self) -> Status {
        match self.driver.drive() {
            Status::Finished => Status::Unavailable(super::Unavailable::InvalidBoundary),
            status => status,
        }
    }
    fn close_writes(&mut self) -> Result<(), Status> {
        match self.driver.close_producer_writes() {
            Status::Finished => Ok(()),
            status => Err(status),
        }
    }
    fn await_eof(&mut self) -> Result<(), Status> {
        match self.driver.await_producer_eof() {
            Status::Finished => Ok(()),
            status => Err(status),
        }
    }
    fn stop(&mut self) -> Settlement {
        let producers = self
            .driver
            .stop_producers_with_owner(Some(Arc::clone(&self.owner)));
        self.settled = true;
        Settlement {
            protocol: self.driver.status(),
            producers,
        }
    }

    #[cfg(test)]
    fn stop_before(&mut self, deadline: Instant) -> Settlement {
        let producers = self
            .driver
            .stop_producers_before(Some(Arc::clone(&self.owner)), deadline);
        self.settled = true;
        Settlement {
            protocol: self.driver.status(),
            producers,
        }
    }
}

impl Drop for ManagedAttempt {
    fn drop(&mut self) {
        if !self.settled {
            let _ = self.stop();
        }
    }
}

// Kept separate from Session until startup, readiness and channel ownership
// can be qualified together. Callers must validate before starting helpers;
// driver construction validates again before transferring ownership.
fn validate_selection(nonce: [u8; 16], selected: &[&str]) -> Result<(), &'static str> {
    super::Coordinator::new(nonce, selected)?;
    let names = selected.iter().copied().collect::<BTreeSet<_>>();
    if names != BTreeSet::from(["apparmor", "landlock"]) {
        return Err("both supported collector channels are required");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurements::producer::{Policy, command};
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn owner(root: &Path) -> Arc<crate::output_lock::OutputLock> {
        Arc::new(crate::output_lock::OutputLock::acquire(&root.join("lock"), "busy").unwrap())
    }

    fn add_helper(startup: &mut Startup, root: &Path, name: &str, script: &str) {
        let runtime = crate::measurements::snapshot::runtime().unwrap();
        let python = crate::tools::host_executable(Path::new("python3")).unwrap();
        let mut launch = crate::launch::ProcessLaunch::new(runtime);
        launch
            .arg("__asb-collector-channel")
            .arg(&python)
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg(script);
        let (mut command, route) = command(&mut launch).unwrap();
        startup
            .spawn(SpawnSpec {
                name,
                command: &mut command,
                route,
                policy: Policy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
                files: [
                    File::create(root.join(format!("{name}.stdout"))).unwrap(),
                    File::create(root.join(format!("{name}.stderr"))).unwrap(),
                ],
                dependency: None,
                timeout: Some(Duration::from_secs(10)),
                helper: &python,
            })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !std::fs::read(root.join(format!("{name}.stdout")))
            .is_ok_and(|data| data.starts_with(b"READY\n"))
        {
            assert!(Instant::now() < deadline, "helper startup did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn selection_is_exact_and_attempt_bound() {
        assert!(validate_selection([1; 16], &["landlock", "apparmor"]).is_ok());
        assert!(validate_selection([0; 16], &["landlock", "apparmor"]).is_err());
        assert!(validate_selection([1; 16], &["landlock"]).is_err());
        assert!(validate_selection([1; 16], &["landlock", "landlock"]).is_err());
        assert!(validate_selection([1; 16], &["landlock", "apparmor", "other"]).is_err());
    }

    #[test]
    fn managed_startup_transfers_both_producers_and_cancel_stops_them() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-managed-startup-")
                .unwrap();
        let lock = root.join("lock");
        let owner = owner(&root);
        let mut startup = Startup::new(Arc::clone(&owner));
        let script = "import signal\nprint('READY',flush=True)\nsignal.pause()\n";
        add_helper(&mut startup, &root, "landlock", script);
        add_helper(&mut startup, &root, "apparmor", script);
        let (cancel, mut cancel_peer) = UnixStream::pair().unwrap();
        let mut attempt = startup.into_driver([1; 16], cancel).unwrap();
        cancel_peer.write_all(&[1]).unwrap();
        assert_eq!(
            attempt.drive(),
            Status::Unavailable(super::super::Unavailable::Cancelled)
        );
        let outcome = attempt.stop();
        assert_eq!(
            outcome.protocol,
            Status::Unavailable(super::super::Unavailable::Cancelled)
        );
        assert_eq!(outcome.producers.len(), 2);
        assert!(
            outcome
                .producers
                .iter()
                .all(|(_, c)| c.guardian_cleanup_confirmed == Some(true))
        );
        drop(attempt);
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok());
    }

    #[test]
    fn managed_startup_drives_boundaries_and_settles_both_producers() {
        use super::super::BoundaryKind;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-managed-startup-success-",
        )
        .unwrap();
        let mut startup = Startup::new(owner(&root));
        let script = "import os,sys,time\nf=int(sys.argv[-1]);print('READY',flush=True)\nfor _ in range(2):\n b=b''\n while len(b)<40:\n  p=os.read(f,40-len(b))\n  if not p: sys.exit(2)\n  b+=p\n b=bytearray(b);b[5]=2;os.write(f,b)\nassert os.read(f,1)==b''\nos.close(f)\nwhile True: time.sleep(1)";
        add_helper(&mut startup, &root, "landlock", script);
        add_helper(&mut startup, &root, "apparmor", script);
        let (cancel, _peer) = UnixStream::pair().unwrap();
        let mut attempt = startup.into_driver([1; 16], cancel).unwrap();
        for (sequence, kind) in [(1, BoundaryKind::Begin), (2, BoundaryKind::End)] {
            let mut state = attempt.request(Boundary {
                nonce: [1; 16],
                sequence,
                turn: 1,
                kind,
            });
            while matches!(state, Status::Pending { .. }) {
                state = attempt.drive();
            }
            assert_eq!(state, Status::Ready);
        }
        assert_eq!(attempt.close_writes(), Ok(()));
        assert_eq!(attempt.await_eof(), Ok(()));
        let outcome = attempt.stop();
        assert_eq!(outcome.protocol, Status::Finished);
        assert_eq!(outcome.producers.len(), 2);
        assert!(
            outcome
                .producers
                .iter()
                .all(|(_, c)| c.capture_complete && c.guardian_cleanup_confirmed == Some(true))
        );
    }

    fn ready_to_close(script: &str) -> (ManagedAttempt, UnixStream) {
        use super::super::BoundaryKind;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-managed-terminal-status-",
        )
        .unwrap();
        let mut startup = Startup::new(owner(&root));
        add_helper(&mut startup, &root, "landlock", script);
        add_helper(&mut startup, &root, "apparmor", script);
        let (cancel, peer) = UnixStream::pair().unwrap();
        let mut attempt = startup.into_driver([1; 16], cancel).unwrap();
        for (sequence, kind) in [(1, BoundaryKind::Begin), (2, BoundaryKind::End)] {
            let mut state = attempt.request(Boundary {
                nonce: [1; 16],
                sequence,
                turn: 1,
                kind,
            });
            while matches!(state, Status::Pending { .. }) {
                state = attempt.drive();
            }
            assert_eq!(state, Status::Ready);
        }
        assert_eq!(attempt.close_writes(), Ok(()));
        (attempt, peer)
    }

    const EOF_HELPER: &str = "import os,sys,time\nf=int(sys.argv[-1]);print('READY',flush=True)\nfor _ in range(2):\n b=b''\n while len(b)<40:\n  p=os.read(f,40-len(b))\n  if not p: sys.exit(2)\n  b+=p\n b=bytearray(b);b[5]=2;os.write(f,b)\nassert os.read(f,1)==b''\nwhile True: time.sleep(1)";

    #[test]
    fn settlement_without_eof_reports_missing_receipt() {
        let (mut attempt, _peer) = ready_to_close(EOF_HELPER);
        let outcome = attempt.stop();
        assert_eq!(
            outcome.protocol,
            Status::Unavailable(super::super::Unavailable::MissingReceipt)
        );
        assert_eq!(outcome.producers.len(), 2);
    }

    #[test]
    fn cancellation_during_eof_is_preserved_in_settlement() {
        let (mut attempt, mut peer) = ready_to_close(EOF_HELPER);
        assert_eq!(
            attempt.drive(),
            Status::Unavailable(super::super::Unavailable::InvalidBoundary)
        );
        peer.write_all(&[1]).unwrap();
        assert_eq!(
            attempt.await_eof(),
            Err(Status::Unavailable(super::super::Unavailable::Cancelled))
        );
        let outcome = attempt.stop();
        assert_eq!(
            outcome.protocol,
            Status::Unavailable(super::super::Unavailable::Cancelled)
        );
        assert_eq!(outcome.producers.len(), 2);
    }

    #[test]
    fn extra_data_before_eof_is_preserved_in_settlement() {
        let script = "import os,sys,time\nf=int(sys.argv[-1]);print('READY',flush=True)\nfor _ in range(2):\n b=b''\n while len(b)<40:\n  p=os.read(f,40-len(b))\n  if not p: sys.exit(2)\n  b+=p\n b=bytearray(b);b[5]=2;os.write(f,b)\nassert os.read(f,1)==b''\nos.write(f,b'X')\nos.close(f)\nwhile True: time.sleep(1)";
        let (mut attempt, _peer) = ready_to_close(script);
        assert_eq!(
            attempt.await_eof(),
            Err(Status::Unavailable(
                super::super::Unavailable::UnexpectedReceipt
            ))
        );
        let outcome = attempt.stop();
        assert_eq!(
            outcome.protocol,
            Status::Unavailable(super::super::Unavailable::UnexpectedReceipt)
        );
        assert_eq!(outcome.producers.len(), 2);
    }

    #[test]
    fn failed_second_spawn_stops_first_owned_producer() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-managed-spawn-fail-")
                .unwrap();
        let lock = root.join("lock");
        let owner = owner(&root);
        let mut startup = Startup::new(Arc::clone(&owner));
        add_helper(
            &mut startup,
            &root,
            "landlock",
            "import signal\nprint('READY',flush=True)\nsignal.pause()\n",
        );
        let launch = crate::launch::ProcessLaunch::new("/definitely-missing-asb-helper");
        let (mut command, route) = launch.native(None);
        let result = startup.spawn(SpawnSpec {
            name: "apparmor",
            command: &mut command,
            route,
            policy: Policy {
                stream_bytes: 1024,
                graceful: Some(Duration::from_secs(2)),
            },
            files: [
                File::create(root.join("failed.stdout")).unwrap(),
                File::create(root.join("failed.stderr")).unwrap(),
            ],
            dependency: None,
            timeout: None,
            helper: Path::new("/definitely-missing-asb-helper"),
        });
        assert!(result.is_err());
        drop(startup);
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok());
    }

    #[test]
    fn incomplete_startup_retains_lock_through_cleanup() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-managed-startup-fail-")
                .unwrap();
        let lock = root.join("lock");
        let owner = owner(&root);
        let mut startup = Startup::new(Arc::clone(&owner));
        add_helper(
            &mut startup,
            &root,
            "landlock",
            "import signal\nprint('READY',flush=True)\nsignal.pause()\n",
        );
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert!(startup.into_driver([1; 16], cancel).is_err());
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok());
    }

    #[test]
    fn delayed_settlement_retains_output_owner_and_stops_sibling() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-managed-delayed-custody-",
        )
        .unwrap();
        let lock = root.join("lock");
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        struct ReleaseOnDrop(Arc<AtomicBool>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _release_on_drop = ReleaseOnDrop(Arc::clone(&release));
        let owner = owner(&root);
        let mut startup = Startup::new(Arc::clone(&owner));
        let script = "import signal\nprint('READY',flush=True)\nsignal.pause()\n";
        crate::measurements::producer::inject_delayed_capture_cleanup(
            Arc::clone(&reached),
            Arc::clone(&release),
        );
        // The injected producer's capture fails before READY is written to the
        // file, so use the producer's explicit fault signal as readiness.
        let runtime = crate::measurements::snapshot::runtime().unwrap();
        let python = crate::tools::host_executable(Path::new("python3")).unwrap();
        let mut launch = crate::launch::ProcessLaunch::new(runtime);
        launch
            .arg("__asb-collector-channel")
            .arg(&python)
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg(script);
        let (mut command, route) = command(&mut launch).unwrap();
        startup
            .spawn(SpawnSpec {
                name: "landlock",
                command: &mut command,
                route,
                policy: Policy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(Duration::from_secs(2)),
                },
                files: [
                    File::create(root.join("landlock.stdout")).unwrap(),
                    File::create(root.join("landlock.stderr")).unwrap(),
                ],
                dependency: None,
                timeout: Some(Duration::from_secs(10)),
                helper: &python,
            })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "capture fault was not reached");
            std::thread::sleep(Duration::from_millis(5));
        }
        add_helper(&mut startup, &root, "apparmor", script);
        let sibling_stop = startup
            .producers
            .iter()
            .find(|(name, _)| name == "apparmor")
            .unwrap()
            .1
            .stop_request_handle()
            .unwrap();
        let (cancel, _peer) = UnixStream::pair().unwrap();
        let mut attempt = startup.into_driver([1; 16], cancel).unwrap();
        let outcome = attempt.stop_before(Instant::now());
        assert_eq!(
            outcome.protocol,
            Status::Unavailable(super::super::Unavailable::MissingReceipt)
        );
        let delayed = &outcome
            .producers
            .iter()
            .find(|(name, _)| name == "landlock")
            .unwrap()
            .1;
        assert!(!delayed.capture_complete);
        assert_eq!(delayed.guardian_cleanup_confirmed, Some(false));
        assert!(
            sibling_stop.load(Ordering::Acquire),
            "sibling stop must be requested before settlement"
        );
        drop(attempt);
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        release.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if crate::output_lock::OutputLock::acquire(&lock, "busy").is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "collector custody did not settle"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
