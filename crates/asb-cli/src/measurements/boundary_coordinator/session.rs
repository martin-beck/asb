//! Dormant negotiation against a session's existing adapter and producer sets.
//! This does not establish readiness, marker provenance, quiescence, or
//! attribution and is not called by normal production runs.

use super::transport::Driver;
use crate::measurements::Session;
use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;

#[cfg(target_os = "linux")]
struct SessionBoundary<'a> {
    driver: Driver<'a>,
    incomplete: &'a mut bool,
}

#[cfg(target_os = "linux")]
impl SessionBoundary<'_> {
    fn drive(&mut self, deadline: std::time::Instant) -> super::Status {
        self.driver.drive_before(deadline)
    }

    fn await_producer_eof(&mut self, deadline: std::time::Instant) -> super::Status {
        self.driver.await_producer_eof_before(deadline)
    }
}

#[cfg(target_os = "linux")]
impl<'a> std::ops::Deref for SessionBoundary<'a> {
    type Target = Driver<'a>;
    fn deref(&self) -> &Self::Target {
        &self.driver
    }
}

#[cfg(target_os = "linux")]
impl std::ops::DerefMut for SessionBoundary<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.driver
    }
}

#[cfg(target_os = "linux")]
impl Drop for SessionBoundary<'_> {
    fn drop(&mut self) {
        if self.driver.completed_with_eof() {
            *self.incomplete = false;
        }
    }
}

#[cfg(target_os = "linux")]
impl Session {
    /// Select the real adapters' channel launch route before either attaches.
    /// This does not start synchronization or alter the normal run path.
    fn prepare_boundary_channels(&mut self) -> Result<(), &'static str> {
        if self.boundary_channels_requested
            || self.run_failed
            || self.run_finishing
            || self.process_identity.is_some()
            || !self.collectors.is_empty()
        {
            return Err("boundary channels must be selected before collector attachment");
        }
        for name in ["landlock", "apparmor"] {
            if self
                .adapters
                .iter()
                .filter(|adapter| adapter.id() == name)
                .count()
                != 1
            {
                return Err("both distinct supported collector adapters are required");
            }
        }
        self.boundary_channels_requested = true;
        self.boundary_handshake_incomplete = true;
        Ok(())
    }

    /// Borrow the already-registered producers; Session retains sole process,
    /// capture and output-lock ownership and cannot be stopped while borrowed.
    fn boundary_driver<'a>(
        &'a mut self,
        nonce: [u8; 16],
        requested: &[&str],
        cancel: UnixStream,
    ) -> Result<SessionBoundary<'a>, &'static str> {
        if self.run_failed || self.run_finishing {
            return Err("session is not available for boundary negotiation");
        }
        if !self.boundary_channels_requested || !self.boundary_handshake_incomplete {
            return Err("session boundary handshake was not prepared or is already complete");
        }
        // A caller may not recover an earlier failed or abandoned attempt by
        // starting a fresh coordinator against the same collector channels.
        if self.boundary_handshake_attempted {
            return Err("session boundary handshake was already attempted");
        }
        self.boundary_handshake_attempted = true;
        let names: BTreeSet<_> = requested.iter().copied().collect();
        if names != BTreeSet::from(["apparmor", "landlock"]) || names.len() != requested.len() {
            return Err("both distinct supported collectors are required");
        }
        for name in &names {
            if self
                .adapters
                .iter()
                .filter(|adapter| adapter.id() == *name)
                .count()
                != 1
                || self
                    .collectors
                    .iter()
                    .filter(|collector| collector.name == *name && collector.adapter.id() == *name)
                    .count()
                    != 1
            {
                return Err("collector adapter and producer record must each appear exactly once");
            }
        }
        let producers = self
            .collectors
            .iter_mut()
            .filter(|collector| names.contains(collector.name.as_str()))
            .map(|collector| (collector.name.as_str(), &mut collector.producer))
            .collect();
        let driver = Driver::with_borrowed_producers(nonce, producers, cancel)
            .map_err(|_| "invalid boundary transport")?;
        Ok(SessionBoundary {
            driver,
            incomplete: &mut self.boundary_handshake_incomplete,
        })
    }
}

#[cfg(test)]
impl Session {
    fn test_boundary_driver(
        &self,
        nonce: [u8; 16],
        requested: &[&str],
        channels: Vec<(&str, UnixStream)>,
        cancel: UnixStream,
    ) -> Result<Driver<'static>, &'static str> {
        if self.run_failed || self.run_finishing {
            return Err("session is not available for boundary negotiation");
        }
        let requested_set: BTreeSet<_> = requested.iter().copied().collect();
        let channel_set: BTreeSet<_> = channels.iter().map(|(name, _)| *name).collect();
        if requested_set.is_empty()
            || requested_set.len() != requested.len()
            || channel_set.len() != channels.len()
            || requested_set != channel_set
        {
            return Err("requested collectors and channels do not match");
        }
        for name in &requested_set {
            if self
                .adapters
                .iter()
                .filter(|adapter| adapter.id() == *name)
                .count()
                != 1
                || self
                    .collectors
                    .iter()
                    .filter(|collector| collector.adapter.id() == *name && collector.name == *name)
                    .count()
                    != 1
            {
                return Err("collector adapter and producer record must each appear exactly once");
            }
        }
        Driver::new(nonce, channels, cancel).map_err(|_| "invalid boundary transport")
    }
}

#[cfg(test)]
pub(in crate::measurements) mod tests {
    use super::super::{Boundary, BoundaryKind, Status, Unavailable, transport};
    use super::*;
    use crate::collectors::CollectorAdapter;
    use crate::measurements::{Collector, Producer};
    use std::io::{Read, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::time::Instant;

    const NONCE: [u8; 16] = [3; 16];

    pub(in crate::measurements) struct Adapter;
    impl CollectorAdapter for Adapter {
        fn id(&self) -> &'static str {
            "landlock"
        }
    }
    pub(in crate::measurements) static ADAPTER: Adapter = Adapter;

    #[cfg(target_os = "linux")]
    pub(in crate::measurements) struct AppArmor;
    #[cfg(target_os = "linux")]
    impl CollectorAdapter for AppArmor {
        fn id(&self) -> &'static str {
            "apparmor"
        }
    }
    #[cfg(target_os = "linux")]
    pub(in crate::measurements) static APPARMOR: AppArmor = AppArmor;

    #[cfg(target_os = "linux")]
    pub(in crate::measurements) struct AppArmorAllowsFailedTermination;
    #[cfg(target_os = "linux")]
    impl CollectorAdapter for AppArmorAllowsFailedTermination {
        fn id(&self) -> &'static str {
            "apparmor"
        }
        fn allows_failed_termination(&self, _: &str) -> bool {
            true
        }
    }
    #[cfg(target_os = "linux")]
    pub(in crate::measurements) static APPARMOR_ALLOWS_FAILURE: AppArmorAllowsFailedTermination =
        AppArmorAllowsFailedTermination;

    #[cfg(target_os = "linux")]
    pub(in crate::measurements) fn channel_collector(
        root: &std::path::Path,
        adapter: &'static dyn CollectorAdapter,
    ) -> Collector {
        channel_collector_with_exit(root, adapter, 0)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements) fn channel_collector_with_exit(
        root: &std::path::Path,
        adapter: &'static dyn CollectorAdapter,
        exit_code: u8,
    ) -> Collector {
        let name = adapter.id();
        let runtime = crate::measurements::snapshot::runtime().unwrap();
        let python = crate::tools::host_executable(std::path::Path::new("python3")).unwrap();
        let script = format!(
            "import os,sys,signal\nsignal.signal(signal.SIGINT,lambda *_:sys.exit({exit_code}))\nf=int(sys.argv[-1]);print('READY',flush=True)\nwhile True:\n b=b''\n while len(b)<40:\n  p=os.read(f,40-len(b))\n  if not p: os.close(f); signal.pause()\n  b+=p\n b=bytearray(b); b[5]=2; os.write(f,b)"
        );
        let mut launch = crate::launch::ProcessLaunch::new(runtime);
        launch
            .arg("__asb-collector-channel")
            .arg(&python)
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg(script);
        let (command, route) = crate::measurements::producer::command(&mut launch).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
            crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
        ];
        let policy = crate::measurements::ProducerPolicy {
            stream_bytes: 1024 * 1024,
            graceful: Some(std::time::Duration::from_secs(2)),
        };
        let mut collector = if name == "apparmor" {
            Collector::spawn_with_boundary_channel_reserved(
                name,
                adapter,
                command,
                route,
                captures,
                std::time::Duration::from_secs(10),
                policy,
            )
        } else {
            Collector::spawn_with_boundary_channel(
                name,
                adapter,
                command,
                route,
                captures,
                std::time::Duration::from_secs(10),
                policy,
            )
        }
        .unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            assert!(
                collector.producer.poll().unwrap().is_none(),
                "helper exited before readiness"
            );
            if collector.captures[0]
                .startup_bytes(4096)
                .unwrap()
                .starts_with(b"READY\n")
            {
                break;
            }
            assert!(Instant::now() < deadline, "helper readiness timed out");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        collector
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements) fn time_out_handshake(session: &mut Session) {
        let (cancel, _peer) = UnixStream::pair().unwrap();
        let mut driver = session
            .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
            .unwrap();
        assert!(matches!(
            driver.request(Boundary {
                nonce: NONCE,
                sequence: 1,
                turn: 1,
                kind: BoundaryKind::Begin
            }),
            Status::Pending { .. }
        ));
        assert_eq!(
            driver.drive(Instant::now()),
            Status::Unavailable(Unavailable::TimedOut)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_borrows_existing_live_channels_and_keeps_custody() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-channel-")
                .unwrap();
        let mut session = session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(channel_collector(&root, &ADAPTER));
        session.collectors.push(channel_collector(&root, &APPARMOR));
        let ids = session
            .collectors
            .iter()
            .map(|collector| collector.producer.id().unwrap())
            .collect::<Vec<_>>();
        let (cancel, peer) = UnixStream::pair().unwrap();
        let _watchdog = super::super::transport::tests::FixtureWatchdog::start(
            peer,
            std::time::Duration::from_secs(10),
        );
        {
            let mut driver = session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .unwrap();
            for (sequence, kind) in [(1, BoundaryKind::Begin), (2, BoundaryKind::End)] {
                assert!(matches!(
                    driver.request(Boundary {
                        nonce: NONCE,
                        sequence,
                        turn: 1,
                        kind
                    }),
                    Status::Pending { .. }
                ));
                loop {
                    match driver.drive(Instant::now() + std::time::Duration::from_secs(10)) {
                        Status::Pending { .. } => {}
                        Status::Ready => break,
                        status => panic!("unexpected boundary status: {status:?}"),
                    }
                }
            }
            assert_eq!(driver.close_producer_writes(), Status::Finished);
            assert_eq!(
                driver.await_producer_eof(Instant::now() + std::time::Duration::from_secs(10)),
                Status::Finished
            );
        }
        assert!(!session.boundary_handshake_incomplete);
        assert_eq!(
            session
                .collectors
                .iter()
                .map(|collector| collector.producer.id().unwrap())
                .collect::<Vec<_>>(),
            ids
        );
        for collector in &mut session.collectors {
            assert!(collector.producer.poll().unwrap().is_none());
        }
        session.stop_collector_processes(false).unwrap();
        assert_eq!(session.stopped_collectors.len(), 2);
        assert!(
            session
                .stopped_collectors
                .iter()
                .all(|stopped| stopped.completion.guardian_cleanup_confirmed == Some(true))
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_rejects_missing_channels_without_replacing_collectors() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-nochannel-")
                .unwrap();
        let mut session = session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(collector(&root));
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert_eq!(
            session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .err(),
            Some("collector adapter and producer record must each appear exactly once")
        );
        assert_eq!(session.collectors.len(), 1);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abandoned_boundary_handshake_invalidates_both_collector_results() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-abandoned-")
                .unwrap();
        let mut session = session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(channel_collector(&root, &ADAPTER));
        session.collectors.push(channel_collector(&root, &APPARMOR));
        let (cancel, _peer) = UnixStream::pair().unwrap();
        drop(
            session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .unwrap(),
        );
        assert!(session.boundary_handshake_incomplete);
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert!(
            session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .is_err()
        );
        session.stop_collector_processes(false).unwrap();
        assert!(session.incomplete_collectors.contains_key("landlock"));
        assert!(session.incomplete_collectors.contains_key("apparmor"));
        assert_eq!(session.stopped_collectors.len(), 2);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_boundary_construction_and_unwind_cannot_clear_failure() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-unwind-")
            .unwrap();
        let mut session = session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(channel_collector(&root, &ADAPTER));
        session.collectors.push(channel_collector(&root, &APPARMOR));
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert!(
            session
                .boundary_driver([0; 16], &["landlock", "apparmor"], cancel)
                .is_err()
        );
        assert!(session.boundary_handshake_incomplete);
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert!(
            session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .is_err()
        );
        session.stop_collector_processes(false).unwrap();
        drop(session);
        std::fs::remove_dir_all(root).unwrap();

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-unwind-live-")
                .unwrap();
        let mut session = self::session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(channel_collector(&root, &ADAPTER));
        session.collectors.push(channel_collector(&root, &APPARMOR));
        let (cancel, _peer) = UnixStream::pair().unwrap();
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _driver = session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .unwrap();
            panic!("fixture unwind");
        }));
        assert!(unwind.is_err());
        assert!(session.boundary_handshake_incomplete);
        session.stop_collector_processes(false).unwrap();
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn boundary_opt_in_requires_adapters_and_precedes_attachment() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-opt-in-")
            .unwrap();
        let mut session = session(&root);
        assert!(session.prepare_boundary_channels().is_err());
        assert!(!session.boundary_channels_requested);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        assert!(session.prepare_boundary_channels().is_ok());
        assert!(session.prepare_boundary_channels().is_err());
        assert!(session.boundary_collector_command("landlock-core").is_err());
        let tool_dir = root.join("tools");
        for name in ["landlock-core", "apparmor-core"] {
            let bin = tool_dir.join(name).join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let helper = bin.join(name);
            std::fs::write(&helper, "fixture").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        session.tool_dir = Some(tool_dir.clone());
        let (command, _) = session.boundary_collector_command("landlock-core").unwrap();
        let arguments = command.get_args().collect::<Vec<_>>();
        assert_eq!(arguments[arguments.len() - 2], "__asb-collector-channel");
        assert_eq!(
            arguments[arguments.len() - 1],
            tool_dir.join("landlock-core/bin/landlock-core")
        );
        session.sudo_collectors.insert("apparmor-core".into());
        let (command, _) = session.boundary_collector_command("apparmor-core").unwrap();
        let arguments = command.get_args().collect::<Vec<_>>();
        assert_eq!(&arguments[3..6], &["sudo", "-n", "--"]);
        assert_ne!(arguments[6], "/proc/self/exe");
        assert!(std::path::Path::new(arguments[6]).is_absolute());
        assert_eq!(arguments[arguments.len() - 2], "__asb-collector-channel");
        assert_eq!(
            arguments[arguments.len() - 1],
            tool_dir.join("apparmor-core/bin/apparmor-core")
        );
        let (command, _) = session
            .replay_marker_collector_command("apparmor-core")
            .unwrap();
        let arguments = command.get_args().collect::<Vec<_>>();
        assert_eq!(&arguments[3..6], &["sudo", "-n", "--"]);
        assert_eq!(
            arguments[6],
            tool_dir.join("apparmor-core/bin/apparmor-core")
        );
        assert!(
            !arguments
                .iter()
                .any(|arg| *arg == "__asb-collector-channel")
        );
        let (command, _) = session
            .replay_marker_collector_command("landlock-core")
            .unwrap();
        let arguments = command.get_args().collect::<Vec<_>>();
        assert_eq!(
            arguments[3],
            tool_dir.join("landlock-core/bin/landlock-core")
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-late-").unwrap();
        let mut late_session = self::session(&root);
        late_session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        late_session.collectors.push(collector(&root));
        assert!(late_session.prepare_boundary_channels().is_err());
        assert!(!late_session.boundary_channels_requested);
        drop(late_session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_rejects_non_channel_and_duplicate_producer_records() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-invalid-")
                .unwrap();
        let mut session = session(&root);
        session.set_test_adapters(vec![&ADAPTER, &APPARMOR]);
        session.prepare_boundary_channels().unwrap();
        session.collectors.push(collector(&root));
        let second_root = root.join("second");
        std::fs::create_dir(&second_root).unwrap();
        let mut second = collector(&second_root);
        second.name = "apparmor".into();
        second.adapter = &APPARMOR;
        session.collectors.push(second);
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert_eq!(
            session
                .boundary_driver(NONCE, &["landlock", "apparmor"], cancel)
                .err(),
            Some("invalid boundary transport")
        );
        let (cancel, _peer) = UnixStream::pair().unwrap();
        assert!(
            session
                .boundary_driver(NONCE, &["landlock", "landlock"], cancel)
                .is_err()
        );
        assert_eq!(session.collectors.len(), 2);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn session(root: &std::path::Path) -> Session {
        let mut session = Session::start_with_collectors(root, &[], None).unwrap();
        session.set_test_adapters(vec![&ADAPTER]);
        session
    }

    fn collector(root: &std::path::Path) -> Collector {
        Collector {
            name: "landlock".into(),
            adapter: &ADAPTER,
            producer: Producer::completed(std::process::ExitStatus::from_raw(0)),
            started: Instant::now(),
            captures: [
                crate::evidence::Capture::create(&root.join("fixture.stdout")).unwrap(),
                crate::evidence::Capture::create(&root.join("fixture.stderr")).unwrap(),
            ],
        }
    }

    fn sockets() -> (
        Vec<(&'static str, UnixStream)>,
        UnixStream,
        UnixStream,
        UnixStream,
    ) {
        let (driver, peer) = UnixStream::pair().unwrap();
        let (cancel, cancel_peer) = UnixStream::pair().unwrap();
        (vec![("landlock", driver)], peer, cancel, cancel_peer)
    }

    #[test]
    fn session_requires_negotiated_producer_record_and_exact_channel() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-boundary-session-")
                .unwrap();
        let mut session = session(&root);
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
                .is_err()
        );
        session.collectors.push(collector(&root));
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["apparmor"], channels, cancel)
                .is_err()
        );
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock", "landlock"], channels, cancel)
                .is_err()
        );
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
                .is_ok()
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn negotiated_fixture_socket_requires_matching_receipt_and_cancels() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-boundary-session-")
                .unwrap();
        let mut session = session(&root);
        session.collectors.push(collector(&root));
        let (channels, mut peer, cancel, mut cancel_peer) = sockets();
        let mut driver = session
            .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
            .unwrap();
        let begin = Boundary {
            nonce: NONCE,
            sequence: 1,
            turn: 1,
            kind: BoundaryKind::Begin,
        };
        assert!(matches!(driver.request(begin), Status::Pending { .. }));
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        let mut request = [0; 40];
        peer.read_exact(&mut request).unwrap();
        peer.write_all(&transport::fixture_reply(begin)).unwrap();
        assert_eq!(driver.drive(), Status::Ready);
        cancel_peer.write_all(&[1]).unwrap();
        assert_eq!(driver.drive(), Status::Unavailable(Unavailable::Cancelled));
        drop(driver);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }
}
