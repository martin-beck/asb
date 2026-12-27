//! A failing lifecycle adapter cannot prevent later hooks or scoped shutdown.
use super::*;
use crate::collectors::{CollectorAdapter, LifecycleEvent};
use std::process::{Child, Command};
use std::time::Instant;

struct Failing;
impl CollectorAdapter for Failing {
    fn id(&self) -> &'static str {
        "fixture-failing"
    }
    fn lifecycle_event(&self, _: &mut Session, event: LifecycleEvent) -> Result<(), String> {
        if event == LifecycleEvent::AgentExecuteEnd {
            Err("fixture marker write failed".into())
        } else {
            Ok(())
        }
    }
}
struct Scoped;
impl CollectorAdapter for Scoped {
    fn producer_policy(&self, _: &str) -> ProducerPolicy {
        ProducerPolicy {
            stream_bytes: 1024 * 1024,
            graceful: Some(Duration::from_secs(1)),
        }
    }
    fn id(&self) -> &'static str {
        "fixture-scoped"
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn lifecycle_event(&self, session: &mut Session, event: LifecycleEvent) -> Result<(), String> {
        if event == LifecycleEvent::AgentExecuteEnd {
            session.set_artifact(
                collectors::SharedArtifact::StackSamples,
                session.dir.join("hook-delivered"),
            );
        }
        Ok(())
    }
}
static FAILING: Failing = Failing;
static SCOPED: Scoped = Scoped;

struct AttachFixture {
    id: &'static str,
    fail: bool,
}

impl CollectorAdapter for AttachFixture {
    fn id(&self) -> &'static str {
        self.id
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn producer_policy(&self, _: &str) -> ProducerPolicy {
        ProducerPolicy {
            stream_bytes: 1024 * 1024,
            graceful: Some(Duration::from_secs(1)),
        }
    }
    fn attach_pid(&self, session: &mut Session, _: u32) -> Result<(), String> {
        if self.fail {
            return Err(format!("{} authorization denied", self.id));
        }
        let captures = [
            crate::evidence::Capture::create(&session.dir.join(format!("{}.stdout", self.id)))?,
            crate::evidence::Capture::create(&session.dir.join(format!("{}.stderr", self.id)))?,
        ];
        let adapter: &'static dyn CollectorAdapter = match self.id {
            "fixture-first" => &FIRST,
            "fixture-second" => &SECOND,
            _ => return Err("unexpected fixture adapter".into()),
        };
        session
            .collectors
            .push(Collector::fixture(self.id, adapter, captures));
        Ok(())
    }
}

static FIRST: AttachFixture = AttachFixture {
    id: "fixture-first",
    fail: false,
};
static SECOND: AttachFixture = AttachFixture {
    id: "fixture-second",
    fail: false,
};
static DENIED: AttachFixture = AttachFixture {
    id: "fixture-denied",
    fail: true,
};

struct StartFixture {
    id: &'static str,
    fail: bool,
}

pub(super) fn successful_run_fixture() -> RunMeasurement<'static> {
    RunMeasurement {
        supervisor_observation: None,
        approximate_replay: false,
        ignored_failures: &[],
        replay_selection: None,
        native_replay_consumed: None,
        planning: None,
        effective_budgets: None,
        execution: None,
        recording: None,
        observation: Default::default(),
        workload_resource_disposition: None,
        workload_artifacts: &[],
        execution_plan_fingerprint: None,
        module: None,
        benchmark_outcome: None,
        replica_index: None,
        execution_cohort: None,
        schema_version: 1,
        run_id: "fixture".into(),
        status: crate::runner::disposition::RunStatus::Completed,
        success: true,
        process_success: true,
        workload_success: Some(true),
        failure_kind: None,
        failure_reason: None,
        success_rate: Some(1.0),
        adapter_smoke_success: None,
        agent: "fixture",
        workload: "fixture",
        task: None,
        workload_evaluation: "fixture",
        workload_baseline_passed: None,
        workload_baseline: None,
        workload_failure: None,
        provider: "fixture",
        model: "fixture",
        elapsed_ms: 1,
        exit_code: Some(0),
        token_usage: TokenUsage::default(),
        steps: None,
        tool_call_count: Some(0),
        tool_calls: &[],
        started_unix_ms: 1,
    }
}

impl CollectorAdapter for StartFixture {
    fn id(&self) -> &'static str {
        self.id
    }
    fn must_run_during_execution(&self, _: &str) -> bool {
        true
    }
    fn producer_policy(&self, _: &str) -> ProducerPolicy {
        ProducerPolicy {
            stream_bytes: 1024 * 1024,
            graceful: Some(Duration::from_secs(1)),
        }
    }
    fn retain_raw_on_success(&self) -> bool {
        true
    }
    fn start(&self, session: &mut Session) -> Result<(), String> {
        if self.fail {
            return Err("fixture start denied".into());
        }
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("landlock.stdout"))?,
            crate::evidence::Capture::create(&session.dir.join("landlock.stderr"))?,
        ];
        session
            .collectors
            .push(Collector::fixture("landlock", &STARTED, captures));
        Ok(())
    }
}

static STARTED: StartFixture = StartFixture {
    id: "landlock",
    fail: false,
};
static START_DENIED: StartFixture = StartFixture {
    id: "fixture-start-denied",
    fail: true,
};

#[test]
fn optional_startup_failure_only_stops_peers_when_custody_is_unconfirmed() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-optional-startup-").unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    session.standalone = true;
    let captures = |name: &str| {
        [
            crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
            crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
        ]
    };
    let peer = Collector::fixture("landlock", &STARTED, captures("peer"));
    let stop = peer.producer.stop_request_handle().unwrap();
    session.collectors.push(peer);
    let optional = Collector::fixture("spe", &STARTED, captures("optional"));
    let error = session.optional_collector_startup_failure(optional, "unavailable".into());
    assert!(error.contains("unavailable"));
    assert!(!session.startup_custody_unconfirmed());
    assert!(!stop.load(Ordering::Acquire), "healthy peer was stopped");

    let blocked = Collector::fixture("spe", &STARTED, captures("blocked"));
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    pause_test_principal_exit(&blocked.producer, reached.clone(), release.clone());
    set_test_startup_settlement_budget(Some(Duration::from_secs(2)));
    let error = session.optional_collector_startup_failure(blocked, "unavailable".into());
    set_test_startup_settlement_budget(None);
    assert!(reached.load(Ordering::Acquire));
    assert!(error.contains("settlement deadline"), "{error}");
    assert!(session.startup_custody_unconfirmed());
    assert!(
        stop.load(Ordering::Acquire),
        "unconfirmed custody did not stop peer"
    );
    release.store(true, Ordering::Release);
    assert!(session.finish_standalone().is_err());
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn optional_incomplete_capture_with_confirmed_cleanup_does_not_stop_peer() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-optional-pump-").unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    session.standalone = true;
    let captures = |name: &str| {
        [
            crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
            crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
        ]
    };
    let peer = Collector::fixture("landlock", &STARTED, captures("peer"));
    let stop = peer.producer.stop_request_handle().unwrap();
    session.collectors.push(peer);
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(true));
    inject_early_capture_failure(reached.clone(), release);
    let mut launch = crate::launch::ProcessLaunch::new("/bin/sh");
    launch.arg("-c").arg("printf ready; exec sleep 30");
    let (command, route) = producer_command(&mut launch).unwrap();
    let collector =
        Collector::spawn("spe", &STARTED, command, route, captures("optional")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while collector.producer.early_failure().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(reached.load(Ordering::Acquire));
    let error = session.optional_collector_startup_failure(collector, "unavailable".into());
    assert!(error.contains("injected offline read error"), "{error}");
    assert!(!session.startup_custody_unconfirmed(), "{error}");
    assert!(!stop.load(Ordering::Acquire));
    let _ = session.finish_standalone();
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_startup_does_not_hide_peer_failure_during_local_cleanup() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-interrupted-peer-").unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    session.standalone = true;
    let captures = |name: &str| {
        [
            crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
            crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
        ]
    };
    let peer = Collector::fixture("landlock", &STARTED, captures("peer"));
    let observation = peer.producer.startup_observation().unwrap();
    session.attach_peer_observations.push((
        root.clone(),
        "landlock".into(),
        &STARTED,
        observation.clone(),
    ));
    session.collectors.push(peer);
    let local = Collector::fixture("landlock", &STARTED, captures("local"));
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    pause_test_principal_exit(&local.producer, reached.clone(), release.clone());
    let inject = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !reached.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(reached.load(Ordering::Acquire));
        observation.inject_test_failure();
        std::thread::sleep(Duration::from_millis(100));
        release.store(true, Ordering::Release);
    });
    let error = session.interrupted_collector_startup(local, "interrupted");
    inject.join().unwrap();
    assert!(error.contains("injected capture failure"), "{error}");
    assert!(!session.take_startup_interrupted());
    let _ = session.finish_standalone();
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn ignored_processing_admission_failure_retains_lock_and_fails_run_record() {
    struct Fault {
        reached: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl CollectorAdapter for Fault {
        fn id(&self) -> &'static str {
            "fixture-offline-decoder"
        }
        fn producer_policy(&self, _: &str) -> ProducerPolicy {
            STARTED.producer_policy("landlock")
        }
        fn process(
            &self,
            session: &mut Session,
            _: &collectors::ProcessContext<'_>,
        ) -> Result<collectors::ProcessData, String> {
            inject_worker_spawn_failure(
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(true)),
            );
            inject_admission_cleanup_failure(self.reached.clone(), self.release.clone());
            let captures = [
                crate::evidence::Capture::create(&session.dir.join("decoder.stdout"))?,
                crate::evidence::Capture::create(&session.dir.join("decoder.stderr"))?,
            ];
            let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
            launch.arg("30");
            let (command, route) = producer_command(&mut launch)?;
            Collector::spawn("decoder", &STARTED, command, route, captures)?;
            Err("expected injected worker failure".into())
        }
    }
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-offline-admission-")
        .unwrap();
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let adapter = Box::leak(Box::new(Fault {
        reached: reached.clone(),
        release: release.clone(),
    }));
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    session.add_test_adapter(adapter);
    let captures = [
        crate::evidence::Capture::create(&root.join("fixture.stdout")).unwrap(),
        crate::evidence::Capture::create(&root.join("fixture.stderr")).unwrap(),
    ];
    session.collectors.push(Collector::fixture(
        "fixture-offline-decoder",
        adapter,
        captures,
    ));
    let error = session
        .finish_ignoring_collector_failures(successful_run_fixture())
        .unwrap_err();
    assert!(error.contains("admission cleanup unconfirmed"), "{error}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !reached.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(reached.load(Ordering::Acquire));
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("run.json")).unwrap()).unwrap();
    assert_eq!(record["status"], "failed");
    assert_eq!(record["success"], false);
    assert!(Session::start_with_collectors(&root, &[], None).is_err());
    release.store(true, Ordering::Release);
    scope.wait_finished();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(session) = Session::start_with_collectors(&root, &[], None) {
            drop(session);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "guardian custody did not release output lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn owned_offline_producer_keeps_lock_through_outstanding_custody_receipt() {
    use std::os::unix::process::ExitStatusExt;
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-offline-receipt-").unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    let receipt = Arc::new(AtomicBool::new(false));
    let completion = ProducerCompletion::test_completed(std::process::ExitStatus::from_raw(0))
        .with_custody_receipt(receipt.clone());
    let mut producer = Producer::observed(completion);
    session
        .poll_owned_producer("decoder", &mut producer)
        .unwrap()
        .unwrap();
    assert!(session.finish_standalone().is_err());
    assert!(Session::start_with_collectors(&root, &[], None).is_err());
    receipt.store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(session) = Session::start_with_collectors(&root, &[], None) {
            drop(session);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "receipt did not release output lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn owned_offline_producer_timeout_keeps_lock_until_worker_settles() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-offline-blocked-").unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    let captures = [
        crate::evidence::Capture::create(&root.join("decoder.stdout")).unwrap(),
        crate::evidence::Capture::create(&root.join("decoder.stderr")).unwrap(),
    ];
    let mut collector = Collector::fixture("decoder", &STARTED, captures);
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    pause_test_principal_exit(&collector.producer, reached.clone(), release.clone());
    let completion = session.stop_owned_producer_before(
        "decoder",
        &mut collector.producer,
        Instant::now() + Duration::from_secs(2),
    );
    assert!(reached.load(Ordering::Acquire));
    assert_eq!(completion.guardian_cleanup_confirmed, Some(false));
    drop(collector);
    assert!(session.finish_standalone().is_err());
    assert!(Session::start_with_collectors(&root, &[], None).is_err());
    release.store(true, Ordering::Release);
    scope.wait_finished();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(session) = Session::start_with_collectors(&root, &[], None) {
            drop(session);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker did not release output lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn startup_peer_check_honors_ignore_collector_without_claiming_cleanup() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-ignore-startup-peer-")
            .unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    let captures = [
        crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
        crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
    ];
    let collector = Collector::fixture("landlock", &STARTED, captures);
    collector.producer.inject_test_early_failure();
    session.collectors.push(collector);
    assert!(session.check_startup_collector_health().is_err());
    session.ignore_collector_failures = true;
    assert!(session.check_startup_collector_health().is_ok());
    assert!(session.collectors[0].producer.early_failure().is_some());
    drop(session);
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interruption_does_not_hide_exit_after_final_readiness_poll() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-interrupted-exit-race-")
            .unwrap();
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    let captures = [
        crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
        crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
    ];
    let mut launch = crate::launch::ProcessLaunch::new("python3");
    let trigger = root.join("exit");
    let script = format!(
        "import os,sys,time\nprint('READY',flush=True)\nwhile not os.path.exists({:?}): time.sleep(.005)\nsys.exit(1)",
        trigger.to_string_lossy()
    );
    launch.arg("-I").arg("-S").arg("-u").arg("-c").arg(script);
    let (command, route) = producer_command(&mut launch).unwrap();
    let mut collector = Collector::spawn("landlock", &STARTED, command, route, captures).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !collector.captures[0]
        .startup_diagnostic(4096)
        .unwrap()
        .contains("READY")
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(collector.producer.startup_poll().unwrap().is_none());
    let observation = collector.producer.startup_observation().unwrap();
    session.test_before_startup_cleanup = Some(Box::new(move || {
        std::fs::write(trigger, b"exit").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while observation.failure().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(observation.failure().is_some());
    }));
    let error = session.interrupted_collector_startup(collector, "interrupted");
    assert!(!session.take_startup_interrupted());
    assert!(
        error.contains("termination or cleanup is unconfirmed"),
        "{error}"
    );
    drop(session);
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

struct IsolatedActivationFault {
    reached: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}

impl CollectorAdapter for IsolatedActivationFault {
    fn id(&self) -> &'static str {
        "fixture-isolated-activation"
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn attach_isolated_pid(&self, _: &mut Session, _: u32) -> Result<(), String> {
        Ok(())
    }
    fn activate_isolated_pid(&self, session: &mut Session, _: u32) -> Result<(), String> {
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("fault.stdout"))?,
            crate::evidence::Capture::create(&session.dir.join("fault.stderr"))?,
        ];
        inject_worker_spawn_failure(self.reached.clone(), self.release.clone());
        let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
        launch.arg("30");
        let (command, route) = producer_command(&mut launch)?;
        match Collector::spawn("fixture-isolated-fault", &STARTED, command, route, captures) {
            Ok(_) => Err("fixture worker unexpectedly spawned".into()),
            Err(error) => Err(error),
        }
    }
}

#[test]
fn isolated_activation_worker_failure_stops_existing_capture_before_cleanup() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-isolated-startup-fault-")
            .unwrap();
    let mut target = FixtureTarget::spawn();
    let identity = ProcessIdentity::read(target.id()).unwrap();
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let adapter = Box::leak(Box::new(IsolatedActivationFault {
        reached: reached.clone(),
        release: release.clone(),
    }));
    let mut session = Session::start_with_collectors(&root, &[], None).unwrap();
    let captures = [
        crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap(),
        crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap(),
    ];
    let collector = Collector::fixture("fixture-scoped", &SCOPED, captures);
    let handle = collector.producer.stop_request_handle().unwrap();
    session.collectors.push(collector);
    session.add_test_adapter(&*adapter);
    session
        .attach_isolated_pid(identity.pid, identity.start_time_ticks)
        .unwrap();
    let observer = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let observed = reached.load(Ordering::Acquire) && handle.load(Ordering::Acquire);
        release.store(true, Ordering::Release);
        observed
    });
    let error = session
        .activate_isolated_collectors(identity.pid, identity.start_time_ticks)
        .unwrap_err();
    assert!(observer.join().unwrap());
    assert!(
        error.contains("injected collector worker spawn failure"),
        "{error}"
    );
    target.assert_alive();
    session.finish_standalone().unwrap();
    target.finish();
    drop(target);
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn standalone_constructor_failure_settles_already_started_collectors() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-constructor-fault-")
        .unwrap();
    let result = Session::start_with_adapters_policy(
        &root,
        &[],
        None,
        None,
        vec![&STARTED, &START_DENIED],
        false,
        None,
        false,
        true,
        collectors::StandaloneOptions::default(),
        &mut || {},
    );
    let error = match result {
        Ok(_) => panic!("injected startup failure unexpectedly succeeded"),
        Err(error) => error,
    };
    assert!(error.contains("fixture start denied"), "{error}");
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("landlock.json")).unwrap()).unwrap();
    assert_eq!(
        receipt["final_lifecycle"]["collector_guardian_cleanup_confirmed"],
        true
    );
    assert!(root.join("landlock.stdout").is_file());
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn standalone_constructor_notifies_owner_before_collector_cleanup() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct VerifyCleanupOrder;
    static OWNER_NOTIFIED: AtomicBool = AtomicBool::new(false);
    static CLEANUP_AFTER_NOTIFICATION: AtomicBool = AtomicBool::new(false);
    impl CollectorAdapter for VerifyCleanupOrder {
        fn id(&self) -> &'static str {
            "fixture-cleanup-order"
        }

        fn finish(&self, _: &mut Session) -> Result<(), String> {
            CLEANUP_AFTER_NOTIFICATION
                .store(OWNER_NOTIFIED.load(Ordering::Acquire), Ordering::Release);
            Ok(())
        }
    }
    static VERIFY: VerifyCleanupOrder = VerifyCleanupOrder;
    OWNER_NOTIFIED.store(false, Ordering::Release);
    CLEANUP_AFTER_NOTIFICATION.store(false, Ordering::Release);
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-constructor-notify-")
        .unwrap();
    let result = Session::start_with_adapters_policy(
        &root,
        &[],
        None,
        None,
        vec![&VERIFY, &STARTED, &START_DENIED],
        false,
        None,
        false,
        true,
        collectors::StandaloneOptions::default(),
        &mut || OWNER_NOTIFIED.store(true, Ordering::Release),
    );
    assert!(result.is_err());
    assert!(OWNER_NOTIFIED.load(Ordering::Acquire));
    assert!(CLEANUP_AFTER_NOTIFICATION.load(Ordering::Acquire));
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

struct FixtureTarget {
    child: Option<Child>,
    reaper: crate::process_cleanup::OwnedReaper,
}

impl FixtureTarget {
    fn spawn() -> Self {
        let reaper = crate::process_cleanup::OwnedReaper::new("partial-attach-fixture").unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        Self {
            child: Some(child),
            reaper,
        }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn assert_alive(&mut self) {
        match self.child.as_mut().unwrap().try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                self.child.take();
                panic!("fixture target exited early: {status}");
            }
            Err(error) => panic!("cannot observe fixture target: {error}"),
        }
    }

    fn finish(&mut self) {
        self.assert_alive();
        self.child.as_mut().unwrap().kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.as_mut().unwrap().try_wait() {
                Ok(Some(_)) => {
                    self.child.take();
                    return;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => panic!("fixture target did not exit before cleanup deadline"),
                Err(error) => panic!("cannot reap fixture target: {error}"),
            }
        }
    }
}

impl Drop for FixtureTarget {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            self.reaper.adopt(child);
        }
    }
}

#[test]
fn partial_attach_failure_settles_started_sessions_and_targets_remain_alive() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-partial-attach-").unwrap();
    let mut targets = [FixtureTarget::spawn(), FixtureTarget::spawn()];
    let identities = targets
        .iter()
        .map(|target| ProcessIdentity::read(target.id()).unwrap())
        .collect::<Vec<_>>();
    let mut sessions = Vec::new();
    for (index, adapters) in [
        vec![
            &FIRST as &dyn CollectorAdapter,
            &SECOND as &dyn CollectorAdapter,
        ],
        vec![
            &FIRST as &dyn CollectorAdapter,
            &DENIED as &dyn CollectorAdapter,
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let directory = root.join(index.to_string());
        let mut session =
            Session::start_with_adapters(&directory, &[], None, None, adapters, false, None)
                .unwrap();
        session.event(LifecycleEvent::RunStarted).unwrap();
        let result = session.attach_existing(identities[index]);
        if index == 0 {
            result.unwrap();
            assert_eq!(session.collectors.len(), 2);
        } else {
            assert!(result.unwrap_err().contains("authorization denied"));
            assert_eq!(session.collectors.len(), 1);
        }
        sessions.push(session);
    }
    for target in &mut targets {
        target.assert_alive();
    }
    for session in &sessions {
        session.request_standalone_stop();
    }
    for (index, mut session) in sessions.into_iter().enumerate() {
        session.event(LifecycleEvent::AgentExecuteEnd).unwrap();
        assert!(session.collectors.is_empty());
        assert_eq!(
            session.stopped_collectors.len(),
            if index == 0 { 2 } else { 1 }
        );
        for stopped in &session.stopped_collectors {
            assert_eq!(stopped.completion.guardian_cleanup_confirmed, Some(true));
            assert!(stopped.completion.capture_complete);
            assert!(stopped.collector.captures[0].path().is_file());
        }
        drop(session);
    }
    for target in &mut targets {
        target.finish();
    }
    drop(targets);
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn denied_collector_keeps_native_principal_stopped_and_settles_started_collector() {
    let scope = crate::process_cleanup::test_support::Scope::new();
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-partial-run-").unwrap();
    let marker = root.join("command-ran");
    let binary = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("asb");
    let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/touch");
    launch.arg(marker.as_os_str());
    let (mut command, route) = launch.native(Some(&binary));
    let mut gate = crate::process_gate::Admission::with_natural_descendants(
        route.validate_gate(&mut command).unwrap(),
    )
    .unwrap()
    .spawn()
    .unwrap();
    let pid = gate.start_measured_principal().unwrap();
    let principal = ProcessIdentity::read(pid).unwrap();
    let guardian = ProcessIdentity::read(gate.id()).unwrap();
    let mut session = Session::start_with_adapters(
        &root.join("measurements"),
        &[],
        None,
        None,
        vec![&FIRST, &DENIED],
        false,
        None,
    )
    .unwrap();
    session.event(LifecycleEvent::RunStarted).unwrap();
    session.event(LifecycleEvent::AgentStarted).unwrap();
    assert!(
        session
            .attach_native_principal(principal, guardian)
            .unwrap_err()
            .contains("authorization denied")
    );
    assert!(!marker.exists());
    session.request_standalone_stop();
    gate.stop().unwrap();
    session.event(LifecycleEvent::RunFailed).unwrap();
    assert_eq!(session.stopped_collectors.len(), 1);
    let stopped = &session.stopped_collectors[0];
    assert_eq!(stopped.completion.guardian_cleanup_confirmed, Some(true));
    assert!(stopped.completion.capture_complete);
    assert!(stopped.collector.captures[0].path().is_file());
    assert!(!marker.exists());
    drop(session);
    drop(gate);
    scope.wait_finished();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failing_adapter_and_full_journal_still_stop_process_collectors_before_evaluation() {
    for full in [false, true] {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/lifecycle-fault-fixtures")
            .join(crate::workloads::TaskIdentity::local("collector", None).attempt_id);
        fs::create_dir_all(&root).unwrap();
        let mut session = Session::start_with_adapters(
            &root,
            &[],
            None,
            None,
            vec![&FAILING, &SCOPED],
            false,
            None,
        )
        .unwrap();
        if full {
            for _ in 0..256 {
                session.event(LifecycleEvent::RunStarted).unwrap();
            }
        }
        let mut sentinel = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        session
            .collectors
            .push(Collector::fixture("fixture-scoped", &SCOPED, captures));
        let error = session.event(LifecycleEvent::AgentExecuteEnd).unwrap_err();
        assert!(error.contains("fixture marker write failed"));
        assert_eq!(error.contains("too many benchmark lifecycle events"), full);
        assert_eq!(
            session.artifact(collectors::SharedArtifact::StackSamples),
            Some(root.join("hook-delivered").as_path())
        );
        assert!(session.collectors.is_empty());
        assert_eq!(session.stopped_collectors.len(), 1);
        assert_eq!(
            session.stopped_collectors[0]
                .completion
                .guardian_cleanup_confirmed,
            Some(true)
        );
        assert!(
            sentinel.try_wait().unwrap().is_none(),
            "unrelated child must survive"
        );
        assert_eq!(session.lifecycle.len(), if full { 256 } else { 1 });
        sentinel.kill().unwrap();
        sentinel.wait().unwrap();
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }
}
