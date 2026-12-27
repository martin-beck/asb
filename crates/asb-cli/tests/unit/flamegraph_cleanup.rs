//! PID-backed direct-child ownership regressions; no host perf or provider.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // Linux identity/reaping assertions only; no production unsafe code.
use super::*;
use crate::process_cleanup::test_support;
use std::cell::{Cell, RefCell};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;

struct Admission {
    name: &'static str,
    pid: u32,
    identity: File,
}
thread_local! { static ADMISSIONS: RefCell<Option<Vec<Admission>>> = const { RefCell::new(None) }; }
thread_local! {
    static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    static RECEIPT_BARRIER: RefCell<Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicBool>)>> = const { RefCell::new(None) };
    static STARTUP_BARRIER: RefCell<Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicBool>)>> = const { RefCell::new(None) };
    static GUARDIAN_FAILURES: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn hold_reap_receipt(
    actual: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let Some((reached, release)) = RECEIPT_BARRIER.with(|slot| slot.borrow_mut().take()) else {
        return actual;
    };
    let held = std::sync::Arc::new(AtomicBool::new(false));
    let published = held.clone();
    std::thread::spawn(move || {
        reached.store(true, Ordering::Release);
        while !release.load(Ordering::Acquire) || !actual.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        published.store(true, Ordering::Release);
    });
    held
}

#[derive(Clone, Copy)]
enum Fault {
    WorkerCreation,
    CleanupTimeout,
    CleanupPoll,
    UnadmittedObservation,
}

pub(super) fn unadmitted_observation_fault() -> bool {
    STARTUP_BARRIER.with(|slot| {
        if let Some((reached, release)) = slot.borrow_mut().take() {
            use std::sync::atomic::Ordering;
            reached.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });
    matches!(FAULT.get(), Some(Fault::UnadmittedObservation))
}

pub(super) fn record_guardian_failure(name: &'static str) {
    GUARDIAN_FAILURES.with_borrow_mut(|failures| failures.push(name));
}

pub(super) fn cleanup_poll_override(
    name: &str,
) -> Option<Result<Option<std::process::ExitStatus>, String>> {
    if name != "perf script" {
        return None;
    }
    match FAULT.get() {
        Some(Fault::CleanupTimeout) => Some(Ok(None)),
        Some(Fault::CleanupPoll) => Some(Err("fixture cleanup poll failure".into())),
        _ => None,
    }
}

pub(super) fn record_admission(name: &'static str, pid: u32) {
    ADMISSIONS.with_borrow_mut(|entries| {
        if let Some(entries) = entries {
            // SAFETY: pidfd_open observes this just-spawned direct child. The
            // returned descriptor is owned once by File; no signals use PIDs.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
            assert!(
                fd >= 0,
                "cannot pin {name}: {}",
                std::io::Error::last_os_error()
            );
            entries.push(Admission {
                name,
                pid,
                identity: unsafe { File::from_raw_fd(fd) },
            });
        }
    });
}
struct Observer(test_support::Scope);
impl Observer {
    fn new() -> Self {
        ADMISSIONS.with_borrow_mut(|entries| {
            assert!(entries.is_none());
            *entries = Some(Vec::new());
        });
        Self(test_support::Scope::new())
    }
    fn assert_reaped(&self, count: usize) {
        // Also prove empty/failed/unwinding scopes release their idle worker,
        // and wait for real reaping after a simulated uncertain cleanup poll.
        self.0.wait_finished();
        ADMISSIONS.with_borrow(|entries| {
            let entries = entries.as_ref().unwrap();
            assert_eq!(entries.len(), count);
            for admission in entries {
                let mut poll = libc::pollfd {
                    fd: admission.identity.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: poll points to one valid descriptor; waitpid only
                // queries an originally-owned child, never signals anything.
                assert_eq!(
                    unsafe { libc::poll(&mut poll, 1, 0) },
                    1,
                    "{} survived cleanup",
                    admission.name
                );
                assert_ne!(poll.revents & libc::POLLIN, 0);
                assert_eq!(
                    unsafe {
                        libc::waitpid(admission.pid as i32, std::ptr::null_mut(), libc::WNOHANG)
                    },
                    -1,
                    "{} was not reaped",
                    admission.name
                );
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
            }
        });
    }
}
impl Drop for Observer {
    fn drop(&mut self) {
        ADMISSIONS.with_borrow_mut(|entries| *entries = None);
        FAULT.set(None);
    }
}
struct Sentinel(Child);
impl Drop for Sentinel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn successful_principal_does_not_override_guardian_failure() {
    use std::os::unix::process::ExitStatusExt;
    let principal = Some(crate::process_termination::ProcessTermination::Code(0));
    assert!(
        !settled_stage_succeeded(std::process::ExitStatus::from_raw(0), true, principal).unwrap()
    );
    assert!(
        !settled_stage_succeeded(std::process::ExitStatus::from_raw(1 << 8), false, principal)
            .unwrap()
    );
    assert!(
        settled_stage_succeeded(std::process::ExitStatus::from_raw(0), false, principal).unwrap()
    );
}

#[test]
fn unadmitted_guardian_releases_owner_after_exact_reap() {
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-flamegraph-unadmitted-")
            .unwrap();
    let lock = root.join("output.lock");
    let owner = std::sync::Arc::new(
        crate::output_lock::OutputLock::acquire(&lock, "fixture owns output").unwrap(),
    );
    let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
    launch.arg("30");
    let (mut command, route) = measurements::natural_command(&mut launch).unwrap();
    let gate = crate::process_gate::Admission::with_natural_descendants(
        route.validate_gate(&mut command).unwrap(),
    )
    .unwrap()
    .spawn()
    .unwrap();
    let mut children = PipelineChildren::new().unwrap();
    children.owner = Some(owner.clone());
    children.add_gate("perf script", gate);
    FAULT.set(Some(Fault::UnadmittedObservation));
    let result = children.cleanup();
    FAULT.set(None);
    assert!(result.unwrap_err().contains("cleanup was not confirmed"));
    drop(children);
    drop(owner);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if crate::output_lock::OutputLock::acquire(&lock, "fixture owns output").is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "unadmitted guardian retained output lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn unadmitted_reap_wait_does_not_delay_admitted_sibling_cancellation() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-flamegraph-order-").unwrap();
    let ready = root.join("ready");
    let cancelled = root.join("cancelled");
    let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
    launch.arg("30");
    let (mut command, route) = measurements::natural_command(&mut launch).unwrap();
    let unadmitted = crate::process_gate::Admission::with_natural_descendants(
        route.validate_gate(&mut command).unwrap(),
    )
    .unwrap()
    .spawn()
    .unwrap();
    let script = format!(
        "import signal,time\nfrom pathlib import Path\ndef stop(*_):\n Path({:?}).touch()\n raise SystemExit(0)\nsignal.signal(signal.SIGTERM,stop)\nPath({:?}).touch()\nwhile True: time.sleep(.01)\n",
        cancelled.to_str().unwrap(),
        ready.to_str().unwrap()
    );
    let mut launch = crate::launch::ProcessLaunch::new("/usr/bin/python3");
    launch.arg("-c").arg(script);
    let (mut command, route) = measurements::natural_command(&mut launch).unwrap();
    let mut admitted = crate::process_gate::Admission::with_natural_descendants(
        route.validate_gate(&mut command).unwrap(),
    )
    .unwrap()
    .spawn()
    .unwrap();
    let principal = admitted.start_measured_principal().unwrap();
    admitted.resume_measured_principal(principal).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "admitted principal did not start"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let barrier_reached = reached.clone();
    let barrier_release = release.clone();
    let cleanup = std::thread::spawn(move || {
        STARTUP_BARRIER.with(|slot| *slot.borrow_mut() = Some((barrier_reached, barrier_release)));
        let mut children = PipelineChildren::new().unwrap();
        children.add_gate("perf script", unadmitted);
        children.add_gate("flamegraph stack collapse", admitted);
        children.cleanup()
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    while (!reached.load(Ordering::Acquire) || !cancelled.exists()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let signalled_before_release = reached.load(Ordering::Acquire) && cancelled.exists();
    release.store(true, Ordering::Release);
    let result = cleanup.join().unwrap();
    assert!(
        signalled_before_release,
        "admitted sibling was not cancelled before reap wait"
    );
    result.unwrap();
}

#[test]
fn ignored_run_flamegraph_cleanup_failure_keeps_lock_and_fails_record() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct FaultAdapter;
    impl CollectorAdapter for FaultAdapter {
        fn id(&self) -> &'static str {
            "fixture-flamegraph-cleanup"
        }
        fn finish(&self, session: &mut measurements::Session) -> Result<(), String> {
            let mut children = PipelineChildren::for_session(session)?;
            let output = File::create(session.dir.join("flamegraph.folded"))
                .map_err(|error| error.to_string())?;
            let child = Command::new("sleep")
                .arg("30")
                .stdout(Stdio::from(output))
                .spawn()
                .map_err(|error| error.to_string())?;
            children.add("perf script", child);
            FAULT.set(Some(Fault::CleanupPoll));
            let result = children.cleanup();
            FAULT.set(None);
            result
        }
    }
    static ADAPTER: FaultAdapter = FaultAdapter;
    let scope = test_support::Scope::new();
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-flamegraph-custody-")
        .unwrap();
    let mut session = measurements::Session::start_with_collectors(&root, &[], None).unwrap();
    session.add_test_adapter(&ADAPTER);
    let reached = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    RECEIPT_BARRIER.with(|slot| *slot.borrow_mut() = Some((reached.clone(), release.clone())));
    let error = session
        .finish_ignoring_collector_failures(measurements::successful_run_fixture())
        .unwrap_err();
    assert!(error.contains("cleanup unconfirmed"), "{error}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !reached.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(reached.load(Ordering::Acquire));
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("run.json")).unwrap()).unwrap();
    assert_eq!(record["status"], "failed");
    assert_eq!(record["success"], false);
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("summary.json")).unwrap()).unwrap();
    assert_eq!(summary["runs"][0]["status"], "failed");
    assert!(measurements::Session::start_with_collectors(&root, &[], None).is_err());
    release.store(true, Ordering::Release);
    scope.wait_finished();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(session) = measurements::Session::start_with_collectors(&root, &[], None) {
            drop(session);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "flamegraph custody did not release output lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn isolated_pipeline_reaps_all_admitted_children_on_every_exit() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    const CASE: &str = "ASB_FLAMEGRAPH_CLEANUP_CASE";
    const FIXTURE: &str = r#"#!/usr/bin/python3
import os,signal,sys,time
from pathlib import Path
case=os.environ['ASB_FLAMEGRAPH_CLEANUP_CASE']
role=Path(sys.argv[0]).name
Path('tool-started').touch()
if '--help' in sys.argv:
    if case=='preflight-timeout': time.sleep(60)
    sys.exit(3 if case=='preflight-nonzero' else 0)
if role=='perf':
    if case in ('folded-blocked','collapse-spawn-fails','cleanup-poll-timeout','cleanup-poll-error'): time.sleep(60)
    sys.stdout.write('fixture perf samples\n');sys.stdout.flush()
    sys.exit(7 if case=='perf-fails-collapse-blocked' else 0)
if role=='stackcollapse-perf.pl':
    if case in ('perf-fails-collapse-blocked','collapse-timeout'): time.sleep(60)
    sys.stdin.buffer.read()
    if case=='collapse-fails': sys.exit(8)
    if case=='folded-unlinked': Path('measurements/flamegraph.folded').unlink()
    print('fixture;frame 1')
elif role=='flamegraph':
    sys.stdin.buffer.read()
    if case=='render-timeout': time.sleep(60)
    if case=='render-fails': sys.exit(9)
    if case=='render-descendant':
        if os.fork()==0:
            time.sleep(.3); print('<svg xmlns="http://www.w3.org/2000/svg"></svg>',flush=True); os._exit(0)
        sys.exit(0)
    if case=='render-guardian-failure':
        guardian=os.getppid()
        if os.fork()==0:
            time.sleep(.3); Path('guardian-signal-sent').touch(); os.kill(guardian,signal.SIGTERM); time.sleep(60); os._exit(0)
        sys.exit(0)
    print('<svg xmlns="http://www.w3.org/2000/svg"><text>fixture</text></svg>')
else: raise AssertionError('unrecognized fixture role')
"#;
    let Ok(case) = std::env::var(CASE) else {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/flamegraph-cleanup-fixtures")
            .join(crate::workloads::TaskIdentity::local("fixture", None).attempt_id);
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let name = format!(
            "{}::isolated_pipeline_reaps_all_admitted_children_on_every_exit",
            module_path!().split_once("::").unwrap().1
        );
        for case in [
            "perf-spawn-fails",
            "folded-blocked",
            "collapse-spawn-fails",
            "perf-fails-collapse-blocked",
            "collapse-fails",
            "collapse-timeout",
            "folded-unlinked",
            "svg-blocked",
            "render-spawn-fails",
            "render-fails",
            "render-timeout",
            "status-blocked",
            "success",
            "render-descendant",
            "render-guardian-failure",
            "unvalidated",
            "no-samples",
            "worker-start-fails",
            "cleanup-poll-timeout",
            "cleanup-poll-error",
            "preflight-success",
            "preflight-nonzero",
            "preflight-spawn-fails",
            "preflight-timeout",
            "preflight-worker-start-fails",
        ] {
            let directory = root.join(case);
            fs::create_dir_all(directory.join("empty-path")).unwrap();
            let fixture = directory.join("fixture.py");
            for (tool, executable) in [
                ("perf", "perf"),
                ("flamegraph", "stackcollapse-perf.pl"),
                ("flamegraph", "flamegraph"),
            ] {
                let path = directory
                    .join("tools")
                    .join(tool)
                    .join("bin")
                    .join(executable);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                if case != "perf-spawn-fails" || tool != "perf" {
                    symlink(&fixture, path).unwrap();
                }
            }
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", &name, "--nocapture"])
                .current_dir(&directory)
                .env_clear()
                .env(CASE, case)
                .env("HOME", &directory)
                .env("PATH", directory.join("empty-path"));
            if case == "collapse-spawn-fails" || case == "preflight-spawn-fails" {
                command.env(
                    "ASB_FLAMEGRAPH_STACKCOLLAPSE",
                    directory.join("missing-collapse"),
                );
            }
            if case == "render-spawn-fails" {
                command.env("ASB_FLAMEGRAPH_RENDER", directory.join("missing-render"));
            }
            if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
                command.env("LLVM_PROFILE_FILE", profile);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{case}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        }
        fs::remove_dir_all(root).unwrap();
        return;
    };
    let root = PathBuf::from(std::env::var_os("HOME").unwrap());
    // Create the executable only in this isolated exact-case process, before
    // any tool admission. Parallel parent threads cannot fork its writable FD.
    let fixture = root.join("fixture.py");
    fs::write(&fixture, FIXTURE).unwrap();
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700)).unwrap();
    FAULT.set(match case.as_str() {
        "worker-start-fails" | "preflight-worker-start-fails" => Some(Fault::WorkerCreation),
        "cleanup-poll-timeout" => Some(Fault::CleanupTimeout),
        "cleanup-poll-error" => Some(Fault::CleanupPoll),
        _ => None,
    });
    test_support::set_creation_failure(matches!(FAULT.get(), Some(Fault::WorkerCreation)));
    if case.starts_with("preflight-") {
        let mut sudo = std::collections::BTreeSet::new();
        let mut states = crate::collectors::CollectorStates::default();
        let selected = vec!["flamegraph".to_owned()];
        let tools = root.join("tools");
        let mut context = crate::collectors::PreflightContext {
            project_root: Some(&root),
            measurement_dir: &root,
            selected: &selected,
            tool_dir: Some(&tools),
            sudo_collectors: &mut sudo,
            states: &mut states,
            standalone: false,
            standalone_options: &crate::collectors::StandaloneOptions::default(),
        };
        let observer = Observer::new();
        let result = ADAPTER.preflight(&mut context);
        match case.as_str() {
            "preflight-worker-start-fails" => {
                assert!(
                    result
                        .unwrap_err()
                        .contains("cannot establish flamegraph cleanup worker")
                );
                observer.assert_reaped(0);
                assert!(!root.join("tool-started").exists());
            }
            "preflight-timeout" => {
                assert!(result.unwrap_err().contains("did not finish its preflight"));
                observer.assert_reaped(1);
            }
            "preflight-spawn-fails" => {
                assert!(
                    result
                        .unwrap_err()
                        .contains("cannot execute flamegraph tool")
                );
                observer.assert_reaped(0);
            }
            _ => {
                result.unwrap();
                observer.assert_reaped(2);
            }
        }
        assert!(sudo.is_empty());
        return;
    }
    let mut session = measurements::Session::start_in_execution_namespace(
        &root.join("measurements"),
        &["agent-memory".into()],
    )
    .unwrap();
    session.tool_dir = Some(root.join("tools"));
    let data = root.join("perf.data");
    fs::write(&data, b"synthetic perf fixture").unwrap();
    if case == "unvalidated" {
        session.set_artifact(crate::collectors::SharedArtifact::StackSamples, data);
    } else if case != "no-samples" {
        session.set_artifact(
            crate::collectors::SharedArtifact::ValidatedStackSamples,
            data,
        );
    }
    for (case_name, file) in [
        ("folded-blocked", "flamegraph.folded"),
        ("cleanup-poll-timeout", "flamegraph.folded"),
        ("cleanup-poll-error", "flamegraph.folded"),
        ("svg-blocked", "flamegraph.svg"),
        ("status-blocked", "flamegraph.json"),
    ] {
        if case == case_name {
            fs::create_dir(session.dir.join(file)).unwrap();
        }
    }
    let mut sentinel = Sentinel(Command::new("/bin/sleep").arg("30").spawn().unwrap());
    let observer = Observer::new();
    let started = Instant::now();
    let result = session.write_flamegraph_with_timeout(Duration::from_secs(2));
    if case.starts_with("cleanup-poll-") {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "handoff blocked caller"
        );
        let error = result.as_ref().unwrap_err();
        assert!(
            error.contains("cannot create flamegraph folded output"),
            "{error}"
        );
        assert!(
            error.contains("perf script cleanup was not confirmed"),
            "{error}"
        );
        assert!(
            error.contains(if case == "cleanup-poll-error" {
                "fixture cleanup poll failure"
            } else {
                "child did not exit within five seconds"
            }),
            "{error}"
        );
        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(session.dir.join("flamegraph.json")).unwrap())
                .unwrap();
        assert_eq!(status["status"], "unavailable");
        assert_eq!(status["reason"], error.as_str());
    }
    let (count, error) = match case.as_str() {
        "worker-start-fails" => (0, Some("cannot establish flamegraph cleanup worker")),
        "no-samples" | "unvalidated" => (0, None),
        "cleanup-poll-timeout" | "cleanup-poll-error" => {
            (1, Some("cannot create flamegraph folded output"))
        }
        "perf-spawn-fails" => (0, Some("cannot start perf script")),
        "folded-blocked" => (1, Some("cannot create flamegraph folded output")),
        "collapse-spawn-fails" => (1, Some("cannot start flamegraph stack collapse")),
        "folded-unlinked" => (2, Some("cannot open collapsed flamegraph output")),
        "svg-blocked" => (2, Some("cannot create flamegraph.svg")),
        "render-spawn-fails" => (2, Some("cannot start flamegraph renderer")),
        "status-blocked" => (
            3,
            Some("evidence not published: destination must be a regular file"),
        ),
        "render-fails"
        | "render-timeout"
        | "success"
        | "render-descendant"
        | "render-guardian-failure" => (3, None),
        _ => (2, None),
    };
    if let Some(expected) = error {
        let error = result.unwrap_err();
        assert!(error.contains(expected), "{error}");
    } else {
        result.unwrap();
        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(session.dir.join("flamegraph.json")).unwrap())
                .unwrap();
        assert_eq!(
            status["status"],
            if matches!(case.as_str(), "success" | "render-descendant") {
                "completed"
            } else {
                "unavailable"
            }
        );
    }
    observer.assert_reaped(count);
    if case == "render-descendant" {
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert!(
            fs::read_to_string(session.dir.join("flamegraph.svg"))
                .unwrap()
                .contains("<svg")
        );
    }
    if case == "render-guardian-failure" {
        assert!(root.join("guardian-signal-sent").exists());
        GUARDIAN_FAILURES.with_borrow(|failures| {
            assert!(failures.contains(&"flamegraph renderer"));
        });
    }
    if case == "status-blocked" {
        assert!(
            session.dir.join("flamegraph.json").is_dir(),
            "publication must preserve the obstructing entry"
        );
    }
    if matches!(
        case.as_str(),
        "worker-start-fails" | "no-samples" | "unvalidated"
    ) {
        assert!(!root.join("tool-started").exists());
    }
    assert!(
        sentinel.0.try_wait().unwrap().is_none(),
        "unrelated sentinel was stopped"
    );
}

#[test]
fn guard_unwind_and_explicit_reaper_handoff_retain_exact_child_ownership() {
    let observer = Observer::new();
    let result = std::panic::catch_unwind(|| {
        let mut children = PipelineChildren::new().unwrap();
        children.add(
            "unwinding stage",
            Command::new("/bin/sleep").arg("30").spawn().unwrap(),
        );
        panic!("fixture unwind");
    });
    assert!(result.is_err());
    observer.assert_reaped(1);
    drop(observer);
    let observer = Observer::new();
    let mut children = PipelineChildren::new().unwrap();
    children.add(
        "perf script",
        Command::new("/bin/sleep").arg("30").spawn().unwrap(),
    );
    FAULT.set(Some(Fault::CleanupTimeout));
    assert!(
        children
            .cleanup()
            .unwrap_err()
            .contains("owned reaper retains the child")
    );
    drop(children);
    observer.assert_reaped(1);
}
