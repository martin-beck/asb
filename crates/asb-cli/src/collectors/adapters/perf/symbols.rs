//! Capture guest-mapped ELF files while the measured process tree exists.
use super::{ADAPTER, SharedArtifact, readiness};
use crate::measurements::{self, Collector};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

#[allow(unsafe_code)]
fn pinned_target(identity: measurements::ProcessIdentity) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, identity.pid, 0) };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
    identity.matches().then_some(fd)
}

#[allow(unsafe_code)]
fn target_exit_confirmed(
    identity: measurements::ProcessIdentity,
    fd: Option<&std::os::fd::OwnedFd>,
) -> bool {
    use std::os::fd::AsRawFd;
    if identity.liveness_at(std::path::Path::new("/proc")) == measurements::TargetLiveness::Exited {
        return true;
    }
    let Some(fd) = fd else {
        return false;
    };
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    (unsafe { libc::poll(&mut poll, 1, 0) }) == 1
        && poll.revents & (libc::POLLERR | libc::POLLNVAL) == 0
        && poll.revents & (libc::POLLIN | libc::POLLHUP) != 0
}

#[cfg(all(test, target_os = "linux"))]
type SymbolCollectorFault = Option<Box<dyn FnOnce(&Collector)>>;
#[cfg(all(test, target_os = "linux"))]
type SymbolReceiptFault = Option<Box<dyn FnOnce(&std::path::Path)>>;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static SYMBOL_READY_FAULT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static SYMBOL_PRE_ENABLE_FAULT: std::cell::RefCell<SymbolCollectorFault> = const { std::cell::RefCell::new(None) };
    static SYMBOL_PRE_SETTLEMENT_FAULT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static SYMBOL_PEER_FAILURE_OBSERVED: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> = const { std::cell::RefCell::new(None) };
    static SYMBOL_SETTLEMENT_BUDGET: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
    static SYMBOL_INVALID_ACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SYMBOL_ACK_FAULT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static SYMBOL_RECEIPT_FAULT: std::cell::RefCell<SymbolReceiptFault> = const { std::cell::RefCell::new(None) };
}

fn symbol_settlement_budget(
    session: &measurements::Session,
    collector: &Collector,
) -> std::time::Duration {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(budget) = SYMBOL_SETTLEMENT_BUDGET.with(std::cell::Cell::get) {
        return budget;
    }
    collector
        .producer
        .stop_budget()
        .max(session.startup_settlement_budget())
}

fn poll_perf_peers(session: &mut measurements::Session) -> Result<Option<String>, String> {
    for peer in &mut session.collectors {
        if matches!(peer.name.as_str(), "perf" | "perf-stat") {
            let mut observed_exit = false;
            if let Some(reason) = super::perf_startup_exit(peer, &mut observed_exit)
                .map_err(|error| format!("{}: {error}", peer.name))?
            {
                return Ok(Some(format!("{}: {reason}", peer.name)));
            }
        }
    }
    Ok(None)
}

fn recorder_unavailable(session: &mut measurements::Session) -> bool {
    session
        .collectors
        .iter_mut()
        .filter(|peer| peer.name == "perf")
        .any(|peer| {
            let mut observed = false;
            !matches!(super::perf_startup_exit(peer, &mut observed), Ok(None))
        })
}

impl measurements::Session {
    fn fail_symbol_startup(&mut self, mut collector: Collector, reason: String) -> String {
        self.request_scoped_startup_stops();
        let deadline = std::time::Instant::now() + symbol_settlement_budget(self, &collector);
        let completion = collector.stop_optional_before(deadline, self._directory_owner.clone());
        let raw = format!(
            "raw captures retained at {} and {}",
            collector.captures[0].path().display(),
            collector.captures[1].path().display()
        );
        if completion.guardian_cleanup_confirmed != Some(true) || !completion.capture_complete {
            self.record_unconfirmed_startup_custody(format!(
                "symbol helper cleanup unconfirmed: {:?}; {raw}",
                completion.error
            ));
        }
        let diagnostic = collector.startup_diagnostic(4096).unwrap_or_default();
        format!(
            "{reason}; collector stderr: {diagnostic}; helper settlement: {:?}; {raw}",
            completion.error
        )
    }

    pub(super) fn start_perf_symbols(&mut self, pid: u32) -> Result<(), String> {
        let identity = measurements::ProcessIdentity::read(pid)
            .ok_or("perf symbol target is no longer available")?;
        let target_fd = pinned_target(identity);
        let recorder = self
            .collectors
            .iter()
            .find(|collector| collector.name == "perf")
            .and_then(|collector| collector.producer.id())
            .and_then(measurements::ProcessIdentity::read)
            .ok_or("perf recorder identity is unavailable for symbol settlement")?;
        let directory = self
            .dir
            .canonicalize()
            .map_err(|error| format!("cannot resolve perf symbol directory: {error}"))?;
        let cache = directory.join("perf-symbol-cache");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cache)
            .map_err(|error| format!("cannot create private perf symbol cache: {error}"))?;
        let metadata = std::fs::metadata(&cache).map_err(|error| error.to_string())?;
        let script = directory.join("perf-symbol-custody.py");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&script)
            .map_err(|error| format!("cannot create perf symbol helper: {error}"))?;
        let script_source = include_str!("../../../../assets/scripts/perf-symbol-custody.py");
        #[cfg(all(test, target_os = "linux"))]
        let injected_script = SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            slot.borrow().as_ref().map(|_| {
                let anchor = "    signal.signal(signal.SIGINT, stop)\n";
                assert_eq!(script_source.matches(anchor).count(), 1);
                script_source.replacen(
                    anchor,
                    "    signal.signal(signal.SIGINT, stop)\n    print('ASB_TEST_SYMBOL_READY', file=sys.stderr, flush=True)\n",
                    1,
                )
            })
        });
        #[cfg(all(test, target_os = "linux"))]
        let script_source = injected_script.as_deref().unwrap_or(script_source);
        file.write_all(script_source.as_bytes())
            .map_err(|error| format!("cannot write perf symbol helper: {error}"))?;
        drop(file);
        let guest_script = directory.join("perf-guest-mappings.py");
        let mut guest_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&guest_script)
            .map_err(|error| format!("cannot create guest mapping helper: {error}"))?;
        guest_file
            .write_all(include_bytes!(
                "../../../../assets/scripts/perf-guest-mappings.py"
            ))
            .map_err(|error| format!("cannot write guest mapping helper: {error}"))?;
        drop(guest_file);
        let executable = measurements::resolve_executable(self.tool_dir.as_deref(), "perf");
        let executable = crate::tools::host_executable(&executable)
            .ok_or("perf executable is unavailable for symbol custody")?;
        let symbols = self
            .tool_dir
            .as_deref()
            .map(|p| p.join("symbols"))
            .unwrap_or_else(|| directory.join("no-project-symbols"));
        let mut ready = readiness::Readiness::new(&directory, "symbols")
            .map_err(|error| format!("cannot prepare symbol custody: {error}"))?;
        // The helper is written to a user-owned result directory. Never run
        // it as root, even if perf itself needs sudo: that would grant elevated
        // execution to mutable user code and require a separate sudo rule.
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch
            .arg("-I")
            .arg(&script)
            .arg(pid.to_string())
            .arg(identity.start_time_ticks.to_string())
            .arg(metadata.uid().to_string())
            .arg(metadata.gid().to_string())
            .arg(&cache)
            .arg(executable)
            .arg(symbols)
            .arg(ready.argument())
            .arg(recorder.pid.to_string())
            .arg(recorder.start_time_ticks.to_string())
            .arg(directory.join("perf.data"))
            .arg(guest_script);
        let (command, route) = measurements::producer_command(&mut launch)?;
        let captures = [
            crate::evidence::Capture::create(&directory.join("perf-symbol-custody.stdout"))?,
            crate::evidence::Capture::create(&directory.join("perf-symbol-custody.stderr"))?,
        ];
        let cpu_wide = self.state::<super::PerfState>().borrow().cpu_wide.is_some();
        let mut collector = Collector::spawn_with_startup_timeout(
            "perf-symbol-custody",
            &ADAPTER,
            command,
            route,
            captures,
            super::symbol_startup_timeout(cpu_wide),
        )?;
        #[cfg(all(test, target_os = "linux"))]
        SYMBOL_READY_FAULT.with(|slot| {
            if let Some(fault) = slot.borrow_mut().take() {
                fault();
            }
        });
        #[cfg(all(test, target_os = "linux"))]
        SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            if let Some(fault) = slot.borrow_mut().take() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !collector
                    .startup_diagnostic(4096)
                    .unwrap()
                    .contains("ASB_TEST_SYMBOL_READY\n")
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "symbol fixture did not install its signal handlers"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                fault(&collector);
            }
        });
        #[cfg(all(test, target_os = "linux"))]
        if SYMBOL_INVALID_ACK.with(std::cell::Cell::get) {
            let mut ack = std::fs::OpenOptions::new()
                .write(true)
                .open(directory.join(".perf-symbols-control/ack"))
                .unwrap();
            ack.write_all(b"bad\n").unwrap();
        }
        // CPU-wide recording starts one symbol helper per pinned replica.  At
        // high concurrency those short-lived Python helpers can be queued
        // behind other admitted replicas even after perf itself has enabled
        // successfully.  Use the same bounded allowance as CPU-wide perf
        // activation rather than treating scheduler pressure as a collector
        // failure.
        let mut own_failure = false;
        let mut own_capture_failure = false;
        let mut readiness_interrupted = false;
        let mut readiness = ready.enable(super::record_activation_timeout(cpu_wide), || {
            self.check_startup_collector_health()?;
            if !self.ignores_collector_failures()
                && let Some(reason) = poll_perf_peers(self)?
            {
                return Ok(Some(reason));
            }
            let mut observed_exit = false;
            let result = super::perf_startup_exit(&mut collector, &mut observed_exit);
            own_failure = !matches!(result, Ok(None));
            own_capture_failure = result.is_err();
            if own_capture_failure {
                self.request_scoped_startup_stops();
            }
            if matches!(result, Ok(None)) && crate::interruption::requested() {
                readiness_interrupted = true;
                collector.producer.request_stop();
                self.request_scoped_startup_stops();
                return Err("symbol custody startup interrupted".into());
            }
            result
        });
        #[cfg(all(test, target_os = "linux"))]
        if readiness.is_ok() {
            SYMBOL_ACK_FAULT.with(|slot| {
                if let Some(fault) = slot.borrow_mut().take() {
                    fault();
                }
            });
        }
        let mut recorder_lost_at_ack = false;
        if readiness.is_ok() && recorder_unavailable(self) {
            recorder_lost_at_ack = true;
            readiness = Err("perf recorder exited at symbol readiness".into());
        }
        if let Err(error) = readiness {
            if readiness_interrupted {
                #[cfg(all(test, target_os = "linux"))]
                SYMBOL_PRE_SETTLEMENT_FAULT.with(|slot| {
                    if let Some(fault) = slot.borrow_mut().take() {
                        fault();
                    }
                });
                let deadline =
                    std::time::Instant::now() + symbol_settlement_budget(self, &collector);
                let mut peer_failure = None;
                loop {
                    let pending = match self.check_interrupted_startup_collector_health() {
                        Ok(pending) => pending,
                        Err(peer) => {
                            #[cfg(all(test, target_os = "linux"))]
                            SYMBOL_PEER_FAILURE_OBSERVED.with(|slot| {
                                if let Some(flag) = slot.borrow().as_ref() {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                            });
                            peer_failure.get_or_insert(peer);
                            false
                        }
                    };
                    if (collector.producer.worker_finished() && !pending)
                        || std::time::Instant::now() >= deadline
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let completion =
                    collector.stop_optional_before(deadline, self._directory_owner.clone());
                if let Err(peer) = self.check_interrupted_startup_collector_health() {
                    peer_failure.get_or_insert(peer);
                }
                let raw = format!(
                    "raw captures retained at {} and {}",
                    collector.captures[0].path().display(),
                    collector.captures[1].path().display()
                );
                if completion.guardian_cleanup_confirmed != Some(true)
                    || !completion.capture_complete
                {
                    self.record_unconfirmed_startup_custody(format!(
                        "symbol helper cleanup unconfirmed: {:?}; {raw}",
                        completion.error
                    ));
                }
                if let Some(peer) = peer_failure {
                    return Err(format!(
                        "{error}; {peer}; helper settlement: {:?}, cleanup={:?}, capture_complete={}; {raw}",
                        completion.error,
                        completion.guardian_cleanup_confirmed,
                        completion.capture_complete
                    ));
                }
                if self.check_interrupted_startup_collector_health()? {
                    return Err(format!(
                        "{error}; peer collector settlement remains pending; {raw}"
                    ));
                }
                if completion.guardian_cleanup_confirmed == Some(true)
                    && completion.capture_complete
                    && completion.error.is_none()
                    && completion.stop_preceded_terminal_observation == Some(true)
                    && completion.interruption_requested
                    && completion.interruption_acknowledged
                    && collector
                        .adapter
                        .accepts_termination(&collector.name, &completion)
                {
                    self.mark_startup_interrupted();
                    return Err(format!("{error}; {raw}"));
                }
                return Err(format!(
                    "{error}; helper termination or cleanup unconfirmed: exit={:?}, stop_before={:?}, requested={}, acknowledged={}, cleanup={:?}, capture_complete={}, error={:?}; {raw}",
                    completion.exit,
                    completion.stop_preceded_terminal_observation,
                    completion.interruption_requested,
                    completion.interruption_acknowledged,
                    completion.guardian_cleanup_confirmed,
                    completion.capture_complete,
                    completion.error
                ));
            }
            if own_capture_failure {
                return Err(self.fail_symbol_startup(collector, error));
            }
            if own_failure || (self.ignores_collector_failures() && recorder_lost_at_ack) {
                let deadline =
                    std::time::Instant::now() + symbol_settlement_budget(self, &collector);
                if recorder_lost_at_ack {
                    collector.producer.request_stop();
                }
                let mut peer_failure = None;
                let mut interrupted = false;
                while !collector.producer.worker_finished() && std::time::Instant::now() < deadline
                {
                    if !interrupted && crate::interruption::requested() {
                        if let Err(failure) = self.check_startup_collector_health() {
                            peer_failure.get_or_insert(failure);
                        }
                        interrupted = true;
                        self.request_scoped_startup_stops();
                    }
                    let health = if interrupted {
                        self.check_interrupted_startup_collector_health()
                            .map(|_| ())
                    } else {
                        self.check_startup_collector_health()
                    };
                    if let Err(failure) = health {
                        peer_failure.get_or_insert(failure);
                        self.request_scoped_startup_stops();
                    }
                    if let Some(failure) = collector.producer.early_failure() {
                        peer_failure.get_or_insert(format!("symbol capture failed: {failure}"));
                        self.request_scoped_startup_stops();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if !collector.producer.worker_finished() {
                    self.request_scoped_startup_stops();
                }
                let completion =
                    collector.stop_optional_before(deadline, self._directory_owner.clone());
                if completion.guardian_cleanup_confirmed != Some(true)
                    || !completion.capture_complete
                {
                    self.record_unconfirmed_startup_custody(format!("symbol helper cleanup unconfirmed: {:?}; raw captures retained at {} and {}", completion.error, collector.captures[0].path().display(), collector.captures[1].path().display()));
                }
                if !interrupted && crate::interruption::requested() {
                    if let Err(failure) = self.check_startup_collector_health() {
                        peer_failure.get_or_insert(failure);
                    }
                    interrupted = true;
                    self.request_scoped_startup_stops();
                }
                let health = if interrupted {
                    self.check_interrupted_startup_collector_health()
                        .map(|_| ())
                } else {
                    self.check_startup_collector_health()
                };
                if let Err(failure) = health {
                    peer_failure.get_or_insert(failure);
                    self.request_scoped_startup_stops();
                }
                if let Some(failure) = peer_failure {
                    return Err(format!(
                        "{error}; {failure}; helper settlement: {:?}; raw captures retained at {} and {}",
                        completion.error,
                        collector.captures[0].path().display(),
                        collector.captures[1].path().display()
                    ));
                }
                if completion.guardian_cleanup_confirmed != Some(true)
                    || !completion.capture_complete
                    || completion.error.is_some()
                    || !completion.exit.is_some_and(|exit| exit.success())
                {
                    self.request_scoped_startup_stops();
                    return Err(format!(
                        "{error}; symbol helper cleanup was not confirmed: {:?}; raw captures retained at {} and {}",
                        completion.error,
                        collector.captures[0].path().display(),
                        collector.captures[1].path().display()
                    ));
                }
                for capture in &mut collector.captures {
                    if let Err(failure) = capture.freeze() {
                        self.request_scoped_startup_stops();
                        return Err(format!("{error}; {failure}; raw captures retained"));
                    }
                }
                let receipt = collector.captures[0]
                    .diagnostic(4096)
                    .ok()
                    .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                #[cfg(all(test, target_os = "linux"))]
                SYMBOL_RECEIPT_FAULT.with(|slot| {
                    if let Some(fault) = slot.borrow_mut().take() {
                        fault(collector.captures[0].path());
                    }
                });
                for capture in &collector.captures {
                    if let Err(failure) = capture.verify_retained_path() {
                        self.request_scoped_startup_stops();
                        return Err(format!("{error}; {failure}; raw captures retained"));
                    }
                }
                let status = receipt
                    .as_ref()
                    .and_then(|value| value["custody_status"].as_str());
                let target_exited = own_failure
                    && status == Some("target-exited-before-custody")
                    && target_exit_confirmed(identity, target_fd.as_ref());
                let recorder_dependency = self.ignores_collector_failures()
                    && recorder_unavailable(self)
                    && ((own_failure && status == Some("recorder-exited-before-custody"))
                        || (recorder_lost_at_ack
                            && completion.stop_preceded_terminal_observation == Some(true)
                            && completion.interruption_requested
                            && completion.interruption_acknowledged
                            && status == Some("active")));
                if interrupted && (target_exited || recorder_dependency) {
                    loop {
                        match self.check_interrupted_startup_collector_health() {
                            Ok(false) => break,
                            Ok(true) if std::time::Instant::now() < deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(5))
                            }
                            Ok(true) => {
                                return Err(format!(
                                    "{error}; peer collector settlement remains pending"
                                ));
                            }
                            Err(peer) => return Err(format!("{error}; {peer}")),
                        }
                    }
                    self.mark_startup_interrupted();
                    return Err(format!(
                        "symbol custody startup interrupted; raw captures retained at {} and {}",
                        collector.captures[0].path().display(),
                        collector.captures[1].path().display()
                    ));
                }
                if !(target_exited || recorder_dependency) {
                    self.request_scoped_startup_stops();
                    return Err(format!(
                        "{error}; symbol helper outcome or cleanup was not confirmed; raw captures retained"
                    ));
                }
                return self.retain_failed_startup_dependency(
                    collector,
                    if target_exited {
                        format!("perf symbol custody unavailable after target exit: {error}")
                    } else {
                        format!("perf symbol custody unavailable after recorder failure: {error}")
                    },
                    !target_exited,
                );
            }
            return Err(self.fail_symbol_startup(collector, error));
        }
        self.set_artifact(SharedArtifact::PerfSymbolCache, cache);
        self.collectors.push(collector);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn failed_symbol_startup_with_blocked_cleanup_fails_session_and_retains_lock() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        for invalid_ack in [false, true] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-symbol-failed-custody-",
            )
            .unwrap();
            let mut target = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let mut session =
                crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
            let captures = [
                crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
                crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
            ];
            session
                .collectors
                .push(crate::measurements::Collector::fixture(
                    "perf",
                    &super::ADAPTER,
                    captures,
                ));
            let reached = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            super::SYMBOL_SETTLEMENT_BUDGET
                .with(|slot| slot.set(Some(std::time::Duration::from_secs(2))));
            super::SYMBOL_INVALID_ACK.with(|slot| slot.set(invalid_ack));
            if invalid_ack {
                super::SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
                    let reached = reached.clone();
                    let release = release.clone();
                    *slot.borrow_mut() = Some(Box::new(move |collector| {
                        crate::measurements::pause_test_principal_exit(
                            &collector.producer,
                            reached,
                            release,
                        )
                    }));
                });
            } else {
                crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
                let pid = target.id();
                super::SYMBOL_READY_FAULT.with(|slot| {
                    *slot.borrow_mut() = Some(Box::new(move || {
                        std::process::Command::new("kill")
                            .arg("-KILL")
                            .arg(pid.to_string())
                            .status()
                            .unwrap();
                    }))
                });
            }
            let error = session.start_perf_symbols(target.id()).unwrap_err();
            super::SYMBOL_SETTLEMENT_BUDGET.with(|slot| slot.set(None));
            super::SYMBOL_INVALID_ACK.with(|slot| slot.set(false));
            assert!(reached.load(Ordering::Acquire), "{error}");
            assert!(error.contains("settlement deadline"), "{error}");
            let finish = session.finish_standalone().unwrap_err();
            assert!(finish.contains("cleanup unconfirmed"), "{finish}");
            assert!(crate::measurements::Session::start_with_collectors(&root, &[], None).is_err());
            release.store(true, Ordering::Release);
            if invalid_ack {
                target.kill().unwrap();
            }
            target.wait().unwrap();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interruption_before_symbol_ack_stops_and_settles_producers() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-symbol-pre-ack-interrupt-",
        )
        .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = recorder.producer.stop_request_handle().unwrap();
        session.collectors.push(recorder);
        let interrupt = Arc::new(AtomicBool::new(false));
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::interruption::request_from_for_test(interrupt.clone());
        super::SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |collector| {
                crate::measurements::pause_test_principal_exit(
                    &collector.producer,
                    reached.clone(),
                    release.clone(),
                );
                interrupt.store(true, Ordering::Release);
                std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while (!stop.load(Ordering::Acquire) || !reached.load(Ordering::Acquire))
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    release.store(true, Ordering::Release);
                });
            }))
        });
        let error = session.start_perf_symbols(target.id()).unwrap_err();
        assert!(error.contains("interrupted"), "{error}");
        assert!(session.take_startup_interrupted(), "{error}");
        let report: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("perf-symbol-custody.stdout")).unwrap(),
        )
        .unwrap();
        assert!(
            matches!(
                report["custody_status"].as_str(),
                Some("active" | "interrupted-before-custody")
            ),
            "{report}"
        );
        crate::interruption::clear_for_test();
        target.kill().unwrap();
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_ack_interruption_observes_peer_failure_while_helper_cleanup_blocks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ReleaseOnDrop(Arc<AtomicBool>, Arc<AtomicBool>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
                self.1.store(true, Ordering::Release);
            }
        }
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-pre-ack-peer-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let observation = recorder.producer.startup_observation().unwrap();
        let interrupt = Arc::new(AtomicBool::new(false));
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let recorder_reached = Arc::new(AtomicBool::new(false));
        let recorder_release = Arc::new(AtomicBool::new(false));
        let _release_on_drop = ReleaseOnDrop(release.clone(), recorder_release.clone());
        let observed = Arc::new(AtomicBool::new(false));
        crate::measurements::pause_test_principal_exit(
            &recorder.producer,
            recorder_reached.clone(),
            recorder_release.clone(),
        );
        session.collectors.push(recorder);
        let observer = Arc::new(std::sync::Mutex::new(None));
        super::SYMBOL_PEER_FAILURE_OBSERVED
            .with(|slot| *slot.borrow_mut() = Some(observed.clone()));
        crate::interruption::request_from_for_test(interrupt.clone());
        super::SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            let observer = observer.clone();
            let reached = reached.clone();
            let release = release.clone();
            let recorder_reached = recorder_reached.clone();
            let recorder_release = recorder_release.clone();
            let observed = observed.clone();
            *slot.borrow_mut() = Some(Box::new(move |collector| {
                crate::measurements::pause_test_principal_exit(
                    &collector.producer,
                    reached.clone(),
                    release.clone(),
                );
                interrupt.store(true, Ordering::Release);
                *observer.lock().unwrap() = Some(std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while !(reached.load(Ordering::Acquire)
                        && recorder_reached.load(Ordering::Acquire))
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    let barriers = (
                        reached.load(Ordering::Acquire),
                        recorder_reached.load(Ordering::Acquire),
                    );
                    if barriers == (true, true) {
                        observation.inject_test_failure();
                        while !observed.load(Ordering::Acquire)
                            && std::time::Instant::now() < deadline
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                    }
                    let failure_observed = observed.load(Ordering::Acquire);
                    release.store(true, Ordering::Release);
                    recorder_release.store(true, Ordering::Release);
                    (barriers, failure_observed)
                }));
            }))
        });
        let error = session.start_perf_symbols(target.id()).unwrap_err();
        let observer = observer.lock().unwrap().take();
        if observer.is_none() {
            release.store(true, Ordering::Release);
            recorder_release.store(true, Ordering::Release);
        }
        let (barriers, failure_observed) = observer.expect(&error).join().unwrap();
        assert_eq!(
            barriers,
            (true, true),
            "helper and recorder barriers: {error}"
        );
        assert!(failure_observed, "peer failure was not observed: {error}");
        assert!(
            super::SYMBOL_PEER_FAILURE_OBSERVED.with(|slot| slot
                .borrow_mut()
                .take()
                .unwrap()
                .load(Ordering::Acquire)),
            "{error}"
        );
        assert!(error.contains("injected capture failure"), "{error}");
        assert!(!session.take_startup_interrupted());
        crate::interruption::clear_for_test();
        target.kill().unwrap();
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_failure_with_unsettled_helper_retains_owner_and_fails_session() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ReleaseOnDrop(Arc<AtomicBool>, Arc<AtomicBool>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
                self.1.store(true, Ordering::Release);
            }
        }
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-unsettled-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let observation = recorder.producer.startup_observation().unwrap();
        let interrupt = Arc::new(AtomicBool::new(false));
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let recorder_reached = Arc::new(AtomicBool::new(false));
        let recorder_release = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(AtomicBool::new(false));
        let injected = Arc::new(AtomicBool::new(false));
        let _release_on_drop = ReleaseOnDrop(release.clone(), recorder_release.clone());
        crate::measurements::pause_test_principal_exit(
            &recorder.producer,
            recorder_reached.clone(),
            recorder_release.clone(),
        );
        session.collectors.push(recorder);
        let observer = Arc::new(std::sync::Mutex::new(None));
        super::SYMBOL_PEER_FAILURE_OBSERVED
            .with(|slot| *slot.borrow_mut() = Some(observed.clone()));
        crate::interruption::request_from_for_test(interrupt.clone());
        super::SYMBOL_SETTLEMENT_BUDGET
            .with(|slot| slot.set(Some(std::time::Duration::from_secs(2))));
        super::SYMBOL_PRE_SETTLEMENT_FAULT.with(|slot| {
            let reached = reached.clone();
            let release = release.clone();
            let recorder_reached = recorder_reached.clone();
            let recorder_release = recorder_release.clone();
            let injected = injected.clone();
            *slot.borrow_mut() = Some(Box::new(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !(reached.load(Ordering::Acquire)
                    && recorder_reached.load(Ordering::Acquire)
                    && injected.load(Ordering::Acquire))
                    && std::time::Instant::now() < deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if !(reached.load(Ordering::Acquire)
                    && recorder_reached.load(Ordering::Acquire)
                    && injected.load(Ordering::Acquire))
                {
                    release.store(true, Ordering::Release);
                    recorder_release.store(true, Ordering::Release);
                }
                assert!(reached.load(Ordering::Acquire), "helper exit barrier");
                assert!(
                    recorder_reached.load(Ordering::Acquire),
                    "recorder exit barrier"
                );
                assert!(injected.load(Ordering::Acquire), "peer failure injection");
            }));
        });
        super::SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            let release = release.clone();
            let recorder_release = recorder_release.clone();
            let observer = observer.clone();
            *slot.borrow_mut() = Some(Box::new(move |collector| {
                crate::measurements::pause_test_principal_exit(
                    &collector.producer,
                    reached.clone(),
                    release,
                );
                interrupt.store(true, Ordering::Release);
                *observer.lock().unwrap() = Some(std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while !(reached.load(Ordering::Acquire)
                        && recorder_reached.load(Ordering::Acquire))
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    let barriers = (
                        reached.load(Ordering::Acquire),
                        recorder_reached.load(Ordering::Acquire),
                    );
                    if barriers == (true, true) {
                        observation.inject_test_failure();
                        injected.store(true, Ordering::Release);
                        while !observed.load(Ordering::Acquire)
                            && std::time::Instant::now() < deadline
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                    }
                    recorder_release.store(true, Ordering::Release);
                    (barriers, observed.load(Ordering::Acquire))
                }));
            }));
        });
        let error = session.start_perf_symbols(target.id()).unwrap_err();
        let observer = observer.lock().unwrap().take();
        if observer.is_none() {
            release.store(true, Ordering::Release);
            recorder_release.store(true, Ordering::Release);
        }
        assert_eq!(
            observer.expect(&error).join().unwrap(),
            ((true, true), true)
        );
        super::SYMBOL_PEER_FAILURE_OBSERVED.with(|slot| {
            slot.borrow_mut().take();
        });
        super::SYMBOL_SETTLEMENT_BUDGET.with(|slot| slot.set(None));
        crate::interruption::clear_for_test();
        assert!(
            error.contains("injected capture failure") && error.contains("settlement deadline"),
            "{error}"
        );
        let finish = session.finish_standalone().unwrap_err();
        assert!(finish.contains("cleanup unconfirmed"), "{finish}");
        assert!(crate::measurements::Session::start_with_collectors(&root, &[], None).is_err());
        release.store(true, Ordering::Release);
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_symbol_start_does_not_wait_for_whole_run_collector() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct WholeRun;
        impl crate::collectors::CollectorAdapter for WholeRun {
            fn id(&self) -> &'static str {
                "whole-run-fixture"
            }
            fn must_run_during_execution(&self, _: &str) -> bool {
                true
            }
            fn stop_at_execution_end(&self) -> bool {
                false
            }
            fn producer_policy(&self, _: &str) -> crate::measurements::ProducerPolicy {
                crate::measurements::ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(std::time::Duration::from_secs(5)),
                }
            }
        }
        static WHOLE: WholeRun = WholeRun;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-whole-run-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        for (name, adapter) in [
            (
                "perf",
                &super::ADAPTER as &'static dyn crate::collectors::CollectorAdapter,
            ),
            (
                "whole-run-fixture",
                &WHOLE as &'static dyn crate::collectors::CollectorAdapter,
            ),
        ] {
            let captures = [
                crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
                crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
            ];
            session
                .collectors
                .push(crate::measurements::Collector::fixture(
                    name, adapter, captures,
                ));
        }
        let whole_identity = crate::measurements::ProcessIdentity::read(
            session.collectors[1].producer.id().unwrap(),
        )
        .unwrap();
        let interrupt = Arc::new(AtomicBool::new(false));
        crate::interruption::request_from_for_test(interrupt.clone());
        super::SYMBOL_PRE_ENABLE_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_| {
                interrupt.store(true, Ordering::Release);
            }))
        });
        let started = std::time::Instant::now();
        let error = session.start_perf_symbols(target.id()).unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{error}"
        );
        assert!(whole_identity.matches());
        crate::interruption::clear_for_test();
        target.kill().unwrap();
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interruption_during_symbol_settlement_stops_peers_before_cleanup() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-interruption-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = target.id();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = recorder.producer.stop_request_handle().unwrap();
        let recorder_identity =
            crate::measurements::ProcessIdentity::read(recorder.producer.id().unwrap()).unwrap();
        session.collectors.push(recorder);
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let interrupt = Arc::new(AtomicBool::new(false));
        crate::interruption::request_from_for_test(interrupt.clone());
        crate::measurements::inject_principal_exit_pause(reached.clone(), release.clone());
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(pid.to_string())
                    .status()
                    .unwrap();
            }))
        });
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            interrupt.store(true, Ordering::Release);
            while !stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            while recorder_identity.matches() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = stop.load(Ordering::Acquire) && !recorder_identity.matches();
            release.store(true, Ordering::Release);
            stopped
        });
        let error = session.start_perf_symbols(pid).unwrap_err();
        assert!(waiter.join().unwrap());
        assert!(error.contains("interrupted"), "{error}");
        assert!(session.take_startup_interrupted());
        crate::interruption::clear_for_test();
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_failure_during_symbol_settlement_stops_peers_before_cleanup() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-peer-failure-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = target.id();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = recorder.producer.stop_request_handle().unwrap();
        let observation = recorder.producer.startup_observation().unwrap();
        session.collectors.push(recorder);
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::inject_principal_exit_pause(reached.clone(), release.clone());
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(pid.to_string())
                    .status()
                    .unwrap();
            }))
        });
        let observed = reached.clone();
        let unblocked = release.clone();
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !observed.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            observation.inject_test_failure();
            while !stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = stop.load(Ordering::Acquire);
            unblocked.store(true, Ordering::Release);
            stopped
        });
        let error = session.start_perf_symbols(pid).unwrap_err();
        assert!(waiter.join().unwrap());
        assert!(error.contains("injected capture failure"), "{error}");
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn symbol_capture_failure_stops_peers_before_blocked_cleanup() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-symbol-capture-failure-",
        )
        .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = target.id();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = recorder.producer.stop_request_handle().unwrap();
        session.collectors.push(recorder);
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(pid.to_string())
                    .status()
                    .unwrap();
            }))
        });
        let observed = reached.clone();
        let unblocked = release.clone();
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while (!observed.load(Ordering::Acquire) || !stop.load(Ordering::Acquire))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = observed.load(Ordering::Acquire) && stop.load(Ordering::Acquire);
            unblocked.store(true, Ordering::Release);
            stopped
        });
        let error = session.start_perf_symbols(pid).unwrap_err();
        assert!(waiter.join().unwrap());
        assert!(error.contains("capture failed"), "{error}");
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changed_symbol_receipt_cannot_qualify_target_exit() {
        use std::io::Write;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-receipt-change-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = target.id();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        session
            .collectors
            .push(crate::measurements::Collector::fixture(
                "perf",
                &super::ADAPTER,
                captures,
            ));
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(pid.to_string())
                    .status()
                    .unwrap();
            }))
        });
        super::SYMBOL_RECEIPT_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|path| {
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .unwrap()
                    .write_all(b"changed")
                    .unwrap();
            }))
        });
        let error = session.start_perf_symbols(pid).unwrap_err();
        assert!(error.contains("changed after stop"), "{error}");
        target.wait().unwrap();
        let _ = session.finish_standalone();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recorder_exit_after_symbol_ack_is_ignored_only_after_helper_settles() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-post-ack-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.set_ignore_collector_failures_for_test(true);
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = recorder.producer.stop_request_handle().unwrap();
        let identity =
            crate::measurements::ProcessIdentity::read(recorder.producer.id().unwrap()).unwrap();
        session.collectors.push(recorder);
        let exited = Arc::new(AtomicBool::new(false));
        let observed = exited.clone();
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while identity.matches() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let gone = !identity.matches();
            observed.store(true, Ordering::Release);
            gone
        });
        super::SYMBOL_ACK_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                stop.store(true, Ordering::Release);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !exited.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }));
        });
        let result = session.start_perf_symbols(target.id());
        assert!(waiter.join().unwrap());
        assert!(result.is_ok(), "{result:?}");
        assert!(
            session
                .take_startup_ignored()
                .iter()
                .any(|message| message.contains("recorder failure"))
        );
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn target_exit_before_symbol_custody_is_a_qualified_outcome() {
        struct RecorderFixture;
        impl crate::collectors::CollectorAdapter for RecorderFixture {
            fn id(&self) -> &'static str {
                "fixture-perf-recorder"
            }
            fn producer_policy(&self, _: &str) -> crate::measurements::ProducerPolicy {
                crate::measurements::ProducerPolicy {
                    stream_bytes: 1024 * 1024,
                    graceful: Some(std::time::Duration::from_secs(5)),
                }
            }
        }
        static RECORDER: RecorderFixture = RecorderFixture;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-target-exit-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = target.id();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        session
            .collectors
            .push(crate::measurements::Collector::fixture(
                "perf", &RECORDER, captures,
            ));
        let target_pid = target.id();
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(target_pid.to_string())
                    .status()
                    .unwrap();
            }));
        });
        super::SYMBOL_RECEIPT_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_| {
                target.wait().unwrap();
            }));
        });
        let result = session.start_perf_symbols(pid);
        assert!(result.is_ok(), "{result:?}");
        assert!(session.take_startup_ignored().is_empty());
        session.finish_standalone().unwrap();
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("perf-symbol-custody.json")).unwrap())
                .unwrap();
        assert_eq!(result["status"], "unavailable");
        assert!(
            result["stdout"]
                .as_str()
                .unwrap()
                .contains("target-exited-before-custody")
        );
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recorder_exit_during_symbol_startup_is_ignored_only_after_cleanup() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-recorder-exit-")
                .unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.set_ignore_collector_failures_for_test(true);
        let captures = [
            crate::evidence::Capture::create(&root.join("recorder.stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("recorder.stderr")).unwrap(),
        ];
        let recorder = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let recorder_stop = recorder.producer.stop_request_handle().unwrap();
        let recorder_identity =
            crate::measurements::ProcessIdentity::read(recorder.producer.id().unwrap()).unwrap();
        session.collectors.push(recorder);
        let reached = Arc::new(AtomicBool::new(false));
        let released = reached.clone();
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while recorder_identity.matches() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let exited = !recorder_identity.matches();
            released.store(true, Ordering::Release);
            exited
        });
        super::SYMBOL_READY_FAULT.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                recorder_stop.store(true, Ordering::Release);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }))
        });
        let result = session.start_perf_symbols(target.id());
        assert!(waiter.join().unwrap());
        assert!(result.is_ok(), "{result:?}");
        assert!(
            session
                .take_startup_ignored()
                .iter()
                .any(|message| message.contains("symbol custody unavailable"))
        );
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn symbol_peer_poll_remains_available_for_ignore_policy_classification() {
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-ignore-")
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        let collector = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        collector.producer.inject_test_early_failure();
        session.collectors.push(collector);
        assert!(super::poll_perf_peers(&mut session).is_err());
        session.set_ignore_collector_failures_for_test(true);
        assert!(super::poll_perf_peers(&mut session).is_err());
        drop(session);
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn symbol_readiness_checks_both_perf_producers_even_with_queued_ack() {
        use std::io::Write;
        for failing in ["perf", "perf-stat"] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-peer-")
                    .unwrap();
            let mut session =
                crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
            for name in ["perf", "perf-stat"] {
                let captures = [
                    crate::evidence::Capture::create(&root.join(format!("{name}.stdout"))).unwrap(),
                    crate::evidence::Capture::create(&root.join(format!("{name}.stderr"))).unwrap(),
                ];
                let collector =
                    crate::measurements::Collector::fixture(name, &super::ADAPTER, captures);
                if name == failing {
                    collector.producer.inject_test_early_failure();
                }
                session.collectors.push(collector);
            }
            let mut ready = super::readiness::Readiness::new(&root, "symbols").unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(root.join(".perf-symbols-control/ack"))
                .unwrap()
                .write_all(b"ack\n")
                .unwrap();
            let error = ready
                .enable(std::time::Duration::from_secs(1), || {
                    super::poll_perf_peers(&mut session)
                })
                .unwrap_err();
            assert!(error.contains(failing), "{error}");
            assert!(error.contains("injected capture failure"), "{error}");
            drop(ready);
            let _ = session.finish_standalone();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn offline_guest_mapping_fixtures_run_in_the_rust_gate() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/perf-guest-mappings/test_mappings.py");
        let status = std::process::Command::new("python3")
            .arg(fixture)
            .status()
            .unwrap();
        assert!(status.success(), "guest mapping fixtures failed");
    }

    #[test]
    fn offline_symbol_custody_fixtures_run_in_the_rust_gate() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/perf-symbol-custody/test_custody.py");
        let status = std::process::Command::new("python3")
            .arg(fixture)
            .status()
            .unwrap();
        assert!(status.success(), "symbol custody fixtures failed");
    }
}
