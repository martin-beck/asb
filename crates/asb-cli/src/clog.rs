//! Standalone process-tree collector logging.
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "Usage: clog check [--project-dir DIR] [--apparmor-complain]\n       clog run [--project-dir DIR] [--output DIR] [--collector NAME]... [--apparmor-complain] -- PROGRAM [ARG]...\n       clog attach [--project-dir DIR] [--output DIR] [--collector NAME]... PID...\n\nRuns use available Landlock and AppArmor collectors by default. AppArmor observes the existing profile unless --apparmor-complain explicitly requests a transition. The selected ASB project must have collector tools installed.\n";

struct Options {
    project: PathBuf,
    output: PathBuf,
    collectors: Vec<String>,
    command: Vec<OsString>,
    collector_options: crate::collectors::StandaloneOptions,
}

enum Request {
    Help,
    Check(PathBuf, crate::collectors::StandaloneOptions),
    Run(Options),
    Attach(Options, Vec<u32>),
}

fn parse(args: Vec<OsString>) -> Result<Request, String> {
    let mut args = args.into_iter();
    let mode = match args.next().as_deref().and_then(|value| value.to_str()) {
        Some("--help" | "-h") | None => return Ok(Request::Help),
        Some("run") => "run",
        Some("check") => "check",
        Some("attach") => "attach",
        _ => return Err("expected `check`, `run`, `attach` or `--help`".into()),
    };
    let check = mode == "check";
    let attach = mode == "attach";
    let mut project = std::env::current_dir().map_err(|error| error.to_string())?;
    let mut output = PathBuf::from("clog-results");
    let mut collectors = Vec::new();
    let mut command = None;
    let mut pids = Vec::new();
    let mut collector_options = crate::collectors::StandaloneOptions {
        attach,
        ..Default::default()
    };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Request::Help),
            Some("--") if !check && !attach => {
                command = Some(args.collect::<Vec<_>>());
                break;
            }
            Some("--project-dir") => {
                project = args
                    .next()
                    .ok_or("--project-dir requires a directory")?
                    .into();
            }
            Some("--apparmor-complain") if !attach => {
                if collector_options.apparmor_complain {
                    return Err("duplicate --apparmor-complain".into());
                }
                collector_options.apparmor_complain = true;
            }
            Some("--output") if !check => {
                output = args.next().ok_or("--output requires a directory")?.into();
            }
            Some("--collector") if !check => {
                let name = args.next().ok_or("--collector requires a name")?;
                let name = name.to_str().ok_or("collector name must be UTF-8")?;
                if !crate::collectors::find(name)
                    .is_some_and(|collector| collector.supports_standalone())
                {
                    return Err(format!("unsupported standalone collector: {name}"));
                }
                if collectors.iter().any(|existing| existing == name) {
                    return Err(format!("duplicate collector: {name}"));
                }
                collectors.push(name.to_owned());
            }
            Some(value) if attach && !value.starts_with('-') => {
                let pid: u32 = value.parse().map_err(|_| format!("invalid PID: {value}"))?;
                if pid == 0 || pids.contains(&pid) {
                    return Err(format!("invalid or duplicate PID: {pid}"));
                }
                pids.push(pid);
            }
            _ => return Err(format!("unexpected option: {}", arg.to_string_lossy())),
        }
    }
    if check {
        return Ok(Request::Check(project, collector_options));
    }
    if attach {
        if pids.is_empty() {
            return Err("attach requires at least one PID".into());
        }
        return Ok(Request::Attach(
            Options {
                project,
                output,
                collectors,
                command: Vec::new(),
                collector_options,
            },
            pids,
        ));
    }
    let command = command
        .filter(|command| !command.is_empty())
        .ok_or("expected `-- PROGRAM [ARG]...`")?;
    Ok(Request::Run(Options {
        project,
        output,
        collectors,
        command,
        collector_options,
    }))
}

pub(super) fn entry(args: Vec<OsString>) -> ExitCode {
    match parse(args) {
        Ok(Request::Help) => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Ok(Request::Check(project, options)) => {
            check(&project, &options);
            ExitCode::SUCCESS
        }
        Ok(Request::Run(options)) => match run(options) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("clog: {error}");
                ExitCode::from(1)
            }
        },
        Ok(Request::Attach(options, pids)) => match attach(options, pids) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("clog: {error}");
                ExitCode::from(1)
            }
        },
        Err(error) => {
            eprintln!("clog: {error}\n{HELP}");
            ExitCode::from(2)
        }
    }
}

struct Capability {
    name: &'static str,
    ready: bool,
    explanation: String,
}

fn capabilities(project: &Path, options: &crate::collectors::StandaloneOptions) -> Vec<Capability> {
    let tools = crate::project::load(project)
        .ok()
        .map(|(root, config)| crate::project::resolve(&root, &config.tools_dir));
    crate::collectors::all()
        .iter()
        .filter_map(|adapter| {
            adapter
                .standalone_check(tools.as_deref(), options)
                .map(|result| match result {
                    Ok(()) => Capability {
                        name: adapter.id(),
                        ready: true,
                        explanation:
                            "basic prerequisites found; helper authorization and hook attachment are verified at run time"
                                .into(),
                    },
                    Err(explanation) => Capability {
                        name: adapter.id(),
                        ready: false,
                        explanation,
                    },
                })
        })
        .collect()
}

fn check(project: &Path, options: &crate::collectors::StandaloneOptions) {
    println!(
        "{:<24} {:<12} {:<12} Description / enablement",
        "Feature", "App support", "Host status"
    );
    println!(
        "{:<24} {:<12} {:<12} Standalone command and descendant observation",
        "Process capture",
        "supported",
        if cfg!(target_os = "linux") {
            "available"
        } else {
            "unavailable"
        }
    );
    println!(
        "{:<24} {:<12} {:<12} Per-collector HTML and retained machine-readable captures",
        "Reports", "supported", "available"
    );
    let tools = crate::project::load(project)
        .ok()
        .map(|(root, config)| crate::project::resolve(&root, &config.tools_dir));
    for adapter in crate::collectors::all() {
        for feature in adapter.standalone_features(tools.as_deref(), options) {
            let (status, explanation) = match feature.result {
                Ok(()) => ("available", feature.description.to_owned()),
                Err(reason) => (
                    "unavailable",
                    format!("{}: {}", feature.description, reason.replace('\n', " ")),
                ),
            };
            println!(
                "{:<24} {:<12} {:<12} {}",
                feature.name, "supported", status, explanation
            );
        }
    }
    for capability in capabilities(project, options) {
        println!(
            "{:<24} {:<12} {:<12} {}",
            capability.name,
            "supported",
            if capability.ready {
                "available"
            } else {
                "unavailable"
            },
            capability.explanation
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn run(_: Options) -> Result<u8, String> {
    Err("clog requires Linux".into())
}

#[cfg(not(target_os = "linux"))]
fn attach(_: Options, _: Vec<u32>) -> Result<u8, String> {
    Err("clog requires Linux".into())
}

#[cfg(target_os = "linux")]
fn run(mut options: Options) -> Result<u8, String> {
    use crate::collectors::LifecycleEvent;
    let _interruption = crate::interruption::Guard::install();
    if crate::interruption::requested() {
        return Ok(130);
    }
    let available = capabilities(&options.project, &options.collector_options);
    if crate::interruption::requested() {
        return Ok(130);
    }
    if options.collector_options.apparmor_complain {
        if !options.collectors.is_empty()
            && !options.collectors.iter().any(|name| name == "apparmor")
        {
            return Err("--apparmor-complain requires the AppArmor collector".into());
        }
        let capability = available
            .iter()
            .find(|capability| capability.name == "apparmor")
            .ok_or("AppArmor collector is unavailable")?;
        if !capability.ready {
            return Err(format!(
                "apparmor unavailable: {}; run `clog check --apparmor-complain`",
                capability.explanation
            ));
        }
    }
    if options.collectors.is_empty() {
        for capability in &available {
            if capability.ready {
                options.collectors.push(capability.name.into());
            } else {
                eprintln!(
                    "clog: {} unavailable: {}",
                    capability.name, capability.explanation
                );
            }
        }
        if options.collectors.is_empty() {
            return Err("no collector prerequisites are available; run `clog check`".into());
        }
    } else {
        for name in &options.collectors {
            let capability = available
                .iter()
                .find(|capability| capability.name == name)
                .expect("validated collector");
            if !capability.ready {
                return Err(format!(
                    "{name} unavailable: {}; run `clog check`",
                    capability.explanation
                ));
            }
        }
    }
    let (project, config) =
        crate::project::load(&options.project).map_err(|error| error.to_string())?;
    let tools = crate::project::resolve(&project, &config.tools_dir);
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&options.output)
        .map_err(|error| {
            format!(
                "cannot create new output directory {}: {error}",
                options.output.display()
            )
        })?;
    let output = fs::canonicalize(&options.output).map_err(|error| error.to_string())?;
    let measurements = output.join("measurements");
    let mut session = crate::measurements::Session::start_with_resolved_collectors_and_parent(
        &project,
        &measurements,
        &options.collectors,
        &options.collectors,
        Some(&tools),
        None,
        false,
        true,
        options.collector_options,
    )?;
    session.event(LifecycleEvent::RunStarted)?;
    if crate::interruption::requested() {
        session.finish_standalone()?;
        return Ok(130);
    }
    let mut launch = crate::launch::ProcessLaunch::new(&options.command[0]);
    for arg in &options.command[1..] {
        launch.arg(arg);
    }
    let executable = crate::process_gate::executable().map_err(|error| error.to_string())?;
    let (mut command, route) = launch.native(Some(&executable));
    command.env_remove(crate::process_gate::APPARMOR_PROFILE_REQUEST);
    for name in &options.collectors {
        crate::collectors::find(name)
            .expect("validated collector")
            .standalone_prepare_launch(&mut command, &options.collector_options)?;
    }
    let target = route.target(&command);
    session.agent_launch_prepared(&target);
    let validated = route
        .validate_gate(&mut command)
        .map_err(|error| error.to_string())?;
    let admission = crate::process_gate::Admission::with_natural_descendants(validated)
        .map_err(|error| error.to_string())?;
    session.event(LifecycleEvent::MeasurementsReady)?;
    session.event(LifecycleEvent::AgentSpawn)?;
    let mut gate = admission
        .spawn()
        .map_err(|error| format!("cannot start process gate: {error}"))?;
    let pid = gate
        .start_measured_principal()
        .map_err(|error| error.to_string())?;
    let root = crate::measurements::ProcessIdentity::read(pid)
        .ok_or("principal disappeared before attachment")?;
    let guardian = crate::measurements::ProcessIdentity::read(gate.id())
        .ok_or("guardian disappeared before attachment")?;
    for name in &options.collectors {
        crate::collectors::find(name)
            .expect("validated collector")
            .standalone_verify_launch(&mut session, pid, &options.collector_options)?;
    }
    session.event(LifecycleEvent::AgentStarted)?;
    session.attach_native_principal(root, guardian)?;
    session.event(LifecycleEvent::AgentExecuteBegin)?;
    let mut interrupted = crate::interruption::requested();
    let mut execution_error = None;
    let mut cancellation_deadline = None;
    if interrupted {
        cancellation_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(6));
        if let Err(error) = gate.request_cancel() {
            execution_error = Some(format!("cannot cancel process gate: {error}"));
            cancellation_deadline = Some(std::time::Instant::now());
        }
    } else if !gate
        .resume_measured_principal_when(pid, || !crate::interruption::requested())
        .map_err(|error| error.to_string())?
    {
        interrupted = true;
        cancellation_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(6));
        if let Err(error) = gate.request_cancel() {
            execution_error = Some(format!("cannot cancel process gate: {error}"));
            cancellation_deadline = Some(std::time::Instant::now());
        }
    }
    let status = loop {
        if let Some(deadline) = cancellation_deadline
            && std::time::Instant::now() >= deadline
        {
            break match gate.stop_until(deadline) {
                Ok(status) => Some(status),
                Err(cleanup) => {
                    execution_error = Some(format!(
                        "{}; process gate cleanup failed: {cleanup}",
                        execution_error.as_deref().unwrap_or("process gate failed")
                    ));
                    None
                }
            };
        }
        match gate.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => {
                execution_error
                    .get_or_insert_with(|| format!("process gate observation failed: {error}"));
                break match gate.stop() {
                    Ok(status) => Some(status),
                    Err(cleanup) => {
                        execution_error = Some(format!(
                            "{}; process gate cleanup failed: {cleanup}",
                            execution_error.as_deref().unwrap_or("process gate failed")
                        ));
                        None
                    }
                };
            }
        }
        if !interrupted {
            if let Err(error) = session.check_collector_health() {
                execution_error = Some(error);
                interrupted = true;
                cancellation_deadline =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(6));
                if let Err(error) = gate.request_cancel() {
                    execution_error = Some(format!(
                        "{}; cannot cancel process gate: {error}",
                        execution_error.as_deref().unwrap_or("collector failed")
                    ));
                    cancellation_deadline = Some(std::time::Instant::now());
                }
            } else if crate::interruption::requested() {
                interrupted = true;
                cancellation_deadline =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(6));
                if let Err(error) = gate.request_cancel() {
                    execution_error = Some(format!("cannot cancel process gate: {error}"));
                    cancellation_deadline = Some(std::time::Instant::now());
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let termination = gate
        .refresh_principal_exit()
        .map_err(|error| error.to_string());
    let mut errors = Vec::new();
    let incomplete_reason = if status.is_none() {
        Some(
            "Workload quiescence was not confirmed; the process tree may still be running and these observations are incomplete.",
        )
    } else if gate.guardian_failed() && interrupted {
        Some(
            "The workload was interrupted before natural completion; these observations are incomplete.",
        )
    } else if gate.guardian_failed() {
        Some(
            "The process gate failed before natural workload completion; these observations are incomplete.",
        )
    } else {
        None
    };
    if let Some(reason) = incomplete_reason {
        let marker = serde_json::json!({"complete": false, "reason": reason});
        match serde_json::to_vec_pretty(&marker) {
            Ok(data) => {
                let result = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(output.join("execution-incomplete.json"))
                    .and_then(|mut file| file.write_all(&data));
                if let Err(error) = result {
                    errors.push(format!("cannot write incomplete execution marker: {error}"));
                }
            }
            Err(error) => errors.push(format!(
                "cannot encode incomplete execution marker: {error}"
            )),
        }
    }
    for event in [
        LifecycleEvent::AgentExecuteEnd,
        LifecycleEvent::AgentExited,
        LifecycleEvent::RunFinishing,
    ] {
        if let Err(error) = session.event(event) {
            errors.push(error);
        }
    }
    if let Err(error) = session.finish_standalone() {
        errors.push(error);
    }
    for collector in &options.collectors {
        if let Err(error) = render_report(&measurements, &output, collector, incomplete_reason) {
            errors.push(format!("{collector} report: {error}"));
        }
    }
    eprintln!("clog: reports written to {}", output.display());
    if let Some(error) = execution_error {
        errors.push(error);
    }
    let termination = match termination {
        Ok(Some(termination)) => Some(termination),
        Ok(None) if interrupted => None,
        Ok(None) => {
            errors.push("principal termination was not observed".into());
            None
        }
        Err(error) => {
            errors.push(error);
            None
        }
    };
    if !errors.is_empty() {
        return Err(format!(
            "{}; evidence retained in {}",
            errors.join("; "),
            output.display()
        ));
    }
    if interrupted {
        return Ok(130);
    }
    if gate.guardian_failed() {
        return Err("process gate failed after the principal exited; reports retained".into());
    }
    let termination = termination.expect("missing termination recorded as an error");
    let expected_gate_code = match termination {
        crate::process_termination::ProcessTermination::Code(code) => code.clamp(0, 255),
        crate::process_termination::ProcessTermination::Signal(_) => 1,
    };
    if status.and_then(|status| status.code()) != Some(expected_gate_code) {
        return Err("process gate failed after the principal exited; reports retained".into());
    }
    Ok(match termination {
        crate::process_termination::ProcessTermination::Code(code) => code.clamp(0, 255) as u8,
        crate::process_termination::ProcessTermination::Signal(signal) => {
            (128 + signal).min(255) as u8
        }
    })
}

#[cfg(target_os = "linux")]
struct AttachedRoot {
    identity: crate::measurements::ProcessIdentity,
    fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl AttachedRoot {
    #[allow(unsafe_code)] // pidfd_open returns a new descriptor owned by this process.
    fn open(pid: u32) -> Result<Self, String> {
        use std::os::fd::FromRawFd;
        let identity = crate::measurements::ProcessIdentity::read(pid)
            .ok_or_else(|| format!("PID {pid} is not a live process"))?;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(format!(
                "cannot open a process descriptor for PID {pid} (a process leader and Linux pidfd support are required): {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
        if !identity.matches() {
            return Err(format!("PID {pid} exited or changed during attachment"));
        }
        Ok(Self { identity, fd })
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // poll borrows the initialized descriptor array for this call.
fn attached_roots_alive(roots: &[AttachedRoot]) -> Result<bool, String> {
    use std::os::fd::AsRawFd;
    let mut descriptors = roots
        .iter()
        .map(|root| libc::pollfd {
            fd: root.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect::<Vec<_>>();
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as libc::nfds_t,
            0,
        )
    };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(true);
        }
        return Err(format!(
            "cannot check attached process descriptors: {error}"
        ));
    }
    if descriptors
        .iter()
        .any(|fd| fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0)
    {
        return Err("attached process descriptor became invalid".into());
    }
    Ok(descriptors
        .iter()
        .any(|fd| fd.revents & (libc::POLLIN | libc::POLLHUP) == 0))
}

#[cfg(target_os = "linux")]
fn attach(mut options: Options, pids: Vec<u32>) -> Result<u8, String> {
    use crate::collectors::LifecycleEvent;
    use crate::measurements::ProcessIdentity;
    use std::os::unix::fs::DirBuilderExt;

    let _interruption = crate::interruption::Guard::install();
    let roots = pids
        .into_iter()
        .map(AttachedRoot::open)
        .collect::<Result<Vec<_>, _>>()?;
    let identities = roots
        .iter()
        .map(|root| root.identity)
        .collect::<Vec<ProcessIdentity>>();
    for root in &identities {
        let mut ancestor = root.parent();
        while let Some(parent) = ancestor {
            if identities.contains(&parent) {
                return Err(format!(
                    "PID {} is already a descendant of requested PID {}; omit the descendant to avoid duplicate observations",
                    root.pid, parent.pid
                ));
            }
            ancestor = parent.parent();
        }
    }
    let available = capabilities(&options.project, &options.collector_options);
    if options.collectors.is_empty() {
        options.collectors = available
            .iter()
            .filter(|item| item.ready)
            .map(|item| item.name.to_owned())
            .collect();
    }
    if options.collectors.is_empty() {
        return Err("no collector prerequisites are available; run `clog check`".into());
    }
    for name in &options.collectors {
        let capability = available
            .iter()
            .find(|item| item.name == name)
            .expect("validated collector");
        if !capability.ready {
            return Err(format!("{name} unavailable: {}", capability.explanation));
        }
    }
    let (project, config) =
        crate::project::load(&options.project).map_err(|error| error.to_string())?;
    let tools = crate::project::resolve(&project, &config.tools_dir);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&options.output)
        .map_err(|error| {
            format!(
                "cannot create output directory {}: {error}",
                options.output.display()
            )
        })?;
    let output = fs::canonicalize(&options.output).map_err(|error| error.to_string())?;
    let mut sessions = Vec::new();
    let startup = (|| -> Result<(), String> {
        for (root, pinned) in identities.iter().zip(&roots) {
            if crate::interruption::requested() {
                return Err("attachment interrupted during startup".into());
            }
            if !attached_roots_alive(std::slice::from_ref(pinned))? {
                return Err(format!("PID {} exited during attachment", root.pid));
            }
            if !root.matches() {
                return Err(format!("PID {} exited during attachment", root.pid));
            }
            let directory = output.join(format!("pid-{}", root.pid));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|error| error.to_string())?;
            let measurements = directory.join("measurements");
            let mut session =
                crate::measurements::Session::start_with_resolved_collectors_and_parent(
                    &project,
                    &measurements,
                    &options.collectors,
                    &options.collectors,
                    Some(&tools),
                    None,
                    false,
                    true,
                    options.collector_options,
                )?;
            session.event(LifecycleEvent::RunStarted)?;
            session.event(LifecycleEvent::MeasurementsReady)?;
            session.event(LifecycleEvent::AgentSpawn)?;
            sessions.push((directory, measurements, session));
            let session = &mut sessions.last_mut().expect("session just inserted").2;
            crate::measurements::write_json(&session.dir.join("measurement-target.json"), root)?;
            crate::measurements::write_json(
                &session.dir.join("live-attach.json"),
                &serde_json::json!({"schema_version":1,"root":root,"complete":false}),
            )?;
            session.verify_apparmor_existing(root.pid)?;
            session.event(LifecycleEvent::AgentStarted)?;
            session.attach_existing(*root)?;
            if !attached_roots_alive(std::slice::from_ref(pinned))? {
                return Err(format!(
                    "PID {} exited during collector startup; capture cannot be tied to the pinned process",
                    root.pid
                ));
            }
            session.event(LifecycleEvent::AgentExecuteBegin)?;
        }
        Ok(())
    })();
    if startup.is_ok() {
        eprintln!(
            "clog: attached to {} process roots; existing process trees are sampled at attachment and may race with process creation",
            identities.len()
        );
    }
    let mut failure = startup.err();
    while failure.is_none() && !crate::interruption::requested() {
        match attached_roots_alive(&roots) {
            Ok(false) => break,
            Ok(true) => {}
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
        for (_, _, session) in &mut sessions {
            if let Err(error) = session.check_collector_health() {
                failure = Some(error);
                break;
            }
        }
        if failure.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let interrupted = crate::interruption::requested();
    let stop_request_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis());
    for (_, _, session) in &sessions {
        session.request_standalone_stop();
    }
    let mut errors = Vec::new();
    for (index, (directory, measurements, mut session)) in sessions.into_iter().enumerate() {
        let stop_reason = if interrupted {
            "interrupted"
        } else if failure.is_some() {
            "error"
        } else {
            "last-requested-root-exited"
        };
        let errors_before = errors.len();
        for event in [
            LifecycleEvent::AgentExecuteEnd,
            LifecycleEvent::AgentExited,
            LifecycleEvent::RunFinishing,
        ] {
            if let Err(error) = session.event(event) {
                errors.push(error);
            }
        }
        if let Err(error) = session.finish_standalone() {
            errors.push(error);
        }
        for collector in &options.collectors {
            if let Err(error) = render_report(
                &measurements,
                &directory,
                collector,
                Some(
                    "Attached to an already-running process; activity before attachment and processes racing the initial snapshot may be missing, including later descendants of missed tasks. Unmatched hook returns are not counted in live-attach mode, so zero unmatched entries does not establish correlation integrity.",
                ),
            ) {
                errors.push(format!("{collector} report: {error}"));
            }
        }
        if let Err(error) = crate::measurements::write_json(
            &directory.join("attach-session.json"),
            &serde_json::json!({
                "schema_version": 1,
                "root": identities[index],
                "stop_reason": stop_reason,
                "stop_request_unix_ms": stop_request_unix_ms,
                "stop_request_semantics": "before asynchronous per-collector stop requests; not a capture cutoff",
                "error": failure,
                "settlement_status": if errors.len() == errors_before { "completed" } else { "failed" },
                "settlement_errors": &errors[errors_before..],
                "initial_tree_snapshot_complete": false,
                "unmatched_hook_return_accounting_qualified": false,
                "targets_signalled": false
            }),
        ) {
            errors.push(format!("cannot write attach session metadata: {error}"));
        }
    }
    eprintln!("clog: reports written to {}", output.display());
    if let Some(error) = failure {
        errors.push(error);
    }
    if !errors.is_empty() {
        return Err(format!(
            "{}; evidence retained in {}",
            errors.join("; "),
            output.display()
        ));
    }
    Ok(if interrupted { 130 } else { 0 })
}

fn visit_events(
    measurements: &Path,
    collector: &str,
    analysis: &serde_json::Value,
    mut visit: impl FnMut(&serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    crate::collectors::find(collector)
        .ok_or_else(|| format!("unsupported standalone collector: {collector}"))?
        .standalone_events(measurements, analysis, &mut visit)
}

#[derive(Default)]
struct Counts {
    events: u64,
    kinds: BTreeMap<String, u64>,
    classes: BTreeMap<String, u64>,
}

fn actor(event: &serde_json::Value) -> Option<(u64, u64)> {
    let pid = event["actor"]["pid"].as_u64().filter(|pid| *pid != 0)?;
    let start = event["actor"]["process_start_boottime_ns"]
        .as_u64()
        .filter(|start| *start != 0)?;
    Some((pid, start))
}

fn render_report(
    measurements: &Path,
    output: &Path,
    collector: &str,
    incomplete_reason: Option<&str>,
) -> Result<(), String> {
    let adapter = crate::collectors::find(collector)
        .ok_or_else(|| format!("unsupported standalone collector: {collector}"))?;
    let text = crate::compare::read_collector_evidence(
        measurements,
        &format!("{collector}-analysis.json"),
        16 * 1024 * 1024,
    )?;
    let analysis: serde_json::Value =
        serde_json::from_slice(&text).map_err(|error| error.to_string())?;
    if analysis["collector"] != collector
        || matches!(
            analysis["status"].as_str(),
            Some("failed" | "unavailable") | None
        )
    {
        return Err(format!("{collector} analysis is unavailable"));
    }
    let mut counts = BTreeMap::<(u64, u64), Counts>::new();
    let unsorted = output.join(format!(".{collector}-events.unsorted"));
    let sorted = output.join(format!(".{collector}-events.sorted"));
    let mut spool = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&unsorted)
            .map_err(|error| error.to_string())?,
    );
    let mut previous_id = 0;
    visit_events(measurements, collector, &analysis, |event| {
        let process = actor(event).ok_or("process generation unavailable in collector event")?;
        let id = event["id"].as_u64().ok_or("event sequence unavailable")?;
        if id <= previous_id {
            return Err("event sequence is duplicated or out of order".into());
        }
        previous_id = id;
        let timestamp = event["entry_kernel_ns"]
            .as_u64()
            .ok_or("event timestamp unavailable")?;
        let count = counts.entry(process).or_default();
        count.events += 1;
        let (kind, class) = adapter.standalone_labels(event);
        *count.kinds.entry(kind.into()).or_default() += 1;
        *count.classes.entry(class.into()).or_default() += 1;
        let (pid, start) = process;
        let encoded = serde_json::to_string(event).map_err(|error| error.to_string())?;
        writeln!(
            spool,
            "{pid:020}\t{start:020}\t{timestamp:020}\t{id:020}\t{encoded}"
        )
        .map_err(|error| error.to_string())?;
        Ok(())
    })?;
    spool.flush().map_err(|error| error.to_string())?;
    drop(spool);
    let sorted_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&sorted)
        .map_err(|error| error.to_string())?;
    let status = std::process::Command::new("/usr/bin/sort")
        .env("LC_ALL", "C")
        .arg("--temporary-directory")
        .arg(output)
        .arg(&unsorted)
        .stdout(sorted_file)
        .status()
        .map_err(|error| format!("cannot sort captured events: {error}"))?;
    if !status.success() {
        return Err("sorting captured events failed; intermediate evidence retained".into());
    }
    let path = output.join(format!("{collector}.html"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| error.to_string())?;
    let mut file = BufWriter::new(file);
    let coverage =
        serde_json::to_string_pretty(&analysis["coverage"]).map_err(|error| error.to_string())?;
    let status = analysis["status"].as_str().unwrap_or("unavailable");
    write!(
        file,
        "{}<main class=\"shell\"><h1>{} process observations</h1>",
        crate::compare::HTML_HEAD,
        crate::compare::escape(collector)
    )
    .map_err(|error| error.to_string())?;
    if let Some(reason) = incomplete_reason {
        write!(
            file,
            "<p><strong>INCOMPLETE EXECUTION:</strong> {}</p>",
            crate::compare::escape(reason)
        )
        .map_err(|error| error.to_string())?;
    }
    write!(file, "<p>Captured events only. Shutdown completeness is unproven; observations do not establish policy decisions or syscall outcomes.</p><h2>Coverage</h2><p>Analysis status: {}</p><pre>{}</pre>", crate::compare::escape(status), crate::compare::escape(&coverage)).map_err(|error| error.to_string())?;
    let mut lines =
        BufReader::new(std::fs::File::open(&sorted).map_err(|error| error.to_string())?).lines();
    for (process, count) in counts {
        let (pid, start) = process;
        let label = format!("Process {pid}, start boottime {start} ns");
        write!(
            file,
            "<section><h2>{label}</h2><p>{} captured events</p><h3>Event types</h3><ul>",
            count.events
        )
        .map_err(|error| error.to_string())?;
        for (name, count) in count.kinds {
            write!(file, "<li>{}: {count}</li>", crate::compare::escape(&name))
                .map_err(|error| error.to_string())?;
        }
        write!(file, "</ul><h3>Classifications</h3><ul>").map_err(|error| error.to_string())?;
        for (name, count) in count.classes {
            write!(file, "<li>{}: {count}</li>", crate::compare::escape(&name))
                .map_err(|error| error.to_string())?;
        }
        write!(file, "</ul><div class=\"table-wrap\"><table><thead><tr><th>Entry time (kernel ns)</th><th>Event</th><th>Class</th><th>Details</th></tr></thead><tbody>").map_err(|error| error.to_string())?;
        for _ in 0..count.events {
            let line = lines
                .next()
                .ok_or("sorted events ended early")?
                .map_err(|error| error.to_string())?;
            let encoded = line.splitn(5, '\t').nth(4).ok_or("invalid sorted event")?;
            let event: serde_json::Value =
                serde_json::from_str(encoded).map_err(|error| error.to_string())?;
            if actor(&event) != Some(process) {
                return Err("sorted event process identity mismatch".into());
            }
            let detail = serde_json::to_string(&event).map_err(|error| error.to_string())?;
            let (kind, class) = adapter.standalone_labels(&event);
            write!(
                file,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>",
                event["entry_kernel_ns"],
                crate::compare::escape(kind),
                crate::compare::escape(class),
                crate::compare::escape(&detail)
            )
            .map_err(|error| error.to_string())?;
        }
        write!(file, "</tbody></table></div></section>").map_err(|error| error.to_string())?;
    }
    if lines.next().is_some() {
        return Err("unexpected trailing sorted events".into());
    }
    write!(file, "</main></body></html>").map_err(|error| error.to_string())?;
    file.flush().map_err(|error| error.to_string())?;
    fs::remove_file(unsorted).map_err(|error| error.to_string())?;
    fs::remove_file(sorted).map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    fn parser_rejects_unknown_and_duplicate_collectors() {
        let args = |items: &[&str]| items.iter().map(OsString::from).collect();
        assert!(parse(args(&["run", "--collector", "unknown", "--", "true"])).is_err());
        assert!(
            parse(args(&[
                "run",
                "--collector",
                "apparmor",
                "--collector",
                "apparmor",
                "--",
                "true"
            ]))
            .is_err()
        );
        assert!(parse(args(&["run", "--collector", "landlock", "--", "true"])).is_ok());
    }

    #[test]
    fn attach_parser_requires_distinct_positive_pids() {
        let args = |items: &[&str]| items.iter().map(OsString::from).collect();
        assert!(parse(args(&["attach"])).is_err());
        assert!(parse(args(&["attach", "0"])).is_err());
        assert!(parse(args(&["attach", "17", "17"])).is_err());
        assert!(parse(args(&["attach", "--apparmor-complain", "17"])).is_err());
        assert!(
            matches!(parse(args(&["attach", "17", "18"])), Ok(Request::Attach(_, pids)) if pids == [17, 18])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attach_waits_for_the_last_pinned_root() {
        let mut first = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut second = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let roots = [
            AttachedRoot::open(first.id()).unwrap(),
            AttachedRoot::open(second.id()).unwrap(),
        ];
        assert!(attached_roots_alive(&roots).unwrap());
        first.kill().unwrap();
        first.wait().unwrap();
        assert!(attached_roots_alive(&roots).unwrap());
        second.kill().unwrap();
        second.wait().unwrap();
        assert!(!attached_roots_alive(&roots).unwrap());
    }

    #[test]
    fn report_rejects_pages_without_matching_raw_evidence() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-report-").unwrap();
        let measurements = root.join("measurements");
        let output = root.join("output");
        fs::create_dir(&measurements).unwrap();
        fs::create_dir(&output).unwrap();
        let pages = measurements.join("apparmor-event-details");
        fs::create_dir(&pages).unwrap();
        let event = |id, pid, tid, process_start, timestamp, hook| {
            json!({
                "id": id, "hook_id": 1, "hook": hook,
                "actor": {"pid": pid, "tid": tid, "process_start_boottime_ns": process_start},
                "entry_kernel_ns": timestamp,
            })
        };
        let document = json!({"schema_version":1,"events":[
            event(1, 7, 7, 100, 30, "<hook>"),
            event(2, 7, 8, 100, 20, "thread"),
            event(3, 7, 7, 200, 10, "reused")
        ]});
        let text = serde_json::to_string(&document).unwrap();
        fs::write(pages.join("page-00001.json"), &text).unwrap();
        let analysis = json!({"collector":"apparmor","status":"attached-symbol-observations",
            "coverage":{"shutdown":"unproven"},
            "complete_event_details":{"schema_version":1,"directory":"apparmor-event-details",
                "pages":[{"file":"page-00001.json","count":3,"sha256":format!("{:x}", Sha256::digest(text.as_bytes()))}],
                "events":3,"detail_bytes":text.len()}});
        fs::write(
            measurements.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        assert!(
            render_report(
                &measurements,
                &output,
                "apparmor",
                Some("test <incomplete>"),
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
