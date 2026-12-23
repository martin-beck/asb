//! Standalone process-tree collector logging.
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "Usage: clog check [--project-dir DIR] [--apparmor-complain]\n       clog run [--project-dir DIR] [--output DIR] [--collector NAME]... [--apparmor-complain] -- PROGRAM [ARG]...\n\nRuns use available Landlock and AppArmor collectors by default. AppArmor observes the existing profile unless --apparmor-complain explicitly requests a transition. The selected ASB project must have collector tools installed.\n";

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
}

fn parse(args: Vec<OsString>) -> Result<Request, String> {
    let mut args = args.into_iter();
    let check = match args.next().as_deref().and_then(|value| value.to_str()) {
        Some("--help" | "-h") | None => return Ok(Request::Help),
        Some("run") => false,
        Some("check") => true,
        _ => return Err("expected `check`, `run` or `--help`".into()),
    };
    let mut project = std::env::current_dir().map_err(|error| error.to_string())?;
    let mut output = PathBuf::from("clog-results");
    let mut collectors = Vec::new();
    let mut command = None;
    let mut collector_options = crate::collectors::StandaloneOptions::default();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Request::Help),
            Some("--") if !check => {
                command = Some(args.collect::<Vec<_>>());
                break;
            }
            Some("--project-dir") => {
                project = args
                    .next()
                    .ok_or("--project-dir requires a directory")?
                    .into();
            }
            Some("--apparmor-complain") => {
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
            _ => return Err(format!("unexpected option: {}", arg.to_string_lossy())),
        }
    }
    if check {
        return Ok(Request::Check(project, collector_options));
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
        "{:<24} {:<12} Description / enablement",
        "Feature", "Host status"
    );
    println!(
        "{:<24} {:<12} Standalone command and descendant observation",
        "Process capture",
        if cfg!(target_os = "linux") {
            "supported"
        } else {
            "unavailable"
        }
    );
    println!(
        "{:<24} {:<12} Per-collector HTML and retained machine-readable captures",
        "Reports", "supported"
    );
    for capability in capabilities(project, options) {
        println!(
            "{:<24} {:<12} {}",
            capability.name,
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
    write!(file, "<p>Captured events only. Shutdown completeness is unproven; observations do not establish policy decisions or syscall outcomes.</p><h2>Coverage: recorded, not independently verified</h2><p>Analysis status: {}</p><pre>{}</pre>", crate::compare::escape(status), crate::compare::escape(&coverage)).map_err(|error| error.to_string())?;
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
    fn report_groups_threads_sorts_events_and_escapes_details() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-report-").unwrap();
        let measurements = root.join("measurements");
        let output = root.join("output");
        fs::create_dir(&measurements).unwrap();
        fs::create_dir(&output).unwrap();
        let frame = |kind: u16, sequence: u64, body: &[u8]| {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&0x4153_4c4cu32.to_le_bytes());
            bytes.extend_from_slice(&6u16.to_le_bytes());
            bytes.extend_from_slice(&kind.to_le_bytes());
            bytes.extend_from_slice(&(32u32 + body.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&sequence.to_le_bytes());
            bytes.extend_from_slice(&1u64.to_le_bytes());
            bytes.extend_from_slice(body);
            bytes
        };
        let mut raw = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            raw.extend(frame(4, u64::from(id) + 2, &receipt));
        }
        for (index, (tid, process_start, timestamp)) in
            [(7u32, 100u64, 30u64), (8, 100, 20), (7, 200, 10)]
                .into_iter()
                .enumerate()
        {
            let mut body = [0u8; 96];
            body[0..2].copy_from_slice(&1u16.to_le_bytes());
            body[4..8].copy_from_slice(&7u32.to_le_bytes());
            body[8..12].copy_from_slice(&tid.to_le_bytes());
            body[16..24].copy_from_slice(&1u64.to_le_bytes());
            body[24..32].copy_from_slice(&timestamp.to_le_bytes());
            body[32..40].copy_from_slice(&(timestamp + 1).to_le_bytes());
            body[80..88].copy_from_slice(&process_start.to_le_bytes());
            body[88..96].copy_from_slice(&process_start.to_le_bytes());
            raw.extend(frame(2, 84 + index as u64, &body));
        }
        raw.extend(frame(3, 87, &[0; 48]));
        fs::write(measurements.join("apparmor.stdout"), &raw).unwrap();
        let manifest =
            crate::collectors::adapters::apparmor::publish_test_details(&measurements, &raw);
        let analysis = json!({"collector":"apparmor","status":"attached-symbol-observations",
            "coverage":{"shutdown":"<forged-shutdown>","profile_scope":"<forged-existing>","extra_claim":"<forged-added>","lineage_receipt_version":1,"lineage_root_identity_v1":null},
            "complete_event_details":manifest});
        fs::write(
            measurements.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        render_report(
            &measurements,
            &output,
            "apparmor",
            Some("test <incomplete>"),
        )
        .unwrap();
        let html = fs::read_to_string(output.join("apparmor.html")).unwrap();
        assert_eq!(html.matches("Process 7, start boottime").count(), 2);
        assert!(html.contains("2 captured events"));
        assert!(html.contains("Coverage: recorded, not independently verified"));
        assert!(html.contains("&lt;forged-shutdown&gt;"));
        assert!(html.contains("&lt;forged-existing&gt;"));
        assert!(html.contains("&lt;forged-added&gt;"));
        assert!(html.find("<td>20</td>").unwrap() < html.find("<td>30</td>").unwrap());
        assert!(html.contains("unproven"));
        assert!(html.contains("INCOMPLETE EXECUTION"));
        assert!(html.contains("test &lt;incomplete&gt;"));
        fs::remove_dir_all(root).unwrap();
    }
}
