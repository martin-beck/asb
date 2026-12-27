//! Standalone process-tree collector logging.
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sha2::{Digest, Sha256};

const HELP: &str = "Usage: clog check [--project-dir DIR] [--collector NAME]... [--json] [--probe-output NEWDIR] [--apparmor-complain]\n       clog setup [--project-dir DIR] [--collector NAME]... [--json | --apply --yes] [--apparmor-complain]\n       clog run [--project-dir DIR] [--output DIR] [--collector NAME]... [--apparmor-complain] -- PROGRAM [ARG]...\n       clog attach [--project-dir DIR] [--output DIR] [--collector NAME]... PID...\n\nSetup previews suggested actions; --apply --yes installs supported helpers into the configured tools directory. Other host changes remain manual. Runs use available standalone collectors by default. AppArmor observes the existing profile unless --apparmor-complain explicitly requests a transition. The selected ASB project must have collector tools installed.\n";

struct Options {
    project: PathBuf,
    project_explicit: bool,
    output: PathBuf,
    collectors: Vec<String>,
    command: Vec<OsString>,
    collector_options: crate::collectors::StandaloneOptions,
}

#[cfg(target_os = "linux")]
struct SupervisorControl {
    expected: crate::measurements::ProcessIdentity,
    stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    marker: Option<std::os::fd::OwnedFd>,
}

#[cfg(target_os = "linux")]
fn supervisor_ready(control: &SupervisorControl, writer: &mut impl Write) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    if control.stopped.load(Ordering::Acquire) {
        return Err("supervisor control closed before readiness".into());
    }
    let mut readiness = serde_json::json!({
        "schema_version": 1,
        "status": "ready",
        "pid": control.expected.pid,
        "start_time_ticks": control.expected.start_time_ticks,
        "collectors": ["apparmor", "landlock"],
        "scope": "live-attach-unqualified"
    });
    if control.marker.is_some() {
        readiness["marker_observer"] = serde_json::json!("attached-unqualified");
    }
    serde_json::to_writer(&mut *writer, &readiness).map_err(|error| error.to_string())?;
    writer
        .write_all(b"\n")
        .and_then(|()| writer.flush())
        .map_err(|error| format!("cannot send supervisor collector readiness: {error}"))
}

#[cfg(target_os = "linux")]
fn supervisor_options(
    args: &[OsString],
) -> Result<(Options, crate::measurements::ProcessIdentity), String> {
    if args.len() != 4 && (args.len() != 5 || args[4] != "--marker-channel") {
        return Err("expected project directory, new output directory, PID and start ticks".into());
    }
    let project = PathBuf::from(&args[0]);
    let output = PathBuf::from(&args[1]);
    if !project.is_absolute() || !output.is_absolute() {
        return Err("project and output directories must be absolute".into());
    }
    let pid = args[2]
        .to_str()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|pid| *pid > 1)
        .ok_or("invalid supervisor PID")?;
    let start_time_ticks = args[3]
        .to_str()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|ticks| *ticks > 0)
        .ok_or("invalid supervisor start ticks")?;
    Ok((
        Options {
            project,
            project_explicit: true,
            output,
            collectors: vec!["apparmor".into(), "landlock".into()],
            command: Vec::new(),
            collector_options: crate::collectors::StandaloneOptions {
                attach: true,
                scoped_sudo: true,
                ..Default::default()
            },
        },
        crate::measurements::ProcessIdentity {
            pid,
            start_time_ticks,
        },
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn supervisor_entry(args: &[OsString]) -> ExitCode {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let result = (|| -> Result<u8, String> {
        let (options, expected) = supervisor_options(args)?;
        let marker = if args.len() == 5 {
            use std::os::fd::AsFd;
            let input = std::io::stdin();
            Some(
                crate::measurements::marker_descriptor::receive(input.as_fd()).map_err(
                    |error| format!("cannot receive supervisor marker descriptor: {error}"),
                )?,
            )
        } else {
            None
        };
        let stopped = Arc::new(AtomicBool::new(false));
        let watcher = Arc::clone(&stopped);
        std::thread::spawn(move || {
            // The marker socket carries an explicit stop byte; the legacy pipe
            // still stops on EOF. Either wakes this watcher exactly once.
            let _ = std::io::stdin().read(&mut [0u8; 1]);
            watcher.store(true, Ordering::Release);
        });
        attach(
            options,
            vec![expected.pid],
            Some(SupervisorControl {
                expected,
                stopped,
                marker,
            }),
        )
    })();
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("ASB supervisor collector: {error}");
            ExitCode::from(1)
        }
    }
}

enum Request {
    Help,
    Check(CheckOptions),
    Setup(CheckOptions),
    Run(Options),
    Attach(Options, Vec<u32>),
}

struct CheckOptions {
    project: PathBuf,
    project_explicit: bool,
    collectors: Vec<String>,
    collector_options: crate::collectors::StandaloneOptions,
    json: bool,
    apply: bool,
    probe_output: Option<PathBuf>,
}

fn parse(args: Vec<OsString>) -> Result<Request, String> {
    let mut args = args.into_iter();
    let mode = match args.next().as_deref().and_then(|value| value.to_str()) {
        Some("--help" | "-h") | None => return Ok(Request::Help),
        Some("run") => "run",
        Some("check") => "check",
        Some("setup") => "setup",
        Some("attach") => "attach",
        _ => return Err("expected `check`, `setup`, `run`, `attach` or `--help`".into()),
    };
    let check = mode == "check" || mode == "setup";
    let setup = mode == "setup";
    let attach = mode == "attach";
    let mut project = std::env::current_dir().map_err(|error| error.to_string())?;
    let mut project_explicit = false;
    let mut output = PathBuf::from("clog-results");
    let mut collectors = Vec::new();
    let mut command = None;
    let mut json = false;
    let mut apply = false;
    let mut yes = false;
    let mut probe_output = None;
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
                if project_explicit {
                    return Err("duplicate --project-dir".into());
                }
                project = args
                    .next()
                    .ok_or("--project-dir requires a directory")?
                    .into();
                project_explicit = true;
            }
            Some("--json") if check && !json => json = true,
            Some("--apply") if setup && !apply => apply = true,
            Some("--yes") if setup && !yes => yes = true,
            Some("--probe-output") if mode == "check" && probe_output.is_none() => {
                probe_output = Some(
                    args.next()
                        .ok_or("--probe-output requires a new directory")?
                        .into(),
                );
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
            Some("--collector") => {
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
    collector_options.scoped_sudo = true;
    if check {
        collector_options.probe = probe_output.is_some();
        if apply != yes {
            return Err("setup requires both --apply and --yes to make changes".into());
        }
        if apply && json {
            return Err("--json is available for setup preview only".into());
        }
        if probe_output.is_some() && collector_options.apparmor_complain {
            return Err(
                "attachment probes never change AppArmor profiles; omit --apparmor-complain".into(),
            );
        }
        if collector_options.apparmor_complain
            && !collectors.is_empty()
            && !collectors.iter().any(|name| name == "apparmor")
        {
            return Err("--apparmor-complain requires the AppArmor collector".into());
        }
        let options = CheckOptions {
            project,
            project_explicit,
            collectors,
            collector_options,
            json,
            apply,
            probe_output,
        };
        return Ok(if setup {
            Request::Setup(options)
        } else {
            Request::Check(options)
        });
    }
    if attach {
        if pids.is_empty() {
            return Err("attach requires at least one PID".into());
        }
        return Ok(Request::Attach(
            Options {
                project,
                project_explicit,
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
        project_explicit,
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
        Ok(Request::Check(options)) => {
            let _guard = options
                .probe_output
                .as_ref()
                .map(|_| crate::interruption::Guard::install());
            match check(&options, false) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("clog: {error}");
                    ExitCode::from(if crate::interruption::requested() {
                        130
                    } else {
                        1
                    })
                }
            }
        }
        Ok(Request::Setup(options)) => match check(&options, true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("clog: {error}");
                ExitCode::from(1)
            }
        },
        Ok(Request::Run(options)) => match run(options) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("clog: {error}");
                ExitCode::from(1)
            }
        },
        Ok(Request::Attach(options, pids)) => match attach(options, pids, None) {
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

#[derive(serde::Serialize)]
struct Capability {
    name: &'static str,
    ready: bool,
    explanation: String,
}

fn select_collectors(
    requested: &[String],
    available: &[Capability],
) -> Result<Vec<String>, String> {
    if requested.is_empty() {
        let selected = available
            .iter()
            .filter_map(|capability| {
                if capability.ready {
                    Some(capability.name.to_owned())
                } else {
                    eprintln!(
                        "clog: {} unavailable: {}",
                        capability.name, capability.explanation
                    );
                    None
                }
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            return Err("no collector prerequisites are available; run `clog check`".into());
        }
        Ok(selected)
    } else {
        for name in requested {
            let capability = available
                .iter()
                .find(|item| item.name == name)
                .expect("validated collector");
            if !capability.ready {
                return Err(format!("{name} unavailable: {}", capability.explanation));
            }
        }
        Ok(requested.to_vec())
    }
}

fn selection_error(error: String, requested: &[String]) -> String {
    if requested.is_empty() {
        error
    } else {
        let flags = requested
            .iter()
            .map(|name| format!(" --collector {name}"))
            .collect::<String>();
        format!("{error}; run `clog check{flags}` with the same project and collector options")
    }
}

fn write_selection_receipt(
    output: &Path,
    mode: &str,
    automatic: bool,
    selected: &[String],
    available: &[Capability],
) -> Result<(), String> {
    let receipt = serde_json::json!({
        "schema_version": 1,
        "mode": mode,
        "automatic": automatic,
        "selected": selected,
        "prerequisites": available,
        "qualification": "Selection records prerequisite observations, not successful attachment, complete coverage, or absence of event loss. Explicitly selected collectors remain required at startup."
    });
    let data = serde_json::to_vec_pretty(&receipt).map_err(|error| error.to_string())?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(output.join("collector-selection.json"))
        .and_then(|mut file| file.write_all(&data))
        .map_err(|error| format!("cannot write collector selection receipt in {}; a partial receipt may remain: {error}", output.display()))
}

fn resolve_project(
    project: &Path,
    explicit: bool,
) -> Result<(PathBuf, crate::project::ProjectConfig), crate::Error> {
    if explicit {
        crate::project::require_project_directory(project)
    } else {
        crate::project::require_initialized(project)
    }
}

fn capabilities(
    project: &Path,
    explicit: bool,
    options: &crate::collectors::StandaloneOptions,
) -> Vec<Capability> {
    let tools = resolve_project(project, explicit)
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

#[derive(serde::Serialize)]
struct CheckReport {
    schema_version: u32,
    kind: &'static str,
    project: ProjectCheck,
    features: Vec<AppFeature>,
    collectors: Vec<CollectorCheck>,
    qualification: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_effects: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_output: Option<PathBuf>,
}

#[derive(serde::Serialize)]
struct AppFeature {
    name: &'static str,
    supported: bool,
    available: Option<bool>,
    description: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<String>,
}

#[derive(serde::Serialize)]
struct ProjectCheck {
    initialized: bool,
    root: Option<PathBuf>,
    tools_directory: Option<PathBuf>,
    error: Option<String>,
}

#[derive(serde::Serialize)]
struct CollectorCheck {
    id: &'static str,
    description: &'static str,
    ready: Option<bool>,
    readiness: &'static str,
    explanation: String,
    features: Vec<FeatureCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    qualifications: Vec<QualificationCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<ProbeCheck>,
    #[serde(skip)]
    probe_prerequisites_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    readiness_qualification: Option<&'static str>,
}

#[derive(serde::Serialize)]
struct QualificationCheck {
    name: &'static str,
    observation: String,
}

impl CollectorCheck {
    fn record_probe(&mut self, probe: ProbeCheck) {
        self.probe = Some(probe);
    }
}

#[derive(serde::Serialize)]
struct ProbeCheck {
    status: &'static str,
    detail: String,
    evidence_directory: Option<PathBuf>,
}

#[derive(serde::Serialize)]
struct FeatureCheck {
    name: &'static str,
    description: &'static str,
    available: Option<bool>,
    status: &'static str,
    reason: Option<String>,
    remediation: Option<RemediationCheck>,
}

#[derive(serde::Serialize)]
struct RemediationCheck {
    description: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<String>,
    command: Option<Vec<&'static str>>,
    working_directory: Option<PathBuf>,
    requires_privilege: bool,
    persistent: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    advice: Vec<AdviceCheck>,
    #[serde(skip)]
    action: Option<crate::collectors::StandaloneSetupAction>,
}

#[derive(serde::Serialize)]
struct AdviceCheck {
    description: &'static str,
    command: Vec<String>,
    requires_privilege: bool,
    persistent: bool,
}

impl RemediationCheck {
    fn observation_text(&self) -> Option<String> {
        self.observation
            .as_ref()
            .map(|value| value.replace('\n', " "))
    }
}

fn readiness_state(
    prerequisite_error: Option<&str>,
    has_unavailable: bool,
    has_unknown: bool,
) -> (Option<bool>, &'static str) {
    if has_unavailable || prerequisite_error.is_some_and(|error| !error.starts_with("unknown: ")) {
        (Some(false), "unavailable")
    } else if has_unknown || prerequisite_error.is_some() {
        (None, "unknown")
    } else {
        (Some(true), "ready")
    }
}

fn check_report(options: &CheckOptions, setup: bool) -> Result<CheckReport, String> {
    let project = resolve_project(&options.project, options.project_explicit);
    let (project_check, tools) = match project {
        Ok((root, config)) => {
            let tools = crate::project::resolve(&root, &config.tools_dir);
            (
                ProjectCheck {
                    initialized: true,
                    root: Some(root),
                    tools_directory: Some(tools.clone()),
                    error: None,
                },
                Some(tools),
            )
        }
        Err(error) => (
            ProjectCheck {
                initialized: false,
                root: None,
                tools_directory: None,
                error: Some(error.to_string()),
            },
            None,
        ),
    };
    if options.json
        && project_check
            .root
            .as_ref()
            .is_some_and(|root| root.to_str().is_none())
    {
        return Err("cannot serialize check result: project paths must be UTF-8".into());
    }
    let collectors = crate::collectors::all()
        .iter()
        .filter(|adapter| adapter.supports_standalone())
        .filter(|adapter| {
            options.collectors.is_empty()
                || options.collectors.iter().any(|id| id == adapter.id())
        })
        .map(|adapter| {
            if options.probe_output.is_some() && crate::interruption::requested() {
                return Err("attachment probe interrupted during diagnostics".to_owned());
            }
            let result = adapter
                .standalone_diagnostic_check(tools.as_deref(), &options.collector_options)
                .unwrap_or_else(|| {
                    Err("collector does not implement a standalone readiness check".into())
                });
            let probe_prerequisites_ready = result.is_ok();
            let (ready, explanation) = match result {
                Ok(()) => (true, "basic prerequisites found; helper authorization and hook attachment are verified at startup".to_owned()),
                Err(reason) => (false, reason),
            };
            let features: Vec<FeatureCheck> = adapter
                .standalone_features(tools.as_deref(), &options.collector_options, project_check.root.as_deref())
                .into_iter()
                .map(|feature| {
                    if options.probe_output.is_some() && crate::interruption::requested() {
                        return Err("attachment probe interrupted during diagnostics".to_owned());
                    }
                    let reason = feature.result.err();
                    let deferred_privilege = reason.as_deref() == Some(crate::collectors::PROBE_PRIVILEGE_DEFERRED);
                    let unknown = deferred_privilege || reason.as_deref().is_some_and(|reason| reason.starts_with("unknown: "));
                    let remediation = if reason.is_some() {
                        feature.remediation.map(|action| RemediationCheck {
                            description: action.description,
                            observation: action.observation,
                            working_directory: action.action.and(project_check.root.clone()),
                            command: action.action.map(|action| action.command()),
                            requires_privilege: action.requires_privilege,
                            persistent: action.persistent,
                            advice: action.advice.into_iter().map(|advice| AdviceCheck {
                                description: advice.description,
                                command: advice.command,
                                requires_privilege: advice.requires_privilege,
                                persistent: advice.persistent,
                            }).collect(),
                            action: action.action,
                        })
                    } else {
                        None
                    };
                    Ok(FeatureCheck {
                        name: feature.name,
                        description: feature.description,
                        available: (!unknown).then_some(reason.is_none()),
                        status: if unknown { "unknown" } else if reason.is_none() { "available" } else { "unavailable" },
                        reason,
                        remediation,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if options.probe_output.is_some() && crate::interruption::requested() {
                return Err("attachment probe interrupted during diagnostics".to_owned());
            }
            let has_unknown = features.iter().any(|feature| feature.status == "unknown");
            let has_unavailable = features.iter().any(|feature| feature.status == "unavailable");
            let (ready_value, readiness) = readiness_state((!ready).then_some(explanation.as_str()), has_unavailable, has_unknown);
            let explanation = if readiness == "unavailable" && explanation.starts_with("unknown: ") {
                features.iter().find(|feature| feature.status == "unavailable").and_then(|feature| feature.reason.clone()).unwrap_or(explanation)
            } else {
                explanation
            };
            Ok(CollectorCheck {
                id: adapter.id(),
                description: adapter.description(),
                ready: ready_value,
                readiness,
                explanation,
                readiness_qualification: (readiness == "unknown").then_some("readiness is unknown until the missing observations are verified"),
                features,
                qualifications: adapter.standalone_qualifications().into_iter().map(|qualification| QualificationCheck {
                    name: qualification.name,
                    observation: qualification.observation,
                }).collect(),
                probe: None,
                probe_prerequisites_ready,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(CheckReport {
        schema_version: 3,
        kind: if setup { "setup_preview" } else { "check" },
        project: project_check,
        features: vec![
            AppFeature {
                name: "Process capture",
                supported: true,
                available: Some(cfg!(target_os = "linux")),
                description: "Standalone command and descendant observation",
                observation: None,
            },
            AppFeature {
                name: "Reports",
                supported: true,
                available: Some(true),
                description: "Per-collector HTML and retained machine-readable captures",
                observation: None,
            },
            AppFeature {
                name: "Live attach pidfd",
                supported: cfg!(target_os = "linux"),
                available: (!cfg!(target_os = "linux")).then_some(false),
                description: "Live attachment requires a process descriptor for each requested root",
                observation: Some("Not probed by check; attach tests the actual target. If pidfd_open fails, inspect kernel support and seccomp or host security policy; a kernel change or reboot may be required.".into()),
            },
        ],
        collectors,
        qualification: "Prerequisites are not an attachment probe or a guarantee of capture coverage; the displayed setup plan has not changed anything.",
        setup_effects: setup.then_some("Apply builds and replaces helper files in the configured tools directory, retains installer logs under the project root, and retains installer lock files beside destinations. Symlinks may redirect paths and lock files; protect the project and tools tree from concurrent modification. Failed or interrupted actions may leave partial files."),
        probe_output: None,
    })
}

fn check(options: &CheckOptions, setup: bool) -> Result<(), String> {
    let mut report = check_report(options, setup)?;
    if let Some(output) = &options.probe_output {
        crate::interruption::check().map_err(|error| error.to_string())?;
        probe_collectors(options, &mut report, output)?;
        report.qualification = "Attachment probes exercise selected collectors against an owned stopped process; success does not prove complete coverage or absence of event loss. Raw evidence is retained.";
    }
    if options.json {
        let json = serde_json::to_string_pretty(&report).map_err(|error| {
            format!("cannot serialize check result (project paths must be UTF-8): {error}")
        })?;
        println!("{json}");
        return crate::interruption::check().map_err(|error| error.to_string());
    }
    if setup {
        println!("Setup plan; only typed helper installation actions can be applied.");
    }
    if let Some(error) = &report.project.error {
        println!("Project unavailable: {error}");
    }
    if setup && let Some(tools) = &report.project.tools_directory {
        println!("Configured tools directory: {}", tools.display());
    }
    if let Some(effects) = report.setup_effects {
        println!("{effects}");
    }
    println!(
        "{:<24} {:<12} {:<12} Description / enablement",
        "Feature", "App support", "Host status"
    );
    for feature in &report.features {
        println!(
            "{:<24} {:<12} {:<12} {}{}",
            feature.name,
            if feature.supported {
                "supported"
            } else {
                "unsupported"
            },
            match feature.available {
                Some(true) => "available",
                Some(false) => "unavailable",
                None => "unknown",
            },
            feature.description,
            feature
                .observation
                .as_ref()
                .map(|value| format!(": {value}"))
                .unwrap_or_default()
        );
    }
    for collector in &report.collectors {
        for qualification in &collector.qualifications {
            println!(
                "{}: {}",
                qualification.name,
                qualification
                    .observation
                    .chars()
                    .map(|ch| if ch.is_control() { ' ' } else { ch })
                    .collect::<String>()
            );
        }
        if let Some(probe) = &collector.probe {
            println!(
                "{} attachment probe: {}: {}",
                collector.id, probe.status, probe.detail
            );
        }
        for feature in &collector.features {
            println!(
                "{:<24} {:<12} {:<12} {}{}",
                feature.name,
                "supported",
                feature.status,
                feature.description,
                feature
                    .reason
                    .as_ref()
                    .map(|reason| format!(": {}", reason.replace('\n', " ")))
                    .unwrap_or_default()
            );
            if let Some(action) = &feature.remediation {
                println!("  {}", action.description);
                if let Some(observation) = action.observation_text() {
                    println!("  {observation}");
                }
                if setup && let Some(command) = &action.command {
                    if let Some(root) = &action.working_directory {
                        println!("  In project {}: {}", root.display(), command.join(" "));
                    } else {
                        println!(
                            "  After initializing the selected project: {}",
                            command.join(" ")
                        );
                    }
                }
                for advice in &action.advice {
                    println!("  {}", advice.description);
                    println!(
                        "  {}",
                        advice
                            .command
                            .iter()
                            .map(|arg| shell_quote(arg))
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                }
            }
        }
        println!(
            "{:<24} {:<12} {:<12} {}",
            collector.id,
            "supported",
            if collector.readiness == "unknown" {
                "unknown"
            } else if collector.ready == Some(true) {
                "available"
            } else {
                "unavailable"
            },
            collector.explanation.replace('\n', " ")
        );
    }
    if let Some(output) = &report.probe_output {
        println!("Probe evidence retained in {}", output.display());
    }
    println!("{}", report.qualification);
    if options.probe_output.is_some() {
        crate::interruption::check().map_err(|error| error.to_string())?;
    }
    if setup && options.apply {
        apply_setup(options, &report)?;
    }
    Ok(())
}

fn shell_quote(argument: &str) -> String {
    if !argument.is_empty()
        && argument
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./+-".contains(&byte))
    {
        argument.to_owned()
    } else {
        format!("'{}'", argument.replace('\'', "'\\''"))
    }
}

fn setup_actions(report: &CheckReport) -> BTreeSet<crate::collectors::StandaloneSetupAction> {
    report
        .collectors
        .iter()
        .flat_map(|collector| &collector.features)
        .filter_map(|feature| feature.remediation.as_ref()?.action)
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn probe_collectors(_: &CheckOptions, _: &mut CheckReport, _: &Path) -> Result<(), String> {
    Err("attachment probes require Linux".into())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn create_probe_directory(output: &Path) -> Result<(PathBuf, Vec<fs::File>), String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Component;

    let output = std::path::absolute(output)
        .map_err(|error| format!("cannot resolve probe output path: {error}"))?;
    let name = output
        .file_name()
        .ok_or("probe output must name a new directory")?;
    let parent = output.parent().ok_or("probe output must have a parent")?;
    let uid = unsafe { libc::geteuid() };
    let root = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|error| format!("cannot open filesystem root: {error}"))?;
    let mut directories = vec![root];
    let mut path = PathBuf::from("/");
    for component in parent.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err("probe output path must not contain '..'".into()),
        };
        let current = directories.last().expect("root directory is open");
        let metadata = current.metadata().map_err(|error| error.to_string())?;
        let sticky_writable = metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 != 0;
        if (metadata.uid() != uid && metadata.uid() != 0)
            || (metadata.mode() & 0o022 != 0 && !sticky_writable)
        {
            return Err(format!("unsafe probe output ancestor {}", path.display()));
        }
        let name = CString::new(name.as_bytes()).map_err(|_| "invalid probe output path")?;
        // Each component is opened relative to its already validated parent, without symlink traversal.
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "cannot open probe output ancestor {}: {}",
                path.join(std::ffi::OsStr::from_bytes(name.as_bytes()))
                    .display(),
                std::io::Error::last_os_error()
            ));
        }
        let child = unsafe { fs::File::from_raw_fd(fd) };
        let child_metadata = child.metadata().map_err(|error| error.to_string())?;
        if sticky_writable && child_metadata.uid() != uid {
            return Err(format!("unsafe probe output ancestor {}", path.display()));
        }
        path.push(std::ffi::OsStr::from_bytes(name.as_bytes()));
        directories.push(child);
    }
    let parent = directories.last().expect("root directory is open");
    let metadata = parent.metadata().map_err(|error| error.to_string())?;
    if metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "probe output parent {} must be owned by the current user and inaccessible to group and others",
            path.display()
        ));
    }
    let name = CString::new(name.as_bytes()).map_err(|_| "invalid probe output name")?;
    crate::interruption::check().map_err(|error| error.to_string())?;
    let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
    path.push(std::ffi::OsStr::from_bytes(name.as_bytes()));
    if result != 0 {
        return Err(format!(
            "cannot create new probe output directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open new probe output directory {}; empty directory retained: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    directories.push(unsafe { fs::File::from_raw_fd(fd) });
    Ok((path, directories))
}

#[cfg(target_os = "linux")]
fn probe_collectors(
    options: &CheckOptions,
    report: &mut CheckReport,
    output: &Path,
) -> Result<(), String> {
    let (project, config) = resolve_project(&options.project, options.project_explicit)
        .map_err(|error| error.to_string())?;
    crate::interruption::check().map_err(|error| error.to_string())?;
    let tools = crate::project::resolve(&project, &config.tools_dir);
    if report.project.root.as_ref() != Some(&project)
        || report.project.tools_directory.as_ref() != Some(&tools)
    {
        return Err("project changed after diagnostics; retry the attachment probe".into());
    }
    if options.json && output.to_str().is_none() {
        return Err("cannot serialize probe output path: paths must be UTF-8".into());
    }
    crate::interruption::check().map_err(|error| error.to_string())?;
    let (output, _output_directories) = create_probe_directory(output)?;
    if options.json && output.to_str().is_none() {
        return Err(format!(
            "cannot serialize canonical probe path; empty output retained at {}",
            output.display()
        ));
    }
    report.probe_output = Some(output.clone());
    let mut previous_failed = false;
    for collector in &mut report.collectors {
        let adapter = crate::collectors::find(collector.id).expect("registered collector");
        let evidence = output.join(collector.id);
        let probe = if crate::interruption::requested() {
            ProbeCheck {
                status: "not_attempted",
                detail: "interruption requested".into(),
                evidence_directory: None,
            }
        } else if previous_failed {
            ProbeCheck {
                status: "not_attempted",
                detail: "a previous probe failed; no further collectors were started".into(),
                evidence_directory: None,
            }
        } else if !adapter.supports_standalone_attachment_probe() {
            ProbeCheck {
                status: "unsupported",
                detail: "collector does not declare a verified standalone attachment probe".into(),
                evidence_directory: None,
            }
        } else if !collector.probe_prerequisites_ready {
            ProbeCheck {
                status: "not_attempted",
                detail: format!("prerequisites unavailable: {}", collector.explanation),
                evidence_directory: None,
            }
        } else {
            let result = probe_one(
                &project,
                &tools,
                &evidence,
                adapter,
                &options.collector_options,
            );
            match result {
                Ok(()) => ProbeCheck { status: "attached", detail: "collector startup verified attachment to an owned stopped process; this does not prove complete coverage or absence of loss".into(), evidence_directory: Some(evidence) },
                Err(error) => {
                    previous_failed = true;
                    ProbeCheck { status: "failed", detail: error, evidence_directory: evidence.exists().then_some(evidence) }
                },
            }
        };
        collector.record_probe(probe);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_one(
    project: &Path,
    tools: &Path,
    output: &Path,
    adapter: &dyn crate::collectors::CollectorAdapter,
    options: &crate::collectors::StandaloneOptions,
) -> Result<(), String> {
    use crate::collectors::LifecycleEvent;
    let selected = vec![adapter.id().to_owned()];
    let mut session = crate::measurements::Session::start_with_resolved_collectors_and_parent(
        project,
        output,
        &selected,
        &selected,
        Some(tools),
        None,
        false,
        true,
        *options,
    )?;
    let mut gate = None;
    let result = (|| -> Result<(), String> {
        crate::interruption::check().map_err(|error| error.to_string())?;
        session.event(LifecycleEvent::RunStarted)?;
        let executable = crate::process_gate::executable().map_err(|error| error.to_string())?;
        let launch = crate::launch::ProcessLaunch::new(&executable);
        let (mut command, route) = launch.native(Some(&executable));
        command.env_remove(crate::process_gate::APPARMOR_PROFILE_REQUEST);
        adapter.standalone_prepare_launch(&mut command, options)?;
        let target = route.target(&command);
        session.agent_launch_prepared(&target);
        let validated = route
            .validate_gate(&mut command)
            .map_err(|error| error.to_string())?;
        let admission = crate::process_gate::Admission::with_natural_descendants(validated)
            .map_err(|error| error.to_string())?;
        session.event(LifecycleEvent::MeasurementsReady)?;
        session.event(LifecycleEvent::AgentSpawn)?;
        crate::interruption::check().map_err(|error| error.to_string())?;
        gate = Some(admission.spawn().map_err(|error| error.to_string())?);
        let gate = gate.as_mut().expect("spawned gate");
        let pid = gate
            .start_measured_principal_when(|| !crate::interruption::requested())
            .map_err(|error| error.to_string())?;
        crate::interruption::check().map_err(|error| error.to_string())?;
        let root =
            crate::measurements::ProcessIdentity::read(pid).ok_or("probe principal disappeared")?;
        let guardian = crate::measurements::ProcessIdentity::read(gate.id())
            .ok_or("probe guardian disappeared")?;
        adapter.standalone_verify_launch(&mut session, pid, options)?;
        session.event(LifecycleEvent::AgentStarted)?;
        crate::interruption::check().map_err(|error| error.to_string())?;
        session.attach_native_principal(root, guardian)?;
        crate::interruption::check().map_err(|error| error.to_string())?;
        session.event(LifecycleEvent::AgentExecuteBegin)?;
        crate::interruption::check().map_err(|error| error.to_string())?;
        Ok(())
    })();
    session.request_standalone_stop();
    let mut errors = Vec::new();
    if let Err(error) = result {
        errors.push(error);
    }
    if let Some(gate) = &mut gate
        && let Err(error) = gate.stop()
    {
        errors.push(format!("probe process cleanup unconfirmed: {error}"));
    }
    let terminal = if errors.is_empty() {
        vec![
            LifecycleEvent::AgentExecuteEnd,
            LifecycleEvent::AgentExited,
            LifecycleEvent::RunFinishing,
        ]
    } else {
        vec![LifecycleEvent::RunFailed]
    };
    for event in terminal {
        if let Err(error) = session.event(event) {
            errors.push(error);
        }
    }
    if let Err(error) = session.finish_standalone() {
        errors.push(error);
    }
    if crate::interruption::requested() {
        errors.push("attachment probe interrupted".into());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn apply_setup(options: &CheckOptions, report: &CheckReport) -> Result<(), String> {
    let _interruption = crate::interruption::Guard::install();
    crate::interruption::check().map_err(|error| error.to_string())?;
    let (root, config) = resolve_project(&options.project, options.project_explicit)
        .map_err(|error| error.to_string())?;
    if report.project.root.as_ref() != Some(&root) {
        return Err("project changed after the setup plan was generated; retry setup".into());
    }
    let tools = crate::project::resolve(&root, &config.tools_dir);
    if report.project.tools_directory.as_ref() != Some(&tools) {
        return Err(
            "tools directory changed after the setup plan was generated; retry setup".into(),
        );
    }
    let context = crate::install::process::OperationContext::load(&root)
        .map_err(|error| error.into_public().to_string())?;
    let context_tools = crate::project::resolve(context.root(), &context.project().tools_dir);
    if context.root() != root || context_tools != tools {
        return Err(
            "project configuration changed after the setup plan was generated; retry setup".into(),
        );
    }
    let actions = setup_actions(report);
    if actions.is_empty() {
        println!(
            "No automatic helper installation actions are needed. Other unavailable features require manual attention."
        );
        return Ok(());
    }
    println!(
        "Applying helper installations in configured tools directory: {}",
        tools.display()
    );
    std::io::stdout()
        .flush()
        .map_err(|error| error.to_string())?;
    for action in actions {
        crate::interruption::check()
            .map_err(|error| format!("{error}; earlier successful actions remain installed"))?;
        match action {
            crate::collectors::StandaloneSetupAction::InstallTool(name) => {
                let mut progress = |_, _| {};
                let result = crate::install::tool_in(
                    &context,
                    crate::install::ToolInstallOptions {
                        name: name.into(),
                        source: None,
                        dir: Some(tools.clone()),
                        dry_run: false,
                    },
                    &mut std::io::stdout(),
                    &mut progress,
                );
                let diagnostic = context.report_diagnostics(&mut std::io::stdout());
                result.map_err(|error| {
                    format!(
                        "installing {name} failed: {}; earlier successful actions remain installed; partial build or replacement files may remain under {}, and installer logs under {}",
                        error.into_public(), tools.display(), root.display()
                    )
                })?;
                diagnostic.map_err(|error| error.to_string())?;
                if crate::interruption::requested() {
                    return Err(format!(
                        "interrupted after installing {name}; it remains installed, and installer logs remain under {}",
                        root.display()
                    ));
                }
            }
        }
    }
    println!(
        "Helper installation actions completed; run `clog check` again. Other unavailable features require manual attention."
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run(_: Options) -> Result<u8, String> {
    Err("clog requires Linux".into())
}

#[cfg(not(target_os = "linux"))]
fn attach(_: Options, _: Vec<u32>, _: Option<()>) -> Result<u8, String> {
    Err("clog requires Linux".into())
}

#[cfg(target_os = "linux")]
fn run(mut options: Options) -> Result<u8, String> {
    use crate::collectors::LifecycleEvent;
    let _interruption = crate::interruption::Guard::install();
    if crate::interruption::requested() {
        return Ok(130);
    }
    let available = capabilities(
        &options.project,
        options.project_explicit,
        &options.collector_options,
    );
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
    let automatic = options.collectors.is_empty();
    options.collectors = select_collectors(&options.collectors, &available)
        .map_err(|error| selection_error(error, &options.collectors))?;
    let (project, config) = resolve_project(&options.project, options.project_explicit)
        .map_err(|error| error.to_string())?;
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
    write_selection_receipt(&output, "run", automatic, &options.collectors, &available)?;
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
    if let Some(error) = gate_termination_error(
        interrupted,
        gate.guardian_failed(),
        status.and_then(|status| status.code()),
        termination,
    ) {
        errors.push(error.into());
    }
    let incomplete_reason = incomplete_execution_reason(
        status.is_some(),
        interrupted,
        !errors.is_empty(),
        gate.guardian_failed(),
    );
    if let Some(reason) = incomplete_reason
        && let Err(error) = write_incomplete_marker(&output, reason)
    {
        errors.push(error);
    }
    for collector in &options.collectors {
        if let Err(error) = render_report(&measurements, &output, collector, incomplete_reason) {
            errors.push(format!("{collector} report: {error}"));
        }
    }
    eprintln!("clog: reports written to {}", output.display());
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
    Ok(match termination {
        crate::process_termination::ProcessTermination::Code(code) => code.clamp(0, 255) as u8,
        crate::process_termination::ProcessTermination::Signal(signal) => {
            (128 + signal).min(255) as u8
        }
    })
}

fn gate_termination_error(
    interrupted: bool,
    guardian_failed: bool,
    gate_code: Option<i32>,
    termination: Option<crate::process_termination::ProcessTermination>,
) -> Option<&'static str> {
    if interrupted || guardian_failed {
        return None;
    }
    let expected = match termination? {
        crate::process_termination::ProcessTermination::Code(code) => code.clamp(0, 255),
        crate::process_termination::ProcessTermination::Signal(_) => 1,
    };
    (gate_code != Some(expected))
        .then_some("process gate exit did not match the principal termination")
}

fn write_incomplete_marker(output: &Path, reason: &str) -> Result<(), String> {
    let marker = serde_json::json!({"complete": false, "reason": reason});
    let data = serde_json::to_vec_pretty(&marker)
        .map_err(|error| format!("cannot encode incomplete execution marker: {error}"))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output.join("execution-incomplete.json"))
        .and_then(|mut file| file.write_all(&data))
        .map_err(|error| format!("cannot write incomplete execution marker: {error}"))
}

fn incomplete_execution_reason(
    quiescence_confirmed: bool,
    interrupted: bool,
    execution_failed: bool,
    guardian_failed: bool,
) -> Option<&'static str> {
    if !quiescence_confirmed {
        Some(
            "Workload quiescence was not confirmed; the process tree may still be running and these observations are incomplete.",
        )
    } else if execution_failed {
        Some(
            "Collection, processing, or process-gate observation failed; these observations are incomplete.",
        )
    } else if interrupted {
        Some(
            "An interruption was requested; the workload may not have completed naturally and these observations are incomplete.",
        )
    } else if guardian_failed {
        Some(
            "The process gate failed; natural workload completion was not confirmed and these observations are incomplete.",
        )
    } else {
        None
    }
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
fn attach(
    mut options: Options,
    pids: Vec<u32>,
    control: Option<SupervisorControl>,
) -> Result<u8, String> {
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
    if let Some(control) = &control
        && identities.as_slice() != [control.expected]
    {
        return Err("supervisor identity changed before collector attachment".into());
    }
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
    let available = capabilities(
        &options.project,
        options.project_explicit,
        &options.collector_options,
    );
    let automatic = options.collectors.is_empty();
    options.collectors = select_collectors(&options.collectors, &available)
        .map_err(|error| selection_error(error, &options.collectors))?;
    let (project, config) = resolve_project(&options.project, options.project_explicit)
        .map_err(|error| error.to_string())?;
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
    write_selection_receipt(
        &output,
        "attach",
        automatic,
        &options.collectors,
        &available,
    )?;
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
            if let Some(marker) = control.as_ref().and_then(|control| control.marker.as_ref()) {
                session.replay_marker_descriptor =
                    Some(marker.try_clone().map_err(|error| error.to_string())?);
            }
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
    if failure.is_none()
        && let Some(control) = &control
    {
        use std::sync::atomic::Ordering;
        let readiness = (|| -> Result<(), String> {
            if control.stopped.load(Ordering::Acquire) {
                return Err("supervisor control closed before readiness".into());
            }
            if !attached_roots_alive(&roots)? || !control.expected.matches() {
                return Err("supervisor exited or changed before collector readiness".into());
            }
            for (_, _, session) in &mut sessions {
                session.check_collector_health()?;
            }
            supervisor_ready(control, &mut std::io::stdout().lock())
        })();
        failure = readiness.err();
    }
    while failure.is_none()
        && !crate::interruption::requested()
        && !control
            .as_ref()
            .is_some_and(|control| control.stopped.load(std::sync::atomic::Ordering::Acquire))
    {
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
        // The controller bounds the whole service, including collector stop.
        // Start this earlier budget before stop so projection cannot consume a
        // fresh full allowance after a slow producer shutdown.
        let projection_deadline = std::time::Instant::now() + session.supervisor_stream_budget();
        let stop_reason = if interrupted {
            "interrupted"
        } else if failure.is_some() {
            "error"
        } else if control
            .as_ref()
            .is_some_and(|control| control.stopped.load(std::sync::atomic::Ordering::Acquire))
        {
            "controller-stop"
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
        if control
            .as_ref()
            .and_then(|value| value.marker.as_ref())
            .is_some()
        {
            use std::os::fd::AsFd;
            let stream_deadline = projection_deadline;
            let observation = session
                .supervisor_projection()
                .marker_bounded(identities[index], stream_deadline)
                .unwrap_or_else(|_| {
                    serde_json::json!({
                        "schema_version": 3, "scope": "live-attach-unqualified",
                        "target": identities[index], "collectors": {
                            "apparmor": {"status":"unavailable"},
                            "landlock": {"status":"unavailable"}
                        }
                    })
                });
            let observation = crate::measurements::bound_supervisor_transport(observation);
            let sent = serde_json::to_vec(&observation).ok().is_some_and(|bytes| {
                crate::measurements::marker_descriptor::sealed_snapshot(
                    &bytes,
                    crate::measurements::MAX_SUPERVISOR_OBSERVATION_BYTES,
                )
                .is_ok_and(|snapshot| {
                    crate::measurements::marker_descriptor::send_snapshot_until(
                        std::io::stdin().as_fd(),
                        snapshot.as_fd(),
                        std::time::Instant::now() + std::time::Duration::from_secs(2),
                        crate::measurements::MAX_SUPERVISOR_OBSERVATION_BYTES as i64,
                    )
                    .is_ok()
                })
            });
            if !sent {
                eprintln!("clog: optional supervisor observations could not be handed off");
            } else {
                let stream = crate::measurements::supervisor_stream::await_stream_admission(
                    std::io::stdin().as_fd(),
                    stream_deadline,
                )
                .and_then(|()| {
                    session
                        .supervisor_projection()
                        .stream_bounded(identities[index], stream_deadline)
                });
                if stream
                    .and_then(|stream| {
                        crate::measurements::marker_descriptor::send_snapshot_until(
                            std::io::stdin().as_fd(),
                            stream.as_fd(),
                            stream_deadline,
                            crate::measurements::supervisor_stream::MAX_BYTES as i64,
                        )
                        .map_err(|error| error.to_string())
                    })
                    .is_err()
                {
                    eprintln!("clog: optional timestamped supervisor stream handoff failed");
                }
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
) -> Result<Option<serde_json::Value>, String> {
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

// Every protocol frame occupies at least 32 bytes, and event IDs are frame
// sequence numbers. Keep the index bounded even if an adapter is changed.
const MAX_STANDALONE_SEQUENCE: u64 = crate::measurements::MAX_PRODUCER_STREAM_BYTES / 32;
const INLINE_REPORT_EVENTS: u64 = 10_000;
const REPORT_PAGE_EVENTS: u64 = 512;
const REPORT_PAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
struct ReportLimits {
    inline_events: u64,
    page_events: u64,
    page_bytes: usize,
}

impl Default for ReportLimits {
    fn default() -> Self {
        Self {
            inline_events: INLINE_REPORT_EVENTS,
            page_events: REPORT_PAGE_EVENTS,
            page_bytes: REPORT_PAGE_BYTES,
        }
    }
}

struct ReportPages {
    directory: fs::File,
    name: String,
    staging_name: String,
}

impl ReportPages {
    #[cfg(target_os = "linux")]
    fn new(output: &Path, collector: &str) -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        let name = format!("{collector}-report");
        let staging_name = format!(".{collector}-report.pending");
        let path = output.join(&staging_name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| format!("cannot create report pages {}: {error}", path.display()))?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| format!("cannot open report pages {}: {error}", path.display()))?;
        let metadata = directory.metadata().map_err(|error| error.to_string())?;
        if metadata.mode() & 0o077 != 0 {
            return Err("report page directory is not private".into());
        }
        Ok(Self {
            directory,
            name,
            staging_name,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn new(_: &Path, _: &str) -> Result<Self, String> {
        Err("paged standalone reports require Linux".into())
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn create(&self, name: &str) -> Result<fs::File, String> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let name = std::ffi::CString::new(name).map_err(|error| error.to_string())?;
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(format!(
                "cannot create report page: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }

    #[cfg(not(target_os = "linux"))]
    fn create(&self, _: &str) -> Result<fs::File, String> {
        Err("paged standalone reports require Linux".into())
    }

    #[cfg(target_os = "linux")]
    fn verify_path(&self, output: &Path) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        let pinned = self
            .directory
            .metadata()
            .map_err(|error| error.to_string())?;
        let current = fs::symlink_metadata(output.join(&self.staging_name))
            .map_err(|error| error.to_string())?;
        if !current.is_dir() || (pinned.dev(), pinned.ino()) != (current.dev(), current.ino()) {
            return Err("report page directory was replaced; index not published".into());
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn verify_path(&self, _: &Path) -> Result<(), String> {
        Err("paged standalone reports require Linux".into())
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn publish(&self, output: &Path) -> Result<(), String> {
        use std::os::unix::ffi::OsStrExt;
        let source = std::ffi::CString::new(output.join(&self.staging_name).as_os_str().as_bytes())
            .map_err(|error| error.to_string())?;
        let destination = std::ffi::CString::new(output.join(&self.name).as_os_str().as_bytes())
            .map_err(|error| error.to_string())?;
        self.verify_path(output)?;
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(format!(
                "cannot publish report directory; incomplete pages remain in {}: {}",
                output.join(&self.staging_name).display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn publish(&self, _: &Path) -> Result<(), String> {
        Err("paged standalone reports require Linux".into())
    }

    fn write_index(&self, mut report: impl Read) -> Result<(), String> {
        let mut index = self.create("index.html")?;
        std::io::copy(&mut report, &mut index).map_err(|error| {
            format!("cannot write report index; incomplete output retained: {error}")
        })?;
        index.flush().map_err(|error| error.to_string())
    }
}

fn anonymous_report_scratch(path: PathBuf) -> Result<fs::File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| error.to_string())?;
    fs::remove_file(path).map_err(|error| error.to_string())?;
    Ok(file)
}

fn publish_report(mut report: impl Read, destination: &Path) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| format!("cannot create report {}: {error}", destination.display()))?;
    std::io::copy(&mut report, &mut file).map_err(|error| {
        format!(
            "cannot write report {}; partial output may remain: {error}",
            destination.display()
        )
    })?;
    Ok(())
}

fn render_report(
    measurements: &Path,
    output: &Path,
    collector: &str,
    incomplete_reason: Option<&str>,
) -> Result<(), String> {
    render_report_inner(
        measurements,
        output,
        collector,
        incomplete_reason,
        |_, _| Ok(()),
    )
}

fn render_report_inner(
    measurements: &Path,
    output: &Path,
    collector: &str,
    incomplete_reason: Option<&str>,
    after_sort: impl FnOnce(&Path, &mut fs::File) -> Result<(), String>,
) -> Result<(), String> {
    render_report_with_limits(
        measurements,
        output,
        collector,
        incomplete_reason,
        ReportLimits::default(),
        after_sort,
    )
}

fn render_report_with_limits(
    measurements: &Path,
    output: &Path,
    collector: &str,
    incomplete_reason: Option<&str>,
    limits: ReportLimits,
    after_sort: impl FnOnce(&Path, &mut fs::File) -> Result<(), String>,
) -> Result<(), String> {
    if limits.page_events == 0 || limits.page_bytes == 0 {
        return Err("report page limits must be positive".into());
    }
    for existing in [
        output.join(format!("{collector}.html")),
        output.join(format!("{collector}-report")),
    ] {
        match fs::symlink_metadata(&existing) {
            Ok(_) => {
                return Err(format!(
                    "report destination already exists: {}",
                    existing.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot inspect report destination {}: {error}",
                    existing.display()
                ));
            }
        }
    }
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
    let unsorted_file = anonymous_report_scratch(unsorted)?;
    let mut spool = BufWriter::new(unsorted_file);
    // The digest file is unlinked immediately, so replacing a named spool
    // cannot replace the verified reference for a sequence number.
    let mut digests =
        anonymous_report_scratch(output.join(format!(".{collector}-events.digests")))?;
    let mut seen = Vec::<u64>::new();
    let mut verified_events = 0u64;
    let mut previous_sorted_line: Option<String> = None;
    let mut previous_id = 0;
    let qualification = visit_events(measurements, collector, &analysis, |event| {
        let process = actor(event).ok_or("process generation unavailable in collector event")?;
        let id = event["id"].as_u64().ok_or("event sequence unavailable")?;
        if id <= previous_id {
            return Err("event sequence is duplicated or out of order".into());
        }
        if id > MAX_STANDALONE_SEQUENCE {
            return Err("event sequence exceeds capture limit".into());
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
        let line = format!("{pid:020}\t{start:020}\t{timestamp:020}\t{id:020}\t{encoded}");
        writeln!(spool, "{line}").map_err(|error| error.to_string())?;
        digests
            .seek(std::io::SeekFrom::Start(id * 32))
            .and_then(|_| digests.write_all(&Sha256::digest(line.as_bytes())))
            .map_err(|error| error.to_string())?;
        let word = usize::try_from(id / 64).map_err(|error| error.to_string())?;
        if seen.len() <= word {
            seen.resize(word + 1, 0);
        }
        verified_events += 1;
        Ok(())
    })?;
    spool.flush().map_err(|error| error.to_string())?;
    let pages = if verified_events > limits.inline_events {
        Some(ReportPages::new(output, collector)?)
    } else {
        None
    };
    let mut unsorted_file = spool.into_inner().map_err(|error| error.to_string())?;
    unsorted_file.rewind().map_err(|error| error.to_string())?;
    let sorted_file = anonymous_report_scratch(sorted.clone())?;
    let mut sorted_reader = sorted_file.try_clone().map_err(|error| error.to_string())?;
    let status = std::process::Command::new("/usr/bin/sort")
        .env("LC_ALL", "C")
        .arg("--temporary-directory")
        .arg(output)
        .stdin(unsorted_file)
        .stdout(sorted_file)
        .status()
        .map_err(|error| format!("cannot sort captured events: {error}"))?;
    if !status.success() {
        return Err("sorting captured events failed".into());
    }
    after_sort(&sorted, &mut sorted_reader)?;
    let path = output.join(format!("{collector}.html"));
    let file = anonymous_report_scratch(output.join(format!(".{collector}-index.scratch")))?;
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
    if let Some(qualification) = qualification {
        let qualification =
            serde_json::to_string_pretty(&qualification).map_err(|error| error.to_string())?;
        write!(
            file,
            "<h2>Verified capture qualification</h2><pre>{}</pre>",
            crate::compare::escape(&qualification)
        )
        .map_err(|error| error.to_string())?;
    }
    write!(file, "<p>Captured events only. Shutdown completeness is unproven; observations do not establish policy decisions or syscall outcomes.</p><h2>Coverage: recorded, not independently verified</h2><p>Analysis status: {}</p><pre>{}</pre>", crate::compare::escape(status), crate::compare::escape(&coverage)).map_err(|error| error.to_string())?;
    if pages.is_some() {
        write!(file, "<p>Large capture: events are split into linked chronological pages for each process generation.</p>").map_err(|error| error.to_string())?;
    }
    sorted_reader.rewind().map_err(|error| error.to_string())?;
    let mut lines = BufReader::new(sorted_reader).lines();
    let mut page_sequence = 0u64;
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
        write!(file, "</ul>").map_err(|error| error.to_string())?;
        if pages.is_none() {
            write!(file, "<div class=\"table-wrap\"><table><thead><tr><th>Entry time (kernel ns)</th><th>Event</th><th>Class</th><th>Details</th></tr></thead><tbody>").map_err(|error| error.to_string())?;
        }
        let mut page: Option<BufWriter<fs::File>> = None;
        let mut page_events = 0u64;
        let mut page_bytes = 0usize;
        let mut process_page = 0u64;
        let mut page_first_time = 0u64;
        let mut page_last_time = 0u64;
        for _ in 0..count.events {
            let line = lines
                .next()
                .ok_or("sorted events ended early")?
                .map_err(|error| error.to_string())?;
            if previous_sorted_line
                .as_ref()
                .is_some_and(|previous| previous > &line)
            {
                return Err("sorted events are out of order".into());
            }
            let id: u64 = line
                .split('\t')
                .nth(3)
                .ok_or("invalid sorted event sequence")?
                .parse()
                .map_err(|_| "invalid sorted event sequence")?;
            if id == 0 || id > previous_id || id > MAX_STANDALONE_SEQUENCE {
                return Err("sorted event sequence is outside verified capture".into());
            }
            let word = usize::try_from(id / 64).map_err(|error| error.to_string())?;
            let bit = 1u64 << (id % 64);
            let entry = seen
                .get_mut(word)
                .ok_or("unverified sorted event sequence")?;
            if *entry & bit != 0 {
                return Err("duplicate sorted event sequence".into());
            }
            *entry |= bit;
            let mut expected = [0u8; 32];
            digests
                .seek(std::io::SeekFrom::Start(id * 32))
                .and_then(|_| digests.read_exact(&mut expected))
                .map_err(|error| error.to_string())?;
            if <[u8; 32]>::from(Sha256::digest(line.as_bytes())) != expected {
                return Err("sorted event does not match verified capture".into());
            }
            verified_events -= 1;
            let encoded = line.splitn(5, '\t').nth(4).ok_or("invalid sorted event")?;
            let event: serde_json::Value =
                serde_json::from_str(encoded).map_err(|error| error.to_string())?;
            if actor(&event) != Some(process) {
                return Err("sorted event process identity mismatch".into());
            }
            let (kind, class) = adapter.standalone_labels(&event);
            let row = format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>",
                event["entry_kernel_ns"],
                crate::compare::escape(kind),
                crate::compare::escape(class),
                crate::compare::escape(encoded)
            );
            if let Some(pages) = &pages {
                if row.len() > limits.page_bytes {
                    return Err(
                        "single report event exceeds the page byte bound; raw evidence retained"
                            .into(),
                    );
                }
                if page.is_some()
                    && (page_events == limits.page_events
                        || page_bytes + row.len() > limits.page_bytes)
                {
                    let mut finished = page.take().expect("page is open");
                    write!(finished, "</tbody></table></div><p><a href=\"page-{:08}.html\">Next page</a></p></main></body></html>", page_sequence + 1).map_err(|error| error.to_string())?;
                    finished.flush().map_err(|error| error.to_string())?;
                    write!(file, "<a href=\"page-{page_sequence:08}.html\">Page {process_page}</a> ({page_first_time}-{page_last_time} ns) ").map_err(|error| error.to_string())?;
                }
                if page.is_none() {
                    page_sequence = page_sequence
                        .checked_add(1)
                        .ok_or("report page count overflow")?;
                    process_page += 1;
                    let name = format!("page-{page_sequence:08}.html");
                    let mut next = BufWriter::new(pages.create(&name)?);
                    write!(next, "{}<main class=\"shell\"><h1>{}</h1><p><a href=\"index.html\">Collector index</a> | Page {process_page}", crate::compare::HTML_HEAD, crate::compare::escape(&label)).map_err(|error| error.to_string())?;
                    if process_page > 1 {
                        write!(
                            next,
                            " | <a href=\"page-{:08}.html\">Previous page</a>",
                            page_sequence - 1
                        )
                        .map_err(|error| error.to_string())?;
                    }
                    write!(next, "</p><p>Captured events only; see the index for coverage and qualifications. Pages in a pending directory may be incomplete.</p>").map_err(|error| error.to_string())?;
                    if let Some(reason) = incomplete_reason {
                        write!(
                            next,
                            "<p><strong>INCOMPLETE EXECUTION:</strong> {}</p>",
                            crate::compare::escape(reason)
                        )
                        .map_err(|error| error.to_string())?;
                    }
                    write!(next, "<div class=\"table-wrap\"><table><thead><tr><th>Entry time (kernel ns)</th><th>Event</th><th>Class</th><th>Details</th></tr></thead><tbody>").map_err(|error| error.to_string())?;
                    page = Some(next);
                    page_events = 0;
                    page_bytes = 0;
                    page_first_time = event["entry_kernel_ns"]
                        .as_u64()
                        .ok_or("event timestamp unavailable")?;
                }
                page.as_mut()
                    .expect("page is open")
                    .write_all(row.as_bytes())
                    .map_err(|error| error.to_string())?;
                page_events += 1;
                page_bytes += row.len();
                page_last_time = event["entry_kernel_ns"]
                    .as_u64()
                    .ok_or("event timestamp unavailable")?;
            } else {
                file.write_all(row.as_bytes())
                    .map_err(|error| error.to_string())?;
            }
            previous_sorted_line = Some(line);
        }
        if let Some(mut page) = page {
            write!(page, "</tbody></table></div></main></body></html>")
                .map_err(|error| error.to_string())?;
            page.flush().map_err(|error| error.to_string())?;
            write!(file, "<a href=\"page-{page_sequence:08}.html\">Page {process_page}</a> ({page_first_time}-{page_last_time} ns) ").map_err(|error| error.to_string())?;
        }
        if pages.is_none() {
            write!(file, "</tbody></table></div>").map_err(|error| error.to_string())?;
        }
        write!(file, "</section>").map_err(|error| error.to_string())?;
    }
    if lines.next().is_some() {
        return Err("unexpected trailing sorted events".into());
    }
    if verified_events != 0 {
        return Err("sorted events do not match verified capture".into());
    }
    write!(file, "</main></body></html>").map_err(|error| error.to_string())?;
    file.flush().map_err(|error| error.to_string())?;
    let mut file = file.into_inner().map_err(|error| error.to_string())?;
    file.rewind().map_err(|error| error.to_string())?;
    if let Some(pages) = pages {
        pages.write_index(file)?;
        pages.publish(output)?;
    } else {
        publish_report(file, &path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_capture_rejects_bad_request_and_qualifies_ready() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let args = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        for request in [
            vec!["/p", "/o", "1", "12"],
            vec!["p", "/o", "2", "12"],
            vec!["/p", "o", "2", "12"],
            vec!["/p", "/o", "2", "0"],
            vec!["/p", "/o", "bad", "12"],
            vec!["/p", "/o", "2"],
        ] {
            assert!(supervisor_options(&args(&request)).is_err());
        }
        let (options, expected) = supervisor_options(&args(&["/p", "/o", "42", "123"])).unwrap();
        assert_eq!(options.collectors, ["apparmor", "landlock"]);
        assert!(options.collector_options.attach && options.collector_options.scoped_sudo);
        let stopped = Arc::new(AtomicBool::new(false));
        let control = SupervisorControl {
            expected,
            stopped: Arc::clone(&stopped),
            marker: None,
        };
        let mut bytes = Vec::new();
        supervisor_ready(&control, &mut bytes).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["pid"], 42);
        assert_eq!(value["start_time_ticks"], 123);
        assert_eq!(value["scope"], "live-attach-unqualified");
        assert_eq!(
            value["collectors"],
            serde_json::json!(["apparmor", "landlock"])
        );
        stopped.store(true, Ordering::Release);
        let mut empty = Vec::new();
        assert!(supervisor_ready(&control, &mut empty).is_err());
        assert!(empty.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_capture_rejects_reused_identity_before_creating_output() {
        let current = crate::measurements::ProcessIdentity::read(std::process::id()).unwrap();
        let output = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        let options = Options {
            project: std::env::temp_dir(),
            project_explicit: true,
            output: output.clone(),
            collectors: vec!["apparmor".into(), "landlock".into()],
            command: Vec::new(),
            collector_options: crate::collectors::StandaloneOptions {
                attach: true,
                scoped_sudo: true,
                ..Default::default()
            },
        };
        let control = SupervisorControl {
            expected: crate::measurements::ProcessIdentity {
                pid: current.pid,
                start_time_ticks: current.start_time_ticks + 1,
            },
            stopped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            marker: None,
        };
        assert!(
            attach(options, vec![current.pid], Some(control))
                .unwrap_err()
                .contains("identity changed")
        );
        assert!(!output.exists());
    }
    use serde_json::json;

    #[test]
    fn incomplete_execution_reports_interruption_and_failures_after_quiescence() {
        assert_eq!(incomplete_execution_reason(true, false, false, false), None);
        assert!(
            incomplete_execution_reason(true, true, false, false)
                .unwrap()
                .contains("interruption")
        );
        assert!(
            incomplete_execution_reason(true, true, true, false)
                .unwrap()
                .contains("failed")
        );
        assert!(
            incomplete_execution_reason(true, false, false, true)
                .unwrap()
                .contains("gate failed")
        );
        assert!(
            incomplete_execution_reason(false, true, true, true)
                .unwrap()
                .contains("quiescence")
        );
    }

    #[test]
    fn gate_exit_mismatch_is_a_failure_but_nonzero_exit_is_not() {
        use crate::process_termination::ProcessTermination;
        assert_eq!(
            gate_termination_error(false, false, Some(7), Some(ProcessTermination::Code(7))),
            None
        );
        assert!(
            gate_termination_error(false, false, Some(0), Some(ProcessTermination::Code(7)))
                .is_some()
        );
        assert!(
            gate_termination_error(false, false, None, Some(ProcessTermination::Signal(9)))
                .is_some()
        );
        assert_eq!(
            gate_termination_error(true, false, Some(0), Some(ProcessTermination::Code(7))),
            None
        );
    }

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
    fn selection_receipt_preserves_observations_and_existing_files() {
        let available = vec![
            Capability {
                name: "apparmor",
                ready: true,
                explanation: "prerequisites found".into(),
            },
            Capability {
                name: "landlock",
                ready: false,
                explanation: "LSM inactive".into(),
            },
        ];
        let selected = select_collectors(&[], &available).unwrap();
        assert_eq!(selected, ["apparmor"]);
        assert!(
            select_collectors(&["landlock".into()], &available)
                .unwrap_err()
                .contains("LSM inactive")
        );
        assert!(
            selection_error("unavailable".into(), &["landlock".into()])
                .contains("clog check --collector landlock")
        );
        assert!(select_collectors(&[], &available[1..]).is_err());
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-selection-")
            .unwrap();
        write_selection_receipt(&root, "attach", true, &selected, &available).unwrap();
        let path = root.join("collector-selection.json");
        let bytes = fs::read(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["mode"], "attach");
        assert_eq!(value["automatic"], true);
        assert_eq!(value["selected"], json!(["apparmor"]));
        assert_eq!(value["prerequisites"][1]["ready"], false);
        assert_eq!(value["prerequisites"][1]["explanation"], "LSM inactive");
        assert!(
            value["qualification"]
                .as_str()
                .unwrap()
                .contains("not successful attachment")
        );
        assert!(write_selection_receipt(&root, "run", false, &selected, &available).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn receipt_write_failure_does_not_replace_an_existing_entry() {
        use std::os::unix::fs::symlink;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-selection-")
            .unwrap();
        let target = root.join("target");
        fs::write(&target, b"unchanged").unwrap();
        symlink(&target, root.join("collector-selection.json")).unwrap();
        let error = write_selection_receipt(&root, "run", true, &[], &[]).unwrap_err();
        assert!(error.contains("partial receipt may remain"));
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn check_and_setup_parse_collector_selection_and_json() {
        let args = |items: &[&str]| items.iter().map(OsString::from).collect();
        assert!(matches!(
            parse(args(&["check", "--collector", "landlock", "--json"])),
            Ok(Request::Check(options)) if options.collectors == ["landlock"] && options.json && options.collector_options.scoped_sudo
        ));
        assert!(matches!(
            parse(args(&["check", "--json"])),
            Ok(Request::Check(options)) if options.collectors.is_empty() && options.collector_options.scoped_sudo
        ));
        assert!(matches!(
            parse(args(&["attach", "42"])),
            Ok(Request::Attach(options, _)) if options.collectors.is_empty() && options.collector_options.scoped_sudo
        ));
        assert!(
            matches!(parse(args(&["run", "--", "true"])), Ok(Request::Run(options)) if options.collector_options.scoped_sudo)
        );
        assert!(
            matches!(parse(args(&["run", "--collector", "landlock", "--", "true"])), Ok(Request::Run(options)) if options.collector_options.scoped_sudo)
        );
        assert!(matches!(
            parse(args(&["setup", "--collector", "apparmor", "--apparmor-complain"])),
            Ok(Request::Setup(options)) if options.collector_options.apparmor_complain
        ));
        assert!(parse(args(&["check", "--collector", "unknown"])).is_err());
        assert!(
            parse(args(&[
                "check",
                "--collector",
                "landlock",
                "--collector",
                "landlock"
            ]))
            .is_err()
        );
        assert!(
            parse(args(&[
                "check",
                "--collector",
                "landlock",
                "--apparmor-complain"
            ]))
            .is_err()
        );
        assert!(parse(args(&["setup", "--json", "--json"])).is_err());
        assert!(parse(args(&["run", "--json", "--", "true"])).is_err());
        assert!(parse(args(&["setup", "--apply"])).is_err());
        assert!(parse(args(&["setup", "--yes"])).is_err());
        assert!(parse(args(&["setup", "--apply", "--yes", "--json"])).is_err());
        assert!(parse(args(&["check", "--apply", "--yes"])).is_err());
        assert!(parse(args(&["setup", "--probe-output", "out"])).is_err());
        assert!(
            parse(args(&[
                "check",
                "--probe-output",
                "out",
                "--apparmor-complain"
            ]))
            .is_err()
        );
        assert!(
            matches!(parse(args(&["check", "--probe-output", "out", "--json"])), Ok(Request::Check(options)) if options.probe_output == Some(PathBuf::from("out")))
        );
        assert!(
            matches!(parse(args(&["setup", "--apply", "--yes"])), Ok(Request::Setup(options)) if options.apply)
        );
    }

    #[test]
    fn scoped_readiness_distinguishes_unknown_from_missing_prerequisites() {
        assert_eq!(readiness_state(None, false, true), (None, "unknown"));
        assert_eq!(
            readiness_state(Some("missing helper"), false, true),
            (Some(false), "unavailable")
        );
        assert_eq!(
            readiness_state(Some("unknown: cannot inspect profile"), false, true),
            (None, "unknown")
        );
        assert_eq!(
            readiness_state(Some("unknown: cannot inspect profile"), true, true),
            (Some(false), "unavailable")
        );
        assert_eq!(readiness_state(None, false, false), (Some(true), "ready"));
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        let options = CheckOptions {
            project: root,
            project_explicit: true,
            collectors: vec!["landlock".into()],
            collector_options: crate::collectors::StandaloneOptions {
                scoped_sudo: true,
                ..Default::default()
            },
            json: true,
            apply: false,
            probe_output: None,
        };
        let value = serde_json::to_value(check_report(&options, false).unwrap()).unwrap();
        let collector = &value["collectors"][0];
        assert_eq!(collector["readiness"], "unavailable");
        assert_eq!(collector["ready"], false);
        assert!(collector.get("readiness_qualification").is_none());
        let privilege = collector["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"] == "Landlock privilege")
            .unwrap();
        assert!(privilege["available"].is_null());
        assert_eq!(privilege["status"], "unknown");
        assert!(
            privilege["remediation"]["description"]
                .as_str()
                .unwrap()
                .contains("administrator")
        );
    }

    #[test]
    fn probe_outcomes_do_not_change_general_readiness() {
        for status in ["attached", "failed"] {
            let mut collector = CollectorCheck {
                id: "landlock",
                description: "test",
                ready: None,
                readiness: "unknown",
                explanation: "not checked".into(),
                features: Vec::new(),
                qualifications: Vec::new(),
                probe: None,
                probe_prerequisites_ready: true,
                readiness_qualification: Some("not checked"),
            };
            collector.record_probe(ProbeCheck {
                status,
                detail: "specific invocation".into(),
                evidence_directory: None,
            });
            let value = serde_json::to_value(collector).unwrap();
            assert!(value["ready"].is_null());
            assert_eq!(value["readiness"], "unknown");
            assert_eq!(value["probe"]["status"], status);
        }
    }

    #[test]
    fn setup_preview_is_selected_structured_and_does_not_create_project() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        let project = root.join("missing");
        assert!(!project.exists());
        let options = CheckOptions {
            project: project.clone(),
            project_explicit: true,
            collectors: vec!["landlock".into()],
            collector_options: Default::default(),
            json: true,
            apply: false,
            probe_output: None,
        };
        let report = check_report(&options, true).unwrap();
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema_version"], 3);
        assert_eq!(value["kind"], "setup_preview");
        assert_eq!(value["project"]["initialized"], false);
        assert_eq!(value["collectors"].as_array().unwrap().len(), 1);
        assert_eq!(value["collectors"][0]["id"], "landlock");
        assert_eq!(value["collectors"][0]["ready"], false);
        assert_eq!(setup_actions(&report).len(), 1);
        let helper = value["collectors"][0]["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"] == "Landlock helper")
            .unwrap();
        assert_eq!(helper["available"], false);
        assert_eq!(
            helper["remediation"]["command"],
            json!(["asb", "tool", "install", "landlock-core"])
        );
        assert!(helper["remediation"]["working_directory"].is_null());
        assert!(!project.exists());
    }

    #[test]
    fn advisory_commands_are_serialized_but_never_become_setup_actions() {
        let advice = AdviceCheck {
            description: "inspect",
            command: vec!["cat".into(), "/proc/cmdline".into()],
            requires_privilege: false,
            persistent: false,
        };
        let remediation = RemediationCheck {
            description: "administrator review required",
            observation: Some("kernel config observation".into()),
            command: None,
            working_directory: None,
            requires_privilege: true,
            persistent: true,
            advice: vec![advice],
            action: None,
        };
        let value = serde_json::to_value(&remediation).unwrap();
        assert_eq!(value["observation"], "kernel config observation");
        assert_eq!(
            remediation.observation_text().as_deref(),
            Some("kernel config observation")
        );
        assert_eq!(
            value["advice"][0]["command"],
            json!(["cat", "/proc/cmdline"])
        );
        assert!(value["command"].is_null());
        assert_eq!(value["advice"][0]["requires_privilege"], false);
        assert_eq!(value["advice"][0]["persistent"], false);
        assert!(remediation.action.is_none());
        let package_advice = AdviceCheck {
            description: "install packages after review",
            command: vec![
                "sudo".into(),
                "apt-get".into(),
                "install".into(),
                "clang".into(),
            ],
            requires_privilege: true,
            persistent: true,
        };
        let value = serde_json::to_value(package_advice).unwrap();
        assert_eq!(
            value["command"],
            json!(["sudo", "apt-get", "install", "clang"])
        );
        assert_eq!(value["requires_privilege"], true);
        assert_eq!(value["persistent"], true);
        assert_eq!(shell_quote("/proc/cmdline"), "/proc/cmdline");
        assert_eq!(shell_quote("^#? ?CONFIG_(A|B)="), "'^#? ?CONFIG_(A|B)='");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn setup_with_only_advice_completes_without_running_it() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join(".asb")).unwrap();
        std::fs::write(
            root.join(".asb/project.toml"),
            "tools_dir = 'tools'\nworkloads_dir = 'workloads'\nworkspace_dir = 'workspace'\n",
        )
        .unwrap();
        let options = CheckOptions {
            project: root.clone(),
            project_explicit: true,
            collectors: vec!["landlock".into()],
            collector_options: crate::collectors::StandaloneOptions::default(),
            json: false,
            probe_output: None,
            apply: true,
        };
        let mut report = check_report(&options, true).unwrap();
        for collector in &mut report.collectors {
            for feature in &mut collector.features {
                if let Some(remediation) = &mut feature.remediation {
                    remediation.action = None;
                    remediation.advice.push(AdviceCheck {
                        description: "must not run",
                        command: vec![
                            "sh".into(),
                            "-c".into(),
                            format!("touch {}", root.join("advice-ran").display()),
                        ],
                        requires_privilege: false,
                        persistent: true,
                    });
                }
            }
        }
        assert!(setup_actions(&report).is_empty());
        apply_setup(&options, &report).unwrap();
        assert!(!root.join("advice-ran").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn setup_preview_helper_command_is_scoped_to_initialized_project() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join(".asb")).unwrap();
        std::fs::create_dir(root.join("child")).unwrap();
        std::fs::write(
            root.join(".asb/project.toml"),
            toml::to_string(&crate::project::ProjectConfig::default()).unwrap(),
        )
        .unwrap();
        let options = CheckOptions {
            project: root.clone(),
            project_explicit: true,
            collectors: vec!["apparmor".into()],
            collector_options: Default::default(),
            json: true,
            apply: false,
            probe_output: None,
        };
        let value = serde_json::to_value(check_report(&options, true).unwrap()).unwrap();
        assert_eq!(value["project"]["initialized"], true);
        assert_eq!(resolve_project(&root.join("child"), false).unwrap().0, root);
        assert!(resolve_project(&root.join("child"), true).is_err());
        let helper = value["collectors"][0]["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"] == "AppArmor helper")
            .unwrap();
        assert_eq!(
            helper["remediation"]["working_directory"],
            root.to_str().unwrap()
        );
        assert_eq!(
            helper["remediation"]["command"],
            json!(["asb", "tool", "install", "apparmor-core"])
        );
        assert_eq!(
            value["project"]["tools_directory"],
            root.join(".asb-tools").to_str().unwrap()
        );
        std::fs::remove_file(root.join(".asb/project.toml")).unwrap();
        std::fs::remove_dir(root.join("child")).unwrap();
        std::fs::remove_dir(root.join(".asb")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn setup_apply_rejects_missing_or_changed_project_without_installation() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join(".asb")).unwrap();
        let config_path = root.join(".asb/project.toml");
        std::fs::write(
            &config_path,
            toml::to_string(&crate::project::ProjectConfig::default()).unwrap(),
        )
        .unwrap();
        let options = CheckOptions {
            project: root.clone(),
            project_explicit: true,
            collectors: vec!["landlock".into()],
            collector_options: Default::default(),
            json: false,
            apply: true,
            probe_output: None,
        };
        let report = check_report(&options, true).unwrap();
        let changed = crate::project::ProjectConfig {
            tools_dir: "different-tools".into(),
            ..Default::default()
        };
        std::fs::write(&config_path, toml::to_string(&changed).unwrap()).unwrap();
        assert!(
            apply_setup(&options, &report)
                .unwrap_err()
                .contains("tools directory changed")
        );
        assert!(!root.join("different-tools").exists());
        assert!(!root.join(".asb-tools").exists());
        std::fs::remove_file(&config_path).unwrap();
        assert!(apply_setup(&options, &report).is_err());
        assert!(!root.join("different-tools").exists());
        std::fs::remove_dir(root.join(".asb")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn json_check_rejects_non_utf8_project_path_without_panicking() {
        use std::os::unix::ffi::OsStringExt;
        let parent = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&parent).unwrap();
        let root = parent.join(OsString::from_vec(b"project-\xff".to_vec()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join(".asb")).unwrap();
        std::fs::write(
            root.join(".asb/project.toml"),
            toml::to_string(&crate::project::ProjectConfig::default()).unwrap(),
        )
        .unwrap();
        let options = CheckOptions {
            project: root.clone(),
            project_explicit: true,
            collectors: vec!["landlock".into()],
            collector_options: Default::default(),
            json: true,
            apply: false,
            probe_output: None,
        };
        let error = check(&options, false).unwrap_err();
        assert!(error.contains("project paths must be UTF-8"), "{error}");
        std::fs::remove_file(root.join(".asb/project.toml")).unwrap();
        std::fs::remove_dir(root.join(".asb")).unwrap();
        std::fs::remove_dir(root).unwrap();
        std::fs::remove_dir(parent).unwrap();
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
    fn report_publication_preserves_existing_destination() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-publish-").unwrap();
        let destination = root.join("report.html");
        publish_report(&b"verified"[..], &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"verified");
        assert!(publish_report(&b"replacement"[..], &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"verified");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_publication_failure_never_removes_replacement() {
        struct ReplaceThenFail(PathBuf);

        impl Read for ReplaceThenFail {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                fs::remove_file(&self.0)?;
                fs::write(&self.0, b"replacement")?;
                Err(std::io::Error::other("injected read failure"))
            }
        }

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-publish-").unwrap();
        let destination = root.join("report.html");
        let error = publish_report(ReplaceThenFail(destination.clone()), &destination).unwrap_err();
        assert!(error.contains("partial output may remain"), "{error}");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn paged_index_copy_failure_remains_pending() {
        struct FailAfterFirstRead(bool);
        impl Read for FailAfterFirstRead {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Err(std::io::Error::other("injected read failure"));
                }
                self.0 = true;
                buffer[..4].copy_from_slice(b"part");
                Ok(4)
            }
        }
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-paged-").unwrap();
        let pages = ReportPages::new(&root, "apparmor").unwrap();
        let error = pages.write_index(FailAfterFirstRead(false)).unwrap_err();
        assert!(error.contains("incomplete output retained"), "{error}");
        assert!(!root.join("apparmor-report").exists());
        assert_eq!(
            fs::read(root.join(".apparmor-report.pending/index.html")).unwrap(),
            b"part"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn paged_publication_does_not_replace_a_late_destination() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-clog-paged-").unwrap();
        let pages = ReportPages::new(&root, "apparmor").unwrap();
        pages.write_index(&b"new"[..]).unwrap();
        fs::create_dir(root.join("apparmor-report")).unwrap();
        fs::write(root.join("apparmor-report/index.html"), b"existing").unwrap();
        assert!(pages.publish(&root).is_err());
        assert_eq!(
            fs::read(root.join("apparmor-report/index.html")).unwrap(),
            b"existing"
        );
        assert_eq!(
            fs::read(root.join(".apparmor-report.pending/index.html")).unwrap(),
            b"new"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_rejects_pages_without_matching_raw_evidence() {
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

        let limits = ReportLimits {
            inline_events: 0,
            page_events: 1,
            page_bytes: REPORT_PAGE_BYTES,
        };
        let paged_output = root.join("paged-output");
        fs::create_dir(&paged_output).unwrap();
        render_report_with_limits(
            &measurements,
            &paged_output,
            "apparmor",
            Some("test <incomplete>"),
            limits,
            |_, _| Ok(()),
        )
        .unwrap();
        let index = fs::read_to_string(paged_output.join("apparmor-report/index.html")).unwrap();
        assert_eq!(index.matches("Process 7, start boottime").count(), 2);
        assert!(index.contains("2 captured events"));
        assert!(index.contains("1 captured events"));
        assert!(index.contains("&lt;forged-shutdown&gt;"));
        let mut pages = Vec::new();
        for number in 1..=3 {
            let name = format!("page-{number:08}.html");
            assert!(index.contains(&format!("href=\"{name}\"")));
            let html = fs::read_to_string(paged_output.join("apparmor-report").join(name)).unwrap();
            assert_eq!(html.matches("<tr><td>").count(), 1);
            assert!(html.contains("href=\"index.html\""));
            assert!(html.contains("INCOMPLETE EXECUTION"));
            assert!(html.contains("test &lt;incomplete&gt;"));
            pages.push(html);
        }
        assert!(pages[0].contains("<td>20</td>"));
        assert!(pages[1].contains("<td>30</td>"));
        assert!(pages[2].contains("<td>10</td>"));
        assert!(pages[0].contains("start boottime 100 ns"));
        assert!(pages[2].contains("start boottime 200 ns"));
        assert!(pages[0].contains("href=\"page-00000002.html\">Next page"));
        assert!(pages[1].contains("href=\"page-00000001.html\">Previous page"));
        assert!(!pages[1].contains("Next page"));
        assert!(index.contains("(20-20 ns)"));
        assert!(
            render_report_with_limits(
                &measurements,
                &paged_output,
                "apparmor",
                None,
                limits,
                |_, _| Ok(())
            )
            .is_err()
        );
        assert_eq!(
            fs::read_to_string(paged_output.join("apparmor-report/index.html")).unwrap(),
            index
        );

        let paged_mutation = root.join("paged-mutation");
        fs::create_dir(&paged_mutation).unwrap();
        let error = render_report_with_limits(
            &measurements,
            &paged_mutation,
            "apparmor",
            None,
            limits,
            |_, sorted| {
                sorted.rewind().unwrap();
                let mut text = String::new();
                sorted.read_to_string(&mut text).unwrap();
                let forged = text.replacen("\"entry_kernel_ns\":30", "\"entry_kernel_ns\":31", 1);
                sorted.rewind().unwrap();
                sorted.write_all(forged.as_bytes()).unwrap();
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("does not match verified capture"), "{error}");
        assert!(!paged_mutation.join("apparmor-report").exists());
        let partial =
            fs::read_to_string(paged_mutation.join(".apparmor-report.pending/page-00000001.html"))
                .unwrap();
        assert!(partial.contains("Pages in a pending directory may be incomplete"));

        let blocked_output = root.join("blocked-output");
        fs::create_dir(&blocked_output).unwrap();
        fs::create_dir(blocked_output.join("apparmor-report")).unwrap();
        fs::write(
            blocked_output.join("apparmor-report/index.html"),
            b"existing",
        )
        .unwrap();
        let error = render_report_with_limits(
            &measurements,
            &blocked_output,
            "apparmor",
            None,
            limits,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            error.contains("report destination already exists"),
            "{error}"
        );
        assert_eq!(
            fs::read(blocked_output.join("apparmor-report/index.html")).unwrap(),
            b"existing"
        );
        assert!(!blocked_output.join(".apparmor-report.pending").exists());

        let old_index_output = root.join("old-index-output");
        fs::create_dir(&old_index_output).unwrap();
        fs::write(old_index_output.join("apparmor.html"), b"old inline report").unwrap();
        let error = render_report_with_limits(
            &measurements,
            &old_index_output,
            "apparmor",
            None,
            limits,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            error.contains("report destination already exists"),
            "{error}"
        );
        assert_eq!(
            fs::read(old_index_output.join("apparmor.html")).unwrap(),
            b"old inline report"
        );
        assert!(!old_index_output.join("apparmor-report").exists());

        let old_paged_output = root.join("old-paged-output");
        fs::create_dir(&old_paged_output).unwrap();
        fs::create_dir(old_paged_output.join("apparmor-report")).unwrap();
        let error = render_report(&measurements, &old_paged_output, "apparmor", None).unwrap_err();
        assert!(
            error.contains("report destination already exists"),
            "{error}"
        );
        assert!(!old_paged_output.join("apparmor.html").exists());

        let byte_output = root.join("byte-output");
        fs::create_dir(&byte_output).unwrap();
        let first = &pages[0];
        let row_start = first.find("<tr><td>").unwrap();
        let row_end = first[row_start..].find("</tr>").unwrap() + row_start + "</tr>".len();
        let row_limit = row_end - row_start + 10;
        render_report_with_limits(
            &measurements,
            &byte_output,
            "apparmor",
            None,
            ReportLimits {
                page_events: 100,
                page_bytes: row_limit,
                ..limits
            },
            |_, _| Ok(()),
        )
        .unwrap();
        let first =
            fs::read_to_string(byte_output.join("apparmor-report/page-00000001.html")).unwrap();
        let second =
            fs::read_to_string(byte_output.join("apparmor-report/page-00000002.html")).unwrap();
        assert!(first.contains("<td>20</td>"));
        assert!(second.contains("<td>30</td>"));

        let oversized_output = root.join("oversized-output");
        fs::create_dir(&oversized_output).unwrap();
        let error = render_report_with_limits(
            &measurements,
            &oversized_output,
            "apparmor",
            None,
            ReportLimits {
                page_bytes: 1,
                ..limits
            },
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(error.contains("single report event exceeds"), "{error}");
        assert!(!oversized_output.join("apparmor-report").exists());

        let failed_output = root.join("failed-output");
        fs::create_dir(&failed_output).unwrap();
        let reason = incomplete_execution_reason(true, false, true, false).unwrap();
        write_incomplete_marker(&failed_output, reason).unwrap();
        render_report(&measurements, &failed_output, "apparmor", Some(reason)).unwrap();
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(failed_output.join("execution-incomplete.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["complete"], false);
        assert_eq!(receipt["reason"], reason);
        assert!(
            fs::read_to_string(failed_output.join("apparmor.html"))
                .unwrap()
                .contains("INCOMPLETE EXECUTION")
        );

        let replacement_output = root.join("replacement-output");
        fs::create_dir(&replacement_output).unwrap();
        render_report_inner(
            &measurements,
            &replacement_output,
            "apparmor",
            None,
            |sorted, _| {
                fs::write(sorted, b"forged replacement\n").map_err(|error| error.to_string())
            },
        )
        .unwrap();
        let replacement_html =
            fs::read_to_string(replacement_output.join("apparmor.html")).unwrap();
        assert!(replacement_html.contains("<td>20</td>"));
        assert!(!replacement_html.contains("forged replacement"));

        let mutation_output = root.join("mutation-output");
        fs::create_dir(&mutation_output).unwrap();
        let error = render_report_inner(
            &measurements,
            &mutation_output,
            "apparmor",
            None,
            |_, sorted| {
                sorted.rewind().unwrap();
                let mut text = String::new();
                sorted.read_to_string(&mut text).unwrap();
                assert!(text.contains("\"entry_kernel_ns\":20"));
                let forged = text.replacen("\"entry_kernel_ns\":20", "\"entry_kernel_ns\":21", 1);
                sorted.rewind().unwrap();
                sorted.write_all(forged.as_bytes()).unwrap();
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("does not match verified capture"), "{error}");
        assert!(!mutation_output.join("apparmor.html").exists());
        assert!(!mutation_output.join(".apparmor-report.pending").exists());

        let duplicate_output = root.join("duplicate-output");
        fs::create_dir(&duplicate_output).unwrap();
        let error = render_report_inner(
            &measurements,
            &duplicate_output,
            "apparmor",
            None,
            |_, sorted| {
                sorted.rewind().unwrap();
                let mut text = String::new();
                sorted.read_to_string(&mut text).unwrap();
                let rows = text.lines().collect::<Vec<_>>();
                assert_eq!(rows.len(), 3);
                let forged = format!("{}\n{}\n{}\n", rows[0], rows[0], rows[2]);
                sorted.rewind().unwrap();
                sorted.set_len(0).unwrap();
                sorted.write_all(forged.as_bytes()).unwrap();
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("duplicate sorted event sequence"), "{error}");
        assert!(!duplicate_output.join("apparmor.html").exists());

        let reorder_output = root.join("reorder-output");
        fs::create_dir(&reorder_output).unwrap();
        let error = render_report_inner(
            &measurements,
            &reorder_output,
            "apparmor",
            None,
            |_, sorted| {
                sorted.rewind().unwrap();
                let mut text = String::new();
                sorted.read_to_string(&mut text).unwrap();
                let rows = text.lines().collect::<Vec<_>>();
                assert_eq!(rows.len(), 3);
                let forged = format!("{}\n{}\n{}\n", rows[1], rows[0], rows[2]);
                sorted.rewind().unwrap();
                sorted.set_len(0).unwrap();
                sorted.write_all(forged.as_bytes()).unwrap();
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("sorted events are out of order"), "{error}");
        assert!(!reorder_output.join("apparmor.html").exists());

        fs::write(measurements.join("apparmor.stdout"), b"corrupt").unwrap();
        assert!(render_report(&measurements, &output, "apparmor", None).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
