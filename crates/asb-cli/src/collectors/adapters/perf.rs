use super::super::CollectorAdapter;
use super::super::PreflightContext;
use super::super::{ArtifactDisplay, ProcessContext, ProcessData, ReportCommand, SharedArtifact};
use crate::measurements;
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

mod kernel_symbols;
#[cfg(target_os = "linux")]
pub(super) mod readiness;
#[cfg(target_os = "linux")]
mod symbols;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../tests/unit/perf_stop_contract.rs"]
mod stop_contract_tests;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static PERF_STAT_BEFORE_PRINCIPAL: std::cell::RefCell<Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicBool>)>> = const { std::cell::RefCell::new(None) };
    static PERF_STAT_CAPTURE_FAILURE: std::cell::RefCell<Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicBool>)>> = const { std::cell::RefCell::new(None) };
}

/// Attach to the selected agent root, never the ASB runner. Inheritance follows
/// subsequently created agent threads and children without sampling siblings,
/// collector processes or unrelated host activity.
fn record_args(pid: u32) -> Vec<String> {
    crate::runtime::perf_scope::process_tree_record_args(pid)
}

/// Build the process-scoped interval counter arguments with the same
/// inheritance contract as call-stack recording.
fn stat_args(pid: u32, interval_ms: u64, hardware_events: &[String]) -> Vec<String> {
    let events = stat_events(hardware_events);
    vec![
        "stat".into(),
        "--no-scale".into(),
        "-I".into(),
        interval_ms.to_string(),
        "-x,".into(),
        "-e".into(),
        // These software counters remain available when a workload's cgroup
        // or hybrid-PMU policy rejects hardware cycles/instructions.  Hardware
        // counters are deliberately not estimated or silently substituted.
        events,
        "--inherit".into(),
        "-p".into(),
        pid.to_string(),
    ]
}

fn stat_events(hardware_events: &[String]) -> String {
    let mut events = "task-clock,context-switches,cpu-migrations,page-faults".to_owned();
    if !hardware_events.is_empty() {
        events.push(',');
        events.push_str(&hardware_events.join(","));
    }
    events
}

fn selected_stat_args(
    pid: u32,
    cpu_wide: Option<&[u32]>,
    interval_ms: u64,
    hardware_events: &[String],
) -> Result<Vec<String>, String> {
    match cpu_wide {
        Some(cpus) => crate::runtime::perf_scope::cpu_wide_stat_args(
            cpus,
            interval_ms,
            &stat_events(hardware_events),
        ),
        None => Ok(stat_args(pid, interval_ms, hardware_events)),
    }
}

fn perf_stat_plan(
    root: Option<crate::measurements::ProcessIdentity>,
    guardian: Option<crate::measurements::ProcessIdentity>,
    hardware_events: &[String],
    cpu_wide: Option<&[u32]>,
) -> serde_json::Value {
    match cpu_wide {
        Some(cpus) => serde_json::json!({
            "schema_version": 1, "scope": "cpu-wide", "counter_mode": "unscaled-observed",
            "logical_cpus": cpus, "groups": hardware_events,
            "excluded_controller_pid": std::process::id(), "excluded_guardian": guardian,
            "inherit": false, "system_wide": true,
        }),
        None => serde_json::json!({
            "schema_version": 1, "scope": "agent-process-tree", "counter_mode": "unscaled-observed",
            "root": root, "groups": hardware_events,
            "excluded_controller_pid": std::process::id(), "excluded_guardian": guardian,
            "inherit": true, "system_wide": false,
        }),
    }
}

fn perf_scope_receipt(cpus: &[u32]) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "scope": "cpu-wide",
        "logical_cpus": cpus,
        "perf_stat_scope": "cpu-wide",
        "warning": "CPU-wide samples and counters can include unrelated host, kernel and collector activity; cooperative leases do not reserve CPUs from the operating system."
    })
}

pub(super) struct PerfCollector;
pub(super) static ADAPTER: PerfCollector = PerfCollector;

/// Linux perf opens a process-scoped event set through a shared kernel PMU
/// control path. Starting a dense cohort's record/stat pairs at the exact
/// same instant can make the kernel report transient `ESRCH`/thread-map
/// failures even though each target is valid and remains stopped. A small
/// bounded startup pool avoids that storm without making later stopped targets
/// wait behind every earlier replica; once enabled, every collector samples
/// independently and concurrently.
#[cfg(target_os = "linux")]
static STARTUP_GATE: OnceLock<StartupGate> = OnceLock::new();

#[cfg(target_os = "linux")]
const PERF_STARTUP_CONCURRENCY: usize = 8;
#[cfg(target_os = "linux")]
const PERF_STARTUP_ATTEMPTS: usize = 3;

#[cfg(target_os = "linux")]
struct StartupGate {
    available: Mutex<usize>,
    changed: Condvar,
}

#[cfg(target_os = "linux")]
struct StartupPermit<'a> {
    gate: &'a StartupGate,
}

#[cfg(target_os = "linux")]
impl StartupGate {
    fn new() -> Self {
        Self {
            available: Mutex::new(PERF_STARTUP_CONCURRENCY),
            changed: Condvar::new(),
        }
    }

    fn acquire(&self) -> Result<StartupPermit<'_>, String> {
        let mut available = self
            .available
            .lock()
            .map_err(|_| "perf startup coordination failed".to_owned())?;
        while *available == 0 {
            available = self
                .changed
                .wait(available)
                .map_err(|_| "perf startup coordination failed".to_owned())?;
        }
        *available -= 1;
        Ok(StartupPermit { gate: self })
    }
}

#[cfg(target_os = "linux")]
impl Drop for StartupPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut available) = self.gate.available.lock() {
            *available += 1;
            self.gate.changed.notify_one();
        }
    }
}

/// A symbol tree is usable only with its completed, parseable custody marker.
pub(super) fn symfs_options(cache: &std::path::Path) -> Option<(std::path::PathBuf, bool)> {
    let marker = cache.join("symfs-ready");
    if std::fs::metadata(&marker).ok()?.len() > 4096 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(marker).ok()?).ok()?;
    if value.get("schema_version")?.as_u64()? != 1 {
        return None;
    }
    let no_id = value.get("missing_no_build_id_images")?.as_u64()?;
    let missing = value
        .get("missing_build_id_images")
        .map_or(Some(0), serde_json::Value::as_u64)?;
    let symfs = cache.join("symfs");
    symfs.is_dir().then_some((symfs, no_id > 0 || missing > 0))
}

/// Return decoded-symbol inputs only after custody published its completion
/// marker. An unfinished cache may contain partial or transient image copies;
/// it is evidence, not a valid perf lookup home.
pub(super) fn usable_symfs(cache: Option<&std::path::Path>) -> Option<(std::path::PathBuf, bool)> {
    cache.and_then(symfs_options)
}

impl CollectorAdapter for PerfCollector {
    #[cfg(target_os = "linux")]
    fn staged_stop_handles(
        &self,
        session: &measurements::Session,
    ) -> Vec<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        session
            .existing_state::<PerfState>()
            .into_iter()
            .flat_map(|state| {
                let state = state.borrow();
                state
                    .staged
                    .as_ref()
                    .into_iter()
                    .flat_map(|staged| {
                        [
                            staged.record.producer.stop_request_handle(),
                            staged.stat.producer.stop_request_handle(),
                        ]
                    })
                    .flatten()
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn request_staged_stop(&self, session: &measurements::Session) {
        session.request_staged_perf_stop();
    }

    #[cfg(target_os = "linux")]
    fn admit_staged_for_settlement(&self, session: &mut measurements::Session) {
        session.admit_staged_perf_for_settlement();
    }

    fn must_run_during_execution(&self, _: &str) -> bool {
        true
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "perf stat/record scoped to the verified agent process tree, or with explicit CPU-wide mode to the verified replica CPU allocation",
            scope: "verified agent process tree or verified replica CPU allocation",
        }
    }
    fn private_service_entry(&self, args: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
        Some(match streaming_validation_service(args) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("perf validation service: {error}");
                std::process::ExitCode::from(1)
            }
        })
    }
    #[cfg(any(target_os = "linux", test))]
    fn host_settings(&self) -> &'static [(&'static str, &'static str, &'static str)] {
        &[(
            "kernel.perf_event_paranoid",
            "-1",
            "perf process-tree counters",
        )]
    }
    fn estimated_disk_mib(&self) -> u64 {
        // Include the bounded symbol cache and one in-flight image copy.
        3072
    }
    fn description(&self) -> &'static str {
        "performance samples and process-tree counters"
    }
    fn id(&self) -> &'static str {
        "perf"
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_PERF")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("perf")
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        matches!(
            name,
            "perf-symbol-quality.json" | "perf-symbol-custody.json" | "perf-record-scope.json"
        )
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        match name {
            "perf-symbol-quality.json" => Some(ArtifactDisplay::Status {
                class: "perf-symbol-quality",
                label: "Perf symbol quality",
                suffix: "See the decoded and unknown frame counts in the quality artifact.",
            }),
            "perf-symbol-custody.json" => Some(ArtifactDisplay::Status {
                class: "perf-symbol-custody",
                label: "Perf symbol custody",
                suffix: "See the helper output for recorded images and unavailable debug files.",
            }),
            "perf-record-scope.json" => Some(ArtifactDisplay::Status {
                class: "perf-record-scope",
                label: "Perf recording scope",
                suffix: "CPU-wide samples and counters can include unrelated host, kernel and collector activity. CPU leases do not reserve CPUs from other host activity.",
            }),
            _ => None,
        }
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn preflight(&self, context: &mut PreflightContext<'_>) -> Result<(), String> {
        preflight(context)
    }
    fn preflight_unavailable(
        &self,
        selected: &[String],
        tools: Option<&std::path::Path>,
    ) -> Option<super::super::PreflightUnavailable> {
        if !super::super::selected_or_environment("perf", selected) {
            return None;
        }
        super::super::PreflightUnavailable::missing_executable(
            &measurements::resolve_executable(tools, "perf"),
            tools,
            "perf",
        )
    }
    fn configure(
        &self,
        session: &mut measurements::Session,
        selected: &[String],
    ) -> Result<(), String> {
        session.state::<PerfState>().borrow_mut().enabled =
            super::super::selected_or_environment("perf", selected);
        Ok(())
    }
    fn producer_policy(&self, name: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: 256 * 1024 * 1024,
            graceful: match name {
                // Dense replay cohorts stop many perf recorders and symbol
                // custody helpers together. Give that ordered, bounded drain
                // enough time to serialize raw captures instead of treating
                // host scheduler pressure as incomplete measurement evidence.
                // `perf stat` has the same inherited-pipe and symbol/drain
                // shape as `perf record` under an isolated agent tree.  Its
                // old 30-second drain could reject an otherwise completed
                // replay solely while the final writer descriptor closed.
                "perf-symbol-custody" | "perf" | "perf-stat" => {
                    Some(std::time::Duration::from_secs(900))
                }
                _ => None,
            },
        }
    }
    fn accepts_termination(
        &self,
        name: &str,
        completion: &measurements::ProducerCompletion,
    ) -> bool {
        matches!(name, "perf" | "perf-stat" | "perf-symbol-custody")
            && accepted_exit(
                completion.exit,
                completion.interruption_requested
                    && completion.interruption_acknowledged
                    && completion.guardian_cleanup_confirmed == Some(true)
                    && completion.capture_complete,
            )
    }
    fn allows_failed_termination(&self, name: &str) -> bool {
        matches!(name, "perf" | "perf-stat")
    }
    fn retain_raw_on_processing_failure(&self) -> bool {
        true
    }
    fn invalidate_processed_capture_named(
        &self,
        session: &mut measurements::Session,
        name: &str,
    ) -> Result<(), String> {
        if name == "perf" {
            session.remove_artifact(SharedArtifact::ValidatedStackSamples);
        }
        Ok(())
    }
    fn process(
        &self,
        session: &mut measurements::Session,
        context: &ProcessContext<'_>,
    ) -> Result<ProcessData, String> {
        process(session, context)
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.start_perf(pid)
    }
    fn attach_isolated_pid(
        &self,
        session: &mut measurements::Session,
        pid: u32,
    ) -> Result<(), String> {
        // The target is a verified daemon-host PID, but rootless Docker may
        // still reject unprivileged perf_event_open across its user namespace.
        // Prefer an existing non-interactive sudo route before the launch gate
        // resumes; never probe the deliberately stopped target.
        let _ = session.enable_passwordless_sudo_collector("perf");
        session.stage_isolated_perf(pid)
    }
    fn activate_isolated_pid(
        &self,
        session: &mut measurements::Session,
        pid: u32,
    ) -> Result<(), String> {
        session.activate_staged_perf(pid)
    }
}

fn process(
    session: &mut measurements::Session,
    context: &ProcessContext<'_>,
) -> Result<ProcessData, String> {
    let mut result = ProcessData::from_output(context);
    if !accepted_exit(context.status, context.controlled_interruption) {
        result.status = "failed".into();
        return Ok(result);
    }
    if context.name == "perf-symbol-custody" {
        let receipt: serde_json::Value = serde_json::from_reader(context.stdout_reader()?)
            .map_err(|error| format!("invalid perf symbol custody receipt: {error}"))?;
        result.status = match receipt["custody_status"].as_str() {
            Some("active") => "completed",
            Some("target-exited-before-custody" | "recorder-exited-before-custody") => {
                "unavailable"
            }
            _ => return Err("invalid or missing perf symbol custody status".into()),
        }
        .into();
        return Ok(result);
    }
    if context.name == "perf-stat" {
        let file = context
            .stderr_reader()
            .map_err(|error| format!("cannot read complete perf stat output: {error}"))?;
        let parsed = parse_perf_stat(std::io::BufReader::new(file))?;
        if parsed.metrics.is_empty() {
            return Err(
                "perf stat produced no supported numeric counters; no totals published".into(),
            );
        }
        result.metrics = parsed.metrics;
        result.series = parsed.series;
        result.timestamps = parsed.timestamps;
        measurements::write_json(
            &session.dir.join("perf-stat-quality.json"),
            &serde_json::json!({
                "schema_version": 1,
                "counter_mode": "unscaled-observed",
                "whole_run_hardware_estimates": false,
                "events": parsed.quality,
                "limitations": [
                    "Hardware values are observed unscaled counts, potentially incomplete; never estimated whole-run totals.",
                    "Unavailable intervals and multiplexing can omit observations. PMU running percentage is not CPU utilization.",
                    "Hybrid PMU identities and runtime fractions are retained separately. Rounded percentages are never used to reverse scaling."
                ]
            }),
        )?;
        result.artifact = Some("perf-stat-quality.json".into());
    } else {
        let artifact = session
            .artifact(SharedArtifact::StackSamples)
            .filter(|path| path.is_file())
            .ok_or("perf record artifact is missing; cannot validate captured samples")?
            .to_path_buf();
        validate_record(
            session,
            &artifact,
            std::time::Duration::from_secs(300),
            256 * 1024 * 1024,
        )?;
        session.set_artifact(SharedArtifact::ValidatedStackSamples, artifact.clone());
        result.artifact = Some(measurements::file_name(&artifact));
    }
    result.status = "completed".into();
    Ok(result)
}

// perf v6.12 builtin-stat.c sig_atexit and builtin-record.c record__sig_exit
// restore the signal default and re-raise it AFTER flushing. A signal alone is
// not success: only an acknowledged deliberate interrupt with settled complete
// capture may reach the owning adapter's full-data validation above.
// https://github.com/torvalds/linux/blob/v6.12/tools/perf/builtin-stat.c
// https://github.com/torvalds/linux/blob/v6.12/tools/perf/builtin-record.c
pub(super) fn accepted_exit(status: Option<std::process::ExitStatus>, controlled: bool) -> bool {
    status.is_some_and(|status| {
        #[cfg(unix)]
        let interrupt = {
            use std::os::unix::process::ExitStatusExt;
            status.signal() == Some(libc::SIGINT) || status.code() == Some(128 + libc::SIGINT)
        };
        #[cfg(not(unix))]
        let interrupt = false;
        status.success() || (controlled && interrupt)
    })
}

/// Same built-in offline decoder used by flamegraphs, but bounded independently
/// and supervised through the producer's exact guardian/capture custody. Never
/// run a script extension, provider, live collection, sudo or network lookup.
fn validate_record(
    session: &mut measurements::Session,
    artifact: &std::path::Path,
    timeout: std::time::Duration,
    stream_bytes: u64,
) -> Result<(), String> {
    let artifact = artifact
        .canonicalize()
        .map_err(|error| format!("cannot resolve perf record artifact: {error}"))?;
    let executable = measurements::resolve_executable(session.tool_dir.as_deref(), "perf");
    let executable = crate::tools::host_executable(&executable)
        .ok_or("selected perf executable is unavailable for offline record validation")?;
    let runtime = crate::process_gate::executable().map_err(|error| error.to_string())?;
    let mut launch = crate::launch::ProcessLaunch::new(runtime);
    launch
        .arg("__asb-collector-service")
        .arg("perf")
        .arg("validate-v1")
        .arg(executable)
        .arg(&artifact);
    let symfs = usable_symfs(session.artifact(SharedArtifact::PerfSymbolCache));
    if let Some((path, partial)) = &symfs {
        launch.arg(path);
        if *partial {
            launch.arg("--no-inline");
        }
    }
    let (mut command, route) = measurements::producer_command(&mut launch)?;
    configure_offline_decoder_environment(&mut command, &session.dir);
    let mut captures = [
        crate::evidence::Capture::create(&session.dir.join("perf-validation.stdout"))?,
        crate::evidence::Capture::create(&session.dir.join("perf-validation.stderr"))?,
    ];
    let mut producer = measurements::Producer::spawn_with_dependency(
        &mut command,
        route,
        measurements::ProducerPolicy {
            stream_bytes,
            graceful: None,
        },
        [captures[0].writer()?, captures[1].writer()?],
        None,
    )?;
    let deadline = std::time::Instant::now() + timeout;
    let completion = loop {
        if let Some(completion) = session.poll_owned_producer("perf validation", &mut producer)? {
            break completion;
        }
        if std::time::Instant::now() >= deadline {
            let settled = session.stop_owned_producer("perf validation", &mut producer);
            return Err(format!(
                "offline perf record validation timed out; cleanup confirmed: {:?}; validation captures retained",
                settled.guardian_cleanup_confirmed
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    if !completion.capture_complete
        || completion.guardian_cleanup_confirmed != Some(true)
        || !completion.exit.is_some_and(|status| status.success())
    {
        return Err(format!(
            "offline perf record decoder failed: exit {:?}; {}; validation captures retained",
            completion.exit,
            completion.error.unwrap_or_default()
        ));
    }
    // Empty decoded output is a valid zero-sample record only when the actual
    // installed decoder successfully consumed it. Never invent a sample count.
    for capture in &mut captures {
        capture.freeze()?;
    }
    let quality = parse_validation_summary(captures[0].reader()?)?;
    let summary: serde_json::Value = serde_json::from_reader(captures[0].reader()?)
        .map_err(|error| format!("invalid perf decoder summary: {error}"))?;
    measurements::write_json(
        &session.dir.join("perf-symbol-quality.json"),
        &serde_json::json!({
            "schema_version": 1,
            "status": if quality.1 > 0 || symfs.as_ref().is_some_and(|(_, partial)| *partial) { "partial" } else { "not-verified" },
            "decoded_frames": quality.0,
            "unknown_frames": quality.1,
            "kernel_symbols": summary.get("kernel_symbols"),
            "partial_symbol_tree": symfs.as_ref().is_some_and(|(_, partial)| *partial),
            "inline_frames_omitted": symfs.as_ref().is_some_and(|(_, partial)| *partial),
        "reason": "Unknown frames can reflect missing agent, other sampled process or library symbols, JIT code, or restricted kernel addresses (kernel.kptr_restrict). Symbol custody follows the agent tree and may not include unrelated CPU-wide samples. Zero unknown frames alone does not prove complete debug information."
        }),
    )?;
    for capture in &captures {
        capture.consume()?;
    }
    Ok(())
}

fn parse_validation_summary(input: impl std::io::Read) -> Result<(u64, u64), String> {
    let summary: serde_json::Value = serde_json::from_reader(input)
        .map_err(|error| format!("invalid perf decoder summary: {error}"))?;
    let total = summary
        .get("decoded_frames")
        .and_then(serde_json::Value::as_u64)
        .ok_or("perf decoder summary lacks decoded frame count")?;
    let unknown = summary
        .get("unknown_frames")
        .and_then(serde_json::Value::as_u64)
        .filter(|unknown| *unknown <= total)
        .ok_or("perf decoder summary has invalid unknown frame count")?;
    if summary
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err("unsupported perf decoder summary version".into());
    }
    Ok((total, unknown))
}

/// Decode every record while retaining only a bounded frame-count summary.
/// The enclosing producer gate retains custody of this service and its child.
fn streaming_validation_service(args: &[std::ffi::OsString]) -> Result<(), String> {
    if !(3..=5).contains(&args.len())
        || args[0] != "validate-v1"
        || (args.len() == 5 && args[4] != "--no-inline")
    {
        return Err("invalid validation service arguments".into());
    }
    let mut command = Command::new(&args[1]);
    command.arg("script").arg("-i").arg(&args[2]);
    if let Some(symfs) = args.get(3) {
        command.arg("--symfs").arg(symfs);
    }
    if args.len() == 5 {
        command.arg("--no-inline");
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot start perf decoder: {error}"))?;
    let output = child
        .stdout
        .take()
        .ok_or("perf decoder stdout unavailable")?;
    let quality = match kernel_symbols::frames(output) {
        Ok(quality) => quality,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    let status = child
        .wait()
        .map_err(|error| format!("cannot reap perf decoder: {error}"))?;
    if !status.success() {
        return Err(format!("perf decoder failed: {status}"));
    }
    let mut kernel = kernel_symbols::observation(&quality);
    kernel_symbols::add_build_id_evidence(&mut kernel, &args[1], &args[2]);
    println!(
        "{}",
        serde_json::json!({"schema_version": 1, "decoded_frames": quality.total, "unknown_frames": quality.unknown, "kernel_symbols": kernel})
    );
    Ok(())
}

/// Count decoded stack frames without retaining their symbols or paths.
#[cfg(test)]
fn symbol_quality(input: impl std::io::Read) -> Result<(u64, u64), String> {
    let quality = kernel_symbols::frames(input)?;
    Ok((quality.total, quality.unknown))
}

/// Keep offline decoding independent from perf configuration without clearing
/// the process environment. The supported project-local perf build can
/// dereference host-home resources during `perf script` initialization and
/// crashes if its ambient home is replaced with an empty private directory.
pub(super) fn configure_offline_decoder_environment(command: &mut Command, home: &std::path::Path) {
    command
        .env_remove("LD_PRELOAD")
        .env("DEBUGINFOD_URLS", "")
        .env("PERF_CONFIG_NOSYSTEM", "1")
        .env("PERF_CONFIG_NOGLOBAL", "1")
        .env("PERF_PAGER", "cat")
        .env("LC_ALL", "C")
        .current_dir(home);
}

fn preflight(context: &mut PreflightContext<'_>) -> Result<(), String> {
    if !super::super::selected_or_environment("perf", context.selected) {
        return Ok(());
    }
    let diagnostic = kernel_symbols::observation(&kernel_symbols::Frames::default());
    if diagnostic["decoder_kallsyms_addresses"] == "zeroed" {
        eprintln!(
            "perf: kernel addresses are hidden from the current user; kernel frames may be unresolved during decoding. Inspect kernel.kptr_restrict and perf-symbol-quality.json after the run; changing host settings requires administrator consent."
        );
    }
    let executable = measurements::resolve_executable(context.tool_dir, "perf");
    let probes = [
        (
            "stat",
            &[
                "stat",
                "--no-scale",
                "-e",
                "task-clock,context-switches,cpu-migrations,page-faults",
                "--inherit",
                "--",
                "sleep",
                "0.01",
            ][..],
        ),
        (
            "record",
            &["record", "-g", "-F", "19", "-o", "-", "--", "sleep", "0.01"][..],
        ),
    ];
    let mut needs_sudo = false;
    for (name, args) in probes {
        let output = perf_probe(&executable, args, false);
        match output {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                if perf_access_denied(&output.stderr) {
                    needs_sudo = true;
                    continue;
                }
                return Err(perf_preflight_failure(name, &executable, output.status.code()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err("perf is required for the selected collector. Run `asb tool install perf` and retry.".into()),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return Err(format!("cannot execute perf at {}: {error}. Check parent-directory access and reinstall with `asb tool install perf`.", executable.display())),
            Err(error) => return Err(format!("cannot probe perf collector: {error}; check with `perf --version`")),
        }
    }
    if !needs_sudo {
        return Ok(());
    }
    if !measurements::passwordless_sudo_available() {
        return Err(perf_permission_error());
    }
    for (name, args) in probes {
        match perf_probe(&executable, args, true) {
            Ok(output) if output.status.success() => {}
            Ok(output) if perf_access_denied(&output.stderr) => {
                return Err(format!(
                    "perf is denied even through passwordless sudo during its {name} preflight. The host or container policy does not permit performance monitoring for this execution boundary. If the host policy permits it, run `sudo sysctl -w kernel.perf_event_paranoid=-1`; containers or other security policy can still deny perf. Inspect `sudo -n {} {}` and retry.",
                    executable.display(),
                    args.join(" ")
                ));
            }
            Ok(output) => {
                return Err(format!(
                    "privileged perf {name} preflight failed ({}). Inspect the host configuration with `sudo -n {} {}` and retry.",
                    output.status,
                    executable.display(),
                    args.join(" ")
                ));
            }
            Err(error) => {
                return Err(format!(
                    "cannot execute privileged perf at {}: {error}",
                    executable.display()
                ));
            }
        }
    }
    context.sudo_collectors.insert("perf".into());
    Ok(())
}

fn perf_preflight_failure(name: &str, executable: &std::path::Path, code: Option<i32>) -> String {
    let status = code.map_or_else(
        || "terminated by a signal".to_owned(),
        |value| format!("exit status: {value}"),
    );
    if code == Some(127) {
        return format!(
            "perf {name} preflight failed ({status}) using {}. A runtime library or interpreter may be missing. Run `{} --version` to inspect the selected executable, then reinstall it with `asb tool install perf` and retry.",
            executable.display(),
            executable.display()
        );
    }
    format!(
        "perf {name} preflight failed ({status}) using {}. Inspect the host configuration with `{} {name} -- sleep 0.01` and retry.",
        executable.display(),
        executable.display()
    )
}

fn perf_probe(
    executable: &std::path::Path,
    args: &[&str],
    sudo: bool,
) -> std::io::Result<std::process::Output> {
    let mut command = if sudo {
        let mut command = Command::new("sudo");
        command.args(["-n", "--"]).arg(executable);
        command
    } else {
        Command::new(executable)
    };
    command.args(args).stdout(Stdio::null()).output()
}

fn perf_access_denied(stderr: &[u8]) -> bool {
    let stderr = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    stderr.contains("permission")
        || stderr.contains("perf_event_paranoid")
        || stderr.contains("access to performance monitoring")
        || stderr.contains("operation not permitted")
}

pub(super) fn reserve_recording_artifact(path: &std::path::Path) -> Result<(), String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("cannot reserve perf recording artifact: {error}"))?;
    Ok(())
}

use crate::measurements::{Collector, measurement_interval_ms};
use std::collections::BTreeMap;
use std::io::{BufRead, Read};

#[derive(Default)]
struct PerfState {
    enabled: bool,
    cpu_wide: Option<Vec<u32>>,
    #[cfg(target_os = "linux")]
    staged: Option<StagedPerf>,
}

/// Perf is started against a verified stopped isolated target, but its events
/// remain disabled until the workload proves effective release. This avoids
/// racing `perf -p --inherit` against the target's first short-lived children.
#[cfg(target_os = "linux")]
struct StagedPerf {
    record: Collector,
    record_ready: readiness::Readiness,
    stat: Collector,
    stat_ready: readiness::Readiness,
    data: std::path::PathBuf,
    cpu_wide: Option<Vec<u32>>,
}

fn selected_record_args(pid: u32, cpu_wide: Option<&[u32]>) -> Result<Vec<String>, String> {
    match cpu_wide {
        Some(cpus) => crate::runtime::perf_scope::cpu_wide_record_args(cpus),
        None => Ok(record_args(pid)),
    }
}

fn record_activation_timeout(cpu_wide: bool) -> Duration {
    if cpu_wide {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    }
}

/// CPU-wide symbol custody starts one gated helper per replica.  Under a
/// dense cohort the helpers can be scheduler-delayed before they publish
/// their gate receipt, so use the same bounded admission window as recording.
/// Process-scoped runs retain the short default to avoid hiding real failures.
pub(super) fn symbol_startup_timeout(cpu_wide: bool) -> Duration {
    if cpu_wide {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(5)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn validate_agent_target(
    pid: u32,
    identity: Option<measurements::ProcessIdentity>,
) -> Result<(), String> {
    let root = identity
        .filter(|root| root.pid == pid && root.matches())
        .ok_or("perf requires the live, generation-bound agent measurement target")?;
    let runner = measurements::ProcessIdentity::read(std::process::id())
        .ok_or("cannot verify ASB process identity before perf attachment")?;
    if runner.in_tree(root) {
        return Err("perf target includes ASB; select the agent process root instead".into());
    }
    Ok(())
}

impl measurements::Session {
    #[cfg(target_os = "linux")]
    fn request_staged_perf_stop(&self) {
        if let Some(state) = self.existing_state::<PerfState>()
            && let Some(staged) = &state.borrow().staged
        {
            staged.record.producer.request_stop();
            staged.stat.producer.request_stop();
        }
    }

    #[cfg(target_os = "linux")]
    fn admit_staged_perf_for_settlement(&mut self) {
        let staged = self.state::<PerfState>().borrow_mut().staged.take();
        if let Some(staged) = staged {
            self.collectors.push(staged.record);
            self.collectors.push(staged.stat);
        }
    }

    pub(crate) fn configure_perf_cpu_scope(&mut self, cpus: &[u32]) -> Result<(), String> {
        // Validate the full allocation before retaining it for collector startup.
        crate::runtime::perf_scope::cpu_wide_record_args(cpus)?;
        self.state::<PerfState>().borrow_mut().cpu_wide = Some(cpus.to_vec());
        Ok(())
    }

    pub(crate) fn start_perf(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<PerfState>().borrow().enabled {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let _failure_stops = self.startup_failure_stop_scope();
            let _startup = STARTUP_GATE.get_or_init(StartupGate::new).acquire()?;
            for attempt in 0..PERF_STARTUP_ATTEMPTS {
                match self.start_perf_once(pid, attempt + 1 < PERF_STARTUP_ATTEMPTS) {
                    Ok(()) => return Ok(()),
                    Err(PerfStartFailure::Retryable(detail)) => {
                        if let Err(error) = self.check_startup_collector_health() {
                            self.request_scoped_startup_stops();
                            return Err(format!(
                                "{detail}; peer collector failed before perf retry: {error}"
                            ));
                        }
                        if let Err(error) = preserve_failed_startup_files(&self.dir, attempt + 1) {
                            self.request_scoped_startup_stops();
                            return Err(format!(
                                "{detail}; cannot preserve failed perf startup: {error}"
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
                        if let Err(error) = self.check_startup_collector_health() {
                            self.request_scoped_startup_stops();
                            return Err(format!(
                                "{detail}; peer collector failed before perf retry: {error}"
                            ));
                        }
                    }
                    Err(PerfStartFailure::Terminal(error)) => return Err(error),
                }
            }
            unreachable!("perf startup attempts are nonzero")
        }
        #[cfg(not(target_os = "linux"))]
        self.start_perf_unstaged(pid)
    }

    #[cfg(target_os = "linux")]
    fn start_perf_once(&mut self, pid: u32, can_retry: bool) -> Result<(), PerfStartFailure> {
        self.stage_isolated_perf(pid).map_err(|error| {
            self.request_scoped_startup_stops();
            PerfStartFailure::Terminal(error)
        })?;
        self.activate_staged_perf_attempt(pid, can_retry)
    }

    #[cfg(not(target_os = "linux"))]
    fn start_perf_unstaged(&mut self, pid: u32) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        validate_agent_target(pid, self.measurement_target())?;
        #[cfg(target_os = "linux")]
        let mut record_ready = readiness::Readiness::new(
            &self
                .dir
                .canonicalize()
                .map_err(|error| format!("cannot resolve perf capture directory: {error}"))?,
            "record",
        )
        .map_err(|error| format!("cannot prepare perf activation: {error}"))?;
        let data = self.dir.join("perf.data");
        // A passwordless-sudo fallback may be needed for rootless isolated
        // process trees. Pre-creating the destination keeps its ownership
        // with the benchmark user so later `perf script`/Flamegraph processing
        // can read it without expanding privileged access.
        reserve_recording_artifact(&data)?;
        let stderr_path = self.dir.join("perf.stderr");
        let stdout_path = self.dir.join("perf.stdout");
        let captures = [
            crate::evidence::Capture::create(&stdout_path)?,
            crate::evidence::Capture::create(&stderr_path)?,
        ];
        // The default recording attaches to the verified agent root and
        // inherits into descendants. The optional CPU-wide mode instead
        // samples every task running on this replica's allocated CPUs.
        let cpu_wide = self.state::<PerfState>().borrow().cpu_wide.clone();
        let record_activation_timeout = record_activation_timeout(cpu_wide.is_some());
        let record_args = selected_record_args(pid, cpu_wide.as_deref())?;
        let (mut command, route) = self.collector_command("perf")?;
        command
            // Keep perf data bounded enough for the offline flamegraph
            // renderer while retaining call samples in the selected scope.
            .args(&record_args)
            .args(["-o"])
            .arg(&data);
        #[cfg(target_os = "linux")]
        command.args(["-D", "-1", "--control", &record_ready.argument()]);
        let mut collector =
            Collector::spawn("perf", &ADAPTER, command, route, captures).map_err(|error| {
                measurements::configured_collector_start_error("perf", "perf", &error.to_string())
            })?;
        #[cfg(target_os = "linux")]
        let record_failure = record_ready
            .enable(record_activation_timeout, || collector.startup_exit())
            .err();
        #[cfg(not(target_os = "linux"))]
        let record_failure = startup_failure(&mut collector)?;
        if let Some(reason) = record_failure {
            return Err(measurements::configured_collector_start_error(
                "perf",
                "perf",
                &self.collector_startup_failure(collector, reason),
            ));
        }
        self.set_artifact(SharedArtifact::StackSamples, data);
        #[cfg(target_os = "linux")]
        Self::register_startup_collector_stop(&collector);
        self.collectors.push(collector);
        if let Some(cpus) = cpu_wide {
            measurements::write_json(
                &self.dir.join("perf-record-scope.json"),
                &perf_scope_receipt(&cpus),
            )?;
        }
        let stat_stdout_path = self.dir.join("perf-stat.stdout");
        let stat_stderr_path = self.dir.join("perf-stat.stderr");
        let captures = [
            crate::evidence::Capture::create(&stat_stdout_path)?,
            crate::evidence::Capture::create(&stat_stderr_path)?,
        ];
        let hardware_events = super::arm_pmu::events(self)
            .unwrap_or_else(|| super::agentsysperf::telemetry_events(self));
        measurements::write_json(
            &self.dir.join("perf-stat-plan.json"),
            &perf_stat_plan(
                self.measurement_target(),
                self.measurement_guardian(),
                &hardware_events,
                cpu_wide.as_deref(),
            ),
        )?;
        let stat_args = selected_stat_args(
            pid,
            cpu_wide.as_deref(),
            measurement_interval_ms(),
            &hardware_events,
        )?;
        let (mut command, route) = self.collector_command("perf")?;
        command.args(&stat_args);
        #[cfg(target_os = "linux")]
        let mut stat_ready = readiness::Readiness::new(
            &self
                .dir
                .canonicalize()
                .map_err(|error| format!("cannot resolve perf capture directory: {error}"))?,
            "stat",
        )
        .map_err(|error| format!("cannot prepare perf-stat activation: {error}"))?;
        #[cfg(target_os = "linux")]
        command.args(["-D", "-1", "--control", &stat_ready.argument()]);
        let stat = Collector::spawn("perf-stat", &ADAPTER, command, route, captures);
        match stat {
            Ok(mut collector) => {
                #[cfg(target_os = "linux")]
                let stat_failure = stat_ready
                    .enable(Duration::from_secs(10), || collector.startup_exit())
                    .err();
                #[cfg(not(target_os = "linux"))]
                let stat_failure = startup_failure(&mut collector)?;
                if let Some(reason) = stat_failure {
                    return Err(measurements::configured_collector_start_error(
                        "perf",
                        "perf",
                        &self.collector_startup_failure(collector, reason),
                    ));
                } else {
                    #[cfg(target_os = "linux")]
                    Self::register_startup_collector_stop(&collector);
                    self.collectors.push(collector);
                }
            }
            Err(error) => {
                return Err(measurements::configured_collector_start_error(
                    "perf",
                    "perf",
                    &error.to_string(),
                ));
            }
        }
        #[cfg(target_os = "linux")]
        if let Err(error) = self.start_perf_symbols(pid) {
            return Err(measurements::configured_collector_start_error(
                "perf", "perf", &error,
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn stage_isolated_perf(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<PerfState>().borrow().enabled {
            return Ok(());
        }
        validate_agent_target(pid, self.measurement_target())?;
        if self.state::<PerfState>().borrow().staged.is_some() {
            return Err("perf collector activation was already staged".into());
        }
        let _staging_stops = self.startup_failure_stop_scope();
        let directory = self
            .dir
            .canonicalize()
            .map_err(|error| format!("cannot resolve perf capture directory: {error}"))?;
        let record_ready = readiness::Readiness::new(&directory, "record")
            .map_err(|error| format!("cannot prepare perf activation: {error}"))?;
        let data = self.dir.join("perf.data");
        reserve_recording_artifact(&data)?;
        let captures = [
            crate::evidence::Capture::create(&self.dir.join("perf.stdout"))?,
            crate::evidence::Capture::create(&self.dir.join("perf.stderr"))?,
        ];
        let cpu_wide = self.state::<PerfState>().borrow().cpu_wide.clone();
        let record_args = selected_record_args(pid, cpu_wide.as_deref())?;
        let (mut command, route) = self.collector_command("perf")?;
        command.args(&record_args).args(["-o"]).arg(&data).args([
            "-D",
            "-1",
            "--control",
            &record_ready.argument(),
        ]);
        let record =
            Collector::spawn("perf", &ADAPTER, command, route, captures).map_err(|error| {
                measurements::configured_collector_start_error("perf", "perf", &error)
            })?;
        Self::register_startup_collector_stop(&record);
        let stat = (|| -> Result<(readiness::Readiness, Collector), String> {
            let stat_ready = readiness::Readiness::new(&directory, "stat")
                .map_err(|error| format!("cannot prepare perf-stat activation: {error}"))?;
            let hardware_events = super::arm_pmu::events(self)
                .unwrap_or_else(|| super::agentsysperf::telemetry_events(self));
            measurements::write_json(
                &self.dir.join("perf-stat-plan.json"),
                &perf_stat_plan(
                    self.measurement_target(),
                    self.measurement_guardian(),
                    &hardware_events,
                    cpu_wide.as_deref(),
                ),
            )?;
            let captures = [
                crate::evidence::Capture::create(&self.dir.join("perf-stat.stdout"))?,
                crate::evidence::Capture::create(&self.dir.join("perf-stat.stderr"))?,
            ];
            let (mut command, route) = self.collector_command("perf")?;
            command
                .args(selected_stat_args(
                    pid,
                    cpu_wide.as_deref(),
                    measurement_interval_ms(),
                    &hardware_events,
                )?)
                .args(["-D", "-1", "--control", &stat_ready.argument()]);
            #[cfg(test)]
            PERF_STAT_BEFORE_PRINCIPAL.with(|fault| {
                if let Some((reached, release)) = fault.borrow_mut().take() {
                    crate::measurements::inject_before_principal_pause(reached, release);
                }
            });
            #[cfg(test)]
            PERF_STAT_CAPTURE_FAILURE.with(|fault| {
                if let Some((reached, release)) = fault.borrow_mut().take() {
                    crate::measurements::inject_early_capture_failure(reached, release);
                }
            });
            let stat = Collector::spawn("perf-stat", &ADAPTER, command, route, captures)?;
            Ok((stat_ready, stat))
        })();
        let (stat_ready, stat) = match stat {
            Ok(stat) => stat,
            Err(error) => {
                self.request_scoped_startup_stops();
                record.producer.request_stop();
                return Err(measurements::configured_collector_start_error(
                    "perf",
                    "perf",
                    &self.collector_startup_failure(record, error),
                ));
            }
        };
        self.state::<PerfState>().borrow_mut().staged = Some(StagedPerf {
            record,
            record_ready,
            stat,
            stat_ready,
            data,
            cpu_wide,
        });
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn activate_staged_perf(&mut self, pid: u32) -> Result<(), String> {
        self.activate_staged_perf_attempt(pid, false)
            .map_err(|error| match error {
                PerfStartFailure::Terminal(error) => error,
                PerfStartFailure::Retryable(error) => error,
            })
    }

    #[cfg(target_os = "linux")]
    fn activate_staged_perf_attempt(
        &mut self,
        pid: u32,
        can_retry: bool,
    ) -> Result<(), PerfStartFailure> {
        let _failure_stops = self.startup_failure_stop_scope();
        if !self.state::<PerfState>().borrow().enabled {
            return Ok(());
        }
        let mut staged = self
            .state::<PerfState>()
            .borrow_mut()
            .staged
            .take()
            .ok_or_else(|| {
                PerfStartFailure::Terminal(
                    "perf collector was not staged before isolated activation".into(),
                )
            })?;
        if let Err(error) = validate_agent_target(pid, self.measurement_target()) {
            return Err(self.fail_staged_perf(staged, error, false, false));
        }
        let _attempt_stops = self.startup_failure_stop_scope();
        #[cfg(target_os = "linux")]
        {
            Self::register_startup_collector_stop(&staged.record);
            Self::register_startup_collector_stop(&staged.stat);
        }
        let record_timeout = record_activation_timeout(staged.cpu_wide.is_some());
        let mut record_exit = false;
        let mut stat_exit = false;
        let mut stat_failed_first = false;
        if let Err(reason) = staged.record_ready.enable(record_timeout, || {
            self.check_startup_collector_health()?;
            match perf_startup_exit(&mut staged.stat, &mut stat_exit) {
                Ok(None) => (),
                Ok(Some(reason)) => {
                    stat_failed_first = true;
                    return Ok(Some(reason));
                }
                Err(error) => {
                    stat_failed_first = true;
                    return Err(error);
                }
            }
            perf_startup_exit(&mut staged.record, &mut record_exit)
        }) {
            let (reason, can_retry) = if stat_failed_first {
                let reason = startup_reason(&staged.stat, reason);
                let can_retry = can_retry && stat_exit;
                (reason, can_retry)
            } else {
                let reason = startup_reason(&staged.record, reason);
                let can_retry = can_retry && record_exit;
                (reason, can_retry)
            };
            return Err(self.fail_staged_perf(staged, reason, can_retry, stat_failed_first));
        }
        let mut record_failed_first = false;
        if let Err(reason) = staged.stat_ready.enable(Duration::from_secs(10), || {
            self.check_startup_collector_health()?;
            match perf_startup_exit(&mut staged.record, &mut record_exit) {
                Ok(None) => (),
                Ok(Some(reason)) => {
                    record_failed_first = true;
                    return Ok(Some(reason));
                }
                Err(error) => {
                    record_failed_first = true;
                    return Err(error);
                }
            }
            perf_startup_exit(&mut staged.stat, &mut stat_exit)
        }) {
            let (reason, can_retry) = if record_failed_first {
                let reason = startup_reason(&staged.record, reason);
                let can_retry = can_retry && record_exit;
                (reason, can_retry)
            } else {
                let reason = startup_reason(&staged.stat, reason);
                let can_retry = can_retry && stat_exit;
                (reason, can_retry)
            };
            return Err(self.fail_staged_perf(staged, reason, can_retry, !record_failed_first));
        }
        if let Some(cpus) = staged.cpu_wide.take()
            && let Err(error) = measurements::write_json(
                &self.dir.join("perf-record-scope.json"),
                &perf_scope_receipt(&cpus),
            )
        {
            staged.cpu_wide = Some(cpus);
            return Err(self.fail_staged_perf(staged, error, false, false));
        }
        self.set_artifact(SharedArtifact::StackSamples, staged.data);
        self.collectors.push(staged.record);
        self.collectors.push(staged.stat);
        self.start_perf_symbols(pid).map_err(|error| {
            self.request_scoped_startup_stops();
            PerfStartFailure::Terminal(measurements::configured_collector_start_error(
                "perf", "perf", &error,
            ))
        })
    }

    #[cfg(target_os = "linux")]
    fn fail_staged_perf(
        &mut self,
        mut staged: StagedPerf,
        reason: String,
        can_retry: bool,
        stat_failed: bool,
    ) -> PerfStartFailure {
        let retry = can_retry;
        staged.record.producer.request_stop();
        staged.stat.producer.request_stop();
        if !retry {
            self.request_scoped_startup_stops();
        }
        let record_deadline = std::time::Instant::now() + staged.record.producer.stop_budget();
        let stat_deadline = std::time::Instant::now() + staged.stat.producer.stop_budget();
        let mut retry_disqualified = false;
        let mut peer_failure = None;
        let acceptable_cleanup = |completion: &measurements::ProducerCompletion, sibling| {
            if sibling && perf_sibling_cancelled_before_principal(completion) {
                true
            } else {
                perf_cleanup_confirmed(completion)
                    && (!sibling || perf_sibling_acceptable(completion))
            }
        };
        while (!staged.record.producer.worker_finished()
            && std::time::Instant::now() < record_deadline)
            || (!staged.stat.producer.worker_finished()
                && std::time::Instant::now() < stat_deadline)
        {
            if peer_failure.is_none()
                && let Err(error) = self.check_startup_collector_health()
            {
                peer_failure = Some(error);
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            let failed = if stat_failed {
                &mut staged.stat
            } else {
                &mut staged.record
            };
            if failed.producer.worker_finished()
                && let Some(completion) = failed.producer.poll().ok().flatten()
                && (!perf_cleanup_confirmed(&completion)
                    || completion.exit.is_none_or(|exit| exit.success())
                    || !failed
                        .startup_diagnostic(4096)
                        .is_ok_and(|text| retryable_startup_failure(&text)))
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            if (!staged.record.producer.worker_finished()
                && std::time::Instant::now() >= record_deadline)
                || (!staged.stat.producer.worker_finished()
                    && std::time::Instant::now() >= stat_deadline)
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            if staged.record.producer.worker_finished()
                && let Some(completion) = staged.record.producer.poll().ok().flatten()
                && !acceptable_cleanup(&completion, stat_failed)
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            if staged.stat.producer.worker_finished()
                && let Some(completion) = staged.stat.producer.poll().ok().flatten()
                && !acceptable_cleanup(&completion, !stat_failed)
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            if staged.record.producer.independent_early_failure()
                || staged.stat.producer.independent_early_failure()
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let settle =
            |collector: &mut Collector, deadline, sibling, session: &measurements::Session| {
                let completion =
                    collector.stop_optional_before(deadline, session._directory_owner.clone());
                if !acceptable_cleanup(&completion, sibling) {
                    session.request_scoped_startup_stops();
                }
                completion
            };
        for (collector, sibling) in [
            (&mut staged.record, stat_failed),
            (&mut staged.stat, !stat_failed),
        ] {
            if collector.producer.worker_finished()
                && let Some(completion) = collector.producer.poll().ok().flatten()
                && !acceptable_cleanup(&completion, sibling)
            {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
        }
        let (record, stat) = if stat_failed {
            let stat = settle(&mut staged.stat, stat_deadline, false, self);
            let record = settle(&mut staged.record, record_deadline, true, self);
            (record, stat)
        } else {
            let record = settle(&mut staged.record, record_deadline, false, self);
            let stat = settle(&mut staged.stat, stat_deadline, true, self);
            (record, stat)
        };
        let cleanup_confirmed =
            acceptable_cleanup(&record, stat_failed) && acceptable_cleanup(&stat, !stat_failed);
        for (collector, completion) in [(&staged.record, &record), (&staged.stat, &stat)] {
            let detail = format!(
                "{:?}; raw captures retained at {} and {}",
                completion.error,
                collector.captures[0].path().display(),
                collector.captures[1].path().display()
            );
            self.account_startup_custody(&collector.name, completion, &detail);
        }
        let sibling = if stat_failed { &record } else { &stat };
        let failed = if stat_failed { &stat } else { &record };
        let failed_nonzero = failed.exit.is_some_and(|exit| !exit.success());
        let failed_collector = if stat_failed {
            &staged.stat
        } else {
            &staged.record
        };
        let diagnostic = failed_collector.startup_diagnostic(4096);
        let diagnostic_retryable = diagnostic
            .as_ref()
            .is_ok_and(|text| retryable_startup_failure(text));
        let sibling_collector = if stat_failed {
            &staged.record
        } else {
            &staged.stat
        };
        let sibling_diagnostic = sibling_collector.startup_diagnostic(4096);
        let sibling_acceptable =
            perf_sibling_acceptable(sibling) || perf_sibling_cancelled_before_principal(sibling);
        let confirmed = [(&staged.record, record), (&staged.stat, stat)]
            .into_iter()
            .map(|(collector, completion)| {
                format!("{}: exit={:?}, stop_preceded_terminal_observation={:?}, cleanup_confirmed={:?}, capture_complete={}, error={:?}; raw captures retained at {} and {}", collector.name, completion.exit, completion.stop_preceded_terminal_observation, completion.guardian_cleanup_confirmed, completion.capture_complete, completion.error, collector.captures[0].path().display(), collector.captures[1].path().display())
            })
            .collect::<Vec<_>>();
        if peer_failure.is_none() {
            peer_failure = self.check_startup_collector_health().err();
            if peer_failure.is_some() {
                retry_disqualified = true;
                self.request_scoped_startup_stops();
            }
        }
        let detail = measurements::configured_collector_start_error(
            "perf",
            "perf",
            &format!(
                "{reason}; peer startup failure: {}; settled failed-producer diagnostic: {}; settled sibling diagnostic: {}; {}",
                peer_failure.as_deref().unwrap_or("none observed"),
                diagnostic.unwrap_or_else(|error| format!("unavailable: {error}")),
                sibling_diagnostic.unwrap_or_else(|error| format!("unavailable: {error}")),
                confirmed.join("; ")
            ),
        );
        if retry
            && !retry_disqualified
            && cleanup_confirmed
            && failed_nonzero
            && diagnostic_retryable
            && sibling_acceptable
        {
            PerfStartFailure::Retryable(detail)
        } else {
            self.request_scoped_startup_stops();
            PerfStartFailure::Terminal(detail)
        }
    }
}

#[cfg(target_os = "linux")]
enum PerfStartFailure {
    Retryable(String),
    Terminal(String),
}

#[cfg(target_os = "linux")]
fn perf_cleanup_confirmed(completion: &measurements::ProducerCompletion) -> bool {
    completion.guardian_cleanup_confirmed == Some(true)
        && completion.capture_complete
        && completion.error.is_none()
}

#[cfg(target_os = "linux")]
fn perf_sibling_acceptable(completion: &measurements::ProducerCompletion) -> bool {
    completion.stop_preceded_terminal_observation == Some(true)
        && completion.interruption_requested
        && completion.interruption_acknowledged
        && accepted_exit(completion.exit, true)
}

#[cfg(target_os = "linux")]
fn perf_sibling_cancelled_before_principal(completion: &measurements::ProducerCompletion) -> bool {
    completion.cancelled_before_principal
        && completion.guardian_cleanup_confirmed == Some(true)
        && completion.exit.is_none()
        && completion.error.as_deref() == Some("collector cancelled before principal admission")
}

#[cfg(target_os = "linux")]
fn perf_startup_exit(
    collector: &mut Collector,
    observed_exit: &mut bool,
) -> Result<Option<String>, String> {
    match collector.producer.startup_state()? {
        measurements::StartupPoll::PrincipalExited => {
            *observed_exit = true;
            Ok(Some(
                "collector principal exited; cleanup remains pending".into(),
            ))
        }
        measurements::StartupPoll::CaptureFailed(error) => Err(format!(
            "collector capture failed during startup: {error}; cleanup remains pending"
        )),
        measurements::StartupPoll::Complete(completion) => {
            if let Some(error) = completion.error {
                return Err(format!("collector capture failed during startup: {error}"));
            }
            *observed_exit = completion.exit.is_some_and(|exit| !exit.success());
            Ok(Some(format!(
                "continuous collector exited during startup: {:?}",
                completion.exit
            )))
        }
        measurements::StartupPoll::Running => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn startup_reason(collector: &Collector, reason: String) -> String {
    match collector.startup_diagnostic(4096) {
        Ok(diagnostic) if !diagnostic.is_empty() => format!("{reason}; perf stderr: {diagnostic}"),
        _ => reason,
    }
}

#[cfg(target_os = "linux")]
fn retryable_startup_failure(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    reason.contains("no such process") || reason.contains("thread/cpu maps")
}

#[cfg(target_os = "linux")]
fn preserve_failed_startup_files(
    directory: &std::path::Path,
    attempt: usize,
) -> Result<(), String> {
    for name in [
        "perf.data",
        "perf.stdout",
        "perf.stderr",
        "perf-stat.stdout",
        "perf-stat.stderr",
    ] {
        let source = directory.join(name);
        let metadata = match std::fs::symlink_metadata(&source) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "cannot inspect failed perf startup capture: {error}"
                ));
            }
        };
        if !metadata.is_file() {
            return Err(format!(
                "failed perf startup capture is not a regular file: {}",
                source.display()
            ));
        }
        let destination = directory.join(format!("{name}.startup-attempt-{attempt}"));
        std::fs::rename(&source, &destination).map_err(|error| {
            format!(
                "cannot preserve failed perf startup capture {}: {error}",
                source.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn startup_failure(collector: &mut Collector) -> Result<Option<String>, String> {
    // perf reports inaccessible PMUs immediately. Give its owned capture
    // worker one scheduling interval to observe that deterministic exit.
    std::thread::sleep(Duration::from_millis(25));
    collector.startup_exit()
}

// These are explicit failure bounds, never silent prefix limits. Diagnostics
// keep their separate 256 KiB bound. A measurement exceeding a bound fails
// without publishing plausible-looking partial totals or compressed timelines.
const MAX_STAT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_STAT_LINE: usize = 16 * 1024;
const MAX_STAT_POINTS: usize = 100_000;

#[derive(Default)]
struct PerfStat {
    metrics: BTreeMap<String, f64>,
    series: BTreeMap<String, Vec<f64>>,
    timestamps: BTreeMap<String, Vec<f64>>,
    quality: BTreeMap<String, EventQuality>,
}

#[derive(Default, serde::Serialize)]
struct EventQuality {
    observed_value: Option<f64>,
    /// Exact integer hardware counts, independent of graph rounding.
    observed_integer_count: Option<u64>,
    value_unit: &'static str,
    observed_rows: u64,
    unavailable_rows: u64,
    unknown_quality_rows: u64,
    known_event_runtime_ns: f64,
    min_running_pct: Option<f64>,
    max_running_pct: Option<f64>,
}

fn parse_perf_stat(reader: impl BufRead) -> Result<PerfStat, String> {
    parse_perf_stat_bounded(reader, MAX_STAT_BYTES)
}

fn parse_perf_stat_bounded(mut reader: impl BufRead, max_bytes: u64) -> Result<PerfStat, String> {
    let mut parsed = PerfStat::default();
    let mut line = Vec::new();
    let mut bytes = 0_u64;
    loop {
        line.clear();
        let count = reader
            .by_ref()
            .take(MAX_STAT_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("cannot read complete perf stat output: {error}"))?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if count > MAX_STAT_LINE || bytes > max_bytes {
            return Err(
                "perf stat output exceeds measurement parsing bounds; no partial totals published"
                    .into(),
            );
        }
        if !line.ends_with(b"\n") {
            return Err("unterminated perf stat output; no partial totals published".into());
        }
        let line = std::str::from_utf8(&line)
            .map_err(|_| "perf stat output is not UTF-8; no partial totals published")?;
        let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        let Some(event_index) = fields
            .iter()
            .position(|field| perf_metric_name(field).is_some())
        else {
            if line.contains(',') && !line.trim_start().starts_with('#') {
                return Err("unrecognized perf stat CSV row; no partial totals published".into());
            }
            continue;
        };
        if !matches!(event_index, 2 | 3) || fields.len() < event_index + 2 {
            return Err("malformed perf stat CSV row; no partial totals published".into());
        }
        let raw_value = event_index
            .checked_sub(2)
            .and_then(|index| fields.get(index))
            .ok_or("malformed perf stat counter; no partial totals published")?;
        let quality = parsed
            .quality
            .entry(fields[event_index].into())
            .or_default();
        quality.value_unit = if fields[event_index] == "task-clock" {
            "ms"
        } else {
            "count"
        };
        if matches!(*raw_value, "<not counted>" | "<not supported>") {
            quality.unavailable_rows += 1;
            continue;
        }
        let runtime = fields
            .get(event_index + 1)
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite() && *value >= 0.0);
        let running_pct = fields
            .get(event_index + 2)
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite() && (0.0..=100.0).contains(value));
        quality.observed_rows += 1;
        if let Some(runtime) = runtime {
            quality.known_event_runtime_ns += runtime;
            if !quality.known_event_runtime_ns.is_finite() {
                return Err("perf stat runtime overflow; no partial totals published".into());
            }
        }
        if let Some(pct) = running_pct {
            quality.min_running_pct = Some(quality.min_running_pct.map_or(pct, |old| old.min(pct)));
            quality.max_running_pct = Some(quality.max_running_pct.map_or(pct, |old| old.max(pct)));
        }
        if runtime.is_none() || running_pct.is_none() {
            quality.unknown_quality_rows += 1;
        }
        let value: f64 = raw_value
            .parse()
            .ok()
            .filter(|value: &f64| value.is_finite())
            .ok_or("invalid perf stat counter; no partial totals published")?;
        let Some(name) = perf_metric_name(fields[event_index]) else {
            continue;
        };
        if value < 0.0 {
            return Err("negative perf stat counter; no partial totals published".into());
        }
        let observed_value = quality.observed_value.unwrap_or(0.0) + value;
        if !observed_value.is_finite() {
            return Err("perf stat PMU counter overflow; no partial totals published".into());
        }
        quality.observed_value = Some(observed_value);
        if exact_hardware_event(fields[event_index]) {
            let integer = raw_value
                .parse::<u64>()
                .map_err(|_| "hardware counter is not an exact integer")?;
            quality.observed_integer_count = Some(
                quality
                    .observed_integer_count
                    .unwrap_or(0)
                    .checked_add(integer)
                    .ok_or("hardware counter integer overflow")?,
            );
        }
        let name = format!("perf.{name}");
        let timestamp = if event_index == 3 {
            Some(
                fields[0]
                    .parse::<f64>()
                    .ok()
                    .map(|seconds| seconds * 1_000.0)
                    .filter(|value| value.is_finite() && *value >= 0.0)
                    .ok_or("invalid perf stat interval timestamp; no partial totals published")?,
            )
        } else {
            None
        };
        let total = parsed.metrics.entry(name.clone()).or_default();
        *total += value;
        if !total.is_finite() {
            return Err("perf stat counter overflow; no partial totals published".into());
        }
        let values = parsed.series.entry(name.clone()).or_default();
        let timestamps = parsed.timestamps.entry(name).or_default();
        if let Some(timestamp) = timestamp {
            if timestamps.len() != values.len()
                || timestamps.last().is_some_and(|last| timestamp < *last)
            {
                return Err(
                    "inconsistent perf stat interval timestamps; no partial totals published"
                        .into(),
                );
            }
            // Hybrid CPUs may emit separate core/atom hardware counters for
            // the same interval. Sum those into one observed time point.
            if timestamps.last() == Some(&timestamp) {
                *values.last_mut().expect("timestamp has paired value") += value;
                continue;
            }
            timestamps.push(timestamp);
        } else if !timestamps.is_empty() {
            return Err(
                "mixed interval and aggregate perf stat output; no partial totals published".into(),
            );
        }
        if values.len() >= MAX_STAT_POINTS {
            return Err(
                "perf stat series exceeds measurement point bound; no partial totals published"
                    .into(),
            );
        }
        values.push(value);
    }
    parsed.timestamps.retain(|_, values| !values.is_empty());
    Ok(parsed)
}

#[cfg(test)]
pub(crate) fn parse_perf_stat_series(output: &str) -> BTreeMap<String, Vec<f64>> {
    parse_perf_stat(std::io::Cursor::new(output))
        .map(|parsed| parsed.series)
        .unwrap_or_default()
}

#[cfg(test)]
pub(crate) fn parse_perf_stat_metrics(output: &str) -> BTreeMap<String, f64> {
    // `perf stat -I` emits deltas, not cumulative snapshots. Scalar run
    // counters must sum those same observations used by the interval graphs.
    // A single non-interval observation retains its existing value.
    parse_perf_stat(std::io::Cursor::new(output))
        .map(|parsed| parsed.metrics)
        .unwrap_or_default()
}

fn exact_hardware_event(event: &str) -> bool {
    if super::arm_pmu::metric_name(event).is_some() {
        return true;
    }
    let event = event
        .strip_prefix("cpu_core/")
        .or_else(|| event.strip_prefix("cpu_atom/"))
        .and_then(|event| event.strip_suffix('/'))
        .unwrap_or(event);
    matches!(
        event,
        "cycles" | "instructions" | "cache-misses" | "branch-misses"
    )
}

fn perf_metric_name(event: &str) -> Option<&'static str> {
    if event.starts_with("armv8_pmuv3") {
        return super::arm_pmu::metric_name(event);
    }
    // On Intel hybrid CPUs `perf stat` expands an architected event into
    // separate `cpu_core/<event>/` and `cpu_atom/<event>/` rows. They remain
    // separate raw-quality observations, while ASB's validated scalar/series
    // aggregates deliberately sum their common architectural metric.
    let event = event
        .strip_prefix("cpu_core/")
        .or_else(|| event.strip_prefix("cpu_atom/"))
        .and_then(|event| event.strip_suffix('/'))
        .unwrap_or(event);
    match event {
        "task-clock" => Some("task_clock_ms"),
        "context-switches" => Some("context_switches"),
        "cpu-migrations" => Some("cpu_migrations"),
        "page-faults" => Some("page_faults"),
        "cycles" => Some("observed_cycles_count"),
        "instructions" => Some("observed_instructions_count"),
        "cache-misses" => Some("cache_misses_count"),
        "branch-misses" => Some("branch_misses_count"),
        // `perf` adds slots to a hybrid Topdown event group. Retain it as an
        // observed counter so its presence cannot invalidate the complete
        // process-scoped capture, even when no current analyzer consumes it.
        "slots" => Some("topdown_slots_count"),
        "topdown-fe-bound" => Some("topdown_fe_bound_count"),
        "topdown-be-bound" => Some("topdown_be_bound_count"),
        "l1d_cache_refill" => Some("observed_l1d_cache_refill_count"),
        "stall_backend" => Some("observed_stall_backend_count"),
        "stall_frontend" => Some("observed_stall_frontend_count"),
        _ => None,
    }
}

pub(crate) fn perf_permission_error() -> String {
    "perf was denied access to performance events. A restrictive kernel.perf_event_paranoid setting is one possible cause.\nWhat to do: if your administrator approves system-wide perf access, run:\n  sudo sysctl -w kernel.perf_event_paranoid=-1\nTo persist the setting across reboots:\n  printf 'kernel.perf_event_paranoid=-1\\n' | sudo tee /etc/sysctl.d/99-asb-perf.conf\nThis changes access for the whole host; containers, capabilities, security policy or other restrictions may still prevent tracing. ASB does not create sudoers rules for perf.".into()
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    fn wait_for_fixture_output(collector: &crate::measurements::Collector, expected: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !collector.captures[0]
            .startup_diagnostic(4096)
            .unwrap()
            .contains(expected)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "{} fixture did not publish {expected:?}",
                collector.name
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transient_activation_failure_retries_without_stopping_other_collectors() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-retry-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        let marker = root.join("attempted");
        let script = format!(
            "#!/usr/bin/python3\nimport os, signal, sys, time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nargs=sys.argv[1:]\ncontrol=args[args.index('--control')+1].split(',')\nif args[0]=='stat': open({stat_ready:?},'w').close()\nif args[0]=='record' and not os.path.exists({marker:?}):\n deadline=time.monotonic()+10\n while not os.path.exists({stat_ready:?}) and time.monotonic()<deadline: time.sleep(.005)\n if not os.path.exists({stat_ready:?}):\n  print('stat fixture did not become ready',file=sys.stderr,flush=True)\n  sys.exit(2)\n open({marker:?},'w').close()\n print('No such process',file=sys.stderr,flush=True)\n sys.exit(1)\nwith open(control[0][5:]) as f: f.readline()\nif args[0]=='stat':\n open({ready:?},'w').close()\n while not os.path.exists({release:?}): time.sleep(.005)\nwith open(control[1],'w') as f: f.write('ack\\n')\nwhile True: time.sleep(1)\n",
            marker = marker.to_string_lossy(),
            stat_ready = root.join("stat-handler-ready").to_string_lossy(),
            ready = root.join("activation-ready").to_string_lossy(),
            release = root.join("activation-release").to_string_lossy()
        );
        std::fs::write(&perf, script).unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        let peer_observation = peer_stop.clone();
        let exit_observed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release_exit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::measurements::inject_principal_exit_pause(
            exit_observed.clone(),
            release_exit.clone(),
        );
        let success = root.join("activation-ready");
        let release = root.join("activation-release");
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !exit_observed.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let observed_exit_before_cleanup =
                exit_observed.load(Ordering::Acquire) && !peer_observation.load(Ordering::Acquire);
            release_exit.store(true, Ordering::Release);
            while !success.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let healthy = observed_exit_before_cleanup
                && success.exists()
                && !peer_observation.load(Ordering::Acquire);
            std::fs::write(release, b"continue").unwrap();
            healthy
        });
        let result = session.attach_pid(target.id());
        assert!(marker.exists());
        assert!(root.join("stat-handler-ready").exists());
        assert!(session.dir.join("perf.stdout.startup-attempt-1").exists());
        assert!(
            observer.join().unwrap(),
            "retry stopped unrelated collector"
        );
        assert!(
            session
                .collectors
                .iter()
                .any(|collector| collector.name == "perf")
        );
        assert!(
            result.is_ok(),
            "retry did not complete successfully: {result:?}"
        );
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retry_survives_sibling_cancelled_before_principal_admission() {
        retry_with_sibling_cancelled_before_principal_admission(false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retry_rejects_cancelled_sibling_reservation_release_failure() {
        retry_with_sibling_cancelled_before_principal_admission(true);
    }

    #[cfg(target_os = "linux")]
    fn retry_with_sibling_cancelled_before_principal_admission(release_failure: bool) {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-unadmitted-")
                .unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        let marker = root.join("attempted");
        std::fs::write(&perf, format!("#!/usr/bin/python3\nimport os,signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\na=sys.argv[1:]\nif a[0]=='record' and not os.path.exists({marker:?}):\n open({marker:?},'w').close()\n print('No such process',file=sys.stderr,flush=True)\n sys.exit(1)\nc=a[a.index('--control')+1].split(',')\nwith open(c[0][5:]) as f: f.readline()\nwith open(c[1],'w') as f: f.write('ack\\n')\nwhile True: time.sleep(1)\n", marker=marker.to_string_lossy())).unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        super::PERF_STAT_BEFORE_PRINCIPAL
            .with(|fault| *fault.borrow_mut() = Some((reached.clone(), release.clone())));
        if release_failure {
            crate::measurements::TEST_RESERVATION_RELEASE_FAILURE
                .with(|fault| *fault.borrow_mut() = Some("perf-stat".into()));
        }
        session.stage_isolated_perf(target.id()).unwrap();
        let state = session.state::<super::PerfState>();
        let stat_stop = state
            .borrow()
            .staged
            .as_ref()
            .unwrap()
            .stat
            .producer
            .stop_request_handle()
            .unwrap();
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let reached_pause = reached.load(Ordering::Acquire);
            while !stat_stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = stat_stop.load(Ordering::Acquire);
            release.store(true, Ordering::Release);
            reached_pause && stopped
        });
        let first = session.activate_staged_perf_attempt(target.id(), true);
        assert!(observer.join().unwrap());
        if release_failure {
            match first {
                Err(super::PerfStartFailure::Terminal(error)) => assert!(
                    error.contains("cannot release unused raw capture reservation"),
                    "{error}"
                ),
                _ => panic!("reservation failure must be terminal"),
            }
            assert!(peer_stop.load(Ordering::Acquire));
        } else {
            match first {
                Err(super::PerfStartFailure::Retryable(_)) => (),
                _ => panic!("confirmed pre-admission sibling cancellation must permit a retry"),
            }
            assert!(!peer_stop.load(Ordering::Acquire));
            super::preserve_failed_startup_files(&session.dir, 1).unwrap();
            session.start_perf(target.id()).unwrap();
            assert!(session.dir.join("perf.stdout.startup-attempt-1").exists());
        }
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_perf_ack_is_terminal_even_with_retryable_stderr() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-ack-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\na=sys.argv[1:]\nc=a[a.index('--control')+1].split(',')\nprint('No such process',file=sys.stderr,flush=True)\nwith open(c[0][5:]) as f: f.readline()\nwith open(c[1],'w') as f: f.write('bad\\n')\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        let error = session.attach_pid(target.id()).unwrap_err();
        assert!(
            error.contains("invalid activation acknowledgement"),
            "{error}"
        );
        assert!(
            std::fs::read_to_string(session.dir.join("perf.stderr"))
                .unwrap()
                .contains("No such process")
        );
        assert!(error.contains("perf-stat: exit="), "{error}");
        assert!(peer_stop.load(Ordering::Acquire));
        assert!(!session.dir.join("perf.stdout.startup-attempt-1").exists());
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_preservation_failure_stops_peers_and_retains_cause() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-save-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        let stat_ready = root.join("stat-ready");
        std::fs::write(&perf, format!("#!/usr/bin/python3\nimport os,signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\na=sys.argv[1:]\nif a==['--version']:\n print('perf fixture')\n sys.exit(0)\nif a[0]=='record':\n deadline=time.monotonic()+10\n while not os.path.exists({ready:?}) and time.monotonic()<deadline: time.sleep(.005)\n if not os.path.exists({ready:?}):\n  print('stat fixture did not become ready',file=sys.stderr,flush=True)\n  sys.exit(2)\n print('No such process',file=sys.stderr,flush=True)\n sys.exit(1)\nopen({ready:?},'w').close()\nwhile True: time.sleep(1)\n", ready=stat_ready.to_string_lossy())).unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        assert!(
            !stat_ready.exists(),
            "version probe must not signal stat readiness"
        );
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        std::fs::create_dir(session.dir.join("perf.data.startup-attempt-1")).unwrap();
        let error = session.attach_pid(target.id()).unwrap_err();
        assert!(stat_ready.exists(), "{error}");
        assert!(error.contains("No such process"), "{error}");
        assert!(
            error.contains("cannot preserve failed perf startup"),
            "{error}"
        );
        assert!(peer_stop.load(Ordering::Acquire));
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_perf_is_owned_and_stopped_when_session_finishes_before_activation() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-stage-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        session.stage_isolated_perf(target.id()).unwrap();
        let state = session.state::<super::PerfState>();
        let handles = {
            let state = state.borrow();
            let staged = state.staged.as_ref().unwrap();
            [
                staged.record.producer.stop_request_handle().unwrap(),
                staged.stat.producer.stop_request_handle().unwrap(),
            ]
        };
        session.request_standalone_stop();
        assert!(handles.iter().all(|handle| handle.load(Ordering::Acquire)));
        let _ = session.finish_standalone();
        assert!(state.borrow().staged.is_none());
        assert!(target.try_wait().unwrap().is_none());
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_run_stops_staged_perf_before_blocked_execution_collector() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ExecutionCollector;
        impl CollectorAdapter for ExecutionCollector {
            fn id(&self) -> &'static str {
                "blocked-execution-fixture"
            }
            fn stop_at_execution_end(&self) -> bool {
                true
            }
            fn producer_policy(&self, _: &str) -> crate::measurements::ProducerPolicy {
                crate::measurements::ProducerPolicy {
                    stream_bytes: 4096,
                    graceful: Some(std::time::Duration::from_secs(2)),
                }
            }
        }
        static EXECUTION: ExecutionCollector = ExecutionCollector;
        struct WholeCollector;
        static WHOLE_HANDLE: std::sync::Mutex<Option<Arc<AtomicBool>>> =
            std::sync::Mutex::new(None);
        static WHOLE_EVENTS: std::sync::Mutex<Vec<crate::collectors::LifecycleEvent>> =
            std::sync::Mutex::new(Vec::new());
        impl CollectorAdapter for WholeCollector {
            fn id(&self) -> &'static str {
                "whole-run-fixture"
            }
            fn lifecycle_event(
                &self,
                _: &mut crate::measurements::Session,
                event: crate::collectors::LifecycleEvent,
            ) -> Result<(), String> {
                if matches!(
                    event,
                    crate::collectors::LifecycleEvent::RunFailed
                        | crate::collectors::LifecycleEvent::RunFinishing
                ) {
                    assert!(
                        !WHOLE_HANDLE
                            .lock()
                            .unwrap()
                            .as_ref()
                            .unwrap()
                            .load(Ordering::Acquire)
                    );
                    WHOLE_EVENTS.lock().unwrap().push(event);
                }
                Ok(())
            }
            fn producer_policy(&self, _: &str) -> crate::measurements::ProducerPolicy {
                crate::measurements::ProducerPolicy {
                    stream_bytes: 4096,
                    graceful: Some(std::time::Duration::from_secs(2)),
                }
            }
        }
        static WHOLE: WholeCollector = WholeCollector;
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-run-failed-")
                .unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        session.set_test_adapters(vec![&EXECUTION, &WHOLE, &super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        session.stage_isolated_perf(target.id()).unwrap();
        let state = session.state::<super::PerfState>();
        let handles = {
            let state = state.borrow();
            let staged = state.staged.as_ref().unwrap();
            [
                staged.record.producer.stop_request_handle().unwrap(),
                staged.stat.producer.stop_request_handle().unwrap(),
            ]
        };
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("whole.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("whole.stderr")).unwrap(),
        ];
        let whole = crate::measurements::Collector::fixture("whole", &WHOLE, captures);
        *WHOLE_HANDLE.lock().unwrap() = whole.producer.stop_request_handle();
        WHOLE_EVENTS.lock().unwrap().clear();
        session.collectors.push(whole);
        session.request_scoped_startup_stops();
        assert!(
            !WHOLE_HANDLE
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire)
        );
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("blocked.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("blocked.stderr")).unwrap(),
        ];
        let mut launch = crate::launch::ProcessLaunch::new("python3");
        launch
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg("print('ready',flush=True); import time; time.sleep(30)");
        let (command, route) = crate::measurements::producer_command(&mut launch).unwrap();
        session.collectors.push(
            crate::measurements::Collector::spawn("blocked", &EXECUTION, command, route, captures)
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(reached.load(Ordering::Acquire));
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !handles.iter().all(|handle| handle.load(Ordering::Acquire))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = handles.iter().all(|handle| handle.load(Ordering::Acquire));
            release.store(true, Ordering::Release);
            stopped
        });
        session
            .event(crate::collectors::LifecycleEvent::RunStarted)
            .unwrap();
        assert!(
            session
                .event(crate::collectors::LifecycleEvent::RunFailed)
                .is_err()
        );
        assert!(observer.join().unwrap());
        session
            .event(crate::collectors::LifecycleEvent::RunFinishing)
            .unwrap();
        assert_eq!(
            *WHOLE_EVENTS.lock().unwrap(),
            vec![
                crate::collectors::LifecycleEvent::RunFailed,
                crate::collectors::LifecycleEvent::RunFinishing
            ]
        );
        let _ = session.finish_standalone();
        *WHOLE_HANDLE.lock().unwrap() = None;
        WHOLE_EVENTS.lock().unwrap().clear();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_accepts_acknowledged_sigint_but_not_ambiguous_exit() {
        use std::os::unix::process::ExitStatusExt;
        let interrupted = std::process::ExitStatus::from_raw(libc::SIGINT);
        let completion = crate::measurements::ProducerCompletion::test_completed(interrupted)
            .with_stop_observation(Some(true))
            .with_interruption(true, true);
        assert!(super::perf_sibling_acceptable(&completion));
        let ambiguous = crate::measurements::ProducerCompletion::test_completed(interrupted)
            .with_stop_observation(Some(true));
        assert!(!super::perf_sibling_acceptable(&ambiguous));
        let premature = crate::measurements::ProducerCompletion::test_completed(
            std::process::ExitStatus::from_raw(0),
        )
        .with_stop_observation(Some(false));
        assert!(!super::perf_sibling_acceptable(&premature));
        let cancelled = crate::measurements::ProducerCompletion::test_failed(
            "collector cancelled before principal admission",
        )
        .with_cancelled_before_principal(true);
        assert!(super::perf_sibling_cancelled_before_principal(&cancelled));
        let unconfirmed = crate::measurements::ProducerCompletion::test_failed(
            "collector cancelled before principal admission",
        )
        .with_cancelled_before_principal(false);
        assert!(!super::perf_sibling_cancelled_before_principal(
            &unconfirmed
        ));
        let untyped = crate::measurements::ProducerCompletion::test_failed(
            "collector cancelled before principal admission",
        );
        assert!(!super::perf_sibling_cancelled_before_principal(&untyped));
        let release_failed = crate::measurements::ProducerCompletion::test_failed(
            "collector cancelled before principal admission; cannot release unused raw capture reservation",
        )
        .with_cancelled_before_principal(true);
        assert!(!super::perf_sibling_cancelled_before_principal(
            &release_failed
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_startup_rejects_successful_premature_completion() {
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-early-zero-")
                .unwrap();
        let captures = [
            crate::evidence::Capture::create(&root.join("out")).unwrap(),
            crate::evidence::Capture::create(&root.join("err")).unwrap(),
        ];
        let mut collector =
            crate::measurements::Collector::fixture("perf-stat", &super::ADAPTER, captures);
        collector.producer.request_stop();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !collector.producer.worker_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(collector.producer.worker_finished());
        let mut nonzero = true;
        let reason = super::perf_startup_exit(&mut collector, &mut nonzero)
            .unwrap()
            .unwrap();
        assert!(
            reason.contains("continuous collector exited during startup"),
            "{reason}"
        );
        assert!(!nonzero);
        drop(collector);
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_readiness_notices_failure_in_the_other_staged_producer() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        for failing in ["record", "stat"] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-perf-readiness-peer-",
            )
            .unwrap();
            let tools = root.join("tools");
            std::fs::create_dir_all(tools.join("bin")).unwrap();
            let perf = tools.join("bin/perf");
            let script = format!(
                "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\na=sys.argv[1:]\nc=a[a.index('--control')+1].split(',')\nif a[0]=='record' and {failing:?}=='record':\n with open(c[0][5:]) as f: f.readline()\n with open(c[1],'w') as f: f.write('ack\\n')\nwhile True: time.sleep(1)\n"
            );
            std::fs::write(&perf, script).unwrap();
            std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut target = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let mut session = crate::measurements::Session::start_with_collectors(
                &root.join("measurements"),
                &[],
                Some(&tools),
            )
            .unwrap();
            super::ADAPTER
                .configure(&mut session, &["perf".into()])
                .unwrap();
            let captures = [
                crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
                crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
            ];
            let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
            let peer_stop = peer.producer.stop_request_handle().unwrap();
            session.collectors.push(peer);
            session.set_test_adapters(vec![&super::ADAPTER]);
            session.set_test_measurement_target(
                crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
            );
            session.stage_isolated_perf(target.id()).unwrap();
            {
                let state = session.state::<super::PerfState>();
                let state = state.borrow();
                let staged = state.staged.as_ref().unwrap();
                let collector = if failing == "record" {
                    &staged.record
                } else {
                    &staged.stat
                };
                collector.producer.inject_test_early_failure();
            }
            let started = std::time::Instant::now();
            let error = match session.activate_staged_perf_attempt(target.id(), true) {
                Err(super::PerfStartFailure::Terminal(error)) => error,
                _ => panic!("sibling capture failure must be terminal"),
            };
            assert!(error.contains("injected capture failure"), "{error}");
            assert!(started.elapsed() < std::time::Duration::from_secs(8));
            assert!(peer_stop.load(Ordering::Acquire));
            let _ = session.finish_standalone();
            target.kill().unwrap();
            target.wait().unwrap();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn later_isolated_worker_failure_stops_staged_perf_before_cleanup() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct LaterFault {
            reached: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
        }
        impl CollectorAdapter for LaterFault {
            fn id(&self) -> &'static str {
                "later-worker-fault"
            }
            fn requires_pid(&self) -> bool {
                true
            }
            fn attach_isolated_pid(
                &self,
                session: &mut crate::measurements::Session,
                _: u32,
            ) -> Result<(), String> {
                let captures = [
                    crate::evidence::Capture::create(&session.dir.join("fault.stdout"))?,
                    crate::evidence::Capture::create(&session.dir.join("fault.stderr"))?,
                ];
                crate::measurements::inject_worker_spawn_failure(
                    self.reached.clone(),
                    self.release.clone(),
                );
                let mut launch = crate::launch::ProcessLaunch::new("/bin/sleep");
                launch.arg("30");
                let (command, route) = crate::measurements::producer_command(&mut launch)?;
                match crate::measurements::Collector::spawn(
                    "fault",
                    &super::ADAPTER,
                    command,
                    route,
                    captures,
                ) {
                    Ok(_) => Err("fixture unexpectedly started".into()),
                    Err(error) => Err(error),
                }
            }
        }
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-later-fault-")
                .unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nif sys.argv[1:] == ['--version']:\n print('perf fixture')\n sys.exit(0)\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let identity = crate::measurements::ProcessIdentity::read(target.id()).unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(identity);
        session.stage_isolated_perf(target.id()).unwrap();
        // The fake must install its SIGINT handler before the injected
        // startup failure asks the staged peers to stop. Otherwise the stop
        // may land during Python startup and spend perf's production grace
        // period waiting for a fixture that cannot handle it yet.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        for name in ["perf.stdout", "perf-stat.stdout"] {
            let path = session.dir.join(name);
            while !std::fs::read(&path).is_ok_and(|bytes| bytes.starts_with(b"ready\n")) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{name} fixture did not become ready"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        let state = session.state::<super::PerfState>();
        let handles = {
            let state = state.borrow();
            let staged = state.staged.as_ref().unwrap();
            [
                staged.record.producer.stop_request_handle().unwrap(),
                staged.stat.producer.stop_request_handle().unwrap(),
            ]
        };
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let adapter = Box::leak(Box::new(LaterFault {
            reached: reached.clone(),
            release: release.clone(),
        }));
        session.set_test_adapters(vec![&super::ADAPTER, adapter]);
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = reached.load(Ordering::Acquire)
                && handles.iter().all(|handle| handle.load(Ordering::Acquire));
            release.store(true, Ordering::Release);
            stopped
        });
        super::ADAPTER.configure(&mut session, &[]).unwrap();
        let error = session
            .attach_isolated_pid(identity.pid, identity.start_time_ticks)
            .unwrap_err();
        assert!(
            error.contains("injected collector worker spawn failure"),
            "{error}"
        );
        assert!(observer.join().unwrap());
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_staged_perf_retains_directory_lock_until_workers_settle() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-drop-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let measurements = root.join("measurements");
        let mut session =
            crate::measurements::Session::start_with_collectors(&measurements, &[], Some(&tools))
                .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
        session.stage_isolated_perf(target.id()).unwrap();
        let state = session.state::<super::PerfState>();
        let handles = {
            let state = state.borrow();
            let staged = state.staged.as_ref().unwrap();
            [
                staged.record.producer.stop_request_handle().unwrap(),
                staged.stat.producer.stop_request_handle().unwrap(),
            ]
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(reached.load(Ordering::Acquire));
        let lock = measurements.join(".asb-measurement-session.lock");
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !handles.iter().all(|handle| handle.load(Ordering::Acquire))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = handles.iter().all(|handle| handle.load(Ordering::Acquire));
            let locked = crate::output_lock::OutputLock::acquire_existing(&lock, "busy").is_err();
            release.store(true, Ordering::Release);
            (stopped, locked)
        });
        drop(session);
        assert_eq!(observer.join().unwrap(), (true, true));
        assert!(state.borrow().staged.is_none());
        assert!(target.try_wait().unwrap().is_none());
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_does_not_hide_independent_sibling_failure() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-sibling-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport sys\nif sys.argv[1]=='record': print('No such process',file=sys.stderr,flush=True)\nelse: print('Permission denied',file=sys.stderr,flush=True)\nsys.exit(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        session.stage_isolated_perf(target.id()).unwrap();
        let state = session.state::<super::PerfState>();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let finished = {
                let state = state.borrow();
                let staged = state.staged.as_ref().unwrap();
                staged.record.producer.worker_finished() && staged.stat.producer.worker_finished()
            };
            if finished {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let error = match session.activate_staged_perf_attempt(target.id(), true) {
            Err(super::PerfStartFailure::Terminal(error)) => error,
            _ => panic!("independent sibling failure must be terminal"),
        };
        assert!(error.contains("No such process"), "{error}");
        assert!(error.contains("Permission denied"), "{error}");
        assert!(peer_stop.load(Ordering::Acquire));
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_uses_only_failed_producer_diagnostic() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::Ordering;

        for failed in ["record", "stat"] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-diagnostic-")
                    .unwrap();
            let tools = root.join("tools");
            std::fs::create_dir_all(tools.join("bin")).unwrap();
            let perf = tools.join("bin/perf");
            let script = format!(
                "#!/usr/bin/python3\nimport signal,sys,time\na=sys.argv[1:]\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nif a[0]=={failed:?}:\n print('Permission denied',file=sys.stderr,flush=True)\n sys.exit(1)\nprint('No such process',file=sys.stderr,flush=True)\nif a[0]=='record':\n c=a[a.index('--control')+1].split(',')\n with open(c[0][5:]) as f: f.readline()\n with open(c[1],'w') as f: f.write('ack\\n')\nwhile True: time.sleep(1)\n"
            );
            std::fs::write(&perf, script).unwrap();
            std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut target = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let mut session = crate::measurements::Session::start_with_collectors(
                &root.join("measurements"),
                &[],
                Some(&tools),
            )
            .unwrap();
            super::ADAPTER
                .configure(&mut session, &["perf".into()])
                .unwrap();
            let captures = [
                crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
                crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
            ];
            let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
            let peer_stop = peer.producer.stop_request_handle().unwrap();
            session.collectors.push(peer);
            session.set_test_adapters(vec![&super::ADAPTER]);
            session.set_test_measurement_target(
                crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
            );
            session.stage_isolated_perf(target.id()).unwrap();
            let state = session.state::<super::PerfState>();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let ready = {
                    let state = state.borrow();
                    let staged = state.staged.as_ref().unwrap();
                    let failed_done = if failed == "record" {
                        staged.record.producer.worker_finished()
                    } else {
                        staged.stat.producer.worker_finished()
                    };
                    let sibling = if failed == "record" {
                        &staged.stat
                    } else {
                        &staged.record
                    };
                    failed_done
                        && sibling.captures[1]
                            .startup_diagnostic(4096)
                            .unwrap()
                            .contains("No such process")
                };
                if ready {
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let error = match session.activate_staged_perf_attempt(target.id(), true) {
                Err(super::PerfStartFailure::Terminal(error)) => error,
                _ => panic!("sibling diagnostic must not authorize retry"),
            };
            assert!(error.contains("Permission denied"), "{error}");
            assert!(error.contains("No such process"), "{error}");
            assert!(peer_stop.load(Ordering::Acquire));
            let _ = session.finish_standalone();
            target.kill().unwrap();
            target.wait().unwrap();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_capture_failure_stops_peers_before_blocked_cleanup() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let scope = crate::process_cleanup::test_support::Scope::new();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-perf-early-").unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let perf = tools.join("bin/perf");
        std::fs::write(&perf, "#!/usr/bin/python3\nimport signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n").unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
        let peer_stop = peer.producer.stop_request_handle().unwrap();
        session.collectors.push(peer);
        session.set_test_adapters(vec![&super::ADAPTER]);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
        session.stage_isolated_perf(target.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(reached.load(Ordering::Acquire));
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !peer_stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = peer_stop.load(Ordering::Acquire);
            release.store(true, Ordering::Release);
            stopped
        });
        let staged = session
            .state::<super::PerfState>()
            .borrow_mut()
            .staged
            .take()
            .unwrap();
        let result = session.fail_staged_perf(staged, "No such process".into(), true, false);
        assert!(
            observer.join().unwrap(),
            "peer was not stopped before blocked cleanup"
        );
        assert!(matches!(result, super::PerfStartFailure::Terminal(_)));
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_sibling_capture_failure_stops_peers_before_cleanup() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        for sibling in ["record", "stat"] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-perf-sibling-failure-",
            )
            .unwrap();
            let tools = root.join("tools");
            std::fs::create_dir_all(tools.join("bin")).unwrap();
            let trigger = root.join("trigger");
            let failed = if sibling == "record" {
                "stat"
            } else {
                "record"
            };
            let script = format!(
                "#!/usr/bin/python3\nimport os,signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nif sys.argv[1]=={failed:?}:\n while not os.path.exists({trigger:?}): time.sleep(.005)\n print('No such process',file=sys.stderr,flush=True)\n sys.exit(1)\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n",
                trigger = trigger.to_string_lossy()
            );
            let perf = tools.join("bin/perf");
            std::fs::write(&perf, script).unwrap();
            std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut target = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let mut session = crate::measurements::Session::start_with_collectors(
                &root.join("measurements"),
                &[],
                Some(&tools),
            )
            .unwrap();
            super::ADAPTER
                .configure(&mut session, &["perf".into()])
                .unwrap();
            let captures = [
                crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
                crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
            ];
            let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
            let peer_stop = peer.producer.stop_request_handle().unwrap();
            session.collectors.push(peer);
            session.set_test_measurement_target(
                crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
            );
            let reached = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            if sibling == "record" {
                crate::measurements::inject_early_capture_failure(reached.clone(), release.clone());
            } else {
                super::PERF_STAT_CAPTURE_FAILURE
                    .with(|fault| *fault.borrow_mut() = Some((reached.clone(), release.clone())));
            }
            session.stage_isolated_perf(target.id()).unwrap();
            let staged = session
                .state::<super::PerfState>()
                .borrow_mut()
                .staged
                .take()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(reached.load(Ordering::Acquire));
            std::fs::write(trigger, b"exit").unwrap();
            let failed_producer = if failed == "record" {
                &staged.record.producer
            } else {
                &staged.stat.producer
            };
            while !failed_producer.worker_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(failed_producer.worker_finished());
            let observer = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !peer_stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let stopped = peer_stop.load(Ordering::Acquire);
                release.store(true, Ordering::Release);
                stopped
            });
            let result =
                session.fail_staged_perf(staged, "No such process".into(), true, failed == "stat");
            assert!(
                observer.join().unwrap(),
                "peer was not stopped before sibling cleanup"
            );
            assert!(matches!(result, super::PerfStartFailure::Terminal(_)));
            let _ = session.finish_standalone();
            target.kill().unwrap();
            target.wait().unwrap();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_disqualification_stops_peers_while_sibling_cleanup_is_blocked() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        for (status, diagnostic, retryable) in [
            (0, "No such process", false),
            (1, "Permission denied", false),
            (1, "No such process", true),
        ] {
            let scope = crate::process_cleanup::test_support::Scope::new();
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-perf-pending-sibling-",
            )
            .unwrap();
            let tools = root.join("tools");
            std::fs::create_dir_all(tools.join("bin")).unwrap();
            let trigger = root.join("exit-record");
            let script = format!(
                "#!/usr/bin/python3\nimport os,signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nif sys.argv[1]=='record':\n while not os.path.exists({trigger:?}): time.sleep(.005)\n print({diagnostic:?},file=sys.stderr,flush=True)\n sys.exit({status})\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n",
                trigger = trigger.to_string_lossy()
            );
            let perf = tools.join("bin/perf");
            std::fs::write(&perf, script).unwrap();
            std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut target = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let mut session = crate::measurements::Session::start_with_collectors(
                &root.join("measurements"),
                &[],
                Some(&tools),
            )
            .unwrap();
            super::ADAPTER
                .configure(&mut session, &["perf".into()])
                .unwrap();
            let captures = [
                crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
                crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
            ];
            let peer = crate::measurements::Collector::fixture("peer", &super::ADAPTER, captures);
            let peer_stop = peer.producer.stop_request_handle().unwrap();
            session.collectors.push(peer);
            session.set_test_measurement_target(
                crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
            );
            session.stage_isolated_perf(target.id()).unwrap();
            let staged = session
                .state::<super::PerfState>()
                .borrow_mut()
                .staged
                .take()
                .unwrap();
            wait_for_fixture_output(&staged.stat, "ready\n");
            let reached = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            crate::measurements::pause_test_principal_exit(
                &staged.stat.producer,
                reached.clone(),
                release.clone(),
            );
            std::fs::write(trigger, b"exit").unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !staged.record.producer.worker_finished() && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(staged.record.producer.worker_finished());
            let observer = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if retryable {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                } else {
                    while !peer_stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                let observed = reached.load(Ordering::Acquire)
                    && (peer_stop.load(Ordering::Acquire) != retryable);
                release.store(true, Ordering::Release);
                observed
            });
            let result = session.fail_staged_perf(staged, "principal exited".into(), true, false);
            assert!(observer.join().unwrap());
            assert_eq!(
                matches!(result, super::PerfStartFailure::Retryable(_)),
                retryable
            );
            let _ = session.finish_standalone();
            target.kill().unwrap();
            target.wait().unwrap();
            scope.wait_finished();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_retry_stops_on_independent_peer_failure_during_sibling_cleanup() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let scope = crate::process_cleanup::test_support::Scope::new();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-perf-peer-during-retry-",
        )
        .unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(tools.join("bin")).unwrap();
        let trigger = root.join("record-exit");
        let perf = tools.join("bin/perf");
        let script = format!(
            "#!/usr/bin/python3\nimport os,signal,sys,time\nsignal.signal(signal.SIGINT,lambda *_:sys.exit(0))\nif sys.argv[1]=='record':\n while not os.path.exists({:?}): time.sleep(.005)\n print('No such process',file=sys.stderr,flush=True)\n sys.exit(1)\nprint('ready',flush=True)\nwhile True: time.sleep(1)\n",
            trigger.to_string_lossy()
        );
        std::fs::write(&perf, script).unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut session = crate::measurements::Session::start_with_collectors(
            &root.join("measurements"),
            &[],
            Some(&tools),
        )
        .unwrap();
        super::ADAPTER
            .configure(&mut session, &["perf".into()])
            .unwrap();
        let captures = [
            crate::evidence::Capture::create(&session.dir.join("peer.stdout")).unwrap(),
            crate::evidence::Capture::create(&session.dir.join("peer.stderr")).unwrap(),
        ];
        let peer = crate::measurements::Collector::fixture("perf", &super::ADAPTER, captures);
        let stop = peer.producer.stop_request_handle().unwrap();
        let observation = peer.producer.startup_observation().unwrap();
        session.collectors.push(peer);
        session.set_test_measurement_target(
            crate::measurements::ProcessIdentity::read(target.id()).unwrap(),
        );
        session.stage_isolated_perf(target.id()).unwrap();
        let staged = session
            .state::<super::PerfState>()
            .borrow_mut()
            .staged
            .take()
            .unwrap();
        wait_for_fixture_output(&staged.stat, "ready\n");
        let reached = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        crate::measurements::pause_test_principal_exit(
            &staged.stat.producer,
            reached.clone(),
            release.clone(),
        );
        std::fs::write(trigger, b"exit").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !staged.record.producer.worker_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(staged.record.producer.worker_finished());
        let observer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reached.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            observation.inject_test_failure();
            while !stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let stopped = stop.load(Ordering::Acquire);
            release.store(true, Ordering::Release);
            stopped
        });
        let result = session.fail_staged_perf(staged, "principal exited".into(), true, false);
        assert!(observer.join().unwrap());
        assert!(
            matches!(result, super::PerfStartFailure::Terminal(error) if error.contains("injected capture failure"))
        );
        let _ = session.finish_standalone();
        target.kill().unwrap();
        target.wait().unwrap();
        scope.wait_finished();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selected_record_scope_switches_without_changing_the_default() {
        assert_eq!(
            super::selected_record_args(42, None).unwrap(),
            super::record_args(42)
        );
        let args = super::selected_record_args(42, Some(&[3, 5])).unwrap();
        assert!(args.windows(2).any(|pair| pair == ["-C", "3,5"]));
        assert!(args.iter().any(|arg| arg == "-a"));
        assert!(!args.iter().any(|arg| arg == "-p"));
        assert!(super::selected_record_args(42, Some(&[])).is_err());
    }

    #[test]
    fn selected_stat_scope_switches_with_cpu_wide_recording() {
        let hardware_events = vec!["cycles".to_owned()];
        let process_tree = super::selected_stat_args(42, None, 1000, &hardware_events).unwrap();
        assert!(process_tree.windows(2).any(|pair| pair == ["-p", "42"]));
        assert!(process_tree.iter().any(|arg| arg == "--inherit"));
        let cpu_wide =
            super::selected_stat_args(42, Some(&[3, 5]), 1000, &hardware_events).unwrap();
        assert!(cpu_wide.windows(2).any(|pair| pair == ["-C", "3,5"]));
        assert!(cpu_wide.iter().any(|arg| arg == "-a"));
        assert!(!cpu_wide.iter().any(|arg| arg == "-p" || arg == "--inherit"));
        let plan = super::perf_stat_plan(None, None, &hardware_events, Some(&[3, 5]));
        assert_eq!(plan["scope"], "cpu-wide");
        assert_eq!(plan["logical_cpus"], serde_json::json!([3, 5]));
        assert_eq!(plan["system_wide"], true);
        assert_eq!(plan["inherit"], false);
    }

    #[test]
    fn cpu_wide_recording_allows_all_perf_helpers_to_start_before_failure() {
        assert_eq!(
            super::record_activation_timeout(false),
            std::time::Duration::from_secs(10)
        );
        assert_eq!(
            super::record_activation_timeout(true),
            std::time::Duration::from_secs(60)
        );
        assert_eq!(
            super::symbol_startup_timeout(false),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            super::symbol_startup_timeout(true),
            std::time::Duration::from_secs(60)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dense_startup_retries_only_transient_thread_map_failures() {
        assert!(super::retryable_startup_failure(
            "collector principal exited: No such process; perf stderr: Couldn't create thread/CPU maps"
        ));
        assert!(super::retryable_startup_failure(
            "Failure to open event 'cpu-clock': No such process"
        ));
        assert!(!super::retryable_startup_failure(
            "Failure to open any events: Operation not permitted"
        ));
        assert!(!super::retryable_startup_failure(
            "perf did not acknowledge event activation before the deadline"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_startup_captures_are_preserved_for_a_bounded_retry() {
        let root = std::env::temp_dir().join(format!(
            "asb-perf-startup-retry-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        for name in [
            "perf.data",
            "perf.stdout",
            "perf.stderr",
            "perf-stat.stdout",
            "perf-stat.stderr",
        ] {
            std::fs::write(root.join(name), b"failed startup").unwrap();
        }
        super::preserve_failed_startup_files(&root, 1).unwrap();
        for name in [
            "perf.data",
            "perf.stdout",
            "perf.stderr",
            "perf-stat.stdout",
            "perf-stat.stderr",
        ] {
            assert!(!root.join(name).exists());
            assert!(root.join(format!("{name}.startup-attempt-1")).is_file());
        }
        std::fs::create_dir(root.join("perf.data")).unwrap();
        let error = super::preserve_failed_startup_files(&root, 2).unwrap_err();
        assert!(error.contains("not a regular file"));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn symfs_marker_distinguishes_partial_complete_and_invalid_trees() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir_all(root.join("symfs")).unwrap();
        let marker = root.join("symfs-ready");
        assert!(super::usable_symfs(Some(&root)).is_none());
        std::fs::write(
            &marker,
            r#"{"schema_version":1,"missing_no_build_id_images":0}"#,
        )
        .unwrap();
        assert!(!super::usable_symfs(Some(&root)).unwrap().1);
        std::fs::write(
            &marker,
            r#"{"schema_version":1,"missing_no_build_id_images":0,"missing_build_id_images":2}"#,
        )
        .unwrap();
        assert!(super::usable_symfs(Some(&root)).unwrap().1);
        std::fs::write(
            &marker,
            r#"{"schema_version":1,"missing_no_build_id_images":1,"missing_build_id_images":0}"#,
        )
        .unwrap();
        assert!(super::usable_symfs(Some(&root)).unwrap().1);
        std::fs::write(
            &marker,
            r#"{"schema_version":1,"missing_no_build_id_images":0,"missing_build_id_images":-1}"#,
        )
        .unwrap();
        assert!(super::usable_symfs(Some(&root)).is_none());
        assert!(super::usable_symfs(None).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an existing local perf.data and matching perf tool"]
    fn installed_perf_record_streaming_validation() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/perf-stream-validation")
            .join(crate::tools::runtime::unique_id());
        std::fs::create_dir_all(&root).unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.tool_dir = Some(std::path::PathBuf::from(
            std::env::var_os("ASB_TEST_PERF_TOOLS").expect("ASB_TEST_PERF_TOOLS"),
        ));
        if let Some(cache) = std::env::var_os("ASB_TEST_PERF_CACHE") {
            session.set_artifact(super::SharedArtifact::PerfSymbolCache, cache.into());
        }
        let artifact = std::path::PathBuf::from(
            std::env::var_os("ASB_TEST_PERF_DATA").expect("ASB_TEST_PERF_DATA"),
        );
        super::validate_record(
            &mut session,
            &artifact,
            std::time::Duration::from_secs(300),
            1024 * 1024,
        )
        .unwrap();
        let quality = std::fs::read_to_string(root.join("perf-symbol-quality.json")).unwrap();
        println!("{quality}");
        let report: serde_json::Value = serde_json::from_str(&quality).unwrap();
        assert!(report["kernel_symbols"]["status"].as_str().is_some());
        session.set_artifact(super::SharedArtifact::ValidatedStackSamples, artifact);
        session.write_flamegraph().unwrap();
        let flamegraph: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("flamegraph.json")).unwrap()).unwrap();
        assert_eq!(flamegraph["status"], "completed");
        assert!(root.join("flamegraph.svg").is_file());
        println!("flamegraph={flamegraph}");
    }

    #[test]
    fn validation_summary_rejects_incomplete_or_inconsistent_counts() {
        assert_eq!(
            super::parse_validation_summary(
                &b"{\"schema_version\":1,\"decoded_frames\":8,\"unknown_frames\":2}"[..]
            )
            .unwrap(),
            (8, 2)
        );
        for input in [
            "",
            "{}",
            "{\"schema_version\":2,\"decoded_frames\":1,\"unknown_frames\":0}",
            "{\"schema_version\":1,\"decoded_frames\":1,\"unknown_frames\":2}",
            "{\"schema_version\":1,\"decoded_frames\":1}",
        ] {
            assert!(
                super::parse_validation_summary(input.as_bytes()).is_err(),
                "{input}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validation_service_streams_large_decode_and_reports_child_failure() {
        const ISOLATED: &str = "ASB_TEST_ISOLATED_PERF_VALIDATION_SERVICE";
        if std::env::var_os(ISOLATED).is_none() {
            let name = format!(
                "{}::validation_service_streams_large_decode_and_reports_child_failure",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        let executable = root.join("perf-fixture");
        std::fs::write(&executable, "#!/usr/bin/python3\nimport sys\nchunk = b'\\t1 [unknown] (module)\\n' * 4096\nfor _ in range(3000): sys.stdout.buffer.write(chunk)\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let args = vec![
            "validate-v1".into(),
            executable.as_os_str().to_owned(),
            "fixture.data".into(),
        ];
        assert!(super::streaming_validation_service(&args).is_ok());
        std::fs::write(
            &executable,
            "#!/usr/bin/python3\nimport sys\nsys.stdout.write('partial\\n')\nsys.exit(7)\n",
        )
        .unwrap();
        assert!(
            super::streaming_validation_service(&args)
                .unwrap_err()
                .contains("perf decoder failed")
        );
        assert!(super::streaming_validation_service(&args[..2]).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_perf_probe_identifies_the_actual_binary_and_missing_runtime_hint() {
        let path = std::path::Path::new("/project/tools/perf/bin/perf");
        let missing = super::perf_preflight_failure("stat", path, Some(127));
        assert!(missing.contains("/project/tools/perf/bin/perf --version"));
        assert!(missing.contains("asb tool install perf"));
        let other = super::perf_preflight_failure("record", path, Some(2));
        assert!(other.contains("/project/tools/perf/bin/perf record -- sleep 0.01"));
        assert!(!other.contains("runtime library"));
    }
    #[test]
    fn generic_and_hybrid_integer_counts_are_exact_and_never_cross_domains() {
        let data = super::parse_perf_stat(std::io::Cursor::new(
            "0.1,9007199254740993,,cycles,100,100.00,,\n0.1,11,,cpu_core/cycles/,100,100.00,,\n0.1,17,,cpu_atom/cycles/,100,100.00,,\n"
        )).unwrap();
        for (name, count) in [
            ("cycles", 9007199254740993_u64),
            ("cpu_core/cycles/", 11),
            ("cpu_atom/cycles/", 17),
        ] {
            assert_eq!(data.quality[name].observed_integer_count, Some(count));
        }
        for value in ["1.5", "18446744073709551616"] {
            let row = format!("0.1,{value},,cycles,100,100.00,,\n");
            assert!(super::parse_perf_stat(std::io::Cursor::new(row)).is_err());
        }
        assert!(
            super::parse_perf_stat(std::io::Cursor::new(
                "0.1,18446744073709551615,,cycles,100,100.00,,\n0.2,1,,cycles,100,100.00,,\n"
            ))
            .is_err()
        );
    }
    #[test]
    fn arm_integer_counts_preserve_precision_and_pmu_quality_identity() {
        let data = super::parse_perf_stat(std::io::Cursor::new(
            "0.1,9007199254740993,,armv8_pmuv3_0/cpu_cycles/,100000000,100.00,,\n0.1,17,,armv8_pmuv3_1/cpu_cycles/,100000000,100.00,,\n0.1,<not counted>,,armv8_pmuv3_0/inst_retired/,0,0.00,,\n"
        )).unwrap();
        assert_eq!(
            data.quality["armv8_pmuv3_0/cpu_cycles/"].observed_integer_count,
            Some(9007199254740993)
        );
        assert_eq!(
            data.quality["armv8_pmuv3_1/cpu_cycles/"].observed_integer_count,
            Some(17)
        );
        assert_eq!(
            data.quality["armv8_pmuv3_0/inst_retired/"].observed_integer_count,
            None
        );
        assert_eq!(
            data.quality["armv8_pmuv3_0/inst_retired/"].unavailable_rows,
            1
        );
        let overflow = "0.1,18446744073709551615,,armv8_pmuv3_0/cpu_cycles/,1,100.00,,\n0.2,1,,armv8_pmuv3_0/cpu_cycles/,1,100.00,,\n";
        assert!(super::parse_perf_stat(std::io::Cursor::new(overflow)).is_err());
    }
    use super::{record_args, stat_args};

    #[test]
    fn decoded_symbol_quality_counts_unknown_frames_across_chunks() {
        struct OneByte<'a>(&'a [u8]);
        impl std::io::Read for OneByte<'_> {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                output[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }
        let text =
            b"agent 123 sample\n\t123 function+1 (agent)\n\t456 [unknown] (agent)\n\t789 [unknown]";
        assert_eq!(super::symbol_quality(OneByte(text)).unwrap(), (3, 2));
        assert_eq!(super::symbol_quality(&b""[..]).unwrap(), (0, 0));
    }

    #[test]
    fn symbol_quality_is_visible_in_reports() {
        use crate::collectors::CollectorAdapter;
        assert!(super::ADAPTER.prioritizes_artifact("perf-symbol-quality.json"));
        assert!(super::ADAPTER.prioritizes_artifact("perf-record-scope.json"));
        assert!(
            super::ADAPTER
                .display_artifact("perf-record-scope.json")
                .is_some()
        );
        assert!(
            super::ADAPTER
                .display_artifact("perf-symbol-quality.json")
                .is_some()
        );
        assert!(super::ADAPTER.prioritizes_artifact("perf-symbol-custody.json"));
        assert!(
            super::ADAPTER
                .display_artifact("perf-symbol-custody.json")
                .is_some()
        );
        assert!(
            super::ADAPTER
                .display_artifact("not-symbol-quality.json")
                .is_none()
        );
    }

    #[test]
    fn permission_error_suggests_kernel_policy_not_sudoers() {
        let message = super::perf_permission_error();
        assert!(message.contains("kernel.perf_event_paranoid=-1"));
        assert!(message.contains("sudo sysctl -w kernel.perf_event_paranoid=-1"));
        assert!(message.contains("/etc/sysctl.d/99-asb-perf.conf"));
        assert!(message.contains("does not create sudoers rules"));
        assert!(!message.contains("sudoers.d"));
    }

    #[test]
    fn access_denial_detection_covers_perf_and_kernel_diagnostics() {
        assert!(super::perf_access_denied(
            b"Failure to open event 'cpu-clock': Operation not permitted"
        ));
        assert!(super::perf_access_denied(
            b"Access to performance monitoring is limited; perf_event_paranoid setting is 2"
        ));
        assert!(!super::perf_access_denied(
            b"event is not supported by this PMU"
        ));
    }

    #[test]
    fn recording_artifact_is_reserved_once_by_the_benchmark_user() {
        let directory = std::env::temp_dir().join(format!(
            "asb-perf-reservation-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let artifact = directory.join("perf.data");
        super::reserve_recording_artifact(&artifact).unwrap();
        assert!(artifact.is_file());
        assert!(super::reserve_recording_artifact(&artifact).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn symbol_custody_requires_a_recognized_receipt() {
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-receipts-")
            .unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let status = std::process::Command::new("true").status().unwrap();
        for (index, (bytes, expected)) in [
            ("not json", None),
            ("{}", None),
            ("{\"custody_status\":\"unknown\"}", None),
            ("{\"custody_status\":\"active\"}", Some("completed")),
            (
                "{\"custody_status\":\"target-exited-before-custody\"}",
                Some("unavailable"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.join(format!("receipt-{index}"));
            std::fs::write(&path, bytes).unwrap();
            let capture = crate::evidence::Capture::open(&path).unwrap();
            let result = super::process(
                &mut session,
                &crate::collectors::ProcessContext::new(
                    "perf-symbol-custody",
                    &status,
                    ["", ""],
                    [&capture, &capture],
                ),
            );
            match expected {
                Some(expected) => assert_eq!(result.unwrap().status, expected),
                None => assert!(result.is_err()),
            }
            assert!(path.exists());
        }
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_symbol_receipt_finalization_preserves_raw_captures() {
        use crate::measurements::{Collector, Producer, ProducerCompletion};
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-symbol-invalid-final-")
                .unwrap();
        let stdout = dir.join("perf-symbol-custody.stdout");
        let stderr = dir.join("perf-symbol-custody.stderr");
        let captures = [
            crate::evidence::Capture::create(&stdout).unwrap(),
            crate::evidence::Capture::create(&stderr).unwrap(),
        ];
        std::io::Write::write_all(&mut captures[0].writer().unwrap(), b"invalid json").unwrap();
        std::io::Write::write_all(&mut captures[1].writer().unwrap(), b"diagnostic").unwrap();
        let status = std::process::Command::new("true").status().unwrap();
        let mut completion = ProducerCompletion::test_completed(status);
        completion.guardian_cleanup_confirmed = Some(true);
        let mut session =
            crate::measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.collectors.push(Collector {
            name: "perf-symbol-custody".into(),
            adapter: &super::ADAPTER,
            producer: Producer::observed(completion),
            started: std::time::Instant::now(),
            captures,
        });
        let error = session.finish_standalone().unwrap_err();
        assert!(
            error.contains("invalid perf symbol custody receipt"),
            "{error}"
        );
        assert_eq!(std::fs::read(&stdout).unwrap(), b"invalid json");
        assert_eq!(std::fs::read(&stderr).unwrap(), b"diagnostic");
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("perf-symbol-custody.json")).unwrap())
                .unwrap();
        assert_eq!(result["status"], "failed");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_perf_stat_counters_into_stable_metrics() {
        let metrics = super::parse_perf_stat_metrics(
            "12.34,msec,task-clock,100.00,\n8,,context-switches,100.00,\n2,,cpu-migrations,100.00,\n4,,page-faults,100.00,\n1234,,cycles,100.00,\n567,,instructions,100.00,\n",
        );
        assert_eq!(metrics["perf.task_clock_ms"], 12.34);
        assert_eq!(metrics["perf.context_switches"], 8.0);
        assert_eq!(metrics["perf.cpu_migrations"], 2.0);
        assert_eq!(metrics["perf.page_faults"], 4.0);
        assert_eq!(metrics["perf.observed_cycles_count"], 1234.0);
        assert_eq!(metrics["perf.observed_instructions_count"], 567.0);
        let series = super::parse_perf_stat_series(
            "0.000,12.34,msec,task-clock,100.00,\n1.000,20.00,msec,task-clock,100.00,\n0.000,8,,context-switches,100.00,\n",
        );
        assert_eq!(series["perf.task_clock_ms"], vec![12.34, 20.0]);
        assert_eq!(series["perf.context_switches"], vec![8.0]);
    }

    #[test]
    fn complete_perf_stat_file_not_diagnostic_prefix_drives_totals_and_timestamps() {
        use std::io::Write;
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("perf-complete", None).attempt_id);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("perf-stat.stderr");
        let mut file = std::fs::File::create(&path).unwrap();
        // More than the former diagnostic cap; 800 observed seconds with a
        // deliberate missing interval must stay 800s, not compress to 799s.
        for interval in 1..=8000 {
            if interval == 500 {
                continue;
            }
            writeln!(
                file,
                "{:.3},2.00,msec,task-clock,100000000,100.00,,",
                interval as f64 / 10.0
            )
            .unwrap();
        }
        drop(file);
        assert!(path.metadata().unwrap().len() > 256 * 1024);
        let mut session =
            crate::measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let status = std::process::Command::new("true").status().unwrap();
        let capture = crate::evidence::Capture::open(&path).unwrap();
        let data = super::process(
            &mut session,
            &crate::collectors::ProcessContext::new(
                "perf-stat",
                &status,
                ["", "diagnostic prefix only"],
                [&capture, &capture],
            ),
        )
        .unwrap();
        assert_eq!(data.status, "completed");
        assert_eq!(data.metrics["perf.task_clock_ms"], 15998.0);
        assert_eq!(data.series["perf.task_clock_ms"].len(), 7999);
        assert_eq!(
            data.timestamps["perf.task_clock_ms"].last(),
            Some(&800_000.0)
        );
        assert_eq!(data.timestamps["perf.task_clock_ms"][499], 50_100.0);
        std::fs::remove_file(&path).unwrap();
        // A removed/replaced name cannot redirect the admitted source.
        std::fs::write(&path, "0.1,999,,cycles,1,\n").unwrap();
        let retained = super::process(
            &mut session,
            &crate::collectors::ProcessContext::new(
                "perf-stat",
                &status,
                ["", "1,,cycles,1,"],
                [&capture, &capture],
            ),
        )
        .unwrap();
        assert_eq!(retained.metrics, data.metrics);
        assert_eq!(retained.timestamps, data.timestamps);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "0.1,999,,cycles,1,\n"
        );
        drop(session);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn perf_stat_gaps_and_hybrid_counters_preserve_real_interval_offsets() {
        let parsed = super::parse_perf_stat(std::io::Cursor::new(
            "0.1,4,,cpu_core/cycles/,1,\n0.1,3,,cpu_atom/cycles/,1,\n0.2,<not counted>,,cpu_core/cycles/,0,\n0.5,9,,cpu_core/cycles/,1,\n"
        )).unwrap();
        assert_eq!(parsed.metrics["perf.observed_cycles_count"], 16.0);
        assert_eq!(parsed.series["perf.observed_cycles_count"], [7.0, 9.0]);
        assert_eq!(
            parsed.timestamps["perf.observed_cycles_count"],
            [100.0, 500.0]
        );
    }

    #[test]
    fn hybrid_pmu_aliases_normalize_all_selected_architectural_events() {
        let parsed = super::parse_perf_stat(std::io::Cursor::new(
            "0.1,2,,cpu_core/cache-misses/,1,\n0.1,3,,cpu_atom/cache-misses/,1,\n0.1,4,,cpu_core/branch-misses/,1,\n0.1,5,,cpu_atom/branch-misses/,1,\n0.1,6,,cpu_core/topdown-fe-bound/,1,\n0.1,7,,cpu_atom/topdown-fe-bound/,1,\n"
        )).unwrap();
        assert_eq!(parsed.metrics["perf.cache_misses_count"], 5.0);
        assert_eq!(parsed.metrics["perf.branch_misses_count"], 9.0);
        assert_eq!(parsed.metrics["perf.topdown_fe_bound_count"], 13.0);
    }

    #[test]
    fn raw_hybrid_counts_keep_pmu_quality_without_reversing_rounded_scaling() {
        let parsed = super::parse_perf_stat(std::io::Cursor::new(
            "0.1,400,,cpu_core/cycles/,100000000,99.00,,\n0.1,2,,cpu_atom/cycles/,1000,0.00,,\n0.2,<not counted>,,cpu_atom/cycles/,0,0.00,,\n0.3,9,,instructions,100,,\n"
        )).unwrap();
        assert_eq!(parsed.metrics["perf.observed_cycles_count"], 402.0);
        assert!(!parsed.metrics.contains_key("perf.cycles"));
        let atom = &parsed.quality["cpu_atom/cycles/"];
        assert_eq!(atom.observed_value, Some(2.0));
        assert_eq!(atom.min_running_pct, Some(0.0));
        assert_eq!(atom.known_event_runtime_ns, 1000.0);
        assert_eq!(atom.unavailable_rows, 1);
        assert_eq!(
            parsed.quality["cpu_core/cycles/"].observed_value,
            Some(400.0)
        );
        assert_eq!(parsed.quality["instructions"].unknown_quality_rows, 1);
        let args = stat_args(1234, 100, &[]);
        assert!(args.iter().any(|arg| arg == "--no-scale"));
        assert!(!args.iter().any(|arg| arg == "--all-cpus"));
    }

    #[test]
    fn perf_stat_refuses_partial_totals_on_invalid_or_excessive_input() {
        let two_rows = "0.1,2,,cycles,1,\n0.2,3,,cycles,1,\n";
        assert!(super::parse_perf_stat_bounded(std::io::Cursor::new(two_rows), 20).is_err());
        for suffix in [
            "0.2,NaN,,cycles,1,\n",
            "0.2,inf,,cycles,1,\n",
            "0.2,-1,,cycles,1,\n",
            "0.05,3,,cycles,1,\n",
            "not-time,3,,cycles,1,\n",
            "3,,cycles,1,\n",
            "0.2,4,,cpu_core/cyc",
            "0.2,4,,cycles",
            "0.2,4,,unknown-event,1,\n",
            "cycles,1,\n",
            "0.2,4,msec,extra,task-clock,1,\n",
            "0.2,4,,cycles\n",
        ] {
            let input = format!("0.1,2,,cycles,1,\n{suffix}");
            assert!(
                super::parse_perf_stat(std::io::Cursor::new(input)).is_err(),
                "{suffix}"
            );
        }
        assert!(
            super::parse_perf_stat(std::io::Cursor::new(vec![b'x'; super::MAX_STAT_LINE + 1]))
                .is_err()
        );
        assert!(super::parse_perf_stat(std::io::Cursor::new(vec![0xff, b'\n'])).is_err());
        let input = "1,,cycles,1,\n".repeat(super::MAX_STAT_POINTS + 1);
        assert!(super::parse_perf_stat(std::io::Cursor::new(input)).is_err());
        struct Fails;
        impl std::io::Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("fixture read failure"))
            }
        }
        assert!(super::parse_perf_stat(std::io::BufReader::new(Fails)).is_err());
    }

    #[test]
    fn scalar_perf_counters_sum_intervals_instead_of_reporting_the_final_sample() {
        let input = "0.100,12.34,msec,task-clock,100.00,\n0.200,20.00,msec,task-clock,100.00,\n0.100,8,,context-switches,100.00,\n0.200,2,,context-switches,100.00,\n0.200,<not supported>,,cycles,0,\n0.200,<not counted>,,instructions,0,\n";
        let metrics = super::parse_perf_stat_metrics(input);
        assert_eq!(metrics["perf.task_clock_ms"], 32.34);
        assert_eq!(metrics["perf.context_switches"], 10.0);
        assert!(!metrics.contains_key("perf.observed_cycles_count"));
        assert!(!metrics.contains_key("perf.observed_instructions_count"));
        for (name, values) in super::parse_perf_stat_series(input) {
            assert_eq!(metrics[&name], values.iter().sum::<f64>());
        }
        assert!(super::parse_perf_stat_metrics("unavailable\n").is_empty());
        assert!(
            super::parse_perf_stat_metrics("1e308,,cycles,100,\n1e308,,cycles,100,\n").is_empty()
        );
    }

    #[test]
    fn perf_record_is_root_attached_and_inherits_all_descendants() {
        assert_eq!(
            record_args(42),
            vec![
                "record",
                "-e",
                "cpu-clock",
                "-g",
                "-F",
                "199",
                "--inherit",
                "-p",
                "42"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn offline_decoder_environment_preserves_home_but_removes_loader_injection() {
        let home =
            std::env::temp_dir().join(format!("asb-perf-decoder-home-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let mut command = std::process::Command::new("sh");
        command.args([
            "-c",
            "test \"$HOME\" = \"$1\" && test -z \"${LD_PRELOAD+x}\"",
            "sh",
            home.to_str().unwrap(),
        ]);
        command.env("HOME", &home);
        command.env("LD_PRELOAD", "must-not-leak");
        super::configure_offline_decoder_environment(&mut command, &home);
        assert!(command.status().unwrap().success());
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn perf_stat_uses_the_same_process_tree_scope() {
        assert_eq!(
            stat_args(42, 1000, &[]),
            vec![
                "stat",
                "--no-scale",
                "-I",
                "1000",
                "-x,",
                "-e",
                "task-clock,context-switches,cpu-migrations,page-faults",
                "--inherit",
                "-p",
                "42"
            ]
        );
    }

    #[test]
    fn optional_platform_events_remain_on_the_process_tree_command() {
        let events = vec!["cycles".into(), "l1d_cache_refill".into()];
        let args = stat_args(42, 1000, &events);
        assert!(args.iter().any(|arg| arg
            == "task-clock,context-switches,cpu-migrations,page-faults,cycles,l1d_cache_refill"));
        assert!(args.windows(2).any(|pair| pair == ["-p", "42"]));
        assert!(!args.iter().any(|arg| arg == "-a"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attachment_rejects_asb_ancestors_and_unbound_process_generations() {
        use crate::measurements::ProcessIdentity;
        let runner = ProcessIdentity::read(std::process::id()).unwrap();
        assert!(
            super::validate_agent_target(runner.pid, Some(runner))
                .unwrap_err()
                .contains("includes ASB")
        );
        // Selecting ASB's parent would inherit ASB and its collectors too.
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let parent_pid = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let parent = ProcessIdentity::read(parent_pid).unwrap();
        assert!(
            super::validate_agent_target(parent.pid, Some(parent))
                .unwrap_err()
                .contains("includes ASB")
        );
        assert!(super::validate_agent_target(0, None).is_err());
        assert!(super::validate_agent_target(runner.pid, None).is_err());
        let stale = ProcessIdentity {
            start_time_ticks: runner.start_time_ticks + 1,
            ..runner
        };
        assert!(super::validate_agent_target(stale.pid, Some(stale)).is_err());
        assert!(super::validate_agent_target(runner.pid + 1, Some(runner)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attachment_accepts_a_separate_live_child_agent_root() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let identity = crate::measurements::ProcessIdentity::read(child.id());
        let result = super::validate_agent_target(child.id(), identity);
        let _ = child.kill();
        child.wait().unwrap();
        result.unwrap();
    }

    #[test]
    fn arm_groups_never_expand_collection_to_all_cpus_or_other_processes() {
        let events = vec!["{armv8_pmuv3_0/cpu_cycles/,armv8_pmuv3_0/inst_retired/}".into()];
        for args in [record_args(42), stat_args(42, 100, &events)] {
            assert_eq!(args.windows(2).filter(|pair| pair[0] == "-p").count(), 1);
            assert!(args.windows(2).any(|pair| pair == ["-p", "42"]));
            assert!(args.iter().any(|arg| arg == "--inherit"));
            assert!(!args.iter().any(|arg| matches!(
                arg.as_str(),
                "-a" | "--all-cpus" | "-C" | "--cpu" | "-G" | "--cgroup" | "--no-inherit"
            )));
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.contains("hisi_") || arg.contains("uncore"))
            );
        }
    }
}
