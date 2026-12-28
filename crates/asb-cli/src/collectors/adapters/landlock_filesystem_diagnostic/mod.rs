//! Landlock-restrictable interface use, independently of policy enrollment.
//!
//! A dispatcher result is never interpreted as Landlock's verdict or syscall
//! completion. The first production slice is filesystem hooks; unavailable
//! hooks are explicit evidence, not a claim that the interface was absent.
use crate::collectors::{
    ArtifactDisplay, CollectorAdapter, PreflightContext, PreflightUnavailable, ProcessContext,
    ProcessData, ReportCommand,
};
use crate::measurements;
use crate::measurements::turns;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

mod classification;
mod core_protocol;
mod coverage;
mod decoder;
mod detail;
#[cfg(not(test))]
mod epoch;
#[cfg(test)]
pub(crate) mod epoch;
mod events;
mod inventory;
mod network_observation;
mod program;
pub(crate) mod replay_observer;
mod report;

fn lifecycle_observation(
    event: core_protocol::LifecycleEvent,
) -> measurements::turn_attribution::LifecycleRecord {
    use measurements::turn_attribution::{LifecycleRecord, LifecycleTask};
    let task = |tgid, tid, ticks, generation, process_generation| LifecycleTask {
        tgid,
        tid,
        start_ticks: ticks,
        task_start_boottime_ns: Some(generation),
        process_start_boottime_ns: Some(process_generation),
    };
    let child = task(
        event.child_tgid,
        event.child_tid,
        event.child_start_ticks,
        event.child_generation,
        event.child_process_generation,
    );
    match event.kind {
        core_protocol::LifecycleKind::Fork => LifecycleRecord::Fork {
            parent: task(
                event.parent_tgid,
                event.parent_tid,
                event.parent_start_ticks,
                event.parent_generation,
                event.parent_process_generation,
            ),
            child,
            timestamp_kernel_monotonic_ns: event.timestamp_ns,
        },
        core_protocol::LifecycleKind::Exit => LifecycleRecord::Exit {
            task: child,
            timestamp_kernel_monotonic_ns: event.timestamp_ns,
        },
    }
}

fn lifecycle_capture_receipt(
    summary: &core_protocol::StreamSummary,
    length: u64,
) -> Option<serde_json::Value> {
    let target = summary.target?;
    summary.lifecycle?;
    Some(
        serde_json::json!({"schema_version":1,"collector":"landlock",
        "scope":"agent-tree","raw_bytes":length,
        "raw_sha256":format!("{:x}", sha2::digest::Output::<sha2::Sha256>::from(summary.sha256)),
        "target":{"pid":target.pid,"start_time_ticks":target.start_ticks,
            "attach":target.attach,"ticks_per_second":target.ticks_per_second},
        "attempt_identity":"unknown","boot_identity":"unknown","pid_namespace":"unknown",
        "capture_identity":"unknown"}),
    )
}

fn lifecycle_diagnostic(
    summary: &core_protocol::StreamSummary,
    attach: bool,
    evidence: &measurements::turn_attribution::LifecycleEvidence,
) -> serde_json::Value {
    evidence.document(
        serde_json::json!({"reconciliation":summary.lifecycle_reconciliation,
        "live_attach":attach,"integrity":summary.integrity,"reader_drained":false,
        "probe_loss":"unknown"}),
    )
}

/// A report-only consistency check. It does not establish capture ownership,
/// attempt identity, boot identity, namespace identity, or event completeness.
pub(crate) fn lifecycle_capture_matches(
    directory: &Path,
    raw: &mut std::fs::File,
    analysis: &serde_json::Value,
    sample: &serde_json::Value,
) -> bool {
    lifecycle_capture_matches_with_hook(directory, raw, analysis, sample, || {})
}

fn lifecycle_capture_matches_with_hook(
    directory: &Path,
    raw: &mut std::fs::File,
    analysis: &serde_json::Value,
    sample: &serde_json::Value,
    between_reads: impl FnOnce(),
) -> bool {
    use std::io::{BufReader, Seek};
    let check = || -> Result<bool, String> {
        if !capture_path_matches(directory, raw) {
            return Ok(false);
        }
        let before = raw.metadata().map_err(|error| error.to_string())?;
        raw.rewind().map_err(|error| error.to_string())?;
        let mut observations = measurements::turn_attribution::LifecycleEvidence::default();
        let attach = sample["capture_receipt"]["target"]["attach"]
            .as_bool()
            .ok_or("lifecycle capture mode unavailable")?;
        let summary = core_protocol::visit_lifecycle_with_losses(
            BufReader::new(&mut *raw),
            attach,
            |_| Ok(()),
            |event| {
                observations.observe(lifecycle_observation(event));
                Ok(())
            },
        )?;
        let Some(receipt) = lifecycle_capture_receipt(&summary, before.len()) else {
            return Ok(false);
        };
        if sample["capture_receipt"] != receipt
            || analysis["raw_capture_sha256"] != receipt["raw_sha256"]
            || analysis["raw_target"] != receipt["target"]
        {
            return Ok(false);
        }
        let mut expected = lifecycle_diagnostic(&summary, attach, &observations);
        expected["capture_receipt"] = receipt;
        if *sample != expected {
            return Ok(false);
        }
        between_reads();
        raw.rewind().map_err(|error| error.to_string())?;
        let replayed =
            core_protocol::visit_with_losses(BufReader::new(&mut *raw), attach, |_| Ok(()))?;
        let after = raw.metadata().map_err(|error| error.to_string())?;
        Ok(summary == replayed
            && before.len() == after.len()
            && before.modified().ok() == after.modified().ok()
            && capture_path_matches(directory, raw))
    };
    check().unwrap_or(false)
}

fn capture_path_matches(directory: &Path, raw: &std::fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(opened) = raw.metadata() else {
            return false;
        };
        let Ok(Some(current)) = crate::compare::open_landlock_capture(directory) else {
            return false;
        };
        let Ok(current) = current.metadata() else {
            return false;
        };
        opened.dev() == current.dev()
            && opened.ino() == current.ino()
            && opened.len() == current.len()
            && opened.modified().ok() == current.modified().ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (directory, raw);
        false
    }
}

pub(crate) fn supervisor_hook_totals(
    reader: impl std::io::Read,
    target: measurements::ProcessIdentity,
) -> Result<serde_json::Value, String> {
    supervisor_hook_stream(reader, target, |_| Ok(()))
}

pub(crate) fn supervisor_hook_stream(
    reader: impl std::io::Read,
    target: measurements::ProcessIdentity,
    mut emit: impl FnMut(&measurements::SupervisorHookObservation) -> Result<(), String>,
) -> Result<serde_json::Value, String> {
    supervisor_mixed_stream(reader, target, |record| match record {
        measurements::SupervisorStreamRecord::Hook(event) => emit(event),
        measurements::SupervisorStreamRecord::Marker(_) => Ok(()),
        measurements::SupervisorStreamRecord::Launch(_) => Ok(()),
        measurements::SupervisorStreamRecord::ChildLaunch(_) => Ok(()),
        measurements::SupervisorStreamRecord::LaunchNonce(_) => Ok(()),
        measurements::SupervisorStreamRecord::Lifecycle(_) => Ok(()),
    })
}

pub(crate) fn supervisor_mixed_stream(
    reader: impl std::io::Read,
    target: measurements::ProcessIdentity,
    emit: impl FnMut(measurements::SupervisorStreamRecord<'_>) -> Result<(), String>,
) -> Result<serde_json::Value, String> {
    let emit = std::cell::RefCell::new(emit);
    let mut counts = measurements::SupervisorHookCounts::default();
    let stream = core_protocol::visit_supervisor(
        reader,
        |event| {
            let observation = measurements::SupervisorHookObservation {
                sequence: event.sequence,
                pid: event.pid,
                tid: event.tid,
                generation: event.start_boottime_ns.ok_or("missing task generation")?,
                leader_generation: event
                    .process_start_boottime_ns
                    .ok_or("missing leader generation")?,
                hook_id: event.hook_id,
                entry_ns: event.entry_ns,
                exit_ns: event.exit_ns,
            };
            counts.observe(&observation)?;
            (emit.borrow_mut())(measurements::SupervisorStreamRecord::Hook(&observation))
        },
        |record| {
            let observation = measurements::SupervisorLifecycleObservation {
                sequence: record.sequence,
                fork: record.kind == core_protocol::LifecycleKind::Fork,
                parent_pid: record.parent_tgid,
                parent_tid: record.parent_tid,
                parent_generation: record.parent_generation,
                parent_leader_generation: record.parent_process_generation,
                child_pid: record.child_tgid,
                child_tid: record.child_tid,
                child_generation: record.child_generation,
                child_leader_generation: record.child_process_generation,
                timestamp_ns: record.timestamp_ns,
            };
            (emit.borrow_mut())(measurements::SupervisorStreamRecord::Lifecycle(
                &observation,
            ))
        },
        |marker| (emit.borrow_mut())(measurements::SupervisorStreamRecord::Marker(&marker)),
        |launch| (emit.borrow_mut())(measurements::SupervisorStreamRecord::Launch(&launch)),
        |child| (emit.borrow_mut())(measurements::SupervisorStreamRecord::ChildLaunch(&child)),
        |nonce| (emit.borrow_mut())(measurements::SupervisorStreamRecord::LaunchNonce(&nonce)),
    )?;
    if stream.target.is_none_or(|receipt| {
        receipt.pid != target.pid
            || receipt.start_ticks != target.start_time_ticks
            || !receipt.attach
    }) {
        return Err("supervisor Landlock capture target mismatch".into());
    }
    if !stream
        .hooks
        .iter()
        .any(|hook| hook.status == core_protocol::HookStatus::Attached)
        || stream.hooks.iter().any(|hook| {
            matches!(
                hook.status,
                core_protocol::HookStatus::AttachFailed
                    | core_protocol::HookStatus::VerifierRejected
            )
        })
    {
        return Err("Landlock hook attachment is incomplete; preserve the raw capture".into());
    }
    let integrity = &stream.integrity;
    let hook_quality = if integrity.ring_buffer_drops != 0
        || integrity.correlation_overflows != 0
        || integrity.unmatched_entries != 0
        || integrity.lifecycle_gaps != 0
        || integrity.reader_truncations != 0
    {
        "unavailable-recorded-loss"
    } else {
        "unqualified-live-attach"
    };
    Ok(
        serde_json::json!({"status":"observed", "quality":stream.replay_marker_status,
        "hook_quality":hook_quality, "hook_totals":counts.json(),
        "clock_ticks_per_second":stream.target.map(|target| target.ticks_per_second)}),
    )
}

pub(crate) fn supervisor_marker_observations(
    reader: impl std::io::Read,
    target: measurements::ProcessIdentity,
) -> Result<measurements::SupervisorObservations, String> {
    let mut markers = Vec::new();
    let mut events = Vec::new();
    let stream = core_protocol::visit_supervisor(
        reader,
        |event| {
            if events.len() >= measurements::MAX_SUPERVISOR_HOOK_EVENTS {
                return Err("supervisor hook observation limit exceeded".into());
            }
            let event = measurements::SupervisorHookObservation {
                sequence: event.sequence,
                pid: event.pid,
                tid: event.tid,
                generation: event.start_boottime_ns.ok_or("missing task generation")?,
                leader_generation: event
                    .process_start_boottime_ns
                    .ok_or("missing leader generation")?,
                hook_id: event.hook_id,
                entry_ns: event.entry_ns,
                exit_ns: event.exit_ns,
            };
            if !event.valid() {
                return Err("invalid supervisor hook identity or interval".into());
            }
            events.push(event);
            Ok(())
        },
        |_| Ok(()),
        |marker| {
            if markers.len() >= 8192 {
                return Err("supervisor marker observation limit exceeded".into());
            }
            markers.push(marker);
            Ok(())
        },
        |_| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
    )?;
    if stream.target.is_none_or(|receipt| {
        receipt.pid != target.pid
            || receipt.start_ticks != target.start_time_ticks
            || !receipt.attach
    }) {
        return Err("supervisor Landlock capture target mismatch".into());
    }
    let integrity = &stream.integrity;
    let hook_quality = if integrity.ring_buffer_drops != 0
        || integrity.correlation_overflows != 0
        || integrity.unmatched_entries != 0
        || integrity.lifecycle_gaps != 0
        || integrity.reader_truncations != 0
    {
        "unavailable-recorded-loss"
    } else {
        "unqualified-live-attach"
    };
    Ok((markers, events, stream.replay_marker_status, hook_quality))
}

#[cfg(test)]
pub(crate) fn boundary_fixture_ready(capture: &[u8]) -> Result<bool, String> {
    core_protocol::startup_ready(capture)
}

#[cfg(test)]
pub(crate) fn validate_complete_fixture_capture(capture: &[u8]) -> Result<(), String> {
    core_protocol::visit(capture, |_| Ok(())).map(|_| ())
}

#[cfg(test)]
pub(crate) fn validate_boundary_fixture(
    capture: &[u8],
    children: &[(u32, u64)],
) -> Result<usize, String> {
    let stream = core_protocol::decode(capture)?;
    let observed = stream
        .events
        .iter()
        .map(|event| (event.pid, event.start_ticks))
        .collect();
    validate_boundary_identities(&observed, children)?;
    Ok(stream.events.len())
}

#[cfg(test)]
fn validate_boundary_identities(
    observed: &std::collections::BTreeSet<(u32, u64)>,
    children: &[(u32, u64)],
) -> Result<(), String> {
    for child in children {
        if !observed.contains(child) {
            return Err(format!("missing Landlock events for child {child:?}"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn boundary_fixture_rejects_reused_process_ids() {
    let observed = [(20, 200)].into_iter().collect();
    assert!(validate_boundary_identities(&observed, &[(20, 200)]).is_ok());
    assert!(validate_boundary_identities(&observed, &[(20, 201)]).is_err());
}

pub(crate) use report::normalize_legacy_setter_display;
pub(crate) use report::verify_report_details_with_capture;

/// Decode a failed capture as a diagnostic only, never as qualified observations.
pub(crate) fn failed_capture_diagnostic(
    reader: impl std::io::Read,
    pid: u32,
    start_ticks: u64,
    attach: bool,
) -> Result<serde_json::Value, String> {
    let stream = core_protocol::visit_with_losses(reader, true, |_| Ok(()))?;
    let target = stream.target.ok_or("Landlock target receipt unavailable")?;
    if target.pid != pid || target.start_ticks != start_ticks || target.attach != attach {
        return Err("Landlock target receipt does not match the recorded target".into());
    }
    Ok(serde_json::json!({
        "schema_version":1,
        "status":"recorded-unverified",
        "attempt_association":"unverified",
        "capture_association":"unverified",
        "integrity":stream.integrity,
        "lifecycle_causes":stream.integrity.lifecycle_causes(),
        "capture_sha256":format!("{:x}", sha2::digest::Output::<sha2::Sha256>::from(stream.sha256)),
    }))
}

pub(crate) fn publish_turn_pages(
    directory: &Path,
    events: impl Iterator<Item = serde_json::Value>,
) -> Result<serde_json::Value, String> {
    detail::publish_turns(directory, events)
}

pub(crate) fn publish_operation_pages(
    directory: &Path,
    events: impl Iterator<Item = serde_json::Value>,
) -> Result<serde_json::Value, String> {
    detail::publish_operations(directory, events)
}

pub(crate) fn visit_pages(
    directory: &Path,
    manifest: &serde_json::Value,
    visit: impl FnMut(&[serde_json::Value]) -> Result<(), String>,
) -> Result<(), String> {
    detail::for_each_page(directory, manifest, visit)
}

/// Reconcile diagnostic turn links with the separately retained text capture.
#[cfg(test)]
fn verify_diagnostic_sources_from_files(
    directory: &Path,
    document: &serde_json::Value,
) -> Result<(), String> {
    let documents = crate::compare::read_evidence_snapshots(
        directory,
        &[
            ("agent-turns", 1024 * 1024),
            ("execution-window", 1024 * 1024),
            ("landlock-filesystem-diagnostic-analysis", 16 * 1024 * 1024),
        ],
    )?;
    verify_diagnostic_sources(directory, document, &documents)
}

pub(crate) fn verify_diagnostic_sources(
    directory: &Path,
    document: &serde_json::Value,
    documents: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<(), String> {
    let events = document["collectors"]["landlock-filesystem-diagnostic"]["events"]
        .as_array()
        .ok_or("diagnostic turn events missing")?;
    let analysis = documents
        .get("landlock-filesystem-diagnostic-analysis")
        .ok_or("diagnostic analysis missing")?;
    let hooks = analysis["coverage"]["attached_hooks"]
        .as_array()
        .ok_or("diagnostic attached hooks missing")?;
    let all = program::filesystem();
    let mut names = std::collections::BTreeSet::new();
    let mut probes = Vec::new();
    for hook in hooks {
        let hook = hook.as_str().ok_or("invalid diagnostic hook")?;
        if !names.insert(hook) {
            return Err("duplicate diagnostic hook".into());
        }
        probes.push(
            *all.iter()
                .find(|probe| probe.hook == hook)
                .ok_or("unknown diagnostic hook")?,
        );
    }
    let diagnostic_name = format!("{}.stdout", ADAPTER.id());
    let diagnostic_path = directory.join(&diagnostic_name);
    let raw_name = match std::fs::symlink_metadata(&diagnostic_path) {
        Ok(_) => diagnostic_name.as_str(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "landlock.stdout",
        Err(error) => return Err(format!("cannot inspect diagnostic capture: {error}")),
    };
    // The text decoder accepts up to 64 MiB, but production first reads the
    // complete output using the shared 16 MiB limit; do not attest a prefix.
    let raw = crate::compare::read_apparmor_evidence(
        directory,
        raw_name,
        crate::collectors::MAX_INPUT_BYTES,
    )?;
    if !raw.is_empty() && !raw.ends_with(b"\n") {
        return Err("diagnostic capture has incomplete final line".into());
    }
    let raw = std::str::from_utf8(&raw).map_err(|error| error.to_string())?;
    let parsed = decoder::parse(raw, &probes)?;
    let inventory = inventory::Inventory::bundled()?;
    let boundaries: turns::Boundaries = serde_json::from_value(
        documents
            .get("agent-turns")
            .ok_or("diagnostic turn boundaries missing")?
            .clone(),
    )
    .map_err(|error| error.to_string())?;
    boundaries.validate(Some(boundaries.total_turns))?;
    let execution = documents
        .get("execution-window")
        .ok_or("diagnostic independent clock witness missing")?;
    let expected = serde_json::json!({
        "boot_domain": boundaries.kernel_monotonic_boot_domain,
        "offset_seconds": boundaries.kernel_monotonic_offset_seconds,
        "offset_nanos": boundaries.kernel_monotonic_offset_nanos,
    });
    if expected["boot_domain"].is_null()
        || execution["phase_clock_begin"] != expected
        || execution["phase_clock_end"] != expected
    {
        return Err("diagnostic independent clock witness does not match turn boundaries".into());
    }
    let boundaries = boundaries.with_edge_attribution_envelope(None);
    let clock = boundaries
        .kernel_monotonic_clock()
        .ok_or("diagnostic source clock unavailable")?;
    if document["clock_domain"] != boundaries.clock_domain
        || document["collectors"]["landlock-filesystem-diagnostic"]["source_evidence"]["clock_domain"]
            != boundaries.clock_domain
    {
        return Err("diagnostic source clock mismatch".into());
    }
    let mut recorded = events.iter();
    for (id, usage) in parsed.events {
        if let Some(expected) = usage.turn_event(id, &inventory, &clock, &boundaries)? {
            let actual = recorded.next().ok_or("diagnostic turn event missing")?;
            if *actual != serde_json::to_value(expected).map_err(|error| error.to_string())? {
                return Err("diagnostic turn event differs from raw capture".into());
            }
        }
    }
    if recorded.next().is_some() {
        return Err("diagnostic turn event absent from raw capture".into());
    }
    Ok(())
}

pub(crate) struct LandlockCollector;
pub(crate) static ADAPTER: LandlockCollector = LandlockCollector;

/// The completed, bounded CO-RE path.  It intentionally remains distinct
/// from `LandlockCollector`, whose bpftrace transport is useful only as a
/// diagnostic and cannot establish loss-free coverage.
pub(crate) struct LandlockCoreCollector;
pub(crate) static CORE_ADAPTER: LandlockCoreCollector = LandlockCoreCollector;

#[derive(Default)]
struct CoreState {
    prepared: bool,
    enabled: bool,
    object: Option<std::path::PathBuf>,
    attached: bool,
    attach: bool,
    capture_quota: Option<u64>,
    attach_integrity_failure: bool,
    clock: Option<turns::KernelMonotonicClock>,
    turn_clock: Option<turns::KernelMonotonicClock>,
    events: Vec<(u64, events::Usage)>,
    capture: Option<crate::evidence::Capture>,
    candidate_count: usize,
    classification_complete: Option<bool>,
    capture_summary: Option<core_protocol::StreamSummary>,
    consistency_admission: Option<measurements::capture_consistency::Admission>,
    consistency_receipt: Option<serde_json::Value>,
    reason: Option<String>,
    turn_attribution_error: Option<String>,
}

#[cfg(target_os = "linux")]
pub(crate) fn supervisor_finalization_ready(
    session: &mut measurements::Session,
) -> Result<(), String> {
    let state = session.state::<CoreState>();
    let state = state.borrow();
    if !state.attached || !state.attach || state.clock.is_none() {
        return Err("Landlock admission or clock is incomplete; preserve the raw capture".into());
    }
    Ok(())
}

fn core_prerequisites(
    tools: Option<&Path>,
    diagnostic: bool,
    probe: bool,
) -> Result<std::path::PathBuf, String> {
    let tools = tools.ok_or("initialize an ASB project with `asb init`")?;
    let executable = measurements::resolve_executable(Some(tools), "landlock-core");
    let object = tools.join("landlock-core/landlock_core.bpf.o");
    if !executable.is_file() || !object.is_file() {
        return Err("Landlock collection requires the project-local helper and object. Run `asb tool install landlock-core` and retry.".into());
    }
    crate::tools::landlock_core::require_current_sources(&tools.join("landlock-core"))?;
    if !probe {
        if diagnostic {
            crate::collectors::standalone_privilege("landlock-core")?;
        } else if !measurements::passwordless_sudo_available() {
            return Err(measurements::passwordless_sudo_error(
                "landlock-core",
                &executable,
            ));
        }
    }
    Ok(object)
}

fn standalone_landlock_check(
    tools: Option<&Path>,
    _diagnostic: bool,
    probe: bool,
) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("use a supported Linux host".into());
    }
    crate::collectors::standalone_lsm("landlock")?;
    crate::collectors::standalone_btf()?;
    core_prerequisites(tools, true, probe)?;
    Ok(())
}

impl CollectorAdapter for LandlockCoreCollector {
    fn supports_standalone(&self) -> bool {
        true
    }
    fn supports_standalone_attachment_probe(&self) -> bool {
        true
    }
    fn standalone_events(
        &self,
        directory: &Path,
        analysis: &serde_json::Value,
        visit: &mut dyn FnMut(&serde_json::Value) -> Result<(), String>,
    ) -> Result<Option<serde_json::Value>, String> {
        let verified =
            report::verify_report_details_and_qualification_from_files(directory, analysis, None)?;
        detail::for_each_page(
            directory,
            &analysis["captured_hook_event_pages"],
            |events| {
                for event in events {
                    let mut display_event = event.clone();
                    normalize_legacy_setter_display(&mut display_event);
                    visit(&display_event)?;
                }
                Ok(())
            },
        )?;
        Ok(Some(serde_json::json!({
            "raw_capture_bound": verified.raw_capture_bound,
            "integrity_losses": verified.integrity_losses,
            "observation_complete": false,
            "capture_mode": if analysis["coverage"]["live_attach_unmatched_return_accounting_qualified"] == false { "attach" } else { "run" },
            "unmatched_return_accounting_qualified": analysis["coverage"]["live_attach_unmatched_return_accounting_qualified"] != false,
        })))
    }
    fn standalone_labels<'a>(&self, event: &'a serde_json::Value) -> (&'a str, &'a str) {
        (
            event["dispatcher"].as_str().unwrap_or("unavailable"),
            event["classification"].as_str().unwrap_or("unavailable"),
        )
    }
    fn standalone_check(
        &self,
        tools: Option<&Path>,
        options: &crate::collectors::StandaloneOptions,
    ) -> Option<Result<(), String>> {
        Some(standalone_landlock_check(tools, false, options.scoped_sudo))
    }
    fn standalone_diagnostic_check(
        &self,
        tools: Option<&Path>,
        options: &crate::collectors::StandaloneOptions,
    ) -> Option<Result<(), String>> {
        Some(standalone_landlock_check(tools, true, options.scoped_sudo))
    }
    fn standalone_features(
        &self,
        tools: Option<&Path>,
        options: &crate::collectors::StandaloneOptions,
        project: Option<&Path>,
    ) -> Vec<crate::collectors::StandaloneFeature> {
        use crate::collectors::{
            self, StandaloneFeature, StandaloneRemediation, StandaloneSetupAction,
        };
        let lsm = collectors::standalone_lsm("landlock");
        let lsm_observation =
            collectors::lsm_config_observation_for_failure(&lsm, "CONFIG_SECURITY_LANDLOCK");
        let helper = collectors::standalone_tool(
            tools,
            "landlock-core",
            "landlock_core.bpf.o",
            crate::tools::landlock_core::require_current_sources,
        );
        let (build_observation, build_advice) = if helper.is_err() {
            crate::tools::core_build::advice()
        } else {
            (None, Vec::new())
        };
        vec![
            StandaloneFeature {
                name: "Landlock LSM",
                result: lsm,
                description: "Active Landlock security module",
                remediation: Some(StandaloneRemediation {
                    description: "Consult the host administrator: enabling Landlock may require a kernel with Landlock support and a boot configuration change followed by a reboot.",
                    action: None,
                    advice: collectors::lsm_inspection_advice(),
                    observation: lsm_observation,
                    requires_privilege: true,
                    persistent: true,
                }),
            },
            StandaloneFeature {
                name: "Landlock BTF",
                result: collectors::standalone_btf(),
                description: "Kernel type information for CO-RE probes",
                remediation: Some(StandaloneRemediation {
                    description: "Ensure sysfs is mounted and use a kernel exposing vmlinux BTF; changing the kernel may require a reboot.",
                    action: None,
                    advice: collectors::btf_inspection_advice(),
                    observation: None,
                    requires_privilege: true,
                    persistent: true,
                }),
            },
            StandaloneFeature {
                name: "Landlock helper",
                result: helper,
                description: "Current project helper and BPF object",
                remediation: Some(StandaloneRemediation {
                    description: "Install or update the project-local helper in the selected ASB project.",
                    action: Some(StandaloneSetupAction::InstallTool("landlock-core")),
                    advice: build_advice,
                    observation: build_observation,
                    requires_privilege: false,
                    persistent: true,
                }),
            },
            StandaloneFeature {
                name: "Landlock privilege",
                result: if options.scoped_sudo {
                    collectors::standalone_probe_privilege()
                } else {
                    collectors::standalone_privilege("landlock-core")
                },
                description: "Helper authorization is checked during collector startup",
                remediation: Some(StandaloneRemediation {
                    description: "Ask the host administrator to authorize the exact helper invocation; tracing helpers have privileged access.",
                    action: None,
                    advice: collectors::scoped_privilege_advice("landlock", project),
                    observation: None,
                    requires_privilege: true,
                    persistent: true,
                }),
            },
        ]
    }
    fn must_run_during_execution(&self, _: &str) -> bool {
        true
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "landlock-core <project-local CO-RE object> <verified agent root TGID>",
            scope: "verified agent process tree",
        }
    }
    fn default_enabled(&self) -> bool {
        false
    }
    fn description(&self) -> &'static str {
        "Bounded observations of Landlock-restrictable interface usage"
    }
    fn id(&self) -> &'static str {
        "landlock"
    }
    fn accepts_selection(&self, selection: &str) -> bool {
        selection == self.id()
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_LANDLOCK")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("landlock-core")
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        name.starts_with("landlock.")
            || name.ends_with("landlock-analysis.json")
            || name.ends_with("landlock-session-temporal.json")
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        name.ends_with("landlock-analysis.json")
            .then_some(ArtifactDisplay::Status {
                class: "landlock-analysis",
                label: "Landlock analysis",
                suffix: "JSON",
            })
    }
    fn estimated_disk_mib(&self) -> u64 {
        128
    }
    fn preflight_unavailable(
        &self,
        selected: &[String],
        tools: Option<&Path>,
    ) -> Option<PreflightUnavailable> {
        crate::collectors::selected_or_environment(self.id(), selected).then(|| {
            PreflightUnavailable::missing_executable(
                &measurements::resolve_executable(tools, "landlock-core"),
                tools,
                "landlock-core",
            )
        })?
    }
    fn preflight(&self, context: &mut PreflightContext<'_>) -> Result<(), String> {
        let enabled = crate::collectors::selected_or_environment(self.id(), context.selected);
        let mut state = CoreState {
            prepared: true,
            enabled,
            attach: context.standalone && context.standalone_options.attach,
            ..Default::default()
        };
        if !enabled {
            *context.states.state::<CoreState>().borrow_mut() = state;
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if context.standalone_options.supervisor_capture {
            state.capture_quota = Some(measurements::supervisor_stream::capture_quota(
                measurements::supervisor_stream::LANDLOCK_QUOTA_ENV,
            )?);
        }
        let object = core_prerequisites(
            context.tool_dir,
            context.standalone,
            context.standalone && context.standalone_options.scoped_sudo,
        )?;
        context.sudo_collectors.insert("landlock-core".into());
        state.object = Some(object);
        *context.states.state::<CoreState>().borrow_mut() = state;
        Ok(())
    }
    fn configure(&self, session: &mut measurements::Session, _: &[String]) -> Result<(), String> {
        session
            .state::<CoreState>()
            .borrow()
            .prepared
            .then_some(())
            .ok_or_else(|| "Landlock CO-RE preparation state is missing".into())
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.attach_landlock_core(pid)
    }
    fn producer_policy(&self, _: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: 64 * 1024 * 1024,
            graceful: Some(std::time::Duration::from_secs(300)),
        }
    }
    fn retain_raw_on_processing_failure(&self) -> bool {
        true
    }
    fn retain_raw_on_success(&self) -> bool {
        true
    }
    fn retain_stdout_diagnostic(&self) -> bool {
        false
    }
    fn process(
        &self,
        session: &mut measurements::Session,
        context: &ProcessContext<'_>,
    ) -> Result<ProcessData, String> {
        let mut data = ProcessData::from_output(context);
        if context.name != self.id() {
            return Ok(data);
        }
        if data.status != "completed" {
            return Err("Landlock CO-RE collector did not complete; no interface-use evidence is authorized".into());
        }
        #[cfg(target_os = "linux")]
        if session
            .state::<CoreState>()
            .borrow()
            .capture_quota
            .is_some()
        {
            {
                let state = session.state::<CoreState>();
                let state = state.borrow();
                if !state.attached || !state.attach || state.clock.is_none() {
                    return Err(
                        "Landlock admission or clock is incomplete; preserve the raw capture"
                            .into(),
                    );
                }
            }
            let target = session
                .measurement_target()
                .ok_or("supervisor Landlock target unavailable")?;
            let deadline = session.supervisor_settlement_deadline()?;
            let capture = context.duplicate_stdout_stopped()?;
            let owner = session._directory_owner.clone();
            let observation =
                measurements::supervisor_stream::project_bounded(deadline, move || {
                    let _owner = owner;
                    capture.verify_stopped()?;
                    let observation = supervisor_hook_totals(
                        std::io::BufReader::new(capture.supervisor_reader()?),
                        target,
                    )?;
                    capture.verify_stopped()?;
                    Ok::<_, String>(observation)
                })??;
            if observation["hook_quality"] == "unavailable-recorded-loss" {
                return Err(
                    "supervisor Landlock capture recorded integrity losses; raw evidence retained"
                        .into(),
                );
            }
            data.metrics.insert(
                "landlock.captured_events".into(),
                observation["hook_totals"]["observed"]
                    .as_u64()
                    .ok_or("supervisor Landlock event count unavailable")? as f64,
            );
            return Ok(data);
        }
        let inventory = inventory::Inventory::bundled()?;
        let capture = context.retain_stdout()?;
        let live_attach = session.state::<CoreState>().borrow().attach;
        let mut events = Vec::new();
        let mut count = 0usize;
        let mut classification_complete = true;
        let mut network = network_observation::NetworkObservation::default();
        let stream = core_protocol::visit_with_losses(
            std::io::BufReader::new(capture.reader()?),
            live_attach,
            |event| {
                classification_complete &= !event.classification_unqualified(&inventory);
                if let Some(usage) = event.usage(&inventory)? {
                    usage.validate(&inventory)?;
                    network.observe(&usage);
                    count += 1;
                    if count <= 1024 {
                        events.push((event.sequence, usage));
                    }
                }
                Ok(())
            },
        )?;
        let expected = session.measurement_target();
        if stream.target.is_none_or(|receipt| {
            Some(measurements::ProcessIdentity {
                pid: receipt.pid,
                start_time_ticks: receipt.start_ticks,
            }) != expected
                || receipt.attach != live_attach
        }) {
            return Err(
                "Landlock raw target identity or capture mode differs from the requested target"
                    .into(),
            );
        }
        capture.verify_stopped()?;
        let coverage = core_coverage(session, &inventory, &stream, classification_complete)?;
        if (!coverage.integrity.admission_precedes_execution
            && !session.state::<CoreState>().borrow().attach)
            || !coverage.integrity.root_clock_proven
            || coverage.hooks.iter().any(|hook| {
                matches!(
                    hook.state,
                    coverage::HookQualification::AttachFailed
                        | coverage::HookQualification::VerifierRejected
                        | coverage::HookQualification::Unqualified
                )
            })
            || !coverage
                .hooks
                .iter()
                .any(|hook| hook.state == coverage::HookQualification::Attached)
        {
            return Err("Landlock admission, clock or hook attachment is incomplete; preserve the raw capture".into());
        }
        publish_candidate_metric(&mut data.metrics, count, classification_complete);
        data.metrics
            .insert("landlock.captured_events".into(), stream.event_count as f64);
        let state = session.state::<CoreState>();
        let mut state = state.borrow_mut();
        if context.capture_complete
            && context.guardian_cleanup_confirmed == Some(true)
            && capture.verify_retained_path().is_ok()
            && let Some(receipt) = capture
                .stopped_len()
                .and_then(|length| lifecycle_capture_receipt(&stream, length))
            && let Some(admission) = state.consistency_admission.take()
            && let Some(binding) = admission.finish("landlock", &receipt)
        {
            state.consistency_receipt = Some(serde_json::json!(binding));
        }
        state.attach_integrity_failure = live_attach
            && (stream.integrity.ring_buffer_drops != 0
                || stream.integrity.correlation_overflows != 0
                || stream.integrity.unmatched_entries != 0
                || stream.integrity.lifecycle_gaps != 0
                || stream.integrity.reader_truncations != 0);
        state.events = events;
        state.candidate_count = count;
        state.classification_complete = Some(classification_complete);
        state.reason = Some(if classification_complete {
            "observed events only: callback quiescence at collector shutdown has not been proven"
        } else {
            "observed events only: some captured operations are unclassified or unqualified and shutdown quiescence is unproven"
        }.into());
        let many_events = count > 1024;
        let mut document = core_analysis_document(
            &coverage,
            stream.event_count,
            if many_events { &[] } else { &state.events },
        );
        document["coverage"]["terminal_ring_poll_zero"] =
            serde_json::json!(stream.integrity.terminal_ring_poll_zero);
        document["coverage"]["shutdown_evidence"] =
            serde_json::to_value(crate::collectors::CollectorShutdownEvidence::from_receipt(
                context,
                stream.integrity.terminal_ring_poll_zero,
            ))
            .map_err(|error| error.to_string())?;
        if let Some(counts) = stream.lifecycle {
            document["coverage"]["lifecycle_records"] = serde_json::json!({
                "forks": counts.forks, "exits": counts.exits,
                "complete_ancestry": false
            });
        }
        if let Some(status) = stream.lifecycle_reconciliation {
            document["coverage"]["lifecycle_reconciliation"] = serde_json::json!(status);
        }
        document["raw_target"] = serde_json::json!(stream.target.map(|target| serde_json::json!({"pid":target.pid,"start_time_ticks":target.start_ticks,"attach":target.attach,"ticks_per_second":target.ticks_per_second})));
        if live_attach {
            document["live_attach_root"] = serde_json::json!(session.measurement_target());
            document["coverage"]["live_attach_unmatched_return_accounting_qualified"] =
                serde_json::json!(false);
        }
        document["network_observation"] = network.receipt(&coverage);
        let should_page = many_events
            || match crate::evidence::json_bytes(&document) {
                Ok(bytes) => bytes.len() > 2 * 1024 * 1024,
                Err(error) if error.contains("exceeds 16 MiB") => true,
                Err(error) => return Err(error),
            };
        if should_page {
            let mut writer = detail::PageWriter::candidates(&session.dir)?;
            let replayed = core_protocol::visit_with_losses(
                std::io::BufReader::new(capture.reader()?),
                live_attach,
                |event| {
                    if let Some(usage) = event.usage(&inventory)? {
                        usage.validate(&inventory)?;
                        writer.push(candidate_event(event.sequence, &usage))?;
                    }
                    Ok(())
                },
            )?;
            capture.verify_stopped()?;
            if replayed != stream {
                return Err("Landlock capture changed between validation passes".into());
            }
            document["candidate_event_pages"] = writer.finish()?;
            document["candidate_interface_events"] = serde_json::json!([]);
        }
        let mut hooks = detail::PageWriter::hooks(&session.dir)?;
        let replayed = core_protocol::visit_with_losses(
            std::io::BufReader::new(capture.reader()?),
            live_attach,
            |event| hooks.push(event.captured_detail(&inventory)?),
        )?;
        capture.verify_stopped()?;
        if replayed != stream {
            return Err("Landlock capture changed while publishing hook details".into());
        }
        document["captured_hook_event_pages"] = hooks.finish()?;
        document["raw_capture_sha256"] = serde_json::json!(format!(
            "{:x}",
            sha2::digest::Output::<sha2::Sha256>::from(stream.sha256)
        ));
        state.capture = Some(capture);
        state.capture_summary = Some(stream);
        measurements::write_json(&session.dir.join("landlock-analysis.json"), &document)?;
        Ok(data)
    }
    fn finish(&self, session: &mut measurements::Session) -> Result<(), String> {
        if session
            .state::<CoreState>()
            .borrow()
            .attach_integrity_failure
        {
            Err(
                "Landlock live-attach capture recorded integrity losses; partial evidence retained"
                    .into(),
            )
        } else {
            Ok(())
        }
    }
    fn invalidate_processed_capture(
        &self,
        session: &mut measurements::Session,
    ) -> Result<(), String> {
        {
            let state = session.state::<CoreState>();
            let mut state = state.borrow_mut();
            state.events.clear();
            state.capture = None;
            state.candidate_count = 0;
            state.classification_complete = None;
            state.capture_summary = None;
            state.consistency_receipt = None;
            state.consistency_admission = None;
            state.reason =
                Some("capture processing or stopped-source verification failed; observations are unavailable".into());
        }
        measurements::write_json(
            &session.dir.join("landlock-analysis.json"),
            &serde_json::json!({"schema_version":1,"collector":"landlock","status":"unavailable","reason":"capture processing or stopped-source verification failed"}),
        )
    }
    fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
        core_turn_source(session)
    }
    fn supports_phase_enriched_turn_attribution(&self) -> bool {
        false
    }
    fn session_temporal_bytes(&self, session: &mut measurements::Session) -> u64 {
        session
            .state::<CoreState>()
            .borrow()
            .capture
            .as_ref()
            .and_then(|capture| capture.stopped_len())
            .unwrap_or(0)
    }
    fn session_temporal_job(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
        sessions: Option<&turns::SessionTimeline>,
        publication: &str,
        callbacks: Option<&measurements::callback_windows::Projection>,
        execution: Option<&turns::EdgeAttributionEnvelope>,
    ) -> Result<Option<crate::collectors::SessionTemporalJob>, String> {
        if !session.state::<CoreState>().borrow().enabled {
            return Ok(None);
        }
        let state = session.state::<CoreState>();
        let state = state.borrow();
        let sessions = sessions.ok_or("session timeline unavailable")?.clone();
        let boundaries = boundaries.clone();
        let clock =
            turns::qualified_turn_clock(state.clock.as_ref(), boundaries.kernel_monotonic_clock())
                .ok_or("session temporal clock unavailable")?;
        let capture = state
            .capture
            .as_ref()
            .ok_or("Landlock raw capture unavailable")?
            .duplicate_stopped()?;
        let callbacks = callbacks.cloned();
        let execution = execution.cloned();
        let attached = state.attached;
        let attach = state.attach;
        let expected = state.capture_summary.clone();
        let target = expected.as_ref().and_then(|summary| summary.target);
        let consistency_receipt = state.consistency_receipt.clone();
        let publication = publication.to_owned();
        Ok(Some(Box::new(move || {
            capture.verify_stopped()?;
            let mut counter =
                measurements::turn_attribution::SessionCounter::new(&boundaries, &sessions)?;
            let mut phases = measurements::turn_attribution::PhaseTaskCounter::new(
                &boundaries,
                &sessions,
                execution.as_ref(),
            );
            let mut candidates = callbacks.as_ref().map(|projection| {
                measurements::callback_windows::CandidateCounter::new(projection, &sessions)
            });
            let mut observed = 0u64;
            let mut lifecycle_evidence =
                measurements::turn_attribution::LifecycleEvidence::default();
            let summary = core_protocol::visit_lifecycle_with_losses(
                std::io::BufReader::new(capture.reader()?),
                attach,
                |event| {
                    let start = clock.normalize(event.entry_ns);
                    let end = clock.normalize(event.exit_ns);
                    let root = target.map(|target| measurements::ProcessIdentity {
                        pid: target.pid,
                        start_time_ticks: target.start_ticks,
                    });
                    counter.observe_process(
                        start,
                        end,
                        None,
                        event.attribution_task(),
                        root,
                        target.map(|target| target.ticks_per_second),
                    );
                    if let Some(phases) = &mut phases {
                        phases.observe(start, end, event.attribution_task());
                    }
                    if let Some(candidates) = &mut candidates {
                        candidates.observe(start, end)?;
                    }
                    observed = observed.checked_add(1).ok_or("event count overflow")?;
                    Ok(())
                },
                |event| {
                    lifecycle_evidence.observe(lifecycle_observation(event));
                    Ok(())
                },
            )?;
            capture.verify_stopped()?;
            if expected.as_ref() != Some(&summary) || observed != summary.event_count as u64 {
                return Err("Landlock capture changed during session observation".into());
            }
            let mut document = counter.document("landlock");
            document["process_generations"] = counter.process_document();
            let integrity = &summary.integrity;
            let loss = if integrity.ring_buffer_drops == 0
                && integrity.correlation_overflows == 0
                && integrity.unmatched_entries == 0
                && integrity.lifecycle_gaps == 0
                && integrity.reader_truncations == 0
            {
                measurements::turn_attribution::CaptureLoss::NoneReported
            } else {
                measurements::turn_attribution::CaptureLoss::Reported
            };
            document["turn_observation_partition"] = phases.as_ref().map_or_else(
                || serde_json::json!({"schema_version":1,"status":"unavailable"}),
                |counter| counter.partition_document(loss),
            );
            document["phase_task_accounting"] = phases.map_or_else(
                || serde_json::json!({"schema_version":1,"status":"unavailable"}),
                |counter| counter.document(),
            );
            document["process_lifecycle"] = if summary.lifecycle.is_some() {
                let mut diagnostic = lifecycle_diagnostic(&summary, attach, &lifecycle_evidence);
                if let Some(receipt) = capture
                    .stopped_len()
                    .and_then(|length| lifecycle_capture_receipt(&summary, length))
                {
                    diagnostic["capture_receipt"] = receipt;
                }
                diagnostic
            } else {
                serde_json::json!({"schema_version":1,"status":"unavailable","reason":"legacy capture has no lifecycle records"})
            };
            if let Some(receipt) = consistency_receipt {
                document["controller_consistency"] = receipt;
            }
            document["callback_candidates"] = candidates.map_or_else(
                || serde_json::json!({"schema_version":1,"status":"unavailable"}),
                |counter| counter.bounded_document(),
            );
            document["publication"] = serde_json::json!(publication);
            document["capture_quality"] = serde_json::json!({
                "admission_precedes_execution":attached && !attach,
                "live_attach":attach,
                "ring_buffer_drops":summary.integrity.ring_buffer_drops,
                "correlation_overflows":summary.integrity.correlation_overflows,
                "unmatched_entries":summary.integrity.unmatched_entries,
                "lifecycle_gaps":summary.integrity.lifecycle_gaps,
                "reader_truncations":summary.integrity.reader_truncations,
                "lifecycle_reconciliation":summary.lifecycle_reconciliation,
                "reader_drained":false
            });
            Ok(document)
        })))
    }
    fn publish_streamed_turn_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
        first_operation: usize,
    ) -> Result<Option<turns::StreamedEvents>, String> {
        let state = session.state::<CoreState>();
        let mut state = state.borrow_mut();
        if state.candidate_count <= 1024 || state.capture.is_none() {
            return Ok(None);
        }
        let clock =
            turns::qualified_turn_clock(state.clock.as_ref(), boundaries.kernel_monotonic_clock());
        state.turn_clock = clock.clone();
        let Some(clock) = clock else {
            return Ok(None);
        };
        let inventory = inventory::Inventory::bundled()?;
        let live_attach = state.attach;
        let capture = state.capture.as_ref().expect("checked capture");
        let mut pages = detail::PageWriter::turns(&session.dir)?;
        let mut operations = detail::PageWriter::operations(&session.dir)?;
        let mut assigned = 0usize;
        let mut retained = 0usize;
        let mut crossing = 0usize;
        let mut observed_turns = std::collections::BTreeSet::new();
        let mut first_summary = None;
        for is_assigned in [true, false] {
            let summary = core_protocol::visit_with_losses(
                std::io::BufReader::new(capture.reader()?),
                live_attach,
                |event| {
                    let Some(usage) = event.usage(&inventory)? else {
                        return Ok(());
                    };
                    if is_assigned {
                        if let Some(value) =
                            usage.turn_event(event.sequence, &inventory, &clock, boundaries)?
                        {
                            assigned = assigned
                                .checked_add(1)
                                .ok_or("Landlock assigned count overflow")?;
                            let number = first_operation
                                .checked_add(assigned)
                                .ok_or("observed operation count overflow")?;
                            observed_turns.insert(value.turn);
                            operations.push(turns::observed_operation(
                                number,
                                self.id(),
                                &value,
                            ))?;
                            pages
                                .push(serde_json::json!({"partition":"assigned","event":value}))?;
                        }
                    } else if let Some(value) =
                        usage.retained_turn_event(event.sequence, &inventory, &clock, boundaries)?
                    {
                        retained = retained
                            .checked_add(1)
                            .ok_or("Landlock retained count overflow")?;
                        if matches!(value.reason, turns::UnattributedReason::CrossesTurnBoundary) {
                            crossing += 1;
                        }
                        pages.push(serde_json::json!({"partition":"retained","event":value}))?;
                    }
                    Ok(())
                },
            )?;
            capture.verify_stopped()?;
            if state.capture_summary.as_ref() != Some(&summary) {
                return Err("Landlock raw capture changed after collection".into());
            }
            if first_summary
                .as_ref()
                .is_some_and(|first| first != &summary)
            {
                return Err("Landlock capture changed between turn attribution passes".into());
            }
            first_summary = Some(summary);
        }
        if assigned.checked_add(retained) != Some(state.candidate_count) {
            return Err("Landlock streamed turn partition is incomplete".into());
        }
        Ok(Some(turns::StreamedEvents {
            event_pages: pages.finish()?,
            operation_pages: operations.finish()?,
            assigned,
            retained,
            crossing,
            turns: observed_turns,
        }))
    }
    fn turn_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::Event> {
        core_turn_events(session, boundaries)
    }
    fn turn_unattributed_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::UnattributedEvent> {
        core_turn_unattributed_events(session, boundaries)
    }
    fn validate_turn_artifacts(&self, session: &mut measurements::Session) -> Result<(), String> {
        match session
            .state::<CoreState>()
            .borrow()
            .turn_attribution_error
            .as_ref()
        {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

fn core_analysis_document(
    coverage: &coverage::Coverage,
    captured_events: usize,
    events: &[(u64, events::Usage)],
) -> serde_json::Value {
    let unavailable_hooks = coverage
        .hooks
        .iter()
        .filter(|hook| hook.state != coverage::HookQualification::Attached)
        .map(|hook| &hook.hook)
        .collect::<Vec<_>>();
    serde_json::json!({
        "schema_version": 2,
        "collector": "landlock",
        "status": coverage.status,
        "scope": "verified agent process tree",
        "capture_boundary": "Shutdown detaches probes sequentially without a proven callback-quiescence barrier; observations at the boundary may be missing and later activity is not captured.",
        "classification": "Landlock-restrictable interface checks; no policy verdict or syscall-success claim",
        "coverage": coverage,
        "captured_hook_events": captured_events,
        "candidate_interface_events": events.iter().map(|(id, usage)| candidate_event(*id, usage)).collect::<Vec<_>>(),
        "unavailable_hooks": unavailable_hooks,
    })
}

fn candidate_event(id: u64, usage: &events::Usage) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "dispatcher": usage.dispatcher,
        "usage": usage,
        "interfaces": usage.interfaces,
        "entry_kernel_ns": usage.entry_kernel_ns,
        "exit_kernel_ns": usage.exit_kernel_ns,
        "observed_result": usage.observed_result,
    })
}

#[derive(Default)]
struct State {
    prepared: bool,
    enabled: bool,
    probes: Vec<program::Probe>,
    unavailable_hooks: Vec<String>,
    attached: bool,
    clock: Option<turns::KernelMonotonicClock>,
    turn_clock: Option<turns::KernelMonotonicClock>,
    events: Vec<(u64, events::Usage)>,
    reason: Option<String>,
    turn_attribution_error: Option<String>,
}

impl CollectorAdapter for LandlockCollector {
    fn must_run_during_execution(&self, _: &str) -> bool {
        true
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "bpftrace -e <validated Landlock-restrictable filesystem hooks>",
            scope: "verified agent process tree",
        }
    }
    fn default_enabled(&self) -> bool {
        false
    }
    fn description(&self) -> &'static str {
        "Diagnostic Landlock-restrictable filesystem interface usage"
    }
    fn id(&self) -> &'static str {
        "landlock-filesystem-diagnostic"
    }
    fn accepts_selection(&self, selection: &str) -> bool {
        selection == self.id()
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_LANDLOCK_FILESYSTEM_DIAGNOSTIC")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("bpftrace")
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        name.starts_with("landlock-filesystem-diagnostic.")
            || name.ends_with("landlock-filesystem-diagnostic-analysis.json")
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        name.ends_with("landlock-filesystem-diagnostic-analysis.json")
            .then_some(ArtifactDisplay::Status {
                class: "landlock-filesystem-diagnostic-analysis",
                label: "Landlock filesystem diagnostic",
                suffix: "JSON",
            })
    }
    fn estimated_disk_mib(&self) -> u64 {
        128
    }
    fn preflight_unavailable(
        &self,
        selected: &[String],
        tools: Option<&Path>,
    ) -> Option<PreflightUnavailable> {
        crate::collectors::selected_or_environment(self.id(), selected).then(|| {
            PreflightUnavailable::missing_executable(
                &measurements::resolve_executable(tools, "bpftrace"),
                tools,
                "bpftrace",
            )
        })?
    }
    fn preflight(&self, context: &mut PreflightContext<'_>) -> Result<(), String> {
        let enabled = crate::collectors::selected_or_environment(self.id(), context.selected);
        let mut state = State {
            prepared: true,
            enabled,
            ..Default::default()
        };
        if !enabled {
            *context.states.state::<State>().borrow_mut() = state;
            return Ok(());
        }
        let executable = measurements::resolve_executable(context.tool_dir, "bpftrace");
        if !executable.is_file() {
            return Err("Landlock analysis requires project-local bpftrace. Run `asb tool install bpftrace` and retry.".into());
        }
        if !measurements::passwordless_sudo_available() {
            return Err(measurements::passwordless_sudo_error(
                "bpftrace",
                &executable,
            ));
        }
        context.sudo_collectors.insert("bpftrace".into());
        for probe in program::filesystem() {
            if hook_attachable(&executable, probe.hook)? {
                state.probes.push(probe);
            } else {
                state.unavailable_hooks.push(probe.hook.into());
            }
        }
        if state.probes.is_empty() {
            return Err("Landlock filesystem diagnostic could not attach any filesystem LSM hook on this kernel. Install matching kernel tracing support or disable the `landlock-filesystem-diagnostic` collector.".into());
        }
        state.reason = (!state.unavailable_hooks.is_empty()).then(|| {
            format!(
                "{} filesystem hook(s) are unavailable on this kernel: {}",
                state.unavailable_hooks.len(),
                state.unavailable_hooks.join(", ")
            )
        });
        *context.states.state::<State>().borrow_mut() = state;
        Ok(())
    }
    fn configure(&self, session: &mut measurements::Session, _: &[String]) -> Result<(), String> {
        session
            .state::<State>()
            .borrow()
            .prepared
            .then_some(())
            .ok_or_else(|| "Landlock analysis preparation state is missing".into())
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.attach_landlock(pid)
    }
    fn producer_policy(&self, _: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: 64 * 1024 * 1024,
            graceful: Some(std::time::Duration::from_secs(300)),
        }
    }
    fn retain_raw_on_success(&self) -> bool {
        true
    }
    fn process(
        &self,
        session: &mut measurements::Session,
        context: &ProcessContext<'_>,
    ) -> Result<ProcessData, String> {
        let mut data = ProcessData::from_output(context);
        if context.name != self.id() {
            return Ok(data);
        }
        if data.status != "completed" {
            return Err(
                "Landlock trace did not complete; no interface-use evidence is authorized".into(),
            );
        }
        let output = crate::collectors::read_complete_output(context.stdout_reader()?)?;
        let probes = session.state::<State>().borrow().probes.clone();
        let parsed = decoder::parse(&output, &probes)?;
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "landlock.filesystem.candidate_events".into(),
            parsed.events.len() as f64,
        );
        metrics.insert(
            "landlock.filesystem.captured_events".into(),
            parsed.captured_events as f64,
        );
        data.metrics = metrics;
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        state.events = parsed.events;
        let inventory = inventory::Inventory::bundled()?;
        let declared_hooks = inventory.declared_hooks();
        let coverage = coverage::Coverage::new(
            declared_hooks.iter().copied(),
            declared_hooks
                .iter()
                .map(|probe| coverage::HookCoverage {
                    hook: (*probe).into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state: if state.probes.iter().any(|attached| attached.hook == *probe) {
                        coverage::HookQualification::Unqualified
                    } else {
                        coverage::HookQualification::Unsupported
                    },
                })
                .collect(),
            coverage::Integrity {
                admission_precedes_execution: state.attached,
                ..Default::default()
            },
            "text bpftrace transport and per-hook runtime availability provide diagnostic candidate-interface evidence only; no bounded loss counter or complete generated-program qualification exists, so numeric absence is never a zero-use claim",
        );
        measurements::write_json(
            &session
                .dir
                .join("landlock-filesystem-diagnostic-analysis.json"),
            &serde_json::json!({
                "schema_version":1,
                "collector":"landlock-filesystem-diagnostic",
                "status":"observed-incomplete",
                "scope":"verified agent process tree",
                "capture_boundary":"Shutdown detaches probes sequentially without a proven callback-quiescence barrier; observations at the boundary may be missing and later activity is not captured.",
                "classification":"potential Landlock interface checks; no policy verdict or syscall-success claim",
                "coverage":{
                    "declared_surface":"landlock-abi-12",
                    "attached_hooks":state.probes.iter().map(|probe| probe.hook).collect::<Vec<_>>(),
                    "attached":state.attached,
                    "unimplemented_subsystems":["network","ipc","capabilities","namespaces"],
                    "status":coverage.status,
                    "reason":coverage.reason,
                    "receipt":coverage
                },
                "captured_hook_events":parsed.captured_events,
                "candidate_interface_events":state.events.iter().map(|(id, usage)| serde_json::json!({"id":id,"dispatcher":usage.dispatcher,"interfaces":usage.interfaces,"entry_kernel_ns":usage.entry_kernel_ns,"exit_kernel_ns":usage.exit_kernel_ns,"observed_result":usage.observed_result})).collect::<Vec<_>>(),
                "unavailable_hooks":state.unavailable_hooks,
            }),
        )?;
        Ok(data)
    }
    fn invalidate_processed_capture(
        &self,
        session: &mut measurements::Session,
    ) -> Result<(), String> {
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.events.clear();
            state.reason =
                Some("capture processing or stopped-source verification failed; observations are unavailable".into());
        }
        measurements::write_json(
            &session
                .dir
                .join("landlock-filesystem-diagnostic-analysis.json"),
            &serde_json::json!({"schema_version":1,"collector":"landlock-filesystem-diagnostic","status":"unavailable","reason":"capture processing or stopped-source verification failed"}),
        )
    }
    fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
        let state = session.state::<State>();
        let state = state.borrow();
        turns::Source {
            scope: "verified agent process tree, filesystem LSM hooks".into(),
            source: "bpftrace kprobe/kretprobe pairs with per-CPU sequence diagnostics; text transport is not loss-authoritative"
                .into(),
            clock_domain: state.turn_clock.as_ref().map(|clock| clock.domain.clone()),
            intervals_observed: state.events.len(),
            events_observed: (state.enabled && state.turn_clock.is_some())
                .then_some(state.events.len()),
            classification: None,
            reason: if !state.enabled {
                Some("landlock collector was not selected".into())
            } else if state.turn_clock.is_none() {
                Some(unavailable_turn_clock_reason(state.reason.as_deref()))
            } else {
                state.reason.clone()
            },
        }
    }
    fn supports_phase_enriched_turn_attribution(&self) -> bool {
        false
    }
    fn validate_turn_artifacts(&self, session: &mut measurements::Session) -> Result<(), String> {
        match session
            .state::<State>()
            .borrow()
            .turn_attribution_error
            .as_ref()
        {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
    fn turn_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::Event> {
        let (events, clock) = {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            if !state.enabled {
                return Vec::new();
            }
            let clock = turns::qualified_turn_clock(
                state.clock.as_ref(),
                boundaries.kernel_monotonic_clock(),
            );
            state.turn_clock = clock.clone();
            (state.events.clone(), clock)
        };
        let Some(clock) = clock else {
            return Vec::new();
        };
        let result: Result<Vec<turns::Event>, String> = (|| {
            let inventory = inventory::Inventory::bundled()?;
            events
                .iter()
                .filter_map(|(id, usage)| {
                    usage
                        .turn_event(*id, &inventory, &clock, boundaries)
                        .map_err(|error| format!("event {id}: {error}"))
                        .transpose()
                })
                .collect::<Result<Vec<_>, _>>()
        })();
        match result {
            Ok(events) => events,
            Err(error) => {
                append_reason(session, format!("turn attribution incomplete: {error}"));
                Vec::new()
            }
        }
    }
    fn turn_unattributed_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::UnattributedEvent> {
        let (events, clock) = {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            if !state.enabled {
                return Vec::new();
            }
            let clock = turns::qualified_turn_clock(
                state.clock.as_ref(),
                boundaries.kernel_monotonic_clock(),
            );
            state.turn_clock = clock.clone();
            (state.events.clone(), clock)
        };
        let Some(clock) = clock else {
            return Vec::new();
        };
        let result: Result<Vec<turns::UnattributedEvent>, String> = (|| {
            let inventory = inventory::Inventory::bundled()?;
            events
                .iter()
                .filter_map(|(id, usage)| {
                    usage
                        .retained_turn_event(*id, &inventory, &clock, boundaries)
                        .map_err(|error| format!("event {id}: {error}"))
                        .transpose()
                })
                .collect()
        })();
        match result {
            Ok(events) => events,
            Err(error) => {
                append_reason(
                    session,
                    format!("retained-event attribution incomplete: {error}"),
                );
                Vec::new()
            }
        }
    }
}

impl measurements::Session {
    fn attach_landlock_core(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<CoreState>().borrow().enabled {
            return Ok(());
        }
        let target = self
            .measurement_target()
            .ok_or("Landlock CO-RE collection requires a verified agent root process")?;
        if target.pid != pid {
            return Err(
                "Landlock CO-RE root PID differs from the verified measurement target".into(),
            );
        }
        let object = {
            let state = self.state::<CoreState>();
            let mut state = state.borrow_mut();
            state.clock = turns::KernelMonotonicClock::for_pid(pid);
            state
                .object
                .clone()
                .ok_or("Landlock CO-RE object was not prepared")?
        };
        let root = object
            .parent()
            .ok_or("Landlock collector directory missing")?;
        let keys = crate::install::destination_keys(root).map_err(|error| error.to_string())?;
        let mut locks = Vec::new();
        let mut interrupted = false;
        for key in &keys {
            let lock = crate::output_lock::OutputLock::acquire_shared_for_with_check(
                key,
                "another installation owns the Landlock collector; wait for it to finish and retry",
                std::time::Duration::from_secs(30),
                || {
                    self.check_startup_collector_health()?;
                    if crate::interruption::requested() {
                        interrupted = true;
                        return Err("Landlock installation lock wait interrupted".into());
                    }
                    Ok(())
                },
            );
            match lock {
                Ok(lock) => locks.push(lock),
                Err(error) => {
                    #[cfg(target_os = "linux")]
                    self.request_scoped_startup_stops();
                    if interrupted {
                        self.mark_startup_interrupted();
                    }
                    return Err(error);
                }
            }
        }
        self.check_startup_interruption()?;
        crate::tools::landlock_core::require_current_sources(root)?;
        if measurements::resolve_executable(self.tool_dir.as_deref(), "landlock-core")
            != root.join("bin/landlock-core")
        {
            return Err("Landlock collector helper changed after preflight; reinstall landlock-core and retry".into());
        }
        self.check_startup_interruption()?;
        #[cfg(target_os = "linux")]
        let channel = self.boundary_channels_requested || self.replay_marker_descriptor.is_some();
        #[cfg(target_os = "linux")]
        let (mut command, route) = if self.replay_marker_descriptor.is_some() {
            self.replay_marker_collector_command("landlock-core")?
        } else if channel {
            self.boundary_collector_command("landlock-core")?
        } else {
            self.collector_command("landlock-core")?
        };
        #[cfg(not(target_os = "linux"))]
        let (mut command, route) = self.collector_command("landlock-core")?;
        command.arg(&object).arg(pid.to_string());
        if self.state::<CoreState>().borrow().attach {
            command
                .arg("--attach-existing")
                .arg(target.start_time_ticks.to_string());
        }
        #[cfg(target_os = "linux")]
        if self.replay_marker_descriptor.is_some() {
            command.args(["--replay-marker-fd", "--boundary-stdin"]);
        }
        #[allow(unused_mut)] // Only Linux supervisor capture selects compression.
        let mut captures = [
            crate::evidence::Capture::create(&self.dir.join("landlock.stdout"))?,
            crate::evidence::Capture::create(&self.dir.join("landlock.stderr"))?,
        ];
        self.state::<CoreState>().borrow_mut().consistency_admission =
            measurements::capture_consistency::Admission::observe_and_publish(
                self.capture_attempt.as_deref(),
                &self.session_temporal_publication,
                target,
                &self.dir,
                "landlock",
            );
        #[cfg(target_os = "linux")]
        let supervisor_quota = self.state::<CoreState>().borrow().capture_quota;
        #[cfg(target_os = "linux")]
        let supervisor_stored = supervisor_quota
            .map(|quota| {
                measurements::supervisor_stream::stored_quota(
                    measurements::supervisor_stream::LANDLOCK_STORED_ENV,
                    quota,
                )
            })
            .transpose()?;
        #[cfg(target_os = "linux")]
        if supervisor_quota.is_some() {
            captures[0].set_supervisor_compressed(core_protocol::SUPERVISOR_READINESS_BYTES as u64);
        }
        #[cfg(target_os = "linux")]
        let mut collector = measurements::with_supervisor_compression(
            supervisor_stored
                .map(|stored| (core_protocol::SUPERVISOR_READINESS_BYTES as u64, stored)),
            || {
                if channel {
                    let policy = measurements::ProducerPolicy {
                        stream_bytes: supervisor_quota.unwrap_or(
                            CORE_ADAPTER.producer_policy(CORE_ADAPTER.id()).stream_bytes,
                        ),
                        ..CORE_ADAPTER.producer_policy(CORE_ADAPTER.id())
                    };
                    if supervisor_quota.is_some() {
                        measurements::Collector::spawn_with_boundary_channel_reserved(
                            CORE_ADAPTER.id(),
                            &CORE_ADAPTER,
                            command,
                            route,
                            captures,
                            std::time::Duration::from_secs(15),
                            policy,
                        )
                    } else {
                        measurements::Collector::spawn_with_boundary_channel(
                            CORE_ADAPTER.id(),
                            &CORE_ADAPTER,
                            command,
                            route,
                            captures,
                            std::time::Duration::from_secs(15),
                            policy,
                        )
                    }
                } else if let Some(stream_bytes) = supervisor_quota {
                    let policy = measurements::ProducerPolicy {
                        stream_bytes,
                        ..CORE_ADAPTER.producer_policy(CORE_ADAPTER.id())
                    };
                    measurements::Collector::spawn_with_startup_timeout_and_policy_reserved(
                        CORE_ADAPTER.id(),
                        &CORE_ADAPTER,
                        command,
                        route,
                        captures,
                        std::time::Duration::from_secs(15),
                        policy,
                    )
                } else {
                    measurements::Collector::spawn_with_startup_timeout(
                        CORE_ADAPTER.id(),
                        &CORE_ADAPTER,
                        command,
                        route,
                        captures,
                        std::time::Duration::from_secs(15),
                    )
                }
            },
        )?;
        #[cfg(target_os = "linux")]
        if let Some(marker) = self.replay_marker_descriptor.as_ref() {
            use std::os::fd::AsFd;
            let marker = match marker.try_clone() {
                Ok(marker) => marker,
                Err(error) => {
                    return Err(self.collector_startup_failure(collector, error.to_string()));
                }
            };
            if let Err(error) = collector
                .producer
                .channel_send_marker(marker.as_fd(), &mut || {
                    self.check_startup_collector_health()
                })
            {
                return Err(match error {
                    measurements::MarkerHandoffFailure::Interrupted => self
                        .interrupted_collector_startup(
                            collector,
                            "Landlock marker handoff interrupted",
                        ),
                    measurements::MarkerHandoffFailure::Failed(error) => {
                        self.collector_startup_failure(collector, error)
                    }
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let mut collector = measurements::Collector::spawn_with_startup_timeout(
            CORE_ADAPTER.id(),
            &CORE_ADAPTER,
            command,
            route,
            captures,
            std::time::Duration::from_secs(15),
        )?;
        let attach = self.state::<CoreState>().borrow().attach;
        if let Err(error) = wait_for_core_ready(
            || {
                self.check_startup_collector_health()?;
                collector.producer.startup_poll()
            },
            &collector.captures[0],
            &collector.captures[1],
            std::time::Duration::from_secs(120),
            target,
            attach,
        ) {
            return Err(match error {
                CoreReadinessFailure::Interrupted => {
                    self.interrupted_collector_startup(collector, "Landlock attachment interrupted")
                }
                CoreReadinessFailure::Failed(error) => self.collector_startup_failure(
                    collector,
                    format!("Landlock CO-RE collector did not become ready: {error}"),
                ),
            });
        }
        drop(locks);
        self.state::<CoreState>().borrow_mut().attached = true;
        self.collectors.push(collector);
        Ok(())
    }

    fn attach_landlock(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        let target = self
            .measurement_target()
            .ok_or("Landlock analysis requires a verified agent root process")?;
        if target.pid != pid {
            return Err(
                "Landlock analysis root PID differs from the verified measurement target".into(),
            );
        }
        let probes = {
            let state = self.state::<State>();
            let mut state = state.borrow_mut();
            state.clock = turns::KernelMonotonicClock::for_pid(pid);
            state.probes.clone()
        };
        let hz = self
            .clock_ticks_per_second()
            .ok_or("Landlock analysis requires a valid kernel clock tick rate")?;
        let source = program::generate(target.pid, target.start_time_ticks, hz, &probes)?;
        let (mut command, route) = self.collector_command("bpftrace")?;
        command.args(["-B", "line", "-e", &source]);
        let captures = [
            crate::evidence::Capture::create(&self.dir.join(format!("{}.stdout", ADAPTER.id())))?,
            crate::evidence::Capture::create(&self.dir.join(format!("{}.stderr", ADAPTER.id())))?,
        ];
        let mut collector = measurements::Collector::spawn_with_startup_timeout(
            ADAPTER.id(),
            &ADAPTER,
            command,
            route,
            captures,
            crate::collectors::adapters::bpftrace::DENSE_PROFILE_GATE_STARTUP_TIMEOUT,
        )?;
        if let Err(error) = crate::collectors::adapters::bpftrace::wait_for_profile_ready(
            || {
                self.check_startup_collector_health()?;
                collector.producer.startup_poll()
            },
            &collector.captures[0],
            &collector.captures[1],
            crate::collectors::adapters::bpftrace::DENSE_PROFILE_READY_TIMEOUT,
        ) {
            return Err(self.collector_startup_failure(
                collector,
                format!("Landlock analysis did not become ready: {error}"),
            ));
        }
        self.state::<State>().borrow_mut().attached = true;
        self.collectors.push(collector);
        Ok(())
    }
}

fn core_coverage(
    session: &mut measurements::Session,
    inventory: &inventory::Inventory,
    stream: &core_protocol::StreamSummary,
    classification_complete: bool,
) -> Result<coverage::Coverage, String> {
    let hooks = inventory.declared_hooks();
    let receipt_by_id = stream
        .hooks
        .iter()
        .map(|receipt| (receipt.hook_id, receipt))
        .collect::<BTreeMap<_, _>>();
    let states = hooks
        .iter()
        .map(|hook| {
            let hook_id = core_protocol::hook_id(hook)?;
            let status = receipt_by_id
                .get(&hook_id)
                .ok_or("Landlock CO-RE receipt omitted a declared hook")?;
            Ok(coverage::HookCoverage {
                hook: (*hook).into(),
                generic_probe: (status.generic_dispatcher != 0).then(|| {
                    match hook_id {
                        28 => "security_capable",
                        29 => "security_capset",
                        30 => "security_mmap_addr",
                        31 => "security_vm_enough_memory_mm",
                        32 => "copy_namespaces",
                        _ => unreachable!("validated fallback receipt"),
                    }
                    .to_owned()
                }),
                generic_probe_status: status.generic_status().map(str::to_owned),
                state: match status.status {
                    core_protocol::HookStatus::Attached => coverage::HookQualification::Attached,
                    core_protocol::HookStatus::Unsupported => {
                        coverage::HookQualification::Unsupported
                    }
                    core_protocol::HookStatus::AttachFailed => {
                        coverage::HookQualification::AttachFailed
                    }
                    core_protocol::HookStatus::VerifierRejected => {
                        coverage::HookQualification::VerifierRejected
                    }
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let state = session.state::<CoreState>();
    let state = state.borrow();
    Ok(coverage::Coverage::new(
        hooks,
        states,
        coverage::Integrity {
            ring_buffer_drops: Some(stream.integrity.ring_buffer_drops),
            correlation_overflows: Some(stream.integrity.correlation_overflows),
            unmatched_entries: Some(stream.integrity.unmatched_entries),
            lifecycle_gaps: Some(stream.integrity.lifecycle_gaps),
            reader_truncations: Some(stream.integrity.reader_truncations),
            admission_precedes_execution: state.attached && !state.attach,
            root_clock_proven: state.clock.is_some(),
            reader_drained: false,
            classification_complete,
        },
        "callback quiescence and a common end boundary are not proven; reported events are observations, not complete coverage or a zero-use claim",
    ))
}

fn core_turn_source(session: &mut measurements::Session) -> turns::Source {
    let state = session.state::<CoreState>();
    let state = state.borrow();
    turns::Source {
        scope: "verified agent process tree, Landlock CO-RE LSM hooks".into(),
        source: "bounded CO-RE fentry/fexit pairs with exact hook receipts".into(),
        clock_domain: state.turn_clock.as_ref().map(|clock| clock.domain.clone()),
        intervals_observed: state.candidate_count,
        events_observed: (state.enabled && state.turn_clock.is_some())
            .then_some(state.candidate_count),
        classification: Some(turns::SourceClassification {
            complete: state.classification_complete,
            count_scope: if state.classification_complete.is_some() {
                "classified-candidate-subset"
            } else {
                "unknown"
            },
        }),
        reason: if !state.enabled {
            Some("landlock collector was not selected".into())
        } else if state.turn_clock.is_none() {
            Some(unavailable_turn_clock_reason(state.reason.as_deref()))
        } else {
            state.reason.clone()
        },
    }
}

fn publish_candidate_metric(metrics: &mut BTreeMap<String, f64>, count: usize, complete: bool) {
    if complete {
        metrics.insert("landlock.candidate_events".into(), count as f64);
    } else {
        metrics.remove("landlock.candidate_events");
    }
}

fn unavailable_turn_clock_reason(existing: Option<&str>) -> String {
    let clock = "reference agent monotonic clock is unavailable or does not match the turn clock; raw events are not attributed";
    match existing {
        Some(reason) => format!("{reason}; {clock}"),
        None => clock.into(),
    }
}

#[cfg(test)]
pub(crate) fn set_test_turn_fixture(
    session: &mut measurements::Session,
    core: bool,
    clock: Option<turns::KernelMonotonicClock>,
    invalid: Option<bool>,
) {
    let events = invalid
        .map(|invalid| {
            let interface = if invalid {
                "landlock_access_fs_read_file"
            } else {
                "landlock_access_fs_resolve_unix"
            };
            let usage = serde_json::from_value(serde_json::json!({
                "subsystem":"ipc","dispatcher":"unix_find",
                "actor":{"pid":10,"tid":11,"start_ticks":12},
                "source_context":{"kind":"admitted-agent-tree"},
                "entry_kernel_ns":12,"exit_kernel_ns":18,"observed_result":0,
                "result_semantics":"generic-security-dispatcher",
                "interfaces":[interface],
                "object":{"kind":"socket","family":1,"protocol":0,
                          "port":null,"local_port":null,"inode":null,"peer_inode":null}
            }))
            .unwrap();
            vec![(1, usage)]
        })
        .unwrap_or_default();
    if core {
        let state = session.state::<CoreState>();
        let mut state = state.borrow_mut();
        state.enabled = true;
        state.clock = clock;
        state.candidate_count = events.len();
        state.events = events;
    } else {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        state.enabled = true;
        state.clock = clock;
        state.events = events;
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "opt-in retained Landlock capture publication qualification"]
fn retained_large_capture_survives_production_paging_and_reconciliation() {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;

    struct ReverseOrderFixture;
    impl crate::collectors::CollectorAdapter for ReverseOrderFixture {
        fn id(&self) -> &'static str {
            "z-fixture"
        }

        fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
            let state = session.state::<turns::State>();
            let clock_domain = state
                .borrow()
                .boundaries
                .as_ref()
                .unwrap()
                .clock_domain
                .clone();
            turns::Source {
                scope: "fixture".into(),
                source: "fixture".into(),
                clock_domain: Some(clock_domain),
                events_observed: Some(1),
                ..Default::default()
            }
        }

        fn turn_events(
            &self,
            _: &mut measurements::Session,
            boundaries: &turns::Boundaries,
        ) -> Vec<turns::Event> {
            let turn = &boundaries.turns[0];
            assert!(turn.start_ns < turn.end_ns);
            vec![turns::Event {
                id: 1,
                turn: turn.index,
                start_ns: turn.start_ns,
                end_ns: turn.start_ns + 1,
                name: "fixture".into(),
                fields: Default::default(),
            }]
        }
    }
    static REVERSE_ORDER_FIXTURE: ReverseOrderFixture = ReverseOrderFixture;

    let input = std::path::PathBuf::from(std::env::var_os("ASB_LANDLOCK_CORE_CAPTURE").unwrap());
    let boundaries_path = std::path::PathBuf::from(std::env::var_os("ASB_LANDLOCK_TURNS").unwrap());
    let window_path = std::path::PathBuf::from(std::env::var_os("ASB_LANDLOCK_WINDOW").unwrap());
    let root = std::path::PathBuf::from(std::env::var_os("ASB_LANDLOCK_OUTPUT").unwrap());
    let _recorded_boot = std::env::var("ASB_LANDLOCK_RECORDED_BOOT")
        .ok()
        .map(|boot| turns::TestBoundaryBoot::new(&boot));
    let boundaries: turns::Boundaries =
        serde_json::from_slice(&std::fs::read(boundaries_path).unwrap()).unwrap();
    let clock = turns::KernelMonotonicClock::from_recorded_domain(
        boundaries.clock_domain.clone(),
        boundaries.kernel_monotonic_offset_seconds.unwrap(),
        boundaries.kernel_monotonic_offset_nanos.unwrap(),
    )
    .unwrap();
    let mut session = measurements::Session::start_with_collectors(&root, &[], None).unwrap();
    session.set_test_adapters(vec![&REVERSE_ORDER_FIXTURE, &CORE_ADAPTER]);
    let window: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&window_path).unwrap()).unwrap();
    session.restore_test_execution_phase(&window);
    {
        let state = session.state::<CoreState>();
        let mut state = state.borrow_mut();
        state.enabled = true;
        state.attached = true;
        state.clock = Some(clock);
    }
    session.state::<turns::State>().borrow_mut().boundaries = Some(boundaries.clone());
    std::fs::copy(window_path, root.join("execution-window.json")).unwrap();
    let mut stdout = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
    let mut bytes = std::fs::read(input).unwrap();
    if std::env::var_os("ASB_LANDLOCK_SYNTHETIC_MAX").is_some() {
        // Duplicate real event frames only for stress testing; do not present
        // the expanded stream as a genuine capture or alter the source file.
        let mut frames = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            frames.push(bytes[offset..offset + length].to_vec());
            offset += length;
        }
        let event_frames = frames
            .iter()
            .filter(|frame| u16::from_le_bytes(frame[6..8].try_into().unwrap()) == 2)
            .cloned()
            .collect::<Vec<_>>();
        assert!(!event_frames.is_empty());
        let final_frame = frames.pop().unwrap();
        assert_eq!(u16::from_le_bytes(final_frame[6..8].try_into().unwrap()), 3);
        let mut sequence = frames.len() as u64;
        for event in event_frames
            .iter()
            .cycle()
            .take(100_000 - event_frames.len())
        {
            let mut frame = event.clone();
            sequence += 1;
            frame[16..24].copy_from_slice(&sequence.to_le_bytes());
            frames.push(frame);
        }
        let mut final_frame = final_frame;
        final_frame[16..24].copy_from_slice(&(sequence + 1).to_le_bytes());
        frames.push(final_frame);
        bytes = frames.concat();
    }
    stdout.writer().unwrap().write_all(&bytes).unwrap();
    drop(bytes);
    stdout.freeze().unwrap();
    let mut stderr = crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap();
    stderr.writer().unwrap().flush().unwrap();
    stderr.freeze().unwrap();
    let status = std::process::ExitStatus::from_raw(0);
    let context =
        crate::collectors::ProcessContext::new("landlock", &status, ["", ""], [&stdout, &stderr]);
    CORE_ADAPTER.process(&mut session, &context).unwrap();
    turns::publish(&mut session, Some(boundaries.total_turns), &[]).unwrap();
    let analysis: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("landlock-analysis.json")).unwrap())
            .unwrap();
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("turn-measurements.json")).unwrap())
            .unwrap();
    let operations: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("operation-events.json")).unwrap())
            .unwrap();
    assert_eq!(
        operations["observed_collector_order"],
        serde_json::json!(["z-fixture", "landlock"])
    );
    assert_eq!(
        document["collectors"]["z-fixture"]["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(analysis.get("candidate_event_pages").is_some());
    assert!(
        document["collectors"]["landlock"]
            .get("event_pages")
            .is_some()
    );
    assert_eq!(
        report::verify_report_details(&root, &analysis, Some(&document)).unwrap(),
        "verified"
    );
    let mut wrong_digest = analysis.clone();
    wrong_digest["raw_capture_sha256"] = serde_json::json!("0".repeat(64));
    assert!(
        report::verify_report_details(&root, &wrong_digest, Some(&document))
            .unwrap_err()
            .contains("digest")
    );
    wrong_digest
        .as_object_mut()
        .unwrap()
        .remove("raw_capture_sha256");
    assert!(
        report::verify_report_details(&root, &wrong_digest, Some(&document))
            .unwrap_err()
            .contains("digest required")
    );
    eprintln!(
        "verified production paging: {} candidates, {} assigned, {} retained",
        analysis["candidate_event_pages"]["events"],
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"],
        document["collectors"]["landlock"]["retained_event_coverage"]["non_exclusive_events"]
    );
}

fn core_turn_events(
    session: &mut measurements::Session,
    boundaries: &turns::Boundaries,
) -> Vec<turns::Event> {
    let state = session.state::<CoreState>();
    let mut state = state.borrow_mut();
    if !state.enabled {
        return Vec::new();
    }
    let clock =
        turns::qualified_turn_clock(state.clock.as_ref(), boundaries.kernel_monotonic_clock());
    state.turn_clock = clock.clone();
    let Some(clock) = clock else {
        return Vec::new();
    };
    let result: Result<Vec<_>, String> = (|| {
        let inventory = inventory::Inventory::bundled()?;
        state
            .events
            .iter()
            .filter_map(|(id, usage)| {
                usage
                    .turn_event(*id, &inventory, &clock, boundaries)
                    .map_err(|error| format!("event {id}: {error}"))
                    .transpose()
            })
            .collect()
    })();
    match result {
        Ok(events) => events,
        Err(error) => {
            state.turn_attribution_error = Some(format!("turn attribution incomplete: {error}"));
            Vec::new()
        }
    }
}

fn core_turn_unattributed_events(
    session: &mut measurements::Session,
    boundaries: &turns::Boundaries,
) -> Vec<turns::UnattributedEvent> {
    let state = session.state::<CoreState>();
    let mut state = state.borrow_mut();
    if !state.enabled {
        return Vec::new();
    }
    let clock =
        turns::qualified_turn_clock(state.clock.as_ref(), boundaries.kernel_monotonic_clock());
    state.turn_clock = clock.clone();
    let Some(clock) = clock else {
        return Vec::new();
    };
    let result: Result<Vec<_>, String> = (|| {
        let inventory = inventory::Inventory::bundled()?;
        state
            .events
            .iter()
            .filter_map(|(id, usage)| {
                usage
                    .retained_turn_event(*id, &inventory, &clock, boundaries)
                    .map_err(|error| format!("event {id}: {error}"))
                    .transpose()
            })
            .collect()
    })();
    match result {
        Ok(events) => events,
        Err(error) => {
            if state.turn_attribution_error.is_none() {
                state.turn_attribution_error =
                    Some(format!("retained-event attribution incomplete: {error}"));
            }
            Vec::new()
        }
    }
}

#[derive(Debug)]
enum CoreReadinessFailure {
    Interrupted,
    Failed(String),
}

impl From<String> for CoreReadinessFailure {
    fn from(error: String) -> Self {
        Self::Failed(error)
    }
}

fn wait_for_core_ready(
    mut poll: impl FnMut() -> Result<Option<measurements::ProducerCompletion>, String>,
    stdout: &crate::evidence::Capture,
    stderr: &crate::evidence::Capture,
    timeout: std::time::Duration,
    target: measurements::ProcessIdentity,
    attach: bool,
) -> Result<(), CoreReadinessFailure> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if crate::interruption::requested() {
            if let Some(completion) = poll()? {
                return Err(CoreReadinessFailure::Failed(format!(
                    "collector exited during interruption: {:?}; {}",
                    completion.exit,
                    completion.error.unwrap_or_default()
                )));
            }
            return Err(CoreReadinessFailure::Interrupted);
        }
        if let Some(completion) = poll()? {
            return Err(CoreReadinessFailure::Failed(format!(
                "collector exited before the CO-RE attachment receipt: {:?}; {}; {}",
                completion.exit,
                completion.error.unwrap_or_default(),
                stderr.startup_diagnostic(4096)?
            )));
        }
        let prefix = stdout.startup_bytes(4096)?;
        if core_protocol::startup_ready(&prefix)? {
            if let Some(completion) = poll()? {
                return Err(CoreReadinessFailure::Failed(format!(
                    "collector exited at the CO-RE attachment receipt: {:?}; {}",
                    completion.exit,
                    completion.error.unwrap_or_default()
                )));
            }
            let receipt = core_protocol::startup_target(&prefix)?;
            if receipt.pid != target.pid
                || receipt.start_ticks != target.start_time_ticks
                || receipt.attach != attach
            {
                return Err(CoreReadinessFailure::Failed(
                    "Landlock helper receipted a different target or capture mode".into(),
                ));
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(CoreReadinessFailure::Failed(
                "timed out waiting for the CO-RE attachment receipt".into(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn append_reason(session: &mut measurements::Session, reason: String) {
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    if state.turn_attribution_error.is_none() {
        state.turn_attribution_error = Some(reason);
    }
}

fn hook_attachable(executable: &Path, hook: &str) -> Result<bool, String> {
    // `-l` verifies that bpftrace can resolve the kprobe target without
    // starting a program that waits for a rare operation to occur.
    let target = format!("kprobe:security_{hook}");
    let status = Command::new("sudo")
        .args(["-n", "--"])
        .arg(executable)
        .args(["-l", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("cannot probe Landlock hook security_{hook}: {error}"))?;
    Ok(status.success())
}

#[cfg(test)]
mod disabled_turn_tests {
    use super::*;

    #[test]
    fn interrupted_core_readiness_preserves_simultaneous_failure() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-landlock-interrupt-ready-",
        )
        .unwrap();
        let stdout = crate::evidence::Capture::create(&root.join("stdout")).unwrap();
        let stderr = crate::evidence::Capture::create(&root.join("stderr")).unwrap();
        let target = measurements::ProcessIdentity::read(std::process::id()).unwrap();
        crate::interruption::request_for_test();
        let interrupted = wait_for_core_ready(
            || Ok(None),
            &stdout,
            &stderr,
            std::time::Duration::from_secs(1),
            target,
            false,
        );
        let failed = wait_for_core_ready(
            || Err("independent collector failure".into()),
            &stdout,
            &stderr,
            std::time::Duration::from_secs(1),
            target,
            false,
        );
        crate::interruption::clear_for_test();
        assert!(matches!(
            interrupted,
            Err(CoreReadinessFailure::Interrupted)
        ));
        assert!(
            matches!(failed, Err(CoreReadinessFailure::Failed(error)) if error.contains("independent collector failure"))
        );
        drop(stdout);
        drop(stderr);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn standalone_adapter_normalizes_historical_sigio_display_only() {
        use serde_json::json;

        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-standalone-historical-sigio-",
        )
        .unwrap();
        let frame = |kind: u16, sequence: u64, body: &[u8]| {
            let mut bytes = Vec::new();
            bytes.extend(0x4153_4c4cu32.to_le_bytes());
            bytes.extend(1u16.to_le_bytes());
            bytes.extend(kind.to_le_bytes());
            bytes.extend(((32 + body.len()) as u32).to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(sequence.to_le_bytes());
            bytes.extend(sequence.to_le_bytes());
            bytes.extend(body);
            bytes
        };
        let mut raw = frame(1, 1, &[]);
        for id in 1..=33u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            raw.extend(frame(4, u64::from(id) + 1, &receipt));
        }
        let mut body = [0u8; 80];
        body[..2].copy_from_slice(&22u16.to_le_bytes());
        body[4..8].copy_from_slice(&10u32.to_le_bytes());
        body[8..12].copy_from_slice(&11u32.to_le_bytes());
        body[16..24].copy_from_slice(&12u64.to_le_bytes());
        body[24..32].copy_from_slice(&20u64.to_le_bytes());
        body[32..40].copy_from_slice(&30u64.to_le_bytes());
        body[40..42].copy_from_slice(&22u16.to_le_bytes());
        body[48..56].copy_from_slice(&1u64.to_le_bytes());
        body[56..64].copy_from_slice(&19u64.to_le_bytes());
        raw.extend(frame(2, 35, &body));
        raw.extend(frame(3, 36, &[0; 48]));
        std::fs::write(root.join("landlock.stdout"), &raw).unwrap();

        let inventory = inventory::Inventory::bundled().unwrap();
        let event = core_protocol::decode(&raw).unwrap().events.remove(0);
        let mut historical = event.captured_detail(&inventory).unwrap();
        historical["classification"] = json!("exempt");
        historical["classification_reason"] =
            json!("asynchronous signal targets owner's own thread group");
        historical["operation_attributes"] =
            json!({"kind":"async-signal","owner_same_thread_group":true});
        historical["source_context"] = json!({"kind":"registered-file-owner", "registered_kernel_ns":19,
            "actor_is_owner_not_delivery_task":true});
        let mut pages = detail::PageWriter::hooks(&root).unwrap();
        pages.push(historical.clone()).unwrap();
        let hooks = inventory
            .declared_hooks()
            .into_iter()
            .map(|hook| json!({"hook":hook,"state":"attached"}))
            .collect::<Vec<_>>();
        let analysis = json!({"status":"observed-incomplete","captured_hook_events":1,
            "captured_hook_event_pages":pages.finish().unwrap(),"candidate_interface_events":[],
            "coverage":{"status":"observed-incomplete","requested_hooks":inventory.declared_hooks(),
            "hooks":hooks,"complete_for_declared_surface":false,"complete_for_available_surface":false,
            "integrity":{"ring_buffer_drops":0,"correlation_overflows":0,"unmatched_entries":0,
            "lifecycle_gaps":0,"reader_truncations":0,"admission_precedes_execution":true,
            "root_clock_proven":true,"reader_drained":true,"classification_complete":false}},
            "unavailable_hooks":[]});
        let page_path = root.join("landlock-hook-details/page-00001.json");
        let retained_page = std::fs::read(&page_path).unwrap();
        let original_analysis = analysis.clone();
        let mut displayed = Vec::new();
        CORE_ADAPTER
            .standalone_events(&root, &analysis, &mut |event| {
                displayed.push(event.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!(displayed.len(), 1);
        let event = &displayed[0];
        assert_eq!(
            CORE_ADAPTER.standalone_labels(event),
            ("file_send_sigiotask", "unavailable")
        );
        assert_eq!(
            event["classification_reason"],
            "SIGIO classification is not qualified for this kernel"
        );
        assert_eq!(event["candidate_interfaces"], json!([]));
        assert_eq!(event["source_context"]["kind"], "file-owner-setter");
        assert_eq!(event["source_context"]["owner_identity"], "unknown");
        assert_eq!(event["source_context"]["delivery_identity"], "unknown");
        assert_eq!(
            event["operation_attributes"]["setter_same_thread_group"],
            true
        );
        assert!(
            event["operation_attributes"]
                .get("owner_same_thread_group")
                .is_none()
        );
        assert_eq!(analysis, original_analysis);
        assert_eq!(std::fs::read(&page_path).unwrap(), retained_page);
        assert_eq!(std::fs::read(root.join("landlock.stdout")).unwrap(), raw);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn diagnostic_observed_source_reconciles_raw_and_rejects_tampering() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-diagnostic-source-")
                .unwrap();
        let raw = "ASB_BPFTRACE_READY\nASB_LL_READY 1\nASB_LL_BEGIN 0 1 1 11 22 100\nASB_LL_EVENT 0 2 1 100 110 11 11 22 0 7 8 0 0 0 33188 1 0 0 0 1 0\nASB_LL_STOP 0 3 9\n@ll_seq[0]: 3\n";
        std::fs::write(root.join("landlock.stdout"), raw).unwrap();
        std::fs::write(
            root.join("landlock-filesystem-diagnostic-analysis.json"),
            br#"{"coverage":{"attached_hooks":["file_open"]}}"#,
        )
        .unwrap();
        let _boot = turns::TestBoundaryBoot::new("12345678-1234-1234-1234-123456789abc");
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,"kernel_monotonic_boot_domain":"b".repeat(64),"completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":1,"end_ns":200}]})).unwrap();
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        let witness =
            serde_json::json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let witness_path = root.join("execution-window.json");
        std::fs::write(
            &witness_path,
            serde_json::to_vec(&serde_json::json!({
                "phase_clock_begin": witness, "phase_clock_end": witness
            }))
            .unwrap(),
        )
        .unwrap();
        let parsed = decoder::parse(raw, &program::filesystem()).unwrap();
        let event = parsed.events[0]
            .1
            .turn_event(
                parsed.events[0].0,
                &inventory::Inventory::bundled().unwrap(),
                &clock,
                &boundaries,
            )
            .unwrap()
            .unwrap();
        let mut document = serde_json::json!({"clock_domain":clock.domain,"collectors":{"landlock-filesystem-diagnostic":{"source_evidence":{"clock_domain":clock.domain},"events":[event]}}});
        verify_diagnostic_sources_from_files(&root, &document).unwrap();
        let snapshots = crate::compare::read_evidence_snapshots(
            &root,
            &[
                ("agent-turns", 1024 * 1024),
                ("execution-window", 1024 * 1024),
                ("landlock-filesystem-diagnostic-analysis", 16 * 1024 * 1024),
            ],
        )
        .unwrap();
        for name in [
            "agent-turns",
            "execution-window",
            "landlock-filesystem-diagnostic-analysis",
        ] {
            let path = root.join(format!("{name}.json"));
            std::fs::write(&path, b"{}").unwrap();
            verify_diagnostic_sources(&root, &document, &snapshots).unwrap();
            assert!(verify_diagnostic_sources_from_files(&root, &document).is_err());
            std::fs::write(&path, serde_json::to_vec(&snapshots[name]).unwrap()).unwrap();
        }
        // Historical captures used the core collector name. New captures coexist
        // with core and the diagnostic source must win when both are present.
        let mut diagnostic =
            crate::evidence::Capture::create(&root.join(format!("{}.stdout", ADAPTER.id())))
                .unwrap();
        use std::io::Write;
        diagnostic
            .writer()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
        diagnostic.freeze().unwrap();
        std::fs::write(root.join("landlock.stdout"), b"core binary capture\n").unwrap();
        verify_diagnostic_sources_from_files(&root, &document).unwrap();
        std::fs::write(diagnostic.path(), b"invalid diagnostic\n").unwrap();
        assert!(verify_diagnostic_sources_from_files(&root, &document).is_err());
        std::fs::write(diagnostic.path(), raw).unwrap();
        // Production refuses more than MAX_INPUT_BYTES, even though its parser
        // alone can decode larger input. Verification enforces the same bound.
        std::fs::OpenOptions::new()
            .write(true)
            .open(diagnostic.path())
            .unwrap()
            .set_len(crate::collectors::MAX_INPUT_BYTES + 1)
            .unwrap();
        assert!(verify_diagnostic_sources_from_files(&root, &document).is_err());
        let capture = crate::evidence::Capture::open(diagnostic.path()).unwrap();
        assert!(
            crate::collectors::read_complete_output(capture.reader().unwrap())
                .unwrap_err()
                .contains("16 MiB")
        );
        drop(capture);
        std::fs::write(diagnostic.path(), raw).unwrap();
        std::fs::write(&witness_path, serde_json::to_vec(&serde_json::json!({
            "phase_clock_begin": witness, "phase_clock_end": {"boot_domain":"b".repeat(64),"offset_seconds":1,"offset_nanos":0}
        })).unwrap()).unwrap();
        assert!(
            verify_diagnostic_sources_from_files(&root, &document)
                .unwrap_err()
                .contains("clock witness")
        );
        std::fs::write(
            &witness_path,
            serde_json::to_vec(&serde_json::json!({
                "phase_clock_begin": witness, "phase_clock_end": witness
            }))
            .unwrap(),
        )
        .unwrap();
        let event = document["collectors"]["landlock-filesystem-diagnostic"]["events"][0].clone();
        document["collectors"]["landlock-filesystem-diagnostic"]["events"] = serde_json::json!([]);
        assert!(
            verify_diagnostic_sources_from_files(&root, &document)
                .unwrap_err()
                .contains("turn event missing")
        );
        document["collectors"]["landlock-filesystem-diagnostic"]["events"] =
            serde_json::json!([event]);
        document["collectors"]["landlock-filesystem-diagnostic"]["events"][0]["id"] =
            serde_json::json!(2);
        assert!(verify_diagnostic_sources_from_files(&root, &document).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn core_and_diagnostic_own_distinct_capture_files() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-captures-")
                .unwrap();
        let mut core =
            crate::evidence::Capture::create(&root.join(format!("{}.stdout", CORE_ADAPTER.id())))
                .unwrap();
        let mut diagnostic =
            crate::evidence::Capture::create(&root.join(format!("{}.stdout", ADAPTER.id())))
                .unwrap();
        use std::io::{Read, Write};
        core.writer().unwrap().write_all(b"core\n").unwrap();
        diagnostic
            .writer()
            .unwrap()
            .write_all(b"diagnostic\n")
            .unwrap();
        core.freeze().unwrap();
        diagnostic.freeze().unwrap();
        let mut captured_core = String::new();
        let mut captured_diagnostic = String::new();
        core.reader()
            .unwrap()
            .read_to_string(&mut captured_core)
            .unwrap();
        diagnostic
            .reader()
            .unwrap()
            .read_to_string(&mut captured_diagnostic)
            .unwrap();
        assert_eq!(captured_core, "core\n");
        assert_eq!(captured_diagnostic, "diagnostic\n");
        assert!(CORE_ADAPTER.prioritizes_artifact("landlock.stdout"));
        assert!(ADAPTER.prioritizes_artifact("landlock-filesystem-diagnostic.stdout"));
        drop((core, diagnostic));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mixed_classified_and_unqualified_sigio_omits_ordinary_candidate_metric() {
        let inventory = inventory::Inventory::bundled().unwrap();
        let ordinary = core_protocol::Event {
            stream: 0,
            sequence: 1,
            monotonic_ns: 2,
            hook_id: 20,
            outcome: 0,
            pid: 3,
            tid: 4,
            start_ticks: 5,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 6,
            exit_ns: 7,
            operation: 7,
            values: [
                2 | (6 << 16) | (1 << 32),
                2 | (443 << 16) | (0x0100_007f << 32),
                0,
                1,
            ],
        };
        let sigio = core_protocol::Event {
            sequence: 2,
            hook_id: 22,
            operation: 22,
            values: [0, 99, 0, 0],
            ..ordinary.clone()
        };
        assert!(ordinary.usage(&inventory).unwrap().is_some());
        assert!(sigio.usage(&inventory).unwrap().is_none());
        let complete = [&ordinary, &sigio]
            .iter()
            .all(|event| !event.classification_unqualified(&inventory));
        let mut metrics = BTreeMap::new();
        publish_candidate_metric(&mut metrics, 1, complete);
        assert!(!metrics.contains_key("landlock.candidate_events"));
        publish_candidate_metric(&mut metrics, 1, true);
        assert_eq!(metrics["landlock.candidate_events"], 1.0);
        publish_candidate_metric(&mut metrics, 1, false);
        assert!(!metrics.contains_key("landlock.candidate_events"));
    }

    #[test]
    fn disabled_collectors_do_not_require_a_disappeared_target() {
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-disabled-landlock-attach-",
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        assert!(session.attach_landlock_core(u32::MAX).is_ok());
        assert!(session.attach_landlock(u32::MAX).is_ok());
        session.state::<CoreState>().borrow_mut().enabled = true;
        session.state::<State>().borrow_mut().enabled = true;
        assert!(
            session
                .attach_landlock_core(u32::MAX)
                .unwrap_err()
                .contains("verified agent root")
        );
        assert!(
            session
                .attach_landlock(u32::MAX)
                .unwrap_err()
                .contains("verified agent root")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_collectors_do_not_invent_attribution_failures() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-disabled-landlock-")
                .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}]
        }))
        .unwrap();
        for adapter in [
            &LandlockCoreCollector as &dyn CollectorAdapter,
            &LandlockCollector,
        ] {
            assert!(adapter.turn_events(&mut session, &boundaries).is_empty());
            assert!(
                adapter
                    .turn_unattributed_events(&mut session, &boundaries)
                    .is_empty()
            );
            assert!(
                adapter
                    .turn_source(&mut session)
                    .reason
                    .unwrap()
                    .contains("not selected")
            );
        }
        assert!(session.state::<CoreState>().borrow().reason.is_none());
        assert!(session.state::<State>().borrow().reason.is_none());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn large_capture_with_unavailable_clock_never_invents_turn_events() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-no-clock-")
                .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let path = dir.join("retained.stdout");
        let mut capture = crate::evidence::Capture::create(&path).unwrap();
        capture.freeze().unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}]
        }))
        .unwrap();
        {
            let state = session.state::<CoreState>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.candidate_count = 1025;
            state.capture = Some(capture);
        }
        assert!(
            CORE_ADAPTER
                .publish_streamed_turn_events(&mut session, &boundaries, 0)
                .unwrap()
                .is_none()
        );
        assert!(
            CORE_ADAPTER
                .turn_events(&mut session, &boundaries)
                .is_empty()
        );
        let source = CORE_ADAPTER.turn_source(&mut session);
        assert!(source.events_observed.is_none());
        assert!(source.reason.unwrap().contains("clock"));
        assert!(!dir.join("landlock-turn-details").exists());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn core_attribution_error_reports_original_invalid_event() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-turn-error-")
                .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let Ok(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") else {
            // Attribution is intentionally unavailable without an independent boot witness.
            return;
        };
        let clock = turns::KernelMonotonicClock::new(boot.trim(), 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":40}]
        }))
        .unwrap();
        let usage: events::Usage = serde_json::from_value(serde_json::json!({
            "subsystem":"ipc","dispatcher":"unix_find",
            "actor":{"pid":10,"tid":11,"start_ticks":12},
            "source_context":{"kind":"admitted-agent-tree"},
            "entry_kernel_ns":20,"exit_kernel_ns":30,"observed_result":0,
            "result_semantics":"generic-security-dispatcher",
            "interfaces":["landlock_access_fs_read_file"],
            "object":{"kind":"socket","family":1,"protocol":0,
                      "port":null,"local_port":null,"inode":null,"peer_inode":null}
        }))
        .unwrap();
        {
            let state = session.state::<CoreState>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.clock = Some(clock);
            state.events.push((1, usage));
        }
        assert!(
            CORE_ADAPTER
                .turn_events(&mut session, &boundaries)
                .is_empty()
        );
        assert!(
            CORE_ADAPTER
                .turn_unattributed_events(&mut session, &boundaries)
                .is_empty()
        );
        assert!(
            CORE_ADAPTER
                .validate_turn_artifacts(&mut session)
                .unwrap_err()
                .contains("turn attribution incomplete: event 1: unclassified Landlock candidate")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_collectors_do_not_require_a_live_target_but_enabled_ones_do() {
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-disabled-landlock-attach-",
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        assert!(session.measurement_target().is_none());
        assert!(session.attach_landlock_core(u32::MAX).is_ok());
        assert!(session.attach_landlock(u32::MAX).is_ok());
        assert!(session.state::<CoreState>().borrow().clock.is_none());
        assert!(session.state::<State>().borrow().clock.is_none());
        session.state::<CoreState>().borrow_mut().enabled = true;
        assert!(
            session
                .attach_landlock_core(u32::MAX)
                .unwrap_err()
                .contains("verified agent root")
        );
        session.state::<State>().borrow_mut().enabled = true;
        assert!(
            session
                .attach_landlock(u32::MAX)
                .unwrap_err()
                .contains("verified agent root")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
