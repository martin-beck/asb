//! Pinned AppArmor hook observation, not policy reconstruction.
use super::super::super::{
    ArtifactDisplay, CollectorAdapter, PreflightContext, PreflightUnavailable, ProcessContext,
    ProcessData, ReportCommand,
};
use crate::{measurements, measurements::turns};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
mod detail;
mod protocol;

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
    let stream = protocol::decode_supervisor_reader(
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
                hook_id: event.id,
                entry_ns: event.entry_ns,
                exit_ns: event.exit_ns,
            };
            counts.observe(&observation)?;
            (emit.borrow_mut())(measurements::SupervisorStreamRecord::Hook(&observation))
        },
        |marker| (emit.borrow_mut())(measurements::SupervisorStreamRecord::Marker(marker)),
        |sequence, fork, exit| {
            let observation = if let Some(fork) = fork {
                let parent_generation = fork.parent_start_boottime_ns.unwrap_or(0);
                let child_generation = fork.child_start_boottime_ns.unwrap_or(0);
                measurements::SupervisorLifecycleObservation {
                    sequence,
                    fork: true,
                    parent_pid: fork.parent_tgid,
                    parent_tid: fork.parent_tid,
                    parent_generation,
                    parent_leader_generation: if fork.parent_tgid == fork.parent_tid {
                        parent_generation
                    } else {
                        0
                    },
                    child_pid: fork.child_tgid,
                    child_tid: fork.child_tid,
                    child_generation,
                    child_leader_generation: if fork.child_tgid == fork.child_tid {
                        child_generation
                    } else {
                        0
                    },
                    timestamp_ns: fork.fork_ns,
                }
            } else {
                let exit = exit.ok_or("missing lifecycle record")?;
                measurements::SupervisorLifecycleObservation {
                    sequence,
                    fork: false,
                    parent_pid: 0,
                    parent_tid: 0,
                    parent_generation: 0,
                    parent_leader_generation: 0,
                    child_pid: exit.tgid,
                    child_tid: exit.tid,
                    child_generation: exit.start_boottime_ns,
                    child_leader_generation: exit.process_start_boottime_ns,
                    timestamp_ns: exit.exit_ns,
                }
            };
            (emit.borrow_mut())(measurements::SupervisorStreamRecord::Lifecycle(
                &observation,
            ))
        },
        |launch| (emit.borrow_mut())(measurements::SupervisorStreamRecord::Launch(launch)),
        |child| (emit.borrow_mut())(measurements::SupervisorStreamRecord::ChildLaunch(child)),
        |nonce| (emit.borrow_mut())(measurements::SupervisorStreamRecord::LaunchNonce(nonce)),
    )?;
    if stream.target.is_none_or(|receipt| {
        receipt.pid != target.pid
            || receipt.start_ticks != target.start_time_ticks
            || !receipt.attach
    }) {
        return Err("supervisor AppArmor capture target mismatch".into());
    }
    let hook_quality = if stream.losses.iter().any(|count| *count != 0) {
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
    let mut events = Vec::new();
    let stream = protocol::decode_supervisor_reader(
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
                hook_id: event.id,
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
        |_, _, _| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
    )?;
    if stream.target.is_none_or(|receipt| {
        receipt.pid != target.pid
            || receipt.start_ticks != target.start_time_ticks
            || !receipt.attach
    }) {
        return Err("supervisor AppArmor capture target mismatch".into());
    }
    let hook_quality = if stream.losses.iter().any(|count| *count != 0) {
        "unavailable-recorded-loss"
    } else {
        "unqualified-live-attach"
    };
    Ok((
        stream.replay_markers,
        events,
        stream.replay_marker_status,
        hook_quality,
    ))
}

#[cfg(test)]
pub(crate) fn boundary_fixture_ready(capture: &[u8]) -> Result<bool, String> {
    protocol::ready(capture)
}

#[cfg(test)]
pub(crate) fn validate_boundary_fixture(
    capture: &[u8],
    root: (u32, u64),
    children: &[(u32, u64)],
) -> Result<u64, String> {
    let mut observed = std::collections::BTreeSet::new();
    let stream = protocol::decode_reader_events(capture, |event| {
        observed.insert((event.pid, event.start_ticks));
        Ok(())
    })?;
    validate_boundary_identities(&observed, &stream.forks, root, children)?;
    Ok(stream.total_events)
}

#[cfg(test)]
fn validate_boundary_identities(
    observed: &std::collections::BTreeSet<(u32, u64)>,
    forks: &[protocol::Fork],
    root: (u32, u64),
    children: &[(u32, u64)],
) -> Result<(), String> {
    for child in children {
        if !observed.contains(child)
            || !forks.iter().any(|fork| {
                (fork.parent_tgid, fork.parent_start_ticks) == root
                    && (fork.child_tgid, fork.child_start_ticks) == *child
            })
        {
            return Err(format!(
                "missing AppArmor event or root fork for child {child:?}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn boundary_fixture_rejects_reused_process_ids() {
    let observed = [(20, 200)].into_iter().collect();
    let fork = protocol::Fork {
        parent_tgid: 10,
        parent_tid: 10,
        child_tgid: 20,
        child_tid: 20,
        parent_start_ticks: 100,
        child_start_ticks: 200,
        parent_start_boottime_ns: None,
        child_start_boottime_ns: None,
        fork_ns: 1,
    };
    assert!(
        validate_boundary_identities(
            &observed,
            std::slice::from_ref(&fork),
            (10, 100),
            &[(20, 200)]
        )
        .is_ok()
    );
    assert!(
        validate_boundary_identities(
            &observed,
            std::slice::from_ref(&fork),
            (10, 101),
            &[(20, 200)]
        )
        .is_err()
    );
    assert!(validate_boundary_identities(&observed, &[fork], (10, 100), &[(20, 201)]).is_err());
}

// Every hook event consumes at least 112 bytes in the bounded wire stream.
// JSON pages can be considerably larger than the binary capture they describe.
pub(crate) const DETAIL_PAGE_EVENTS: usize = 512;
pub(crate) const DETAIL_MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const DETAIL_MAX_PAGES: usize =
    (protocol::MAX_BYTES / 112).div_ceil(DETAIL_PAGE_EVENTS as u64) as usize;
// A 32-bit process cannot address the full expanded JSON budget.
pub(crate) const DETAIL_MAX_BYTES: usize = DETAIL_MAX_PAGES.saturating_mul(DETAIL_MAX_PAGE_BYTES);

#[cfg(test)]
pub(crate) fn verify_report_details(
    directory: &Path,
    manifest: &serde_json::Value,
) -> Result<bool, String> {
    detail::verify_report(directory, manifest, &hooks()?)
}

#[cfg(test)]
pub(crate) fn publish_test_details(directory: &Path, raw: &[u8]) -> serde_json::Value {
    detail::publish(directory, raw, &hooks().unwrap(), None, None)
        .unwrap()
        .manifest
}

pub(crate) fn verify_report_details_with_lifecycle(
    directory: &Path,
    manifest: &serde_json::Value,
    analysis: &serde_json::Value,
    documents: &std::collections::BTreeMap<String, serde_json::Value>,
    sample: Option<&serde_json::Value>,
) -> Result<(bool, bool), String> {
    detail::verify_report_with_lifecycle(
        directory,
        manifest,
        &hooks()?,
        Some(analysis),
        documents,
        sample,
    )
}

pub(crate) struct AppArmorCollector;
pub(crate) static ADAPTER: AppArmorCollector = AppArmorCollector;
const PROFILE: &str = "asb-observe-complain";
const SHUTDOWN_SCOPE: &str = "Probes detach sequentially without a proven callback-quiescence barrier; observations at shutdown may be missing.";
const EXEC_SCOPE_PARTIAL: &str = "Exec lifecycle ordering is unqualified on this kernel; observed lifecycle events do not prove complete process lineage.";
const EXEC_SCOPE_REVIEWED: &str = "Pre-exec tracepoint observes admitted nonleader exec attempts; process lineage remains unproven.";
const PROBE_LOSS_SCOPE_PARTIAL: &str = "Kernel kprobe and kretprobe misses are not independently accounted; zero transport losses do not establish complete capture or correct pairing.";
const PROBE_LOSS_SCOPE_REVIEWED: &str = "Kernel probe misses and callback quiescence are not independently accounted; zero transport losses do not establish complete capture.";
fn probe_mechanism(version: u16) -> Option<(&'static str, &'static str)> {
    match version {
        15 | 21 | 25 | 28 | 31 | 34 => Some(("sched_prepare_exec", "ordinary-kprobe")),
        16 | 22 => Some(("begin_new_exec", "kprobe-multi")),
        18 | 23 | 26 | 29 | 32 | 35 => Some(("begin_new_exec", "ordinary-kprobe")),
        _ => None,
    }
}

#[test]
fn supervisor_wire_versions_report_their_actual_probe_mechanisms() {
    for version in [25, 28, 31, 34] {
        assert_eq!(
            probe_mechanism(version),
            Some(("sched_prepare_exec", "ordinary-kprobe"))
        );
    }
    for version in [26, 29, 32, 35] {
        assert_eq!(
            probe_mechanism(version),
            Some(("begin_new_exec", "ordinary-kprobe"))
        );
    }
    for version in [24, 27, 30, 33] {
        assert_eq!(probe_mechanism(version), None);
    }
}
const QUOTA_ENV: &str = "ASB_APPARMOR_CAPTURE_MIB";
const DEFAULT_QUOTA_MIB: u64 = 768;
const MAX_QUOTA_MIB: u64 = 4096;
fn capture_space_mib(quota: u64) -> u64 {
    // Both producer streams have the same independent quota. Detail pages and
    // reports depend on the actual captured events and are not reserved here.
    quota.div_ceil(1024 * 1024).saturating_mul(2)
}

fn capture_estimate_mib(quota: u64) -> u64 {
    // Report and detail expansion is an estimate, not an admission check or a
    // reservation. The benchmark-wide estimate applies its own factor of two.
    let pages = quota.div_ceil((112 * DETAIL_PAGE_EVENTS) as u64);
    capture_space_mib(quota)
        .saturating_add(pages.saturating_mul(17))
        .saturating_add(256)
}

fn capture_quota(value: Option<&str>) -> Result<u64, String> {
    let mib = match value {
        None => DEFAULT_QUOTA_MIB,
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("{QUOTA_ENV} must be an integer from 1 to {MAX_QUOTA_MIB} MiB"))?,
    };
    if !(1..=MAX_QUOTA_MIB).contains(&mib) {
        return Err(format!(
            "{QUOTA_ENV} must be an integer from 1 to {MAX_QUOTA_MIB} MiB"
        ));
    }
    Ok(mib * 1024 * 1024)
}

fn configured_capture_quota() -> Result<u64, String> {
    match std::env::var(QUOTA_ENV) {
        Ok(value) => capture_quota(Some(&value)),
        Err(std::env::VarError::NotPresent) => capture_quota(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{QUOTA_ENV} must be a UTF-8 integer in MiB"))
        }
    }
}

fn lock_installation(root: &Path) -> Result<Vec<crate::output_lock::OutputLock>, String> {
    let keys = crate::install::destination_keys(root).map_err(|error| error.to_string())?;
    keys.iter()
        .map(|key| {
            crate::output_lock::OutputLock::acquire_shared_for(
                key,
                "another installation owns the AppArmor collector; wait for it to finish and retry",
                std::time::Duration::from_secs(30),
            )
        })
        .collect()
}

pub(crate) fn reviewed_release(release: &str) -> bool {
    release.strip_prefix("7.3.8").is_some_and(|suffix| {
        suffix.is_empty() || suffix.starts_with('-') || suffix.starts_with('+')
    })
}

fn kernel_qualification(release: Option<&str>) -> String {
    match release.filter(|release| {
        !release.is_empty()
            && release.len() <= 256
            && release.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    }) {
        Some(release) if reviewed_release(release) => format!(
            "Kernel release {release} matches the reviewed 7.3.8 hook inventory; release matching does not verify the kernel build, runtime attachment, probe losses or complete coverage."
        ),
        Some(release) => format!(
            "Kernel release {release} is not qualified against the 7.3.8 hook inventory; collection attempts available symbols but reports partial observations without qualified hook returns or audit details. Probe misses are not independently counted."
        ),
        None => "Kernel release could not be read; inventory qualification is unknown. Attachment and complete coverage are not established.".into(),
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // uname initializes utsname on success and the release is NUL-terminated.
fn kernel_release() -> Option<String> {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
    if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
        return None;
    }
    let name = unsafe { name.assume_init() };
    let release = unsafe { std::ffi::CStr::from_ptr(name.release.as_ptr()) };
    release.to_str().ok().map(str::to_owned)
}

#[cfg(not(target_os = "linux"))]
fn kernel_release() -> Option<String> {
    None
}

fn read_apparmor_label(path: &str) -> Result<String, String> {
    let label = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot inspect AppArmor label {path}: {error}"))?;
    let label = label.trim();
    if label.is_empty() || label.len() > 4096 {
        return Err("AppArmor label is empty or oversized".into());
    }
    Ok(label.to_owned())
}

#[derive(Default)]
struct State {
    prepared: bool,
    enabled: bool,
    supervisor_capture: bool,
    object: Option<PathBuf>,
    capture_quota: Option<u64>,
    attached: bool,
    root_identity: Option<measurements::ProcessIdentity>,
    profile_verified: bool,
    unchanged_profile: bool,
    profile_label: Option<String>,
    caller_profile_label: Option<String>,
    attach: bool,
    attach_integrity_losses: Option<[u64; 5]>,
    temporal_losses: Option<[u64; 5]>,
    temporal_lifecycle: Option<&'static str>,
    root_clock: Option<turns::KernelMonotonicClock>,
    turn_clock: Option<turns::KernelMonotonicClock>,
    events: Vec<protocol::Event>,
    forks: Vec<protocol::Fork>,
    lifecycle_evidence: Option<serde_json::Value>,
    consistency_admission: Option<measurements::capture_consistency::Admission>,
    consistency_receipt: Option<serde_json::Value>,
    turn_counts: Vec<turns::Observation>,
    timing_partition: Option<TimingPartition>,
    audit_events: u64,
    detail_manifest: Option<serde_json::Value>,
    detail_attribution: Option<(turns::Boundaries, turns::KernelMonotonicClock)>,
    detail_attribution_error: Option<String>,
    reason: Option<String>,
}

#[cfg(target_os = "linux")]
pub(crate) fn supervisor_finalization_ready(
    session: &mut measurements::Session,
    target: measurements::ProcessIdentity,
) -> Result<(), String> {
    let state = session.state::<State>();
    let state = state.borrow();
    if !state.attached
        || !state.attach
        || state.root_identity != Some(target)
        || state.root_clock.is_none()
        || !state.profile_verified
    {
        return Err("AppArmor admission, reference clock, or running complain-mode profile was not established".into());
    }
    Ok(())
}

fn detail_attribution_matches(
    original: Option<&(turns::Boundaries, turns::KernelMonotonicClock)>,
    boundaries: &turns::Boundaries,
    clock: Option<&turns::KernelMonotonicClock>,
) -> bool {
    original.is_some_and(|(original_boundaries, original_clock)| {
        original_boundaries == boundaries && Some(original_clock) == clock
    })
}

#[derive(Default)]
struct TimingPartition {
    inside: u64,
    crossing: u64,
    outside: u64,
}

struct TurnCounter {
    clock: turns::KernelMonotonicClock,
    turns: Vec<turns::Turn>,
    counts: BTreeMap<(u64, u16), u64>,
    partition: TimingPartition,
}

impl TurnCounter {
    fn new(clock: turns::KernelMonotonicClock, boundaries: &turns::Boundaries) -> Option<Self> {
        if clock.domain != boundaries.clock_domain {
            return None;
        }
        boundaries.validate(Some(boundaries.total_turns)).ok()?;
        Some(Self {
            clock,
            turns: boundaries.turns.clone(),
            counts: BTreeMap::new(),
            partition: TimingPartition::default(),
        })
    }

    fn observe(&mut self, id: u16, start: u64, end: u64) -> Result<(), String> {
        let start = self
            .clock
            .normalize(start)
            .ok_or("AppArmor entry clock overflow")?;
        let end = self
            .clock
            .normalize(end)
            .ok_or("AppArmor exit clock overflow")?;
        if end <= start {
            return Err("AppArmor event interval is empty after normalization".into());
        }
        let next = self.turns.partition_point(|turn| turn.start_ns <= start);
        if next > 0 && end <= self.turns[next - 1].end_ns {
            let count = self
                .counts
                .entry((self.turns[next - 1].index, id))
                .or_default();
            *count = count
                .checked_add(1)
                .ok_or("AppArmor per-turn count overflow")?;
            self.partition.inside += 1;
        } else if next > 0 && start < self.turns[next - 1].end_ns
            || next < self.turns.len() && end > self.turns[next].start_ns
        {
            self.partition.crossing += 1;
        } else {
            self.partition.outside += 1;
        }
        Ok(())
    }

    fn observations(&self, inventory: &[String]) -> Vec<turns::Observation> {
        self.counts
            .iter()
            .map(|(&(index, id), &count)| {
                let turn = &self.turns[index as usize - 1];
                turns::Observation {
                    turn: index,
                    metric: if id == 0 {
                        "apparmor.audit_attempts".into()
                    } else {
                        format!("apparmor.hook.{}", inventory[id as usize - 1])
                    },
                    start_ns: turn.start_ns,
                    end_ns: turn.end_ns,
                    value: count as f64,
                    unit: turns::Unit::Count,
                    semantics: turns::Semantics::Delta,
                }
            })
            .collect()
    }
}

// AppArmor 7.3.8 include/apparmor.h, include/perms.h and Linux fs.h.
// Avoid emitting executable, link, or other paired/unknown permissions:
// they need additional context that this audit capture does not retain.
fn file_rule_candidate(event: &protocol::Event) -> Option<String> {
    const FILE_CLASS: u64 = 2;
    const MAY_WRITE: u32 = 0x02;
    const MAY_READ: u32 = 0x04;
    const MAY_APPEND: u32 = 0x08;
    const MAY_OPEN: u32 = 0x40;
    const MAY_GETATTR: u32 = 0x200;
    const EXEC_MMAP: u32 = 0x10000;
    const SUPPORTED: u32 = MAY_WRITE | MAY_READ | MAY_APPEND | MAY_OPEN | MAY_GETATTR | EXEC_MMAP;
    let mask = event.values[1] as u32;
    let path = event.audit_name.as_deref()?;
    if event.id != 0
        || event.values[0] >> 32 != FILE_CLASS
        || event.profile_name.as_deref() != Some(PROFILE)
        || event.profile_mode != Some(1)
        || event.audit_op.is_none()
        || !path.starts_with('/')
        || path.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '*' | '?' | '[' | ']' | '{' | '}' | '^' | '"' | '\\' | '@'
                )
        })
        || mask == 0
        || mask & !SUPPORTED != 0
        || mask & (MAY_WRITE | MAY_APPEND) == MAY_WRITE | MAY_APPEND
    {
        return None;
    }
    let mut permissions = String::new();
    if mask & (MAY_READ | MAY_GETATTR) != 0 {
        permissions.push('r');
    }
    if mask & MAY_WRITE != 0 {
        permissions.push('w');
    }
    if mask & MAY_APPEND != 0 {
        permissions.push('a');
    }
    if mask & EXEC_MMAP != 0 {
        permissions.push('m');
    }
    (!permissions.is_empty()).then(|| format!("\"{path}\" {permissions},"))
}

fn profile_is_complain(profiles: &str) -> bool {
    let expected = format!("{PROFILE} (complain)");
    profiles
        .lines()
        .filter(|line| {
            line.strip_prefix(PROFILE)
                .is_some_and(|suffix| suffix.starts_with(' '))
        })
        .collect::<Vec<_>>()
        == [expected]
}

fn verified_profile_helper<T>(
    tools: Option<&Path>,
    launch: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    let tools = tools.ok_or("initialize an ASB project with `asb init`")?;
    let root = tools.join("apparmor-core");
    let _installation_locks = lock_installation(&root)?;
    crate::tools::apparmor_core::require_current_sources(&root)?;
    let executable = root.join("bin/apparmor-core");
    launch(&executable)
}

fn profile_probe_result(success: bool) -> Result<(), String> {
    if success {
        Ok(())
    } else {
        Err(format!(
            "AppArmor complain profile status is unknown: the non-interactive privileged profile check failed. The {PROFILE} profile may be missing, unreadable, or not in complain mode, or sudo may deny this helper invocation. Inspect host policy and helper authorization before making any profile change; loading a complain profile can weaken confinement."
        ))
    }
}

fn require_complain_profile(tools: Option<&Path>) -> Result<(), String> {
    let status = verified_profile_helper(tools, |executable| {
        std::process::Command::new("sudo")
            .arg("-n")
            .arg(executable)
            .arg("--check-profile")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|error| format!("cannot check loaded AppArmor profile: {error}"))
    })?;
    profile_probe_result(status.success())
}

fn check_complain_profile_without_helper() -> Result<(), String> {
    let profiles = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles")
        .map_err(|error| format!("unknown: cannot inspect loaded AppArmor profiles ({error})"))?;
    if !profile_is_complain(&profiles) {
        return Err("asb-observe-complain is not uniquely visible in complain mode; inspect host policy before loading a profile".into());
    }
    let label = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .map_err(|error| format!("unknown: cannot inspect current AppArmor label: {error}"))?;
    if !matches!(
        label.trim(),
        "unconfined" | "unconfined (unconfined)" | "asb-observe-complain (complain)"
    ) {
        return Err("refusing to replace an existing AppArmor profile".into());
    }
    Ok(())
}

fn standalone_apparmor_check(
    tools: Option<&Path>,
    options: &crate::collectors::StandaloneOptions,
    diagnostic: bool,
) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("use a supported Linux host".into());
    }
    core_prerequisites(tools, true, options.scoped_sudo)?;
    if options.apparmor_complain {
        if diagnostic {
            check_complain_profile_without_helper()?;
        } else {
            require_complain_profile(tools)?;
            let label = std::fs::read_to_string("/proc/self/attr/apparmor/current")
                .map_err(|error| format!("cannot inspect current AppArmor label: {error}"))?;
            if !matches!(
                label.trim(),
                "unconfined" | "unconfined (unconfined)" | "asb-observe-complain (complain)"
            ) {
                return Err("refusing to replace an existing AppArmor profile".into());
            }
        }
    }
    Ok(())
}

fn core_prerequisites(
    tools: Option<&Path>,
    diagnostic: bool,
    probe: bool,
) -> Result<std::path::PathBuf, String> {
    crate::collectors::standalone_lsm("apparmor")?;
    if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
        return Err("enable kernel BTF and mount sysfs".into());
    }
    let tools = tools.ok_or("initialize an ASB project with `asb init`")?;
    let executable = measurements::resolve_executable(Some(tools), "apparmor-core");
    let object = tools.join("apparmor-core/apparmor_core.bpf.o");
    if !executable.is_file() || !object.is_file() {
        return Err("AppArmor collection requires the project-local helper and object. Run `asb tool install apparmor-core` and retry.".into());
    }
    crate::tools::apparmor_core::require_current_sources(&tools.join("apparmor-core"))?;
    if !probe {
        if diagnostic {
            crate::collectors::standalone_privilege("apparmor-core")?;
        } else if !measurements::passwordless_sudo_available() {
            return Err(measurements::passwordless_sudo_error(
                "apparmor-core",
                &executable,
            ));
        }
    }
    Ok(object)
}

fn hooks() -> Result<Vec<String>, String> {
    let inventory: serde_json::Value =
        serde_json::from_str(include_str!("inventory.json")).map_err(|error| error.to_string())?;
    if inventory["linux_release"] != "7.3.8" || inventory["hook_count"] != 81 {
        return Err("unsupported AppArmor hook inventory".into());
    }
    let hooks = inventory["hooks"]
        .as_array()
        .ok_or("AppArmor inventory has no hooks")?;
    if hooks.len() != 81 {
        return Err("AppArmor hook count mismatch".into());
    }
    hooks
        .iter()
        .map(|hook| {
            hook["hook"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "AppArmor hook name missing".into())
        })
        .collect()
}

fn lifecycle_document(stream: &protocol::Stream, attach: bool) -> serde_json::Value {
    if stream.version < 19 {
        return serde_json::json!({"schema_version":1,"status":"unavailable",
            "reason":"legacy capture lacks task exit records"});
    }
    let mut evidence = measurements::turn_attribution::LifecycleEvidence::default();
    for fork in &stream.forks {
        let task = |tgid, tid, ticks, generation| measurements::turn_attribution::LifecycleTask {
            tgid,
            tid,
            start_ticks: ticks,
            task_start_boottime_ns: generation,
            process_start_boottime_ns: (tgid == tid).then_some(generation).flatten(),
        };
        evidence.observe(measurements::turn_attribution::LifecycleRecord::Fork {
            parent: task(
                fork.parent_tgid,
                fork.parent_tid,
                fork.parent_start_ticks,
                fork.parent_start_boottime_ns,
            ),
            child: task(
                fork.child_tgid,
                fork.child_tid,
                fork.child_start_ticks,
                fork.child_start_boottime_ns,
            ),
            timestamp_kernel_monotonic_ns: fork.fork_ns,
        });
    }
    for exit in &stream.exits {
        evidence.observe(measurements::turn_attribution::LifecycleRecord::Exit {
            task: measurements::turn_attribution::LifecycleTask {
                tgid: exit.tgid,
                tid: exit.tid,
                start_ticks: exit.start_ticks,
                task_start_boottime_ns: Some(exit.start_boottime_ns),
                process_start_boottime_ns: Some(exit.process_start_boottime_ns),
            },
            timestamp_kernel_monotonic_ns: exit.exit_ns,
        });
    }
    evidence.add_unretained_exits(stream.total_exits.saturating_sub(stream.exits.len() as u64));
    evidence.document(serde_json::json!({
        "wire_version":stream.version,"reconciliation":stream.lifecycle.label(),
        "transport_losses":stream.losses,"live_attach":attach,
        "reader_drained":false,"probe_loss":"unknown"
    }))
}

fn lifecycle_capture_receipt(stream: &protocol::Stream) -> Option<serde_json::Value> {
    let target = stream.target?;
    (stream.version >= 19).then(|| {
        serde_json::json!({"schema_version":1,
        "collector":"apparmor","scope":"agent-tree","raw_bytes":stream.raw_bytes,
        "raw_sha256":format!("{:x}", sha2::digest::Output::<sha2::Sha256>::from(stream.raw_sha256)),
        "wire_version":stream.version,
        "target":{"pid":target.pid,"start_time_ticks":target.start_ticks,
            "attach":target.attach,"ticks_per_second":target.ticks_per_second},
        "attempt_identity":"unknown","boot_identity":"unknown","pid_namespace":"unknown",
        "capture_identity":"unknown"})
    })
}

fn lifecycle_matches_stream(sample: &serde_json::Value, stream: &protocol::Stream) -> bool {
    let Some(receipt) = lifecycle_capture_receipt(stream) else {
        return false;
    };
    let Some(target) = stream.target else {
        return false;
    };
    let mut expected = lifecycle_document(stream, target.attach);
    expected["capture_receipt"] = receipt;
    *sample == expected
}

impl CollectorAdapter for AppArmorCollector {
    fn standalone_qualifications(&self) -> Vec<crate::collectors::StandaloneQualification> {
        let release = kernel_release();
        vec![crate::collectors::StandaloneQualification {
            name: "AppArmor kernel inventory",
            observation: kernel_qualification(release.as_deref()),
        }]
    }
    fn supports_standalone(&self) -> bool {
        true
    }
    fn supports_standalone_attachment_probe(&self) -> bool {
        true
    }
    fn standalone_prepare_launch(
        &self,
        command: &mut std::process::Command,
        options: &crate::collectors::StandaloneOptions,
    ) -> Result<(), String> {
        if options.apparmor_complain {
            command.env(crate::process_gate::APPARMOR_PROFILE_REQUEST, "1");
        }
        Ok(())
    }
    fn standalone_verify_launch(
        &self,
        session: &mut measurements::Session,
        pid: u32,
        options: &crate::collectors::StandaloneOptions,
    ) -> Result<(), String> {
        if options.apparmor_complain {
            session.verify_apparmor_launch(pid)
        } else {
            session.verify_apparmor_unchanged_launch(pid)
        }
    }
    fn standalone_events(
        &self,
        directory: &Path,
        analysis: &serde_json::Value,
        visit: &mut dyn FnMut(&serde_json::Value) -> Result<(), String>,
    ) -> Result<Option<serde_json::Value>, String> {
        detail::verify_report_with_analysis(
            directory,
            &analysis["complete_event_details"],
            &hooks()?,
            Some(analysis),
        )?;
        detail::visit_pages(directory, &analysis["complete_event_details"], |events| {
            for event in events {
                visit(event)?;
            }
            Ok(())
        })?;
        Ok(Some(serde_json::json!({
            "process_attribution": "Task admission and process ancestry are not independently verified. Missed lifecycle probes can omit events or associate observations with an incorrect process tree; process groupings are observed identities, not proof of ancestry.",
            "probe_loss": analysis["coverage"]["probe_loss_scope"],
            "exec_lifecycle": analysis["coverage"]["exec_lifecycle_scope"]
        })))
    }
    fn standalone_labels<'a>(&self, event: &'a serde_json::Value) -> (&'a str, &'a str) {
        (
            event["hook"].as_str().unwrap_or("unavailable"),
            if event["hook_id"] == 0 {
                "audit attempt"
            } else {
                "hook call"
            },
        )
    }
    fn standalone_check(
        &self,
        tools: Option<&Path>,
        options: &crate::collectors::StandaloneOptions,
    ) -> Option<Result<(), String>> {
        Some(standalone_apparmor_check(tools, options, false))
    }
    fn standalone_diagnostic_check(
        &self,
        tools: Option<&Path>,
        options: &crate::collectors::StandaloneOptions,
    ) -> Option<Result<(), String>> {
        Some(standalone_apparmor_check(tools, options, true))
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
        let lsm = collectors::standalone_lsm("apparmor");
        let lsm_observation =
            collectors::lsm_config_observation_for_failure(&lsm, "CONFIG_SECURITY_APPARMOR");
        let helper = collectors::standalone_tool(
            tools,
            "apparmor-core",
            "apparmor_core.bpf.o",
            crate::tools::apparmor_core::require_current_sources,
        );
        let (build_observation, build_advice) = if helper.is_err() {
            crate::tools::core_build::advice()
        } else {
            (None, Vec::new())
        };
        let mut features = vec![
            StandaloneFeature {
                name: "AppArmor LSM",
                result: lsm,
                description: "Active AppArmor security module",
                remediation: Some(StandaloneRemediation {
                    description: "Consult the host administrator: enabling AppArmor may require a kernel with AppArmor support and a boot configuration change followed by a reboot.",
                    action: None,
                    advice: collectors::lsm_inspection_advice(),
                    observation: lsm_observation,
                    requires_privilege: true,
                    persistent: true,
                }),
            },
            StandaloneFeature {
                name: "AppArmor BTF",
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
                name: "AppArmor helper",
                result: helper,
                description: "Current project helper and BPF object",
                remediation: Some(StandaloneRemediation {
                    description: "Install or update the project-local helper in the selected ASB project.",
                    action: Some(StandaloneSetupAction::InstallTool("apparmor-core")),
                    advice: build_advice,
                    observation: build_observation,
                    requires_privilege: false,
                    persistent: true,
                }),
            },
            StandaloneFeature {
                name: "AppArmor privilege",
                result: if options.scoped_sudo {
                    collectors::standalone_probe_privilege()
                } else {
                    collectors::standalone_privilege("apparmor-core")
                },
                description: "Helper authorization is checked during collector startup",
                remediation: Some(StandaloneRemediation {
                    description: "Ask the host administrator to authorize the exact helper invocation; tracing helpers have privileged access.",
                    action: None,
                    advice: collectors::scoped_privilege_advice("apparmor", project),
                    observation: None,
                    requires_privilege: true,
                    persistent: true,
                }),
            },
        ];
        if options.apparmor_complain {
            let result = check_complain_profile_without_helper();
            features.push(StandaloneFeature {
                name: "Complain profile",
                result,
                description: "Requested optional workload profile transition",
                remediation: Some(StandaloneRemediation {
                    description: "Inspect the installed profile and host policy before loading it; complain mode can weaken confinement. See docs/APPARMOR_ANALYSIS.md.",
                    action: None,
                    advice: Vec::new(),
                    observation: None,
                    requires_privilege: true,
                    persistent: true,
                }),
            });
        }
        features
    }
    fn must_run_during_execution(&self, _: &str) -> bool {
        true
    }
    fn id(&self) -> &'static str {
        "apparmor"
    }
    fn description(&self) -> &'static str {
        "AppArmor hook and qualified audit-attempt observations"
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "apparmor-core <project-local CO-RE object> <verified agent root TGID>",
            scope: "observed admitted task contexts; process-tree completeness is unproven",
        }
    }
    fn default_enabled(&self) -> bool {
        false
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_APPARMOR")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("apparmor-core")
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        name.starts_with("apparmor.")
            || name.ends_with("apparmor-analysis.json")
            || name.ends_with("apparmor-session-temporal.json")
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        name.ends_with("apparmor-analysis.json")
            .then_some(ArtifactDisplay::Status {
                class: "apparmor-analysis",
                label: "AppArmor analysis",
                suffix: "JSON",
            })
    }
    fn estimated_disk_mib(&self) -> u64 {
        capture_estimate_mib(
            capture_quota(std::env::var(QUOTA_ENV).ok().as_deref())
                .unwrap_or(DEFAULT_QUOTA_MIB * 1024 * 1024),
        )
    }
    fn preflight_unavailable(
        &self,
        selected: &[String],
        tools: Option<&Path>,
    ) -> Option<PreflightUnavailable> {
        crate::collectors::selected_or_environment(self.id(), selected).then(|| {
            PreflightUnavailable::missing_executable(
                &measurements::resolve_executable(tools, "apparmor-core"),
                tools,
                "apparmor-core",
            )
        })?
    }
    fn preflight(&self, context: &mut PreflightContext<'_>) -> Result<(), String> {
        let enabled = crate::collectors::selected_or_environment(self.id(), context.selected);
        let mut state = State {
            prepared: true,
            enabled,
            supervisor_capture: context.standalone_options.supervisor_capture,
            attach: context.standalone && context.standalone_options.attach,
            ..Default::default()
        };
        if enabled {
            #[cfg(target_os = "linux")]
            let quota = if context.standalone_options.supervisor_capture {
                measurements::supervisor_stream::capture_quota(
                    measurements::supervisor_stream::APPARMOR_QUOTA_ENV,
                )?
            } else {
                configured_capture_quota()?
            };
            #[cfg(not(target_os = "linux"))]
            let quota = configured_capture_quota()?;
            state.capture_quota = Some(quota);
            #[cfg(target_os = "linux")]
            let required_mib = if context.standalone_options.supervisor_capture {
                measurements::supervisor_stream::collector_budget(
                    quota,
                    measurements::supervisor_stream::stored_quota(
                        measurements::supervisor_stream::APPARMOR_STORED_ENV,
                        quota,
                    )?,
                )
                .div_ceil(1024 * 1024)
            } else {
                capture_space_mib(quota)
            };
            #[cfg(not(target_os = "linux"))]
            let required_mib = capture_space_mib(quota);
            let available_mib = crate::disk_space::available_mib(context.measurement_dir)
                .ok_or("cannot check free space for AppArmor capture; verify the measurement filesystem and retry")?;
            if available_mib < required_mib {
                #[cfg(target_os = "linux")]
                let quota_env = if context.standalone_options.supervisor_capture {
                    measurements::supervisor_stream::APPARMOR_QUOTA_ENV
                } else {
                    QUOTA_ENV
                };
                #[cfg(not(target_os = "linux"))]
                let quota_env = QUOTA_ENV;
                return Err(format!(
                    "AppArmor's two raw capture streams require {required_mib} MiB, but only {available_mib} MiB is available. Free space or set {quota_env} to a smaller integer MiB and retry; each stream is reserved before collector startup. Detail pages and reports need additional space and can fail separately; reaching the quota fails the capture."
                ));
            }
            hooks()?;
            let object = core_prerequisites(
                context.tool_dir,
                context.standalone,
                context.standalone && context.standalone_options.scoped_sudo,
            )?;
            if !context.standalone {
                let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                    .map_err(|error| format!("cannot qualify AppArmor kernel release: {error}"))?;
                if !reviewed_release(release.trim()) {
                    return Err(
                        "AppArmor benchmark collection requires the reviewed Linux 7.3.8 kernel"
                            .into(),
                    );
                }
            } else if !context.standalone_options.apparmor_complain
                && !context.standalone_options.attach
            {
                state.caller_profile_label =
                    Some(read_apparmor_label("/proc/self/attr/apparmor/current")?);
            }
            if !context.standalone || context.standalone_options.apparmor_complain {
                require_complain_profile(context.tool_dir)?;
            }
            context.sudo_collectors.insert("apparmor-core".into());
            state.object = Some(object);
        }
        *context.states.state::<State>().borrow_mut() = state;
        Ok(())
    }
    fn configure(&self, session: &mut measurements::Session, _: &[String]) -> Result<(), String> {
        session
            .state::<State>()
            .borrow()
            .prepared
            .then_some(())
            .ok_or_else(|| "AppArmor preparation state is missing".into())
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.attach_apparmor(pid)
    }
    fn producer_policy(&self, _: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: DEFAULT_QUOTA_MIB * 1024 * 1024,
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
            return Err("AppArmor collector did not complete; hook coverage is unavailable".into());
        }
        #[cfg(target_os = "linux")]
        if session.state::<State>().borrow().supervisor_capture {
            let target = session
                .measurement_target()
                .ok_or("supervisor AppArmor target unavailable")?;
            {
                let state = session.state::<State>();
                let state = state.borrow();
                if !state.attached
                    || !state.attach
                    || state.root_identity != Some(target)
                    || state.root_clock.is_none()
                    || !state.profile_verified
                {
                    return Err("AppArmor admission, reference clock, or running complain-mode profile was not established".into());
                }
            }
            let deadline = session.supervisor_settlement_deadline()?;
            let capture = context.duplicate_stdout_stopped()?;
            let owner = session._directory_owner.clone();
            let observation =
                measurements::supervisor_stream::project_bounded(deadline, move || {
                    let _owner = owner;
                    capture.verify_stopped()?;
                    let observation = supervisor_hook_totals(capture.supervisor_reader()?, target)?;
                    capture.verify_stopped()?;
                    Ok::<_, String>(observation)
                })??;
            if observation["hook_quality"] == "unavailable-recorded-loss" {
                return Err(
                    "supervisor AppArmor capture recorded integrity losses; raw evidence retained"
                        .into(),
                );
            }
            data.metrics.insert(
                "apparmor.captured_events".into(),
                observation["hook_totals"]["observed"]
                    .as_u64()
                    .ok_or("supervisor AppArmor event count unavailable")? as f64,
            );
            return Ok(data);
        }
        let inventory = hooks()?;
        let boundaries = session.state::<turns::State>().borrow().boundaries.clone();
        let root_clock = session.state::<State>().borrow().root_clock.clone();
        let mut counter = boundaries.as_ref().and_then(|boundaries| {
            let clock = turns::qualified_turn_clock(
                root_clock.as_ref(),
                boundaries.kernel_monotonic_clock(),
            )?;
            TurnCounter::new(clock, boundaries)
        });
        let live_attach = session.state::<State>().borrow().attach;
        let stream = protocol::decode_reader_with_losses(
            context.stdout_reader()?,
            live_attach,
            |id, start, end| {
                if let Some(counter) = counter.as_mut() {
                    counter.observe(id, start, end)?;
                }
                Ok(())
            },
        )?;
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if stream.target.is_none_or(|receipt| {
            Some(measurements::ProcessIdentity {
                pid: receipt.pid,
                start_time_ticks: receipt.start_ticks,
            }) != state.root_identity
                || receipt.attach != state.attach
        }) {
            return Err(
                "AppArmor raw target identity or capture mode differs from the requested target"
                    .into(),
            );
        }
        let shutdown = crate::collectors::CollectorShutdownEvidence::from_receipt(
            context,
            stream.terminal_ring_poll_zero,
        );
        if state.attach && stream.losses.iter().any(|count| *count != 0) {
            state.attach_integrity_losses = Some(stream.losses);
        }
        state.temporal_losses = Some(stream.losses);
        state.temporal_lifecycle = Some(stream.lifecycle.label());
        if !state.attached || state.root_clock.is_none() || !state.profile_verified {
            return Err("AppArmor admission, reference clock, or running complain-mode profile was not established".into());
        }
        // The raw streams have stopped and their unused reservations have
        // been released. Derived page publication is a separate fallible stage.
        let detail = detail::publish(
            &session.dir,
            context.stdout_reader()?,
            &inventory,
            boundaries.as_ref(),
            state.root_clock.as_ref(),
        )?;
        if detail.total != stream.total_events
            || detail.raw_bytes != stream.raw_bytes
            || detail.raw_sha256 != stream.raw_sha256
        {
            return Err(
                "AppArmor detail count does not match the validated capture; preserve raw evidence"
                    .into(),
            );
        }
        if let Some(counter) = counter.as_ref() {
            let partition = &detail.manifest["attribution"];
            if partition["inside"].as_u64() != Some(counter.partition.inside)
                || partition["crossing"].as_u64() != Some(counter.partition.crossing)
                || partition["outside"].as_u64() != Some(counter.partition.outside)
                || partition["clock_unavailable"] != 0
            {
                return Err("AppArmor detailed turn partition disagrees with the full-stream counts; preserve raw evidence".into());
            }
        }
        state.detail_manifest = Some(detail.manifest.clone());
        state.detail_attribution = boundaries.as_ref().and_then(|boundaries| {
            turns::qualified_turn_clock(
                state.root_clock.as_ref(),
                boundaries.kernel_monotonic_clock(),
            )
            .map(|clock| (boundaries.with_edge_attribution_envelope(None), clock))
        });
        state.detail_attribution_error = None;
        state.events.clone_from(&stream.events);
        data.metrics
            .insert("apparmor.hook_events".into(), stream.total_events as f64);
        let hook_counts = stream
            .hook_counts
            .iter()
            .map(|(id, count)| {
                (
                    if *id == 0 {
                        "common_lsm_audit:apparmor".to_owned()
                    } else {
                        inventory[*id as usize - 1].clone()
                    },
                    *count,
                )
            })
            .collect::<BTreeMap<_, _>>();
        let hook_receipts = stream.receipts.iter().map(|(id, status)| {
            let hook = if *id == 0 { "common_lsm_audit:apparmor".to_owned() } else { inventory[*id as usize - 1].clone() };
            serde_json::json!({"hook":hook,"state":match status { 1 => "attached", 2 => "unavailable", 3 => "attach-failed", _ => "invalid" }})
        }).collect::<Vec<_>>();
        let attached = stream
            .receipts
            .values()
            .filter(|status| **status == 1)
            .count();
        let partial = protocol::partial_version(stream.version.into());
        state.audit_events = *stream.hook_counts.get(&0).unwrap_or(&0);
        if !partial && detail.manifest["audit_events"].as_u64() != Some(state.audit_events) {
            return Err(
                "AppArmor audit pages do not cover the raw capture; preserve evidence".into(),
            );
        }
        let mut lifecycle = lifecycle_document(&stream, state.attach);
        if let Some(receipt) = lifecycle_capture_receipt(&stream) {
            if context.capture_complete
                && context.guardian_cleanup_confirmed == Some(true)
                && context
                    .retain_stdout()
                    .is_ok_and(|capture| capture.verify_retained_path().is_ok())
                && let Some(admission) = state.consistency_admission.take()
                && let Some(binding) = admission.finish("apparmor", &receipt)
            {
                state.consistency_receipt = Some(serde_json::json!(binding));
            }
            lifecycle["capture_receipt"] = receipt;
        }
        state.lifecycle_evidence = Some(lifecycle);
        state.forks = stream.forks;
        if let Some(counter) = counter {
            state.turn_counts = counter.observations(&inventory);
            state.timing_partition = Some(counter.partition);
        }
        state.reason = Some(format!(
            "All {} retained hook and audit details are stored in paged evidence; shutdown completeness is unproven. Counts are time-window observations, not causal ownership. Process lineage does not prove causal ownership. Object-lifecycle coverage remains unqualified.",
            detail.total
        ));
        let candidate_rules = stream
            .events
            .iter()
            .filter_map(file_rule_candidate)
            .collect::<std::collections::BTreeSet<_>>();
        let observations = stream.events.iter().map(|event| {
            let hook = if event.id == 0 { "common_lsm_audit:apparmor".to_owned() } else { inventory[event.id as usize - 1].clone() };
            serde_json::json!({"id":event.sequence,"hook":hook,"actor":actor_identity(event),
                "entry_kernel_ns":event.entry_ns,"exit_kernel_ns":event.exit_ns,"operation":if event.id == 0 { "audit-attempt" } else { "hook-call" },
                "result":if event.id == 0 || event.unqualified_return { None } else { Some(event.result) }, "flags":event.flags,
                "audit_type_and_class":if event.id == 0 { Some(event.values[0]) } else { None },
                "requested_and_denied_masks":if event.id == 0 { Some(event.values[1]) } else { None },
                "operation_hash":if event.id == 0 && event.flags & 1 == 0 { Some(format!("{:016x}",event.values[2])) } else { None },
                "name_hash":if event.id == 0 && event.flags & 2 == 0 { Some(format!("{:016x}",event.values[3])) } else { None },
                "audit_operation":event.audit_op,"audit_object":event.audit_name,"subject_profile":event.profile_name,"subject_namespace":event.profile_namespace,"configured_profile_mode":event.profile_mode,
                "audit_operation_detail":(event.id == 0).then(|| serde_json::json!({"prefix":event.audit_op_detail.prefix,"status":event.audit_op_detail.status})),"audit_object_detail":(event.id == 0).then(|| serde_json::json!({"prefix":event.audit_name_detail.prefix,"status":event.audit_name_detail.status})),
                "rule_candidate":file_rule_candidate(event)})
        }).collect::<Vec<_>>();
        measurements::write_json(
            &session.dir.join("apparmor-analysis.json"),
            &serde_json::json!({
                "schema_version":1,"collector":"apparmor","status":if state.attach { "incomplete-live-attach-observations" } else if partial { "partial-hook-observations" } else if state.audit_events > stream.events.len() as u64 { "partial-audit-details" } else { "attached-symbol-observations" },
                "live_attach_root":if state.attach { state.root_identity } else { None },
                "raw_target":stream.target.map(|target| serde_json::json!({"pid":target.pid,"start_time_ticks":target.start_ticks,"attach":target.attach,"ticks_per_second":target.ticks_per_second})),
                "scope":"calls observed in admitted task contexts; process-tree attribution and completeness are unproven","classification":"AppArmor function calls and audit attempts; no object-lifecycle or policy-rule completeness claim",
                "coverage":{"linux_release":std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_owned()),"inventory_release":"7.3.8","inventory_hooks":inventory.len(),
                    "lineage_receipt_version":1,
                    "lineage_root_identity_v1":state.root_identity,
                    "task_exit_records":if stream.version >= 19 { Some(stream.total_exits) } else { None },
                    "task_exit_records_retained":if stream.version >= 19 { Some(stream.exits.len()) } else { None },
                    "task_lifecycle_consistency":if stream.version >= 19 { Some(stream.lifecycle.label()) } else { None },
                    "task_exit_scope":"Observed task exits only; no completeness or causal ownership is established",
                    "attached_hook_and_audit_receipts":attached,"hook_receipts":hook_receipts,"transport_losses":stream.losses,
                    "portability_scope":if partial { "Partial symbol observations only; the inventory, hook signatures and audit decoding are not qualified for this kernel. Hook return values and audit details are unavailable." } else { "Reviewed 7.3.8 inventory; runtime registration and completeness remain unproven." },
                    "exec_lifecycle_scope":if partial { EXEC_SCOPE_PARTIAL } else { EXEC_SCOPE_REVIEWED },
                    "probe_loss_scope":if partial { PROBE_LOSS_SCOPE_PARTIAL } else { PROBE_LOSS_SCOPE_REVIEWED },
                    "probe_mechanism":probe_mechanism(stream.version).map(|(exec, hooks)| serde_json::json!({"exec":exec,"hooks":hooks})),
                    "terminal_ring_poll_zero":stream.terminal_ring_poll_zero,
                    "shutdown_evidence":shutdown,
                    "shutdown_residuals":stream.shutdown_residuals.map(|values| serde_json::json!({"inflight":values[0],"depths":values[1]})),
                    "correlation_causes":stream.correlation_causes,
                    "live_attach_unmatched_return_accounting_qualified":!state.attach,
                    "admission_precedes_execution":state.attached && !state.attach,"kernel_clock_proven":state.root_clock.is_some(),"reader_drained":false,
                    "shutdown_scope":SHUTDOWN_SCOPE,
                    "active_lsm":"apparmor", "coverage_scope":"calls in admitted task context only; asynchronous object cleanup is not proven",
                    "profile_scope":if state.attach { "existing root label sampled during attachment; Clog did not request a profile transition; later transitions are not continuously verified" } else if state.unchanged_profile { "launcher label matched caller before target execution; Clog did not request a profile transition; target exec and later transitions are not continuously verified" } else { "agent root verified at launch only; later transitions and profile replacement are not continuously verified" },
                    "profile_mode":if state.unchanged_profile { "unchanged" } else { "complain" }, "initial_profile_label":state.profile_label,
                    "audit_subject":"simple readable subject labels are captured per audit attempt; configured profile mode is not effective global mode",
                    "audit_field_scope":"prefixes are bounded kernel strings; read_error_or_full_buffer cannot distinguish a read error, exact fit, or truncation; empty_or_unavailable and invalid_utf8 are not complete values",
                    "rule_requirement_coverage":"unavailable: audit fields and hook returns cannot reconstruct a complete AppArmor policy"},
                "captured_hook_events":stream.total_events,"hook_counts":hook_counts,
                "complete_event_details":detail.manifest,
                "audit_events":(!partial).then_some(state.audit_events),"retained_audit_events":(!partial).then_some(stream.events.len()),
                "audit_availability":if partial { "unavailable-unqualified-kernel" } else { "attached" },
                "audit_details_truncated":(!partial).then_some(state.audit_events > stream.events.len() as u64),
                "audit_detail_scope":if partial { "audit probe unavailable on this kernel; zero captured records is not evidence that no audits occurred" } else { "inline observations are a bounded sample; complete captured audit records are in complete_event_details pages" },
                "turn_timing_partition":state.timing_partition.as_ref().map(|p| serde_json::json!({"inside":p.inside,"crossing":p.crossing,"outside":p.outside})),
                "candidate_rules":(!partial).then_some(candidate_rules),"candidate_rule_scope":if partial { "unavailable: audit probe is not qualified for this kernel" } else { "partial literal file-permission suggestions from retained audit details only; not a complete profile or proof of effective policy" },
                "observations":observations,
            }),
        )?;
        Ok(data)
    }
    fn finish(&self, session: &mut measurements::Session) -> Result<(), String> {
        match session.state::<State>().borrow().attach_integrity_losses {
            Some(losses) => Err(format!(
                "AppArmor live-attach capture recorded integrity losses {losses:?}; partial evidence retained"
            )),
            None => Ok(()),
        }
    }
    fn invalidate_processed_capture(
        &self,
        session: &mut measurements::Session,
    ) -> Result<(), String> {
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.events.clear();
            state.forks.clear();
            state.lifecycle_evidence = None;
            state.consistency_receipt = None;
            state.consistency_admission = None;
            state.turn_counts.clear();
            state.timing_partition = None;
            state.temporal_losses = None;
            state.temporal_lifecycle = None;
            state.audit_events = 0;
            state.detail_manifest = None;
            state.detail_attribution = None;
            state.detail_attribution_error = None;
            state.reason =
                Some("capture processing or stopped-source verification failed; observations are unavailable".into());
        }
        measurements::write_json(
            &session.dir.join("apparmor-analysis.json"),
            &serde_json::json!({"schema_version":1,"collector":"apparmor","status":"unavailable","reason":"capture processing or stopped-source verification failed"}),
        )
    }
    fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
        let state = session.state::<State>();
        let state = state.borrow();
        turns::Source {
            scope: "observed admitted task contexts, AppArmor function entry/exit; process-tree completeness is unproven".into(),
            source: "bounded CO-RE kprobe entry/return pairs with exact attachment receipts".into(),
            clock_domain: state.turn_clock.as_ref().map(|clock| clock.domain.clone()),
            intervals_observed: state.events.len(),
            events_observed: (state.enabled && state.turn_clock.is_some())
                .then_some(state.events.len()),
            classification: None,
            reason: if !state.enabled {
                Some("AppArmor collector was not selected".into())
            } else {
                state.reason.clone()
            },
        }
    }
    fn supports_phase_enriched_turn_attribution(&self) -> bool {
        false
    }
    fn session_temporal_bytes(&self, session: &mut measurements::Session) -> u64 {
        session
            .state::<State>()
            .borrow()
            .detail_manifest
            .as_ref()
            .and_then(|manifest| manifest["detail_bytes"].as_u64())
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
        if !session.state::<State>().borrow().enabled {
            return Ok(None);
        }
        let state = session.state::<State>();
        let state = state.borrow();
        let sessions = sessions.ok_or("session timeline unavailable")?.clone();
        let boundaries = boundaries.clone();
        let clock = turns::qualified_turn_clock(
            state.root_clock.as_ref(),
            boundaries.kernel_monotonic_clock(),
        )
        .ok_or("session temporal clock unavailable")?;
        let manifest = state
            .detail_manifest
            .as_ref()
            .ok_or("AppArmor event pages unavailable")?;
        let manifest = manifest.clone();
        let callbacks = callbacks.cloned();
        let execution = execution.cloned();
        let dir = session.dir.clone();
        let publication = publication.to_owned();
        let attached = state.attached;
        let attach = state.attach;
        let losses = state.temporal_losses;
        let lifecycle = state.temporal_lifecycle;
        let lifecycle_evidence = state.lifecycle_evidence.clone();
        let consistency_receipt = state.consistency_receipt.clone();
        let root = state.root_identity;
        let hz = session.clock_ticks_per_second();
        Ok(Some(Box::new(move || {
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
            detail::visit_pages(&dir, &manifest, |events| {
                for event in events {
                    let start = event["entry_kernel_ns"]
                        .as_u64()
                        .and_then(|value| clock.normalize(value));
                    let end = event["exit_kernel_ns"]
                        .as_u64()
                        .and_then(|value| clock.normalize(value));
                    let task = measurements::turn_attribution::Task::from_actor(&event["actor"]);
                    counter.observe_process(start, end, None, task, root, hz);
                    if let Some(phases) = &mut phases {
                        phases.observe(start, end, task);
                    }
                    if let Some(candidates) = &mut candidates {
                        candidates.observe(start, end)?;
                    }
                }
                Ok(())
            })?;
            let mut document = counter.document("apparmor");
            document["process_generations"] = counter.process_document();
            let loss = match losses {
                Some(values) if values.iter().all(|value| *value == 0) => {
                    measurements::turn_attribution::CaptureLoss::NoneReported
                }
                Some(_) => measurements::turn_attribution::CaptureLoss::Reported,
                None => measurements::turn_attribution::CaptureLoss::Unknown,
            };
            document["turn_observation_partition"] = phases.as_ref().map_or_else(
                || serde_json::json!({"schema_version":1,"status":"unavailable"}),
                |counter| counter.partition_document(loss),
            );
            document["phase_task_accounting"] = phases.map_or_else(
                || serde_json::json!({"schema_version":1,"status":"unavailable"}),
                |counter| counter.document(),
            );
            document["process_lifecycle"] = lifecycle_evidence.unwrap_or_else(||
                serde_json::json!({"schema_version":1,"status":"unavailable","reason":"lifecycle evidence unavailable"}));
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
                "transport_losses":losses,
                "reader_drained":false,
                "lifecycle_consistency":lifecycle
            });
            Ok(document)
        })))
    }
    fn turn_observations_are_aggregated(&self) -> bool {
        true
    }
    fn turn_observations(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::Observation> {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if !state.enabled {
            return Vec::new();
        }
        state.turn_clock = turns::qualified_turn_clock(
            state.root_clock.as_ref(),
            boundaries.kernel_monotonic_clock(),
        );
        if state.turn_clock.is_some() {
            if let Some(manifest) = &state.detail_manifest {
                let path = session.dir.join("apparmor-analysis.json");
                let mut document: serde_json::Value = match std::fs::read(&path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                {
                    Some(document) => document,
                    None => {
                        state.reason = Some(
                            "AppArmor detail analysis could not be reopened for turn attribution"
                                .into(),
                        );
                        state.detail_attribution_error = state.reason.clone();
                        return Vec::new();
                    }
                };
                let reuse = detail_attribution_matches(
                    state.detail_attribution.as_ref(),
                    boundaries,
                    state.turn_clock.as_ref(),
                );
                let attributed = if reuse {
                    Ok(manifest.clone())
                } else {
                    detail::attribute_existing(
                        &session.dir,
                        manifest,
                        boundaries,
                        state.turn_clock.as_ref().unwrap(),
                    )
                };
                let updated = match attributed {
                    Ok(updated) => updated,
                    Err(error) => {
                        state.reason =
                            Some(format!("AppArmor paged turn attribution failed: {error}"));
                        state.detail_attribution_error = state.reason.clone();
                        document["status"] = serde_json::json!("unavailable");
                        document["reason"] = serde_json::json!(state.reason);
                        let _ = measurements::write_json(&path, &document);
                        return Vec::new();
                    }
                };
                if let Some(partition) = &state.timing_partition
                    && (updated["attribution"]["inside"] != partition.inside
                        || updated["attribution"]["crossing"] != partition.crossing
                        || updated["attribution"]["outside"] != partition.outside)
                {
                    state.reason =
                        Some("AppArmor page attribution disagrees with full-stream counts".into());
                    state.detail_attribution_error = state.reason.clone();
                    document["status"] = serde_json::json!("unavailable");
                    let _ = measurements::write_json(&path, &document);
                    return Vec::new();
                }
                state.detail_manifest = Some(updated.clone());
                document["complete_event_details"] = updated;
                if let Err(error) = measurements::write_json(&path, &document) {
                    state.reason = Some(format!(
                        "AppArmor detail receipt publication failed: {error}"
                    ));
                    state.detail_attribution_error = state.reason.clone();
                    return Vec::new();
                }
            }
            state.turn_counts.clone()
        } else {
            Vec::new()
        }
    }
    fn validate_turn_artifacts(&self, session: &mut measurements::Session) -> Result<(), String> {
        match session
            .state::<State>()
            .borrow()
            .detail_attribution_error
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
        attributed(session, boundaries).0
    }
    fn turn_unattributed_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::UnattributedEvent> {
        attributed(session, boundaries).1
    }
}

impl measurements::Session {
    pub(crate) fn apparmor_enabled(&mut self) -> bool {
        self.state::<State>().borrow().enabled
    }

    pub(crate) fn verify_apparmor_launch(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        self.state::<State>().borrow_mut().profile_verified = false;
        let label = std::fs::read_to_string(format!("/proc/{pid}/attr/apparmor/current"))
            .map_err(|error| format!("cannot verify running agent AppArmor profile: {error}"))?;
        self.verify_apparmor_label(&label)
    }

    pub(crate) fn verify_apparmor_unchanged_launch(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        let label = read_apparmor_label(&format!("/proc/{pid}/attr/apparmor/current"))?;
        let state = self.state::<State>();
        let mut state = state.borrow_mut();
        state.profile_verified = false;
        if state.caller_profile_label.as_deref() != Some(label.as_str()) {
            return Err("AppArmor launcher label differs from caller; refusing an implicit profile transition".into());
        }
        state.profile_verified = true;
        state.unchanged_profile = true;
        state.profile_label = Some(label);
        Ok(())
    }

    pub(crate) fn verify_apparmor_label(&mut self, label: &str) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        self.state::<State>().borrow_mut().profile_verified = false;
        if label.trim() != format!("{PROFILE} (complain)") {
            return Err(format!(
                "agent is not running under {PROFILE} in complain mode; refusing unqualified AppArmor measurements"
            ));
        }
        let state = self.state::<State>();
        let mut state = state.borrow_mut();
        state.profile_verified = true;
        state.unchanged_profile = false;
        state.profile_label = Some(label.trim().to_owned());
        Ok(())
    }

    pub(crate) fn verify_apparmor_existing(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        let label = read_apparmor_label(&format!("/proc/{pid}/attr/apparmor/current"))?;
        let state = self.state::<State>();
        let mut state = state.borrow_mut();
        state.profile_verified = true;
        state.unchanged_profile = true;
        state.profile_label = Some(label);
        Ok(())
    }

    fn attach_apparmor(&mut self, pid: u32) -> Result<(), String> {
        if !self.state::<State>().borrow().enabled {
            return Ok(());
        }
        let target = self
            .measurement_target()
            .ok_or("AppArmor collection requires a verified agent root")?;
        if target.pid != pid {
            return Err("AppArmor root differs from verified measurement target".into());
        }
        let (object, quota) = {
            let state = self.state::<State>();
            let mut state = state.borrow_mut();
            state.root_identity = Some(target);
            state.root_clock = turns::KernelMonotonicClock::for_pid(pid);
            (
                state
                    .object
                    .clone()
                    .ok_or("AppArmor object was not prepared")?,
                state
                    .capture_quota
                    .ok_or("AppArmor capture quota was not prepared")?,
            )
        };
        let root = object
            .parent()
            .ok_or("AppArmor collector directory missing")?;
        let keys = crate::install::destination_keys(root).map_err(|error| error.to_string())?;
        let mut installation_locks = Vec::new();
        let mut interrupted = false;
        for key in &keys {
            let lock = crate::output_lock::OutputLock::acquire_shared_for_with_check(
                key,
                "another installation owns the AppArmor collector; wait for it to finish and retry",
                std::time::Duration::from_secs(30),
                || {
                    self.check_startup_collector_health()?;
                    if crate::interruption::requested() {
                        interrupted = true;
                        return Err("AppArmor installation lock wait interrupted".into());
                    }
                    Ok(())
                },
            );
            match lock {
                Ok(lock) => installation_locks.push(lock),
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
        crate::tools::apparmor_core::require_current_sources(root)?;
        if measurements::resolve_executable(self.tool_dir.as_deref(), "apparmor-core")
            != root.join("bin/apparmor-core")
        {
            return Err("AppArmor collector helper changed after preflight; reinstall apparmor-core and retry".into());
        }
        self.check_startup_interruption()?;
        #[cfg(target_os = "linux")]
        let channel = self.boundary_channels_requested || self.replay_marker_descriptor.is_some();
        #[cfg(target_os = "linux")]
        let (mut command, route) = if self.replay_marker_descriptor.is_some() {
            self.replay_marker_collector_command("apparmor-core")?
        } else if channel {
            self.boundary_collector_command("apparmor-core")?
        } else {
            self.collector_command("apparmor-core")?
        };
        #[cfg(not(target_os = "linux"))]
        let (mut command, route) = self.collector_command("apparmor-core")?;
        command.arg(&object).arg(pid.to_string());
        if self.state::<State>().borrow().unchanged_profile {
            command.arg("--unchanged-profile");
        }
        if self.state::<State>().borrow().attach {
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
            crate::evidence::Capture::create(&self.dir.join("apparmor.stdout"))?,
            crate::evidence::Capture::create(&self.dir.join("apparmor.stderr"))?,
        ];
        self.state::<State>().borrow_mut().consistency_admission =
            measurements::capture_consistency::Admission::observe_and_publish(
                self.capture_attempt.as_deref(),
                &self.session_temporal_publication,
                target,
                &self.dir,
                "apparmor",
            );
        #[cfg(target_os = "linux")]
        let supervisor_compressed = self.state::<State>().borrow().supervisor_capture;
        #[cfg(target_os = "linux")]
        let stored_quota = if supervisor_compressed {
            Some(measurements::supervisor_stream::stored_quota(
                measurements::supervisor_stream::APPARMOR_STORED_ENV,
                quota,
            )?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if supervisor_compressed {
            captures[0].set_supervisor_compressed(protocol::SUPERVISOR_READINESS_BYTES as u64);
        }
        let policy = measurements::ProducerPolicy {
            stream_bytes: quota,
            ..ADAPTER.producer_policy(ADAPTER.id())
        };
        #[cfg(target_os = "linux")]
        let mut collector = measurements::with_supervisor_compression(
            stored_quota.map(|stored| (protocol::SUPERVISOR_READINESS_BYTES as u64, stored)),
            || {
                if channel {
                    measurements::Collector::spawn_with_boundary_channel_reserved(
                        ADAPTER.id(),
                        &ADAPTER,
                        command,
                        route,
                        captures,
                        std::time::Duration::from_secs(15),
                        policy,
                    )
                } else {
                    measurements::Collector::spawn_with_startup_timeout_and_policy_reserved(
                        ADAPTER.id(),
                        &ADAPTER,
                        command,
                        route,
                        captures,
                        std::time::Duration::from_secs(15),
                        policy,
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
                            "AppArmor marker handoff interrupted",
                        ),
                    measurements::MarkerHandoffFailure::Failed(error) => {
                        self.collector_startup_failure(collector, error)
                    }
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let mut collector =
            measurements::Collector::spawn_with_startup_timeout_and_policy_reserved(
                ADAPTER.id(),
                &ADAPTER,
                command,
                route,
                captures,
                std::time::Duration::from_secs(15),
                policy,
            )?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if crate::interruption::requested() {
                if let Err(error) = self.check_startup_collector_health() {
                    return Err(self.collector_startup_failure(collector, error));
                }
                match collector.producer.startup_poll() {
                    Ok(None) => (),
                    Ok(Some(_)) => {
                        return Err(self.collector_startup_failure(
                            collector,
                            "AppArmor collector exited during interruption".into(),
                        ));
                    }
                    Err(error) => return Err(self.collector_startup_failure(collector, error)),
                }
                return Err(self
                    .interrupted_collector_startup(collector, "AppArmor attachment interrupted"));
            }
            if let Err(error) = self.check_startup_collector_health() {
                return Err(self.collector_startup_failure(collector, error));
            }
            let polled = match collector.producer.startup_poll() {
                Ok(polled) => polled,
                Err(error) => {
                    return Err(self.collector_startup_failure(collector, error));
                }
            };
            if let Some(done) = polled {
                let diagnostic = collector.captures[1]
                    .startup_diagnostic(4096)
                    .unwrap_or_else(|error| format!("startup diagnostic unavailable: {error}"));
                let error = format!(
                    "AppArmor collector exited before hook receipts: {:?}; {}; {}",
                    done.exit,
                    done.error.unwrap_or_default(),
                    diagnostic
                );
                return Err(self.collector_startup_failure(collector, error));
            }
            let prefix = match collector.captures[0].startup_bytes(4096) {
                Ok(prefix) => prefix,
                Err(error) => {
                    return Err(self.collector_startup_failure(collector, error));
                }
            };
            match protocol::ready(&prefix) {
                Ok(true) => {
                    if let Err(error) = self.check_startup_collector_health() {
                        return Err(self.collector_startup_failure(collector, error));
                    }
                    if let Err(error) = collector.producer.startup_poll().and_then(|result| {
                        if result.is_some() {
                            Err("AppArmor collector exited at hook receipts".into())
                        } else {
                            Ok(())
                        }
                    }) {
                        return Err(self.collector_startup_failure(collector, error));
                    }
                    let receipt = match protocol::ready_target(&prefix) {
                        Ok(receipt) => receipt,
                        Err(error) => {
                            return Err(self.collector_startup_failure(collector, error));
                        }
                    };
                    if receipt.pid != target.pid
                        || receipt.start_ticks != target.start_time_ticks
                        || receipt.attach != self.state::<State>().borrow().attach
                    {
                        return Err(self.collector_startup_failure(
                            collector,
                            "AppArmor helper receipted a different target or capture mode".into(),
                        ));
                    }
                    break;
                }
                Err(error) => {
                    return Err(self.collector_startup_failure(collector, error));
                }
                Ok(false) if std::time::Instant::now() >= deadline => {
                    return Err(self.collector_startup_failure(
                        collector,
                        "timed out waiting for AppArmor hook receipts".into(),
                    ));
                }
                Ok(false) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        drop(installation_locks);
        self.state::<State>().borrow_mut().attached = true;
        self.collectors.push(collector);
        Ok(())
    }
}

fn actor_identity(event: &protocol::Event) -> serde_json::Value {
    let mut actor =
        serde_json::json!({"pid":event.pid,"tid":event.tid,"start_ticks":event.start_ticks});
    if let Some(generation) = event.start_boottime_ns {
        actor["start_boottime_ns"] = serde_json::json!(generation);
    }
    if let Some(generation) = event.process_start_boottime_ns {
        actor["process_start_boottime_ns"] = serde_json::json!(generation);
    }
    actor
}

type LineageOrigins = BTreeMap<(u32, u64, Option<u64>), Option<u64>>;
const LINEAGE_NOTE: &str = "spawn-time lineage is an unverified hint based on observed task generations; missed lifecycle probes can invalidate ancestry, same-tick reuse is not excluded, and causal ownership is unknown";
const PREVIOUS_LINEAGE_NOTE: &str = "spawn-time lineage hint uses an observed root generation matched by PID and start ticks; same-tick reuse is not excluded and causal ownership is unknown";
const LEGACY_LINEAGE_NOTE: &str =
    "spawn turn is evidence of process ancestry, not proof of causal ownership";

fn lineage_origins(
    forks: &[protocol::Fork],
    root: Option<measurements::ProcessIdentity>,
    clock: &turns::KernelMonotonicClock,
    boundaries: &turns::Boundaries,
) -> Option<LineageOrigins> {
    let root = root?;
    let mut generations = forks
        .iter()
        .filter(|fork| {
            fork.parent_tgid == root.pid
                && fork.parent_tid == root.pid
                && fork.parent_start_ticks == root.start_time_ticks
        })
        .map(|fork| fork.parent_start_boottime_ns);
    let generation = generations.next()??;
    if generations.any(|other| other != Some(generation)) {
        return None;
    }
    let mut ordered = forks.to_vec();
    ordered.sort_by_key(|fork| fork.fork_ns);
    if ordered
        .windows(2)
        .any(|pair| pair[0].fork_ns == pair[1].fork_ns)
    {
        return None;
    }
    let mut known = BTreeMap::new();
    for fork in ordered {
        let parent_key = (
            fork.parent_tid,
            fork.parent_start_ticks,
            fork.parent_start_boottime_ns,
        );
        let child_key = (
            fork.child_tid,
            fork.child_start_ticks,
            fork.child_start_boottime_ns,
        );
        let origin = if fork.child_tgid == root.pid {
            None
        } else if fork.parent_tgid == root.pid {
            if fork.parent_tid != root.pid
                || fork.parent_start_ticks != root.start_time_ticks
                || fork.parent_start_boottime_ns != Some(generation)
            {
                None
            } else {
                fork.fork_ns
                    .checked_add(1)
                    .and_then(|end| clock.interval_turn(boundaries, fork.fork_ns, end))
            }
        } else {
            known.get(&parent_key).copied().flatten()
        };
        if known.insert(child_key, origin).is_some() {
            return None;
        }
    }
    Some(known)
}

fn event_fields(
    event: &protocol::Event,
    name: &str,
    lineage_spawn_turn: Option<u64>,
) -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
                ("hook".into(), serde_json::json!(name)),
                (
                    "operation".into(),
                    serde_json::json!(event.audit_op.as_deref().unwrap_or(
                        if event.operation == 1 {
                            "audit-attempt"
                        } else {
                            "hook-call"
                        }
                    )),
                ),
                (
                    "class".into(),
                    serde_json::json!(if event.id == 0 {
                        Some(event.values[0] >> 32)
                    } else {
                        None
                    }),
                ),
                (
                    "requested_mask".into(),
                    serde_json::json!(if event.id == 0 {
                        Some(event.values[1] as u32)
                    } else {
                        None
                    }),
                ),
                (
                    "denied_mask".into(),
                    serde_json::json!(if event.id == 0 {
                        Some((event.values[1] >> 32) as u32)
                    } else {
                        None
                    }),
                ),
                ("object".into(), serde_json::json!(event.audit_name)),
                (
                    "operation_detail".into(),
                    serde_json::json!((event.id == 0).then(|| serde_json::json!({"prefix":event.audit_op_detail.prefix,"status":event.audit_op_detail.status}))),
                ),
                (
                    "object_detail".into(),
                    serde_json::json!((event.id == 0).then(|| serde_json::json!({"prefix":event.audit_name_detail.prefix,"status":event.audit_name_detail.status}))),
                ),
                (
                    "lineage_spawn_turn".into(),
                    serde_json::json!(
                        lineage_spawn_turn
                    ),
                ),
                (
                    "lineage_note".into(),
                    serde_json::json!(LINEAGE_NOTE),
                ),
                (
                    "actor".into(),
                    actor_identity(event),
                ),
                ("profile".into(), serde_json::json!(event.profile_name)),
                (
                    "attribution_basis".into(),
                    serde_json::json!("whole-interval-time-window"),
                ),
                ("causal_ownership".into(), serde_json::json!("unknown")),
                (
                    "profile_namespace".into(),
                    serde_json::json!(event.profile_namespace),
                ),
                (
                    "configured_profile_mode".into(),
                    serde_json::json!(event.profile_mode),
                ),
                (
                    "rule_candidate".into(),
                    serde_json::json!(file_rule_candidate(event)),
                ),
                (
                    "observed_result".into(),
                    serde_json::json!(if event.id == 0 {
                        None
                    } else {
                        Some(event.result)
                    }),
                ),
    ])
}

fn attributed(
    session: &mut measurements::Session,
    boundaries: &turns::Boundaries,
) -> (Vec<turns::Event>, Vec<turns::UnattributedEvent>) {
    let (events, forks, clock, root_identity) = {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if !state.enabled {
            return (Vec::new(), Vec::new());
        }
        state.turn_clock = turns::qualified_turn_clock(
            state.root_clock.as_ref(),
            boundaries.kernel_monotonic_clock(),
        );
        (
            state.events.clone(),
            state.forks.clone(),
            state.turn_clock.clone(),
            state.root_identity,
        )
    };
    if events.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let result: Result<_, String> = (|| {
        let clock = clock.ok_or("AppArmor turn clock proof unavailable")?;
        let inventory = hooks()?;
        let lineage =
            lineage_origins(&forks, root_identity, &clock, boundaries).unwrap_or_default();
        let mut accepted = Vec::new();
        let mut retained = Vec::new();
        for event in events {
            let start = clock
                .normalize(event.entry_ns)
                .ok_or("AppArmor entry clock overflow")?;
            let end = clock
                .normalize(event.exit_ns)
                .ok_or("AppArmor exit clock overflow")?;
            if end <= start {
                return Err("AppArmor event interval is empty after normalization".into());
            }
            let name = if event.id == 0 {
                "common_lsm_audit:apparmor".to_owned()
            } else {
                inventory[event.id as usize - 1].clone()
            };
            let fields = event_fields(
                &event,
                &name,
                lineage
                    .get(&(event.tid, event.start_ticks, event.start_boottime_ns))
                    .copied()
                    .flatten(),
            );
            let turn = clock.interval_turn(boundaries, event.entry_ns, event.exit_ns);
            if let Some(turn) = turn {
                accepted.push(turns::Event {
                    id: event.sequence,
                    turn,
                    start_ns: start,
                    end_ns: end,
                    name,
                    fields,
                });
            } else {
                let adjacent_turns = boundaries
                    .attribution_turns()
                    .iter()
                    .filter(|turn| start < turn.end_ns && end > turn.start_ns)
                    .map(|turn| turn.index)
                    .collect::<Vec<_>>();
                let reason = if !adjacent_turns.is_empty() {
                    turns::UnattributedReason::CrossesTurnBoundary
                } else {
                    turns::UnattributedReason::OutsideCompletedTurn
                };
                retained.push(turns::UnattributedEvent {
                    id: event.sequence,
                    start_ns: start,
                    end_ns: end,
                    name,
                    fields,
                    reason,
                    adjacent_turns,
                });
            }
        }
        Ok((accepted, retained))
    })();
    match result {
        Ok(value) => value,
        Err(error) => {
            session.state::<State>().borrow_mut().reason =
                Some(format!("AppArmor turn attribution unavailable: {error}"));
            (Vec::new(), Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn apparmor_lifecycle_capture_to_session_publication() {
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;
        fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0; 32 + body.len()];
            bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
            bytes[4..6].copy_from_slice(&24u16.to_le_bytes());
            bytes[6..8].copy_from_slice(&kind.to_le_bytes());
            bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
            bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
            bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
            bytes[32..].copy_from_slice(body);
            bytes
        }
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = turns::TestBoundaryBoot::new(boot);
        let clock = turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":1000}]
        }))
        .unwrap();
        for wrong_target in [false, true] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-apparmor-lifecycle-",
            )
            .unwrap();
            let mut session =
                measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
            let target = measurements::ProcessIdentity {
                pid: 42,
                start_time_ticks: 123,
            };
            {
                let state = session.state::<State>();
                let mut state = state.borrow_mut();
                state.enabled = true;
                state.attached = true;
                state.root_identity = Some(target);
                state.root_clock = Some(clock.clone());
                state.profile_verified = true;
                state.consistency_admission =
                    Some(measurements::capture_consistency::Admission::fixture(
                        target,
                        "attempt-1",
                        "fixture",
                    ));
            }
            let mut identity = [0u8; 24];
            identity[0..4]
                .copy_from_slice(&(if wrong_target { 43u32 } else { 42u32 }).to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = frame(1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = 1;
                bytes.extend(frame(4, u64::from(id) + 2, &receipt));
            }
            let mut fork = [0u8; 56];
            for (offset, value) in [(0, 42u32), (4, 42), (8, 44), (12, 44)] {
                fork[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            for (offset, value) in [(16, 123u64), (24, 124), (32, 200), (40, 100), (48, 150)] {
                fork[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            bytes.extend(frame(5, 84, &fork));
            let mut exit = [0u8; 40];
            exit[0..4].copy_from_slice(&44u32.to_le_bytes());
            exit[4..8].copy_from_slice(&44u32.to_le_bytes());
            for (offset, value) in [(8, 124u64), (16, 150), (24, 150), (32, 300)] {
                exit[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            bytes.extend(frame(6, 85, &exit));
            let mut terminal = [0u8; 104];
            terminal[40] = 1;
            bytes.extend(frame(3, 86, &terminal));
            let mut stdout = crate::evidence::Capture::create(&dir.join("raw.stdout")).unwrap();
            let mut stderr = crate::evidence::Capture::create(&dir.join("raw.stderr")).unwrap();
            stdout.writer().unwrap().write_all(&bytes).unwrap();
            stdout.freeze().unwrap();
            stderr.freeze().unwrap();
            let status = std::process::ExitStatus::from_raw(0);
            let mut completion = measurements::ProducerCompletion::test_completed(status);
            completion.guardian_cleanup_confirmed = Some(true);
            let context = ProcessContext::from_completion(
                "apparmor",
                &completion,
                ["", ""],
                [&stdout, &stderr],
            );
            let result = AppArmorCollector.process(&mut session, &context);
            if wrong_target {
                assert!(result.is_err());
                assert!(
                    session
                        .state::<State>()
                        .borrow()
                        .lifecycle_evidence
                        .is_none()
                );
            } else {
                result.unwrap();
                let sessions = turns::SessionTimeline::pi_root(&boundaries);
                let job = AppArmorCollector
                    .session_temporal_job(
                        &mut session,
                        &boundaries,
                        Some(&sessions),
                        "fixture",
                        None,
                        None,
                    )
                    .unwrap()
                    .unwrap();
                let output = job().unwrap();
                assert_eq!(
                    output["turn_observation_partition"]["status"],
                    "temporal-partition"
                );
                assert_eq!(
                    output["turn_observation_partition"]["observed"],
                    output["observed"]
                );
                let evidence = &output["process_lifecycle"];
                let run = serde_json::json!({"task":{"attempt_id":"attempt-1"},
                    "session_temporal_publication":"fixture"});
                assert!(measurements::capture_consistency::matches(
                    &output["controller_consistency"],
                    "apparmor",
                    &evidence["capture_receipt"],
                    &run
                ));
                std::fs::copy(dir.join("raw.stdout"), dir.join("apparmor.stdout")).unwrap();
                measurements::capture_consistency::Admission::fixture(
                    target,
                    "attempt-1",
                    "fixture",
                )
                .publish(&dir, "apparmor")
                .unwrap();
                let mut timeline = serde_json::to_value(&sessions).unwrap();
                timeline["publication"] = serde_json::json!("fixture");
                let run = serde_json::json!({"task":{"attempt_id":"attempt-1"},
                    "agent_temporal_schema":1,"session_temporal_publication":"fixture",
                    "agent_temporal_timeline":timeline,
                    "agent_temporal_observations":{"apparmor":output}});
                measurements::write_json(&dir.join("agent-turns.json"), &boundaries).unwrap();
                measurements::write_json(
                    &dir.join("turn-measurements.json"),
                    &serde_json::json!({"session_temporal_publication":"fixture",
                        "clock_domain":boundaries.clock_domain,
                        "collectors":{"apparmor":{"status":"unavailable",
                            "observations":[],"source_evidence":{"clock_domain":boundaries.clock_domain}}}}),
                )
                .unwrap();
                let (documents, html) =
                    crate::compare::test_capture_consistency_report(&dir, &run).unwrap();
                assert_eq!(
                    documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                    "matched-retained-raw-and-run"
                );
                assert!(html.contains("Controller capture receipt matches this run"));
                for replacement in [false, true] {
                    let path = dir.join("apparmor-capture-admission.json");
                    let original = std::fs::read(&path).unwrap();
                    let documents = crate::compare::test_capture_consistency_report_with_hook(
                        &dir,
                        &run,
                        || {
                            if replacement {
                                std::fs::rename(&path, dir.join("apparmor-admission-old")).unwrap();
                                std::fs::write(&path, &original).unwrap();
                            } else {
                                let mut changed = original.clone();
                                changed[0] ^= 1;
                                std::fs::write(&path, changed).unwrap();
                            }
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                        "unavailable"
                    );
                    std::fs::remove_file(&path).unwrap();
                    if replacement {
                        std::fs::rename(dir.join("apparmor-admission-old"), &path).unwrap();
                    } else {
                        std::fs::write(&path, original).unwrap();
                    }
                }
                let mut legacy = run.clone();
                legacy["agent_temporal_observations"]["apparmor"]
                    .as_object_mut()
                    .unwrap()
                    .remove("controller_consistency");
                let (documents, html) =
                    crate::compare::test_capture_consistency_report(&dir, &legacy).unwrap();
                assert!(
                    documents["apparmor-session-temporal"]
                        .get("controller_consistency")
                        .is_none()
                );
                assert!(!html.contains("Controller capture receipt matches this run"));
                let mut stale = run.clone();
                stale["task"]["attempt_id"] = serde_json::json!("other");
                let (documents, html) =
                    crate::compare::test_capture_consistency_report(&dir, &stale).unwrap();
                assert_eq!(
                    documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                    "unavailable"
                );
                assert!(!html.contains("Controller capture receipt matches this run"));
                std::fs::remove_file(dir.join("apparmor-capture-admission.json")).unwrap();
                let (documents, _) =
                    crate::compare::test_capture_consistency_report(&dir, &run).unwrap();
                assert_eq!(
                    documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                    "unavailable"
                );
                std::fs::write(dir.join("apparmor-capture-admission.json"), b"malformed").unwrap();
                let (documents, _) =
                    crate::compare::test_capture_consistency_report(&dir, &run).unwrap();
                assert_eq!(
                    documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                    "unavailable"
                );
                std::fs::remove_file(dir.join("apparmor-capture-admission.json")).unwrap();
                measurements::capture_consistency::Admission::fixture(
                    target,
                    "attempt-1",
                    "fixture",
                )
                .publish(&dir, "apparmor")
                .unwrap();
                let mut changed = run.clone();
                changed["agent_temporal_observations"]["apparmor"]["process_lifecycle"]["capture_receipt"]
                    ["raw_sha256"] = serde_json::json!("c".repeat(64));
                let (documents, _) =
                    crate::compare::test_capture_consistency_report(&dir, &changed).unwrap();
                assert_eq!(
                    documents["apparmor-session-temporal"]["controller_consistency"]["status"],
                    "unavailable"
                );
                assert_eq!(evidence["status"], "unverified-diagnostic");
                assert_eq!(evidence["records"][0]["kind"], "fork");
                assert_eq!(evidence["records"][0]["child"]["tid"], 44);
                assert_eq!(evidence["records"][1]["kind"], "exit");
                assert_eq!(evidence["join_qualification"], "unavailable");
                let stream =
                    protocol::decode_reader_with_losses(&bytes[..], false, |_, _, _| Ok(()))
                        .unwrap();
                assert!(lifecycle_matches_stream(evidence, &stream));
                let mut changed = evidence.clone();
                changed["records"][0]["child"]["tid"] = serde_json::json!(999);
                assert!(!lifecycle_matches_stream(&changed, &stream));
                for field in [
                    "raw_sha256",
                    "raw_bytes",
                    "wire_version",
                    "attempt_identity",
                    "boot_identity",
                    "pid_namespace",
                    "capture_identity",
                ] {
                    let mut changed = evidence.clone();
                    changed["capture_receipt"][field] = serde_json::json!("incorrect");
                    assert!(!lifecycle_matches_stream(&changed, &stream), "{field}");
                }
                let mut missing = evidence.clone();
                missing.as_object_mut().unwrap().remove("capture_receipt");
                assert!(!lifecycle_matches_stream(&missing, &stream));
                let mut legacy = stream;
                legacy.version = 18;
                assert!(!lifecycle_matches_stream(evidence, &legacy));
            }
            drop(session);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_finalization_validates_raw_without_publishing_detail_pages() {
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;

        fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0; 32 + body.len()];
            bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
            bytes[4..6].copy_from_slice(&24u16.to_le_bytes());
            bytes[6..8].copy_from_slice(&kind.to_le_bytes());
            bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
            bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
            bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
            bytes[32..].copy_from_slice(body);
            bytes
        }
        for (loss, wrong_target, missing_profile, expired) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-apparmor-supervisor-final-",
            )
            .unwrap();
            let mut session =
                measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
            let target = measurements::ProcessIdentity {
                pid: 42,
                start_time_ticks: 123,
            };
            session.set_test_measurement_target(target);
            session.set_supervisor_settlement_deadline(
                std::time::Instant::now()
                    + std::time::Duration::from_secs(if expired { 0 } else { 10 }),
            );
            {
                let state = session.state::<State>();
                let mut state = state.borrow_mut();
                state.supervisor_capture = true;
                state.attached = true;
                state.attach = true;
                state.root_identity = Some(target);
                state.root_clock =
                    turns::KernelMonotonicClock::from_recorded_domain("a".repeat(64), 0, 0);
                state.profile_verified = !missing_profile;
            }
            let mut identity = [0u8; 24];
            identity[0..4]
                .copy_from_slice(&(if wrong_target { 43u32 } else { 42u32 }).to_le_bytes());
            identity[4..8].copy_from_slice(&1u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = frame(1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = 1;
                bytes.extend(frame(4, u64::from(id) + 2, &receipt));
            }
            let mut final_body = [0u8; 104];
            final_body[0] = u8::from(loss);
            final_body[40] = 1;
            bytes.extend(frame(3, 84, &final_body));
            let mut stdout = crate::evidence::Capture::create(&dir.join("raw.stdout")).unwrap();
            let mut stderr = crate::evidence::Capture::create(&dir.join("raw.stderr")).unwrap();
            stdout.writer().unwrap().write_all(&bytes).unwrap();
            stdout.freeze().unwrap();
            stderr.freeze().unwrap();
            let status = std::process::ExitStatus::from_raw(0);
            let context = ProcessContext::new("apparmor", &status, ["", ""], [&stdout, &stderr]);
            let result = AppArmorCollector.process(&mut session, &context);
            if loss || wrong_target || missing_profile || expired {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap().metrics["apparmor.captured_events"], 0.0);
            }
            assert!(!dir.join("apparmor-analysis.json").exists());
            assert!(std::fs::read_dir(&dir).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains("detail")
            }));
            drop(session);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn complain_profile_never_launches_missing_or_stale_project_helper() {
        use std::cell::Cell;
        let called = Cell::new(false);
        assert!(
            verified_profile_helper(None, |_| {
                called.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(!called.get());

        let tools =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-profile-helper-")
                .unwrap();
        let helper = tools.join("apparmor-core/bin");
        std::fs::create_dir_all(&helper).unwrap();
        std::fs::write(helper.join("apparmor-core"), b"not a verified helper").unwrap();
        assert!(
            verified_profile_helper(Some(&tools), |_| {
                called.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(!called.get());
    }

    #[test]
    fn denied_profile_check_does_not_claim_profile_is_missing() {
        let error = profile_probe_result(false).unwrap_err();
        assert!(error.contains("status is unknown"));
        assert!(error.contains("sudo may deny"));
        assert!(error.contains("before making any profile change"));
        assert!(profile_probe_result(true).is_ok());
    }

    #[test]
    fn collector_launch_uses_installer_destination_lock() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-install-lock-")
                .unwrap();
        let locks = lock_installation(&root).unwrap();
        let second_reader = lock_installation(&root).unwrap();
        assert!(crate::install::destination_lock(&root).is_err());
        drop(locks);
        assert!(crate::install::destination_lock(&root).is_err());
        drop(second_reader);
        assert!(crate::install::destination_lock(&root).is_ok());
    }

    #[test]
    fn existing_details_are_reused_only_for_identical_turns_and_clock() {
        let clock =
            turns::KernelMonotonicClock::from_recorded_domain("a".repeat(64), 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}]
        }))
        .unwrap();
        let original = (boundaries.clone(), clock.clone());
        assert!(detail_attribution_matches(
            Some(&original),
            &boundaries,
            Some(&clock)
        ));
        assert!(!detail_attribution_matches(None, &boundaries, Some(&clock)));
        assert!(!detail_attribution_matches(
            Some(&original),
            &boundaries,
            None
        ));
        let mut changed = boundaries.clone();
        changed.turns[0].end_ns += 1;
        assert!(!detail_attribution_matches(
            Some(&original),
            &changed,
            Some(&clock)
        ));
        let changed_clock =
            turns::KernelMonotonicClock::from_recorded_domain("a".repeat(64), 1, 0).unwrap();
        assert!(!detail_attribution_matches(
            Some(&original),
            &boundaries,
            Some(&changed_clock)
        ));
    }

    #[test]
    fn disabled_collector_does_not_invent_attribution_failure() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-disabled-apparmor-")
                .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}]
        }))
        .unwrap();
        let adapter = AppArmorCollector;
        assert!(
            adapter
                .turn_observations(&mut session, &boundaries)
                .is_empty()
        );
        assert!(adapter.turn_events(&mut session, &boundaries).is_empty());
        assert!(
            adapter
                .turn_unattributed_events(&mut session, &boundaries)
                .is_empty()
        );
        assert!(session.state::<State>().borrow().reason.is_none());
        assert!(
            adapter
                .turn_source(&mut session)
                .reason
                .unwrap()
                .contains("not selected")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_collector_does_not_require_a_live_target_but_enabled_collector_does() {
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-disabled-apparmor-attach-",
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        assert!(session.measurement_target().is_none());
        assert!(session.attach_apparmor(u32::MAX).is_ok());
        session.state::<State>().borrow_mut().enabled = true;
        assert!(
            session
                .attach_apparmor(u32::MAX)
                .unwrap_err()
                .contains("verified agent root")
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_profile_recheck_clears_previous_verification() {
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("apparmor-profile", None).attempt_id);
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.state::<State>().borrow_mut().enabled = true;
        session
            .verify_apparmor_label(&format!("{PROFILE} (complain)"))
            .unwrap();
        assert!(session.state::<State>().borrow().profile_verified);
        assert!(session.verify_apparmor_label("unconfined").is_err());
        assert!(!session.state::<State>().borrow().profile_verified);
        session
            .verify_apparmor_label(&format!("{PROFILE} (complain)"))
            .unwrap();
        assert!(session.verify_apparmor_launch(u32::MAX).is_err());
        assert!(!session.state::<State>().borrow().profile_verified);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unchanged_launcher_requires_callers_label() {
        let label = match read_apparmor_label("/proc/self/attr/apparmor/current") {
            Ok(label) => label,
            Err(_) => return,
        };
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-apparmor-label-")
            .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.caller_profile_label = Some(label);
        }
        session
            .verify_apparmor_unchanged_launch(std::process::id())
            .unwrap();
        session.state::<State>().borrow_mut().caller_profile_label =
            Some("different-profile".into());
        assert!(
            session
                .verify_apparmor_unchanged_launch(std::process::id())
                .is_err()
        );
        assert!(!session.state::<State>().borrow().profile_verified);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn supported_kernel_release_matches_helper_policy() {
        for release in ["7.3.8", "7.3.8-custom", "7.3.8+local"] {
            assert!(reviewed_release(release), "{release}");
        }
        for release in ["7.3.7", "7.3.80", "7.3.8rc1", "", "x7.3.8"] {
            assert!(!reviewed_release(release), "{release}");
        }
    }

    #[test]
    fn standalone_kernel_qualification_is_explicit_about_coverage() {
        assert!(kernel_qualification(Some("7.3.8-custom")).contains("matches the reviewed"));
        assert!(kernel_qualification(Some("6.8.0")).contains("not qualified"));
        assert!(kernel_qualification(Some("6.8.0")).contains("Probe misses"));
        assert!(kernel_qualification(None).contains("unknown"));
        assert!(kernel_qualification(Some("7.3.8\x1b[31m")).contains("unknown"));
        assert!(kernel_qualification(Some(&"a".repeat(257))).contains("unknown"));
    }

    fn file_audit() -> protocol::Event {
        protocol::Event {
            sequence: 1,
            id: 0,
            result: 0,
            pid: 7,
            tid: 7,
            start_ticks: 1,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 10,
            exit_ns: 11,
            operation: 1,
            flags: 0,
            unqualified_return: false,
            values: [2u64 << 32, 0x204, 0, 0],
            audit_op: Some("open".into()),
            audit_name: Some("/tmp/example file".into()),
            audit_op_detail: protocol::AuditText {
                prefix: Some("open".into()),
                status: "complete",
            },
            audit_name_detail: protocol::AuditText {
                prefix: Some("/tmp/example file".into()),
                status: "complete",
            },
            profile_name: Some(PROFILE.into()),
            profile_namespace: Some("root".into()),
            profile_mode: Some(1),
        }
    }

    #[test]
    fn literal_file_candidates_are_specific_and_never_claim_unknown_permissions() {
        let mut event = file_audit();
        assert_eq!(
            file_rule_candidate(&event).as_deref(),
            Some("\"/tmp/example file\" r,")
        );
        event.values[1] = 0x10006;
        assert_eq!(
            file_rule_candidate(&event).as_deref(),
            Some("\"/tmp/example file\" rwm,")
        );
        event.values[1] = 0x08;
        assert_eq!(
            file_rule_candidate(&event).as_deref(),
            Some("\"/tmp/example file\" a,")
        );
        for mask in [0, 0x01, 0x10, 0x0a, 0x40000, 0x80000000] {
            event.values[1] = mask;
            assert_eq!(file_rule_candidate(&event), None, "mask {mask:x}");
        }
        event.values[1] = 0x04;
        for name in [
            "relative",
            "/tmp/*",
            "/tmp/@{HOME}",
            "/tmp/\"quoted",
            "/tmp/line\nfeed",
            "/tmp/\\escape",
        ] {
            event.audit_name = Some(name.into());
            assert_eq!(file_rule_candidate(&event), None, "name {name:?}");
        }
        event.audit_name = Some("/tmp/a".into());
        event.profile_mode = Some(0);
        assert_eq!(file_rule_candidate(&event), None);
        event.profile_mode = Some(1);
        event.profile_name = None;
        assert_eq!(file_rule_candidate(&event), None);
        event.profile_name = Some(PROFILE.into());
        event.values[0] = 3u64 << 32;
        assert_eq!(file_rule_candidate(&event), None);
    }

    #[test]
    fn full_stream_counts_turn_windows_and_keeps_crossings_separate() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]
        })).unwrap();
        let mut counter = TurnCounter::new(clock, &boundaries).unwrap();
        counter.observe(0, 110, 120).unwrap();
        counter.observe(0, 120, 130).unwrap();
        counter.observe(1, 220, 230).unwrap();
        counter.observe(0, 195, 220).unwrap();
        counter.observe(0, 200, 210).unwrap();
        assert!(counter.observe(0, 110, 110).is_err());
        assert_eq!(counter.partition.inside, 3);
        assert_eq!(counter.partition.crossing, 1);
        assert_eq!(counter.partition.outside, 1);
        let observations = counter.observations(&hooks().unwrap());
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].metric, "apparmor.audit_attempts");
        assert_eq!(observations[0].value, 2.0);
        assert_eq!(observations[0].turn, 1);
        assert_eq!(observations[1].turn, 2);
    }

    #[test]
    fn lineage_hint_is_explicitly_unverified() {
        let fields = event_fields(&file_audit(), "common_lsm_audit:apparmor", None);
        assert!(fields["lineage_spawn_turn"].is_null());
        assert_eq!(fields["causal_ownership"], "unknown");
        assert!(
            fields["lineage_note"]
                .as_str()
                .unwrap()
                .contains("same-tick")
        );
    }

    #[test]
    fn lineage_rejects_ambiguous_root_and_tied_or_duplicate_forks() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,"completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":100,"end_ns":200}]})).unwrap();
        let root = Some(measurements::ProcessIdentity {
            pid: 10,
            start_time_ticks: 1,
        });
        let first = protocol::Fork {
            parent_tgid: 10,
            parent_tid: 10,
            parent_start_ticks: 1,
            parent_start_boottime_ns: Some(100),
            child_tgid: 20,
            child_tid: 20,
            child_start_ticks: 2,
            child_start_boottime_ns: Some(200),
            fork_ns: 150,
        };
        let child = protocol::Fork {
            parent_tgid: 20,
            parent_tid: 20,
            parent_start_ticks: 2,
            parent_start_boottime_ns: Some(200),
            child_tgid: 30,
            child_tid: 30,
            child_start_ticks: 3,
            child_start_boottime_ns: Some(300),
            fork_ns: 160,
        };
        let valid =
            lineage_origins(&[child.clone(), first.clone()], root, &clock, &boundaries).unwrap();
        assert_eq!(valid[&(20, 2, Some(200))], Some(1));
        assert_eq!(valid[&(30, 3, Some(300))], Some(1));
        assert!(lineage_origins(std::slice::from_ref(&first), None, &clock, &boundaries).is_none());
        assert!(
            lineage_origins(
                &[protocol::Fork {
                    parent_start_boottime_ns: None,
                    ..first.clone()
                }],
                root,
                &clock,
                &boundaries
            )
            .is_none()
        );
        assert!(
            lineage_origins(
                &[
                    first.clone(),
                    protocol::Fork {
                        parent_start_boottime_ns: Some(101),
                        child_tid: 21,
                        child_tgid: 21,
                        fork_ns: 170,
                        ..first.clone()
                    }
                ],
                root,
                &clock,
                &boundaries
            )
            .is_none()
        );
        assert!(
            lineage_origins(
                &[
                    first.clone(),
                    protocol::Fork {
                        fork_ns: 150,
                        ..child.clone()
                    }
                ],
                root,
                &clock,
                &boundaries
            )
            .is_none()
        );
        assert!(
            lineage_origins(
                &[
                    first.clone(),
                    protocol::Fork {
                        fork_ns: 160,
                        ..first.clone()
                    }
                ],
                root,
                &clock,
                &boundaries
            )
            .is_none()
        );
        let wrong_tick = protocol::Fork {
            parent_start_ticks: 2,
            child_tid: 22,
            child_tgid: 22,
            child_start_boottime_ns: Some(220),
            fork_ns: 170,
            ..first.clone()
        };
        let root_thread = protocol::Fork {
            parent_tid: 11,
            child_tid: 23,
            child_tgid: 23,
            child_start_boottime_ns: Some(230),
            fork_ns: 180,
            ..first.clone()
        };
        let guarded =
            lineage_origins(&[first, wrong_tick, root_thread], root, &clock, &boundaries).unwrap();
        assert_eq!(guarded[&(22, 2, Some(220))], None);
        assert_eq!(guarded[&(23, 2, Some(230))], None);
    }

    #[test]
    fn ambiguous_lineage_keeps_assigned_and_retained_temporal_events() {
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = turns::TestBoundaryBoot::new(boot);
        let clock = turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,"completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":100,"end_ns":200}]})).unwrap();
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-apparmor-lineage-ambiguity-",
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&dir, &[], None).unwrap();
        let mut assigned = file_audit();
        assigned.entry_ns = 110;
        assigned.exit_ns = 120;
        let mut outside = file_audit();
        outside.sequence = 2;
        outside.entry_ns = 200;
        outside.exit_ns = 210;
        let fork = protocol::Fork {
            parent_tgid: 10,
            parent_tid: 10,
            parent_start_ticks: 1,
            parent_start_boottime_ns: Some(100),
            child_tgid: 20,
            child_tid: 20,
            child_start_ticks: 2,
            child_start_boottime_ns: Some(200),
            fork_ns: 150,
        };
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.root_clock = Some(clock);
            state.root_identity = Some(measurements::ProcessIdentity {
                pid: 10,
                start_time_ticks: 1,
            });
            state.events = vec![assigned, outside];
            state.forks = vec![fork.clone(), fork];
        }
        let (accepted, retained) = attributed(&mut session, &boundaries);
        assert_eq!(accepted.len(), 1);
        assert_eq!(retained.len(), 1);
        assert!(accepted[0].fields["lineage_spawn_turn"].is_null());
        assert!(retained[0].fields["lineage_spawn_turn"].is_null());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn producer_policy_respects_shared_capture_limit() {
        let policy = ADAPTER.producer_policy("apparmor");
        assert!(policy.stream_bytes > 0);
        assert!(policy.stream_bytes <= measurements::MAX_PRODUCER_STREAM_BYTES);
    }

    #[test]
    fn apparmor_capture_quota_is_bounded_and_configurable() {
        assert_eq!(capture_quota(None).unwrap(), 768 * 1024 * 1024);
        assert_eq!(capture_quota(Some("512")).unwrap(), 512 * 1024 * 1024);
        assert_eq!(capture_quota(Some("4096")).unwrap(), 4 * 1024 * 1024 * 1024);
        for invalid in ["0", "4097", "-1", "abc", ""] {
            assert!(
                capture_quota(Some(invalid))
                    .unwrap_err()
                    .contains(QUOTA_ENV)
            );
        }
    }

    #[test]
    fn capture_estimate_covers_both_independent_producer_streams() {
        for mib in [1_u64, 110, 512, 768, 4096] {
            let quota = mib * 1024 * 1024;
            assert_eq!(capture_space_mib(quota), 2 * mib);
            assert!(capture_estimate_mib(quota) > capture_space_mib(quota));
        }
        assert_eq!(capture_space_mib(1), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capture_reservations_fail_closed_and_preserve_owned_files() {
        use std::io::Write;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-apparmor-capture-reservation-",
        )
        .unwrap();
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        captures[0].reserve_empty(4096).unwrap();
        captures[1].reserve_empty(4096).unwrap();
        assert_eq!(std::fs::metadata(root.join("stdout")).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(root.join("stderr")).unwrap().len(), 0);
        captures[1].release_reservation().unwrap();
        captures[1].writer().unwrap().write_all(b"failure").unwrap();
        assert!(
            captures[1]
                .reserve_empty(4096)
                .unwrap_err()
                .contains("empty")
        );
        assert_eq!(std::fs::read(root.join("stderr")).unwrap(), b"failure");
        drop(captures);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_second_reservation_never_starts_or_replaces_evidence() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-apparmor-capture-second-failure-",
        )
        .unwrap();
        let mut captures = [
            crate::evidence::Capture::create(&root.join("stdout")).unwrap(),
            crate::evidence::Capture::create(&root.join("stderr")).unwrap(),
        ];
        captures[1]
            .writer()
            .unwrap()
            .write_all(b"existing")
            .unwrap();
        let error = measurements::reserve_collector_captures(&mut captures, 4096).unwrap_err();
        assert!(error.contains("empty"));
        assert_eq!(std::fs::metadata(root.join("stdout")).unwrap().blocks(), 0);
        assert_eq!(std::fs::read(root.join("stderr")).unwrap(), b"existing");
        drop(captures);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_detail_publication_keeps_original_capture_and_existing_evidence() {
        use crate::collectors::CollectorAdapter;
        use std::io::Write;
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-apparmor-detail-failure-",
        )
        .unwrap();
        let path = root.join("apparmor.stdout");
        let mut capture = crate::evidence::Capture::create(&path).unwrap();
        capture
            .writer()
            .unwrap()
            .write_all(b"raw evidence")
            .unwrap();
        capture.freeze().unwrap();
        let existing = root.join("apparmor-event-details");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("prior"), b"prior evidence").unwrap();
        let error = detail::publish(&root, capture.reader().unwrap(), &[], None, None)
            .err()
            .unwrap();
        assert!(error.contains("preserve existing evidence"));
        assert_eq!(std::fs::read(&path).unwrap(), b"raw evidence");
        assert_eq!(
            std::fs::read(existing.join("prior")).unwrap(),
            b"prior evidence"
        );
        assert!(ADAPTER.retain_raw_on_processing_failure());
        drop(capture);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn partial_detail_write_failure_retains_complete_raw_and_published_pages() {
        use crate::evidence::tests::{Scope, WriteAction};
        use std::io::Write;
        fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
            let mut frame = vec![0u8; 32 + body.len()];
            frame[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
            frame[4..6].copy_from_slice(&4u16.to_le_bytes());
            frame[6..8].copy_from_slice(&kind.to_le_bytes());
            frame[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
            frame[16..24].copy_from_slice(&sequence.to_le_bytes());
            frame[24..32].copy_from_slice(&100u64.to_le_bytes());
            frame[32..].copy_from_slice(body);
            frame
        }
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-apparmor-partial-pages-",
        )
        .unwrap();
        let path = root.join("apparmor.stdout");
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        for sequence in 84..=596 {
            let mut body = [0u8; 80];
            body[0..2].copy_from_slice(&1u16.to_le_bytes());
            body[4..8].copy_from_slice(&12u32.to_le_bytes());
            body[8..12].copy_from_slice(&12u32.to_le_bytes());
            body[16..24].copy_from_slice(&1u64.to_le_bytes());
            body[24..32].copy_from_slice(&10u64.to_le_bytes());
            body[32..40].copy_from_slice(&11u64.to_le_bytes());
            bytes.extend(frame(2, sequence, &body));
        }
        bytes.extend(frame(3, 597, &[0; 48]));
        let mut capture = crate::evidence::Capture::create(&path).unwrap();
        capture.writer().unwrap().write_all(&bytes).unwrap();
        capture.freeze().unwrap();
        let second = root.join("apparmor-event-details/page-00002.json");
        let fault = Scope::new(second.clone(), None, vec![WriteAction::NoSpace]);
        assert!(
            detail::publish(
                &root,
                capture.reader().unwrap(),
                &["file_open".into()],
                None,
                None
            )
            .is_err()
        );
        assert!(fault.hits() > 0);
        drop(fault);
        assert!(
            root.join("apparmor-event-details/page-00001.json")
                .is_file()
        );
        assert!(!second.exists());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        capture.verify_stopped().unwrap();
        drop(capture);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn profile_selection_requires_exact_unique_complain_mode() {
        assert!(profile_is_complain(
            "unrelated (enforce)\nasb-observe-complain (complain)\n"
        ));
        assert!(!profile_is_complain("unconfined\n"));
        assert!(!profile_is_complain("asb-observe-complain (enforce)\n"));
        assert!(!profile_is_complain(
            "asb-observe-complain (complain)\nasb-observe-complain (enforce)\n"
        ));
        assert!(!profile_is_complain(
            "asb-observe-complain-other (complain)\n"
        ));
    }

    #[test]
    fn only_a_whole_interval_inside_a_raw_turn_is_exclusive() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]
        })).unwrap();
        assert_eq!(clock.interval_turn(&boundaries, 110, 190), Some(1));
        assert_eq!(clock.interval_turn(&boundaries, 195, 220), None);
        assert_eq!(clock.interval_turn(&boundaries, 200, 210), None);
        assert_eq!(clock.interval_turn(&boundaries, 90, 110), None);
        assert_eq!(clock.interval_turn(&boundaries, 290, 310), None);
    }
}
