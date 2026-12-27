//! Registry for selectable benchmark collectors.
//!
//! Runtime behavior, presentation and tool identity are dispatched through an
//! extensible catalog of collector-specific adapters.

pub(crate) mod adapters;
mod output;
pub(crate) mod time_unit;
#[cfg(test)]
pub(crate) use output::process_output_fixture;
pub(crate) use output::{MAX_INPUT_BYTES, read_complete_output, validate_processed_output};
pub(crate) use time_unit::TimeUnit;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) struct ProcessContext<'a> {
    pub name: &'a str,
    pub status: Option<std::process::ExitStatus>,
    pub capture_complete: bool,
    pub guardian_cleanup_confirmed: Option<bool>,
    pub controlled_interruption: bool,
    pub stderr: &'a str,
    /// Opened admitted sources, not mutable filesystem names. Only positional
    /// readers are exposed to processing; prefixes above are diagnostics.
    sources: [&'a crate::evidence::Capture; 2],
}
impl<'a> ProcessContext<'a> {
    #[cfg(test)]
    pub fn new(
        name: &'a str,
        status: &'a std::process::ExitStatus,
        diagnostics: [&'a str; 2],
        sources: [&'a crate::evidence::Capture; 2],
    ) -> Self {
        Self {
            name,
            status: Some(*status),
            capture_complete: true,
            guardian_cleanup_confirmed: None,
            controlled_interruption: false,
            stderr: diagnostics[1],
            sources,
        }
    }
    pub fn from_completion(
        name: &'a str,
        completion: &crate::measurements::ProducerCompletion,
        diagnostics: [&'a str; 2],
        sources: [&'a crate::evidence::Capture; 2],
    ) -> Self {
        Self {
            name,
            status: completion.exit,
            capture_complete: completion.capture_complete,
            guardian_cleanup_confirmed: completion.guardian_cleanup_confirmed,
            controlled_interruption: completion.interruption_requested
                && completion.interruption_acknowledged
                && completion.guardian_cleanup_confirmed == Some(true)
                && completion.capture_complete,
            stderr: diagnostics[1],
            sources,
        }
    }
    pub fn stdout_reader(&self) -> Result<impl std::io::Read + '_, String> {
        self.sources[0].reader()
    }
    pub fn retain_stdout(&self) -> Result<crate::evidence::Capture, String> {
        self.sources[0].retain_stopped()
    }
    #[cfg(target_os = "linux")]
    pub fn duplicate_stdout_stopped(&self) -> Result<crate::evidence::Capture, String> {
        self.sources[0].duplicate_stopped()
    }
    pub fn stderr_reader(&self) -> Result<impl std::io::Read + '_, String> {
        self.sources[1].reader()
    }
}

/// Distinct observations; none establishes complete kernel event capture.
#[derive(serde::Serialize)]
pub(crate) struct CollectorShutdownEvidence {
    producer_pipe_buffer_drain: &'static str,
    probe_detach_calls: &'static str,
    final_ring_poll: &'static str,
    kernel_callback_quiescence: &'static str,
    measured_process_tree_settlement: &'static str,
}

impl CollectorShutdownEvidence {
    pub fn from_receipt(
        context: &ProcessContext<'_>,
        current_helper_receipt: bool,
        reader_errors: u64,
        final_poll_zero: Option<bool>,
    ) -> Self {
        Self {
            producer_pipe_buffer_drain: if context.capture_complete
                && context.guardian_cleanup_confirmed == Some(true)
            {
                "observed"
            } else {
                "unconfirmed"
            },
            // Current helpers include every detach error in this aggregate.
            // Nonzero is ambiguous because other reader errors share it.
            probe_detach_calls: if current_helper_receipt && reader_errors == 0 {
                "returned-success"
            } else {
                "unconfirmed"
            },
            final_ring_poll: match final_poll_zero {
                Some(true) => "observed-empty",
                Some(false) => "not-empty-or-failed",
                None => "unconfirmed",
            },
            kernel_callback_quiescence: "unknown",
            measured_process_tree_settlement: "unknown",
        }
    }

    pub fn verify_receipt(
        value: &serde_json::Value,
        current_helper_receipt: bool,
        reader_errors: u64,
        final_poll_zero: Option<bool>,
    ) -> Result<(), String> {
        let fields = value
            .as_object()
            .ok_or("invalid collector shutdown evidence")?;
        if fields.len() != 5
            || !matches!(
                value["producer_pipe_buffer_drain"].as_str(),
                Some("observed" | "unconfirmed")
            )
            || value["kernel_callback_quiescence"] != "unknown"
            || value["measured_process_tree_settlement"] != "unknown"
        {
            return Err("invalid collector shutdown evidence".into());
        }
        let detach = if current_helper_receipt && reader_errors == 0 {
            "returned-success"
        } else {
            "unconfirmed"
        };
        let poll = match final_poll_zero {
            Some(true) => "observed-empty",
            Some(false) => "not-empty-or-failed",
            None => "unconfirmed",
        };
        if value["probe_detach_calls"] != detach || value["final_ring_poll"] != poll {
            return Err("collector shutdown evidence differs from the raw receipt".into());
        }
        Ok(())
    }
}

#[derive(serde::Serialize)]
pub(crate) struct ProcessData {
    pub status: String,
    pub metrics: BTreeMap<String, f64>,
    pub series: BTreeMap<String, Vec<f64>>,
    pub timestamps: BTreeMap<String, Vec<f64>>,
    pub artifact: Option<String>,
}

impl ProcessData {
    pub fn from_output(context: &ProcessContext<'_>) -> Self {
        let completed =
            context.capture_complete && context.status.is_none_or(|status| status.success());
        Self {
            status: if completed { "completed" } else { "failed" }.into(),
            metrics: BTreeMap::new(),
            series: BTreeMap::new(),
            timestamps: BTreeMap::new(),
            artifact: None,
        }
    }
}

pub(crate) struct PreflightContext<'a> {
    pub standalone: bool,
    pub standalone_options: &'a StandaloneOptions,
    pub project_root: Option<&'a Path>,
    pub measurement_dir: &'a Path,
    pub selected: &'a [String],
    pub tool_dir: Option<&'a Path>,
    pub sudo_collectors: &'a mut BTreeSet<String>,
    pub states: &'a mut CollectorStates,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct StandaloneOptions {
    pub apparmor_complain: bool,
    pub attach: bool,
    pub probe: bool,
    pub scoped_sudo: bool,
    pub supervisor_capture: bool,
}

/// A collector-owned check. Availability is a prerequisite observation, not
/// proof that the kernel will accept the collector's probes at runtime.
pub(crate) struct StandaloneFeature {
    pub name: &'static str,
    pub result: Result<(), String>,
    pub description: &'static str,
    /// Advisory setup action, shown only while this feature is unavailable.
    pub remediation: Option<StandaloneRemediation>,
}

/// Collector-owned qualification that does not change prerequisite readiness.
pub(crate) struct StandaloneQualification {
    pub name: &'static str,
    pub observation: String,
}

pub(crate) struct StandaloneRemediation {
    pub description: &'static str,
    pub action: Option<StandaloneSetupAction>,
    /// Advisory commands are displayed only; setup never executes them.
    pub advice: Vec<StandaloneAdvice>,
    /// Optional host-specific observation; it is not proof of running-kernel state.
    pub observation: Option<String>,
    pub requires_privilege: bool,
    pub persistent: bool,
}

pub(crate) fn lsm_config_observation_for_failure(
    result: &Result<(), String>,
    symbol: &str,
) -> Option<String> {
    if result.is_ok() {
        return None;
    }
    kernel_config_observation_from_paths(&running_kernel_configs(), symbol)
}

fn kernel_config_observation_from_paths(paths: &[String], symbol: &str) -> Option<String> {
    paths
        .iter()
        .find_map(|path| kernel_config_observation(Path::new(path), symbol, path.ends_with(".gz")))
}

#[cfg(test)]
fn lsm_config_observation(path: Option<&Path>, symbol: &str) -> Option<String> {
    let path = path?;
    kernel_config_observation(path, symbol, path == Path::new("/proc/config.gz"))
}

fn kernel_config_observation(path: &Path, symbol: &str, compressed: bool) -> Option<String> {
    use std::io::Read;
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut config = Vec::new();
    if compressed {
        let mut input = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut input).ok()?;
        if input.len() as u64 > LIMIT {
            return None;
        }
        flate2::read::MultiGzDecoder::new(input.as_slice())
            .take(LIMIT + 1)
            .read_to_end(&mut config)
            .ok()?;
    } else {
        file.take(LIMIT + 1).read_to_end(&mut config).ok()?;
    }
    if config.len() as u64 > LIMIT {
        return None;
    }
    let config = std::str::from_utf8(&config).ok()?;
    let path = path.to_string_lossy();
    let state = kernel_config_state(config, symbol);
    Some(match state {
        KernelConfigState::BuiltIn => format!(
            "{path} reports {symbol}=y; the running kernel's configuration is not independently verified. If the LSM is inactive, inspect boot selection and policy before any change; a reboot may be required."
        ),
        KernelConfigState::Disabled => format!(
            "{path} explicitly reports {symbol} disabled; the running kernel's configuration is not independently verified. If confirmed, use a kernel built with this option; installing or booting another kernel may require administrator approval and a reboot."
        ),
        KernelConfigState::Unknown => format!(
            "{path} does not give one unambiguous built-in or disabled value for {symbol}; kernel support remains unknown."
        ),
    })
}

#[derive(Debug, Eq, PartialEq)]
enum KernelConfigState {
    BuiltIn,
    Disabled,
    Unknown,
}

fn kernel_config_state(config: &str, symbol: &str) -> KernelConfigState {
    let enabled = format!("{symbol}=y");
    let disabled = format!("# {symbol} is not set");
    let assignment = format!("{symbol}=");
    let mut state = None;
    for line in config.lines() {
        let next = if line == enabled {
            Some(KernelConfigState::BuiltIn)
        } else if line == disabled {
            Some(KernelConfigState::Disabled)
        } else if line.starts_with(&assignment) {
            Some(KernelConfigState::Unknown)
        } else {
            None
        };
        if let Some(next) = next {
            if state.is_some() {
                return KernelConfigState::Unknown;
            }
            state = Some(next);
        }
    }
    state.unwrap_or(KernelConfigState::Unknown)
}

pub(crate) struct StandaloneAdvice {
    pub description: &'static str,
    pub command: Vec<String>,
    pub requires_privilege: bool,
    pub persistent: bool,
}

pub(crate) fn scoped_privilege_advice(
    collector: &'static str,
    project: Option<&Path>,
) -> Vec<StandaloneAdvice> {
    let Some(project) = project.and_then(Path::to_str) else {
        return Vec::new();
    };
    vec![StandaloneAdvice {
        description: "Creates a private temporary directory and retains diagnostic captures there. If /tmp is not a trusted probe ancestor, set CLOG_PROBE_PARENT to a suitable absolute directory. Inspect the reported probe status: this tests only the probe invocation, not authorization for run, attach, or AppArmor complain mode.",
        command: vec![
            "sh".into(),
            "-c".into(),
            "p=$(mktemp -d \"${CLOG_PROBE_PARENT:-/tmp}/clog-probe.XXXXXXXX\") || exit; printf 'Probe temporary directory: %s\\n' \"$p\"; clog check --project-dir \"$1\" --collector \"$2\" --probe-output \"$p/capture\"".into(),
            "clog-probe".into(),
            project.into(),
            collector.into(),
        ],
        requires_privilege: true,
        persistent: true,
    }]
}

pub(crate) fn lsm_inspection_advice() -> Vec<StandaloneAdvice> {
    lsm_inspection_advice_for(running_kernel_configs())
}

fn lsm_inspection_advice_for(configs: Vec<String>) -> Vec<StandaloneAdvice> {
    let mut advice = vec![
        StandaloneAdvice {
            description: "Inspect the active LSM list (securityfs must be mounted).",
            command: vec!["cat".into(), "/sys/kernel/security/lsm".into()],
            requires_privilege: false,
            persistent: false,
        },
        StandaloneAdvice {
            description: "Inspect the current kernel boot arguments before changing the LSM order.",
            command: vec!["cat".into(), "/proc/cmdline".into()],
            requires_privilege: false,
            persistent: false,
        },
    ];
    for path in configs {
        let command = kernel_config_inspection_command(
            &path,
            "^#? ?CONFIG_(SECURITY_APPARMOR|SECURITY_LANDLOCK|LSM)(=| is not set$)",
        );
        advice.push(StandaloneAdvice {
            description: "Inspect enabled or explicitly disabled LSM options; an absent option is unknown, not necessarily disabled.",
            command,
            requires_privilege: false,
            persistent: false,
        });
    }
    advice
}

pub(crate) fn btf_inspection_advice() -> Vec<StandaloneAdvice> {
    btf_inspection_advice_for(running_kernel_configs())
}

fn btf_inspection_advice_for(configs: Vec<String>) -> Vec<StandaloneAdvice> {
    let mut advice = vec![StandaloneAdvice {
        description: "Inspect the running kernel's BTF file (sysfs must be mounted).",
        command: vec!["ls".into(), "-l".into(), "/sys/kernel/btf/vmlinux".into()],
        requires_privilege: false,
        persistent: false,
    }];
    for path in configs {
        let command =
            kernel_config_inspection_command(&path, "^#? ?CONFIG_DEBUG_INFO_BTF(=| is not set$)");
        advice.push(StandaloneAdvice {
            description: "Inspect enabled or explicitly disabled BTF configuration; an absent option is unknown, not necessarily disabled.",
            command,
            requires_privilege: false,
            persistent: false,
        });
    }
    advice
}

fn kernel_config_inspection_command(path: &str, pattern: &str) -> Vec<String> {
    vec![
        if path == "/proc/config.gz" {
            "zgrep"
        } else {
            "grep"
        }
        .into(),
        "-E".into(),
        pattern.into(),
        path.into(),
    ]
}

fn running_kernel_configs() -> Vec<String> {
    let mut configs = Vec::new();
    if Path::new("/proc/config.gz").is_file() {
        configs.push("/proc/config.gz".into());
    }
    if let Some(path) = boot_kernel_config() {
        configs.push(path);
    }
    configs
}

fn boot_kernel_config() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let release = release.trim();
    if release.is_empty()
        || !release
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    {
        return None;
    }
    let path = format!("/boot/config-{release}");
    Path::new(&path).is_file().then_some(path)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum StandaloneSetupAction {
    InstallTool(&'static str),
}

impl StandaloneSetupAction {
    pub(crate) fn command(self) -> Vec<&'static str> {
        match self {
            Self::InstallTool(name) => vec!["asb", "tool", "install", name],
        }
    }
}

pub(crate) fn standalone_lsm(name: &str) -> Result<(), String> {
    let active = std::fs::read_to_string("/sys/kernel/security/lsm")
        .map_err(|error| format!("cannot read active LSMs ({error}); mount securityfs"))?;
    check_active_lsm(&active, name)
}

fn check_active_lsm(active: &str, name: &str) -> Result<(), String> {
    if active.trim().split(',').any(|lsm| lsm == name) {
        Ok(())
    } else {
        Err(format!(
            "use a kernel built with {name} support and enable the {name} LSM in its boot configuration"
        ))
    }
}

pub(crate) fn standalone_btf() -> Result<(), String> {
    if Path::new("/sys/kernel/btf/vmlinux").is_file() {
        Ok(())
    } else {
        Err("enable kernel BTF and mount sysfs".into())
    }
}

pub(crate) fn standalone_tool(
    tools: Option<&Path>,
    name: &str,
    object: &str,
    require_current: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let tools = tools.ok_or("initialize an ASB project with `asb init`")?;
    let executable = crate::measurements::resolve_executable(Some(tools), name);
    if !executable.is_file() || !tools.join(name).join(object).is_file() {
        return Err(format!(
            "install the project helper with `asb tool install {name}`"
        ));
    }
    require_current(&tools.join(name))
}

pub(crate) fn standalone_privilege(name: &str) -> Result<(), String> {
    standalone_privilege_result(name, crate::measurements::passwordless_sudo_available())
}

pub(crate) const PROBE_PRIVILEGE_DEFERRED: &str =
    "not checked separately; collector startup tests the configured helper privilege route";

pub(crate) fn standalone_probe_privilege() -> Result<(), String> {
    Err(PROBE_PRIVILEGE_DEFERRED.into())
}

fn standalone_privilege_result(name: &str, available: bool) -> Result<(), String> {
    if available {
        Ok(())
    } else {
        Err(format!(
            "`sudo -n true` failed; automatic selection of {name} requires this check. Explicit --collector selection can use a helper-scoped policy; ask the host administrator because tracing helpers are privileged"
        ))
    }
}

/// A side-effect-free admission result: the adapter has not spawned a
/// process or acquired any resources, so it can safely be omitted.
#[derive(Clone)]
pub(crate) struct PreflightUnavailable {
    pub reason: String,
    /// The project tools-tree seal binds this missing executable and its mode.
    pub sealed_project_tool: bool,
}

/// Expand only selected dependents of a side-effect-free unavailable result.
/// No disabled adapter is probed or started, including transitive dependents.
pub(crate) fn unavailable_preflight(
    adapters: &[&'static dyn CollectorAdapter],
    selected: &[String],
    tools: Option<&Path>,
) -> Vec<(&'static str, PreflightUnavailable)> {
    let mut unavailable: Vec<_> = adapters
        .iter()
        .filter_map(|adapter| {
            adapter
                .preflight_unavailable(selected, tools)
                .map(|failure| (adapter.id(), failure))
        })
        .collect();
    loop {
        let mut changed = false;
        for adapter in adapters {
            if !selected_or_environment(adapter.id(), selected)
                || unavailable.iter().any(|(id, _)| *id == adapter.id())
            {
                continue;
            }
            let missing: Vec<_> = unavailable
                .iter()
                .filter(|(id, _)| adapter.dependencies().contains(id))
                .collect();
            if !missing.is_empty() {
                let names = missing
                    .iter()
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>()
                    .join(", ");
                unavailable.push((
                    adapter.id(),
                    PreflightUnavailable {
                        reason: format!(
                            "{} depends on unavailable collector(s): {names}",
                            adapter.id()
                        ),
                        // Dependent runtimes can have additional inputs outside
                        // the project tools tree; do not claim they are sealed.
                        sealed_project_tool: false,
                    },
                ));
                changed = true;
            }
        }
        if !changed {
            return unavailable;
        }
    }
}

impl PreflightUnavailable {
    pub(crate) fn missing_executable(
        path: &Path,
        tools: Option<&Path>,
        name: &str,
    ) -> Option<Self> {
        crate::tools::host_executable(path).is_none().then(|| Self {
            reason: format!(
                "{name} is missing or not executable at {}; its measurements are unavailable",
                path.display()
            ),
            sealed_project_tool: tools
                .and_then(|dir| dir.canonicalize().ok())
                .zip(path.canonicalize().ok())
                .is_some_and(|(dir, executable)| executable.starts_with(dir)),
        })
    }
}

/// Per-attempt typed data prepared before launch and retained by its session.
/// No process-wide cache or on-disk re-read bridges the preparation boundary.
#[derive(Default)]
pub(crate) struct CollectorStates(BTreeMap<std::any::TypeId, Box<dyn std::any::Any>>);

impl CollectorStates {
    pub(crate) fn get<T: 'static>(&self) -> Option<std::rc::Rc<std::cell::RefCell<T>>> {
        self.0
            .get(&std::any::TypeId::of::<T>())?
            .downcast_ref::<std::rc::Rc<std::cell::RefCell<T>>>()
            .cloned()
    }

    pub(crate) fn state<T: Default + 'static>(&mut self) -> std::rc::Rc<std::cell::RefCell<T>> {
        self.0
            .entry(std::any::TypeId::of::<T>())
            .or_insert_with(|| Box::new(std::rc::Rc::new(std::cell::RefCell::new(T::default()))))
            .downcast_ref::<std::rc::Rc<std::cell::RefCell<T>>>()
            .expect("state is keyed by its concrete type")
            .clone()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum SharedArtifact {
    StackSamples,
    ValidatedStackSamples,
    PerfSymbolCache,
}

pub(crate) enum ArtifactDisplay {
    Svg {
        class: &'static str,
        label: &'static str,
    },
    Status {
        class: &'static str,
        label: &'static str,
        suffix: &'static str,
    },
}

pub(crate) struct GraphSection {
    pub title: &'static str,
    pub description: &'static str,
}

/// A row of immutable, validated comparison evidence made available to
/// collector-owned report contributions.  The generic comparison pipeline does
/// not interpret collector metric names or artifact formats.
pub(crate) struct ReportRow<'a> {
    pub label: &'a str,
    pub agent: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    /// Kept separately from the provider model ID so collectors can preserve
    /// configuration identity without changing pricing/model lookups.
    pub thinking_effort: Option<crate::benchmark::ThinkingEffort>,
    pub workload: &'a str,
    pub trial: &'a str,
    pub configured_concurrency: usize,
    pub replica_index: Option<usize>,
    pub execution_cohort: Option<&'a crate::measurements::ExecutionCohort>,
    pub metrics: &'a BTreeMap<String, f64>,
    pub components: Option<&'a serde_json::Value>,
    pub documents: &'a BTreeMap<String, serde_json::Value>,
}

/// The presentation identity for one configured agent invocation.
///
/// The model remains raw in [`ReportRow`]; this label is only for reports.
pub(crate) fn configuration_label(row: &ReportRow<'_>) -> String {
    format!(
        "{} / {} / {}:{} / {}:{}",
        row.agent,
        row.provider,
        row.model,
        row.thinking_effort
            .map_or("default", crate::benchmark::ThinkingEffort::as_str),
        row.workload,
        row.trial,
    )
}

/// Produce a bounded, path-safe report filename component from a presentation
/// label. The ordinal that callers retain prevents collisions after lossy
/// normalization.
pub(crate) fn report_filename_component(label: &str) -> String {
    let mut result = String::new();
    let mut separator = false;
    for character in label.bytes() {
        if character.is_ascii_alphanumeric() {
            result.push((character as char).to_ascii_lowercase());
            separator = false;
        } else if !result.is_empty() && !separator {
            result.push('-');
            separator = true;
        }
        if result.len() >= 48 {
            break;
        }
    }
    let result = result.trim_matches('-');
    if result.is_empty() {
        "configuration".into()
    } else {
        result.into()
    }
}

/// A collector-owned graph ready for generic publication in an offline report.
/// `filename` is intentionally explicit so adapters, not comparison, own the
/// stable artifact identity of their specialized visualizations.
pub(crate) struct ReportGraph {
    pub filename: String,
    pub svg: String,
}

/// A supplemental link for an owned collector artifact (for example, a local
/// trace opened by that collector's official viewer).
pub(crate) struct ReportArtifactLink {
    pub label: &'static str,
    pub href: String,
    pub primary: Option<ReportPrimaryLink>,
}

/// Optional prominent viewer presentation and terminal trace labels.
pub(crate) struct ReportPrimaryLink {
    pub heading: &'static str,
    pub text: &'static str,
    pub class: &'static str,
    pub download_label: &'static str,
    pub file_label: &'static str,
}

/// Non-secret benchmark lifecycle events available to every collector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "kind", content = "phase", rename_all = "snake_case")]
pub(crate) enum LifecycleEvent {
    RunStarted,
    RunFinishing,
    RunFailed,
    PhaseBegin(LifecyclePhase),
    PhaseEnd(LifecyclePhase),
    PhaseFailed(LifecyclePhase),
    MeasurementsReady,
    AgentSpawn,
    AgentExecuteBegin,
    AgentStarted,
    AgentSpawnFailed,
    AgentAttachFailed,
    AgentWaitFailed,
    AgentExecuteEnd,
    AgentExited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LifecyclePhase {
    ProviderDiscovery,
    ProviderSetup,
    WorkloadPreparation,
    ProxyPreparation,
    AgentPreparation,
    WorkloadEvaluation,
    WorkloadCleanup,
}

impl LifecyclePhase {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ProviderDiscovery => "provider.discovery",
            Self::ProviderSetup => "provider.setup",
            Self::WorkloadPreparation => "workload.prepare",
            Self::ProxyPreparation => "proxy.prepare",
            Self::AgentPreparation => "agent.prepare",
            Self::WorkloadEvaluation => "workload.evaluate",
            Self::WorkloadCleanup => "workload.cleanup",
        }
    }
}

/// Stateless collector behavior shared through the registry.
///
/// Adapters override their supported operations and keep mutable run state in
/// `Session`. Defaults leave unsupported capabilities absent or do no work.
#[derive(Clone, Copy, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TargetScope {
    AgentProcess,
    HostContext,
    RunObservation,
    Container,
}

/// Selectable adapter-owned values displayed by setup and CLI discovery.
pub(crate) struct SelectionOption {
    pub selection: String,
    pub label: &'static str,
    pub description: &'static str,
    pub default: bool,
}

pub(crate) struct SelectionExtension {
    pub tab: &'static str,
    pub description: &'static str,
    pub all_selection: Option<String>,
    pub all_description: &'static str,
    pub required: bool,
    pub options: Vec<SelectionOption>,
}

/// Stable, report-safe provenance for a collector's measurement operation.
///
/// Values deliberately use placeholders for per-run paths, process IDs and
/// selected profiles. Those values may include private project paths and are
/// not retained in comparison evidence; the template still identifies the
/// exact collector operation ASB performs.
#[derive(Clone, Copy)]
pub(crate) struct ReportCommand {
    pub invocation: &'static str,
    pub scope: &'static str,
}

pub(crate) type SessionTemporalJob = Box<dyn FnOnce() -> Result<serde_json::Value, String> + Send>;

pub(crate) trait CollectorAdapter: Sync {
    #[cfg(target_os = "linux")]
    fn staged_stop_handles(
        &self,
        _: &crate::measurements::Session,
    ) -> Vec<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        Vec::new()
    }

    /// Ask any collector-owned, staged producers to stop without waiting.
    fn request_staged_stop(&self, _: &crate::measurements::Session) {}

    /// Move staged producers into session custody before final settlement.
    fn admit_staged_for_settlement(&self, _: &mut crate::measurements::Session) {}

    fn supports_standalone(&self) -> bool {
        false
    }
    fn standalone_prepare_launch(
        &self,
        _: &mut std::process::Command,
        _: &StandaloneOptions,
    ) -> Result<(), String> {
        Ok(())
    }
    fn standalone_verify_launch(
        &self,
        _: &mut crate::measurements::Session,
        _: u32,
        _: &StandaloneOptions,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Host prerequisites for standalone process capture, if supported.
    fn standalone_check(
        &self,
        _: Option<&Path>,
        _: &StandaloneOptions,
    ) -> Option<Result<(), String>> {
        None
    }
    /// Readiness summary for diagnostics. Overrides must not launch collectors.
    fn standalone_diagnostic_check(
        &self,
        tools: Option<&Path>,
        options: &StandaloneOptions,
    ) -> Option<Result<(), String>> {
        self.standalone_check(tools, options)
    }
    /// Independent, collector-owned feature and host prerequisite checks.
    fn standalone_features(
        &self,
        _: Option<&Path>,
        _: &StandaloneOptions,
        _: Option<&Path>,
    ) -> Vec<StandaloneFeature> {
        Vec::new()
    }
    fn standalone_qualifications(&self) -> Vec<StandaloneQualification> {
        Vec::new()
    }
    /// Opt in only when the normal standalone startup verifies an attachment
    /// receipt for the owned target and retains the underlying evidence.
    fn supports_standalone_attachment_probe(&self) -> bool {
        false
    }
    /// Visit validated, complete captured-event pages for standalone reports.
    fn standalone_events(
        &self,
        _: &Path,
        _: &serde_json::Value,
        _: &mut dyn FnMut(&serde_json::Value) -> Result<(), String>,
    ) -> Result<Option<serde_json::Value>, String> {
        Err("collector does not support standalone event reports".into())
    }
    /// Collector-owned event kind and classification used in standalone reports.
    fn standalone_labels<'a>(&self, _: &'a serde_json::Value) -> (&'a str, &'a str) {
        ("unavailable", "unavailable")
    }
    /// Opt in only when this collector proves an admitted agent-process-tree
    /// scope and can safely treat the controller's execution phase as the
    /// outer edges of the first and final logical agent turns.
    fn supports_phase_enriched_turn_attribution(&self) -> bool {
        false
    }
    fn turn_source(
        &self,
        _: &mut crate::measurements::Session,
    ) -> crate::measurements::turns::Source {
        crate::measurements::turns::Source {
            scope: self.report_command().scope.into(),
            source: self.id().into(),
            reason: Some(
                "collector does not yet expose same-clock per-turn observation intervals".into(),
            ),
            ..Default::default()
        }
    }
    /// Aggregated turn observations are not individual source intervals;
    /// their coverage partition must be published by the owning adapter.
    fn turn_observations_are_aggregated(&self) -> bool {
        false
    }
    /// Prepare optional read-only session analysis without publishing files.
    fn session_temporal_job(
        &self,
        _: &mut crate::measurements::Session,
        _: &crate::measurements::turns::Boundaries,
        _: Option<&crate::measurements::turns::SessionTimeline>,
        _: &str,
        _: Option<&crate::measurements::callback_windows::Projection>,
    ) -> Result<Option<SessionTemporalJob>, String> {
        Ok(None)
    }
    /// Bounded expected input size for optional session analysis.
    fn session_temporal_bytes(&self, _: &mut crate::measurements::Session) -> u64 {
        0
    }
    /// Optional collector-owned streaming event publication for large captures.
    fn publish_streamed_turn_events(
        &self,
        _: &mut crate::measurements::Session,
        _: &crate::measurements::turns::Boundaries,
        _: usize,
    ) -> Result<Option<crate::measurements::turns::StreamedEvents>, String> {
        Ok(None)
    }
    /// Attribute only observations whose native clock and complete interval
    /// are proved to belong to one adapter-observed agent turn.
    fn turn_observations(
        &self,
        _: &mut crate::measurements::Session,
        _: &crate::measurements::turns::Boundaries,
    ) -> Vec<crate::measurements::turns::Observation> {
        Vec::new()
    }
    /// Validate collector-owned turn artifacts after attribution has run.
    fn validate_turn_artifacts(&self, _: &mut crate::measurements::Session) -> Result<(), String> {
        Ok(())
    }
    /// Optional event-level details for collectors whose individual operations
    /// carry useful information beyond scalar turn aggregates. Never include
    /// prompts, tool arguments, transcripts or arbitrary private paths.
    fn turn_events(
        &self,
        _: &mut crate::measurements::Session,
        _: &crate::measurements::turns::Boundaries,
    ) -> Vec<crate::measurements::turns::Event> {
        Vec::new()
    }
    /// Preserve admitted same-clock events that cannot truthfully be assigned
    /// to one completed turn, for example an operation spanning a boundary.
    /// These remain reportable evidence and are never silently dropped.
    fn turn_unattributed_events(
        &self,
        _: &mut crate::measurements::Session,
        _: &crate::measurements::turns::Boundaries,
    ) -> Vec<crate::measurements::turns::UnattributedEvent> {
        Vec::new()
    }
    /// Command or collector operation represented in offline reports.
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "ASB in-process collector operation",
            scope: "collector-defined scope",
        }
    }
    /// Timestamp unit emitted by this adapter, also used for its legacy records.
    fn series_timestamp_unit(&self) -> TimeUnit {
        TimeUnit::Milliseconds
    }
    fn private_service_aliases(&self) -> &'static [&'static str] {
        &[]
    }
    fn private_service_entry(&self, _: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
        None
    }
    /// Host settings this collector can request during explicit project setup.
    #[cfg(any(target_os = "linux", test))]
    fn host_settings(&self) -> &'static [(&'static str, &'static str, &'static str)] {
        &[]
    }
    /// Configure collector-owned host capabilities during project setup.
    fn configure_project(
        &self,
        _: &Path,
        _: &mut dyn std::io::Write,
        _: bool,
        _: &mut crate::project::ProjectConfig,
    ) -> Result<(), crate::Error> {
        Ok(())
    }
    /// Hold collector admission and active-service leases throughout reset.
    fn lock_project_reset(&self, _: &Path) -> Result<Vec<std::fs::File>, crate::Error> {
        Ok(Vec::new())
    }
    /// Conservative per-attempt retained capture estimate.
    fn estimated_disk_mib(&self) -> u64 {
        128
    }
    /// False only when an unselected adapter cannot produce any run output.
    fn estimates_unselected_output(&self) -> bool {
        true
    }
    /// Explicit `all` still includes expensive or privileged opt-in adapters.
    fn default_enabled(&self) -> bool {
        true
    }
    /// Concise human-readable description for command-line discovery.
    fn description(&self) -> &'static str {
        "collector"
    }
    fn target_scope(&self, _backend: &str) -> TargetScope {
        if self.requires_pid() {
            TargetScope::AgentProcess
        } else {
            TargetScope::RunObservation
        }
    }
    fn supports_backend(&self, backend: &str) -> bool {
        matches!(backend, "native" | "local-docker")
    }
    fn id(&self) -> &'static str;
    /// Whether this adapter owns a configured selection value.  Most
    /// collectors are selected by their stable ID; adapters with typed
    /// sub-selections can extend that grammar without teaching generic
    /// planning or setup code about their syntax.
    fn accepts_selection(&self, selection: &str) -> bool {
        selection == self.id()
    }
    fn selection_extension(&self) -> Option<SelectionExtension> {
        None
    }
    fn runtime_inputs(
        &self,
        context: &crate::runtime_inputs::Context<'_>,
    ) -> Result<Vec<crate::runtime_inputs::Dependency>, crate::Error> {
        self.tool_id().map_or_else(
            || Ok(Vec::new()),
            |id| {
                crate::tools::find(id)
                    .ok_or_else(|| {
                        crate::Error::Input("collector tool has no input declaration".into())
                    })?
                    .runtime_inputs(context)
            },
        )
    }
    fn environment_flag(&self) -> Option<&'static str> {
        None
    }
    fn tool_id(&self) -> Option<&'static str> {
        None
    }
    /// Project-local runtimes required in addition to tools owned by collector
    /// dependencies.  A collector's `tool_id` may describe an optional
    /// post-processor rather than an executable that must be installed before
    /// measurement starts, so it is intentionally not implied here.
    fn required_tools(&self) -> &'static [&'static str] {
        &[]
    }
    fn dependencies(&self) -> &'static [&'static str] {
        &[]
    }
    fn requires_pid(&self) -> bool {
        false
    }
    /// Process-scoped collectors finish when execution ends, not after the
    /// workload's potentially long grading phase. Whole-run tracing can opt out.
    fn stop_at_execution_end(&self) -> bool {
        self.requires_pid()
    }
    /// Inspect the prepared entry point. Arguments can include prompts and
    /// must never be logged or persisted by this hook.
    fn agent_launch(
        &self,
        _session: &mut crate::measurements::Session,
        _program: &str,
        _args: &[String],
    ) {
    }
    fn configure(
        &self,
        _session: &mut crate::measurements::Session,
        _selected: &[String],
    ) -> Result<(), String> {
        Ok(())
    }
    /// Some collectors must resolve entry points inside the execution
    /// namespace, where its executables/interpreters are actually installed.
    fn prefers_execution_namespace(&self) -> bool {
        false
    }
    fn execution_namespace_requested(&self, _session: &mut crate::measurements::Session) -> bool {
        false
    }
    fn export_execution_namespace_state(
        &self,
        _session: &mut crate::measurements::Session,
    ) -> Result<serde_json::Value, String> {
        Err("collector does not export execution-namespace observations".into())
    }
    fn import_execution_namespace_state(
        &self,
        _session: &mut crate::measurements::Session,
        _value: &serde_json::Value,
    ) -> Result<(), String> {
        Err("collector does not import execution-namespace observations".into())
    }
    fn agent_launch_prepared(
        &self,
        session: &mut crate::measurements::Session,
        target: &crate::launch::TargetLaunch,
    ) {
        let args = target
            .args
            .iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        self.agent_launch(session, &target.program.to_string_lossy(), &args);
    }
    /// The direct agent child has been created.  This is a provenance-bearing
    /// identity, unlike an arbitrary matching descendant discovered later by
    /// sampling: adapters may retain it when clients rewrite their argv.
    fn agent_process_spawned(
        &self,
        _session: &mut crate::measurements::Session,
        _pid: u32,
    ) -> Result<(), String> {
        Ok(())
    }
    fn preflight(&self, _context: &mut PreflightContext<'_>) -> Result<(), String> {
        Ok(())
    }
    /// Identify a missing prerequisite before any probe or resource acquisition.
    /// Other errors must remain fatal until the adapter can prove cleanup.
    fn preflight_unavailable(
        &self,
        _selected: &[String],
        _tool_dir: Option<&Path>,
    ) -> Option<PreflightUnavailable> {
        None
    }
    fn prioritizes_artifact(&self, _name: &str) -> bool {
        false
    }
    fn display_artifact(&self, _name: &str) -> Option<ArtifactDisplay> {
        None
    }
    fn graph_section(&self, _name: &str) -> Option<GraphSection> {
        None
    }
    /// Render specialized offline-report graphs from validated rows.  Generic
    /// comparison writes the returned SVGs without interpreting their metric
    /// names, state taxonomy, or presentation semantics.
    fn report_graphs(&self, _rows: &[ReportRow<'_>]) -> Vec<ReportGraph> {
        Vec::new()
    }
    /// Return extra viewer links for one retained artifact.  The owning
    /// collector validates both its name and source before exposing a link.
    fn report_artifact_links(&self, _name: &str, _source: &Path) -> Vec<ReportArtifactLink> {
        Vec::new()
    }
    fn producer_policy(&self, _name: &str) -> crate::measurements::ProducerPolicy {
        crate::measurements::ProducerPolicy {
            stream_bytes: 256 * 1024 * 1024,
            graceful: None,
        }
    }
    /// Continuous producers must remain alive while their measured agent is
    /// alive. One-shot producers may complete after collecting their sample.
    fn must_run_during_execution(&self, _name: &str) -> bool {
        false
    }
    /// Allows complete captures to reach adapter-specific data validation; it
    /// does not itself certify any metrics or rewrite an actual exit status.
    fn accepts_termination(
        &self,
        _name: &str,
        completion: &crate::measurements::ProducerCompletion,
    ) -> bool {
        completion.exit.is_none_or(|status| status.success())
    }
    /// Optional collectors may publish a complete failed capture as unavailable.
    fn allows_failed_termination(&self, _name: &str) -> bool {
        false
    }
    /// Owning adapters can preserve raw evidence rejected by data validation.
    fn retain_raw_on_processing_failure(&self) -> bool {
        false
    }
    /// Retain the validated, bounded producer stream as a raw evidence artifact.
    fn retain_raw_on_success(&self) -> bool {
        false
    }
    /// Binary captures must not be copied into a text diagnostic prefix.
    fn retain_stdout_diagnostic(&self) -> bool {
        true
    }
    fn process(
        &self,
        _session: &mut crate::measurements::Session,
        context: &ProcessContext<'_>,
    ) -> Result<ProcessData, String> {
        Ok(ProcessData::from_output(context))
    }
    /// Withdraw derived state after processing or stopped-capture verification fails.
    fn invalidate_processed_capture(
        &self,
        _session: &mut crate::measurements::Session,
    ) -> Result<(), String> {
        Ok(())
    }
    fn invalidate_processed_capture_named(
        &self,
        session: &mut crate::measurements::Session,
        _name: &str,
    ) -> Result<(), String> {
        self.invalidate_processed_capture(session)
    }
    fn finish(&self, _session: &mut crate::measurements::Session) -> Result<(), String> {
        Ok(())
    }
    /// Consume the current invocation's normalized evidence only after every
    /// adapter has finalized. None means analysis publication failed; consumers
    /// must not read a stale artifact or fall back to unqualified raw scalars.
    fn after_analysis(
        &self,
        _session: &mut crate::measurements::Session,
        _analysis: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Start collectors that need to observe events before the child exists.
    fn start(&self, _session: &mut crate::measurements::Session) -> Result<(), String> {
        Ok(())
    }
    fn lifecycle_event(
        &self,
        _session: &mut crate::measurements::Session,
        _event: LifecycleEvent,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Attach this collector to an already spawned benchmark process.
    fn attach_pid(
        &self,
        _session: &mut crate::measurements::Session,
        _pid: u32,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Bind a verified local isolated process without starting capture. The
    /// shared cohort release remains responsible for activating observation
    /// only after the workload has proved the target resumed.
    fn attach_isolated_pid(
        &self,
        _session: &mut crate::measurements::Session,
        _pid: u32,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Begin isolated-target observation after the workload-owned effective
    /// release acknowledgement. The default reuses ordinary PID attachment.
    fn activate_isolated_pid(
        &self,
        session: &mut crate::measurements::Session,
        pid: u32,
    ) -> Result<(), String> {
        self.attach_pid(session, pid)
    }
}

pub(crate) fn all() -> &'static [&'static dyn CollectorAdapter] {
    adapters::REGISTRY
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn host_settings() -> Vec<(&'static str, &'static str, &'static str)> {
    all()
        .iter()
        .flat_map(|adapter| adapter.host_settings().iter().copied())
        .collect()
}

pub(crate) fn configure_project(
    root: &Path,
    output: &mut dyn std::io::Write,
    yes: bool,
    config: &mut crate::project::ProjectConfig,
) -> Result<(), crate::Error> {
    configure_project_for(all(), root, output, yes, config)
}

fn configure_project_for(
    adapters: &[&dyn CollectorAdapter],
    root: &Path,
    output: &mut dyn std::io::Write,
    yes: bool,
    config: &mut crate::project::ProjectConfig,
) -> Result<(), crate::Error> {
    for adapter in adapters {
        adapter.configure_project(root, output, yes, config)?;
    }
    Ok(())
}

pub(crate) fn lock_project_reset(root: &Path) -> Result<Vec<std::fs::File>, crate::Error> {
    lock_project_reset_for(all(), root)
}

fn lock_project_reset_for(
    adapters: &[&dyn CollectorAdapter],
    root: &Path,
) -> Result<Vec<std::fs::File>, crate::Error> {
    let mut leases = Vec::new();
    for adapter in adapters {
        leases.extend(adapter.lock_project_reset(root)?);
    }
    Ok(leases)
}
pub(crate) fn find(id: &str) -> Option<&'static dyn CollectorAdapter> {
    all().iter().copied().find(|collector| collector.id() == id)
}

pub(crate) fn private_service_entry(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    let Some((id, rest)) = args.split_first() else {
        eprintln!("asb: collector service requires a registered collector");
        return std::process::ExitCode::from(2);
    };
    let Some(adapter) = id.to_str().and_then(find) else {
        eprintln!("asb: collector service requires a registered collector");
        return std::process::ExitCode::from(2);
    };
    adapter.private_service_entry(rest).unwrap_or_else(|| {
        eprintln!("asb: selected collector has no private service");
        std::process::ExitCode::from(2)
    })
}

pub(crate) fn legacy_private_service_entry(
    args: &[std::ffi::OsString],
) -> Option<std::process::ExitCode> {
    let (name, rest) = args.split_first()?;
    let name = name.to_str()?;
    adapters::REGISTRY
        .iter()
        .find(|adapter| adapter.private_service_aliases().contains(&name))?
        .private_service_entry(rest)
}

/// Return the adapter that owns a configured collector selection, including
/// adapter-defined sub-selections such as `bpftrace:sched-latency`.
pub(crate) fn adapter_for_selection(selection: &str) -> Option<&'static dyn CollectorAdapter> {
    all()
        .iter()
        .copied()
        .find(|collector| collector.accepts_selection(selection))
}

/// Resolve transitive dependencies once, keeping user-selected order stable.
pub(crate) fn expand_dependencies(selected: &[String]) -> Vec<String> {
    let mut expanded = selected.to_vec();
    let mut index = 0;
    while index < expanded.len() {
        if let Some(adapter) = adapter_for_selection(&expanded[index]) {
            for dependency in adapter.dependencies() {
                if !expanded.iter().any(|item| item == dependency) {
                    expanded.push((*dependency).into());
                }
            }
        }
        index += 1;
    }
    expanded
}

pub(crate) fn dependency_tools(selected: &[String]) -> Vec<&'static str> {
    let expanded = expand_dependencies(selected);
    let mut tools = Vec::new();
    for selection in &expanded {
        if let Some(adapter) = adapter_for_selection(selection) {
            for tool in adapter.required_tools() {
                if !tools.contains(tool) {
                    tools.push(*tool);
                }
            }
            for dependency in adapter.dependencies() {
                if let Some(tool) = find(dependency).and_then(|item| item.tool_id())
                    && !tools.contains(&tool)
                {
                    tools.push(tool);
                }
            }
        }
    }
    tools
}
pub(crate) fn prioritizes_artifact(name: &str) -> bool {
    all()
        .iter()
        .any(|adapter| adapter.prioritizes_artifact(name))
}
pub(crate) fn display_artifact(name: &str) -> Option<ArtifactDisplay> {
    all()
        .iter()
        .find_map(|adapter| adapter.display_artifact(name))
}
pub(crate) fn graph_section(name: &str) -> Option<GraphSection> {
    all().iter().find_map(|adapter| adapter.graph_section(name))
}
pub(crate) fn report_graphs(rows: &[ReportRow<'_>]) -> Vec<ReportGraph> {
    all()
        .iter()
        .flat_map(|adapter| adapter.report_graphs(rows))
        .collect()
}
pub(crate) fn report_artifact_links(name: &str, source: &Path) -> Vec<ReportArtifactLink> {
    all()
        .iter()
        .flat_map(|adapter| adapter.report_artifact_links(name, source))
        .collect()
}
#[cfg(test)]
pub(crate) fn names() -> impl Iterator<Item = &'static str> {
    all().iter().map(|collector| collector.id())
}
pub(crate) fn selected_or_environment(id: &str, selected: &[String]) -> bool {
    find(id).is_some_and(|collector| {
        selected
            .iter()
            .any(|value| collector.accepts_selection(value))
            || collector
                .environment_flag()
                .is_some_and(super::measurements::env_true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn shutdown_evidence_keeps_each_observation_separate() {
        use std::os::unix::process::ExitStatusExt;
        let directory = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&directory).unwrap();
        let stdout = crate::evidence::Capture::create(&directory.join("stdout")).unwrap();
        let stderr = crate::evidence::Capture::create(&directory.join("stderr")).unwrap();
        let status = std::process::ExitStatus::from_raw(0);
        let mut context = ProcessContext::new("apparmor", &status, ["", ""], [&stdout, &stderr]);
        context.guardian_cleanup_confirmed = Some(true);
        let evidence = serde_json::to_value(CollectorShutdownEvidence::from_receipt(
            &context,
            true,
            0,
            Some(true),
        ))
        .unwrap();
        assert_eq!(evidence["producer_pipe_buffer_drain"], "observed");
        assert_eq!(evidence["probe_detach_calls"], "returned-success");
        assert_eq!(evidence["final_ring_poll"], "observed-empty");
        assert_eq!(evidence["kernel_callback_quiescence"], "unknown");
        assert_eq!(evidence["measured_process_tree_settlement"], "unknown");
        assert!(CollectorShutdownEvidence::verify_receipt(&evidence, true, 0, Some(true)).is_ok());
        let mut forged = evidence.clone();
        forged["probe_detach_calls"] = serde_json::json!("returned-success");
        assert!(CollectorShutdownEvidence::verify_receipt(&forged, true, 1, Some(true)).is_err());
        forged["kernel_callback_quiescence"] = serde_json::json!("confirmed");
        assert!(CollectorShutdownEvidence::verify_receipt(&forged, true, 0, Some(true)).is_err());
        forged = evidence.clone();
        forged["final_ring_poll"] = serde_json::json!("unconfirmed");
        assert!(CollectorShutdownEvidence::verify_receipt(&forged, true, 0, Some(true)).is_err());

        context.guardian_cleanup_confirmed = None;
        let uncertain = serde_json::to_value(CollectorShutdownEvidence::from_receipt(
            &context, true, 1, None,
        ))
        .unwrap();
        assert_eq!(uncertain["producer_pipe_buffer_drain"], "unconfirmed");
        assert_eq!(uncertain["probe_detach_calls"], "unconfirmed");
        assert_eq!(uncertain["final_ring_poll"], "unconfirmed");
        let legacy = serde_json::to_value(CollectorShutdownEvidence::from_receipt(
            &context,
            false,
            0,
            Some(false),
        ))
        .unwrap();
        assert_eq!(legacy["probe_detach_calls"], "unconfirmed");
        assert_eq!(legacy["final_ring_poll"], "not-empty-or-failed");
        drop((stdout, stderr));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn inactive_lsm_guidance_covers_kernel_support_and_activation() {
        assert!(check_active_lsm("capability,landlock,bpf\n", "landlock").is_ok());
        for name in ["landlock", "apparmor"] {
            let error = check_active_lsm("capability,bpf\n", name).unwrap_err();
            assert!(error.contains(&format!("kernel built with {name} support")));
            assert!(error.contains(&format!("enable the {name} LSM")));
        }
    }

    #[test]
    fn kernel_config_observation_requires_an_unambiguous_exact_option() {
        let symbol = "CONFIG_SECURITY_LANDLOCK";
        for (contents, expected) in [
            ("CONFIG_SECURITY_LANDLOCK=y\n", KernelConfigState::BuiltIn),
            (
                "# CONFIG_SECURITY_LANDLOCK is not set\n",
                KernelConfigState::Disabled,
            ),
            ("CONFIG_SECURITY_LANDLOCK=m\n", KernelConfigState::Unknown),
            (
                "CONFIG_SECURITY_LANDLOCK_EXTRA=y\n",
                KernelConfigState::Unknown,
            ),
            (
                "CONFIG_SECURITY_LANDLOCK=y\n# CONFIG_SECURITY_LANDLOCK is not set\n",
                KernelConfigState::Unknown,
            ),
            (
                "CONFIG_SECURITY_LANDLOCK=y\nCONFIG_SECURITY_LANDLOCK=y\n",
                KernelConfigState::Unknown,
            ),
            ("", KernelConfigState::Unknown),
        ] {
            assert_eq!(
                kernel_config_state(contents, symbol),
                expected,
                "{contents}"
            );
        }
    }

    #[test]
    fn kernel_config_observation_is_bounded_and_qualified() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config");
        assert!(lsm_config_observation(Some(&path), "CONFIG_SECURITY_APPARMOR").is_none());
        for symbol in ["CONFIG_SECURITY_APPARMOR", "CONFIG_SECURITY_LANDLOCK"] {
            std::fs::write(&path, format!("# {symbol} is not set\n")).unwrap();
            let observation = lsm_config_observation(Some(&path), symbol).unwrap();
            assert!(observation.contains("explicitly reports"));
            assert!(observation.contains("not independently verified"));
            std::fs::write(&path, format!("{symbol}=y\n")).unwrap();
            assert!(
                lsm_config_observation(Some(&path), symbol)
                    .unwrap()
                    .contains(&format!("{symbol}=y"))
            );
        }
        std::fs::write(&path, vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
        assert!(lsm_config_observation(Some(&path), "CONFIG_SECURITY_LANDLOCK").is_none());
        assert!(lsm_config_observation_for_failure(&Ok(()), "CONFIG_SECURITY_LANDLOCK").is_none());
        #[cfg(unix)]
        {
            let fifo = root.join("fifo");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(lsm_config_observation(Some(&fifo), "CONFIG_SECURITY_LANDLOCK").is_none());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compressed_kernel_config_is_bounded_and_qualified() {
        use std::io::Write;
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.gz");
        let gzip = |bytes: &[u8]| {
            let mut writer =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            writer.write_all(bytes).unwrap();
            std::fs::write(&path, writer.finish().unwrap()).unwrap();
        };
        gzip(b"# CONFIG_SECURITY_LANDLOCK is not set\n");
        let observation =
            kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).unwrap();
        assert!(observation.contains("explicitly reports"));
        assert!(observation.contains("not independently verified"));
        let first = std::fs::read(&path).unwrap();
        gzip(b"CONFIG_SECURITY_LANDLOCK=y\n");
        let mut members = first.clone();
        members.extend(std::fs::read(&path).unwrap());
        std::fs::write(&path, &members).unwrap();
        assert!(
            kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true)
                .unwrap()
                .contains("does not give one unambiguous")
        );
        let mut invalid = first.clone();
        invalid.extend(b"invalid trailing data");
        std::fs::write(&path, invalid).unwrap();
        assert!(kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).is_none());
        gzip(&vec![b'x'; 4 * 1024 * 1024 + 1]);
        let mut oversized_members = first;
        oversized_members.extend(std::fs::read(&path).unwrap());
        std::fs::write(&path, oversized_members).unwrap();
        assert!(kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).is_none());
        std::fs::write(&path, b"not gzip").unwrap();
        assert!(kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).is_none());
        let boot = root.join("config-boot");
        std::fs::write(&boot, "CONFIG_SECURITY_LANDLOCK=y\n").unwrap();
        let paths = vec![
            path.to_string_lossy().into_owned(),
            boot.to_string_lossy().into_owned(),
        ];
        let fallback =
            kernel_config_observation_from_paths(&paths, "CONFIG_SECURITY_LANDLOCK").unwrap();
        assert!(fallback.contains("CONFIG_SECURITY_LANDLOCK=y"));
        assert!(fallback.contains("not independently verified"));
        std::fs::write(&path, vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
        assert!(
            kernel_config_observation_from_paths(&paths, "CONFIG_SECURITY_LANDLOCK")
                .unwrap()
                .contains("CONFIG_SECURITY_LANDLOCK=y")
        );
        std::fs::remove_file(&path).unwrap();
        assert!(
            kernel_config_observation_from_paths(&paths, "CONFIG_SECURITY_LANDLOCK")
                .unwrap()
                .contains("CONFIG_SECURITY_LANDLOCK=y")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compressed_kernel_config_enforces_input_limit_before_decoding() {
        use std::io::Write;
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.gz");
        let limit = 4 * 1024 * 1024;
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        writer.write_all(b"CONFIG_SECURITY_LANDLOCK=y\n").unwrap();
        let member = writer.finish().unwrap();
        let encode = |length| {
            let mut input = member.clone();
            // Pad with bounded gzip header names so each member remains valid.
            while length - input.len() >= member.len() {
                input.extend_from_slice(&member);
            }
            let remainder = length - input.len();
            if remainder > 0 {
                let offset = input.len() - member.len();
                input[offset + 3] |= 8;
                input.splice(
                    offset + 10..offset + 10,
                    std::iter::repeat_n(b'a', remainder - 1).chain([0]),
                );
            }
            assert_eq!(input.len(), length);
            input
        };
        std::fs::write(&path, encode(limit)).unwrap();
        assert!(
            kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true)
                .unwrap()
                .contains("does not give one unambiguous")
        );
        std::fs::write(&path, encode(limit + 1)).unwrap();
        assert!(kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).is_none());
        let boundary = encode(limit + member.len());
        std::fs::write(&path, boundary).unwrap();
        assert!(kernel_config_observation(&path, "CONFIG_SECURITY_LANDLOCK", true).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_inspection_commands_show_disabled_options_without_mutation() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        std::fs::create_dir(&root).unwrap();
        let config = root.join("config-test");
        std::fs::write(&config, "# CONFIG_SECURITY_APPARMOR is not set\nCONFIG_SECURITY_LANDLOCK=y\n# CONFIG_DEBUG_INFO_BTF is not set\n").unwrap();
        for (advice, expected) in [
            (
                lsm_inspection_advice_for(vec![config.to_string_lossy().into_owned()]),
                "# CONFIG_SECURITY_APPARMOR is not set",
            ),
            (
                btf_inspection_advice_for(vec![config.to_string_lossy().into_owned()]),
                "# CONFIG_DEBUG_INFO_BTF is not set",
            ),
        ] {
            let command = &advice.last().unwrap().command;
            let output = std::process::Command::new(&command[0])
                .args(&command[1..])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(String::from_utf8_lossy(&output.stdout).contains(expected));
            assert!(!advice.last().unwrap().requires_privilege);
            assert!(!advice.last().unwrap().persistent);
        }
        std::fs::write(
            &config,
            "CONFIG_LSM_MMAP_MIN_ADDR=65536\nCONFIG_DEBUG_INFO_BTF_MODULES=y\n",
        )
        .unwrap();
        for advice in [
            lsm_inspection_advice_for(vec![config.to_string_lossy().into_owned()]),
            btf_inspection_advice_for(vec![config.to_string_lossy().into_owned()]),
        ] {
            let command = &advice.last().unwrap().command;
            let output = std::process::Command::new(&command[0])
                .args(&command[1..])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn proc_config_inspection_commands_use_zgrep() {
        for advice in [
            lsm_inspection_advice_for(vec!["/proc/config.gz".into()]),
            btf_inspection_advice_for(vec!["/proc/config.gz".into()]),
        ] {
            let advice = advice.last().unwrap();
            assert_eq!(advice.command[0], "zgrep");
            assert_eq!(advice.command.last().unwrap(), "/proc/config.gz");
            assert!(!advice.requires_privilege);
            assert!(!advice.persistent);
        }
    }

    #[test]
    fn standalone_diagnostics_are_collector_owned_and_independent() {
        for name in ["apparmor", "landlock"] {
            let collector = find(name).unwrap();
            let features = collector.standalone_features(None, &StandaloneOptions::default(), None);
            assert_eq!(features.len(), 4);
            assert!(
                features
                    .iter()
                    .all(|feature| !feature.description.is_empty())
            );
            let helper = features
                .iter()
                .find(|feature| feature.name.ends_with("helper"))
                .unwrap();
            assert!(helper.result.as_ref().unwrap_err().contains("asb init"));
            assert!(features.iter().any(|feature| feature.name.ends_with("LSM")));
            assert!(features.iter().any(|feature| feature.name.ends_with("BTF")));
            for suffix in ["LSM", "BTF"] {
                let remediation = features
                    .iter()
                    .find(|feature| feature.name.ends_with(suffix))
                    .unwrap()
                    .remediation
                    .as_ref()
                    .unwrap();
                assert!(remediation.action.is_none());
                assert!(!remediation.advice.is_empty());
                assert!(
                    remediation
                        .advice
                        .iter()
                        .all(|advice| !advice.command.is_empty())
                );
            }
            assert!(
                features
                    .iter()
                    .any(|feature| feature.name.ends_with("privilege"))
            );
        }
    }

    #[test]
    fn standalone_privilege_failure_describes_the_actual_check() {
        let error = standalone_privilege_result("apparmor-core", false).unwrap_err();
        assert!(error.contains("sudo -n true"));
        assert!(error.contains("Explicit --collector selection"));
        assert!(!error.contains("direct probe failed"));
    }

    #[test]
    fn selected_agentsysperf_installs_its_own_runtime_and_perf_dependency() {
        let selected = vec!["agentsysperf:l1-resource".to_owned()];
        assert_eq!(
            dependency_tools(&selected),
            vec!["agentsysperf", "perf"],
            "a selected collector must expose both its own runtime and its collector tool dependencies"
        );
        let scaling = vec!["agentsysperf:scaling".to_owned()];
        assert_eq!(
            dependency_tools(&scaling),
            vec!["agentsysperf", "perf"],
            "the optional scaling mode must retain the same project-local runtime and scoped prerequisites"
        );
    }

    #[test]
    fn host_setting_descriptors_belong_to_collectors_and_remain_unique() {
        let settings = host_settings();
        assert_eq!(
            settings,
            vec![
                (
                    "kernel.task_delayacct",
                    "1",
                    "process-tree block-I/O wait accounting"
                ),
                (
                    "kernel.perf_event_paranoid",
                    "-1",
                    "perf process-tree counters"
                ),
                (
                    "kernel.sched_schedstats",
                    "1",
                    "bpftrace io-wait scheduler statistics"
                )
            ]
        );
        let mut keys = std::collections::BTreeSet::new();
        for (name, _, _) in settings {
            assert!(keys.insert(name), "duplicate host setting {name}");
        }
        assert_eq!(
            find("perf").unwrap().host_settings()[0].0,
            "kernel.perf_event_paranoid"
        );
        assert_eq!(
            find("bpftrace").unwrap().host_settings()[0].0,
            "kernel.sched_schedstats"
        );
        assert_eq!(
            find("cpu-accounting").unwrap().host_settings()[0].0,
            "kernel.task_delayacct"
        );
    }

    #[test]
    fn project_hooks_are_dispatched_and_reset_leases_remain_held() {
        const ISOLATED: &str = "ASB_TEST_ISOLATED_COLLECTOR_RESET_LEASE";
        if std::env::var_os(ISOLATED).is_none() {
            let name = format!(
                "{}::project_hooks_are_dispatched_and_reset_leases_remain_held",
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
        struct Fixture;
        impl CollectorAdapter for Fixture {
            fn id(&self) -> &'static str {
                "fixture"
            }
            fn configure_project(
                &self,
                _: &Path,
                output: &mut dyn std::io::Write,
                yes: bool,
                config: &mut crate::project::ProjectConfig,
            ) -> Result<(), crate::Error> {
                assert!(yes);
                writeln!(output, "fixture configured").unwrap();
                config.perfetto_instances = vec!["fixture-slot".into()];
                Ok(())
            }
            fn lock_project_reset(&self, root: &Path) -> Result<Vec<std::fs::File>, crate::Error> {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(root.join("fixture.lease"))
                    .unwrap();
                file.try_lock().unwrap();
                Ok(vec![file])
            }
        }
        let root = std::env::temp_dir().join(format!(
            "asb-collector-hooks-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let adapters: &[&dyn CollectorAdapter] = &[&Fixture];
        let mut config = crate::project::ProjectConfig::default();
        let mut output = Vec::new();
        configure_project_for(adapters, &root, &mut output, true, &mut config).unwrap();
        assert_eq!(config.perfetto_instances, ["fixture-slot"]);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("fixture configured")
        );
        let leases = lock_project_reset_for(adapters, &root).unwrap();
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("fixture.lease"))
            .unwrap();
        assert!(other.try_lock().is_err());
        drop(leases);
        other.try_lock().unwrap();
        drop(other);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_preserves_metadata_and_shutdown_policy_for_every_adapter() {
        let expected = [
            ("agent-memory", Some("ASB_MEASURE_AGENT_MEMORY"), None, true),
            (
                "agent-workers",
                Some("ASB_MEASURE_AGENT_WORKERS"),
                None,
                true,
            ),
            ("cpu-accounting", None, None, true),
            ("kernel-pressure", None, None, true),
            (
                "agentsysperf:l1-resource",
                None,
                Some("agentsysperf"),
                false,
            ),
            ("arm-platform", None, None, false),
            ("arm-pmu", None, None, false),
            ("arm-spe", None, None, true),
            ("system", None, None, false),
            ("mpstat", Some("ASB_MEASURE_MPSTAT"), None, true),
            ("iostat", Some("ASB_MEASURE_IOSTAT"), None, true),
            ("perf", Some("ASB_MEASURE_PERF"), Some("perf"), true),
            (
                "perfetto",
                Some("ASB_MEASURE_PERFETTO"),
                Some("perfetto"),
                true,
            ),
            ("flamegraph", None, Some("flamegraph"), true),
            (
                "bpftrace",
                Some("ASB_MEASURE_BPFTRACE"),
                Some("bpftrace"),
                true,
            ),
            (
                "landlock",
                Some("ASB_MEASURE_LANDLOCK"),
                Some("landlock-core"),
                true,
            ),
            (
                "apparmor",
                Some("ASB_MEASURE_APPARMOR"),
                Some("apparmor-core"),
                true,
            ),
            (
                "landlock-filesystem-diagnostic",
                Some("ASB_MEASURE_LANDLOCK_FILESYSTEM_DIAGNOSTIC"),
                Some("bpftrace"),
                true,
            ),
            ("tool-calls", None, None, false),
        ];
        assert_eq!(all().len(), expected.len());
        for (adapter, (id, environment, tool, pid)) in all().iter().zip(expected) {
            assert_eq!(adapter.id(), id);
            assert_eq!(adapter.environment_flag(), environment, "{id}");
            assert_eq!(adapter.tool_id(), tool, "{id}");
            assert_eq!(adapter.requires_pid(), pid, "{id}");
            assert_eq!(
                adapter.stop_at_execution_end(),
                pid && id != "perfetto",
                "{id}"
            );
            let dependencies: &[&str] = match id {
                "kernel-pressure" => &["cpu-accounting"],
                "arm-platform" => &["system"],
                "arm-pmu" => &["arm-platform", "perf"],
                "arm-spe" => &["arm-platform", "perf"],
                "flamegraph" => &["perf"],
                "agentsysperf:l1-resource" => {
                    &["agent-memory", "agent-workers", "cpu-accounting", "perf"]
                }
                _ => &[],
            };
            assert_eq!(adapter.dependencies(), dependencies, "{id}");
            for process in ["perf", "perf-stat", "perfetto", "bpftrace-sched", "other"] {
                let graceful = matches!(
                    id,
                    "perfetto"
                        | "bpftrace"
                        | "landlock"
                        | "apparmor"
                        | "landlock-filesystem-diagnostic"
                ) || (id == "perf" && matches!(process, "perf" | "perf-stat"));
                assert_eq!(
                    adapter.producer_policy(process).graceful.is_some(),
                    graceful,
                    "{id}/{process}"
                );
            }
        }
    }

    #[test]
    fn minimal_adapter_uses_safe_defaults_through_dynamic_dispatch() {
        struct Minimal;
        impl CollectorAdapter for Minimal {
            fn id(&self) -> &'static str {
                "minimal"
            }
        }
        let adapter: &dyn CollectorAdapter = &Minimal;
        assert_eq!(adapter.environment_flag(), None);
        assert_eq!(adapter.tool_id(), None);
        assert!(adapter.dependencies().is_empty());
        assert!(!adapter.requires_pid());
        assert!(!adapter.stop_at_execution_end());
        assert!(adapter.producer_policy("process").graceful.is_none());
        assert!(!adapter.prioritizes_artifact("artifact.svg"));
        assert!(adapter.display_artifact("artifact.svg").is_none());
        assert!(adapter.graph_section("metric").is_none());
    }
    #[test]
    fn registry_has_unique_names_and_declares_external_tool_collectors() {
        let ids = names().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), all().len());
        for collector in all() {
            assert_ne!(collector.description(), "collector", "{}", collector.id());
            assert!(!collector.description().contains('\n'));
        }
        assert!(crate::measurements::collector_description("unknown").is_none());
        for id in ["perf", "perfetto", "flamegraph", "bpftrace"] {
            assert!(
                find(id).and_then(|collector| collector.tool_id()).is_some(),
                "{id}"
            );
        }
        assert!(find("perf").unwrap().requires_pid());
    }

    #[test]
    fn adapter_owned_subselections_resolve_without_generic_id_dispatch() {
        assert_eq!(
            adapter_for_selection("bpftrace:sched-latency").map(CollectorAdapter::id),
            Some("bpftrace")
        );
        assert!(adapter_for_selection("bpftrace:not-a-profile").is_none());
        assert!(selected_or_environment(
            "bpftrace",
            &["bpftrace:sched-latency".into()]
        ));
    }

    #[test]
    fn collector_extension_options_are_unique_and_resolve_to_their_owner() {
        let mut all_selections = std::collections::BTreeSet::new();
        for adapter in all() {
            let Some(extension) = adapter.selection_extension() else {
                continue;
            };
            assert!(!extension.options.is_empty(), "{}", adapter.id());
            if let Some(all) = extension.all_selection {
                assert_eq!(
                    adapter_for_selection(&all).map(CollectorAdapter::id),
                    Some(adapter.id())
                );
            }
            for option in extension.options {
                assert!(all_selections.insert(option.selection.clone()));
                assert_eq!(
                    adapter_for_selection(&option.selection).map(CollectorAdapter::id),
                    Some(adapter.id())
                );
                assert!(!option.label.is_empty() && !option.description.is_empty());
            }
        }
    }

    #[test]
    fn generic_runtime_does_not_dispatch_on_collector_ids() {
        fn direct_dispatch(source: &str, name: &str) -> bool {
            let code: String = source
                .split("#[cfg(test)]")
                .next()
                .unwrap_or(source)
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect();
            let literal = format!("\"{name}\"");
            [
                "collector",
                "collector.name",
                "collector.id()",
                "collector_id",
            ]
            .iter()
            .any(|value| {
                code.contains(&format!("{value}=={literal}"))
                    || code.contains(&format!("{literal}=={value}"))
            }) || [
                "matchcollector{",
                "matchcollector.name.as_str(){",
                "matchcollector_id{",
            ]
            .iter()
            .filter_map(|value| code.split_once(value).map(|(_, tail)| tail))
            .any(|tail| {
                tail.split('}')
                    .next()
                    .unwrap_or("")
                    .contains(&format!("{literal}=>"))
            }) || code.contains(&format!(".starts_with(\"metric-{name}-\")"))
                || code.contains(&format!(".starts_with(\"series-{name}-\")"))
        }
        assert!(direct_dispatch(
            "if collector == \"perfetto\" {}",
            "perfetto"
        ));
        let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for filename in [
            "measurements.rs",
            "runner.rs",
            "install.rs",
            "tui.rs",
            "compare.rs",
        ] {
            let source = std::fs::read_to_string(source_dir.join(filename)).unwrap();
            for adapter in all() {
                assert!(
                    !direct_dispatch(&source, adapter.id()),
                    "collector-specific dispatch for {} in {filename}",
                    adapter.id()
                );
            }
        }
    }
}
