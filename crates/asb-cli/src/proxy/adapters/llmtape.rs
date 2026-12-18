//! Local llmtape proxy lifecycle for deterministic LLM recording and replay.

pub(crate) mod replay;
mod tool_calls;
pub(crate) mod usage;

use crate::Error;
use crate::proxy::{ProxyAdapter, ProxySession};
use crate::tape::Mode;
use std::any::Any;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(8);
// Replay may normalize a long retained conversation before publishing ready.
const REPLAY_STARTUP_TIMEOUT: Duration = Duration::from_secs(120);
// Shutdown also drains in-flight requests and synchronizes recorder evidence.
// Keep it bounded, but allow slow storage more than the network drain budget.
const BUILTIN_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
const OVERRIDE_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const BUILTIN_PROXY: &str = include_str!("../../../assets/scripts/llmtape.mjs");
const NETWORK_FETCH: &str = include_str!("../../../assets/scripts/network-fetch.mjs");
const CAPTURE_SESSION: &str = include_str!("../../../assets/scripts/capture-session.mjs");
const TAPE_NORMALIZATION: &str = include_str!("../../../assets/scripts/tape-normalization.mjs");
const REQUEST_TRACING: &str = include_str!("../../../assets/scripts/request-tracing.mjs");
const LEGACY_WORKLOAD_NORMALIZERS: &str =
    include_str!("../../../assets/scripts/legacy-workload-normalizers.mjs");
const TOOL_RESULT_NORMALIZATION: &str =
    include_str!("../../../assets/scripts/tool-result-normalization.mjs");
const NORMALIZER_SUPERVISOR: &str =
    include_str!("../../../assets/scripts/normalizer-supervisor.mjs");
const NORMALIZER_WORKER: &str = include_str!("../../../assets/scripts/normalizer-worker.mjs");
const REPLAY_NORMALIZER_DISCOVERY: &str =
    include_str!("../../../assets/scripts/replay-normalizer-discovery.mjs");
const REPLAY_DISCOVERY_STORE: &str =
    include_str!("../../../assets/scripts/replay-discovery-store.mjs");
const DISCOVERY_PROFILES: &[(&str, &str)] = &[
    (
        "grep-recursive-order",
        include_str!("../../../assets/examples/normalizers/grep-recursive-order.mjs"),
    ),
    (
        "opencode-search-order",
        include_str!("../../../assets/examples/normalizers/opencode-search-order.mjs"),
    ),
    (
        "pip-transfer-progress",
        include_str!("../../../assets/examples/normalizers/pip-transfer-progress.mjs"),
    ),
    (
        "pytest-elapsed",
        include_str!("../../../assets/examples/normalizers/pytest-elapsed.mjs"),
    ),
    (
        "python-repr-address",
        include_str!("../../../assets/examples/normalizers/python-repr-address.mjs"),
    ),
    (
        "python-unittest-elapsed",
        include_str!("../../../assets/examples/normalizers/python-unittest-elapsed.mjs"),
    ),
    (
        "shell-ls-diagnostics",
        include_str!("../../../assets/examples/normalizers/shell-ls-diagnostics.mjs"),
    ),
    (
        "sympy-test-banner",
        include_str!("../../../assets/examples/normalizers/sympy-test-banner.mjs"),
    ),
    (
        "tmp-listing-time",
        include_str!("../../../assets/examples/normalizers/tmp-listing-time.mjs"),
    ),
    (
        "unified-diff-mtime",
        include_str!("../../../assets/examples/normalizers/unified-diff-mtime.mjs"),
    ),
];
static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);
static START_LOCK: Mutex<()> = Mutex::new(());

const NAME: &str = "llmtape";

// Unselected project-owned modules are exploration candidates, never cassette
// executable authority. Read only bounded, regular project files.
fn project_discovery_profiles(root: &Path) -> (Vec<serde_json::Value>, u64) {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let directory = root.join("normalizers");
    match std::fs::symlink_metadata(&directory) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), 0),
        _ => return (Vec::new(), 1),
    }
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), 0),
        Err(_) => return (Vec::new(), 1),
    };
    let mut paths = Vec::new();
    let mut failures = 0u64;
    for entry in entries {
        match entry {
            Ok(entry) if entry.path().extension().is_some_and(|ext| ext == "mjs") => {
                paths.push(entry.path())
            }
            Ok(_) => {}
            Err(_) => failures += 1,
        }
        if paths.len() > 256 {
            return (Vec::new(), failures + 1);
        }
    }
    paths.sort();
    let mut profiles = Vec::new();
    for path in paths {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let source = (|| -> std::io::Result<String> {
            let file = options.open(&path)?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.len() > 65536 {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut bytes = Vec::new();
            file.take(65537).read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            String::from_utf8(bytes).map_err(|_| std::io::ErrorKind::InvalidData.into())
        })();
        match source {
            Ok(source) => {
                let hash = format!("{:x}", Sha256::digest(source.as_bytes()));
                profiles.push(
                    serde_json::json!({"id":format!("project-{}", &hash[..40]), "source":source}),
                );
            }
            Err(_) => failures += 1,
        }
    }
    (profiles, failures)
}

/// Materialize the explicitly selected, adapter-owned modules as one bounded
/// entry point.  The generated entry point applies them in declaration order
/// and verifies each result; llmtape itself still sees only one opaque module.
fn materialize_normalizers(
    scratch: &Path,
    scripts: &[crate::agents::TapeNormalizationScript],
) -> Result<Option<PathBuf>, Error> {
    if scripts.is_empty() {
        return Ok(None);
    }
    let mut entry = String::new();
    for (index, script) in scripts.iter().enumerate() {
        let filename = format!("agent-normalizer-{index}.mjs");
        let path = scratch.join(&filename);
        std::fs::write(&path, script.source).map_err(|error| {
            Error::Run(format!(
                "cannot materialize adapter replay normalizer {}: {error}",
                script.id
            ))
        })?;
        entry.push_str(&format!("import * as script{index} from './{filename}';\n"));
    }
    entry.push_str("\nexport function normalizeRequest(request) {\n  let body = request?.body;\n");
    for (index, script) in scripts.iter().enumerate() {
        entry.push_str(&format!(
            "  const value{index} = script{index}.normalizeRequest?.({{ ...request, body }});\n  if (value{index} !== undefined && (!value{index} || typeof value{index} !== 'object' || Array.isArray(value{index}))) throw new Error('adapter replay normalizer {} must return an object or undefined');\n  if (value{index} !== undefined) body = value{index};\n",
            script.id
        ));
    }
    entry.push_str("  return body;\n}\n");
    entry.push_str(
        "\nexport function normalizeComparison(request) {\n  let body = request?.body;\n",
    );
    for (index, script) in scripts.iter().enumerate() {
        entry.push_str(&format!(
            "  const value{index} = script{index}.normalizeComparison?.({{ ...request, body }});\n  if (value{index} !== undefined && (!value{index} || typeof value{index} !== 'object' || Array.isArray(value{index}))) throw new Error('adapter replay comparison normalizer {} must return an object or undefined');\n  if (value{index} !== undefined) body = value{index};\n",
            script.id
        ));
    }
    entry.push_str("  return body;\n}\n");
    let path = scratch.join("agent-normalizer.mjs");
    std::fs::write(&path, entry).map_err(|error| {
        Error::Run(format!(
            "cannot materialize adapter replay normalizer entry: {error}"
        ))
    })?;
    Ok(Some(path))
}

struct Settings {
    cpu_affinity: Option<crate::runtime::affinity::AffinityMask>,
    strip_proxy_v1: bool,
    mode: Mode,
    cassette: PathBuf,
    replay_receipt_dir: Option<PathBuf>,
    respect_record_timings: bool,
    ignore_provider_mismatch: bool,
    ignore_provider_unconsumed: bool,
    workspace: PathBuf,
    invocation_dir: PathBuf,
    discovery_workload: Option<String>,
    discovery_task: Option<String>,
    /// Opaque adapter-owned request extension; llmtape materializes and
    /// invokes it without interpreting its wire protocol.
    wire_extension: Option<&'static str>,
    normalization_scripts: Vec<crate::agents::TapeNormalizationScript>,
    custom_normalization: Option<crate::proxy::CustomNormalization>,
    perfetto_observer: Option<std::fs::File>,
    perfetto_trace_id: Option<String>,
    perfetto_report: Option<PathBuf>,
}

struct RunningLlmtape {
    child: Option<Child>,
    launch_cpu_affinity: Option<Vec<u32>>,
    builtin: bool,
    url: String,
    progress: Option<PathBuf>,
    mismatch_evidence: Option<PathBuf>,
    retained_mismatch_evidence: Option<PathBuf>,
    ignored_mismatch_journal: Option<PathBuf>,
    retained_mismatch_journal: Option<PathBuf>,
    retained_normalizer_suggestions: Vec<PathBuf>,
    replay_divergences: Vec<crate::proxy::ReplayDivergence>,
    ignore_provider_mismatch: bool,
    ignore_provider_unconsumed: bool,
    normalization_evidence: Option<PathBuf>,
    replay_receipt_dir: Option<PathBuf>,
    replay_success_receipt: Option<PathBuf>,
    cassette: PathBuf,
    mode: Mode,
    cleanup_confirmed: bool,
    capture_request: Option<crate::proxy::capture::Request>,
    capture: Option<crate::proxy::capture::CaptureEvidence>,
    _scratch: Scratch,
}

pub(super) struct LlmtapeAdapter;
pub(super) static ADAPTER: LlmtapeAdapter = LlmtapeAdapter;

// A child created during startup must not survive any error path.
struct StartingChild(Option<Child>);

impl Drop for StartingChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl ProxyAdapter for LlmtapeAdapter {
    fn name(&self) -> &'static str {
        NAME
    }

    fn validate_replay_model(&self, path: &Path, model: &str) -> Result<(), Error> {
        replay::ensure_replay_model_recorded(path, model)
    }

    fn replay_interface(&self, path: &Path) -> Result<Option<crate::endpoint::Interface>, Error> {
        replay::replay_interface(path)
    }

    fn recorded_usage(&self, text: &str, input_includes_cache: bool) -> crate::usage::TokenUsage {
        usage::from_cassette(text, input_includes_cache)
    }

    fn recorded_usage_file(
        &self,
        path: &Path,
        input_includes_cache: bool,
    ) -> crate::usage::TokenUsage {
        usage::from_file(path, input_includes_cache)
    }

    fn recorded_tool_calls(&self, path: &Path) -> Option<Vec<crate::proxy::tool_calls::ToolCall>> {
        tool_calls::from_cassette(path)
    }

    fn default_recording(&self) -> bool {
        #[cfg(test)]
        if std::env::var_os("ASB_SYNTHETIC_RECORDER_CHILD").is_some() {
            return false;
        }
        true
    }

    fn supports_offline_replay(&self) -> bool {
        true
    }

    fn supports_approximate_replay(&self) -> bool {
        true
    }

    fn supports_custom_normalization(&self) -> bool {
        true
    }
    fn supports_upstream_path_rewrite(&self) -> bool {
        true
    }

    fn recording_settings(
        &self,
        request: &crate::proxy::RecordingRequest<'_>,
    ) -> Result<Box<dyn Any>, Error> {
        Ok(Box::new(Settings {
            cpu_affinity: request.cpu_affinity.cloned(),
            strip_proxy_v1: request.strip_proxy_v1,
            mode: request.mode,
            cassette: request.cassette.to_path_buf(),
            replay_receipt_dir: request.replay_receipt_dir.map(Path::to_path_buf),
            respect_record_timings: request.respect_record_timings,
            ignore_provider_mismatch: request.ignore_provider_mismatch,
            ignore_provider_unconsumed: request.ignore_provider_unconsumed,
            workspace: request.workspace.to_path_buf(),
            invocation_dir: request.invocation_dir.to_path_buf(),
            discovery_workload: request.discovery_workload.map(str::to_owned),
            discovery_task: request.discovery_task.map(str::to_owned),
            wire_extension: request.wire_extension,
            normalization_scripts: request.normalization_scripts.clone(),
            custom_normalization: request.custom_normalization.clone(),
            perfetto_observer: request
                .perfetto_observer
                .as_ref()
                .map(std::fs::File::try_clone)
                .transpose()
                .map_err(crate::io_error)?,
            perfetto_trace_id: request.perfetto_trace_id.clone(),
            perfetto_report: request.perfetto_report.clone(),
        }))
    }

    fn input_files(&self, invocation_dir: &Path) -> Result<Vec<PathBuf>, Error> {
        execution_input_files(invocation_dir)
    }
    fn runtime_inputs(
        &self,
        invocation_dir: &Path,
    ) -> Result<Vec<crate::runtime_inputs::Dependency>, Error> {
        Ok(vec![crate::runtime_inputs::Dependency::program(
            execution_input_files(invocation_dir)?
                .into_iter()
                .next()
                .expect("tape proxy declares one executable"),
        )])
    }

    fn start(
        &self,
        upstream: Option<&str>,
        settings: Option<&dyn Any>,
    ) -> Result<Box<dyn ProxySession>, Error> {
        let request = settings
            .and_then(|settings| settings.downcast_ref::<Settings>())
            .ok_or_else(|| Error::Input("llmtape requires record/replay settings".into()))?;
        let recording = (request.mode == Mode::Record)
            .then(|| recording_destination(&request.cassette))
            .transpose()?;
        let cassette = recording.as_ref().unwrap_or(&request.cassette);
        let parent = cassette
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // The embedded proxy accepts private receipt and mismatch paths only
        // when they are absolute. Relative cassette paths are valid CLI input,
        // so resolve their existing parent before allocating the owned scratch
        // directory used for those capabilities.
        let parent = std::fs::canonicalize(parent).map_err(|error| {
            Error::Run(format!(
                "cannot resolve tape session directory {}: {error}",
                parent.display()
            ))
        })?;
        // Replay diagnostics and retained normalizer evidence are outputs as
        // well. Keep their entire scratch namespace outside sealed inputs.
        let scratch_parent = if request.mode == Mode::Replay {
            if let Some(directory) = &request.replay_receipt_dir {
                prepare_receipt_directory(directory)?;
                directory.as_path()
            } else {
                // Test-only callers predate run-owned result directories.
                parent.as_path()
            }
        } else {
            parent.as_path()
        };
        let scratch = Scratch::create(scratch_parent)?;
        let wire_extension = request
            .wire_extension
            .map(|source| {
                let path = scratch.path.join("agent-wire-extension.mjs");
                std::fs::write(&path, source).map_err(|error| {
                    Error::Run(format!(
                        "cannot materialize adapter tape extension: {error}"
                    ))
                })?;
                Ok::<_, Error>(path)
            })
            .transpose()?;
        let normalization_script =
            materialize_normalizers(&scratch.path, &request.normalization_scripts)?;
        // Every replay has its own copy and progress file. Sharing the source
        // directly would race on the proxy's cassette progress sidecar.
        let replay_cassette = scratch.path.join("cassette.jsonl");
        if request.mode == Mode::Replay {
            std::fs::copy(cassette, &replay_cassette).map_err(|error| {
                Error::Run(format!(
                    "cannot copy replay cassette {}: {error}",
                    cassette.display()
                ))
            })?;
        }
        // Legacy overrides still choose a released port: serialize sibling
        // startup, without claiming this excludes other ASB processes.
        let _start_guard = START_LOCK
            .lock()
            .map_err(|_| Error::Run("tape startup lock was poisoned".into()))?;
        let executable = resolve_executable(&scratch.path, &request.invocation_dir)?;
        // The built-in child binds its own ephemeral port and publishes it
        // only after listening. A released parent-selected port can be taken
        // by a different ASB process; a TCP connect does not prove ownership.
        let builtin = matches!(executable, ProxyExecutable::Builtin(_));
        if !builtin && request.strip_proxy_v1 {
            return Err(Error::Input("external recorder cannot route a provider base URL without /v1; use the built-in recorder".into()));
        }
        if !builtin && (request.ignore_provider_mismatch || request.ignore_provider_unconsumed) {
            return Err(Error::Input(
                "external tape overrides cannot establish approximate replay evidence".into(),
            ));
        }
        if !builtin && request.custom_normalization.is_some() {
            return Err(Error::Input(
                "external tape overrides do not support project replay normalizers".into(),
            ));
        }
        let custom_policy = request
            .custom_normalization
            .as_ref()
            .map(|custom| {
                custom.policy.validate_sources().map_err(Error::Input)?;
                let profiles = custom
                    .policy
                    .normalizers
                    .iter()
                    .map(|profile| {
                        let source = std::str::from_utf8(&profile.source)
                            .map_err(|_| Error::Input("frozen normalizer is not UTF-8".into()))?;
                        Ok(serde_json::json!({"id": profile.id, "source": source}))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                let payload = serde_json::to_vec(&serde_json::json!({
                "profiles": profiles,
                    "sha256": custom.policy.sha256,
                "workload": {"id": custom.workload, "family": custom.family, "task_id": custom.task}
            })).map_err(|error| Error::Run(error.to_string()))?;
                let path = scratch.path.join("project-normalizers.json");
                std::fs::write(&path, payload).map_err(|error| {
                    Error::Run(format!(
                        "cannot materialize frozen normalizer policy: {error}"
                    ))
                })?;
                Ok::<_, Error>(path)
            })
            .transpose()?;
        let normalization_evidence = custom_policy
            .as_ref()
            .filter(|_| request.mode == Mode::Replay)
            .map(|_| scratch.normalization_destination())
            .transpose()?;
        let port = if builtin { 0 } else { free_port()? };
        let ready_file = scratch.path.join("ready.json");
        let mut command = executable.command(&request.invocation_dir)?;
        command.current_dir(&request.invocation_dir);
        command.env_remove("ASB_TAPE_READY_FILE");
        command.env_remove("ASB_TAPE_OWNER_PIPE");
        command.env_remove("ASB_TAPE_CAPTURE_RECEIPT");
        command.env_remove("ASB_TAPE_CAPTURE_NONCE");
        command.env_remove("ASB_TAPE_SHUTDOWN_DIAGNOSTIC");
        command.env_remove("ASB_TAPE_MISMATCH_EVIDENCE");
        command.env_remove("ASB_TAPE_DISCOVERY_CATALOG");
        command.env_remove("ASB_TAPE_DISCOVERY_STORE");
        command.env_remove("ASB_TAPE_DISCOVERY_SUGGESTIONS");
        command.env_remove("ASB_TAPE_DISCOVERY_CONTEXT");
        command.env_remove("ASB_TAPE_DISCOVERY_CATALOG_FAILURES");
        command.env_remove("ASB_TAPE_IGNORE_PROVIDER_MISMATCH");
        command.env_remove("ASB_TAPE_IGNORED_MISMATCH_JOURNAL");
        if request.ignore_provider_mismatch {
            command.env("ASB_TAPE_IGNORE_PROVIDER_MISMATCH", "1");
        }
        if request.ignore_provider_mismatch || (builtin && request.mode == Mode::Replay) {
            command.env(
                "ASB_TAPE_IGNORED_MISMATCH_JOURNAL",
                scratch.path.join("ignored-mismatches.jsonl"),
            );
        }
        command.env_remove("ASB_TAPE_AGENT_WIRE_EXTENSION");
        command.env_remove("ASB_TAPE_AGENT_NORMALIZER");
        command.env_remove("ASB_TAPE_CUSTOM_NORMALIZERS");
        command.env_remove("ASB_TAPE_NORMALIZATION_EVIDENCE");
        command.env_remove("ASB_TAPE_PERFETTO_OBSERVER_FD");
        command.env_remove("ASB_TAPE_PERFETTO_TRACE_ID");
        command.env_remove("ASB_TAPE_PERFETTO_REQUEST_REPORT");
        if let Some(path) = wire_extension {
            command.env("ASB_TAPE_AGENT_WIRE_EXTENSION", path);
        }
        if let Some(path) = normalization_script {
            command.env("ASB_TAPE_AGENT_NORMALIZER", path);
        }
        if let Some(path) = custom_policy {
            command.env("ASB_TAPE_CUSTOM_NORMALIZERS", path);
            command.env(
                "ASB_TAPE_NORMALIZATION_EVIDENCE",
                scratch.path.join("normalization.json"),
            );
        }
        // An external ASB_LLM_TAPE override is an independently supplied
        // executable.  It must never receive the private observer capability
        // (nor a collector-owned report destination); only our materialized
        // built-in proxy is entitled to emit these observations.
        let observer = if builtin {
            request
                .perfetto_observer
                .as_ref()
                .map(std::fs::File::try_clone)
                .transpose()
                .map_err(crate::io_error)?
        } else {
            None
        };
        if let Some(observer) = observer.as_ref() {
            inherit_observer_in_child(&mut command, observer);
            command.env(
                "ASB_TAPE_PERFETTO_OBSERVER_FD",
                observer.as_raw_fd().to_string(),
            );
            if let (Some(trace_id), Some(report)) =
                (&request.perfetto_trace_id, &request.perfetto_report)
            {
                command.env("ASB_TAPE_PERFETTO_TRACE_ID", trace_id);
                command.env("ASB_TAPE_PERFETTO_REQUEST_REPORT", report);
            }
        }
        let capture = (builtin && request.mode == Mode::Record).then(|| {
            (
                scratch.path.join("capture.json"),
                crate::tools::runtime::unique_id(),
            )
        });
        if let Some((receipt, nonce)) = &capture {
            command.env("ASB_TAPE_CAPTURE_RECEIPT", receipt);
            command.env("ASB_TAPE_CAPTURE_NONCE", nonce);
        }
        if builtin {
            command.env("ASB_TAPE_READY_FILE", &ready_file);
            command.env(
                "ASB_TAPE_SHUTDOWN_DIAGNOSTIC",
                scratch.path.join("shutdown.json"),
            );
            // The parent retains the write end in Child.stdin. CLOEXEC keeps
            // other launched programs from extending this lifetime lease.
            command.env("ASB_TAPE_OWNER_PIPE", "1");
        }
        crate::project::apply_network_proxy(&mut command, Path::new("."))?;
        command
            .arg(match request.mode {
                Mode::Record => "record",
                Mode::Replay => "replay",
            })
            .arg("--port")
            .arg(port.to_string());
        match request.mode {
            Mode::Record => {
                let upstream = upstream.ok_or_else(|| {
                    Error::Run(
                        "record requires a provider API endpoint; set the provider base URL or use its configured local bridge".into(),
                    )
                })?;
                command.args(["--upstream", upstream, "--out"]);
                command.arg(cassette);
                if request.strip_proxy_v1 {
                    command.arg("--strip-upstream-v1");
                }
            }
            Mode::Replay => {
                command.args(["--cassette"]);
                command.arg(&replay_cassette);
                command.env(
                    "ASB_TAPE_MISMATCH_EVIDENCE",
                    scratch.path.join("mismatch.json"),
                );
                if builtin {
                    let mut profiles: Vec<_> = DISCOVERY_PROFILES
                        .iter()
                        .map(|(id, source)| serde_json::json!({"id": id, "source": source}))
                        .collect();
                    if let Ok((root, _)) =
                        crate::project::require_initialized(&request.invocation_dir)
                    {
                        let root = std::fs::canonicalize(root).map_err(crate::io_error)?;
                        let (project_profiles, failures) = project_discovery_profiles(&root);
                        profiles.extend(project_profiles);
                        command.env("ASB_TAPE_DISCOVERY_CATALOG_FAILURES", failures.to_string());
                        command.env(
                            "ASB_TAPE_DISCOVERY_STORE",
                            root.join(".asb/replay-normalizer-exploration"),
                        );
                    }
                    let path = scratch.path.join("discovery-catalog.json");
                    std::fs::write(
                        &path,
                        serde_json::to_vec(&profiles).map_err(|e| Error::Run(e.to_string()))?,
                    )
                    .map_err(|e| Error::Run(format!("cannot stage normalizer catalog: {e}")))?;
                    command.env("ASB_TAPE_DISCOVERY_CATALOG", path);
                    command.env(
                        "ASB_TAPE_DISCOVERY_SUGGESTIONS",
                        scratch.suggestion_directory()?,
                    );
                    if let Some(workload) = &request.discovery_workload {
                        let family = crate::workloads::descriptor(workload)
                            .map(|descriptor| descriptor.family);
                        command.env("ASB_TAPE_DISCOVERY_CONTEXT", serde_json::json!({"id":workload,"family":family,"task_id":request.discovery_task}).to_string());
                    }
                }
                if request.respect_record_timings {
                    command.arg("--respect-record-timings");
                }
            }
        }
        // Agents may serialize either the configured relative workspace or
        // the absolute path used by their process runner.  Give the tape
        // normalizer the canonical form so record/replay keys remain stable
        // when their result roots differ.
        let tape_workspace =
            std::fs::canonicalize(&request.workspace).unwrap_or_else(|_| request.workspace.clone());
        command
            .env("ASB_TAPE_WORKSPACE", tape_workspace)
            .stdin(if builtin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(affinity) = &request.cpu_affinity {
            affinity.prepare_command(&mut command).map_err(|error| {
                Error::Run(format!("cannot prepare tape proxy CPU affinity: {error}"))
            })?;
        }
        let child = command.spawn().map_err(|error| {
            let help = match (&executable, error.kind()) {
                (ProxyExecutable::Override(path), std::io::ErrorKind::PermissionDenied) => format!(
                    "Check parent-directory access; if you own the override executable, run `chmod u+x -- {}` and retry.", shell_quote(Path::new(path))
                ),
                (ProxyExecutable::Override(path), _) => format!("Check the ASB_LLM_TAPE executable at {} and retry.", path),
                (ProxyExecutable::Builtin(_), _) => "Install Node.js or set ASB_LLM_TAPE to a compatible executable; check Node with `node --version`.".to_owned(),
            };
            Error::Run(format!("cannot start the tape proxy: {error}. {help}"))
        })?;
        let mut child = StartingChild(Some(child));
        let port = wait_for_ready(
            &mut child,
            builtin.then_some(ready_file.as_path()),
            port,
            if builtin && request.mode == Mode::Replay {
                REPLAY_STARTUP_TIMEOUT
            } else {
                STARTUP_TIMEOUT
            },
        )?;
        let capture_request = capture.map(|(receipt, nonce)| crate::proxy::capture::Request {
            receipt,
            output: cassette.clone(),
            nonce,
            pid: child.0.as_ref().expect("ready child").id(),
        });
        Ok(Box::new(RunningLlmtape {
            child: child.0.take(),
            launch_cpu_affinity: request
                .cpu_affinity
                .as_ref()
                .map(crate::runtime::affinity::AffinityMask::cpus),
            builtin,
            url: format!("http://127.0.0.1:{port}/v1"),
            progress: (request.mode == Mode::Replay)
                .then(|| replay_cassette.with_extension("jsonl.progress.json")),
            mismatch_evidence: (request.mode == Mode::Replay)
                .then(|| scratch.path.join("mismatch.json")),
            retained_mismatch_evidence: None,
            ignored_mismatch_journal: (request.ignore_provider_mismatch
                || (builtin && request.mode == Mode::Replay))
                .then(|| scratch.path.join("ignored-mismatches.jsonl")),
            retained_mismatch_journal: None,
            retained_normalizer_suggestions: Vec::new(),
            replay_divergences: Vec::new(),
            ignore_provider_mismatch: request.ignore_provider_mismatch,
            ignore_provider_unconsumed: request.ignore_provider_unconsumed,
            normalization_evidence,
            cassette: cassette.clone(),
            mode: request.mode,
            cleanup_confirmed: false,
            capture_request,
            capture: None,
            _scratch: scratch,
            replay_receipt_dir: request.replay_receipt_dir.clone(),
            replay_success_receipt: None,
        }))
    }
}

/// Resolve the existing parent using filesystem semantics (including symlink/..)
/// once. The producer and receipt verifier receive this identical destination.
fn recording_destination(path: &Path) -> Result<PathBuf, Error> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| Error::Input("recording destination requires a filename".into()))?;
    std::fs::create_dir_all(parent).map_err(|error| {
        Error::Run(format!(
            "cannot create cassette directory {}: {error}",
            parent.display()
        ))
    })?;
    let destination = parent.canonicalize().map_err(crate::io_error)?.join(name);
    match std::fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(destination),
        Err(error) => Err(crate::io_error(error)),
        Ok(_) => Err(Error::Input(format!(
            "recording destination {} already exists; choose a new cassette instead of overwriting retained evidence",
            destination.display()
        ))),
    }
}

fn wait_for_ready(
    child: &mut StartingChild,
    ready_file: Option<&Path>,
    legacy_port: u16,
    timeout: Duration,
) -> Result<u16, Error> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let process = child.0.as_mut().expect("startup child is present");
        if let Some(status) = process
            .try_wait()
            .map_err(|error| Error::Run(format!("cannot inspect tape proxy: {error}")))?
        {
            // A failed owned child may have published a bounded actionable
            // startup error immediately before exiting.
            if let Some(path) = ready_file {
                let _ = read_ready_port(path, process.id())?;
            }
            return Err(Error::Run(format!(
                "ASB's tape proxy exited before becoming ready with {status}; verify Node.js and the cassette format"
            )));
        }
        let port = if let Some(path) = ready_file {
            read_ready_port(path, process.id())?
        } else {
            // Explicit legacy overrides retain their fixed-port protocol.
            // Their listener ownership is the override's responsibility.
            TcpStream::connect_timeout(
                &SocketAddr::from((Ipv4Addr::LOCALHOST, legacy_port)),
                Duration::from_millis(100),
            )
            .is_ok()
            .then_some(legacy_port)
        };
        if let Some(port) = port {
            if process
                .try_wait()
                .map_err(|error| Error::Run(format!("cannot inspect tape proxy: {error}")))?
                .is_some()
            {
                return Err(Error::Run(
                    "tape proxy exited during readiness publication; no agent was started".into(),
                ));
            }
            return Ok(port);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(Error::Run("ASB's tape proxy did not become ready within the startup deadline; verify Node.js and the cassette format".into()))
}

/// Accept only the private, bounded publication from the intended child.
fn read_ready_port(path: &Path, child_id: u32) -> Result<Option<u16>, Error> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Run(format!("cannot read tape readiness: {error}"))),
    };
    if !file.metadata().map_err(crate::io_error)?.is_file() {
        return Err(Error::Run("tape readiness is not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(1025)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::Run(format!("cannot read tape readiness: {error}")))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Run("tape proxy published malformed readiness".into()))?;
    if bytes.len() <= 1024
        && value["schema_version"] == 1
        && value["pid"] == child_id
        && value["error"]["kind"] == "normalizer_startup"
    {
        let reason = value["error"]["reason"].as_str().filter(|reason| {
            matches!(
                *reason,
                "timed out during initialization"
                    | "has invalid syntax"
                    | "could not be initialized"
                    | "worker failed"
            )
        });
        let profile = value["error"]["profile"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control));
        if let Some(reason) = reason {
            let subject = profile.map_or_else(
                || "Replay normalizer worker".to_owned(),
                |id| format!("Replay normalizer `{id}`"),
            );
            return Err(Error::Input(format!(
                "{subject} {reason}; check the selected project normalizer module and retry"
            )));
        }
        return Err(Error::Run(
            "tape proxy published invalid normalizer startup evidence".into(),
        ));
    }
    let port = value["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok());
    if bytes.len() > 1024
        || value["schema_version"] != 1
        || value["pid"] != child_id
        || value["host"] != "127.0.0.1"
        || port.is_none_or(|port| port == 0)
    {
        return Err(Error::Run(
            "tape proxy published invalid endpoint ownership; no agent was started".into(),
        ));
    }
    Ok(port)
}

impl ProxySession for RunningLlmtape {
    fn launch_cpu_affinity(&self) -> Option<&[u32]> {
        self.launch_cpu_affinity.as_deref()
    }
    fn output_files(&self) -> Vec<PathBuf> {
        let mut outputs = self
            .normalization_evidence
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        if self.mode == Mode::Record {
            outputs.push(self.cassette.clone());
        }
        outputs.extend(self.retained_mismatch_evidence.iter().cloned());
        outputs.extend(self.retained_mismatch_journal.iter().cloned());
        outputs.extend(self.retained_normalizer_suggestions.iter().cloned());
        outputs.extend(self.replay_success_receipt.iter().cloned());
        outputs
    }
    fn cleanup_confirmed(&self) -> bool {
        self.cleanup_confirmed
    }
    fn replay_divergences(&self) -> Vec<crate::proxy::ReplayDivergence> {
        self.replay_divergences.clone()
    }
    fn capture_evidence(&self) -> Option<crate::proxy::capture::CaptureEvidence> {
        self.capture.clone()
    }
    fn url(&self) -> &str {
        &self.url
    }

    fn finish(&mut self) -> Result<(), Error> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let stopped = stop_proxy(&mut child, self.builtin);
        self.cleanup_confirmed = stopped.is_ok();
        let normalization_retention = self._scratch.retain_normalization_evidence();
        // A valid receipt survives a later cleanup failure. Verify it even when
        // exit status cannot establish resource cleanup, and keep both facts.
        let captured = self
            .capture_request
            .take()
            .map(|request| request.read(NAME));
        let capture_error = match captured {
            Some(Ok(evidence)) => {
                // Incomplete captures have no completion receipt. Keep their
                // bounded private delivery diagnostic beside the recorder
                // receipt for inspection rather than deleting it on drop.
                self._scratch.retain |= !evidence.complete;
                self.capture = Some(evidence);
                None
            }
            Some(Err(error)) => Some(error),
            None => None,
        };
        if stopped.is_err() || capture_error.is_some() || normalization_retention.is_err() {
            self._scratch.retain = true;
        }
        stopped.map_err(|error| {
            let diagnostic = if self.builtin {
                read_shutdown_diagnostic(&self._scratch.path.join("shutdown.json"))
                    .map(|(phase, category)| {
                        format!("; last reported shutdown phase {phase}, category {category}")
                    })
                    .unwrap_or_else(|| "; shutdown phase unavailable".to_owned())
            } else {
                String::new()
            };
            Error::Run(format!(
                "could not stop proxy adapter: {error}{diagnostic}; retained recorder state at {}",
                self._scratch.path.display()
            ))
        })?;
        if let Some(error) = capture_error {
            return Err(Error::Run(format!(
                "{error}; retained recorder state at {}",
                self._scratch.path.display()
            )));
        }
        let retained_normalization = normalization_retention?;
        if self.normalization_evidence.is_some()
            && retained_normalization != self.normalization_evidence
        {
            return Err(Error::Run(
                "normalizer observations were not retained; inspect the private tape session"
                    .into(),
            ));
        }
        if self.mode == Mode::Replay {
            let progress = self
                .progress
                .as_ref()
                .ok_or_else(|| Error::Run("replay cassette progress path is missing".into()))?;
            let text = std::fs::read_to_string(progress).map_err(|error| Error::Run(format!(
                "replay did not produce cassette progress for {}; verify the tape proxy: {error}", self.cassette.display()
            )))?;
            let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
                Error::Run(format!("replay cassette progress is malformed: {error}"))
            })?;
            let consumed = value
                .get("consumed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let total = value
                .get("total")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let rejected = value
                .get("rejected")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let ignored = match value
                .get("ignored_mismatches")
                .and_then(|value| value.as_u64())
            {
                Some(count) => count,
                None if !self.ignore_provider_mismatch => 0,
                None => {
                    return Err(Error::Run(
                        "approximate replay did not produce valid mismatch accounting".into(),
                    ));
                }
            };
            let mut automatic_suggestions = Vec::new();
            if ignored > 0 {
                use std::io::{BufRead, Read};
                if (!self.ignore_provider_mismatch && !self.builtin) || ignored > consumed {
                    return Err(Error::Run(
                        "invalid approximate replay mismatch evidence".into(),
                    ));
                }
                // Journal is streamed one bounded record at a time. A replay
                // with many divergences cannot make memory or progress writes
                // grow quadratically with the number of requests.
                self._scratch.retain = true;
                let journal = self.ignored_mismatch_journal.as_deref().ok_or_else(|| {
                    Error::Run("ignored provider mismatch journal is missing".into())
                })?;
                let mut reader =
                    std::io::BufReader::new(std::fs::File::open(journal).map_err(crate::io_error)?);
                let mut count = 0u64;
                let mut previous_sequence = 0;
                loop {
                    let mut row = Vec::new();
                    let size = reader
                        .by_ref()
                        .take(65537)
                        .read_until(b'\n', &mut row)
                        .map_err(crate::io_error)?;
                    if size == 0 {
                        break;
                    }
                    if size > 65536 {
                        return Err(Error::Run(
                            "approximate replay mismatch journal record is oversized".into(),
                        ));
                    }
                    let event: serde_json::Value = serde_json::from_slice(&row).map_err(|_| {
                        Error::Run("invalid approximate replay mismatch journal".into())
                    })?;
                    let sequence = event["sequence"]
                        .as_u64()
                        .filter(|sequence| *sequence > previous_sequence && *sequence <= consumed)
                        .ok_or_else(|| {
                            Error::Run("invalid approximate replay mismatch sequence".into())
                        })?;
                    if event["ignored"] != true
                        || event["severity"] != "warning"
                        || event["kind"] != "provider_mismatch"
                    {
                        return Err(Error::Run(
                            "invalid approximate replay mismatch event".into(),
                        ));
                    }
                    if let Some(kind) = event["suggestion"].as_str() {
                        if !matches!(kind, "existing" | "temporary")
                            || event["normalizer"].as_str().is_none_or(|id| {
                                id.is_empty()
                                    || id.len() > 64
                                    || !id.bytes().all(|b| {
                                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
                                    })
                            })
                        {
                            return Err(Error::Run(
                                "invalid discovered normalizer identity".into(),
                            ));
                        }
                        let path = event["file"].as_str().map(Path::new).ok_or_else(|| {
                            Error::Run("discovered normalizer path is missing".into())
                        })?;
                        let name = path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or("");
                        let metadata = std::fs::symlink_metadata(path).map_err(crate::io_error)?;
                        if path.parent() != Some(self._scratch.suggestion_directory()?.as_path())
                            || !name.starts_with("suggested-normalizer-")
                            || !name.ends_with(".mjs")
                            || !metadata.is_file()
                            || metadata.len() > 65536
                        {
                            return Err(Error::Run(
                                "invalid discovered normalizer artifact".into(),
                            ));
                        }
                        automatic_suggestions.push((path.to_owned(), sequence));
                    } else if !self.ignore_provider_mismatch {
                        return Err(Error::Run(
                            "unapproved replay mismatch lacks normalizer evidence".into(),
                        ));
                    }
                    previous_sequence = sequence;
                    count = count.checked_add(1).ok_or_else(|| {
                        Error::Run("approximate replay mismatch count overflow".into())
                    })?;
                }
                if count != ignored {
                    return Err(Error::Run(
                        "approximate replay mismatch journal count differs from progress".into(),
                    ));
                }
                reader.get_ref().sync_all().map_err(crate::io_error)?;
                let path = self
                    .mismatch_evidence
                    .as_deref()
                    .filter(|path| path.is_file())
                    .ok_or_else(|| {
                        Error::Run("ignored provider mismatch evidence was not retained".into())
                    })?;
                let retained = self._scratch.retain_mismatch_evidence(path)?;
                let retained_journal = self._scratch.retain_mismatch_journal()?;
                let automatic = !automatic_suggestions.is_empty();
                let stats = value.get("normalizer_exploration");
                let progressed = stats
                    .and_then(|v| v.get("progressed"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let promoted = stats
                    .and_then(|v| v.get("promoted"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let failures = stats
                    .and_then(|v| v.get("failures"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let catalog_failures = stats
                    .and_then(|v| v.get("catalog_failures"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let progressed_sequences = stats
                    .and_then(|v| v.get("progressed_sequences"))
                    .and_then(|v| v.as_array())
                    .and_then(|entries| {
                        entries
                            .iter()
                            .map(|entry| entry.as_u64())
                            .collect::<Option<std::collections::BTreeSet<_>>>()
                    });
                if automatic
                    && (stats.is_none()
                        || progressed > automatic_suggestions.len() as u64
                        || promoted > progressed
                        || progressed_sequences.as_ref().is_none_or(|sequences| {
                            sequences.len() != progressed as usize
                                || sequences.iter().any(|sequence| {
                                    *sequence >= consumed
                                        || !automatic_suggestions
                                            .iter()
                                            .any(|(_, candidate)| candidate == sequence)
                                })
                        }))
                {
                    return Err(Error::Run("invalid normalizer exploration progress".into()));
                }
                self.retained_normalizer_suggestions
                    .extend(automatic_suggestions.iter().map(|(path, _)| path.clone()));
                let possible_fixes = automatic_suggestions
                    .iter()
                    .filter(|(_, sequence)| {
                        progressed_sequences
                            .as_ref()
                            .is_some_and(|set| set.contains(sequence))
                    })
                    .filter_map(|(path, _)| {
                        path.file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                self.replay_divergences.push(crate::proxy::ReplayDivergence {
                    kind: crate::runner::disposition::FailureKind::ProviderMismatch,
                    reason: format!("approximate replay served {ignored} recorded response(s) despite provider request mismatch; journal: {}; first mismatch evidence: {}{}", retained_journal.display(), retained.display(), if automatic { format!("; {progressed}/{} proposed normalizers reached a later response; possible replay fixes: {}; {promoted} saved for future exploration; {failures} store errors; {catalog_failures} candidate checks unavailable; proposed normalizers: {}", automatic_suggestions.len(), if possible_fixes.is_empty() { "none yet" } else { &possible_fixes }, self._scratch.suggestion_directory()?.display()) } else { String::new() }),
                });
                self.retained_mismatch_evidence = Some(retained);
                self.retained_mismatch_journal = Some(retained_journal);
                self._scratch.retain = false;
            }
            if rejected != 0 {
                let mismatch = replay_mismatch_context(&value)
                    .map(|context| format!("; first mismatch: {context}"))
                    .unwrap_or_default();
                let evidence = self
                    .retained_mismatch_evidence
                    .as_ref()
                    .map(|path| {
                        format!("; private mismatch evidence retained at {}", path.display())
                    })
                    .unwrap_or_else(|| {
                        self.mismatch_evidence
                            .as_deref()
                            .filter(|path| path.is_file())
                            .and_then(|path| self._scratch.retain_mismatch_evidence(path).ok())
                            .map(|path| {
                                format!(
                                    "; private mismatch evidence retained at {}",
                                    path.display()
                                )
                            })
                            .unwrap_or_default()
                    });
                let suggestions = if automatic_suggestions.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; proposed normalizers: {}; journal: {}",
                        self._scratch.suggestion_directory()?.display(),
                        self.retained_mismatch_journal
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    )
                };
                let discovery = value.get("normalizer_exploration").map(|stats| {
                    let failures = stats.get("catalog_failures").and_then(|v| v.as_u64()).unwrap_or(0);
                    let store_failures = stats.get("failures").and_then(|v| v.as_u64()).unwrap_or(0);
                    let limit = stats.get("limit_reached").and_then(|v| v.as_bool()).unwrap_or(false);
                    if failures > 0 || store_failures > 0 || limit { format!("; normalizer exploration: {failures} candidate checks unavailable, {store_failures} storage errors{}", if limit { ", exploration limit reached" } else { "" }) } else { String::new() }
                }).unwrap_or_default();
                return Err(Error::Run(format!(
                    "replay rejected {rejected} request(s) for {}{mismatch}{evidence}{suggestions}{discovery}; the normalized request or sequence differs from the recording",
                    self.cassette.display(),
                )));
            }
            if consumed != total {
                if self.ignore_provider_unconsumed && consumed < total {
                    self.replay_divergences.push(crate::proxy::ReplayDivergence {
                        kind: crate::runner::disposition::FailureKind::ProviderUnconsumed,
                        reason: format!("approximate replay consumed {consumed} of {total} recorded provider requests; {} request(s) remained unconsumed", total - consumed),
                    });
                } else {
                    return Err(Error::Run(format!(
                        "replay consumed {consumed} of {total} cassette requests for {}; refusing partial replay",
                        self.cassette.display()
                    )));
                }
            }
            let omitted = value
                .get("unrequested_optional_probes")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            if omitted > total {
                return Err(Error::Run(
                    "replay optional-probe count is malformed".into(),
                ));
            }
            if omitted > 0 {
                self._scratch.retain = true;
                eprintln!(
                    "Replay omitted {omitted} recorded optional capability probe(s); progress retained at {}",
                    progress.display()
                );
            }
            if self.builtin
                && !self.ignore_provider_mismatch
                && !self.ignore_provider_unconsumed
                && ignored == 0
                && consumed == total
            {
                self.replay_success_receipt = Some(
                    self._scratch
                        .retain_replay_success(&value, self.replay_receipt_dir.as_deref())?,
                );
            }
        }
        Ok(())
    }

    fn abort(&mut self) {
        if let Some(mut child) = self.child.take() {
            self.cleanup_confirmed = stop_proxy(&mut child, self.builtin).is_ok();
            self._scratch.retain |= !self.cleanup_confirmed;
        }
        if self._scratch.retain_normalization_evidence().is_err() {
            self._scratch.retain = true;
        }
        // A workload failure may abort the proxy before normal settlement can
        // report a replay mismatch. Preserve its private diagnostics so that
        // the first failure is not lost behind the workload error.
        if let Some(evidence) = self
            .mismatch_evidence
            .as_ref()
            .filter(|path| path.is_file())
            && self._scratch.retain_mismatch_evidence(evidence).is_err()
        {
            // Preserve the private directory if its diagnostic could not
            // be moved out; otherwise Drop would destroy the evidence.
            self._scratch.retain = true;
        }
    }
}

fn replay_mismatch_context(progress: &serde_json::Value) -> Option<String> {
    let mismatch = progress.get("first_mismatch")?.as_object()?;
    let sequence = mismatch.get("sequence")?.as_u64()?;
    let category = mismatch.get("category")?.as_str()?;
    let path = mismatch.get("path")?.as_str()?;
    let safe_category = matches!(
        category,
        "request"
            | "method"
            | "url"
            | "body"
            | "json_type"
            | "array_length"
            | "object_keys"
            | "json_value"
            | "body_size_limit"
            | "cassette_exhausted"
    );
    let safe_path = !path.is_empty()
        && path.len() <= 256
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'$' | b'.' | b'[' | b']' | b'<' | b'>' | b'_' | b'-')
        });
    if !(safe_category && safe_path) {
        return None;
    }
    let string_detail = mismatch
        .get("string_lengths")
        .and_then(serde_json::Value::as_object)
        .and_then(|lengths| {
            Some((
                lengths.get("expected")?.as_u64()?,
                lengths.get("actual")?.as_u64()?,
                mismatch.get("first_difference_offset")?.as_u64()?,
            ))
        })
        .filter(|(expected, actual, offset)| {
            *expected <= 16 * 1024 * 1024
                && *actual <= 16 * 1024 * 1024
                && *offset <= (*expected).min(*actual)
        })
        .map(|(expected, actual, offset)| {
            format!("; string lengths {expected}→{actual}, first differing byte {offset}")
        })
        .unwrap_or_default();
    let feature_detail = replay_string_feature_context(mismatch).unwrap_or_default();
    Some(format!(
        "request {sequence}, {category} at {path}{string_detail}{feature_detail}"
    ))
}

fn replay_string_feature_context(
    mismatch: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    let features = mismatch.get("string_features")?.as_object()?;
    let expected = features.get("expected")?.as_object()?;
    let actual = features.get("actual")?.as_object()?;
    let lines = |value: &serde_json::Map<String, serde_json::Value>| {
        value
            .get("lines")?
            .as_u64()
            .filter(|lines| *lines <= 65_536)
    };
    let flags = [
        ("has_agents_guidance", "AGENTS guidance"),
        ("has_parent_path", "parent paths"),
        ("has_workspace_path", "workspace paths"),
        ("has_additional_input", "additional-input marker"),
    ];
    let changed = flags
        .iter()
        .filter_map(|(key, label)| {
            let expected = expected.get(*key)?.as_bool()?;
            let actual = actual.get(*key)?.as_bool()?;
            (expected != actual && actual).then_some(*label)
        })
        .collect::<Vec<_>>();
    let line_detail = match (lines(expected), lines(actual)) {
        (Some(expected), Some(actual)) if expected != actual => {
            format!("; lines {expected}→{actual}")
        }
        _ => String::new(),
    };
    (!line_detail.is_empty() || !changed.is_empty()).then(|| {
        format!(
            "{line_detail}{}",
            if changed.is_empty() {
                String::new()
            } else {
                format!("; replay adds {}", changed.join(", "))
            }
        )
    })
}

fn stop_proxy(child: &mut Child, builtin: bool) -> std::io::Result<()> {
    let grace = if builtin {
        BUILTIN_SHUTDOWN_GRACE
    } else {
        OVERRIDE_SHUTDOWN_GRACE
    };
    stop_proxy_with_grace(child, builtin, grace)
}

fn stop_proxy_with_grace(child: &mut Child, builtin: bool, grace: Duration) -> std::io::Result<()> {
    let forced = crate::project::stop_network_child(child, grace)?;
    let status = child.try_wait()?;
    // The built-in proxy handles TERM and exits successfully only after its
    // shutdown completes. An error exit or forced kill cannot confirm cleanup,
    // even when the proxy was running when shutdown was requested.
    if builtin && (forced || !status.is_some_and(|status| status.success())) {
        return Err(std::io::Error::other(if forced {
            "embedded tape proxy required forced termination; owned subprocess cleanup is unconfirmed"
        } else {
            "embedded tape proxy exited unsuccessfully; owned subprocess cleanup is unconfirmed"
        }));
    }
    Ok(())
}

fn read_shutdown_diagnostic(path: &Path) -> Option<(&'static str, &'static str)> {
    (1..=4).rev().find_map(|sequence| {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".{sequence}"));
        read_shutdown_diagnostic_record(Path::new(&name))
    })
}

fn read_shutdown_diagnostic_record(path: &Path) -> Option<(&'static str, &'static str)> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return None;
    }
    file.take(1025).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let object = value.as_object()?;
    if object.len() != 3 || value["schema_version"] != 1 {
        return None;
    }
    let phase = match value["phase"].as_str()? {
        "drain" => "drain",
        "finalize" => "finalize",
        "normalizers" => "normalizers",
        "complete" => "complete",
        "payload-sync" => "payload-sync",
        "output-close" => "output-close",
        "receipt-open" => "receipt-open",
        "receipt-write" => "receipt-write",
        "receipt-sync" => "receipt-sync",
        "receipt-close" => "receipt-close",
        "receipt-link" => "receipt-link",
        "receipt-cleanup" => "receipt-cleanup",
        "published" => "published",
        _ => return None,
    };
    let category = match value["category"].as_str()? {
        "in-progress" => "in-progress",
        "none" => "none",
        "other" => "other",
        "EACCES" => "EACCES",
        "EPERM" => "EPERM",
        "ENOSPC" => "ENOSPC",
        "EDQUOT" => "EDQUOT",
        "EIO" => "EIO",
        "EROFS" => "EROFS",
        "EEXIST" => "EEXIST",
        "ENOENT" => "ENOENT",
        "EMFILE" => "EMFILE",
        "ENFILE" => "ENFILE",
        _ => return None,
    };
    Some((phase, category))
}

impl Drop for RunningLlmtape {
    fn drop(&mut self) {
        self.abort();
    }
}

/// A tape proxy command. The default proxy is compiled into ASB and materialized
/// inside the private session scratch; no npm package or catalog installation is involved.
enum ProxyExecutable {
    Builtin(PathBuf),
    Override(String),
}

impl ProxyExecutable {
    fn command(&self, invocation_dir: &Path) -> Result<Command, Error> {
        match self {
            Self::Builtin(script) => {
                let node = builtin_node(invocation_dir).unwrap_or_else(|| PathBuf::from("node"));
                let mut command = Command::new(node);
                command.arg(script);
                Ok(command)
            }
            Self::Override(executable) => Ok(Command::new(executable)),
        }
    }
}

/// Resolve an explicitly supplied proxy or materialize ASB's built-in proxy.
/// ASB deliberately does not look up an unqualified host `llmtape` command.
fn resolve_executable(directory: &Path, invocation_dir: &Path) -> Result<ProxyExecutable, Error> {
    if let Some(override_path) = configured_override(invocation_dir) {
        return Ok(ProxyExecutable::Override(override_path));
    }
    let script = directory.join(".asb-tape-proxy.mjs");
    std::fs::write(directory.join("network-fetch.mjs"), NETWORK_FETCH)
        .map_err(|error| Error::Run(format!("cannot materialize tape network client: {error}")))?;
    std::fs::write(directory.join("capture-session.mjs"), CAPTURE_SESSION).map_err(|error| {
        Error::Run(format!(
            "cannot materialize tape capture component: {error}"
        ))
    })?;
    std::fs::write(directory.join("tape-normalization.mjs"), TAPE_NORMALIZATION)
        .map_err(|error| Error::Run(format!("cannot materialize tape normalization: {error}")))?;
    std::fs::write(directory.join("request-tracing.mjs"), REQUEST_TRACING).map_err(|error| {
        Error::Run(format!(
            "cannot materialize tape request observation: {error}"
        ))
    })?;
    for (name, source) in [
        (
            "legacy-workload-normalizers.mjs",
            LEGACY_WORKLOAD_NORMALIZERS,
        ),
        ("tool-result-normalization.mjs", TOOL_RESULT_NORMALIZATION),
        ("normalizer-supervisor.mjs", NORMALIZER_SUPERVISOR),
        ("normalizer-worker.mjs", NORMALIZER_WORKER),
        (
            "replay-normalizer-discovery.mjs",
            REPLAY_NORMALIZER_DISCOVERY,
        ),
        ("replay-discovery-store.mjs", REPLAY_DISCOVERY_STORE),
    ] {
        std::fs::write(directory.join(name), source).map_err(|error| {
            Error::Run(format!("cannot materialize tape component {name}: {error}"))
        })?;
    }
    std::fs::write(&script, BUILTIN_PROXY).map_err(|error| {
        Error::Run(format!(
            "cannot materialize ASB's built-in tape proxy at {}: {error}",
            script.display()
        ))
    })?;
    Ok(ProxyExecutable::Builtin(script))
}

fn configured_override(invocation_dir: &Path) -> Option<String> {
    std::env::var("ASB_LLM_TAPE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            let path = Path::new(&value);
            if path.components().count() > 1 && !path.is_absolute() {
                invocation_dir.join(path).to_string_lossy().into_owned()
            } else {
                value
            }
        })
}

fn execution_input_files(invocation_dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let override_path = configured_override(invocation_dir);
    execution_input_files_for(override_path.as_deref(), invocation_dir)
}

fn execution_input_files_for(
    override_path: Option<&str>,
    invocation_dir: &Path,
) -> Result<Vec<PathBuf>, Error> {
    // The built-in scripts are already bound by ASB's executable identity.
    // Keep the actual command's host runtime or explicit override separately.
    let path = if let Some(override_path) = override_path {
        crate::tools::host_executable(Path::new(override_path)).ok_or_else(|| {
            Error::Input("selected tape proxy executable is unavailable for input binding".into())
        })?
    } else {
        required_builtin_node(invocation_dir)?
    };
    Ok(vec![path])
}

fn builtin_node(invocation_dir: &Path) -> Option<PathBuf> {
    if let Ok((root, project)) = crate::project::require_initialized(invocation_dir)
        && let Some(node) = crate::tools::resolve("node", &root, &project.tools_dir)
    {
        return Some(PathBuf::from(node));
    }
    crate::tools::host_executable(Path::new("node"))
}

fn required_builtin_node(invocation_dir: &Path) -> Result<PathBuf, Error> {
    builtin_node(invocation_dir).ok_or_else(|| {
        Error::Input(
            "built-in tape proxy needs Node.js; run `asb tool install node` in this project or install Node.js on PATH".into(),
        )
    })
}

// Created exclusively, so teardown only removes files owned by this session.
struct Scratch {
    path: PathBuf,
    retain: bool,
}

fn prepare_receipt_directory(directory: &Path) -> Result<(), Error> {
    if let Ok(metadata) = std::fs::symlink_metadata(directory)
        && !metadata.is_dir()
    {
        return Err(Error::Run(
            "replay receipt directory must be a directory".into(),
        ));
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory).map_err(crate::io_error)
}

impl Scratch {
    /// Retain only validated counters, never requests, responses or paths.
    fn retain_replay_success(
        &self,
        progress: &serde_json::Value,
        directory: Option<&Path>,
    ) -> Result<PathBuf, Error> {
        use std::io::Write;
        let counter = |name| {
            progress[name]
                .as_u64()
                .ok_or_else(|| Error::Run(format!("replay success receipt has invalid {name}")))
        };
        let consumed = counter("consumed")?;
        let total = counter("total")?;
        let rejected = counter("rejected")?;
        let ignored = counter("ignored_mismatches")?;
        let omitted = counter("unrequested_optional_probes")?;
        if progress["schema_version"] != 2
            || consumed != total
            || rejected != 0
            || ignored != 0
            || omitted > total
        {
            return Err(Error::Run(
                "replay success receipt has inconsistent counters".into(),
            ));
        }
        let name = self
            .path
            .file_name()
            .ok_or_else(|| Error::Run("cannot derive replay success receipt name".into()))?;
        let directory =
            directory.unwrap_or_else(|| self.path.parent().unwrap_or_else(|| Path::new(".")));
        prepare_receipt_directory(directory)?;
        let destination = directory.join(format!("{}.replay-success.json", name.to_string_lossy()));
        // This is a separate best-effort snapshot: failure never affects the
        // replay receipt, and a crash or later write failure leaves an unknown tail.
        let network_snapshot =
            std::fs::read(self.path.join("cassette.jsonl.network-observation.json"))
                .ok()
                .filter(|bytes| bytes.len() <= 4096)
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        let network = network_snapshot
            .as_ref()
            .and_then(|value| {
                if value.get("schema_version")?.as_u64()? != 1 {
                    return None;
                }
                let requests = value.get("requests")?.as_u64()?;
                let upstream = value.get("upstream_fetch_attempts")?.as_u64()?;
                let saturated = value.get("saturated")?.as_bool()?;
                let snapshot = value.get("snapshot_unix_ms")?.as_u64()?;
                if requests > 9_007_199_254_740_991 || upstream > 9_007_199_254_740_991 {
                    return None;
                }
                Some(serde_json::json!({
                    "status": "partial",
                    "scope": "embedded-llmtape-proxy-application-path-only",
                    "requests": requests,
                    "upstream_fetch_attempts": upstream,
                    "counter_saturated": saturated,
                    "snapshot_unix_ms": snapshot,
                    "tail_after_snapshot": "unknown",
                    "proxy_descendants_and_kernel_activity": "unobserved",
                    "external_proxy_and_provider": "unobserved",
                    "offline_proof": false,
                }))
            })
            .unwrap_or_else(|| {
                serde_json::json!({
                    "status":"unavailable",
                    "scope":"embedded-llmtape-proxy-application-path-only",
                    "requests":null,"upstream_fetch_attempts":null,
                    "proxy_descendants_and_kernel_activity":"unobserved",
                    "external_proxy_and_provider":"unobserved","offline_proof":false,
                })
            });
        let receipt = serde_json::json!({
            "schema_version": 1,
            "kind": "provider-replay-consumption",
            "consumed": consumed,
            "total": total,
            "rejected": rejected,
            "ignored_mismatches": ignored,
            "unrequested_optional_probes": omitted,
            "network_observation": network,
        });
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let temporary = Scratch::create(directory)?;
        let temporary_file = temporary.path.join("replay-success.json");
        let mut file = options.open(&temporary_file).map_err(|error| {
            Error::Run(format!(
                "cannot create replay success receipt {}: {error}",
                destination.display()
            ))
        })?;
        serde_json::to_writer(&mut file, &receipt).map_err(|error| {
            Error::Run(format!(
                "cannot write replay success receipt {}: {error}",
                destination.display()
            ))
        })?;
        file.write_all(b"\n")
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                Error::Run(format!(
                    "cannot finish replay success receipt {}: {error}",
                    destination.display()
                ))
            })?;
        std::fs::hard_link(&temporary_file, &destination).map_err(|error| {
            Error::Run(format!(
                "cannot publish replay success receipt {}: {error}",
                destination.display()
            ))
        })?;
        Ok(destination)
    }

    fn suggestion_directory(&self) -> Result<PathBuf, Error> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| Error::Run("cannot derive normalizer suggestion directory".into()))?;
        Ok(self
            .path
            .with_file_name(format!("{}.normalizers", name.to_string_lossy())))
    }

    fn normalization_destination(&self) -> Result<PathBuf, Error> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| Error::Run("cannot derive normalization evidence name".into()))?;
        Ok(self
            .path
            .with_file_name(format!("{}.normalization.json", name.to_string_lossy())))
    }

    /// Preserve content-free profile observations next to the owning private
    /// session directory, independently of optional measurement collectors.
    fn retain_normalization_evidence(&mut self) -> Result<Option<PathBuf>, Error> {
        let evidence = self.path.join("normalization.json");
        if !evidence.exists() {
            return Ok(None);
        }
        let destination = self.normalization_destination()?;
        std::fs::hard_link(&evidence, &destination).map_err(|error| {
            Error::Run(format!(
                "cannot retain normalization evidence at {}: {error}",
                destination.display()
            ))
        })?;
        std::fs::remove_file(&evidence).map_err(|error| {
            Error::Run(format!(
                "cannot finish retaining normalization evidence at {}: {error}",
                destination.display()
            ))
        })?;
        Ok(Some(destination))
    }

    fn create(parent: &Path) -> Result<Self, Error> {
        for _ in 0..100 {
            let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".asb-tape-{}-{id}", std::process::id()));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => {
                    return Ok(Self {
                        path,
                        retain: false,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    let help = if error.kind() == std::io::ErrorKind::PermissionDenied {
                        format!(
                            " Check parent-directory access; if you own the directory, run `chmod u+rwx -- {}` and retry.",
                            shell_quote(parent)
                        )
                    } else {
                        String::new()
                    };
                    return Err(Error::Run(format!(
                        "cannot create a tape session directory in {}: {error}.{help}",
                        parent.display()
                    )));
                }
            }
        }
        Err(Error::Run(
            "cannot allocate a unique tape session directory".into(),
        ))
    }

    fn retain_mismatch_journal(&mut self) -> Result<PathBuf, Error> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| Error::Run("cannot derive replay mismatch journal name".into()))?;
        let destination = self.path.with_file_name(format!(
            "{}.ignored-mismatches.jsonl",
            name.to_string_lossy()
        ));
        let source = self.path.join("ignored-mismatches.jsonl");
        std::fs::hard_link(&source, &destination).map_err(|error| {
            Error::Run(format!("cannot retain replay mismatch journal: {error}"))
        })?;
        std::fs::remove_file(source).map_err(crate::io_error)?;
        Ok(destination)
    }

    fn retain_mismatch_evidence(&mut self, evidence: &Path) -> Result<PathBuf, Error> {
        let name = self.path.file_name().ok_or_else(|| {
            Error::Run("cannot derive private replay mismatch evidence name".into())
        })?;
        let destination = self
            .path
            .with_file_name(format!("{}.mismatch.json", name.to_string_lossy()));
        std::fs::rename(evidence, &destination).map_err(|error| {
            Error::Run(format!(
                "cannot retain private replay mismatch evidence at {}: {error}",
                destination.display()
            ))
        })?;
        Ok(destination)
    }
}

// File::try_clone creates a close-on-exec descriptor. Clear that flag only
// in the child after fork, avoiding a window where another concurrent launch
// could inherit this private observer capability.
fn inherit_observer_in_child(command: &mut Command, observer: &std::fs::File) {
    use std::os::unix::process::CommandExt;
    let fd = observer.as_raw_fd();
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.retain {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn free_port() -> Result<u16, Error> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .map_err(|error| Error::Run(format!("cannot reserve a local llmtape port: {error}")))?
        .map_err(|error| Error::Run(format!("cannot inspect local llmtape port: {error}")))
}

#[cfg(all(test, unix))]
#[path = "../../../tests/unit/llmtape_boundaries.rs"]
mod boundary_tests;

#[cfg(test)]
mod tests {
    use super::{
        ProxyExecutable, StartingChild, read_ready_port, resolve_executable, wait_for_ready,
    };
    use crate::proxy::parse_chain;
    use crate::tape::{Mode, Session};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[cfg(unix)]
    #[allow(unsafe_code)]
    #[test]
    fn builtin_observer_survives_exec_without_changing_parent_descriptor() {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::net::UnixStream;
        let (mut reader, writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let file =
            unsafe { std::fs::File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(writer)) };
        let file = file.try_clone().unwrap();
        let fd = file.as_raw_fd();
        // The runtime may reuse a closed descriptor number for its own files.
        // Check its identity before treating a successful write as inheritance.
        let metadata = file.metadata().unwrap();
        let script = format!(
            "const f=require('node:fs'), s=f.fstatSync({fd}); if(s.dev!=={} || s.ino!=={}) process.exit(1); f.writeSync({fd}, 'observed')",
            metadata.dev(),
            metadata.ino()
        );
        let status = std::process::Command::new("node")
            .args(["-e", &script])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "the cloned descriptor must start close-on-exec"
        );
        let mut child = std::process::Command::new("node");
        child.args(["-e", &script]);
        super::inherit_observer_in_child(&mut child, &file);
        assert!(child.status().unwrap().success());
        let mut message = [0; 8];
        reader.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"observed");
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[cfg(unix)]
    #[test]
    fn builtin_proxy_emits_request_observations_after_exec() {
        use std::os::unix::net::UnixStream;
        let root = test_root();
        let cassette = cassette(&root);
        let (mut reader, writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let report = root.join("request-report.json");
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: None,
                cpu_affinity: None,
                strip_proxy_v1: false,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                workspace: &root,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: Some(std::fs::File::from(std::os::fd::OwnedFd::from(writer))),
                perfetto_trace_id: Some("test-trace".into()),
                perfetto_report: Some(report.clone()),
            },
        )
        .unwrap();
        assert!(request(&session, r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#).contains("200 OK"));
        session.stop().unwrap();
        let mut events = String::new();
        reader.read_to_string(&mut events).unwrap();
        assert!(events.contains("begin llm_request 1\n"));
        assert!(events.contains("end llm_request 1\n"));
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        assert_eq!(value["begun"], 1);
        assert_eq!(value["ended"], 1);
        assert_eq!(value["complete"], true);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_recording_settings_preserve_invocation_context() {
        use crate::proxy::ProxyAdapter;
        let request = crate::proxy::RecordingRequest {
            replay_receipt_dir: None,
            cpu_affinity: None,
            strip_proxy_v1: false,
            ignore_provider_mismatch: false,
            ignore_provider_unconsumed: false,
            recorder: None,
            mode: Mode::Replay,
            cassette: std::path::Path::new("fixture.jsonl"),
            respect_record_timings: true,
            workspace: std::path::Path::new("/fixture/workspace"),
            invocation_dir: std::path::Path::new("/fixture/nested"),
            discovery_workload: None,
            discovery_task: None,
            wire_extension: None,
            normalization_scripts: Vec::new(),
            custom_normalization: None,
            perfetto_observer: None,
            perfetto_trace_id: None,
            perfetto_report: None,
        };
        let settings = super::ADAPTER.recording_settings(&request).unwrap();
        let settings = settings.downcast_ref::<super::Settings>().unwrap();
        assert_eq!(settings.invocation_dir, request.invocation_dir);
        assert_eq!(settings.workspace, request.workspace);
        assert_eq!(settings.cassette, request.cassette);
    }

    #[test]
    fn abnormal_builtin_exit_cannot_confirm_proxy_cleanup() {
        use crate::proxy::ProxySession;
        let root = test_root();
        for code in [0, 2] {
            let mut child = std::process::Command::new("node")
                .args(["-e", &format!("process.exit({code})")])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            let mut session = super::RunningLlmtape {
                replay_receipt_dir: None,
                replay_success_receipt: None,
                launch_cpu_affinity: None,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                replay_divergences: Vec::new(),
                retained_mismatch_evidence: None,
                ignored_mismatch_journal: None,
                retained_mismatch_journal: None,
                retained_normalizer_suggestions: Vec::new(),
                child: Some(child),
                builtin: true,
                url: String::new(),
                progress: None,
                mismatch_evidence: None,
                normalization_evidence: None,
                cassette: root.join("tape"),
                mode: Mode::Record,
                cleanup_confirmed: false,
                capture_request: None,
                capture: None,
                _scratch: super::Scratch::create(&root).unwrap(),
            };
            assert_eq!(session.finish().is_ok(), code == 0);
            assert_eq!(session.cleanup_confirmed(), code == 0);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn builtin_shutdown_failure_cannot_confirm_proxy_cleanup() {
        use std::io::BufRead;
        use std::process::Stdio;
        for (handler, expected) in [
            ("process.exit(0)", true),
            ("process.exit(2)", false),
            ("", false),
        ] {
            let script = format!(
                "process.on('SIGTERM', () => {{{handler}}}); console.log('ready'); setInterval(() => {{}}, 1000);"
            );
            let mut child = std::process::Command::new("node")
                .args(["-e", &script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "ready");
            assert_eq!(
                super::stop_proxy_with_grace(&mut child, true, std::time::Duration::from_secs(2))
                    .is_ok(),
                expected
            );
        }
    }

    #[test]
    fn builtin_shutdown_allows_slow_finalization_but_rejects_timeout() {
        use std::io::BufRead;
        use std::process::Stdio;
        for (delay, grace, expected) in [(2200, 4000, true), (600, 100, false)] {
            let script = format!(
                "process.on('SIGTERM', () => setTimeout(() => process.exit(0), {delay})); console.log('ready'); setInterval(() => {{}}, 1000);"
            );
            let mut child = std::process::Command::new("node")
                .args(["-e", &script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "ready");
            assert_eq!(
                super::stop_proxy_with_grace(
                    &mut child,
                    true,
                    std::time::Duration::from_millis(grace)
                )
                .is_ok(),
                expected
            );
        }
    }

    #[test]
    fn shutdown_diagnostic_accepts_only_bounded_known_values() {
        let root = test_root();
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("shutdown.json");
        let record = root.join("shutdown.json.1");
        for (text, expected) in [
            (
                r#"{"schema_version":1,"phase":"receipt-sync","category":"EIO"}"#,
                Some(("receipt-sync", "EIO")),
            ),
            (
                r#"{"schema_version":1,"phase":"secret","category":"EIO"}"#,
                None,
            ),
            (
                r#"{"schema_version":1,"phase":"finalize","category":"secret"}"#,
                None,
            ),
            (
                r#"{"schema_version":1,"phase":"finalize","category":"other","extra":"secret"}"#,
                None,
            ),
        ] {
            std::fs::write(&record, text).unwrap();
            assert_eq!(super::read_shutdown_diagnostic(&path), expected);
        }
        std::fs::write(&record, vec![b'x'; 1025]).unwrap();
        assert_eq!(super::read_shutdown_diagnostic(&path), None);
        #[cfg(unix)]
        {
            let link = root.join("shutdown.json.4");
            std::os::unix::fs::symlink(&record, &link).unwrap();
            assert_eq!(super::read_shutdown_diagnostic(&path), None);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn builtin_shutdown_reports_exited_and_forced_separately() {
        use std::io::BufRead;
        use std::process::Stdio;
        for (handler, expected) in [
            ("process.exit(2)", "exited unsuccessfully"),
            ("{}", "required forced termination"),
        ] {
            let script = format!(
                "process.on('SIGTERM', () => {handler}); console.log('ready'); setInterval(() => {{}}, 1000);"
            );
            let mut child = std::process::Command::new("node")
                .args(["-e", &script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "ready");
            let error = super::stop_proxy_with_grace(
                &mut child,
                true,
                std::time::Duration::from_millis(100),
            )
            .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn aborted_replay_preserves_private_mismatch_only_when_present() {
        use crate::proxy::ProxySession;
        let root = test_root();
        for mismatch in [false, true] {
            let scratch = super::Scratch::create(&root).unwrap();
            let scratch_path = scratch.path.clone();
            let evidence = scratch_path.join("mismatch.json");
            if mismatch {
                std::fs::write(&evidence, "{}").unwrap();
            }
            let mut session = super::RunningLlmtape {
                replay_receipt_dir: None,
                replay_success_receipt: None,
                launch_cpu_affinity: None,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                replay_divergences: Vec::new(),
                retained_mismatch_evidence: None,
                ignored_mismatch_journal: None,
                retained_mismatch_journal: None,
                retained_normalizer_suggestions: Vec::new(),
                child: None,
                builtin: true,
                url: String::new(),
                progress: None,
                mismatch_evidence: Some(evidence),
                normalization_evidence: None,
                cassette: root.join("tape"),
                mode: Mode::Replay,
                cleanup_confirmed: true,
                capture_request: None,
                capture: None,
                _scratch: scratch,
            };
            session.abort();
            drop(session);
            let retained = scratch_path.with_file_name(format!(
                "{}.mismatch.json",
                scratch_path.file_name().unwrap().to_string_lossy()
            ));
            assert!(!scratch_path.exists());
            assert_eq!(retained.exists(), mismatch);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn builtin_startup_rejects_foreign_listener_and_reaps_unready_child() {
        let root = test_root();
        let foreign = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = foreign.local_addr().unwrap();
        assert!(TcpStream::connect(address).is_ok());
        let process = std::process::Command::new("node")
            .args(["-e", "setInterval(()=>{},1000)"])
            .spawn()
            .unwrap();
        let pid = process.id();
        let mut child = StartingChild(Some(process));
        let result = wait_for_ready(
            &mut child,
            Some(&root.join("absent.json")),
            address.port(),
            std::time::Duration::from_millis(150),
        );
        assert!(
            result.is_err(),
            "foreign listener must never supply readiness"
        );
        assert!(child.0.as_mut().unwrap().try_wait().unwrap().is_none());
        drop(child);
        #[cfg(target_os = "linux")]
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn builtin_publishes_private_receipt_for_its_served_port() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let ready = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("ready.json"))
            .find(|path| path.is_file())
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
        assert_eq!(
            session.url(),
            format!("http://127.0.0.1:{}/v1", value["port"])
        );
        assert!(value["pid"].as_u64().unwrap() > 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&ready).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(request(&session, r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#).contains("200 OK"));
        session.stop().unwrap();
        assert!(!ready.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builtin_proxy_applies_affinity_before_readiness() {
        let root = test_root();
        let cassette = cassette(&root);
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let allowed = status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
            .unwrap()
            .trim();
        let pool = crate::runtime::cpu_pool::CpuPool::parse(allowed, 1).unwrap();
        let cpu = pool.allocate(1).unwrap()[0][0];
        let affinity = crate::runtime::affinity::AffinityMask::new(&[cpu]).unwrap();
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: None,
                cpu_affinity: Some(&affinity),
                strip_proxy_v1: false,
                workspace: &root,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        assert_eq!(session.launch_cpu_affinities(), vec![Some(vec![cpu])]);
        let ready = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("ready.json"))
            .find(|path| path.is_file())
            .unwrap();
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(ready).unwrap()).unwrap();
        let pid = receipt["pid"].as_u64().unwrap();
        let child_status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let actual = child_status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
            .unwrap()
            .trim();
        assert_eq!(actual, cpu.to_string());
        assert!(request(&session, r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builtin_proxy_does_not_start_if_affinity_cannot_be_applied() {
        let root = test_root();
        let cassette = cassette(&root);
        let present = std::fs::read_to_string("/sys/devices/system/cpu/present").unwrap();
        let pool = crate::runtime::cpu_pool::CpuPool::parse(present.trim(), 1).unwrap();
        let present: std::collections::BTreeSet<_> = pool
            .allocate(pool.capacity())
            .unwrap()
            .into_iter()
            .flatten()
            .collect();
        let unavailable = (0..=1_048_575)
            .rev()
            .find(|cpu| !present.contains(cpu))
            .unwrap();
        let affinity = crate::runtime::affinity::AffinityMask::new(&[unavailable]).unwrap();
        let result = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: None,
                cpu_affinity: Some(&affinity),
                strip_proxy_v1: false,
                workspace: &root,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        );
        assert!(result.is_err());
        assert!(
            !std::fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.path().join("ready.json").exists())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unrelated_listener_cannot_supply_builtin_readiness() {
        let root = test_root();
        let ready = root.join("ready.json");
        let unrelated = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = unrelated.local_addr().unwrap();
        assert!(TcpStream::connect(address).is_ok());
        assert_eq!(read_ready_port(&ready, 42).unwrap(), None);
        for invalid in [
            serde_json::json!({"schema_version":1,"pid":43,"host":"127.0.0.1","port":address.port()}),
            serde_json::json!({"schema_version":1,"pid":42,"host":"0.0.0.0","port":address.port()}),
            serde_json::json!({"schema_version":1,"pid":42,"host":"127.0.0.1","port":0}),
            serde_json::json!({"schema_version":1,"pid":42,"host":"127.0.0.1","port":65536}),
            serde_json::json!({"schema_version":2,"pid":42,"host":"127.0.0.1","port":address.port()}),
        ] {
            std::fs::write(&ready, invalid.to_string()).unwrap();
            assert!(read_ready_port(&ready, 42).is_err());
        }
        let valid = serde_json::json!({"schema_version":1,"pid":42,"host":"127.0.0.1","port":address.port()}).to_string();
        std::fs::write(&ready, &valid).unwrap();
        assert_eq!(read_ready_port(&ready, 42).unwrap(), Some(address.port()));
        std::fs::write(&ready, format!("{valid}{}", " ".repeat(1025))).unwrap();
        assert!(read_ready_port(&ready, 42).is_err());
        std::fs::write(&ready, b"not json").unwrap();
        assert!(read_ready_port(&ready, 42).is_err());
        let startup = serde_json::json!({"schema_version":1,"pid":42,"error":{"kind":"normalizer_startup","profile":"fixture", "reason":"has invalid syntax"}});
        std::fs::write(&ready, startup.to_string()).unwrap();
        let error = read_ready_port(&ready, 42).unwrap_err().to_string();
        assert!(error.contains("fixture") && error.contains("invalid syntax"));
        let foreign = read_ready_port(&ready, 43).unwrap_err().to_string();
        assert!(
            !foreign.contains("fixture"),
            "foreign startup evidence must not be trusted"
        );
        let bad_reason = serde_json::json!({"schema_version":1,"pid":42,"error":{"kind":"normalizer_startup","profile":"fixture", "reason":"private exception"}});
        std::fs::write(&ready, bad_reason.to_string()).unwrap();
        assert!(
            !read_ready_port(&ready, 42)
                .unwrap_err()
                .to_string()
                .contains("private exception")
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    #[test]
    fn declared_override_input_is_not_launched_or_materialized_and_keeps_its_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = test_root();
        let program = root.join("proxy");
        let marker = root.join("must-not-run");
        std::fs::write(&program, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.join("selected-proxy");
        symlink(&program, &link).unwrap();
        let files = super::execution_input_files_for(link.to_str(), Path::new(".")).unwrap();
        assert_eq!(files.as_slice(), std::slice::from_ref(&link));
        assert!(!marker.exists());
        assert!(!root.join(".asb-tape-proxy.mjs").exists());
        std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(super::execution_input_files_for(link.to_str(), Path::new(".")).is_err());
        assert!(!marker.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn built_in_proxy_seals_the_project_local_node_runtime() {
        use std::os::unix::fs::PermissionsExt;
        let root = test_root();
        std::fs::create_dir_all(root.join(".asb")).unwrap();
        std::fs::write(
            root.join(".asb/project.toml"),
            "tools_dir='tools'\nworkloads_dir='workloads'\nworkspace_dir='workspace'\n",
        )
        .unwrap();
        let node = root.join("tools/node/bin/node");
        std::fs::create_dir_all(node.parent().unwrap()).unwrap();
        std::fs::write(&node, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o700)).unwrap();

        let files = super::execution_input_files(&root).unwrap();
        assert_eq!(
            files.as_slice(),
            std::slice::from_ref(&node.canonicalize().unwrap())
        );
        let command = super::ProxyExecutable::Builtin(root.join("proxy.mjs"))
            .command(&root)
            .unwrap();
        assert_eq!(
            command.get_program(),
            node.canonicalize().unwrap().as_os_str()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    fn test_root() -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("asb-tape-session-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn cassette(root: &Path) -> std::path::PathBuf {
        let path = root.join("record.jsonl");
        let body = r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#;
        let line = serde_json::json!({"request":{"method":"POST","url":"/v1/chat/completions","body":body},"response":{"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}});
        std::fs::write(&path, format!("{line}\n")).unwrap();
        path
    }

    fn request(session: &Session, body: &str) -> String {
        request_to(session, "/v1/chat/completions", body)
    }

    fn request_to(session: &Session, path: &str, body: &str) -> String {
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write!(socket, "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    }

    fn replay_success_receipts(root: &Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with(".replay-success.json")
            })
            .collect()
    }

    #[test]
    fn replay_success_receipt_is_private_and_contains_only_validated_counts() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let body = r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, body).contains("200 OK"));
        session.stop().unwrap();
        let receipts = replay_success_receipts(&root);
        assert_eq!(receipts.len(), 1);
        let bytes = std::fs::read(&receipts[0]).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({
                "schema_version":1,"kind":"provider-replay-consumption","consumed":1,"total":1,
                "rejected":0,"ignored_mismatches":0,"unrequested_optional_probes":0,
                "network_observation":{
                    "status":"partial","scope":"embedded-llmtape-proxy-application-path-only",
                    "requests":1,"upstream_fetch_attempts":0,"counter_saturated":false,
                    "snapshot_unix_ms":serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["network_observation"]["snapshot_unix_ms"],
                    "tail_after_snapshot":"unknown",
                    "proxy_descendants_and_kernel_activity":"unobserved",
                    "external_proxy_and_provider":"unobserved","offline_proof":false
                }
            })
        );
        assert!(!String::from_utf8_lossy(&bytes).contains("work in"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&receipts[0])
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_success_receipt_is_published_outside_cassette_inputs() {
        let root = test_root();
        let inputs = root.join("inputs");
        let results = root.join("results/private");
        std::fs::create_dir(&inputs).unwrap();
        let cassette = cassette(&inputs);
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: Some(&results),
                cpu_affinity: None,
                strip_proxy_v1: false,
                workspace: &root,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        assert_eq!(std::fs::read_dir(&inputs).unwrap().count(), 1);
        assert!(std::fs::read_dir(&results).unwrap().next().is_some());
        let body = r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, body).contains("200 OK"));
        session.stop().unwrap();
        assert!(replay_success_receipts(&inputs).is_empty());
        assert_eq!(std::fs::read_dir(&inputs).unwrap().count(), 1);
        assert_eq!(replay_success_receipts(&results).len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replay_scratch_permission_error_names_owned_output_directory() {
        use std::os::unix::fs::PermissionsExt;

        struct RestorePermissions(std::path::PathBuf, std::fs::Permissions);
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, self.1.clone());
            }
        }

        let root = test_root();
        let inputs = root.join("inputs");
        let results = root.join("results");
        std::fs::create_dir(&inputs).unwrap();
        std::fs::create_dir(&results).unwrap();
        let cassette = cassette(&inputs);
        let restore = RestorePermissions(
            results.clone(),
            std::fs::metadata(&results).unwrap().permissions(),
        );
        std::fs::set_permissions(&results, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::create_dir(results.join("permission-check")).is_err() {
            let result = Session::start_for_agent_at(
                Mode::Replay,
                &cassette,
                None,
                false,
                crate::tape::AgentContext {
                    replay_receipt_dir: Some(&results),
                    cpu_affinity: None,
                    strip_proxy_v1: false,
                    workspace: &root,
                    ignore_provider_mismatch: false,
                    ignore_provider_unconsumed: false,
                    agent: None,
                    workload: None,
                    task: None,
                    custom_normalization: None,
                    recorder: None,
                    invocation_dir: &root,
                    perfetto_observer: None,
                    perfetto_trace_id: None,
                    perfetto_report: None,
                },
            );
            let error = match result {
                Ok(_) => panic!("replay unexpectedly created a session in a read-only directory"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.contains("cannot create a tape session directory in"),
                "{error}"
            );
            assert!(error.contains(results.to_str().unwrap()), "{error}");
            assert!(error.contains("chmod u+rwx"), "{error}");
        } else {
            std::fs::remove_dir(results.join("permission-check")).unwrap();
        }
        drop(restore);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_failure_retains_diagnostics_outside_cassette_inputs() {
        let root = test_root();
        let inputs = root.join("inputs");
        let results = root.join("results/private");
        std::fs::create_dir(&inputs).unwrap();
        let cassette = cassette(&inputs);
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: Some(&results),
                cpu_affinity: None,
                strip_proxy_v1: false,
                workspace: &root,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        assert!(!request(&session, r#"{"model":"different"}"#).contains("200 OK"));
        assert!(session.stop().is_err());
        assert_eq!(std::fs::read_dir(&inputs).unwrap().count(), 1);
        assert!(std::fs::read_dir(&results).unwrap().next().is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_omitted_probe_retains_progress_outside_cassette_inputs() {
        let root = test_root();
        let inputs = root.join("inputs");
        let results = root.join("results/private");
        std::fs::create_dir(&inputs).unwrap();
        let cassette = inputs.join("probe.jsonl");
        let body = r#"{"model":"m","messages":[{"content":"hello"}]}"#;
        let row = |method: &str, url: &str, body: Option<&str>| {
            serde_json::json!({
                "request":{"method":method,"url":url,"body":body},
                "response":{"status":200,"headers":{},"body":"{}"}
            })
        };
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n",
                row("GET", "/v1/models", None),
                row("POST", "/v1/chat/completions", Some(body))
            ),
        )
        .unwrap();
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: Some(&results),
                cpu_affinity: None,
                strip_proxy_v1: false,
                workspace: &root,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                agent: None,
                workload: None,
                task: None,
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        assert!(request(&session, body).contains("200 OK"));
        session.stop().unwrap();
        assert_eq!(std::fs::read_dir(&inputs).unwrap().count(), 1);
        assert!(std::fs::read_dir(&results).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .join("cassette.jsonl.progress.json")
                .exists()
        }));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_success_receipt_rejects_bad_counts_and_existing_destination() {
        let root = test_root();
        let scratch = super::Scratch::create(&root).unwrap();
        let good = serde_json::json!({"schema_version":2,"consumed":2,"total":2,"rejected":0,
            "ignored_mismatches":0,"unrequested_optional_probes":0,"secret":"must not persist"});
        for (field, value) in [
            ("consumed", serde_json::json!(1)),
            ("rejected", serde_json::json!(1)),
            ("ignored_mismatches", serde_json::json!(1)),
            ("unrequested_optional_probes", serde_json::json!(3)),
            ("schema_version", serde_json::json!(3)),
            ("total", serde_json::Value::Null),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(scratch.retain_replay_success(&bad, None).is_err());
        }
        let name = scratch.path.file_name().unwrap().to_string_lossy();
        let destination = scratch
            .path
            .with_file_name(format!("{name}.replay-success.json"));
        std::fs::write(&destination, "existing").unwrap();
        assert!(scratch.retain_replay_success(&good, None).is_err());
        assert_eq!(std::fs::read_to_string(destination).unwrap(), "existing");
        drop(scratch);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_network_observation_is_optional_and_content_free() {
        for network in [
            serde_json::json!({"requests":3,"upstream_fetch_attempts":0,"saturated":false,"secret":"do not retain"}),
            serde_json::json!({"requests":"bad","upstream_fetch_attempts":0,"saturated":false}),
        ] {
            let root = test_root();
            let scratch = super::Scratch::create(&root).unwrap();
            let progress = serde_json::json!({"schema_version":2,"consumed":1,"total":1,
                "rejected":0,"ignored_mismatches":0,"unrequested_optional_probes":0,
                "network_observation":network});
            let mut network = network;
            network["schema_version"] = 1.into();
            network["snapshot_unix_ms"] = 123.into();
            std::fs::write(
                scratch.path.join("cassette.jsonl.network-observation.json"),
                network.to_string(),
            )
            .unwrap();
            let receipt = scratch.retain_replay_success(&progress, None).unwrap();
            let text = std::fs::read_to_string(&receipt).unwrap();
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert!(!text.contains("do not retain"));
            assert_eq!(value["network_observation"]["offline_proof"], false);
            if network["requests"].is_number() {
                assert_eq!(value["network_observation"]["requests"], 3);
                assert_eq!(value["network_observation"]["upstream_fetch_attempts"], 0);
            } else {
                assert_eq!(value["network_observation"]["status"], "unavailable");
                assert!(value["network_observation"]["requests"].is_null());
            }
            drop(scratch);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn replay_network_snapshot_includes_final_invalid_control_request() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let body = r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, body).contains("200 OK"));
        assert!(
            request_to(&session, "/v1/__asb_native_tool_consumed", "{}")
                .contains("400 Bad Request")
        );
        session.stop().unwrap();
        let receipt = std::fs::read(&replay_success_receipts(&root)[0]).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
        assert_eq!(value["network_observation"]["requests"], 2);
        assert_eq!(
            value["network_observation"]["tail_after_snapshot"],
            "unknown"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_network_snapshot_write_failure_does_not_change_success() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let scratch = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.join("cassette.jsonl").is_file())
            .expect("owned replay scratch directory");
        std::fs::create_dir(scratch.join("cassette.jsonl.network-observation.json")).unwrap();
        let body = r#"{"model":"m","messages":[{"content":"work in <asb-workspace>"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, body).contains("200 OK"));
        session.stop().unwrap();
        let receipt = std::fs::read(&replay_success_receipts(&root)[0]).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
        assert_eq!(value["network_observation"]["status"], "unavailable");
        assert!(value["network_observation"]["requests"].is_null());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_success_receipt_is_not_published_for_rejected_or_unconsumed_requests() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, r#"{"model":"wrong"}"#).contains("409 Conflict"));
        assert!(session.stop().is_err());
        assert!(replay_success_receipts(&root).is_empty());
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(session.stop().is_err());
        assert!(replay_success_receipts(&root).is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn eight_sessions_replay_one_cassette_independently() {
        let root = test_root();
        let cassette = cassette(&root);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8).map(|index| {
                let cassette = &cassette;
                scope.spawn(move || {
                    let workspace = format!("/tmp/replica-{index}");
                    let session = Session::start(Mode::Replay, cassette, None, false, Path::new(&workspace)).unwrap();
                    let body = format!(r#"{{"tools":[{{"type":"function"}}],"messages":[{{"content":"work in {workspace}"}}],"model":"m"}}"#);
                    assert!(request(&session, &body).contains("200 OK"));
                    session.stop().unwrap();
                })
            }).collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        assert_eq!(replay_success_receipts(&root).len(), 8);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 9);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_waits_for_an_earlier_concurrent_request() {
        let root = test_root();
        let cassette = root.join("ordered.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let second = r#"{"model":"m","messages":[{"content":"second"}]}"#;
        let line = |body: &str| {
            serde_json::json!({"request":{"method":"POST","url":"/v1/chat/completions","body":body},"response":{"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"},"delay_ms":if body == second { 150 } else { 0 }}).to_string()
        };
        std::fs::write(&cassette, format!("{}\n{}\n", line(first), line(second))).unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            true,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut later = TcpStream::connect(address).unwrap();
        later
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        write!(later, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{second}", second.len()).unwrap();
        let mut probe = [0u8; 1];
        let early = later.read(&mut probe);
        let started = std::time::Instant::now();
        let earlier_response = request(&session, first);
        later
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut later_response = Vec::new();
        if let Ok(n) = early {
            later_response.extend_from_slice(&probe[..n]);
        }
        let _ = later.read_to_end(&mut later_response);
        let elapsed = started.elapsed();
        let stopped = session.stop();
        assert!(
            early.is_err(),
            "later request received an immediate response"
        );
        assert!(earlier_response.contains("200 OK"), "{earlier_response}");
        assert!(String::from_utf8_lossy(&later_response).contains("200 OK"));
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "recorded response delay was not respected: {elapsed:?}"
        );
        assert!(stopped.is_ok(), "{stopped:?}");

        // A missing earlier request must not make proxy shutdown wait for the
        // ordering timeout or claim the cassette was completely consumed.
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut waiting = TcpStream::connect(address).unwrap();
        waiting
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        write!(waiting, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{second}", second.len()).unwrap();
        assert!(waiting.read(&mut [0u8; 1]).is_err());
        let started = std::time::Instant::now();
        assert!(session.stop().is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn hermes_replay_skips_only_its_recorded_capability_probes() {
        let root = test_root();
        let cassette = root.join("hermes-probes.jsonl");
        let body = r#"{"model":"m","messages":[{"content":"hello"}]}"#;
        let interaction = |method: &str, url: &str, body: Option<&str>| {
            serde_json::json!({
                "request":{"method":method,"url":url,"body":body},
                "response":{"status":200,"headers":{},"body":"{}"}
            })
        };
        let make_session = || {
            Session::start_for_agent(
                Mode::Replay,
                &cassette,
                None,
                false,
                Path::new("/tmp/workspace"),
                Some("hermes"),
                None,
            )
            .unwrap()
        };
        let probes = ["/v1/props", "/props", "/version"];
        let rows: Vec<_> = probes
            .iter()
            .map(|path| interaction("GET", path, None).to_string())
            .chain(std::iter::once(
                interaction("POST", "/v1/chat/completions", Some(body)).to_string(),
            ))
            .collect();
        std::fs::write(&cassette, rows.join("\n") + "\n").unwrap();
        let session = make_session();
        assert!(request(&session, body).contains("200 OK"));
        assert!(session.stop().is_ok());

        // Similar paths and non-GET requests remain required interactions.
        for (method, path) in [("GET", "/v1/props/private"), ("POST", "/version")] {
            std::fs::write(
                &cassette,
                format!(
                    "{}\n{}\n",
                    interaction(method, path, None),
                    interaction("POST", "/v1/chat/completions", Some("different"))
                ),
            )
            .unwrap();
            let session = make_session();
            assert!(request(&session, body).contains("409 Conflict"));
            assert!(session.stop().is_err());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn replay_waits_after_skipping_a_recorded_probe() {
        let root = test_root();
        let cassette = root.join("probe-ordered.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let second = r#"{"model":"m","messages":[{"content":"second"}]}"#;
        let probe = serde_json::json!({"request":{"method":"GET","url":"/v1/models","body":null},"response":{"status":200,"headers":{},"body":"{}"}});
        let line = |body: &str| serde_json::json!({"request":{"method":"POST","url":"/v1/chat/completions","body":body},"response":{"status":200,"headers":{},"body":"{}"}});
        std::fs::write(
            &cassette,
            format!("{probe}\n{}\n{}\n", line(first), line(second)),
        )
        .unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut later = TcpStream::connect(address).unwrap();
        later
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        write!(later, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{second}", second.len()).unwrap();
        let mut byte = [0u8; 1];
        let early = later.read(&mut byte);
        let first_response = request(&session, first);
        later
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut response = Vec::new();
        if let Ok(n) = early {
            response.extend_from_slice(&byte[..n]);
        }
        let _ = later.read_to_end(&mut response);
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(
            early.is_err(),
            "later request was rejected after probe skipping"
        );
        assert!(first_response.contains("200 OK"), "{first_response}");
        assert!(String::from_utf8_lossy(&response).contains("200 OK"));
        assert!(stopped.is_ok(), "{stopped:?}");
    }

    #[test]
    fn queued_requests_wait_for_a_delayed_recorded_probe() {
        let root = test_root();
        let cassette = root.join("delayed-probe.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let later_body = r#"{"model":"m","messages":[{"content":"later"}]}"#;
        for later_is_post in [false, true] {
            let row = |method: &str, url: &str, body: Option<&str>| serde_json::json!({"request":{"method":method,"url":url,"body":body},"response":{"status":200,"headers":{},"body":"{}"}});
            let later_method = if later_is_post { "POST" } else { "GET" };
            let later_path = if later_is_post {
                "/v1/chat/completions"
            } else {
                "/v1/other"
            };
            let body = if later_is_post { later_body } else { "" };
            std::fs::write(
                &cassette,
                format!(
                    "{}\n{}\n{}\n",
                    row("POST", "/v1/chat/completions", Some(first)),
                    row("GET", "/v1/models", None),
                    row(later_method, later_path, (!body.is_empty()).then_some(body))
                ),
            )
            .unwrap();
            let session = Session::start(
                Mode::Replay,
                &cassette,
                None,
                false,
                Path::new("/tmp/workspace"),
            )
            .unwrap();
            let address = session
                .url()
                .trim_start_matches("http://")
                .trim_end_matches("/v1");
            let mut later = TcpStream::connect(address).unwrap();
            later
                .set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .unwrap();
            write!(later, "{later_method} {later_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            let mut byte = [0u8; 1];
            let early = later.read(&mut byte);
            let first_response = request(&session, first);
            let mut probe = TcpStream::connect(address).unwrap();
            probe
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            write!(
                probe,
                "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut probe_response = String::new();
            probe.read_to_string(&mut probe_response).unwrap();
            later
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut later_response = Vec::new();
            if let Ok(n) = early {
                later_response.extend_from_slice(&byte[..n]);
            }
            let _ = later.read_to_end(&mut later_response);
            let stopped = session.stop();
            assert!(early.is_err(), "later request returned before first");
            assert!(first_response.contains("200 OK"), "{first_response}");
            assert!(probe_response.contains("200 OK"), "{probe_response}");
            assert!(
                String::from_utf8_lossy(&later_response).contains("200 OK"),
                "{}",
                String::from_utf8_lossy(&later_response)
            );
            assert!(stopped.is_ok(), "{stopped:?}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn omitted_queued_probe_is_skipped_without_waiting_for_deadline() {
        let root = test_root();
        let cassette = root.join("omitted-probe.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let later_body = r#"{"model":"m","messages":[{"content":"later"}]}"#;
        let row = |method: &str, url: &str, body: Option<&str>| serde_json::json!({"request":{"method":method,"url":url,"body":body},"response":{"status":200,"headers":{},"body":"{}"}});
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                row("POST", "/v1/chat/completions", Some(first)),
                row("GET", "/v1/models", None),
                row("POST", "/v1/chat/completions", Some(later_body))
            ),
        )
        .unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut later = TcpStream::connect(address).unwrap();
        later
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        write!(later, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{later_body}", later_body.len()).unwrap();
        assert!(later.read(&mut [0u8; 1]).is_err());
        let started = std::time::Instant::now();
        let earlier = request(&session, first);
        later
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut response = String::new();
        later.read_to_string(&mut response).unwrap();
        let elapsed = started.elapsed();
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(earlier.contains("200 OK"));
        assert!(response.contains("200 OK"), "{response}");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "omitted probe delayed replay: {elapsed:?}"
        );
        assert!(stopped.is_ok(), "{stopped:?}");
    }

    #[test]
    fn omitted_probe_does_not_block_a_queued_bodyless_request() {
        let root = test_root();
        let cassette = root.join("omitted-probe-get.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let row = |method: &str, path: &str, body: Option<&str>| serde_json::json!({"request":{"method":method,"url":path,"body":body},"response":{"status":200,"headers":{},"body":"{}"}});
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                row("POST", "/v1/chat/completions", Some(first)),
                row("GET", "/v1/models", None),
                row("GET", "/v1/other", None)
            ),
        )
        .unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut later = TcpStream::connect(address).unwrap();
        later
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        write!(
            later,
            "GET /v1/other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let early = later.read(&mut [0u8; 1]);
        let earlier = request(&session, first);
        later
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut response = String::new();
        let read = later.read_to_string(&mut response);
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(early.is_err());
        assert!(earlier.contains("200 OK"));
        assert!(read.is_ok(), "bodyless request did not proceed: {read:?}");
        assert!(response.contains("200 OK"), "{response}");
        assert!(stopped.is_ok(), "{stopped:?}");
    }

    #[test]
    fn a_different_bodyless_probe_does_not_skip_the_current_probe() {
        let root = test_root();
        let cassette = root.join("distinct-probe.jsonl");
        let row = serde_json::json!({"request":{"method":"GET","url":"/v1/models","body":null},"response":{"status":200,"headers":{},"body":"models"}});
        std::fs::write(&cassette, format!("{row}\n")).unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let get = |path: &str| {
            let address = session
                .url()
                .trim_start_matches("http://")
                .trim_end_matches("/v1");
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            write!(
                socket,
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            response
        };
        let wrong = get("/v1/health");
        let right = get("/v1/models");
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(wrong.contains("409 Conflict"), "{wrong}");
        assert!(right.contains("models"), "{right}");
        assert!(stopped.is_err(), "the rejected probe must remain visible");
    }

    #[test]
    fn skipped_duplicate_probes_are_available_once_each() {
        let root = test_root();
        let cassette = root.join("duplicate-probes.jsonl");
        let body = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let row = |method: &str, path: &str, request: Option<&str>, response: &str| serde_json::json!({"request":{"method":method,"url":path,"body":request},"response":{"status":200,"headers":{},"body":response},"delay_ms":if response == "probe-one" { 150 } else { 0 }});
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                row("GET", "/v1/models", None, "probe-one"),
                row("GET", "/v1/models", None, "probe-two"),
                row("POST", "/v1/chat/completions", Some(body), "workload")
            ),
        )
        .unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            true,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let workload = request(&session, body);
        let get = |path: &str| {
            let address = session
                .url()
                .trim_start_matches("http://")
                .trim_end_matches("/v1");
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            write!(
                socket,
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            response
        };
        let wrong = get("/v1/health");
        let started = std::time::Instant::now();
        let first = get("/v1/models");
        let elapsed = started.elapsed();
        let second = get("/v1/models");
        let extra = get("/v1/models");
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(workload.contains("200 OK"));
        assert!(wrong.contains("409 Conflict"), "{wrong}");
        assert!(first.contains("probe-one"), "{first}");
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "deferred probe ignored recorded timing: {elapsed:?}"
        );
        assert!(second.contains("probe-two"), "{second}");
        assert!(extra.contains("409 Conflict"), "{extra}");
        assert!(stopped.is_err(), "mismatches must remain visible");
    }

    #[test]
    fn queued_duplicate_requests_consume_distinct_recorded_responses() {
        let root = test_root();
        let cassette = root.join("duplicate-ordered.jsonl");
        let first = r#"{"model":"m","messages":[{"content":"first"}]}"#;
        let repeated = r#"{"model":"m","messages":[{"content":"repeat"}]}"#;
        let line = |body: &str, response: &str| serde_json::json!({"request":{"method":"POST","url":"/v1/chat/completions","body":body},"response":{"status":200,"headers":{},"body":response}});
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                line(first, "first"),
                line(repeated, "reply-one"),
                line(repeated, "reply-two")
            ),
        )
        .unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            false,
            Path::new("/tmp/workspace"),
        )
        .unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                .unwrap();
            write!(socket, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{repeated}", repeated.len()).unwrap();
            let mut byte = [0u8; 1];
            assert!(
                socket.read(&mut byte).is_err(),
                "duplicate arrived before its turn"
            );
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            sockets.push(socket);
        }
        let first_response = request(&session, first);
        let responses: Vec<String> = sockets
            .into_iter()
            .map(|mut socket| {
                let mut text = String::new();
                socket.read_to_string(&mut text).unwrap();
                text
            })
            .collect();
        let stopped = session.stop();
        let _ = std::fs::remove_dir_all(root);
        assert!(first_response.contains("200 OK"));
        assert_eq!(
            responses
                .iter()
                .filter(|response| response.contains("reply-one"))
                .count(),
            1,
            "{responses:?}"
        );
        assert_eq!(
            responses
                .iter()
                .filter(|response| response.contains("reply-two"))
                .count(),
            1,
            "{responses:?}"
        );
        assert!(stopped.is_ok(), "{stopped:?}");
    }

    #[test]
    fn replay_normalizes_sweep_result_workspace_slugs() {
        let root = test_root();
        let cassette = root.join("sweep-workspace.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"write to srv-data-projects-asb-e2e-v0141-project-sweep-record-v0141-results-003-v0141-workbuddy-swe-bench-workspace/memory"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let workspace = Path::new(
            "/srv/data/projects/asb-e2e-v0142-project/sweep-replay-v0142-results/003-v0141-workbuddy-swe-bench/workspace",
        );
        let session = Session::start(Mode::Replay, &cassette, None, false, workspace).unwrap();
        let replayed = r#"{"model":"m","messages":[{"content":"write to srv-data-projects-asb-e2e-v0142-project-sweep-replay-v0142-results-003-v0141-workbuddy-swe-bench-workspace/memory"}]}"#;
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_workbuddy_client_transport_envelope() {
        let root = test_root();
        let cassette = root.join("workbuddy-transport.jsonl");
        let recorded = r#"{"model":"m","cache_retention":"long","max_tokens":8192,"reasoning_effort":"medium","temperature":0,"verbosity":"low","extra_vars":{"initiator":"user"},"messages":[{"role":"system","content":"You are CodeBuddy Code.\n<codebuddy_background_info>\nYou are powered by the model named GPT-6.1-Sol. The exact model ID is gpt-6.1-sol."},{"role":"user","content":[{"text":"memory: srv-data-projects-live-results-asb-executions-record-1-batch-1-workspace/memory"}]},{"role":"assistant","messageId":"11111111111111111111111111111111","requestModelId":"gpt-6.1-sol","requestModelName":"GPT-6.1-Sol","content":"done"}],"tools":[{"type":"function","function":{"name":"read_file"}}],"stream":true}"#;
        let replayed = r#"{"model":"m","messages":[{"role":"system","content":"You are CodeBuddy Code.\n<codebuddy_background_info>\nYou are powered by the model named gpt-6.1-sol. The exact model ID is gpt-6.1-sol."},{"role":"user","content":[{"text":"memory: srv-data-projects-live-results-asb-executions-replay-2-batch-1-workspace/memory"}]},{"role":"assistant","messageId":"22222222222222222222222222222222","requestModelId":"custom-local:gpt-6.1-sol","requestModelName":"gpt-6.1-sol","content":"done"}],"tools":[{"type":"function","function":{"name":"read_file"}}],"stream":true}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_opencode_tool_output_rendering_volatility() {
        let root = test_root();
        let cassette = root.join("opencode-tool-output.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"Full output saved to: /opt/asb-private/agent-state/data/opencode/tool-output/tool_177aa249e001DOifK3c9XKyBvu\nfunction = <function concatenate at 0x72bd0ba330b0>\n14 failed, 30 passed, 7 skipped in 1.22s"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"content":"Full output saved to: /opt/asb-private/agent-state/data/opencode/tool-output/tool_178bfad560010MLrjXm7utidgk\nfunction = <function concatenate at 0x748aa3afbe30>\n14 failed, 30 passed, 7 skipped in 1.59s"}]}"#;
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("opencode"),
            None,
        )
        .unwrap();
        let response = request(&session, replayed);
        assert!(response.contains("200 OK"), "{response}");
        session.stop().unwrap();

        let changed_result = replayed.replace("14 failed, 30 passed", "13 failed, 31 passed");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("opencode"),
            None,
        )
        .unwrap();
        assert!(request(&session, &changed_result).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_qwen_persisted_output_filename() {
        let root = test_root();
        let cassette = root.join("qwen-persisted-output.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"<persisted-output>\nOutput too large (37 KB). Full output saved to: /opt/asb-private/agent-state/home/.qwen/tmp/427298c01319355aae99da720b647df7cd291b9e3d2f3b5950ed35fb285aaf3f/tool-results/call_193d25ef253b4045a147311558349385.txt\nFull output sha256: cd15fb964c709e38041ea1ae54f12add71bf2c7ac8c8167883326629ccd06745\n</persisted-output>"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace(
            "/opt/asb-private/agent-state/home/.qwen/tmp/427298c01319355aae99da720b647df7cd291b9e3d2f3b5950ed35fb285aaf3f/tool-results/call_193d25ef253b4045a147311558349385.txt",
            "/opt/asb-private/agent-state/home/.qwen/tmp/427298c01319355aae99da720b647df7cd291b9e3d2f3b5950ed35fb285aaf3f/tool-results/asb-replay-1891570-<asb-timestamp>-4.txt",
        );
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_digest = replayed.replace(
            "cd15fb964c709e38041ea1ae54f12add71bf2c7ac8c8167883326629ccd06745",
            "dd15fb964c709e38041ea1ae54f12add71bf2c7ac8c8167883326629ccd06745",
        );
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &changed_digest).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_qwen_provider_tool_ids_with_underscores() {
        let root = test_root();
        let cassette = root.join("qwen-provider-id.jsonl");
        let original = "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/call_00_746p20s96cz7ha0ppd6w5nj6.txt";
        let replay = "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/asb-replay-42-<asb-timestamp>-1.txt";
        let content = format!(
            "<persisted-output>\nFull output saved to: {original}\nFull output sha256: abc123\nPreview: original\n</persisted-output>"
        );
        let recorded =
            serde_json::json!({"model":"m","messages":[{"content":content}]}).to_string();
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace(original, replay);
        let without_adapter = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&without_adapter, &replayed).contains("409 Conflict"));
        assert!(
            without_adapter
                .stop()
                .unwrap_err()
                .to_string()
                .contains("rejected")
        );
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();
        let changed_digest = replayed.replace("abc123", "abc124");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &changed_digest).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_qwen_uuid_persisted_output_without_hiding_changes() {
        let root = test_root();
        let cassette = root.join("qwen-persisted-uuid.jsonl");
        let original = "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/call-123e4567-e89b-12d3-a456-426614174000.txt";
        let replay = "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/asb-replay-42-<asb-timestamp>-1.txt";
        let content = format!(
            "<persisted-output>\nFull output saved to: {original}\nFull output sha256: abc123\nPreview: original\n</persisted-output>"
        );
        let recorded =
            serde_json::json!({"model":"m","messages":[{"content":content}]}).to_string();
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace(original, replay);
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();
        for changed in [
            replayed.replace("abc123", "abc124"),
            replayed.replace("Preview: original", "Preview: changed"),
        ] {
            let session = Session::start_for_agent(
                Mode::Replay,
                &cassette,
                None,
                false,
                &root,
                Some("qwen-code"),
                None,
            )
            .unwrap();
            assert!(request(&session, &changed).contains("409 Conflict"));
            assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        }

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qwen_extension_normalizes_nested_tool_output_only_for_qwen() {
        let root = test_root();
        let cassette = root.join("qwen-nested-output.jsonl");
        let original =
            "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/call_123.txt";
        let replay = "/opt/asb-private/agent-state/home/.qwen/tmp/abcdef1234/tool-results/asb-replay-42-<asb-timestamp>-1.txt";
        let content = format!(
            "<persisted-output>\nFull output saved to: {original}\nFull output sha256: abc123\n</persisted-output>"
        );
        let recorded = serde_json::json!({"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","content":content}]}]}).to_string();
        let line = serde_json::json!({"request":{"method":"POST","url":"/v1/chat/completions","body":recorded},"response":{"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}});
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace(original, replay);
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("qwen-code"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_openjiuwen_generated_bash_output_filename() {
        let root = test_root();
        let cassette = root.join("openjiuwen-bash-output.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"tool","content":"Bash output saved to bash_outputs/bash_2ea5c8b331cb.txt\nPreview (first 2 lines):\nsemantic result: resolved"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace("bash_2ea5c8b331cb.txt", "bash_a0865e8bb19c.txt");
        let without_adapter = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&without_adapter, &replayed).contains("409 Conflict"));
        assert!(
            without_adapter
                .stop()
                .unwrap_err()
                .to_string()
                .contains("rejected")
        );
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("openjiuwen"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_preview = replayed.replace("resolved", "failed");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("openjiuwen"),
            None,
        )
        .unwrap();
        assert!(request(&session, &changed_preview).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_python_callable_address_rendering() {
        let root = test_root();
        let cassette = root.join("structured-python-callable-address.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"pytest diagnostic: <function call_runtest_hook.<locals>.<lambda> at 0x7a20954180d0>\nsemantic result: 70 passed"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","input":[{"type":"function_call_output","output":"pytest diagnostic: <function call_runtest_hook.<locals>.<lambda> at 0x7309033850d0>\nsemantic result: 70 passed"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let semantic_change = replayed.replace("70 passed", "69 passed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &semantic_change).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_chat_completion_python_callable_address_rendering() {
        let root = test_root();
        let cassette = root.join("chat-python-callable-address.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"tool","content":"function = <function concatenate at 0x7cff052910f0>\nsemantic result: resolved"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"role":"tool","content":"function = <function concatenate at 0x74923cf2d0b0>\nsemantic result: resolved"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/chat/completions", replayed).contains("200 OK"));
        session.stop().unwrap();

        let semantic_change = replayed.replace("resolved", "failed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(
            request_to(&session, "/v1/chat/completions", &semantic_change).contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_escaped_chat_callable_address_rendering() {
        let root = test_root();
        let cassette = root.join("escaped-chat-python-callable-address.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"tool","content":"function = \\u003cfunction concatenate at 0x7cff052910f0\\u003e\\nsemantic result: resolved"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"role":"tool","content":"function = \\u003cfunction concatenate at 0x74923cf2d0b0\\u003e\\nsemantic result: resolved"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/chat/completions", replayed).contains("200 OK"));
        session.stop().unwrap();

        let semantic_change = replayed.replace("resolved", "failed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(
            request_to(&session, "/v1/chat/completions", &semantic_change).contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_python_object_address_rendering() {
        let root = test_root();
        let cassette = root.join("structured-python-object-address.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"projection: <astropy.wcs.wcsapi.wrappers.sliced_wcs.SlicedLowLevelWCS object at 0x74bf5f748880>\nsemantic result: resolved"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","input":[{"type":"function_call_output","output":"projection: <astropy.wcs.wcsapi.wrappers.sliced_wcs.SlicedLowLevelWCS object at 0x7028ccc89730>\nsemantic result: resolved"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let semantic_object_change = replayed.replace("SlicedLowLevelWCS", "DifferentWCS");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(
            request_to(&session, "/v1/responses", &semantic_object_change).contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_hermes_verification_script_path() {
        let root = test_root();
        let cassette = root.join("structured-hermes-verification-script.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Temporary verification script: /opt/asb-private/agent-state/tmp/hermes-verify-nnolyulw.py\nAd-hoc verification passed."}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","input":[{"type":"function_call_output","output":"Temporary verification script: /opt/asb-private/agent-state/tmp/hermes-verify-fkdeg5vs.py\nAd-hoc verification passed."}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let filename_change =
            replayed.replace("hermes-verify-fkdeg5vs.py", "hermes-check-fkdeg5vs.py");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &filename_change).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let content_change = replayed.replace("verification passed", "verification failed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &content_change).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_complete_testbed_search_block_ordering() {
        let root = test_root();
        let cassette = root.join("opencode-search-order.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"Found 2 matches\n/testbed/alpha.py:\n  Line 1: first\n\n\n/testbed/beta.py:\n  Line 2: second\n"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let reordered = r#"{"model":"m","messages":[{"content":"Found 2 matches\n/testbed/beta.py:\n  Line 2: second\n\n\n/testbed/alpha.py:\n  Line 1: first\n"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, reordered);
        assert!(response.contains("200 OK"), "{response}");
        session.stop().unwrap();

        let changed_match = reordered.replace("Line 2: second", "Line 2: changed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_match).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_pip_download_transport_progress() {
        let root = test_root();
        let cassette = root.join("pip-progress.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"Downloading numpy-1.22.4.whl (16.8 MB)\n   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 16.8/16.8 MB 17.6 MB/s eta 0:00:00"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"content":"Downloading numpy-1.22.4.whl (16.8 MB)\n   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 16.8/16.8 MB 23.0 MB/s eta 0:00:00"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_artifact = replayed.replace("16.8/16.8 MB", "17.0/17.0 MB");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_artifact).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_ls_stderr_interleaving() {
        let root = test_root();
        let cassette = root.join("ls-stderr.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"ls: cannot access '/opt/venv': No such file or directory\n/opt:\n asb-private\n/testbed:\n wcs.py\n"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"content":"/opt:\n asb-private\n/testbed:\n wcs.py\nls: cannot access '/opt/venv': No such file or directory\n"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_diagnostic = replayed.replace("No such file or directory", "Permission denied");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_diagnostic).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_pytest_elapsed_time_with_all_count_categories() {
        let root = test_root();
        let cassette = root.join("pytest-summary.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"120 passed, 7 skipped, 48 deselected, 6 errors in 1.44s"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = r#"{"model":"m","messages":[{"content":"120 passed, 7 skipped, 48 deselected, 6 errors in 1.65s"}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_counts = replayed.replace("6 errors", "7 errors");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_counts).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_single_pytest_pass_summary_after_structured_canonicalization() {
        let root = test_root();
        let cassette = root.join("pytest-single-summary.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"Internet access disabled\n......................................................................   [100%]\n70 passed in 0.38s\n","role":"tool"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded.replace("0.38s", "0.37s");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, &replayed);
        let stop = session.stop();
        assert!(response.contains("200 OK"), "{response}; {stop:?}");
        stop.unwrap();

        let changed_count = replayed.replace("70 passed", "71 passed");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_count).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_unittest_elapsed_time() {
        let root = test_root();
        let cassette = root.join("unittest-summary.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Ran 6 tests in 0.001s\\n\\nOK\\nresult: retained"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("0.001s", "0.002s");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        for changed in [
            replayed.replace("Ran 6 tests", "Ran 7 tests"),
            replayed.replace("OK", "FAILED"),
            replayed.replace("retained", "changed"),
        ] {
            let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
            assert!(request_to(&session, "/v1/responses", &changed).contains("409 Conflict"));
            assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        }

        let not_summary = root.join("unittest-not-summary.jsonl");
        let recorded_text = recorded.replace("OK", "arbitrary output");
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded_text},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&not_summary, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &not_summary, None, false, &root).unwrap();
        let changed = recorded
            .replace("OK", "arbitrary output")
            .replace("0.001s", "0.002s");
        assert!(request_to(&session, "/v1/responses", &changed).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let singular = root.join("unittest-singular-summary.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Ran 1 test in 1.001s\\n\\nOK"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&singular, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &singular, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &recorded.replace("1.001s", "1.002s"),
            )
            .contains("200 OK")
        );
        session.stop().unwrap();
        let failed = root.join("unittest-failed-summary.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Ran 2 tests in 0.015s\n\nFAILED (failures=1)\n"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&failed, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &failed, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &recorded.replace("0.015s", "0.016s")
            )
            .contains("200 OK")
        );
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_unified_diff_header_mtimes() {
        let root = test_root();
        let cassette = root.join("unified-diff-mtime.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"--- /testbed/a.py\t2026-11-04 14:48:00.257132838 +0000\n+++ source/a.py\t2019-05-15 09:30:00.000000000 +0000\n@@ -1 +1 @@\n-old\n+new\n--- /testbed/b.py\t2026-11-04 14:48:01 +0000\n+++ source/b.py\t2019-05-15 09:30:01 +0000\n@@ -2 +2 @@\n-before\n+after"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let replayed = recorded
            .replace("14:48:00.257132838", "14:58:31.449839575")
            .replace("09:30:00.000000000", "10:30:00.000000000")
            .replace("14:48:01", "14:58:32")
            .replace("09:30:01", "10:30:01");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        for changed in [
            replayed.replace("/testbed/a.py", "/testbed/changed.py"),
            replayed.replace("@@ -1 +1 @@", "@@ -2 +2 @@"),
            replayed.replace("+new", "+changed"),
            replayed.replace("2019-05-15", "literal 2019-05-15"),
        ] {
            let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
            assert!(request_to(&session, "/v1/responses", &changed).contains("409 Conflict"));
            assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_complete_structured_sympy_test_seed_banner() {
        let root = test_root();
        let cassette = root.join("sympy-test-seed.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"========= test process starts =========\nplatform linux -- Python 3.12\nrandom seed: 42489611\n========= tests finished: 0 passed, 1 skipped =========\nretained diagnostic"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("42489611", "70288294");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        for changed in [
            replayed.replace("0 passed, 1 skipped", "1 passed, 0 skipped"),
            replayed.replace("retained diagnostic", "changed diagnostic"),
            replayed.replace("test process starts", "different process starts"),
        ] {
            let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
            assert!(request_to(&session, "/v1/responses", &changed).contains("409 Conflict"));
            assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        }

        let malformed = root.join("sympy-malformed-seed.jsonl");
        let malformed_recorded = recorded.replace("42489611", "not-a-number");
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": malformed_recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&malformed, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &malformed, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &malformed_recorded.replace("not-a-number", "70288294"),
            )
            .contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let outside = root.join("sympy-seed-outside-banner.jsonl");
        let outside_recorded = recorded.replace("random seed: 42489611\n", "").replace(
            "retained diagnostic",
            "retained diagnostic\nrandom seed: 42489611",
        );
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": outside_recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&outside, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &outside, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &outside_recorded.replace("42489611", "70288294"),
            )
            .contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let doubled = root.join("sympy-double-seed.jsonl");
        let doubled_recorded = recorded.replace(
            "random seed: 42489611",
            "random seed: 42489611\nrandom seed: 12345678",
        );
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": doubled_recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&doubled, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &doubled, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &doubled_recorded.replace("42489611", "70288294"),
            )
            .contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let prompt_seed = root.join("sympy-prompt-seed.jsonl");
        let prompt_recorded = recorded.replace(
            "\"input\":[{\"type\":\"function_call_output\",\"output\":",
            "\"input\":[{\"type\":\"message\",\"role\":\"user\",\"content\":",
        );
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": prompt_recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&prompt_seed, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &prompt_seed, None, false, &root).unwrap();
        assert!(
            request_to(
                &session,
                "/v1/responses",
                &prompt_recorded.replace("42489611", "70288294"),
            )
            .contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_codex_shell_envelope_wall_time() {
        let root = test_root();
        let cassette = root.join("codex-shell-wall-time.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Chunk ID: <asb-chunk>\nWall time: 0.2164 seconds\nProcess exited with code 0\nOriginal token count: 12\nresult"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("0.2164", "0.1995");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_exit = replayed.replace("code 0", "code 1");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_exit).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_codex_mcp_result_render_time() {
        let root = test_root();
        let cassette = root.join("codex-mcp-result-time.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Wall time: 0.2164 seconds\nOutput:\n{\"sealed\":true}"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("0.2164", "0.1995");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_metadata = replayed.replace("true", "false");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_metadata).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_openhands_generated_conversation_hierarchy() {
        let root = test_root();
        let cassette = root.join("openhands-conversation.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":[{"text":"saved /opt/asb-private/openhands/conversations/dc6652d07c19492ebea95849/subagents/b00423c915b64ed7a901"}]}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded
            .replace("dc6652d07c19492ebea95849", "c872afba840b4e508b9e3a98")
            .replace("b00423c915b64ed7a901", "fd24f47432974e918a6c4b95");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_parent = replayed.replace("openhands", "other-hands");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_parent).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let non_hex = recorded.replace("b00423c915b64ed7a901", "user-selected");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &non_hex).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_openhands_terminal_filename_and_pytest_elapsed_renderer() {
        let root = test_root();
        let cassette = root.join("openhands-terminal-pytest.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":[{"text":"saved /opt/asb-private/openhands/conversations/<asb-openhands-conversation>/observations/terminal_output_c435ed15.txt\n\u001b[32m6 failed, 48 deselected\u001b[0m\u001b[32m in 0.41s\u001b[0m\nfinal result"}]}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded
            .replace("c435ed15", "c01585f6")
            .replace("0.41s", "0.40s");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_count = replayed.replace("48 deselected", "47 deselected");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_count).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let changed_final = replayed.replace("final result", "changed final result");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_final).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let non_summary = replayed.replace("6 failed, 48 deselected", "native progress");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &non_summary).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_openjiuwen_ephemeral_shell_path_component() {
        let root = test_root();
        let cassette = root.join("openjiuwen-shell-path.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":[{"type":"text","text":"saved /tmp/agent/artifacts/bash_eb4149008"}]}],"temperature":0}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/messages", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("eb4149008", "6c88783c4");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("openjiuwen"),
            None,
        )
        .unwrap();
        assert!(request_to(&session, "/v1/messages", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_text = replayed.replace("artifacts", "changed-artifacts");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("openjiuwen"),
            None,
        )
        .unwrap();
        assert!(request_to(&session, "/v1/messages", &changed_text).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_pytest_callable_address_renderer() {
        let root = test_root();
        let cassette = root.join("pytest-callable-address.jsonl");
        // Escaped angle brackets ensure the raw-string normalizer cannot see
        // this renderer; the structured string renderer is what is covered.
        let recorded = r#"{"model":"m","messages":[{"content":"func = \u003cfunction call_runtest_hook.\u003clocals\u003e.\u003clambda\u003e at 0x7b230e429940\u003e\nwhen = call"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("7b230e429940", "7d1484ce9940");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_callable = replayed.replace("call_runtest_hook", "call_other_hook");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_callable).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let changed_final = replayed.replace("when = call", "when = setup");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_final).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_structured_pytest_testmaps_address_renderer() {
        let root = test_root();
        let cassette = root.join("pytest-testmaps-address.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"self = \u003castropy.wcs.tests.test_wcs.TestMaps object at 0x7b230ebc51c0\u003e\nrequest = call"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("7b230ebc51c0", "714a1dfbd670");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_class = replayed.replace("TestMaps", "OtherMaps");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_class).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let changed_final = replayed.replace("request = call", "request = setup");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed_final).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_opencode_completed_task_session_id() {
        let root = test_root();
        let cassette = root.join("opencode-task-session.jsonl");
        let recorded = r#"{"model":"m","messages":[{"content":"<task id=\"ses_record_123\" state=\"completed\">result</task>"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("ses_record_123", "ses_replay_456");
        let without_adapter = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&without_adapter, &replayed).contains("409 Conflict"));
        assert!(
            without_adapter
                .stop()
                .unwrap_err()
                .to_string()
                .contains("rejected")
        );
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("opencode"),
            None,
        )
        .unwrap();
        assert!(request(&session, &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_state = replayed.replace("completed", "failed");
        let session = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("opencode"),
            None,
        )
        .unwrap();
        assert!(request(&session, &changed_state).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_only_codex_async_shell_envelope() {
        let root = test_root();
        let cassette = root.join("codex-async-shell.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","output":"Chunk ID: deadbeef\nWall time: 0.2164 seconds\nProcess running with session ID 7812\nwaiting for command output"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let replayed = recorded.replace("0.2164", "1.904").replace("7812", "9914");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_status = replayed.replace("Process running", "Process exited");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_status).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        let changed_output = replayed.replace("waiting for command output", "different output");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", &changed_output).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovered_normalizer_is_retained_and_replay_is_marked_approximate() {
        let root = test_root();
        let cassette = root.join("discovery.jsonl");
        let body = |text: &str| {
            serde_json::json!({"model":"fixture", "input":[
                {"type":"function_call","call_id":"call1","name":"bash","arguments":"{\"command\":\"cat fixture\"}"},
                {"type":"function_call_output","call_id":"call1","output":text}
            ]})
        };
        let line = serde_json::json!({
            "asb_request_policy": 3,
            "request": {"method":"POST", "url":"/v1/responses", "body":body("counter 101").to_string()},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(
            request_to(&session, "/v1/responses", &body("counter 202").to_string())
                .contains("200 OK")
        );
        let completion = session.finish();
        completion.result.unwrap();
        assert_eq!(completion.evidence.replay_divergences.len(), 1);
        assert!(replay_success_receipts(&root).is_empty());
        let reason = &completion.evidence.replay_divergences[0].reason;
        assert!(reason.contains("approximate replay"), "{reason}");
        assert!(reason.contains("proposed normalizers:"), "{reason}");
        let scratch = reason.split("proposed normalizers: ").nth(1).unwrap();
        let source =
            std::fs::read_to_string(Path::new(scratch).join("suggested-normalizer-1.mjs")).unwrap();
        assert!(source.contains("normalizeToolResult"));
        assert!(
            completion
                .evidence
                .output_files
                .iter()
                .any(|p| p.to_string_lossy().ends_with("ignored-mismatches.jsonl"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_rejects_changed_body_and_extra_requests() {
        let root = test_root();
        let cassette = cassette(&root);
        let workspace = Path::new("/tmp/replay-workspace");
        let session = Session::start(Mode::Replay, &cassette, None, false, workspace).unwrap();
        let changed =
            r#"{"model":"m","messages":[{"content":"different"}],"tools":[{"type":"function"}]}"#;
        let response = request(&session, changed);
        assert!(response.contains("409 Conflict"), "{response}");
        let error = session.stop().unwrap_err().to_string();
        assert!(error.contains("rejected"), "{error}");
        assert!(
            error.contains("json_value at $.messages[0].content"),
            "{error}"
        );
        let session = Session::start(Mode::Replay, &cassette, None, false, workspace).unwrap();
        let valid = r#"{"model":"m","messages":[{"content":"work in /tmp/replay-workspace"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, valid).contains("200 OK"));
        assert!(request(&session, valid).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_accepts_equal_null_fields_and_rejects_a_changed_null() {
        let root = test_root();
        let cassette = root.join("null-fields.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"assistant","content":null}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, recorded).contains("200 OK"));
        session.stop().unwrap();

        let changed = recorded.replace("null", "\"changed\"");
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, &changed).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_progress_redacts_string_values_but_reports_shape() {
        let root = test_root();
        let cassette = cassette(&root);
        let workspace = Path::new("/tmp/replay-workspace");
        let session = Session::start(Mode::Replay, &cassette, None, false, workspace).unwrap();
        let changed =
            r#"{"model":"m","messages":[{"content":"different"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, changed).contains("409 Conflict"));
        let progress = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("cassette.jsonl.progress.json"))
            .find(|path| path.is_file())
            .unwrap();
        let text = std::fs::read_to_string(progress).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value["first_mismatch"]["string_lengths"],
            serde_json::json!({"expected": 23, "actual": 9})
        );
        assert_eq!(value["first_mismatch"]["first_difference_offset"], 0);
        assert!(!text.contains("different"));
        assert!(!text.contains("work in /tmp/replay-workspace"));
        assert!(session.stop().is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mismatch_evidence_keeps_numeric_output_limits_but_redacts_credentials() {
        let root = test_root();
        let cassette = root.join("limits.jsonl");
        let recorded = r#"{"model":"m","max_tokens":10,"access_token":"fixture-secret"}"#;
        let line = serde_json::json!({
            "request":{"method":"POST","url":"/v1/chat/completions","body":recorded},
            "response":{"status":200,"headers":{"content-type":"application/json"},"body":"{}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed = r#"{"model":"m","max_tokens":11,"access_token":"fixture-secret"}"#;
        assert!(request(&session, changed).contains("409 Conflict"));
        assert!(session.stop().is_err());
        let path = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().ends_with(".mismatch.json"))
            })
            .unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["expected"]["body"]["max_tokens"], 10);
        assert_eq!(value["actual"]["body"]["max_tokens"], 11);
        assert_eq!(value["actual"]["body"]["access_token"], "[redacted]");
        assert!(!text.contains("fixture-secret"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_preserves_distinct_tool_call_ids_in_a_response() {
        let root = test_root();
        let cassette = root.join("tool-calls.jsonl");
        let request_body = r#"{"model":"m","messages":[{"role":"user","content":"work"}]}"#;
        let response_body = r#"{"tool_calls":[{"id":"call_<asb-call-1>"},{"id":"call_<asb-call-2>"},{"id":"call_<asb-call-1>"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":request_body},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":response_body}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, request_body);
        let ids = response
            .split("call_asb-replay-")
            .skip(1)
            .map(|value| value.split('"').next().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 3, "{response}");
        assert_eq!(ids[0], ids[2], "{response}");
        assert_ne!(ids[0], ids[1], "{response}");
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_materializes_structured_identity_markers_in_responses() {
        let root = test_root();
        let cassette = root.join("structured-identity-response.jsonl");
        let request_body = r#"{"model":"m","messages":[{"role":"user","content":"work"}]}"#;
        let response_body = r#"{"tool_calls":[{"id":"<asb-tool-call-1>"}],"content":[{"id":"<asb-content-block-1>"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":request_body},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":response_body}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, request_body);
        assert!(response.contains("asb-replay-"), "{response}");
        assert!(!response.contains("<asb-tool-call-1>"), "{response}");
        assert!(!response.contains("<asb-content-block-1>"), "{response}");
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_preserves_materialized_protocol_ids_in_later_history() {
        let root = test_root();
        let cassette = root.join("materialized-history.jsonl");
        let initial = r#"{"model":"m","messages":[{"role":"user","content":"work"}]}"#;
        let history = r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"<asb-tool-call-1>","type":"function","function":{"name":"read","arguments":"{}"}},{"id":"<asb-tool-call-2>","type":"function","function":{"name":"write","arguments":"{}"}}]},{"role":"tool","tool_call_id":"<asb-tool-call-2>","content":"done"}]}"#;
        let first = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":initial},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"tool_calls\":[{\"id\":\"<asb-tool-call-1>\"},{\"id\":\"<asb-tool-call-2>\"}]}"}
        });
        let second = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":history},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{first}\n{second}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, initial);
        let ids = response
            .split("asb-replay-")
            .skip(1)
            .map(|suffix| format!("asb-replay-{}", suffix.split('"').next().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 2, "{response}");
        assert_ne!(ids[0], ids[1], "{response}");
        let replayed_history = history
            .replace("<asb-tool-call-1>", &ids[0])
            .replace("<asb-tool-call-2>", &ids[1]);
        assert!(request(&session, &replayed_history).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_opaque_openai_tool_call_ids_in_message_history() {
        let root = test_root();
        let cassette = root.join("opaque-tool-calls.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"call_11111111-1111-1111-1111-111111111111","type":"function","function":{"name":"read_file","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_11111111-1111-1111-1111-111111111111","content":"done"}]}"#;
        let replayed = r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"22222222-2222-2222-2222-222222222222","type":"function","function":{"name":"read_file","arguments":"{}"}}]},{"role":"tool","tool_call_id":"22222222-2222-2222-2222-222222222222","content":"done"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_legacy_tape_tool_call_markers_structurally() {
        let root = test_root();
        let cassette = root.join("legacy-tool-call-marker.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"<asb-call-2>","type":"function","function":{"name":"read_file","arguments":"{}"}}]},{"role":"tool","tool_call_id":"<asb-call-2>","content":"done"}]}"#;
        let replayed = r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"call_33333333-3333-3333-3333-333333333333","type":"function","function":{"name":"read_file","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_33333333-3333-3333-3333-333333333333","content":"done"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body":recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_normalizes_anthropic_content_tool_ids() {
        let root = test_root();
        let cassette = root.join("adapter-volatile-ids.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01ARecord","name":"read_file","input":{"path":"src/lib.rs"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01ARecord","content":"done"}]}],"temperature":0}"#;
        let replayed = r#"{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01BReplay","name":"read_file","input":{"path":"src/lib.rs"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01BReplay","content":"done"}]}],"temperature":0}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/messages", "body":recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request_to(&session, "/v1/messages", replayed);
        if !response.contains("200 OK") {
            let error = session.stop().unwrap_err();
            panic!("{response}\n{error}");
        }
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_rejects_oversized_request_during_streaming() {
        let root = test_root();
        let cassette = cassette(&root);
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let response = request(&session, &"x".repeat(16 * 1024 * 1024 + 1));
        assert!(response.contains("413 Payload Too Large"), "{response}");
        assert!(response.contains("request body exceeds 16 MiB"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_rejects_omitted_tool_turns_and_query_mutations() {
        let root = test_root();
        let cassette = root.join("responses.jsonl");
        let expected = r#"{"model":"m","input":[{"role":"user","content":"work"},{"type":"function_call_output","call_id":"old","output":"done"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": expected},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"call_<asb-call>\":\"call_<asb-call>\",\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let omitted_tool_turn =
            r#"{"model":"m","input":[{"role":"user","content":"work"}],"temperature":0.2}"#;
        assert!(request_to(&session, "/v1/responses", omitted_tool_turn).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        // A query can influence provider semantics. It must not be discarded
        // just because the path and the initial user item happen to match.
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(
            request_to(&session, "/v1/responses?api-version=2025-01-01", expected)
                .contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));

        // The whole original request remains replayable, including the tool
        // result. The proxy never fabricates or elides a local tool turn.
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/responses", expected).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_preserves_embedding_and_vision_exchanges() {
        let root = test_root();
        let cassette = root.join("probe.jsonl");
        let embedding = r#"{"model":"text-embedding-3-small","input":["memory"]}"#;
        // The recorder canonicalizes an omitted Anthropic temperature to 0,
        // so the cassette uses the same normalized wire request that the
        // replay proxy will compare.
        let probe = r#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"What color is this image? Reply with one word."}]}],"temperature":0}"#;
        let workload =
            r#"{"model":"m","messages":[{"role":"user","content":"work"}],"temperature":0}"#;
        let interaction = |body: &str| {
            serde_json::json!({
                "request": {"method":"POST", "url":"/v1/messages", "body":body},
                "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
            })
        };
        let embedding_interaction = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/embeddings", "body":embedding},
            "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{\"ok\":true}"}
        });
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                embedding_interaction,
                interaction(probe),
                interaction(workload)
            ),
        )
        .unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&session, "/v1/embeddings", embedding).contains("200 OK"));
        assert!(request_to(&session, "/v1/messages", probe).contains("200 OK"));
        assert!(request_to(&session, "/v1/messages", workload).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_does_not_skip_unmatched_embedding_or_vision_request() {
        for (path, body) in [
            (
                "/v1/embeddings",
                r#"{"model":"text-embedding-3-small","input":["memory"]}"#,
            ),
            (
                "/v1/messages",
                r#"{"model":"m","messages":[{"role":"user","content":"What color is this image? Reply with one word."}]}"#,
            ),
        ] {
            let root = test_root();
            let cassette = root.join("required.jsonl");
            let interaction = serde_json::json!({
                "request": {"method":"POST", "url":path, "body":body},
                "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{}"}
            });
            std::fs::write(&cassette, format!("{interaction}\n")).unwrap();
            let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
            assert!(
                request_to(
                    &session,
                    "/v1/messages",
                    r#"{"model":"m","messages":[{"role":"user","content":"different"}]}"#
                )
                .contains("409 Conflict")
            );
            let progress = std::fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.path().join("cassette.jsonl.progress.json"))
                .find(|path| path.is_file())
                .unwrap();
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(progress).unwrap()).unwrap();
            assert_eq!(
                value["consumed"], 0,
                "an unmatched recorded interaction was skipped"
            );
            assert!(session.stop().is_err());
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn record_rejects_oversized_upstream_response_during_streaming() {
        let root = test_root();
        let cassette = root.join("record.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            connection
                .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut incoming = [0u8; 8192];
            assert!(connection.read(&mut incoming).unwrap() > 0);
            connection
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let chunk = vec![b'x'; 65536];
            for _ in 0..256 {
                if connection.write_all(&chunk).is_err() {
                    return;
                }
            }
            let _ = connection.write_all(b"x");
        });
        let session =
            Session::start(Mode::Record, &cassette, Some(&upstream), false, &root).unwrap();
        let response = request(&session, "{}");
        assert!(response.contains("502 Bad Gateway"), "{response}");
        assert!(response.contains("upstream response body exceeds 16 MiB"));
        session.stop().unwrap();
        server.join().unwrap();
        assert!(!cassette.exists() || std::fs::metadata(&cassette).unwrap().len() == 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn records_then_replays_with_a_different_workspace() {
        let root = test_root();
        let cassette = root.join("record.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 8192];
            let _ = connection.read(&mut request).unwrap();
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
        });
        let session = Session::start(
            Mode::Record,
            &cassette,
            Some(&upstream),
            false,
            Path::new("/tmp/original-workspace"),
        )
        .unwrap();
        let original = r#"{"model":"m","messages":[{"content":"work in /tmp/original-workspace"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, original).contains("200 OK"));
        let completed = session.finish();
        completed.result.unwrap();
        assert!(completed.evidence.cleanup_confirmed);
        assert_eq!(completed.evidence.captures.len(), 1);
        let capture = &completed.evidence.captures[0];
        assert!(capture.complete);
        assert_eq!(capture.inference_requests, 1);
        assert_eq!(capture.output, cassette);
        assert_eq!(capture.bytes, std::fs::metadata(&cassette).unwrap().len());
        server.join().unwrap();
        // Even if a caller supplies an online endpoint for replay, no hop
        // receives it and the recorded response is served offline.
        let forbidden = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        forbidden.set_nonblocking(true).unwrap();
        let forbidden_url = format!("http://{}", forbidden.local_addr().unwrap());
        let session = Session::start(
            Mode::Replay,
            &cassette,
            Some(&forbidden_url),
            false,
            Path::new("replay-sweep-results/000-record/workspace-concurrency-1.asb-agent-runtime"),
        )
        .unwrap();
        let replay = r#"{"model":"m","messages":[{"content":"work in replay-sweep-results/000-record/workspace-concurrency-1.asb-agent-runtime"}],"tools":[{"type":"function"}]}"#;
        assert!(request(&session, replay).contains("200 OK"));
        session.stop().unwrap();
        assert_eq!(
            forbidden.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(replay_success_receipts(&root).len(), 1);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recording_preserves_parallel_calls_and_provider_tool_descriptors() {
        let root = test_root();
        let cassette = root.join("capabilities.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 16384];
            let count = connection.read(&mut request).unwrap();
            let observed = String::from_utf8_lossy(&request[..count]).into_owned();
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
            observed
        });
        let session =
            Session::start(Mode::Record, &cassette, Some(&upstream), false, &root).unwrap();
        let body = r#"{"model":"fixture","client_metadata":{"x-codex-installation-id":"fixture"},"parallel_tool_calls":true,"tools":[{"type":"web_search"},{"type":"image_generation"},{"type":"function","name":"fixture"}]}"#;
        assert!(request_to(&session, "/v1/responses", body).contains("200 OK"));
        session.stop().unwrap();
        let observed = server.join().unwrap();
        let body = observed.split_once("\r\n\r\n").unwrap().1;
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["parallel_tool_calls"], true);
        assert_eq!(value["tools"][0]["type"], "web_search");
        assert_eq!(value["tools"][1]["type"], "image_generation");
        assert_eq!(value["tools"][2]["name"], "fixture");
        let replay = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request_to(&replay, "/v1/responses", body).contains("200 OK"));
        replay.stop().unwrap();
        let replay = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed = body.replace("web_search", "different_tool");
        assert!(request_to(&replay, "/v1/responses", &changed).contains("409 Conflict"));
        assert!(replay.stop().is_err());
        let replay = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed = body.replace(
            "\"parallel_tool_calls\":true",
            "\"parallel_tool_calls\":false",
        );
        assert!(request_to(&replay, "/v1/responses", &changed).contains("409 Conflict"));
        assert!(replay.stop().is_err());
        // Historical tapes did not retain this setting in their comparison key.
        let legacy = root.join("legacy-capabilities.jsonl");
        let old_body = body.replace("\"parallel_tool_calls\":true,", "");
        let old = serde_json::json!({"request":{"method":"POST","url":"/v1/responses","body":old_body},"response":{"status":200,"headers":{"content-type":"application/json"},"body":"{}"}});
        std::fs::write(&legacy, format!("{old}\n")).unwrap();
        let replay = Session::start(Mode::Replay, &legacy, None, false, &root).unwrap();
        assert!(request_to(&replay, "/v1/responses", body).contains("200 OK"));
        replay.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn codex_recording_retains_private_call_id_relationships() {
        let root = test_root();
        let cassette = root.join("codex-correlation.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 16384];
            let count = connection.read(&mut request).unwrap();
            let observed = String::from_utf8_lossy(&request[..count]).into_owned();
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
            observed
        });
        let session = Session::start_for_agent(
            Mode::Record,
            &cassette,
            Some(&upstream),
            false,
            &root,
            Some("codex"),
            None,
        )
        .unwrap();
        let body = r#"{"model":"fixture","prompt_cache_key":"conversation-1","input":[{"type":"function_call_output","call_id":"call-a","output":"one"},{"type":"function_call_output","call_id":"call-b","output":"two"}]}"#;
        assert!(request_to(&session, "/v1/responses", body).contains("200 OK"));
        session.stop().unwrap();
        let forwarded = server.join().unwrap();
        assert!(!forwarded.contains("agent_record_metadata"));
        assert!(forwarded.contains("call-a") && forwarded.contains("call-b"));
        let row: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&cassette).unwrap().trim()).unwrap();
        assert_eq!(
            row["agent_record_metadata"],
            serde_json::json!({"schema_version":1,"conversation":"conversation-1","output_call_ids":["call-a","call-b"],"running_wait_ms":[null,null],"running_session_ids":[null,null]})
        );
        let normalized: serde_json::Value =
            serde_json::from_str(row["request"]["body"].as_str().unwrap()).unwrap();
        assert_eq!(normalized["input"][0]["call_id"], "call-a");
        assert_eq!(normalized["input"][1]["call_id"], "call-b");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn codex_replay_maps_running_session_in_streamed_followup_calls() {
        let root = test_root();
        let cassette = root.join("codex-running.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for index in 0..2 {
                let (mut connection, _) = listener.accept().unwrap();
                let mut data = [0u8; 16384];
                let _ = connection.read(&mut data).unwrap();
                let args = r#"{"session_id":111,"yield_time_ms":1000}"#;
                let item = serde_json::json!({"id":"fixture-poll","type":"function_call","name":"write_stdin","call_id":"poll","arguments":args});
                let events = [
                    serde_json::json!({"type":"response.function_call_arguments.delta","item_id":"fixture-poll","delta":args}),
                    serde_json::json!({"type":"response.function_call_arguments.done","item_id":"fixture-poll","arguments":args}),
                    serde_json::json!({"type":"response.output_item.done","item":item}),
                    serde_json::json!({"type":"response.completed","response":{"output":[item]}}),
                ];
                let body = if index == 0 {
                    events
                        .into_iter()
                        .map(|event| format!("data: {event}\n\n"))
                        .collect::<String>()
                } else {
                    "{}".into()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    if index == 0 {
                        "text/event-stream"
                    } else {
                        "application/json"
                    },
                    body.len(),
                    body
                );
                connection.write_all(response.as_bytes()).unwrap();
            }
        });
        let session = Session::start_for_agent(
            Mode::Record,
            &cassette,
            Some(&upstream),
            false,
            &root,
            Some("codex"),
            None,
        )
        .unwrap();
        let running = |id| {
            format!(
                "Chunk ID: abc\nWall time: 1.0 seconds\nProcess running with session ID {id}\nOutput:\npartial"
            )
        };
        let body = |id, include_poll| {
            let mut input = vec![
                serde_json::json!({"type":"function_call_output","call_id":"call","output":running(id)}),
            ];
            if include_poll {
                input.push(serde_json::json!({"type":"function_call","name":"write_stdin","arguments":serde_json::json!({"session_id":id,"yield_time_ms":1000}).to_string()}));
            }
            serde_json::json!({"model":"fixture","input":input}).to_string()
        };
        assert!(request_to(&session, "/v1/responses", &body(111, false)).contains("200 OK"));
        assert!(request_to(&session, "/v1/responses", &body(111, true)).contains("200 OK"));
        session.stop().unwrap();
        server.join().unwrap();
        let replay = Session::start_for_agent(
            Mode::Replay,
            &cassette,
            None,
            false,
            &root,
            Some("codex"),
            None,
        )
        .unwrap();
        let response = request_to(&replay, "/v1/responses", &body(222, false));
        assert!(response.contains("200 OK"), "{response}");
        assert!(
            response.contains("\\\"session_id\\\":222"),
            "rewritten response must use the live session"
        );
        let response = request_to(&replay, "/v1/responses", &body(222, true));
        assert!(response.contains("200 OK"), "{response}");
        replay.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_tool_attribution_is_recorded_without_forwarding_the_header() {
        let root = test_root();
        let cassette = root.join("native-attribution.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 8192];
            let count = connection.read(&mut request).unwrap();
            let observed = String::from_utf8_lossy(&request[..count]).to_lowercase();
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
            observed
        });
        let session =
            Session::start(Mode::Record, &cassette, Some(&upstream), false, &root).unwrap();
        let address = session
            .url()
            .trim_start_matches("http://")
            .trim_end_matches("/v1");
        let mut socket = TcpStream::connect(address).unwrap();
        let body = r#"{"model":"fixture"}"#;
        write!(socket, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nX-Asb-Native-Tool: v1:qwen-code:7\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.contains("200 OK"));
        session.stop().unwrap();
        assert!(!server.join().unwrap().contains("x-asb-native-tool"));
        let line = std::fs::read_to_string(&cassette).unwrap();
        let row: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(
            row["native_tool_context"],
            serde_json::json!({"agent":"qwen-code","ordinal":7})
        );
        assert!(row["request"]["headers"].get("x-asb-native-tool").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_consumes_only_exchanges_of_the_matched_native_tool() {
        let root = test_root();
        let cassette = root.join("native-replay.jsonl");
        let row = |body: &str, context: Option<serde_json::Value>| {
            let mut value = serde_json::json!({
                "request": {"method":"POST", "url":"/v1/chat/completions", "body":body},
                "response": {"status":200,"headers":{"content-type":"application/json"},"body":"{}"}
            });
            if let Some(context) = context {
                value["native_tool_context"] = context;
            }
            value.to_string()
        };
        let first = r#"{"model":"first"}"#;
        let nested = r#"{"model":"nested"}"#;
        let last = r#"{"model":"last"}"#;
        std::fs::write(
            &cassette,
            format!(
                "{}\n{}\n{}\n",
                row(first, None),
                row(
                    nested,
                    Some(serde_json::json!({"agent":"qwen-code","ordinal":7}))
                ),
                row(last, None)
            ),
        )
        .unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, first).contains("200 OK"));
        let control = "/v1/__asb_native_tool_consumed";
        assert!(
            request_to(&session, control, r#"{"agent":"qwen-code","ordinal":8}"#)
                .contains("204 No Content")
        );
        assert!(
            request_to(&session, control, r#"{"agent":"other-agent","ordinal":7}"#)
                .contains("204 No Content")
        );
        assert!(
            request_to(&session, control, r#"{"agent":"qwen-code","ordinal":-1}"#)
                .contains("400 Bad Request")
        );
        let progress_path = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("cassette.jsonl.progress.json"))
            .find(|path| path.is_file())
            .unwrap();
        let progress: serde_json::Value =
            serde_json::from_slice(&std::fs::read(progress_path).unwrap()).unwrap();
        assert_eq!(progress["consumed"], 1);
        assert!(
            request_to(&session, control, r#"{"agent":"qwen-code","ordinal":7}"#)
                .contains("204 No Content")
        );
        assert!(request(&session, last).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_ignores_volatile_claude_user_metadata() {
        let root = test_root();
        let cassette = root.join("record.jsonl");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 8192];
            let _ = connection.read(&mut request).unwrap();
            connection.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            ).unwrap();
        });
        let recorded = r#"{"model":"m","metadata":{"user_id":"{\"device_id\":\"recorded\",\"session_id\":\"<asb-uuid>\"}"},"messages":[{"content":{"device_id":"recorded","text":"work"}}]}"#;
        let session =
            Session::start(Mode::Record, &cassette, Some(&upstream), false, &root).unwrap();
        assert!(request(&session, recorded).contains("200 OK"));
        session.stop().unwrap();
        server.join().unwrap();

        let replayed = r#"{"model":"m","metadata":{"user_id":"{\"device_id\":\"replayed\",\"session_id\":\"<asb-uuid>\"}"},"messages":[{"content":{"device_id":"recorded","text":"work"}}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, replayed).contains("200 OK"));
        session.stop().unwrap();

        let changed_outside_metadata = r#"{"model":"m","metadata":{"user_id":"{\"device_id\":\"replayed-again\",\"session_id\":\"<asb-uuid>\"}"},"messages":[{"content":{"device_id":"changed","text":"work"}}]}"#;
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        assert!(request(&session, changed_outside_metadata).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_ignores_only_known_volatile_codex_client_metadata() {
        let root = test_root();
        let cassette = root.join("codex-client-metadata.jsonl");
        let recorded = r#"{"model":"m","client_metadata":{"root_turn_id":"recorded-root","session_id":"recorded-session","thread_id":"recorded-thread","turn_id":"recorded-turn","x-codex-installation-id":"recorded-install","x-codex-turn-metadata":"recorded-telemetry","x-codex-window-id":"recorded-window"},"input":[{"role":"user","content":"work"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let replayed = r#"{"model":"m","client_metadata":{"root_turn_id":"replayed-root","session_id":"replayed-session","thread_id":"replayed-thread","turn_id":"replayed-turn","x-codex-installation-id":"replayed-install","x-codex-turn-metadata":"replayed-telemetry","x-codex-window-id":"replayed-window"},"input":[{"role":"user","content":"work"}]}"#;
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed_content = replayed.replace("\"work\"", "\"changed\"");
        assert!(request_to(&session, "/v1/responses", &changed_content).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_ignores_only_opaque_codex_input_encrypted_content() {
        let root = test_root();
        let cassette = root.join("codex-encrypted-content.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call","name":"shell","arguments":"{}","encrypted_content":"recorded-opaque"},{"role":"user","content":"work"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let replayed = r#"{"model":"m","input":[{"type":"function_call","name":"shell","arguments":"{}","encrypted_content":{"new":"opaque"}},{"role":"user","content":"work"}]}"#;
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed_input = replayed.replace("\"work\"", "\"changed\"");
        assert!(request_to(&session, "/v1/responses", &changed_input).contains("409 Conflict"));
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_ignores_only_opaque_codex_input_call_id() {
        let root = test_root();
        let cassette = root.join("codex-input-call-id.jsonl");
        let recorded = r#"{"model":"m","input":[{"type":"function_call_output","call_id":"recorded-call","output":"fixed tool result"},{"role":"user","content":"work"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let replayed = r#"{"model":"m","input":[{"type":"function_call_output","call_id":"replayed-generated-call-id-with-a-different-shape","output":"fixed tool result"},{"role":"user","content":"work"}]}"#;
        assert!(request_to(&session, "/v1/responses", replayed).contains("200 OK"));
        session.stop().unwrap();

        let session = Session::start(Mode::Replay, &cassette, None, false, &root).unwrap();
        let changed_tool_result = replayed.replace("fixed tool result", "changed tool result");
        assert!(
            request_to(&session, "/v1/responses", &changed_tool_result).contains("409 Conflict")
        );
        assert!(session.stop().unwrap_err().to_string().contains("rejected"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_can_honor_recorded_response_delay() {
        let root = test_root();
        let cassette = cassette(&root);
        let line = std::fs::read_to_string(&cassette).unwrap();
        let mut interaction: serde_json::Value = serde_json::from_str(&line).unwrap();
        interaction["delay_ms"] = 200.into();
        std::fs::write(&cassette, format!("{interaction}\n")).unwrap();
        let session = Session::start(
            Mode::Replay,
            &cassette,
            None,
            true,
            Path::new("/tmp/replay-workspace"),
        )
        .unwrap();
        let valid = r#"{"model":"m","messages":[{"content":"work in /tmp/replay-workspace"}],"tools":[{"type":"function"}]}"#;
        let started = std::time::Instant::now();
        assert!(request(&session, valid).contains("200 OK"));
        assert!(started.elapsed() >= std::time::Duration::from_millis(180));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn built_in_proxy_is_materialized_beside_the_cassette() {
        let root = std::env::temp_dir().join(format!("asb-tape-test-{}", std::process::id()));
        let cassette = root.join("cassettes/run.jsonl");
        std::fs::create_dir_all(cassette.parent().unwrap()).unwrap();
        let resolved = resolve_executable(cassette.parent().unwrap(), Path::new(".")).unwrap();
        match resolved {
            ProxyExecutable::Builtin(path) => {
                assert_eq!(path, root.join("cassettes/.asb-tape-proxy.mjs"));
                assert!(
                    std::fs::read_to_string(path)
                        .unwrap()
                        .contains("http.createServer")
                );
            }
            ProxyExecutable::Override(_) => panic!("expected the embedded tape proxy"),
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_proxy_override_remains_supported() {
        // Environment changes are process-global, so exercise the command shape
        // directly rather than changing ASB_LLM_TAPE in a parallel test.
        let command = ProxyExecutable::Override("custom-tape".into())
            .command(Path::new("."))
            .unwrap();
        assert_eq!(command.get_program(), "custom-tape");
    }

    #[test]
    fn selected_normalizers_compose_and_reject_invalid_output() {
        let root = test_root();
        let scripts = [
            crate::agents::TapeNormalizationScript {
                id: "first",
                workloads: &["fixture"],
                tasks: &[],
                source: "export function normalizeRequest(request) { return { ...request.body, first: true }; } export function normalizeComparison(request) { return { ...request.body, compared: true }; }",
            },
            crate::agents::TapeNormalizationScript {
                id: "second",
                workloads: &["fixture"],
                tasks: &[],
                source: "export function normalizeRequest(request) { return { ...request.body, second: request.body.first }; }",
            },
        ];
        let entry = super::materialize_normalizers(&root, &scripts)
            .unwrap()
            .unwrap();
        let source = format!(
            "import {{ normalizeRequest, normalizeComparison }} from '{}'; console.log(JSON.stringify(normalizeComparison({{ body: normalizeRequest({{ body: {{}} }}) }})));",
            entry.display()
        );
        let output = std::process::Command::new("node")
            .args(["--input-type=module", "--eval", &source])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::json!({ "first": true, "second": true, "compared": true })
        );
        let invalid = [crate::agents::TapeNormalizationScript {
            id: "invalid",
            workloads: &["fixture"],
            tasks: &[],
            source: "export function normalizeRequest() { return null; }",
        }];
        let invalid_entry = super::materialize_normalizers(&root, &invalid)
            .unwrap()
            .unwrap();
        let invalid_source = format!(
            "import {{ normalizeRequest }} from '{}'; normalizeRequest({{ body: {{}} }});",
            invalid_entry.display()
        );
        let invalid = std::process::Command::new("node")
            .args(["--input-type=module", "--eval", &invalid_source])
            .output()
            .unwrap();
        assert!(!invalid.status.success());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid must return"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn codex_normalizer_is_selected_by_agent_and_preserves_semantic_input() {
        let root = test_root();
        let scripts =
            crate::agents::tape_normalization_scripts("codex", "swe-bench", Some("fixture"));
        assert_eq!(scripts.len(), 1);
        let entry = super::materialize_normalizers(&root, &scripts)
            .unwrap()
            .unwrap();
        let source = format!(
            "import {{ normalizeRequest }} from '{}'; console.log(JSON.stringify(normalizeRequest({{ body: {{ input: [{{ call_id: 'local-id', output: 'Tool result: 1.2 seconds\\nMetadata: fixed' }}], client_metadata: {{ session_id: 'ephemeral' }}, prompt: 'keep this' }} }})));",
            entry.display()
        );
        let output = std::process::Command::new("node")
            .args(["--input-type=module", "--eval", &source])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value.pointer("/input/0/call_id").unwrap(),
            "<asb-codex-input-call-id>"
        );
        assert_eq!(
            value.pointer("/input/0/output").unwrap(),
            "Tool result: <asb-tool-time> seconds\nMetadata: fixed"
        );
        assert_eq!(
            value.pointer("/client_metadata/session_id").unwrap(),
            "<asb-codex-client-metadata>"
        );
        assert_eq!(value["prompt"], "keep this");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn agent_and_workload_selection_reaches_the_running_proxy() {
        let root = test_root();
        let cassette = root.join("codex-selected-normalizer.jsonl");
        let recorded = r#"{"model":"m","client_metadata":{"session_id":"recorded"},"input":[{"role":"user","content":"strict prompt"}]}"#;
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/responses", "body": recorded},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: None,
                cpu_affinity: None,
                strip_proxy_v1: false,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                workspace: &root,
                agent: Some("codex"),
                workload: Some("swe-bench"),
                task: Some("fixture"),
                custom_normalization: None,
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        let replayed = recorded.replace("recorded", "replayed");
        assert!(request_to(&session, "/v1/responses", &replayed).contains("200 OK"));
        session.stop().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn frozen_project_policy_reaches_embedded_replay_session() {
        use crate::project::replay_normalization::{FrozenNormalizer, FrozenPolicy};
        let root = test_root();
        let inputs = root.join("inputs");
        let results = root.join("results/private");
        std::fs::create_dir(&inputs).unwrap();
        let cassette = inputs.join("custom-policy.jsonl");
        let recorded = r#"{"model":"m","messages":[{"role":"user","content":"solve"},{"role":"tool","content":"seed=1"}]}"#;
        let source = b"export function normalizeToolResult({text}) { return text.replace(/seed=\\d+/, 'seed=<seed>'); }";
        let policy = crate::proxy::CustomNormalization {
            policy: FrozenPolicy::from_normalizers(vec![FrozenNormalizer {
                id: "seed".into(),
                source: source.to_vec(),
                sha256: crate::cassette::digest(source),
                selectors: crate::project::replay_normalization::ProfileSelectors {
                    workloads: Some(vec!["fixture".into()]),
                    ..Default::default()
                },
            }])
            .unwrap(),
            workload: "fixture".into(),
            agent: "pi".into(),
            family: None,
            task: "one".into(),
        };
        let line = serde_json::json!({
            "request": {"method":"POST", "url":"/v1/chat/completions", "body": recorded.replace("seed=1", "seed=<seed>"), "custom_normalization_sha256": policy.policy.sha256},
            "response": {"status":200, "headers":{"content-type":"application/json"}, "body":"{\"ok\":true}"}
        });
        std::fs::write(&cassette, format!("{line}\n")).unwrap();
        let session = Session::start_for_agent_at(
            Mode::Replay,
            &cassette,
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: Some(&results),
                cpu_affinity: None,
                strip_proxy_v1: false,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                workspace: &root,
                agent: Some("pi"),
                workload: Some("fixture"),
                task: Some("one"),
                custom_normalization: Some(policy),
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        )
        .unwrap();
        assert!(request(&session, &recorded.replace("seed=1", "seed=2")).contains("200 OK"));
        session.stop().unwrap();
        assert_eq!(std::fs::read_dir(&inputs).unwrap().count(), 1);
        let evidence = std::fs::read_dir(&results)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().ends_with(".normalization.json"))
            })
            .expect("normalizer observations survive proxy cleanup");
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(evidence).unwrap()).unwrap();
        assert_eq!(value["profiles"][0]["id"], "seed");
        assert_eq!(value["profiles"][0]["observations"], 1);
        assert_eq!(value["profiles"][0]["changed"], 1);
        assert_eq!(
            value["count_scope"],
            "result-block-visits-including-repeated-history"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_project_normalizer_reports_profile_before_proxy_ready() {
        use crate::project::replay_normalization::{
            FrozenNormalizer, FrozenPolicy, ProfileSelectors,
        };
        let root = test_root();
        let source = b"export function normalizeToolResult({text}) { this is invalid";
        let policy = crate::proxy::CustomNormalization {
            policy: FrozenPolicy::from_normalizers(vec![FrozenNormalizer {
                id: "broken-fixture".into(),
                source: source.to_vec(),
                sha256: crate::cassette::digest(source),
                selectors: ProfileSelectors {
                    workloads: Some(vec!["fixture".into()]),
                    ..Default::default()
                },
            }])
            .unwrap(),
            workload: "fixture".into(),
            agent: "pi".into(),
            family: None,
            task: "one".into(),
        };
        std::fs::write(root.join("capture.jsonl"), "").unwrap();
        let error = match Session::start_for_agent_at(
            Mode::Replay,
            &root.join("capture.jsonl"),
            None,
            false,
            crate::tape::AgentContext {
                replay_receipt_dir: None,
                cpu_affinity: None,
                strip_proxy_v1: false,
                ignore_provider_mismatch: false,
                ignore_provider_unconsumed: false,
                workspace: &root,
                agent: Some("pi"),
                workload: Some("fixture"),
                task: Some("one"),
                custom_normalization: Some(policy),
                recorder: None,
                invocation_dir: &root,
                perfetto_observer: None,
                perfetto_trace_id: None,
                perfetto_report: None,
            },
        ) {
            Ok(_) => panic!("malformed normalizer unexpectedly started"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("broken-fixture"), "{error}");
        assert!(
            error.contains("check the selected project normalizer module"),
            "{error}"
        );
        assert!(
            !error.contains("this is invalid"),
            "source content must remain private"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn proxy_chain_is_ordered_from_agent_to_provider() {
        assert_eq!(
            parse_chain("llmtape, audit, redact").unwrap(),
            vec!["llmtape", "audit", "redact"]
        );
        assert!(parse_chain(" , ").is_err());
    }
}
