//! Private content binding primitives for sweep continuation.
use crate::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(not(unix), test))]
use std::process::{Command, Stdio};
use std::time::Duration;
#[cfg(any(not(unix), test))]
use std::time::Instant;

const HELPER: &str = include_str!("../../assets/benchmarks/asb_fingerprint.py");
#[cfg(all(test, unix))]
thread_local! {
    static INITIAL_SEAL_ERROR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}
#[cfg(all(test, unix))]
fn capture_initial_seal_error(stage: &str, error: &Error) {
    INITIAL_SEAL_ERROR.set(Some(format!("{stage}: {error}")));
}
#[cfg(all(test, unix))]
pub(super) fn take_initial_seal_error() -> Option<String> {
    INITIAL_SEAL_ERROR.take()
}
pub(super) mod campaigns;
const MAX_REQUEST: usize = 16 * 1024 * 1024;
pub(super) mod completed;
pub(super) use completed::replicas::Observer as ReplicaObserver;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Root {
    pub name: String,
    pub path: PathBuf,
    #[serde(default = "location_bound")]
    pub bind_location: bool,
    #[serde(default)]
    pub direct_file: bool,
}

fn location_bound() -> bool {
    true
}

impl Root {
    pub(super) fn path(name: impl Into<String>, path: PathBuf) -> Self {
        Self {
            name: name.into(),
            path,
            bind_location: true,
            direct_file: false,
        }
    }
    pub(super) fn executable() -> Result<Self, Error> {
        let path = std::env::current_exe().map_err(crate::io_error)?;
        Ok(Self {
            name: "asb-executable".into(),
            path,
            bind_location: false,
            direct_file: true,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fingerprint {
    pub schema_version: u32,
    pub digest: String,
    pub bytes: u64,
    pub nodes: u64,
}

impl Fingerprint {
    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.digest.len() == 64
            && self.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            && self.bytes <= 64 * 1024u64.pow(3)
            && self.nodes <= 2_000_000
    }
}

// Deliberately not Debug/Serialize: the private key must not enter diagnostics.
pub(super) struct Snapshotter {
    key: [u8; 32],
    python: PathBuf,
}

/// Borrow every potentially large value. Field order matches the old sorted
/// serde_json::Value projection, including each root object, byte for byte.
#[derive(Serialize)]
struct Request<'a> {
    context: &'a Value,
    environment: bool,
    exclude: &'a [&'a str],
    key: &'a str,
    roots: RootViews<'a>,
}
struct RootViews<'a>(&'a [Root]);
impl Serialize for RootViews<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct View<'a> {
            bind_location: bool,
            direct_file: bool,
            name: &'a str,
            path: &'a Path,
        }
        serializer.collect_seq(self.0.iter().map(|root| View {
            bind_location: root.bind_location,
            direct_file: root.direct_file,
            name: &root.name,
            path: &root.path,
        }))
    }
}
fn encode_request(
    key: &[u8; 32],
    roots: &[Root],
    context: &Value,
    environment: bool,
    exclude: &[&str],
) -> Result<Vec<u8>, Error> {
    struct Buffer {
        bytes: Vec<u8>,
        exceeded: bool,
    }
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_REQUEST.saturating_sub(self.bytes.len()) {
                self.exceeded = true;
                return Err(std::io::Error::other(
                    "checkpoint request exceeds its bound",
                ));
            }
            self.bytes.reserve_exact(bytes.len());
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut buffer = Buffer {
        bytes: Vec::new(),
        exceeded: false,
    };
    let request = Request {
        context,
        environment,
        exclude,
        key: &key,
        roots: RootViews(roots),
    };
    if serde_json::to_writer(&mut buffer, &request).is_err() {
        return Err(Error::Input(
            if buffer.exceeded {
                "checkpoint input description exceeds 16 MiB; select a smaller batch"
            } else {
                "cannot encode private checkpoint inputs; no input values were logged"
            }
            .into(),
        ));
    }
    Ok(buffer.bytes)
}

fn fingerprint_operation(error: Error, operation: &'static str) -> Error {
    match error {
        Error::Run(message)
            if message.starts_with("fingerprint input changed during verification") =>
        {
            Error::Run(format!("{message}; operation={operation}"))
        }
        other => other,
    }
}

fn fingerprint_root_category(name: &str) -> &'static str {
    if name == "asb-executable" {
        "executable"
    } else if name.starts_with("runtime-source-") {
        "runtime"
    } else if name.starts_with("project-") && name.ends_with("-python") {
        "project-python"
    } else if name.starts_with("project-") && name.ends_with("-tools") {
        "project-tools"
    } else if name.starts_with("project-") && name.ends_with("-workloads") {
        "project-workloads"
    } else if name.starts_with("project-") {
        "project-other"
    } else if name.starts_with("campaign-") {
        "campaign"
    } else if matches!(name, "outcome" | "start" | "prepared" | "allocation") {
        "campaign-record"
    } else if name.starts_with("generation-") {
        "campaign-generation"
    } else if name.starts_with("output-") {
        "campaign-output"
    } else if name.starts_with("evidence-") {
        "campaign-evidence"
    } else {
        "other"
    }
}

fn fingerprint_helper_error(bytes: &[u8], roots: &[Root]) -> Option<Error> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let object = value.as_object()?;
    if object.get("schema_version") != Some(&json!(1)) {
        return None;
    }
    let code = object.get("error_code")?.as_str()?;
    if code == "input_changed" && object.len() == 4 {
        let index = usize::try_from(object.get("root_index")?.as_u64()?).ok()?;
        let root = roots.get(index)?;
        let stage = object.get("stage")?.as_str()?;
        if !matches!(stage, "observe" | "open" | "read" | "final_check") {
            return None;
        }
        return Some(Error::Run(format!(
            "fingerprint input changed during verification; root-index={index}; root-category={}; stage={stage}",
            fingerprint_root_category(&root.name)
        )));
    }
    if object.len() != 2 {
        return None;
    }
    let reason = match code {
        "resource_bound" => "fingerprint resource bound exceeded",
        "input_changed" => "fingerprint input changed during verification",
        "unsupported_input" => "fingerprint input type or symlink is unsupported",
        "permission_denied" => "fingerprint input permission denied",
        _ => "fingerprint verification failed",
    };
    Some(Error::Run(reason.into()))
}

impl Snapshotter {
    pub(super) fn open(directory: &Path, python: PathBuf) -> Result<Self, Error> {
        if let Ok(metadata) = std::fs::symlink_metadata(directory)
            && !metadata.is_dir()
        {
            return Err(Error::Input(
                "checkpoint directory must be a real directory, not a symlink or file".into(),
            ));
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(directory).map_err(crate::io_error)?;
        let key_path = directory.join("key");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&key_path) {
            Ok(mut file) => {
                let mut key = [0; 32];
                fill_random(&mut key)?;
                file.write_all(&key)
                    .and_then(|()| file.sync_all())
                    .map_err(crate::io_error)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(crate::io_error(error)),
        }
        let metadata = std::fs::symlink_metadata(&key_path).map_err(crate::io_error)?;
        if !metadata.is_file() || metadata.len() != 32 {
            return Err(Error::Input("checkpoint key is missing or invalid; preserve the old results and start a fresh sweep".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::Input("checkpoint key permissions are not private; protect its existing key with mode 0600 before continuing".into()));
            }
        }
        let mut key = [0; 32];
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        options
            .open(&key_path)
            .and_then(|mut file| file.read_exact(&mut key))
            .map_err(crate::io_error)?;
        Ok(Self { key, python })
    }

    pub(super) fn fingerprint(
        &self,
        roots: &[Root],
        context: &Value,
        environment: bool,
        exclude: &[&str],
    ) -> Result<Fingerprint, Error> {
        self.fingerprint_with_timeout(
            roots,
            context,
            environment,
            exclude,
            Duration::from_secs(130),
        )
    }

    // Real-child tests exercise the same exchange with a short allowance.
    fn fingerprint_with_timeout(
        &self,
        roots: &[Root],
        context: &Value,
        environment: bool,
        exclude: &[&str],
        timeout: Duration,
    ) -> Result<Fingerprint, Error> {
        let request = encode_request(&self.key, roots, context, environment, exclude)?;
        #[cfg(unix)]
        let bytes = crate::helper_exchange::run(
            &self.python,
            HELPER,
            &request,
            crate::helper_exchange::Policy {
                request_bytes: MAX_REQUEST,
                response_bytes: 2048,
                timeout,
            },
        )
        .map_err(|reason| {
            Error::Run(format!(
                "checkpoint inputs could not be sealed; no input values were logged; {reason}"
            ))
        })?;
        #[cfg(not(unix))]
        let bytes = self.legacy_exchange(&request, timeout)?;
        if let Some(error) = fingerprint_helper_error(&bytes, roots) {
            return Err(error);
        }
        let fingerprint: Fingerprint = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Run("checkpoint helper returned an invalid digest".into()))?;
        if !fingerprint.valid() {
            return Err(Error::Run(
                "checkpoint helper returned an invalid or unbounded digest".into(),
            ));
        }
        Ok(fingerprint)
    }

    // Preserve the former non-Unix route without claiming cancellable Windows
    // pipes or Linux descendant-custody qualification for it.
    #[cfg(not(unix))]
    fn legacy_exchange(&self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, Error> {
        let mut child = Command::new(&self.python)
            .args(["-I", "-S", "-B", "-c", HELPER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| {
                Error::Input("checkpoint hashing needs a usable local Python 3 interpreter".into())
            })?;
        let send = child
            .stdin
            .take()
            .expect("private helper stdin")
            .write_all(&request);
        if send.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Io(
                "cannot send private checkpoint input description".into(),
            ));
        }
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::Run(
                        "checkpoint hashing exceeded its deadline or helper wait failed".into(),
                    ));
                }
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|_| Error::Io("cannot collect checkpoint digest".into()))?;
        if output.stdout.len() > 2048 || !output.status.success() {
            return Err(Error::Run("checkpoint inputs could not be sealed (missing, changing, unsupported or excessive input); no input values were logged".into()));
        }
        Ok(output.stdout)
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/unit/checkpoint_transport.rs"]
mod transport_tests;

pub(super) struct Inputs {
    directory: PathBuf,
    snapshotter: Snapshotter,
    roots: Vec<Root>,
    context: Value,
    initial: Fingerprint,
    // A collector-teardown repair must retain the original seal for campaign
    // evidence, while checking the repaired executable's closure for changes
    // during this continuation.
    stability: Option<Fingerprint>,
    runtime: Option<(Vec<crate::runtime_inputs::Dependency>, PathBuf)>,
}

pub(super) struct ResumeRequest<'a> {
    pub mode: Option<crate::tape::Mode>,
    pub replay_sources: &'a [PathBuf],
    pub invocation_dir: &'a Path,
    pub allow_collector_teardown_repair: bool,
    pub prior_asb_executable: Option<&'a Path>,
    /// Permit only a non-executing recovery operation to inspect a campaign
    /// after an ASB executable update. All non-executable sealed roots must
    /// remain identical.
    pub metadata_only_executable_drift: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedInputSeal {
    schema_version: u32,
    status: String,
    scope: String,
    roots: Vec<Root>,
    initial: Fingerprint,
    #[serde(default)]
    stability: Option<Fingerprint>,
    r#final: Option<Fingerprint>,
}

impl SavedInputSeal {
    fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1
            || self.scope != "input-stability-only-not-a-resume-receipt"
            || !self.initial.valid()
            || self.roots.len() > 100000
            || match self.status.as_str() {
                "pending" => self.r#final.is_some() || self.stability.is_some(),
                "stable" => match &self.stability {
                    Some(stability) => {
                        !stability.valid() || self.r#final.as_ref() != Some(stability)
                    }
                    None => self.r#final.as_ref() != Some(&self.initial),
                },
                _ => true,
            }
        {
            return Err(resume_error(
                "the previous sweep does not have stable or pending declared inputs",
            ));
        }
        Ok(())
    }
}

impl Inputs {
    pub(super) fn begin(
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
        mode: Option<crate::tape::Mode>,
        replay_sources: &[PathBuf],
        invocation_dir: &Path,
    ) -> Result<Self, Error> {
        #[cfg(all(test, unix))]
        let state = Self::build(parent, results, plan, mode, replay_sources, invocation_dir)
            .inspect_err(|error| {
                capture_initial_seal_error("build", error);
            })?;
        #[cfg(not(all(test, unix)))]
        let state = Self::build(parent, results, plan, mode, replay_sources, invocation_dir)?;
        #[cfg(all(test, unix))]
        state.publish("pending", None).inspect_err(|error| {
            capture_initial_seal_error("publish", error);
        })?;
        #[cfg(not(all(test, unix)))]
        state.publish("pending", None)?;
        if plan.execution.is_some() {
            state.reserve_campaigns(results, plan)?;
        }
        Ok(state)
    }

    /// Verify existing declared inputs without replacing their historical seal.
    /// A killed owner can leave a pending seal; completed outcomes still need
    /// their separate immutable evidence checks before any execution is skipped.
    pub(super) fn resume(
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
        request: ResumeRequest<'_>,
    ) -> Result<Self, Error> {
        let directory = results.join(".checkpoint");
        if !std::fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir())
            || !std::fs::symlink_metadata(directory.join("key"))
                .is_ok_and(|metadata| metadata.is_file() && metadata.len() == 32)
        {
            return Err(resume_error(
                "the original private input checkpoint is missing",
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(directory.join("inputs.json"))
            .map_err(|_| resume_error("the original input seal is missing"))?;
        let metadata = file.metadata().map_err(crate::io_error)?;
        if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
            return Err(resume_error(
                "the original input seal is not a bounded regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(crate::io_error)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(resume_error(
                "the original input seal exceeds its size limit",
            ));
        }
        let saved: SavedInputSeal = serde_json::from_slice(&bytes)
            .map_err(|_| resume_error("the original input seal is malformed"))?;
        saved.validate()?;
        if plan.execution.is_some() {
            campaigns::verify_private_inputs(results, plan)?;
            campaigns::verify_current_normalization(parent, results, plan, request.invocation_dir)?;
        }
        let mut current = Self::build(
            parent,
            results,
            plan,
            request.mode,
            request.replay_sources,
            request.invocation_dir,
        )?;
        let collector_teardown_repair = current.initial != saved.initial
            && current.allows_collector_teardown_repair(
                &saved,
                plan.execution.is_some(),
                request.mode,
                request.allow_collector_teardown_repair,
                request.prior_asb_executable,
            );
        let metadata_only_executable_drift = current.initial != saved.initial
            && current.allows_metadata_only_executable_drift(
                &saved,
                plan.execution.is_some(),
                request.mode,
                request.metadata_only_executable_drift,
                request.prior_asb_executable,
            );
        if current.initial != saved.initial
            && !collector_teardown_repair
            && !metadata_only_executable_drift
        {
            return Err(resume_error(
                "the executable, configuration, runtime, environment or replay inputs changed; a collector teardown repair requires --allow-collector-teardown-repair plus --prior-asb-executable that reproduces the original input seal",
            ));
        }
        // Campaign reservation manifests are immutable declarations made
        // before any replica ran. A verified teardown-only binary repair must
        // continue to validate those declarations against their original seal,
        // not reject them merely because the collector implementation changed.
        if collector_teardown_repair {
            let repaired_stability = current.initial.clone();
            current.initial = saved.initial.clone();
            current.stability = Some(repaired_stability);
        } else if metadata_only_executable_drift {
            // Receipt reconciliation never executes an agent. Preserve the
            // original seal for provenance, while using the verified repaired
            // executable closure as the stability baseline for its final
            // read-only reuse check.
            current.stability = Some(current.initial.clone());
            current.initial = saved.initial.clone();
        }
        if plan.execution.is_some() {
            current.verify_campaign_reservations(results, plan)?;
        }
        Ok(current)
    }

    /// A metadata-only operation, never an Inputs capability returned to workers.
    /// Current credentials/runtime environment are deliberately not compared to
    /// the execution seal: no provider, agent or evaluator can be called here.
    pub(super) fn recover_recordings(
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
    ) -> Result<Vec<Value>, Error> {
        Self::recovery_inputs(parent, results, plan)?
            .recover_recording_publications(parent, results, plan)
    }

    pub(super) fn recover_continuation(
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
    ) -> Result<Value, Error> {
        Self::recovery_inputs(parent, results, plan)?
            .recover_continuation_link(parent, results, plan)
    }

    /// Explicitly preserve a collector-only failed slot. Ordinary resume later
    /// validates the receipt and re-admits only that slot.
    pub(super) fn recover_collector_teardown(
        &self,
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
    ) -> Result<Value, Error> {
        self.recover_collector_teardown_slot(parent, results, plan)
    }

    /// Explicitly preserve a stopped failed batch with no completed outcome.
    /// Ordinary resume later rebuilds its execution-private directories.
    pub(super) fn recover_outcome_free_batch(
        &self,
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
    ) -> Result<Value, Error> {
        self.recover_outcome_free_batch_inner(parent, results, plan)
    }

    fn recovery_inputs(
        _parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
    ) -> Result<Self, Error> {
        use crate::runner::campaign::reading;
        let directory = results.join(".checkpoint");
        let saved: SavedInputSeal = serde_json::from_slice(&reading::bounded_relative(
            &directory,
            Path::new("inputs.json"),
            16 * 1024 * 1024,
        )?)
        .map_err(|_| resume_error("original input seal is malformed"))?;
        saved.validate()?;
        if reading::bounded_relative(&directory, Path::new("key"), 32)?.len() != 32 {
            return Err(resume_error("original checkpoint key is invalid"));
        }
        if plan.entries.is_empty() {
            return Err(resume_error("no original configuration"));
        }
        let (root, _) = crate::project::load(results)?;
        let candidate = crate::python_runtime::project_python(&root);
        let python = if candidate.is_file() {
            candidate
        } else {
            PathBuf::from("python3")
        };
        let snapshotter = Snapshotter::open(&directory, python)?;
        // Saved execution roots may include the departed controller's procfs
        // executable or now-uninstalled runtimes. Publication recovery reads
        // retained metadata/payloads only; it must not rediscover those tools.
        let mut roots = campaigns::input_roots(results, plan)?;
        roots.push(Root::path(
            "recovery-original-input-seal",
            directory.join("inputs.json"),
        ));
        roots.push(Root::path(
            "recovery-original-index",
            results.join("plan.json"),
        ));
        roots.push(Root::path("recovery-original-key", directory.join("key")));
        Ok(Self {
            directory,
            snapshotter,
            roots,
            context: json!({"protocol":"asb-publication-recovery-file-stability-v1","scope":"not-execution-admission"}),
            initial: saved.initial,
            stability: None,
            runtime: None,
        })
    }

    fn build(
        parent: &Path,
        results: &Path,
        plan: &super::plan::SweepPlan,
        mode: Option<crate::tape::Mode>,
        replay_sources: &[PathBuf],
        invocation_dir: &Path,
    ) -> Result<Self, Error> {
        let directory = results.join(".checkpoint");
        let mut roots = vec![
            Root::executable()?,
            Root::path("selection-plan", results.join("plan.json")),
        ];
        // Seal the actual recorder(s) selected by the immutable replay plans.
        // Legacy raw cassettes always use the historical llmtape format.
        let mut recorder_names = BTreeSet::new();
        if mode == Some(crate::tape::Mode::Replay) && plan.execution.is_some() {
            for layout in plan.read_campaigns(results)? {
                for input in &layout.plan.replay_inputs {
                    recorder_names.insert(
                        input
                            .recorder
                            .as_deref()
                            .unwrap_or(crate::proxy::legacy_recorder_name())
                            .to_owned(),
                    );
                }
            }
            if recorder_names.is_empty() {
                recorder_names.insert(crate::proxy::legacy_recorder_name().to_owned());
            }
        } else if mode == Some(crate::tape::Mode::Replay) {
            recorder_names.insert(crate::proxy::legacy_recorder_name().to_owned());
        } else if mode.is_some() {
            let adapter = crate::proxy::default_recorder()
                .ok_or_else(|| resume_error("no recording proxy is registered"))?;
            recorder_names.insert(adapter.name().to_owned());
        }
        let mut recorder_runtime = Vec::new();
        let mut recorder_files = BTreeSet::new();
        for name in &recorder_names {
            recorder_files.extend(crate::proxy::input_files(name, invocation_dir)?);
            recorder_runtime.extend(crate::proxy::runtime_inputs(name, invocation_dir)?);
        }
        // Keep existing root labels for historical single-recorder seals.
        for (index, path) in recorder_files.into_iter().enumerate() {
            roots.push(Root::path(format!("proxy-execution-file-{index}"), path));
        }
        if plan.execution.is_some() {
            roots.extend(campaigns::input_roots(results, plan)?);
        } else if mode == Some(crate::tape::Mode::Replay) {
            for (index, path) in replay_sources.iter().enumerate() {
                roots.push(Root::path(
                    format!("replay-source-{index}"),
                    std::path::absolute(path).map_err(crate::io_error)?,
                ));
            }
        }
        let mut projects = BTreeSet::new();
        let mut python = PathBuf::from("python3");
        for entry in &plan.entries {
            let (root, _) = crate::project::load_for_invocation(
                &parent.join(&entry.reference),
                Some(invocation_dir),
            )?;
            projects.insert(root.canonicalize().map_err(crate::io_error)?);
        }
        for (index, root) in projects.iter().enumerate() {
            let (_, config) = crate::project::load(root)?;
            let candidate = crate::python_runtime::project_python(root);
            if candidate.is_file() {
                python = candidate;
            }
            for (name, path) in [
                ("configuration", root.join(".asb/project.toml")),
                ("tools", crate::project::resolve(root, &config.tools_dir)),
                (
                    "workloads",
                    crate::project::environment_path("ASB_WORKLOAD_DIR", invocation_dir)
                        .unwrap_or_else(|| crate::project::resolve(root, &config.workloads_dir)),
                ),
                ("python", root.join(".asb/python")),
            ] {
                roots.push(Root::path(format!("project-{index}-{name}"), path));
            }
        }
        // The seal binds declared ASB inputs through the concrete project,
        // adapter, recorder and collector roots above.  Do not infer inputs
        // from arbitrary ambient environment values: shell-maintained values
        // such as `_`, `PWD`, and `OLDPWD` can happen to name regular files
        // and differ between otherwise identical invocations, making a safe
        // interrupted-sweep continuation impossible.
        let planned_runtime = crate::runtime_inputs::for_plan(parent, plan, mode, invocation_dir)?;
        let mut runtime = planned_runtime.dependencies.clone();
        runtime.extend(recorder_runtime);
        runtime.push(crate::runtime_inputs::Dependency::Python {
            path: python.clone(),
            site: false,
        });
        let runtime_paths = crate::runtime_inputs::discover_at(&python, &runtime, invocation_dir)?;
        planned_runtime.verify_disabled()?;
        for (index, path) in runtime_paths.into_iter().enumerate() {
            roots.push(Root::path(format!("runtime-source-{index}"), path));
        }
        let snapshotter = Snapshotter::open(&directory, python)?;
        // Continuation binds the declared project, runtime, adapter, recorder
        // and collector inputs above.  Ambient process state is deliberately
        // not an execution input: a resumed sweep may legitimately be
        // launched through a different terminal, shell or service manager.
        // Credentials are re-admitted for every live attempt and must never
        // be retained as checkpoint material.
        let context = json!({"protocol":"asb-input-seal-v1","scope":"declared-project-inputs"});
        let initial = snapshotter
            .fingerprint(&roots, &context, false, &[])
            .map_err(|error| fingerprint_operation(error, "initial-input-seal"))?;
        planned_runtime.verify_disabled()?;
        let state = Self {
            directory,
            snapshotter,
            roots,
            context,
            initial,
            stability: None,
            runtime: Some((runtime, invocation_dir.to_path_buf())),
        };
        Ok(state)
    }

    pub(super) fn finish(mut self) -> Result<(), Error> {
        self.finish_borrowed()
    }

    pub(super) fn finish_borrowed(&mut self) -> Result<(), Error> {
        match self.final_fingerprint() {
            Ok(after) => self.publish(
                if after.digest == self.stability.as_ref().unwrap_or(&self.initial).digest {
                    "stable"
                } else {
                    "changed"
                },
                Some(&after),
            ),
            Err(error) => {
                #[cfg(all(test, unix))]
                capture_initial_seal_error("final fingerprint", &error);
                let _ = self.publish("unavailable", None);
                Err(error)
            }
        }
    }

    /// Completed-only campaign reuse has no newly admitted work to settle.
    /// Recheck inputs without rewriting the original seal/provenance locators.
    pub(super) fn verify_stable_borrowed(&mut self) -> Result<(), Error> {
        if self.final_fingerprint()? != *self.stability.as_ref().unwrap_or(&self.initial) {
            return Err(resume_error(
                "declared inputs changed while reusing completed campaigns",
            ));
        }
        Ok(())
    }

    fn final_fingerprint(&mut self) -> Result<Fingerprint, Error> {
        if let Some((runtime, invocation_dir)) = &self.runtime {
            let paths = crate::runtime_inputs::discover_at(
                &self.snapshotter.python,
                runtime,
                invocation_dir,
            )?;
            self.roots
                .retain(|root| !root.name.starts_with("runtime-source-"));
            for (index, path) in paths.into_iter().enumerate() {
                self.roots
                    .push(Root::path(format!("runtime-source-{index}"), path));
            }
        }
        self.snapshotter
            .fingerprint(&self.roots, &self.context, false, &[])
            .map_err(|error| fingerprint_operation(error, "final-input-seal"))
    }

    fn publish(&self, status: &str, after: Option<&Fingerprint>) -> Result<(), Error> {
        let content = serde_json::to_vec_pretty(&json!({"schema_version":1,"status":status,
            "scope":"input-stability-only-not-a-resume-receipt", "roots":self.roots,
            "initial":self.initial,"stability":self.stability,"final":after}))
        .map_err(|_| Error::Io("cannot encode private input seal".into()))?;
        let temporary = self.directory.join(format!(
            ".state-{}",
            crate::workloads::TaskIdentity::local("input-seal", None).attempt_id
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(crate::io_error)?;
        file.write_all(&content)
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&temporary, self.directory.join("inputs.json")))
            .map_err(crate::io_error)
    }
}

/// This is an explicit operator override for an ASB executable repair that is
/// limited to collector teardown. The old whole-input digest cannot identify a
/// changed executable separately, so retain the campaign's immutable evidence
/// checks and require every non-executable declared root to remain structurally
/// identical. It never enables a fresh run, live/record mode, or a pending
/// input seal.
impl Inputs {
    fn allows_metadata_only_executable_drift(
        &self,
        saved: &SavedInputSeal,
        campaign: bool,
        mode: Option<crate::tape::Mode>,
        requested: bool,
        prior_asb_executable: Option<&Path>,
    ) -> bool {
        if !requested
            || !campaign
            || mode != Some(crate::tape::Mode::Replay)
            || saved.status != "stable"
        {
            return false;
        }
        let Some(prior_asb_executable) = prior_asb_executable else {
            return false;
        };
        let mut historical_roots = saved.roots.clone();
        let mut saved_executables: Vec<_> = historical_roots
            .iter_mut()
            .filter(|root| root.name == "asb-executable")
            .collect();
        let current_executables: Vec<_> = self
            .roots
            .iter()
            .filter(|root| root.name == "asb-executable")
            .collect();
        if saved_executables.len() != 1
            || current_executables.len() != 1
            || saved_executables[0].bind_location
            || !saved_executables[0].direct_file
        {
            return false;
        }
        saved_executables[0].path = match std::path::absolute(prior_asb_executable) {
            Ok(path) => path,
            Err(_) => return false,
        };
        saved_executables.len() == 1
            && current_executables.len() == 1
            && !saved_executables[0].bind_location
            && saved_executables[0].direct_file
            && current_executables[0].bind_location == saved_executables[0].bind_location
            && current_executables[0].direct_file == saved_executables[0].direct_file
            && saved
                .roots
                .iter()
                .filter(|root| root.name != "asb-executable")
                .eq(self
                    .roots
                    .iter()
                    .filter(|root| root.name != "asb-executable"))
            && self
                .snapshotter
                .fingerprint(&historical_roots, &self.context, false, &[])
                .is_ok_and(|fingerprint| fingerprint == saved.initial)
    }

    fn allows_collector_teardown_repair(
        &self,
        saved: &SavedInputSeal,
        campaign: bool,
        mode: Option<crate::tape::Mode>,
        requested: bool,
        prior_asb_executable: Option<&Path>,
    ) -> bool {
        if !requested
            || !campaign
            || mode != Some(crate::tape::Mode::Replay)
            || saved.status != "stable"
        {
            return false;
        }
        let Some(prior_asb_executable) = prior_asb_executable else {
            return false;
        };
        let mut historical_roots = saved.roots.clone();
        let mut saved_executables: Vec<_> = historical_roots
            .iter_mut()
            .filter(|root| root.name == "asb-executable")
            .collect();
        let current_executables: Vec<_> = self
            .roots
            .iter()
            .filter(|root| root.name == "asb-executable")
            .collect();
        if saved_executables.len() != 1
            || current_executables.len() != 1
            || saved_executables[0].bind_location
            || !saved_executables[0].direct_file
        {
            return false;
        }
        saved_executables[0].path = match std::path::absolute(prior_asb_executable) {
            Ok(path) => path,
            Err(_) => return false,
        };
        current_executables[0].bind_location == saved_executables[0].bind_location
            && current_executables[0].direct_file == saved_executables[0].direct_file
            && saved
                .roots
                .iter()
                .filter(|root| root.name != "asb-executable")
                .eq(self
                    .roots
                    .iter()
                    .filter(|root| root.name != "asb-executable"))
            && self
                .snapshotter
                .fingerprint(&historical_roots, &self.context, false, &[])
                .is_ok_and(|fingerprint| fingerprint == saved.initial)
    }
}

fn resume_error(reason: &str) -> Error {
    Error::Input(format!(
        "cannot resume this sweep: {reason}; existing results were not replaced; restore the original inputs or run without --resume for a fresh sweep"
    ))
}

#[cfg(unix)]
fn fill_random(bytes: &mut [u8]) -> Result<(), Error> {
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(bytes))
        .map_err(|_| Error::Io("cannot generate a private checkpoint key".into()))
}

#[cfg(not(unix))]
fn fill_random(_: &mut [u8]) -> Result<(), Error> {
    Err(Error::Input(
        "secure checkpoint key generation is unavailable on this host".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_change_diagnostics_are_bounded_and_do_not_echo_private_inputs() {
        let roots = [
            Root::path("runtime-source-SECRET", "/SECRET/path".into()),
            Root::path("SECRET-name", "/SECRET/other".into()),
        ];
        let response = json!({
            "schema_version": 1,
            "error_code": "input_changed",
            "root_index": 0,
            "stage": "final_check",
        });
        let error = fingerprint_helper_error(&serde_json::to_vec(&response).unwrap(), &roots)
            .unwrap()
            .to_string();
        assert!(error.contains("root-index=0; root-category=runtime; stage=final_check"));
        assert!(!error.contains("SECRET"));
        let error = fingerprint_operation(Error::Run(error), "initial-input-seal").to_string();
        assert!(error.contains("operation=initial-input-seal"));

        for invalid in [
            json!({"schema_version":1,"error_code":"input_changed","root_index":2,"stage":"open"}),
            json!({"schema_version":1,"error_code":"input_changed","root_index":-1,"stage":"open"}),
            json!({"schema_version":1,"error_code":"input_changed","root_index":0,"stage":"SECRET"}),
            json!({"schema_version":1,"error_code":"input_changed","root_index":0,"stage":"open","extra":"SECRET"}),
            json!({"schema_version":1,"error_code":"resource_bound","root_index":0,"stage":"open"}),
        ] {
            assert!(
                fingerprint_helper_error(&serde_json::to_vec(&invalid).unwrap(), &roots).is_none()
            );
        }
        let legacy = json!({"schema_version":1,"error_code":"input_changed"});
        assert!(
            fingerprint_helper_error(&serde_json::to_vec(&legacy).unwrap(), &roots)
                .unwrap()
                .to_string()
                .contains("fingerprint input changed")
        );
        assert_eq!(
            fingerprint_root_category("project-9-python"),
            "project-python"
        );
        assert_eq!(fingerprint_root_category("SECRET"), "other");
    }

    #[test]
    fn executable_root_is_a_durable_path_not_a_process_lifetime_alias() {
        let root = Root::executable().unwrap();
        assert_eq!(root.name, "asb-executable");
        assert!(root.direct_file);
        assert!(!root.bind_location);
        assert!(root.path.is_file());
        #[cfg(target_os = "linux")]
        assert!(!root.path.starts_with("/proc/"));
    }

    #[test]
    fn accepts_the_supported_bounded_fingerprint_node_limit() {
        let fingerprint = Fingerprint {
            schema_version: 1,
            digest: "a".repeat(64),
            bytes: 0,
            nodes: 2_000_000,
        };
        assert!(fingerprint.valid());
        assert!(
            !Fingerprint {
                nodes: 2_000_001,
                ..fingerprint
            }
            .valid()
        );
    }

    #[test]
    fn collector_teardown_override_revalidates_original_non_executable_inputs() {
        let directory = Directory::new();
        let current_executable = directory.0.join("asb");
        let prior_executable = directory.0.join("asb-before-repair");
        let configuration_path = directory.0.join("benchmark.toml");
        std::fs::write(&current_executable, "original executable").unwrap();
        std::fs::write(&prior_executable, "original executable").unwrap();
        std::fs::write(&configuration_path, "original configuration").unwrap();
        let executable = Root {
            name: "asb-executable".into(),
            path: current_executable,
            bind_location: false,
            direct_file: true,
        };
        let configuration = Root::path("configuration", configuration_path.clone());
        let state = directory.0.join("state");
        let snapshotter = Snapshotter::open(&state, "python3".into()).unwrap();
        let context = json!({"protocol":"fixture"});
        let fingerprint = snapshotter
            .fingerprint(
                &[executable.clone(), configuration.clone()],
                &context,
                false,
                &[],
            )
            .unwrap();
        let saved = SavedInputSeal {
            schema_version: 1,
            status: "stable".into(),
            scope: "input-stability-only-not-a-resume-receipt".into(),
            roots: vec![executable.clone(), configuration.clone()],
            initial: fingerprint.clone(),
            stability: None,
            r#final: Some(fingerprint),
        };
        let inputs = Inputs {
            directory: state,
            snapshotter,
            roots: vec![executable.clone(), configuration.clone()],
            context,
            initial: saved.initial.clone(),
            stability: None,
            runtime: None,
        };
        std::fs::write(&executable.path, "repaired executable").unwrap();
        assert!(inputs.allows_collector_teardown_repair(
            &saved,
            true,
            Some(crate::tape::Mode::Replay),
            true,
            Some(&prior_executable),
        ));
        std::fs::write(&configuration_path, "changed configuration").unwrap();
        assert!(!inputs.allows_collector_teardown_repair(
            &saved,
            true,
            Some(crate::tape::Mode::Replay),
            true,
            Some(&prior_executable),
        ));
    }

    #[test]
    fn metadata_only_executable_drift_requires_unchanged_non_executable_inputs() {
        let directory = Directory::new();
        let executable = directory.0.join("asb");
        let prior_executable = directory.0.join("asb-before-repair");
        let configuration_path = directory.0.join("benchmark.toml");
        std::fs::write(&executable, "original executable").unwrap();
        std::fs::write(&prior_executable, "original executable").unwrap();
        std::fs::write(&configuration_path, "original configuration").unwrap();
        let state = directory.0.join("state");
        let snapshotter = Snapshotter::open(&state, "python3".into()).unwrap();
        let roots = vec![
            Root {
                name: "asb-executable".into(),
                path: executable.clone(),
                bind_location: false,
                direct_file: true,
            },
            Root::path("configuration", configuration_path.clone()),
        ];
        let context = json!({"protocol":"fixture"});
        let fingerprint = snapshotter
            .fingerprint(&roots, &context, false, &[])
            .unwrap();
        let saved = SavedInputSeal {
            schema_version: 1,
            status: "stable".into(),
            scope: "input-stability-only-not-a-resume-receipt".into(),
            roots: roots.clone(),
            initial: fingerprint.clone(),
            stability: None,
            r#final: Some(fingerprint),
        };
        let inputs = Inputs {
            directory: state,
            snapshotter,
            roots,
            context,
            initial: saved.initial.clone(),
            stability: None,
            runtime: None,
        };
        std::fs::write(&executable, "repaired executable").unwrap();
        assert!(inputs.allows_metadata_only_executable_drift(
            &saved,
            true,
            Some(crate::tape::Mode::Replay),
            true,
            Some(&prior_executable),
        ));
        std::fs::write(&configuration_path, "changed configuration").unwrap();
        let changed = Inputs {
            roots: vec![
                Root {
                    name: "asb-executable".into(),
                    path: executable,
                    bind_location: false,
                    direct_file: true,
                },
                Root::path("configuration", configuration_path),
            ],
            ..inputs
        };
        assert!(!changed.allows_metadata_only_executable_drift(
            &saved,
            true,
            Some(crate::tape::Mode::Replay),
            true,
            Some(&prior_executable),
        ));
    }

    #[test]
    fn collector_teardown_repair_keeps_the_repaired_closure_stable() {
        let directory = Directory::new();
        let executable = directory.0.join("asb");
        let configuration = directory.0.join("benchmark.toml");
        std::fs::write(&executable, "original executable").unwrap();
        std::fs::write(&configuration, "original configuration").unwrap();
        let state = directory.0.join("state");
        let snapshotter = Snapshotter::open(&state, "python3".into()).unwrap();
        let roots = vec![
            Root {
                name: "asb-executable".into(),
                path: executable.clone(),
                bind_location: false,
                direct_file: true,
            },
            Root::path("configuration", configuration),
        ];
        let context = json!({"protocol":"fixture"});
        let original = snapshotter
            .fingerprint(&roots, &context, false, &[])
            .unwrap();
        std::fs::write(&executable, "repaired executable").unwrap();
        let repaired = snapshotter
            .fingerprint(&roots, &context, false, &[])
            .unwrap();
        let mut inputs = Inputs {
            directory: state.clone(),
            snapshotter,
            roots,
            context,
            initial: original.clone(),
            stability: Some(repaired.clone()),
            runtime: None,
        };

        inputs.verify_stable_borrowed().unwrap();
        inputs.finish_borrowed().unwrap();
        let saved: SavedInputSeal =
            serde_json::from_slice(&std::fs::read(state.join("inputs.json")).unwrap()).unwrap();
        saved.validate().unwrap();
        assert_eq!(saved.initial, original);
        assert_eq!(saved.stability, Some(repaired.clone()));
        assert_eq!(saved.r#final, Some(repaired));
    }

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let directory = std::env::temp_dir()
                .join(crate::workloads::TaskIdentity::local("checkpoint", None).attempt_id);
            std::fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn fingerprint_reports_unsupported_input_without_leaking_its_path() {
        let directory = Directory::new();
        let link = directory.0.join("secret-input-name");
        std::os::unix::fs::symlink("secret-input-name", &link).unwrap();
        let snapshotter = Snapshotter::open(&directory.0.join("state"), "python3".into()).unwrap();
        let error = snapshotter
            .fingerprint(&[Root::path("fixture", link)], &json!(null), false, &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("fingerprint input type or symlink is unsupported"));
        assert!(!error.contains("secret-input-name"));
    }

    #[test]
    fn keyed_content_binding_is_private_stable_and_sensitive_to_input_changes() {
        let directory = Directory::new();
        let file = directory.0.join("input");
        std::fs::write(&file, "one").unwrap();
        let state = directory.0.join("state");
        let snapshotter = Snapshotter::open(&state, "python3".into()).unwrap();
        let roots = [Root::path("runtime", file.clone())];
        let context = json!({"model":"logical-model","private-test-value":"never expose this"});
        let original = snapshotter
            .fingerprint(&roots, &context, false, &[])
            .unwrap();
        assert!(original.valid());
        assert!(
            !serde_json::to_string(&original)
                .unwrap()
                .contains("never expose")
        );
        let reopened = Snapshotter::open(&state, "python3".into()).unwrap();
        assert_eq!(
            original.digest,
            reopened
                .fingerprint(&roots, &context, false, &[])
                .unwrap()
                .digest
        );
        std::fs::write(file, "two").unwrap();
        assert_ne!(
            original.digest,
            reopened
                .fingerprint(&roots, &context, false, &[])
                .unwrap()
                .digest
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(state.join("key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn malformed_existing_keys_are_preserved_instead_of_regenerated() {
        let directory = Directory::new();
        std::fs::write(directory.0.join("key"), "existing malformed key").unwrap();
        assert!(Snapshotter::open(&directory.0, "python3".into()).is_err());
        assert_eq!(
            std::fs::read_to_string(directory.0.join("key")).unwrap(),
            "existing malformed key"
        );
    }

    #[test]
    fn input_stability_records_distinguish_stable_changed_and_unavailable() {
        for (action, status) in [
            ("none", "stable"),
            ("change", "changed"),
            ("fifo", "unavailable"),
        ] {
            let directory = Directory::new();
            let input = directory.0.join("input");
            std::fs::write(&input, "before").unwrap();
            let state = directory.0.join("state");
            let snapshotter = Snapshotter::open(&state, "python3".into()).unwrap();
            let roots = vec![Root::path("declared-input", input.clone())];
            let context = json!({"scope":"unit-fixture"});
            let initial = snapshotter
                .fingerprint(&roots, &context, false, &[])
                .unwrap();
            let inputs = Inputs {
                directory: state.clone(),
                snapshotter,
                roots,
                context,
                initial,
                stability: None,
                runtime: None,
            };
            inputs.publish("pending", None).unwrap();
            if action == "change" {
                std::fs::write(&input, "after").unwrap();
            }
            #[cfg(unix)]
            if action == "fifo" {
                std::fs::remove_file(&input).unwrap();
                // The FIFO is owned by this fixture; hashing must reject it
                // without opening/blocking on a writer.
                assert!(
                    Command::new("python3")
                        .args([
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            "import os,sys; os.mkfifo(sys.argv[1], 0o600)"
                        ])
                        .arg(&input)
                        .status()
                        .unwrap()
                        .success()
                );
            }
            #[cfg(not(unix))]
            if action == "fifo" {
                continue;
            }
            assert_eq!(inputs.finish().is_ok(), action != "fifo");
            let record: Value =
                serde_json::from_slice(&std::fs::read(state.join("inputs.json")).unwrap()).unwrap();
            assert_eq!(record["status"], status);
            assert_eq!(record["scope"], "input-stability-only-not-a-resume-receipt");
            if action == "none" {
                assert_eq!(record["initial"]["digest"], record["final"]["digest"]);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_checkpoint_directory_and_nonprivate_key_are_not_accepted() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = Directory::new();
        let target = directory.0.join("target");
        std::fs::create_dir(&target).unwrap();
        let link = directory.0.join("redirect");
        symlink(&target, &link).unwrap();
        assert!(Snapshotter::open(&link, "python3".into()).is_err());
        assert!(!target.join("key").exists());
        Snapshotter::open(&target, "python3".into()).unwrap();
        let key = std::fs::read(target.join("key")).unwrap();
        std::fs::set_permissions(target.join("key"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(Snapshotter::open(&target, "python3".into()).is_err());
        assert_eq!(std::fs::read(target.join("key")).unwrap(), key);
    }
}
