//! Private task protocol, above the generic JSON-lines transport. These types
//! preserve the existing wire and are not workload evaluation-kind registries.
use super::Evaluation;
use super::controller::decode_base64;
use super::session::{
    BaselineEvidence, DatasetIdentity, ProcessLifetime, ResourceDisposition, TaskIdentity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

const DEFAULT_AGENT_TIMEOUT_SECONDS: f64 = 900.0;
// Four adapter-owned sidecars plus the three fixed replay sidecars.  The
// aggregate byte budget remains unchanged.
const MAX_EXPORTED_ARTIFACTS: usize = 8;
const MAX_EXPORTED_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EventKind {
    Ready,
    Paused,
    #[serde(rename = "release_accepted")]
    ReleaseAccepted,
    #[serde(rename = "activation_accepted")]
    ActivationAccepted,
    PreparationFailed,
    SnapshotSupervisor,
    Output,
    ExecutionEnded,
    Completed,
    Submission,
    Evaluated,
    Error,
    Closed,
    #[serde(rename = "initial-material")]
    InitialMaterial,
}

impl EventKind {
    pub fn of(value: &Value) -> Option<Self> {
        serde_json::from_value(value.get("event")?.clone()).ok()
    }
}

/// Only the operations emitted by the Rust task session. Python's additional
/// execute/capture/cancel operations remain available to its existing callers.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Request<'a> {
    Agent {
        #[serde(flatten)]
        payload: Box<AgentRequest<'a>>,
    },
    Resume {
        exec_id: &'a Value,
    },
    Activate {
        exec_id: &'a Value,
    },
    Evaluate {
        timeout: u64,
    },
    Close,
    SupervisorAck {
        token: &'a str,
        status: &'a str,
    },
    #[serde(rename = "initial-material")]
    InitialMaterial {
        binary: &'a Path,
    },
}

#[derive(Serialize)]
pub(super) struct AgentRequest<'a> {
    pub binary: &'a Path,
    pub project_root: &'a Path,
    pub preparation_seconds: Option<f64>,
    pub timeout: f64,
    /// Upper bound for a quiet controller after this agent finishes. Collector
    /// settlement and cohort barriers may delay capture and grading.
    pub idle_timeout_seconds: u64,
    pub tools_root: &'a Path,
    pub bootstrap: &'a crate::install::GuestBootstrap,
    pub measure_target: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub observe_snapshot_supervisor: bool,
    pub project_configuration: String,
    pub environment: serde_json::Map<String, Value>,
    pub network: Option<String>,
    /// Controller-owned private host directory for bounded opaque guest
    /// artifacts. This is transport state, never durable benchmark evidence.
    pub artifact_output: &'a Path,
    pub private_inputs: Vec<PrivateInput>,
    /// Optional workload-owned executables to stage for guest preparation.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub auxiliary_tools: std::collections::BTreeMap<String, std::path::PathBuf>,
    pub request: Value,
}

/// A runner-sealed, bounded host file staged only into the owned guest-private
/// directory.  The controller verifies both length and digest before upload.
#[derive(Serialize)]
pub(super) struct PrivateInput {
    pub source: std::path::PathBuf,
    pub target: String,
    pub bytes: u64,
    pub sha256: String,
}

impl Request<'_> {
    pub fn value(&self) -> Result<Value, String> {
        serde_json::to_value(self).map_err(|_| "cannot encode workload request".into())
    }
}

/// Retains the selected-instance validation and historical optional budget
/// fallback. Extra invocation fields remain forward compatible.
pub(super) struct ReadyTask {
    pub identity: TaskIdentity,
    pub prompt: String,
    pub guest_workspace: String,
    pub baseline: BaselineEvidence,
    pub agent_timeout: f64,
}

impl ReadyTask {
    pub fn decode(
        event: &Value,
        workload: &str,
        task: &str,
        dataset: &DatasetIdentity,
    ) -> Result<Self, String> {
        if EventKind::of(event) != Some(EventKind::Ready) {
            return Err("official task did not become ready".into());
        }
        let invocation = &event["invocation"];
        let identity: TaskIdentity = serde_json::from_value(invocation["identity"].clone())
            .map_err(|_| "official task returned invalid identity")?;
        if identity.workload != workload
            || identity.task_id != task
            || identity.dataset.as_ref() != Some(dataset)
        {
            return Err("prepared task does not match the selected dataset instance".into());
        }
        let prompt = invocation["prompt"]
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= 64 * 1024)
            .ok_or("official task returned invalid public instructions")?
            .to_owned();
        let guest_workspace = invocation["workspace"]
            .as_str()
            .filter(|path| path.starts_with('/') && !path.contains(".."))
            .ok_or("official task returned invalid environment workspace")?
            .to_owned();
        let baseline: BaselineEvidence = serde_json::from_value(invocation["baseline"].clone())
            .map_err(|_| "official baseline evidence is invalid")?;
        if !baseline.supports_evaluation(super::SavedEvaluationKind::Known(
            super::KnownEvaluationKind::UpstreamHarness,
        )) {
            return Err("official task definition does not establish baseline identity".into());
        }
        let agent_timeout = invocation
            .get("agent_timeout_seconds")
            .and_then(Value::as_f64)
            .unwrap_or(DEFAULT_AGENT_TIMEOUT_SECONDS);
        if !agent_timeout.is_finite() || !(0.001..=86400.0).contains(&agent_timeout) {
            return Err("official task returned an invalid agent time budget".into());
        }
        Ok(Self {
            identity,
            prompt,
            guest_workspace,
            baseline,
            agent_timeout,
        })
    }
}

/// A completion cannot reach evaluation until guest metadata confirms either
/// quiescence or the declared namespace-owned service handoff. Measurement
/// boundary/attachment checks remain in the measured execution phase.
pub(super) struct CompletedExecution {
    metadata: crate::agents::driver::GuestResult,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    code: i32,
    elapsed_ms: Option<u128>,
}

#[cfg(test)]
pub(crate) fn integration_import_replay_identity(
    metadata: Value,
    artifact_output: &Path,
) -> Option<crate::measurements::turns::NativeReplayIdentity> {
    let event = serde_json::json!({"event":"completed","result":{
        "exit_code":0,"stdout":"","stderr":"","elapsed_seconds":0,
        "metadata":metadata
    }});
    CompletedExecution::decode_with_artifacts(
        &event,
        ProcessLifetime::Quiesce,
        Some(artifact_output),
    )
    .unwrap()
    .metadata
    .replay_observation
}

impl CompletedExecution {
    #[cfg(test)]
    pub fn decode(event: &Value, lifetime: ProcessLifetime) -> Result<Self, String> {
        Self::decode_with_artifacts(event, lifetime, None)
    }

    pub fn decode_with_artifacts(
        event: &Value,
        lifetime: ProcessLifetime,
        artifact_output: Option<&Path>,
    ) -> Result<Self, String> {
        if EventKind::of(event) != Some(EventKind::Completed) {
            return Err("unexpected isolated execution event".into());
        }
        let result = &event["result"];
        let inline_identity = result["metadata"].get("replay_observation").is_some();
        let mut metadata: crate::agents::driver::GuestResult =
            serde_json::from_value(result["metadata"].clone())
                .map_err(|_| "guest returned invalid agent result metadata")?;
        if !metadata.exported_artifacts.is_empty() {
            let optional = metadata
                .exported_artifacts
                .iter()
                .filter(|receipt| receipt.kind == crate::agents::driver::REPLAY_IDENTITY_ARTIFACT)
                .cloned()
                .collect::<Vec<_>>();
            metadata
                .exported_artifacts
                .retain(|receipt| receipt.kind != crate::agents::driver::REPLAY_IDENTITY_ARTIFACT);
            if !metadata.exported_artifacts.is_empty() {
                import_guest_artifacts(
                    &mut metadata,
                    artifact_output.ok_or("guest artifact export directory is unavailable")?,
                )?;
            }
            let optional_fits = optional.len() == 1
                && !inline_identity
                && metadata.exported_artifacts.len() < MAX_EXPORTED_ARTIFACTS
                && !metadata
                    .exported_artifacts
                    .iter()
                    .any(|receipt| receipt.filename == optional[0].filename)
                && metadata
                    .exported_artifacts
                    .iter()
                    .try_fold(optional[0].bytes, |total, receipt| {
                        total.checked_add(receipt.bytes)
                    })
                    .is_some_and(|total| total <= MAX_EXPORTED_ARTIFACT_BYTES);
            if optional_fits {
                let required = std::mem::take(&mut metadata.exported_artifacts);
                metadata.exported_artifacts = optional;
                if artifact_output
                    .and_then(|output| import_guest_artifacts(&mut metadata, output).ok())
                    .is_none()
                {
                    metadata.replay_observation = None;
                    eprintln!("ASB: optional replay identity artifact was unavailable or invalid");
                }
                metadata.exported_artifacts = required;
            } else if !optional.is_empty() {
                metadata.replay_observation = None;
                eprintln!(
                    "ASB: optional replay identity artifact had conflicting or oversized receipts"
                );
            }
        }
        if result.get("process_termination").is_some()
            || result.get("process_termination_diagnostic").is_some()
        {
            let forwarded = crate::process_termination::Observation::from_record(result);
            if forwarded.process_termination_diagnostic.is_some()
                || matches!((forwarded.process_termination, metadata.observation.process_termination), (Some(left), Some(right)) if left != right)
            {
                metadata.observation = crate::process_termination::Observation::malformed();
            }
        }
        let delegated = lifetime == ProcessLifetime::ThroughEvaluation
            && result["workload_processes_retained"].as_bool() == Some(true)
            && metadata.workload_owner.as_ref().is_some_and(|owner| {
                owner.controller_namespace > 1
                    && owner.guest_namespace > 1
                    && owner.controller_namespace != owner.guest_namespace
                    && owner.token.len() == 32
                    && owner.token.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        if !metadata.tree_quiesced && !delegated {
            return Err(
                "isolated agent process tree was not confirmed stopped before evaluation".into(),
            );
        }
        Ok(Self {
            metadata,
            stdout: decode_base64(&result["stdout"])?,
            stderr: decode_base64(&result["stderr"])?,
            code: result["exit_code"].as_i64().unwrap_or(1).clamp(0, 255) as i32,
            elapsed_ms: result["elapsed_seconds"]
                .as_f64()
                .filter(|seconds| seconds.is_finite() && (0.0..=86410.0).contains(seconds))
                .map(|seconds| (seconds * 1000.0).round() as u128),
        })
    }

    pub fn metadata(&self) -> &crate::agents::driver::GuestResult {
        &self.metadata
    }

    pub fn into_execution(self) -> Result<super::session::ExecutionResult, String> {
        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(self.code << 8)
        };
        #[cfg(not(unix))]
        return Err("isolated execution requires Unix".into());
        Ok(super::session::ExecutionResult {
            collector_errors: Vec::new(),
            output_error: None,
            output: std::process::Output {
                status,
                stdout: self.stdout,
                stderr: self.stderr,
            },
            metadata: self.metadata,
            elapsed_ms: self.elapsed_ms,
        })
    }
}

/// Restore small, receipt-bound guest sidecars after they have crossed the
/// Docker archive channel. The controller JSON message carries only these
/// receipts, never sidecar bytes.
fn import_guest_artifacts(
    metadata: &mut crate::agents::driver::GuestResult,
    output: &Path,
) -> Result<(), String> {
    if metadata.exported_artifacts.len() > MAX_EXPORTED_ARTIFACTS {
        return Err("guest exported artifact count exceeds its bound".into());
    }
    let mut kinds = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut total = 0u64;
    for receipt in &metadata.exported_artifacts {
        let valid_kind = !receipt.kind.is_empty()
            && receipt.kind.len() <= 128
            && receipt
                .kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        let valid_filename = receipt
            .filename
            .strip_prefix("artifact-")
            .is_some_and(|suffix| matches!(suffix, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7"));
        let valid_digest = receipt.sha256.len() == 64
            && receipt
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        total = total
            .checked_add(receipt.bytes)
            .ok_or("guest exported artifacts exceed their aggregate bound")?;
        if !valid_kind
            || !valid_filename
            || !valid_digest
            || receipt.bytes > MAX_EXPORTED_ARTIFACT_BYTES
            || (receipt.kind == crate::agents::driver::REPLAY_IDENTITY_ARTIFACT
                && receipt.bytes > 1024 * 1024)
            || total > MAX_EXPORTED_ARTIFACT_BYTES
            || !kinds.insert(&receipt.kind)
            || !names.insert(&receipt.filename)
        {
            return Err("guest artifact receipt is invalid".into());
        }
        let bytes = read_guest_artifact(
            &output.join(&receipt.filename),
            receipt.bytes,
            &receipt.sha256,
        )?;
        match receipt.kind.as_str() {
            crate::agents::driver::LOCAL_TOOL_TRANSCRIPT_ARTIFACT => {
                if metadata.local_tool_transcript.is_some() {
                    return Err("guest replay sidecar was duplicated in its result record".into());
                }
                metadata.local_tool_transcript = Some(bytes);
            }
            crate::agents::driver::DETERMINISTIC_MANIFEST_ARTIFACT => {
                if metadata.deterministic_manifest.is_some() {
                    return Err("guest replay sidecar was duplicated in its result record".into());
                }
                metadata.deterministic_manifest = Some(bytes);
            }
            crate::agents::driver::NATIVE_TRACE_ARTIFACT => {
                if metadata.native_trace.is_some() {
                    return Err("guest replay sidecar was duplicated in its result record".into());
                }
                metadata.native_trace = Some(bytes);
            }
            crate::agents::driver::NATIVE_TOOL_SIDECAR_ARTIFACT => {
                if metadata.native_tool_sidecar.is_some() {
                    return Err(
                        "guest native-tool sidecar was duplicated in its result record".into(),
                    );
                }
                metadata.native_tool_sidecar = Some(bytes);
            }
            crate::agents::driver::DEFERRED_COLLECTION_ARTIFACT => {
                if metadata.deferred_collection.is_some() {
                    return Err("guest deferred adapter collection was duplicated".into());
                }
                metadata.deferred_collection = Some(bytes);
            }
            crate::agents::driver::REPLAY_IDENTITY_ARTIFACT => {
                if metadata.replay_observation.is_some() {
                    return Err("guest replay identity was duplicated".into());
                }
                metadata.replay_observation =
                    Some(crate::measurements::turns::NativeReplayIdentity::decode_pages(&bytes)?);
            }
            _ => metadata
                .sealed_artifacts
                .push(crate::agents::SealedArtifact {
                    kind: receipt.kind.clone(),
                    bytes,
                }),
        }
    }
    Ok(())
}

fn read_guest_artifact(path: &Path, expected: u64, digest: &str) -> Result<Vec<u8>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(path)
        .map_err(|_| "guest artifact export is missing")?
        .file_type()
        .is_symlink()
    {
        return Err("guest artifact export must not be a symlink".into());
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot open guest artifact export")?;
    read_open_guest_artifact(file, expected, digest)
}

fn read_open_guest_artifact(
    file: std::fs::File,
    expected: u64,
    digest: &str,
) -> Result<Vec<u8>, String> {
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect guest artifact export")?;
    if !metadata.is_file() || metadata.len() != expected || expected > MAX_EXPORTED_ARTIFACT_BYTES {
        return Err("guest artifact export does not match its receipt".into());
    }
    read_bounded_guest_artifact(file, expected, digest)
}

fn read_bounded_guest_artifact(
    reader: impl Read,
    expected: u64,
    digest: &str,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(expected + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read guest artifact export")?;
    if bytes.len() as u64 != expected || format!("{:x}", Sha256::digest(&bytes)) != digest {
        return Err("guest artifact export digest differs from its receipt".into());
    }
    Ok(bytes)
}

/// One matching latest official binary grade permits one normal close. This
/// transport does not reinterpret native rewards or the adapter extension API.
/// No Clone/default/public fields: callers cannot mint or reuse close permission.
pub(super) struct CompletedGrade {
    resolved: bool,
}

impl CompletedGrade {
    pub fn decode(event: &Value, expected: &TaskIdentity) -> Result<Self, String> {
        if EventKind::of(event) != Some(EventKind::Evaluated) {
            return Err("unexpected workload controller response".into());
        }
        let result = &event["result"];
        if result["workload"] != expected.workload
            || result["task_id"] != expected.task_id
            || result["dataset"]
                != serde_json::to_value(&expected.dataset)
                    .map_err(|_| "cannot compare evaluation dataset identity")?
        {
            return Err("official evaluation does not match this dataset instance".into());
        }
        match (result["outcome"].as_str(), result["resolved"].as_bool()) {
            (Some("resolved"), Some(true)) => Ok(Self { resolved: true }),
            (Some("unresolved" | "empty_submission"), Some(false)) => Ok(Self { resolved: false }),
            _ => Err("official evaluator did not return a completed task-specific grade; inspect task artifacts".into()),
        }
    }

    pub fn evaluation(&self) -> Evaluation {
        if self.resolved {
            Evaluation::Passed
        } else {
            Evaluation::Failed("official evaluator did not resolve the selected instance".into())
        }
    }
}

pub(super) struct NormalCloseAck {
    disposition: ResourceDisposition,
}
impl NormalCloseAck {
    pub fn decode(event: &Value) -> Result<Self, String> {
        // A positive preservation acknowledgement is settled but is not a
        // successful normal teardown. Controller::finish retains that diagnostic.
        if event["cleanup"].as_str() == Some("removed-before-agent") {
            return Err("workload did not run before normal teardown".into());
        }
        Ok(Self {
            disposition: CancellationAck::decode(event)?.disposition(),
        })
    }
    pub fn disposition(&self) -> ResourceDisposition {
        self.disposition
    }
}

pub(super) struct CancellationAck {
    disposition: ResourceDisposition,
}
impl CancellationAck {
    pub fn decode(event: &Value) -> Result<Self, String> {
        if EventKind::of(event) != Some(EventKind::Closed) {
            return Err("cancelled workload cleanup did not confirm removal or stopped preservation; inspect private task cleanup artifacts".into());
        }
        let disposition = match event["cleanup"].as_str() {
            Some("removed" | "removed-before-agent") => ResourceDisposition::Removed,
            Some("not_created") => ResourceDisposition::NotCreated,
            Some("stopped-preserved") => ResourceDisposition::StoppedPreserved,
            _ => return Err("cancelled workload cleanup did not confirm removal or stopped preservation; inspect private task cleanup artifacts".into()),
        };
        Ok(Self { disposition })
    }
    pub fn disposition(&self) -> ResourceDisposition {
        self.disposition
    }
}

#[cfg(test)]
#[path = "../../tests/unit/task_protocol.rs"]
mod tests;
