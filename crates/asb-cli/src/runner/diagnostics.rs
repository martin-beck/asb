//! Optional continuation evidence is distinct from a fresh benchmark outcome.
use crate::{Error, io_error};
use serde::Serialize;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

#[derive(Clone, Copy)]
pub(crate) enum Stage {
    Outcome,
    Replica,
    Group,
    InputInitial,
    InputFinal,
}
impl Stage {
    fn code(self) -> &'static str {
        match self {
            Self::Outcome => "task_outcome_unavailable",
            Self::Replica => "replica_receipt_unavailable",
            Self::Group => "group_receipt_unavailable",
            Self::InputInitial => "initial_input_seal_unavailable",
            Self::InputFinal => "input_seal_unavailable",
        }
    }
    fn evidence(self) -> &'static str {
        match self {
            Self::Outcome => "private task outcome",
            Self::Replica => "replica continuation receipt",
            Self::Group => "group continuation receipt",
            Self::InputInitial => "initial input-stability seal",
            Self::InputFinal => "final input-stability seal",
        }
    }
}

/// Never echo arbitrary observer/helper errors: they can contain private input
/// data. Keep useful filesystem classes and an internal cause identity instead.
fn safe_reason(error: &Error) -> &'static str {
    let text = error.to_string();
    for (needle, reason) in [
        (
            "fingerprint resource bound exceeded",
            "fingerprint input size, count, depth or time limit exceeded",
        ),
        (
            "fingerprint input changed during verification",
            "an input changed while its fingerprint was being computed",
        ),
        (
            "fingerprint input type or symlink is unsupported",
            "an input contains an unsupported file type or symlink cycle",
        ),
        (
            "fingerprint input permission denied",
            "permission denied while fingerprinting an input",
        ),
        (
            "output capture is incomplete",
            "agent output capture is incomplete; preserve results for inspection",
        ),
        ("Permission denied", "permission denied"),
        ("No space left", "storage is full"),
        ("Read-only file system", "storage is read-only"),
        ("Not a directory", "a required parent is not a directory"),
        ("Is a directory", "a required file path is a directory"),
        ("No such file", "a required file or directory is missing"),
        ("File exists", "the evidence destination already exists"),
        (
            "usable local Python",
            "a usable local Python 3 interpreter is required for evidence verification",
        ),
        (
            "symlink or non-directory",
            "the evidence directory is a symlink or non-directory",
        ),
        ("deadline", "evidence verification exceeded its deadline"),
        ("changed", "existing evidence changed or does not match"),
        (
            "cannot be reused",
            "existing evidence did not pass continuation validation",
        ),
        (
            "could not be sealed",
            "declared inputs are missing, changing, unsupported or excessive",
        ),
        (
            "runtime inputs discovery failed safely with code `resource_bound`",
            "declared runtime inputs exceed the supported verification bound",
        ),
        (
            "runtime inputs discovery failed safely with code `required_runtime_unavailable`",
            "a declared runtime executable is unavailable or not executable",
        ),
        (
            "runtime inputs discovery failed safely with code `runtime_entry_unsupported`",
            "a declared runtime entry has an unsupported executable or interpreter format",
        ),
        (
            "runtime inputs discovery failed safely with code `runtime_input_validation_failed`",
            "a declared runtime input could not be safely verified",
        ),
    ] {
        if text.contains(needle) {
            return reason;
        }
    }
    match error {
        Error::Io(_) => "evidence storage or publication failed",
        Error::Input(_) | Error::Usage(_) => "evidence validation failed",
        Error::Run(_) => "evidence verification or publication failed",
    }
}

#[derive(Serialize)]
struct FingerprintChange {
    root_index: usize,
    root_category: &'static str,
    stage: &'static str,
    operation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    configuration: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<u64>,
}

fn fingerprint_change(error: &Error) -> Option<FingerprintChange> {
    let Error::Run(message) = error else {
        return None;
    };
    let mut fields = message.split("; ");
    if fields.next()? != "fingerprint input changed during verification" {
        return None;
    }
    let index = fields.next()?.strip_prefix("root-index=")?;
    let root_index = index.parse::<usize>().ok()?;
    if root_index >= 100_000 || root_index.to_string() != index {
        return None;
    }
    let category = fields.next()?.strip_prefix("root-category=")?;
    let root_category = match category {
        "executable" => "executable",
        "runtime" => "runtime",
        "project-python" => "project-python",
        "project-tools" => "project-tools",
        "project-workloads" => "project-workloads",
        "project-other" => "project-other",
        "campaign" => "campaign",
        "campaign-record" => "campaign-record",
        "campaign-generation" => "campaign-generation",
        "campaign-output" => "campaign-output",
        "campaign-evidence" => "campaign-evidence",
        "other" => "other",
        _ => return None,
    };
    let stage = match fields.next()?.strip_prefix("stage=")? {
        "observe" => "observe",
        "open" => "open",
        "read" => "read",
        "final_check" => "final_check",
        _ => return None,
    };
    let operation = match fields.next() {
        None => None,
        Some("operation=initial-input-seal") => Some("initial-input-seal"),
        Some("operation=final-input-seal") => Some("final-input-seal"),
        Some("operation=campaign-reservation") => Some("campaign-reservation"),
        Some("operation=campaign-completion") => Some("campaign-completion"),
        _ => return None,
    };
    let (configuration, slot) = match fields.next() {
        None => (None, None),
        Some(field) if operation == Some("campaign-completion") => {
            let raw_configuration = field.strip_prefix("configuration=")?;
            let configuration = raw_configuration.parse::<usize>().ok()?;
            let raw_slot = fields.next()?.strip_prefix("slot=")?;
            let slot = raw_slot.parse::<u64>().ok()?;
            if configuration.to_string() != raw_configuration || slot.to_string() != raw_slot {
                return None;
            }
            (Some(configuration), Some(slot))
        }
        _ => return None,
    };
    if fields.next().is_some() {
        return None;
    }
    Some(FingerprintChange {
        root_index,
        root_category,
        stage,
        operation,
        configuration,
        slot,
    })
}

#[derive(Serialize)]
pub(crate) struct Warning {
    schema_version: u32,
    event: &'static str,
    code: &'static str,
    evidence: &'static str,
    path: String,
    path_role: &'static str,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint_change: Option<FingerprintChange>,
    remediation: &'static str,
    #[serde(skip)]
    identity: String,
}
impl Warning {
    pub(crate) fn new(stage: Stage, scope: &Path, path: &Path, error: &Error) -> Self {
        let mut cause = std::collections::hash_map::DefaultHasher::new();
        std::mem::discriminant(error).hash(&mut cause);
        error.to_string().hash(&mut cause);
        Self {
            schema_version: 1,
            event: "continuation_warning",
            code: stage.code(),
            evidence: stage.evidence(),
            path: path.to_string_lossy().into_owned(),
            path_role: "destination",
            reason: safe_reason(error),
            fingerprint_change: fingerprint_change(error),
            remediation: "Preserve the existing results and repair the reported storage or evidence problem. Missing start records or seals may not be reconstructable. Do not rerun completed tasks to recreate evidence; inspect `asb sweep --help` for explicit continuation and reconciliation options.",
            identity: format!(
                "continuation:{}:{}:{:016x}",
                stage.code(),
                scope.display(),
                cause.finish()
            ),
        }
    }
    pub(crate) fn source_outcome(mut self) -> Self {
        self.path_role = "source_outcome";
        self
    }
    pub(crate) fn emit(
        &self,
        json: bool,
        output: &mut dyn Write,
        seen: &Mutex<BTreeSet<String>>,
    ) -> Result<(), Error> {
        let mut seen = seen
            .lock()
            .map_err(|_| Error::Run("continuation diagnostic state unavailable".into()))?;
        if seen.contains(&self.identity) {
            return Ok(());
        }
        if json {
            serde_json::to_writer(&mut *output, self).map_err(|error| {
                Error::Io(format!("cannot write continuation diagnostic: {error}"))
            })?;
            writeln!(output).map_err(io_error)?;
        } else {
            let location = if self.path_role == "source_outcome" {
                format!(
                    "; source outcome at {} (receipt destination unknown)",
                    self.path.escape_debug()
                )
            } else {
                format!(" at {}", self.path.escape_debug())
            };
            writeln!(output,"Warning: {} unavailable{}: {}. Existing grades are unchanged.\nNext: preserve results and repair this evidence; see `asb sweep --help` for reconciliation limits. Do not rerun completed tasks.",self.evidence,location,self.reason).map_err(io_error)?;
            if let Some(detail) = &self.fingerprint_change {
                writeln!(
                    output,
                    "Fingerprint diagnostic: root index {}, category {}, stage {}, operation {}.",
                    detail.root_index,
                    detail.root_category,
                    detail.stage,
                    detail.operation.unwrap_or("unknown")
                )
                .map_err(io_error)?;
                if let (Some(configuration), Some(slot)) = (detail.configuration, detail.slot) {
                    writeln!(
                        output,
                        "Campaign configuration {configuration}, slot {slot}."
                    )
                    .map_err(io_error)?;
                }
            }
        }
        // A failed writer must not suppress a later successfully delivered
        // diagnostic from another replica sharing this scope.
        seen.insert(self.identity.clone());
        Ok(())
    }
}

pub(crate) fn preserve_primary(
    primary: Result<(), Error>,
    presentation: Result<(), Error>,
) -> Result<(), Error> {
    match (primary, presentation) {
        (primary, Ok(())) => primary,
        (Ok(()), Err(error)) => Err(error),
        (Err(primary), Err(output)) => {
            let detail = format!(
                "{primary}; result or continuation diagnostic output also failed: {output}"
            );
            // Preserve the primary diagnostic, but never classify broken
            // result output as an ordinary completed agent/grader failure.
            // Repeated admission must stop after a presentation IO error.
            Err(match output {
                Error::Io(_) => Error::Io(detail),
                Error::Input(_) => Error::Input(detail),
                Error::Usage(_) => Error::Input(detail),
                Error::Run(_) => Error::Run(detail),
            })
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/continuation_diagnostics.rs"]
mod tests;
