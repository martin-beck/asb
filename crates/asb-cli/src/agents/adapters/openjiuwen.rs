use super::{
    AgentArtifacts, CollectionContext, CommandContext, CommandSpec, PreparationContext,
    StaticAdapter,
};
use crate::{Error, install::Recipe};
mod snapshot;

const ARTIFACTS: &[super::super::ArtifactSpec] = &[
    super::super::ArtifactSpec {
        namespace: "openjiuwen",
        filename: "native-tool-sidecar.jsonl",
        format: super::super::ArtifactFormat::JsonLines,
    },
    super::super::ArtifactSpec {
        namespace: "openjiuwen",
        filename: "native-tool-pending.jsonl",
        format: super::super::ArtifactFormat::JsonLines,
    },
    super::super::ArtifactSpec {
        namespace: "openjiuwen",
        filename: "native-replay-consumed.json",
        format: super::super::ArtifactFormat::Json,
    },
];

// OpenJiuwen recreates a provider-wire tool-result id after replaying an
// Anthropic tool-use response. The response's immediate assistant turn is
// already materialized by llmtape, so use that exact ordered turn as the
// adapter-local authority for the following result turn. This is deliberately
// narrower than a generic id normalizer: malformed, missing, reordered, or
// non-adjacent tool exchanges fail before a request is forwarded.
const TAPE_WIRE_EXTENSION: &str = r#"
function fail(reason) {
  throw new Error(`OpenJiuwen tool-result replay relation is invalid: ${reason}`);
}

function object(value) {
  return value && typeof value === "object" && !Array.isArray(value);
}

export function normalizeRequest(request) {
  const value = request?.body;
  if (!object(value) || !Array.isArray(value.messages)) {
    return value;
  }
  const visit = (entry) => {
    if (typeof entry === "string") return entry
      .replace(/(\/bash_)[0-9a-f]{8,}\b/gi, "$1<asb-openjiuwen-shell>")
      .replace(/bash_outputs\/bash_[0-9a-f]{12}\.txt/gi, "bash_outputs/<asb-openjiuwen-bash-output>.txt");
    if (Array.isArray(entry)) return entry.map(visit);
    if (object(entry)) for (const key of Object.keys(entry)) entry[key] = visit(entry[key]);
    return entry;
  };
  value.messages = value.messages.map(visit);
  if (!request?.url?.includes("/messages")) return value;
  for (let index = 0; index < value.messages.length; index += 1) {
    const resultTurn = value.messages[index];
    if (!object(resultTurn) || resultTurn.role !== "user" || !Array.isArray(resultTurn.content)) continue;
    const results = resultTurn.content.filter((block) => object(block) && block.type === "tool_result");
    if (results.length === 0) continue;
    if (results.length !== resultTurn.content.length || index === 0) {
      fail("tool results must occupy one non-initial user turn");
    }
    const callTurn = value.messages[index - 1];
    if (!object(callTurn) || callTurn.role !== "assistant" || !Array.isArray(callTurn.content)) {
      fail("tool results require the immediately preceding assistant tool-use turn");
    }
    const calls = callTurn.content.filter((block) => object(block) && block.type === "tool_use");
    if (calls.length !== results.length) {
      fail("tool-use and tool-result counts must match exactly");
    }
    const callIds = new Set();
    const resultIds = new Set();
    for (let position = 0; position < results.length; position += 1) {
      const call = calls[position];
      const result = results[position];
      if (typeof call.id !== "string" || call.id.length === 0
          || typeof result.tool_use_id !== "string" || result.tool_use_id.length === 0) {
        fail("tool-use and tool-result ids must be non-empty strings");
      }
      if (callIds.has(call.id) || resultIds.has(result.tool_use_id)) {
        fail("tool-use and tool-result ids must be unique within one pair");
      }
      callIds.add(call.id);
      resultIds.add(result.tool_use_id);
      // OpenJiuwen reparses the same historical assistant call with a new
      // uuid on later turns. Canonicalize both sides of this one proven pair
      // together, before llmtape's ordinary structural comparison. The
      // Anthropic protocol requires only that the paired ids agree, so this
      // remains valid when forwarding a live record request as well.
      const marker = `<asb-openjiuwen-tool-pair-${index}-${position}>`;
      call.id = marker;
      result.tool_use_id = marker;
    }
  }
  return value;
}
"#;

pub(super) static ADAPTER: StaticAdapter = StaticAdapter::new(
    "openjiuwen",
    "openjiuwen",
    Recipe::Python {
        package: "openjiuwen[cli]==0.1.19.post2",
        // filelock 4.2.2 stalls while the pinned OpenJiuwen client acquires
        // its filesystem locks. 3.32.7 satisfies its >=3.25 requirement and
        // is verified by the opt-in real-client fixture test.
        dependencies: &["filelock==3.32.7"],
        executable: "openjiuwen",
    },
    &[crate::endpoint::MESSAGES_BOTH],
    command,
    prepare_adapter,
)
.with_estimated_disk_mib(768)
.with_replay_credential_vars(&["OPENJIUWEN_API_KEY"])
.with_output_usage(output_usage)
.with_step_count(step_count)
.with_max_steps()
.with_final_response(final_response)
.with_final_response_failure(final_response_failure)
.with_execution_failure(execution_failure)
.with_native_tool_transport()
.with_deferred_native_recording(snapshot::finalize)
.with_native_snapshot_check(snapshot::verify)
.with_snapshot_replay_receipt(snapshot_replay_receipt)
.with_artifact_specs(ARTIFACTS)
.with_tape_wire_extension(TAPE_WIRE_EXTENSION)
.with_collection(collect)
.with_process(process);

fn final_response_failure(response: Option<&str>) -> Option<String> {
    response.is_none().then(|| "OpenJiuwen exited without a final response. Inspect the benchmark log for the terminal event or error.".into())
}

fn execution_failure(stdout: &str, _: &str) -> Option<String> {
    let last = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .rfind(|event| event.get("type").and_then(|value| value.as_str()) == Some("answer"))?;
    (last
        .pointer("/payload/result_type")
        .and_then(|value| value.as_str())
        == Some("error")
        && last
            .pointer("/payload/output")
            .and_then(|value| value.as_str())
            == Some("Max iterations reached without completion"))
    .then(|| "OpenJiuwen reached its iteration limit; rerun with a higher --max-steps value".into())
}

#[cfg(test)]
mod iteration_diagnostic_tests {
    use super::execution_failure;

    #[test]
    fn reports_only_the_latest_typed_iteration_failure() {
        let failure = r#"{"type":"answer","payload":{"result_type":"error","output":"Max iterations reached without completion"}}"#;
        let success = r#"{"type":"answer","payload":{"result_type":"answer","output":"done"}}"#;
        assert!(
            execution_failure(failure, "")
                .unwrap()
                .contains("--max-steps")
        );
        assert_eq!(
            execution_failure(&format!("{failure}\n{success}"), ""),
            None
        );
        assert_eq!(
            execution_failure("Max iterations reached without completion", ""),
            None
        );
    }
}

/// Launch the installed Python entry point with a narrow, in-process fix for
/// upstream's loss of initial usage when a streaming delta carries a partial
/// usage object. Non-Python custom executables continue to run unmodified.
fn process(executable: &str) -> Result<crate::launch::ProcessLaunch, Error> {
    use std::io::{BufRead, BufReader, Read};
    use std::path::{Path, PathBuf};
    let path = Path::new(executable);
    let path = if path.components().count() > 1 {
        Some(path.to_path_buf())
    } else {
        std::env::var_os("PATH").and_then(|value| {
            std::env::split_paths(&value)
                .map(|dir| dir.join(executable))
                .find(|candidate| candidate.is_file())
        })
    };
    let Some(path) = path else {
        return Ok(crate::launch::ProcessLaunch::new(executable));
    };
    let first = std::fs::File::open(&path)
        .ok()
        .and_then(|file| BufReader::new(file.take(4096)).lines().next()?.ok());
    let interpreter = first
        .as_deref()
        .and_then(|line| line.strip_prefix("#!"))
        .map(str::trim)
        .filter(|line| {
            !line.contains(' ')
                && Path::new(line)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("python"))
        })
        .map(PathBuf::from);
    let Some(interpreter) = interpreter else {
        return Ok(crate::launch::ProcessLaunch::new(executable));
    };
    let mut command = crate::launch::ProcessLaunch::new(interpreter);
    command
        .arg("-c")
        .arg(include_str!("openjiuwen/usage_compat.py"))
        .arg(path);
    Ok(command)
}
fn command(context: &CommandContext<'_>) -> CommandSpec {
    let mut args = vec![
        "-v".into(),
        "--model".into(),
        context.config.model.clone(),
        "--provider".into(),
        "anthropic".into(),
        "--api-base".into(),
        context.endpoint.unwrap_or_default().into(),
    ];
    if let Some(native) = context.native_tool {
        args.extend([
            "--asb-native-tool-replay".into(),
            native.path.to_string_lossy().into_owned(),
        ]);
    }
    if let Some(max_steps) = context.max_steps {
        args.extend(["--asb-max-iterations".into(), max_steps.to_string()]);
    }
    args.extend([
        "run".into(),
        "-f".into(),
        "stream-json".into(),
        context.prompt.into(),
    ]);
    CommandSpec {
        program: "openjiuwen".into(),
        args,
        prompt_delivery: super::PromptDelivery::Embedded,
    }
}

fn output_usage(
    stdout: &str,
    _stderr: &str,
    input_includes_cache: bool,
) -> crate::measurements::TokenUsage {
    let mut sum = crate::measurements::TokenUsage::default();
    let mut seen = false;
    let mut cache_complete = true;
    for event in stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
    {
        if event.get("type").and_then(|v| v.as_str()) != Some("llm_usage") {
            continue;
        }
        let Some(metadata) = event.pointer("/payload/usage_metadata") else {
            return Default::default();
        };
        let mut usage = super::super::usage_fields(metadata);
        // The SDK normally adds cache reads and writes to the wire input.
        // Some compatible providers already include them in the wire input.
        if input_includes_cache {
            let extra = usage.cached_tokens.unwrap_or(0).saturating_add(
                metadata
                    .get("cache_creation_input_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            );
            usage.input_tokens = usage
                .input_tokens
                .and_then(|input| input.checked_sub(extra));
            usage.total_tokens = None;
        }
        if usage.input_tokens.is_none()
            || usage.output_tokens.is_none()
            || usage.input_tokens == Some(0)
        {
            return Default::default();
        }
        cache_complete &= usage.cached_tokens.is_some();
        sum = sum.add(usage);
        seen = true;
    }
    if seen {
        if !cache_complete {
            sum.cached_tokens = None;
        }
        sum.with_derived_total()
    } else {
        Default::default()
    }
}

/// OpenJiuwen emits one `llm_usage` record after every completed model call.
/// Do not count output or answer records: they can be streamed fragments of
/// the same model step.
fn step_count(stdout: &str, _stderr: &str) -> Option<u64> {
    let steps = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| {
            event.get("type").and_then(|value| value.as_str()) == Some("llm_usage")
                && event.pointer("/payload/usage_metadata").is_some()
        })
        .count()
        .try_into()
        .ok()?;
    (steps > 0).then_some(steps)
}

fn final_response(output: &str, _workspace: &std::path::Path) -> Option<String> {
    let mut text = String::new();
    let mut answer = String::new();
    let mut finalized = None;
    let mut saw_typed_answer = false;
    for event in output
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
    {
        if event.get("type").and_then(|v| v.as_str()) == Some("answer")
            && let Some(result_type) = event
                .pointer("/payload/result_type")
                .and_then(|v| v.as_str())
        {
            saw_typed_answer = true;
            finalized = (result_type == "answer")
                .then(|| event.pointer("/payload/output").and_then(|v| v.as_str()))
                .flatten()
                .map(str::to_owned);
        }
        let target = match event.get("type").and_then(|v| v.as_str()) {
            Some("llm_output") => &mut text,
            Some("answer") => &mut answer,
            _ => continue,
        };
        if let Some(payload) = event.get("payload")
            && let Some(content) = payload
                .as_str()
                .or_else(|| payload.get("content").and_then(|v| v.as_str()))
                .or_else(|| payload.get("output").and_then(|v| v.as_str()))
        {
            target.push_str(content);
        }
    }
    // A typed final answer supersedes llm_output chunks, which can contain
    // earlier turns. Preserve legacy chunk-only captures as a fallback.
    if saw_typed_answer {
        finalized.filter(|answer| !answer.trim().is_empty())
    } else if !text.trim().is_empty() {
        Some(text)
    } else if !answer.trim().is_empty() {
        Some(answer)
    } else {
        None
    }
}

fn prepare_adapter(context: &mut PreparationContext<'_>) -> Result<(), Error> {
    let connection = context.connection;
    if connection.authentication == crate::endpoint::Authentication::Bearer {
        context.command.env("ASB_OPENJIUWEN_BEARER_AUTH", "1");
        context.command.env_remove("ANTHROPIC_API_KEY");
    } else {
        context.command.env_remove("ASB_OPENJIUWEN_BEARER_AUTH");
    }
    context.command.env(
        "OPENJIUWEN_API_KEY",
        connection.credential.as_deref().unwrap_or("asb-local"),
    );
    // OpenJiuwen's workspace is its internal rail state; filesystem tools use
    // the process cwd independently. Keep that state in the attempt runtime.
    context.command.env(
        "OPENJIUWEN_WORKSPACE",
        context.runtime_dir.join("openjiuwen/workspace"),
    );
    context.command.env(
        "ASB_OPENJIUWEN_LOG_DIR",
        context.runtime_dir.join("openjiuwen/logs"),
    );
    context.command.env(
        "ASB_OPENJIUWEN_NATIVE_TOOL_RECORD",
        context.run_dir.join("openjiuwen/native-tool-sidecar.jsonl"),
    );
    context.command.env(
        "ASB_OPENJIUWEN_REPLAY_RECEIPT",
        context
            .run_dir
            .join("openjiuwen/native-replay-consumed.json"),
    );
    let workspace = std::fs::canonicalize(context.workspace)
        .unwrap_or_else(|_| context.workspace.to_path_buf());
    context
        .command
        .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", workspace);
    Ok(())
}

fn snapshot_replay_receipt(frozen: &super::super::FrozenArtifacts) -> Result<Option<bool>, Error> {
    let receipt = frozen.bytes("native-replay-consumed.json").ok_or_else(|| {
        Error::Run("OpenJiuwen did not report complete native replay consumption".into())
    })?;
    let value: serde_json::Value = serde_json::from_slice(receipt)
        .map_err(|_| Error::Run("OpenJiuwen native replay receipt is malformed".into()))?;
    if value != serde_json::json!({"version":1,"consumed":true}) {
        return Err(Error::Run(
            "OpenJiuwen native replay receipt is invalid".into(),
        ));
    }
    Ok(Some(true))
}

fn collect(context: &CollectionContext<'_>) -> AgentArtifacts {
    let mut result = AgentArtifacts {
        native_tool_sidecar: context
            .frozen
            .bytes("native-tool-sidecar.jsonl")
            .map(ToOwned::to_owned)
            .filter(|bytes| !bytes.is_empty()),
        ..Default::default()
    };
    if let Some(bytes) = context
        .frozen
        .bytes("native-tool-pending.jsonl")
        .filter(|bytes| !bytes.is_empty())
    {
        result.sealed_artifacts.push(super::super::SealedArtifact {
            kind: "native-tool-deferred".into(),
            bytes: bytes.to_vec(),
        });
    }
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn openrouter_messages_negotiates_bearer() {
        let agent = crate::agents::find("openjiuwen").unwrap();
        let selected = crate::endpoint::choose(
            "openjiuwen",
            agent.supported_endpoints(),
            "openrouter",
            "deepseek/deepseek-v4.1-flash",
        )
        .unwrap();
        assert_eq!(
            selected.interface,
            crate::endpoint::Interface::AnthropicMessages
        );
        assert_eq!(
            selected.authentication,
            crate::endpoint::Authentication::Bearer
        );
    }

    #[test]
    fn preparation_sets_bearer_only_for_bearer_connections() {
        use std::ffi::OsStr;
        for (authentication, expected) in [
            (crate::endpoint::Authentication::Bearer, Some("1")),
            (crate::endpoint::Authentication::ApiKey, None),
        ] {
            let root = std::env::temp_dir();
            let connection = crate::endpoint::Connection {
                interface: crate::endpoint::Interface::AnthropicMessages,
                base_url: "http://127.0.0.1:1234/v1".into(),
                credential: Some("fixture-key".into()),
                authentication,
            };
            let mut command = std::process::Command::new("openjiuwen");
            super::prepare_adapter(&mut super::PreparationContext {
                observation_key: None,
                command: &mut command,
                model: "fixture",
                connection: &connection,
                workspace: &root,
                runtime_dir: &root,
                run_dir: &root,
                mcp_servers: &[],
                mcp_tape: None,
                tape: None,
            })
            .unwrap();
            let actual = command.get_envs().find_map(|(key, value)| {
                (key == OsStr::new("ASB_OPENJIUWEN_BEARER_AUTH"))
                    .then_some(value.and_then(OsStr::to_str))
            });
            assert_eq!(actual.flatten(), expected);
            let state = command.get_envs().find_map(|(key, value)| {
                (key == OsStr::new("OPENJIUWEN_WORKSPACE"))
                    .then_some(value)
                    .flatten()
            });
            assert_eq!(state, Some(root.join("openjiuwen/workspace").as_os_str()));
            let logs = command.get_envs().find_map(|(key, value)| {
                (key == OsStr::new("ASB_OPENJIUWEN_LOG_DIR"))
                    .then_some(value)
                    .flatten()
            });
            assert_eq!(logs, Some(root.join("openjiuwen/logs").as_os_str()));
        }
    }

    #[test]
    fn terminal_answer_supersedes_intermediate_llm_output() {
        let output = concat!(
            "{\"type\":\"llm_output\",\"payload\":{\"content\":\"intermediate\"}}\n",
            "{\"type\":\"answer\",\"payload\":{\"output\":\"final answer\",\"result_type\":\"answer\"}}\n"
        );
        assert_eq!(
            super::final_response(output, std::path::Path::new(".")).as_deref(),
            Some("final answer")
        );
        let intermediate = r#"{"type":"llm_output","payload":{"content":"intermediate"}}"#;
        for terminal in [
            r#"{"type":"answer","payload":{"result_type":"answer"}}"#,
            r#"{"type":"answer","payload":{"result_type":"answer","output":42}}"#,
            r#"{"type":"answer","payload":{"result_type":"answer","output":""}}"#,
            r#"{"type":"answer","payload":{"result_type":"error","output":"failure"}}"#,
            r#"{"type":"answer","payload":{"result_type":"interrupt","output":"interrupted"}}"#,
        ] {
            assert!(
                super::final_response(
                    &format!("{intermediate}\n{terminal}"),
                    std::path::Path::new(".")
                )
                .is_none()
            );
        }
    }

    use super::{command, step_count};
    use crate::agents::{ArtifactOwner, CollectionContext, CommandContext};
    use crate::benchmark::BenchmarkConfig;

    #[test]
    fn counts_usage_records_as_completed_model_steps() {
        let output = concat!(
            "{\"type\":\"llm_output\",\"payload\":\"fragment\"}\n",
            "{\"type\":\"llm_usage\",\"payload\":{\"usage_metadata\":{}}}\n",
            "{\"type\":\"answer\",\"payload\":\"done\"}\n",
            "{\"type\":\"llm_usage\",\"payload\":{\"usage_metadata\":{}}}\n"
        );
        assert_eq!(step_count(output, ""), Some(2));
        assert_eq!(step_count("{\"type\":\"answer\"}\n", ""), None);
    }

    #[test]
    fn tape_wire_extension_rewrites_only_a_complete_adjacent_tool_pair() {
        let root = std::env::temp_dir().join(format!(
            "asb-openjiuwen-wire-extension-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("extension.mjs"), super::TAPE_WIRE_EXTENSION).unwrap();
        std::fs::write(
            root.join("test.mjs"),
            r#"import { normalizeRequest } from "./extension.mjs";
const valid = {
  url: "/v1/messages",
  body: { messages: [
    { role: "assistant", content: [{ type: "tool_use", id: "recorded", name: "read", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "regenerated", content: [{ type: "text", text: "ok" }] }] },
  ] },
};
if (normalizeRequest(valid).messages[0].content[0].id !== "<asb-openjiuwen-tool-pair-1-0>"
    || valid.body.messages[1].content[0].tool_use_id !== "<asb-openjiuwen-tool-pair-1-0>") throw new Error("valid rewrite failed");
const invalid = [
  { url: "/v1/messages", body: { messages: [{ role: "user", content: [{ type: "tool_result", tool_use_id: "x", content: [] }] }] } },
  { url: "/v1/messages", body: { messages: [
    { role: "assistant", content: [{ type: "tool_use", id: "x", name: "read", input: {} }, { type: "tool_use", id: "y", name: "write", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "x", content: [] }] },
  ] } },
  { url: "/v1/messages", body: { messages: [
    { role: "assistant", content: [{ type: "text", text: "reordered" }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "x", content: [] }] },
  ] } },
  { url: "/v1/messages", body: { messages: [
    { role: "assistant", content: [{ type: "tool_use", id: "", name: "read", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "x", content: [] }] },
  ] } },
  { url: "/v1/messages", body: { messages: [
    { role: "assistant", content: [{ type: "tool_use", id: "x", name: "read", input: {} }, { type: "tool_use", id: "x", name: "write", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "x", content: [] }, { type: "tool_result", tool_use_id: "y", content: [] }] },
  ] } },
];
for (const request of invalid) {
  let rejected = false;
  try { normalizeRequest(request); } catch { rejected = true; }
  if (!rejected) throw new Error("malformed tool pair was accepted");
}
"#,
        )
        .unwrap();
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .arg("replay")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_tool_recording_is_collected_from_the_frozen_guest_artifact() {
        let root =
            std::env::temp_dir().join(format!("asb-openjiuwen-artifact-{}", std::process::id()));
        let run = root.join("run");
        let mut owner = ArtifactOwner::prepare(&run, super::ARTIFACTS).unwrap();
        let sidecar = run.join("openjiuwen/native-tool-sidecar.jsonl");
        std::fs::write(&sidecar, b"{\"event\":\"launch\"}\n").unwrap();
        let frozen = owner.freeze();
        assert!(!frozen.error);
        let artifacts = super::collect(&CollectionContext {
            ignore_tool_mismatch: false,
            frozen: &frozen,
            provider_capture: None,
            run_dir: &run,
            interface: None,
            anthropic_input_includes_cache: false,
            mcp_servers: &[],
            mcp_tape: None,
        });
        assert_eq!(
            artifacts.native_tool_sidecar.as_deref(),
            Some(b"{\"event\":\"launch\"}\n".as_slice())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_replay_consumption_requires_a_valid_frozen_receipt() {
        for (index, content, expected) in [
            (0, None, false),
            (
                1,
                Some(br#"{"version":1,"consumed":false}"#.as_slice()),
                false,
            ),
            (
                2,
                Some(br#"{"version":1,"consumed":true}"#.as_slice()),
                true,
            ),
        ] {
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                &format!("openjiuwen-receipt-{index}"),
            )
            .unwrap();
            let mut owner = ArtifactOwner::prepare(&root, super::ARTIFACTS).unwrap();
            if let Some(bytes) = content {
                std::fs::write(root.join("openjiuwen/native-replay-consumed.json"), bytes).unwrap();
            }
            let frozen = owner.freeze();
            assert_eq!(super::snapshot_replay_receipt(&frozen).is_ok(), expected);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn missing_terminal_answer_is_an_adapter_policy_for_native_and_guest_results() {
        use crate::agents::AgentAdapter;
        assert!(
            super::ADAPTER
                .final_response_failure(None)
                .unwrap()
                .contains("exited without a final response")
        );
        assert!(
            super::ADAPTER
                .final_response_failure(Some("completed"))
                .is_none()
        );
        assert!(
            crate::agents::find("codex")
                .unwrap()
                .final_response_failure(None)
                .is_none()
        );
    }

    #[test]
    fn installer_pins_a_tested_compatible_filelock() {
        let crate::install::Recipe::Python { dependencies, .. } = super::ADAPTER.recipe else {
            panic!("OpenJiuwen must use a Python recipe");
        };
        assert!(dependencies.contains(&"filelock==3.32.7"));
    }

    #[test]
    fn enables_verbose_mode_for_deterministic_noninteractive_runs() {
        let config = BenchmarkConfig {
            runtime: Default::default(),
            native_snapshot_record: false,
            planning: None,
            agent: "openjiuwen".into(),
            workload: "bug-fix".into(),
            provider: "cli2key".into(),
            model: "test-model".into(),
            thinking_effort: None,
            concurrency: 1,
            trial_set: None,
            trial: None,
            workspace: "workspace".into(),
            log_file: "run.log".into(),
            measurements: None,
            retention: Default::default(),
            mcp_servers: Vec::new(),
        };
        let spec = command(&CommandContext {
            executable: "openjiuwen",
            config: &config,
            endpoint: Some("http://127.0.0.1:3000/v1"),
            interface: Some(crate::endpoint::Interface::AnthropicMessages),
            prompt: "repair",
            max_steps: None,
            native_tool_mode: None,
            native_tool: None,
        });
        assert_eq!(spec.args.first().map(String::as_str), Some("-v"));
        assert_eq!(spec.args.last().map(String::as_str), Some("repair"));
        // `-w` selects OpenJiuwen's internal state directory, not the
        // process cwd used by its file and shell tools. Adapter preparation
        // selects an attempt-local state directory instead of the task tree.
        assert!(
            !spec
                .args
                .iter()
                .any(|arg| arg == "-w" || arg == "--workspace")
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair[0] == "-f" && pair[1] == "stream-json")
        );
        assert!(!spec.args.iter().any(|arg| arg == "--asb-max-iterations"));
        let limited = command(&CommandContext {
            executable: "openjiuwen",
            config: &config,
            endpoint: Some("http://127.0.0.1:3000/v1"),
            interface: Some(crate::endpoint::Interface::AnthropicMessages),
            prompt: "repair",
            max_steps: Some(200),
            native_tool_mode: None,
            native_tool: None,
        });
        assert!(
            limited
                .args
                .windows(2)
                .any(|pair| pair == ["--asb-max-iterations", "200"])
        );
    }

    #[test]
    fn stream_usage_sums_real_calls_only_and_reassembles_output() {
        let output = concat!(
            "{\"type\":\"context_usage\",\"payload\":{\"input_tokens\":999999}}\n",
            "{\"type\":\"llm_output\",\"payload\":{\"content\":\"src/cli.py \"}}\n",
            "{\"type\":\"llm_usage\",\"payload\":{\"usage_metadata\":{\"input_tokens\":9326,\"output_tokens\":58,\"cache_read_tokens\":12}}}\n",
            "{\"type\":\"llm_output\",\"payload\":{\"content\":\"src/registry.py lookup\"}}\n",
            "{\"type\":\"llm_usage\",\"payload\":{\"usage_metadata\":{\"input_tokens\":9401,\"output_tokens\":66,\"cache_read_tokens\":34}}}\n",
            "{\"type\":\"answer\",\"payload\":{\"content\":\"duplicate answer\"}}\n",
        );
        let usage = crate::usage::from_sources("anthropic", "openjiuwen", output, "", None);
        assert_eq!(
            (
                usage.input_tokens,
                usage.output_tokens,
                usage.cached_tokens,
                usage.total_tokens
            ),
            (Some(18727), Some(124), Some(46), Some(18851))
        );
        assert_eq!(
            super::final_response(output, std::path::Path::new(".")),
            Some("src/cli.py src/registry.py lookup".into())
        );
        let unknown = crate::usage::from_sources(
            "cli2key",
            "openjiuwen",
            "{\"type\":\"llm_usage\",\"payload\":{\"usage_metadata\":{\"input_tokens\":0,\"output_tokens\":0}}}\n",
            "",
            None,
        );
        assert_eq!(unknown.total_tokens, None);
    }

    #[test]
    fn inclusive_wire_cache_is_not_counted_twice() {
        let output = r#"{"type":"llm_usage","payload":{"usage_metadata":{"input_tokens":1000,"output_tokens":10,"cache_read_tokens":200,"cache_creation_input_tokens":50}}}"#;
        let inclusive = super::output_usage(output, "", true);
        assert_eq!(
            (
                inclusive.input_tokens,
                inclusive.output_tokens,
                inclusive.total_tokens
            ),
            (Some(750), Some(10), Some(760))
        );
        let standard = super::output_usage(output, "", false);
        assert_eq!(
            (standard.input_tokens, standard.total_tokens),
            (Some(1000), Some(1010))
        );
    }

    #[cfg(unix)]
    #[test]
    fn compatibility_launcher_passes_requested_iteration_limit_to_client() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "asb-openjiuwen-max-steps-{}",
            crate::tools::runtime::unique_id()
        ));
        let module = root.join("openjiuwen/core/foundation/llm/schema");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(
            module.join("message_chunk.py"),
            "class AssistantMessageChunk:\n def __add__(self, other): return other\n",
        )
        .unwrap();
        let python = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        let entry = root.join("openjiuwen-test");
        std::fs::write(&entry, format!("#!{}\nimport os,sys\nprint(os.getenv('OPENJIUWEN_MAX_ITERATIONS'), sys.argv[1:])\n", String::from_utf8_lossy(&python.stdout).trim())).unwrap();
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
        let launch = |args: &[&str]| {
            super::process(entry.to_str().unwrap())
                .unwrap()
                .direct()
                .env("PYTHONPATH", &root)
                .env_remove("OPENJIUWEN_MAX_ITERATIONS")
                .args(args)
                .output()
                .unwrap()
        };
        let requested = launch(&["--asb-max-iterations", "200", "run"]);
        assert!(
            requested.status.success(),
            "{}",
            String::from_utf8_lossy(&requested.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&requested.stdout).trim(),
            "200 ['run']"
        );
        let default = launch(&["run"]);
        assert!(default.status.success());
        assert_eq!(
            String::from_utf8_lossy(&default.stdout).trim(),
            "None ['run']"
        );
        assert!(!launch(&["--asb-max-iterations", "0"]).status.success());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn compatibility_launcher_preserves_split_stream_usage_without_changing_content() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("asb-openjiuwen-usage-{}", std::process::id()));
        let module = root.join("openjiuwen/core/foundation/llm/schema");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(module.join("message_chunk.py"), r#"
class Usage:
    def __init__(self, **fields): self.__dict__.update(fields)
    def model_copy(self, update): return Usage(**(self.__dict__ | update))
class AssistantMessageChunk:
    def __init__(self, content, usage_metadata): self.content, self.usage_metadata = content, usage_metadata
    def __add__(self, other): return AssistantMessageChunk(self.content + other.content, other.usage_metadata or self.usage_metadata)
"#).unwrap();
        let python = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap();
        let entry = root.join("openjiuwen-test");
        std::fs::write(&entry, format!(r#"#!{}
from openjiuwen.core.foundation.llm.schema.message_chunk import AssistantMessageChunk as C, Usage
first = C('left', Usage(input_tokens=120, output_tokens=0, cache_read_tokens=7))
second = C('right', Usage(input_tokens=0, output_tokens=9, cache_read_tokens=0))
value = first + second
print(value.content, value.usage_metadata.input_tokens, value.usage_metadata.output_tokens, value.usage_metadata.cache_read_tokens, value.usage_metadata.total_tokens)
"#, python.trim())).unwrap();
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .env("PYTHONPATH", &root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "leftright 120 9 7 129"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn compatibility_launcher_selects_bearer_without_changing_api_key_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "asb-openjiuwen-auth-{}",
            crate::tools::runtime::unique_id()
        ));
        let module = root.join("openjiuwen/core/foundation/llm/schema");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(
            module.join("message_chunk.py"),
            "class AssistantMessageChunk:\n def __add__(self, other): return other\n",
        )
        .unwrap();
        std::fs::write(
            root.join("anthropic.py"),
            "class AsyncAnthropic:\n def __init__(self, api_key=None, auth_token=None):\n  self.api_key, self.auth_token = api_key, auth_token\n",
        )
        .unwrap();
        let python = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let entry = root.join("openjiuwen-test");
        std::fs::write(
            &entry,
            format!(
                "#!{}\nimport anthropic\nc = anthropic.AsyncAnthropic(api_key='fixture-key')\nprint(c.api_key, c.auth_token)\n",
                String::from_utf8(python.stdout).unwrap().trim()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (mode, expected) in [("1", "None fixture-key"), ("0", "fixture-key None")] {
            let output = super::process(entry.to_str().unwrap())
                .unwrap()
                .direct()
                .env("PYTHONPATH", &root)
                .env("ASB_OPENJIUWEN_BEARER_AUTH", mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn native_tool_replay_never_executes_any_built_in_direct_tool() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "asb-openjiuwen-native-replay-{}",
            std::process::id()
        ));
        let package = root.join("openjiuwen");
        for relative in [
            "core/common/logging",
            "core/foundation/llm/schema",
            "core/foundation/tool",
            "core/context_engine/context",
            "core/single_agent",
            "core/single_agent/agents",
            "harness/cli/agent",
            "harness/tools/shell",
            "harness/tools/web",
            "harness/tools",
        ] {
            std::fs::create_dir_all(package.join(relative)).unwrap();
        }
        for relative in [
            "__init__.py",
            "core/__init__.py",
            "core/common/__init__.py",
            "core/common/logging/__init__.py",
            "core/foundation/__init__.py",
            "core/foundation/llm/__init__.py",
            "core/foundation/llm/schema/__init__.py",
            "core/foundation/tool/__init__.py",
            "core/context_engine/__init__.py",
            "core/context_engine/context/__init__.py",
            "core/single_agent/__init__.py",
            "core/single_agent/agents/__init__.py",
            "harness/__init__.py",
            "harness/cli/__init__.py",
            "harness/cli/agent/__init__.py",
            "harness/tools/__init__.py",
            "harness/tools/shell/__init__.py",
            "harness/tools/web/__init__.py",
        ] {
            std::fs::write(package.join(relative), "").unwrap();
        }
        // The adapter-private replay selector must be removed before an
        // upstream package import can inspect argv and alter its provider
        // feature selection.
        std::fs::write(
            package.join("__init__.py"),
            "import sys\nassert '--asb-native-tool-replay' not in sys.argv\n",
        )
        .unwrap();
        std::fs::write(
            package.join("core/common/logging/log_config.py"),
            r#"
import os
from pathlib import Path
def get_log_config_snapshot(): return {"level": "INFO", "log_path": "original"}
def configure_log_config(config):
    assert config["level"] == "INFO"
    assert config["log_path"] == os.environ["ASB_OPENJIUWEN_LOG_DIR"]
    Path(os.environ["ASB_TEST_LOG_CONFIGURED"]).write_text("ready")
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("harness/deep_agent.py"),
            r#"
from types import SimpleNamespace
class DeepAgent:
    def __init__(self, cwd=None, inherited=None):
        self._deep_config = SimpleNamespace(cwd=cwd, project_root=None)
        self._initialized = False
        self._inherited_artifact_root = inherited
    async def _ensure_initialized(self):
        return self._deep_config.cwd, self._deep_config.project_root
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("harness/cli/agent/factory.py"),
            r#"
class Config:
    enable_read_image_multimodal = True
    parallel_tool_calls = True
class Agent:
    _deep_config = Config()
def _build_memory_rail(_cfg): return "memory-enabled"
def _build_subagents(_model): return ["subagent-enabled"]
def create_agent(_cfg):
    return Agent(), object()
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/foundation/llm/schema/message_chunk.py"),
            r#"
import os
from pathlib import Path
if os.environ.get("ASB_OPENJIUWEN_LOG_DIR"):
    assert Path(os.environ["ASB_TEST_LOG_CONFIGURED"]).read_text() == "ready"
class AssistantMessageChunk:
    usage_metadata = None
    def __add__(self, other): return other
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/foundation/tool/schema.py"),
            r#"
class ToolOutput:
    def __init__(self, success=True, data=None, error=None):
        self.success, self.data, self.error = success, data or {}, error
    def model_dump(self):
        return {"success": self.success, "data": self.data, "error": self.error}
    @classmethod
    def model_validate(cls, value):
        return cls(value["success"], value.get("data"), value.get("error"))
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/foundation/tool/base.py"),
            r#"
class Tool:
    def render_for_llm(self, output):
        return "base:" + str(output.model_dump())
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/context_engine/context/context.py"),
            r#"
class Context:
    def __init__(self): self.messages = []
    async def add_messages(self, message): self.messages.append(message)
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/single_agent/ability_manager.py"),
            r#"
import os
class AbilityManager:
    @staticmethod
    def _render_tool_result(tool, _tool_call, result):
        return tool.render_for_llm(result)
    async def execute(self, result=None, message=None):
        class SyntheticResult:
            def model_dump(self):
                return {"success": False, "data": {"unrelated": True}, "error": None}
        pairs = [
            "non-tool",
            (SyntheticResult(), ToolMessage("synthetic-before", "unrelated-before")),
            (result, message),
            (SyntheticResult(), ToolMessage("synthetic-after", "unrelated-after")),
        ]
        if os.environ.get("ASB_TEST_EXTRA_NATIVE_MESSAGE"):
            pairs.append((result, ToolMessage(message.tool_call_id, "extra-native")))
        return pairs
class ToolMessage:
    def __init__(self, tool_call_id, content):
        self.tool_call_id, self.content = tool_call_id, content
"#,
        )
        .unwrap();
        std::fs::write(
            package.join("core/single_agent/agents/react_agent.py"),
            r#"
import asyncio
from openjiuwen.core.single_agent.ability_manager import AbilityManager
class ReActAgent:
    async def _execute_tool_call(self, _a, _b, _c, context, result, message):
        # Keep this invocation active while its sibling enters the same
        # context hook.  The adapter must not restore the original method
        # until both concurrent calls finish.
        if message.tool_call_id == "concurrent-second":
            await asyncio.sleep(0.02)
        results = await AbilityManager().execute(result, message)
        for entry in results:
            if isinstance(entry, tuple) and len(entry) == 2:
                await context.add_messages(entry[1])
        return results
"#,
        )
        .unwrap();
        let tools = r#"
import asyncio
import os
import json
from openjiuwen.core.foundation.tool.schema import ToolOutput
from openjiuwen.core.foundation.tool.base import Tool
class _Tool(Tool):
    label = ""
    def __init__(self):
        self._renders = 0
    async def invoke(self, inputs, **kwargs):
        # Grep delegates to Glob in the real client.  The adapter sidecar
        # must preserve this nested direct-tool relation even though replay
        # returns Grep's captured outer result without running either tool.
        if self.label == "grep" and inputs.get("nested"):
            await GlobTool().invoke({"nested": inputs["nested"]})
        # Two independent roots complete in the opposite order in which they
        # were dispatched. Their task-local ancestry must remain root-level,
        # and replay must use dispatch ordinal rather than sidecar append
        # order.
        if inputs.get("concurrent") in ("first", "final-first"):
            await asyncio.sleep(0.01)
        elif inputs.get("concurrent") in ("second", "final-second"):
            await asyncio.sleep(0)
        with open(os.environ["ASB_TEST_NATIVE_EXECUTED"], "a", encoding="utf-8") as marker:
            marker.write(self.label + "\n")
        return ToolOutput(data={"tool": self.label, "inputs": inputs})
    def render_for_llm(self, output):
        self._renders += 1
        return os.environ["ASB_TEST_RENDER_PREFIX"] + str(self._renders) + ":" + json.dumps(output.model_dump(), sort_keys=True)
class ReadFileTool(_Tool): label = "read_file"
class WriteFileTool(_Tool): label = "write_file"
class EditFileTool(_Tool): label = "edit_file"
class GlobTool(_Tool): label = "glob"
class ListDirTool(_Tool): label = "list_dir"
class GrepTool(_Tool): label = "grep"
"#;
        std::fs::write(package.join("harness/tools/filesystem.py"), tools).unwrap();
        std::fs::write(
            package.join("harness/tools/shell/__init__.py"),
            format!("{}\nclass BashTool(_Tool): label = 'bash'\n", tools),
        )
        .unwrap();
        std::fs::write(
            package.join("harness/tools/code.py"),
            format!("{}\nclass CodeTool(_Tool): label = 'code'\n", tools),
        )
        .unwrap();
        let web_tools = r#"
class _WebTool(_Tool):
    async def invoke(self, inputs, **kwargs):
        with open(os.environ["ASB_TEST_NATIVE_EXECUTED"], "a", encoding="utf-8") as marker:
            marker.write(self.label + "\n")
        return "shared web result"
    def render_for_llm(self, output):
        return os.environ["ASB_TEST_RENDER_PREFIX"] + output
"#;
        for (module, class, label) in [
            ("fetch_webpage", "WebFetchWebpageTool", "fetch_webpage"),
            ("free_search", "WebFreeSearchTool", "free_search"),
            ("paid_search", "WebPaidSearchTool", "paid_search"),
        ] {
            std::fs::write(
                package.join(format!("harness/tools/web/{module}.py")),
                format!("{tools}\n{web_tools}\nclass {class}(_WebTool): label = '{label}'\n"),
            )
            .unwrap();
        }
        let python = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap();
        let entry = root.join("openjiuwen-native-test");
        std::fs::write(
            &entry,
            format!(
                r#"#!{}
import asyncio, json
import os
from openjiuwen.harness.cli.agent import factory
from openjiuwen.harness.tools.filesystem import ReadFileTool, WriteFileTool, EditFileTool, GlobTool, ListDirTool, GrepTool
from openjiuwen.harness.tools.shell import BashTool
from openjiuwen.harness.tools.code import CodeTool
from openjiuwen.harness.tools.web.fetch_webpage import WebFetchWebpageTool
from openjiuwen.harness.tools.web.free_search import WebFreeSearchTool
from openjiuwen.harness.tools.web.paid_search import WebPaidSearchTool
from openjiuwen.core.single_agent.ability_manager import AbilityManager, ToolMessage
from openjiuwen.core.single_agent.agents.react_agent import ReActAgent
from openjiuwen.core.context_engine.context.context import Context
async def main():
    from openjiuwen.harness.deep_agent import DeepAgent
    root = DeepAgent()
    cwd, project = await root._ensure_initialized()
    assert cwd == os.path.realpath(os.environ["ASB_TEST_WORKSPACE"]) and project == cwd
    explicit = DeepAgent(cwd="/explicit")
    assert (await explicit._ensure_initialized())[0] == "/explicit"
    child = DeepAgent(inherited="/child")
    assert (await child._ensure_initialized())[0] is None
    agent, _tracker = factory.create_agent(None)
    assert agent._deep_config.enable_read_image_multimodal is True
    assert agent._deep_config.parallel_tool_calls is True
    assert factory._build_memory_rail(None) == "memory-enabled"
    assert factory._build_subagents(None) == ["subagent-enabled"]
    result = []
    context = Context()
    for tool in (ReadFileTool, WriteFileTool, EditFileTool, GlobTool, ListDirTool, GrepTool, BashTool, CodeTool, WebFetchWebpageTool, WebFetchWebpageTool, WebFreeSearchTool, WebPaidSearchTool):
        instance = tool()
        # A wrapped native tool can call another wrapped native tool before
        # the outer result is returned to AbilityManager. The inner exchange
        # is replayed but must not consume a final ToolMessage cursor.
        inner = ReadFileTool()
        inner_output = await inner.invoke({{"inner": os.path.join(os.environ["ASB_TEST_WORKSPACE"], tool.label)}})
        # Nested direct exchange has no provider-visible final message.
        # Replay must consume it without inventing a rendering or history row.
        output = await instance.invoke({{"value": os.path.join(os.environ["ASB_TEST_WORKSPACE"], tool.label), "nested": tool.label if tool.label == "grep" else None}})
        # Final-message admission is provenance-based: a copied ToolOutput
        # has no private native marker and must not be guessed from payload.
        tool_call = type("ToolCall", (), {{"id": os.environ.get("ASB_TEST_TOOL_CALL_ID", tool.label)}})()
        first_render = AbilityManager._render_tool_result(instance, tool_call, output)
        AbilityManager._render_tool_result(instance, tool_call, output)
        message_id = os.environ.get("ASB_TEST_TOOL_CALL_ID", tool.label)
        if os.environ.get("ASB_TEST_CHANGED_FINAL_PROVENANCE"):
            message_id = "changed-" + message_id
        message = ToolMessage(message_id, "live")
        mixed = await ReActAgent()._execute_tool_call(None, None, None, context, output, message)
        assert mixed[0] == "non-tool"
        assert mixed[1][1].content == "unrelated-before"
        assert isinstance(mixed[2][1].tool_call_id, str)
        assert mixed[3][1].content == "unrelated-after"
        result.append(mixed[2][1].tool_call_id)
    completion_order = []
    async def concurrent_root(label):
        result = await ReadFileTool().invoke({{"concurrent": label}})
        completion_order.append(label)
        return result
    if os.environ.get("ASB_TEST_CANCEL_WAITING_ROOT"):
        pending = asyncio.create_task(concurrent_root("first"))
        try:
            await asyncio.wait_for(asyncio.shield(pending), timeout=0.05)
            raise AssertionError("later recorded completion was released early")
        except asyncio.TimeoutError:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        return
    await asyncio.gather(concurrent_root("first"), concurrent_root("second"))
    assert completion_order == ["second", "first"], completion_order
    async def concurrent_context(label):
        tool = ReadFileTool()
        output = await tool.invoke({{"context": label}})
        # Both calls are dispatched in order, but their final context messages
        # are inserted in the opposite order when the first call is delayed.
        if label == "first":
            await asyncio.sleep(0.03)
        tool_call = type("ToolCall", (), {{"id": "concurrent-" + label}})()
        AbilityManager._render_tool_result(tool, tool_call, output)
        return await ReActAgent()._execute_tool_call(
            None, None, None, context, output, ToolMessage("concurrent-" + label, "live")
        )
    await asyncio.gather(concurrent_context("first"), concurrent_context("second"))
    first = asyncio.create_task(concurrent_root("final-first"))
    await asyncio.sleep(0)
    if os.environ.get("ASB_TEST_CANCEL_LAST_COMPLETION"):
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        await concurrent_root("final-second")
        return
    await asyncio.gather(first, concurrent_root("final-second"))
    print(json.dumps(result, sort_keys=True))
asyncio.run(main())
raise SystemExit(int(os.environ.get("ASB_TEST_EXIT_CODE", "0")))
"#,
                python.trim()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket = std::path::Path::new("/tmp").join(format!(
            "asb-openjiuwen-snapshot-{}.sock",
            std::process::id()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let messages = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_messages = messages.clone();
        let server_stop = stop.clone();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let mut sequence = 1_u64;
            while !server_stop.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut line = String::new();
                        std::io::BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line)
                            .unwrap();
                        if line.starts_with("tool-end:") {
                            sequence += 1;
                        }
                        server_messages.lock().unwrap().push(line);
                        writeln!(stream, "{sequence}").unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(error) => panic!("snapshot test listener failed: {error}"),
                }
            }
        });
        let sidecar = root.join("native-tool-pending.jsonl");
        let marker = root.join("executed");
        let log_marker = root.join("log-configured");
        let record_workspace = root.join("record-workspace");
        let replay_workspace = root.join("replay-workspace");
        let record = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_OPENJIUWEN_LOG_DIR", root.join("private-logs"))
            .env("ASB_TEST_LOG_CONFIGURED", &log_marker)
            .env("ASB_TEST_WORKSPACE", &record_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "record:")
            .env(
                "ASB_OPENJIUWEN_NATIVE_TOOL_RECORD",
                root.join("native-tool-sidecar.jsonl"),
            )
            .env("ASB_FS_MARKER_SOCKET", &socket)
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &record_workspace)
            .output()
            .unwrap();
        assert!(
            record.status.success(),
            "{}",
            String::from_utf8_lossy(&record.stderr)
        );
        assert!(
            sidecar.exists(),
            "record stdout={} stderr={}",
            String::from_utf8_lossy(&record.stdout),
            String::from_utf8_lossy(&record.stderr)
        );
        // Build a bounded fixture archive from the actual marker exchanges;
        // a matching digest alone is insufficient to bind tool effects.
        let journal = messages.lock().unwrap().clone();
        let mut boundaries = vec![
            serde_json::json!({"sequence":1,"kind":"baseline","alias":null,"snapshot":"snapshot-00000001"}),
        ];
        let mut markers = Vec::new();
        let mut snapshot_sequence = 1_u64;
        for line in &journal {
            let mut parts = line.trim().split(':');
            let kind = match parts.next().unwrap() {
                "tool-begin" => "begin",
                "tool-end" => "end",
                _ => panic!("unexpected marker"),
            };
            let alias = parts.next().unwrap();
            if kind == "end" {
                snapshot_sequence += 1;
                boundaries.push(serde_json::json!({"sequence":snapshot_sequence,"kind":"tool-end","alias":alias,"snapshot":format!("snapshot-{snapshot_sequence:08}")}));
            }
            markers.push(serde_json::json!({"sequence":markers.len()+1,"kind":kind,"alias":alias,"snapshot_sequence":snapshot_sequence}));
        }
        snapshot_sequence += 1;
        boundaries.push(serde_json::json!({"sequence":snapshot_sequence,"kind":"final","alias":null,"snapshot":format!("snapshot-{snapshot_sequence:08}")}));
        let archive = root.join("boundaries.tar");
        let mut tar = tar::Builder::new(std::fs::File::create(&archive).unwrap());
        let mut append = |name: &str, bytes: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, name, bytes).unwrap();
        };
        for (name, rows) in [
            ("boundaries.jsonl", &boundaries),
            ("markers.jsonl", &markers),
        ] {
            let mut bytes = Vec::new();
            for row in rows {
                serde_json::to_writer(&mut bytes, row).unwrap();
                bytes.push(b'\n');
            }
            append(name, &bytes);
        }
        for sequence in 1..=snapshot_sequence {
            append(&format!("snapshot-{sequence:08}.btrfs"), b"fixture");
        }
        tar.finish().unwrap();
        drop(tar);
        let native = std::fs::read(&sidecar).unwrap();
        let bound = super::snapshot::finalize(&native, &"a".repeat(64)).unwrap();
        assert!(
            super::snapshot::verify(
                &bound,
                &mut std::fs::File::open(&archive).unwrap(),
                &"a".repeat(64)
            )
            .is_ok()
        );
        assert!(
            super::snapshot::verify(
                &bound,
                &mut std::fs::File::open(&archive).unwrap(),
                &"b".repeat(64)
            )
            .is_err()
        );
        assert!(super::snapshot::finalize(&bound, &"a".repeat(64)).is_err());
        let mut changed_archive = std::fs::read(&archive).unwrap();
        let marker_text = b"openjiuwen-0";
        let offset = changed_archive
            .windows(marker_text.len())
            .position(|window| window == marker_text)
            .unwrap();
        changed_archive[offset] = b'X';
        let changed_path = root.join("changed-boundaries.tar");
        std::fs::write(&changed_path, changed_archive).unwrap();
        assert!(
            super::snapshot::verify(
                &bound,
                &mut std::fs::File::open(changed_path).unwrap(),
                &"a".repeat(64)
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap().lines().count(),
            31
        );
        assert_eq!(
            std::fs::read_to_string(&sidecar)
                .unwrap()
                .lines()
                .filter(|line| line.contains(r#""event":"write""#))
                .count(),
            30,
            "nested helper calls must not become independent replay exchanges"
        );
        std::fs::remove_file(&marker).unwrap();
        let replay = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_OPENJIUWEN_LOG_DIR", root.join("private-logs"))
            .env("ASB_TEST_LOG_CONFIGURED", &log_marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_FS_REPLAY_SOCKET", &socket)
            .env("ASB_OPENJIUWEN_REPLAY_RECEIPT", root.join("consumed.json"))
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        let failed_receipt = root.join("failed-consumed.json");
        let failed = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_OPENJIUWEN_LOG_DIR", root.join("private-logs"))
            .env("ASB_TEST_LOG_CONFIGURED", &log_marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_FS_REPLAY_SOCKET", &socket)
            .env("ASB_OPENJIUWEN_REPLAY_RECEIPT", &failed_receipt)
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_EXIT_CODE", "7")
            .output()
            .unwrap();
        assert_eq!(
            failed.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&failed.stderr)
        );
        assert!(!failed_receipt.exists());
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap();
        std::fs::remove_file(&socket).unwrap();
        let messages = messages.lock().unwrap();
        assert_eq!(
            messages
                .iter()
                .filter(|line| line.starts_with("tool-begin:"))
                .count(),
            30
        );
        assert_eq!(
            messages
                .iter()
                .filter(|line| line.starts_with("tool-end:"))
                .count(),
            90
        );
        drop(messages);
        assert!(
            replay.status.success(),
            "{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        let record_stdout = String::from_utf8(record.stdout)
            .unwrap()
            .replace(record_workspace.to_str().unwrap(), "<asb-workspace>");
        let replay_stdout = String::from_utf8(replay.stdout)
            .unwrap()
            .replace(replay_workspace.to_str().unwrap(), "<asb-workspace>");
        assert_eq!(record_stdout, replay_stdout);
        assert!(
            !marker.exists(),
            "native tool replay executed a direct tool"
        );
        let cancelled = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_TEST_CANCEL_WAITING_ROOT", "1")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!cancelled.status.success());
        assert!(String::from_utf8_lossy(&cancelled.stderr).contains("unconsumed"));
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("consumed.json")).unwrap()).unwrap();
        assert_eq!(receipt, serde_json::json!({"version":1,"consumed":true}));
        assert!(!marker.exists(), "cancelled replay executed a direct tool");
        let cancelled_last = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_TEST_CANCEL_LAST_COMPLETION", "1")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!cancelled_last.status.success());
        assert!(
            String::from_utf8_lossy(&cancelled_last.stderr).contains("tool completions unconsumed")
        );
        assert!(!marker.exists(), "cancelled replay executed a direct tool");
        let missing_nesting = root.join("native-missing-nesting.jsonl");
        let remove_nesting = std::process::Command::new(python.trim())
            .args([
                "-c",
                r#"import base64,hashlib,json,sys
source,destination=sys.argv[1:]
events=[]
changed=False
for line in open(source, encoding="utf-8"):
    event=json.loads(line)
    if not changed and event.get("event")=="write":
        request=json.loads(base64.b64decode(event["request_b64"]))
        del request["_asb_openjiuwen_invocation"]
        raw=json.dumps(request,separators=(",",":"),sort_keys=True,ensure_ascii=False).encode()
        event["request_b64"]=base64.b64encode(raw).decode()
        event["request_sha256"]=hashlib.sha256(raw).hexdigest()
        changed=True
    events.append(event)
assert changed
with open(destination,"w",encoding="utf-8") as output:
    for event in events:
        output.write(json.dumps(event,separators=(",",":"))+"\n")
"#,
                sidecar.to_str().unwrap(),
                missing_nesting.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(remove_nesting.status.success());
        let malformed_nesting = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&missing_nesting)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!malformed_nesting.status.success());
        assert!(
            String::from_utf8_lossy(&malformed_nesting.stderr).contains("nesting metadata"),
            "{}",
            String::from_utf8_lossy(&malformed_nesting.stderr)
        );
        let tampered = root.join("native-tampered.jsonl");
        let tamper = std::process::Command::new(python.trim())
            .args([
                "-c",
                r#"import base64,json,sys
source,destination=sys.argv[1:]
events=[]
changed=False
for line in open(source, encoding="utf-8"):
    event=json.loads(line)
    if not changed and event.get("event")=="output":
        envelope=json.loads(base64.b64decode(event["output_b64"]))
        if envelope.get("message") is not None:
            envelope["message"]=None
            event["output_b64"]=base64.b64encode(json.dumps(envelope,separators=(",",":")).encode()).decode()
            changed=True
    events.append(event)
assert changed
with open(destination,"w",encoding="utf-8") as output:
    for event in events:
        output.write(json.dumps(event,separators=(",",":"))+"\n")
"#,
                sidecar.to_str().unwrap(),
                tampered.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(tamper.status.success());
        let mismatch = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&tampered)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!mismatch.status.success());
        assert!(
            String::from_utf8_lossy(&mismatch.stderr).contains("final tool message"),
            "{}",
            String::from_utf8_lossy(&mismatch.stderr)
        );
        let extra = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_TEST_EXTRA_NATIVE_MESSAGE", "1")
            .env("ASB_TEST_KEEP_RESULT_IDENTITY", "1")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!extra.status.success());
        assert!(String::from_utf8_lossy(&extra.stderr).contains("final"));
        let changed_provenance = super::process(entry.to_str().unwrap())
            .unwrap()
            .direct()
            .arg("--asb-native-tool-replay")
            .arg(&sidecar)
            .env("PYTHONPATH", &root)
            .env("ASB_TEST_NATIVE_EXECUTED", &marker)
            .env("ASB_TEST_WORKSPACE", &replay_workspace)
            .env("ASB_TEST_RENDER_PREFIX", "replay:")
            .env("ASB_TEST_CHANGED_FINAL_PROVENANCE", "1")
            .env("ASB_OPENJIUWEN_NATIVE_TOOL_WORKSPACE", &replay_workspace)
            .output()
            .unwrap();
        assert!(!changed_provenance.status.success());
        assert!(
            String::from_utf8_lossy(&changed_provenance.stderr).contains("final native message"),
            "{}",
            String::from_utf8_lossy(&changed_provenance.stderr)
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
