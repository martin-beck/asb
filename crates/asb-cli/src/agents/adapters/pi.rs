use super::{
    AgentArtifacts, CollectionContext, CommandContext, CommandSpec, PreparationContext,
    PromptDelivery, StaticAdapter,
};
use crate::{Error, install::Recipe};
use std::path::Path;
pub(super) mod snapshot;
const TOOL_PROGRESS_FILENAME: &str = "pi-progress.json";
// Pi's Responses client uses its freshly generated session UUID only as a
// provider-side prompt cache key. It changes across replay launches. Its
// generated developer prompt also contains the current date directly before
// its generated working-directory line; preserve every other date.
const TAPE_WIRE_EXTENSION: &str = r#"
export function normalizeRequest(request) {
  const body = request?.body;
  if (request?.url?.endsWith('/responses') && body && typeof body === 'object'
      && typeof body.prompt_cache_key === 'string'
      && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(body.prompt_cache_key)) {
    body.prompt_cache_key = '<asb-pi-session-cache>';
  }
  if (request?.url?.endsWith('/responses') && Array.isArray(body?.input)
      && body.input[0]?.role === 'developer' && typeof body.input[0]?.content === 'string') {
    body.input[0].content = body.input[0].content.replace(
      /\nCurrent date: \d{4}-\d\d-\d\d(?=\nCurrent working directory: )/,
      '\nCurrent date: <asb-pi-current-date>',
    );
  }
  return body;
}
"#;

pub(super) static ADAPTER: StaticAdapter = StaticAdapter::new(
    "pi",
    "pi",
    Recipe::Npm {
        package: "@mariozechner/pi-coding-agent@0.73.1",
        executable: "pi",
        manifest: Some(r#"{"private":true,"allowScripts":{"@google/genai":true,"protobufjs":true,"koffi":true}}"#),
    },
    &[crate::endpoint::RESPONSES, crate::endpoint::CHAT],
    command,
    prepare_adapter,
)
.with_thinking_effort(supports_thinking_effort)
.with_estimated_disk_mib(768)
.with_preferred_native_snapshot_recording()
.with_tape_wire_extension(TAPE_WIRE_EXTENSION)
.with_tool_replay(prepare_tool_replay)
.with_approximate_local_tool_replay()
.with_native_tool_transport()
.with_guest_service(start_native_service)
.with_snapshot_replay_settlement()
.with_deferred_native_recording(finalize_native_recording)
.with_native_snapshot_check(snapshot::verify)
.with_collection(collect)
.with_observation_key()
.with_replay_semantic_operations(replay_semantic_operations)
.with_artifact_specs(&[
    super::super::ArtifactSpec {
        namespace: "pi",
        filename: "native-tool-pending.jsonl",
        format: super::super::ArtifactFormat::JsonLines,
    },
    super::super::ArtifactSpec {
        namespace: "summary",
        filename: "pi-summary.json",
        format: super::super::ArtifactFormat::Json,
    },
    super::super::ArtifactSpec {
        namespace: "tool-replay",
        filename: "local-tools.jsonl",
        format: super::super::ArtifactFormat::JsonLines,
    },
    super::super::ArtifactSpec {
        namespace: "tool-replay",
        filename: TOOL_PROGRESS_FILENAME,
        format: super::super::ArtifactFormat::Json,
    },
    super::super::ArtifactSpec {
        namespace: "determinism",
        filename: "manifest.json",
        format: super::super::ArtifactFormat::Json,
    },
])
.with_deterministic_extension()
.with_output_usage(output_usage)
.with_final_response(final_response)
.with_artifact_final_response(owned_final_response)
.with_guest_artifact_answer(validate_guest_answer)
.with_final_response_failure(super::terminal_refusal)
.with_state_environment_vars(&["PI_CODING_AGENT_DIR"])
.with_forwarded_invocation_environment_vars(&["ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC"])
.with_execution_failure(execution_failure);

fn final_response(output: &str, _: &Path) -> Option<String> {
    let event = output.lines().rev().find_map(|line| {
        let value: serde_json::Value = serde_json::from_str(line).ok()?;
        (value.get("type").and_then(|kind| kind.as_str()) == Some("agent_end")).then_some(value)
    })?;
    let message = event.get("messages")?.as_array()?.last()?;
    if message.get("role").and_then(|role| role.as_str()) != Some("assistant")
        || message
            .get("stopReason")
            .and_then(|reason| reason.as_str())
            .is_some_and(|reason| reason != "stop")
    {
        return None;
    }
    match message.get("content")? {
        serde_json::Value::String(text) if !text.trim().is_empty() => Some(text.clone()),
        serde_json::Value::Array(parts) => {
            let texts: Vec<&str> = parts
                .iter()
                .filter_map(|part| {
                    if part.get("type")?.as_str()? != "text" {
                        return None;
                    }
                    part.get("text")?
                        .as_str()
                        .filter(|text| !text.trim().is_empty())
                })
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
}

fn summary_final_answer(frozen: &super::super::FrozenArtifacts) -> Option<String> {
    let summary = frozen.document("pi-summary.json")?;
    if summary.get("schema_version")?.as_u64()? != 1 || !summary.get("completed")?.as_bool()? {
        return None;
    }
    if summary.get("steps")?.as_u64()? == 0 || summary_artifacts(summary).is_err() {
        return None;
    }
    summary
        .get("final_answer")?
        .as_str()
        .filter(|value| !value.trim().is_empty() && value.len() <= 262_144)
        .map(str::to_owned)
}

fn owned_final_response(
    _: &str,
    frozen: &super::super::FrozenArtifacts,
    _: &Path,
    _: bool,
) -> Option<String> {
    summary_final_answer(frozen)
}

fn validate_guest_answer(answer: &str, frozen: &super::super::FrozenArtifacts) -> bool {
    summary_final_answer(frozen).is_some_and(|saved| saved == answer)
}

fn execution_failure(_: &str, stderr: &str) -> Option<String> {
    stderr.lines().any(|line| line.starts_with("Authentication required. Please use /login command to sign in to your account"))
        .then(|| "agent reported an authentication failure; check its credentials and provider configuration".to_owned())
}

fn collect(context: &CollectionContext<'_>) -> AgentArtifacts {
    let mut artifacts = super::super::tool_replay_mcp::collect_persistent_completion(
        context,
        TOOL_PROGRESS_FILENAME,
    );
    if let Some(bytes) = context
        .frozen
        .bytes("native-tool-pending.jsonl")
        .filter(|bytes| !bytes.is_empty())
    {
        artifacts
            .sealed_artifacts
            .push(super::super::SealedArtifact {
                kind: "native-tool-deferred".into(),
                bytes: bytes.to_vec(),
            });
    }
    // Pi opted into the deterministic extension, so this adapter owns the
    // corresponding manifest selection.  The generic dispatcher only seals
    // the opaque bytes returned in AgentArtifacts.
    artifacts.deterministic_manifest = context.frozen.bytes("manifest.json").map(ToOwned::to_owned);
    if let Some(summary) = context.frozen.document("pi-summary.json") {
        artifacts.semantic_markers = summary.get("semantic_markers").and_then(|value| {
            serde_json::from_value::<crate::measurements::turns::SemanticMarkers>(value.clone())
                .ok()
                .filter(|markers| markers.valid())
        });
        artifacts.semantic_marker_timing =
            summary.get("semantic_marker_timing").and_then(|value| {
                serde_json::from_value::<crate::measurements::turns::SemanticMarkerTiming>(
                    value.clone(),
                )
                .ok()
            });
        match summary_artifacts(summary) {
            Ok(summary) => {
                artifacts.token_usage = summary.token_usage;
                artifacts.steps = summary.steps;
                artifacts.operations = summary.operations;
            }
            Err(error) => artifacts.errors.push(error),
        }
    }
    if let Some(document) = context
        .frozen
        .document("pi-summary.json")
        .and_then(|summary| summary.get("turn_boundaries"))
    {
        match serde_json::from_value::<crate::measurements::turns::Boundaries>(document.clone())
            .map_err(|error| error.to_string())
            .and_then(|boundaries| {
                boundaries.validate(artifacts.steps)?;
                Ok(boundaries)
            }) {
            Ok(boundaries) if artifacts.operations.is_empty() => artifacts
                .errors
                .push("Pi completed turn boundaries without semantic operation evidence".into()),
            Ok(boundaries) => {
                artifacts.sessions = Some(crate::measurements::turns::SessionTimeline::pi_root(
                    &boundaries,
                ));
                artifacts.turns = Some(boundaries);
            }
            Err(error) => artifacts.errors.push(error),
        }
    }
    artifacts
}

struct SummaryArtifacts {
    token_usage: Option<crate::measurements::TokenUsage>,
    steps: Option<u64>,
    operations: Vec<crate::measurements::turns::SemanticOperation>,
}

pub(crate) fn replay_semantic_operations(
    frozen: &super::super::FrozenArtifacts,
) -> Option<Vec<crate::measurements::turns::SemanticOperation>> {
    let document = frozen.document("pi-summary.json")?;
    let summary = summary_artifacts(document).ok()?;
    let boundaries: crate::measurements::turns::Boundaries =
        serde_json::from_value(document.get("turn_boundaries")?.clone()).ok()?;
    boundaries.validate(summary.steps).ok()?;
    crate::measurements::turns::validate_semantic_operations(&summary.operations, &boundaries)
        .ok()?;
    Some(summary.operations)
}

/// Pi's JSON output includes complete tool-result payloads.  The adapter
/// writes this deliberately small terminal summary instead, so normal output
/// capture remains bounded without discarding token or turn accounting.
fn summary_artifacts(document: &serde_json::Value) -> Result<SummaryArtifacts, String> {
    let field = |name| document.get(name).and_then(serde_json::Value::as_u64);
    if document
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
        || document
            .get("completed")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
    {
        return Err("Pi terminal summary is malformed or incomplete".into());
    }
    let steps = field("steps").ok_or_else(|| "Pi terminal summary has no step count".to_owned())?;
    let operations = match document.get("semantic_operations") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| "Pi terminal summary has malformed semantic operations".to_owned())?,
        None => Vec::new(),
    };
    if operations.iter().any(
        |operation: &crate::measurements::turns::SemanticOperation| {
            operation.source != "pi-extension-turn-end-v1"
        },
    ) {
        return Err("Pi terminal summary has an invalid semantic operation source".into());
    }
    if let Some(value) = document.get("usage_complete") {
        match value.as_bool() {
            Some(false) => {
                return Ok(SummaryArtifacts {
                    token_usage: None,
                    steps: Some(steps),
                    operations,
                });
            }
            Some(true) => {}
            None => return Err("Pi terminal summary has an invalid usage completeness flag".into()),
        }
    }
    let input = field("input_tokens")
        .ok_or_else(|| "Pi terminal summary has no input token count".to_owned())?;
    let output = field("output_tokens")
        .ok_or_else(|| "Pi terminal summary has no output token count".to_owned())?;
    let cached = field("cached_tokens");
    Ok(SummaryArtifacts {
        token_usage: Some(
            crate::measurements::TokenUsage {
                input_tokens: Some(input),
                output_tokens: Some(output),
                cached_tokens: cached,
                ..Default::default()
            }
            .with_derived_total(),
        ),
        steps: Some(steps),
        operations,
    })
}

#[cfg(test)]
mod execution_tests {
    use super::execution_failure;

    #[test]
    fn text_answer_cannot_spoof_terminal_error() {
        let answer = r#"{"type":"agent_end","messages":[{"role":"assistant","stopReason":"error","errorMessage":"private"}]}"#;
        assert!(execution_failure(answer, "").is_none());
    }

    #[test]
    fn text_answer_cannot_impersonate_turn_usage() {
        let answer = r#"{"type":"turn_end","usage":{"input":999,"output":888,"cacheRead":4}}"#;
        let usage = crate::usage::from_sources("openrouter", "pi", answer, "", None);
        assert_eq!(
            (usage.input_tokens, usage.output_tokens, usage.total_tokens),
            (None, None, None)
        );
    }

    #[test]
    fn final_answer_requires_valid_completed_turn_summary() {
        let frozen = |steps, completed| {
            crate::agents::FrozenArtifacts::for_test(
                "pi-summary.json",
                serde_json::json!({"schema_version":1,"completed":completed,"steps":steps,"usage_complete":false,"final_answer":"answer"}),
            )
        };
        assert_eq!(
            super::summary_final_answer(&frozen(1, true)).as_deref(),
            Some("answer")
        );
        assert!(super::summary_final_answer(&frozen(0, true)).is_none());
        assert!(super::summary_final_answer(&frozen(1, false)).is_none());
        assert!(super::summary_final_answer(&crate::agents::FrozenArtifacts::default()).is_none());
    }

    #[test]
    fn summary_extension_only_publishes_last_completed_assistant_text() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-final-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("summary.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(
            root.join("test.mjs"),
            r#"
import extension from './summary.mjs';
const handlers = {}; extension({on(name, handler) { handlers[name] = handler; }});
handlers.agent_end(JSON.parse(process.env.ASB_PI_TEST_EVENT));
"#,
        )
        .unwrap();
        let cases = [
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"old"}]},{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"first"},{"type":"thinking","text":"private"},{"type":"text","text":"second"}]}]}),
                Some("first\nsecond"),
            ),
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"length","content":[{"type":"text","text":"bounded"}]}]}),
                Some("bounded"),
            ),
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"old"}]},{"role":"toolResult","content":"foreign"}]}),
                None,
            ),
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"toolUse","content":[{"type":"text","text":"not final"},{"type":"toolCall"}]}]}),
                None,
            ),
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"error","content":[{"type":"text","text":"failure"}]}]}),
                None,
            ),
            (
                serde_json::json!({"messages":[{"role":"assistant","stopReason":"aborted","content":[{"type":"text","text":"partial"}]}]}),
                None,
            ),
        ];
        for (index, (event, expected)) in cases.iter().enumerate() {
            let path = root.join(format!("{index}.json"));
            let output = std::process::Command::new("node")
                .arg(root.join("test.mjs"))
                .env("ASB_PI_SUMMARY_PATH", &path)
                .env("ASB_PI_TEST_EVENT", event.to_string())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(
                value.get("final_answer").and_then(|v| v.as_str()),
                *expected
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovered_turn_is_not_failed_by_an_earlier_error() {
        let output = [
            serde_json::json!({"type":"turn_end","message":{"stopReason":"error"}}),
            serde_json::json!({"type":"turn_end","message":{"stopReason":"stop"}}),
        ]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
        assert!(execution_failure(&output, "").is_none());
    }

    #[test]
    fn summary_extension_normalizes_only_valid_responses_composite_ids() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-call-id-").unwrap();
        std::fs::write(root.join("extension.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(
            root.join("test.mjs"),
            r#"
import extension from './extension.mjs';
const handlers = {}; extension({on(name, callback) { handlers[name] = callback; }});
handlers.turn_start();
handlers.turn_end({message:{role:'assistant',usage:{input:1,output:1}},toolResults:[
  {toolName:'bash',toolCallId:'call-one|fc-item'},
  {toolName:'read',toolCallId:'plain-id'},
  {toolName:'read',toolCallId:'broken|'},
  {toolName:'read',toolCallId:'a|b|c'}]});
handlers.agent_end({messages:[]});
"#,
        )
        .unwrap();
        let key = [42; 32];
        for format in ["responses", "exact"] {
            let summary = root.join(format!("summary-{format}.json"));
            let output = std::process::Command::new("node")
                .arg(root.join("test.mjs"))
                .env("ASB_PI_SUMMARY_PATH", &summary)
                .env("ASB_PI_CALL_JOIN_KEY", "2a".repeat(32))
                .env("ASB_PI_CALL_ID_FORMAT", format)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let result: serde_json::Value =
                serde_json::from_slice(&std::fs::read(summary).unwrap()).unwrap();
            let operations = result["semantic_operations"].as_array().unwrap();
            let digest = |id: &str| {
                operations
                    .iter()
                    .find(|value| value["id"] == id)
                    .unwrap()
                    .get("proxy_call_id_sha256")
                    .and_then(|v| v.as_str())
            };
            assert_eq!(
                digest("turn-1-tool-1"),
                Some(
                    crate::measurements::turns::proxy_call_hmac(
                        &key,
                        if format == "responses" {
                            b"call-one"
                        } else {
                            b"call-one|fc-item"
                        }
                    )
                    .as_str()
                )
            );
            assert_eq!(
                digest("turn-1-tool-2"),
                Some(crate::measurements::turns::proxy_call_hmac(&key, b"plain-id").as_str())
            );
            assert_eq!(digest("turn-1-tool-3").is_some(), format == "exact");
            assert_eq!(digest("turn-1-tool-4").is_some(), format == "exact");
            for (index, id) in ["call-one|fc-item", "plain-id", "broken|", "a|b|c"]
                .iter()
                .enumerate()
            {
                assert_eq!(
                    operations[index + 2]["native_call_id_sha256"],
                    crate::measurements::turns::proxy_call_hmac(&key, id.as_bytes())
                );
            }
            assert!(!result.to_string().contains("call-one"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pi_semantic_markers_preserve_sequence_and_report_incomplete_streams() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-markers-").unwrap();
        std::fs::write(root.join("extension.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(root.join("test.mjs"), r#"
import extension from './extension.mjs';
const handlers = {}; extension({on(name, callback) { handlers[name] = callback; }});
const mode = process.argv[2];
const start = id => handlers.tool_execution_start({toolCallId:id,toolName:'bash',args:{secret:'private-argument'}});
const end = id => handlers.tool_execution_end({toolCallId:id,toolName:'bash',result:'private-result'});
handlers.turn_start({turnIndex:0});
if (mode === 'overlap') { start('secret-a'); start('secret-b'); end('secret-b'); end('secret-a'); }
if (mode === 'reused') { start('secret-a'); end('secret-a'); start('secret-a'); end('secret-a'); }
if (mode === 'duplicate') { start('secret-a'); start('secret-a'); end('secret-a'); }
if (mode === 'missing-end') start('secret-a');
if (mode === 'unknown-end') end('secret-a');
if (mode === 'missing-id') { start(undefined); end(undefined); }
if (mode === 'overflow') for (let i=0; i<2050; i++) { start(`secret-${i}`); end(`secret-${i}`); }
handlers.turn_end({turnIndex:0,message:{role:'assistant',usage:{input:1,output:1}},toolResults:mode === 'overlap' ? [{toolCallId:'secret-b'},{toolCallId:'secret-a'}] : mode === 'reused' ? [{toolCallId:'secret-a'},{toolCallId:'secret-a'}] : []});
if (mode === 'late-end') { start('secret-a'); end('secret-a'); }
handlers.agent_end({messages:[]});
"#).unwrap();
        for mode in [
            "overlap",
            "reused",
            "duplicate",
            "missing-end",
            "unknown-end",
            "missing-id",
            "overflow",
            "late-end",
        ] {
            let summary = root.join(format!("{mode}.json"));
            let output = std::process::Command::new("node")
                .arg(root.join("test.mjs"))
                .arg(mode)
                .env("ASB_PI_SUMMARY_PATH", &summary)
                .env(
                    "ASB_AGENT_TURNS_PATH",
                    root.join(format!("{mode}-turns.json")),
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{mode}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let bytes = std::fs::read(summary).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(!text.contains("secret-"));
            assert!(!text.contains("private-argument"));
            assert!(!text.contains("private-result"));
            let summary: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let document = &summary["semantic_markers"];
            let markers = document["markers"].as_array().unwrap();
            assert!(markers.len() <= 4096);
            for (index, marker) in markers.iter().enumerate() {
                assert_eq!(marker["sequence"], index + 1);
            }
            assert_eq!(document["completed"], mode == "overlap" || mode == "reused");
            let timing = &summary["semantic_marker_timing"];
            assert_eq!(
                timing["quality"],
                if mode == "overlap" || mode == "reused" {
                    "complete-callback-stream"
                } else {
                    "incomplete"
                }
            );
            assert_eq!(
                timing["timestamps"].as_array().unwrap().len(),
                markers.len()
            );
            assert_eq!(timing["causal_ownership"], "unproven");
            if mode == "reused" {
                assert_eq!(timing["binding_quality"], "ambiguous");
                assert_eq!(timing["bindings"], serde_json::json!([]));
            } else if mode == "overlap" {
                assert_eq!(
                    timing["bindings"],
                    serde_json::json!([
                        {"marker_operation":"tool-2","semantic_operation":"turn-1-tool-1","turn":1},
                        {"marker_operation":"tool-1","semantic_operation":"turn-1-tool-2","turn":1}
                    ])
                );
                assert_eq!(
                    markers
                        .iter()
                        .map(|marker| marker["kind"].as_str().unwrap())
                        .collect::<Vec<_>>(),
                    [
                        "turn-start",
                        "tool-start",
                        "tool-start",
                        "tool-end",
                        "tool-end",
                        "turn-end"
                    ]
                );
                assert_eq!(markers[1]["operation"], markers[4]["operation"]);
                assert_eq!(markers[2]["operation"], markers[3]["operation"]);
                assert_ne!(markers[1]["operation"], markers[2]["operation"]);
            } else if mode == "overflow" {
                assert_eq!(document["overflow"], true);
                assert!(document["observed_sequences"].as_u64().unwrap() > markers.len() as u64);
            } else {
                assert!(document["anomaly_count"].as_u64().unwrap() > 0);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compact_terminal_summary_preserves_steps_and_token_dimensions() {
        let artifacts = super::summary_artifacts(&serde_json::json!({
            "schema_version": 1,
            "completed": true,
            "steps": 3,
            "input_tokens": 11,
            "output_tokens": 7,
            "cached_tokens": 5,
        }))
        .unwrap();
        assert_eq!(artifacts.steps, Some(3));
        let usage = artifacts.token_usage.unwrap();
        assert_eq!(usage.input_tokens, Some(11));
        assert_eq!(usage.output_tokens, Some(7));
        assert_eq!(usage.cached_tokens, Some(5));
        assert_eq!(usage.total_tokens, Some(18));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn turn_hook_marks_every_end_before_completion_and_checks_total() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-turn-").unwrap();
        std::fs::write(root.join("extension.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(root.join("test.mjs"), r#"
import extension from './extension.mjs';
import {readFileSync} from 'node:fs';
const handlers = {};
extension({on(name, callback) {handlers[name] = callback;}});
const event = {message:{role:'assistant',usage:{input:1,output:2,cacheRead:0,cacheWrite:0}}};
const overflow = process.argv[2] === 'overflow';
const clockAvailable = process.argv[3] === 'clock-available';
await new Promise(resolve => setTimeout(resolve, 3));
for (let i=0;i<2;i++) {
  handlers.turn_start();
  await new Promise(resolve => setTimeout(resolve, 2));
  handlers.turn_end({...event,...(i===0 ? {message:{...event.message,content:[{type:'toolCall',id:'call-one'},{type:'toolCall',id:'call-one'}]},toolResults:overflow ? Array.from({length:65}, () => ({toolName:'bash'})) : [{toolName:'bash',toolCallId:'call-one'},{toolName:'read',toolCallId:'call-two'}]} : {})});
  if (clockAvailable) {
    const saved = JSON.parse(readFileSync(process.env.ASB_AGENT_TURNS_PATH));
    if (!overflow && (saved.turn_end_events !== i+1 || saved.turns.length !== i+1 || saved.completed)) throw new Error('turn end was not marked during execution');
  }
}
if (process.argv[2] === 'duplicate') handlers.turn_end(event);
await new Promise(resolve => setTimeout(resolve, 3));
handlers.agent_end({messages:[]});
"#).unwrap();
        // A test-only copy points clock reads at nonexistent files, exercising
        // the extension's real failure path even on a fully configured host.
        let unavailable = super::SUMMARY_EXTENSION
            .replace("/proc/sys/kernel/random/boot_id", "/asb-test-no-boot-id")
            .replace("/proc/self/timens_offsets", "/asb-test-no-timens-offsets");
        std::fs::write(root.join("extension-unavailable.mjs"), unavailable).unwrap();
        let harness = std::fs::read_to_string(root.join("test.mjs")).unwrap();
        std::fs::write(
            root.join("test-unavailable.mjs"),
            harness.replace("./extension.mjs", "./extension-unavailable.mjs"),
        )
        .unwrap();
        for (mode, force_unavailable, key_mode) in ["normal", "duplicate", "overflow"]
            .into_iter()
            .flat_map(|mode| [(mode, false), (mode, true)])
            .flat_map(|(mode, unavailable)| {
                ["valid", "missing", "malformed"].map(move |key_mode| (mode, unavailable, key_mode))
            })
        {
            let turns = root.join(format!("turns-{mode}-{force_unavailable}-{key_mode}.json"));
            let summary = root.join(format!(
                "summary-{mode}-{force_unavailable}-{key_mode}.json"
            ));
            let clock_domain = crate::measurements::turns::clock_domain();
            let expect_clock = !force_unavailable && clock_domain.is_some();
            let mut command = std::process::Command::new("node");
            command
                .arg(root.join(if force_unavailable {
                    "test-unavailable.mjs"
                } else {
                    "test.mjs"
                }))
                .arg(mode)
                .arg(if expect_clock {
                    "clock-available"
                } else {
                    "clock-unavailable"
                })
                .env("ASB_AGENT_TURNS_PATH", &turns)
                .env("ASB_PI_SUMMARY_PATH", &summary);
            match key_mode {
                "valid" => {
                    command.env("ASB_PI_CALL_JOIN_KEY", "2a".repeat(32));
                }
                "malformed" => {
                    command.env("ASB_PI_CALL_JOIN_KEY", "not-a-key");
                }
                _ => {
                    command.env_remove("ASB_PI_CALL_JOIN_KEY");
                }
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let summary: serde_json::Value =
                serde_json::from_slice(&std::fs::read(summary).unwrap()).unwrap();
            if !expect_clock {
                assert!(
                    !turns.exists(),
                    "unqualified turn evidence must not be written"
                );
                assert!(summary.get("turn_boundaries").is_none());
                assert_eq!(summary["steps"], if mode == "duplicate" { 3 } else { 2 });
                continue;
            }
            let boundaries: crate::measurements::turns::Boundaries =
                serde_json::from_slice(&std::fs::read(turns).unwrap()).unwrap();
            if mode != "normal" {
                assert!(boundaries.validate(summary["steps"].as_u64()).is_err());
            } else {
                boundaries.validate(summary["steps"].as_u64()).unwrap();
                assert_eq!(boundaries.turn_end_events, 2);
                assert_eq!(boundaries.turns[0].tool_calls, Some(2));
                assert_eq!(boundaries.turns[1].tool_calls, None);
                let operations = summary["semantic_operations"].as_array().unwrap();
                assert!(
                    operations
                        .iter()
                        .any(|operation| operation["kind"] == "agent.turn")
                );
                assert!(
                    operations
                        .iter()
                        .any(|operation| operation["kind"] == "model.response")
                );
                assert!(
                    operations
                        .iter()
                        .any(|operation| operation["kind"] == "process.execute")
                );
                assert!(
                    operations
                        .iter()
                        .any(|operation| operation["kind"] == "filesystem.read")
                );
                assert!(
                    operations
                        .iter()
                        .all(|operation| operation.get("arguments").is_none())
                );
                let key = [42; 32];
                let expected = crate::measurements::turns::proxy_call_hmac(&key, b"call-one");
                let operation = operations
                    .iter()
                    .find(|operation| operation["id"] == "turn-1-tool-1")
                    .unwrap();
                if key_mode == "valid" {
                    assert_eq!(operation["proxy_call_id_sha256"], expected);
                } else {
                    assert!(operation.get("proxy_call_id_sha256").is_none());
                }
                assert!(!summary.to_string().contains("call-one"));
                assert!(summary.get("proxy_call_key").is_none());
                assert!(!summary.to_string().contains(&"2a".repeat(32)));
                let envelope = boundaries.edge_attribution_envelope.as_ref().unwrap();
                assert_eq!(envelope.source, "pi-extension-active-phase-v1");
                assert!(envelope.start_ns < boundaries.turns[0].start_ns);
                assert!(envelope.end_ns > boundaries.turns[1].end_ns);
                assert!(boundaries.kernel_monotonic_boot_domain.is_some());
                assert_eq!(boundaries.clock_domain, clock_domain.unwrap());
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn pi_executor_entry_opt_in_reaches_record_only_without_replay() {
        use crate::agents::AgentAdapter;
        assert_eq!(
            super::ADAPTER.forwarded_invocation_environment_vars(),
            &["ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC"]
        );
    }

    #[test]
    #[cfg(unix)]
    fn pi_executor_entry_summary_is_bounded_private_and_unverified() {
        use crate::agents::{ArtifactFormat, ArtifactOwner, ArtifactSpec};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-entry-summary-")
                .unwrap();
        std::fs::write(root.join("extension.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(
            root.join("diagnostic.mjs"),
            include_str!("../../../assets/scripts/pi-executor-entry-diagnostic.mjs"),
        )
        .unwrap();
        std::fs::write(root.join("test.mjs"), r#"
import {createExecutorDiagnostic} from './diagnostic.mjs';
const diagnostic = createExecutorDiagnostic(Buffer.from(process.env.ASB_PI_CALL_JOIN_KEY, 'hex'));
diagnostic.activate();
Object.defineProperty(globalThis, Symbol.for('asb.pi.executor-entry-diagnostic.v1'), {value:diagnostic.observer});
const {default:extension} = await import('./extension.mjs');
const handlers = {};
extension({on(name, callback) { handlers[name] = callback; }});
handlers.turn_start();
handlers.tool_execution_start({toolCallId:'private-call',toolName:'bash',args:{secret:'private-argument'}});
diagnostic.observer.observe('private-call');
diagnostic.observer.observe('unknown-private-call');
diagnostic.observer.observeLaunch('private-call', 987654);
handlers.tool_execution_end({toolCallId:'private-call',toolName:'bash',result:'private-result'});
handlers.turn_end({message:{role:'assistant',usage:{input:1,output:2,cacheRead:0,cacheWrite:0},content:[{type:'toolCall',id:'private-call'}]},toolResults:[{toolName:'bash',toolCallId:'private-call'}]});
handlers.agent_end({messages:[]});
"#).unwrap();
        let spec = [ArtifactSpec {
            namespace: "pi",
            filename: "pi-summary.json",
            format: ArtifactFormat::Json,
        }];
        let mut owner = ArtifactOwner::prepare(&root, &spec).unwrap();
        let source = root.join("pi/pi-summary.json");
        let key = "2a".repeat(32);
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &source)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let frozen = owner.freeze();
        assert!(!frozen.error);
        let text = std::str::from_utf8(frozen.bytes("pi-summary.json").unwrap()).unwrap();
        for secret in [
            &key,
            "private-call",
            "private-argument",
            "private-result",
            "987654",
        ] {
            assert!(!text.contains(secret));
        }
        let summary: serde_json::Value = serde_json::from_str(text).unwrap();
        let diagnostic = &summary["executor_entry_diagnostic"];
        assert_eq!(diagnostic["status"], "unverified-diagnostic");
        assert_eq!(diagnostic["causal_ownership"], "unknown");
        assert_eq!(diagnostic["instrumented"], true);
        assert_eq!(
            diagnostic["entries"],
            serde_json::json!([{"marker_operation":"tool-1","turn":1}])
        );
        assert_eq!(diagnostic["unmatched"], 1);
        assert_eq!(diagnostic["bash_launch"]["status"], "unverified-diagnostic");
        assert_eq!(diagnostic["bash_launch"]["process_generation"], "unknown");
        assert_eq!(diagnostic["bash_launch"]["causal_ownership"], "unknown");
        assert_eq!(
            diagnostic["bash_launch"]["entries"],
            serde_json::json!([{"marker_operation":"tool-1","turn":1}])
        );
        let settlement = owner.handoff_and_settle();
        assert!(settlement.error.is_none());

        // Duplicate executor IDs are ambiguous; never turn them into a join.
        let script = std::fs::read_to_string(root.join("test.mjs"))
            .unwrap()
            .replace(
                "diagnostic.observer.observe('unknown-private-call');",
                "diagnostic.observer.observe('private-call');",
            );
        std::fs::write(root.join("test.mjs"), script).unwrap();
        let duplicate = root.join("duplicate.json");
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &duplicate)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(duplicate).unwrap()).unwrap();
        assert_eq!(
            summary["executor_entry_diagnostic"]["entries"],
            serde_json::json!([])
        );
        assert_eq!(summary["executor_entry_diagnostic"]["unmatched"], 2);
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["entries"],
            serde_json::json!([])
        );
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["unmatched"],
            1
        );

        // A missing child identity invalidates all launch matches without
        // affecting the independently useful executor-entry diagnostic.
        let script = std::fs::read_to_string(root.join("test.mjs"))
            .unwrap()
            .replace(
                "diagnostic.observer.observe('private-call');\ndiagnostic.observer.observe('private-call');",
                "diagnostic.observer.observe('private-call');\ndiagnostic.observer.observe('unknown-private-call');",
            )
            .replace(
                "diagnostic.observer.observeLaunch('private-call', 987654);",
                "diagnostic.observer.observeLaunch('private-call', undefined);",
            );
        std::fs::write(root.join("test.mjs"), script).unwrap();
        let path = root.join("launch-loss.json");
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &path)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(output.status.success());
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["unknown"],
            1
        );
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["entries"],
            serde_json::json!([])
        );

        // Duplicate launches for one private call are not a unique match.
        let script = std::fs::read_to_string(root.join("test.mjs"))
            .unwrap()
            .replace(
                "diagnostic.observer.observeLaunch('private-call', undefined);",
                "diagnostic.observer.observeLaunch('private-call', 10);\ndiagnostic.observer.observeLaunch('private-call', 11);",
            );
        std::fs::write(root.join("test.mjs"), script).unwrap();
        let path = root.join("duplicate-launch.json");
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &path)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(output.status.success());
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["unmatched"],
            2
        );
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["entries"],
            serde_json::json!([])
        );

        // Saturation is reported and prevents publishing even otherwise
        // unique launch matches.
        let script = std::fs::read_to_string(root.join("test.mjs"))
            .unwrap()
            .replace(
                "diagnostic.observer.observeLaunch('private-call', 10);\ndiagnostic.observer.observeLaunch('private-call', 11);",
                "diagnostic.observer.observeLaunch('private-call', 10);\nfor (let i=0; i<2048; i++) diagnostic.observer.observeLaunch(`other-${i}`, 12);",
            );
        std::fs::write(root.join("test.mjs"), script).unwrap();
        let path = root.join("launch-overflow.json");
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &path)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(output.status.success());
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["dropped"],
            1
        );
        assert_eq!(
            summary["executor_entry_diagnostic"]["bash_launch"]["entries"],
            serde_json::json!([])
        );

        let script = std::fs::read_to_string(root.join("test.mjs"))
            .unwrap()
            .replace(
                "diagnostic.observer.observe('unknown-private-call');",
                "diagnostic.observer.observe(null);",
            );
        std::fs::write(root.join("loss.mjs"), script).unwrap();
        let loss = root.join("loss.json");
        let output = std::process::Command::new("node")
            .arg(root.join("loss.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &loss)
            .env("ASB_PI_CALL_JOIN_KEY", &key)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(loss).unwrap()).unwrap();
        assert_eq!(
            summary["executor_entry_diagnostic"]["entries"],
            serde_json::json!([])
        );
        assert_eq!(summary["executor_entry_diagnostic"]["unknown"], 1);

        for (requested, mode) in [("0", "record"), ("1", "replay")] {
            let path = root.join(format!("disabled-{requested}-{mode}.json"));
            let output = std::process::Command::new("node")
                .arg(root.join("test.mjs"))
                .env("ASB_PI_SUMMARY_PATH", &path)
                .env("ASB_PI_CALL_JOIN_KEY", &key)
                .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", requested)
                .env("ASB_NATIVE_MODE", mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let summary: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert!(summary.get("executor_entry_diagnostic").is_none());
        }

        // A conflicting diagnostic getter is ignored without losing summary.
        std::fs::write(root.join("throwing.mjs"), r#"
Object.defineProperty(globalThis, Symbol.for('asb.pi.executor-entry-diagnostic.v1'), {get() { throw new Error('injected'); }});
const {default:extension} = await import('./extension.mjs');
const handlers = {}; extension({on(name, callback) { handlers[name] = callback; }});
handlers.agent_end({messages:[]});
"#).unwrap();
        let path = root.join("throwing.json");
        let output = std::process::Command::new("node")
            .arg(root.join("throwing.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &path)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(summary.get("executor_entry_diagnostic").is_none());

        // Even a conflicting nonconfigurable value cannot publish arbitrary
        // strings through the diagnostic counters.
        std::fs::write(root.join("malformed.mjs"), r#"
Object.defineProperty(globalThis, Symbol.for('asb.pi.executor-entry-diagnostic.v1'), {value:{snapshot() { return {state:'active',records:[],dropped:'private-counter',unknown:0,errors:0}; }}});
const {default:extension} = await import('./extension.mjs');
const handlers = {}; extension({on(name, callback) { handlers[name] = callback; }});
handlers.agent_end({messages:[]});
"#).unwrap();
        let path = root.join("malformed.json");
        let output = std::process::Command::new("node")
            .arg(root.join("malformed.mjs"))
            .env("ASB_PI_SUMMARY_PATH", &path)
            .env("ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC", "1")
            .env("ASB_NATIVE_MODE", "record")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains("private-counter"));
        let summary: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(summary.get("executor_entry_diagnostic").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn generated_summary_keeps_join_key_out_of_frozen_and_failed_handoff_evidence() {
        use crate::agents::{ArtifactFormat, ArtifactOwner, ArtifactSpec, FrozenArtifacts};

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-private-").unwrap();
        std::fs::write(root.join("extension.mjs"), super::SUMMARY_EXTENSION).unwrap();
        std::fs::write(root.join("test.mjs"), r#"
import extension from './extension.mjs';
const handlers = {};
extension({on(name, callback) { handlers[name] = callback; }});
handlers.turn_start();
handlers.tool_execution_start({toolCallId:'private-call',toolName:'bash',args:{secret:'private-argument'}});
handlers.tool_execution_end({toolCallId:'private-call',toolName:'bash',result:'private-result'});
handlers.turn_end({message:{role:'assistant',usage:{input:1,output:2,cacheRead:0,cacheWrite:0},content:[{type:'toolCall',id:'private-call'}]},toolResults:[{toolName:'bash',toolCallId:'private-call'}]});
handlers.agent_end({messages:[]});
"#).unwrap();
        let spec = [ArtifactSpec {
            namespace: "pi",
            filename: "pi-summary.json",
            format: ArtifactFormat::Json,
        }];
        for fail_handoff in [false, true] {
            let run = root.join(format!("run-{fail_handoff}"));
            let mut owner = ArtifactOwner::prepare(&run, &spec).unwrap();
            let source = run.join("pi/pi-summary.json");
            let key = "2a".repeat(32);
            let output = std::process::Command::new("node")
                .arg(root.join("test.mjs"))
                .env("ASB_PI_SUMMARY_PATH", &source)
                .env("ASB_PI_CALL_JOIN_KEY", &key)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let original = std::fs::read(&source).unwrap();
            let assert_private = |bytes: &[u8]| {
                let text = std::str::from_utf8(bytes).unwrap();
                assert!(!text.contains(&key));
                assert!(!text.contains("private-call"));
                assert!(!text.contains("private-argument"));
                assert!(!text.contains("private-result"));
                assert!(!text.contains("proxy_call_key"));
            };
            assert_private(&original);
            let frozen = owner.freeze();
            assert!(!frozen.error);
            assert_private(frozen.bytes("pi-summary.json").unwrap());
            let restored = FrozenArtifacts::from_deferred_collection_bytes(
                &frozen.deferred_collection_bytes().unwrap(),
            )
            .unwrap();
            assert_private(restored.bytes("pi-summary.json").unwrap());
            let markers = &restored.document("pi-summary.json").unwrap()["semantic_markers"];
            let markers: crate::measurements::turns::SemanticMarkers =
                serde_json::from_value(markers.clone()).unwrap();
            assert!(markers.valid());
            let destination = run.join("pi/frozen-pi-summary.json");
            if fail_handoff {
                std::fs::write(&destination, "foreign").unwrap();
            }
            let settlement = owner.handoff_and_settle();
            if fail_handoff {
                assert!(settlement.error.is_some());
                assert_eq!(std::fs::read(&source).unwrap(), original);
                assert_private(&std::fs::read(&source).unwrap());
                assert_eq!(std::fs::read_to_string(destination).unwrap(), "foreign");
            } else {
                assert!(settlement.error.is_none());
                assert_private(&std::fs::read(destination).unwrap());
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn extension_reports_incomplete_usage_without_losing_steps() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-usage-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let extension = root.join("summary.mjs");
        std::fs::write(&extension, super::SUMMARY_EXTENSION).unwrap();
        let harness = root.join("test.mjs");
        std::fs::write(&harness, r#"
import extension from './summary.mjs';
const handlers = {};
extension({on(name, handler) { handlers[name] = handler; }});
handlers.turn_end({message:{role:'assistant',usage:{input:10,output:3,cacheRead:2,cacheWrite:1}}});
if (process.argv[2] === 'incomplete') handlers.turn_end({message:{role:'assistant',usage:{input:4}}});
if (process.argv[2] === 'multiple') handlers.turn_end({message:{role:'assistant',usage:{input:5,output:2,cacheRead:1,cacheWrite:0}}});
handlers.agent_end();
"#).unwrap();
        for mode in ["complete", "multiple", "incomplete"] {
            let summary_path = root.join(format!("{mode}.json"));
            let result = std::process::Command::new("node")
                .arg(&harness)
                .arg(mode)
                .env("ASB_PI_SUMMARY_PATH", &summary_path)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let value = serde_json::from_slice(&std::fs::read(summary_path).unwrap()).unwrap();
            let parsed = super::summary_artifacts(&value).unwrap();
            if mode == "complete" {
                assert_eq!(parsed.steps, Some(1));
                let usage = parsed.token_usage.unwrap();
                assert_eq!(
                    (usage.input_tokens, usage.output_tokens, usage.cached_tokens),
                    (Some(13), Some(3), Some(2))
                );
            } else if mode == "multiple" {
                assert_eq!(parsed.steps, Some(2));
                let usage = parsed.token_usage.unwrap();
                assert_eq!(
                    (usage.input_tokens, usage.output_tokens, usage.cached_tokens),
                    (Some(19), Some(5), Some(3))
                );
            } else {
                assert_eq!(parsed.steps, Some(2));
                assert!(parsed.token_usage.is_none());
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn incomplete_or_partial_terminal_summary_is_rejected() {
        for summary in [
            serde_json::json!({"schema_version": 1, "completed": false}),
            serde_json::json!({"schema_version": 1, "completed": true, "steps": 1}),
            serde_json::json!({"schema_version": 2, "completed": true, "steps": 1,
                "input_tokens": 1, "output_tokens": 1}),
        ] {
            assert!(super::summary_artifacts(&summary).is_err());
        }
    }

    #[test]
    fn terminal_summary_rejects_another_adapters_operation_source() {
        let summary = serde_json::json!({"schema_version":1,"completed":true,"steps":1,
            "usage_complete":false,"semantic_operations":[{"id":"turn-1","turn":1,
            "parent":null,"kind":"agent.turn","source":"opencode-step-finish-v1"}]});
        assert!(super::summary_artifacts(&summary).is_err());
    }

    #[test]
    fn collection_uses_the_sealed_compact_summary_when_text_output_is_used() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-summary-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let frozen = crate::agents::FrozenArtifacts::from_deferred_collection_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "documents": {"pi-summary.json": {
                    "schema_version": 1, "completed": true, "steps": 2,
                    "input_tokens": 13, "output_tokens": 5, "cached_tokens": 3,
                }},
                "bytes": {},
            }))
            .unwrap(),
        )
        .unwrap();
        let artifacts = super::collect(&super::super::CollectionContext {
            ignore_tool_mismatch: false,
            frozen: &frozen,
            provider_capture: None,
            run_dir: &root,
            interface: None,
            anthropic_input_includes_cache: false,
            mcp_servers: &[],
            mcp_tape: None,
        });
        assert!(artifacts.errors.is_empty(), "{:?}", artifacts.errors);
        assert_eq!(artifacts.steps, Some(2));
        assert_eq!(artifacts.token_usage.unwrap().total_tokens, Some(18));
        let _ = std::fs::remove_dir_all(root);
    }
}

// Pi runs in text mode: stdout is arbitrary assistant text. The private
// summary extension and provider cassette own token usage evidence.
fn output_usage(_: &str, _: &str, _: bool) -> crate::measurements::TokenUsage {
    Default::default()
}

// The lifecycle owner is not yet connected to this specification. In
// particular, constructing it does not start a coordinator or qualify any
// collector attribution.
#[allow(dead_code, reason = "unwired SDK boundary launch specification")]
mod boundary_launch;

fn command(context: &CommandContext<'_>) -> CommandSpec {
    let mut args = vec![
        "--provider".into(),
        "asb".into(),
        "--model".into(),
        context.config.model.clone(),
    ];
    if let Some(effort) = context.config.thinking_effort {
        args.extend(["--thinking".into(), effort.to_string()]);
    }
    args.extend(["--print".into(), "--mode".into(), "text".into()]);
    CommandSpec {
        program: "pi".into(),
        args,
        prompt_delivery: PromptDelivery::Argument,
    }
}

fn supports_thinking_effort(
    interface: crate::endpoint::Interface,
    _: crate::benchmark::ThinkingEffort,
) -> bool {
    matches!(interface, crate::endpoint::Interface::OpenAiResponses)
}
fn prepare_adapter(context: &mut PreparationContext<'_>) -> Result<(), Error> {
    let connection = context.connection;
    let directory = context.runtime_dir.join("pi/config");
    let api = match connection.interface {
        crate::endpoint::Interface::OpenAiResponses => "openai-responses",
        crate::endpoint::Interface::OpenAiChat => "openai-completions",
        _ => return Err(context.unsupported_endpoint("pi")),
    };
    context.command.env(
        "ASB_AGENT_API_KEY",
        connection.credential.as_deref().unwrap_or("asb-local"),
    );
    configure_provider(
        context.command,
        &directory,
        "asb",
        context.model,
        &connection.base_url,
        api,
        "ASB_AGENT_API_KEY",
    )?;
    context.command.env(
        "ASB_PI_CALL_ID_FORMAT",
        if connection.interface == crate::endpoint::Interface::OpenAiResponses {
            "responses"
        } else {
            "exact"
        },
    );
    prepare_summary(context)
}

fn prepare_summary(context: &mut PreparationContext<'_>) -> Result<(), Error> {
    if let Some(key) = context.observation_key {
        context.command.env("ASB_PI_CALL_JOIN_KEY", key);
    } else {
        context.command.env_remove("ASB_PI_CALL_JOIN_KEY");
    }
    // Keep executable setup outside the sealed artifact namespace. Only the
    // compact JSON summary below is owned, frozen, and retained as evidence.
    let extension = context.runtime_dir.join("pi/asb-summary.mjs");
    let parent = extension
        .parent()
        .expect("Pi summary extension has a parent");
    std::fs::create_dir_all(parent)
        .map_err(|error| Error::Run(format!("cannot create Pi summary directory: {error}")))?;
    std::fs::write(&extension, SUMMARY_EXTENSION)
        .map_err(|error| Error::Run(format!("cannot write Pi summary extension: {error}")))?;
    let extension = extension
        .to_str()
        .ok_or_else(|| Error::Run("Pi summary extension path is not valid UTF-8".into()))?;
    let summary = context.run_dir.join("summary/pi-summary.json");
    if std::env::var_os("ASB_FS_MARKER_SOCKET").is_none()
        && std::env::var_os("ASB_FS_REPLAY_SOCKET").is_none()
    {
        context.command.arg("--no-extensions");
    }
    context.command.args(["--extension", extension]);
    context.command.env("ASB_PI_SUMMARY_PATH", &summary);
    context.command.env("ASB_AGENT_TURNS_PATH", summary);
    Ok(())
}

const SUMMARY_EXTENSION: &str = r#"
import { mkdirSync, renameSync, writeFileSync, openSync, closeSync, fsyncSync, readFileSync } from "node:fs";
import { createHash, createHmac } from "node:crypto";
import { dirname } from "node:path";

const phaseStartedAt = process.hrtime.bigint();
const destination = process.env.ASB_PI_SUMMARY_PATH;
let steps = 0;
let input = 0;
let output = 0;
let cached = 0;
let cacheKnown = true;
let usageComplete = true;
const turnDestination = process.env.ASB_AGENT_TURNS_PATH;
const turns = [];
const semanticOperations = [];
const proxyCallKeyText = process.env.ASB_PI_CALL_JOIN_KEY;
delete process.env.ASB_PI_CALL_JOIN_KEY;
const proxyCallKey = /^[0-9a-f]{64}$/.test(proxyCallKeyText || '') ? Buffer.from(proxyCallKeyText, 'hex') : undefined;
const executorDiagnosticRequested = process.env.ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC === '1' && process.env.ASB_NATIVE_MODE === 'record';
delete process.env.ASB_PI_EXECUTOR_ENTRY_DIAGNOSTIC;
const proxyCallIdFormat = process.env.ASB_PI_CALL_ID_FORMAT;
delete process.env.ASB_PI_CALL_ID_FORMAT;
const MAX_SEMANTIC_OPERATIONS = 65536;
let turnStart;
let turnEndEvents = 0;
let turnStreamValid = true;
// Optional semantic evidence: it never gates Pi's execution or turn summary.
const MAX_MARKERS = 4096;
const MAX_MARKER_BINDINGS = 2048;
const markers = [];
const markerTimes = [];
let markerTimeValid = true;
const activeTools = new Map();
const completedMarkerTools = new Map();
const markerBindings = [];
let markerBindingValid = true;
let markerSequence = 0;
let markerTurn;
let markerSawTurn = false;
let nextToolOperation = 0;
let markerAnomalies = 0;
let markerOverflow = false;
function marker(kind, turn, operation, reason) {
  markerSequence += 1;
  if (markers.length >= MAX_MARKERS) { markerOverflow = true; return; }
  markers.push({sequence:markerSequence, kind, ...(turn === undefined ? {} : {turn}),
    ...(operation === undefined ? {} : {operation}), ...(reason === undefined ? {} : {reason})});
  try {
    const time = timestamp(process.hrtime.bigint());
    if (time === undefined || (markerTimes.length && time < markerTimes.at(-1))) markerTimeValid = false;
    markerTimes.push(time ?? null);
  } catch { markerTimeValid = false; markerTimes.push(null); }
}
function anomaly(reason) { markerAnomalies += 1; marker('anomaly', markerTurn, undefined, reason); }
function markerToolId(event) {
  const id = event?.toolCallId;
  return typeof id === 'string' && Buffer.byteLength(id, 'utf8') > 0 && Buffer.byteLength(id, 'utf8') <= 256 ? id : undefined;
}
function markerDocument() {
  return {schema_version:1, source:'pi-extension-lifecycle-v1', completed:markerSawTurn && markerTurn === undefined && activeTools.size === 0 && markerAnomalies === 0 && !markerOverflow,
    observed_sequences:markerSequence, overflow:markerOverflow, anomaly_count:markerAnomalies, active_tools:activeTools.size, markers};
}
function markerTimingDocument() {
  return {schema_version:1, source:'pi-extension-lifecycle-v1', clock:'CLOCK_MONOTONIC', clock_domain:clockDomain,
    kernel_monotonic_offset_seconds:clockOffsetSeconds, kernel_monotonic_offset_nanos:clockOffsetNanos,
    kernel_monotonic_boot_domain:clockBootDomain, session_scope:'primary-session-only',
    timestamp_origin:'adapter-callback-observed', causal_ownership:'unproven',
    quality:markerTimeValid && markerDocument().completed ? 'complete-callback-stream' : 'incomplete',
    timestamps:markerTimes, bindings:markerBindings, binding_quality:markerBindingValid ? 'partial' : 'ambiguous'};
}
let clockDomain = '';
let clockOffsetSeconds;
let clockOffsetNanos;
let clockBootDomain;
let edgeAttributionEnvelope;
if (turnDestination) {
  try {
    const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    const offsets = readFileSync('/proc/self/timens_offsets', 'utf8').split('\n').map(line => line.trim().split(/\s+/)).filter(fields => fields[0] === 'monotonic');
    if (offsets.length !== 1 || offsets[0].length !== 3) throw new Error('monotonic offset is unavailable');
    const seconds = BigInt(offsets[0][1]).toString();
    const nanos = BigInt(offsets[0][2]).toString();
    clockOffsetSeconds = Number(seconds);
    clockOffsetNanos = Number(nanos);
    if (!Number.isSafeInteger(clockOffsetSeconds) || !Number.isSafeInteger(clockOffsetNanos) || clockOffsetNanos < 0 || clockOffsetNanos >= 1_000_000_000) throw new Error('monotonic offset is out of range');
    clockDomain = createHash('sha256').update(`asb-turn-monotonic-v1\0${boot}\0${seconds}\0${nanos}`).digest('hex');
    clockBootDomain = createHash('sha256').update(`asb-turn-boot-v1\0${boot}`).digest('hex');
  } catch { turnStreamValid = false; }
}
function turnDocument(completed = false) {
  return {schema_version:1, clock:'CLOCK_MONOTONIC', clock_domain:clockDomain,
    kernel_monotonic_offset_seconds:clockOffsetSeconds, kernel_monotonic_offset_nanos:clockOffsetNanos, kernel_monotonic_boot_domain:clockBootDomain,
    ...(edgeAttributionEnvelope !== undefined ? {edge_attribution_envelope:edgeAttributionEnvelope} : {}),
    completed:completed && turnStreamValid && turnStart === undefined,
    turn_end_events:turnEndEvents, total_turns:steps, turns};
}

function timestamp(value) {
  return value > 0n && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : undefined;
}
function markTurns(completed = false) {
  if (!turnDestination || !clockDomain) return;
  mkdirSync(dirname(turnDestination), { recursive: true, mode: 0o700 });
  const temporary = `${turnDestination}.${process.pid}.tmp`;
  writeFileSync(temporary, JSON.stringify(turnDocument(completed)), {mode:0o600});
  const fd = openSync(temporary, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, turnDestination);
}

function number(value) { return Number.isSafeInteger(value) && value >= 0 ? value : undefined; }
function toolName(value) {
  const candidate = value?.toolName ?? value?.tool_name ?? value?.name ?? value?.tool?.name;
  return typeof candidate === 'string' && candidate.length > 0 && candidate.length <= 96
    && /^[A-Za-z0-9_.-]+$/.test(candidate) ? candidate.toLowerCase() : undefined;
}
function nativeCallDigest(value) {
  const id = value?.toolCallId;
  if (!proxyCallKey || typeof id !== 'string' || Buffer.byteLength(id, 'utf8') === 0 || Buffer.byteLength(id, 'utf8') > 256) return undefined;
  return createHmac('sha256', proxyCallKey).update(id, 'utf8').digest('hex');
}
function proxyCallDigest(value) {
  let id = value?.toolCallId;
  if (!proxyCallKey || typeof id !== 'string' || Buffer.byteLength(id, 'utf8') === 0 || Buffer.byteLength(id, 'utf8') > 256) return undefined;
  if (proxyCallIdFormat === 'responses' && id.includes('|')) {
    const parts = id.split('|');
    if (parts.length !== 2 || !parts[0] || !parts[1]) return undefined;
    id = parts[0];
  }
  return createHmac('sha256', proxyCallKey).update(id, 'utf8').digest('hex');
}
function toolKind(name) {
  if (!name) return 'tool.call';
  if (['read','read_file','cat','grep','find','glob','list','ls'].includes(name)) return 'filesystem.read';
  if (['write','write_file','edit','apply_patch','mkdir','rm','move','rename'].includes(name)) return 'filesystem.write';
  if (['bash','shell','execute','command','terminal'].includes(name)) return 'process.execute';
  if (['git','commit','diff','status'].includes(name)) return 'source_control.operation';
  if (['npm','cargo','pip','uv','install'].includes(name)) return 'package.install';
  if (['build','compile'].includes(name)) return 'build.execute';
  if (['test','pytest','cargo_test'].includes(name)) return 'test.execute';
  if (['fetch','http','request','download'].includes(name)) return 'network.request';
  if (['delegate','subagent','agent'].includes(name)) return 'agent.delegate';
  return 'tool.call';
}
function appendOperations(turn, toolResults) {
  const root = `turn-${turn}`;
  const toolCount = Array.isArray(toolResults) ? toolResults.length : 0;
  const resultIds = new Set();
  if (Array.isArray(toolResults)) for (const result of toolResults) {
    const id = markerToolId(result);
    if (id !== undefined && resultIds.has(id)) markerBindingValid = false;
    if (id !== undefined) resultIds.add(id);
  }
  if (semanticOperations.length + 2 + toolCount > MAX_SEMANTIC_OPERATIONS) return false;
  semanticOperations.push({id:root,turn,parent:null,kind:'agent.turn',source:'pi-extension-turn-end-v1'});
  semanticOperations.push({id:`${root}-model`,turn,parent:root,kind:'model.response',source:'pi-extension-turn-end-v1'});
  if (!Array.isArray(toolResults)) return true;
  for (let ordinal = 0; ordinal < toolResults.length; ordinal += 1) {
    const privateId = markerToolId(toolResults[ordinal]);
    const candidates = privateId === undefined ? undefined : completedMarkerTools.get(privateId);
    if (markerBindingValid && candidates?.length === 1 && candidates[0].turn === turn && !candidates[0].bound) {
      candidates[0].bound = true;
      if (markerBindings.length < MAX_MARKER_BINDINGS) markerBindings.push({marker_operation:candidates[0].operation, semantic_operation:`${root}-tool-${ordinal + 1}`, turn});
    } else if (candidates) markerBindingValid = false;
    const digest = proxyCallDigest(toolResults[ordinal]);
    const nativeDigest = nativeCallDigest(toolResults[ordinal]);
    semanticOperations.push({id:`${root}-tool-${ordinal + 1}`,turn,parent:root,kind:toolKind(toolName(toolResults[ordinal])),source:'pi-extension-turn-end-v1',...(digest ? {proxy_call_id_sha256:digest} : {}),...(nativeDigest ? {native_call_id_sha256:nativeDigest} : {})});
  }
  return true;
}
function publish(event) {
  if (!destination) throw new Error("ASB Pi summary destination is unavailable");
  const complete = usageComplete && steps > 0;
  const summary = { schema_version: 1, completed: true, steps, usage_complete: complete };
  summary.semantic_operations = semanticOperations;
  summary.semantic_markers = markerDocument();
  // Only marker identities are persisted. Executor entry is unverified and
  // does not establish process identity, asynchronous work or causality.
  try {
    const descriptor = executorDiagnosticRequested
      ? Object.getOwnPropertyDescriptor(globalThis, Symbol.for('asb.pi.executor-entry-diagnostic.v1')) : undefined;
    const diagnostic = descriptor && descriptor.configurable === false && descriptor.writable === false ? descriptor.value : undefined;
    if (diagnostic && typeof diagnostic.snapshot === 'function') {
      const observed = diagnostic.snapshot();
      const {state, records, dropped, unknown, errors} = observed;
      if (!Array.isArray(records) || records.length > MAX_MARKER_BINDINGS ||
          !['unsupported','active'].includes(state) || (state === 'unsupported' && records.length !== 0) ||
          ![dropped, unknown, errors].every(value => number(value) !== undefined)) throw new Error('invalid diagnostic');
      const copiedRecords = [];
      const length = records.length;
      if (!Number.isSafeInteger(length) || length < 0 || length > MAX_MARKER_BINDINGS) throw new Error('invalid diagnostic');
      for (let index = 0; index < length; index++) {
        const digest = records[index];
        if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Error('invalid diagnostic');
        copiedRecords.push(digest);
      }
      const matches = new Map();
      const usable = state === 'active' && dropped === 0 && unknown === 0 && errors === 0 && !markerOverflow && markerAnomalies === 0;
      if (usable && proxyCallKey && markerBindingValid) for (const [id, candidates] of completedMarkerTools) {
        if (candidates.length !== 1) continue;
        const digest = nativeCallDigest({toolCallId:id});
        if (!digest) continue;
        matches.set(digest, matches.has(digest) ? null : candidates[0]);
      }
      const counts = new Map();
      for (const digest of copiedRecords) counts.set(digest, (counts.get(digest) || 0) + 1);
      const entries = [];
      let unmatched = 0;
      for (const digest of copiedRecords) {
        const candidate = matches.get(digest);
        if (!candidate || counts.get(digest) !== 1) { unmatched++; continue; }
        entries.push({marker_operation:candidate.operation, turn:candidate.turn});
      }
      entries.sort((a,b) => a.turn-b.turn || Number(a.marker_operation.slice(5))-Number(b.marker_operation.slice(5)));
      summary.executor_entry_diagnostic = {schema_version:1, source:'pi-bash-executor-entry',
        status:'unverified-diagnostic', instrumented:state === 'active',
        order:'canonical-marker-order-not-executor-sequence',
        causal_ownership:'unknown', process_generation:'unknown', async_work:'unresolved',
        entries, unmatched, dropped, unknown, errors};
      const {launches, launchDropped, launchUnknown, launchErrors} = observed;
      if (Array.isArray(launches) && launches.length <= MAX_MARKER_BINDINGS &&
          (state !== 'unsupported' || launches.length === 0) &&
          [launchDropped, launchUnknown, launchErrors].every(value => number(value) !== undefined)) {
        const copiedLaunches = [];
        const launchLength = launches.length;
        if (!Number.isSafeInteger(launchLength) || launchLength < 0 || launchLength > MAX_MARKER_BINDINGS) throw new Error('invalid diagnostic');
        for (let index = 0; index < launchLength; index++) {
          const digest = launches[index];
          if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Error('invalid diagnostic');
          copiedLaunches.push(digest);
        }
        const launchCounts = new Map();
        for (const digest of copiedLaunches) launchCounts.set(digest, (launchCounts.get(digest) || 0) + 1);
        const launchEntries = [];
        let launchUnmatched = 0;
        const launchUsable = usable && launchDropped === 0 && launchUnknown === 0 && launchErrors === 0;
        for (const digest of copiedLaunches) {
          const candidate = launchUsable ? matches.get(digest) : undefined;
          if (!candidate || launchCounts.get(digest) !== 1 || counts.get(digest) !== 1) { launchUnmatched++; continue; }
          launchEntries.push({marker_operation:candidate.operation, turn:candidate.turn});
        }
        launchEntries.sort((a,b) => a.turn-b.turn || Number(a.marker_operation.slice(5))-Number(b.marker_operation.slice(5)));
        summary.executor_entry_diagnostic.bash_launch = {schema_version:1,
          source:'pi-bash-child-handle', status:'unverified-diagnostic',
          process_generation:'unknown', causal_ownership:'unknown',
          order:'canonical-marker-order-not-launch-sequence', entries:launchEntries,
          unmatched:launchUnmatched, dropped:launchDropped, unknown:launchUnknown, errors:launchErrors};
      }
    }
  } catch { /* Optional evidence must not change agent completion. */ }
  if (!markerBindingValid) markerBindings.length = 0;
  if (turnDestination && clockDomain) summary.semantic_marker_timing = markerTimingDocument();
  if (turnDestination && clockDomain) summary.turn_boundaries = turnDocument(true);
  const message = event?.messages?.at(-1);
  if (message?.role === 'assistant' && ['stop', 'length'].includes(message.stopReason) && Array.isArray(message.content) && !message.content.some(part => part?.type === 'toolCall')) {
    const answer = message.content.filter(part => part?.type === 'text' && typeof part.text === 'string').map(part => part.text).join('\n');
    if (answer.trim() && Buffer.byteLength(answer, 'utf8') <= 262144) summary.final_answer = answer;
  }
  if (complete) { summary.input_tokens = input; summary.output_tokens = output; }
  if (complete && cacheKnown) summary.cached_tokens = cached;
  mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
  const temporary = `${destination}.${process.pid}.tmp`;
  writeFileSync(temporary, JSON.stringify(summary), { mode: 0o600 });
  renameSync(temporary, destination);
}

export default function(pi) {
  pi.on("turn_start", (event) => {
    if (markerTurn !== undefined || activeTools.size !== 0) anomaly('overlapping-turn');
    if (markerTurn === undefined) {
      markerTurn = steps + 1;
      markerSawTurn = true;
      marker('turn-start', markerTurn);
      if (event?.turnIndex !== undefined && event.turnIndex !== steps) anomaly('unexpected-turn-index');
    }
    if (turnStart !== undefined || turns.length >= 4096) turnStreamValid = false;
    turnStart = process.hrtime.bigint();
    markTurns();
  });
  pi.on("turn_end", (event) => {
    if (markerTurn === undefined) anomaly('turn-end-without-start');
    else {
      if (activeTools.size !== 0) anomaly('turn-end-with-active-tools');
      if (event?.turnIndex !== undefined && event.turnIndex !== markerTurn - 1) anomaly('unexpected-turn-index');
      marker('turn-end', markerTurn);
      markerTurn = undefined;
    }
    const end = process.hrtime.bigint();
    turnEndEvents += 1;
    const message = event?.message;
    if (message?.role !== "assistant") { turnStreamValid = false; markTurns(); return; }
    steps += 1;
    if (turnStart === undefined || turns.length >= 4096 || end <= turnStart
        || end > BigInt(Number.MAX_SAFE_INTEGER)) turnStreamValid = false;
    else {
      if (Array.isArray(event.toolResults) && event.toolResults.length > 64) turnStreamValid = false;
      const toolResults = Array.isArray(event.toolResults) ? event.toolResults : undefined;
      if (!turnStreamValid || !appendOperations(steps, toolResults)) turnStreamValid = false;
      else turns.push({index:steps,start_ns:Number(turnStart),end_ns:Number(end),...(toolResults ? {tool_calls:toolResults.length} : {})});
    }
    turnStart = undefined;
    markTurns();
    const usage = event?.usage ?? message?.usage;
    const inTokens = number(usage?.input);
    const outTokens = number(usage?.output);
    if (inTokens === undefined || outTokens === undefined) { usageComplete = false; return; }
    input += inTokens;
    output += outTokens;
    const cacheRead = number(usage?.cacheRead);
    const cacheWrite = number(usage?.cacheWrite);
    if (cacheRead === undefined || cacheWrite === undefined) cacheKnown = false;
    else { input += cacheRead + cacheWrite; cached += cacheRead; }
  });
  pi.on("tool_execution_start", (event) => {
    const id = markerToolId(event);
    if (markerTurn === undefined) { anomaly('tool-start-outside-turn'); return; }
    if (id === undefined) { anomaly('tool-start-missing-id'); return; }
    if (activeTools.has(id)) { anomaly('duplicate-active-tool-id'); return; }
    if (activeTools.size >= 64) { anomaly('too-many-active-tools'); return; }
    const operation = `tool-${++nextToolOperation}`;
    activeTools.set(id, {turn:markerTurn, operation});
    marker('tool-start', markerTurn, operation);
  });
  pi.on("tool_execution_end", (event) => {
    const id = markerToolId(event);
    const active = id === undefined ? undefined : activeTools.get(id);
    if (!active) { anomaly(id === undefined ? 'tool-end-missing-id' : 'tool-end-without-start'); return; }
    activeTools.delete(id);
    if (markerTurn !== active.turn) anomaly('tool-end-outside-origin-turn');
    const prior = completedMarkerTools.get(id);
    if (prior) markerBindingValid = false;
    else if (completedMarkerTools.size < MAX_MARKER_BINDINGS) completedMarkerTools.set(id, [active]);
    marker('tool-end', active.turn, active.operation);
  });
  pi.on("agent_end", (event) => {
    const phaseEndedAt = timestamp(process.hrtime.bigint());
    const phaseStarted = timestamp(phaseStartedAt);
    if (turns.length === 0 || turnStart !== undefined || phaseStarted === undefined
        || phaseEndedAt === undefined || phaseStarted > turns[0].start_ns
        || phaseEndedAt < turns.at(-1).end_ns) {
      turnStreamValid = false;
    } else {
      // The envelope covers only Pi's active phase. Summary-file I/O below is
      // intentionally excluded so it cannot be mistaken for agent work.
      edgeAttributionEnvelope = {source:'pi-extension-active-phase-v1', start_ns:phaseStarted, end_ns:phaseEndedAt};
    }
    markTurns(true);
    publish(event);
  });
}
"#;

/// Pi's extension API can register tools but cannot substitute a result for a
/// built-in tool after it has run.  Tape-backed executions therefore disable
/// every built-in tool and load a run-private extension which calls the ASB
/// sealed local-tool service instead.
fn prepare_tool_replay(
    context: &mut PreparationContext<'_>,
    tape: super::super::TapeContext<'_>,
) -> Result<(), Error> {
    if (tape.mode == crate::tape::Mode::Record
        && std::env::var_os("ASB_FS_MARKER_SOCKET").is_some())
        || (tape.mode == crate::tape::Mode::Replay
            && std::env::var_os("ASB_FS_REPLAY_SOCKET").is_some())
    {
        return Ok(());
    }
    let launch =
        super::super::tool_replay_mcp::per_call_launch(context, tape, TOOL_PROGRESS_FILENAME)?;
    let extension = context.runtime_dir.join("pi/asb-local-tools.ts");
    let parent = extension.parent().expect("Pi extension has a parent");
    std::fs::create_dir_all(parent).map_err(|error| {
        Error::Run(format!(
            "cannot create Pi local-tool extension directory: {error}"
        ))
    })?;
    std::fs::write(&extension, TOOL_REPLAY_EXTENSION)
        .map_err(|error| Error::Run(format!("cannot write Pi local-tool extension: {error}")))?;
    // `OsString` has a platform-specific structured serde representation.
    // Pi's Node extension needs a JSON command line, so render the already
    // validated private paths/arguments as plain strings before serializing.
    let program = launch.program.to_str().ok_or_else(|| {
        Error::Run("ASB local-tool replay executable path is not valid UTF-8".into())
    })?;
    let args = launch
        .args
        .iter()
        .map(|argument| {
            argument.to_str().map(str::to_owned).ok_or_else(|| {
                Error::Run("ASB local-tool replay arguments are not valid UTF-8".into())
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let launch = serde_json::json!({
        "program": program,
        "args": args,
    });
    context.command.args([
        "--no-builtin-tools",
        "--no-extensions",
        "--extension",
        extension
            .to_str()
            .ok_or_else(|| Error::Run("Pi extension path is not valid UTF-8".into()))?,
    ]);
    context.command.env(
        "ASB_PI_LOCAL_TOOL_REPLAY",
        serde_json::to_string(&launch)
            .map_err(|error| Error::Run(format!("cannot render Pi tool launch: {error}")))?,
    );
    Ok(())
}

// Kept independent of the agent prompt: the selected model receives these
// schemas from Pi, and every execution is routed through the same confined
// record/replay service.  The extension intentionally accepts argv rather
// than a shell program, so it cannot introduce an unrecorded shell parser.
const TOOL_REPLAY_EXTENSION: &str = r#"
import { Type } from "typebox";
import { spawnSync } from "node:child_process";

const spec = JSON.parse(process.env.ASB_PI_LOCAL_TOOL_REPLAY ?? "");
if (!spec.program || !Array.isArray(spec.args)) throw new Error("ASB local tool service is unavailable");
function call(name, args) {
  // Pi 0.73 can leave an asynchronously spawned extension child unread after
  // the first tool result in the isolated guest runtime. Execute one sealed
  // MCP request per tool invocation instead: stdin reaches EOF, the service
  // atomically publishes its transcript, and any launcher/stdio failure is
  // returned to Pi rather than leaving the agent turn pending indefinitely.
  const request = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) + "\n";
  const child = spawnSync(spec.program, spec.args, {
    input: request,
    encoding: "utf8",
    maxBuffer: 1024 * 1024,
    // Large recorded tool transcripts can take longer than a short startup
    // probe to load in an isolated guest. The overall agent deadline remains
    // authoritative, and a failed call never advances the replay cursor.
    timeout: 300000,
  });
  const stderr = String(child.stderr ?? "").trim();
  if (child.error) throw new Error(`ASB local tool service failed to start: ${child.error.message}`);
  if (child.signal || child.status !== 0) {
    const status = child.signal ? `stopped by ${child.signal}` : `exited with status ${child.status ?? "unknown"}`;
    throw new Error(`ASB local tool service ${status}${stderr ? `: ${stderr}` : ""}`);
  }
  const response = String(child.stdout ?? "").trim().split(/\r?\n/).map((line) => JSON.parse(line)).find((value) => value.id === 1);
  if (!response) throw new Error(`ASB local tool service returned no response${stderr ? `: ${stderr}` : ""}`);
  if (response.error) throw new Error("ASB local tool request failed");
  return JSON.parse(response.result?.content?.[0]?.text ?? "{}");
}
function result(value) { return { content: [{ type: "text", text: JSON.stringify(value) }], details: {} }; }
function path(value) { return typeof value === "string" ? value.replace(/^@/, "") : value; }
function tool(name, label, description, parameters, handler) {
  return { name, label, description, parameters, executionMode: "sequential", async execute(_id, params) { return result(await handler(params)); } };
}
export default function(pi) {
  pi.registerTool(tool("read", "Read", "Read a UTF-8 workspace file.", Type.Object({ path: Type.String() }), (p) => call("read_file", { path: path(p.path) })));
  pi.registerTool(tool("write", "Write", "Create or replace a UTF-8 workspace file.", Type.Object({ path: Type.String(), content: Type.String() }), (p) => call("write_file", { path: path(p.path), content: p.content })));
  pi.registerTool(tool("edit", "Edit", "Replace exactly one matching text fragment in a workspace file.", Type.Object({ path: Type.String(), oldText: Type.String(), newText: Type.String() }), async (p) => {
    const file = path(p.path); const current = await call("read_file", { path: file });
    if (typeof current.text !== "string" || !current.text.includes(p.oldText)) throw new Error("edit target text was not found");
    return call("write_file", { path: file, content: current.text.replace(p.oldText, p.newText) });
  }));
  pi.registerTool(tool("bash", "Command", "Run an allowlisted workspace command. Supply argv, never a shell string.", Type.Object({ argv: Type.Array(Type.String(), { minItems: 1, maxItems: 32 }) }), (p) => call("run_command", { argv: p.argv })));
  pi.registerTool(tool("grep", "Search", "Search bounded UTF-8 workspace text.", Type.Object({ query: Type.String(), path: Type.Optional(Type.String()) }), (p) => call("search_text", { query: p.query, ...(p.path ? { path: path(p.path) } : {}) })));
  pi.registerTool(tool("ls", "List", "List direct non-symlink workspace entries.", Type.Object({ path: Type.Optional(Type.String()) }), (p) => call("list_directory", p.path ? { path: path(p.path) } : {})));
  pi.registerTool(tool("find", "Find", "List direct non-symlink workspace entries at a path.", Type.Object({ path: Type.Optional(Type.String()) }), (p) => call("list_directory", p.path ? { path: path(p.path) } : {})));
}
"#;

fn finalize_native_recording(pending: &[u8], snapshot_sha256: &str) -> Result<Vec<u8>, Error> {
    super::super::native_guest::finalize("pi", pending, snapshot_sha256)
}

fn start_native_service(
    command: &mut std::process::Command,
    executable: &str,
    run_dir: &Path,
    mode: Option<crate::tape::Mode>,
    native_tool: Option<&Path>,
    snapshot_sha256: Option<&str>,
) -> Result<Option<super::super::auxiliary::AuxiliaryPlan>, Error> {
    let Some((mode, marker, snapshot)) =
        super::super::native_guest::selection(mode, snapshot_sha256)?
    else {
        return Ok(None);
    };
    let cli = std::fs::canonicalize(executable)
        .map_err(|_| Error::Run("Pi executable is unavailable for native recording".into()))?;
    let bundle = cli
        .ancestors()
        .map(|ancestor| {
            ancestor.join("node_modules/@mariozechner/pi-agent-core/dist/agent-loop.js")
        })
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            Error::Run("Pi native recording requires the installed pinned agent-core bundle".into())
        })?;
    let assets = [
        (
            "pi-native-bootstrap.mjs",
            include_str!("../../../assets/scripts/pi-native-bootstrap.mjs"),
        ),
        (
            "pi-native-transform.mjs",
            include_str!("../../../assets/scripts/pi-native-transform.mjs"),
        ),
        (
            "pi-executor-entry-diagnostic.mjs",
            include_str!("../../../assets/scripts/pi-executor-entry-diagnostic.mjs"),
        ),
        (
            "pi-fetch-diagnostic.mjs",
            include_str!("../../../assets/scripts/pi-fetch-diagnostic.mjs"),
        ),
        (
            "pi-native-result.mjs",
            include_str!("../../../assets/scripts/pi-native-result.mjs"),
        ),
    ];
    super::super::native_guest::start(
        command,
        super::super::native_guest::Settings {
            agent: "pi",
            bundle: &bundle,
            run_dir,
            mode,
            marker,
            native_tool,
            snapshot: &snapshot,
            assets: &assets,
        },
    )
    .map(Some)
}

fn configure_provider(
    command: &mut std::process::Command,
    directory: &Path,
    provider: &str,
    model: &str,
    base_url: &str,
    api: &str,
    api_key: &str,
) -> Result<(), Error> {
    std::fs::create_dir_all(directory).map_err(|error| {
        Error::Run(format!(
            "cannot create Pi provider configuration directory: {error}"
        ))
    })?;
    let configuration = serde_json::json!({
        "providers": { provider: {
            "baseUrl": base_url, "api": api, "apiKey": api_key,
            "models": [{
                "id": model, "name": model, "reasoning": true, "input": ["text"],
                "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                "contextWindow": 128000, "maxTokens": 16384
            }]
        }}
    });
    let path = directory.join("models.json");
    let content = serde_json::to_vec_pretty(&configuration)
        .map_err(|error| Error::Run(format!("cannot render Pi provider configuration: {error}")))?;
    std::fs::write(&path, content)
        .map_err(|error| Error::Run(format!("cannot write {}: {error}", path.display())))?;
    command.env("PI_CODING_AGENT_DIR", directory);
    // The bootstrap uses the same ASB-selected proxy endpoint to acknowledge
    // each replayed native result before Pi emits its next provider request.
    command.env("ASB_PI_PROVIDER_BASE_URL", base_url);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_snapshot_recording_is_bound_to_pi_and_the_settled_digest() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/continue_native_sidecar_emit.mjs");
        let emit = |pi: bool| {
            let mut command = std::process::Command::new("node");
            command.arg(&fixture).arg("--pending");
            if pi {
                command.arg("--pi");
            }
            let output = command.output().unwrap();
            assert!(output.status.success());
            output.stdout
        };
        let digest = crate::cassette::digest(b"snapshot");
        assert!(super::finalize_native_recording(&emit(true), &digest).is_ok());
        assert!(super::finalize_native_recording(&emit(false), &digest).is_err());
        assert!(super::finalize_native_recording(&emit(true), "bad").is_err());
    }
    use super::*;

    #[test]
    fn explicit_thinking_effort_is_forwarded_only_for_pi_responses() {
        let config = crate::benchmark::BenchmarkConfig {
            runtime: Default::default(),
            planning: None,
            agent: "pi".into(),
            workload: "bug-fix".into(),
            provider: "openai".into(),
            model: "gpt-6-sol".into(),
            thinking_effort: Some(crate::benchmark::ThinkingEffort::XHigh),
            native_snapshot_record: false,
            concurrency: 1,
            trial_set: None,
            trial: None,
            workspace: "workspace".into(),
            log_file: "run.log".into(),
            measurements: None,
            retention: Default::default(),
            mcp_servers: Vec::new(),
        };
        let command = command(&CommandContext {
            executable: "pi",
            config: &config,
            endpoint: Some("http://127.0.0.1:1/v1"),
            interface: Some(crate::endpoint::Interface::OpenAiResponses),
            prompt: "repair",
            max_steps: None,
            native_tool_mode: None,
            native_tool: None,
        });
        assert!(
            command
                .args
                .windows(2)
                .any(|pair| pair == ["--thinking", "xhigh"])
        );
        assert!(supports_thinking_effort(
            crate::endpoint::Interface::OpenAiResponses,
            crate::benchmark::ThinkingEffort::High
        ));
        assert!(!supports_thinking_effort(
            crate::endpoint::Interface::OpenAiChat,
            crate::benchmark::ThinkingEffort::High
        ));
    }

    #[test]
    fn fetch_diagnostic_preserves_results_and_sanitizes_failures() {
        let root = std::env::temp_dir().join(format!("asb-pi-fetch-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("diagnostic.mjs"),
            include_str!("../../../assets/scripts/pi-fetch-diagnostic.mjs"),
        )
        .unwrap();
        std::fs::write(root.join("test.mjs"), r#"import {installFetchDiagnostic} from './diagnostic.mjs';
import {createServer} from 'node:net';
const logs=[]; let failure=false; const originalError=new Error('secret request data',{cause:{code:'ECONNREFUSED'}});
const target={fetch:async function(value){if(failure) throw originalError; return {value, receiver:this===target};}};
installFetchDiagnostic(target,text=>logs.push(text));
const response=await target.fetch('ok'); if(response.value!=='ok'||!response.receiver) throw Error('success changed');
failure=true; for(let i=0;i<10;i++){try{await target.fetch('secret url')}catch(error){if(error!==originalError)throw Error('error changed')}}
if(logs.length!==8||logs.some(s=>s!=='ASB Pi fetch transport failure: ECONNREFUSED\n'))throw Error('unsanitized or unbounded');
const throwing={fetch:async()=>{throw new Error('secret')}};installFetchDiagnostic(throwing,()=>{throw Error('report failed')});
try{await throwing.fetch()}catch(error){if(error.message!=='secret')throw Error('report masked error')}
const server=createServer();await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const port=server.address().port;await new Promise(resolve=>server.close(resolve));
const actualLogs=[];const actual={fetch:globalThis.fetch};installFetchDiagnostic(actual,text=>actualLogs.push(text));
try{await actual.fetch(`http://127.0.0.1:${port}/secret`);throw Error('unexpected fetch success')}catch(error){if(error.message==='unexpected fetch success')throw error}
if(actualLogs.length!==1||!actualLogs[0].includes('ECONNREFUSED')||actualLogs[0].includes(String(port)))throw Error('real network failure not sanitized');
"#).unwrap();
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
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
    fn replay_normalizes_only_pi_response_session_cache_uuid() {
        let root = std::env::temp_dir().join(format!("asb-pi-cache-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("extension.mjs"), super::TAPE_WIRE_EXTENSION).unwrap();
        std::fs::write(root.join("test.mjs"), r#"import { normalizeRequest } from './extension.mjs';
const one = '00112233-4455-6677-8899-aabbccddeeff';
const two = '11112233-4455-6677-8899-aabbccddeeff';
const norm = (url, key, input = 'one') => normalizeRequest({url,body:{prompt_cache_key:key,input}});
if (JSON.stringify(norm('/v1/responses',one)) !== JSON.stringify(norm('/v1/responses',two))) throw Error('session differs');
if (JSON.stringify(norm('/v1/chat/completions',one)) === JSON.stringify(norm('/v1/chat/completions',two))) throw Error('wrong endpoint changed');
if (norm('/v1/responses','user-key').prompt_cache_key !== 'user-key') throw Error('non-UUID changed');
if (JSON.stringify(norm('/v1/responses',one,'one')) === JSON.stringify(norm('/v1/responses',two,'two'))) throw Error('input changed');
const developer = date => normalizeRequest({url:'/v1/responses',body:{input:[{role:'developer',content:`Policy.\nCurrent date: ${date}\nCurrent working directory: /workspace`}]}});
if (JSON.stringify(developer('2026-11-08')) !== JSON.stringify(developer('2026-11-09'))) throw Error('generated date differs');
const policy = date => normalizeRequest({url:'/v1/responses',body:{input:[{role:'developer',content:`Policy date: ${date}\nCurrent date: 2026-11-09\nCurrent working directory: /workspace`}]}});
if (JSON.stringify(policy('2026-11-08')) === JSON.stringify(policy('2026-11-09'))) throw Error('policy date changed');
const wrong = date => normalizeRequest({url:'/v1/chat/completions',body:{input:[{role:'developer',content:`\nCurrent date: ${date}\nCurrent working directory: /workspace`}]}});
if (JSON.stringify(wrong('2026-11-08')) === JSON.stringify(wrong('2026-11-09'))) throw Error('wrong endpoint changed');
"#).unwrap();
        let output = std::process::Command::new("node")
            .arg(root.join("test.mjs"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    use crate::agents::AgentAdapter;

    fn frozen_collection_artifacts(
        progress: serde_json::Value,
        transcript: Vec<u8>,
    ) -> crate::agents::FrozenArtifacts {
        let envelope = serde_json::json!({
            "schema_version": 1,
            "documents": {"pi-progress.json": progress},
            "bytes": {"local-tools.jsonl": transcript},
        });
        crate::agents::FrozenArtifacts::from_deferred_collection_bytes(
            &serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn deferred_collection_uses_the_exported_per_call_mcp_receipt() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-deferred-receipt-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let frozen = frozen_collection_artifacts(
            serde_json::json!({"schema_version": 1, "cursor": 0, "events": 0}),
            Vec::new(),
        );
        let artifacts = collect(&CollectionContext {
            ignore_tool_mismatch: false,
            frozen: &frozen,
            provider_capture: None,
            run_dir: &root,
            interface: None,
            anthropic_input_includes_cache: false,
            mcp_servers: &[],
            mcp_tape: None,
        });
        assert!(artifacts.errors.is_empty(), "{:?}", artifacts.errors);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn deferred_collection_rejects_an_unconsumed_per_call_mcp_receipt() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-deferred-receipt-reject-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let frozen = frozen_collection_artifacts(
            serde_json::json!({"schema_version": 1, "cursor": 0, "events": 1}),
            Vec::new(),
        );
        let artifacts = collect(&CollectionContext {
            ignore_tool_mismatch: false,
            frozen: &frozen,
            provider_capture: None,
            run_dir: &root,
            interface: None,
            anthropic_input_includes_cache: false,
            mcp_servers: &[],
            mcp_tape: None,
        });
        assert_eq!(
            artifacts.errors,
            ["local-tool replay left recorded events unconsumed"]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn authentication_diagnostic_is_scoped_to_pi_stderr_and_terminal_state() {
        let diagnostic = "Authentication required. Please use /login command to sign in to your account fixture-secret";
        let reason = ADAPTER
            .execution_failure("", diagnostic)
            .expect("Pi diagnostic");
        assert!(reason.contains("authentication failure"));
        assert!(!reason.contains("fixture-secret"));
        assert!(ADAPTER.execution_failure(diagnostic, "").is_none());
        assert!(
            ADAPTER
                .execution_failure(
                    r#"{"type":"turn_end","message":{"stopReason":"stop"}}"#,
                    diagnostic
                )
                .is_some()
        );
    }

    #[test]
    fn text_answer_cannot_spoof_step_count() {
        let answer = concat!(
            "{\"type\":\"agent_start\"}\n",
            "{\"type\":\"turn_start\"}\n",
            "{\"type\":\"turn_end\",\"message\":{\"role\":\"assistant\"}}\n",
            "{\"type\":\"agent_end\"}\n",
        );
        assert_eq!(ADAPTER.step_count(answer, ""), None);
    }

    #[test]
    fn provider_configuration_is_owned_by_the_pi_adapter() {
        let directory = std::env::temp_dir().join(format!("asb-pi-config-{}", std::process::id()));
        let mut command = std::process::Command::new("pi");
        configure_provider(
            &mut command,
            &directory,
            "cli2key",
            "test-model",
            "http://127.0.0.1:3456/v1",
            "openai-responses",
            "CLI2KEY_API_KEY",
        )
        .expect("configuration succeeds");
        let text =
            std::fs::read_to_string(directory.join("models.json")).expect("configuration exists");
        assert!(text.contains("test-model"));
        assert!(command.get_envs().any(|(name, value)| {
            name == "ASB_PI_PROVIDER_BASE_URL"
                && value.is_some_and(|value| value == "http://127.0.0.1:3456/v1")
        }));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn observation_key_is_supplied_only_when_present() {
        for enabled in [false, true] {
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-key-").unwrap();
            let connection = crate::endpoint::Connection {
                interface: crate::endpoint::Interface::OpenAiResponses,
                base_url: "http://127.0.0.1:4321/v1".into(),
                credential: None,
                authentication: crate::endpoint::Authentication::None,
            };
            let key = "2a".repeat(32);
            let mut command = std::process::Command::new("pi");
            super::prepare_summary(&mut PreparationContext {
                observation_key: enabled.then_some(key.as_str()),
                command: &mut command,
                model: "test-model",
                connection: &connection,
                workspace: &root,
                runtime_dir: &root,
                run_dir: &root,
                mcp_servers: &[],
                mcp_tape: None,
                tape: None,
            })
            .unwrap();
            let value = command
                .get_envs()
                .find(|(name, _)| *name == "ASB_PI_CALL_JOIN_KEY")
                .unwrap()
                .1;
            assert_eq!(
                value.and_then(|value| value.to_str()),
                enabled.then_some(key.as_str())
            );
            assert!(
                !std::fs::read_to_string(root.join("pi/asb-summary.mjs"))
                    .unwrap()
                    .contains(&key)
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn generic_deterministic_extension_is_initialized_once() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-determinism-{}-{}",
            std::process::id(),
            crate::tools::runtime::unique_id()
        ));
        let workspace = root.join("workspace");
        let run_dir = root.join("run");
        std::fs::create_dir_all(&workspace).unwrap();
        let connection = crate::endpoint::Connection {
            interface: crate::endpoint::Interface::OpenAiResponses,
            base_url: "http://127.0.0.1:4321/v1".into(),
            credential: Some("fixture-key".into()),
            authentication: crate::endpoint::Authentication::Bearer,
        };
        let mut command = std::process::Command::new("pi");
        ADAPTER
            .prepare(&mut PreparationContext {
                observation_key: None,
                command: &mut command,
                model: "test-model",
                connection: &connection,
                workspace: &workspace,
                runtime_dir: &root.join("runtime"),
                run_dir: &run_dir,
                mcp_servers: &[],
                mcp_tape: None,
                tape: None,
            })
            .unwrap();
        let trace = super::super::super::native_trace::Transcript::decode(
            &std::fs::read(run_dir.join("native-trace/native-trace.jsonl")).unwrap(),
        )
        .unwrap();
        assert_eq!(trace.len(), 1);
        assert_eq!(
            trace.events()[0].operation,
            super::super::super::native_trace::Operation::Host
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn tape_backed_preparation_replaces_pi_builtin_tools_with_private_extension() {
        let root = std::env::temp_dir().join(format!(
            "asb-pi-tool-replay-{}-{}",
            std::process::id(),
            crate::tools::runtime::unique_id()
        ));
        let workspace = root.join("workspace");
        let run_dir = root.join("run");
        std::fs::create_dir_all(&workspace).unwrap();
        let connection = crate::endpoint::Connection {
            interface: crate::endpoint::Interface::OpenAiResponses,
            base_url: "http://127.0.0.1:4321/v1".into(),
            credential: Some("asb-replay".into()),
            authentication: crate::endpoint::Authentication::Bearer,
        };
        let mut command = std::process::Command::new("pi");
        prepare_tool_replay(
            &mut PreparationContext {
                observation_key: None,
                command: &mut command,
                model: "test-model",
                connection: &connection,
                workspace: &workspace,
                runtime_dir: &root.join("runtime"),
                run_dir: &run_dir,
                mcp_servers: &[],
                mcp_tape: None,
                tape: None,
            },
            super::super::TapeContext {
                ignore_tool_mismatch: false,
                mode: crate::tape::Mode::Record,
                cassette: &root.join("recording.asb.zip"),
            },
        )
        .unwrap();
        let arguments = command
            .get_args()
            .map(|value| value.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(arguments.contains(&"--no-builtin-tools".into()));
        assert!(arguments.contains(&"--no-extensions".into()));
        let extension = root.join("runtime/pi/asb-local-tools.ts");
        let source = std::fs::read_to_string(extension).unwrap();
        assert!(source.contains("run_command"));
        assert!(source.contains("spawnSync(spec.program, spec.args"));
        assert!(source.contains("timeout: 300000"));
        assert!(source.contains("returned no response"));
        // The generated TypeScript must send a real line delimiter, not the
        // two literal bytes backslash+n that make the Rust JSONL server see
        // one malformed request.
        assert!(source.contains(r#"}) + "\n";"#));
        assert!(!source.contains(r#"}) + "\\n";"#));
        assert!(!source.contains("const pending = new Map()"));
        assert!(run_dir.join("tool-replay/local-tools.jsonl").is_file());
        assert!(run_dir.join("tool-replay/pi-progress.json").is_file());
        let launch = command
            .get_envs()
            .find(|(name, _)| name.to_string_lossy() == "ASB_PI_LOCAL_TOOL_REPLAY")
            .and_then(|(_, value)| value)
            .expect("Pi local-tool launch specification");
        let launch = serde_json::from_str::<serde_json::Value>(&launch.to_string_lossy()).unwrap();
        assert_eq!(launch["args"][0], "__asb-tool-replay");
        assert!(
            launch["args"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| { value == "--per-call-state" })
        );
        assert!(
            launch["args"]
                .as_array()
                .unwrap()
                .iter()
                .all(|value| value.is_string())
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
