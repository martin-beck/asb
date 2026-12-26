use super::*;
use serde_json::json;

fn dataset() -> DatasetIdentity {
    DatasetIdentity {
        source: "fixture/dataset".into(),
        revision: "a".repeat(40),
        split: "test".into(),
    }
}

fn ready() -> Value {
    json!({"event":"ready","invocation":{
        "identity":{"workload":"fixture","task_id":"task","attempt_id":"attempt","dataset":dataset()},
        "prompt":"public issue","workspace":"/task",
        "baseline":{"kind":"upstream-task-definition","base_commit":"b".repeat(40)}
    }})
}

#[test]
fn ready_constructor_checks_every_existing_identity_instruction_baseline_and_budget_obligation() {
    let valid = ready();
    let decoded = ReadyTask::decode(&valid, "fixture", "task", &dataset()).unwrap();
    assert_eq!(decoded.identity.task_id, "task");
    assert_eq!(decoded.prompt, "public issue");
    assert_eq!(decoded.guest_workspace, "/task");
    assert_eq!(decoded.agent_timeout, DEFAULT_AGENT_TIMEOUT_SECONDS);
    assert!(decoded.baseline.supports("upstream-harness"));
    for (path, value) in [
        ("/event", json!("completed")),
        ("/invocation/identity", Value::Null),
        ("/invocation/identity/workload", json!("other")),
        ("/invocation/identity/task_id", json!("other")),
        ("/invocation/identity/dataset/revision", json!("other")),
        ("/invocation/prompt", json!("")),
        ("/invocation/prompt", json!("x".repeat(64 * 1024 + 1))),
        ("/invocation/workspace", json!("relative")),
        ("/invocation/workspace", json!("/task/../other")),
        ("/invocation/baseline", Value::Null),
        ("/invocation/baseline", json!({"kind":"unavailable"})),
        ("/invocation/agent_timeout_seconds", json!(0)),
        ("/invocation/agent_timeout_seconds", json!(86401)),
    ] {
        let mut bad = valid.clone();
        if path.ends_with("agent_timeout_seconds") {
            bad["invocation"]["agent_timeout_seconds"] = value;
        } else {
            *bad.pointer_mut(path).unwrap() = value;
        }
        assert!(
            ReadyTask::decode(&bad, "fixture", "task", &dataset()).is_err(),
            "{path}"
        );
    }
    // Preserve existing absent/non-numeric fallback and unknown extra fields.
    for budget in [Value::Null, json!("historical"), json!(0.001), json!(86400)] {
        let mut compatible = valid.clone();
        compatible["invocation"]["agent_timeout_seconds"] = budget;
        compatible["future"] = json!(true);
        assert!(ReadyTask::decode(&compatible, "fixture", "task", &dataset()).is_ok());
    }
}

fn completion() -> Value {
    json!({"event":"completed","result":{"exit_code":7,"stdout":"AP+A","stderr":"",
        "elapsed_seconds":0.125,"metadata":{"schema_version":1,"exit_code":7,"final_response":null,
        "token_usage":{},"steps":null,"execution_failure":null,"tree_quiesced":true}}})
}

#[test]
fn optional_guest_termination_is_independent_of_carrier_and_cleanup_permission() {
    for exact in [
        json!({"kind":"code","code":143}),
        json!({"kind":"signal","signal":15}),
    ] {
        let mut value = completion();
        value["result"]["exit_code"] = json!(1);
        value["result"]["metadata"]["process_termination"] = exact.clone();
        let result = CompletedExecution::decode(&value, ProcessLifetime::Quiesce)
            .unwrap()
            .into_execution()
            .unwrap();
        assert_eq!(result.output.status.code(), Some(1));
        assert!(result.metadata.tree_quiesced);
        assert_eq!(
            serde_json::to_value(result.metadata.observation.process_termination).unwrap(),
            exact
        );
        value["result"]["process_termination"] = json!({"kind":"code","code":7});
        let result = CompletedExecution::decode(&value, ProcessLifetime::Quiesce)
            .unwrap()
            .into_execution()
            .unwrap();
        assert_eq!(
            result.metadata.observation,
            crate::process_termination::Observation::malformed()
        );
        assert_eq!(result.output.status.code(), Some(1));
        assert!(result.metadata.tree_quiesced);
    }
    let mut value = completion();
    value["result"]["metadata"]["process_termination"] = json!({"kind":"signal","signal":0});
    let decoded = CompletedExecution::decode(&value, ProcessLifetime::Quiesce).unwrap();
    assert_eq!(
        decoded.metadata().observation,
        crate::process_termination::Observation::malformed()
    );
    value["result"]["metadata"]["tree_quiesced"] = json!(false);
    assert!(
        CompletedExecution::decode(&value, ProcessLifetime::Quiesce).is_err(),
        "optional diagnostics cannot rescue missing ownership proof"
    );
}

#[test]
fn completed_view_preserves_observations_defaults_and_quiescence_proof() {
    let value = completion();
    let result = CompletedExecution::decode(&value, ProcessLifetime::Quiesce)
        .unwrap()
        .into_execution()
        .unwrap();
    assert_eq!(result.output.stdout, [0, 255, 128]);
    assert_eq!(result.output.status.code(), Some(7));
    assert_eq!(result.elapsed_ms, Some(125));
    for (path, invalid) in [
        ("/event", json!("unknown")),
        ("/result/metadata", Value::Null),
        ("/result/metadata/tree_quiesced", json!(false)),
        ("/result/stdout", json!("YR==")),
        ("/result/stderr", Value::Null),
    ] {
        let mut bad = value.clone();
        *bad.pointer_mut(path).unwrap() = invalid;
        assert!(
            CompletedExecution::decode(&bad, ProcessLifetime::Quiesce).is_err(),
            "{path}"
        );
    }
    for (code, expected) in [(Value::Null, 1), (json!(-1), 0), (json!(256), 255)] {
        let mut old = value.clone();
        old["result"]["exit_code"] = code;
        old["result"]["elapsed_seconds"] = json!(-1);
        let result = CompletedExecution::decode(&old, ProcessLifetime::Quiesce)
            .unwrap()
            .into_execution()
            .unwrap();
        assert_eq!(result.output.status.code(), Some(expected));
        assert_eq!(result.elapsed_ms, None);
    }
}

#[test]
fn delegated_completion_requires_declared_lifetime_retention_and_every_owner_binding() {
    let mut valid = completion();
    valid["result"]["metadata"]["tree_quiesced"] = json!(false);
    valid["result"]["workload_processes_retained"] = json!(true);
    valid["result"]["metadata"]["workload_owner"] = json!({
        "controller_namespace":2,"guest_namespace":3,"token":"a".repeat(32)});
    assert!(CompletedExecution::decode(&valid, ProcessLifetime::ThroughEvaluation).is_ok());
    assert!(CompletedExecution::decode(&valid, ProcessLifetime::Quiesce).is_err());
    for (path, invalid) in [
        ("/result/workload_processes_retained", json!(false)),
        ("/result/metadata/workload_owner", Value::Null),
        (
            "/result/metadata/workload_owner/controller_namespace",
            json!(1),
        ),
        ("/result/metadata/workload_owner/guest_namespace", json!(1)),
        ("/result/metadata/workload_owner/guest_namespace", json!(2)),
        (
            "/result/metadata/workload_owner/token",
            json!("a".repeat(31)),
        ),
        (
            "/result/metadata/workload_owner/token",
            json!("z".repeat(32)),
        ),
    ] {
        let mut bad = valid.clone();
        *bad.pointer_mut(path).unwrap() = invalid;
        assert!(
            CompletedExecution::decode(&bad, ProcessLifetime::ThroughEvaluation).is_err(),
            "{path}"
        );
    }
}

#[test]
fn guest_sidecars_cross_the_control_boundary_as_receipts_not_json_bytes() {
    use sha2::{Digest, Sha256};
    let root = std::env::temp_dir().join(format!(
        "asb-guest-artifact-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let bytes = b"sealed relay bundle";
    std::fs::write(root.join("artifact-0"), bytes).unwrap();
    let mut value = completion();
    value["result"]["metadata"]["exported_artifacts"] = json!([{
        "kind":"mcp-relay-filesystem",
        "filename":"artifact-0",
        "bytes":bytes.len(),
        "sha256":format!("{:x}", Sha256::digest(bytes))
    }]);
    let result =
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root))
            .unwrap()
            .into_execution()
            .unwrap();
    assert_eq!(result.metadata.sealed_artifacts.len(), 1);
    assert_eq!(result.metadata.sealed_artifacts[0].bytes, bytes);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn optional_replay_identity_transfer_preserves_required_artifact_validation() {
    use sha2::{Digest, Sha256};
    let root = std::env::temp_dir().join(format!(
        "asb-replay-identity-transfer-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let identity = serde_json::to_vec(&json!({
        "schema_version":1,"agent":"pi","completed_exchanges":1,"overflow":false,
        "unassigned_count":0,"assigned_count":1,"pages":[{
            "schema_version":1,"index":0,"assigned":[{
                "ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1
            }]
        }]
    }))
    .unwrap();
    let required = b"required";
    std::fs::write(root.join("artifact-0"), required).unwrap();
    std::fs::write(root.join("artifact-1"), &identity).unwrap();
    let required_receipt = json!({
        "kind":"mcp-relay-filesystem","filename":"artifact-0","bytes":required.len(),
        "sha256":format!("{:x}", Sha256::digest(required))
    });
    let optional_receipt = json!({
        "kind":crate::agents::driver::REPLAY_IDENTITY_ARTIFACT,"filename":"artifact-1",
        "bytes":identity.len(),"sha256":format!("{:x}", Sha256::digest(&identity))
    });
    let mut value = completion();
    value["result"]["metadata"]["exported_artifacts"] =
        json!([required_receipt.clone(), optional_receipt.clone()]);
    let decode = |value: &Value| {
        CompletedExecution::decode_with_artifacts(value, ProcessLifetime::Quiesce, Some(&root))
            .unwrap()
            .into_execution()
            .unwrap()
    };
    let valid = decode(&value);
    assert!(valid.metadata.replay_observation.is_some());
    assert_eq!(valid.metadata.sealed_artifacts[0].bytes, required);
    value["result"]["metadata"]["replay_observation"] = json!({"schema_version":1,"agent":"pi",
        "completed_exchanges":1,"overflow":false,"unassigned_count":0,
        "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1}]});
    assert!(decode(&value).metadata.replay_observation.is_none());
    value["result"]["metadata"]["exported_artifacts"] = json!([
        required_receipt.clone(),
        optional_receipt.clone(),
        optional_receipt.clone()
    ]);
    assert!(decode(&value).metadata.replay_observation.is_none());
    value["result"]["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("replay_observation");
    for bad in [
        json!([
            required_receipt.clone(),
            optional_receipt.clone(),
            optional_receipt.clone()
        ]),
        json!([required_receipt.clone(), {"kind":crate::agents::driver::REPLAY_IDENTITY_ARTIFACT,
            "filename":"artifact-0","bytes":identity.len(),"sha256":format!("{:x}", Sha256::digest(&identity))}]),
        json!([required_receipt.clone(), {"kind":crate::agents::driver::REPLAY_IDENTITY_ARTIFACT,
            "filename":"artifact-1","bytes":16 * 1024 * 1024,"sha256":format!("{:x}", Sha256::digest(&identity))}]),
        json!([required_receipt.clone(), {"kind":crate::agents::driver::REPLAY_IDENTITY_ARTIFACT,
            "filename":"artifact-1","bytes":1024 * 1024 + 1,"sha256":format!("{:x}", Sha256::digest(&identity))}]),
    ] {
        value["result"]["metadata"]["exported_artifacts"] = bad;
        let result = decode(&value);
        assert!(result.metadata.replay_observation.is_none());
        assert_eq!(result.metadata.sealed_artifacts[0].bytes, required);
    }
    value["result"]["metadata"]["exported_artifacts"] = json!([required_receipt, optional_receipt]);
    std::fs::write(root.join("artifact-1"), b"corrupt").unwrap();
    assert!(decode(&value).metadata.replay_observation.is_none());
    std::fs::remove_file(root.join("artifact-0")).unwrap();
    assert!(
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root))
            .is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn replay_sidecars_restore_from_receipts_without_entering_the_control_record() {
    use sha2::{Digest, Sha256};
    let root = std::env::temp_dir().join(format!(
        "asb-replay-sidecar-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let sidecars = [
        (
            crate::agents::driver::LOCAL_TOOL_TRANSCRIPT_ARTIFACT,
            b"tool".as_slice(),
        ),
        (
            crate::agents::driver::DETERMINISTIC_MANIFEST_ARTIFACT,
            b"manifest".as_slice(),
        ),
        (
            crate::agents::driver::NATIVE_TRACE_ARTIFACT,
            b"trace".as_slice(),
        ),
    ];
    let mut receipts = Vec::new();
    for (index, (kind, bytes)) in sidecars.iter().enumerate() {
        let filename = format!("artifact-{index}");
        std::fs::write(root.join(&filename), bytes).unwrap();
        receipts.push(json!({
            "kind":kind,
            "filename":filename,
            "bytes":bytes.len(),
            "sha256":format!("{:x}", Sha256::digest(bytes)),
        }));
    }
    let mut value = completion();
    value["result"]["metadata"]["exported_artifacts"] = Value::Array(receipts);
    let result =
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root))
            .unwrap()
            .into_execution()
            .unwrap();
    assert_eq!(
        result.metadata.local_tool_transcript.as_deref(),
        Some(b"tool".as_slice())
    );
    assert_eq!(
        result.metadata.deterministic_manifest.as_deref(),
        Some(b"manifest".as_slice())
    );
    assert_eq!(
        result.metadata.native_trace.as_deref(),
        Some(b"trace".as_slice())
    );
    assert!(result.metadata.sealed_artifacts.is_empty());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn replay_sidecar_receipt_rejects_a_duplicate_embedded_control_value() {
    use sha2::{Digest, Sha256};
    let root = std::env::temp_dir().join(format!(
        "asb-replay-sidecar-duplicate-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let bytes = b"sealed tools";
    std::fs::write(root.join("artifact-0"), bytes).unwrap();
    let mut value = completion();
    value["result"]["metadata"]["local_tool_transcript"] = json!([1]);
    value["result"]["metadata"]["exported_artifacts"] = json!([{
        "kind":crate::agents::driver::LOCAL_TOOL_TRANSCRIPT_ARTIFACT,
        "filename":"artifact-0",
        "bytes":bytes.len(),
        "sha256":format!("{:x}", Sha256::digest(bytes)),
    }]);
    assert!(
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root),)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn guest_sidecar_receipts_fail_closed_for_missing_or_changed_files() {
    let root = std::env::temp_dir().join(format!(
        "asb-guest-artifact-invalid-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let mut value = completion();
    value["result"]["metadata"]["exported_artifacts"] = json!([{
        "kind":"mcp-relay-filesystem",
        "filename":"artifact-0",
        "bytes":1,
        "sha256":"a".repeat(64)
    }]);
    assert!(
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root),)
            .is_err()
    );
    std::fs::write(root.join("artifact-0"), b"x").unwrap();
    assert!(
        CompletedExecution::decode_with_artifacts(&value, ProcessLifetime::Quiesce, Some(&root),)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn guest_artifact_read_is_bounded_and_uses_the_opened_identity() {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let root = std::env::temp_dir().join(format!(
        "asb-guest-read-{}",
        crate::workloads::TaskIdentity::local("receipt", None).attempt_id
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("artifact-0");
    std::fs::write(&path, b"old").unwrap();
    let opened = std::fs::File::open(&path).unwrap();
    std::fs::rename(&path, root.join("previous")).unwrap();
    std::fs::write(&path, b"new").unwrap();
    let old_digest = format!("{:x}", Sha256::digest(b"old"));
    assert_eq!(
        read_open_guest_artifact(opened, 3, &old_digest).unwrap(),
        b"old"
    );
    assert!(read_guest_artifact(&path, 3, &old_digest).is_err());
    let open_before_growth = std::fs::File::open(&path).unwrap();
    let original = format!("{:x}", Sha256::digest(b"new"));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"growth")
        .unwrap();
    assert!(read_open_guest_artifact(open_before_growth, 3, &original).is_err());
    let mut growing = std::io::Cursor::new(vec![b'x'; 1024 * 1024]);
    assert!(read_bounded_guest_artifact(&mut growing, 3, &old_digest).is_err());
    assert_eq!(growing.position(), 4);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&path, root.join("link")).unwrap();
        assert!(read_guest_artifact(&root.join("link"), 3, &old_digest).is_err());
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn completed_grade_is_not_process_success_or_an_unknown_or_inconsistent_resolution() {
    let expected: TaskIdentity =
        serde_json::from_value(ready()["invocation"]["identity"].clone()).unwrap();
    for (outcome, resolved) in [
        ("resolved", true),
        ("unresolved", false),
        ("empty_submission", false),
    ] {
        let event = json!({"event":"evaluated","result":{"workload":"fixture","task_id":"task",
            "dataset":dataset(),"outcome":outcome,"resolved":resolved}});
        let grade = CompletedGrade::decode(&event, &expected).unwrap();
        assert_eq!(matches!(grade.evaluation(), Evaluation::Passed), resolved);
        for (path, invalid) in [
            ("/event", json!("completed")),
            ("/result/workload", json!("other")),
            ("/result/task_id", json!("other")),
            ("/result/dataset/revision", json!("other")),
            ("/result/outcome", json!("pending")),
            ("/result/outcome", json!("evaluation_error")),
            ("/result/outcome", json!("future-kind")),
            ("/result/resolved", json!(!resolved)),
            ("/result/resolved", Value::Null),
            ("/result/resolved", json!("false")),
        ] {
            let mut bad = event.clone();
            *bad.pointer_mut(path).unwrap() = invalid;
            assert!(
                CompletedGrade::decode(&bad, &expected).is_err(),
                "{outcome} {path}"
            );
        }
        let mut missing = event.clone();
        missing["result"]
            .as_object_mut()
            .unwrap()
            .remove("resolved");
        assert!(CompletedGrade::decode(&missing, &expected).is_err());
    }
}

#[test]
fn typed_cleanup_acknowledgements_preserve_positive_settlement_and_reject_unknowns() {
    for cleanup in [
        "removed",
        "removed-before-agent",
        "not_created",
        "stopped-preserved",
        "pending",
        "error",
        "ownership_mismatch",
        "cleanup_failed",
        "future",
    ] {
        let event = json!({"event":"closed","cleanup":cleanup});
        assert_eq!(
            NormalCloseAck::decode(&event).is_ok(),
            matches!(cleanup, "removed" | "not_created" | "stopped-preserved")
        );
        assert_eq!(
            CancellationAck::decode(&event).is_ok(),
            matches!(
                cleanup,
                "removed" | "removed-before-agent" | "not_created" | "stopped-preserved"
            )
        );
    }
    for event in [
        json!({}),
        json!({"event":"closed"}),
        json!({"event":"closed","cleanup":null}),
        json!({"event":"completed","cleanup":"removed"}),
        json!({"event":"future","cleanup":"removed"}),
    ] {
        assert!(NormalCloseAck::decode(&event).is_err());
        assert!(CancellationAck::decode(&event).is_err());
    }
}

#[test]
fn rust_request_and_python_producer_event_spellings_match_the_original_wire() {
    let resume = json!("owned-exec");
    for (request, expected) in [
        (Request::Close, json!({"op":"close"})),
        (
            Request::InitialMaterial {
                binary: Path::new("fixture-asb"),
            },
            json!({"op":"initial-material","binary":"fixture-asb"}),
        ),
        (
            Request::Evaluate { timeout: 60 },
            json!({"op":"evaluate","timeout":60}),
        ),
        (
            Request::Resume { exec_id: &resume },
            json!({"op":"resume","exec_id":"owned-exec"}),
        ),
        (
            Request::Activate { exec_id: &resume },
            json!({"op":"activate","exec_id":"owned-exec"}),
        ),
    ] {
        assert_eq!(request.value().unwrap(), expected);
    }
    let bootstrap = crate::install::GuestBootstrap::fixture_empty();
    let agent = Request::Agent {
        payload: Box::new(AgentRequest {
            binary: Path::new("fixture-asb"),
            project_root: Path::new("fixture-project"),
            preparation_seconds: Some(1800.0),
            timeout: 1.0,
            idle_timeout_seconds: 3600,
            tools_root: Path::new("fixture-tools"),
            bootstrap: &bootstrap,
            measure_target: false,
            observe_snapshot_supervisor: false,
            project_configuration: "fixture".into(),
            environment: serde_json::Map::new(),
            network: None,
            artifact_output: Path::new("fixture-artifacts"),
            private_inputs: Vec::new(),
            auxiliary_tools: Default::default(),
            request: json!({"replay":true}),
        }),
    }
    .value()
    .unwrap();
    assert_eq!(
        agent,
        json!({"op":"agent","binary":"fixture-asb","project_root":"fixture-project","preparation_seconds":1800.0,"timeout":1.0,"idle_timeout_seconds":3600,
        "tools_root":"fixture-tools","bootstrap":{"runtime_tools":[],"assets":[],"public_package_cache":false,"npm_package_tree":null},
        "measure_target":false,"project_configuration":"fixture","environment":{},"network":null,"artifact_output":"fixture-artifacts","private_inputs":[],"request":{"replay":true}})
    );
    let output = std::process::Command::new("python3")
        .args(["-I","-S","-B","-c", "import json,sys;sys.path.insert(0,sys.argv[1]);from asb_task_server import Event,Operation;print(json.dumps(dict(events=[e.value for e in Event],operations=[o.value for o in Operation])))"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/benchmarks"))
        .output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let python: Value = serde_json::from_slice(&output.stdout).unwrap();
    let events = [
        "ready",
        "paused",
        "release_accepted",
        "activation_accepted",
        "output",
        "execution_ended",
        "completed",
        "submission",
        "evaluated",
        "error",
        "closed",
        "initial-material",
        "preparation_failed",
        "snapshot_supervisor",
    ];
    assert_eq!(python["events"], json!(events));
    assert_eq!(
        python["operations"],
        json!([
            "execute",
            "agent",
            "resume",
            "activate",
            "capture",
            "evaluate",
            "close",
            "cancel",
            "initial-material",
            "supervisor_ack"
        ])
    );
    let idle_timeout = std::process::Command::new("python3")
        .args([
            "-I",
            "-S",
            "-B",
            "-c",
            "import json,sys;sys.path.insert(0,sys.argv[1]);from asb_execution import ExecutionError;from asb_task_server import idle_timeout_seconds,MAX_IDLE_TIMEOUT; cases=[]\nfor request in ({'idle_timeout_seconds':43440},{'idle_timeout_seconds':86400},{'idle_timeout_seconds':MAX_IDLE_TIMEOUT},{'idle_timeout_seconds':899},{'idle_timeout_seconds':MAX_IDLE_TIMEOUT+1},{'idle_timeout_seconds':True}):\n try: cases.append(idle_timeout_seconds(request,900))\n except ExecutionError: cases.append('rejected')\nprint(json.dumps(cases))",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/benchmarks"))
        .output()
        .unwrap();
    assert!(
        idle_timeout.status.success(),
        "{}",
        String::from_utf8_lossy(&idle_timeout.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&idle_timeout.stdout).unwrap(),
        json!([43440, 86400, 604800, "rejected", "rejected", "rejected"])
    );
    for name in events {
        let value = json!({"event":name});
        let kind = EventKind::of(&value).unwrap();
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
    }
    for malformed in [
        json!({}),
        json!({"event":null}),
        json!({"event":0}),
        json!({"event":"future"}),
    ] {
        assert_eq!(EventKind::of(&malformed), None);
    }
}
