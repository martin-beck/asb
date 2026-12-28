//! Offline phase, source, chart and publication contracts; never starts a benchmark.
use super::*;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
type ReadHook = Box<dyn FnOnce(&fs::File, &Path)>;
type PathHook = Box<dyn FnOnce(&Path)>;
thread_local! { static READ_HOOK: std::cell::RefCell<Option<ReadHook>>=const {std::cell::RefCell::new(None)}; }
thread_local! { static BEFORE_COLLECTOR_OPEN: std::cell::RefCell<Option<PathHook>> = const {std::cell::RefCell::new(None)}; }
thread_local! { static AFTER_PRIVATE_OPEN: std::cell::RefCell<Option<PathHook>> = const {std::cell::RefCell::new(None)}; }
thread_local! { static AFTER_ARTIFACT_CHECK: std::cell::RefCell<Option<PathHook>> = const {std::cell::RefCell::new(None)}; }
thread_local! { static AFTER_SOURCES_LOADED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const {std::cell::RefCell::new(None)}; }
thread_local! {static FAIL_SYNC: std::cell::Cell<bool>=const {std::cell::Cell::new(false)};}
pub(super) fn fail_post_commit_sync() -> bool {
    FAIL_SYNC.get()
}
pub(super) fn after_open(file: &fs::File, path: &Path) {
    if let Some(hook) = READ_HOOK.take() {
        hook(file, path);
    }
}
pub(super) fn before_collector_open(path: &Path) {
    if let Some(hook) = BEFORE_COLLECTOR_OPEN.take() {
        hook(path);
    }
}
pub(super) fn after_private_artifact_open(path: &Path) {
    if let Some(hook) = AFTER_PRIVATE_OPEN.take() {
        hook(path);
    }
}
pub(super) fn after_artifact_identity_check(path: &Path) {
    if let Some(hook) = AFTER_ARTIFACT_CHECK.take() {
        hook(path);
    }
}
pub(super) fn after_sources_loaded() {
    if let Some(hook) = AFTER_SOURCES_LOADED.take() {
        hook();
    }
}

#[cfg(unix)]
#[test]
fn private_report_rejects_replaced_links_and_aggregate_sources() {
    use std::os::unix::fs::symlink;
    for (name, hard) in [
        ("public.txt", false),
        ("flamegraph.folded", true),
        ("flamegraph.svg", false),
    ] {
        let fixture = Fixture::new();
        let manifest = fixture.write("sweep.toml", "configs=['one.toml']\n");
        fixture.write(
            "one.toml",
            "agent='opencode'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n",
        );
        let directory = "sweep-results/000-one/measurements";
        fixture.write(
            &format!("{directory}/run.json"),
            r#"{"status":"completed","elapsed_ms":12}"#,
        );
        fixture.write(&format!("{directory}/flamegraph.folded"), "root;public 1\n");
        fixture.write(&format!("{directory}/flamegraph.svg"), "<svg>public</svg>");
        let private = fixture.write(
            &format!("{directory}/opencode-tool-hook-diagnostic-owned/diagnostic.json"),
            "private-clock 1\n",
        );
        let target = fixture.write(
            &format!("{directory}/{name}"),
            if name.ends_with(".svg") {
                "<svg>public</svg>"
            } else {
                "root;public 1\n"
            },
        );
        AFTER_SOURCES_LOADED.set(Some(Box::new(move || {
            fs::remove_file(&target).unwrap();
            if hard {
                fs::hard_link(&private, &target).unwrap();
            } else {
                symlink(&private, &target).unwrap();
            }
        })));
        let error = generate(manifest.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("private") || error.contains("Too many levels of symbolic links"),
            "{name}: {error}"
        );
        assert!(
            !fixture
                .0
                .join("results/sweep-comparison/report.html")
                .exists()
        );
    }
}

#[test]
fn private_report_snapshots_links_and_aggregate_inputs_and_preserves_originals() {
    let fixture = Fixture::new();
    let manifest = fixture.write("sweep.toml", "configs=['one.toml']\n");
    fixture.write(
        "one.toml",
        "agent='opencode'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n",
    );
    let directory = "sweep-results/000-one/measurements";
    fixture.write(
        &format!("{directory}/run.json"),
        r#"{"status":"completed","elapsed_ms":12}"#,
    );
    fixture.write(&format!("{directory}/flamegraph.folded"), "root;public 1\n");
    fixture.write(&format!("{directory}/flamegraph.svg"), "<svg>public</svg>");
    fixture.write(
        &format!("{directory}/opencode-tool-hook-diagnostic-owned/diagnostic.json"),
        "private-clock",
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let comparison: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    let serialized = serde_json::to_string(&comparison).unwrap();
    assert!(!serialized.contains("private-clock"));
    let html = fs::read_to_string(&report).unwrap();
    assert!(!html.contains("private-clock"));
    let generated = fs::read_dir(report.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    let aggregate = generated
        .iter()
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("concurrency-flamegraph-")
                && path.extension().is_some_and(|ext| ext == "folded")
        })
        .unwrap();
    assert_eq!(fs::read_to_string(aggregate).unwrap(), "root;public 1\n");
    let snapshots = generated
        .iter()
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("artifact-")
        })
        .collect::<Vec<_>>();
    assert!(
        snapshots
            .iter()
            .any(|path| path.join("flamegraph.folded").is_file())
    );
    assert_eq!(
        fs::read_to_string(fixture.0.join(format!("{directory}/flamegraph.folded"))).unwrap(),
        "root;public 1\n"
    );
}

#[test]
fn mixed_private_and_ordinary_rows_keep_their_own_flamegraph_previews() {
    let fixture = Fixture::new();
    let manifest = fixture.write("sweep.toml", "configs=['one.toml','two.toml']\n");
    for (index, name) in ["one", "two"].into_iter().enumerate() {
        fixture.write(
            &format!("{name}.toml"),
            format!("agent='{name}'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n"),
        );
        let directory = format!("sweep-results/{index:03}-{name}/measurements");
        fixture.write(
            &format!("{directory}/run.json"),
            r#"{"status":"completed","elapsed_ms":12}"#,
        );
        fixture.write(
            &format!("{directory}/flamegraph.folded"),
            format!("root;{name} 1\n"),
        );
        fixture.write(
            &format!("{directory}/flamegraph.svg"),
            format!("<svg>{name}-visible</svg>"),
        );
        if index == 0 {
            fixture.write(
                &format!("{directory}/opencode-tool-hook-diagnostic-owned/diagnostic.json"),
                "private-clock",
            );
        }
    }
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains(&super::flamegraph_data_uri("<svg>one-visible</svg>")));
    assert!(html.contains(&super::flamegraph_data_uri("<svg>two-visible</svg>")));
    assert!(!html.contains("private-clock"));
}

#[test]
fn shared_private_artifact_href_across_distinct_rows_fails_closed() {
    let fixture = Fixture::new();
    let manifest = fixture.write("sweep.toml", "configs=['one.toml','two.toml']\n");
    for (index, name) in ["one", "two"].into_iter().enumerate() {
        fixture.write(
            &format!("{name}.toml"),
            format!("agent='{name}'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n"),
        );
        let directory = format!("sweep-results/{index:03}-{name}/measurements");
        fixture.write(
            &format!("{directory}/run.json"),
            r#"{"status":"completed","elapsed_ms":12}"#,
        );
        fixture.write(
            &format!("{directory}/opencode-tool-hook-diagnostic-owned/diagnostic.json"),
            "private-clock",
        );
    }
    let mut report =
        ValidatedReport::validate(source::load(manifest.to_str().unwrap()).unwrap()).unwrap();
    let shared = "../../shared-output.txt".to_owned();
    for row in &mut report.rows {
        row.artifact_sources
            .insert(shared.clone(), fixture.0.join("shared-output.txt"));
    }
    let mut publisher = publication::Publisher::begin(&fixture.0.join("report"), vec![]).unwrap();
    let error = super::snapshot_report_artifacts(&mut report, &mut publisher)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("shared by multiple benchmark rows"),
        "{error}"
    );
}

#[test]
fn unpublished_artifact_directories_are_cleaned_without_touching_previous_report() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("report");
    fixture.write("report/report.html", "previous");
    let mut publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    let stage = publisher.stage().to_path_buf();
    let mut artifact = publisher.create_artifact("artifact-1/sample.txt").unwrap();
    std::io::Write::write_all(&mut artifact, b"sample").unwrap();
    drop(artifact);
    // Missing report.html causes publication to fail before the rename.
    assert!(publisher.commit().is_err());
    assert!(!stage.exists());
    assert_eq!(
        fs::read_to_string(destination.join("report.html")).unwrap(),
        "previous"
    );
}

#[test]
fn private_report_omits_oversized_flamegraph_without_reserving_missing_outputs() {
    let fixture = Fixture::new();
    let manifest = fixture.write("sweep.toml", "configs=['one.toml']\n");
    fixture.write(
        "one.toml",
        "agent='opencode'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n",
    );
    let directory = "sweep-results/000-one/measurements";
    fixture.write(
        &format!("{directory}/run.json"),
        r#"{"status":"completed","elapsed_ms":12}"#,
    );
    let folded = fixture.write(&format!("{directory}/flamegraph.folded"), "root;public 1\n");
    fs::OpenOptions::new()
        .write(true)
        .open(&folded)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    fixture.write(&format!("{directory}/flamegraph.svg"), "<svg>public</svg>");
    fixture.write(
        &format!("{directory}/opencode-tool-hook-diagnostic-owned/diagnostic.json"),
        "private-clock",
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("report downloads were omitted"));
    assert!(!html.contains("private-clock"));
    assert!(folded.exists());
}

#[cfg(unix)]
#[test]
fn artifact_link_does_not_reresolve_swapped_path_during_publication() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let private = fixture.write(
        "measurements/opencode-tool-hook-diagnostic-owned/diagnostic.json",
        "private-clock",
    );
    let public = fixture.write("outside/public.txt", "public");
    let alias = fixture.0.join("measurements/public-alias.txt");
    symlink(&public, &alias).unwrap();
    let replacement = public.clone();
    AFTER_ARTIFACT_CHECK.set(Some(Box::new(move |path| {
        assert_eq!(path, replacement);
        fs::remove_file(path).unwrap();
        symlink(private, path).unwrap();
    })));
    let artifacts = super::artifact_inventory(&fixture.0, &fixture.0.join("measurements"));
    assert!(
        artifacts
            .iter()
            .all(|(link, _)| !link.contains("opencode-tool-hook-diagnostic"))
    );
    assert!(
        artifacts
            .iter()
            .any(|(link, _)| link.ends_with("outside/public.txt"))
    );
}

#[cfg(unix)]
#[test]
fn private_tree_replacement_during_scan_is_rejected() {
    let fixture = Fixture::new();
    let private = fixture.write(
        "measurements/opencode-tool-hook-diagnostic-owned/diagnostic.json",
        r#"{"clock_domain":"private-clock"}"#,
    );
    let alias = fixture.0.join("measurements/arm-platform.json");
    fs::hard_link(&private, alias).unwrap();
    AFTER_PRIVATE_OPEN.set(Some(Box::new(move |path| {
        assert_eq!(path, private);
        fs::remove_file(path).unwrap();
        fs::write(path, r#"{"status":"replacement"}"#).unwrap();
    })));
    let error =
        source::load_collectors(&fixture.0.join("measurements"), true, &mut BTreeMap::new())
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("private artifact directory changed during scan"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn private_tree_replacement_after_scan_is_rejected() {
    let fixture = Fixture::new();
    let private = fixture.write(
        "measurements/opencode-tool-hook-diagnostic-owned/diagnostic.json",
        r#"{"clock_domain":"private-clock"}"#,
    );
    let public = fixture.write("measurements/arm-platform.json", "{}");
    BEFORE_COLLECTOR_OPEN.set(Some(Box::new(move |path| {
        assert_eq!(path, public);
        fs::remove_file(&private).unwrap();
        fs::write(&private, r#"{"clock_domain":"replacement"}"#).unwrap();
    })));
    let error =
        source::load_collectors(&fixture.0.join("measurements"), true, &mut BTreeMap::new())
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("private artifact directory changed after scan"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn private_collector_replacement_between_check_and_open_is_rejected() {
    let fixture = Fixture::new();
    let private = fixture.write(
        "measurements/opencode-tool-hook-diagnostic-owned/diagnostic.json",
        r#"{"clock_domain":"private-clock"}"#,
    );
    let public = fixture.write("measurements/arm-platform.json", r#"{"status":"public"}"#);
    BEFORE_COLLECTOR_OPEN.set(Some(Box::new(move |path| {
        assert_eq!(path, public);
        fs::remove_file(path).unwrap();
        fs::hard_link(private, path).unwrap();
    })));
    let mut documents = BTreeMap::new();
    let error = source::load_collectors(&fixture.0.join("measurements"), true, &mut documents)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("private artifact directory changed after scan")
            || error.contains("private measurement artifact cannot be parsed"),
        "{error}"
    );
    assert!(!format!("{documents:?}").contains("private-clock"));
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/report-pipeline-fixtures")
            .join(crate::workloads::TaskIdentity::local("report", None).attempt_id);
        fs::create_dir_all(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }
    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }
    fn native_replay_run(&self, attempt: &str) {
        self.write(
            "sweep-results/000-0/measurements/run.json",
            json!({"status":"completed","elapsed_ms":10,"native_replay_consumed":true,
                "replay_selection":{"provider_replay":false,"mcp_replay":false,"tools":"native-snapshot"},
                "task":{"workload":"bug-fix","task_id":"bug-fix","attempt_id":attempt}})
            .to_string(),
        );
    }
    fn security_clock_witness(&self, index: usize) {
        let directory = format!("sweep-results/{index:03}-{index}/measurements");
        let boot = "b".repeat(64);
        let witness = json!({"boot_domain":boot,"offset_seconds":0,"offset_nanos":0});
        self.write(
            &format!("{directory}/agent-turns.json"),
            json!({
                "kernel_monotonic_boot_domain":boot,"kernel_monotonic_offset_seconds":0,
                "kernel_monotonic_offset_nanos":0
            })
            .to_string(),
        );
        self.write(
            &format!("{directory}/execution-window.json"),
            json!({"phase_clock_begin":witness,"phase_clock_end":witness}).to_string(),
        );
    }
    fn seed(&self, base: &str, rows: usize) -> PathBuf {
        let prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };
        let configs = (0..rows)
            .map(|index| format!("'{index}.toml'"))
            .collect::<Vec<_>>()
            .join(",");
        let manifest = self.write(
            &format!("{prefix}sweep.toml"),
            format!("configs=[{configs}]\n"),
        );
        for index in 0..rows {
            self.write(
                &format!("{prefix}{index}.toml"),
                "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
            );
            self.write(
                &format!("{prefix}sweep-results/{index:03}-{index}/measurements/run.json"),
                json!({"status":"completed","elapsed_ms":10+index}).to_string(),
            );
        }
        manifest
    }
    #[cfg(unix)]
    fn install_flamegraph_tools(&self) {
        self.write(
            ".asb/project.toml",
            "tools_dir = 'tools'\nworkloads_dir = 'workloads'\nworkspace_dir = 'workspace'\n",
        );
        let diff = self.write(
            "tools/flamegraph/bin/difffolded.pl",
            "#!/bin/sh\nprintf 'root;growth 3 12\\nroot;shrink 12 3\\n'\n",
        );
        let render = self.write(
            "tools/flamegraph/bin/flamegraph",
            "#!/bin/sh\nprintf '%s\\n' '<svg xmlns=\"http://www.w3.org/2000/svg\"><text id=\"title\">Upstream Flame Graph</text><g id=\"frames\"><rect fill=\"rgb(255,0,0)\"/></g></svg>'\n",
        );
        for path in [diff, render] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    fn snapshot(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(base: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(base, &path, out)
                } else {
                    out.insert(
                        path.strip_prefix(base).unwrap().to_owned(),
                        fs::read(path).unwrap(),
                    );
                }
            }
        }
        let mut out = BTreeMap::new();
        visit(path, path, &mut out);
        out
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        READ_HOOK.take();
        FAIL_SYNC.set(false);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn native_replay_broker_guest_controller_report_paging_integration() {
    use crate::agents::auxiliary::AuxiliaryPlan;
    use crate::measurements::turns::{self, Boundaries, SemanticOperation, State};
    use crate::workloads::integration_import_replay_identity;
    use std::process::Command;

    let supports_python = |candidate: &std::ffi::OsStr| {
        Command::new(candidate)
            .args([
                "-c",
                "import sys, tomllib; sys.exit(sys.version_info < (3, 11))",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    let python = match std::env::var_os("ASB_TEST_PYTHON") {
        Some(explicit) => {
            assert!(
                supports_python(&explicit),
                "ASB_TEST_PYTHON must name Python 3.11 or newer with tomllib"
            );
            explicit
        }
        None => {
            let Some(found) = ["python3", "python3.13", "python3.12", "python3.11"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .find(|candidate| supports_python(candidate))
            else {
                eprintln!(
                    "SKIP native replay integration: Python 3.11+ with tomllib is unavailable; set ASB_TEST_PYTHON to a suitable interpreter"
                );
                return;
            };
            found
        }
    };
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (agent, source) in [
        ("pi", "pi-extension-turn-end-v1"),
        ("opencode", "opencode-step-finish-v1"),
    ] {
        for case in ["valid", "mismatch", "partial", "duplicate_sequence"] {
            let fixture = Fixture::new();
            let manifest = fixture.seed("", 1);
            let attempt = "asb-00000000000000010000000000000002";
            fixture.native_replay_run(attempt);
            let mut command = Command::new("node");
            command
                .arg(project.join("tests/native_replay_receipt_service.mjs"))
                .env("ASB_NATIVE_TOOL_AGENT", agent)
                .env("ASB_RECEIPT_FIXTURE_COUNT", "70")
                .env(
                    "ASB_RECEIPT_DUPLICATE_SEQUENCE",
                    if case == "duplicate_sequence" {
                        "1"
                    } else {
                        "0"
                    },
                );
            let mut service = AuxiliaryPlan::new(command)
                .observe_replay(&"2a".repeat(32), "exact")
                .start_with_diagnostic(Path::new("/dev/null"))
                .unwrap();
            service.settle().unwrap();
            let receipt = service.take_replay_observation().unwrap();
            assert_eq!(receipt.agent, agent);
            assert_eq!(receipt.completed_exchanges, 70);
            let key = [42; 32];
            let mut operations = Vec::new();
            for index in 1..=70 {
                for (id, kind, parent, digest) in [
                    (format!("turn-{index}"), "agent.turn", None, None),
                    (
                        format!("turn-{index}-model"),
                        "model.response",
                        Some(format!("turn-{index}")),
                        None,
                    ),
                    (
                        format!("turn-{index}-tool-1"),
                        "tool.call",
                        Some(format!("turn-{index}")),
                        Some(turns::proxy_call_hmac(
                            &key,
                            format!("private-call-{}", index - 1).as_bytes(),
                        )),
                    ),
                ] {
                    operations.push(SemanticOperation {
                        id,
                        turn: index,
                        parent,
                        kind: kind.into(),
                        source: source.into(),
                        proxy_call_id_sha256: digest.clone(),
                        native_call_id_sha256: digest,
                    });
                }
            }
            if case == "mismatch" {
                operations[2].native_call_id_sha256 = Some("f".repeat(64));
            }
            let identity = turns::correlate_native_replay_operations(&operations, &receipt, true);
            let encoded = identity.encode_pages().unwrap();
            let pages: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(
                pages["assigned_count"],
                if case == "mismatch" { 69 } else { 70 }
            );
            assert_eq!(pages["pages"].as_array().unwrap().len(), 2);
            let guest = fixture.0.join("guest");
            let output = fixture.0.join("controller");
            fs::create_dir_all(guest.join("exports")).unwrap();
            fs::create_dir_all(&output).unwrap();
            let exported =
                crate::agents::driver::integration_export_replay_identity(&guest, &encoded)
                    .unwrap();
            let metadata_path = fixture.write(
                "metadata.json",
                json!({
                    "schema_version":1,"exit_code":0,"final_response":null,"token_usage":{},
                    "steps":null,"execution_failure":null,"tree_quiesced":true,
                    "exported_artifacts":[exported]
                })
                .to_string(),
            );
            let transfer = Command::new(&python)
                .arg("-B")
                .arg(project.join("tests/native_replay_guest_export.py"))
                .arg(guest.join("exports"))
                .arg(&output)
                .arg(metadata_path)
                .arg(case)
                .output()
                .unwrap();
            assert!(
                transfer.status.success(),
                "{}",
                String::from_utf8_lossy(&transfer.stderr)
            );
            let metadata = serde_json::from_slice(&transfer.stdout).unwrap();
            let imported = integration_import_replay_identity(metadata, &output);
            assert_eq!(imported.is_some(), case != "partial");

            let measurements = fixture.0.join("sweep-results/000-0/measurements");
            let mut session =
                crate::measurements::Session::start_with_collectors(&measurements, &[], None)
                    .unwrap();
            let raw: Boundaries = serde_json::from_value(json!({
                "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
                "completed":true,"turn_end_events":70,"total_turns":70,
                "turns":(1..=70).map(|i|json!({"index":i,"start_ns":i*100,"end_ns":i*100+50,"tool_calls":1})).collect::<Vec<_>>()
            })).unwrap();
            {
                let state = session.state::<State>();
                let mut state = state.borrow_mut();
                state.boundaries = Some(raw);
                state.operations = operations;
                state.proxy_call_key = Some(key);
                state.replay_observation = imported;
                state.replay_attempt = Some(attempt.into());
            }
            turns::publish(&mut session, Some(70), &[]).unwrap();
            let published: Value = serde_json::from_slice(
                &fs::read(measurements.join("operation-events.json")).unwrap(),
            )
            .unwrap();
            if case == "duplicate_sequence" {
                assert!(
                    published
                        .get("native_replay_snapshot_sequences_v1")
                        .is_none()
                );
                assert!(published.get("native_replay_observation_pages").is_some());
            } else if case != "partial" {
                let observations = published["native_replay_snapshot_sequences_v1"]["observations"]
                    .as_array()
                    .unwrap();
                assert_eq!(observations.len(), if case == "mismatch" { 69 } else { 70 });
                assert_eq!(
                    observations[0]["sequence"],
                    if case == "mismatch" { 3 } else { 2 }
                );
            }
            run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
            let report = fixture.0.join("results/sweep-comparison");
            let html = fs::read_to_string(report.join("landlock-analysis-report.html")).unwrap();
            if case == "partial" {
                assert!(!html.contains("Native replay call identity correspondences:"));
            } else {
                let assigned = if case == "mismatch" { 69 } else { 70 };
                assert!(html.contains(&format!(
                    "Native replay call identity correspondences: {assigned} linked"
                )));
                assert!(html.contains("Correspondence is not causal attribution"));
            }
            for file in [
                "landlock-analysis-report.html",
                "report.html",
                "comparison.json",
            ] {
                let content = fs::read_to_string(report.join(file)).unwrap();
                assert!(!content.contains("private-call-"));
                assert!(!content.contains(&"2a".repeat(32)));
                assert!(!content.contains("broker_observed_snapshot_sequence"));
                assert!(!content.contains("native_replay_snapshot_sequences_v1"));
            }
        }
    }
}

#[test]
fn turn_report_compares_all_phases_without_inventing_missing_measurements() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/turn-measurements.json", json!({
        "schema_version":1,"status":"observed","turn_end_events":3,"total_turns":3,
        "turns":[{"index":1,"start_ns":1,"end_ns":20},{"index":2,"start_ns":20,"end_ns":30},{"index":3,"start_ns":30,"end_ns":50}],
        "phase_enrichment_applies_to":["landlock"],
        "controller_execution_envelope":{"source":"asb-controller-execution-phase-v1","start_ns":0,"end_ns":51},
        "adapter_edge_attribution_envelope":{"source":"pi-extension-active-phase-v1","start_ns":1,"end_ns":50},
        "attribution_edge_envelope":{"source":"asb-controller-execution-phase-v1","start_ns":0,"end_ns":51},
        "collectors":{"mpstat":{"status":"observed","observations":[
            {"turn":1,"metric":"cpu_user_ms","start_ns":2,"end_ns":5,"value":1.0,"unit":"milliseconds","semantics":"delta"},
            {"turn":1,"metric":"cpu_user_ms","start_ns":5,"end_ns":9,"value":2.0,"unit":"milliseconds","semantics":"delta"},
            {"turn":3,"metric":"cpu_user_ms","start_ns":31,"end_ns":41,"value":4.0,"unit":"milliseconds","semantics":"delta"}
        ]},"perf":{"status":"unavailable","observations":[]}}
    }).to_string());
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("Agent turn measurements"));
    assert!(html.contains("Recorded phase-edge attribution"));
    assert!(html.contains(
        "These recorded collector scopes used an outer edge envelope: <code>landlock</code>"
    ));
    assert!(html.contains("not the current shared temporal-context view"));
    assert!(html.contains("asb-controller-execution-phase-v1"));
    assert!(html.contains("pi-extension-active-phase-v1"));
    assert!(html.contains("<td>1</td><td>3"));
    assert!(html.contains("<td>2</td><td>Unavailable</td>"));
    assert!(html.contains("<td>3</td><td>4"));
    assert!(html.contains("mpstat.cpu_user_ms"));
    assert!(html.contains("<h3>perf</h3>"));
    assert!(html.contains("Unit: milliseconds"));
    assert!(!html.contains("perf.cpu_user_ms"));
    assert!(html.contains("data-chart"));
    let svg = fs::read_to_string(root.join("agent-turn-0.svg")).unwrap();
    assert!(svg.contains("Turn 1"));
    assert!(svg.contains("Turn 2"));
    assert!(svg.contains("Turn 3"));
    assert!(svg.contains("ms"));
    let main = fs::read_to_string(root.join("report.html")).unwrap();
    assert!(main.contains("href=\"agent-turn-report.html\""));
}

#[test]
fn turn_report_keeps_legacy_apparmor_out_of_raw_turn_tables_and_charts() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}],
            "phase_enrichment_applies_to":["apparmor"],
            "collectors":{"apparmor":{"status":"partial","source_evidence":{"scope":"fixture"},
                "observations":[{"turn":1,"metric":"fixture_count","start_ns":1,"end_ns":12,"value":987654,"unit":"count","semantics":"delta"}],
                "events":[{"id":1,"turn":1,"start_ns":1,"end_ns":12,"name":"fixture_event","fields":{}}],"unattributed_events":[]}}
        }).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("stale data is not displayed"));
    assert!(!html.contains("987654"));
    assert!(!html.contains("<td>1</td><td>987654</td>"));
    assert!(!root.join("agent-turn-0.svg").exists());
}

#[test]
fn unknown_apparmor_scope_retains_warning_without_a_raw_chart() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}],
            "collectors":{"apparmor":{"status":"partial","source_evidence":{"scope":"fixture"},
                "observations":[{"turn":1,"metric":"fixture_count","value":987654,"unit":"count","semantics":"delta"}],
                "events":[{"id":1,"turn":1,"start_ns":1,"end_ns":12,"name":"fixture_event","fields":{"lineage_spawn_turn":1}}],"unattributed_events":[]}}
        }).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("stale data is not displayed"));
    assert!(!html.contains("987654"));
    assert!(!root.join("agent-turn-0.svg").exists());
}

#[test]
fn apparmor_retained_only_events_show_lineage_warning() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}],
            "collectors":{"apparmor":{"status":"partial","source_evidence":{"scope":"fixture"},
                "observations":[],"events":[],"unattributed_events":[{"id":1,"start_ns":1,"end_ns":2,
                    "name":"fixture_event","reason":"outside-completed-turn","adjacent_turns":[],
                    "fields":{"lineage_spawn_turn":1}}]}}
        }).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/agent-turn-report.html"),
    )
    .unwrap();
    assert!(html.contains("stale data is not displayed"));
    assert!(!html.contains("fixture_event"));
}

#[test]
fn turn_report_keeps_legacy_landlock_out_of_raw_turn_tables_and_charts() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    for (index, legacy, value) in [(0, true, 987654), (1, false, 23)] {
        fixture.security_clock_witness(index);
        fixture.write(
            &format!("sweep-results/{index:03}-{index}/measurements/turn-measurements.json"),
            json!({
                "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":20}],
                "phase_enrichment_applies_to":if legacy {json!(["landlock"])} else {json!([])},
                "collectors":{"landlock":{"status":"partial","source_evidence":{"scope":"fixture"},
                    "observations":[{"turn":1,"metric":"fixture_count","start_ns":10,"end_ns":20,"value":value,"unit":"count","semantics":"delta"}],
                    "events":[{"id":1,"turn":1,"start_ns":if legacy {1} else {11},"end_ns":12,"name":"fixture_event","fields":{}}],
                    "unattributed_events":[]}}
            }).to_string(),
        );
    }
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("Historical phase-enriched Landlock evidence"));
    assert!(html.contains("Historical phase-enriched interface and collector events"));
    assert!(html.contains("Recorded phase-enriched turn"));
    assert!(html.contains("Historical phase-enriched observations"));
    assert!(html.contains("987654"));
    assert!(!html.contains("<td>1</td><td>987654</td>"));
    assert!(html.contains("<td>1</td><td>23</td>"));
    assert!(!root.join("agent-turn-0.svg").exists());
}

#[test]
fn legacy_only_landlock_has_no_raw_turn_chart_and_keeps_historical_count() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({"collector":"landlock","status":"observed-incomplete"}).to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}],
            "phase_enrichment_applies_to":["landlock"],
            "collectors":{"landlock":{"status":"partial","source_evidence":{"scope":"fixture"},
                "observations":[{"turn":1,"metric":"fixture_count","start_ns":10,"end_ns":20,"value":987654,"unit":"count","semantics":"delta"}],
                "event_coverage":{"accepted_events":5},"events":[],"unattributed_events":[]}}
        }).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(
        html.contains("Unavailable: the collector failed or did not produce usable turn evidence")
    );
    assert!(!html.contains("987654"));
    assert!(!html.contains("<td>1</td><td>987654</td>"));
    assert!(!root.join("agent-turn-0.svg").exists());
    let interface = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    assert!(!interface.contains("Historical phase-enriched assignments: 5"));
    assert!(!interface.contains("Events assigned to the recorded turn windows: 5"));
}

#[test]
fn unknown_landlock_scopes_are_preserved_but_never_rendered_as_raw() {
    for collector in ["landlock", "landlock-filesystem-diagnostic"] {
        for with_analysis in [false, true] {
            for scope in [
                json!({}),
                json!({"phase_enrichment_applies_to":"landlock"}),
                json!({"phase_enrichment_applies_to":[42]}),
                json!({"phase_enrichment_applies_to":[],"landlock_turn_attribution":"future-mode"}),
                json!({"phase_enrichment_applies_to":[collector],"landlock_turn_attribution":"raw-logical-v1"}),
                json!({"phase_enrichment_applies_to":[],"landlock_turn_attribution":null}),
            ] {
                let fixture = Fixture::new();
                let manifest = fixture.seed("", 1);
                fixture.security_clock_witness(0);
                let mut document = json!({
                    "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
                    "turns":[{"index":1,"start_ns":10,"end_ns":20}],
                    "collectors":{collector:{"status":"partial","source_evidence":{"scope":"fixture"},
                        "observations":[{"turn":1,"metric":"fixture_count","start_ns":10,"end_ns":20,"value":987654,"unit":"count","semantics":"delta"}],
                        "event_coverage":{"accepted_events":5},
                        "events":[{"id":1,"turn":1,"start_ns":1,"end_ns":12,"name":"fixture_event","fields":{}}],"unattributed_events":[]}}
                });
                document
                    .as_object_mut()
                    .unwrap()
                    .extend(scope.as_object().unwrap().clone());
                fixture.write(
                    "sweep-results/000-0/measurements/turn-measurements.json",
                    document.to_string(),
                );
                if with_analysis {
                    fixture.write(
                        &format!("sweep-results/000-0/measurements/{collector}-analysis.json"),
                        json!({"collector":collector,"status":"observed-incomplete"}).to_string(),
                    );
                }
                run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
                let root = fixture.0.join("results/sweep-comparison");
                let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
                let unqualified = with_analysis && collector == "landlock";
                if unqualified {
                    assert!(html.contains(
                        "Unavailable: the collector failed or did not produce usable turn evidence"
                    ));
                    assert!(!html.contains("987654"));
                } else {
                    assert!(
                        html.contains("Unknown-scope Landlock evidence"),
                        "{collector} {scope}"
                    );
                    assert!(html.contains("Unknown-scope observations"));
                    assert!(html.contains("Recorded turn with unknown scope"));
                    assert!(html.contains("987654"));
                }
                assert!(!html.contains("<td>1</td><td>987654</td>"));
                assert!(!root.join("agent-turn-0.svg").exists());
                if with_analysis {
                    let interface =
                        fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
                    assert_eq!(
                        interface.contains("Recorded assignments with unknown turn scope: 5"),
                        !unqualified,
                        "{collector} {scope}"
                    );
                    assert!(!interface.contains("Events assigned to the recorded turn windows: 5"));
                }
            }
        }
    }
}

#[test]
fn turn_report_renders_collector_owned_events_without_inventing_numeric_values() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/turn-measurements.json",json!({
        "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
        "turns":[{"index":1,"start_ns":1,"end_ns":20}],
        "collectors":{"fixture-interface":{"status":"partial","observations":[],"events":[
            {"id":1,"turn":1,"start_ns":2,"end_ns":5,"name":"file_open","fields":{"interface":"read_file","object":"<private-free inode 12>"}}
        ]}}
    }).to_string());
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/agent-turn-report.html"),
    )
    .unwrap();
    assert!(html.contains("Attributed interface and collector events"));
    assert!(html.contains("file_open"));
    assert!(html.contains("read_file"));
    assert!(html.contains("&lt;private-free inode 12&gt;"));
    assert!(!html.contains("<private-free inode"));
    assert!(html.contains("<td>1</td><td>1</td><td>file_open</td><td>2</td><td>5</td>"));
    assert!(!html.contains("no uniquely attributed observations"));
}

#[test]
fn landlock_analysis_is_published_as_a_separate_escaped_report() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({
            "schema_version":1,"collector":"landlock-filesystem-diagnostic",
            "coverage":{"status":"observed-incomplete","reason":"diagnostic only","receipt":{"status":"observed-incomplete","requested_hooks":["file_open"],"hooks":[{"hook":"file_open","state":"unqualified"}],"integrity":{"ring_buffer_drops":null,"correlation_overflows":null,"unmatched_entries":null,"lifecycle_gaps":null,"reader_truncations":null,"admission_precedes_execution":true,"root_clock_proven":false,"reader_drained":false,"classification_complete":false},"complete_for_declared_surface":false,"reason":"diagnostic only"}},
            "captured_hook_events":"2<script>",
            "candidate_interface_events":[{
                "id":"1<script>","dispatcher":"file_open",
                "interfaces":["landlock_access_fs_read_file"],
                "entry_kernel_ns":"10<script>","exit_kernel_ns":12,"observed_result":"0<script>"
            }],"unavailable_hooks":["unix_find<script>"]
        })
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "collectors":{"landlock-filesystem-diagnostic":{"status":"partial","events":[{"id":1,"turn":1,"start_ns":10,"end_ns":12,"name":"file_open","fields":{}}]}}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    assert!(html.contains("Landlock-restrictable interface usage"));
    assert!(html.contains("landlock_access_fs_read_file"));
    assert!(html.contains("observed-incomplete"));
    assert!(html.contains("diagnostic only"));
    assert!(html.contains("unqualified"));
    assert!(html.contains("unix_find&lt;script&gt;"));
    assert!(!html.contains("unix_find<script>"));
    assert!(html.contains("Captured hook events: Unavailable"));
    assert!(!html.contains("1<script>"));
    let main = fs::read_to_string(root.join("report.html")).unwrap();
    assert!(main.contains("href=\"landlock-analysis-report.html\""));
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        summary["landlock_analysis_report"],
        "landlock-analysis-report.html"
    );
}

#[test]
fn landlock_core_and_filesystem_diagnostic_both_appear_in_shared_report() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({"collector":"landlock","status":"observed-complete","candidate_interface_events":[
            {"id":1,"dispatcher":"core-hook","interfaces":["core-interface"]}
        ]})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/landlock-filesystem-diagnostic-analysis.json",
        json!({"collector":"landlock-filesystem-diagnostic","status":"observed-incomplete","candidate_interface_events":[
            {"id":2,"dispatcher":"diagnostic-hook","interfaces":["diagnostic-interface"]}
        ]}).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("core-interface"));
    assert!(html.contains("diagnostic-interface"));
    assert!(html.contains("<h3>landlock</h3>"));
    assert!(html.contains("<h3>landlock-filesystem-diagnostic</h3>"));
}

#[test]
fn completed_landlock_core_evidence_is_published_with_turn_attribution() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({"collector":"landlock","status":"completed"}).to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({
            "schema_version":1,"collector":"landlock","status":"observed-complete",
            "coverage":{"status":"observed-complete","reason":"qualified","receipt":{
                "status":"observed-complete","requested_hooks":["file_open"],
                "hooks":[{"hook":"file_open","state":"attached"}],
                "integrity":{"ring_buffer_drops":0,"correlation_overflows":0,"unmatched_entries":0,"lifecycle_gaps":0,"reader_truncations":0,"admission_precedes_execution":true,"root_clock_proven":true,"reader_drained":true,"classification_complete":true},
                "complete_for_declared_surface":true,"reason":"qualified"
            }},
            "captured_hook_events":1,
            "candidate_interface_events":[{
                "id":1,"dispatcher":"file_open",
                "interfaces":["landlock_access_fs_read_file"],
                "entry_kernel_ns":10,"exit_kernel_ns":12,"observed_result":0,
                "usage":{
                    "subsystem":"filesystem","dispatcher":"file_open",
                    "actor":{"pid":11,"tid":11,"start_ticks":22},
                    "source_context":{"kind":"admitted-agent-tree"},
                    "entry_kernel_ns":10,"exit_kernel_ns":12,"observed_result":0,
                    "result_semantics":"generic-security-dispatcher",
                    "interfaces":["landlock_access_fs_read_file"],
                    "object":{"kind":"filesystem","device":1,"inode":2,"parent_inode":null,"other_device":null,"other_inode":null}
                }
            }],"unavailable_hooks":[]
        })
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "landlock_turn_attribution":"raw-logical-v1","phase_enrichment_applies_to":[],
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "collectors":{"landlock":{"status":"observed","events":[
                {"id":1,"turn":1,"start_ns":10,"end_ns":12,"name":"file_open","fields":{}}
            ]}}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("Effective coverage status:</strong> unavailable"));
    assert!(html.contains("shutdown callback quiescence is unproven"));
    assert!(html.contains("Landlock-restrictable interface usage"));
    assert!(html.contains("landlock_access_fs_read_file"));
    assert!(html.contains("&quot;filesystem&quot;"));
    assert!(html.contains("landlock-candidate-0-attribution.json"));
    let attribution: serde_json::Value = serde_json::from_slice(
        &fs::read(
            fixture
                .0
                .join("results/sweep-comparison/landlock-candidate-0-attribution.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(attribution["events"], 1);
    assert_eq!(attribution["context_available"], false);
    assert_eq!(attribution["source_qualified"], false);
    assert_eq!(attribution["phases"]["clock-or-context-unavailable"], 1);
    assert!(html.contains("source unverified"));
    assert!(!html.contains("Events assigned to the recorded turn windows: 1"));
    assert!(!html.contains("This is a diagnostic collector"));
}

#[test]
fn historical_sigio_without_raw_capture_never_becomes_qualified_evidence() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({"collector":"landlock","status":"completed",
            "metrics":{"landlock.candidate_events":987654}})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({"schema_version":1,"collector":"landlock","status":"observed-complete",
            "coverage":{"status":"observed-complete","integrity":{"classification_complete":true}},
            "captured_hook_events":1,"candidate_interface_events":[{
                "id":1,"dispatcher":"file_send_sigiotask","interfaces":["landlock_scope_signal"],
                "usage":{"dispatcher":"file_send_sigiotask","interfaces":["landlock_scope_signal"]}}]}).to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({"schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],"landlock_turn_attribution":"raw-logical-v1",
            "phase_enrichment_applies_to":[],"collectors":{"landlock":{"status":"observed",
                "event_coverage":{"accepted_events":1},
                "observations":[{"turn":1,"metric":"landlock.candidate_events","value":987654,"unit":"count","semantics":"delta"}],
                "events":[{"id":1,"turn":1,"start_ns":10,"end_ns":12,"name":"file_send_sigiotask",
                    "fields":{"interfaces":["landlock_scope_signal"]}}]}}}).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let interface = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    assert!(interface.contains("Raw capture unavailable"));
    assert!(interface.contains("Candidate interface events: Unavailable"));
    assert!(interface.contains("historical, unqualified"));
    assert!(!interface.contains("landlock_scope_signal"));
    assert!(!interface.contains("Events assigned to the recorded turn windows: 1"));
    let turns = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(!turns.contains("987654"));
    assert!(!turns.contains("landlock_scope_signal"));
    assert!(!root.join("agent-turn-0.svg").exists());
    let main = fs::read_to_string(root.join("report.html")).unwrap();
    assert!(!main.contains("987654"));
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    let qualification = &summary["benchmarks"][0]["landlock_effective_qualification"];
    assert_eq!(qualification["classification_complete"], false);
    assert_eq!(qualification["count_scope"], "unknown");
}

#[test]
fn partial_landlock_core_report_names_unavailable_hooks() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({"collector":"landlock","status":"completed"}).to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({
            "collector":"landlock","status":"observed-partial",
            "coverage":{"status":"observed-partial","complete_for_available_surface":true,
                "hooks":[{"hook":"file_open","state":"attached"},
                         {"hook":"socket_bind","state":"unsupported"}]},
            "captured_hook_events":0,"candidate_interface_events":[],
            "unavailable_hooks":["socket_bind"]
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("Effective coverage status:</strong> unavailable"));
    assert!(html.contains("shutdown callback quiescence is unproven"));
    assert!(!html.contains("verified partial bounded CO-RE evidence"));
    assert!(html.contains("Unavailable hooks on this kernel:</strong> socket_bind"));
    assert!(!html.contains("complete bounded CO-RE evidence for the declared"));
}

#[test]
fn failed_collector_takes_precedence_over_stale_analysis_in_summary() {
    for status in ["failed", "unavailable"] {
        let fixture = Fixture::new();
        let manifest = fixture.seed("", 1);
        fixture.security_clock_witness(0);
        fixture.write(
            "sweep-results/000-0/measurements/landlock.json",
            json!({"collector":"landlock","status":status}).to_string(),
        );
        fixture.write(
            "sweep-results/000-0/measurements/landlock-analysis.json",
            json!({"collector":"landlock","status":"observed-complete",
                "coverage":{"status":"observed-complete","integrity":{"reader_drained":true}},
                "captured_hook_events":0,"candidate_interface_events":[],"unavailable_hooks":[]})
            .to_string(),
        );
        fixture.write(
            "sweep-results/000-0/measurements/apparmor.json",
            json!({"collector":"apparmor","status":status,"captured_hook_events":887701,
                "candidate_rules":["FORGED_FAILED_RULE"],"coverage":{"forged":"FORGED_FAILED_COVERAGE"},
                "metrics":{"apparmor.hook_events":887702},"series":{"apparmor.forged":[887703]}}).to_string(),
        );
        fixture.write(
            "sweep-results/000-0/measurements/apparmor-analysis.json",
            json!({"collector":"apparmor","status":"attached-symbol-observations"}).to_string(),
        );
        fixture.write(
            "sweep-results/000-0/measurements/turn-measurements.json",
            json!({
                "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":1,"end_ns":20}],
                "collectors":{
                    "apparmor":{"status":"observed","observations":[
                        {"turn":1,"metric":"stale_apparmor_metric","value":456,"unit":"count"}],
                        "events":[{"name":"STALE_APPARMOR_EVENT"}]},
                    "landlock":{"status":"observed","observations":[
                        {"turn":1,"metric":"stale_landlock_metric","value":789,"unit":"count"}],
                        "events":[{"name":"STALE_LANDLOCK_EVENT"}]}
                }
            })
            .to_string(),
        );
        run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let summary: serde_json::Value = serde_json::from_slice(
            &fs::read(fixture.0.join("results/sweep-comparison/comparison.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            summary["benchmarks"][0]["landlock_effective_qualification"]["status"],
            status
        );
        assert_eq!(
            summary["benchmarks"][0]["apparmor_effective_qualification"]["status"],
            status
        );
        assert!(
            summary["benchmarks"][0]["apparmor_effective_qualification"]["process_attribution"]
                .as_str()
                .unwrap()
                .contains("unverified")
        );
        assert!(
            summary["benchmarks"][0]["apparmor_effective_qualification"]["kernel_probe_losses"]
                .as_str()
                .unwrap()
                .contains("not independently accounted")
        );
        let report_dir = fixture.0.join("results/sweep-comparison");
        let turn_report = fs::read_to_string(report_dir.join("agent-turn-report.html")).unwrap();
        assert!(turn_report.contains("stale data is not displayed"));
        for stale in [
            "stale_apparmor_metric",
            "stale_landlock_metric",
            "STALE_APPARMOR_EVENT",
            "STALE_LANDLOCK_EVENT",
        ] {
            assert!(
                !turn_report.contains(stale),
                "unexpected stale evidence: {stale}"
            );
        }
        assert!(!report_dir.join("agent-turn-0.svg").exists());
        let landlock_report =
            fs::read_to_string(report_dir.join("landlock-analysis-report.html")).unwrap();
        assert!(!landlock_report.contains("887701"));
        assert!(!landlock_report.contains("FORGED_FAILED_RULE"));
        assert!(!landlock_report.contains("FORGED_FAILED_COVERAGE"));
        assert!(!summary.to_string().contains("887702"));
        assert!(!summary.to_string().contains("887703"));
        assert!(landlock_report.contains(
            "Captured hook events: Unavailable. Candidate interface events: Unavailable."
        ));
        assert!(!landlock_report.contains("STALE_LANDLOCK_EVENT"));
    }
}

#[test]
fn failed_apparmor_receipt_does_not_read_stale_analysis_pages() {
    for status in ["failed", "unavailable"] {
        let fixture = Fixture::new();
        let manifest = fixture.seed("", 1);
        fixture.write(
            "sweep-results/000-0/measurements/apparmor.json",
            json!({"collector":"apparmor","status":status}).to_string(),
        );
        fixture.write(
            "sweep-results/000-0/measurements/apparmor-analysis.json",
            json!({"collector":"apparmor","status":"attached-symbol-observations",
                "complete_event_details":{"schema_version":1,"status":"complete-captured-events",
                    "directory":"apparmor-event-details","events":1,"detail_bytes":1,
                    "pages":[{"file":"page-00001.json","count":1,"sha256":"missing"}],
                    "attribution":{"inside":0,"crossing":0,"outside":0,"clock_unavailable":1}}})
            .to_string(),
        );
        run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let root = fixture.0.join("results/sweep-comparison");
        let summary: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
        assert_eq!(
            summary["benchmarks"][0]["apparmor_effective_qualification"]["status"],
            status
        );
        assert!(!root.join("apparmor-details-0-0.html").exists());
        fixture.write(
            "sweep-results/000-0/measurements/apparmor.json",
            json!({"collector":"apparmor","status":"completed"}).to_string(),
        );
        assert!(
            run(manifest.to_str().unwrap(), &mut Vec::new()).is_err(),
            "healthy receipt must still validate missing pages"
        );
    }
}

#[test]
fn invalidated_analysis_suppresses_stale_turn_data_after_successful_receipt() {
    for status in ["failed", "unavailable"] {
        let fixture = Fixture::new();
        let manifest = fixture.seed("", 1);
        for collector in ["apparmor", "landlock"] {
            fixture.write(
                &format!("sweep-results/000-0/measurements/{collector}.json"),
                json!({"collector":collector,"status":"completed"}).to_string(),
            );
            fixture.write(
                &format!("sweep-results/000-0/measurements/{collector}-analysis.json"),
                if collector == "apparmor" {
                    json!({"collector":collector,"status":status,"captured_hook_events":887704,
                        "candidate_rules":["FORGED_ANALYSIS_RULE"],"coverage":{"forged":"FORGED_ANALYSIS_COVERAGE"}})
                } else {
                    json!({"collector":collector,"status":status})
                }.to_string(),
            );
        }
        fixture.write(
            "sweep-results/000-0/measurements/turn-measurements.json",
            json!({
                "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":1,"end_ns":20}],
                "collectors":{
                    "apparmor":{"status":"partial","observations":[
                        {"turn":1,"metric":"stale_apparmor_metric","value":456,"unit":"count"}],
                        "events":[{"name":"STALE_APPARMOR_EVENT"}]},
                    "landlock":{"status":"observed","observations":[
                        {"turn":1,"metric":"stale_landlock_metric","value":789,"unit":"count"}],
                        "events":[{"name":"STALE_LANDLOCK_EVENT"}]}
                }
            })
            .to_string(),
        );
        run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let report_dir = fixture.0.join("results/sweep-comparison");
        for name in ["agent-turn-report.html", "landlock-analysis-report.html"] {
            let html = fs::read_to_string(report_dir.join(name)).unwrap();
            for stale in [
                "stale_apparmor_metric",
                "stale_landlock_metric",
                "STALE_APPARMOR_EVENT",
                "STALE_LANDLOCK_EVENT",
            ] {
                assert!(
                    !html.contains(stale),
                    "{name} contains stale evidence {stale}"
                );
            }
            assert!(!html.contains("887704"));
            assert!(!html.contains("FORGED_ANALYSIS_RULE"));
            assert!(!html.contains("FORGED_ANALYSIS_COVERAGE"));
        }
        assert!(!report_dir.join("agent-turn-0.svg").exists());
        let summary: serde_json::Value =
            serde_json::from_slice(&fs::read(report_dir.join("comparison.json")).unwrap()).unwrap();
        assert_eq!(
            summary["benchmarks"][0]["landlock_effective_qualification"]["status"],
            status
        );
        assert_eq!(
            summary["benchmarks"][0]["apparmor_effective_qualification"]["status"],
            status
        );
    }
}

#[test]
fn turn_graph_excludes_failed_collector_attempts() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    for (index, status, value) in [(0, "failed", 12345), (1, "completed", 7)] {
        fixture.security_clock_witness(index);
        fixture.write(
            &format!("sweep-results/{index:03}-{index}/measurements/apparmor.json"),
            json!({"collector":"apparmor","status":status}).to_string(),
        );
        fixture.write(&format!("sweep-results/{index:03}-{index}/measurements/turn-measurements.json"), json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "phase_enrichment_applies_to":[],
            "collectors":{"apparmor":{"status":"observed","source_evidence":{"scope":"agent"},"observations":[
                {"turn":1,"metric":"test_events","value":value,"unit":"count","semantics":"delta"}]}}
        }).to_string());
    }
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report_dir = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(report_dir.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("stale data is not displayed"));
    assert!(!html.contains("12345"));
    assert!(!html.contains("test_events"));
    assert!(!report_dir.join("agent-turn-0.svg").exists());
}

#[test]
fn legacy_landlock_report_unions_unavailable_hooks_with_coverage_receipt() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({"collector":"landlock","status":"completed"}).to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/landlock-analysis.json",
        json!({
            "collector":"landlock","status":"observed-complete",
            "coverage":{"status":"observed-partial","complete_for_available_surface":true,
                "hooks":[{"hook":"file_open","state":"attached"},
                         {"hook":"socket_bind<script>","state":"unsupported"},
                         {"hook":"socket_connect","state":"unsupported"},
                         {"hook":"reviewed_only","state":"unqualified"}],
                "receipt":{"hooks":[{"hook":"socket_connect","state":"unsupported"},
                                    {"hook":"file_ioctl","state":"attach-failed"}]}},
            "captured_hook_events":0,"candidate_interface_events":[],
            "unavailable_hooks":["socket_connect","legacy_hook"]
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("Effective coverage status:</strong> unavailable"));
    assert!(html.contains("Unavailable hooks on this kernel:</strong> file_ioctl, legacy_hook, socket_bind&lt;script&gt;, socket_connect"));
    assert!(!html.contains("Unavailable hooks on this kernel:</strong> file_open"));
    assert!(!html.contains("socket_bind<script>"));
}

#[test]
fn landlock_report_uses_current_typed_turn_events_when_raw_receipt_is_summary_only() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/landlock.json",
        json!({
            "schema_version": 1,
            "collector": "landlock",
            "status": "completed",
            "metrics": {"landlock.captured_events": 3.0}
        })
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version": 1, "status": "observed", "turn_end_events": 1, "total_turns": 1,
            "landlock_turn_attribution":"raw-logical-v1","phase_enrichment_applies_to":[],
            "clock_domain":"test-clock",
            "turns": [{"index": 1, "start_ns": 1, "end_ns": 20}],
            "collectors": {"landlock": {
                "status": "partial",
                "source_evidence": {"events_observed": 2, "scope": "verified agent process tree", "clock_domain":"test-clock"},
                "events": [{
                    "id": 7, "turn": 1, "name": "path_mkdir", "start_ns": 10, "end_ns": 12,
                    "fields": {
                        "interfaces": ["landlock_access_fs_make_dir"],
                        "subsystem": "filesystem",
                        "object": {"kind": "filesystem"},
                        "actor": {"pid": 11},
                        "source_context": {"kind": "admitted-agent-tree"},
                        "observed_result": 0
                    }
                }],
                "unattributed_events": [{
                    "id":8,"name":"socket_bind","start_ns":19,"end_ns":21,
                    "reason":"outside-completed-turn","adjacent_turns":[1],
                    "fields":{"interfaces":["landlock_access_net_bind_tcp"],"actor":{"pid":11}}
                }]
            }}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("Captured hook events: 3. Candidate interface events: 1."));
    assert!(html.contains("path_mkdir"));
    assert!(html.contains("landlock_access_fs_make_dir"));
    assert!(html.contains("shutdown callback quiescence is unproven"));
    assert!(!html.contains("verified partial bounded CO-RE evidence"));
    assert!(html.contains("Landlock event-level turn evidence"));
    assert!(html.contains("<td>7</td><td>1</td><td>whole-interval-time-window</td>"));
    assert!(
        html.contains(
            "<td>8</td><td>Unavailable</td><td>crosses-turn-boundary (legacy receipt)</td>"
        )
    );
    assert!(html.contains("landlock_access_net_bind_tcp"));
}

#[test]
fn apparmor_evidence_extends_existing_report_with_escaped_turn_details() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/apparmor.json",
        json!({"collector":"apparmor","status":"completed","metrics":{"apparmor.hook_events":4}})
            .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/apparmor-analysis.json",
        json!({
            "status":"partial<script>",
            "coverage":{"status":"partial","reason":"hook <gap>"},
            "captured_hook_events":4,
            "candidate_rules":[{"profile":"agent<one>","rule":"/tmp/* r,"}]
        })
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/operation-events.json",
        json!({"status":"observed","semantic_operations":[
            {"id":"turn-1-tool-1","turn":1,"kind":"filesystem.read","source":"pi-extension-turn-end-v1"},
            {"id":"turn-2-tool-1","turn":2,"kind":"filesystem.write","source":"pi-extension-turn-end-v1"}
        ]})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/agent-turns.json",
        json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":1,"end_ns":20},{"index":2,"start_ns":20,"end_ns":40}],
            "kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,
            "kernel_monotonic_offset_nanos":0})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":1,"end_ns":20},{"index":2,"start_ns":20,"end_ns":40}],
            "phase_enrichment_applies_to":[],
            "collectors":{"apparmor":{"status":"partial","events":[
                {"turn":1,"fields":{"hook":"file_open<script>","operation":"open","class":"file",
                    "requested_mask":"r","object":{"path":"/tmp/<private>"},"actor":{"pid":11},
                    "profile":"agent<one>","rule_candidate":"/tmp/* r,<script>"}},
                {"turn":1,"hook":"path_mkdir","operation":"mkdir","class":"file",
                    "requested_mask":"w","object":"/tmp/new","actor":"pid 11",
                    "profile":"agent","rule_candidate":"/tmp/* w,"}
            ],"unattributed_events":[{"id":3,"name":"file_open","start_ns":19,
                "end_ns":21,"reason":"crosses-turn-boundary","adjacent_turns":[1,2],
                "fields":{"hook":"file_open<boundary>"}}]}}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    assert!(html.contains("AppArmor observations"));
    assert!(html.contains(
        "Captured hook events: Unavailable. Candidate rules: Unavailable. Inline audit sample events in recorded turn windows: Unavailable."
    ));
    assert!(html.contains("This is not the full-stream count"));
    assert!(!html.contains("hook &lt;gap&gt;"));
    assert!(!html.contains("agent&lt;one&gt;"));
    assert!(!html.contains("file_open&lt;script&gt;"));
    assert!(!html.contains("file_open&lt;boundary&gt;"));
    assert!(!html.contains("/tmp/&lt;private&gt;"));
    assert!(html.contains("<code>filesystem.read</code>"));
    assert!(html.contains("<code>filesystem.write</code>"));
    assert!(html.contains("<td>2</td><td><code>filesystem.write</code></td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td>"));
    assert!(!html.contains("<script>"));
    let summary: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        summary["landlock_analysis_report"],
        "landlock-analysis-report.html"
    );
    let turns = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(turns.contains("href=\"landlock-analysis-report.html\""));
    assert!(turns.contains("stale data is not displayed"));
}

#[test]
fn reserved_apparmor_verification_artifact_never_contributes_to_report() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let directory = "sweep-results/000-0/measurements";
    let reserved = format!("{directory}/apparmor-complete-event-details.json");
    fixture.write(
        &reserved,
        json!({
            "clock_verified":true,
            "metrics":{"forged_scalar":887711},
            "series":{"ordinary.forged_series":[887712,887713]}
        })
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/legitimate.json"),
        json!({
            "metrics":{"real_scalar":17},"series":{"ordinary.real_series":[2,3]}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let output = fixture.0.join("results/sweep-comparison");
    let summary: Value =
        serde_json::from_slice(&fs::read(output.join("comparison.json")).unwrap()).unwrap();
    let row = &summary["benchmarks"][0];
    assert_eq!(row["metrics"]["legitimate.real_scalar"], 17.0);
    assert_eq!(row["series"]["ordinary.real_series"], json!([2.0, 3.0]));
    assert!(
        row["metrics"]
            .get("apparmor-complete-event-details.forged_scalar")
            .is_none()
    );
    assert!(row["series"].get("ordinary.forged_series").is_none());
    assert!(!summary.to_string().contains("887711"));
    assert!(!summary.to_string().contains("887712"));
    assert!(output.join("series-ordinary.real_series.svg").exists());
    assert!(!output.join("series-ordinary.forged_series.svg").exists());
    let report = fs::read_to_string(output.join("report.html")).unwrap();
    assert!(!report.contains("ordinary.forged_series"));
    assert!(!report.contains("forged_scalar"));

    fixture.write(&reserved, b"not valid JSON");
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
}

#[test]
fn apparmor_turn_counts_require_raw_details_without_operation_provenance() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let directory = "sweep-results/000-0/measurements";
    let frame = |kind: u16, sequence: u64, body: &[u8]| {
        let mut bytes = vec![0; 32 + body.len()];
        bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
        bytes[4..6].copy_from_slice(&4u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
        bytes[32..].copy_from_slice(body);
        bytes
    };
    let mut capture = frame(1, 1, &[]);
    for id in 0..82u16 {
        let mut receipt = [0; 8];
        receipt[..2].copy_from_slice(&id.to_le_bytes());
        receipt[2] = 1;
        capture.extend(frame(4, u64::from(id) + 2, &receipt));
    }
    let mut event = [0u8; 80];
    event[..2].copy_from_slice(&1u16.to_le_bytes());
    event[4..8].copy_from_slice(&12u32.to_le_bytes());
    event[8..12].copy_from_slice(&12u32.to_le_bytes());
    event[16..24].copy_from_slice(&1u64.to_le_bytes());
    event[24..32].copy_from_slice(&10u64.to_le_bytes());
    event[32..40].copy_from_slice(&11u64.to_le_bytes());
    capture.extend(frame(2, 84, &event));
    capture.extend(frame(3, 85, &[0; 48]));
    fixture.write(&format!("{directory}/apparmor.stdout"), capture);
    let inventory: Value = serde_json::from_str(include_str!(
        "../../src/collectors/adapters/apparmor/inventory.json"
    ))
    .unwrap();
    let hook = inventory["hooks"][0]["hook"].as_str().unwrap();
    let clock = "a".repeat(64);
    let boot = "b".repeat(64);
    let witness = json!({"boot_domain":boot,"offset_seconds":0,"offset_nanos":0});
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock,
            "kernel_monotonic_boot_domain":boot,"kernel_monotonic_offset_seconds":0,
            "kernel_monotonic_offset_nanos":0,"completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        })
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/execution-window.json"),
        json!({"phase_clock_begin":witness,"phase_clock_end":witness}).to_string(),
    );
    let mut turns = json!({"schema_version":1,"status":"observed","clock_domain":clock,
    "turn_end_events":1,"total_turns":1,"phase_enrichment_applies_to":[],
    "turns":[{"index":1,"start_ns":1,"end_ns":20}],"collectors":{"apparmor":{
        "status":"partial","source_evidence":{"clock_domain":clock},
        "observations":[{"turn":1,"metric":format!("apparmor.hook.{hook}"),"start_ns":1,
            "end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}],
        "events":[],"unattributed_events":[]
    }}});
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    let page = json!({"schema_version":1,"events":[{
        "id":84,"hook_id":1,"hook":hook,"actor":{"pid":12,"tid":12,"start_ticks":1},
        "entry_kernel_ns":10,"exit_kernel_ns":11,"normalized_interval_ns":[10,11],
        "turn":1,"attribution":"whole-interval-time-window","adjacent_turns":[1],"causal_ownership":"unknown",
        "wire_operation":0,"flags":0,"observed_result":0,"audit_type_and_class":null,
        "requested_and_denied_masks":null,"operation_hash":null,"name_hash":null,
        "audit_operation":null,"audit_object":null,"subject_profile":null,"subject_namespace":null,
        "configured_profile_mode":null,"rule_candidate":null
    }]});
    let text = serde_json::to_string_pretty(&page).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(text.as_bytes()))
    };
    fixture.write(
        &format!("{directory}/apparmor-event-details/page-00001.json"),
        &text,
    );
    let mut analysis = json!({"status":"attached-symbol-observations","captured_hook_events":1,
        "coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null,
            "profile_scope":"FORGED_EXISTING_COVERAGE","extra_claim":"FORGED_ADDED_COVERAGE"},
        "complete_event_details":{"schema_version":1,"lineage_receipt_required":1,
            "status":"complete-captured-events","directory":"apparmor-event-details",
            "events":1,"detail_bytes":text.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":digest}],
            "attribution":{"inside":1,"crossing":0,"outside":0,"clock_unavailable":0}}
    });
    fixture.write(
        &format!("{directory}/apparmor.json"),
        json!({"collector":"apparmor",
        "status":"completed","metrics":{"apparmor.hook_events":1,"forged_metric":987660},
        "series":{"apparmor.fixture_series":[987661],"unrelated-name":[987662]}})
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/custom.json"),
        json!({"series":{
        "apparmor.injected":[987663],"apparmor":[987664],"unrelated.series":[3]}})
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/apparmor-analysis.json"),
        analysis.to_string(),
    );
    fixture.write(
        &format!("{directory}/operation-events.json"),
        json!({"status":"unavailable"}).to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    for changed in [
        Value::Null,
        json!([]),
        json!([{"index":1,"start_ns":2,"end_ns":20}]),
        json!([{"index":1,"start_ns":1,"end_ns":21}]),
        json!([{"index":2,"start_ns":1,"end_ns":20}]),
        json!([{"index":1,"start_ns":1,"end_ns":20}, {"index":1,"start_ns":1,"end_ns":20}]),
    ] {
        let mut altered = turns.clone();
        if changed.is_null() {
            altered.as_object_mut().unwrap().remove("turns");
        } else {
            altered["turns"] = changed;
        }
        fixture.write(
            &format!("{directory}/turn-measurements.json"),
            altered.to_string(),
        );
        let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
        assert!(
            error.to_string().contains("AppArmor turn windows differ"),
            "{error}"
        );
    }
    let mut altered = turns.clone();
    altered["turn_end_events"] = json!(99);
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        altered.to_string(),
    );
    assert!(
        run(manifest.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string()
            .contains("AppArmor turn end count differs")
    );
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report = fixture
        .0
        .join("results/sweep-comparison/agent-turn-report.html");
    assert!(
        fs::read_to_string(&report)
            .unwrap()
            .contains("recorded turn_end events (unverified)")
    );
    let mut unavailable = turns.clone();
    unavailable["collectors"]["apparmor"]["status"] = json!("unavailable");
    unavailable["turn_end_events"] = json!(99);
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        unavailable.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert!(
        fs::read_to_string(&report)
            .unwrap()
            .contains("recorded turn_end events (unverified): 99")
    );
    unavailable
        .as_object_mut()
        .unwrap()
        .remove("turn_end_events");
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        unavailable.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert!(
        fs::read_to_string(&report)
            .unwrap()
            .contains("recorded turn_end events (unverified): unavailable")
    );
    unavailable["turn_end_events"] = json!("<script>forged_count()</script>");
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        unavailable.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("recorded turn_end events (unverified): unavailable"));
    assert!(!html.contains("<script>forged_count()</script>"));
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    let stage = fixture.0.join("apparmor-snapshot-render");
    fs::create_dir(&stage).unwrap();
    let measurement_dir = fixture.0.join(directory);
    let agent_snapshot = fs::read(measurement_dir.join("agent-turns.json")).unwrap();
    let execution_snapshot = fs::read(measurement_dir.join("execution-window.json")).unwrap();
    super::test_render_report_after_replacement(&manifest, &stage, || {
        fs::write(measurement_dir.join("agent-turns.json"), b"{}").unwrap();
        fs::write(measurement_dir.join("execution-window.json"), b"{}").unwrap();
    })
    .unwrap();
    let attribution: Value = serde_json::from_slice(
        &fs::read(stage.join("apparmor-details-0-attribution.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(attribution["context_available"], true);
    assert_eq!(attribution["events"], 1);
    assert_eq!(attribution["phases"]["turn"], 1);
    assert!(
        fs::read_to_string(stage.join("apparmor-details-0-0.html"))
            .unwrap()
            .contains("data-phase-turns=\"1\"")
    );
    fs::write(measurement_dir.join("agent-turns.json"), agent_snapshot).unwrap();
    fs::write(
        measurement_dir.join("execution-window.json"),
        execution_snapshot,
    )
    .unwrap();
    let coverage_report = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(coverage_report.contains("AppArmor coverage: recorded, not independently verified"));
    assert!(coverage_report.contains("FORGED_EXISTING_COVERAGE"));
    assert!(coverage_report.contains("FORGED_ADDED_COVERAGE"));
    let baseline: Value = serde_json::from_slice(
        &fs::read(fixture.0.join("results/sweep-comparison/comparison.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        baseline["benchmarks"][0]["metrics"]["apparmor.apparmor\\.hook_events"],
        1.0
    );
    assert_eq!(
        baseline["benchmarks"][0]["series"]["unrelated.series"],
        json!([3.0])
    );
    assert!(
        baseline["benchmarks"][0]["series"]
            .get("apparmor.fixture_series")
            .is_none()
    );
    assert!(
        baseline["benchmarks"][0]["series"]
            .get("unrelated-name")
            .is_none()
    );
    assert!(
        baseline["benchmarks"][0]["series"]
            .get("apparmor.injected")
            .is_none()
    );
    assert!(
        baseline["benchmarks"][0]["series"]
            .get("apparmor")
            .is_none()
    );
    assert!(
        baseline["benchmarks"][0]["metrics"]
            .get("apparmor.forged_metric")
            .is_none()
    );
    let mut forged_turns = turns.clone();
    forged_turns["collectors"]["apparmor"]["source_evidence"]["scope"] = json!("FORGED_TURN_SCOPE");
    forged_turns["collectors"]["apparmor"]["source_evidence"]["source"] =
        json!("FORGED_TURN_SOURCE");
    forged_turns["collectors"]["apparmor"]["source_evidence"]["events_observed"] = json!(999998);
    forged_turns["collectors"]["apparmor"]["coverage"] =
        json!({"reason":"FORGED_TURN_COVERAGE","accepted_intervals":999999});
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        forged_turns.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let turn_report = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    let security_report = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    let chart = fs::read_to_string(root.join("agent-turn-0.svg")).unwrap();
    for text in [&turn_report, &security_report, &chart] {
        assert!(!text.contains("FORGED_TURN_SCOPE"));
        assert!(!text.contains("FORGED_TURN_SOURCE"));
        assert!(!text.contains("FORGED_TURN_COVERAGE"));
        assert!(!text.contains("999998"));
        assert!(!text.contains("999999"));
    }
    assert!(
        turn_report
            .contains("Source and coverage: {&quot;coverage&quot;:null,&quot;source&quot;:null}")
    );
    assert!(turn_report.contains("Scope: unknown."));
    assert!(chart.contains("apparmor.hook."));
    fixture.write(&format!("{directory}/operation-events.json"), json!({"status":"observed",
        "observed_source_version":1,"observed_collector_order":["apparmor"],"observed_operations":[]}).to_string());
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    fixture.write(
        &format!("{directory}/operation-events.json"),
        json!({"status":"unavailable"}).to_string(),
    );
    fixture.write(
        &format!("{directory}/apparmor.json"),
        json!({"collector":"apparmor",
        "status":"completed","metrics":{"apparmor.hook_events":987659}})
        .to_string(),
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor hook event scalar differs from retained raw capture")
    );
    fixture.write(
        &format!("{directory}/apparmor.json"),
        json!({"collector":"apparmor",
        "status":"completed","metrics":{"apparmor.hook_events":"forged"}})
        .to_string(),
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor hook event scalar differs from retained raw capture")
    );
    fixture.write(
        &format!("{directory}/apparmor.json"),
        json!({"collector":"apparmor",
        "status":"completed","metrics":{"apparmor.hook_events":1}})
        .to_string(),
    );
    analysis
        .as_object_mut()
        .unwrap()
        .remove("complete_event_details");
    analysis["captured_hook_events"] = json!(987655);
    analysis["candidate_rules"] = json!(["/tampered/standalone rw,"]);
    analysis["coverage"]["injected_coverage"] = json!(987656);
    turns["collectors"]["apparmor"]["observations"][0]["value"] = json!(987654);
    fixture.write(
        &format!("{directory}/apparmor-analysis.json"),
        analysis.to_string(),
    );
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor analysis requires retained raw verification")
    );
    fixture.write(
        &format!("{directory}/apparmor-complete-event-details.json"),
        json!({
            "manifest":{"pages":[]},"clock_verified":true
        })
        .to_string(),
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor analysis requires retained raw verification")
    );

    for collector in [
        None,
        Some(json!({})),
        Some(json!({"status":"unavailable",
        "observations":[],"events":[],"unattributed_events":[]})),
    ] {
        let mut altered = turns.clone();
        if let Some(collector) = collector {
            altered["collectors"]["apparmor"] = collector;
        } else {
            altered["collectors"]
                .as_object_mut()
                .unwrap()
                .remove("apparmor");
        }
        fixture.write(
            &format!("{directory}/turn-measurements.json"),
            altered.to_string(),
        );
        let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("AppArmor analysis requires retained raw verification")
        );
    }
    fs::remove_file(
        fixture
            .0
            .join(format!("{directory}/turn-measurements.json")),
    )
    .unwrap();
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor analysis requires retained raw verification")
    );

    analysis["coverage"] = json!({"injected_coverage":987656});
    fixture.write(
        &format!("{directory}/apparmor-analysis.json"),
        analysis.to_string(),
    );
    fixture.write(
        &format!("{directory}/apparmor.json"),
        json!({"collector":"apparmor",
        "status":"completed","metrics":{"apparmor.hook_events":987657},
        "series":{"apparmor.fixture_series":[987658]}})
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let report = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    let security_report = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
    assert!(report.contains("stale data is not displayed"));
    assert!(!report.contains("987654"));
    assert!(!security_report.contains("987654"));
    assert!(!security_report.contains("987655"));
    assert!(!security_report.contains("987656"));
    assert!(!security_report.contains("/tampered/standalone"));
    assert!(security_report.contains("Status:</strong> unavailable"));
    assert!(!root.join("agent-turn-0.svg").exists());
    let summary: Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        summary["benchmarks"][0]["apparmor_effective_qualification"]["status"],
        "unavailable"
    );
    assert!(
        summary["benchmarks"][0]["metrics"]
            .get("apparmor.apparmor\\.hook_events")
            .is_none()
    );
    assert!(
        summary["benchmarks"][0]["series"]
            .get("apparmor.fixture_series")
            .is_none()
    );
    assert!(!summary.to_string().contains("987657"));
    assert!(!summary.to_string().contains("987658"));
}

#[test]
fn provenance_cannot_hide_a_selected_empty_apparmor_sample_by_removing_details() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let directory = "sweep-results/000-0/measurements";
    let mut turns = json!({
        "status":"observed", "collectors":{"apparmor":{
            "status":"partial", "source_evidence":{"events_observed":1,"clock_domain":"a".repeat(64)},
            "events":[], "unattributed_events":[]
        }}
    });
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    fixture.write(
        &format!("{directory}/operation-events.json"),
        json!({
            "status":"observed", "observed_source_version":1,
            "observed_collector_order":["apparmor"], "observed_operations":[]
        })
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/apparmor-analysis.json"),
        json!({
            "status":"attached-symbol-observations", "captured_hook_events":1
        })
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        json!({
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0
        })
        .to_string(),
    );
    let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
    fixture.write(
        &format!("{directory}/execution-window.json"),
        json!({"phase_clock_begin":witness,"phase_clock_end":witness}).to_string(),
    );
    fixture.write(
        &format!("{directory}/apparmor.stdout"),
        b"raw audit capture",
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(error.to_string().contains("retained source count differs"));

    // Removing only the source count must not hide a retained raw capture.
    turns["collectors"]["apparmor"]["source_evidence"]["events_observed"] = json!(null);
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("require retained raw verification")
    );

    // A genuinely disabled collector with no retained capture remains usable.
    fs::remove_file(fixture.0.join(format!("{directory}/apparmor.stdout"))).unwrap();
    fs::remove_file(
        fixture
            .0
            .join(format!("{directory}/apparmor-analysis.json")),
    )
    .unwrap();
    turns["collectors"]["apparmor"]["status"] = json!("unavailable");
    turns["collectors"]["apparmor"]["source_evidence"]["clock_domain"] = json!(null);
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        turns.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
}

#[test]
fn unavailable_collector_raw_captures_do_not_block_reports_or_claim_events() {
    for (name, raw_name) in [
        ("apparmor", "apparmor.stdout"),
        ("landlock", "landlock.stdout"),
        (
            "landlock-filesystem-diagnostic",
            "landlock-filesystem-diagnostic.stdout",
        ),
    ] {
        for mode in ["failed", "no-clock", "no-witness"] {
            let fixture = Fixture::new();
            let manifest = fixture.seed("", 1);
            let directory = "sweep-results/000-0/measurements";
            let mut turns = json!({"status":"observed","collectors":{}});
            turns["collectors"][name] = json!({"status":"unavailable",
                "source_evidence":{"events_observed":0,"clock_domain":if mode == "no-clock" {Value::Null} else {json!("a".repeat(64))}},
                "events":[],"unattributed_events":[]});
            fixture.write(
                &format!("{directory}/turn-measurements.json"),
                turns.to_string(),
            );
            fixture.write(
                &format!("{directory}/operation-events.json"),
                json!({"status":"partial","observed_source_version":1,
                    "observed_collector_order":[name],"observed_operations":[]})
                .to_string(),
            );
            fixture.write(&format!("{directory}/{raw_name}"), b"incomplete capture");
            if mode == "failed" {
                fixture.write(
                    &format!("{directory}/{name}-analysis.json"),
                    json!({"status":"unavailable"}).to_string(),
                );
            }
            run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();

            turns["collectors"][name]["source_evidence"]["events_observed"] = json!(1);
            fixture.write(
                &format!("{directory}/turn-measurements.json"),
                turns.to_string(),
            );
            assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
        }
    }
}

#[test]
fn apparmor_complete_pages_are_rendered_and_missing_pages_are_rejected() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 32 + body.len()];
        bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
        bytes[4..6].copy_from_slice(&4u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
        bytes[32..].copy_from_slice(body);
        bytes
    }
    let mut capture = frame(1, 1, &[]);
    for id in 0..82u16 {
        let mut receipt = [0; 8];
        receipt[0..2].copy_from_slice(&id.to_le_bytes());
        receipt[2] = 1;
        capture.extend(frame(4, id as u64 + 2, &receipt));
    }
    let mut event = [0u8; 80];
    event[0..2].copy_from_slice(&1u16.to_le_bytes());
    event[4..8].copy_from_slice(&12u32.to_le_bytes());
    event[8..12].copy_from_slice(&12u32.to_le_bytes());
    event[16..24].copy_from_slice(&1u64.to_le_bytes());
    event[24..32].copy_from_slice(&10u64.to_le_bytes());
    event[32..40].copy_from_slice(&11u64.to_le_bytes());
    capture.extend(frame(2, 84, &event));
    capture.extend(frame(3, 85, &[0; 48]));
    let inventory = serde_json::from_str::<serde_json::Value>(include_str!(
        "../../src/collectors/adapters/apparmor/inventory.json"
    ))
    .unwrap();
    let hook = inventory["hooks"][0]["hook"].as_str().unwrap();
    let page = json!({"schema_version":1,"events":[{
        "id":84,"hook_id":1,"hook":hook,"actor":{"pid":12,"tid":12,"start_ticks":1},
        "entry_kernel_ns":10,"exit_kernel_ns":11,"normalized_interval_ns":null,"turn":null,
        "attribution":"turn-clock-unavailable","adjacent_turns":[],"causal_ownership":"unknown",
        "wire_operation":0,"flags":0,"observed_result":0,"audit_type_and_class":null,
        "requested_and_denied_masks":null,"operation_hash":null,"name_hash":null,
        "audit_operation":null,"audit_object":null,"subject_profile":null,"subject_namespace":null,
        "configured_profile_mode":null,"rule_candidate":null
    }]});
    let text = serde_json::to_string_pretty(&page).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(text.as_bytes()))
    };
    fixture.write(
        "sweep-results/000-0/measurements/apparmor-event-details/page-00001.json",
        text.clone(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/apparmor-analysis.json",
        json!({
            "status":"attached-symbol-observations","captured_hook_events":1,
            "complete_event_details":{"schema_version":1,"status":"complete-captured-events",
                "directory":"apparmor-event-details","events":1,"detail_bytes":text.len(),
            "pages":[{"file":"page-00001.json","count":1,"sha256":digest}],
                "attribution":{"inside":0,"crossing":0,"outside":0,"clock_unavailable":1}}
        })
        .to_string(),
    );
    let raw = fixture
        .0
        .join("sweep-results/000-0/measurements/apparmor.stdout");
    fs::write(&raw, capture).unwrap();
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("All 1 captured AppArmor events"));
    assert!(html.contains("turn attribution is unavailable"));
    let details = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/apparmor-details-0-0.html"),
    )
    .unwrap();
    assert!(details.contains("turn attribution is unavailable"));
    assert!(
        !details.contains("checked against the retained capture and raw lifecycle turn windows")
    );
    assert!(details.contains("independent-clock-unavailable"));
    assert!(details.contains("data-audit=\"false\""));
    assert!(details.contains("data-turns=\"\""));
    assert!(details.contains("id=\"audit-filter\""));
    assert!(details.contains("document.querySelectorAll('a.apparmor-navigation')"));
    assert!(details.contains("['turn', turn.value]"));
    assert!(details.contains("['audit', audit.checked ? '1' : '']"));
    assert!(details.contains("['unassigned', unassigned.checked ? '1' : '']"));
    assert!(details.contains("['window', view.value === 'raw' ? '' : view.value]"));
    assert!(details.contains("data-unassigned=\"true\""));
    let index = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/apparmor-details-0-index.html"),
    )
    .unwrap();
    assert!(index.contains("data-audit-count=\"0\""));
    assert!(index.contains("data-unassigned-count=\"1\""));
    assert!(index.contains("data-audit-turns=\"\""));
    assert!(index.contains("Filter by turn"));
    assert!(index.contains("new URLSearchParams(location.search)"));
    fixture.write(
        "sweep-results/000-0/measurements/agent-turns.json",
        json!({"kernel_monotonic_boot_domain":"b".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0})
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(report.contains("turn attribution is unavailable"));
    assert!(
        !report.contains("checked against the retained capture and raw lifecycle turn windows")
    );
    let index = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/apparmor-details-0-index.html"),
    )
    .unwrap();
    assert!(index.contains("turn attribution is unavailable"));
    assert!(!index.contains("checked against the retained capture and raw lifecycle turn windows"));
    let details = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/apparmor-details-0-0.html"),
    )
    .unwrap();
    assert!(details.contains("turn attribution is unavailable"));
    assert!(
        !details.contains("checked against the retained capture and raw lifecycle turn windows")
    );
    fs::remove_file(raw).unwrap();
    let error = run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AppArmor report validation failed")
    );
    fixture.write(
        "sweep-results/000-0/measurements/apparmor-event-details/page-00001.json",
        text.replace(hook, "file_fake"),
    );
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    fs::remove_file(
        fixture
            .0
            .join("sweep-results/000-0/measurements/apparmor-event-details/page-00001.json"),
    )
    .unwrap();
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
}

#[test]
fn typed_apparmor_without_standalone_keeps_missing_counts_unavailable() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.security_clock_witness(0);
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "collectors":{"apparmor":{"status":"partial","events":[
                {"turn":1,"hook":"file_open","rule_candidate":"/tmp/* r,"}
            ]}}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(!html.contains("/tmp/* r,"));
    assert!(!html.contains("Inline audit sample events in recorded turn windows: 1"));
    assert!(!html.contains("Inline audit sample events in recorded turn windows:"));
    assert!(html.contains("<h1>AppArmor interface usage</h1>"));
}

#[test]
fn unavailable_apparmor_turns_do_not_claim_zero_usage() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/operation-events.json",
        json!({"status":"observed","semantic_operations":[{"id":"turn-1-tool-1","turn":1,
            "kind":"filesystem.read","source":"pi-extension-turn-end-v1"}]})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/agent-turns.json",
        json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]})
        .to_string(),
    );
    fixture.write(
        "sweep-results/000-0/measurements/turn-measurements.json",
        json!({"schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "collectors":{"apparmor":{"status":"unavailable","events":[]}}})
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(
        fixture
            .0
            .join("results/sweep-comparison/landlock-analysis-report.html"),
    )
    .unwrap();
    assert!(html.contains("<td>1</td><td><code>filesystem.read</code></td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td><td>Unavailable</td>"));
}

#[test]
fn report_rejects_malformed_persisted_native_replay_identity() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let attempt = "asb-00000000000000010000000000000002";
    fixture.native_replay_run(attempt);
    let directory = "sweep-results/000-0/measurements";
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200,"tool_calls":1}]})
        .to_string(),
    );
    let operations = json!({"schema_version":1,"status":"partial","semantic_validation_version":1,
        "native_replay_controller_attempt_v1":{"schema_version":1,"attempt_id":attempt},
        "semantic_operations":[
            {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"filesystem.read","source":"pi-extension-turn-end-v1"}
        ],
        "native_replay_observation":{"schema_version":1,"agent":"pi","completed_exchanges":1,
            "overflow":false,"assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1}],
            "unassigned_count":0}});
    let path = format!("{directory}/operation-events.json");
    fixture.write(&path, operations.to_string());
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();

    for (field, value) in [
        ("ordinal", json!(1)),
        ("semantic_operation", json!("missing-operation")),
        ("turn", json!(2)),
    ] {
        let mut tampered = operations.clone();
        tampered["native_replay_observation"]["assigned"][0][field] = value;
        fixture.write(&path, tampered.to_string());
        assert!(
            run(manifest.to_str().unwrap(), &mut Vec::new()).is_err(),
            "accepted altered {field}"
        );
    }
    let mut tampered = operations.clone();
    tampered["native_replay_observation"]["agent"] = json!("opencode");
    fixture.write(&path, tampered.to_string());
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    tampered = operations;
    tampered["native_replay_observation"]["digest"] = json!("private");
    fixture.write(&path, tampered.to_string());
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
}

#[test]
fn report_consumes_validated_paged_native_replay_identity_without_exposing_pages() {
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let attempt = "asb-00000000000000010000000000000002";
    fixture.native_replay_run(attempt);
    let directory = "sweep-results/000-0/measurements";
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200,"tool_calls":1}]
        })
        .to_string(),
    );
    fixture.write(
        &format!("{directory}/turn-measurements.json"),
        json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}],
            "collectors":{"apparmor":{"status":"unavailable","events":[]}}
        })
        .to_string(),
    );
    let page = serde_json::to_vec(&json!({"schema_version":1,"index":0,"assigned":[{
        "ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1
    }]}))
    .unwrap();
    let page_directory = "native-replay-identity-pages-1234";
    let page_path = fixture.write(
        &format!("{directory}/{page_directory}/page-00001.json"),
        &page,
    );
    #[cfg(unix)]
    {
        std::fs::hard_link(
            &page_path,
            fixture.0.join(format!("{directory}/hard-alias.json")),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            &page_path,
            fixture.0.join(format!("{directory}/sym-alias.json")),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            page_path.parent().unwrap(),
            fixture.0.join(format!("{directory}/dir-alias")),
        )
        .unwrap();
    }
    let operations = json!({"schema_version":1,"status":"partial","semantic_validation_version":1,
        "native_replay_controller_attempt_v1":{"schema_version":1,"attempt_id":attempt},
        "semantic_operations":[
            {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"filesystem.read","source":"pi-extension-turn-end-v1"}
        ],
        "native_replay_observation_pages":{"schema_version":1,"directory":page_directory,"agent":"pi",
            "completed_exchanges":1,"overflow":false,"unassigned_count":0,"assigned_count":1,
            "detail_bytes":page.len(),"pages":[{"file":"page-00001.json","count":1,
                "sha256":format!("{:x}", Sha256::digest(&page))}]}});
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(report.join("landlock-analysis-report.html")).unwrap();
    assert!(html.contains("Native replay call identity correspondences: 1 linked"));
    assert!(html.contains("Correspondence is not causal attribution"));
    assert!(html.contains("original keyed match cannot be reauthenticated"));
    assert!(html.contains("<td>1</td><td><code>agent.turn</code>"));
    assert!(html.contains("<td>Unavailable</td><td>1</td>"));
    assert!(!html.contains("turn-1-tool-1"));
    let main = fs::read_to_string(report.join("report.html")).unwrap();
    assert!(!main.contains(page_directory));
    assert!(!main.contains("hard-alias.json"));
    assert!(!main.contains("sym-alias.json"));
    assert!(!main.contains("dir-alias"));
    let comparison = fs::read_to_string(report.join("comparison.json")).unwrap();
    assert!(!comparison.contains(page_directory));
    assert!(!comparison.contains("hard-alias.json"));
    assert!(!comparison.contains("sym-alias.json"));
    assert!(!comparison.contains("dir-alias"));
    #[cfg(unix)]
    for alias in ["hard-alias.json", "sym-alias.json", "dir-alias"] {
        fs::remove_file(fixture.0.join(format!("{directory}/{alias}"))).unwrap();
    }
    let mut legacy = operations.clone();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("native_replay_controller_attempt_v1");
    fixture.write(
        &format!("{directory}/operation-events.json"),
        legacy.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(report.join("landlock-analysis-report.html")).unwrap();
    assert!(!html.contains("Native replay call identity correspondences: 1 linked"));
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    fs::write(&page_path, b"corrupt").unwrap();
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    fixture.native_replay_run("asb-00000000000000010000000000000003");
    let mut stale = operations.clone();
    stale["native_replay_snapshot_sequences_v1"] = json!({"invalid":"stale"});
    fixture.write(
        &format!("{directory}/operation-events.json"),
        stale.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(report.join("landlock-analysis-report.html")).unwrap();
    assert!(!html.contains("Native replay call identity correspondences: 1 linked"));
    fs::remove_file(&page_path).unwrap();
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    fixture.native_replay_run(attempt);
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    fixture.write(
        &format!("{directory}/operation-events.json"),
        legacy.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
}

#[test]
fn report_accepts_historical_large_tool_count_but_rejects_versioned_or_invalid() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let directory = "sweep-results/000-0/measurements";
    let mut boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
        "completed":true,"turn_end_events":1,"total_turns":1,
        "turns":[{"index":1,"start_ns":1,"end_ns":20,"tool_calls":70}]});
    let mut operations = json!({"status":"observed","semantic_operations":[
        {"id":"historical-tool","turn":1,"kind":"filesystem.read","source":"legacy"}
    ]});
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        boundaries.to_string(),
    );
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert!(
        fixture
            .0
            .join("results/sweep-comparison/report.html")
            .is_file()
    );
    operations["semantic_validation_version"] = json!(1);
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
    operations
        .as_object_mut()
        .unwrap()
        .remove("semantic_validation_version");
    fixture.write(
        &format!("{directory}/operation-events.json"),
        operations.to_string(),
    );
    boundaries["turns"][0]["end_ns"] = json!(1);
    fixture.write(
        &format!("{directory}/agent-turns.json"),
        boundaries.to_string(),
    );
    assert!(run(manifest.to_str().unwrap(), &mut Vec::new()).is_err());
}

#[test]
fn turn_report_uses_gauge_maximum_and_keeps_scope_units_and_semantics_separate() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    for index in 0..2 {
        fixture.write(&format!("sweep-results/{index:03}-{index}/measurements/turn-measurements.json"),json!({
            "schema_version":1,"status":"observed","turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":1,"end_ns":20}],
            "collectors":{"kernel-pressure":{"status":"partial","source_evidence":{"scope":if index==0 {"agent-process-tree"}else{"owned-container-execution"}},"observations":[
                {"turn":1,"metric":"memory.current_bytes","value":100,"unit":"bytes","semantics":"gauge"},
                {"turn":1,"metric":"memory.current_bytes","value":200,"unit":"bytes","semantics":"gauge"},
                {"turn":1,"metric":"memory.current_bytes","value":3,"unit":"count","semantics":"delta"},
                {"turn":1,"metric":"memory.current_bytes","value":4,"unit":"count","semantics":"delta"}
            ]}}
        }).to_string());
    }
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
    assert!(html.contains("<td>1</td><td>200</td><td>2</td>"));
    assert!(html.contains("<td>1</td><td>7</td><td>2</td>"));
    assert!(!html.contains("<td>1</td><td>300"));
    assert!(html.contains("Scope: agent-process-tree"));
    assert!(html.contains("Scope: owned-container-execution"));
    assert_eq!(
        fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(
                |e| e.file_name().to_string_lossy().starts_with("agent-turn-")
                    && e.path().extension().is_some_and(|ext| ext == "svg")
            )
            .count(),
        4
    );
}

#[test]
fn scoped_pressure_produces_offline_analysis_and_timestamped_report_graphs() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/kernel-pressure.json", json!({
        "schema_version":1,"scope":"agent-process-tree","status":"completed",
        "metrics":{"memory.current_bytes":128,"io.read_bytes_per_s":64},
        "series":{"kernel-pressure.memory.current_bytes":[100,128],"kernel-pressure.cpu.some_stall_pct":[1,5]},
        "series_timestamps":{"kernel-pressure.memory.current_bytes":[0.1,0.3],"kernel-pressure.cpu.some_stall_pct":[0.1,0.3]}
    }).to_string());
    fixture.write(
        "sweep-results/000-0/measurements/kernel-pressure-summary.json",
        json!({
            "schema_version":1,"scope":"agent-process-tree","scope_source":"exclusive-owned-cgroup",
            "status":"completed","duration_us":300000,"unavailable":{},
            "observations":{"cpu.some_stall_pct":5,"memory.some_stall_pct":0,"io.some_stall_pct":2}
        })
        .to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let json: Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        json["benchmarks"][0]["metrics"]["analysis.pressure.cpu_some_pct"],
        5.0
    );
    let html = fs::read_to_string(root.join("report.html")).unwrap();
    assert!(html.contains("pressure.cpu_some_pct"));
    assert!(html.contains("data-chart-title=\"analysis.pressure.cpu_some_pct\""));
    assert!(html.contains("data-collector=\"Kernel pressure\""));
    assert!(html.contains("Measurement collection commands"));
    assert!(html.contains("read &lt;verified-cgroup&gt;/{cpu,memory,io}.pressure"));
    assert!(html.contains("not DRAM latency"));
    let svg =
        fs::read_to_string(root.join("series-kernel-pressure.memory.current_bytes.svg")).unwrap();
    assert!(svg.contains("bytes"));
    assert!(svg.contains("polyline"));
    assert_eq!(
        metric_unit("kernel-pressure.io.read_bytes_per_s"),
        "bytes/s"
    );
    assert_eq!(
        metric_unit("kernel-pressure.cpu.throttled_ms_per_s"),
        "ms/s"
    );
}

#[test]
fn scoped_spe_sampling_is_reported_separately_from_hardware_event_counts() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/arm-spe-plan.json", "{}");
    fixture.write("sweep-results/000-0/measurements/arm-spe.json",json!({"status":"completed","metrics":{"sampled_memory_count":100,"sampled_memory_latency_cycles_mean":20},"series":{"arm-spe.sampled_memory_latency_cycles_mean":[10,30]},"series_timestamps":{"arm-spe.sampled_memory_latency_cycles_mean":[1,3]}}).to_string());
    fixture.write("sweep-results/000-0/measurements/arm-spe-quality.json",json!({"schema_version":1,"scope":"agent-process-tree","status":"observed","raw_record_quality":{"aux_records":1},"sample_counts":{"memory":100,"l1d_miss":2},"memory_latency_known_samples":100,"memory_latency_weight_sum_cycles":"2000"}).to_string());
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let root = fixture.0.join("results/sweep-comparison");
    let json: Value =
        serde_json::from_slice(&fs::read(root.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        json["benchmarks"][0]["analysis"]["sampling"][0]["metrics"][0]["value"],
        20.0
    );
    assert_eq!(
        json["benchmarks"][0]["metrics"]["analysis.arm_spe.sampled_memory_latency_cycles_mean"],
        20.0
    );
    assert!(
        fs::read_to_string(root.join("report.html"))
            .unwrap()
            .contains("not cache accesses or retired instructions")
    );
    assert!(
        fs::read_to_string(root.join("series-arm-spe.sampled_memory_latency_cycles_mean.svg"))
            .unwrap()
            .contains("cycles")
    );
}

#[test]
fn compare_holds_sweep_ownership_before_reading_until_report_is_published() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        READ_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_, _| {
                opened_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }));
        });
        generate(manifest.to_str().unwrap(), &mut Vec::new())
    });
    opened_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    let competitor =
        crate::output_lock::OutputLock::acquire(&fixture.0.join(".sweep-asb-sweep.lock"), "busy");
    let blocked = competitor.is_err();
    drop(competitor);
    release_tx.send(()).unwrap();
    handle.join().unwrap().unwrap();
    assert!(
        blocked,
        "a new sweep was able to rotate inputs while compare was reading"
    );
}

#[test]
fn external_compare_cannot_read_a_sweep_owned_by_an_active_writer() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let owner = crate::sweep::lock::OutputLock::acquire(&fixture.0, "sweep").unwrap();
    let error = generate(manifest.to_str().unwrap(), &mut Vec::new())
        .unwrap_err()
        .to_string();
    assert!(error.contains("another sweep owns"));
    assert!(!fixture.0.join("results/sweep-comparison").exists());
    // The sweep's own finalization retains the same owner without re-locking.
    run_in_sweep(
        manifest.to_str().unwrap(),
        &fixture.0,
        Some(&fixture.0),
        &mut Vec::new(),
        &owner,
    )
    .unwrap();
    let mut quiet = Vec::new();
    run_links_in_sweep(
        manifest.to_str().unwrap(),
        &fixture.0,
        Some(&fixture.0),
        &mut quiet,
        &owner,
    )
    .unwrap();
    let quiet = String::from_utf8(quiet).unwrap();
    assert!(quiet.contains("Result report: "));
    assert!(!quiet.contains("Compared "));
    drop(owner);
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
}

#[test]
fn quiet_links_include_collector_defined_viewers() {
    let mut output = Vec::new();
    write_public_links(
        vec![("Other UI".into(), "https://example.invalid/viewer".into())],
        &mut output,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Other UI: https://example.invalid/viewer\n"
    );
}

#[test]
fn comparison_of_nested_campaign_uses_its_sweep_source_owner() {
    let fixture = Fixture::new();
    let campaign = fixture
        .0
        .join("sweep-results/000-one/campaigns/a/plan.json");
    fs::create_dir_all(campaign.parent().unwrap()).unwrap();
    let owner = crate::sweep::lock::OutputLock::acquire(&fixture.0, "sweep").unwrap();
    let error = crate::sweep::lock::OutputLock::for_comparison(&campaign)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("another sweep owns"));
    drop(owner);
    assert!(
        crate::sweep::lock::OutputLock::for_comparison(&campaign)
            .unwrap()
            .is_some()
    );
}

#[test]
fn comparison_of_nested_benchmark_toml_uses_its_sweep_source_owner() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let benchmark = fixture.0.join("sweep-results/000-0/benchmark.toml");
    fs::copy(fixture.0.join("0.toml"), &benchmark).unwrap();
    let owner = crate::sweep::lock::OutputLock::acquire(&fixture.0, "sweep").unwrap();
    let error = generate(benchmark.to_str().unwrap(), &mut Vec::new())
        .unwrap_err()
        .to_string();
    assert!(error.contains("another sweep owns"), "{error}");
    assert!(
        !fixture
            .0
            .join("sweep-results/000-0/.benchmark-asb-sweep.lock")
            .exists()
    );
    drop(owner);
    generate(benchmark.to_str().unwrap(), &mut Vec::new()).unwrap();
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
}

#[cfg(unix)]
#[test]
fn comparison_resolves_symlinked_nested_sources_before_selecting_ownership() {
    let fixture = Fixture::new();
    fixture.seed("", 1);
    let benchmark = fixture.0.join("sweep-results/000-0/benchmark.toml");
    fs::copy(fixture.0.join("0.toml"), &benchmark).unwrap();
    let alias_dir = fixture.0.join("alias");
    std::os::unix::fs::symlink("sweep-results/000-0", &alias_dir).unwrap();
    let alias_file = fixture.0.join("other-benchmark.toml");
    std::os::unix::fs::symlink(&benchmark, &alias_file).unwrap();
    let owner = crate::sweep::lock::OutputLock::acquire(&fixture.0, "sweep").unwrap();
    for path in [alias_dir.join("benchmark.toml"), alias_file] {
        let error = generate(path.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains("another sweep owns"), "{error}");
    }
    drop(owner);
    // The file alias has a distinct lexical output namespace; protect it as
    // well as the target's enclosing sweep while it remains a symlink.
    let alias_owner =
        crate::sweep::lock::OutputLock::acquire(&fixture.0, "other-benchmark").unwrap();
    let error = generate(
        fixture.0.join("other-benchmark.toml").to_str().unwrap(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("another sweep owns"), "{error}");
    drop(alias_owner);
}

#[cfg(unix)]
#[test]
fn top_level_manifest_symlink_keeps_its_own_output_namespace() {
    let fixture = Fixture::new();
    fixture.seed("", 1);
    std::os::unix::fs::symlink("sweep.toml", fixture.0.join("alias.toml")).unwrap();
    fs::create_dir_all(fixture.0.join("alias-results/000-0/measurements")).unwrap();
    fs::copy(
        fixture.0.join("sweep-results/000-0/measurements/run.json"),
        fixture.0.join("alias-results/000-0/measurements/run.json"),
    )
    .unwrap();
    let _owner = crate::sweep::lock::OutputLock::acquire(&fixture.0, "sweep").unwrap();
    let report = generate(
        fixture.0.join("alias.toml").to_str().unwrap(),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(report.ends_with("results/alias-comparison/report.html"));
}
#[test]
fn dispatch_report_preserves_original_slots_and_refuses_a_forged_population_before_writes() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let config_text =
        "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\nconcurrency=4\n";
    fixture.write("0.toml", config_text);
    let config = toml::from_str::<crate::benchmark::BenchmarkConfig>(config_text).unwrap();
    let policy = crate::planning::resolve(&config).unwrap();
    let caps = crate::planning::EffectiveBudgets {
        execution_seconds: Some(900.0),
        ..Default::default()
    };
    let dispatch = crate::planning::Dispatch::new(4, 2).unwrap();
    let fingerprint = crate::planning::protocol_fingerprint_with_dispatch(
        &config,
        &policy,
        caps,
        4,
        None,
        Some(dispatch),
    )
    .unwrap();
    let relative = "sweep-results/000-0/measurements-concurrency-2/run.json";
    let mut run = json!({"schema_version":2,"status":"completed","elapsed_ms":12,"agent":"fixture","provider":"fixture","model":"fixture","workload":"bug-fix","module":crate::workloads::descriptor("bug-fix"),"replica_index":2,"execution_cohort":{"id":"a123","selected_replicas":4,"admitted_slots":[2,4],"dispatch":dispatch},"planning":policy,"effective_budgets":caps,"execution_plan_fingerprint":fingerprint});
    fixture.write(relative, run.to_string());
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let directory = fixture.0.join("results/sweep-comparison");
    let report: Value =
        serde_json::from_slice(&fs::read(directory.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(
        report["benchmarks"][1]["execution_cohort"]["dispatch"],
        json!(dispatch)
    );
    assert_eq!(report["benchmarks"][1]["replica_index"], 2);
    let html = fs::read_to_string(directory.join("report.html")).unwrap();
    assert!(html.contains("Configured 4 · admitted 2 (partial admission)"));
    assert!(html.contains("slots 2, 4"));
    let prior = Fixture::snapshot(&directory);
    // Still valid shape/membership, but its retained hash belongs to P=2.
    run["execution_cohort"]["admitted_slots"] = json!([1, 2, 3, 4]);
    run["execution_cohort"]["dispatch"]["admitted"] = json!(4);
    fixture.write(relative, run.to_string());
    assert!(
        generate(manifest.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string()
            .contains("runtime protocol fingerprint")
    );
    assert_eq!(Fixture::snapshot(&directory), prior);
    // Missing old descriptor is genuinely unknown, not a fabricated new P.
    run["execution_cohort"]
        .as_object_mut()
        .unwrap()
        .remove("dispatch");
    fixture.write(relative, run.to_string());
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(directory.join("report.html")).unwrap();
    assert!(html.contains("Runtime population descriptor unknown (historical)"));
}
fn series(values: Value, timestamps: Option<Value>) -> TimeSeries {
    TimeSeries::parse(
        &values,
        timestamps.as_ref(),
        Path::new("fixture.json"),
        "metric",
        crate::collectors::TimeUnit::Milliseconds,
    )
    .unwrap()
}

#[test]
fn unknown_historical_run_categories_remain_display_only_and_unscored() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 4);
    for index in 0..4 {
        let evaluation_kind = match index {
            2 => "adapter-smoke",
            3 => "invalid-baseline",
            _ => "historical-extension-grader",
        };
        fixture.write(&format!("sweep-results/{index:03}-{index}/measurements/run.json"), json!({
            "status":if index < 2 {"historical-extension-status"} else {"unscored"},"success":true,"process_success":true,
            "workload_success":true,"success_rate":1.0,"elapsed_ms":12,
            "workload_evaluation":evaluation_kind,
            "failure_kind":if index == 0 {Value::Null} else {json!("historical-extension-failure")},
            "failure_reason":if index == 0 {Value::Null} else {json!("original historical diagnostic")}
        }).to_string());
    }
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let comparison: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    let rows = comparison["benchmarks"].as_array().unwrap();
    assert_eq!(rows[0]["status"], "historical-extension-status");
    for row in &rows[1..] {
        assert!(
            row["status"]
                .as_str()
                .unwrap()
                .contains("original historical diagnostic")
        );
    }
    for row in rows {
        assert!(row["metrics"].get("success_rate").is_none());
    }
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains("historical-extension-status"));
    assert!(html.contains("original historical diagnostic"));
}

#[test]
fn structured_native_rewards_keep_missing_coverage_and_plan_partitions_after_publication() {
    use crate::workloads::outcome::*;
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 3);
    let mut module = crate::workloads::contracts::ModuleDescriptor::local(
        "bug-fix",
        crate::workloads::KnownEvaluationKind::BundledFixture,
    );
    module.protocol.score_policy = "metric:native-points@2".into();
    let policy = MetricPolicy {
        id: "native-points".into(),
        version: 2,
        reward: "points".into(),
        aggregation: Aggregation::AttemptMean,
        rewards: BTreeMap::from([(
            "points".into(),
            RewardSpec {
                unit: "points".into(),
                range: Some([-10.0, 10.0]),
            },
        )]),
        missing_rewards: MissingRewardPolicy::Zero,
    };
    let selection = crate::workloads::TaskSelection {
        module: Some(module.clone()),
        workload: "bug-fix".into(),
        task_id: "bug-fix".into(),
        dataset: None,
        evaluation_kind: "bundled-fixture".into(),
        population_size: None,
    };
    let entries = (0..3).map(|index| {
        let config: crate::benchmark::BenchmarkConfig = toml::from_str(
            &fs::read_to_string(fixture.0.join(format!("{index}.toml"))).unwrap()).unwrap();
        json!({"reference":format!("{index}.toml"),"configuration":config,"selection":selection})
    }).collect::<Vec<_>>();
    fixture.write(
        "sweep-results/plan.json",
        json!({"schema_version":1,"run_id":"abc123","entries":entries}).to_string(),
    );
    for (index, fingerprint, reward) in [(0, "plan-P", -2.0), (1, "plan-Q", 8.0)] {
        let task = crate::workloads::TaskIdentity::local("bug-fix", Some("bug-fix"));
        let outcome = BenchmarkOutcome {
            schema_version: 1,
            execution_success: Some(true),
            cleanup_confirmed: Some(true),
            evaluation: EvaluationOutcome::Completed {
                resolution: None,
                rewards: BTreeMap::from([("points".into(), reward)]),
                reason: None,
            },
            evidence: vec![PathBuf::from(format!("original/grade-{index}.json"))],
            policy: policy.clone(),
            lineage: EvaluationLineage {
                execution_attempt: task.attempt_id.clone(),
                evaluation_id: format!("evaluation-{index}"),
                supersedes: None,
            },
        };
        fixture.write(&format!("sweep-results/{index:03}-{index}/measurements/run.json"), json!({
            "schema_version":2,"agent":"fixture","provider":"fixture","model":"fixture","workload":"bug-fix",
            "task":task,"module":module,"benchmark_outcome":outcome,"execution_plan_fingerprint":fingerprint,
            "status":"completed","success":false,"process_success":true,"workload_success":null,
            "success_rate":0.0,"workload_evaluation":"bundled-fixture","workload_baseline_passed":false
        }).to_string());
    }
    fs::remove_file(fixture.0.join("sweep-results/002-2/measurements/run.json")).unwrap();
    fixture.write(
        "sweep-results/000-0/measurements/perfetto-state-timeline.svg",
        "<svg><title>native grade physical preview</title></svg>",
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    // A second complete generation must retain the original evidence and grade,
    // while all JSON/HTML summaries share the prepared conservative denominator.
    let first = Fixture::snapshot(report.parent().unwrap());
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert_eq!(first, Fixture::snapshot(report.parent().unwrap()));
    let summary: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    let groups = summary["metric_groups"].as_object().unwrap();
    assert_eq!(groups.len(), 2);
    for fingerprint in ["plan-P", "plan-Q"] {
        let (key, group) = groups
            .iter()
            .find(|(key, _)| key.contains(fingerprint))
            .unwrap();
        assert!(key.contains("native-points"));
        assert_eq!(group["selected_attempts"], 2);
        assert_eq!(group["rewarded_attempts"], 1);
        assert_eq!(group["contributing_attempts"], 2);
        assert_eq!(group["complete"], false);
        assert_eq!(
            group["estimate"],
            if fingerprint == "plan-P" { -1.0 } else { 4.0 }
        );
    }
    assert_eq!(summary["evaluation_coverage"]["evaluated_attempts"], 2);
    for index in 0..2 {
        let row = &summary["benchmarks"][index];
        assert_eq!(
            row["benchmark_outcome"]["evaluation"]["resolution"],
            Value::Null
        );
        assert_eq!(
            row["benchmark_outcome"]["evidence"][0],
            format!("original/grade-{index}.json")
        );
        assert_eq!(row["evaluation_completed"], true);
        assert_eq!(row["status"], "completed");
        assert!(row["metrics"].get("success_rate").is_none());
        assert!(
            row["metrics"]
                .get("benchmark_rewards.native-points@2.points.points")
                .is_some()
        );
    }
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains("native-points v2") && html.contains("1/2"));
    assert!(html.contains("native grade physical preview"));
    assert!(html.contains("../../sweep-results/000-0/measurements/perfetto-state-timeline.svg"));
    assert!(!html.contains(".asb-report-stage-"));
}

#[test]
fn paired_samples_preserve_null_positions_reject_bad_timestamps_and_never_bridge_gaps() {
    let data = series(json!([1, null, 3]), Some(json!([0, 100, 200])));
    assert_eq!(data.values, vec![Some(1.0), None, Some(3.0)]);
    assert_eq!(data.render_indices(), Some(vec![0, 2]));
    for (values, times, reason) in [
        (json!([1, 2]), Some(json!([0])), "lengths differ"),
        (json!([1, 2]), Some(json!([10, 0])), "nondecreasing"),
        (json!([1, 2]), Some(json!([0, null])), "finite nonnegative"),
        (json!([1, "wrong"]), None, "finite numbers or null"),
        (json!([1, 2]), Some(json!("wrong")), "aligned array"),
    ] {
        let error = TimeSeries::parse(
            &values,
            times.as_ref(),
            Path::new("owned.json"),
            "my.metric",
            crate::collectors::TimeUnit::Milliseconds,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(reason) && error.contains("owned.json") && error.contains("my.metric"),
            "{error}"
        );
    }
    let fixture = Fixture::new();
    let path = fixture.0.join("gaps.svg");
    write_series_svg(&path, "metric", &[("row".into(), &data)]).unwrap();
    let svg = fs::read_to_string(path).unwrap();
    assert_eq!(
        svg.matches("class=\"series\"").count(),
        2,
        "null separates two observed segments"
    );
    assert!(svg.contains("data-value=\"3\" data-sample-index=\"2\" data-timestamp=\"200\""));
    assert!(!svg.contains("data-timestamp=\"100\""));
    assert_eq!(
        series(json!([null, null]), None).rendering_metadata()["status"],
        "unavailable: no observed values"
    );
}

#[test]
fn bounded_graph_decimation_retains_full_data_extrema_endpoints_and_gap_fallback() {
    let mut values = (0..10000).map(|_| Some(10.0)).collect::<Vec<_>>();
    values[3333] = Some(-99.0);
    values[7777] = Some(999.0);
    let data = TimeSeries {
        values,
        timestamps_ms: Some((0..10000).map(|index| index as f64 * 2.0).collect()),
    };
    let indices = data.render_indices().unwrap();
    assert!(indices.len() <= series::MAX_RENDERED_POINTS);
    assert_eq!(indices.first(), Some(&0));
    assert_eq!(indices.last(), Some(&9999));
    assert!(indices.contains(&3333) && indices.contains(&7777));
    assert_eq!(data.values.len(), 10000);
    assert_eq!(data.rendering_metadata()["source_points"], 10000);
    assert_eq!(data.rendering_metadata()["minimum"], -99.0);
    let fragmented = TimeSeries {
        values: (0..6000)
            .map(|index| if index % 2 == 0 { Some(1.0) } else { None })
            .collect(),
        timestamps_ms: None,
    };
    assert!(fragmented.render_indices().is_none());
    assert!(
        fragmented.rendering_metadata()["status"]
            .as_str()
            .unwrap()
            .contains("too many gap")
    );
    let mut almost_full = TimeSeries {
        values: (0..1024)
            .flat_map(|_| [Some(10.0), Some(10.0), Some(10.0), None])
            .collect(),
        timestamps_ms: None,
    };
    almost_full.values[1] = Some(999.0);
    assert!(
        almost_full.render_indices().is_none(),
        "2048 gap endpoints plus an interior extreme cannot fit; do not silently discard the extreme"
    );
}

#[test]
fn report_publication_rejects_artifact_traversal_and_duplicate_names_before_writes() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("not-created/report");
    for names in [
        vec!["../outside"],
        vec!["/absolute"],
        vec!["nested/chart.svg"],
        vec!["report.html", "report.html"],
    ] {
        let error = publication::Publisher::begin(
            &destination,
            names.into_iter().map(String::from).collect(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("unique single filenames"));
        assert!(!destination.parent().unwrap().exists());
    }
}

#[test]
fn opened_once_sources_are_hard_bounded_under_growth_and_path_replacement() {
    let fixture = Fixture::new();
    let path = fixture.write("data.json", "{\"value\":1}");
    READ_HOOK.set(Some(Box::new(|_, path| {
        fs::rename(path, path.with_extension("original")).unwrap();
        fs::write(path, "{\"value\":2}").unwrap();
    })));
    assert_eq!(
        read_json(&path).unwrap()["value"],
        1,
        "read the original opened inode, not replacement path"
    );
    READ_HOOK.set(Some(Box::new(|_, path| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
    })));
    assert!(
        read_json(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds 16 MiB")
    );
}

#[cfg(unix)]
#[test]
#[allow(unsafe_code)]
fn nonregular_sources_and_symlink_output_destinations_fail_without_blocking_or_writes() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let fixture = Fixture::new();
    let fifo = fixture.0.join("pipe.json");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: the FIFO is a new exact path beneath this fixture, not a host pipe.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(
        read_json(&fifo)
            .unwrap_err()
            .to_string()
            .contains("must be a regular file")
    );
    let real = fixture.0.join("real");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("user-added"), "keep").unwrap();
    let link = fixture.0.join("link");
    symlink(&real, &link).unwrap();
    assert!(
        publication::Publisher::begin(&link, vec![])
            .err()
            .unwrap()
            .to_string()
            .contains("real directory")
    );
    assert_eq!(fs::read_to_string(real.join("user-added")).unwrap(), "keep");
}

#[test]
fn every_cross_row_invariant_and_population_failure_precedes_publication() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    for fault in ["row", "attempt", "cohort", "population"] {
        let mut loaded = source::load(manifest.to_str().unwrap()).unwrap();
        match fault {
            "row" => loaded.rows[1].id = loaded.rows[0].id,
            "attempt" => {
                for row in &mut loaded.rows {
                    row.task = Some(crate::workloads::TaskIdentity {
                        workload: "bug-fix".into(),
                        task_id: "task".into(),
                        attempt_id: "duplicate".into(),
                        dataset: None,
                    });
                }
            }
            "cohort" => {
                for (index, row) in loaded.rows.iter_mut().enumerate() {
                    row.execution_cohort = Some(crate::measurements::ExecutionCohort {
                        id: "aaa".into(),
                        selected_replicas: 2,
                        admitted_slots: vec![index + 1],
                        dispatch: None,
                    });
                }
            }
            _ => {
                for (index, row) in loaded.rows.iter_mut().enumerate() {
                    row.selection = Some(crate::workloads::TaskSelection {
                        module: None,
                        workload: "bug-fix".into(),
                        task_id: format!("task{index}"),
                        dataset: Some(crate::workloads::session::DatasetIdentity {
                            source: "fixture".into(),
                            revision: "fixed".into(),
                            split: "test".into(),
                        }),
                        evaluation_kind: "fixture".into(),
                        population_size: Some(index + 1),
                    });
                }
            }
        }
        let prepared = ValidatedReport::validate(loaded).and_then(PreparedReport::prepare);
        assert!(prepared.is_err(), "{fault}");
        assert!(
            !fixture.0.join("results").exists(),
            "no output files before global validation"
        );
    }
}

#[test]
fn failed_regeneration_preserves_entire_previous_report_and_raw_results() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let destination = fixture.0.join("results/sweep-comparison");
    fixture.write("results/sweep-comparison/user-added.txt", "preserve me");
    let old = Fixture::snapshot(&destination);
    let raw = fixture.0.join("sweep-results");
    let before = Fixture::snapshot(&raw);
    fixture.write(
        "sweep-results/000-0/measurements/bad.json",
        json!({"series":{"broken":[1,2]},"series_timestamps":{"broken":[0]}}).to_string(),
    );
    let error = generate(manifest.to_str().unwrap(), &mut Vec::new())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("timestamp and value lengths differ"),
        "{error}"
    );
    assert_eq!(Fixture::snapshot(&destination), old);
    fs::remove_file(raw.join("000-0/measurements/bad.json")).unwrap();
    assert_eq!(Fixture::snapshot(&raw), before);
    for malformed in [json!([0, 100]), json!("invalid"), Value::Null, json!(5)] {
        fixture.write(
            "sweep-results/000-0/measurements/bad.json",
            json!({"series":{"broken":[1,2]},"series_timestamps":malformed}).to_string(),
        );
        let error = generate(manifest.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("object keyed by metric name") && error.contains("bad.json"),
            "{error}"
        );
        assert_eq!(Fixture::snapshot(&destination), old);
    }
}

#[test]
fn generated_line_coordinates_share_index_domain_and_preserve_constant_time_and_signed_values() {
    let fixture = Fixture::new();
    let short = series(json!([1, 2, 3]), None);
    let long = series(json!([1, 2, 3, 4, 5]), None);
    let path = fixture.0.join("axis.svg");
    write_series_svg(
        &path,
        "metric",
        &[("short".into(), &short), ("long".into(), &long)],
    )
    .unwrap();
    let svg = fs::read_to_string(&path).unwrap();
    let coordinates = |svg: &str, series_index: usize| -> Vec<(f64, f64)> {
        svg.split("<circle ")
            .skip(1)
            .filter(|tag| {
                tag.starts_with(&format!(
                    "class=\"series-point\" data-series-index=\"{series_index}\""
                ))
            })
            .map(|tag| {
                let attr = |name| {
                    tag.split(&format!(" {name}=\""))
                        .nth(1)
                        .unwrap()
                        .split('"')
                        .next()
                        .unwrap()
                        .parse::<f64>()
                        .unwrap()
                };
                (attr("cx"), attr("cy"))
            })
            .collect()
    };
    let short_xy = coordinates(&svg, 0);
    let long_xy = coordinates(&svg, 1);
    assert_eq!(short_xy[2].0, long_xy[2].0);
    assert!(short_xy[2].0 < long_xy[4].0);
    let timed = series(json!([-99, 0, 999]), Some(json!([100, 100, 100])));
    write_series_svg(&path, "signed", &[("signed".into(), &timed)]).unwrap();
    let svg = fs::read_to_string(&path).unwrap();
    let xy = coordinates(&svg, 0);
    assert!(
        xy.iter().all(|point| point.0 == xy[0].0),
        "equal timestamps must share one x coordinate"
    );
    assert!(
        xy[0].1 > xy[1].1 && xy[1].1 > xy[2].1,
        "negative observation must not be clamped to zero"
    );
    assert!(svg.contains(">-500</text>") && svg.contains(">1000</text>"));
    assert!(svg.contains("data-value=\"-99\" data-sample-index=\"0\" data-timestamp=\"100\""));
}

#[test]
fn saved_resource_capacity_is_checked_before_replacing_a_published_report() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let config_text = "agent='pi'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n[planning.reservation]\ncpu_millis=1000\nmemory_mib=512\ndisk_mib=1024\n";
    fixture.write("0.toml", config_text);
    let config: crate::benchmark::BenchmarkConfig = toml::from_str(config_text).unwrap();
    let policy = crate::planning::resolve(&config).unwrap();
    let resources = json!({"cpu_millis":2000,"memory_mib":1024,"disk_mib":2048});
    fixture.write(
        "sweep-results/plan.json",
        json!({
            "schema_version":1,"run_id":"abc123","resources":resources,
            "entries":[{
                "reference":"0.toml","configuration":config,"policy":policy,
                "selection":{"module":null,"workload":"bug-fix","task_id":"bug-fix",
                    "dataset":null,"evaluation_kind":"local-structural","population_size":null}
            }]
        })
        .to_string(),
    );
    fs::remove_file(fixture.0.join("sweep-results/000-0/measurements/run.json")).unwrap();
    let manifest_text =
        "configs=['0.toml']\n[resources]\ncpu_millis=2000\nmemory_mib=1024\ndisk_mib=2048\n";
    fs::write(&manifest, manifest_text).unwrap();
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let before = Fixture::snapshot(report.parent().unwrap());
    for changed in [
        manifest_text.replace("cpu_millis=2000", "cpu_millis=3000"),
        "configs=['0.toml']\n".to_owned(),
    ] {
        fs::write(&manifest, changed).unwrap();
        let error = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("resource capacity no longer matches saved plan")
        );
        assert_eq!(Fixture::snapshot(report.parent().unwrap()), before);
    }
    fs::write(&manifest, manifest_text).unwrap();
    generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert_eq!(Fixture::snapshot(report.parent().unwrap()), before);
}

#[test]
fn manifest_and_benchmark_snapshots_preserve_plan_identity_across_path_replacement() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let config_path = fixture.0.join("0.toml");
    let config: crate::benchmark::BenchmarkConfig =
        toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    let selection = crate::workloads::TaskSelection {
        module: None,
        workload: "bug-fix".into(),
        task_id: "bug-fix".into(),
        dataset: None,
        evaluation_kind: "local-structural".into(),
        population_size: None,
    };
    let bytes=serde_json::to_vec(&json!({"schema_version":1,"run_id":"abc123","entries":[{"reference":"0.toml","configuration":config,"selection":selection}]})).unwrap();
    let plan_path = fixture.write("sweep-results/plan.json", &bytes);
    fs::remove_file(fixture.0.join("sweep-results/000-0/measurements/run.json")).unwrap();
    let sweep = crate::sweep::SweepFile {
        sampled_trials: Vec::new(),
        repeat: None,
        resources: None,
        configs: vec!["0.toml".into()],
    };
    let disk = crate::sweep::plan::SweepPlan::load(plan_path.parent().unwrap(), &fixture.0, &sweep)
        .unwrap()
        .unwrap();
    let decoded =
        crate::sweep::plan::SweepPlan::decode(&plan_path, &bytes, &fixture.0, &sweep, |_| {
            Ok(config.clone())
        })
        .unwrap();
    assert_eq!(
        serde_json::to_value(disk).unwrap(),
        serde_json::to_value(decoded).unwrap()
    );
    let mut invalid: Value = serde_json::from_slice(&bytes).unwrap();
    invalid["schema_version"] = json!(2);
    fs::write(&plan_path, invalid.to_string()).unwrap();
    let ordinary =
        crate::sweep::plan::SweepPlan::load(plan_path.parent().unwrap(), &fixture.0, &sweep)
            .unwrap_err()
            .to_string();
    let captured = crate::sweep::plan::SweepPlan::decode(
        &plan_path,
        invalid.to_string().as_bytes(),
        &fixture.0,
        &sweep,
        |_| Ok(config.clone()),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(ordinary, captured);
    fs::write(&plan_path, &bytes).unwrap();
    READ_HOOK.set(Some(Box::new(|_, _| {
        READ_HOOK.set(Some(Box::new(|_, path| {
            fs::rename(path, path.with_extension("original")).unwrap();
            fs::write(
                path,
                "agent='changed'\nprovider='changed'\nmodel='changed'\nworkload='bug-fix'\n",
            )
            .unwrap();
        })));
    })));
    let loaded = source::load(manifest.to_str().unwrap()).unwrap();
    assert_eq!(loaded.rows[0].agent, "fixture");
    assert!(
        fs::read_to_string(&config_path)
            .unwrap()
            .contains("changed")
    );
    let prepared = PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
    assert_eq!(prepared.data.rows[0].model, "fixture");
}

#[test]
fn benchmark_snapshot_limits_apply_to_actual_growth_and_max_plus_one() {
    let fixture = Fixture::new();
    let path = fixture.write("config.toml", vec![b' '; 64 * 1024]);
    assert_eq!(source::read_benchmark_text(&path).unwrap().len(), 64 * 1024);
    READ_HOOK.set(Some(Box::new(|_, path| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(64 * 1024 + 1)
            .unwrap();
    })));
    assert!(
        source::read_benchmark_text(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds 64 KiB")
    );
    assert!(
        source::read_benchmark_text(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds 64 KiB")
    );
    let manifest = fixture.write("sweep.toml", "# small");
    fs::OpenOptions::new()
        .write(true)
        .open(&manifest)
        .unwrap()
        .set_len(MAX_BYTES + 1)
        .unwrap();
    assert!(
        source::load(manifest.to_str().unwrap())
            .err()
            .unwrap()
            .to_string()
            .contains("exceeds 16 MiB")
    );
    let standalone = fixture.write(
        "single.toml",
        format!(
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n#{}",
            " ".repeat(64 * 1024)
        ),
    );
    assert!(
        source::load(standalone.to_str().unwrap())
            .err()
            .unwrap()
            .to_string()
            .contains("exceeds 64 KiB")
    );
}

#[test]
fn standalone_identity_and_configuration_share_the_initial_opened_inode() {
    let fixture = Fixture::new();
    let path=fixture.write("single.toml","agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\nlog_file='original/attempt.log'\n");
    fixture.write(
        ".asb/project.toml",
        "tools_dir='tools'\nworkloads_dir='workloads'\nworkspace_dir='workspaces'\n",
    );
    READ_HOOK.set(Some(Box::new(|_,path|{
        fs::rename(path,path.with_extension("original")).unwrap();
        fs::write(path,"agent='changed'\nprovider='changed'\nmodel='changed'\nworkload='bug-fix'\nlog_file='changed/attempt.log'\n").unwrap();
    })));
    let loaded = source::load(path.to_str().unwrap()).unwrap();
    assert_eq!(loaded.rows[0].agent, "fixture");
    assert_eq!(loaded.rows[0].directory, fixture.0.join("original"));
    assert!(
        loaded.rows[0]
            .artifacts
            .iter()
            .all(|path| !path.contains("changed/attempt.log"))
    );
    assert!(
        fs::read_to_string(path)
            .unwrap()
            .contains("agent='changed'")
    );
}

#[test]
fn retained_configuration_budget_is_bounded_before_loading_results_or_writing_outputs() {
    let fixture = Fixture::new();
    let mut config =
        "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n#".to_string();
    config.push_str(&" ".repeat(64 * 1024 - config.len()));
    let mut references = Vec::new();
    for index in 0..513 {
        let name = format!("{index}.toml");
        fixture.write(&name, &config);
        references.push(name);
    }
    let manifest = fixture.write(
        "sweep.toml",
        toml::to_string(&crate::sweep::SweepFile {
            sampled_trials: Vec::new(),
            repeat: None,
            resources: None,
            configs: references,
        })
        .unwrap(),
    );
    let error = source::load(manifest.to_str().unwrap())
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("configuration inputs exceed 32 MiB"),
        "{error}"
    );
    assert!(!fixture.0.join("results").exists());
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct RecoverableBackend {
    destination: PathBuf,
    stage: PathBuf,
    backup: std::cell::RefCell<Option<PathBuf>>,
    no_replace_unsupported: bool,
    fail_forward: bool,
    race_foreign: bool,
    fail_restore: bool,
    fail_preserve_sync: std::cell::Cell<bool>,
    fail_final_sync: bool,
    published: std::cell::Cell<bool>,
}
#[cfg(target_os = "linux")]
impl publication::RenameBackend for RecoverableBackend {
    fn rename(
        &self,
        from: &Path,
        to: &Path,
        operation: publication::RenameOperation,
    ) -> io::Result<()> {
        use publication::RenameOperation;
        if operation == RenameOperation::Exchange {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fixture filesystem has no exchange",
            ));
        }
        if self.no_replace_unsupported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fixture filesystem has no no-replace",
            ));
        }
        if from == self.destination {
            *self.backup.borrow_mut() = Some(to.to_path_buf());
        }
        if from == self.stage && to == self.destination {
            if self.race_foreign {
                fs::create_dir(to)?;
                fs::write(to.join("foreign-user-file"), "never overwrite")?;
            }
            if self.fail_forward {
                return Err(io::Error::other("fixture forward rename failed"));
            }
        }
        if self.backup.borrow().as_deref() == Some(from) && self.fail_restore {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture restore denied",
            ));
        }
        publication::native_rename(from, to, operation)?;
        if from == self.stage && to == self.destination {
            self.published.set(true);
        }
        Ok(())
    }
    fn synchronize(&self, parent: &Path) -> io::Result<()> {
        if self.backup.borrow().is_some()
            && !self.published.get()
            && self.fail_preserve_sync.replace(false)
        {
            return Err(io::Error::other("fixture backup durability failed"));
        }
        if self.published.get() && self.fail_final_sync {
            return Err(io::Error::other("fixture postcommit durability failed"));
        }
        fs::File::open(parent).and_then(|file| file.sync_all())
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_initial_publication_and_forced_recoverable_replacement_preserve_complete_generations() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("report");
    fixture.write("unrelated-sentinel", "untouched");
    let first = publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    fs::write(first.stage().join("report.html"), "first").unwrap();
    let initial_backend = RecoverableBackend {
        destination: destination.clone(),
        stage: first.stage().into(),
        ..Default::default()
    };
    let initial = first.commit_with(&initial_backend).unwrap();
    assert!(!initial.recoverable_fallback && initial.backup.is_none());
    fs::write(destination.join("user-added"), "keep user data").unwrap();
    let old = Fixture::snapshot(&destination);
    let second = publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    fs::write(second.stage().join("report.html"), "second").unwrap();
    let backend = RecoverableBackend {
        destination: destination.clone(),
        stage: second.stage().into(),
        ..Default::default()
    };
    let replaced = second.commit_with(&backend).unwrap();
    assert!(replaced.recoverable_fallback);
    assert_eq!(Fixture::snapshot(replaced.backup.as_ref().unwrap()), old);
    assert_eq!(
        fs::read_to_string(destination.join("report.html")).unwrap(),
        "second"
    );
    assert_eq!(
        fs::read_to_string(fixture.0.join("unrelated-sentinel")).unwrap(),
        "untouched"
    );
    assert!(
        replaced
            .confirmation_error("writer refused")
            .to_string()
            .contains("recoverable non-atomic replacement")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn unsupported_no_replace_is_probed_only_on_owned_stage_before_moving_any_previous_report() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("report");
    fixture.write("report/report.html", "old");
    fixture.write("report/user-added", "keep");
    let old = Fixture::snapshot(&destination);
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    let stage = publisher.stage().to_path_buf();
    fs::write(stage.join("report.html"), "new").unwrap();
    let backend = RecoverableBackend {
        destination: destination.clone(),
        stage: stage.clone(),
        no_replace_unsupported: true,
        ..Default::default()
    };
    let error = publisher.commit_with(&backend).err().unwrap().to_string();
    assert!(
        error.contains("not published") && error.contains("no-replace"),
        "{error}"
    );
    assert_eq!(Fixture::snapshot(&destination), old);
    assert!(backend.backup.borrow().is_none());
    assert!(!stage.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn capability_probe_rejects_a_backend_that_overwrites_existing_private_targets() {
    struct UnsafeBackend;
    impl publication::RenameBackend for UnsafeBackend {
        fn rename(
            &self,
            from: &Path,
            to: &Path,
            operation: publication::RenameOperation,
        ) -> io::Result<()> {
            if operation == publication::RenameOperation::Exchange {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "no swap"));
            }
            // Intentionally wrong implementation, exercised ONLY inside the
            // disposable stage. The probe must reject it before user data moves.
            fs::rename(from, to)
        }
    }
    let fixture = Fixture::new();
    let destination = fixture.0.join("report");
    fixture.write("report/user-added", "preserve user bytes");
    let old = Fixture::snapshot(&destination);
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    let stage = publisher.stage().to_path_buf();
    fs::write(stage.join("report.html"), "new").unwrap();
    let error = publisher
        .commit_with(&UnsafeBackend)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("did not enforce no-replace"), "{error}");
    assert_eq!(Fixture::snapshot(&destination), old);
    assert!(!stage.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn recoverable_precommit_failures_restore_old_report_and_keep_original_reason() {
    for preserve_sync_failure in [false, true] {
        let fixture = Fixture::new();
        let destination = fixture.0.join("report");
        fixture.write("report/report.html", "old");
        fixture.write("report/user-added", "keep");
        let old = Fixture::snapshot(&destination);
        let publisher =
            publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
        let stage = publisher.stage().to_path_buf();
        fs::write(stage.join("report.html"), "new").unwrap();
        let backend = RecoverableBackend {
            destination: destination.clone(),
            stage: stage.clone(),
            fail_forward: !preserve_sync_failure,
            fail_preserve_sync: std::cell::Cell::new(preserve_sync_failure),
            ..Default::default()
        };
        let error = publisher.commit_with(&backend).err().unwrap().to_string();
        assert!(error.contains("previous report restored"), "{error}");
        assert!(
            error.contains(if preserve_sync_failure {
                "backup durability failed"
            } else {
                "forward rename failed"
            }),
            "{error}"
        );
        assert_eq!(Fixture::snapshot(&destination), old);
        assert!(!stage.exists());
        assert!(!backend.backup.borrow().as_ref().unwrap().exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rollback_failure_retains_old_backup_without_overwriting_racing_foreign_destination() {
    for foreign_race in [false, true] {
        let fixture = Fixture::new();
        let destination = fixture.0.join("report");
        fixture.write("report/report.html", "old");
        fixture.write("report/user-added", "keep");
        fixture.write("unrelated", "sentinel");
        let old = Fixture::snapshot(&destination);
        let publisher =
            publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
        let stage = publisher.stage().to_path_buf();
        fs::write(stage.join("report.html"), "new").unwrap();
        let backend = RecoverableBackend {
            destination: destination.clone(),
            stage: stage.clone(),
            fail_forward: !foreign_race,
            fail_restore: !foreign_race,
            race_foreign: foreign_race,
            ..Default::default()
        };
        let error = publisher.commit_with(&backend).err().unwrap().to_string();
        let backup = backend.backup.borrow();
        let backup = backup.as_ref().unwrap();
        assert!(
            error.contains("recoverable backup")
                && error.contains("automatic restore")
                && error.contains("mv --"),
            "{error}"
        );
        assert!(error.contains(backup.to_str().unwrap()));
        assert_eq!(Fixture::snapshot(backup), old);
        assert!(!stage.exists());
        if foreign_race {
            assert_eq!(
                fs::read_to_string(destination.join("foreign-user-file")).unwrap(),
                "never overwrite"
            );
            assert!(!destination.join("report.html").exists());
        } else {
            assert!(!destination.exists());
        }
        assert_eq!(
            fs::read_to_string(fixture.0.join("unrelated")).unwrap(),
            "sentinel"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn recoverable_commit_sync_failure_reports_new_publication_and_retained_old_backup() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("report");
    fixture.write("report/report.html", "old");
    let old = Fixture::snapshot(&destination);
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    let stage = publisher.stage().to_path_buf();
    fs::write(stage.join("report.html"), "new").unwrap();
    let backend = RecoverableBackend {
        destination: destination.clone(),
        stage,
        fail_final_sync: true,
        ..Default::default()
    };
    let error = publisher.commit_with(&backend).err().unwrap().to_string();
    assert!(
        error.contains("Report was published") && error.contains("durability is unconfirmed"),
        "{error}"
    );
    assert_eq!(
        fs::read_to_string(destination.join("report.html")).unwrap(),
        "new"
    );
    assert_eq!(
        Fixture::snapshot(backend.backup.borrow().as_ref().unwrap()),
        old
    );
}

#[cfg(target_os = "linux")]
#[test]
fn owned_publication_excludes_writers_preserves_backups_and_does_not_hide_confirmation_failure() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("reports/final");
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    fs::write(publisher.stage().join("report.html"), "first").unwrap();
    assert!(
        publication::Publisher::begin(&destination, vec![])
            .err()
            .unwrap()
            .to_string()
            .contains("another comparison")
    );
    publisher.commit().unwrap();
    fs::write(destination.join("user-added"), "keep").unwrap();
    let old = Fixture::snapshot(&destination);
    let failed = publication::Publisher::begin(&destination, vec!["missing.html".into()]).unwrap();
    assert!(failed.commit().is_err());
    assert_eq!(Fixture::snapshot(&destination), old);
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    fs::write(publisher.stage().join("report.html"), "second").unwrap();
    let published = publisher.commit().unwrap();
    assert_eq!(Fixture::snapshot(published.backup.as_ref().unwrap()), old);
    assert_eq!(fs::read_to_string(&published.report).unwrap(), "second");
    let manifest = fixture.seed("input", 1);
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "fixture terminal closed",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let error = generate(manifest.to_str().unwrap(), &mut Broken)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Report was published") && error.contains("confirmation output failed"),
        "{error}"
    );
    assert!(
        fixture
            .0
            .join("input/results/sweep-comparison/report.html")
            .is_file()
    );
}

#[cfg(unix)]
#[test]
fn symlink_parent_components_keep_physical_previews_and_logical_report_paths_separate() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    fixture.seed("actual", 1);
    fs::create_dir(fixture.0.join("actual/child")).unwrap();
    symlink(fixture.0.join("actual/child"), fixture.0.join("link")).unwrap();
    fixture.write(
        "actual/sweep-results/000-0/measurements/perfetto-state-timeline.svg",
        "<svg><title>correct physical preview</title></svg>",
    );
    let manifest = fixture.0.join("link/../sweep.toml");
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    assert_eq!(
        report,
        fixture
            .0
            .join("link/../results/sweep-comparison/report.html")
    );
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("correct physical preview"));
    assert!(html.contains("../../sweep-results/000-0/measurements/perfetto-state-timeline.svg"));
    assert!(!html.contains(".asb-report-backup-"));
    let summary: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    assert_eq!(
        summary["comparison_directory"],
        fixture
            .0
            .join("link/../results/sweep-comparison")
            .to_string_lossy()
            .as_ref()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn post_commit_durability_failure_reports_published_state_and_retains_previous_generation() {
    let fixture = Fixture::new();
    let destination = fixture.0.join("reports/final");
    fs::create_dir_all(&destination).unwrap();
    fs::write(destination.join("report.html"), "old report").unwrap();
    fs::write(destination.join("user-file"), "old user file").unwrap();
    let old = Fixture::snapshot(&destination);
    let publisher =
        publication::Publisher::begin(&destination, vec!["report.html".into()]).unwrap();
    let backup = publisher.stage().to_owned();
    fs::write(publisher.stage().join("report.html"), "new report").unwrap();
    FAIL_SYNC.set(true);
    let error = publisher.commit().err().unwrap().to_string();
    FAIL_SYNC.set(false);
    assert!(
        error.contains("Report was published") && error.contains("durability is unconfirmed"),
        "{error}"
    );
    assert_eq!(
        fs::read_to_string(destination.join("report.html")).unwrap(),
        "new report"
    );
    assert_eq!(Fixture::snapshot(&backup), old);
}

#[test]
fn generated_svg_and_embedded_html_script_execute_observed_hover_zoom_pan_and_modal_actions() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/profile.json",json!({"metrics":{"signed":-17.25},"series":{"profile.latency_ms":[1,null,3]},"series_timestamps":{"profile.latency_ms":[0,100,200]}}).to_string());
    let raw = Fixture::snapshot(&fixture.0.join("sweep-results"));
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let graph = report.with_file_name("series-profile.latency_ms.svg");
    let node = crate::tools::host_executable(Path::new("node"))
        .expect("Node is required by offline report tests");
    let output = std::process::Command::new(node)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/report_interactions_fixture.js"))
        .arg(&report)
        .arg(&graph)
        .arg(report.with_file_name("metric-profile.signed.svg"))
        .env_clear()
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("actual generated report interaction checks passed")
    );
    assert_eq!(Fixture::snapshot(&fixture.0.join("sweep-results")), raw);
}

#[test]
fn report_layout_script_folds_tables_and_groups_collectors() {
    let node = crate::tools::host_executable(Path::new("node"))
        .expect("Node is required by offline report tests");
    let output = std::process::Command::new(node)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/report_layout_fixture.js"))
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/compare/report_interactions.js"))
        .env_clear()
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("report folding and collector grouping checks passed")
    );
}

#[test]
fn report_command_table_includes_cpu_accounting_from_its_collector_document() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/cpu-accounting.json",
        json!({"metrics":{"cpu.user_usec": 12}}).to_string(),
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains("<td>cpu-accounting</td>"));
    assert!(html.contains("read &lt;exclusive-cgroup&gt;/{cpu.stat,memory.current,memory.peak}"));
}

#[test]
fn report_command_table_includes_arm_platform_inventory_operation() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "sweep-results/000-0/measurements/arm-platform.json",
        json!({"schema_version": 1, "pmus": []}).to_string(),
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(report).unwrap();
    assert!(html.contains("<td>arm-platform</td>"));
    assert!(html.contains("/sys/bus/event_source/devices and /sys/devices/system/cpu"));
}

#[test]
fn comparison_publishes_agent_summary_distribution_and_histogram_reports() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    fixture.write(
        "0.toml",
        "agent='alpha'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
    );
    fixture.write(
        "1.toml",
        "agent='beta'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
    );
    fixture.write(
        "sweep-results/000-0/measurements/profile.json",
        json!({"metrics":{"latency_ms":10.0,"tokens":100.0}}).to_string(),
    );
    fixture.write(
        "sweep-results/001-1/measurements/profile.json",
        json!({"metrics":{"latency_ms":30.0,"tokens":250.0}}).to_string(),
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let directory = report.parent().unwrap();
    for file in [
        "agent-summary-report.html",
        "agent-distribution-report.html",
        "agent-histogram-report.html",
    ] {
        let html = fs::read_to_string(directory.join(file)).unwrap();
        assert!(html.contains("ASB AGENT REPORT"));
        assert!(html.contains("data-highlight-graph"));
        assert!(html.contains("chart-expand"));
        assert!(html.contains("alpha"));
        assert!(html.contains("beta"));
    }
    for graph in [
        "agent-summary-mean-profile.latency_ms.svg",
        "agent-summary-median-profile.latency_ms.svg",
        "agent-summary-p95-profile.latency_ms.svg",
        "agent-distribution-profile.latency_ms.svg",
        "agent-histogram-profile.latency_ms.svg",
    ] {
        let svg = fs::read_to_string(directory.join(graph)).unwrap();
        assert!(svg.contains("data-benchmark=\"alpha\""));
        assert!(svg.contains("data-benchmark=\"beta\""));
    }
    let original = fs::read_to_string(&report).unwrap();
    assert!(original.contains("Chart highlights"));
    assert!(original.contains("data-highlight-graph"));
    assert!(original.contains("agent-summary-report.html"));
    assert!(original.contains("href=\"#chart-"));
    let comparison: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    assert_eq!(
        comparison["agent_reports"],
        json!([
            "agent-summary-report.html",
            "agent-distribution-report.html",
            "agent-histogram-report.html"
        ])
    );
}

#[cfg(unix)]
#[test]
fn comparison_publishes_concurrency_scaling_report_for_matching_agent_trials() {
    let fixture = Fixture::new();
    fixture.install_flamegraph_tools();
    let manifest = fixture.seed("", 6);
    for (index, (agent, concurrency)) in [
        ("alpha", 1),
        ("alpha", 2),
        ("alpha", 4),
        ("beta", 1),
        ("beta", 2),
        ("beta", 4),
    ]
    .into_iter()
    .enumerate()
    {
        fixture.write(
            &format!("{index}.toml"),
            format!(
                "agent='{agent}'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\nconcurrency={concurrency}\n"
            ),
        );
        for replica in 1..=concurrency {
            let measurements = if concurrency == 1 {
                "measurements".into()
            } else {
                format!("measurements-concurrency-{replica}")
            };
            fixture.write(
                &format!("sweep-results/{index:03}-{index}/{measurements}/run.json"),
                json!({"status":"completed","elapsed_ms":10 * concurrency + replica}).to_string(),
            );
            fixture.write(
                &format!("sweep-results/{index:03}-{index}/{measurements}/profile.json"),
                json!({
                    "metrics":{"latency_ms": 10.0 * concurrency as f64 + replica as f64},
                    "series":{"profile.queue_depth":[concurrency as f64, concurrency as f64 + 2.0]},
                    "series_timestamps":{"profile.queue_depth":[0, 100]}
                })
                .to_string(),
            );
            fixture.write(
                &format!("sweep-results/{index:03}-{index}/{measurements}/components.json"),
                json!({"components":{"agent.execute":{"wall_ms":10.0 * concurrency as f64,"cpu_user_ms":2.0 * concurrency as f64}}}).to_string(),
            );
            fixture.write(
                &format!("sweep-results/{index:03}-{index}/{measurements}/flamegraph.folded"),
                format!("root;{agent};sample {concurrency}\n"),
            );
            fixture.write(
                &format!("sweep-results/{index:03}-{index}/{measurements}/flamegraph.svg"),
                format!("<svg><title>{agent}-{concurrency}-{replica}</title></svg>\n"),
            );
        }
    }

    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let directory = report.parent().unwrap();
    let concurrency_report = fs::read_to_string(directory.join("concurrency-report.html")).unwrap();
    assert!(concurrency_report.contains("Concurrency scaling comparison"));
    assert!(concurrency_report.contains("alpha"));
    assert!(concurrency_report.contains("bug-fix"));
    assert!(concurrency_report.contains("Hover values · wheel zoom · drag pan"));
    assert!(concurrency_report.contains("chart-expand"));
    assert!(concurrency_report.contains("Measurement collection commands"));
    assert!(concurrency_report.contains("foldReportTables"));
    assert!(concurrency_report.contains("groupReportCharts"));
    assert!(concurrency_report.contains("Aggregate flamegraphs"));
    let diffs = concurrency_report.find("<summary>Diffs (").unwrap();
    let mean = concurrency_report.find("<summary>Mean (").unwrap();
    let median = concurrency_report.find("<summary>Median (").unwrap();
    let p95 = concurrency_report.find("<summary>P95 (").unwrap();
    assert!(diffs < mean && mean < median && median < p95);
    assert!(concurrency_report.contains("setSeriesVisible"));
    assert!(concurrency_report.contains("metric-graph-subgroup"));
    assert!(concurrency_report.contains("agent.execute"));
    assert!(!concurrency_report.contains("<summary>component.agent.execute"));
    assert!(concurrency_report.contains("chart-description"));
    assert!(concurrency_report.contains("Component timing flow"));
    let graphs = fs::read_dir(directory)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("concurrency-") && name.ends_with(".svg"))
        })
        .collect::<Vec<_>>();
    assert!(graphs.len() >= 2);
    let scalar = graphs
        .iter()
        .find(|path| fs::read_to_string(path).unwrap().contains("latency_ms"))
        .unwrap();
    let scalar = fs::read_to_string(scalar).unwrap();
    assert!(scalar.contains("configured concurrency (replicas)"));
    assert!(scalar.contains("data-concurrency=\"1\""));
    assert!(scalar.contains("data-concurrency=\"4\""));
    assert!(scalar.contains("concurrency-median"));
    let series = graphs
        .iter()
        .find(|path| {
            fs::read_to_string(path)
                .unwrap()
                .contains("profile.queue_depth")
        })
        .unwrap();
    assert!(
        fs::read_to_string(series)
            .unwrap()
            .contains("per-replica series mean")
    );
    let comparison: Value =
        serde_json::from_slice(&fs::read(directory.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(comparison["concurrency_report"], "concurrency-report.html");
    assert_eq!(
        comparison["agent_concurrency_report"],
        "agent-concurrency-report.html"
    );
    let agent_report = fs::read_to_string(directory.join("agent-concurrency-report.html")).unwrap();
    assert!(agent_report.contains("Agent concurrency comparison"));
    assert!(agent_report.contains("alpha"));
    assert!(agent_report.contains("beta"));
    assert!(agent_report.contains("Hover values · wheel zoom · drag pan"));
    assert!(agent_report.contains("Measurement collection commands"));
    assert!(agent_report.contains("foldReportTables"));
    assert!(agent_report.contains("groupReportCharts"));
    assert!(agent_report.contains("Aggregate flamegraphs"));
    assert!(agent_report.contains("setSeriesVisible"));
    assert!(agent_report.contains("metric-graph-subgroup"));
    assert!(agent_report.contains("Component timing flow"));
    for file in [
        "report.html",
        "agent-summary-report.html",
        "agent-distribution-report.html",
        "agent-histogram-report.html",
    ] {
        let html = fs::read_to_string(directory.join(file)).unwrap();
        assert!(html.contains("Measurement collection commands"), "{file}");
        assert!(html.contains("collector-graph-group"), "{file}");
        assert!(html.contains("foldReportTables"), "{file}");
        assert!(html.contains("chart-description"), "{file}");
        assert!(html.contains("metric-graph-subgroup"), "{file}");
        if file == "report.html" {
            assert!(html.contains("Component timing flow"), "{file}");
        }
    }
    let agent_graphs = fs::read_dir(directory)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("agent-concurrency-") && name.ends_with(".svg")
                })
        })
        .collect::<Vec<_>>();
    assert!(agent_graphs.len() >= 2);
    let agent_scalar = agent_graphs
        .iter()
        .find(|path| fs::read_to_string(path).unwrap().contains("latency_ms"))
        .unwrap();
    let agent_scalar = fs::read_to_string(agent_scalar).unwrap();
    assert!(agent_scalar.contains("data-label=\"alpha\""));
    assert!(agent_scalar.contains("data-label=\"beta\""));
    assert!(agent_scalar.contains("class=\"legend-swatch\" data-series-index=\"0\""));
    assert!(agent_scalar.contains("class=\"legend-swatch\" data-series-index=\"1\""));
    assert!(
        fs::read_to_string(&report)
            .unwrap()
            .contains("agent-concurrency-report.html")
    );
    let aggregate_flamegraphs = fs::read_dir(directory)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("concurrency-flamegraph-") && name.ends_with(".svg")
                })
        })
        .collect::<Vec<_>>();
    assert!(
        aggregate_flamegraphs.len() >= 24,
        "profiles plus mean/median/p95 diffs"
    );
    assert!(aggregate_flamegraphs.iter().any(|path| {
        fs::read_to_string(path)
            .is_ok_and(|svg| svg.contains("id=\"frames\"") && svg.contains("rgb(255,0,0)"))
    }));
}

#[test]
fn signed_scalar_graphs_retain_observations_and_finite_zero_based_geometry() {
    let fixture = Fixture::new();
    let cases = [
        ("negative", vec![-100.0, -1.0, 0.0]),
        ("mixed", vec![-100.0, -1.0, 0.0, 1.0, 100.0]),
        ("extreme", vec![-f64::MAX, 0.0, f64::MAX]),
        ("tiny", vec![-f64::from_bits(1), 0.0, f64::from_bits(1)]),
    ];
    let manifest = fixture.seed("", 5);
    for index in 0..5 {
        let metrics = cases
            .iter()
            .filter_map(|(name, values)| {
                values
                    .get(index)
                    .map(|value| ((*name).to_owned(), json!(value)))
            })
            .collect::<serde_json::Map<_, _>>();
        fixture.write(
            &format!("sweep-results/{index:03}-{index}/measurements/profile.json"),
            json!({"metrics":metrics}).to_string(),
        );
    }
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(&report).unwrap();
    let summary: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    fn attribute(tag: &str, name: &str) -> f64 {
        tag.split_once(&format!("{name}=\""))
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }
    for (name, values) in cases {
        let graph = format!("metric-profile.{name}.svg");
        let svg = fs::read_to_string(report.with_file_name(&graph)).unwrap();
        assert!(html.contains(&format!("data-chart=\"profile.{name}\"")) || html.contains(&graph));
        // Inline HTML contains the same generated bars used by the standalone SVG.
        assert!(
            html.contains(
                &svg[svg.find("<g data-benchmark=").unwrap()..svg.rfind("</svg>").unwrap()]
            )
        );
        let baseline_tag = svg
            .split("class=\"zero-baseline\"")
            .nth(1)
            .unwrap()
            .split('>')
            .next()
            .unwrap();
        let baseline = attribute(baseline_tag, "y1");
        let bars = svg
            .split("class=\"bar\"")
            .skip(1)
            .map(|tail| tail.split('>').next().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(bars.len(), values.len());
        for (index, (bar, original)) in bars.iter().zip(values).enumerate() {
            let value = attribute(bar, "data-value");
            assert_eq!(value, original);
            assert_eq!(
                summary["benchmarks"][index]["metrics"][format!("profile.{name}")],
                json!(original)
            );
            let y = attribute(bar, "y");
            let height = attribute(bar, "height");
            assert!(y.is_finite() && height.is_finite());
            assert!(y >= PLOT_TOP && y + height <= PLOT_BOTTOM + 0.1 && height >= 0.0);
            if value < 0.0 {
                assert!(
                    (y - baseline).abs() < 0.1 && height > 0.0,
                    "{name} value {value} y {y} baseline {baseline} height {height}"
                );
            } else if value > 0.0 {
                assert!((y + height - baseline).abs() < 0.1 && height > 0.0);
            } else {
                assert_eq!(height, 0.0);
            }
        }
        if name == "tiny" {
            assert!(
                svg.contains("data-placement=\"above\"")
                    || svg.contains("data-placement=\"below\"")
            );
        } else {
            assert!(svg.contains("data-placement=\"inside\""));
        }
        if name == "negative" || name == "mixed" {
            assert!(svg.contains("data-placement=\"below\""));
        }
    }
}

#[test]
fn full_series_exports_survive_bounded_rendering_and_timed_indexed_axes_are_separate() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 2);
    let mut values = (0..5000).map(|_| 10).collect::<Vec<_>>();
    values[1234] = 999;
    values[4321] = 1;
    fixture.write("sweep-results/000-0/measurements/profile.json",json!({"series":{"profile.latency_ms":values},"series_timestamps":{"profile.latency_ms":(0..5000).map(|index|index*2).collect::<Vec<_>>()}}).to_string());
    fixture.write(
        "sweep-results/001-1/measurements/profile.json",
        json!({"series":{"profile.latency_ms":[5,6,7]}}).to_string(),
    );
    let raw = Fixture::snapshot(&fixture.0.join("sweep-results"));
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let summary: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    assert_eq!(
        summary["benchmarks"][0]["series"]["profile.latency_ms"]
            .as_array()
            .unwrap()
            .len(),
        5000
    );
    assert_eq!(
        summary["benchmarks"][0]["series_timestamps"]["profile.latency_ms"][4999],
        9998.0
    );
    assert_eq!(
        summary["benchmarks"][0]["series_rendering"]["profile.latency_ms"]["source_points"],
        5000
    );
    let timed = fs::read_to_string(report.with_file_name("series-profile.latency_ms.svg")).unwrap();
    assert!(timed.matches("class=\"series-point\"").count() <= series::MAX_RENDERED_POINTS);
    assert!(timed.contains("data-sample-index=\"4999\" data-timestamp=\"9998\""));
    assert!(timed.contains("data-value=\"999\"") && timed.contains("data-value=\"1\""));
    let indexed =
        fs::read_to_string(report.with_file_name("series-index-profile.latency_ms.svg")).unwrap();
    assert!(indexed.contains(">sample (index)</text>"));
    assert!(!indexed.contains("data-timestamp="));
    assert_eq!(Fixture::snapshot(&fixture.0.join("sweep-results")), raw);
}

#[test]
fn unknown_gap_overload_is_explicitly_unavailable_without_truncating_source_data() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let values = (0..6000)
        .map(|index| if index % 2 == 0 { Some(1) } else { None })
        .collect::<Vec<_>>();
    fixture.write(
        "sweep-results/000-0/measurements/profile.json",
        json!({"series":{"profile.latency_ms":values}}).to_string(),
    );
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let summary: Value =
        serde_json::from_slice(&fs::read(report.with_file_name("comparison.json")).unwrap())
            .unwrap();
    assert_eq!(
        summary["benchmarks"][0]["series"]["profile.latency_ms"]
            .as_array()
            .unwrap()
            .len(),
        6000
    );
    assert!(
        summary["benchmarks"][0]["series_rendering"]["profile.latency_ms"]["status"]
            .as_str()
            .unwrap()
            .contains("too many gap")
    );
    let svg = fs::read_to_string(report.with_file_name("series-profile.latency_ms.svg")).unwrap();
    assert!(svg.contains("graph unavailable"));
    assert!(!svg.contains("class=\"series\""));
}

#[test]
#[ignore = "requires an explicitly selected local headless Chromium; no download"]
fn real_headless_browser_qualifies_generated_report_interactions() {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    struct OwnedBrowser {
        child: Option<Child>,
        reaper: crate::process_cleanup::OwnedReaper,
    }
    impl Drop for OwnedBrowser {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                self.reaper.adopt(child);
            }
        }
    }
    let browser = std::env::var_os("ASB_TEST_CHROMIUM")
        .expect("set ASB_TEST_CHROMIUM to an existing Chromium executable");
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write("sweep-results/000-0/measurements/profile.json",json!({"series":{"profile.latency_ms":[1,null,3]},"series_timestamps":{"profile.latency_ms":[0,100,200]}}).to_string());
    let report = generate(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let html = fs::read_to_string(&report).unwrap().replace(
        "</body>",
        &format!(
            "<script>{}</script></body>",
            include_str!("../report_browser_fixture.js")
        ),
    );
    fs::write(&report, html).unwrap();
    let output_path = fixture.0.join("browser-output.html");
    let errors_path = fixture.0.join("browser-errors.log");
    let reaper = crate::process_cleanup::OwnedReaper::new("report-browser-fixture").unwrap();
    let child = Command::new(browser)
        .args([
            "--headless",
            "--no-sandbox",
            "--single-process",
            "--no-zygote",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--metrics-recording-only",
            "--host-resolver-rules=MAP * ~NOTFOUND",
            "--dump-dom",
        ])
        .arg(format!(
            "--user-data-dir={}",
            fixture.0.join("browser-profile").display()
        ))
        .arg(format!("file://{}", report.display()))
        .env_clear()
        .env("HOME", &fixture.0)
        .env("PATH", "/usr/bin:/bin:/snap/bin")
        .env("TMPDIR", &fixture.0)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&output_path).unwrap())
        .stderr(fs::File::create(&errors_path).unwrap())
        .spawn()
        .unwrap();
    let mut owned = OwnedBrowser {
        child: Some(child),
        reaper,
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = owned.child.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "owned browser did not finish within20seconds"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    let output = fs::read_to_string(&output_path).unwrap();
    let errors = fs::read_to_string(&errors_path).unwrap();
    assert!(status.success(), "{status}: {errors}");
    assert!(
        output.contains("data-asb-browser-test=\"passed\""),
        "qualification marker absent: {errors}\n{}",
        output.chars().take(2000).collect::<String>()
    );
}

#[test]
fn comparison_regenerates_cohort_overlap_from_verified_windows_without_reusing_saved_conclusions() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    fixture.write(
        "0.toml",
        "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\nconcurrency=2\n",
    );
    for slot in 1..=2 {
        let base = format!("sweep-results/000-0/measurements-concurrency-{slot}");
        let root = json!({"pid":40+slot,"start_time_ticks":1});
        fixture.write(&format!("{base}/run.json"),json!({"status":"completed","elapsed_ms":10000,"replica_index":slot,"execution_cohort":{"id":"a-123","selected_replicas":2,"admitted_slots":[1,2]}}).to_string());
        fixture.write(&format!("{base}/measurement-target.json"),json!({"schema_version":1,"scope":"agent-process-tree","source":"owned-stopped-native-principal","root":root,"excluded_guardian":{"pid":900,"start_time_ticks":1},"excluded_controller_pid":901}).to_string());
        fixture.write(&format!("{base}/execution-window.json"),json!({"schema_version":1,"status":"observed","scope":"verified-native-agent-principal-lifetime","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"root":root,"live_observations":3,"release_bound_ns":1000000000u64,"start_bound_ns":2000000000u64+slot*1000000000,"end_bound_ns":8000000000u64,"exit_bound_ns":11000000000u64}).to_string());
        fixture.write(
            &format!("{base}/cohort-analysis.json"),
            "{\"peak_live_principals_lower_bound\":999}",
        );
    }
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report = fixture.0.join("results/sweep-comparison");
    let evidence: Value =
        serde_json::from_slice(&fs::read(report.join("cohort-analysis.json")).unwrap()).unwrap();
    assert_eq!(evidence["cohorts"][0]["status"], "observed");
    assert_eq!(
        evidence["cohorts"][0]["peak_live_principals_lower_bound"],
        2
    );
    assert_eq!(
        evidence["cohorts"][0]["multiple_principals_overlap_lower_bound_ms"],
        4000.0
    );
    assert_eq!(
        evidence["cohorts"][0]["completed_agent_phases_per_second_lower_bound"],
        0.2
    );
    let summary: Value =
        serde_json::from_slice(&fs::read(report.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(summary["cohort_analysis"], evidence);
    let html = fs::read_to_string(report.join("report.html")).unwrap();
    assert!(
        html.contains("cohort-analysis.json") && html.contains("Observed agent lifetime overlap")
    );
    let lifetime = fs::read_dir(&report)
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|entry| {
            entry
                .file_name()
                .to_str()
                .filter(|name| name.starts_with("cohort-lifetimes-0001-"))
                .map(str::to_owned)
        })
        .expect("configuration-labeled cohort lifetime graph");
    assert!(html.contains(&lifetime) && html.contains("chart-expand"));
    assert!(lifetime.contains("fixture-fixture-fixture-default-bug-fix-default"));
    let svg = fs::read_to_string(report.join(&lifetime)).unwrap();
    assert!(svg.contains("Replica 1") && svg.contains("Replica 2") && svg.contains("(s)</text>"));
    let window = fixture
        .0
        .join("sweep-results/000-0/measurements-concurrency-2/execution-window.json");
    let mut invalid: Value = serde_json::from_slice(&fs::read(&window).unwrap()).unwrap();
    invalid["clock_domain"] = json!("b".repeat(64));
    fs::write(&window, invalid.to_string()).unwrap();
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let evidence: Value =
        serde_json::from_slice(&fs::read(report.join("cohort-analysis.json")).unwrap()).unwrap();
    assert_eq!(evidence["cohorts"][0]["status"], "unavailable");
    assert_eq!(
        evidence["cohorts"][0]["unavailable_reason"],
        "different_clock_domains"
    );
    assert!(evidence["cohorts"][0]["multiple_principals_overlap_lower_bound_ms"].is_null());
    assert!(!report.join(lifetime).exists());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(window).unwrap()).unwrap(),
        invalid
    );
}

#[test]
fn comparison_preserves_arm_capability_metadata_without_creating_activity_metrics() {
    let fixture = Fixture::new();
    let manifest = fixture.seed("", 1);
    let platform = json!({"schema_version":1,"architecture":"aarch64","status":"discovered","scope":"host_context",
        "cpu_identity":{"schema_version":1,"online_cpus":[0],"midr_by_cpu":{"0":0x481fd010u64},"unavailable_cpus":[]},
        "pmus":[{"name":"armv8_pmuv3_0","domain":"cpu","cpus":"0","events":{"description":"<script>not-markup</script>"}}]});
    fixture.write(
        "sweep-results/000-0/measurements/arm-platform.json",
        platform.to_string(),
    );
    run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
    let report = fixture.0.join("results/sweep-comparison");
    let summary: Value =
        serde_json::from_slice(&fs::read(report.join("comparison.json")).unwrap()).unwrap();
    assert_eq!(summary["benchmarks"][0]["arm_platform"], platform);
    assert!(
        !summary["benchmarks"][0]["metrics"]
            .as_object()
            .unwrap()
            .keys()
            .any(|key| key.contains("midr"))
    );
    let html = fs::read_to_string(report.join("report.html")).unwrap();
    assert!(html.contains("Arm CPU and PMU capabilities"));
    assert!(html.contains("&lt;script&gt;not-markup&lt;/script&gt;"));
    assert!(!html.contains("<script>not-markup</script>"));
}
