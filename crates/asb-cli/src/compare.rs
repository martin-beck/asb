//! Offline HTML/SVG reports for benchmark configurations and sweeps.

use crate::benchmark_paths::{benchmark_stem, checked_benchmark_reference};
use crate::{Error, http_server};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
mod concurrency;
mod coverage;
mod distributions;
mod metric_identity;
use metric_identity::{GraphNames, flatten_numbers, insert_unique, path_key};
mod analysis;
mod columnar;
mod model;
pub(crate) mod outcomes;
mod planning;
mod publication;
mod reconciliation;
mod rendering;
mod series;
mod source;
use model::{ResultSource, RowId, ValidatedReport};
use planning::PreparedReport;
use series::TimeSeries;
#[cfg(test)]
pub(crate) fn test_capture_consistency_report(
    path: &Path,
    run: &Value,
) -> Result<(BTreeMap<String, Value>, String), Error> {
    let (_, _, _, documents) =
        source::load_collectors_for_run(path, true, &mut BTreeMap::new(), run)?;
    let html = rendering::render_session_temporal_summaries(&documents);
    Ok((documents, html))
}

#[cfg(test)]
#[test]
fn turn_observation_partition_report_regenerates_pi_and_opencode() {
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-partition-report-").unwrap();
    let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC",
        "clock_domain":"a".repeat(64),"completed":true,"turn_end_events":1,"total_turns":1,
        "turns":[{"index":1,"start_ns":10,"end_ns":20}]});
    crate::measurements::write_json(&root.join("agent-turns.json"), &boundaries).unwrap();
    crate::measurements::write_json(
        &root.join("turn-measurements.json"),
        &json!({"session_temporal_publication":"current","clock_domain":"a".repeat(64),
            "collectors":{}}),
    )
    .unwrap();
    let mut unknown = serde_json::Map::new();
    for reason in crate::measurements::turn_attribution::TURN_PARTITION_UNKNOWN {
        unknown.insert(reason.into(), 0.into());
    }
    unknown.insert("missing-task-generation".into(), 1.into());
    for source in ["pi-extension-turn-end-v1", "opencode-step-finish-v1"] {
        let timeline = json!({"schema_version":1,"source":source,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"publication":"current",
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":boundaries["turns"]}]});
        let mut observations = serde_json::Map::new();
        for collector in ["apparmor", "landlock"] {
            let quality = if collector == "apparmor" {
                json!({"transport_losses":[0,0,0,0,0]})
            } else {
                json!({"ring_buffer_drops":0,"correlation_overflows":0,"unmatched_entries":0,
                    "lifecycle_gaps":0,"reader_truncations":0})
            };
            observations.insert(
                collector.into(),
                json!({"schema_version":1,"collector":collector,
                "status":"temporal-observation","publication":"current","incomplete_sessions":false,
                "observed":2,"outside_observed_windows":0,"boundary":0,"overlapping_windows":0,
                "invalid_clock_or_interval":0,"incomplete_session_uncertain":0,
                "by_session_turn":[{"session":1,"turn":1,"events":2}],"capture_quality":quality,
                "turn_observation_partition":{"schema_version":1,"status":"temporal-partition",
                    "observed":2,"capture_loss":"no-reported-loss","unknown":unknown,
                    "by_session_turn":[{"session":1,"turn":1,"events":1}]}}),
            );
        }
        let run = json!({"agent_temporal_schema":1,"session_temporal_publication":"current",
            "agent_temporal_timeline":timeline,"agent_temporal_observations":observations});
        let (_, html) = test_capture_consistency_report(&root, &run).unwrap();
        assert_eq!(
            html.matches("Matched 1 of 2 retained agent-tree intervals")
                .count(),
            2,
            "{source}"
        );
        assert!(html.contains("missing-task-generation: 1"));
        for case in ["stale-turn", "excess-count"] {
            let mut bad = run.clone();
            let row = &mut bad["agent_temporal_observations"]["apparmor"]["turn_observation_partition"]
                ["by_session_turn"][0];
            if case == "stale-turn" {
                row["turn"] = 2.into();
            } else {
                row["events"] = 3.into();
            }
            let (_, html) = test_capture_consistency_report(&root, &bad).unwrap();
            assert!(
                html.contains("Turn observation partition unavailable or invalid."),
                "{source} {case}"
            );
            assert_eq!(
                html.matches("Matched 1 of 2 retained agent-tree intervals")
                    .count(),
                1,
                "{source} {case}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
#[cfg(test)]
pub(crate) fn test_capture_consistency_report_with_hook(
    path: &Path,
    run: &Value,
    hook: impl FnOnce(),
) -> Result<BTreeMap<String, Value>, Error> {
    source::load_collectors_for_run_with_admission_hook(path, run, hook)
        .map(|(_, _, _, documents)| documents)
}
#[cfg(test)]
pub(crate) fn test_render_apparmor_details(
    path: &std::path::Path,
    output: &std::path::Path,
) -> Result<bool, Error> {
    let (_, _, _, documents) = source::load_collectors(path, true, &mut BTreeMap::new())?;
    let Some(document) = documents.get("apparmor-complete-event-details") else {
        return Ok(false);
    };
    rendering::write_apparmor_detail_pages(output, 0, document)?;
    Ok(true)
}
#[cfg(test)]
pub(crate) fn test_render_apparmor_after_replacement(
    path: &std::path::Path,
    output: &std::path::Path,
    after_load: impl FnOnce(),
    before_render: impl FnOnce(),
) -> Result<(), Error> {
    let (_, _, _, documents) =
        source::load_collectors_with_hook(path, true, &mut BTreeMap::new(), after_load)?;
    before_render();
    let document = documents
        .get("apparmor-complete-event-details")
        .ok_or_else(|| Error::Input("AppArmor details missing".into()))?;
    rendering::write_apparmor_detail_pages(output, 0, document)
}
#[cfg(test)]
pub(crate) fn test_load_collectors_after_replacement(
    path: &std::path::Path,
    after_load: impl FnOnce(),
) -> Result<BTreeMap<String, Value>, Error> {
    source::load_collectors_with_hook(path, true, &mut BTreeMap::new(), after_load)
        .map(|(_, _, _, documents)| documents)
}
#[cfg(test)]
pub(crate) fn test_render_report_after_replacement(
    manifest: &Path,
    stage: &Path,
    after_load: impl FnOnce(),
) -> Result<(), Error> {
    let loaded = source::load_at(
        manifest
            .to_str()
            .ok_or_else(|| Error::Input("invalid test path".into()))?,
        None,
        None,
    )?;
    after_load();
    let prepared = PreparedReport::prepare(ValidatedReport::validate(loaded)?)?;
    rendering::render(stage, &prepared)
}
#[cfg(test)]
pub(crate) fn test_validate_collector_sources(path: &std::path::Path) -> Result<(), Error> {
    source::load_collectors(path, true, &mut BTreeMap::new()).map(|_| ())
}

#[cfg(test)]
pub(crate) fn test_supervisor_run_report(path: &Path, run: &Value) -> Result<Value, Error> {
    let (_, _, _, mut documents) =
        source::load_collectors_for_run(path, true, &mut BTreeMap::new(), run)?;
    source::attach_supervisor_run_observation(run, &mut documents);
    Ok(documents
        .remove("supervisor-observation-report")
        .unwrap_or(Value::Null))
}

#[cfg(test)]
pub(crate) fn test_native_replay_turn_html(path: &Path, run: &Value) -> Result<String, Error> {
    let (_, _, _, mut documents) =
        source::load_collectors_for_run(path, true, &mut BTreeMap::new(), run)?;
    source::attach_supervisor_run_observation(run, &mut documents);
    Ok(rendering::test_native_replay_turn_html(&documents))
}

use source::read_json;
pub(crate) use source::{
    open_apparmor_capture, open_landlock_capture, read_apparmor_detail_page,
    read_apparmor_evidence, read_collector_evidence, read_detail_page_bounded,
    read_evidence_snapshots,
};
const PLOT_TOP: f64 = 70.0;
const PLOT_BOTTOM: f64 = 390.0;
const PLOT_RIGHT: f64 = 880.0;

#[derive(Debug)]
pub(super) struct BenchmarkData {
    approximate_replay: bool,
    replay_selection: Option<crate::runner::ReplaySelection>,
    observation: crate::process_termination::Observation,
    native_replay_consumed: Option<bool>,
    id: RowId,
    execution: Option<Value>,
    planned_normalization_policy: Option<crate::project::replay_normalization::PolicyDescriptor>,
    normalization_observation: Option<Value>,
    planning: Option<Value>,
    effective_budgets: Option<Value>,
    legacy_evaluation_provenance: Option<crate::workloads::outcome::LegacyEvaluationProvenance>,
    execution_plan_fingerprint: Option<String>,
    module: Option<crate::workloads::contracts::ModuleDescriptor>,
    benchmark_outcome: Option<crate::workloads::outcome::BenchmarkOutcome>,
    result_source: ResultSource,
    reconciled: bool,
    replica_index: Option<usize>,
    execution_cohort: Option<crate::measurements::ExecutionCohort>,
    label: String,
    directory: PathBuf,
    agent: String,
    workload: String,
    /// Configured replica population, distinct from actual cohort evidence.
    configured_concurrency: usize,
    task: Option<crate::workloads::TaskIdentity>,
    selection: Option<crate::workloads::TaskSelection>,
    evaluation_completed: bool,
    workload_evaluation: String,
    provider: String,
    /// Kept separate from `model`: pricing is keyed only by the raw provider model id.
    thinking_effort: Option<crate::benchmark::ThinkingEffort>,
    model: String,
    metrics: BTreeMap<String, f64>,
    series: BTreeMap<String, TimeSeries>,
    host_metadata: Option<Value>,
    components: Option<Value>,
    collector_documents: BTreeMap<String, Value>,
    status: Option<String>,
    artifacts: Vec<String>,
    artifact_sources: BTreeMap<String, PathBuf>,
    preview_measurement_dir: Option<PathBuf>,
}

fn trial_label(benchmark: &BenchmarkData) -> &str {
    benchmark
        .task
        .as_ref()
        .map(|task| task.task_id.as_str())
        .or_else(|| {
            benchmark
                .selection
                .as_ref()
                .map(|selection| selection.task_id.as_str())
        })
        .unwrap_or("default")
}

fn chart_label(benchmark: &BenchmarkData) -> String {
    let trial = trial_label(benchmark);
    format!("{}:{trial}", benchmark.workload)
}

fn model_display(benchmark: &BenchmarkData) -> String {
    format!(
        "{}:{}",
        benchmark.model,
        benchmark
            .thinking_effort
            .map_or("default", crate::benchmark::ThinkingEffort::as_str)
    )
}

fn attempt_label(benchmark: &BenchmarkData) -> String {
    let mut parts = vec![format!(
        "run {}",
        benchmark.id.configuration.saturating_add(1)
    )];
    if let Some(batch) = benchmark.id.batch {
        parts.push(format!("batch {}", batch.saturating_add(1)));
    }
    if benchmark.replica_index.is_some() || benchmark.id.replica != 0 {
        parts.push(format!(
            "replica {}",
            benchmark.id.replica.saturating_add(1)
        ));
    }
    parts.join(" · ")
}

/// Report a benchmark's recorded results or compare the members of a sweep.
#[cfg(test)]
pub fn run(path: &str, output: &mut dyn Write) -> Result<(), Error> {
    generate(path, output).map(|_| ())
}

/// Generate a report while retaining normal run/sweep output discipline.
///
/// Automatic comparison must still tell the user where the shareable report
/// and Perfetto views are.  The quiet execution paths deliberately omit the
/// chart summary, backups, and installer chatter, so relay only those stable
/// public links.
pub(crate) fn run_links_at(
    path: &str,
    invocation: &Path,
    output: &mut dyn Write,
) -> Result<(), Error> {
    let (report, links) = generate_at_with_links(path, invocation, &mut std::io::sink(), false)?;
    writeln!(output, "HTML report path: {}", report.display()).map_err(crate::io_error)?;
    write_public_links(links, output)
}

/// The active sweep already holds its source owner; borrowing that owner keeps
/// it alive across comparison without recursively acquiring the same lock.
pub(crate) fn run_in_sweep(
    path: &str,
    output_parent: &Path,
    invocation: Option<&Path>,
    output: &mut dyn Write,
    _owner: &crate::sweep::lock::OutputLock,
) -> Result<(), Error> {
    generate_owned_with_links(path, Some(output_parent), invocation, output, false).map(|_| ())
}

pub(crate) fn run_links_in_sweep(
    path: &str,
    output_parent: &Path,
    invocation: Option<&Path>,
    output: &mut dyn Write,
    _owner: &crate::sweep::lock::OutputLock,
) -> Result<(), Error> {
    let (report, links) = generate_owned_with_links(
        path,
        Some(output_parent),
        invocation,
        &mut std::io::sink(),
        false,
    )?;
    writeln!(output, "HTML report path: {}", report.display()).map_err(crate::io_error)?;
    write_public_links(links, output)
}

fn write_public_links(links: Vec<(String, String)>, output: &mut dyn Write) -> Result<(), Error> {
    for (label, href) in links {
        writeln!(output, "{label}: {href}").map_err(crate::io_error)?;
    }
    Ok(())
}

/// Generate an offline report for either a benchmark or a sweep manifest.
#[cfg(test)]
pub(crate) fn generate(path: &str, output: &mut dyn Write) -> Result<PathBuf, Error> {
    generate_with_links(path, output, false).map(|(path, _)| path)
}

pub(crate) fn generate_at(
    path: &str,
    invocation: &Path,
    output: &mut dyn Write,
    parquet: bool,
) -> Result<PathBuf, Error> {
    let (report, _) = generate_at_with_links(path, invocation, output, parquet)?;
    writeln!(output, "HTML report path: {}", report.display()).map_err(crate::io_error)?;
    Ok(report)
}

fn generate_at_with_links(
    path: &str,
    invocation: &Path,
    output: &mut dyn Write,
    parquet: bool,
) -> Result<(PathBuf, Vec<(String, String)>), Error> {
    let source = Path::new(path);
    if source.file_name().is_some_and(|name| name == "plan.json") {
        return generate_with_links(path, output, parquet);
    }
    let anchor = crate::project::configuration_anchor(source, Some(invocation))?;
    if anchor == source {
        let _owner = crate::sweep::lock::OutputLock::for_comparison(source)?;
        return generate_owned_with_links(path, None, Some(invocation), output, parquet);
    }
    let parent = anchor.parent().unwrap_or_else(|| Path::new("."));
    let stem = anchor
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("sweep");
    let _owner = crate::sweep::lock::OutputLock::acquire_for_source(parent, stem, source)?;
    generate_owned_with_links(path, Some(parent), Some(invocation), output, parquet)
}

fn generate_with_links(
    path: &str,
    output: &mut dyn Write,
    parquet: bool,
) -> Result<(PathBuf, Vec<(String, String)>), Error> {
    let _owner = crate::sweep::lock::OutputLock::for_comparison(Path::new(path))?;
    generate_owned_with_links(path, None, None, output, parquet)
}

fn generate_owned_with_links(
    path: &str,
    output_parent: Option<&Path>,
    invocation: Option<&Path>,
    output: &mut dyn Write,
    parquet: bool,
) -> Result<(PathBuf, Vec<(String, String)>), Error> {
    let loaded = source::load_at(path, output_parent, invocation)?;
    let mut validated = ValidatedReport::validate(loaded)?;
    #[cfg(test)]
    pipeline_tests::after_sources_loaded();
    let mut files = vec![
        "comparison.json".into(),
        "cohort-analysis.json".into(),
        "report.html".into(),
    ];
    if parquet {
        files.push("observations.parquet".into());
    }
    let mut publisher = publication::Publisher::begin(&validated.request.comparison_dir, files)?;
    snapshot_report_artifacts(&mut validated, &mut publisher)?;
    let mut prepared = PreparedReport::prepare(validated)?;
    publisher.add_files(prepared.graph_names())?;
    publisher.add_files(rendering::agent_report_files(&prepared))?;
    publisher.add_files(rendering::apparmor_detail_page_files(&prepared))?;
    publisher.add_files(concurrency::report_files(&prepared))?;
    let staging = publisher.stage().to_owned();
    rendering::render(publisher.stage(), &prepared)?;
    if parquet {
        columnar::publish(publisher.stage(), &prepared)?;
    }
    let published = publisher.commit()?;
    for row in &mut prepared.data.rows {
        for source in row.artifact_sources.values_mut() {
            if let Ok(relative) = source.strip_prefix(&staging) {
                *source = relative.to_owned();
            }
        }
    }
    let traces = prepared
        .data
        .rows
        .iter()
        .flat_map(|benchmark| benchmark.artifact_sources.iter())
        .filter_map(|(name, source)| {
            let source = published_artifact_source(&published.report, source);
            crate::collectors::report_artifact_links(name, &source)
                .iter()
                .any(|link| link.primary.is_some())
                .then_some(source)
        })
        .collect();
    let server = http_server::start_for_report(&published.report, traces, output)?;
    writeln!(
        output,
        "Compared {} benchmarks; wrote {} graphs, report.html, and {}",
        prepared.data.rows.len(),
        prepared.graphs.len(),
        prepared.data.request.comparison_dir.display()
    )
    .map_err(|error| published.confirmation_error(error))?;
    if let Some(backup) = &published.backup {
        writeln!(output, "Previous report preserved at {}", backup.display())
            .map_err(|error| published.confirmation_error(error))?;
    }
    if published.recoverable_fallback {
        writeln!(output,"Report published using recoverable replacement, not atomic exchange; a brief destination-absence/crash window was possible. The previous report backup was retained.").map_err(|error|published.confirmation_error(error))?;
    }
    let mut links = vec![(
        "Result report".to_owned(),
        server.report_url(&published.report),
    )];
    links.extend(collector_report_links(&prepared, &published.report));
    let mut viewers = BTreeSet::new();
    for trace in server.traces() {
        let Some(name) = trace.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        append_primary_links(
            &mut links,
            &mut viewers,
            trace,
            server.trace_url(trace),
            crate::collectors::report_artifact_links(name, trace),
        );
    }
    links.extend(viewers);
    for (label, href) in &links {
        writeln!(output, "{label}: {href}").map_err(|error| published.confirmation_error(error))?;
    }
    Ok((published.report, links))
}

fn append_primary_links(
    links: &mut Vec<(String, String)>,
    viewers: &mut BTreeSet<(String, String)>,
    path: &Path,
    url: Option<String>,
    artifacts: Vec<crate::collectors::ReportArtifactLink>,
) {
    for link in artifacts {
        if let Some(primary) = link.primary {
            if let Some(url) = &url {
                links.push((primary.download_label.into(), url.clone()));
            } else {
                links.push((primary.file_label.into(), path.display().to_string()));
            }
            viewers.insert((link.label.to_owned(), link.href));
        }
    }
}

fn published_artifact_source(report: &Path, source: &Path) -> PathBuf {
    if source.is_absolute() {
        source.to_owned()
    } else {
        report
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(source)
    }
}

fn collector_report_links(prepared: &PreparedReport, report: &Path) -> BTreeSet<(String, String)> {
    prepared
        .data
        .rows
        .iter()
        .flat_map(|benchmark| benchmark.artifact_sources.iter())
        .flat_map(|(name, source)| {
            crate::collectors::report_artifact_links(
                name,
                &published_artifact_source(report, source),
            )
        })
        .filter(|link| link.primary.is_none())
        .map(|link| (link.label.to_owned(), link.href))
        .collect()
}
/// Invoke the platform opener without a shell; report paths are never commands.
pub(crate) fn open_report(path: &Path) -> Result<(), Error> {
    let path = path.canonicalize().map_err(crate::io_error)?;
    #[cfg(target_os = "macos")]
    let mut command = std::process::Command::new("open");
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = std::process::Command::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut command = std::process::Command::new("xdg-open");
    let status = command.arg(&path).status().map_err(|error| Error::Run(format!(
        "report created at {}, but the default browser could not be opened: {error}; open this HTML file in your browser", path.display())))?;
    if !status.success() {
        return Err(Error::Run(format!(
            "report created at {}, but the browser opener failed ({status}); open this HTML file in your browser",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
fn benchmark_identity(path: &Path) -> Result<(String, String, String, String, usize), Error> {
    benchmark_identity_text(path, &source::read_benchmark_text(path)?)
}
fn benchmark_identity_text(
    path: &Path,
    text: &str,
) -> Result<(String, String, String, String, usize), Error> {
    let value: toml::Value = toml::from_str(text).map_err(|error| {
        Error::Input(format!(
            "cannot parse benchmark {}: {error}",
            path.display()
        ))
    })?;
    let table = value
        .as_table()
        .ok_or_else(|| Error::Input(format!("benchmark {} is not a TOML table", path.display())))?;
    let field = |name: &str| {
        table
            .get(name)
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::Input(format!(
                    "benchmark {} is missing string field `{name}`",
                    path.display()
                ))
            })
    };
    let concurrency = match table.get("concurrency") {
        None => 1,
        Some(value) => value
            .as_integer()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=crate::benchmark::MAX_CONCURRENCY).contains(n))
            .ok_or_else(|| {
                Error::Input(format!(
                    "benchmark {} concurrency must be an integer from 1 through {}",
                    path.display(),
                    crate::benchmark::MAX_CONCURRENCY
                ))
            })?,
    };
    Ok((
        field("agent")?,
        field("workload")?,
        field("provider")?,
        field("model")?,
        concurrency,
    ))
}

fn collect_private_artifacts(
    path: &Path,
    depth: usize,
    seen: &mut BTreeSet<PathBuf>,
    paths: &mut BTreeSet<PathBuf>,
    remaining: &mut usize,
    pinned: &mut Vec<fs::File>,
    directories: &mut Vec<PrivateDirectorySnapshot>,
) -> std::io::Result<()> {
    let physical = path.canonicalize()?;
    if !seen.insert(physical.clone()) {
        return Ok(());
    }
    let metadata = fs::metadata(&physical)?;
    if metadata.is_file() {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let file = options.open(&physical)?;
        let opened = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (metadata.dev(), metadata.ino()) != (opened.dev(), opened.ino()) {
                return Err(std::io::Error::other(
                    "private artifact changed during scan",
                ));
            }
        }
        if !opened.is_file() {
            return Err(std::io::Error::other(
                "private artifact changed during scan",
            ));
        }
        #[cfg(test)]
        pipeline_tests::after_private_artifact_open(&physical);
        paths.insert(physical);
        pinned.push(file);
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(std::io::Error::other("unsupported private artifact"));
    }
    if depth > 4 {
        return Err(std::io::Error::other("private artifact depth exceeded"));
    }
    let directory = fs::File::open(&physical)?;
    let before = directory.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (metadata.dev(), metadata.ino()) != (before.dev(), before.ino()) {
            return Err(std::io::Error::other(
                "private artifact directory changed during scan",
            ));
        }
    }
    if !before.is_dir() {
        return Err(std::io::Error::other(
            "private artifact directory changed during scan",
        ));
    }
    for entry in fs::read_dir(&physical)? {
        if *remaining == 0 {
            return Err(std::io::Error::other("private artifact limit exceeded"));
        }
        *remaining -= 1;
        collect_private_artifacts(
            &entry?.path(),
            depth + 1,
            seen,
            paths,
            remaining,
            pinned,
            directories,
        )?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = directory.metadata()?;
        let current = fs::metadata(&physical)?;
        let signature = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        if signature(&before) != signature(&after) || signature(&after) != signature(&current) {
            return Err(std::io::Error::other(
                "private artifact directory changed during scan",
            ));
        }
    }
    directories.push(PrivateDirectorySnapshot {
        path: physical,
        file: directory,
        metadata: before,
    });
    Ok(())
}

struct PrivateDirectorySnapshot {
    path: PathBuf,
    file: fs::File,
    metadata: fs::Metadata,
}

struct PrivateArtifactIdentities {
    paths: BTreeSet<PathBuf>,
    _pinned: Vec<fs::File>,
    has_diagnostic: bool,
    directories: Vec<PrivateDirectorySnapshot>,
    #[cfg(unix)]
    inodes: BTreeSet<(u64, u64)>,
}

impl PrivateArtifactIdentities {
    fn validate_directories(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let signature = |m: &fs::Metadata| {
                (
                    m.dev(),
                    m.ino(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                )
            };
            for directory in &self.directories {
                if signature(&directory.metadata) != signature(&directory.file.metadata()?)
                    || signature(&directory.metadata) != signature(&fs::metadata(&directory.path)?)
                {
                    return Err(std::io::Error::other(
                        "private artifact directory changed after scan",
                    ));
                }
            }
        }
        Ok(())
    }
    fn contains_opened(&self, file: &fs::File) -> std::io::Result<bool> {
        self.validate_directories()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            Ok(self.inodes.contains(&(metadata.dev(), metadata.ino())))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            if self.paths.is_empty() {
                Ok(false)
            } else {
                Err(std::io::Error::other(
                    "private artifact identity unavailable",
                ))
            }
        }
    }
    fn contains(&self, path: &Path) -> std::io::Result<bool> {
        self.validate_directories()?;
        let physical = path.canonicalize()?;
        if self.paths.contains(&physical) {
            return Ok(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::metadata(physical)?;
            if self.inodes.contains(&(metadata.dev(), metadata.ino())) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn private_artifact_identities(
    measurement_dir: &Path,
) -> std::io::Result<PrivateArtifactIdentities> {
    let mut private_identity_paths = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut remaining = 4096;
    let mut pinned = Vec::new();
    let mut directories = Vec::new();
    let mut has_diagnostic = false;
    let root = fs::File::open(measurement_dir)?;
    let before = root.metadata()?;
    {
        let entries = fs::read_dir(measurement_dir)?;
        for entry in entries {
            let entry = entry?;
            if remaining == 0 {
                return Err(std::io::Error::other("private artifact limit exceeded"));
            }
            remaining -= 1;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let private_directory = name.trim_start_matches('.');
            if !(private_directory.starts_with("native-replay-identity-pages-")
                || private_directory.starts_with("opencode-tool-hook-diagnostic-")
                || matches!(
                    name.as_ref(),
                    "opencode-tool-hook-diagnostic.json"
                        | "apparmor-capture-admission.json"
                        | "landlock-capture-admission.json"
                ))
            {
                continue;
            }
            has_diagnostic |= private_directory.starts_with("opencode-tool-hook-diagnostic-")
                || name == "opencode-tool-hook-diagnostic.json";
            collect_private_artifacts(
                &entry.path(),
                0,
                &mut seen,
                &mut private_identity_paths,
                &mut remaining,
                &mut pinned,
                &mut directories,
            )?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = root.metadata()?;
        let current = fs::metadata(measurement_dir)?;
        if (
            before.dev(),
            before.ino(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) || (
            after.dev(),
            after.ino(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            current.dev(),
            current.ino(),
            current.mtime(),
            current.mtime_nsec(),
            current.ctime(),
            current.ctime_nsec(),
        ) {
            return Err(std::io::Error::other(
                "private artifact directory changed during scan",
            ));
        }
    }
    directories.push(PrivateDirectorySnapshot {
        path: measurement_dir.to_path_buf(),
        file: root,
        metadata: before,
    });
    #[cfg(unix)]
    let private_identity_inodes = {
        use std::os::unix::fs::MetadataExt;
        let mut inodes = BTreeSet::new();
        for file in &pinned {
            let metadata = file.metadata()?;
            inodes.insert((metadata.dev(), metadata.ino()));
        }
        inodes
    };
    Ok(PrivateArtifactIdentities {
        paths: private_identity_paths,
        _pinned: pinned,
        has_diagnostic,
        directories,
        #[cfg(unix)]
        inodes: private_identity_inodes,
    })
}

fn artifact_inventory(sweep_parent: &Path, measurement_dir: &Path) -> Vec<(String, PathBuf)> {
    artifact_inventory_impl(sweep_parent, measurement_dir, true)
}

fn artifact_inventory_impl(
    sweep_parent: &Path,
    measurement_dir: &Path,
    inject_hook: bool,
) -> Vec<(String, PathBuf)> {
    let mut files = Vec::new();
    let Ok(private_identities) = private_artifact_identities(measurement_dir) else {
        return Vec::new();
    };
    // Older operation documents and standalone supervisor receipts may retain
    // private identities. Keep the evidence but do not publish aliases either.
    let private_documents = [
        "operation-events.json",
        "supervisor-marker-observation.json",
        "apparmor-session-temporal.json",
        "landlock-session-temporal.json",
        "apparmor-supervisor-session-temporal.json",
        "landlock-supervisor-session-temporal.json",
        "agent-sessions.json",
        "callback-window-evidence.json",
        "opencode-tool-hook-diagnostic.json",
        "apparmor-capture-admission.json",
        "landlock-capture-admission.json",
    ]
    .map(|name| measurement_dir.join(name));
    let private_document_identities: BTreeSet<_> = private_documents
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    #[cfg(unix)]
    let private_document_inodes: BTreeSet<_> = {
        use std::os::unix::fs::MetadataExt;
        private_documents
            .iter()
            .filter_map(|path| fs::metadata(path).ok())
            .map(|metadata| (metadata.dev(), metadata.ino()))
            .collect()
    };
    // Measurement artifacts are the primary evidence for a comparison. Add
    // them before the bounded recursive inventory so a large external
    // workload workspace cannot crowd collector artifacts out of the
    // HTML report's artifact links.
    if let Ok(entries) = fs::read_dir(measurement_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(crate::collectors::prioritizes_artifact)
            {
                files.push(path);
            }
        }
    }
    // Do not inventory external workload workspaces; only measurement output
    // is comparison evidence and should appear in the report.
    collect_artifacts(measurement_dir, 0, &mut files);
    files.sort();
    files.dedup();
    files
        .into_iter()
        .filter(|path| path.file_name().and_then(|name| name.to_str()) != Some("run.json"))
        .filter(|path| !private_documents.contains(path))
        .filter(|path| {
            !path.components().any(|component| {
                component
                    .as_os_str()
                    .to_string_lossy()
                    .trim_start_matches('.')
                    .starts_with("native-replay-identity-pages-")
                    || component
                        .as_os_str()
                        .to_string_lossy()
                        .trim_start_matches('.')
                        .starts_with("opencode-tool-hook-diagnostic-")
            })
        })
        .filter_map(|path| {
            let physical = path.canonicalize().ok()?;
            if private_document_identities.contains(&physical)
                || private_identities.contains(&physical).unwrap_or(true)
            {
                return None;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if fs::metadata(&physical).ok().is_some_and(|metadata| {
                    private_document_inodes.contains(&(metadata.dev(), metadata.ino()))
                }) {
                    return None;
                }
            }
            #[cfg(test)]
            if inject_hook {
                pipeline_tests::after_artifact_identity_check(&physical);
            }
            #[cfg(not(test))]
            let _ = inject_hook;
            let relative = relative_artifact(sweep_parent, &physical)?;
            Some((
                format!("../../{}", relative.to_string_lossy().replace('\\', "/")),
                physical,
            ))
        })
        .collect()
}

// Copy from the checked descriptor, never from a path reopened after checking.
// Publication owns the copies; mutations of source paths cannot redirect links
// or derived flamegraph readers after this point.
fn snapshot_report_artifacts(
    data: &mut ValidatedReport,
    publisher: &mut publication::Publisher,
) -> Result<(), Error> {
    use sha2::{Digest, Sha256};
    const FILE_LIMIT: u64 = 64 * 1024 * 1024;
    const TOTAL_LIMIT: u64 = 512 * 1024 * 1024;
    let mut total = 0u64;
    let mut index = 0usize;
    let mut omitted = 0usize;
    let mut rewrites = BTreeMap::new();
    let mut snapshot_paths = BTreeMap::new();
    let mut omitted_keys = BTreeSet::new();
    let mut omitted_rows = BTreeSet::new();
    let mut have_diagnostic = false;
    let mut href_counts = BTreeMap::<String, usize>::new();
    for row in &data.rows {
        for href in row.artifact_sources.keys() {
            *href_counts.entry(href.clone()).or_default() += 1;
        }
    }
    for row in &mut data.rows {
        if row.artifact_sources.is_empty() {
            continue;
        }
        let directory = row
            .preview_measurement_dir
            .as_deref()
            .ok_or_else(|| Error::Input("artifact measurement directory is unavailable".into()))?;
        let private = private_artifact_identities(directory).map_err(|error| {
            Error::Input(format!(
                "cannot inspect private measurement artifacts: {error}"
            ))
        })?;
        if !private.has_diagnostic {
            continue;
        }
        have_diagnostic = true;
        if row
            .artifact_sources
            .keys()
            .any(|href| href_counts.get(href).copied().unwrap_or_default() > 1)
        {
            return Err(Error::Input(
                "private report artifact link is shared by multiple benchmark rows; cannot safely identify its source".into(),
            ));
        }
        // A same-path row without this diagnostic cannot keep a live link to
        // the same mutable file. Hide shared aliases unless a later checked
        // snapshot replaces them.
        omitted_keys.extend(row.artifact_sources.keys().cloned());
        for old in row.artifact_sources.keys() {
            data.previews.remove(old);
        }
        let current: BTreeMap<_, _> =
            artifact_inventory_impl(&data.request.parent, directory, false)
                .into_iter()
                .collect();
        if current != row.artifact_sources {
            return Err(Error::Input(
                "report artifact inventory changed before private snapshot".into(),
            ));
        }
        let mut sources = BTreeMap::new();
        let mut artifacts = Vec::new();
        for (old_href, path) in &row.artifact_sources {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                omitted += 1;
                omitted_rows.insert(row.label.clone());
                continue;
            }
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            let mut input = options.open(path).map_err(|error| {
                Error::Input(format!(
                    "cannot open report artifact {}: {error}",
                    path.display()
                ))
            })?;
            if private.contains_opened(&input).map_err(|error| {
                Error::Input(format!("cannot inspect measurement identity: {error}"))
            })? {
                return Err(Error::Input(
                    "private measurement artifact cannot be published".into(),
                ));
            }
            let metadata = input.metadata().map_err(crate::io_error)?;
            if !metadata.is_file() {
                return Err(Error::Input(format!(
                    "report artifact {} is not a regular file",
                    path.display()
                )));
            }
            let remaining = TOTAL_LIMIT
                .checked_sub(total)
                .ok_or_else(|| Error::Input("report artifact aggregate limit exceeded".into()))?;
            if metadata.len() > FILE_LIMIT.min(remaining) {
                omitted += 1;
                omitted_rows.insert(row.label.clone());
                continue;
            }
            let mut identity = Sha256::new();
            identity.update(old_href.as_bytes());
            identity.update(path.to_string_lossy().as_bytes());
            let digest = format!("{:x}", identity.finalize());
            index += 1;
            let relative = format!("artifact-{digest}-{index:08}/{name}");
            let target = publisher.create_artifact(&relative)?;
            let mut output = target;
            let copied = std::io::copy(
                &mut (&mut input).take(FILE_LIMIT.min(remaining) + 1),
                &mut output,
            )
            .map_err(crate::io_error)?;
            if copied > FILE_LIMIT.min(remaining) {
                return Err(Error::Input("report artifact grew beyond its limit".into()));
            }
            output.sync_all().map_err(crate::io_error)?;
            private.validate_directories().map_err(|error| {
                Error::Input(format!("cannot inspect measurement identity: {error}"))
            })?;
            total += copied;
            let href = relative.clone();
            rewrites.insert(old_href.clone(), href.clone());
            snapshot_paths.insert(old_href.clone(), publisher.stage().join(&relative));
            artifacts.push(href.clone());
            sources.insert(href, publisher.stage().join(&relative));
        }
        row.artifacts = artifacts;
        row.artifact_sources = sources;
    }
    if !have_diagnostic {
        return Ok(());
    }
    for row in &mut data.rows {
        let mut sources = BTreeMap::new();
        for (old, source) in std::mem::take(&mut row.artifact_sources) {
            if omitted_keys.contains(&old) && !snapshot_paths.contains_key(&old) {
                continue;
            }
            let source = snapshot_paths.get(&old).cloned().unwrap_or(source);
            let href = rewrites.get(&old).cloned().unwrap_or(old);
            sources.insert(href, source);
        }
        row.artifacts = sources.keys().cloned().collect();
        row.artifact_sources = sources;
    }
    for row in &data.rows {
        for href in row.artifact_sources.keys() {
            rewrites.entry(href.clone()).or_insert_with(|| href.clone());
        }
    }
    data.previews = std::mem::take(&mut data.previews)
        .into_iter()
        .filter_map(|(old, preview)| rewrites.get(&old).cloned().map(|new| (new, preview)))
        .collect();
    for row in &data.rows {
        if row.result_source == ResultSource::RecoveredOfficialGrade {
            continue;
        }
        for (href, snapshot) in &row.artifact_sources {
            if !snapshot.starts_with(publisher.stage()) {
                continue;
            }
            let name = href.rsplit('/').next().unwrap_or(href);
            if !matches!(
                crate::collectors::display_artifact(name),
                Some(crate::collectors::ArtifactDisplay::Svg { .. })
            ) {
                continue;
            }
            if name == "flamegraph.svg" {
                if row.id.replica == 1
                    && row.replica_index.is_none_or(|replica| replica == 1)
                    && let Some(svg) = source::read_flamegraph_preview(snapshot, href)?
                {
                    data.previews.insert(href.clone(), svg);
                }
            } else {
                data.previews
                    .insert(href.clone(), source::read_svg(snapshot, href)?);
            }
        }
    }
    if omitted != 0 {
        eprintln!(
            "ASB: {omitted} report artifact(s) omitted because the private-evidence snapshot limit was reached; original measurements remain available in the project"
        );
        for row in &mut data.rows {
            if omitted_rows.contains(&row.label) {
                let notice = "Some report downloads were omitted because the private-evidence snapshot limit was reached; original measurements remain in the project.";
                row.status = Some(
                    row.status
                        .as_ref()
                        .map_or_else(|| notice.to_owned(), |status| format!("{status}; {notice}")),
                );
            }
        }
    }
    Ok(())
}

fn relative_artifact(base: &Path, path: &Path) -> Option<PathBuf> {
    // A standalone config and its project-scoped captures may be in sibling
    // directories. Keep those links portable, including absolute capture paths.
    let base = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    let base = base.canonicalize().ok()?;
    // Do not resolve a checked artifact a second time while constructing the
    // link. Published paths remain mutable; this is not a custody guarantee.
    if !path.is_absolute() || fs::symlink_metadata(path).is_err() {
        return None;
    }
    let base: Vec<_> = base.components().collect();
    let path: Vec<_> = path.components().collect();
    let shared = base.iter().zip(&path).take_while(|(a, b)| a == b).count();
    if shared == 0 {
        return None;
    }
    let mut relative = PathBuf::new();
    for _ in shared..base.len() {
        relative.push("..");
    }
    for component in &path[shared..] {
        relative.push(component.as_os_str());
    }
    Some(relative)
}

fn collect_artifacts(path: &Path, depth: usize, output: &mut Vec<PathBuf>) {
    if depth > 4 || output.len() >= 256 {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let child = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let name = name.trim_start_matches('.');
        if name.starts_with("native-replay-identity-pages-")
            || name.starts_with("opencode-tool-hook-diagnostic-")
        {
            continue;
        }
        if child.is_file() {
            output.push(child);
        } else if child.is_dir() {
            collect_artifacts(&child, depth + 1, output);
        }
        if output.len() >= 256 {
            return;
        }
    }
}

fn write_html_report(stage: &Path, prepared: &PreparedReport) -> Result<(), Error> {
    let benchmarks = &prepared.data.rows;
    let report_agents = benchmarks
        .iter()
        .map(|benchmark| benchmark.agent.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let graphs = prepared.graph_names();
    let aggregate = benchmarks.iter().any(|row| row.configured_concurrency > 1);
    let selection_mode = prepared
        .data
        .request
        .plan
        .as_ref()
        .map(|plan| plan.execution_mode.as_str())
        .or_else(|| {
            prepared
                .data
                .request
                .campaign
                .as_ref()
                .and_then(|campaign| campaign["execution_mode"].as_str())
        });
    let scheduling = prepared
        .data
        .request
        .plan
        .as_ref()
        .and_then(|plan| plan.scheduling);
    let dimensions = &prepared.dimensions;
    let dispatch_groups = &prepared.dispatch_groups;

    let mut html = String::from(HTML_HEAD);
    html = html.replacen(
        "</style></head>",
        &format!(
            "{}\n{}\n{}\n{}\n{}\n</style></head>",
            INTERACTIVE_STYLE, HIGHLIGHT_STYLE, MODAL_STYLE, INLINE_SVG_STYLE, JSON_DETAILS_STYLE
        ),
        1,
    );
    html.push_str("<main class=\"shell\">");
    if let Some(scheduling) = scheduling {
        html.push_str(&format!("<p class=\"scheduling\">Sweep scheduling: up to {} distinct configurations; {} active attempt slots, including replicas. Concurrent tasks share host resources.</p>", scheduling.jobs, scheduling.max_active_attempts));
    }
    html.push_str("<header class=\"hero\"><p class=\"eyebrow\">ASB BENCHMARK REPORT</p><h1>Benchmark comparison</h1><p>Explore recorded benchmark results and measurements. Use the filters to focus the report without rerunning anything.</p></header>");
    if aggregate {
        html.push_str("<section><a href=\"#replica-distributions\">Jump to concurrency distributions by agent and trial</a></section>");
    }
    html.push_str(&analysis::cohort_html(&prepared.cohort_analysis));
    let landlock_report = if prepared
        .data
        .rows
        .iter()
        .any(|row| row.collector_documents.contains_key("landlock"))
    {
        " The <a href=\"landlock-analysis-report.html\">Landlock interface usage report</a> lists process-tree-scoped candidate interface checks separately."
    } else {
        ""
    };
    html.push_str(&format!("<section class=\"explain\"><strong>Derived reports</strong><p>Compare agents across every collected scalar without the individual benchmark rows: <a href=\"agent-summary-report.html\">mean, median, and p95</a> · <a href=\"agent-distribution-report.html\">sorted value distributions</a> · <a href=\"agent-histogram-report.html\">histograms</a>. For bottleneck analysis across configured replica counts, open the <a href=\"concurrency-report.html\">per-agent concurrency scaling report</a> or the <a href=\"agent-concurrency-report.html\">cross-agent concurrency report</a>. Compare collector observations across execution turns in the <a href=\"agent-turn-report.html\">agent turn report</a>.{landlock_report}</p></section>"));
    if let Some(intent) = prepared
        .data
        .request
        .plan
        .as_ref()
        .and_then(|plan| plan.execution.as_ref())
    {
        html.push_str(&format!("<p>Each configuration selected {} sequential batches at its configured concurrency. Every planned execution remains a separate row. Shared replay seeds apply only to bundled inputs; legacy sampling stays unknown. Response replay does not measure current provider latency or live model quality.</p>", intent.repeat));
    }
    let coverage = &prepared.evaluation;
    html.push_str("<p>Declared planning and controller caps are recorded separately in comparison.json, not plotted as measurements. Missing policy metadata remains unknown.</p>");
    html.push_str(&format!("<section class=\"explain\"><strong>Evaluation coverage</strong><p>Execution mode: {}.</p><p>{}/{} eligible selected attempts evaluated; {} have no completed evaluation. {} attempts are unscored. {}</p><p>Partial results are not a complete-population benchmark score. See population_coverage in comparison.json for dataset selection, unique tasks and complete one-attempt-per-task scores.</p></section>",
        escape(selection_mode.unwrap_or("unknown")),
        coverage.evaluated_attempts, coverage.eligible_selected_attempts, coverage.unevaluated_attempts, coverage.unscored_attempts,
        if prepared.data.request.plan.is_some() {"Pre-run task selection is preserved and matches the configurations."} else if prepared.data.request.campaign.is_some() {"Saved campaign slots are enumerated; repeated attempts do not establish a complete one-attempt-per-task population score."} else {"No pre-run selection snapshot exists; dataset completeness cannot be established from these legacy records."}));
    html.push_str(&coverage::html_table(&prepared.populations));
    html.push_str(&coverage::metric_html(&prepared.metric_groups));
    html.push_str("<section class=\"explain\"><strong>How to read this report</strong><p>Each row is one selected task attempt for an agent/provider/model/workload combination. Runtime, success rate, token usage, host metadata, component timings, and structured collector measurements are summarized in the table and charts. Network wait remains null unless directly observed. The complete machine-readable evidence inventory is available in comparison.json.</p></section>");
    html.push_str(&collector_commands_html(benchmarks));
    let mut filters = String::from(
        "<div class=\"section-title\"><h2>Filter results</h2><div><button type=\"button\" data-action=\"all\">Select all</button><button type=\"button\" data-action=\"none\">Clear all</button></div></div><div class=\"filter-grid\">",
    );
    for (group, values) in dimensions {
        filters.push_str(&format!("<fieldset><legend>{}</legend>", title_case(group)));
        for value in values {
            let escaped = escape(value);
            filters.push_str(&format!("<label><input type=\"checkbox\" data-group=\"{group}\" value=\"{escaped}\" checked><span>{escaped}</span></label>"));
        }
        filters.push_str("</fieldset>");
    }
    filters.push_str("</div><p class=\"filter-count\" id=\"filter-count\"></p>");
    html.push_str("<section class=\"filters\">");
    html.push_str(&folded_section_html(
        "folded-filter-pane",
        "Filter results",
        filters,
    ));
    html.push_str("</section>");
    if !aggregate {
        html.push_str("<section class=\"chart-picker\"><div class=\"section-title\"><h2>Chart highlights</h2><p class=\"muted\">Highlight a chart here or from its own toolbar to keep it visually marked while comparing results.</p></div><div class=\"table-wrap\"><table><thead><tr><th>Chart</th><th>Highlight</th></tr></thead><tbody>");
        for graph in &graphs {
            let label = graph_presentation(stage, graph)?.title;
            html.push_str(&chart_picker_row(graph, &label));
        }
        html.push_str("</tbody></table></div></section>");
    }
    html.push_str("<section><div class=\"section-title\"><h2>Benchmark results</h2><a class=\"text-link\" href=\"comparison.json\">Download comparison.json</a></div><div class=\"table-wrap\"><table><thead><tr><th>Agent</th><th>Provider</th><th>Model</th><th>Workload</th><th>Trial</th><th>Attempt</th><th>Runtime</th><th>Success</th><th>Tokens</th><th>Details</th></tr></thead><tbody id=\"results\">");
    for benchmark in benchmarks {
        let runtime = benchmark
            .metrics
            .get("elapsed_ms")
            .map_or_else(|| "—".into(), |value| format!("{value:.0} ms"));
        let success = benchmark.metrics.get("success_rate").map_or_else(
            || "Not measured".into(),
            |value| format!("{:.1}% ({}/1)", value * 100.0, usize::from(*value == 1.0)),
        );
        let tokens = benchmark
            .metrics
            .get("token_usage.total_tokens")
            .map_or_else(|| "—".into(), |value| format!("{value:.0}"));
        let trial = trial_label(benchmark);
        let attempt = attempt_label(benchmark);
        let metrics_details = if benchmark.metrics.is_empty() {
            "<p class=\"muted\">No numeric measurements were written.</p>".to_owned()
        } else {
            let items = benchmark
                .metrics
                .iter()
                .map(|(name, value)| format!("<dt>{}</dt><dd>{value:.4}</dd>", escape(name)))
                .collect::<String>();
            format!("<details><summary>All metrics</summary><dl>{items}</dl></details>")
        };
        let evaluation_details = format!(
            "<p class=\"evaluation\">Workload evaluation: <code>{}</code>. {}</p>",
            escape(&benchmark.workload_evaluation),
            if crate::workloads::resolution_eligible(&benchmark.workload_evaluation) {
                "Task-resolution rate; failures remain in the denominator. Local fixture scores are not upstream suite scores."
            } else {
                "No upstream task resolution was measured. Adapter smoke exercises and unknown graders cannot earn benchmark success credit."
            }
        );
        let host_details = benchmark.host_metadata.as_ref().map_or_else(
            String::new,
            |metadata| {
                let text = serde_json::to_string_pretty(metadata).unwrap_or_else(|_| "{}".into());
                format!(
                    "<details><summary>Host metadata</summary><pre class=\"json-details\">{}</pre></details>",
                    escape(&text)
                )
            },
        );
        let component_details = benchmark.components.as_ref().map_or_else(
            String::new,
            |components| {
                let text =
                    serde_json::to_string_pretty(components).unwrap_or_else(|_| "{}".into());
                format!(
                    "<details><summary>Component timings</summary><pre class=\"json-details\">{}</pre></details>",
                    escape(&text)
                )
            },
        );
        let analysis_details = analysis::html(&benchmark.collector_documents);
        let replay_selection_details = benchmark.replay_selection.map_or_else(String::new, |selection| {
            use crate::runner::ReplayToolSelection;
            let provider = if selection.provider_replay { "provider responses selected for replay" } else { "provider responses not selected for replay" };
            let tools = match selection.tools {
                ReplayToolSelection::NotSelected => "tool replay not selected; native commands and external requests may be live",
                ReplayToolSelection::PiAdapterLocal => "Pi adapter-local tool replay selected",
                ReplayToolSelection::NativeSnapshot => "experimental native snapshot tool replay selected",
                ReplayToolSelection::OtherSelected => "tool replay selected; transport details unavailable",
            };
            let mcp = if selection.mcp_replay { "MCP replay selected" } else { "MCP replay not selected" };
            format!("<p>Replay selection: {provider}; {tools}; {mcp}. Selection is not proof of complete tool or filesystem coverage.</p>")
        });
        let approximate_details = if benchmark.approximate_replay {
            "<p class=\"status\"><strong>Approximate replay:</strong> one or more replay differences were explicitly ignored. Inspect the retained ignored-failure evidence before comparing results.</p>"
        } else {
            ""
        };
        let native_replay_details = if benchmark.native_replay_consumed == Some(true) {
            "<p>The agent adapter consumed its recorded native tool stream. This does not establish coverage of all processes, filesystem effects, or network access.</p>"
        } else {
            ""
        };
        let execution_details = benchmark.execution.as_ref().map_or_else(String::new, |execution| {
            let text = serde_json::to_string_pretty(execution).unwrap_or_else(|_| "{}".into());
            format!("<details><summary>Execution / replay identity</summary><pre class=\"json-details\">{}</pre></details>", escape(&text))
        });
        let normalization_details = benchmark.planned_normalization_policy.as_ref().map_or_else(String::new, |policy| {
            let text = serde_json::to_string_pretty(policy).unwrap_or_else(|_| "{}".into());
            format!("<details><summary>Planned replay normalization</summary><p>Declared campaign policy; a planned slot does not by itself prove execution.</p><pre class=\"json-details\">{}</pre></details>", escape(&text))
        });
        let normalization_observation = benchmark.normalization_observation.as_ref().map_or_else(String::new, |observation| {
            let text = serde_json::to_string_pretty(observation).unwrap_or_else(|_| "{}".into());
            format!("<details><summary>Observed replay normalization</summary><p>Counts include repeated visits to conversation history, not distinct tool calls.</p><pre class=\"json-details\">{}</pre></details>", escape(&text))
        });
        let primary_details = benchmark
            .artifacts
            .iter()
            .filter(|artifact| !is_flamegraph_artifact(artifact))
            .flat_map(|artifact| {
                benchmark
                    .artifact_sources
                    .get(artifact)
                    .map(|path| crate::collectors::report_artifact_links(artifact, path))
                    .unwrap_or_default()
            })
            .filter_map(|link| link.primary.map(|primary| (primary, link.href)))
            .map(|(primary, href)| primary_link_markup(&primary, &href))
            .collect::<String>();
        let artifacts = if benchmark.artifacts.is_empty() {
            String::new()
        } else {
            let links = benchmark
                .artifacts
                .iter()
                .filter(|artifact| !is_flamegraph_artifact(artifact))
                .map(|artifact| {
                    let supplemental_links = benchmark
                        .artifact_sources
                        .get(artifact)
                        .map(|path| crate::collectors::report_artifact_links(artifact, path))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|link| link.primary.is_none())
                        .map(|link| {
                            format!(
                                " <a href=\"{}\" target=\"_blank\" rel=\"noopener\">Open in {}</a>",
                                escape(&link.href),
                                escape(link.label)
                            )
                        })
                        .collect::<String>();
                    format!(
                        "<li><a href=\"{}\" download>{}</a>{supplemental_links}</li>",
                        escape(artifact),
                        escape(artifact.rsplit('/').next().unwrap_or(artifact))
                    )
                })
                .collect::<String>();
            let mut previews = String::new();
            for artifact in &benchmark.artifacts {
                if is_flamegraph_artifact(artifact) {
                    continue;
                }
                if benchmark.result_source == ResultSource::RecoveredOfficialGrade {
                    // Preserved partial collectors are diagnostic downloads,
                    // never final execution charts for a grade-only closure.
                    continue;
                }
                let name = artifact.rsplit('/').next().unwrap_or(artifact);
                match crate::collectors::display_artifact(name) {
                    Some(crate::collectors::ArtifactDisplay::Svg { class, label }) => {
                        if class == "flamegraph" {
                            continue;
                        }
                        let svg =
                            prepared.data.previews.get(artifact).ok_or_else(|| {
                                Error::Run("validated SVG preview is missing".into())
                            })?;
                        previews.push_str(&inline_svg_markup(svg, class, label));
                    }
                    Some(crate::collectors::ArtifactDisplay::Status {
                        class,
                        label,
                        suffix,
                    }) => {
                        if name == "perf-record-scope.json"
                            && let Some(document) =
                                benchmark.collector_documents.get("perf-record-scope")
                            && document.get("scope").and_then(Value::as_str) == Some("cpu-wide")
                            && let Some(cpus) =
                                document.get("logical_cpus").and_then(Value::as_array)
                            && !cpus.is_empty()
                            && cpus.len() <= 65_536
                            && let Some(ids) =
                                cpus.iter().map(Value::as_u64).collect::<Option<Vec<_>>>()
                        {
                            let ids = ids
                                .iter()
                                .map(u64::to_string)
                                .collect::<Vec<_>>()
                                .join(", ");
                            previews.push_str(&format!("<p class=\"perf-record-scope\">CPU-wide perf recording on logical CPUs {}. Perf stat uses the agent process tree.</p>", escape(&ids)));
                        }
                        if name == "perf-symbol-quality.json"
                            && let Some(document) =
                                benchmark.collector_documents.get("perf-symbol-quality")
                            && let Some(kernel) = document.get("kernel_symbols")
                            && let Some(status) = kernel.get("status").and_then(Value::as_str)
                        {
                            let guidance =
                                kernel.get("guidance").and_then(Value::as_str).unwrap_or("");
                            let map_guidance = kernel
                                .get("address_map_guidance")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let build_id_guidance = kernel
                                .get("build_id_guidance")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            previews.push_str(&format!(
                                "<p class=\"perf-symbol-quality\">Kernel symbols: {}. {} {} {}</p>",
                                escape(status),
                                escape(guidance),
                                escape(map_guidance),
                                escape(build_id_guidance)
                            ));
                        }
                        previews.push_str(&format!(
                            "<p class=\"{}\">{}: <a href=\"{}\">{}</a>. {}</p>",
                            escape(class),
                            escape(label),
                            escape(artifact),
                            escape(name),
                            escape(suffix)
                        ));
                    }
                    None => {}
                }
            }
            format!(
                "<details><summary>Run artifacts</summary>{previews}<ul class=\"artifact-list\">{links}</ul></details>"
            )
        };
        let dispatch_details = benchmark.execution_cohort.as_ref().map_or_else(
            || "Dispatch context unknown (legacy or missing measurement).".into(),
            |cohort| {
                let descriptor = cohort.dispatch.map_or_else(
                    || "Runtime population descriptor unknown (historical).".into(),
                    |dispatch| format!("Configured {} · admitted {}{}.", dispatch.configured(), dispatch.admitted(), if dispatch.admitted() < dispatch.configured() { " (partial admission)" } else { "" }),
                );
                format!("Dispatch group {}: {} of {} selected replicas admitted; slots {}. {descriptor} Dispatch membership is not proof of simultaneous execution. Resumed measurements may belong to different cohorts.", dispatch_groups[cohort.id.as_str()], cohort.admitted_slots.len(), cohort.selected_replicas, cohort.admitted_slots.iter().map(usize::to_string).collect::<Vec<_>>().join(", "))
            },
        );
        let model_display = model_display(benchmark);
        html.push_str(&format!("<tr data-dimension-benchmark=\"{}\" data-dimension-agent=\"{}\" data-dimension-provider=\"{}\" data-dimension-model=\"{}\" data-dimension-workload=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"details\">{}{}{}{}{}{}</td></tr>",
            escape(&benchmark.label), escape(&benchmark.agent), escape(&benchmark.provider), escape(&model_display), escape(&benchmark.workload),
            escape(&benchmark.agent), escape(&benchmark.provider), escape(&model_display), escape(&benchmark.workload), escape(trial), escape(&attempt),
            runtime, success, tokens,
            format_args!("{primary_details}{}{}<p>{dispatch_details}</p>", evaluation_details, if benchmark.reconciled { "<p>Reconciled retained local outcome: current artifact consistency checked; no agent rerun or historical attestation.</p>" } else { "" }),
            format_args!("{approximate_details}{execution_details}{replay_selection_details}{native_replay_details}{normalization_details}{normalization_observation}{component_details}{analysis_details}"),
            host_details,
            metrics_details,
            artifacts,
            format_args!("<p>{}</p>{}", escape(&benchmark.observation.description()), benchmark.status.as_ref().map_or(String::new(), |status| format!("<span class=\"status\">{}</span>", escape(status)))),
            ));
    }
    html.push_str("</tbody></table></div></section>");
    if let Some(section) = flamegraph_section(benchmarks, &prepared.data.previews) {
        html.push_str(&section);
    }
    if aggregate {
        html.push_str(&distributions::html(benchmarks));
        let mut artifacts = String::from(
            "<p>Original per-run charts and cohort analyses remain available as files.</p><a href=\"cohort-analysis.json\">Cohort analysis data</a><ul>",
        );
        for graph in &graphs {
            let label =
                analysis::graph_section(graph).map_or(graph.as_str(), |section| section.title);
            artifacts.push_str(&format!(
                "<li><a href=\"{}\">{} ({})</a></li>",
                escape(graph),
                escape(label),
                escape(graph)
            ));
        }
        artifacts.push_str("</ul>");
        html.push_str("<section>");
        html.push_str(&folded_section_html(
            "folded-artifact-section",
            "Other analysis artifacts",
            artifacts,
        ));
        html.push_str("</section>");
    } else {
        let mut sections = std::collections::BTreeMap::<(&str, &str), Vec<&String>>::new();
        for graph in &graphs {
            if let Some(section) = analysis::graph_section(graph) {
                sections
                    .entry((section.title, section.description))
                    .or_default()
                    .push(graph);
            }
        }
        for ((title, description), section_graphs) in sections {
            let section_graphs = section_graphs.into_iter().cloned().collect::<Vec<_>>();
            html.push_str(&format!(
                "<section><div class=\"section-title\"><h2>{}</h2><p class=\"muted\">{}</p></div>",
                escape(title),
                escape(description)
            ));
            html.push_str(&collector_chart_groups_html(
                stage,
                &section_graphs,
                &report_agents,
            )?);
            html.push_str("</section>");
        }
        let remaining_graphs = graphs
            .iter()
            .filter(|graph| analysis::graph_section(graph).is_none())
            .cloned()
            .collect::<Vec<_>>();
        html.push_str("<section><div class=\"section-title\"><h2>Charts</h2><p class=\"muted\">SVG files are linked below and remain available for download.</p></div>");
        html.push_str(&collector_chart_groups_html(
            stage,
            &remaining_graphs,
            &report_agents,
        )?);
        html.push_str("</section>");
    }
    html.push_str("<footer>Generated locally by <code>asb compare</code>. No provider or agent was contacted.</footer></main>");
    html.push_str(INTERACTIVE_SCRIPT);
    html.push_str(HTML_SCRIPT);
    fs::write(stage.join("report.html"), html)
        .map_err(|error| Error::Run(format!("cannot write HTML report: {error}")))
}

fn is_flamegraph_artifact(artifact: &str) -> bool {
    matches!(
        artifact.rsplit('/').next(),
        Some("flamegraph.svg" | "flamegraph.json" | "flamegraph.folded")
    )
}

fn flamegraph_section(
    benchmarks: &[BenchmarkData],
    previews: &BTreeMap<String, String>,
) -> Option<String> {
    let figures = benchmarks
        .iter()
        .filter(|benchmark| {
            benchmark.id.replica == 1 && benchmark.replica_index.is_none_or(|replica| replica == 1)
        })
        .filter(|benchmark| {
            benchmark
                .artifacts
                .iter()
                .any(|artifact| is_flamegraph_artifact(artifact))
        })
        .map(|benchmark| flamegraph_figure(benchmark, previews))
        .collect::<String>();
    (!figures.is_empty()).then(|| {
        format!(
            "<section class=\"flamegraph-section\"><details><summary>Flamegraphs</summary><p class=\"muted\">Per-run flamegraphs are collector evidence. Completed graphs remain sandboxed; unavailable collectors are shown without treating partial captures as measurements.</p><div class=\"charts\">{figures}</div></details></section>"
        )
    })
}

fn flamegraph_figure(benchmark: &BenchmarkData, previews: &BTreeMap<String, String>) -> String {
    let graph = benchmark
        .artifacts
        .iter()
        .find(|artifact| artifact.rsplit('/').next() == Some("flamegraph.svg"));
    let status = benchmark
        .artifacts
        .iter()
        .find(|artifact| artifact.rsplit('/').next() == Some("flamegraph.json"));
    let folded = benchmark
        .artifacts
        .iter()
        .find(|artifact| artifact.rsplit('/').next() == Some("flamegraph.folded"));
    let mut body = String::new();
    if let Some(artifact) =
        graph.filter(|_| benchmark.result_source != ResultSource::RecoveredOfficialGrade)
    {
        if let Some(preview) = previews.get(artifact) {
            // Preserve the upstream FlameGraph SVG document. Its own embedded
            // controls provide search, zoom, and reset behavior inside an
            // opaque-origin frame, while the identical data URL makes this
            // report self-contained and downloadable.
            let embedded = flamegraph_data_uri(preview);
            body.push_str(&format!(
                "<iframe title=\"Flamegraph\" sandbox=\"allow-scripts\" src=\"{}\"></iframe><a href=\"{}\" download=\"{}\">Download embedded SVG</a>",
                escape(&embedded),
                escape(&embedded),
                escape(artifact.rsplit('/').next().unwrap_or("flamegraph.svg")),
            ));
        } else {
            body.push_str(&format!(
                "<p>Flamegraph is too large to embed; the validated SVG is shown from the report asset and remains downloadable.</p><iframe title=\"Flamegraph\" sandbox=\"allow-scripts\" src=\"{}\" loading=\"lazy\"></iframe><a href=\"{}\" download>Download SVG</a>",
                escape(artifact),
                escape(artifact),
            ));
        }
    } else {
        body.push_str("<p>Flamegraph unavailable or not recorded.</p>");
    }
    if let Some(status) = status {
        let state = benchmark
            .collector_documents
            .get("flamegraph")
            .and_then(|document| {
                let state = document.get("status")?.as_str()?.to_owned();
                let reason = document
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Some((state, reason))
            })
            .unwrap_or_else(|| ("unknown".into(), None));
        body.push_str(&format!(
            " <span>Flamegraph collector status</span>: <a href=\"{}\">Collector status: {}</a>",
            escape(status),
            escape(&state.0)
        ));
        if let Some(reason) = state.1 {
            body.push_str(&format!(" <span>{}</span>", escape(&reason)));
        }
    } else {
        body.push_str(" <span>Collector status unavailable.</span>");
    }
    if let Some(folded) = folded {
        body.push_str(&format!(
            " <a href=\"{}\" download>Download folded stacks</a>",
            escape(folded)
        ));
    }
    format!(
        "<figure class=\"flamegraph-chart\" data-flamegraph-benchmark=\"{}\" data-collector=\"Flamegraph\"><div class=\"flamegraph-toolbar\"><strong>{} · {} · {} · {}</strong><button type=\"button\" class=\"flamegraph-expand\">Enlarge</button><button type=\"button\" class=\"flamegraph-close\" hidden>Close</button></div>{body}<details class=\"chart-description\"><summary>What this measures</summary><p>Sampled process-tree call-stack time for this recorded attempt. Frame width represents sampled time, not an exact wall-time breakdown.</p></details></figure>",
        escape(&benchmark.label),
        escape(&benchmark.agent),
        escape(&benchmark.workload),
        escape(trial_label(benchmark)),
        escape(&attempt_label(benchmark))
    )
}

pub(super) fn chart_figure(comparison_dir: &Path, graph: &str) -> Result<String, Error> {
    let svg = fs::read_to_string(comparison_dir.join(graph))
        .map_err(|error| Error::Run(format!("cannot read generated chart {}: {error}", graph)))?;
    let presentation = chart_presentation(&svg, graph);
    Ok(chart_figure_html(graph, &svg, &presentation))
}

fn chart_figure_html(graph: &str, svg: &str, presentation: &ChartPresentation) -> String {
    format!(
        "<figure id=\"chart-{}\" class=\"interactive-chart\" data-graph=\"{}\" data-chart-title=\"{}\" data-collector=\"{}\"><div class=\"chart-backdrop\" aria-hidden=\"true\"></div><div class=\"chart-toolbar\"><strong>{}</strong><span><label class=\"highlight-toggle\"><input type=\"checkbox\" data-highlight-graph=\"{}\"><span>Highlight</span></label><button type=\"button\" class=\"chart-reset\">Reset view</button><button type=\"button\" class=\"chart-expand\" aria-label=\"Enlarge chart\">Enlarge</button><button type=\"button\" class=\"chart-close\" aria-label=\"Close enlarged chart\" hidden>Close</button></span></div><div class=\"chart-stage\"><div class=\"chart-tooltip\" role=\"status\" aria-live=\"polite\"></div>{svg}<p class=\"chart-empty\" role=\"status\" hidden>No selected benchmarks have data for this graph.</p></div><figcaption><a href=\"{}\" download>Download SVG (all results)</a></figcaption><details class=\"chart-description\"><summary>What this measures</summary><p>{}</p></details></figure>",
        escape(graph),
        escape(graph),
        escape(&presentation.title),
        escape(presentation.collector),
        escape(&presentation.title),
        escape(graph),
        escape(graph),
        escape(&presentation.description),
    )
}

pub(super) fn chart_picker_row(graph: &str, title: &str) -> String {
    format!(
        "<tr data-highlight-row=\"{}\"><td><a href=\"#chart-{}\">{}</a></td><td><label class=\"highlight-toggle\"><input type=\"checkbox\" data-highlight-graph=\"{}\"><span>Highlight chart</span></label></td></tr>",
        escape(graph),
        escape(graph),
        escape(title),
        escape(graph),
    )
}

#[cfg(test)]
mod chart_picker_tests {
    use super::*;

    #[test]
    fn chart_download_targets_svg_and_description_retains_explanatory_text() {
        let presentation = ChartPresentation {
            title: "mpstat.cpu_user_ms".into(),
            collector: "mpstat",
            description: "Observed CPU <time>, in milliseconds.".into(),
        };
        let html = chart_figure_html("agent-turn-0.svg", "<svg></svg>", &presentation);
        assert!(html.contains("href=\"agent-turn-0.svg\" download>Download SVG"));
        assert!(html.contains("<p>Observed CPU &lt;time&gt;, in milliseconds.</p>"));
        assert!(!html.contains("href=\"Observed CPU"));
        assert!(!html.contains("<p>agent-turn-0.svg</p>"));
    }

    #[test]
    fn highlight_chart_label_links_to_its_chart_anchor() {
        let row = chart_picker_row("metric.elapsed_ms.svg", "Elapsed time");
        assert!(row.contains("href=\"#chart-metric.elapsed_ms.svg\""));
        assert!(row.contains(">Elapsed time</a>"));
    }

    #[test]
    fn interaction_script_keeps_chart_picker_link_when_renaming() {
        let script = include_str!("compare/report_interactions.js");
        assert!(script.contains("const link=cell&&cell.querySelector('a[href]');"));
        assert!(script.contains("if(link)link.textContent=title;"));
    }
}

#[cfg(test)]
fn inline_svg_artifact(
    comparison_dir: &Path,
    artifact: &str,
    class: &str,
    fallback: &str,
) -> Result<String, Error> {
    let svg = source::read_svg(&comparison_dir.join(artifact), artifact)?;
    Ok(inline_svg_markup(&svg, class, fallback))
}
fn inline_svg_markup(svg: &str, class: &str, fallback: &str) -> String {
    format!(
        "<div class=\"embedded-svg {class}\" aria-label=\"{}\">{svg}</div>",
        escape(fallback)
    )
}
fn title_case(value: &str) -> String {
    let mut chars = value.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().collect::<String>() + chars.as_str()
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ChartPresentation {
    pub(super) title: String,
    pub(super) collector: &'static str,
    pub(super) description: String,
}

pub(super) fn chart_presentation(svg: &str, fallback: &str) -> ChartPresentation {
    let raw_title = svg
        .split_once("<title>")
        .and_then(|(_, rest)| rest.split_once("</title>"))
        .map(|(title, _)| {
            title
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
        })
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| fallback.strip_suffix(".svg").unwrap_or(fallback).to_owned());
    let title = display_metric_title(&raw_title);
    let collector = if raw_title.starts_with("analysis.pressure.")
        || raw_title.starts_with("kernel-pressure.")
        || fallback.starts_with("metric-kernel-pressure-")
        || fallback.starts_with("series-kernel-pressure-")
    {
        "Kernel pressure"
    } else if raw_title.starts_with("arm-spe.")
        || raw_title.starts_with("analysis.arm_spe.")
        || fallback.starts_with("metric-arm-spe-")
        || fallback.starts_with("series-arm-spe-")
    {
        "Arm SPE"
    } else if raw_title.starts_with("arm-pmu.") || fallback.starts_with("metric-arm-pmu-") {
        "Arm PMU"
    } else if raw_title.starts_with("bpftrace.")
        || fallback.starts_with("metric-bpftrace-")
        || fallback.starts_with("series-bpftrace-")
    {
        "bpftrace"
    } else if raw_title.starts_with("perfetto.") || fallback.starts_with("perfetto-") {
        "Perfetto"
    } else if raw_title.starts_with("perf.")
        || fallback.starts_with("metric-perf-")
        || fallback.starts_with("series-perf-")
    {
        "perf"
    } else if raw_title.starts_with("process.cpu.")
        || fallback.starts_with("metric-mpstat-")
        || fallback.starts_with("series-mpstat-")
    {
        "mpstat"
    } else if raw_title.starts_with("process.io.")
        || fallback.starts_with("metric-iostat-")
        || fallback.starts_with("series-iostat-")
    {
        "iostat"
    } else if raw_title.starts_with("agent.")
        || fallback.starts_with("metric-agent-")
        || fallback.starts_with("series-agent-")
    {
        "Agent process observation"
    } else if raw_title.starts_with("tool_calls.")
        || raw_title.starts_with("LLM tool-call")
        || fallback.starts_with("tool-call-")
    {
        "Tool calls"
    } else if raw_title.starts_with("AgentSysPerf") || fallback.starts_with("agentsysperf-") {
        "AgentSysPerf"
    } else if raw_title.starts_with("component.") {
        "Component timings"
    } else {
        "ASB derived metrics"
    };
    let description = chart_description(&title, collector);
    ChartPresentation {
        title,
        collector,
        description,
    }
}

/// Metric identities escape separators to remain lossless. Presentation does
/// not use those identities as keys, so report titles never expose escaping.
fn display_metric_title(title: &str) -> String {
    title
        .replace("\\\\", " [backslash]")
        .replace("\\.", " [dot]")
        .replace("\\[", "[")
        .replace("\\]", "]")
        .replace("\\0", "[empty]")
        .replace('\\', "")
}

pub(super) fn flamegraph_data_uri(svg: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(svg.len().div_ceil(3) * 4);
    for chunk in svg.as_bytes().chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        encoded.push(ALPHABET[(first >> 2) as usize] as char);
        encoded.push(ALPHABET[((first & 3) << 4 | second >> 4) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[((second & 15) << 2 | third >> 6) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(third & 63) as usize] as char
        } else {
            '='
        });
    }
    format!("data:image/svg+xml;base64,{encoded}")
}

fn chart_description(title: &str, collector: &str) -> String {
    let metric = title
        .split(" (per-replica series mean)")
        .next()
        .unwrap_or(title);
    if let Some(component) = metric.strip_prefix("component.") {
        let measure = if metric.ends_with(".wall_ms") {
            "Elapsed wall-clock duration"
        } else if metric.ends_with(".cpu_user_ms") {
            "Process-tree CPU time spent in user mode"
        } else if metric.ends_with(".cpu_system_ms") {
            "Process-tree CPU time spent in kernel mode"
        } else if metric.ends_with(".io_wait_ms") {
            "Observed block-I/O delay for the process tree"
        } else if metric.ends_with(".scheduler_wait_ms") {
            "Observed time runnable but waiting for CPU"
        } else if metric.ends_with(".network_wait_ms") {
            "Directly observed network wait time"
        } else {
            "Recorded timing observation"
        };
        return format!(
            "{measure} for `{component}`. Component facets are not additive wall-time stages."
        );
    }
    match metric {
        "elapsed_ms" => "Elapsed wall-clock time for the benchmark attempt.".into(),
        "success_rate" => {
            "Recorded workload evaluation result; unavailable is never treated as zero.".into()
        }
        "tool_call_count" => "Number of recorded agent tool calls for the attempt.".into(),
        _ if metric.starts_with("token_usage.") => {
            "Provider- or agent-reported token usage; unavailable means the adapter did not report it."
                .into()
        }
        _ if metric.starts_with("host.") => {
            "Captured execution-host fact, shown for comparison rather than attributed as benchmark consumption."
                .into()
        }
        _ => format!("Observed `{metric}` reported by {collector}."),
    }
}

fn graph_presentation(comparison_dir: &Path, graph: &str) -> Result<ChartPresentation, Error> {
    let svg = fs::read_to_string(comparison_dir.join(graph))
        .map_err(|error| Error::Run(format!("cannot read generated chart {graph}: {error}")))?;
    Ok(chart_presentation(&svg, graph))
}

/// Render a static disclosure closed by default. Every report writer uses this
/// so report readability does not depend on JavaScript running.
pub(super) fn folded_section_html(class: &str, summary: &str, contents: impl AsRef<str>) -> String {
    format!(
        "<details class=\"{class}\"><summary>{}</summary>{}</details>",
        escape(summary),
        contents.as_ref()
    )
}

/// Render a report table closed by default.
pub(super) fn folded_table_html(summary: &str, contents: impl AsRef<str>) -> String {
    folded_section_html("folded-table", summary, contents)
}

/// Render already-generated charts under stable collector headings.  Every
/// report writer uses this rather than each maintaining its own grouping.
pub(super) fn collector_chart_groups_html(
    comparison_dir: &Path,
    graphs: &[String],
    agents: &[String],
) -> Result<String, Error> {
    let mut groups = BTreeMap::<&'static str, Vec<(&String, ChartPresentation)>>::new();
    for graph in graphs {
        let presentation = graph_presentation(comparison_dir, graph)?;
        groups
            .entry(presentation.collector)
            .or_default()
            .push((graph, presentation));
    }

    let entries = groups
        .into_values()
        .flatten()
        .map(|(graph, presentation)| Ok((presentation, chart_figure(comparison_dir, graph)?)))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(collector_chart_entries_html(entries, agents))
}

/// Render pre-built figures beneath collector headings. This shared helper
/// keeps every report flavor on the same hierarchy and subgroup policy.
pub(super) fn collector_chart_entries_html(
    entries: Vec<(ChartPresentation, String)>,
    agents: &[String],
) -> String {
    let mut groups = BTreeMap::<&'static str, Vec<(ChartPresentation, String)>>::new();
    for (presentation, figure) in entries {
        groups
            .entry(presentation.collector)
            .or_default()
            .push((presentation, figure));
    }
    let mut html = String::new();
    for (collector, entries) in groups {
        let entry_count = entries.len();
        let charts = chart_subgroups_html_for_collector(collector, entries);
        let flow = if collector == "Component timings" {
            component_timing_flow_html(agents)
        } else {
            String::new()
        };
        html.push_str(&folded_section_html(
            "collector-graph-group",
            &format!(
                "{collector} ({} graph{})",
                entry_count,
                if entry_count == 1 { "" } else { "s" },
            ),
            format!("{flow}<div class=\"charts collector-charts\">{charts}</div>"),
        ));
    }
    html
}

/// Render metric subgroups inside a collector disclosure without repeating the
/// collector's own root as another nested heading.
fn chart_subgroups_html_for_collector(
    collector: &str,
    entries: Vec<(ChartPresentation, String)>,
) -> String {
    chart_subgroups_html_with_outer_collector(entries, Some(collector))
}

fn chart_subgroups_html_with_outer_collector(
    entries: Vec<(ChartPresentation, String)>,
    outer_collector: Option<&str>,
) -> String {
    let mut prefix_counts = BTreeMap::<String, usize>::new();
    for (presentation, _) in &entries {
        for prefix in display_dotted_prefixes(&presentation.title, outer_collector) {
            *prefix_counts.entry(prefix).or_default() += 1;
        }
    }
    let mut grouped = BTreeMap::<String, Vec<String>>::new();
    let mut direct = Vec::new();
    for (presentation, figure) in entries {
        let subgroup = display_dotted_prefixes(&presentation.title, outer_collector)
            .into_iter()
            .rev()
            .find(|prefix| prefix_counts.get(prefix).copied().unwrap_or_default() >= 2);
        if let Some(prefix) = subgroup {
            grouped.entry(prefix).or_default().push(figure);
        } else {
            direct.push(figure);
        }
    }
    let mut html = direct.concat();
    for (prefix, figures) in grouped {
        html.push_str(&folded_section_html(
            "metric-graph-subgroup",
            &format!("{} ({} graphs)", subgroup_label(&prefix), figures.len()),
            format!(
                "<div class=\"charts metric-subgroup-charts\">{}</div>",
                figures.concat()
            ),
        ));
    }
    html
}

/// Presentation-only dotted prefixes. Metric identities retain escaping, but
/// report headings are a hierarchy: a label already visible in an outer group
/// or earlier in the same path must not be repeated by a nested subgroup.
///
/// The aliases cover legacy metric roots and their user-facing collector
/// labels. They are deliberately handled by the same path sanitizer so a
/// later alias is removed just like any other repeated ancestor segment.
fn display_dotted_prefixes(title: &str, outer_collector: Option<&str>) -> Vec<String> {
    let parts = title
        .split(" (per-replica series mean)")
        .next()
        .unwrap_or(title)
        .split('.')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let parts = sanitize_group_path(parts, outer_collector);
    let mut prefixes = BTreeSet::new();
    for length in 1..parts.len() {
        prefixes.insert(parts[..length].join("."));
    }
    prefixes.into_iter().collect()
}

fn sanitize_group_path<'a>(parts: Vec<&'a str>, outer_collector: Option<&str>) -> Vec<&'a str> {
    let aliases = outer_collector.map(collector_group_aliases).unwrap_or(&[]);
    let mut visible = Vec::with_capacity(parts.len());
    let mut seen = BTreeSet::new();
    if let Some(collector) = outer_collector {
        let normalized = normalize_group_name(collector);
        if !normalized.is_empty() {
            seen.insert(normalized);
        }
    }
    let mut index = 0;
    while index < parts.len() {
        if let Some(alias) = aliases.iter().find(|alias| {
            parts.len().saturating_sub(index) >= alias.len()
                && parts[index..]
                    .iter()
                    .zip(alias.iter())
                    .all(|(part, alias)| same_group_segment(part, alias))
        }) {
            index += alias.len();
            continue;
        }
        let normalized = normalize_group_name(parts[index]);
        if !normalized.is_empty() && seen.insert(normalized) {
            visible.push(parts[index]);
        }
        index += 1;
    }
    visible
}

fn collector_group_aliases(collector: &str) -> &'static [&'static [&'static str]] {
    match collector {
        "ASB derived metrics" => &[
            &["ASB derived metrics"],
            &["asb", "derived", "metrics"],
            &["asb", "derived"],
        ],
        "Component timings" => &[&["Component timings"], &["component"]],
        "Kernel pressure" => &[
            &["Kernel pressure"],
            &["analysis", "pressure"],
            &["kernel", "pressure"],
        ],
        "Arm SPE" => &[&["Arm SPE"], &["analysis", "arm_spe"], &["arm", "spe"]],
        "Arm PMU" => &[&["Arm PMU"], &["arm", "pmu"]],
        "Agent process observation" => &[&["Agent process observation"], &["agent"]],
        "Tool calls" => &[&["Tool calls"], &["tool_calls"]],
        "AgentSysPerf" => &[&["AgentSysPerf"], &["agentsysperf"]],
        "bpftrace" => &[&["bpftrace"]],
        "Perfetto" => &[&["Perfetto"], &["perfetto"]],
        "perf" => &[&["perf"]],
        "mpstat" => &[&["mpstat"], &["process", "cpu"]],
        "iostat" => &[&["iostat"], &["process", "io"]],
        _ => &[],
    }
}

fn same_group_segment(left: &str, right: &str) -> bool {
    normalize_group_name(left) == normalize_group_name(right)
}

fn normalize_group_name(value: &str) -> String {
    value
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| {
            !word.is_empty()
                && !word.eq_ignore_ascii_case("metric")
                && !word.eq_ignore_ascii_case("metrics")
        })
        .flat_map(str::chars)
        .flat_map(char::to_lowercase)
        .collect()
}

fn display_group_label(prefix: &str) -> String {
    prefix.replace('\\', "")
}

fn subgroup_label(prefix: &str) -> String {
    match display_group_label(prefix).as_str() {
        "component" => "CPU accounting".into(),
        "host" => "Host".into(),
        "token_usage" => "Token usage".into(),
        _ => display_group_label(prefix),
    }
}

pub(super) fn component_timing_flow_html(agents: &[String]) -> String {
    let agents = if agents.is_empty() {
        "<span class=\"component-flow-agent\">Recorded agent</span>".into()
    } else {
        agents
            .iter()
            .map(|agent| {
                format!(
                    "<span class=\"component-flow-agent\">{}</span>",
                    escape(agent)
                )
            })
            .collect::<String>()
    };
    format!(
        "<section class=\"component-flow\" aria-label=\"Component timing flow\"><div class=\"component-flow-row component-flow-gates\"><span class=\"component-flow-node\">ASB validate and prepare</span><span class=\"component-flow-arrow\">→</span><span class=\"component-flow-node\">Collector-attachment gate</span><span class=\"component-flow-arrow\">→</span><span class=\"component-flow-node component-flow-agents\">{agents}</span><span class=\"component-flow-arrow\">→</span><span class=\"component-flow-node\">Agent process tree executes</span><span class=\"component-flow-arrow\">→</span><span class=\"component-flow-node\">Stop and join collectors</span><span class=\"component-flow-arrow\">→</span><span class=\"component-flow-node\">Evaluate and render</span></div><div class=\"component-flow-lanes\"><div><strong>ASB gates and waits</strong><span>Preparation completes before attachment; attachment completes before launch. ASB waits for the agent process tree, then stops and joins collectors before workload evaluation and report rendering.</span></div><div><strong>Per-component facets</strong><span><code>agent.execute</code> can expose wall time, user CPU, kernel CPU, block-I/O delay, scheduler wait, and network wait. These are overlapping observations, not additive stages.</span></div><div><strong>Process-tree measurements</strong><span>CPU accounting, agent memory/workers, process CPU/I/O sampling, perf, Perfetto, bpftrace, and flamegraphs attach to the admitted agent tree when their collector supports that scope.</span></div><div><strong>Attempt and host measurements</strong><span>Steps, tool calls, token usage, elapsed time, and workload outcome apply to the attempt. Host facts and explicitly system-scoped collectors describe the host and are not attributed to one component.</span></div></div><p>Cohort synchronization is represented only at admission and collector-settlement boundaries. Collector-specific scope and availability remain disclosed in the measurement command table.</p></section>"
    )
}

fn observed_collectors(rows: &[BenchmarkData]) -> BTreeSet<&'static str> {
    let mut observed = BTreeSet::new();
    for row in rows {
        if row.host_metadata.is_some() {
            observed.insert("system");
        }
        if row.components.is_some() {
            observed.insert("cpu-accounting");
        }
        for name in row.collector_documents.keys() {
            let id = match name.as_str() {
                "agent-memory" => Some("agent-memory"),
                "agent-workers" => Some("agent-workers"),
                "cpu-accounting" => Some("cpu-accounting"),
                "agentsysperf-analysis" => Some("agentsysperf:l1-resource"),
                "arm-platform" => Some("arm-platform"),
                "arm-pmu" | "arm-pmu-plan" => Some("arm-pmu"),
                "arm-spe" | "arm-spe-plan" | "arm-spe-quality" => Some("arm-spe"),
                name if name.starts_with("bpftrace") => Some("bpftrace"),
                "kernel-pressure" | "kernel-pressure-summary" => Some("kernel-pressure"),
                "mpstat" => Some("mpstat"),
                "iostat" => Some("iostat"),
                "perf-stat" | "perf-stat-quality" | "perf-record-scope" => Some("perf"),
                name if name.starts_with("perfetto") => Some("perfetto"),
                "tool-calls" => Some("tool-calls"),
                _ => None,
            };
            if let Some(id) = id {
                observed.insert(id);
            }
        }
        if row
            .artifacts
            .iter()
            .any(|artifact| is_flamegraph_artifact(artifact))
        {
            observed.insert("flamegraph");
        }
    }
    observed
}

pub(super) fn collector_commands_html(rows: &[BenchmarkData]) -> String {
    let observed = observed_collectors(rows);
    let mut table = String::from(
        "<div class=\"table-wrap\"><table><thead><tr><th>Collector</th><th>Command or operation</th><th>Scope</th></tr></thead><tbody>",
    );
    if observed.is_empty() {
        table.push_str("<tr><td colspan=\"3\">No collector measurement documents were available in these records.</td></tr>");
    } else {
        for id in observed {
            let Some(collector) = crate::collectors::find(id) else {
                continue;
            };
            let command = collector.report_command();
            table.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                escape(collector.id()),
                escape(command.invocation),
                escape(command.scope),
            ));
        }
    }
    table.push_str("</tbody></table></div>");
    format!(
        "<section class=\"collection-commands\"><div class=\"section-title\"><h2>Measurement collection commands</h2><p class=\"muted\">Collector-owned templates for measurements included in this report.</p></div><p>Placeholders are substituted at execution time with the verified target, selected profile, interval, and project-local output. Raw values are not retained in report evidence so paths and runtime identifiers stay private.</p>{}</section>",
        folded_table_html("Collector command table", table)
    )
}

pub(crate) const HTML_HEAD: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASB sweep report</title><style>
:root{color-scheme:light;--ink:#18212b;--muted:#61707f;--line:#dce4ec;--panel:#fff;--accent:#1769aa;--accent-soft:#e8f2fa;--bg:#f4f7fa}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.shell{max-width:1500px;margin:auto;padding:36px 28px 56px}.hero{background:linear-gradient(135deg,#12344d,#1769aa);color:#fff;border-radius:18px;padding:42px 46px;box-shadow:0 14px 32px #12344d33}.hero h1{font-size:clamp(2rem,4vw,3.4rem);line-height:1.05;margin:4px 0 14px;letter-spacing:-.04em}.hero p{max-width:760px;margin:0;color:#e5f2fb;font-size:16px}.eyebrow{font-size:11px!important;letter-spacing:.16em;font-weight:700}.explain,.filters,section{background:var(--panel);border:1px solid var(--line);border-radius:14px;margin-top:20px;padding:24px;box-shadow:0 4px 14px #17324d0b}.explain{border-left:4px solid var(--accent)}h2{font-size:19px;margin:0}.section-title{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:16px}.filter-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}fieldset{border:1px solid var(--line);border-radius:10px;padding:10px 12px;min-width:0}legend{font-weight:700;color:var(--accent);padding:0 5px}label{display:flex;gap:8px;align-items:flex-start;margin:6px 0;color:var(--muted);overflow-wrap:anywhere}input{accent-color:var(--accent);margin-top:4px}.filter-count,.muted{color:var(--muted);margin:14px 0 0}.text-link,a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}button{background:#fff;border:1px solid #b9c9d8;border-radius:7px;color:var(--accent);cursor:pointer;padding:7px 11px;margin-left:6px}button:hover{background:var(--accent-soft)}.table-wrap{overflow:auto}table{border-collapse:collapse;min-width:100%;white-space:nowrap}th{text-align:left;background:#eef4f8;color:#405466;font-size:12px;letter-spacing:.04em;text-transform:uppercase}th,td{border-bottom:1px solid var(--line);padding:12px 10px;vertical-align:top}.links{white-space:normal;min-width:170px}.links a{display:inline-block;margin:0 8px 5px 0;font-size:12px}.artifact-list{padding-left:18px;margin:8px 0;white-space:normal}.perfetto-metric{display:block;width:min(760px,100%);height:180px;border:0;margin:8px 0}.status{display:block;color:#9a4b00;background:#fff4e5;border-radius:5px;font-size:11px;padding:3px 6px;margin-top:4px;max-width:260px;white-space:normal}.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}.charts figure{margin:0;border:1px solid var(--line);border-radius:10px;padding:10px;background:#fbfdff}.charts img{width:100%;height:auto;display:block}.charts figcaption{padding:8px 2px 2px;font-size:12px;overflow-wrap:anywhere}footer{color:var(--muted);text-align:center;padding:28px 0 0}code{background:#e9eef3;border-radius:4px;padding:2px 5px}@media(max-width:700px){.shell{padding:18px 12px}.hero{padding:30px 24px}.section-title{align-items:flex-start;flex-direction:column}.section-title button{margin:0 6px 0 0}}
</style></head><body>"#;

const INTERACTIVE_STYLE: &str = r#".interactive-chart{position:relative;overflow:hidden}.chart-toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 8px;color:var(--ink);font-size:12px}.chart-toolbar strong{overflow-wrap:anywhere}.chart-toolbar button{margin:0;font-size:12px}.chart-description{margin:8px 0 0;color:var(--muted);font-size:12px}.chart-description>summary{cursor:pointer;color:var(--accent);font-weight:700}.chart-description[open]>summary{margin-bottom:4px}.chart-description p{margin:0}.chart-stage{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:8px;background:linear-gradient(180deg,#fff,#f7fbfe)}.chart-stage svg{display:block;width:100%;height:auto;min-height:260px;cursor:grab;touch-action:none;user-select:none}.chart-stage svg.is-panning{cursor:grabbing}.chart-stage .bar{transition:fill .12s,opacity .12s}.chart-stage .bar.hovered{fill:#d95f02;stroke:#8f3f00;stroke-width:1.5}.chart-stage .series{transition:stroke-width .12s,opacity .12s}.chart-stage .series.hovered{stroke-width:4;filter:drop-shadow(0 2px 2px #18212b44)}.chart-stage .series-point{pointer-events:all;transition:fill .12s,r .12s}.chart-stage .series-point.hovered{fill:#d95f02;stroke:#fff;stroke-width:2;r:7}.chart-stage .series-hidden{display:none}.chart-stage .legend-item,.chart-stage .legend-swatch{cursor:pointer;user-select:none;transition:opacity .12s}.chart-stage .legend-item.legend-hidden,.chart-stage .legend-swatch.legend-hidden{opacity:.35}.chart-stage .legend-item.legend-hidden{text-decoration:line-through}.chart-tooltip{position:absolute;z-index:2;pointer-events:none;opacity:0;transform:translateY(-3px);padding:7px 10px;border:1px solid #17324d33;border-radius:7px;background:#18212bf2;color:#fff;box-shadow:0 6px 16px #17324d44;font-size:12px;line-height:1.3;white-space:nowrap;transition:opacity .12s}.chart-tooltip.visible{opacity:1}.interactive-chart figcaption{display:flex;justify-content:space-between;gap:8px}.interactive-chart figcaption::after{content:'Hover values · wheel zoom · drag pan · click a legend item to hide or show its series';color:var(--muted);font-size:11px}.collector-graph-group,.report-graph-group,.folded-filter-pane,.folded-artifact-section,.metric-graph-subgroup{border:1px solid var(--line);border-radius:10px;background:#fbfdff;padding:10px}.collector-graph-group{grid-column:1/-1}.metric-graph-subgroup{grid-column:1/-1}.collector-graph-group>summary,.report-graph-group>summary,.folded-filter-pane>summary,.folded-artifact-section>summary,.folded-table>summary,.metric-graph-subgroup>summary{cursor:pointer;color:var(--accent);font-weight:700}.collector-graph-group[open]>summary,.report-graph-group[open]>summary,.folded-filter-pane[open]>summary,.folded-artifact-section[open]>summary,.folded-table[open]>summary,.metric-graph-subgroup[open]>summary{margin-bottom:12px}.collector-charts,.metric-subgroup-charts{grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}.folded-table{margin-top:8px}.folded-table>.table-wrap{margin-top:10px}.component-flow{grid-column:1/-1;border:1px solid #b9d5e9;border-radius:8px;background:#f4f9fd;padding:12px;margin-bottom:2px}.component-flow-row{display:flex;align-items:stretch;gap:8px;flex-wrap:wrap}.component-flow-node{flex:1 1 150px;display:flex;align-items:center;justify-content:center;border:1px solid #83afd0;border-radius:6px;background:#fff;padding:8px;text-align:center;font-size:12px;font-weight:700}.component-flow-agents{gap:5px;flex-wrap:wrap}.component-flow-agent{border-radius:4px;background:#e8f2fa;padding:3px 6px}.component-flow-arrow{align-self:center;color:var(--accent);font-size:20px;font-weight:700}.component-flow-lanes{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin-top:10px}.component-flow-lanes>div{border-left:3px solid #83afd0;background:#fff;padding:8px;font-size:12px}.component-flow-lanes strong,.component-flow-lanes span{display:block}.component-flow-lanes span{margin-top:4px;color:var(--muted);line-height:1.35}.component-flow p{margin:9px 0 0;color:var(--muted);font-size:12px}.bpftrace-profile{display:block;width:min(760px,100%);height:220px;border:0;margin:8px 0}.flamegraph{display:block;width:min(1100px,100%);height:420px;border:1px solid var(--line);border-radius:8px;margin:10px 0;background:#fff}.flamegraph-status{color:var(--muted);font-size:12px;margin:8px 0}"#;

const HIGHLIGHT_STYLE: &str = r#".interactive-chart.highlighted{outline:5px solid #d81b60;outline-offset:3px;box-shadow:0 0 0 9px #d81b6033}.highlight-toggle{display:inline-flex;align-items:center;gap:5px;margin:0 6px 0 0;color:#8d1748;font-weight:700}.highlight-toggle input{accent-color:#d81b60;margin:0}.chart-picker tr.highlighted{background:#fff0f5;box-shadow:inset 5px 0 #d81b60}"#;

const MODAL_STYLE: &str = r#"body.chart-open{overflow:hidden}.chart-backdrop{display:none;position:fixed;inset:0;background:#081522c9;z-index:30}.interactive-chart.expanded{position:fixed;overflow:visible;z-index:31;left:10vw;top:10vh;width:80vw;height:80vh;margin:0;padding:18px;background:var(--panel);border:1px solid #b9c9d8;border-radius:16px;box-shadow:0 24px 80px #08152299}.interactive-chart.expanded .chart-backdrop{display:block;z-index:0}.interactive-chart.expanded .chart-toolbar{position:relative;z-index:32}.interactive-chart.expanded .chart-stage{position:relative;z-index:1;height:calc(80vh - 92px);min-height:0}.interactive-chart.expanded .chart-stage svg{height:100%;min-height:0}.interactive-chart.expanded figcaption{position:relative;z-index:32}@media(max-width:700px){.interactive-chart.expanded{left:3vw;top:3vh;width:94vw;height:94vh;padding:10px}.interactive-chart.expanded .chart-stage{height:calc(94vh - 78px)}}"#;

const INLINE_SVG_STYLE: &str = r#".embedded-svg{display:block;overflow:auto;border:1px solid var(--line);border-radius:8px;background:#fff;margin:8px 0}.embedded-svg svg{display:block;width:100%;height:auto}.embedded-svg.perfetto-metric{width:min(760px,100%);max-height:260px}.embedded-svg.bpftrace-profile{width:min(760px,100%);max-height:300px}.embedded-svg.flamegraph{width:100%;max-height:520px}.embedded-svg.flamegraph svg{min-width:900px}"#;

const JSON_DETAILS_STYLE: &str = ".distribution-group .charts{grid-template-columns:repeat(auto-fit,minmax(min(100%,500px),1fr))}.replica-boxplot{display:block;width:100%;height:auto}.json-details{max-height:360px;overflow:auto;background:#f4f7fa;border:1px solid var(--line);border-radius:7px;padding:10px;font:12px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap}.flamegraph-chart{grid-column:1/-1;min-width:0}.flamegraph-chart[hidden]{display:none}.flamegraph-toolbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.flamegraph-toolbar strong{flex:1;overflow-wrap:anywhere}.flamegraph-chart iframe{display:block;width:100%;height:500px;border:1px solid var(--line);margin:8px 0}.flamegraph-chart.expanded{position:fixed;z-index:40;inset:5vh 5vw;width:90vw;height:90vh;overflow:auto;box-shadow:0 0 0 100vmax #081522c9;background:white}.flamegraph-chart.expanded iframe{height:calc(100% - 100px);min-height:180px}";

const INTERACTIVE_SCRIPT: &str = concat!(
    "<script>\n",
    include_str!("compare/report_interactions.js"),
    "\n</script>"
);

const HTML_SCRIPT: &str = concat!(
    "<script>\n",
    include_str!("compare/report_filters.js"),
    "\n</script></body></html>"
);

fn write_bar_svg(
    path: &Path,
    title: &str,
    values: &[(String, Option<f64>)],
    labels: &BTreeMap<String, String>,
) -> Result<(), Error> {
    write_bar_svg_with_axis(path, title, values, labels, title)
}

fn write_bar_svg_with_axis(
    path: &Path,
    title: &str,
    values: &[(String, Option<f64>)],
    labels: &BTreeMap<String, String>,
    axis_metric: &str,
) -> Result<(), Error> {
    let display_title = display_metric_title(title);
    let min = values
        .iter()
        .filter_map(|(_, value)| *value)
        .fold(0.0_f64, f64::min);
    let max = values
        .iter()
        .filter_map(|(_, value)| *value)
        .fold(0.0_f64, f64::max)
        .max(if min < 0.0 { 0.0 } else { 1.0 });
    let width = 900.0;
    let height = 460.0;
    let left = 70.0;
    let bottom = PLOT_BOTTOM;
    let axis = numeric_axis((min, max), axis_metric);
    let bar_width = (width - left - 20.0) / values.len().max(1) as f64;
    let mut svg = svg_header(width, height, &display_title);
    append_y_axis(&mut svg, left, PLOT_TOP, bottom, PLOT_RIGHT, &axis);
    let baseline = bottom - domain_fraction(0.0, axis.min, axis.max) * (bottom - PLOT_TOP);
    if min < 0.0 {
        svg.push_str(&format!("<line class=\"zero-baseline\" x1=\"{left}\" y1=\"{baseline:.1}\" x2=\"{PLOT_RIGHT}\" y2=\"{baseline:.1}\" stroke=\"black\"/>"));
    }
    for (index, (label, value)) in values.iter().enumerate() {
        svg.push_str(&format!("<g data-benchmark=\"{}\">", escape(label)));
        let display = labels.get(label).unwrap_or(label);
        let x = left + index as f64 * bar_width + 4.0;
        let width = (bar_width - 8.0).max(2.0);
        if value.is_none() {
            let unavailable_height = 24.0;
            let unavailable_y = baseline - unavailable_height;
            svg.push_str(&format!(
                "<rect class=\"bar bar-unavailable\" data-label=\"{}\" data-status=\"unavailable\" x=\"{x:.1}\" y=\"{unavailable_y:.1}\" width=\"{width:.1}\" height=\"{unavailable_height:.1}\" fill=\"#e3e8ed\" stroke=\"#667788\" stroke-dasharray=\"4 3\"><title>{}: unavailable</title></rect><text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"bar-value bar-unavailable-value\" font-size=\"10\" fill=\"#405466\">unavailable</text><text x=\"{:.1}\" y=\"410\" transform=\"rotate(35 {:.1} 410)\" font-size=\"11\">{}</text>",
                escape(display), escape(display), x + width / 2.0, unavailable_y + 16.0, x, x, escape(display),
            ));
            svg.push_str("</g>");
            continue;
        }
        let value = value.expect("unavailable values are handled above");
        let endpoint = bottom - domain_fraction(value, axis.min, axis.max) * (bottom - PLOT_TOP);
        let raw_height = (endpoint - baseline).abs();
        // A finite non-zero subnormal can be smaller than one display pixel
        // beside ordinary values. Keep it visible without changing evidence.
        let (y, bar_height) = if value != 0.0 && raw_height < 0.5 {
            if value < 0.0 {
                (baseline, 0.5)
            } else {
                (baseline - 0.5, 0.5)
            }
        } else {
            (endpoint.min(baseline), raw_height)
        };
        svg.push_str(&format!(
            "<rect class=\"bar\" data-label=\"{}\" data-value=\"{value}\" x=\"{x:.1}\" y=\"{y:.1}\" width=\"{width:.1}\" height=\"{bar_height:.1}\" fill=\"#4472c4\"><title>{} [{}]: {value}</title></rect>",
            escape(display),
            escape(display),
            escape(label),
        ));
        // Labels use the displayed axis unit; raw values remain in data-value
        // and hover evidence. Large byte counters must not overflow each bar.
        let value_label = format_tick(value / axis.divisor);
        let (label_y, placement, color) = if bar_height >= 24.0 {
            // Keep a small top inset while retaining enough contrast against
            // the bar fill for the value to remain readable.
            (
                if value < 0.0 {
                    endpoint - 6.0
                } else {
                    y + 16.0
                },
                "inside",
                "#ffffff",
            )
        } else if value < 0.0 {
            (endpoint + 14.0, "below", "#18212b")
        } else {
            // Short and zero-height bars cannot contain a label. Place the
            // baseline just above the bar with the same small spacing.
            (y - 5.0, "above", "#18212b")
        };
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{label_y:.1}\" text-anchor=\"middle\" class=\"bar-value\" data-placement=\"{placement}\" font-size=\"11\" font-weight=\"600\" fill=\"{color}\">{value_label}</text>",
            x + width / 2.0
        ));
        svg.push_str(&format!("<text x=\"{:.1}\" y=\"410\" transform=\"rotate(35 {:.1} 410)\" font-size=\"11\">{}</text>", x, x, escape(display)));
        svg.push_str("</g>");
    }
    svg.push_str("</svg>\n");
    fs::write(path, svg)
        .map_err(|error| Error::Run(format!("cannot write {}: {error}", path.display())))
}

#[cfg(test)]
fn write_series_svg(
    path: &Path,
    title: &str,
    values: &[(String, &TimeSeries)],
) -> Result<(), Error> {
    let values = values
        .iter()
        .map(|(label, series)| (label.clone(), Some(*series)))
        .collect::<Vec<_>>();
    write_series_svg_with_labels(path, title, &values, &BTreeMap::new())
}

fn write_series_svg_with_labels(
    path: &Path,
    title: &str,
    values: &[(String, Option<&TimeSeries>)],
    labels: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let display_title = display_metric_title(title);
    const WIDTH: f64 = 1_200.0;
    const LEFT: f64 = 100.0;
    const RIGHT: f64 = 1_160.0;
    const LEGEND_TOP: f64 = 68.0;
    const LEGEND_COLUMNS: usize = 2;
    const LEGEND_MAX_CHARS: usize = 46;
    const LEGEND_LINE_HEIGHT: f64 = 16.0;
    const LEGEND_ROW_PADDING: f64 = 12.0;
    const PLOT_HEIGHT: f64 = 320.0;
    let max = values
        .iter()
        .flat_map(|(_, points)| {
            points
                .iter()
                .flat_map(|points| points.values.iter().flatten().copied())
        })
        .fold(0.0_f64, f64::max)
        .max(1.0);
    let min = values
        .iter()
        .flat_map(|(_, points)| {
            points
                .iter()
                .flat_map(|points| points.values.iter().flatten().copied())
        })
        .fold(0.0_f64, f64::min);
    let index_length = values
        .iter()
        .filter_map(|(_, points)| points.map(|points| points.values.len()))
        .max()
        .unwrap_or(0);
    let timestamp_bounds = values
        .iter()
        .filter_map(|(_, points)| points.and_then(|points| points.timestamps_ms.as_ref()))
        .flat_map(|timestamps| timestamps.iter().copied())
        .fold(None, |bounds: Option<(f64, f64)>, timestamp| {
            Some(match bounds {
                Some((min, max)) => (min.min(timestamp), max.max(timestamp)),
                None => (timestamp, timestamp),
            })
        });
    let legend_columns = values.len().clamp(1, LEGEND_COLUMNS);
    let legend_column_width = (RIGHT - LEFT) / legend_columns as f64;
    let legend_lines = values
        .iter()
        .map(|(label, points)| {
            let display = labels.get(label).unwrap_or(label);
            let available = points
                .and_then(|points| points.render_indices())
                .is_some_and(|indices| !indices.is_empty());
            wrap_label(
                &if available {
                    display.to_owned()
                } else {
                    format!("{display} — unavailable")
                },
                LEGEND_MAX_CHARS,
            )
        })
        .collect::<Vec<_>>();
    let legend_rows = values.len().div_ceil(legend_columns);
    let legend_height = (0..legend_rows)
        .map(|row| {
            (0..legend_columns)
                .filter_map(|column| legend_lines.get(row * legend_columns + column))
                .map(|lines| lines.len())
                .max()
                .unwrap_or(1) as f64
                * LEGEND_LINE_HEIGHT
                + LEGEND_ROW_PADDING
        })
        .sum::<f64>();
    let plot_top = LEGEND_TOP + legend_height + 18.0;
    let bottom = plot_top + PLOT_HEIGHT;
    let height = bottom + 72.0;
    let axis = numeric_axis((min, max), &display_title);
    let x_axis = timestamp_bounds
        .map(|bounds| numeric_axis(bounds, "time_ms"))
        .unwrap_or_else(|| {
            numeric_axis((0.0, index_length.saturating_sub(1) as f64), "sample_index")
        });
    let mut svg = svg_header(WIDTH, height, &display_title);
    svg.push_str("<text x=\"24\" y=\"44\" font-size=\"11\">Bounded display: at most 2048 original observations per series, preserving endpoints/extrema and null gaps. Full aligned observations: comparison.json.</text>");
    svg.push_str(&format!(
        "<rect class=\"legend-panel\" x=\"{LEFT:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{legend_height:.1}\" rx=\"8\" fill=\"#f4f8fb\" stroke=\"#dce4ec\"/>",
        LEGEND_TOP - 12.0,
        RIGHT - LEFT
    ));
    append_y_axis(&mut svg, LEFT, plot_top, bottom, RIGHT, &axis);
    append_series_x_axis(
        &mut svg,
        &x_axis,
        timestamp_bounds.is_some(),
        LEFT,
        bottom,
        RIGHT,
    );
    for (series_index, (label, points)) in values.iter().enumerate() {
        let display = labels.get(label).unwrap_or(label);
        svg.push_str(&format!("<g data-benchmark=\"{}\">", escape(label)));
        let color = ["#4472c4", "#ed7d31", "#70ad47", "#a5a5a5", "#ffc000"][series_index % 5];
        let indices = points.and_then(|points| points.render_indices());
        if let Some(indices) = indices {
            if indices.is_empty() {
                append_unavailable_series(
                    &mut svg,
                    series_index,
                    display,
                    color,
                    LEFT,
                    RIGHT,
                    plot_top,
                );
            }
            let mut segment = Vec::new();
            let mut previous = None;
            for index in indices {
                let points = points.expect("series exists for rendered index");
                let Some(value) = points.values[index] else {
                    continue;
                };
                if previous
                    .is_some_and(|old| points.values[old + 1..index].iter().any(Option::is_none))
                    && !segment.is_empty()
                {
                    append_polyline(&mut svg, &segment, series_index, display, color);
                    segment.clear();
                }
                let x = line_x(index, points.timestamps_ms.as_deref(), &x_axis, LEFT, RIGHT);
                let fraction = domain_fraction(value, axis.min, axis.max);
                let y = bottom - fraction * (bottom - plot_top);
                segment.push(format!("{x:.1},{y:.1}"));
                let timestamp = points
                    .timestamps_ms
                    .as_ref()
                    .map_or_else(String::new, |times| {
                        format!(" data-timestamp=\"{}\"", times[index])
                    });
                svg.push_str(&format!("<circle class=\"series-point\" data-series-index=\"{series_index}\" data-label=\"{}\" data-value=\"{value}\" data-sample-index=\"{index}\"{timestamp} cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"6\" fill=\"transparent\" stroke=\"none\"/>",escape(display)));
                previous = Some(index);
            }
            if !segment.is_empty() {
                append_polyline(&mut svg, &segment, series_index, display, color);
            }
        } else {
            append_unavailable_series(
                &mut svg,
                series_index,
                display,
                color,
                LEFT,
                RIGHT,
                plot_top,
            );
        }
        let column = series_index % legend_columns;
        let row = series_index / legend_columns;
        let legend_x = LEFT + column as f64 * legend_column_width;
        let row_y = LEGEND_TOP
            + (0..row)
                .map(|previous_row| {
                    (0..legend_columns)
                        .filter_map(|previous_column| {
                            legend_lines.get(previous_row * legend_columns + previous_column)
                        })
                        .map(|lines| lines.len())
                        .max()
                        .unwrap_or(1) as f64
                        * LEGEND_LINE_HEIGHT
                        + LEGEND_ROW_PADDING
                })
                .sum::<f64>();
        let lines = &legend_lines[series_index];
        let legend_y = row_y + 6.0;
        svg.push_str(&format!(
            "<rect class=\"legend-swatch\" data-series-index=\"{series_index}\" role=\"button\" tabindex=\"0\" x=\"{legend_x:.1}\" y=\"{:.1}\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{color}\"/><text class=\"legend-item\" data-series-index=\"{series_index}\" role=\"button\" tabindex=\"0\" x=\"{:.1}\" y=\"{:.1}\" font-size=\"12\" fill=\"{color}\" aria-label=\"{}\">",
            legend_y - 10.0,
            legend_x + 16.0,
            legend_y,
            escape(display)
        ));
        for (line_index, line) in lines.iter().enumerate() {
            svg.push_str(&format!(
                "<tspan x=\"{:.1}\" dy=\"{}\">{}</tspan>",
                legend_x + 16.0,
                if line_index == 0 { 0 } else { 15 },
                escape(line)
            ));
        }
        svg.push_str("</text></g>");
    }
    svg.push_str("</svg>\n");
    fs::write(path, svg)
        .map_err(|error| Error::Run(format!("cannot write {}: {error}", path.display())))
}

fn append_unavailable_series(
    svg: &mut String,
    series_index: usize,
    display: &str,
    color: &str,
    left: f64,
    right: f64,
    plot_top: f64,
) {
    let y = plot_top + 14.0 + (series_index % 8) as f64 * 10.0;
    svg.push_str(&format!(
        "<polyline class=\"series series-unavailable\" data-series-index=\"{series_index}\" data-label=\"{}\" data-status=\"unavailable\" points=\"{left:.1},{y:.1} {right:.1},{y:.1}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2\" stroke-dasharray=\"6 5\"/><text x=\"{left:.1}\" y=\"{:.1}\" class=\"series-unavailable\" fill=\"{color}\">{}: unavailable (graph unavailable)</text>",
        escape(display),
        y - 4.0,
        escape(display),
    ));
}
fn append_polyline(
    svg: &mut String,
    coordinates: &[String],
    series_index: usize,
    display: &str,
    color: &str,
) {
    svg.push_str(&format!("<polyline class=\"series\" data-series-index=\"{series_index}\" data-label=\"{}\" points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2\"/>",escape(display),coordinates.join(" ")));
}
#[cfg(test)]
fn write_line_svg(path: &Path, title: &str, values: &[(String, TimeSeries)]) -> Result<(), Error> {
    let borrowed = values
        .iter()
        .map(|(label, series)| (label.clone(), series))
        .collect::<Vec<_>>();
    write_series_svg(path, title, &borrowed)
}

fn line_x(
    index: usize,
    timestamps: Option<&[f64]>,
    axis: &NumericAxis,
    left: f64,
    right: f64,
) -> f64 {
    let value = timestamps
        .and_then(|timestamps| timestamps.get(index))
        .copied()
        .unwrap_or(index as f64);
    let fraction = domain_fraction(value, axis.min, axis.max);
    left + fraction.clamp(0.0, 1.0) * (right - left)
}

fn append_series_x_axis(
    svg: &mut String,
    axis: &NumericAxis,
    timed: bool,
    left: f64,
    bottom: f64,
    right: f64,
) {
    let (label, unit) = if timed {
        ("time", axis.unit.as_str())
    } else {
        ("sample", "index")
    };
    for value in &axis.ticks {
        let fraction = domain_fraction(*value, axis.min, axis.max);
        let x = left + fraction * (right - left);
        svg.push_str(&format!(
            "<line class=\"x-axis-tick\" x1=\"{x:.1}\" y1=\"{bottom:.1}\" x2=\"{x:.1}\" y2=\"{:.1}\" stroke=\"#18212b\"/><text class=\"x-axis-value\" x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\">{}</text>",
            bottom + 6.0,
            bottom + 22.0,
            axis.format(*value)
        ));
    }
    svg.push_str(&format!(
        "<text class=\"x-axis-label\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"12\">{label} ({unit})</text>",
        (left + right) / 2.0,
        bottom + 43.0
    ));
}

fn wrap_label(value: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut remaining = value.trim();
    while remaining.chars().count() > max_chars {
        let boundary = remaining
            .char_indices()
            .take_while(|(index, _)| *index <= max_chars)
            .filter(|(_, character)| matches!(character, '_' | '-' | '.' | '/' | ' '))
            .map(|(index, character)| index + character.len_utf8())
            .last()
            .unwrap_or_else(|| {
                remaining
                    .char_indices()
                    .nth(max_chars)
                    .map_or(remaining.len(), |(index, _)| index)
            });
        let split_at = boundary.max(1).min(remaining.len());
        let (line, rest) = remaining.split_at(split_at);
        lines.push(line.trim().to_owned());
        remaining = rest.trim_start();
    }
    if !remaining.is_empty() || lines.is_empty() {
        lines.push(remaining.to_owned());
    }
    lines
}

/// Normalize finite observations without overflowing an opposite-sign domain.
pub(crate) fn domain_fraction(value: f64, min: f64, max: f64) -> f64 {
    if (max - min).is_finite() {
        (value - min) / (max - min)
    } else {
        let scale = value.abs().max(min.abs()).max(max.abs());
        if scale.is_finite() && scale > 0.0 {
            (value / scale - min / scale) / (max / scale - min / scale)
        } else {
            0.0
        }
    }
}

pub(super) fn append_y_axis(
    svg: &mut String,
    left: f64,
    top: f64,
    bottom: f64,
    right: f64,
    axis: &NumericAxis,
) {
    svg.push_str(&format!(
        "<line x1=\"{left}\" y1=\"{top}\" x2=\"{left}\" y2=\"{bottom}\" stroke=\"black\"/><line x1=\"{left}\" y1=\"{bottom}\" x2=\"{right}\" y2=\"{bottom}\" stroke=\"black\"/>"
    ));
    for value in &axis.ticks {
        let fraction = domain_fraction(*value, axis.min, axis.max);
        let y = bottom - fraction * (bottom - top);
        svg.push_str(&format!(
            "<line x1=\"{left}\" y1=\"{y:.1}\" x2=\"{right}\" y2=\"{y:.1}\" stroke=\"#dddddd\"/><text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"11\">{}</text>",
            left - 6.0,
            y + 4.0,
            axis.format(*value)
        ));
    }
    svg.push_str(&format!(
        "<text x=\"15\" y=\"230\" text-anchor=\"middle\" transform=\"rotate(-90 15 230)\" font-size=\"12\">unit: {}</text>",
        escape(&axis.unit)
    ));
}

/// A presentation-only numeric axis. Values remain stored and positioned in
/// their original units; only limits, tick labels, and the printed unit change.
#[derive(Clone, Debug)]
pub(crate) struct NumericAxis {
    pub(crate) min: f64,
    pub(crate) max: f64,
    divisor: f64,
    pub(crate) unit: String,
    pub(crate) ticks: Vec<f64>,
    decimals: usize,
}

impl NumericAxis {
    pub(crate) fn format(&self, value: f64) -> String {
        let value = value / self.divisor;
        if self.decimals == 0 {
            format!("{value:.0}")
        } else {
            format!("{value:.precision$}", precision = self.decimals)
        }
    }
}

pub(crate) fn numeric_axis(domain: (f64, f64), title: &str) -> NumericAxis {
    let (mut min, mut max) = domain;
    if !min.is_finite() || !max.is_finite() {
        min = 0.0;
        max = 1.0;
    }
    if max < min {
        std::mem::swap(&mut min, &mut max);
    }
    if min == max {
        let padding = min.abs().max(1.0) * 0.1;
        min -= padding;
        max += padding;
    }
    let (divisor, unit) = scaled_unit(title, min.abs().max(max.abs()));
    let scaled_min = min / divisor;
    let scaled_max = max / divisor;
    let difference = scaled_max - scaled_min;
    if !difference.is_finite() {
        let bound = scaled_min.abs().max(scaled_max.abs());
        let (lower, upper, ticks) = if scaled_min < 0.0 && scaled_max > 0.0 {
            (-bound, bound, vec![-bound, 0.0, bound])
        } else if scaled_min >= 0.0 {
            (0.0, bound, vec![0.0, bound])
        } else {
            (-bound, 0.0, vec![-bound, 0.0])
        };
        return NumericAxis {
            min: lower * divisor,
            max: upper * divisor,
            divisor,
            unit,
            ticks: ticks.into_iter().map(|value| value * divisor).collect(),
            decimals: 0,
        };
    }
    let range = difference.abs().max(f64::MIN_POSITIVE);
    let mut step = nice_step(range / 4.0);
    let mut lower = (scaled_min / step).floor() * step;
    let mut upper = (scaled_max / step).ceil() * step;
    if lower == upper {
        lower -= step;
        upper += step;
    }
    while ((upper - lower) / step).round() as usize > 7 {
        step = nice_step(step * 1.5);
        lower = (scaled_min / step).floor() * step;
        upper = (scaled_max / step).ceil() * step;
    }
    let count = ((upper - lower) / step).round() as usize;
    let decimals = axis_decimals(step);
    let ticks = (0..=count)
        .map(|index| (lower + index as f64 * step) * divisor)
        .collect();
    NumericAxis {
        min: lower * divisor,
        max: upper * divisor,
        divisor,
        unit,
        ticks,
        decimals,
    }
}

fn nice_step(rough: f64) -> f64 {
    let exponent = rough.abs().max(f64::MIN_POSITIVE).log10().floor();
    let base = 10_f64.powf(exponent);
    let normalized = rough / base;
    let factor = if normalized <= 1.0 {
        1.0
    } else if normalized <= 2.0 {
        2.0
    } else if normalized <= 5.0 {
        5.0
    } else {
        10.0
    };
    factor * base
}

fn axis_decimals(step: f64) -> usize {
    if step >= 1.0 {
        0
    } else {
        (-step.log10().floor() as i32).max(0) as usize
    }
}

fn scaled_unit(title: &str, largest: f64) -> (f64, String) {
    let unit = metric_unit(title);
    let names = match unit {
        "ms" => Some(["ms", "s", "ks", "Ms"]),
        "ms/s" => Some(["ms/s", "s/s", "ks/s", "Ms/s"]),
        "bytes" => Some(["bytes", "kB", "MB", "GB"]),
        "bytes/s" => Some(["bytes/s", "kB/s", "MB/s", "GB/s"]),
        _ => None,
    };
    let Some(names) = names else {
        return (1.0, unit.into());
    };
    let mut divisor = 1.0;
    let mut index = 0usize;
    while largest / divisor > 10_000.0 && index + 1 < names.len() {
        divisor *= 1_000.0;
        index += 1;
    }
    (divisor, names[index].into())
}

#[cfg(test)]
mod axis_tests {
    use super::*;

    #[test]
    fn numeric_axis_rounds_to_human_friendly_ticks() {
        let axis = numeric_axis((0.4982, 1.49831), "ratio");
        assert_eq!(axis.min, 0.0);
        assert_eq!(axis.max, 1.5);
        assert_eq!(axis.ticks, vec![0.0, 0.5, 1.0, 1.5]);
        assert_eq!(axis.format(1.0), "1.0");
    }

    #[test]
    fn numeric_axis_scales_large_time_values_by_thousands() {
        let axis = numeric_axis((0.0, 10_001.0), "elapsed_ms");
        assert_eq!(axis.unit, "s");
        assert_eq!(axis.divisor, 1_000.0);
        assert!(axis.max >= 10_001.0);
        assert!(axis.max / axis.divisor <= 20.0);
    }

    #[test]
    fn numeric_axis_keeps_smaller_time_values_in_milliseconds() {
        let axis = numeric_axis((0.0, 9_999.0), "elapsed_ms");
        assert_eq!(axis.unit, "ms");
        assert_eq!(axis.divisor, 1.0);
    }
}

fn format_tick(value: f64) -> String {
    if value.abs() >= 100.0 || value.fract() == 0.0 {
        format!("{value:.0}")
    } else {
        format!("{value:.2}")
    }
}

fn metric_unit(title: &str) -> &'static str {
    let name = title.to_ascii_lowercase();
    if name.ends_with("_pct") {
        "%"
    } else if name.ends_with("instructions_per_cycle") {
        "instructions/cycle"
    } else if name.ends_with("branch_mispredictions_per_ki") {
        "mispredictions/1000 instructions"
    } else if name.ends_with("refills_per_ki") {
        "refills/1000 instructions"
    } else if name.ends_with("_cycles_mean") {
        "cycles"
    } else if name.ends_with("_per_1000_memory_samples") {
        "classifications/1000 sampled memory operations"
    } else if name.ends_with("_ms") || name.contains("elapsed_ms") {
        "ms"
    } else if name.ends_with("_kib_per_s") {
        "KiB/s"
    } else if name.ends_with("_bytes_per_s") {
        "bytes/s"
    } else if name.ends_with("_bytes") {
        "bytes"
    } else if name.ends_with("_ms_per_s") {
        "ms/s"
    } else if name.ends_with("_ops_per_s") {
        "ops/s"
    } else if name.contains("completed_per_s") {
        "completed/s"
    } else if name.ends_with("_per_s") {
        "/s"
    } else if name.ends_with("_kib") {
        "KiB"
    } else if name.ends_with("_mib") {
        "MiB"
    } else if name.ends_with("_depth") {
        "depth"
    } else if name.contains("elapsed_s") || name.ends_with("_seconds") {
        "s"
    } else if name.contains("token") {
        "tokens"
    } else if name == "steps" || name.ends_with("_steps") {
        "steps"
    } else if name.contains("success_rate") || name.ends_with("_rate") {
        "ratio"
    } else if name.contains("count") {
        "count"
    } else {
        "value"
    }
}

fn svg_header(width: f64, height: f64, title: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\"><title>{}</title><text x=\"20\" y=\"30\" font-size=\"18\">{}</text>",
        escape(title),
        escape(title)
    )
}

pub(crate) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn primary_link_markup(primary: &crate::collectors::ReportPrimaryLink, href: &str) -> String {
    format!(
        "<p class=\"{}\"><strong>{}</strong><a href=\"{}\" target=\"_blank\" rel=\"noopener\">{}</a></p>",
        escape(primary.class),
        escape(primary.heading),
        escape(href),
        escape(primary.text),
    )
}

#[cfg(test)]
#[path = "../tests/unit/compare_boundaries.rs"]
mod boundary_tests;
#[cfg(test)]
#[path = "../tests/unit/report_pipeline.rs"]
mod pipeline_tests;

#[cfg(test)]
mod tests {
    use super::{
        ChartPresentation, GraphNames, chart_presentation, chart_subgroups_html_for_collector,
        component_timing_flow_html, display_dotted_prefixes, run, sanitize_group_path,
    };
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn delegated_landlock_temporal_report_requires_existing_session_turns() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-delegated-landlock-report-",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-one/measurements");
        std::fs::create_dir_all(&measurements).unwrap();
        std::fs::write(
            root.join("one.toml"),
            "agent='opencode'\nworkload='bug-fix'\nprovider='local'\nmodel='m'\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=['one.toml']\n").unwrap();
        std::fs::write(
            measurements.join("run.json"),
            json!({
                "status":"completed","elapsed_ms":12,"session_temporal_publication":"current"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            measurements.join("turn-measurements.json"),
            json!({
                "session_temporal_publication":"current"
            })
            .to_string(),
        )
        .unwrap();
        let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":100}]});
        std::fs::write(
            measurements.join("agent-turns.json"),
            boundaries.to_string(),
        )
        .unwrap();
        let timeline = json!({
            "schema_version":1,"source":"opencode-step-finish-v1","clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"publication":"current","sessions":[
                {"id":1,"parent":null,"completed":true,"turns":boundaries["turns"]},
                {"id":2,"parent":1,"completed":true,"turns":[{"index":1,"start_ns":20,"end_ns":40}]}
            ]
        });
        std::fs::write(
            measurements.join("agent-sessions.json"),
            timeline.to_string(),
        )
        .unwrap();
        let summary_path = measurements.join("landlock-session-temporal.json");
        let mut summary = json!({"schema_version":1,"collector":"landlock",
            "status":"temporal-observation","publication":"current","observed":2,
            "outside_observed_windows":0,"boundary":0,"overlapping_windows":0,
            "invalid_clock_or_interval":0,"by_session_turn":[{"session":2,"turn":1,"events":2}]});
        let report = root.join("results/sweep-comparison/landlock-analysis-report.html");
        for (session, turn, valid) in [(2, 1, true), (3, 1, false), (2, 2, false), (1, 1, true)] {
            summary["by_session_turn"][0]["session"] = json!(session);
            summary["by_session_turn"][0]["turn"] = json!(turn);
            std::fs::write(&summary_path, summary.to_string()).unwrap();
            super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
            let html = std::fs::read_to_string(&report).unwrap();
            if valid {
                assert!(html.contains("Landlock observed session timing (recorded, unverified)"));
                assert!(html.contains(&format!("<td>{session}</td><td>{turn}</td><td>2</td>")));
                assert!(html.contains("do not establish causal ownership"));
            } else {
                assert!(html.contains("Landlock observed session timing unavailable"));
                assert!(!html.contains(&format!("<td>{session}</td><td>{turn}</td><td>2</td>")));
            }
        }
        summary["by_session_turn"][0]["session"] = json!(2);
        std::fs::write(&summary_path, summary.to_string()).unwrap();
        for (field, invalid) in [
            ("schema_version", json!(2)),
            ("clock", json!("CLOCK_REALTIME")),
            ("clock_domain", json!("invalid")),
            ("completed", json!(false)),
            ("turn_end_events", json!(2)),
            ("total_turns", json!(2)),
        ] {
            let mut invalid_boundaries = boundaries.clone();
            invalid_boundaries[field] = invalid.clone();
            let mut matching_timeline = timeline.clone();
            match field {
                "clock" | "clock_domain" => matching_timeline[field] = invalid,
                "completed" => matching_timeline["sessions"][0]["completed"] = invalid,
                _ => {}
            }
            std::fs::write(
                measurements.join("agent-turns.json"),
                invalid_boundaries.to_string(),
            )
            .unwrap();
            std::fs::write(
                measurements.join("agent-sessions.json"),
                matching_timeline.to_string(),
            )
            .unwrap();
            super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
            let html = std::fs::read_to_string(&report).unwrap();
            assert!(
                html.contains("Landlock observed session timing unavailable"),
                "accepted invalid {field}"
            );
            assert!(!html.contains("<td>2</td><td>1</td><td>2</td>"));
        }
        std::fs::write(
            measurements.join("agent-turns.json"),
            boundaries.to_string(),
        )
        .unwrap();
        std::fs::write(
            measurements.join("agent-sessions.json"),
            timeline.to_string(),
        )
        .unwrap();
        super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let html = std::fs::read_to_string(&report).unwrap();
        assert!(html.contains("<td>2</td><td>1</td><td>2</td>"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn temporal_summary_artifacts_and_aliases_are_never_linked() {
        use std::os::unix::fs::symlink;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-private-temporal-")
                .unwrap();
        let measurements = root.join("sweep-results/000-one/measurements");
        std::fs::create_dir_all(&measurements).unwrap();
        std::fs::write(
            root.join("one.toml"),
            "agent='codex'\nworkload='bug-fix'\nprovider='local'\nmodel='m'\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=['one.toml']\n").unwrap();
        let run = json!({"status":"completed","success":true,"success_rate":1.0,"elapsed_ms":12,"session_temporal_publication":"new"});
        std::fs::write(measurements.join("run.json"), run.to_string()).unwrap();
        std::fs::write(
            measurements.join("turn-measurements.json"),
            r#"{"session_temporal_publication":"new"}"#,
        )
        .unwrap();
        let summary = measurements.join("apparmor-session-temporal.json");
        std::fs::write(&summary, r#"{"schema_version":1,"status":"temporal-observation","publication":"old","private":"stale-summary-secret"}"#).unwrap();
        let timeline = measurements.join("agent-sessions.json");
        std::fs::write(&timeline, "malformed stale timeline").unwrap();
        std::fs::hard_link(&timeline, measurements.join("timeline-hard-alias.txt")).unwrap();
        symlink(
            "agent-sessions.json",
            measurements.join("timeline-link-alias.txt"),
        )
        .unwrap();
        let callback_evidence = measurements.join("callback-window-evidence.json");
        std::fs::write(&callback_evidence, "private-callback-secret").unwrap();
        std::fs::hard_link(
            &callback_evidence,
            measurements.join("callback-hard-alias.txt"),
        )
        .unwrap();
        symlink(
            "callback-window-evidence.json",
            measurements.join("callback-link-alias.txt"),
        )
        .unwrap();
        std::fs::hard_link(&summary, measurements.join("hard-alias.txt")).unwrap();
        symlink(
            "apparmor-session-temporal.json",
            measurements.join("link-alias.txt"),
        )
        .unwrap();
        std::fs::write(measurements.join("public.txt"), "public evidence").unwrap();
        super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        for name in ["report.html", "comparison.json"] {
            let output =
                std::fs::read_to_string(root.join("results/sweep-comparison").join(name)).unwrap();
            for private in [
                "apparmor-session-temporal.json",
                "hard-alias",
                "link-alias",
                "stale-summary-secret",
                "agent-sessions.json",
                "timeline-hard-alias",
                "timeline-link-alias",
                "callback-window-evidence.json",
                "callback-hard-alias",
                "callback-link-alias",
                "private-callback-secret",
            ] {
                assert!(
                    !output.contains(private),
                    "stale artifact exposed: {private}"
                );
            }
            assert!(output.contains("public.txt"));
        }
        let report = std::fs::read_to_string(
            root.join("results/sweep-comparison/landlock-analysis-report.html"),
        )
        .unwrap();
        assert!(report.contains("observed session timing unavailable"));
        std::fs::write(&summary, "malformed").unwrap();
        super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let report = std::fs::read_to_string(
            root.join("results/sweep-comparison/landlock-analysis-report.html"),
        )
        .unwrap();
        assert!(report.contains("observed session timing unavailable"));
        std::fs::write(&summary, json!({"schema_version":1,"collector":"apparmor","status":"temporal-observation","publication":"new","observed":1,"outside_observed_windows":1,"boundary":0,"overlapping_windows":0,"invalid_clock_or_interval":0,"by_session_turn":[]}).to_string()).unwrap();
        super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let report = std::fs::read_to_string(
            root.join("results/sweep-comparison/landlock-analysis-report.html"),
        )
        .unwrap();
        assert!(report.contains("observed session timing unavailable"));
        let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}]});
        std::fs::write(
            measurements.join("agent-turns.json"),
            boundaries.to_string(),
        )
        .unwrap();
        std::fs::write(
            &timeline,
            json!({"schema_version":1,"source":"pi-extension-turn-end-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"publication":"new",
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":boundaries["turns"]}]})
            .to_string(),
        )
        .unwrap();
        super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let report = std::fs::read_to_string(
            root.join("results/sweep-comparison/landlock-analysis-report.html"),
        )
        .unwrap();
        assert!(report.contains("AppArmor observed session timing (recorded, unverified)"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn report_ignores_stale_supervisor_receipt_and_private_aliases() {
        use std::os::unix::fs::symlink;

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-private-receipt-")
                .unwrap();
        let measurements = root.join("sweep-results/000-one/measurements");
        std::fs::create_dir_all(&measurements).unwrap();
        std::fs::write(
            root.join("one.toml"),
            "agent='codex'\nworkload='bug-fix'\nprovider='local'\nmodel='m'\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=['one.toml']\n").unwrap();
        let run_path = measurements.join("run.json");
        let mut run =
            json!({"status":"completed","success":true,"success_rate":1.0,"elapsed_ms":12});
        std::fs::write(&run_path, run.to_string()).unwrap();
        let receipt = measurements.join("supervisor-marker-observation.json");
        std::fs::write(&receipt, r#"{"private":"stale-supervisor-secret"}"#).unwrap();
        std::fs::hard_link(&receipt, measurements.join("hard-alias.txt")).unwrap();
        symlink(
            "supervisor-marker-observation.json",
            measurements.join("link-alias.txt"),
        )
        .unwrap();
        for (index, name) in [
            "apparmor-session-temporal.json",
            "landlock-session-temporal.json",
            "apparmor-supervisor-session-temporal.json",
            "landlock-supervisor-session-temporal.json",
            "opencode-tool-hook-diagnostic.json",
        ]
        .iter()
        .enumerate()
        {
            let path = measurements.join(name);
            std::fs::write(&path, "malformed stale private evidence").unwrap();
            std::fs::hard_link(
                &path,
                measurements.join(format!("private-hard-{index}.txt")),
            )
            .unwrap();
            symlink(name, measurements.join(format!("private-link-{index}.txt"))).unwrap();
        }
        for id in ["first", "second"] {
            let directory = measurements.join(format!("opencode-tool-hook-diagnostic-{id}"));
            std::fs::create_dir(&directory).unwrap();
            let diagnostic = directory.join("diagnostic.json");
            std::fs::write(&diagnostic, "nested private diagnostic").unwrap();
            std::fs::hard_link(
                &diagnostic,
                measurements.join(format!("nested-hard-{id}.txt")),
            )
            .unwrap();
            symlink(
                format!("opencode-tool-hook-diagnostic-{id}/diagnostic.json"),
                measurements.join(format!("nested-link-{id}.txt")),
            )
            .unwrap();
            let deeper = directory.join("inner/deeper");
            std::fs::create_dir_all(&deeper).unwrap();
            let nested = deeper.join("private.json");
            std::fs::write(&nested, "deep private diagnostic").unwrap();
            std::fs::hard_link(&nested, measurements.join(format!("deep-hard-{id}.txt"))).unwrap();
            symlink(
                format!("opencode-tool-hook-diagnostic-{id}/inner"),
                measurements.join(format!("deep-dir-{id}")),
            )
            .unwrap();
            symlink("../..", deeper.join("cycle")).unwrap();
        }
        std::fs::write(measurements.join("public.txt"), "public evidence").unwrap();

        let check = |has_current: bool| {
            super::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
            let report =
                std::fs::read_to_string(root.join("results/sweep-comparison/report.html")).unwrap();
            let comparison =
                std::fs::read_to_string(root.join("results/sweep-comparison/comparison.json"))
                    .unwrap();
            for output in [&report, &comparison] {
                for private in [
                    "supervisor-marker-observation",
                    "hard-alias",
                    "link-alias",
                    "stale-supervisor-secret",
                    "session-temporal",
                    "opencode-tool-hook-diagnostic",
                    "private-hard-",
                    "private-link-",
                    "nested-hard-",
                    "nested-link-",
                    "nested private diagnostic",
                    "deep-hard-",
                    "deep-dir-",
                    "deep private diagnostic",
                    "malformed stale private evidence",
                ] {
                    assert!(
                        !output.contains(private),
                        "private artifact exposed: {private}"
                    );
                }
                assert!(output.contains("public.txt"));
            }
            let analysis = root.join("results/sweep-comparison/landlock-analysis-report.html");
            if has_current {
                let html = std::fs::read_to_string(analysis).unwrap();
                assert!(html.contains("settled-unqualified"));
                assert!(!html.contains("stale-supervisor-secret"));
            } else if analysis.exists() {
                assert!(
                    !std::fs::read_to_string(analysis)
                        .unwrap()
                        .contains("Replay supervisor observations")
                );
            }
        };
        check(false);
        run["supervisor_observation"] = json!({"schema_version":2,"scope":"live-attach-unqualified","settlement_status":"settled-unqualified","target":{"pid":42,"start_time_ticks":100},"collectors":{"apparmor":{"status":"unavailable"},"landlock":{"status":"unavailable"}}});
        std::fs::write(&run_path, run.to_string()).unwrap();
        check(true);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_artifact_scan_limits_fail_closed() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-private-limit-")
            .unwrap();
        let private = root.join("opencode-tool-hook-diagnostic-test");
        assert!(super::artifact_inventory(&root, &root.join("missing")).is_empty());
        let deep = private.join("a/b/c/d/e");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("secret.json"), "secret").unwrap();
        std::fs::write(root.join("public.txt"), "public").unwrap();
        assert!(super::artifact_inventory(&root, &root).is_empty());
        let mut seen = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        let mut remaining = 0;
        let mut pinned = Vec::new();
        let mut directories = Vec::new();
        assert!(
            super::collect_private_artifacts(
                &private,
                0,
                &mut seen,
                &mut paths,
                &mut remaining,
                &mut pinned,
                &mut directories
            )
            .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_file_identity_stays_pinned_after_replacement() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-private-pin-").unwrap();
        let private = root.join("opencode-tool-hook-diagnostic-owned");
        std::fs::create_dir(&private).unwrap();
        let file = private.join("diagnostic.json");
        std::fs::write(&file, "private").unwrap();
        let alias = root.join("alias.json");
        std::fs::hard_link(&file, &alias).unwrap();
        let identities = super::private_artifact_identities(&root).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "replacement").unwrap();
        assert!(
            identities
                .contains_opened(&std::fs::File::open(&alias).unwrap())
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn another_collector_can_render_a_primary_viewer_link() {
        use crate::collectors::CollectorAdapter;
        struct OtherCollector;
        impl CollectorAdapter for OtherCollector {
            fn id(&self) -> &'static str {
                "other"
            }
            fn report_artifact_links(
                &self,
                name: &str,
                _: &std::path::Path,
            ) -> Vec<crate::collectors::ReportArtifactLink> {
                if !name.ends_with(".trace") {
                    return Vec::new();
                }
                vec![crate::collectors::ReportArtifactLink {
                    label: "Other UI",
                    href: "https://example.invalid/?a=1&b=2".into(),
                    primary: Some(crate::collectors::ReportPrimaryLink {
                        heading: "Other trace",
                        text: "Open viewer",
                        class: "other-link",
                        download_label: "Other download",
                        file_label: "Other file",
                    }),
                }]
            }
        }
        let artifact = std::path::Path::new("other.trace");
        let mut result = OtherCollector.report_artifact_links("other.trace", artifact);
        let metadata = result[0].primary.as_ref().unwrap();
        let html = super::primary_link_markup(metadata, &result[0].href);
        assert!(html.contains("<strong>Other trace</strong>"));
        assert!(html.contains("https://example.invalid/?a=1&amp;b=2"));
        assert!(html.contains("Open viewer"));
        let mut links = Vec::new();
        let mut viewers = BTreeSet::new();
        super::append_primary_links(
            &mut links,
            &mut viewers,
            artifact,
            Some("http://localhost/traces/0.trace".into()),
            std::mem::take(&mut result),
        );
        assert_eq!(
            links,
            vec![(
                "Other download".into(),
                "http://localhost/traces/0.trace".into()
            )]
        );
        assert!(viewers.contains(&("Other UI".into(), "https://example.invalid/?a=1&b=2".into())));
    }

    #[test]
    fn dispatch_provenance_is_not_a_numeric_measurement() {
        let mut metrics = std::collections::BTreeMap::new();
        super::flatten_numbers(
            "",
            &json!({"replica_index":2,"execution_cohort":{
            "id":"abcd","selected_replicas":3,"admitted_slots":[2]},"elapsed_ms":42}),
            &mut metrics,
        )
        .unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics["elapsed_ms"], 42.0);
    }

    #[test]
    fn agent_process_graphs_include_all_agents_but_not_unavailable_measurements() {
        let root = std::env::temp_dir().join(format!(
            "asb-agent-compare-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("sweep.toml"),
            "configs=['one.toml','two.toml','missing.toml']\n",
        )
        .unwrap();
        for (index, (name, agent, memory, workers)) in [
            ("one", "codex", 10.0, 0),
            ("two", "pi", 25.5, 2),
            ("missing", "opencode", 0.0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            std::fs::write(
                root.join(format!("{name}.toml")),
                format!("agent='{agent}'\nworkload='bug-fix'\nprovider='local'\nmodel='m'\n"),
            )
            .unwrap();
            let dir = root.join(format!("sweep-results/{index:03}-{name}/measurements"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("run.json"),
                r#"{"status":"completed","elapsed_ms":12}"#,
            )
            .unwrap();
            for (collector, metric, value) in [
                ("agent-memory", "peak_rss_mib", json!(memory)),
                ("agent-workers", "spawned_worker_count", json!(workers)),
            ] {
                let data = if name == "missing" {
                    json!({"status":"unavailable","metrics":{}})
                } else {
                    json!({"status":"observed","metrics":{metric:value}})
                };
                std::fs::write(dir.join(format!("{collector}.json")), data.to_string()).unwrap();
            }
        }
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let dir = root.join("results/sweep-comparison");
        for (file, unit) in [
            ("metric-agent-memory.peak_rss_mib.svg", "MiB"),
            ("metric-agent-workers.spawned_worker_count.svg", "count"),
        ] {
            let svg = std::fs::read_to_string(dir.join(file)).unwrap();
            assert_eq!(svg.matches("<rect class=\"bar").count(), 3, "{svg}");
            assert!(svg.contains("codex / bug-fix:default"));
            assert!(svg.contains("data-label=\"codex / bug-fix:default\""));
            assert!(svg.contains("data-status=\"unavailable\""));
            assert!(svg.contains("opencode / bug-fix:default: unavailable"));
            assert!(svg.contains(&format!("unit: {unit}")));
            assert!(svg.contains("opencode / bug-fix:default"));
        }
        let html = std::fs::read_to_string(dir.join("report.html")).unwrap();
        assert!(html.contains("<h2>Agent memory</h2>"));
        assert!(html.contains("<h2>Agent workers</h2>"));
        assert!(html.contains("Sampled peak aggregate RSS"));
        assert!(html.contains("metric-agent-workers.spawned_worker_count.svg"));
        assert!(html.contains("data-value=\"25.5\""));
        assert!(html.contains("<th>Trial</th><th>Attempt</th>"));
        assert!(!html.contains("<th>Benchmark</th>"));
        assert!(!html.contains("<strong>000-one</strong>"));
        assert!(html.contains("<td>default</td><td>run 1"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "manual browser validation; requires ASB_TEST_FLAMEGRAPH SVG"]
    fn generate_flamegraph_browser_fixture() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/flamegraph-browser-fixture");
        let svg = std::env::var_os("ASB_TEST_FLAMEGRAPH").expect("ASB_TEST_FLAMEGRAPH");
        for (index, name) in ["one", "two"].iter().enumerate() {
            let dir = root.join(format!("sweep-results/{index:03}-{name}/measurements"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                root.join(format!("{name}.toml")),
                format!(
                    "agent=\"{}\"\nworkload=\"bug-fix\"\nprovider=\"local\"\nmodel=\"m\"\n",
                    if index == 0 { "codex" } else { "pi" }
                ),
            )
            .unwrap();
            std::fs::write(
                dir.join("run.json"),
                r#"{"status":"completed","elapsed_ms":12}"#,
            )
            .unwrap();
            std::fs::copy(&svg, dir.join("flamegraph.svg")).unwrap();
            std::fs::write(
                dir.join("flamegraph.json"),
                r#"{"status":"completed","artifact":"flamegraph.svg"}"#,
            )
            .unwrap();
        }
        std::fs::write(
            root.join("sweep.toml"),
            "configs=[\"one.toml\",\"two.toml\"]\n",
        )
        .unwrap();
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        println!(
            "{}",
            root.join("results/sweep-comparison/report.html").display()
        );
    }

    #[test]
    fn flamegraph_charts_distinguish_incomplete_and_missing_runs() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        for name in ["one", "two"] {
            std::fs::create_dir_all(root.join(format!(
                "sweep-results/{}-{name}/measurements",
                if name == "one" { "000" } else { "001" }
            )))
            .unwrap();
            std::fs::write(
                root.join(format!("{name}.toml")),
                "agent=\"codex\"\nworkload=\"bug-fix\"\nprovider=\"local\"\nmodel=\"m\"\n",
            )
            .unwrap();
        }
        std::fs::write(
            root.join("sweep.toml"),
            "configs=[\"one.toml\",\"two.toml\"]\n",
        )
        .unwrap();
        let dir = root.join("sweep-results/000-one/measurements");
        std::fs::write(
            dir.join("run.json"),
            r#"{"status":"completed","elapsed_ms":12}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("flamegraph.json"),
            r#"{"status":"unavailable","reason":"bad <capture>"}"#,
        )
        .unwrap();
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let html =
            std::fs::read_to_string(root.join("results/sweep-comparison/report.html")).unwrap();
        assert_eq!(html.matches("class=\"flamegraph-chart\"").count(), 1);
        assert!(html.contains("Collector status: unavailable"));
        assert!(html.contains("bad &lt;capture&gt;"));
        assert_eq!(
            html.matches("Flamegraph unavailable or not recorded.")
                .count(),
            1
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_flamegraphs_have_a_dedicated_collapsible_section() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        let flamegraph = "<svg><title>flame</title><script>function search(){}function unzoom(){}</script></svg>";
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("one.toml"),
            "agent=\"codex\"\nworkload=\"bug-fix\"\nprovider=\"local\"\nmodel=\"m\"\nconcurrency=2\n",
        )
        .unwrap();
        for replica in 1..=2 {
            let measurement = root.join(format!(
                "sweep-results/000-one/measurements-concurrency-{replica}"
            ));
            std::fs::create_dir_all(&measurement).unwrap();
            std::fs::write(
                measurement.join("run.json"),
                r#"{"status":"completed","elapsed_ms":12}"#,
            )
            .unwrap();
            std::fs::write(measurement.join("flamegraph.svg"), flamegraph).unwrap();
            std::fs::write(
                measurement.join("flamegraph.json"),
                r#"{"status":"completed","artifact":"flamegraph.svg"}"#,
            )
            .unwrap();
            std::fs::write(measurement.join("flamegraph.folded"), "main;work 1\n").unwrap();
        }
        std::fs::write(root.join("sweep.toml"), "configs=[\"one.toml\"]\n").unwrap();

        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let html =
            std::fs::read_to_string(root.join("results/sweep-comparison/report.html")).unwrap();
        let flamegraphs = html.find("<section class=\"flamegraph-section\">").unwrap();
        let table_end = html[..flamegraphs]
            .rfind("</tbody></table></div></section>")
            .unwrap()
            + "</tbody></table></div></section>".len();
        assert_eq!(flamegraphs, table_end, "{html}");
        assert!(html[flamegraphs..].starts_with(
            "<section class=\"flamegraph-section\"><details><summary>Flamegraphs</summary>"
        ));
        assert!(
            html.contains(
                "<details class=\"folded-filter-pane\"><summary>Filter results</summary>"
            )
        );
        assert!(html.contains("<details class=\"report-graph-group\"><summary>bug-fix · default"));
        assert!(html.contains(
            "<details class=\"folded-artifact-section\"><summary>Other analysis artifacts</summary>"
        ));
        assert_eq!(html.matches("class=\"flamegraph-chart\"").count(), 1);
        assert_eq!(html.matches("<iframe title=\"Flamegraph\"").count(), 1);
        let embedded = super::flamegraph_data_uri(flamegraph);
        assert!(html.contains(&embedded));
        assert!(html.contains("src=\"data:image/svg+xml;base64,"));
        assert!(!html.contains("<title>flame</title>"));
        assert_eq!(html.matches("sandbox=\"allow-scripts\"").count(), 1);
        assert_eq!(html.matches("sandbox=\"allow-same-origin\"").count(), 0);
        assert_eq!(html.matches("Download embedded SVG").count(), 1);
        assert!(html.contains("download=\"flamegraph.svg\""));
        assert_eq!(html.matches("Download folded stacks").count(), 1);
        assert_eq!(html.matches("Collector status: completed").count(), 1);
        let table = &html[..flamegraphs];
        assert!(!table.contains("flamegraph.svg"));
        assert!(!table.contains("flamegraph.json"));
        assert!(!table.contains("flamegraph.folded"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compares_measurements_and_writes_svg() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("sweep-results/000-one/measurements")).unwrap();
        std::fs::create_dir_all(root.join("sweep-results/000-one/workspace")).unwrap();
        for index in 0..300 {
            std::fs::write(
                root.join(format!("sweep-results/000-one/workspace/file-{index}.txt")),
                "external workload evidence",
            )
            .unwrap();
        }
        std::fs::write(
            root.join("one.toml"),
            "agent=\"codex\"\nworkload=\"bug-fix\"\nprovider=\"local\"\nmodel=\"m\"\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=[\"one.toml\"]\n").unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/run.json"),
            r#"{"status":"completed","success":true,"success_rate":1.0,"elapsed_ms":12,"tool_call_count":5,"token_usage":{"total_tokens":7}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/system.json"),
            r#"{"schema_version":2,"architecture":"aarch64","cpu_model":"Neoverse-N1","logical_cpus":8,"memory_total_kib":16384,"kernel_settings":{"numa_balancing":"1"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/components.json"),
            r#"{"schema_version":1,"clock_ticks_per_second":100,"components":{"agent.execute":{"wall_ms":12,"cpu_user_ms":3.5,"cpu_system_ms":1.5,"io_wait_ms":2.0,"scheduler_wait_ms":1.0,"network_wait_ms":null}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/mpstat.json"),
            r#"{"stdout":"sample 1\nsample 2\n","metrics":{"cpu.user_pct":12.5,"cpu.iowait_pct":3.0}}"#,
        )
        .unwrap();
        let event_quality = |count| json!({"observed_integer_count":count,"observed_rows":1,"unavailable_rows":0,"unknown_quality_rows":0,"known_event_runtime_ns":1000,"min_running_pct":100,"max_running_pct":100});
        for (file, document) in [
            (
                "arm-pmu",
                json!({"schema_version":1,"scope":"agent-process-tree","status":"observed","events":{"armv8_pmuv3_0/cpu_cycles/":event_quality(100),"armv8_pmuv3_0/inst_retired/":event_quality(200)}}),
            ),
            (
                "arm-pmu-plan",
                json!({"schema_version":1,"plan":{"enabled":true,"groups":["{armv8_pmuv3_0/cpu_cycles/,armv8_pmuv3_0/inst_retired/}"]}}),
            ),
            (
                "bottlenecks",
                json!({"findings":[{"rule":"stale-analysis-claim"}]}),
            ),
        ] {
            std::fs::write(
                root.join(format!("sweep-results/000-one/measurements/{file}.json")),
                serde_json::to_vec(&document).unwrap(),
            )
            .unwrap();
        }
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perfetto.json"),
            r#"{"metrics":{"perfetto.scheduler_events":24,"perfetto.tracepoints":4},"series":{"perfetto.scheduler_events_per_s":[3,7]},"series_timestamps":{"perfetto.scheduler_events_per_s":[12000,13000]}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perfetto-scheduling.perfetto-trace"),
            b"trace",
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perfetto-metric-scheduler_events.svg"),
            "<svg><title>Perfetto scheduler events</title></svg>",
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perfetto-state-timeline.svg"),
            "<svg><title>Exact scheduler state timeline</title></svg>",
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perfetto-state-summary.json"),
            r#"{"schema_version":2,"metrics":{"running_ms":8,"runnable_ms":4,"interruptible_sleep_ms":20,"io_wait_ms":null,"io_wait_observed_ms":2}}"#,
        ).unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/bpftrace-sched-latency.json"),
            r#"{"metrics":{"bpftrace.sched-latency.wakeup_latency_events":7}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/bpftrace-sched-latency.svg"),
            "<svg><title>bpftrace sched-latency</title></svg>",
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/flamegraph.svg"),
            "<svg><title>flamegraph</title></svg>",
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/flamegraph.json"),
            r#"{"status":"completed","artifact":"flamegraph.svg"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perf-symbol-quality.json"),
            r#"{"kernel_symbols":{"status":"indeterminate","guidance":"unknown <frames>","address_map_guidance":"map hidden","build_id_guidance":"build unknown"}}"#,
        ).unwrap();
        std::fs::write(
            root.join("sweep-results/000-one/measurements/perf-record-scope.json"),
            r#"{"schema_version":1,"scope":"cpu-wide","logical_cpus":[1,3],"perf_stat_scope":"agent-process-tree"}"#,
        ).unwrap();
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        assert!(
            root.join("results/sweep-comparison/comparison.json")
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison/metric-elapsed_ms.svg")
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison/metric-tool_call_count.svg")
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison")
                .join(
                    GraphNames::default()
                        .allocate("metric", "component.agent\\.execute.cpu_user_ms")
                )
                .is_file()
        );
        let component_svg = std::fs::read_to_string(root.join("results/sweep-comparison").join(
            GraphNames::default().allocate("metric", "component.agent\\.execute.cpu_user_ms"),
        ))
        .unwrap();
        assert!(component_svg.contains("<title>component.agent [dot]execute.cpu_user_ms</title>"));
        let timeline = root.join("results/sweep-comparison/perfetto-execution-composition.svg");
        assert!(timeline.is_file());
        let timeline_svg = std::fs::read_to_string(timeline).unwrap();
        assert!(timeline_svg.contains("Agent execution time composition"));
        assert!(timeline_svg.contains("<g data-benchmark=\"000-one\">"));
        assert!(timeline_svg.contains("I/O wait"));
        assert!(
            timeline_svg
                .contains("Observed thread-time: 34.00 ms; elapsed wall reference: 12.00 ms")
        );
        assert!(!timeline_svg.contains("unclassified elapsed wall time"));
        assert!(timeline_svg.contains("not additive wall-time categories"));
        assert!(
            root.join("results/sweep-comparison/metric-host.logical_cpus.svg")
                .is_file()
        );
        let elapsed_svg =
            std::fs::read_to_string(root.join("results/sweep-comparison/metric-elapsed_ms.svg"))
                .unwrap();
        assert!(elapsed_svg.contains("text-anchor=\"end\""));
        assert!(elapsed_svg.contains("<g data-benchmark=\"000-one\">"));
        assert!(elapsed_svg.contains("unit: ms"));
        assert!(elapsed_svg.contains(">0</text>"));
        assert!(elapsed_svg.contains(">12</text>"));
        assert!(
            root.join("results/sweep-comparison")
                .join(GraphNames::default().allocate("metric", "mpstat.cpu\\.user_pct"))
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison")
                .join(
                    GraphNames::default()
                        .allocate("metric", "perfetto.perfetto\\.scheduler_events")
                )
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison/series-perfetto.scheduler_events_per_s.svg")
                .is_file()
        );
        assert!(
            root.join("results/sweep-comparison")
                .join(GraphNames::default().allocate(
                    "metric",
                    "bpftrace-sched-latency.bpftrace\\.sched-latency\\.wakeup_latency_events"
                ))
                .is_file()
        );
        assert!(
            !root
                .join("results/sweep-comparison/series-mpstat.svg")
                .exists()
        );
        let report =
            std::fs::read_to_string(root.join("results/sweep-comparison/report.html")).unwrap();
        let comparison: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("results/sweep-comparison/comparison.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comparison["benchmarks"][0]["status"], "completed");
        assert!(report.contains("Filter results"));
        assert!(
            report.contains(
                "<details class=\"folded-filter-pane\"><summary>Filter results</summary>"
            )
        );
        assert!(report.contains("data-group=\"agent\""));
        assert!(report.contains("No selected benchmarks have data for this graph."));
        assert!(report.contains("installReportFilters(document)"));
        let line_svg = std::fs::read_to_string(
            root.join("results/sweep-comparison/series-perfetto.scheduler_events_per_s.svg"),
        )
        .unwrap();
        assert!(line_svg.contains("<g data-benchmark=\"000-one\">"));
        assert!(line_svg.contains("</text></g>"));
        assert!(report.contains(">Details</th>"));
        assert!(report.contains("All metrics"));
        assert!(report.contains("metric-tool_call_count.svg"));
        assert!(report.contains("<details class=\"collector-graph-group\"><summary>"));
        assert!(report.contains("Component timing flow"));
        assert!(report.contains("class=\"chart-description\""));
        assert!(report.contains("Host metadata"));
        assert!(report.contains("Neoverse-N1"));
        assert!(report.contains("Component timings"));
        assert!(report.contains("Kernel and hardware analysis"));
        assert!(!report.contains("stale-analysis-claim"));
        assert_eq!(
            comparison["benchmarks"][0]["analysis"]["hardware"][0]["metrics"][0]["value"],
            2.0
        );
        let arm_svg = std::fs::read_to_string(root.join(
            "results/sweep-comparison/metric-analysis.armv8_pmuv3_0.instructions_per_cycle.svg",
        ))
        .unwrap();
        assert!(arm_svg.contains("instructions/cycle"));
        assert!(
            std::fs::read_to_string(
                root.join("sweep-results/000-one/measurements/bottlenecks.json")
            )
            .unwrap()
            .contains("stale-analysis-claim")
        );
        assert!(report.contains("network_wait_ms"));
        assert!(comparison["benchmarks"][0]["host_metadata"]["architecture"] == "aarch64");
        assert_eq!(
            comparison["benchmarks"][0]["components"]["components"]["agent.execute"]["cpu_user_ms"],
            3.5
        );
        assert!(!report.contains("run.json"));
        assert!(report.contains("Perfetto metric SVG"));
        assert!(report.contains("<p class=\"perfetto-link\"><strong>Perfetto trace</strong>"));
        assert_eq!(
            report
                .matches("Open Perfetto UI and upload this trace")
                .count(),
            1
        );
        assert!(
            report.find("Perfetto trace").unwrap() < report.find("Run artifacts").unwrap(),
            "the dedicated Perfetto link precedes the generic artifact disclosure"
        );
        assert!(report.contains("perfetto-metric-scheduler_events.svg"));
        assert!(report.contains("perfetto-state-timeline.svg"));
        assert!(report.contains("<div class=\"embedded-svg perfetto-metric\""));
        assert!(report.contains("bpftrace profile SVG"));
        assert!(report.contains("bpftrace-sched-latency.svg"));
        assert!(report.contains(
            "<div class=\"embedded-svg bpftrace-profile\" aria-label=\"bpftrace profile SVG\"><svg>"
        ));
        assert!(report.contains("bpftrace profiles"));
        assert!(report.contains("class=\"flamegraph-chart\""));
        assert!(report.contains("flamegraph.svg"));
        assert!(report.contains("sandbox=\"allow-scripts\""));
        assert!(!report.contains("sandbox=\"allow-same-origin\""));
        assert!(report.contains("Download embedded SVG"));
        assert!(report.contains("Collector status: completed"));
        assert!(!report.contains("class=\"embedded-svg flamegraph\""));
        assert!(!report.contains("<object class=\"flamegraph\""));
        assert!(report.contains("Flamegraph collector status"));
        assert!(report.contains("Kernel symbols: indeterminate."));
        assert!(report.contains("CPU-wide perf recording on logical CPUs 1, 3."));
        assert!(report.contains("Perf stat uses the agent process tree."));
        assert!(report.contains("unknown &lt;frames&gt;"));
        assert!(report.contains("map hidden build unknown"));
        assert!(report.contains("class=\"interactive-chart\""));
        assert!(report.contains("series-perfetto.scheduler_events_per_s.svg"));
        assert!(report.contains("data-timestamp=\"12000\""));
        assert!(report.contains("chart-tooltip"));
        assert!(report.contains("wheel zoom"));
        assert!(report.contains("chart-expand"));
        assert!(report.contains("chart-close"));
        assert!(report.contains("80vw"));
        assert!(report.contains("overflow:visible"));
        assert!(
            report.contains(".interactive-chart.expanded .chart-backdrop{display:block;z-index:0}")
        );
        assert!(
            report.contains(".interactive-chart.expanded .chart-stage{position:relative;z-index:1")
        );
        assert!(report.contains("Select all"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn line_graph_labels_token_axis_unit_and_ticks() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-svg-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        super::write_line_svg(
            &root.join("tokens.svg"),
            "token_usage.total_tokens",
            &[(
                "agent-with-a-deliberately-long-series-name-for-the-legend".into(),
                super::TimeSeries {
                    values: vec![Some(0.0), Some(100.0)],
                    timestamps_ms: Some(vec![10.0, 20.0]),
                },
            )],
        )
        .unwrap();
        let svg = std::fs::read_to_string(root.join("tokens.svg")).unwrap();
        assert!(svg.contains("unit: tokens"));
        assert!(svg.contains(">0</text>"));
        assert!(svg.contains(">100</text>"));
        assert!(svg.contains("data-timestamp=\"10\""));
        assert!(svg.contains("class=\"x-axis-tick\""));
        assert!(svg.contains("class=\"x-axis-value\""));
        assert!(svg.contains("class=\"x-axis-label\""));
        assert!(svg.contains(">time (ms)</text>"));
        assert!(svg.contains("class=\"legend-item\""));
        assert!(svg.contains("role=\"button\" tabindex=\"0\""));
        assert!(svg.contains("class=\"legend-panel\""));
        assert!(svg.contains("<tspan"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn line_graph_labels_sample_axis_and_gives_long_legends_room() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-sample-axis-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let series = (0..8)
            .map(|index| {
                (
                    format!(
                        "collector-{}-with-a-long-human-readable-series-name",
                        index + 1
                    ),
                    super::TimeSeries {
                        values: vec![Some(1.0), Some(2.0), Some(3.0)],
                        timestamps_ms: None,
                    },
                )
            })
            .collect::<Vec<_>>();
        super::write_line_svg(&root.join("samples.svg"), "cpu.user_pct", &series).unwrap();
        let svg = std::fs::read_to_string(root.join("samples.svg")).unwrap();
        assert!(svg.contains(">sample (index)</text>"));
        assert!(svg.contains(">0</text>"));
        assert!(svg.contains(">2</text>"));
        assert!(svg.contains("class=\"legend-panel\""));
        assert!(svg.matches("class=\"legend-item\"").count() == 8);
        let height = svg
            .split_once("height=\"")
            .and_then(|(_, value)| value.split_once('"'))
            .and_then(|(value, _)| value.parse::<f64>().ok())
            .unwrap();
        assert!(height > 620.0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn bar_graph_labels_values_inside_or_above_each_bar() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-bars-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        super::write_bar_svg(
            &root.join("values.svg"),
            "elapsed_ms",
            &[("tall".into(), Some(100.0)), ("short".into(), Some(1.0))],
            &Default::default(),
        )
        .unwrap();
        let svg = std::fs::read_to_string(root.join("values.svg")).unwrap();
        assert!(svg.contains("class=\"bar-value\" data-placement=\"inside\""));
        assert!(svg.contains("class=\"bar-value\" data-placement=\"above\""));
        assert!(svg.contains(">100</text>"));
        assert!(svg.contains(">1</text>"));
        assert!(!svg.contains("zero-baseline"));
        assert!(svg.contains("y=\"70.0\" width=\"397.0\" height=\"320.0\""));
        assert!(svg.contains("y=\"386.8\" width=\"397.0\" height=\"3.2\""));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unavailable_series_remain_visible_and_named() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-unavailable-series-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let observed = super::TimeSeries {
            values: vec![Some(1.0), Some(2.0)],
            timestamps_ms: None,
        };
        super::write_series_svg_with_labels(
            &root.join("values.svg"),
            "cpu.user_pct",
            &[
                ("observed".into(), Some(&observed)),
                ("missing".into(), None),
            ],
            &BTreeMap::from([
                ("observed".into(), "bug-fix:case-a".into()),
                ("missing".into(), "bug-fix:case-b".into()),
            ]),
        )
        .unwrap();
        let svg = std::fs::read_to_string(root.join("values.svg")).unwrap();
        assert!(svg.contains("class=\"series series-unavailable\""));
        assert!(svg.contains("data-status=\"unavailable\""));
        assert!(svg.contains("bug-fix:case-b: unavailable"));
        assert!(svg.contains("bug-fix:case-b — unavailable"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn records_missing_measurements_without_discarding_sweep_results() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-missing-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("one.toml"),
            "agent=\"codex\"\nworkload=\"bug-fix\"\nprovider=\"local\"\nmodel=\"m\"\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=[\"one.toml\"]\n").unwrap();
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let summary =
            std::fs::read_to_string(root.join("results/sweep-comparison/comparison.json")).unwrap();
        assert!(summary.contains("missing measurements"));
        assert!(summary.contains("measurement collection may be disabled"));
        let parsed: Value = serde_json::from_str(&summary).unwrap();
        let group = parsed["resolution_groups"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(group["task_count"], 1);
        assert_eq!(group["unresolved_count"], 1);
        assert_eq!(group["success_rate"], 0.0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn official_resolution_uses_typed_baseline_and_evaluator_not_client_exit() {
        let root = std::env::temp_dir().join(format!(
            "asb-official-resolution-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("sweep.toml"),
            "configs=['resolved.toml','unresolved.toml','missing.toml','invalid.toml']\n",
        )
        .unwrap();
        for (index, name, resolved) in [
            (0, "resolved", json!(true)),
            (1, "unresolved", json!(false)),
            (2, "missing", Value::Null),
            (3, "invalid", json!(true)),
        ] {
            std::fs::write(
                root.join(format!("{name}.toml")),
                "agent='pi'\nworkload='swe-bench-lite'\nprovider='local'\nmodel='m'\n",
            )
            .unwrap();
            let baseline = if name == "invalid" {
                json!({"kind":"upstream-task-definition","base_commit":"HEAD"})
            } else {
                json!({"kind":"upstream-task-definition","base_commit":"a".repeat(40)})
            };
            let directory = root.join(format!("sweep-results/{index:03}-{name}/measurements"));
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join("run.json"),
                json!({"schema_version":2,"status":"failed",
                "success":false,"process_success":false,"workload_success":resolved,
                "workload_evaluation":"upstream-harness","workload_baseline":baseline,
                "workload_baseline_passed":false})
                .to_string(),
            )
            .unwrap();
        }
        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let comparison: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("results/sweep-comparison/comparison.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comparison["benchmarks"][0]["metrics"]["success_rate"], 1.0);
        assert_eq!(comparison["benchmarks"][1]["metrics"]["success_rate"], 0.0);
        assert_eq!(comparison["benchmarks"][2]["metrics"]["success_rate"], 0.0);
        assert!(
            comparison["benchmarks"][3]["metrics"]
                .get("success_rate")
                .is_none()
        );
        let groups = comparison["resolution_groups"].as_object().unwrap();
        assert_eq!(
            groups
                .values()
                .map(|group| group["task_count"].as_u64().unwrap())
                .sum::<u64>(),
            3
        );
        assert_eq!(
            groups
                .values()
                .map(|group| group["resolved_count"].as_u64().unwrap())
                .sum::<u64>(),
            1
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_smoke_and_unknown_scores_cannot_become_task_resolution() {
        let root = std::env::temp_dir().join(format!(
            "asb-compare-scope-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("sweep.toml"),
            "configs=['smoke.toml','unknown.toml','task.toml']\n",
        )
        .unwrap();
        for (index, name, workload, evaluation) in [
            (0, "smoke", "swe-bench", "adapter-smoke"),
            (1, "unknown", "custom", "unknown"),
            (2, "task", "bug-fix", "bundled-fixture"),
        ] {
            std::fs::write(
                root.join(format!("{name}.toml")),
                format!("agent='cline'\nworkload='{workload}'\nprovider='local'\nmodel='m'\n"),
            )
            .unwrap();
            let dir = root.join(format!("sweep-results/{index:03}-{name}/measurements"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("run.json"), json!({"schema_version":1,"status":"completed","success":true,"process_success":true,"workload_success":true,"workload_baseline_passed":false,"workload_evaluation":evaluation,"success_rate":1.0,"steps":1,"token_usage":{"total_tokens":8917}}).to_string()).unwrap();
            if index == 0 {
                std::fs::write(dir.join("perfetto-scheduling.perfetto-trace"), b"trace").unwrap();
            }
        }
        let mut output = Vec::new();
        run(root.join("sweep.toml").to_str().unwrap(), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Result report: file://"));
        assert!(output.contains("Perfetto trace file: "));
        assert!(output.contains("Perfetto UI: https://ui.perfetto.dev/"));
        assert!(!output.contains("#!/?url="));
        let comparison: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("results/sweep-comparison/comparison.json"))
                .unwrap(),
        )
        .unwrap();
        for index in [0, 1] {
            assert!(
                comparison["benchmarks"][index]["metrics"]
                    .get("success_rate")
                    .is_none()
            );
            assert!(
                comparison["benchmarks"][index]["metrics"]
                    .get("steps")
                    .is_none()
            );
            assert_eq!(
                comparison["benchmarks"][index]["metrics"]["token_usage.total_tokens"],
                8917.0
            );
        }
        assert_eq!(comparison["benchmarks"][2]["metrics"]["success_rate"], 1.0);
        let groups = comparison["resolution_groups"].as_object().unwrap();
        assert_eq!(
            groups
                .values()
                .filter(|value| value["success_rate"].is_null())
                .count(),
            2
        );
        let html =
            std::fs::read_to_string(root.join("results/sweep-comparison/report.html")).unwrap();
        assert!(html.contains("Not measured"));
        assert!(html.contains("100.0% (1/1)"));
        assert!(html.contains("No upstream task resolution was measured"));
        assert!(html.contains("Open Perfetto UI and upload this trace"));
        assert!(html.contains("https://ui.perfetto.dev/\""));
        assert!(!html.contains("#!/?url="));
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn report_preserves_colliding_metric_names_paths_and_repeated_config_stems() {
        let root = std::env::temp_dir().join(format!(
            "asb-metric-identities-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("sweep.toml"),
            "configs=['left/same.toml','right/same.toml']",
        )
        .unwrap();
        for (index, side) in ["left", "right"].into_iter().enumerate() {
            std::fs::create_dir_all(root.join(side)).unwrap();
            std::fs::write(
                root.join(side).join("same.toml"),
                "agent='pi'\nworkload='bug-fix'\nprovider='local'\nmodel='m'\n",
            )
            .unwrap();
            let measured = root.join(format!("sweep-results/{index:03}-same/measurements"));
            std::fs::create_dir_all(&measured).unwrap();
            std::fs::write(
                measured.join("run.json"),
                json!({"status":"completed","elapsed_ms":10+index}).to_string(),
            )
            .unwrap();
            std::fs::write(
                measured.join("custom.json"),
                json!({
                    "metrics":{"a/b":113,"a?b":227,"a.b":331,"a":{"b":449},"é":557,"ü":661},
                    "series":{"custom.a/b":[1,2],"custom.a?b":[3,4]}
                })
                .to_string(),
            )
            .unwrap();
        }
        let manifest = root.join("sweep.toml");
        run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let output = root.join("results/sweep-comparison");
        let summary: Value =
            serde_json::from_slice(&std::fs::read(output.join("comparison.json")).unwrap())
                .unwrap();
        let rows = summary["benchmarks"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0]["name"], rows[1]["name"]);
        for row in rows {
            for (key, value) in [
                ("custom.a/b", 113),
                ("custom.a?b", 227),
                ("custom.a\\.b", 331),
                ("custom.a.b", 449),
                ("custom.é", 557),
                ("custom.ü", 661),
            ] {
                assert_eq!(row["metrics"][key].as_f64(), Some(value as f64), "{row}");
            }
        }
        let graphs = summary["graphs"].as_array().unwrap();
        let names: BTreeSet<_> = graphs.iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(names.len(), graphs.len());
        let html = std::fs::read_to_string(output.join("report.html")).unwrap();
        let mut bar_titles = BTreeMap::new();
        let mut series_titles = BTreeMap::new();
        for name in names {
            let svg = std::fs::read_to_string(output.join(name)).unwrap();
            assert!(html.contains(name), "missing graph reference {name}");
            let title = svg
                .split("<title>")
                .nth(1)
                .unwrap()
                .split("</title>")
                .next()
                .unwrap()
                .to_owned();
            if name.starts_with("metric-") {
                assert_eq!(svg.matches("class=\"bar\"").count(), 2);
                assert!(bar_titles.insert(title, svg).is_none());
            } else if name.starts_with("series-") {
                assert!(series_titles.insert(title, svg).is_none());
            }
        }
        for (name, value) in [
            ("custom.a/b", 113),
            ("custom.a?b", 227),
            ("custom.a [dot]b", 331),
            ("custom.a.b", 449),
            ("custom.é", 557),
            ("custom.ü", 661),
        ] {
            assert!(bar_titles[name].contains(&format!("data-value=\"{value}\"")));
        }
        assert!(series_titles.contains_key("custom.a/b"));
        assert!(series_titles.contains_key("custom.a?b"));
        let original_names = summary["graphs"].clone();
        run(manifest.to_str().unwrap(), &mut Vec::new()).unwrap();
        let regenerated: Value =
            serde_json::from_slice(&std::fs::read(output.join("comparison.json")).unwrap())
                .unwrap();
        assert_eq!(regenerated["graphs"], original_names);
        // Series keys are a shared collector contract. An ambiguous declaration
        // must fail explicitly regardless of directory iteration order.
        let conflict = root.join("sweep-results/000-same/measurements/other.json");
        std::fs::write(
            &conflict,
            json!({"series":{"custom.a/b":[9,10]}}).to_string(),
        )
        .unwrap();
        let error = run(manifest.to_str().unwrap(), &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("conflicting measurement identity `custom.a/b`"),
            "{error}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_keeps_thinking_effort_as_a_visible_separate_model_dimension() {
        let root = std::env::temp_dir().join(format!(
            "asb-thinking-effort-report-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("sweep.toml"),
            "configs=['default.toml','high.toml']\n",
        )
        .unwrap();
        std::fs::write(
            root.join("default.toml"),
            "agent='pi'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("high.toml"),
            "agent='pi'\nworkload='bug-fix'\nprovider='local'\nmodel='fixture'\nthinking_effort='high'\n",
        )
        .unwrap();

        run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let output = root.join("results/sweep-comparison");
        let summary: Value =
            serde_json::from_slice(&std::fs::read(output.join("comparison.json")).unwrap())
                .unwrap();
        let rows = summary["benchmarks"].as_array().unwrap();
        assert_eq!(rows[0]["model"], "fixture");
        assert!(rows.iter().any(|row| row["thinking_effort"].is_null()));
        assert!(rows.iter().any(|row| row["thinking_effort"] == "high"));
        assert!(
            rows.iter()
                .any(|row| row["model_display"] == "fixture:default")
        );
        assert!(
            rows.iter()
                .any(|row| row["model_display"] == "fixture:high")
        );

        let html = std::fs::read_to_string(output.join("report.html")).unwrap();
        assert!(html.contains("fixture:default"));
        assert!(html.contains("fixture:high"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chart_presentation_uses_svg_title_and_stable_collector_group() {
        let presentation = chart_presentation(
            "<svg><title>analysis.pressure.cpu_some_pct</title></svg>",
            "agent-concurrency-opaque.svg",
        );
        assert_eq!(presentation.title, "analysis.pressure.cpu_some_pct");
        assert_eq!(presentation.collector, "Kernel pressure");

        let fallback = chart_presentation("<svg></svg>", "opaque-name.svg");
        assert_eq!(fallback.title, "opaque-name");
        assert_eq!(fallback.collector, "ASB derived metrics");
        assert_eq!(
            fallback.description,
            "Observed `opaque-name` reported by ASB derived metrics."
        );
        assert!(!fallback.description.contains("not zero-filled"));

        let component = chart_presentation(
            "<svg><title>component.agent\\.execute.cpu_user_ms</title></svg>",
            "metric-component.svg",
        );
        assert_eq!(component.title, "component.agent [dot]execute.cpu_user_ms");
        assert_eq!(component.collector, "Component timings");
        assert!(component.description.contains("user mode"));

        let escaped = chart_presentation(
            "<svg><title>analysis\\.pressure.cpu_some_pct</title></svg>",
            "metric-derived.svg",
        );
        assert_eq!(escaped.title, "analysis [dot]pressure.cpu_some_pct");
        assert!(!escaped.title.contains('\\'));
    }

    #[test]
    fn chart_subgroups_fold_only_related_dotted_metric_sets() {
        let presentation = |title: &str| ChartPresentation {
            title: title.into(),
            collector: "ASB derived metrics",
            description: "fixture".into(),
        };
        let html = chart_subgroups_html_for_collector(
            "ASB derived metrics",
            vec![
                (
                    presentation("component.agent.execute.cpu_user_ms"),
                    "<figure>user</figure>".into(),
                ),
                (
                    presentation("component.agent.execute.cpu_system_ms"),
                    "<figure>system</figure>".into(),
                ),
                (
                    presentation("host.logical_cpus"),
                    "<figure>host</figure>".into(),
                ),
                (
                    presentation("elapsed_ms"),
                    "<figure>elapsed</figure>".into(),
                ),
            ],
        );
        assert!(html.contains(
            "<details class=\"metric-graph-subgroup\"><summary>component.agent.execute (2 graphs)</summary>"
        ));
        assert_eq!(html.matches("metric-graph-subgroup").count(), 1);
        assert!(html.contains("<figure>host</figure>"));
        assert!(html.contains("<figure>elapsed</figure>"));
    }

    #[test]
    fn collector_subgroups_hide_repeated_roots_and_separator_escapes() {
        let presentation = |title: &str, collector: &'static str| ChartPresentation {
            title: title.into(),
            collector,
            description: "fixture".into(),
        };
        let perf = chart_subgroups_html_for_collector(
            "perf",
            vec![
                (
                    presentation("perf.perf.perf.cycles", "perf"),
                    "<figure>cycles</figure>".into(),
                ),
                (
                    presentation("perf.perf.perf.instructions", "perf"),
                    "<figure>instructions</figure>".into(),
                ),
            ],
        );
        assert_eq!(perf.matches("metric-graph-subgroup").count(), 0);
        assert!(!perf.contains('\\'));
        assert!(perf.contains("<figure>cycles</figure>"));

        let escaped = chart_subgroups_html_for_collector(
            "ASB derived metrics",
            vec![
                (
                    presentation("perf-stat.perf\\.cycles", "ASB derived metrics"),
                    "<figure>escaped-cycles</figure>".into(),
                ),
                (
                    presentation("perf-stat.perf\\.instructions", "ASB derived metrics"),
                    "<figure>escaped-instructions</figure>".into(),
                ),
            ],
        );
        assert!(escaped.contains("<summary>perf-stat.perf (2 graphs)</summary>"));
        assert!(!escaped.contains('\\'));

        let derived = chart_subgroups_html_for_collector(
            "ASB derived metrics",
            vec![
                (
                    presentation("ASB.derived.container.io.read", "ASB derived metrics"),
                    "<figure>read</figure>".into(),
                ),
                (
                    presentation("ASB.derived.container.io.write", "ASB derived metrics"),
                    "<figure>write</figure>".into(),
                ),
            ],
        );
        assert!(derived.contains("<summary>container.io (2 graphs)</summary>"));
        assert!(!derived.contains("ASB.derived"));
        assert!(!derived.contains("<summary>ASB (2 graphs)</summary>"));

        let component = chart_subgroups_html_for_collector(
            "Component timings",
            vec![
                (
                    presentation("component.agent.execute.cpu_user_ms", "Component timings"),
                    "<figure>user</figure>".into(),
                ),
                (
                    presentation("component.agent.execute.cpu_system_ms", "Component timings"),
                    "<figure>system</figure>".into(),
                ),
            ],
        );
        assert!(component.contains("<summary>agent.execute (2 graphs)</summary>"));
        assert!(!component.contains("component.agent.execute"));

        let pressure = chart_subgroups_html_for_collector(
            "Kernel pressure",
            vec![
                (
                    presentation("analysis.pressure.cpu.some_pct", "Kernel pressure"),
                    "<figure>some</figure>".into(),
                ),
                (
                    presentation("analysis.pressure.cpu.full_pct", "Kernel pressure"),
                    "<figure>full</figure>".into(),
                ),
            ],
        );
        assert!(pressure.contains("<summary>cpu (2 graphs)</summary>"));
        assert!(!pressure.contains("analysis.pressure"));
    }

    #[test]
    fn subgroup_paths_remove_outer_aliases_and_all_repeated_ancestors() {
        assert_eq!(
            sanitize_group_path(
                vec![
                    "Component timings",
                    "component",
                    "agent",
                    "Component timings",
                    "execute",
                    "agent",
                    "cpu_user_ms",
                ],
                Some("Component timings"),
            ),
            vec!["agent", "execute", "cpu_user_ms"]
        );
        assert_eq!(
            sanitize_group_path(
                vec!["Custom group", "service", "Custom group", "latency_ms"],
                Some("Custom group"),
            ),
            vec!["service", "latency_ms"]
        );
        assert_eq!(
            display_dotted_prefixes(
                "Component timings.component.agent.Component timings.execute.agent.cpu_user_ms",
                Some("Component timings"),
            ),
            vec!["agent", "agent.execute"]
        );
        assert_eq!(
            display_dotted_prefixes(
                "ASB.derived.metrics.container.ASB.derived.container.io.read_bytes",
                Some("ASB derived metrics"),
            ),
            vec!["container", "container.io"]
        );
        assert_eq!(
            display_dotted_prefixes("first.second.first.third.second.value", None),
            vec!["first", "first.second", "first.second.third"]
        );
    }

    #[test]
    fn component_timing_flow_explains_gates_scopes_and_waits() {
        let html = component_timing_flow_html(&["pi".into()]);
        assert!(html.contains("ASB validate and prepare"));
        assert!(html.contains("Collector-attachment gate"));
        assert!(html.contains("Stop and join collectors"));
        assert!(html.contains("Per-component facets"));
        assert!(html.contains("Process-tree measurements"));
        assert!(html.contains("Attempt and host measurements"));
        assert!(html.contains("pi"));
    }
}
