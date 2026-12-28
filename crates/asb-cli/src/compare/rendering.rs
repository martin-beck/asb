//! Render one prepared immutable report into a private staging generation.
use super::*;
use planning::GraphKind;

#[derive(Clone, Copy)]
enum AgentReportKind {
    Summary,
    Distribution,
    Histogram,
}

impl AgentReportKind {
    const ALL: [Self; 3] = [Self::Summary, Self::Distribution, Self::Histogram];

    fn report_file(self) -> &'static str {
        match self {
            Self::Summary => "agent-summary-report.html",
            Self::Distribution => "agent-distribution-report.html",
            Self::Histogram => "agent-histogram-report.html",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Summary => "Agent summary comparison",
            Self::Distribution => "Agent value distributions",
            Self::Histogram => "Agent value histograms",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Summary => {
                "Mean, median, and 95th-percentile observations grouped by agent across this sweep."
            }
            Self::Distribution => {
                "Sorted observations per agent. Each line retains all available values for an agent and metric."
            }
            Self::Histogram => {
                "Binned observations per agent. Histogram bins use a shared metric range so agents remain comparable."
            }
        }
    }

    fn graph_kind(self, statistic: Option<&str>) -> String {
        match (self, statistic) {
            (Self::Summary, Some(statistic)) => format!("agent-summary-{statistic}"),
            (Self::Distribution, _) => "agent-distribution".into(),
            (Self::Histogram, _) => "agent-histogram".into(),
            (Self::Summary, None) => unreachable!("summary graphs always name their statistic"),
        }
    }
}

#[derive(Clone)]
struct AgentReportPlan {
    kind: AgentReportKind,
    report_file: String,
    graphs: Vec<(String, Vec<(String, String)>)>,
}

/// Keep aggregate file names deterministic and predeclared so they are
/// published together with the original report by the same report publisher.
pub(super) fn agent_report_files(prepared: &PreparedReport) -> Vec<String> {
    std::iter::once("agent-turn-report.html".into())
        .chain(landlock_report_file(prepared))
        .chain(apparmor_detail_files(prepared))
        .chain(landlock_detail_files(prepared))
        .chain(turn_graph_files(prepared))
        .chain(agent_report_plans(prepared).into_iter().flat_map(|plan| {
            std::iter::once(plan.report_file).chain(
                plan.graphs
                    .into_iter()
                    .flat_map(|(_, graphs)| graphs.into_iter().map(|(_, file)| file)),
            )
        }))
        .collect()
}

fn landlock_detail_files(prepared: &PreparedReport) -> Vec<String> {
    let mut files = Vec::new();
    for (row_index, row) in prepared.data.rows.iter().enumerate() {
        if usable_collector_document(&row.collector_documents, "landlock", "landlock-analysis")
            .is_none_or(|document| {
                document["collector"] != "landlock"
                    || matches!(document["status"].as_str(), Some("failed" | "unavailable"))
            })
            || !row
                .collector_documents
                .contains_key("landlock-page-directory")
        {
            continue;
        }
        if row
            .collector_documents
            .get("landlock-analysis")
            .is_some_and(|analysis| {
                analysis["candidate_event_pages"].is_null()
                    && analysis["candidate_interface_events"].is_array()
            })
        {
            files.push(format!("landlock-candidate-{row_index}-attribution.json"));
        }
        for (kind, manifest) in [
            (
                "hook",
                row.collector_documents
                    .get("landlock-analysis")
                    .and_then(|value| value.get("captured_hook_event_pages")),
            ),
            (
                "candidate",
                row.collector_documents
                    .get("landlock-analysis")
                    .and_then(|value| value.get("candidate_event_pages")),
            ),
            (
                "turn",
                row.collector_documents
                    .get("turn-measurements")
                    .and_then(|value| value["collectors"].get("landlock"))
                    .filter(|data| {
                        turn_collector_usable(&row.collector_documents, "landlock", data)
                    })
                    .and_then(|data| data.get("event_pages")),
            ),
        ] {
            if let Some(pages) = manifest.and_then(|value| value["pages"].as_array()) {
                files.push(format!("landlock-{kind}-{row_index}-attribution.json"));
                for page in 0..pages.len() {
                    files.push(format!("landlock-{kind}-{row_index}-{page}.html"));
                    files.push(format!(
                        "landlock-{kind}-{row_index}-{page}-attribution.json"
                    ));
                }
            }
        }
    }
    files
}

#[cfg(test)]
fn write_landlock_detail_pages(
    stage: &Path,
    row_index: usize,
    kind: &str,
    directory: &Path,
    manifest: &Value,
    verification: Option<&Value>,
) -> Result<(), Error> {
    write_landlock_detail_pages_with_snapshots(
        stage,
        row_index,
        kind,
        directory,
        manifest,
        verification,
        None,
    )
}

fn write_landlock_detail_pages_with_snapshots(
    stage: &Path,
    row_index: usize,
    kind: &str,
    directory: &Path,
    manifest: &Value,
    verification: Option<&Value>,
    snapshots: Option<&BTreeMap<String, Value>>,
) -> Result<(), Error> {
    let mut page_index = 0usize;
    let timeline = landlock_clock_qualified(verification)
        .then(|| match snapshots {
            Some(documents) => AppArmorPhaseWindows::from_documents(
                documents.get("agent-turns")?,
                documents.get("execution-window")?,
            ),
            None => AppArmorPhaseWindows::from_evidence(directory),
        })
        .flatten();
    let mut contexts = ContextAccounting::for_windows(timeline.as_ref());
    contexts.source_qualified = landlock_source_qualified(verification);
    let qualification = landlock_artifact_qualification(verification);
    crate::collectors::adapters::landlock::implementation::visit_pages(directory, manifest, |events| {
        let mut html = String::from(HTML_HEAD);
        let mut event_contexts = Vec::with_capacity(events.len());
        html.push_str("<main class=\"shell\"><h1>Landlock event details</h1><p>Shutdown completeness is unproven; retained records do not establish absent activity. Recorded turn assignments can use historical phase-enriched windows and are not necessarily raw logical turns. Shared temporal context uses raw windows where available. Temporal association and adjacent-turn overhead allocation do not establish causality. Inter-turn activity is allocated to the previous turn; startup and teardown are allocated only with a validated execution envelope. Without one, allocation is partial. Crossing and outside events remain unallocated.</p>");
        html.push_str(&landlock_artifact_qualification_html(verification));
        html.push_str("<p><a href=\"landlock-analysis-report.html\">Back to analysis</a></p><table><thead><tr><th>Partition</th><th>Recorded turn</th><th>Shared temporal context</th><th>Event evidence</th></tr></thead><tbody>");
        for entry in events {
            let mut display_event = entry.get("event").unwrap_or(entry).clone();
            let unqualified_sigio = landlock_unqualified_sigio(&display_event);
            crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(&mut display_event);
            let event = &display_event;
            let context = contexts.observe_landlock(event, timeline.as_ref());
            let partition = if unqualified_sigio { "historical-unqualified" } else { entry["partition"].as_str().unwrap_or(kind) };
            event_contexts.push(json!({"id":event["id"],"partition":partition,"context":context}));
            html.push_str(&format!("<tr><td>{}</td><td>{}</td><td><pre>{}</pre></td><td><pre>{}</pre></td></tr>", escape(partition), if unqualified_sigio { "Unavailable (historical)".into() } else { report_u64(&event["turn"]) }, escape(&context.map_or_else(|| "unavailable".into(), |value| serde_json::to_string(&value).unwrap_or_default())), escape(&serde_json::to_string(event).unwrap_or_default())));
        }
        html.push_str("</tbody></table><nav>");
        html.push_str(&format!("<a href=\"landlock-{kind}-{row_index}-{page_index}-attribution.json\">Download page attribution JSON</a> "));
        if page_index > 0 { html.push_str(&format!("<a href=\"landlock-{kind}-{row_index}-{}.html\">Previous page</a> ", page_index - 1)); }
        if page_index + 1 < manifest["pages"].as_array().map_or(0, Vec::len) { html.push_str(&format!("<a href=\"landlock-{kind}-{row_index}-{}.html\">Next page</a>", page_index + 1)); }
        html.push_str("</nav></main></body></html>");
        fs::write(stage.join(format!("landlock-{kind}-{row_index}-{page_index}.html")), html).map_err(|error| error.to_string())?;
        fs::write(stage.join(format!("landlock-{kind}-{row_index}-{page_index}-attribution.json")), serde_json::to_vec(&json!({"schema_version":1,"collector":"landlock","partition":kind,"page":page_index,"events":event_contexts,"verification":qualification})).map_err(|error| error.to_string())?).map_err(|error| error.to_string())?;
        page_index += 1;
        Ok(())
    }).map_err(Error::Input)?;
    fs::write(
        stage.join(format!("landlock-{kind}-{row_index}-attribution.json")),
        serde_json::to_vec(&landlock_accounting_value(&contexts, verification)?)
            .map_err(|error| Error::Input(error.to_string()))?,
    )
    .map_err(crate::io_error)
}

pub(super) fn apparmor_detail_page_files(prepared: &PreparedReport) -> Vec<String> {
    prepared
        .data
        .rows
        .iter()
        .enumerate()
        .flat_map(|(row_index, row)| {
            let failed = usable_collector_document(
                &row.collector_documents,
                "apparmor",
                "apparmor-analysis",
            )
            .is_some_and(|document| {
                matches!(document["status"].as_str(), Some("failed" | "unavailable"))
            });
            row.collector_documents
                .get("apparmor-complete-event-details")
                .filter(|_| !failed)
                .and_then(|document| document["manifest"]["pages"].as_array())
                .into_iter()
                .flatten()
                .enumerate()
                .flat_map(move |(page_index, _)| {
                    [
                        format!("apparmor-details-{row_index}-{page_index}.html"),
                        format!("apparmor-details-{row_index}-{page_index}-attribution.json"),
                    ]
                })
        })
        .collect()
}

fn apparmor_detail_files(prepared: &PreparedReport) -> Vec<String> {
    prepared
        .data
        .rows
        .iter()
        .enumerate()
        .flat_map(|(row_index, row)| {
            let failed = usable_collector_document(
                &row.collector_documents,
                "apparmor",
                "apparmor-analysis",
            )
            .is_some_and(|document| {
                matches!(document["status"].as_str(), Some("failed" | "unavailable"))
            });
            row.collector_documents
                .get("apparmor-complete-event-details")
                .filter(|_| !failed)
                .and_then(|document| {
                    document["manifest"]["pages"]
                        .as_array()
                        .map(|pages| !pages.is_empty())
                })
                .into_iter()
                .flat_map(move |has_pages| {
                    std::iter::once(format!("apparmor-details-{row_index}-attribution.json")).chain(
                        has_pages.then(|| format!("apparmor-details-{row_index}-index.html")),
                    )
                })
        })
        .collect()
}

#[derive(serde::Serialize)]
struct ContextAccounting {
    schema_version: u32,
    events: u64,
    excluded_events: u64,
    source_qualified: bool,
    context_available: bool,
    execution_envelope_available: Option<bool>,
    phases: BTreeMap<String, u64>,
    raw_turns: BTreeMap<u64, u64>,
    allocated_turns: BTreeMap<u64, u64>,
    allocation_policy: &'static str,
}

impl Default for ContextAccounting {
    fn default() -> Self {
        Self {
            schema_version: 1,
            events: 0,
            excluded_events: 0,
            source_qualified: true,
            context_available: false,
            execution_envelope_available: None,
            phases: BTreeMap::new(),
            raw_turns: BTreeMap::new(),
            allocated_turns: BTreeMap::new(),
            allocation_policy: "Temporal allocation only; inter-turn to previous, and, only with a validated execution envelope, startup to first and teardown to last. This does not establish causal ownership.",
        }
    }
}

impl ContextAccounting {
    fn for_windows(windows: Option<&AppArmorPhaseWindows>) -> Self {
        Self {
            context_available: windows.is_some(),
            execution_envelope_available: windows
                .map(|value| value.phase.edge_attribution_envelope.is_some()),
            ..Self::default()
        }
    }

    fn observe(&mut self, context: Option<&crate::measurements::turns::TurnContext>) {
        self.events += 1;
        *self
            .phases
            .entry(
                context
                    .map_or("clock-or-context-unavailable", |c| c.phase)
                    .into(),
            )
            .or_default() += 1;
        if let Some(turn) = context.and_then(|c| c.turn) {
            *self.raw_turns.entry(turn).or_default() += 1;
        }
        if let Some(turn) = context.and_then(|c| c.allocated_turn) {
            *self.allocated_turns.entry(turn).or_default() += 1;
        }
    }

    fn observe_landlock(
        &mut self,
        event: &Value,
        windows: Option<&AppArmorPhaseWindows>,
    ) -> Option<crate::measurements::turns::TurnContext> {
        if landlock_unqualified_sigio(event) {
            self.excluded_events += 1;
            return None;
        }
        let context = windows.and_then(|windows| landlock_event_context(windows, event));
        self.observe(context.as_ref());
        context
    }
}

fn apparmor_event_turns(event: &Value) -> std::collections::BTreeSet<u64> {
    event["turn"]
        .as_u64()
        .into_iter()
        .chain(
            event["adjacent_turns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64),
        )
        .collect()
}

fn context_accounting_totals(value: &Value) -> Option<(u64, u64, u64, u64)> {
    let events = value["events"].as_u64()?;
    let count = |key: &str| -> Option<u64> {
        value[key]
            .as_object()?
            .values()
            .try_fold(0u64, |sum, value| sum.checked_add(value.as_u64()?))
    };
    let (raw, allocated) = (count("raw_turns")?, count("allocated_turns")?);
    if raw > allocated || allocated > events {
        return None;
    }
    let raw_turns = value["raw_turns"].as_object()?;
    let allocated_turns = value["allocated_turns"].as_object()?;
    for (turn, raw) in raw_turns {
        let index = turn.parse::<u64>().ok()?;
        if index == 0
            || turn != &index.to_string()
            || raw.as_u64()?
                > allocated_turns
                    .get(turn)
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
        {
            return None;
        }
    }
    for turn in allocated_turns.keys() {
        let index = turn.parse::<u64>().ok()?;
        if index == 0 || turn != &index.to_string() {
            return None;
        }
    }
    let phases = value["phases"].as_object()?;
    let allowed = [
        "turn",
        "inter-turn",
        "startup",
        "teardown",
        "boundary-crossing",
        "execution-boundary-crossing",
        "outside-execution",
        "before-first-turn",
        "after-last-turn",
        "unclassified",
        "clock-unavailable",
        "clock-or-context-unavailable",
    ];
    if phases.keys().any(|key| !allowed.contains(&key.as_str())) {
        return None;
    }
    let phase_total = phases
        .values()
        .try_fold(0u64, |sum, value| sum.checked_add(value.as_u64()?))?;
    if phase_total != events {
        return None;
    }
    let phase = |name: &str| phases.get(name).and_then(Value::as_u64).unwrap_or(0);
    if raw != phase("turn") {
        return None;
    }
    let expected_allocated = raw
        .checked_add(phase("inter-turn"))?
        .checked_add(phase("startup"))?
        .checked_add(phase("teardown"))?;
    if allocated != expected_allocated {
        return None;
    }
    let envelope = value["execution_envelope_available"].as_bool()?;
    if (!envelope
        && (phase("startup") != 0
            || phase("teardown") != 0
            || phase("outside-execution") != 0
            || phase("execution-boundary-crossing") != 0))
        || (envelope && (phase("before-first-turn") != 0 || phase("after-last-turn") != 0))
    {
        return None;
    }
    let unknown = ["clock-or-context-unavailable", "clock-unavailable"]
        .iter()
        .try_fold(0u64, |sum, key| match phases.get(*key) {
            Some(value) => sum.checked_add(value.as_u64()?),
            None => Some(sum),
        })?;
    (unknown <= events - allocated).then_some((events, raw, allocated, unknown))
}

fn context_accounting_summary(label: &str, value: Option<&Value>) -> String {
    let Some(value) = value else {
        return format!("<p>{}: unavailable.</p>", escape(label));
    };
    let Some(events) = value["events"].as_u64() else {
        return format!(
            "<p>{}: unavailable (retained count missing).</p>",
            escape(label)
        );
    };
    let excluded = value["excluded_events"].as_u64().unwrap_or(0);
    if value["source_qualified"] == false {
        return format!(
            "<p>{}: source unverified; {events} retained records and {excluded} unqualified records excluded from the retained input stream are provisional, not verified eligible counts. Turn attribution is unavailable.</p>",
            escape(label)
        );
    }
    if value["context_available"] != true {
        return format!(
            "<p>{}: retained eligible {events}; unqualified records excluded from the retained input stream {excluded}; turn attribution unavailable because qualified clock or context evidence is missing.</p>",
            escape(label)
        );
    }
    let Some((_, raw, allocated, unknown)) = context_accounting_totals(value) else {
        return format!(
            "<p>{}: unavailable (accounting incomplete or inconsistent).</p>",
            escape(label)
        );
    };
    let proportion = |count: u64| {
        if events == 0 {
            format!("{count} (percentage unavailable: no eligible retained observations)")
        } else {
            format!(
                "{count} ({:.1}% of eligible retained observations)",
                count as f64 * 100.0 / events as f64
            )
        }
    };
    let mut html = format!(
        "<p><strong>{}</strong>: retained eligible {events}; unqualified records excluded from the retained input stream {excluded}; raw-turn {}; temporally allocated {}; unallocated {}, including unknown clock or context {}.{} </p>",
        escape(label),
        proportion(raw),
        proportion(allocated),
        proportion(events - allocated),
        proportion(unknown),
        if unknown > 0 {
            " Attribution is incomplete; percentages describe retained events, not complete activity."
        } else {
            ""
        }
    );
    if let Some(phases) = value["phases"].as_object() {
        // These are disjoint classifier outcomes, not assignments of gap or
        // boundary-crossing activity to a causal turn.
        let phase = |name: &str| phases.get(name).and_then(Value::as_u64).unwrap_or(0);
        let before = phase("startup") + phase("before-first-turn");
        let after = phase("teardown") + phase("after-last-turn");
        html.push_str(&format!(
            "<p>Raw-window partition: wholly inside a turn {raw}; crossing a turn boundary {}; between turns {}; before first turn {before}; after last turn {after}; outside execution {}; crossing execution boundary {}; unclassified {}; clock or context unavailable {unknown}.</p>",
            phase("boundary-crossing"), phase("inter-turn"), phase("outside-execution"),
            phase("execution-boundary-crossing"), phase("unclassified")
        ));
        let details = phases
            .iter()
            .map(|(phase, count)| format!("{}: {}", escape(phase), report_u64(count)))
            .collect::<Vec<_>>()
            .join(", ");
        if !details.is_empty() {
            html.push_str(&format!("<p>Retained phase counts: {details}.</p>"));
        }
    }
    html
}

fn context_capture_losses(label: &str, value: Option<&Value>) -> String {
    let losses = value.filter(|value| !value.is_null());
    format!(
        "<p>{} recorded capture loss counters: {}. These counters do not establish complete capture or shutdown.</p>",
        escape(label),
        escape(&losses.map_or_else(
            || "unavailable".into(),
            |value| { serde_json::to_string(value).unwrap_or_else(|_| "unavailable".into()) }
        ))
    )
}

fn render_context_comparison(apparmor: Option<&Value>, landlock: Option<&Value>) -> String {
    if apparmor.is_none() && landlock.is_none() {
        return String::new();
    }
    type ContextCounts<'a> = (
        &'a serde_json::Map<String, Value>,
        &'a serde_json::Map<String, Value>,
    );

    fn counts(value: Option<&Value>) -> Option<ContextCounts<'_>> {
        let value = value?;
        let (_, _, _, unknown) = context_accounting_totals(value)?;
        if value["context_available"] != true || value["source_qualified"] == false || unknown != 0
        {
            return None;
        }
        Some((
            value["raw_turns"].as_object()?,
            value["allocated_turns"].as_object()?,
        ))
    }
    let scope = |value: Option<&Value>| match value
        .and_then(|v| v["execution_envelope_available"].as_bool())
    {
        Some(true) => "execution envelope verified",
        Some(false) => "partial: execution envelope unavailable",
        None => "unavailable",
    };
    let scope_html = format!(
        "<p>AppArmor allocation: {}; Landlock allocation: {}.</p>",
        scope(apparmor),
        scope(landlock)
    );
    let apparmor_counts = counts(apparmor);
    let landlock_counts = counts(landlock);
    let summaries = [
        context_accounting_summary("AppArmor hook and audit records", apparmor),
        context_accounting_summary("Landlock candidate records", landlock),
    ];
    let turns = [apparmor_counts, landlock_counts]
        .into_iter()
        .flatten()
        .flat_map(|(raw, allocated)| raw.keys().chain(allocated.keys()))
        .filter_map(|turn| turn.parse::<u64>().ok())
        .collect::<std::collections::BTreeSet<_>>();
    let count = |values: Option<ContextCounts<'_>>, turn: u64, allocated: bool| {
        values.map_or_else(
            || "Unavailable".into(),
            |(raw, alloc)| {
                let map = if allocated { alloc } else { raw };
                map.get(&turn.to_string())
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .to_string()
            },
        )
    };
    let mut html = String::from(
        "<h3>Shared per-turn temporal accounting</h3><p>Counts describe retained observations only: shutdown completeness is unproven, and zero means zero retained records, not absence of activity. Raw counts are wholly inside the completed turn window. Allocated counts include inter-turn activity on the previous turn. Startup and teardown are included only when a validated execution envelope exists; otherwise allocation is partial and before-first/after-last events remain unallocated. Neither establishes causal ownership; crossing and outside events remain unallocated. AppArmor counts captured hook and audit records; Landlock counts candidate interface records. Landlock exclusions count only unqualified records in the retained candidate stream, not all unqualified raw observations: current classifiers omit unqualified SIGIO before publishing candidates. These are different observation surfaces, not equivalent security decisions.</p>",
    );
    html.push_str(&scope_html);
    for summary in summaries {
        html.push_str(&summary);
    }
    if turns.is_empty() {
        html.push_str("<p>No per-turn counts are available for this retained evidence.</p>");
        return html;
    }
    html.push_str("<table><thead><tr><th>Turn</th><th>AppArmor raw</th><th>AppArmor allocated</th><th>Landlock raw</th><th>Landlock allocated</th></tr></thead><tbody>");
    for turn in turns {
        html.push_str(&format!(
            "<tr><td>{turn}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            count(apparmor_counts, turn, false),
            count(apparmor_counts, turn, true),
            count(landlock_counts, turn, false),
            count(landlock_counts, turn, true)
        ));
    }
    html.push_str("</tbody></table>");
    html
}

/// Keep full captured-stream counts distinct from the bounded audit sample.
fn apparmor_accounting_denominators(
    accounting: Option<&Value>,
    analysis: Option<&Value>,
    full_details: Option<&Value>,
) -> String {
    let unavailable = "<p>AppArmor full captured-stream accounting unavailable; the inline audit sample is not a substitute.</p>";
    let Some((accounting, analysis, full_details)) = accounting
        .zip(analysis)
        .zip(full_details)
        .map(|((accounting, analysis), full_details)| (accounting, analysis, full_details))
    else {
        return unavailable.into();
    };
    let Some((events, _, _, _)) = context_accounting_totals(accounting) else {
        return unavailable.into();
    };
    if accounting["source_qualified"] != true
        || accounting["context_available"] != true
        || full_details["clock_verified"] != true
        || full_details["manifest"]["status"] != "complete-captured-events"
        || full_details["manifest"]["events"].as_u64() != Some(events)
        || analysis["captured_hook_events"].as_u64() != Some(events)
        || matches!(analysis["status"].as_str(), Some("failed" | "unavailable"))
    {
        return unavailable.into();
    }
    let audit_sample = match (
        analysis["retained_audit_events"].as_u64(),
        analysis["audit_events"].as_u64(),
        accounting["captured_audit_events"].as_u64(),
    ) {
        (Some(retained), Some(audit), Some(verified_audit))
            if retained <= audit && audit == verified_audit && audit <= events =>
        {
            format!("{retained} of {audit} captured audit records")
        }
        _ => "unavailable or not independently reconciled".into(),
    };
    format!(
        "<p>AppArmor temporal accounting denominator: {events} captured hook and audit records, reconciled against the retained raw stream. Inline audit detail sample: {audit_sample}; it is a separate subset, not the full-stream denominator. Captured-stream completeness and causal ownership remain unproven.</p>"
    )
}

/// A separate presentation-only view; raw turn assignments never change.
struct AppArmorPhaseWindows {
    raw: crate::measurements::turns::Boundaries,
    phase: crate::measurements::turns::Boundaries,
    timeline: crate::measurements::turns::ContextTimeline,
}

impl AppArmorPhaseWindows {
    fn from_evidence(directory: &Path) -> Option<Self> {
        let boundaries =
            source::read_apparmor_evidence(directory, "agent-turns.json", 1024 * 1024).ok()?;
        let boundaries: Value = serde_json::from_slice(&boundaries).ok()?;
        let execution =
            source::read_apparmor_evidence(directory, "execution-window.json", 1024 * 1024).ok()?;
        let execution: Value = serde_json::from_slice(&execution).ok()?;
        Self::from_documents(&boundaries, &execution)
    }

    fn from_documents(boundaries: &Value, execution: &Value) -> Option<Self> {
        use crate::measurements::turns::{Boundaries, controller_execution_envelope_from_document};
        let raw: Boundaries = serde_json::from_value(boundaries.clone()).ok()?;
        raw.validate(Some(raw.total_turns)).ok()?;
        crate::measurements::turns::KernelMonotonicClock::from_recorded_domain(
            raw.clock_domain.clone(),
            raw.kernel_monotonic_offset_seconds?,
            raw.kernel_monotonic_offset_nanos?,
        )?;
        let witness = serde_json::json!({
            "boot_domain": raw.kernel_monotonic_boot_domain,
            "offset_seconds": raw.kernel_monotonic_offset_seconds,
            "offset_nanos": raw.kernel_monotonic_offset_nanos,
        });
        if witness["boot_domain"].is_null()
            || execution["phase_clock_begin"] != witness
            || execution["phase_clock_end"] != witness
        {
            return None;
        }
        // Historical controller-only receipts start after isolated workloads
        // resume, so they cannot establish the outer execution edges. Keep
        // them available to the historical verifier but not this current view.
        let controller = if execution["scope"] == "controller-observed-execution-phase" {
            None
        } else {
            controller_execution_envelope_from_document(execution, &raw)
        };
        // Adapter activity is narrower than the complete execution lifecycle;
        // do not infer that observations outside it were outside execution.
        let phase = raw.with_edge_attribution_envelope(controller);
        let timeline = crate::measurements::turns::ContextTimeline::new(
            &raw,
            phase.edge_attribution_envelope.clone(),
        )?;
        phase.validate(Some(phase.total_turns)).ok()?;
        Some(Self {
            raw: raw.with_edge_attribution_envelope(None),
            phase,
            timeline,
        })
    }

    fn timeline(&self) -> &crate::measurements::turns::ContextTimeline {
        &self.timeline
    }

    fn context(&self, event: &Value) -> crate::measurements::turns::TurnContext {
        let interval = event["normalized_interval_ns"]
            .as_array()
            .and_then(|values| {
                (values.len() == 2).then(|| Some((values[0].as_u64()?, values[1].as_u64()?)))?
            });
        let (start, end) = interval.unwrap_or((0, 0));
        self.timeline().classify(&self.raw.clock_domain, start, end)
    }

    fn classify_context(
        context: &crate::measurements::turns::TurnContext,
    ) -> (Option<u64>, &'static str) {
        match context.phase {
            "turn" => (context.turn, "raw-turn-window"),
            "startup" | "teardown" => (None, "execution-edge-window"),
            "clock-unavailable" => (None, "clock-unavailable"),
            _ => (None, "outside-or-crossing"),
        }
    }

    #[cfg(test)]
    fn classify(&self, event: &Value) -> (Option<u64>, &'static str) {
        Self::classify_context(&self.context(event))
    }

    fn overlapping_turns(
        phase_turns: &[crate::measurements::turns::Turn],
        event: &Value,
        assigned: Option<u64>,
    ) -> std::collections::BTreeSet<u64> {
        if let Some(turn) = assigned {
            return [turn].into_iter().collect();
        }
        let Some((start, end)) = event["normalized_interval_ns"]
            .as_array()
            .and_then(|v| (v.len() == 2).then(|| Some((v[0].as_u64()?, v[1].as_u64()?)))?)
        else {
            return Default::default();
        };
        if end <= start {
            return Default::default();
        }
        let first = phase_turns.partition_point(|turn| turn.end_ns <= start);
        let after = phase_turns.partition_point(|turn| turn.start_ns < end);
        phase_turns[first..after.max(first)]
            .iter()
            .map(|turn| turn.index)
            .collect()
    }
}

fn landlock_event_context(
    windows: &AppArmorPhaseWindows,
    event: &Value,
) -> Option<crate::measurements::turns::TurnContext> {
    let (start, end) =
        if let (Some(start), Some(end)) = (event["start_ns"].as_u64(), event["end_ns"].as_u64()) {
            (start, end)
        } else {
            let clock = crate::measurements::turns::KernelMonotonicClock::from_recorded_domain(
                windows.raw.clock_domain.clone(),
                windows.raw.kernel_monotonic_offset_seconds?,
                windows.raw.kernel_monotonic_offset_nanos?,
            )?;
            (
                clock.normalize(event["entry_kernel_ns"].as_u64()?)?,
                clock.normalize(event["exit_kernel_ns"].as_u64()?)?,
            )
        };
    Some(
        windows
            .timeline()
            .classify(&windows.raw.clock_domain, start, end),
    )
}

fn landlock_inline_accounting(
    events: &[Value],
    windows: Option<&AppArmorPhaseWindows>,
) -> ContextAccounting {
    let mut contexts = ContextAccounting::for_windows(windows);
    for event in events {
        contexts.observe_landlock(event.get("event").unwrap_or(event), windows);
    }
    contexts
}

fn landlock_source_qualified(verification: Option<&Value>) -> bool {
    verification.is_some_and(|value| value["raw_capture_bound"] == true)
}

fn landlock_artifact_qualification(verification: Option<&Value>) -> Value {
    let status = verification
        .and_then(|value| value["status"].as_str())
        .unwrap_or("unavailable");
    json!({
        "status": status,
        "raw_capture_bound": if status == "raw-capture-unavailable" { None } else {
            verification.and_then(|value| value["raw_capture_bound"].as_bool())
        },
        "turn_clock_reconciled": verification.and_then(|value| value["turn_clock_reconciled"].as_bool()),
        "classification_complete": verification.and_then(|value| value["classification_complete"].as_bool()),
        "lifecycle_reconciliation": verification.and_then(|value| value.get("lifecycle_reconciliation")).cloned().unwrap_or(Value::Null),
        "integrity_losses": verification.and_then(|value| value.get("integrity_losses")).cloned().unwrap_or(Value::Null),
        "observation_completeness": "unproven"
    })
}

fn landlock_capture_binding_explanation(verification: Option<&Value>) -> &'static str {
    let qualification = landlock_artifact_qualification(verification);
    match qualification["raw_capture_bound"].as_bool() {
        Some(true) => {
            "The retained raw capture matches the recorded collection-time digest; this does not prove complete observation or authenticity."
        }
        Some(false) => {
            "No collection-time capture digest is available; original capture identity cannot be verified."
        }
        None => {
            "Collection-time capture identity cannot be verified because raw capture binding is unavailable."
        }
    }
}

fn landlock_artifact_qualification_html(verification: Option<&Value>) -> String {
    let qualification = landlock_artifact_qualification(verification);
    let losses = if qualification["integrity_losses"].is_object() {
        serde_json::to_string(&qualification["integrity_losses"]).unwrap_or_default()
    } else {
        "unavailable".into()
    };
    format!(
        "<p><strong>Raw capture verification:</strong> {} <strong>Capture binding:</strong> {} <strong>Retained raw loss counters:</strong> {}. Observation completeness remains unproven.</p>",
        escape(landlock_verification_explanation(
            qualification["status"].as_str().unwrap_or("unavailable")
        )),
        escape(landlock_capture_binding_explanation(verification)),
        escape(&losses),
    )
}

fn landlock_accounting_value(
    contexts: &ContextAccounting,
    verification: Option<&Value>,
) -> Result<Value, Error> {
    let mut value =
        serde_json::to_value(contexts).map_err(|error| Error::Input(error.to_string()))?;
    value["verification"] = landlock_artifact_qualification(verification);
    Ok(value)
}

fn landlock_clock_qualified(verification: Option<&Value>) -> bool {
    landlock_source_qualified(verification)
        && verification.is_some_and(|value| value["turn_clock_reconciled"] == true)
}

fn landlock_turn_partition_verified(verification: Option<&Value>) -> bool {
    landlock_clock_qualified(verification)
        && verification.is_some_and(|value| {
            matches!(
                value["status"].as_str(),
                Some("verified" | "verified-retained-with-losses")
            )
        })
}

const APPARMOR_FILTER_CONTROLS: &str = "<label>Turn view <select id=\"window-filter\"><option value=\"raw\">Raw lifecycle windows</option><option value=\"phase\">Execution-phase context</option><option value=\"allocated\">Temporal allocation</option></select></label> <label>Filter by turn <input id=\"turn-filter\" type=\"number\" min=\"1\"></label> <label><input id=\"audit-filter\" type=\"checkbox\"> Audit events only</label> <label><input id=\"unassigned-filter\" type=\"checkbox\"> Unassigned in selected view only</label><p>Crossing intervals remain unassigned. Execution-phase context identifies startup and teardown but does not assign them to a turn. The separate temporal allocation view conventionally assigns startup to the first turn, inter-turn activity to the previous turn, and teardown to the last turn. These allocations do not establish causal ownership.</p>";
const APPARMOR_FILTER_SCRIPT: &str = include_str!("apparmor_filters.js");

pub(super) fn write_apparmor_detail_pages(
    stage: &Path,
    row_index: usize,
    document: &Value,
) -> Result<(), Error> {
    let manifest = &document["manifest"];
    let directory = document["measurement_directory"]
        .as_str()
        .ok_or_else(|| Error::Input("AppArmor detail directory is missing".into()))?;
    let detail_dir = manifest["directory"]
        .as_str()
        .ok_or_else(|| Error::Input("AppArmor detail directory is invalid".into()))?;
    let pages = manifest["pages"]
        .as_array()
        .ok_or_else(|| Error::Input("AppArmor detail pages are invalid".into()))?;
    let clock_verified = document["clock_verified"] != false;
    let phase_windows = (clock_verified
        && manifest["attribution"]["clock_unavailable"].as_u64() == Some(0))
    .then(|| {
        AppArmorPhaseWindows::from_documents(
            &document["phase_windows"]["agent_turns"],
            &document["phase_windows"]["execution_window"],
        )
    })
    .flatten();
    if pages.is_empty() {
        let contexts = ContextAccounting {
            context_available: phase_windows.is_some(),
            execution_envelope_available: phase_windows
                .as_ref()
                .map(|windows| windows.phase.edge_attribution_envelope.is_some()),
            ..ContextAccounting::default()
        };
        let mut accounting =
            serde_json::to_value(&contexts).map_err(|error| Error::Input(error.to_string()))?;
        accounting["captured_audit_events"] = json!(0);
        accounting["raw_audit_turns"] = json!({});
        fs::write(
            stage.join(format!("apparmor-details-{row_index}-attribution.json")),
            serde_json::to_vec(&accounting).map_err(|error| Error::Input(error.to_string()))?,
        )
        .map_err(crate::io_error)?;
        return Ok(());
    }
    let phase_turn_windows = phase_windows
        .as_ref()
        .map(|windows| windows.raw.turns.clone())
        .unwrap_or_default();
    let mut phase_counts = [0u64; 4];
    let mut contexts = ContextAccounting {
        context_available: phase_windows.is_some(),
        execution_envelope_available: phase_windows
            .as_ref()
            .map(|windows| windows.phase.edge_attribution_envelope.is_some()),
        ..ContextAccounting::default()
    };
    let mut phase_audit_counts = [0u64; 4];
    let mut captured_audit_events = 0u64;
    let mut raw_audit_turn_counts = BTreeMap::<u64, u64>::new();
    let index_path = stage.join(format!("apparmor-details-{row_index}-index.html"));
    let index_file = fs::File::create(&index_path).map_err(crate::io_error)?;
    let mut index_html = std::io::BufWriter::new(index_file);
    index_html
        .write_all(HTML_HEAD.as_bytes())
        .map_err(crate::io_error)?;
    let attribution_description = if clock_verified {
        "Pages are checked against the retained capture and raw lifecycle turn windows using the recorded clock offset. Time-window membership does not establish causal ownership."
    } else {
        "Pages are checked against the retained capture; turn attribution is unavailable because independent clock witnesses or turn boundaries are missing."
    };
    write!(index_html, "<main class=\"shell\"><h1>Captured AppArmor event pages</h1><p>Shutdown completeness is unproven; retained records do not establish absent activity. {attribution_description} Captured fields may be unavailable or truncated at source.</p><p><a href=\"landlock-analysis-report.html\">Back to analysis</a></p><style>li.apparmor-page[hidden]{{display:none}}</style>").map_err(crate::io_error)?;
    index_html
        .write_all(APPARMOR_FILTER_CONTROLS.as_bytes())
        .map_err(crate::io_error)?;
    index_html
        .write_all(b"<ol id=\"event-pages\">")
        .map_err(crate::io_error)?;
    for (page_index, page) in pages.iter().enumerate() {
        let filename = format!("page-{:05}.json", page_index + 1);
        let text =
            source::read_apparmor_detail_page(&Path::new(directory).join(detail_dir), &filename)?;
        use sha2::{Digest, Sha256};
        if page["file"] != filename
            || page["sha256"].as_str()
                != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
        {
            return Err(Error::Input(
                "AppArmor detail page changed after validation".into(),
            ));
        }
        let data: Value = serde_json::from_str(&text)
            .map_err(|error| Error::Input(format!("invalid AppArmor detail page: {error}")))?;
        let events = data["events"]
            .as_array()
            .ok_or_else(|| Error::Input("invalid AppArmor detail events".into()))?;
        if events.len() > 512 || page["count"].as_u64() != Some(events.len() as u64) {
            return Err(Error::Input(
                "AppArmor detail page count changed after validation".into(),
            ));
        }
        let mut html = String::from(HTML_HEAD);
        html.push_str(&format!("<main class=\"shell\"><h1>Captured AppArmor event details</h1><p>Shutdown completeness is unproven; retained records do not establish absent activity. {attribution_description} Execution-edge events remain unassigned to raw turns. Captured fields may be unavailable or truncated at source.</p><p><a class=\"apparmor-navigation\" href=\"apparmor-details-{row_index}-index.html\">Back to event pages</a></p><style>tr.apparmor-event-row[hidden]{{display:none}}</style>"));
        html.push_str(&format!("<p><a href=\"apparmor-details-{row_index}-{page_index}-attribution.json\">Download page attribution JSON</a></p>"));
        html.push_str(APPARMOR_FILTER_CONTROLS);
        html.push_str("<table><thead><tr><th>ID</th><th>Raw turn window</th><th>Raw attribution</th><th>Execution-phase context</th><th>Shared temporal context</th><th>Hook</th><th>Captured attributes</th></tr></thead><tbody id=\"event-rows\">");
        let mut turns = std::collections::BTreeSet::new();
        let mut audit_turns = std::collections::BTreeSet::new();
        let mut unassigned_turns = std::collections::BTreeSet::new();
        let mut unassigned_audit_turns = std::collections::BTreeSet::new();
        let mut phase_turns = std::collections::BTreeSet::new();
        let mut phase_audit_turns = std::collections::BTreeSet::new();
        let mut phase_unassigned_turns = std::collections::BTreeSet::new();
        let mut phase_unassigned_audit_turns = std::collections::BTreeSet::new();
        let mut allocated_turns = std::collections::BTreeSet::new();
        let mut allocated_audit_turns = std::collections::BTreeSet::new();
        let mut allocated_unassigned_turns = std::collections::BTreeSet::new();
        let mut allocated_unassigned_audit_turns = std::collections::BTreeSet::new();
        let mut audit_count = 0usize;
        let mut unassigned_count = 0usize;
        let mut unassigned_audit_count = 0usize;
        let mut phase_unassigned_count = 0usize;
        let mut phase_unassigned_audit_count = 0usize;
        let mut allocated_unassigned_count = 0usize;
        let mut allocated_unassigned_audit_count = 0usize;
        let mut event_contexts = Vec::with_capacity(events.len());
        for event in events {
            let audit = event["hook_id"] == 0;
            if audit {
                captured_audit_events += 1;
            }
            let context = phase_windows.as_ref().map(|windows| windows.context(event));
            contexts.observe(context.as_ref());
            if audit && let Some(turn) = context.as_ref().and_then(|value| value.turn) {
                let count = raw_audit_turn_counts.entry(turn).or_default();
                *count = count
                    .checked_add(1)
                    .ok_or_else(|| Error::Input("AppArmor audit turn count overflow".into()))?;
            }
            let (phase_turn, phase_reason) = context.as_ref().map_or(
                (None, "phase-view-unavailable"),
                AppArmorPhaseWindows::classify_context,
            );
            event_contexts.push(json!({"id":event["id"],"context":context}));
            let bucket = match phase_reason {
                "raw-turn-window" => 0,
                "execution-edge-window" => 1,
                "outside-or-crossing" => 2,
                _ => 3,
            };
            phase_counts[bucket] += 1;
            if audit {
                phase_audit_counts[bucket] += 1;
            }
            if audit {
                audit_count += 1;
            }
            let event_turns = if clock_verified {
                apparmor_event_turns(event)
            } else {
                Default::default()
            };
            let event_phase_turns =
                AppArmorPhaseWindows::overlapping_turns(&phase_turn_windows, event, phase_turn);
            let allocated = context.as_ref().and_then(|value| value.allocated_turn);
            let event_allocated_turns: std::collections::BTreeSet<u64> = allocated
                .map(|turn| [turn].into_iter().collect())
                .unwrap_or_default();
            let event_allocated_unassigned_turns = if allocated.is_none() {
                event_phase_turns.clone()
            } else {
                std::collections::BTreeSet::new()
            };
            allocated_turns.extend(&event_allocated_turns);
            if audit {
                allocated_audit_turns.extend(&event_allocated_turns);
            }
            let allocated_unassigned = allocated.is_none();
            if allocated_unassigned {
                allocated_unassigned_count += 1;
                allocated_unassigned_turns.extend(&event_allocated_unassigned_turns);
                if audit {
                    allocated_unassigned_audit_count += 1;
                    allocated_unassigned_audit_turns.extend(&event_allocated_unassigned_turns);
                }
            }
            phase_turns.extend(&event_phase_turns);
            if audit {
                phase_audit_turns.extend(&event_phase_turns);
            }
            let phase_unassigned = phase_turn.is_none();
            if phase_unassigned {
                phase_unassigned_count += 1;
                phase_unassigned_turns.extend(&event_phase_turns);
                if audit {
                    phase_unassigned_audit_count += 1;
                    phase_unassigned_audit_turns.extend(&event_phase_turns);
                }
            }
            turns.extend(&event_turns);
            if audit {
                audit_turns.extend(&event_turns);
            }
            let unassigned = !clock_verified || event["turn"].is_null();
            if unassigned {
                unassigned_count += 1;
                unassigned_turns.extend(&event_turns);
                if audit {
                    unassigned_audit_count += 1;
                    unassigned_audit_turns.extend(&event_turns);
                }
            }
            let event_turns = event_turns
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let event_phase_turns = event_phase_turns
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let mut display_event = event.clone();
            if !clock_verified {
                display_event["turn"] = Value::Null;
                display_event["adjacent_turns"] = json!([]);
                display_event["attribution"] = json!("independent-clock-unavailable");
            }
            let event_allocated_turns = event_allocated_turns
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let event_allocated_unassigned_turns = event_allocated_unassigned_turns
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            html.push_str(&format!(
                "<tr class=\"apparmor-event-row\" data-audit=\"{}\" data-unassigned=\"{}\" data-turns=\"{}\" data-phase-unassigned=\"{}\" data-phase-turns=\"{}\" data-allocated-unassigned=\"{}\" data-allocated-turns=\"{}\" data-allocated-unassigned-turns=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{} ({})</td><td><pre>{}</pre></td><td>{}</td><td><pre>{}</pre></td></tr>",
                audit,
                unassigned,
                event_turns,
                phase_unassigned,
                event_phase_turns,
                allocated_unassigned,
                event_allocated_turns,
                event_allocated_unassigned_turns,
                report_u64(&event["id"]),
                report_u64(&display_event["turn"]),
                escape(&apparmor_value(display_event.get("attribution"))),
                phase_turn.map_or_else(|| "Unassigned".into(), |turn| turn.to_string()),
                phase_reason,
                escape(&context.map_or_else(|| "unavailable".into(), |value| serde_json::to_string(&value).unwrap_or_default())),
                escape(&apparmor_value(event.get("hook"))),
                escape(&serde_json::to_string(&display_event).unwrap_or_default())
            ));
        }
        html.push_str("</tbody></table><nav>");
        if page_index > 0 {
            html.push_str(&format!(
                "<a class=\"apparmor-navigation\" href=\"apparmor-details-{row_index}-{}.html\">Previous page</a> ",
                page_index - 1
            ));
        }
        if page_index + 1 < pages.len() {
            html.push_str(&format!(
                "<a class=\"apparmor-navigation\" href=\"apparmor-details-{row_index}-{}.html\">Next page</a>",
                page_index + 1
            ));
        }
        html.push_str("</nav></main><script>");
        html.push_str(APPARMOR_FILTER_SCRIPT);
        html.push_str("</script></body></html>");
        fs::write(
            stage.join(format!("apparmor-details-{row_index}-{page_index}.html")),
            html,
        )
        .map_err(crate::io_error)?;
        fs::write(
            stage.join(format!("apparmor-details-{row_index}-{page_index}-attribution.json")),
            serde_json::to_vec(&json!({"schema_version":1,"collector":"apparmor","page":page_index,"events":event_contexts}))
                .map_err(|error| Error::Input(error.to_string()))?,
        )
        .map_err(crate::io_error)?;
        let turn_list = |values: &std::collections::BTreeSet<u64>| {
            values
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        write!(index_html,
            "<li class=\"apparmor-page\" data-turns=\"{}\" data-audit-turns=\"{}\" data-unassigned-turns=\"{}\" data-unassigned-audit-turns=\"{}\" data-audit-count=\"{audit_count}\" data-unassigned-count=\"{unassigned_count}\" data-unassigned-audit-count=\"{unassigned_audit_count}\" data-phase-turns=\"{}\" data-phase-audit-turns=\"{}\" data-phase-unassigned-turns=\"{}\" data-phase-unassigned-audit-turns=\"{}\" data-phase-unassigned-count=\"{phase_unassigned_count}\" data-phase-unassigned-audit-count=\"{phase_unassigned_audit_count}\" data-allocated-turns=\"{}\" data-allocated-audit-turns=\"{}\" data-allocated-unassigned-turns=\"{}\" data-allocated-unassigned-audit-turns=\"{}\" data-allocated-unassigned-count=\"{allocated_unassigned_count}\" data-allocated-unassigned-audit-count=\"{allocated_unassigned_audit_count}\"><a href=\"apparmor-details-{row_index}-{page_index}.html\">Page {}</a> ({} events, {audit_count} audit)</li>",
            turn_list(&turns), turn_list(&audit_turns), turn_list(&unassigned_turns), turn_list(&unassigned_audit_turns), turn_list(&phase_turns), turn_list(&phase_audit_turns), turn_list(&phase_unassigned_turns), turn_list(&phase_unassigned_audit_turns), turn_list(&allocated_turns), turn_list(&allocated_audit_turns), turn_list(&allocated_unassigned_turns), turn_list(&allocated_unassigned_audit_turns), page_index + 1, events.len()
        ).map_err(crate::io_error)?;
    }
    write!(index_html, "</ol><p>Execution-phase view (all captured / audit): raw-turn windows {} / {}; unassigned execution edges {} / {}; outside or crossing {} / {}; phase view unavailable {} / {}. When available, a validated execution envelope identifies startup and teardown context; it does not prove process-tree lifetime or causal ownership.</p>", phase_counts[0],phase_audit_counts[0],phase_counts[1],phase_audit_counts[1],phase_counts[2],phase_audit_counts[2],phase_counts[3],phase_audit_counts[3]).map_err(crate::io_error)?;
    write!(index_html, "<h2>Shared temporal accounting</h2><p>Allocated overhead is a reporting policy, not causal ownership. <a href=\"apparmor-details-{row_index}-attribution.json\">Machine-readable accounting</a></p><pre>{}</pre>", escape(&serde_json::to_string_pretty(&contexts).map_err(|error| Error::Input(error.to_string()))?)).map_err(crate::io_error)?;
    let mut accounting =
        serde_json::to_value(&contexts).map_err(|error| Error::Input(error.to_string()))?;
    accounting["captured_audit_events"] = json!(captured_audit_events);
    accounting["raw_audit_turns"] = json!(raw_audit_turn_counts);
    fs::write(
        stage.join(format!("apparmor-details-{row_index}-attribution.json")),
        serde_json::to_vec(&accounting).map_err(|error| Error::Input(error.to_string()))?,
    )
    .map_err(crate::io_error)?;
    index_html
        .write_all(b"</main><script>")
        .map_err(crate::io_error)?;
    index_html
        .write_all(APPARMOR_FILTER_SCRIPT.as_bytes())
        .map_err(crate::io_error)?;
    index_html
        .write_all(b"</script></body></html>")
        .map_err(crate::io_error)?;
    index_html.flush().map_err(crate::io_error)?;
    Ok(())
}

fn landlock_report_file(prepared: &PreparedReport) -> Option<String> {
    prepared
        .data
        .rows
        .iter()
        .any(|row| {
            row.collector_documents.contains_key("landlock-analysis")
                || row
                    .collector_documents
                    .contains_key("landlock-filesystem-diagnostic-analysis")
                || row.collector_documents.contains_key("landlock")
                || row.collector_documents.contains_key("apparmor-analysis")
                || row.collector_documents.contains_key("apparmor")
                || row
                    .collector_documents
                    .contains_key("apparmor-session-temporal")
                || row
                    .collector_documents
                    .contains_key("landlock-session-temporal")
                || row
                    .collector_documents
                    .contains_key("supervisor-observation-report")
                || has_temporal_security_evidence(&row.collector_documents)
                || row
                    .collector_documents
                    .get("turn-measurements")
                    .and_then(|document| document["collectors"].get("apparmor"))
                    .is_some()
        })
        .then_some("landlock-analysis-report.html".into())
}

fn has_temporal_security_evidence(documents: &BTreeMap<String, Value>) -> bool {
    [
        "apparmor-session-temporal",
        "landlock-session-temporal",
        "apparmor-supervisor-session-temporal",
        "landlock-supervisor-session-temporal",
    ]
    .iter()
    .any(|name| documents.contains_key(*name))
}

fn has_security_collector_evidence(documents: &BTreeMap<String, Value>) -> bool {
    [
        "apparmor",
        "apparmor-analysis",
        "apparmor-complete-event-details",
        "landlock",
        "landlock-analysis",
        "landlock-filesystem-diagnostic",
        "landlock-filesystem-diagnostic-analysis",
        "supervisor-observation-report",
    ]
    .iter()
    .any(|name| documents.contains_key(*name))
        || has_temporal_security_evidence(documents)
        || documents
            .get("turn-measurements")
            .and_then(|document| document.get("collectors"))
            .and_then(Value::as_object)
            .is_some_and(|collectors| {
                ["apparmor", "landlock", "landlock-filesystem-diagnostic"]
                    .iter()
                    .any(|name| collectors.contains_key(*name))
            })
}

fn turn_graph_files(prepared: &PreparedReport) -> Vec<String> {
    let count = turn_metric_keys(prepared).len();
    (0..count)
        .map(|index| format!("agent-turn-{index}.svg"))
        .collect()
}

fn turn_metric_keys(
    prepared: &PreparedReport,
) -> BTreeSet<(String, String, String, String, String)> {
    prepared
        .data
        .rows
        .iter()
        .flat_map(|row| {
            row.collector_documents
                .get("turn-measurements")
                .into_iter()
                .flat_map(|document| {
                    document["collectors"]
                        .as_object()
                        .into_iter()
                        .flat_map(move |collectors| {
                            collectors.iter().filter(move |(name, _)| {
                                landlock_turn_scope(document, name)
                                    .is_none_or(|scope| scope == LandlockTurnScope::Raw)
                            })
                        })
                })
                .filter(|(name, data)| turn_collector_usable(&row.collector_documents, name, data))
                .filter(|(name, _)| {
                    *name != "landlock-filesystem-diagnostic"
                        && (*name != "landlock"
                            || row
                                .collector_documents
                                .get("landlock-effective-qualification")
                                .is_some_and(|value| value["classification_complete"] == true)
                                && landlock_turn_partition_verified(
                                    row.collector_documents.get("landlock-raw-verification"),
                                ))
                })
        })
        .flat_map(|(name, data)| {
            data["observations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(move |sample| {
                    Some((
                        name.clone(),
                        sample["metric"].as_str()?.into(),
                        sample["unit"].as_str().unwrap_or("unknown").into(),
                        sample["semantics"].as_str().unwrap_or("delta").into(),
                        data["source_evidence"]["scope"]
                            .as_str()
                            .unwrap_or("unknown")
                            .into(),
                    ))
                })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LandlockTurnScope {
    Raw,
    Legacy,
    Unknown,
}

fn landlock_turn_scope(document: &Value, collector: &str) -> Option<LandlockTurnScope> {
    if !matches!(
        collector,
        "landlock" | "landlock-filesystem-diagnostic" | "apparmor"
    ) {
        return None;
    }
    let Some(names) = document["phase_enrichment_applies_to"].as_array() else {
        return Some(LandlockTurnScope::Unknown);
    };
    let mut scopes = BTreeSet::new();
    for name in names {
        let Some(name) = name.as_str().filter(|name| !name.is_empty()) else {
            return Some(LandlockTurnScope::Unknown);
        };
        if !scopes.insert(name) {
            return Some(LandlockTurnScope::Unknown);
        }
    }
    let enriched = scopes.contains(collector);
    if collector == "apparmor" {
        return Some(if enriched {
            LandlockTurnScope::Legacy
        } else {
            LandlockTurnScope::Raw
        });
    }
    Some(match document.get("landlock_turn_attribution") {
        None if enriched => LandlockTurnScope::Legacy,
        None => LandlockTurnScope::Raw,
        Some(value) if value == "raw-logical-v1" && !enriched => LandlockTurnScope::Raw,
        _ => LandlockTurnScope::Unknown,
    })
}

fn agent_report_plans(prepared: &PreparedReport) -> Vec<AgentReportPlan> {
    let metrics = prepared
        .data
        .rows
        .iter()
        .flat_map(|row| row.metrics.keys())
        .filter(|name| planning::graphable_metric(name))
        .cloned()
        .collect::<BTreeSet<_>>();
    AgentReportKind::ALL
        .into_iter()
        .map(|kind| {
            let mut names = GraphNames::default();
            let graphs = metrics
                .iter()
                .map(|metric| {
                    let files = match kind {
                        AgentReportKind::Summary => ["mean", "median", "p95"]
                            .into_iter()
                            .map(|statistic| {
                                (
                                    statistic.to_owned(),
                                    names.allocate(&kind.graph_kind(Some(statistic)), metric),
                                )
                            })
                            .collect(),
                        AgentReportKind::Distribution | AgentReportKind::Histogram => vec![(
                            "values".into(),
                            names.allocate(&kind.graph_kind(None), metric),
                        )],
                    };
                    (metric.clone(), files)
                })
                .collect();
            AgentReportPlan {
                kind,
                report_file: kind.report_file().into(),
                graphs,
            }
        })
        .collect()
}
pub(super) fn render(stage: &Path, prepared: &PreparedReport) -> Result<(), Error> {
    let benchmark_data = &prepared.data.rows;
    let plan = &prepared.data.request.plan;
    let sweep_path = Path::new(&prepared.data.request.path);
    let single = prepared.data.request.single;
    let parent = &prepared.data.request.parent;
    let sweep_results = &prepared.data.request.sweep_results;
    let comparison_dir = stage;
    let graphs = prepared.graph_names();
    let resolution_groups = &prepared.resolution;
    let evaluation_coverage = &prepared.evaluation;
    let population_coverage = &prepared.populations;
    let base_labels = benchmark_data
        .iter()
        .map(super::chart_label)
        .collect::<Vec<_>>();
    let mut base_counts = BTreeMap::new();
    for label in &base_labels {
        *base_counts.entry(label.clone()).or_insert(0usize) += 1;
    }
    let mut labels = benchmark_data
        .iter()
        .zip(&base_labels)
        .map(|(row, base)| {
            if base_counts[base] == 1 {
                base.clone()
            } else {
                format!("{} / {base}", row.agent)
            }
        })
        .collect::<Vec<_>>();
    let mut label_counts = BTreeMap::new();
    for label in &labels {
        *label_counts.entry(label.clone()).or_insert(0usize) += 1;
    }
    for (index, label) in labels.iter_mut().enumerate() {
        if label_counts[label] > 1 {
            let row = &benchmark_data[index];
            *label = format!(
                "{} / {} / {} / {}",
                row.agent,
                row.provider,
                super::model_display(row),
                super::attempt_label(row)
            );
        }
    }
    let chart_labels = benchmark_data
        .iter()
        .zip(labels)
        .map(|(row, label)| (row.label.clone(), label))
        .collect();
    for graph in &prepared.graphs {
        let path = stage.join(&graph.filename);
        match &graph.kind {
            GraphKind::Metric(name) => {
                let values = graph
                    .rows
                    .iter()
                    .map(|index| {
                        let row = &benchmark_data[*index];
                        (row.label.clone(), row.metrics.get(name).copied())
                    })
                    .collect::<Vec<_>>();
                write_bar_svg(&path, name, &values, &chart_labels)?;
            }
            GraphKind::Series { name, timed } => {
                let values = graph
                    .rows
                    .iter()
                    .map(|index| {
                        let row = &benchmark_data[*index];
                        (
                            row.label.clone(),
                            row.series
                                .get(name)
                                .filter(|series| series.timestamps_ms.is_some() == *timed),
                        )
                    })
                    .collect::<Vec<_>>();
                write_series_svg_with_labels(&path, name, &values, &chart_labels)?;
            }
            GraphKind::Collector(index) => {
                let graph = prepared.collector_graphs.get(*index).ok_or_else(|| {
                    Error::Run("prepared collector graph index is unavailable".into())
                })?;
                fs::write(&path, &graph.svg).map_err(|error| {
                    Error::Run(format!(
                        "cannot write collector report graph {}: {error}",
                        graph.filename
                    ))
                })?;
            }
        }
    }
    let benchmark_rows = benchmark_data.iter().map(|benchmark| {
        let mut row = json!({
            "id": benchmark.id,
            "approximate_replay": benchmark.approximate_replay,
            "execution": benchmark.execution,
            "native_replay_consumed": benchmark.native_replay_consumed,
            "replay_selection": benchmark.replay_selection,
            "planned_normalization_policy": benchmark.planned_normalization_policy,
            "normalization_observation": benchmark.normalization_observation,
            "name": benchmark.label,
            "process_termination": benchmark.observation.process_termination,
            "process_termination_diagnostic": benchmark.observation.process_termination_diagnostic,
            "planning": benchmark.planning,
            "effective_budgets": benchmark.effective_budgets,
            "module": benchmark.module,
            "legacy_evaluation_provenance": benchmark.legacy_evaluation_provenance,
            "execution_plan_fingerprint": benchmark.execution_plan_fingerprint,
            "benchmark_outcome": benchmark.benchmark_outcome,
            "directory": benchmark.directory,
            "agent": benchmark.agent,
            "workload": benchmark.workload,
            "task": benchmark.task,
            "replica_index": benchmark.replica_index,
            "execution_cohort": benchmark.execution_cohort,
            "reconciled": benchmark.reconciled,
            "result_source": benchmark.result_source,
            "selection": benchmark.selection,
            "evaluation_completed": benchmark.evaluation_completed,
            "workload_evaluation": benchmark.workload_evaluation,
            "provider": benchmark.provider,
            "model": benchmark.model,
            "metrics": benchmark.metrics,
            "host_metadata": benchmark.host_metadata,
            "arm_platform": benchmark.collector_documents.get("arm-platform"),
            "components": benchmark.components,
            "analysis": benchmark.collector_documents.get("bottlenecks"),
            "series": benchmark.series.iter().map(|(name, series)| (name, &series.values)).collect::<BTreeMap<_, _>>(),
            "series_timestamps": benchmark.series.iter().filter_map(|(name, series)| series.timestamps_ms.as_ref().map(|timestamps| (name, timestamps))).collect::<BTreeMap<_, _>>(),
            "series_timestamp_unit":"milliseconds",
            "series_rendering": benchmark.series.iter().map(|(name,series)|(name,series.rendering_metadata())).collect::<BTreeMap<_,_>>(),
            "status": benchmark.status,
            "artifacts": benchmark.artifacts,
        });
        row["landlock_effective_qualification"] = json!(benchmark.collector_documents.get("landlock-effective-qualification"));
        row["apparmor_effective_qualification"] = json!(usable_collector_document(&benchmark.collector_documents, "apparmor", "apparmor-analysis").map(|document| {
            let status = document["status"].as_str().filter(|value| matches!(*value, "failed" | "unavailable"))
                .unwrap_or(if benchmark.collector_documents.contains_key("apparmor-complete-event-details") { "observed-incomplete" } else { "unavailable" });
            json!({"status":status, "reason":if status == "observed-incomplete" {"shutdown callback quiescence has no independently verifiable witness"} else {"validated retained observation unavailable"},
                "process_attribution":"task admission and ancestry are unverified; missed lifecycle probes can omit or misattribute observations",
                "kernel_probe_losses":"kernel probe misses are not independently accounted; zero transport losses do not establish completeness"})
        }));
        row["thinking_effort"] = serde_json::to_value(benchmark.thinking_effort)
            .expect("thinking effort serializes");
        row["model_display"] = Value::String(super::model_display(benchmark));
        row
    }).collect::<Vec<_>>();
    let summary = json!({
        "schema_version": 2,
        "cohort_analysis": prepared.cohort_analysis,
        "campaign": prepared.data.request.campaign,
        "success_rate_definition": "resolved task attempts / all selected task attempts, including failures; not process exit rate or pass@k; smoke checks excluded",
        "resolution_groups": resolution_groups,
        "selection_plan": plan.as_ref().map(|plan| json!({"run_id":plan.run_id,"configuration_match":true,"execution_mode":plan.execution_mode,"respect_record_timings":plan.respect_record_timings,"scheduling":plan.scheduling,"execution":plan.execution,"replay_seed_scope":plan.execution.as_ref().map(|_|"bundled-configurations")})),
        "evaluation_coverage":evaluation_coverage,
        "population_coverage":population_coverage,
        "metric_groups": prepared.metric_groups,
        "input": sweep_path,
        "input_kind": if prepared.data.request.campaign.is_some() { "campaign" } else if single { "benchmark" } else { "sweep" },
        "sweep": if single { Value::Null } else { json!(sweep_path) },
        "results_directory": if single { json!(parent) } else { json!(sweep_results) },
        "comparison_directory": prepared.data.request.comparison_dir,
        "report": "report.html",
        "agent_reports": agent_report_files(prepared).into_iter().filter(|name| name.ends_with(".html") && name != "agent-turn-report.html" && name != "landlock-analysis-report.html" && !name.starts_with("apparmor-details-") && !name.starts_with("landlock-candidate-") && !name.starts_with("landlock-hook-") && !name.starts_with("landlock-turn-")).collect::<Vec<_>>(),
        "agent_turn_report": "agent-turn-report.html",
        "landlock_analysis_report": landlock_report_file(prepared),
        "concurrency_report": concurrency::REPORT_FILE,
        "agent_concurrency_report": concurrency::AGENT_REPORT_FILE,
        "benchmarks": benchmark_rows,
        "graphs": graphs,
    });
    fs::write(
        comparison_dir.join("cohort-analysis.json"),
        serde_json::to_vec_pretty(&prepared.cohort_analysis)
            .map_err(|e| Error::Run(e.to_string()))?,
    )
    .map_err(crate::io_error)?;
    let summary_path = comparison_dir.join("comparison.json");
    let mut file = fs::File::create(&summary_path).map_err(|error| {
        Error::Run(format!("cannot create {}: {error}", summary_path.display()))
    })?;
    serde_json::to_writer_pretty(&mut file, &summary)
        .map_err(|error| Error::Run(format!("cannot write {}: {error}", summary_path.display())))?;
    writeln!(file).map_err(|error| Error::Run(error.to_string()))?;
    write_html_report(stage, prepared)?;
    write_landlock_report(stage, prepared)?;
    write_turn_report(stage, prepared)?;
    render_agent_reports(stage, prepared)?;
    concurrency::render(stage, prepared)
}

fn turn_collector_usable(
    documents: &BTreeMap<String, serde_json::Value>,
    collector: &str,
    data: &serde_json::Value,
) -> bool {
    if matches!(collector, "landlock" | "landlock-filesystem-diagnostic")
        && documents
            .get("turn-measurements")
            .is_none_or(|document| document["status"] != "observed")
    {
        return false;
    }
    if matches!(
        collector,
        "apparmor" | "landlock" | "landlock-filesystem-diagnostic"
    ) && documents
        .get("security-turn-attribution")
        .is_some_and(|value| value["status"] == "unavailable")
    {
        return false;
    }
    let analysis = match collector {
        "apparmor" => documents.get("apparmor-analysis"),
        "landlock" => documents.get("landlock-analysis"),
        "landlock-filesystem-diagnostic" => {
            documents.get("landlock-filesystem-diagnostic-analysis")
        }
        _ => None,
    };
    if collector == "landlock"
        && documents
            .get("landlock-effective-qualification")
            .is_some_and(|qualification| qualification["classification_complete"] == false)
    {
        return false;
    }
    ![documents.get(collector), analysis, Some(data)]
        .into_iter()
        .flatten()
        .any(|value| matches!(value["status"].as_str(), Some("failed" | "unavailable")))
}

fn usable_collector_document<'a>(
    documents: &'a BTreeMap<String, serde_json::Value>,
    collector: &str,
    analysis: &str,
) -> Option<&'a serde_json::Value> {
    let receipt = documents.get(collector);
    if matches!(
        receipt
            .and_then(|document| document.get("status"))
            .and_then(serde_json::Value::as_str),
        Some("failed" | "unavailable")
    ) {
        return receipt;
    }
    documents.get(analysis).or(receipt)
}

fn shutdown_raw_verified(documents: &BTreeMap<String, Value>, collector: &str) -> bool {
    match collector {
        "landlock" => documents
            .get("landlock-raw-verification")
            .is_some_and(|verification| {
                verification["raw_capture_bound"] == true
                    && verification["status"] != "raw-capture-unavailable"
            }),
        "apparmor" => documents.contains_key("apparmor-complete-event-details"),
        _ => false,
    }
}

fn render_final_lifecycle(
    collector: &str,
    receipt: Option<&Value>,
    analysis: Option<&Value>,
    raw_verified: bool,
) -> String {
    let evidence = receipt
        .and_then(|value| value.get("final_lifecycle"))
        .filter(|value| value["schema_version"].as_u64() == Some(1));
    let Some(evidence) = evidence else {
        return format!(
            "<p><strong>{} final lifecycle:</strong> unavailable (legacy, missing or unsupported evidence). Shutdown completeness remains unproven.</p>",
            escape(collector)
        );
    };
    let boolean = |name: &str| match evidence[name].as_bool() {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let pipe = if evidence["producer_pipe_buffer_drain"] == "observed"
        && evidence["collector_guardian_cleanup_confirmed"] == true
        && evidence["producer_capture_complete"] == true
    {
        "observed after collector guardian settlement"
    } else {
        "unconfirmed"
    };
    let shutdown = analysis
        .filter(|_| raw_verified)
        .and_then(|value| value.pointer("/coverage/shutdown_evidence"));
    let poll = match shutdown.and_then(|value| value["final_ring_poll"].as_str()) {
        Some("observed-empty") => "observed empty",
        Some("not-empty-or-failed") => "not empty or failed",
        _ => "unconfirmed",
    };
    format!(
        "<details><summary>{} recorded final lifecycle</summary><p>These are recorded observations, not proof of complete kernel capture.</p><ul><li>Collector interruption requested: {}; acknowledged: {}; stop preceded terminal observation: {}.</li><li>Collector guardian cleanup confirmed: {}. Producer capture complete: {}. Buffered producer pipe drain: {} (not EOF or kernel ring drain).</li><li>Final ring poll: {}. Probe detach: unverified. Kernel ring drain: unverified. Kernel callback quiescence: unknown. Measured process-tree settlement: unknown.</li></ul></details>",
        escape(collector),
        boolean("interruption_requested"),
        boolean("interruption_acknowledged"),
        boolean("stop_preceded_terminal_observation"),
        boolean("collector_guardian_cleanup_confirmed"),
        boolean("producer_capture_complete"),
        pipe,
        poll,
    )
}

fn render_landlock_failure_diagnostic(value: &Value) -> String {
    let invalid = || {
        "<p><strong>Landlock failure diagnostic:</strong> unavailable; preserve the raw capture.</p>".to_owned()
    };
    if value["schema_version"] != 1
        || value["status"] != "recorded-unverified"
        || value["attempt_association"] != "unverified"
        || value["capture_association"] != "unverified"
    {
        return invalid();
    }
    let integrity = &value["integrity"];
    let names = [
        "ring_buffer_drops",
        "correlation_overflows",
        "unmatched_entries",
        "lifecycle_gaps",
        "reader_truncations",
    ];
    let Some(counts) = names
        .iter()
        .map(|name| integrity[*name].as_u64())
        .collect::<Option<Vec<_>>>()
    else {
        return invalid();
    };
    let causes = match &value["lifecycle_causes"] {
        Value::Null => "unavailable (legacy receipt)".to_owned(),
        Value::Array(values)
            if values.len() <= 9
                && values.iter().all(|value| {
                    matches!(
                        value.as_str(),
                        Some(
                            "admission_or_exit_identity_mismatch"
                                | "fork_missing_start"
                                | "fork_map_update"
                                | "residual_depth"
                                | "residual_admitted"
                                | "fork_parent_mismatch"
                                | "ambiguous_exec"
                                | "task_generation_mismatch"
                                | "owner_registration_race"
                        )
                    )
                }) =>
        {
            if values.is_empty() {
                "none reported".into()
            } else {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        _ => return invalid(),
    };
    format!(
        "<details><summary>Landlock failure diagnostic (recorded, unverified)</summary><p>These counters and diagnostic flags were read from a retained capture. Its association with this run and the failed collector receipt is unverified; the capture may be stale or may have changed during or after reading. They do not establish the underlying cause or complete observation. The collector result remains unavailable.</p><ul><li>Ring buffer drops: {}. Correlation overflows: {}. Unmatched entries: {}. Lifecycle gaps: {}. Reader truncations: {}.</li><li>Recorded lifecycle diagnostic flags: {}.</li></ul></details>",
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        escape(&causes)
    )
}

fn landlock_verification_explanation(status: &str) -> &'static str {
    match status {
        "verified" => {
            "Retained candidate events and their turn partition match the capture and recorded clock witnesses; this does not prove complete observation at shutdown. Time-window membership does not establish causation."
        }
        "verified-retained-with-losses" => {
            "Retained candidate events and their turn partition match the capture and recorded clock witnesses, but the raw capture recorded integrity losses. Observations are incomplete; time-window membership does not establish causation."
        }
        "legacy-unbound" => {
            "Legacy evidence matches the retained raw capture and independent clock witnesses, but has no collection-time capture digest. Its original capture identity cannot be verified; time-window membership does not establish causation."
        }
        "raw-capture-unavailable" => {
            "Raw capture unavailable; retained event and turn details cannot be independently reconciled against the original stream."
        }
        "sigio-classifier-unverifiable" => {
            "The capture contains SIGIO events, but the classifier generation and its historical partition are not bound to the raw capture; candidate and turn interpretations cannot be verified."
        }
        "operation-classifier-unverifiable" => {
            "The capture contains an undecodable operation; its candidate classification is unavailable. The retained candidate subset does not establish complete classification or causal ownership."
        }
        "turn-evidence-unavailable" => {
            "Raw capture and candidate events match, but turn-level reconciliation is unavailable because completed turn evidence or independent clock witnesses are unavailable."
        }
        _ => "Raw-capture verification unavailable.",
    }
}

fn write_landlock_report(stage: &Path, prepared: &PreparedReport) -> Result<(), Error> {
    if landlock_report_file(prepared).is_none() {
        return Ok(());
    }
    let mut html = String::from(HTML_HEAD);
    let has_landlock = prepared.data.rows.iter().any(|row| {
        row.collector_documents.contains_key("landlock-analysis")
            || row
                .collector_documents
                .contains_key("landlock-filesystem-diagnostic-analysis")
            || row.collector_documents.contains_key("landlock")
    });
    if has_landlock {
        html.push_str("<main class=\"shell\"><header class=\"hero\"><h1>Landlock-restrictable interface usage</h1><p>Shutdown completeness is unproven for both collectors; counts describe retained observations only, and zero does not establish absence of activity. Kernel interface checks do not install a policy or claim a verdict or syscall success. AppArmor task admission and ancestry are unverified; missed lifecycle probes can omit or misattribute observations. AppArmor rule candidates are diagnostic suggestions.</p></header>");
    } else {
        html.push_str("<main class=\"shell\"><header class=\"hero\"><h1>AppArmor interface usage</h1><p>Shutdown completeness is unproven; counts describe retained observations only, and zero does not establish absence of activity. Task admission and ancestry are unverified; missed lifecycle probes can omit or misattribute observations. Events and candidate rules are diagnostic evidence, not installed policy or enforcement verdicts.</p></header>");
    }
    for (row_index, row) in prepared.data.rows.iter().enumerate() {
        let turn_document = row.collector_documents.get("turn-measurements");
        let apparmor =
            usable_collector_document(&row.collector_documents, "apparmor", "apparmor-analysis");
        let apparmor_failed = apparmor.is_some_and(|document| {
            matches!(document["status"].as_str(), Some("failed" | "unavailable"))
        });
        let typed_apparmor = (!apparmor_failed)
            .then(|| turn_document.and_then(|document| document["collectors"].get("apparmor")))
            .flatten()
            .filter(|data| turn_collector_usable(&row.collector_documents, "apparmor", data));
        let apparmor_events = typed_apparmor
            .filter(|collector| collector["status"] == "partial")
            .and_then(|collector| collector["events"].as_array());
        let complete_apparmor_details = (!apparmor_failed)
            .then(|| {
                row.collector_documents
                    .get("apparmor-complete-event-details")
            })
            .flatten();
        let complete_audit_turns = if let Some(document) = complete_apparmor_details {
            write_apparmor_detail_pages(stage, row_index, document)?;
            let accounting =
                fs::read(stage.join(format!("apparmor-details-{row_index}-attribution.json")))
                    .map_err(crate::io_error)?;
            let accounting: Value = serde_json::from_slice(&accounting)
                .map_err(|error| Error::Input(error.to_string()))?;
            apparmor_complete_audit_turns(document, &accounting)
        } else {
            None
        };
        let landlock =
            usable_collector_document(&row.collector_documents, "landlock", "landlock-analysis");
        let diagnostic = usable_collector_document(
            &row.collector_documents,
            "landlock-filesystem-diagnostic",
            "landlock-filesystem-diagnostic-analysis",
        );
        if landlock.is_none()
            && diagnostic.is_none()
            && apparmor.is_none()
            && !row
                .collector_documents
                .contains_key("apparmor-session-temporal")
            && !row
                .collector_documents
                .contains_key("landlock-session-temporal")
            && !row
                .collector_documents
                .contains_key("supervisor-observation-report")
            && turn_document
                .and_then(|document| document["collectors"].get("apparmor"))
                .is_none()
        {
            continue;
        }
        html.push_str(&format!(
            "<section><h2>{} / {} / replica {}</h2>",
            escape(&row.agent),
            escape(trial_label(row)),
            row.replica_index.unwrap_or(1)
        ));
        for collector in ["landlock", "apparmor"] {
            if row.collector_documents.contains_key(collector)
                || row
                    .collector_documents
                    .contains_key(&format!("{collector}-analysis"))
            {
                html.push_str(&render_final_lifecycle(
                    collector,
                    row.collector_documents.get(collector),
                    row.collector_documents
                        .get(&format!("{collector}-analysis")),
                    shutdown_raw_verified(&row.collector_documents, collector),
                ));
            }
        }
        if let Some(diagnostic) = row.collector_documents.get("landlock-failure-diagnostic") {
            html.push_str(&render_landlock_failure_diagnostic(diagnostic));
        }
        for document in [landlock, diagnostic].into_iter().flatten() {
            html.push_str(&format!(
                "<h3>{}</h3>",
                escape(document["collector"].as_str().unwrap_or("Landlock"))
            ));
            if document["collector"] == "landlock"
                && !matches!(document["status"].as_str(), Some("failed" | "unavailable"))
                && let Some(directory) = row
                    .collector_documents
                    .get("landlock-page-directory")
                    .and_then(Value::as_str)
            {
                for (kind, manifest) in [
                    ("hook", document.get("captured_hook_event_pages")),
                    ("candidate", document.get("candidate_event_pages")),
                    (
                        "turn",
                        turn_document
                            .and_then(|value| value["collectors"].get("landlock"))
                            .filter(|data| {
                                turn_collector_usable(&row.collector_documents, "landlock", data)
                            })
                            .and_then(|data| data.get("event_pages")),
                    ),
                ] {
                    if let Some(manifest) = manifest {
                        write_landlock_detail_pages_with_snapshots(
                            stage,
                            row_index,
                            kind,
                            Path::new(directory),
                            manifest,
                            row.collector_documents.get("landlock-raw-verification"),
                            Some(&row.collector_documents),
                        )?;
                        if manifest["pages"]
                            .as_array()
                            .is_some_and(|pages| !pages.is_empty())
                        {
                            html.push_str(&format!("<p><a href=\"landlock-{kind}-{row_index}-0.html\">Browse all {kind} event pages</a> ({} events).</p>", report_u64(&manifest["events"])));
                            html.push_str(&format!("<p><a href=\"landlock-{kind}-{row_index}-attribution.json\">Download {kind} temporal attribution accounting</a>; allocation is not causal ownership.</p>"));
                        }
                    }
                }
            }
            if document["collector"] == "landlock" {
                let status = row
                    .collector_documents
                    .get("landlock-raw-verification")
                    .and_then(|value| value["status"].as_str())
                    .unwrap_or("unavailable");
                let explanation = landlock_verification_explanation(status);
                html.push_str(&format!(
                    "<p><strong>Raw capture verification:</strong> {}</p>",
                    escape(explanation)
                ));
                html.push_str(&format!(
                    "<p><strong>Capture binding:</strong> {}</p>",
                    escape(landlock_capture_binding_explanation(
                        row.collector_documents.get("landlock-raw-verification")
                    ))
                ));
                if !landlock_source_qualified(
                    row.collector_documents.get("landlock-raw-verification"),
                ) {
                    html.push_str("<p>Landlock source unverified: displayed event counts, classifications, and turn evidence are recorded values, not verified observations.</p>");
                }
                if let Some(qualification) = row
                    .collector_documents
                    .get("landlock-effective-qualification")
                    && qualification["integrity_losses"]
                        .as_object()
                        .is_some_and(|losses| {
                            losses
                                .values()
                                .any(|value| value.as_u64().is_some_and(|count| count != 0))
                        })
                {
                    html.push_str(&format!(
                        "<p><strong>Raw capture integrity losses:</strong> {}. Retained observations are incomplete.</p>",
                        escape(&serde_json::to_string(&qualification["integrity_losses"]).unwrap_or_default())
                    ));
                }
                if row
                    .collector_documents
                    .get("landlock-raw-verification")
                    .is_some_and(|verification| {
                        matches!(
                            verification["lifecycle_reconciliation"].as_str(),
                            Some(
                                "unavailable-identity-limit"
                                    | "unavailable-recorded-loss"
                                    | "unqualified-live-attach"
                            )
                        )
                    })
                {
                    html.push_str("<p><strong>Landlock lifecycle reconciliation unavailable:</strong> retained events do not establish complete ancestry or task identity continuity.</p>");
                }
                match turn_document.and_then(|turns| landlock_turn_scope(turns, "landlock")) {
                    Some(LandlockTurnScope::Legacy) => html.push_str("<p><strong>Legacy phase-enriched evidence:</strong> recorded turn assignments can include startup or teardown outside raw logical turns. Shared temporal context does not establish causal ownership.</p>"),
                    Some(LandlockTurnScope::Unknown) => html.push_str("<p><strong>Unknown Landlock turn scope:</strong> the recorded scope is missing, malformed, conflicting or unrecognized; recorded assignments are not raw-turn counts.</p>"),
                    _ => {}
                }
            } else if document["collector"] == "landlock-filesystem-diagnostic" {
                html.push_str("<p>Diagnostic Landlock event and turn evidence is recorded, not independently verified against a retained raw capture.</p>");
            }
            let turn_collector = landlock_turn_collector(document);
            let failed = matches!(document["status"].as_str(), Some("failed" | "unavailable"));
            let typed_collector = (!failed)
                .then(|| {
                    turn_document
                        .and_then(|turn_document| turn_document["collectors"].get(turn_collector))
                })
                .flatten()
                .filter(|data| {
                    turn_collector_usable(&row.collector_documents, turn_collector, data)
                });
            let legacy_events = document["candidate_interface_events"].as_array();
            let typed_events = typed_collector
                .filter(|collector| collector.get("event_pages").is_none())
                .and_then(|collector| collector["events"].as_array());
            let verified_clock = landlock_turn_partition_verified(
                row.collector_documents.get("landlock-raw-verification"),
            );
            let directory = row
                .collector_documents
                .get("landlock-page-directory")
                .and_then(Value::as_str)
                .or_else(|| {
                    row.collector_documents
                        .get("apparmor-complete-event-details")
                        .and_then(|value| value["measurement_directory"].as_str())
                });
            let windows = verified_clock
                .then(|| {
                    AppArmorPhaseWindows::from_documents(
                        row.collector_documents.get("agent-turns")?,
                        row.collector_documents.get("execution-window")?,
                    )
                })
                .flatten();
            let paged_turn_summary = match (
                windows.as_ref(),
                typed_collector.and_then(|collector| collector.get("event_pages")),
                directory,
                typed_events,
            ) {
                (Some(windows), Some(manifest), Some(directory), _) => Some(
                    landlock_paged_turn_summaries(Path::new(directory), manifest, windows)?,
                ),
                (Some(windows), None, _, Some(events)) => {
                    Some(landlock_inline_turn_summaries(events, windows))
                }
                _ => None,
            };
            if paged_turn_summary.is_none() && typed_collector.is_some() {
                html.push_str("<p>Comparable raw-window Landlock counts are unavailable because verified collector and execution-clock evidence is missing.</p>");
            }
            // Older collector receipts contain a richer standalone event document.
            // Current core receipts publish the typed, per-turn event document instead.
            let events = (!failed)
                .then(|| match legacy_events {
                    Some(events)
                        if !events.is_empty()
                            || row.collector_documents.contains_key("landlock-analysis") =>
                    {
                        Some(events)
                    }
                    _ => typed_events,
                })
                .flatten();
            let captured_events = (!failed)
                .then(|| {
                    document["captured_hook_events"]
                        .as_u64()
                        .or_else(|| report_count(&document["metrics"]["landlock.captured_events"]))
                        .or_else(|| report_count(&document["recorded_unverified_captured_events"]))
                })
                .flatten();
            let unqualified_classification = row
                .collector_documents
                .get("landlock-effective-qualification")
                .is_some_and(|qualification| qualification["classification_complete"] == false);
            let candidate_events = (!failed && !unqualified_classification)
                .then(|| {
                    document["candidate_event_pages"]["events"]
                        .as_u64()
                        .or_else(|| events.map(|values| values.len() as u64))
                })
                .flatten();
            html.push_str(&format!(
                "<p>Captured hook events: {}. Candidate interface events: {}.</p>",
                captured_events.map_or_else(|| "Unavailable".into(), |value| value.to_string()),
                candidate_events.map_or_else(|| "Unavailable".into(), |value| value.to_string())
            ));
            if candidate_events.is_some()
                && document["collector"] == "landlock"
                && !landlock_source_qualified(
                    row.collector_documents.get("landlock-raw-verification"),
                )
            {
                html.push_str("<p>Candidate interface event count is recorded, not independently verified.</p>");
            }
            if document["collector"] == "landlock"
                && !landlock_source_qualified(
                    row.collector_documents.get("landlock-raw-verification"),
                )
                && document.get("captured_hook_events").is_none()
                && document
                    .get("recorded_unverified_captured_events")
                    .is_some()
            {
                html.push_str(
                    "<p>The recorded captured-event scalar is not independently verified.</p>",
                );
            }
            if unqualified_classification {
                html.push_str("<p>Historical SIGIO classifications and candidate totals are unqualified for this kernel; they are retained as evidence but excluded from qualified counts and turn graphs.</p>");
            }
            if let Some(coverage) = document.get("coverage") {
                let qualification = landlock_qualification(document, coverage);
                let effective = row
                    .collector_documents
                    .get("landlock-effective-qualification")
                    .and_then(|value| value["status"].as_str())
                    .unwrap_or("unavailable");
                html.push_str(&format!(
                "<p><strong>Effective coverage status:</strong> {}. {qualification} Recorded, unverified status: {}.</p><details><summary>Recorded coverage and qualification evidence</summary><pre>{}</pre></details>",
                escape(effective),
                escape(coverage["status"].as_str().unwrap_or("unavailable")),
                escape(&serde_json::to_string_pretty(coverage).unwrap_or_default())
            ));
            } else if let Some(typed_collector) = typed_collector {
                let status = typed_collector["status"].as_str().unwrap_or("unavailable");
                let source = &typed_collector["source_evidence"];
                let effective = row
                    .collector_documents
                    .get("landlock-effective-qualification")
                    .and_then(|value| value["status"].as_str())
                    .unwrap_or("unavailable");
                html.push_str(&format!(
                "<p><strong>Effective coverage status:</strong> {}. Recorded, unverified status: {}. {}</p><details><summary>Recorded coverage and qualification evidence</summary><pre>{}</pre></details>",
                escape(effective),
                escape(status),
                escape(landlock_turn_qualification(status, source)),
                escape(&serde_json::to_string_pretty(source).unwrap_or_default())
            ));
            }
            let hooks = landlock_unavailable_hooks(document);
            if !hooks.is_empty() {
                html.push_str(&format!(
                    "<p><strong>Unavailable hooks on this kernel:</strong> {}</p>",
                    escape(&hooks.into_iter().collect::<Vec<_>>().join(", "))
                ));
            }
            html.push_str(&render_landlock_turn_section(
                None,
                apparmor_events,
                typed_apparmor.and_then(|collector| collector["observations"].as_array()),
                row.collector_documents.get("operation-events"),
                paged_turn_summary,
                complete_audit_turns.as_ref(),
            ));
            if typed_collector.is_none_or(|collector| collector.get("event_pages").is_none()) {
                html.push_str(&render_landlock_event_attribution(
                    typed_collector,
                    turn_document,
                    turn_collector,
                    document["collector"] == "landlock"
                        && landlock_turn_partition_verified(
                            row.collector_documents.get("landlock-raw-verification"),
                        ),
                ));
            }
            html.push_str("<div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>Dispatcher</th><th>Landlock-restrictable elements</th><th>Subsystem</th><th>Object</th><th>Actor</th><th>Source provenance</th><th>Entry (kernel ns)</th><th>Exit (kernel ns)</th><th>Dispatcher result</th></tr></thead><tbody>");
            for event in events.into_iter().flatten() {
                let mut display_event = event.clone();
                crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(&mut display_event);
                let event = &display_event;
                let unqualified_sigio = landlock_unqualified_sigio(event);
                let fields = event.get("fields").unwrap_or(event);
                let dispatcher = event["dispatcher"]
                    .as_str()
                    .or_else(|| event["name"].as_str())
                    .unwrap_or("Unavailable");
                let interfaces = fields.get("interfaces").unwrap_or(&event["interfaces"]);
                let subsystem = fields
                    .get("subsystem")
                    .or_else(|| event.get("usage").and_then(|usage| usage.get("subsystem")));
                let object = fields
                    .get("object")
                    .or_else(|| event.get("usage").and_then(|usage| usage.get("object")));
                let actor = fields
                    .get("actor")
                    .or_else(|| event.get("usage").and_then(|usage| usage.get("actor")));
                let source_context = fields.get("source_context").or_else(|| {
                    event
                        .get("usage")
                        .and_then(|usage| usage.get("source_context"))
                });
                let mut display_source_context = source_context.cloned();
                if let Some(context) = &mut display_source_context {
                    crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(
                        context,
                    );
                }
                let entry = event["entry_kernel_ns"]
                    .as_u64()
                    .or_else(|| event["start_ns"].as_u64());
                let exit = event["exit_kernel_ns"]
                    .as_u64()
                    .or_else(|| event["end_ns"].as_u64());
                let result = event["observed_result"]
                    .as_i64()
                    .or_else(|| fields["observed_result"].as_i64());
                html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                report_u64(&event["id"]),
                escape(if unqualified_sigio { "file_send_sigiotask (historical, unqualified)" } else { dispatcher }),
                escape(&serde_json::to_string(interfaces).unwrap_or_default()),
                escape(&report_json(subsystem)),
                escape(&report_json(object)),
                escape(&report_json(actor)),
                escape(&report_json(display_source_context.as_ref())),
                entry.map_or_else(|| "Unavailable".into(), |value| value.to_string()),
                exit.map_or_else(|| "Unavailable".into(), |value| value.to_string()),
                result.map_or_else(|| "Unavailable".into(), |value| value.to_string())
            ));
            }
            html.push_str("</tbody></table></div>");
            if let Some(collector) = typed_collector {
                let count = collector["event_coverage"]["accepted_events"]
                    .as_u64()
                    .or_else(|| typed_events.map(|turns| turns.len() as u64));
                if let Some(count) = count {
                    if row
                        .collector_documents
                        .get("landlock-effective-qualification")
                        .is_some_and(|qualification| {
                            qualification["classification_complete"] != true
                        })
                    {
                        html.push_str(&format!("<p>Historical recorded assignments: {count}. This count is unqualified and may include SIGIO events that cannot be classified for this kernel; it is not a verified per-turn count.</p>"));
                    } else {
                        match turn_document.and_then(|turns| landlock_turn_scope(turns, turn_collector)) {
                        Some(LandlockTurnScope::Legacy) => html.push_str(&format!("<p>Historical phase-enriched assignments: {count}. These may include events outside raw logical turns and are not raw-turn counts. See agent-turn-report.html for retained boundary evidence; temporal assignment does not establish causal ownership.</p>")),
                        Some(LandlockTurnScope::Raw) => html.push_str(&format!("<p>Events assigned to the recorded turn windows: {count}. See agent-turn-report.html for the window scope and retained boundary evidence; temporal assignment does not establish causal ownership.</p>")),
                        _ => html.push_str(&format!("<p>Recorded assignments with unknown turn scope: {count}. These are not raw-turn counts. See agent-turn-report.html for retained evidence; temporal assignment does not establish causal ownership.</p>")),
                    }
                    }
                }
            }
        }
        if landlock.is_none() && diagnostic.is_none() {
            html.push_str(&render_landlock_turn_section(
                None,
                apparmor_events,
                typed_apparmor.and_then(|collector| collector["observations"].as_array()),
                row.collector_documents.get("operation-events"),
                None,
                complete_audit_turns.as_ref(),
            ));
        }
        html.push_str(&render_session_temporal_summaries(&row.collector_documents));
        html.push_str(&render_supervisor_observations(
            row.collector_documents.get("supervisor-observation-report"),
        ));
        html.push_str(&render_apparmor_section(
            apparmor,
            typed_apparmor,
            apparmor_events,
        ));
        if let Some(document) = complete_apparmor_details {
            let manifest = &document["manifest"];
            let pages = manifest["pages"]
                .as_array()
                .expect("validated detail pages");
            let verification_description = if document["clock_verified"] == false {
                "Pages are checked against the retained capture; turn attribution is unavailable."
            } else {
                "Pages are checked against the retained capture and raw lifecycle turn windows using the recorded clock offset. Temporal membership does not establish causal ownership."
            };
            html.push_str(&format!("<details><summary>All {} captured AppArmor events</summary><p>Pages include captured audit attributes. {verification_description} Unavailable or truncated source fields cannot be reconstructed.</p>", report_u64(&manifest["events"])));
            if document["clock_verified"] == false {
                html.push_str(&format!("<p>Independent execution clock witnesses are unavailable. All {} retained records remain unassigned in this report.</p>", report_u64(&manifest["events"])));
            } else if let Some(audit) = manifest["audit_events"].as_u64() {
                html.push_str(&format!("<p>Captured audit records: {audit}; inside completed turn windows: {}; outside: {}; crossing: {}; clock unavailable: {}.</p>", report_u64(&manifest["audit_attribution"]["inside"]), report_u64(&manifest["audit_attribution"]["outside"]), report_u64(&manifest["audit_attribution"]["crossing"]), report_u64(&manifest["audit_attribution"]["clock_unavailable"])));
            }
            if !pages.is_empty() {
                html.push_str(&format!(
                    "<a href=\"apparmor-details-{row_index}-index.html\">Browse event pages</a>"
                ));
            }
            html.push_str("</details>");
        }
        let accounting = |name: &str| -> Option<Value> {
            let bytes = fs::read(stage.join(name)).ok()?;
            serde_json::from_slice(&bytes).ok()
        };
        let apparmor_context =
            accounting(&format!("apparmor-details-{row_index}-attribution.json"));
        let landlock_context =
            accounting(&format!("landlock-candidate-{row_index}-attribution.json")).or_else(|| {
                let analysis = landlock?;
                if analysis["collector"] != "landlock"
                    || matches!(analysis["status"].as_str(), Some("failed" | "unavailable"))
                    || !analysis["candidate_event_pages"].is_null()
                {
                    return None;
                }
                let events = analysis["candidate_interface_events"].as_array()?;
                let windows = row
                    .collector_documents
                    .get("landlock-raw-verification")
                    .filter(|value| landlock_clock_qualified(Some(value)))
                    .and_then(|_| {
                        AppArmorPhaseWindows::from_documents(
                            row.collector_documents.get("agent-turns")?,
                            row.collector_documents.get("execution-window")?,
                        )
                    });
                let mut accounting = landlock_inline_accounting(events, windows.as_ref());
                accounting.source_qualified = landlock_source_qualified(
                    row.collector_documents.get("landlock-raw-verification"),
                );
                landlock_accounting_value(
                    &accounting,
                    row.collector_documents.get("landlock-raw-verification"),
                )
                .ok()
            });
        if let Some(context) = landlock_context.as_ref().filter(|_| {
            landlock.is_some_and(|analysis| analysis["candidate_event_pages"].is_null())
                && row
                    .collector_documents
                    .contains_key("landlock-page-directory")
        }) {
            let filename = format!("landlock-candidate-{row_index}-attribution.json");
            fs::write(
                stage.join(&filename),
                serde_json::to_vec(context).map_err(|error| Error::Input(error.to_string()))?,
            )
            .map_err(crate::io_error)?;
            html.push_str(&format!(
                "<p><a href=\"{filename}\">Download Landlock candidate attribution JSON</a></p>"
            ));
        }
        html.push_str(&render_context_comparison(
            apparmor_context.as_ref(),
            landlock_context.as_ref(),
        ));
        html.push_str(&apparmor_accounting_denominators(
            apparmor_context.as_ref(),
            apparmor,
            complete_apparmor_details,
        ));
        if apparmor_context.is_some() || landlock_context.is_some() {
            html.push_str(&context_capture_losses(
                "AppArmor",
                apparmor.and_then(|document| document["coverage"].get("transport_losses")),
            ));
            html.push_str(&context_capture_losses(
                "Landlock",
                row.collector_documents
                    .get("landlock-raw-verification")
                    .and_then(|document| document.get("integrity_losses")),
            ));
        }
        html.push_str("</section>");
    }
    html.push_str("</main></body></html>");
    fs::write(stage.join("landlock-analysis-report.html"), html).map_err(crate::io_error)
}

pub(super) fn render_session_temporal_summaries(documents: &BTreeMap<String, Value>) -> String {
    let mut html = String::new();
    for (name, collector, label) in [
        ("apparmor-session-temporal", "apparmor", "AppArmor"),
        ("landlock-session-temporal", "landlock", "Landlock"),
        (
            "apparmor-supervisor-session-temporal",
            "apparmor",
            "AppArmor supervisor",
        ),
        (
            "landlock-supervisor-session-temporal",
            "landlock",
            "Landlock supervisor",
        ),
    ] {
        let Some(document) = documents.get(name) else {
            continue;
        };
        if document["status"] == "unavailable" {
            html.push_str(&format!(
                "<p>{label} observed session timing unavailable.</p>"
            ));
            if let Some(reason) = document.get("reason").and_then(Value::as_str) {
                let reason = match reason {
                    "supervisor stream admission or handoff unavailable" => reason,
                    "supervisor collector unavailable" => reason,
                    "supervisor stream or common session clock unavailable" => reason,
                    "turn publication failed" => reason,
                    "summary size limit exceeded" => reason,
                    _ => "reason unavailable",
                };
                html.push_str(&format!("<p>Reason: {reason}.</p>"));
            }
            continue;
        }
        let Some(summary) = session_temporal_summary(document, collector) else {
            html.push_str(&format!(
                "<p>{label} observed session timing unavailable: invalid recorded summary.</p>"
            ));
            continue;
        };
        html.push_str(&format!(
            "<details><summary>{label} observed session timing (recorded, unverified)</summary><p>Time-window matches do not establish causal ownership or complete session or capture coverage. The recorded summary has not been independently reconciled against the source stream.</p>{summary}</details>"
        ));
    }
    html
}

fn session_temporal_summary(document: &Value, collector: &str) -> Option<String> {
    if document.get("schema_version")?.as_u64()? != 1
        || document.get("collector")?.as_str()? != collector
        || document.get("status")?.as_str()? != "temporal-observation"
    {
        return None;
    }
    let observed = document.get("observed")?.as_u64()?;
    let outside = document.get("outside_observed_windows")?.as_u64()?;
    let boundary = document.get("boundary")?.as_u64()?;
    let overlapping = document.get("overlapping_windows")?.as_u64()?;
    let invalid = document.get("invalid_clock_or_interval")?.as_u64()?;
    let incomplete_uncertain = document
        .get("incomplete_session_uncertain")
        .map(Value::as_u64)
        .unwrap_or(Some(0))?;
    if document["incomplete_sessions"] == true
        && document.get("incomplete_session_uncertain").is_none()
    {
        return None;
    }
    let turns = document.get("by_session_turn")?.as_array()?;
    if turns.len() > 4096 || (document["incomplete_sessions"] == true && !turns.is_empty()) {
        return None;
    }
    let mut total = outside
        .checked_add(boundary)?
        .checked_add(overlapping)?
        .checked_add(invalid)?
        .checked_add(incomplete_uncertain)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut turn_counts = std::collections::BTreeMap::new();
    let mut rows = String::new();
    for turn in turns {
        let session = turn.get("session")?.as_u64()?;
        let index = turn.get("turn")?.as_u64()?;
        let events = turn.get("events")?.as_u64()?;
        if session == 0 || index == 0 || events == 0 || !seen.insert((session, index)) {
            return None;
        }
        turn_counts.insert((session, index), events);
        total = total.checked_add(events)?;
        let hooks = if let Some(hooks) = turn.get("hooks") {
            let hooks = hooks.as_array()?;
            if hooks.len() > crate::measurements::MAX_SUPERVISOR_HOOK_KIND + 1 {
                return None;
            }
            let mut ids = std::collections::BTreeSet::new();
            let mut sum = 0u64;
            let mut labels = Vec::new();
            for hook in hooks {
                let id = hook.get("hook_id")?.as_u64()?;
                let count = hook.get("events")?.as_u64()?;
                if id > crate::measurements::MAX_SUPERVISOR_HOOK_KIND as u64
                    || count == 0
                    || !ids.insert(id)
                {
                    return None;
                }
                sum = sum.checked_add(count)?;
                labels.push(format!("{id}: {count}"));
            }
            if !hooks.is_empty() && sum != events {
                return None;
            }
            labels.join(", ")
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td>{session}</td><td>{index}</td><td>{events}</td><td>{hooks}</td></tr>"
        ));
    }
    if total != observed {
        return None;
    }
    let quality = session_temporal_quality(document.get("capture_quality"), collector);
    let incomplete_sessions = if document["incomplete_sessions"] == true {
        "<p>Some observed sessions are incomplete; their active turns are not in the session windows. Otherwise unique matches remain uncertain because an active turn may overlap.</p>"
    } else {
        ""
    };
    let callbacks = match document.get("callback_candidates") {
        None => String::new(),
        Some(value) => render_callback_candidates(value).unwrap_or_else(|| {
            "<p>Callback candidate observations unavailable or invalid.</p>".into()
        }),
    };
    let replay = document
        .get("replay_apply_observation")
        .map(render_streamed_apply_observation)
        .unwrap_or_default();
    let spool = match document.get("spool_consistency").and_then(Value::as_str) {
        Some("unsealed-two-pass-digest-match") => {
            "<p>The temporary supervisor spool was not sealed; two complete reads matched by digest and length. This does not establish immutable or authenticated evidence.</p>"
        }
        _ => "",
    };
    let processes = document
        .get("process_generations")
        .map(|value| {
            render_process_generation_observations(value, observed, outside, &turn_counts)
                .unwrap_or_else(|| {
                    "<p>Process-generation observations unavailable or invalid.</p>".into()
                })
        })
        .unwrap_or_default();
    let phases = document
        .get("phase_task_accounting")
        .map(|value| {
            render_phase_task_accounting(
                value,
                observed,
                document.get("process_generations"),
                document["incomplete_sessions"].as_bool(),
            )
            .unwrap_or_else(|| "<p>Phase and process accounting unavailable or invalid.</p>".into())
        })
        .unwrap_or_default();
    let partition = document
        .get("turn_observation_partition")
        .map(|value| {
            render_turn_observation_partition(
                value,
                observed,
                document.get("capture_quality"),
                collector,
                &turn_counts,
            )
            .unwrap_or_else(|| "<p>Turn observation partition unavailable or invalid.</p>".into())
        })
        .unwrap_or_default();
    let capture_consistency = match document["controller_consistency"]["status"].as_str() {
        Some("matched-retained-raw-and-run") => {
            "<p>Controller capture receipt matches this run and the retained raw capture. This is a consistency check, not authentication, complete coverage or causal attribution.</p>"
        }
        Some("unavailable") => "<p>Controller capture consistency unavailable.</p>",
        _ => "",
    };
    Some(format!(
        "<p>Captured hook intervals: {observed}; outside observed windows: {outside}; crossing a boundary: {boundary}; overlapping windows: {overlapping}; incomplete-session uncertainty: {incomplete_uncertain}; invalid clock or interval: {invalid}.</p>{quality}{spool}{capture_consistency}{incomplete_sessions}<table><thead><tr><th>Session</th><th>Turn</th><th>Intervals</th><th>Hook ID: intervals</th></tr></thead><tbody>{rows}</tbody></table>{partition}{processes}{phases}{callbacks}{replay}"
    ))
}

fn render_turn_observation_partition(
    value: &Value,
    observed: u64,
    capture: Option<&Value>,
    collector: &str,
    parent_turns: &std::collections::BTreeMap<(u64, u64), u64>,
) -> Option<String> {
    use crate::measurements::turn_attribution::TURN_PARTITION_UNKNOWN;
    if value["schema_version"] != 1
        || value["status"] != "temporal-partition"
        || value["observed"].as_u64()? != observed
    {
        return None;
    }
    let quality = value["capture_loss"].as_str()?;
    if !matches!(
        quality,
        "no-reported-loss" | "reported-loss" | "loss-unknown"
    ) {
        return None;
    }
    let capture = capture?;
    let counters: Option<Vec<u64>> = match collector {
        "apparmor" => capture["transport_losses"]
            .as_array()
            .filter(|values| values.len() == 5)
            .and_then(|values| values.iter().map(Value::as_u64).collect()),
        "landlock" => [
            "ring_buffer_drops",
            "correlation_overflows",
            "unmatched_entries",
            "lifecycle_gaps",
            "reader_truncations",
        ]
        .into_iter()
        .map(|name| capture[name].as_u64())
        .collect(),
        _ => return None,
    };
    let expected_quality = match counters {
        Some(counters) if counters.iter().all(|count| *count == 0) => "no-reported-loss",
        Some(_) => "reported-loss",
        None => "loss-unknown",
    };
    if quality != expected_quality {
        return None;
    }
    let unknown = value["unknown"].as_object()?;
    if unknown.len() != TURN_PARTITION_UNKNOWN.len() {
        return None;
    }
    let mut total = 0u64;
    let mut reasons = Vec::new();
    for reason in TURN_PARTITION_UNKNOWN {
        let count = unknown.get(reason)?.as_u64()?;
        total = total.checked_add(count)?;
        if count > 0 {
            reasons.push(format!("{reason}: {count}"));
        }
    }
    let turns = value["by_session_turn"].as_array()?;
    if turns.len() > 4096 || (quality != "no-reported-loss" && !turns.is_empty()) {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut rows = String::new();
    let mut assigned = 0u64;
    for turn in turns {
        let session = turn["session"].as_u64()?;
        let index = turn["turn"].as_u64()?;
        let events = turn["events"].as_u64()?;
        if session == 0
            || index == 0
            || events == 0
            || !seen.insert((session, index))
            || parent_turns
                .get(&(session, index))
                .is_none_or(|parent| events > *parent)
        {
            return None;
        }
        assigned = assigned.checked_add(events)?;
        rows.push_str(&format!(
            "<tr><td>{session}</td><td>{index}</td><td>{events}</td></tr>"
        ));
    }
    if total.checked_add(assigned)? != observed {
        return None;
    }
    Some(format!(
        "<h4>Identity-qualified turn timing (recorded, unverified)</h4><p>Matched {assigned} of {observed} retained agent-tree intervals to a unique observed session turn; {total} remain unassigned. Reported transport loss status: {quality}; no reported loss does not establish capture completeness. A recorded task generation and timing are not causal ownership or complete coverage. Agent-tree activity during replay is not necessarily original tool execution; replay-apply and callback views are separate and must not be added.</p><p>Unassigned reasons: {}.</p><table><thead><tr><th>Session</th><th>Turn</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>",
        if reasons.is_empty() {
            "none".into()
        } else {
            reasons.join(", ")
        }
    ))
}

#[test]
fn turn_observation_partition_report_rejects_bad_totals_and_loss_claims() {
    let mut unknown = serde_json::Map::new();
    for reason in crate::measurements::turn_attribution::TURN_PARTITION_UNKNOWN {
        unknown.insert(reason.into(), 0.into());
    }
    unknown.insert("missing-task-generation".into(), 1.into());
    let value = serde_json::json!({"schema_version":1,"status":"temporal-partition",
        "observed":2,"capture_loss":"no-reported-loss","unknown":unknown,
        "by_session_turn":[{"session":1,"turn":1,"events":1}]});
    let capture = serde_json::json!({"transport_losses":[0,0,0,0,0]});
    let parents = std::collections::BTreeMap::from([((1, 1), 1)]);
    let html =
        render_turn_observation_partition(&value, 2, Some(&capture), "apparmor", &parents).unwrap();
    assert!(html.contains("Matched 1 of 2"));
    assert!(html.contains("not causal ownership"));
    assert!(html.contains("must not be added"));
    let mut bad = value.clone();
    bad["observed"] = 3.into();
    assert!(
        render_turn_observation_partition(&bad, 2, Some(&capture), "apparmor", &parents).is_none()
    );
    bad = value.clone();
    bad["capture_loss"] = "reported-loss".into();
    assert!(
        render_turn_observation_partition(&bad, 2, Some(&capture), "apparmor", &parents).is_none()
    );
    bad = value.clone();
    bad["unknown"]["missing-task-generation"] = 2.into();
    assert!(
        render_turn_observation_partition(&bad, 2, Some(&capture), "apparmor", &parents).is_none()
    );
    let lossy_capture = serde_json::json!({"transport_losses":[1,0,0,0,0]});
    assert!(
        render_turn_observation_partition(&value, 2, Some(&lossy_capture), "apparmor", &parents)
            .is_none()
    );
    assert!(render_turn_observation_partition(&value, 2, None, "apparmor", &parents).is_none());
    let landlock = serde_json::json!({"ring_buffer_drops":0,"correlation_overflows":0,
        "unmatched_entries":0,"lifecycle_gaps":0,"reader_truncations":0});
    assert!(
        render_turn_observation_partition(&value, 2, Some(&landlock), "landlock", &parents)
            .is_some()
    );
    let mut bad_landlock = landlock;
    bad_landlock["lifecycle_gaps"] = 1.into();
    assert!(
        render_turn_observation_partition(&value, 2, Some(&bad_landlock), "landlock", &parents)
            .is_none()
    );
    assert!(
        render_turn_observation_partition(
            &value,
            2,
            Some(&capture),
            "apparmor",
            &Default::default()
        )
        .is_none()
    );
    let mut excessive = value.clone();
    excessive["by_session_turn"][0]["events"] = 2.into();
    excessive["unknown"]["missing-task-generation"] = 0.into();
    assert!(
        render_turn_observation_partition(&excessive, 2, Some(&capture), "apparmor", &parents)
            .is_none()
    );
    let mut duplicate = value.clone();
    duplicate["unknown"]["missing-task-generation"] = 0.into();
    duplicate["by_session_turn"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"session":1,"turn":1,"events":1}));
    assert!(
        render_turn_observation_partition(&duplicate, 2, Some(&capture), "apparmor", &parents)
            .is_none()
    );
}

fn render_phase_task_accounting(
    value: &Value,
    observed: u64,
    processes: Option<&Value>,
    incomplete_sessions: Option<bool>,
) -> Option<String> {
    use crate::measurements::turn_attribution::PHASE_NAMES;
    if value["schema_version"] != 1
        || value["status"] != "temporal-accounting"
        || value["causal_ownership"] != "unknown"
        || value["session_scope"] != "primary-session"
        || value["observed"].as_u64()? != observed
        || value["incomplete_sessions"].as_bool()? != incomplete_sessions?
    {
        return None;
    }
    let parse = |value: &Value| -> Option<Vec<u64>> {
        let object = value.as_object()?;
        if object.len() != PHASE_NAMES.len() {
            return None;
        }
        PHASE_NAMES
            .iter()
            .map(|name| object.get(*name)?.as_u64())
            .collect()
    };
    let phases = parse(&value["phases"])?;
    if phases.iter().try_fold(0u64, |sum, n| sum.checked_add(*n))? != observed {
        return None;
    }
    let unknown = value["unknown_identity"].as_u64()?;
    let unretained = value["unretained_generation_events"].as_u64()?;
    let rows = value["generations"].as_array()?;
    if rows.len() > 256 {
        return None;
    }
    let mut identities = std::collections::BTreeSet::new();
    let mut generation_totals = std::collections::BTreeMap::new();
    let mut counts = vec![0u64; PHASE_NAMES.len()];
    let mut table = String::new();
    for row in rows {
        let pid = row["pid"].as_u64()?;
        let generation = row["process_start_boottime_ns"].as_u64()?;
        if pid == 0
            || pid > u32::MAX as u64
            || generation == 0
            || !identities.insert((pid, generation))
        {
            return None;
        }
        let values = parse(&row["phases"])?;
        let total = values.iter().try_fold(0u64, |sum, n| sum.checked_add(*n))?;
        if total == 0 {
            return None;
        }
        generation_totals.insert((pid, generation), total);
        for (sum, n) in counts.iter_mut().zip(&values) {
            *sum = sum.checked_add(*n)?;
        }
        let labels = PHASE_NAMES
            .iter()
            .zip(values)
            .filter(|(_, n)| *n > 0)
            .map(|(name, n)| format!("{name}: {n}"))
            .collect::<Vec<_>>()
            .join(", ");
        table.push_str(&format!(
            "<tr><td>{pid}</td><td>{generation}</td><td>{total}</td><td>{labels}</td></tr>"
        ));
    }
    let retained = counts.iter().try_fold(0u64, |sum, n| sum.checked_add(*n))?;
    if retained.checked_add(unknown)?.checked_add(unretained)? != observed
        || counts
            .iter()
            .zip(&phases)
            .any(|(actual, total)| actual > total)
    {
        return None;
    }
    if let Some(processes) = processes {
        if processes["unknown_identity"].as_u64()? != unknown
            || processes["unretained_generation_events"].as_u64()? != unretained
        {
            return None;
        }
        let known = processes["generations"].as_array()?;
        let mut reconciled = std::collections::BTreeSet::new();
        if known.len() != rows.len()
            || known.iter().any(|row| {
                let Some(id) = row["pid"]
                    .as_u64()
                    .zip(row["process_start_boottime_ns"].as_u64())
                else {
                    return true;
                };
                !reconciled.insert(id)
                    || generation_totals.get(&id).copied() != row["events"].as_u64()
            })
        {
            return None;
        }
    } else {
        return None;
    }
    let totals = PHASE_NAMES
        .iter()
        .zip(phases)
        .map(|(name, n)| format!("{name}: {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "<details><summary>Primary phase and process accounting</summary><p>Retained observations only; primary-session phases are temporal context, not causal ownership. Delegated overlap and incomplete sessions remain uncertain. Unknown identity: {unknown}; events beyond generation limit: {unretained}.</p><p>{totals}</p><table><thead><tr><th>PID</th><th>Process start (boottime ns)</th><th>Events</th><th>Phase counts</th></tr></thead><tbody>{table}</tbody></table></details>"
    ))
}

fn render_process_generation_observations(
    value: &Value,
    observed: u64,
    outside: u64,
    known_turns: &std::collections::BTreeMap<(u64, u64), u64>,
) -> Option<String> {
    if value["schema_version"] != 1
        || value["status"] != "observed-partial"
        || value["causal_ownership"] != "unknown"
        || value["capture_and_ancestry"] != "unqualified"
    {
        return None;
    }
    let rows = value["generations"].as_array()?;
    if rows.len() > 256 {
        return None;
    }
    let unknown = value["unknown_identity"].as_u64()?;
    let unretained = value["unretained_generation_events"].as_u64()?;
    let ambiguous = value["root_identity_ambiguous"].as_bool()?;
    let unresolved = unknown.checked_add(unretained)?;
    let mut total = unresolved;
    let mut outside_total = 0u64;
    let mut roots = 0;
    let mut associations = 0usize;
    let mut identities = std::collections::BTreeSet::new();
    let mut turn_totals = std::collections::BTreeMap::<(u64, u64), u64>::new();
    let mut unclassified_total = 0u64;
    let mut html = String::new();
    for row in rows {
        let pid = row["pid"].as_u64()?;
        let generation = row["process_start_boottime_ns"].as_u64()?;
        let count = row["events"].as_u64()?;
        let outside_count = row["outside_observed_windows"].as_u64()?;
        let other = row["other_or_unretained"].as_u64()?;
        if pid == 0
            || pid > u32::MAX as u64
            || generation == 0
            || count == 0
            || !identities.insert((pid, generation))
        {
            return None;
        }
        let role = match row["role"].as_str()? {
            "capture-root-tick-match" if !ambiguous && unretained == 0 && unknown == 0 => {
                roots += 1;
                "capture root (tick match only)"
            }
            "unknown" => "unknown",
            _ => return None,
        };
        let turns = row["by_session_turn"].as_array()?;
        associations = associations.checked_add(turns.len())?;
        if associations > 1024 {
            return None;
        }
        let mut turn_seen = std::collections::BTreeSet::new();
        let mut sum = outside_count.checked_add(other)?;
        let mut labels = Vec::new();
        for turn in turns {
            let session = turn["session"].as_u64()?;
            let index = turn["turn"].as_u64()?;
            let events = turn["events"].as_u64()?;
            if events == 0
                || !known_turns.contains_key(&(session, index))
                || !turn_seen.insert((session, index))
            {
                return None;
            }
            let total = turn_totals.entry((session, index)).or_default();
            *total = total.checked_add(events)?;
            sum = sum.checked_add(events)?;
            labels.push(format!("{session}/{index}: {events}"));
        }
        if sum != count {
            return None;
        }
        total = total.checked_add(count)?;
        outside_total = outside_total.checked_add(outside_count)?;
        unclassified_total = unclassified_total.checked_add(other)?;
        html.push_str(&format!("<tr><td>{pid}</td><td>{generation}</td><td>{role}</td><td>{count}</td><td>{outside_count}</td><td>{other}</td><td>{}</td></tr>", labels.join(", ")));
    }
    if total != observed
        || outside_total > outside
        || outside - outside_total > unresolved
        || roots > 1
        || (!ambiguous && roots != 1)
        || turn_totals
            .iter()
            .any(|(turn, count)| *count > known_turns[turn])
    {
        return None;
    }
    let assigned_total = known_turns
        .values()
        .try_fold(0u64, |sum, n| sum.checked_add(*n))?;
    let retained_assigned = turn_totals
        .values()
        .try_fold(0u64, |sum, n| sum.checked_add(*n))?;
    if assigned_total.checked_sub(retained_assigned)?
        > unresolved.checked_add(unclassified_total)?
    {
        return None;
    }
    Some(format!(
        "<details><summary>Observed process generations</summary><p>Counts group captured events by PID and process birth generation. Turn matches are temporal, not causal. Root identity is only a PID and clock-tick match; same-tick reuse, incomplete lifecycle coverage, delegated-agent roles and event ownership remain unknown. Unknown identity: {unknown}; events beyond generation limit: {unretained}; ambiguous root: {ambiguous}. Other includes boundary, invalid, incomplete-session and association-limit events.</p><table><thead><tr><th>PID</th><th>Process start (boottime ns)</th><th>Observed role</th><th>Events</th><th>Outside turns</th><th>Other</th><th>Session/turn: events</th></tr></thead><tbody>{html}</tbody></table></details>"
    ))
}

fn render_streamed_apply_observation(value: &Value) -> String {
    fn checked(value: &Value) -> Option<String> {
        if !crate::measurements::supervisor_observation::valid_streamed_partition(value) {
            return None;
        }
        let quality = match value.get("marker_quality")?.as_str()? {
            "unqualified-live-attach" => "unqualified live attachment",
            "recorded-loss" => "recorded marker loss",
            "not-recorded" => "markers not recorded",
            _ => return None,
        };
        let observed = value.get("observed")?.as_u64()?;
        let hook_loss = match value.get("recorded_hook_loss").and_then(Value::as_bool) {
            Some(true) => "yes",
            Some(false) => "none reported; capture may still be incomplete",
            None => "unknown",
        };
        let assigned = value.get("assigned")?.as_array()?;
        let unmatched = value.get("unmatched")?.as_object()?;
        let mut rows = String::new();
        for item in assigned {
            let turn = item.get("turn")?.as_u64()?;
            let hook = item.get("hook")?.as_u64()?;
            let count = item.get("count")?.as_u64()?;
            rows.push_str(&format!(
                "<tr><td>{turn}</td><td>{hook}</td><td>{count}</td></tr>"
            ));
        }
        let mut unassigned = 0u64;
        for count in unmatched.values() {
            unassigned = unassigned.checked_add(count.as_u64()?)?;
        }
        let operations = if let Some(items) = value.get("operations") {
            let mut rows = String::new();
            for item in items.as_array()? {
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    item["turn"].as_u64()?,
                    escape(item["semantic_operation"].as_str().unwrap_or("unavailable")),
                    item["ordinal"].as_u64()?,
                    item["snapshot_sequence"].as_u64()?,
                    item["hook"].as_u64()?,
                    item["count"].as_u64()?
                ));
            }
            format!(
                "<h5>Observed replay apply operations</h5><p>These are snapshot-apply observations associated with the listed semantic operation, not observations of the original agent tool or proof of causal ownership.</p><table><thead><tr><th>Turn</th><th>Semantic operation</th><th>Replay ordinal</th><th>Snapshot sequence</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        } else {
            String::new()
        };
        let receipt = match value
            .get("apply_receipt")
            .and_then(|value| value["status"].as_str())
        {
            Some("no-observed-operations")
            | Some("observed-operations-matched-unverified")
            | Some("observed-operations-unmatched-unverified") => {
                let receipt = &value["apply_receipt"];
                format!(
                    "<p>Previously recorded, unverified apply receipt comparison (the receipt is not revalidated when this report is generated): matched {} of {} operations with observed hooks; {} completed receipt operations with known ordinals had no matched observed hooks; {} completed receipt operations had unknown ordinals and could not be compared. This is not proof of completeness or causality.</p>",
                    receipt["matching_operations"].as_u64()?,
                    receipt["observed_operations"].as_u64()?,
                    receipt["receipt_without_observed_hooks"].as_u64()?,
                    receipt["receipt_completed_without_ordinal"].as_u64()?
                )
            }
            _ => "<p>Apply receipt consistency: unavailable.</p>".into(),
        };
        let child = match value.get("direct_child_temporal") {
            None => String::new(),
            Some(child) if child["status"] == "unavailable" => {
                "<p>Direct-child temporal observations are unavailable.</p>".into()
            }
            Some(child) if child["status"] == "partial" => {
                let mut child_rows = String::new();
                for item in child["assigned"].as_array()? {
                    let (turn, hook, count) = (
                        item["turn"].as_u64()?,
                        item["hook"].as_u64()?,
                        item["count"].as_u64()?,
                    );
                    child_rows.push_str(&format!(
                        "<tr><td>{turn}</td><td>{hook}</td><td>{count}</td></tr>"
                    ));
                }
                format!(
                    "<h5>Direct-child temporal observations</h5><p>Observed direct children born during an apply interval. This is not a launch or causal-ownership witness, and coverage is incomplete.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{child_rows}</tbody></table>"
                )
            }
            Some(_) => return None,
        };
        let replay_child = match value.get("preexec_launch") {
            None => String::new(),
            Some(child) if child["status"] == "unavailable" => {
                "<p>Replay child-origin observations are unavailable.</p>".into()
            }
            Some(child) if child["status"] == "partial" => {
                let mut child_rows = String::new();
                for item in child["assigned"].as_array()? {
                    let (turn, hook, count) = (
                        item["turn"].as_u64()?,
                        item["hook"].as_u64()?,
                        item["count"].as_u64()?,
                    );
                    child_rows.push_str(&format!(
                        "<tr><td>{turn}</td><td>{hook}</td><td>{count}</td></tr>"
                    ));
                }
                format!(
                    "<h5>Correlated child-origin observations</h5><p>A child-origin marker and collector-local fork are correlated with an apply and parent receipt. The receipt's namespace PID and start ticks are not reconciled with that child generation, so launch identity is unverified. These observations do not establish the original agent tool, successful exec, causality or complete coverage.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{child_rows}</tbody></table>"
                )
            }
            Some(_) => return None,
        };
        let descendants = match value.get("replay_descendants") {
            None => String::new(),
            Some(child) if child["status"] == "unavailable" => {
                "<p>Replay descendant observations are unavailable.</p>".into()
            }
            Some(child) if child["status"] == "partial" => {
                let mut rows = String::new();
                for item in child["assigned"].as_array()? {
                    let (turn, hook, count) = (
                        item["turn"].as_u64()?,
                        item["hook"].as_u64()?,
                        item["count"].as_u64()?,
                    );
                    rows.push_str(&format!(
                        "<tr><td>{turn}</td><td>{hook}</td><td>{count}</td></tr>"
                    ));
                }
                format!(
                    "<h5>Correlated descendant observations</h5><p>Hooks in observed descendants of a child correlated to an apply. The root child's launch identity is unverified; process ancestry does not prove original agent-tool execution or causal ownership, and coverage is incomplete.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>"
                )
            }
            Some(_) => return None,
        };
        let qualified = match value.get("acknowledged_replay_child") {
            None => String::new(),
            Some(child) if child["status"] == "unavailable" => {
                "<p>Generation-matched replay child observations are unavailable.</p>".into()
            }
            Some(child) if child["status"] == "partial" => {
                let mut rows = String::new();
                for item in child["assigned"].as_array()? {
                    rows.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                        item["turn"].as_u64()?,
                        item["hook"].as_u64()?,
                        item["count"].as_u64()?
                    ));
                }
                format!(
                    "<h5>Acknowledged replay child observations</h5><p>The collector-local child matches a pidfd-backed acknowledged snapshot-apply launch by nonce, fork order, and start tick. These are observations during replay apply, not original agent-tool execution, proof of successful exec, causal ownership, or complete coverage. Counts overlap other views.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>"
                )
            }
            Some(_) => return None,
        };
        let qualified_descendants = match value.get("acknowledged_replay_descendants") {
            None => String::new(),
            Some(child) if child["status"] == "unavailable" => {
                "<p>Acknowledged replay descendant observations are unavailable.</p>".into()
            }
            Some(child) if child["status"] == "partial" => {
                let mut rows = String::new();
                for item in child["assigned"].as_array()? {
                    rows.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                        item["turn"].as_u64()?,
                        item["hook"].as_u64()?,
                        item["count"].as_u64()?
                    ));
                }
                format!(
                    "<h5>Acknowledged replay descendant observations</h5><p>Observed descendants of a nonce-matched snapshot-apply child, after the child witness. These are replay apply observations, not original agent-tool execution, causal ownership, or complete coverage. Counts overlap other views.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>"
                )
            }
            Some(_) => return None,
        };
        Some(format!(
            "<h4>Replay apply interval observations</h4><p>Observed: {observed}; unmatched: {unassigned}; marker quality: {quality}; recorded hook loss: {hook_loss}. Matches are temporal observations, not causal ownership; coverage is incomplete. Child and descendant diagnostic views can overlap each other and the primary assigned or unmatched counts; do not add them.</p><table><thead><tr><th>Turn</th><th>Hook ID</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table>{operations}{receipt}{child}{replay_child}{descendants}{qualified}{qualified_descendants}"
        ))
    }
    checked(value).unwrap_or_else(|| {
        "<p>Replay apply interval observations unavailable or invalid.</p>".into()
    })
}

#[cfg(test)]
#[test]
fn incomplete_sessions_never_render_unique_session_claims() {
    let mut document = serde_json::json!({"schema_version":1,"collector":"landlock",
        "status":"temporal-observation","incomplete_sessions":true,
        "observed":1,"outside_observed_windows":0,"boundary":0,"overlapping_windows":0,
        "invalid_clock_or_interval":0,"incomplete_session_uncertain":1,"by_session_turn":[]});
    let html = session_temporal_summary(&document, "landlock").unwrap();
    assert!(html.contains("incomplete-session uncertainty: 1"));
    document["incomplete_session_uncertain"] = 0.into();
    document["by_session_turn"] = serde_json::json!([{"session":1,"turn":1,"events":1}]);
    assert!(session_temporal_summary(&document, "landlock").is_none());
    document
        .as_object_mut()
        .unwrap()
        .remove("incomplete_session_uncertain");
    assert!(session_temporal_summary(&document, "landlock").is_none());
}

fn render_callback_candidates(value: &Value) -> Option<String> {
    if value["schema_version"] != 1
        || value["status"] != "candidate-temporal-observation"
        || value["delegation_coverage"] != "unknown"
    {
        return None;
    }
    let quality = |name: &str| {
        value[name]
            .as_str()
            .filter(|v| matches!(*v, "observed" | "partial" | "unavailable"))
    };
    let primary = quality("primary_quality")?;
    let delegated = quality("delegated_quality")?;
    let observed = value["observed"].as_u64()?;
    let outside = value["outside_observed_windows"].as_u64()?;
    let boundary = value["boundary"].as_u64()?;
    let overlap = value["overlapping_windows"].as_u64()?;
    let invalid = value["invalid_clock_or_interval"].as_u64()?;
    let active_turn = value["incomplete_turn"].as_u64()?;
    let mut total = outside
        .checked_add(boundary)?
        .checked_add(overlap)?
        .checked_add(invalid)?
        .checked_add(active_turn)?;
    let candidates = value["candidates"].as_array()?;
    if candidates.len() > 4096 {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut rows = String::new();
    for candidate in candidates {
        let session = candidate["session"].as_u64()?;
        let turn = candidate["turn"].as_u64()?;
        let operation = candidate["operation"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)?;
        let events = candidate["events"].as_u64()?;
        if session == 0 || turn == 0 || events == 0 || !seen.insert((session, turn, operation)) {
            return None;
        }
        total = total.checked_add(events)?;
        rows.push_str(&format!(
            "<tr><td>{session}</td><td>{turn}</td><td>{}</td><td>{events}</td></tr>",
            escape(operation)
        ));
    }
    if total != observed {
        return None;
    }
    Some(format!(
        "<details><summary>Observed callback candidates (not causal)</summary><p>Callback overlap is not causal ownership; delegation coverage is unknown. Primary callbacks: {primary}; delegated callbacks: {delegated}. Unobserved delegated work can change these candidates.</p><p>Intervals: {observed}; outside observed callbacks: {outside}; crossing a boundary: {boundary}; overlapping callbacks: {overlap}; incomplete turn: {active_turn}; invalid clock or interval: {invalid}.</p><table><thead><tr><th>Session</th><th>Turn</th><th>Operation</th><th>Intervals</th></tr></thead><tbody>{rows}</tbody></table></details>"
    ))
}

#[cfg(test)]
#[test]
fn callback_candidates_render_uncertainty_and_reject_invalid_partition() {
    let mut value = serde_json::json!({"schema_version":1,"status":"candidate-temporal-observation",
        "delegation_coverage":"unknown","primary_quality":"partial","delegated_quality":"unavailable",
        "observed":3,"outside_observed_windows":1,"boundary":0,"overlapping_windows":1,"invalid_clock_or_interval":0,"incomplete_turn":0,
        "candidates":[{"session":1,"turn":1,"operation":"<tool>","events":1}]});
    let html = render_callback_candidates(&value).unwrap();
    assert!(html.contains("not causal"));
    assert!(html.contains("delegation coverage is unknown"));
    assert!(html.contains("&lt;tool&gt;"));
    value["observed"] = 4.into();
    assert!(render_callback_candidates(&value).is_none());
}

fn session_temporal_quality(quality: Option<&Value>, collector: &str) -> String {
    let Some(quality) = quality.and_then(Value::as_object) else {
        return "<p>Capture quality: unknown.</p>".into();
    };
    let bool_label = |key| match quality.get(key).and_then(Value::as_bool) {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let mut result = format!(
        "<p>Capture quality: live attach {}; admission before execution {}; reader drained {}.",
        bool_label("live_attach"),
        bool_label("admission_precedes_execution"),
        bool_label("reader_drained")
    );
    if let Some(loss) = quality.get("recorded_hook_loss").and_then(Value::as_bool) {
        result.push_str(if loss {
            " Recorded hook loss: yes."
        } else {
            " Recorded hook loss: none reported; capture may still be incomplete."
        });
    }
    if collector == "apparmor" {
        let losses = quality
            .get("transport_losses")
            .and_then(Value::as_array)
            .filter(|values| values.len() == 5)
            .and_then(|values| values.iter().map(Value::as_u64).collect::<Option<Vec<_>>>());
        match losses {
            Some(values) => result.push_str(&format!(
                " Transport loss counters: {}.",
                values
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            None => result.push_str(" Transport loss counters: unknown."),
        }
        let lifecycle = quality
            .get("lifecycle_consistency")
            .and_then(Value::as_str)
            .filter(|value| {
                matches!(
                    *value,
                    "unavailable-legacy"
                        | "unavailable-live-attach"
                        | "no-contradiction-observed"
                        | "contradictory-observations"
                        | "unavailable-order-ambiguity"
                        | "unavailable-identity-bound"
                )
            })
            .unwrap_or("unknown");
        result.push_str(&format!(" Lifecycle consistency: {lifecycle}."));
    } else {
        for (key, label) in [
            ("ring_buffer_drops", "ring buffer drops"),
            ("correlation_overflows", "correlation overflows"),
            ("unmatched_entries", "unmatched entries"),
            ("lifecycle_gaps", "lifecycle gaps"),
            ("reader_truncations", "reader truncations"),
        ] {
            let value = quality
                .get(key)
                .and_then(Value::as_u64)
                .map_or_else(|| "unknown".into(), |value| value.to_string());
            result.push_str(&format!(" {label}: {value}."));
        }
        let lifecycle = quality
            .get("lifecycle_reconciliation")
            .and_then(Value::as_str)
            .filter(|value| {
                matches!(
                    *value,
                    "no-contradiction-observed"
                        | "unqualified-live-attach"
                        | "unavailable-identity-limit"
                        | "unavailable-recorded-loss"
                )
            })
            .unwrap_or("unknown");
        result.push_str(&format!(" Lifecycle reconciliation: {lifecycle}."));
    }
    result.push_str("</p>");
    result
}

fn render_landlock_event_attribution(
    collector: Option<&Value>,
    document: Option<&Value>,
    collector_name: &str,
    raw_verified: bool,
) -> String {
    let (Some(collector), Some(document)) = (collector, document) else {
        return String::new();
    };
    let (Some(assigned), Some(unassigned)) = (
        collector["events"].as_array(),
        collector["unattributed_events"].as_array(),
    ) else {
        return "<p>Landlock event-level turn evidence is unavailable: the assigned or unassigned event array is missing or malformed.</p>".into();
    };
    if collector["source_evidence"]["events_observed"].as_u64()
        != assigned
            .len()
            .checked_add(unassigned.len())
            .map(|n| n as u64)
    {
        return "<p>Landlock event-level turn evidence is unavailable: the event partition does not match the recorded count.</p>".into();
    }
    let phase_enriched = match landlock_turn_scope(document, collector_name) {
        Some(LandlockTurnScope::Raw) => false,
        Some(LandlockTurnScope::Legacy) => true,
        _ => return "<p>Landlock event-level turn scope is unknown; recorded event evidence is retained in the agent turn report and is not labeled as raw-turn attribution.</p>".into(),
    };
    let Some(turns) = document[if phase_enriched {
        "phase_enriched_turns"
    } else {
        "turns"
    }]
    .as_array() else {
        return "<p>Landlock event-level turn evidence is unavailable: the recorded turn windows are missing.</p>".into();
    };
    let mut previous_end = 0;
    let valid_windows = turns.iter().enumerate().all(|(index, turn)| {
        let valid = turn["index"].as_u64() == Some(index as u64 + 1)
            && turn["start_ns"]
                .as_u64()
                .zip(turn["end_ns"].as_u64())
                .is_some_and(|(start, end)| start > 0 && start >= previous_end && end > start);
        previous_end = turn["end_ns"].as_u64().unwrap_or(0);
        valid
    });
    if !valid_windows
        || document["total_turns"].as_u64() != Some(turns.len() as u64)
        || document["clock_domain"].as_str().is_none_or(str::is_empty)
        || document["clock_domain"] != collector["source_evidence"]["clock_domain"]
    {
        return "<p>Landlock event-level turn evidence is unavailable: the recorded windows or clock domain are invalid.</p>".into();
    }
    let intervals = turns
        .iter()
        .map(|turn| {
            (
                turn["index"].as_u64().unwrap(),
                turn["start_ns"].as_u64().unwrap(),
                turn["end_ns"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let mut ids = std::collections::BTreeSet::new();
    let valid = assigned.iter().all(|event| {
        event["id"]
            .as_u64()
            .is_some_and(|id| id > 0 && ids.insert(id))
            && event["turn"].as_u64().is_some_and(|turn| turn > 0)
            && event["start_ns"]
                .as_u64()
                .zip(event["end_ns"].as_u64())
                .is_some_and(|(start, end)| {
                    end > start
                        && intervals.iter().any(|(turn, a, b)| {
                            Some(*turn) == event["turn"].as_u64() && start >= *a && end <= *b
                        })
                })
    }) && unassigned.iter().all(|event| {
        event["id"]
            .as_u64()
            .is_some_and(|id| id > 0 && ids.insert(id))
            && event["turn"].is_null()
            && event["start_ns"]
                .as_u64()
                .zip(event["end_ns"].as_u64())
                .is_some_and(|(start, end)| {
                    let adjacent = intervals
                        .iter()
                        .filter(|(_, a, b)| start < *b && end > *a)
                        .map(|(turn, _, _)| *turn)
                        .collect::<Vec<_>>();
                    end > start
                        && !intervals.iter().any(|(_, a, b)| start >= *a && end <= *b)
                        && event["adjacent_turns"].as_array().is_some_and(|actual| {
                            actual
                                .iter()
                                .map(Value::as_u64)
                                .eq(adjacent.iter().copied().map(Some))
                        })
                        && matches!(
                            (event["reason"].as_str(), adjacent.len()),
                            (Some("crosses-turn-boundary"), 1..)
                                | (Some("outside-completed-turn"), 0..=1)
                        )
                })
    });
    if !valid {
        return "<p>Landlock event-level turn evidence is unavailable: event IDs or attribution fields are invalid or duplicated.</p>".into();
    }
    let mut html = format!(
        "<details><summary>Landlock event-level turn evidence</summary><p>These are the recorded {} time-window associations, not proof of causal ownership. Events outside a completed turn or crossing a boundary remain unassigned. {} Missing collector events and unsupported hooks are not inferred.</p><div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>Turn window</th><th>Attribution</th><th>Adjacent turns</th><th>Dispatcher</th><th>Start (ns)</th><th>End (ns)</th><th>Captured attributes</th></tr></thead><tbody>",
        if phase_enriched {
            "phase-enriched"
        } else {
            "raw lifecycle"
        },
        if raw_verified {
            "These rows were reconciled against the retained raw capture and independent clock witnesses."
        } else {
            "The recorded clock domain and intervals are checked for consistency, not independently revalidated against the raw capture."
        }
    );
    for (event, attribution) in assigned
        .iter()
        .map(|event| (event, "whole-interval-time-window"))
        .chain(unassigned.iter().map(|event| {
            (
                event,
                if event["reason"] == "outside-completed-turn"
                    && event["adjacent_turns"]
                        .as_array()
                        .is_some_and(|turns| turns.len() == 1)
                {
                    "crosses-turn-boundary (legacy receipt)"
                } else {
                    event["reason"].as_str().unwrap_or("unavailable")
                },
            )
        }))
    {
        if landlock_unqualified_sigio(event) {
            continue;
        }
        let mut display_event = event.clone();
        crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(
            &mut display_event,
        );
        let event = &display_event;
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>",
            report_u64(&event["id"]), report_u64(&event["turn"]), escape(attribution),
            escape(&report_json(event.get("adjacent_turns"))), escape(&apparmor_value(event.get("name"))),
            report_u64(&event["start_ns"]), report_u64(&event["end_ns"]),
            escape(&report_json(event.get("fields")))
        ));
    }
    html.push_str("</tbody></table></div></details>");
    html
}

#[derive(Default)]
struct LandlockTurnSummary {
    turn: u64,
    operations: Vec<String>,
    proxy_links: usize,
    native_replay_links: usize,
    event_count: usize,
    elements: BTreeMap<String, usize>,
    apparmor_events: Option<usize>,
    apparmor_audit_attempts: Option<u64>,
    apparmor_rules: BTreeMap<String, usize>,
}

type PagedTurnSummary = BTreeMap<u64, (usize, BTreeMap<String, usize>)>;

fn landlock_unqualified_sigio(event: &Value) -> bool {
    event["dispatcher"] == "file_send_sigiotask"
        || event["name"] == "file_send_sigiotask"
        || event["usage"]["dispatcher"] == "file_send_sigiotask"
}

pub(super) fn render_supervisor_observations(document: Option<&Value>) -> String {
    let Some(document) = document else {
        return String::new();
    };
    let mut html = String::from(
        "<details><summary>Replay supervisor observations</summary><p>Partial observations from the live-attached replay supervisor and observed descendants. Individual same-task intervals can be matched to snapshot application; streamed hook totals cover the captured observation interval, not just snapshot application. Attempt correspondence is unverified; any turn matches use observed replay correspondence and are not causal attribution. They do not cover the agent's tool execution or all descendant tasks. Unmatched observations remain counted below; absent evidence is not zero.</p>",
    );
    if let Some(status) = document["settlement_status"].as_str() {
        html.push_str(&format!(
            "<p>Supervisor settlement: {}.</p>",
            escape(status)
        ));
    }
    if let Some(collectors) = document.get("collectors").and_then(Value::as_object) {
        for (name, collector) in collectors {
            html.push_str(&format!("<h4>{}</h4>", escape(name)));
            if collector["status"] != "partial" {
                html.push_str(&format!(
                    "<p>Unavailable: {}.</p>",
                    escape(
                        collector["reason"]
                            .as_str()
                            .unwrap_or("observation unavailable")
                    )
                ));
                continue;
            }
            html.push_str(&format!(
                "<p>Observed: {}. Capture quality: {}.</p>",
                collector["observed"].as_u64().unwrap_or(0),
                escape(collector["quality"].as_str().unwrap_or("unavailable"))
            ));
            if let Some(quality) = collector["hook_quality"].as_str() {
                html.push_str(&format!("<p>Hook quality: {}.</p>", escape(quality)));
            }
            if let Some(rows) = collector["hook_totals"].as_array() {
                html.push_str(
                    "<table><thead><tr><th>Hook ID</th><th>Observed</th></tr></thead><tbody>",
                );
                for row in rows {
                    html.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td></tr>",
                        row["hook_id"].as_u64().unwrap_or(0),
                        row["count"].as_u64().unwrap_or(0)
                    ));
                }
                html.push_str("</tbody></table>");
            }
            html.push_str("<table><thead><tr><th>Turn</th><th>Hook ID</th><th>Observed</th></tr></thead><tbody>");
            for row in collector["assigned"].as_array().into_iter().flatten() {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    row["turn"].as_u64().unwrap_or(0),
                    row["hook_id"].as_u64().unwrap_or(0),
                    row["count"].as_u64().unwrap_or(0)
                ));
            }
            html.push_str("</tbody></table><p>Unmatched observations:</p><ul>");
            if let Some(reasons) = collector["unmatched"].as_object() {
                for (reason, count) in reasons {
                    html.push_str(&format!(
                        "<li>{}: {}</li>",
                        escape(reason),
                        count.as_u64().unwrap_or(0)
                    ));
                }
            }
            html.push_str("</ul>");
        }
    } else {
        html.push_str(&format!(
            "<p>Unavailable: {}.</p>",
            escape(
                document["reason"]
                    .as_str()
                    .unwrap_or("observation unavailable")
            )
        ));
    }
    html.push_str("</details>");
    html
}

#[cfg(test)]
pub(super) fn test_native_replay_turn_html(documents: &BTreeMap<String, Value>) -> String {
    render_landlock_turn_section(
        None,
        None,
        None,
        documents.get("operation-events"),
        None,
        None,
    )
}

fn apparmor_complete_audit_turns(
    document: &Value,
    accounting: &Value,
) -> Option<BTreeMap<u64, u64>> {
    if document["clock_verified"] != true || accounting["context_available"] != true {
        return None;
    }
    let turns = accounting["raw_audit_turns"].as_object()?;
    let known_turns = document["phase_windows"]["agent_turns"]["turns"].as_array()?;
    let known_turns = known_turns
        .iter()
        .map(|entry| entry["index"].as_u64())
        .collect::<Option<std::collections::BTreeSet<_>>>()?;
    let mut result = known_turns
        .iter()
        .map(|turn| (*turn, 0))
        .collect::<BTreeMap<_, _>>();
    let mut total = 0u64;
    for (key, value) in turns {
        let turn = key.parse::<u64>().ok().filter(|turn| *turn > 0)?;
        if key != &turn.to_string() {
            return None;
        }
        if !known_turns.contains(&turn) {
            return None;
        }
        let count = value.as_u64()?;
        total = total.checked_add(count)?;
        result.insert(turn, count);
    }
    (document["manifest"]["audit_attribution"]["inside"].as_u64() == Some(total)).then_some(result)
}

fn render_landlock_turn_section(
    events: Option<&Vec<serde_json::Value>>,
    apparmor_events: Option<&Vec<serde_json::Value>>,
    apparmor_observations: Option<&Vec<serde_json::Value>>,
    operation_document: Option<&serde_json::Value>,
    paged_turn_summary: Option<PagedTurnSummary>,
    complete_audit_turns: Option<&BTreeMap<u64, u64>>,
) -> String {
    let per_turn = landlock_turn_summaries(
        events,
        apparmor_events,
        apparmor_observations,
        operation_document,
    );
    let has_events = paged_turn_summary.is_some() || events.is_some();
    let mut by_turn = per_turn
        .into_iter()
        .map(|summary| (summary.turn, summary))
        .collect::<BTreeMap<_, _>>();
    if let Some(paged) = paged_turn_summary {
        for (turn, (event_count, elements)) in paged {
            let summary = by_turn.entry(turn).or_insert_with(|| LandlockTurnSummary {
                turn,
                ..Default::default()
            });
            summary.event_count = event_count;
            summary.elements = elements;
        }
    }
    for turn in apparmor_observations
        .into_iter()
        .flatten()
        .filter_map(|observation| observation["turn"].as_u64())
    {
        by_turn.entry(turn).or_insert_with(|| LandlockTurnSummary {
            turn,
            ..Default::default()
        });
    }
    if let Some(counts) = complete_audit_turns {
        for &turn in counts.keys() {
            by_turn.entry(turn).or_insert_with(|| LandlockTurnSummary {
                turn,
                ..Default::default()
            });
        }
        for summary in by_turn.values_mut() {
            summary.apparmor_audit_attempts = counts.get(&summary.turn).copied();
        }
    }
    let per_turn = by_turn.into_values().collect::<Vec<_>>();
    if per_turn.is_empty() {
        return "<p>Per-turn semantic and interface attribution is unavailable: this run did not retain completed turn operation or attributed event evidence.</p>".into();
    }
    let mut html = String::from(
        "<h3>Per-turn semantic operations and Landlock-restrictable elements</h3><p>Semantic operations are adapter-declared categories, structurally checked against retained turn boundaries but not independently authenticated; Landlock elements and AppArmor events are independently observed. Audit attempts include the captured process tree and are counted in the completed turn containing the entire observation. The association does not establish intent, causation, policy enforcement, syscall success, or complete tool coverage.</p>",
    );
    if let Some(document) = operation_document {
        let assigned = document["assigned_proxy_observations"]
            .as_array()
            .map(Vec::len);
        let unassigned = document["unassigned_proxy_observations"]
            .as_array()
            .map(Vec::len);
        if let (Some(assigned), Some(unassigned)) = (assigned, unassigned) {
            html.push_str(&format!("<p>Provider cassette call identity links: {assigned} linked to adapter tool-result turns, {unassigned} unassigned. Link references are structurally checked, but the original identity match cannot be reauthenticated from retained evidence. A matching identity does not establish replay-time provider delivery or causation; native replay may supply the tool result independently.</p>"));
        }
        if let Some(identity) = document.get("native_replay_observation") {
            let assigned = identity["assigned"].as_array().map_or(0, Vec::len);
            let unassigned = identity["unassigned_count"].as_u64().unwrap_or(0);
            html.push_str(&format!("<p>Native replay call identity correspondences: {assigned} linked to adapter operations, {unassigned} unassigned. References are structurally checked, but the original keyed match cannot be reauthenticated after the key and raw identity are discarded. Correspondence is not causal attribution; it does not prove a collector event belongs to a call or turn, nor establish replay completeness.</p>"));
        }
    }
    if complete_audit_turns.is_some() {
        html.push_str("<p>AppArmor audit counts use all retained audit records in the complete captured-event pages and validated raw turn windows; capture and shutdown completeness remain unproven. Rule candidates and sampled audit details remain sample-only. Temporal membership is not causal ownership.</p>");
    } else {
        html.push_str("<p>Complete captured AppArmor audit counts are unavailable; any audit-attempt counts shown are recorded scalar observations, and audit details and rule candidates remain sample-only.</p>");
    }
    html.push_str("<div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>Turn</th><th>Semantic operations</th><th>Provider cassette identity links</th><th>Native replay identity correspondences</th><th>Landlock events</th><th>Landlock-restrictable elements</th><th>AppArmor audit attempts (time window)</th><th>AppArmor sampled audit events</th><th>AppArmor sampled rule candidates</th></tr></thead><tbody>");
    for summary in per_turn {
        let operations = if summary.operations.is_empty() {
            "Unavailable".into()
        } else {
            summary
                .operations
                .iter()
                .map(|operation| format!("<code>{}</code>", escape(operation)))
                .collect::<Vec<_>>()
                .join(" &rarr; ")
        };
        let elements = if !has_events {
            "Unavailable".into()
        } else if summary.elements.is_empty() {
            "None observed".into()
        } else {
            summary
                .elements
                .iter()
                .map(|(element, count)| format!("<code>{}</code> ({count})", escape(element)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let rules = if summary.apparmor_rules.is_empty() {
            "Unavailable".into()
        } else {
            summary
                .apparmor_rules
                .iter()
                .map(|(rule, count)| format!("<code>{}</code> ({count})", escape(rule)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        html.push_str(&format!(
            "<tr><td>{}</td><td>{operations}</td><td>{}</td><td>{}</td><td>{}</td><td>{elements}</td><td>{}</td><td>{}</td><td>{rules}</td></tr>",
            summary.turn, if operation_document.and_then(|doc| doc["assigned_proxy_observations"].as_array()).is_some() { summary.proxy_links.to_string() } else { "Unavailable".into() },
            if operation_document.and_then(|doc| doc["native_replay_observation"]["assigned"].as_array()).is_some() { summary.native_replay_links.to_string() } else { "Unavailable".into() },
            if has_events { summary.event_count.to_string() } else { "Unavailable".into() },
            summary.apparmor_audit_attempts.map_or_else(|| "Unavailable".into(), |count| count.to_string()),
            summary.apparmor_events.map_or_else(|| "Unavailable".into(), |count| count.to_string())
        ));
    }
    html.push_str("</tbody></table></div>");
    html
}

fn landlock_paged_turn_summaries(
    directory: &Path,
    manifest: &Value,
    windows: &AppArmorPhaseWindows,
) -> Result<PagedTurnSummary, Error> {
    let mut summaries = BTreeMap::<u64, (usize, BTreeMap<String, usize>)>::new();
    crate::collectors::adapters::landlock::implementation::visit_pages(
        directory,
        manifest,
        |entries| {
            for entry in entries
                .iter()
                .filter(|entry| entry["partition"] == "assigned")
            {
                let event = &entry["event"];
                if landlock_unqualified_sigio(event) {
                    continue;
                }
                let turn = event["turn"]
                    .as_u64()
                    .ok_or("paged Landlock event turn missing")?;
                // Compare only the identical raw windows used for AppArmor.
                if landlock_event_context(windows, event).and_then(|context| context.turn)
                    != Some(turn)
                {
                    continue;
                }

                let summary = summaries.entry(turn).or_default();
                summary.0 += 1;
                for element in event["fields"]["interfaces"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    *summary.1.entry(element.to_owned()).or_default() += 1;
                }
            }
            Ok(())
        },
    )
    .map_err(Error::Input)?;
    Ok(summaries)
}

fn landlock_inline_turn_summaries(
    events: &[Value],
    windows: &AppArmorPhaseWindows,
) -> PagedTurnSummary {
    let mut summaries = PagedTurnSummary::new();
    for event in events {
        if landlock_unqualified_sigio(event) {
            continue;
        }
        let Some(turn) = event["turn"].as_u64() else {
            continue;
        };
        if landlock_event_context(windows, event).and_then(|context| context.turn) != Some(turn) {
            continue;
        }
        let summary = summaries.entry(turn).or_default();
        summary.0 += 1;
        for element in event["fields"]["interfaces"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            *summary.1.entry(element.to_owned()).or_default() += 1;
        }
    }
    summaries
}

fn landlock_turn_summaries(
    events: Option<&Vec<serde_json::Value>>,
    apparmor_events: Option<&Vec<serde_json::Value>>,
    apparmor_observations: Option<&Vec<serde_json::Value>>,
    operation_document: Option<&serde_json::Value>,
) -> Vec<LandlockTurnSummary> {
    let mut summaries = BTreeMap::<u64, LandlockTurnSummary>::new();
    if matches!(
        operation_document
            .and_then(|document| document.get("status"))
            .and_then(serde_json::Value::as_str),
        Some("observed" | "partial")
    ) {
        for operation in operation_document
            .and_then(|document| document.get("semantic_operations"))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(turn), Some(kind)) = (
                operation.get("turn").and_then(serde_json::Value::as_u64),
                operation.get("kind").and_then(serde_json::Value::as_str),
            ) else {
                continue;
            };
            let summary = summaries
                .entry(turn)
                .or_insert_with(|| LandlockTurnSummary {
                    turn,
                    ..Default::default()
                });
            summary.operations.push(kind.to_owned());
        }
        for observation in operation_document
            .and_then(|document| document["assigned_proxy_observations"].as_array())
            .into_iter()
            .flatten()
        {
            if let Some(turn) = observation["turn"].as_u64() {
                summaries
                    .entry(turn)
                    .or_insert_with(|| LandlockTurnSummary {
                        turn,
                        ..Default::default()
                    })
                    .proxy_links += 1;
            }
        }
        for assignment in operation_document
            .and_then(|document| document["native_replay_observation"]["assigned"].as_array())
            .into_iter()
            .flatten()
        {
            if let Some(turn) = assignment["turn"].as_u64() {
                summaries
                    .entry(turn)
                    .or_insert_with(|| LandlockTurnSummary {
                        turn,
                        ..Default::default()
                    })
                    .native_replay_links += 1;
            }
        }
    }
    for event in events.into_iter().flatten() {
        if landlock_unqualified_sigio(event) {
            continue;
        }
        let Some(turn) = event.get("turn").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let summary = summaries
            .entry(turn)
            .or_insert_with(|| LandlockTurnSummary {
                turn,
                ..Default::default()
            });
        summary.event_count += 1;
        for element in event
            .get("fields")
            .and_then(|fields| fields.get("interfaces"))
            .or_else(|| event.get("interfaces"))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
        {
            *summary.elements.entry(element.to_owned()).or_default() += 1;
        }
    }
    if let Some(events) = apparmor_events {
        for event in events {
            let Some(turn) = event.get("turn").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let summary = summaries
                .entry(turn)
                .or_insert_with(|| LandlockTurnSummary {
                    turn,
                    ..Default::default()
                });
            *summary.apparmor_events.get_or_insert(0) += 1;
            if let Some(rule) =
                apparmor_field(event, "rule_candidate").filter(|value| !value.is_null())
            {
                *summary
                    .apparmor_rules
                    .entry(apparmor_value(Some(rule)))
                    .or_default() += 1;
            }
        }
    }
    for observation in apparmor_observations.into_iter().flatten() {
        if observation["metric"] != "apparmor.audit_attempts" {
            continue;
        }
        let (Some(turn), Some(value)) =
            (observation["turn"].as_u64(), observation["value"].as_f64())
        else {
            continue;
        };
        if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > u64::MAX as f64 {
            continue;
        }
        summaries
            .entry(turn)
            .or_insert_with(|| LandlockTurnSummary {
                turn,
                ..Default::default()
            })
            .apparmor_audit_attempts = Some(value as u64);
    }
    summaries.into_values().collect()
}

fn apparmor_field<'a>(event: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    event
        .get("fields")
        .and_then(|fields| fields.get(name))
        .or_else(|| event.get(name))
}

fn apparmor_value(value: Option<&serde_json::Value>) -> String {
    value
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| report_json(value))
}

fn render_apparmor_section(
    document: Option<&serde_json::Value>,
    typed: Option<&serde_json::Value>,
    events: Option<&Vec<serde_json::Value>>,
) -> String {
    if document.is_none() && typed.is_none() {
        return String::new();
    }
    let mut html = String::from(
        "<h3>AppArmor observations</h3><p>Shutdown completeness is unproven. Counts describe retained records only; zero does not establish absence of activity. Rule candidates are diagnostic suggestions, not installed policy or enforcement verdicts.</p>",
    );
    let status = document
        .and_then(|value| value["status"].as_str())
        .or_else(|| typed.and_then(|value| value["status"].as_str()))
        .unwrap_or("Unavailable");
    let captured = document
        .and_then(|value| value.get("captured_hook_events"))
        .and_then(report_count);
    let rules = document.and_then(|value| value["candidate_rules"].as_array());
    html.push_str(&format!(
        "<p><strong>Status:</strong> {}. Captured hook events: {}. Candidate rules: {}. Inline audit sample events in recorded turn windows: {}. This is not the full-stream count; see shared temporal accounting below when available.</p>",
        escape(status),
        captured.map_or_else(|| "Unavailable".into(), |value| value.to_string()),
        rules.map_or_else(|| "Unavailable".into(), |value| value.len().to_string()),
        events.map_or_else(|| "Unavailable".into(), |value| value.len().to_string())
    ));
    if let Some(value) = document.filter(|value| value["audit_details_truncated"] == true) {
        html.push_str(&format!(
            "<p><strong>Inline audit sample:</strong> {} of {} audit events; inline counts exclude the remaining events. Complete captured event details, when verified and available, are browsable separately below. Captured fields may themselves be unavailable or truncated.</p>",
            report_count(&value["retained_audit_events"]).map_or_else(|| "Unavailable".into(), |n| n.to_string()),
            report_count(&value["audit_events"]).map_or_else(|| "Unavailable".into(), |n| n.to_string())
        ));
    }
    if let Some(coverage) = document.and_then(|value| value.get("coverage")) {
        html.push_str(&format!(
            "<details><summary>AppArmor coverage: recorded, not independently verified</summary><pre>{}</pre></details>",
            escape(&serde_json::to_string_pretty(coverage).unwrap_or_default())
        ));
    }
    if let Some(rules) = rules {
        html.push_str(&format!(
            "<p><strong>Candidate scope:</strong> {}.</p>",
            escape(
                document
                    .and_then(|value| value["candidate_rule_scope"].as_str())
                    .unwrap_or("Unavailable")
            )
        ));
        html.push_str("<details><summary>AppArmor candidate rules</summary><ol>");
        for rule in rules {
            html.push_str(&format!(
                "<li><code>{}</code></li>",
                escape(&apparmor_value(Some(rule)))
            ));
        }
        html.push_str("</ol></details>");
    }
    if let Some(events) = events {
        html.push_str("<div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>Turn</th><th>Hook</th><th>Operation</th><th>Class</th><th>Requested mask</th><th>Object</th><th>Actor</th><th>Profile</th><th>Namespace</th><th>Configured mode</th><th>Rule candidate</th></tr></thead><tbody>");
        for event in events {
            let details = [
                "hook",
                "operation",
                "class",
                "requested_mask",
                "object",
                "actor",
                "profile",
                "profile_namespace",
                "configured_profile_mode",
                "rule_candidate",
            ]
            .iter()
            .map(|name| {
                format!(
                    "<td>{}</td>",
                    escape(&apparmor_value(apparmor_field(event, name)))
                )
            })
            .collect::<String>();
            html.push_str(&format!(
                "<tr><td>{}</td>{details}</tr>",
                report_u64(&event["turn"])
            ));
        }
        html.push_str("</tbody></table></div>");
    }
    if let Some(retained) = typed.and_then(|value| value["unattributed_events"].as_array()) {
        html.push_str(&format!(
            "<p>Retained without an exclusive turn: {}. Contained checks can contribute to time-window totals even when causal ownership is unknown; crossing or outside checks do not.</p>",
            retained.len()
        ));
        if !retained.is_empty() {
            html.push_str("<details><summary>Unassigned AppArmor checks</summary><div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>Hook</th><th>Entry (ns)</th><th>Exit (ns)</th><th>Reason</th><th>Adjacent turns</th></tr></thead><tbody>");
            for event in retained {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    report_u64(&event["id"]),
                    escape(&apparmor_value(apparmor_field(event, "hook"))),
                    report_u64(&event["start_ns"]),
                    report_u64(&event["end_ns"]),
                    escape(&apparmor_value(event.get("reason"))),
                    escape(&report_json(event.get("adjacent_turns")))
                ));
            }
            html.push_str("</tbody></table></div></details>");
        }
    }
    html
}

fn landlock_turn_qualification(_status: &str, _source: &serde_json::Value) -> &'static str {
    landlock_qualification(&serde_json::Value::Null, &serde_json::Value::Null)
}

fn landlock_unavailable_hooks(document: &serde_json::Value) -> BTreeSet<&str> {
    let mut hooks = document["unavailable_hooks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .filter(|hook| !hook.is_empty())
        .collect::<BTreeSet<_>>();
    let coverage = &document["coverage"];
    for entries in [&coverage["hooks"], &coverage["receipt"]["hooks"]] {
        for entry in entries.as_array().into_iter().flatten() {
            if matches!(
                entry["state"].as_str(),
                Some("unsupported" | "attach-failed" | "verifier-rejected")
            ) && let Some(hook) = entry["hook"].as_str().filter(|hook| !hook.is_empty())
            {
                hooks.insert(hook);
            }
        }
    }
    hooks
}

fn landlock_qualification(
    _document: &serde_json::Value,
    _coverage: &serde_json::Value,
) -> &'static str {
    "Observation is incomplete: shutdown callback quiescence is unproven, regardless of any historical completeness claim. Asynchronous owner history is also unproven: pre-attachment registrations and owner clears may not be observed. Counts describe retained records only; zero does not establish absence of activity."
}

fn landlock_turn_collector(document: &serde_json::Value) -> &'static str {
    if document["collector"].as_str() == Some("landlock") {
        "landlock"
    } else {
        "landlock-filesystem-diagnostic"
    }
}

fn report_u64(value: &serde_json::Value) -> String {
    value
        .as_u64()
        .map_or_else(|| "Unavailable".into(), |value| value.to_string())
}

fn report_count(value: &serde_json::Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|value| value.is_finite() && *value >= 0.0 && value.fract() == 0.0)
            .map(|value| value as u64)
    })
}

fn report_json(value: Option<&serde_json::Value>) -> String {
    value.map_or_else(
        || "Unavailable".into(),
        |value| serde_json::to_string(value).unwrap_or_default(),
    )
}

fn write_turn_report(stage: &Path, prepared: &PreparedReport) -> Result<(), Error> {
    let mut html = String::from(HTML_HEAD).replacen(
        "</style></head>",
        &format!(
            "{}\n{}\n{}\n</style></head>",
            INTERACTIVE_STYLE, HIGHLIGHT_STYLE, MODAL_STYLE
        ),
        1,
    );
    html.push_str("<main class=\"shell\"><header class=\"hero\"><h1>Agent turn measurements</h1><p>Same-clock records inside raw lifecycle turns provide temporal evidence, not causal ownership. AppArmor and Landlock shutdown completeness is unproven; their counts describe retained observations only, and zero does not establish absence of activity. Raw lifecycle turns are never rewritten. Shared temporal accounting may allocate inter-turn observations to the previous turn without an execution envelope. Startup or teardown observations may be allocated to an adjacent turn only when an execution envelope is validated. These are accounting conventions, not evidence of ownership. Boundary-crossing observations remain unallocated; missing values are unavailable.</p></header>");
    if prepared.data.rows.iter().any(|row| row.agent == "opencode") {
        html.push_str("<p>OpenCode recorded turns are observed step-start to step-finish windows, not complete execution cycles. Work can occur before step-start or after step-finish, including snapshot and background activity. Inter-turn timing alone cannot determine which step caused an observation.</p>");
    }
    if landlock_report_file(prepared).is_some() {
        html.push_str(
            "<section><a href=\"landlock-analysis-report.html\">Interface analysis</a></section>",
        );
    }
    if prepared
        .data
        .rows
        .iter()
        .any(|row| has_security_collector_evidence(&row.collector_documents))
    {
        html.push_str(&render_turn_collector_summary(stage, &prepared.data.rows));
    }
    if let [row] = prepared.data.rows.as_slice() {
        html.push_str(&format!(
            "<section><p>{} · {} · replica {}</p></section>",
            escape(&row.agent),
            escape(trial_label(row)),
            row.replica_index.unwrap_or(1)
        ));
    }
    let detail_start = html.len();
    let mut graphs = Vec::new();
    for row in &prepared.data.rows {
        html.push_str(&format!(
            "<section><h2>{} / {} / replica {}</h2>",
            escape(&row.agent),
            escape(trial_label(row)),
            row.replica_index.unwrap_or(1)
        ));
        let Some(document) = row.collector_documents.get("turn-measurements") else {
            html.push_str(
                "<p>Turn measurements unavailable: no completed boundary evidence.</p></section>",
            );
            continue;
        };
        let turns = document["turns"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        html.push_str(&format!(
            "<p>{} recorded turns; recorded turn_end events (unverified): {}</p>",
            turns.len(),
            document["turn_end_events"]
                .as_u64()
                .map(|count| count.to_string())
                .unwrap_or_else(|| "unavailable".into())
        ));
        let phase_collectors = document["phase_enrichment_applies_to"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if !phase_collectors.is_empty() {
            let collector_names = phase_collectors
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(escape)
                .collect::<Vec<_>>()
                .join(", ");
            html.push_str(&format!(
                "<details><summary>Recorded phase-edge attribution</summary><p>Raw lifecycle turns remain unchanged. These recorded collector scopes used an outer edge envelope: <code>{collector_names}</code>. Historical controller-only bounds can begin after an isolated agent resumes and are not proof of complete execution edges. These are retained historical values, not the current shared temporal-context view; consult the collector detail pages for current allocation.</p><p>Recorded controller envelope: <code>{}</code></p><p>Recorded adapter envelope: <code>{}</code></p><p>Recorded effective envelope: <code>{}</code></p></details>",
                escape(&report_json(document.get("controller_execution_envelope"))),
                escape(&report_json(document.get("adapter_edge_attribution_envelope"))),
                escape(&report_json(document.get("attribution_edge_envelope"))),
            ));
        }
        if let Some(collectors) = document["collectors"].as_object() {
            for (collector, data) in collectors {
                html.push_str(&format!("<h3>{}</h3>", escape(collector)));
                let analysis = match collector.as_str() {
                    "apparmor" => row.collector_documents.get("apparmor-analysis"),
                    "landlock" => row.collector_documents.get("landlock-analysis"),
                    "landlock-filesystem-diagnostic" => row
                        .collector_documents
                        .get("landlock-filesystem-diagnostic-analysis"),
                    _ => None,
                };
                if [row.collector_documents.get(collector), analysis, Some(data)]
                    .into_iter()
                    .flatten()
                    .any(|value| matches!(value["status"].as_str(), Some("failed" | "unavailable")))
                {
                    html.push_str("<p>Unavailable: the collector failed or did not produce usable turn evidence; stale data is not displayed.</p>");
                    continue;
                }
                if matches!(
                    collector.as_str(),
                    "apparmor" | "landlock" | "landlock-filesystem-diagnostic"
                ) && row
                    .collector_documents
                    .get("security-turn-attribution")
                    .is_some_and(|value| value["status"] == "unavailable")
                {
                    html.push_str(&format!("<p>Turn attribution unavailable: independent execution clock witnesses are missing. Retained source observations: {}; none are attributed to a turn.</p>", report_u64(&data["source_evidence"]["events_observed"])));
                    continue;
                }
                if !turn_collector_usable(&row.collector_documents, collector, data) {
                    html.push_str("<p>Unavailable: the collector failed or did not produce usable turn evidence; stale data is not displayed.</p>");
                    continue;
                }
                if collector == "landlock"
                    && !landlock_source_qualified(
                        row.collector_documents.get("landlock-raw-verification"),
                    )
                {
                    html.push_str("<p>Landlock source unverified: recorded turn data is not bound to a verified collection-time raw capture.</p>");
                }
                if collector == "landlock-filesystem-diagnostic" {
                    html.push_str("<p>Diagnostic Landlock turn data is recorded, not independently verified against a retained raw capture.</p>");
                }
                let landlock_scope = landlock_turn_scope(document, collector);
                let samples = data["observations"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                if collector == "landlock" && !samples.is_empty() {
                    html.push_str("<p>Landlock scalar turn observations are recorded, not independently verified.</p>");
                }
                if data.get("event_pages").is_some() {
                    if matches!(landlock_scope, Some(LandlockTurnScope::Unknown)) {
                        html.push_str("<p>Recorded paged event evidence has unknown turn scope; validation and availability in the Landlock interface analysis report depend on the retained source evidence.</p>");
                    } else if collector != "landlock"
                        || landlock_turn_partition_verified(
                            row.collector_documents.get("landlock-raw-verification"),
                        )
                    {
                        html.push_str("<p>Complete validated event details are available as pages in the Landlock interface analysis report.</p>");
                    } else {
                        html.push_str("<p>Recorded paged event evidence is unverified; its availability in the Landlock interface analysis report depends on retained source evidence.</p>");
                    }
                }
                html.push_str(&format!(
                    "<p>Status: {}. {}: {}</p>",
                    escape(data["status"].as_str().unwrap_or("unavailable")),
                    if collector == "landlock" {
                        "Source and coverage (recorded, not independently verified)"
                    } else {
                        "Source and coverage"
                    },
                    escape(
                        &serde_json::to_string(
                            &json!({"source":data["source_evidence"],"coverage":data["coverage"]})
                        )
                        .unwrap_or_default()
                    )
                ));
                if matches!(
                    landlock_scope,
                    Some(LandlockTurnScope::Legacy | LandlockTurnScope::Unknown)
                ) {
                    let label = if landlock_scope == Some(LandlockTurnScope::Legacy) {
                        "Historical phase-enriched"
                    } else {
                        "Unknown-scope"
                    };
                    let collector_label = if collector == "apparmor" {
                        "AppArmor"
                    } else {
                        "Landlock"
                    };
                    html.push_str(&format!("<p><strong>{label} {collector_label} evidence:</strong> recorded assignments and observations may include activity outside raw logical turns. Their values are not shown in raw-turn tables or charts; event evidence below retains the original recorded assignments.</p><details><summary>{label} observations</summary><pre>{}</pre></details>", escape(&serde_json::to_string(samples).unwrap_or_default())));
                }
                if data.get("event_pages").is_none()
                    && samples.is_empty()
                    && data["events"].as_array().is_none_or(Vec::is_empty)
                    && data["unattributed_events"]
                        .as_array()
                        .is_none_or(Vec::is_empty)
                {
                    html.push_str(
                        "<p>Unavailable: no uniquely attributed observations or events.</p>",
                    );
                } else if data.get("event_pages").is_none()
                    && samples.is_empty()
                    && data["events"].as_array().is_none_or(Vec::is_empty)
                {
                    html.push_str("<p>Exclusive per-turn attribution is unavailable; retained non-exclusive collector evidence is available below.</p>");
                }
                if collector == "apparmor"
                    && ["events", "unattributed_events"].iter().any(|key| {
                        data[*key]
                            .as_array()
                            .is_some_and(|events| !events.is_empty())
                    })
                {
                    html.push_str("<p>AppArmor lineage verification: unverified for this capture. The lineage_spawn_turn hint may be checked only when suitable retained fork and root evidence is available; a tick-based root match cannot exclude same-tick reuse, and lineage does not establish causal ownership.</p>");
                }
                if let Some(events) = data["events"]
                    .as_array()
                    .filter(|events| !events.is_empty())
                {
                    if matches!(
                        landlock_scope,
                        Some(LandlockTurnScope::Legacy | LandlockTurnScope::Unknown)
                    ) {
                        let (label, heading) = if landlock_scope == Some(LandlockTurnScope::Legacy)
                        {
                            ("Historical phase-enriched", "Recorded phase-enriched turn")
                        } else {
                            ("Unknown-scope", "Recorded turn with unknown scope")
                        };
                        html.push_str(&format!("<details><summary>{label} interface and collector events</summary><p>Recorded turn assignments can extend beyond raw logical turn windows.</p><div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>{heading}</th><th>Event</th><th>Start (ns)</th><th>End (ns)</th><th>Details</th></tr></thead><tbody>"));
                    } else {
                        html.push_str(
                            "<details><summary>Attributed interface and collector events</summary>",
                        );
                        html.push_str("<div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>Turn</th><th>Event</th><th>Start (ns)</th><th>End (ns)</th><th>Details</th></tr></thead><tbody>");
                    }
                    for event in events {
                        let mut display_fields = event["fields"].clone();
                        if collector == "landlock" {
                            let mut display_event = event.clone();
                            crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(&mut display_event);
                            display_fields = display_event["fields"].clone();
                        }
                        html.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                            event["id"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            event["turn"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            escape(event["name"].as_str().unwrap_or("Unavailable")),
                            event["start_ns"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            event["end_ns"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            escape(&serde_json::to_string(&display_fields).unwrap_or_default())));
                    }
                    html.push_str("</tbody></table></div></details>");
                }
                if let Some(events) = data["unattributed_events"]
                    .as_array()
                    .filter(|events| !events.is_empty())
                {
                    html.push_str("<details><summary>Retained non-exclusive events</summary><p>These admitted events are preserved but not charged to a single turn. `crosses-turn-boundary` names an operation touching two completed turns; `outside-completed-turn` is within the agent execution capture but falls in no completed turn; `causal-turn-unknown` is contained in a turn window but its causal owner is unknown.</p><div style=\"overflow:auto;max-height:36rem\"><table><thead><tr><th>ID</th><th>Reason</th><th>Adjacent turns</th><th>Event</th><th>Start (ns)</th><th>End (ns)</th><th>Details</th></tr></thead><tbody>");
                    for event in events {
                        let mut display_fields = event["fields"].clone();
                        if collector == "landlock" {
                            let mut display_event = event.clone();
                            crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(&mut display_event);
                            display_fields = display_event["fields"].clone();
                        }
                        html.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                            event["id"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            escape(event["reason"].as_str().unwrap_or("Unavailable")),
                            escape(&serde_json::to_string(&event["adjacent_turns"]).unwrap_or_default()),
                            escape(event["name"].as_str().unwrap_or("Unavailable")),
                            event["start_ns"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            event["end_ns"].as_u64().map_or_else(|| "Unavailable".into(), |value|value.to_string()),
                            escape(&serde_json::to_string(&display_fields).unwrap_or_default())));
                    }
                    html.push_str("</tbody></table></div></details>");
                }
                if matches!(
                    landlock_scope,
                    Some(LandlockTurnScope::Legacy | LandlockTurnScope::Unknown)
                ) {
                    continue;
                }
                let metrics = samples
                    .iter()
                    .filter_map(|s| {
                        Some((
                            s["metric"].as_str()?,
                            s["unit"].as_str().unwrap_or("unknown"),
                            s["semantics"].as_str().unwrap_or("delta"),
                        ))
                    })
                    .collect::<BTreeSet<_>>();
                for (metric, unit, semantics) in metrics {
                    html.push_str(&format!("<h4>{}</h4><p>Unit: {}. Deltas are summed; gauges show the sampled maximum. These are attributed observations, not estimates of unsampled portions.</p><table><thead><tr><th>Turn</th><th>Observed value</th><th>Intervals</th></tr></thead><tbody>", escape(metric),escape(unit)));
                    for turn in turns {
                        let index = turn["index"].as_u64().unwrap_or(0);
                        let values = samples
                            .iter()
                            .filter(|s| {
                                s["turn"].as_u64() == Some(index)
                                    && s["metric"].as_str() == Some(metric)
                                    && s["unit"].as_str().unwrap_or("unknown") == unit
                                    && s["semantics"].as_str().unwrap_or("delta") == semantics
                            })
                            .filter_map(|s| s["value"].as_f64())
                            .filter(|v| v.is_finite())
                            .collect::<Vec<_>>();
                        let gauge = semantics == "gauge";
                        let sum = if gauge {
                            values.iter().copied().reduce(f64::max)
                        } else {
                            (!values.is_empty()).then(|| values.iter().sum::<f64>())
                        };
                        html.push_str(&format!(
                            "<tr><td>{index}</td><td>{}</td><td>{}</td></tr>",
                            sum.map_or_else(|| "Unavailable".into(), format_tick),
                            values.len()
                        ));
                    }
                    html.push_str("</tbody></table>");
                    // Cross-attempt charts are rendered below, one per metric,
                    // keeping all phases and executions in the same graph.
                }
            }
        }
        html.push_str("</section>");
    }
    let detail_html = html.split_off(detail_start);
    for (collector, metric, unit, semantics, scope) in turn_metric_keys(prepared) {
        let mut points = Vec::new();
        for row in &prepared.data.rows {
            let Some(document) = row.collector_documents.get("turn-measurements") else {
                continue;
            };
            let data = &document["collectors"][&collector];
            if landlock_turn_scope(document, &collector)
                .is_some_and(|scope| scope != LandlockTurnScope::Raw)
                || !turn_collector_usable(&row.collector_documents, &collector, data)
                || collector == "landlock-filesystem-diagnostic"
                || (collector == "landlock"
                    && (!row
                        .collector_documents
                        .get("landlock-effective-qualification")
                        .is_some_and(|value| value["classification_complete"] == true)
                        || !landlock_turn_partition_verified(
                            row.collector_documents.get("landlock-raw-verification"),
                        )))
            {
                continue;
            }
            if data["source_evidence"]["scope"]
                .as_str()
                .unwrap_or("unknown")
                != scope
            {
                continue;
            }
            let samples = data["observations"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            for turn in document["turns"].as_array().into_iter().flatten() {
                let index = turn["index"].as_u64().unwrap_or(0);
                let values = samples
                    .iter()
                    .filter(|s| {
                        s["turn"].as_u64() == Some(index)
                            && s["metric"].as_str() == Some(&metric)
                            && s["unit"].as_str().unwrap_or("unknown") == unit
                            && s["semantics"].as_str().unwrap_or("delta") == semantics
                    })
                    .filter_map(|s| s["value"].as_f64())
                    .filter(|v| v.is_finite())
                    .collect::<Vec<_>>();
                let value = if semantics == "gauge" {
                    values.iter().copied().reduce(f64::max)
                } else {
                    (!values.is_empty()).then(|| values.iter().sum::<f64>())
                };
                points.push((
                    if prepared.data.rows.len() == 1 {
                        format!("Turn {index}")
                    } else {
                        format!(
                            "Turn {index} / {} / {} / {}",
                            row.agent,
                            trial_label(row),
                            row.label
                        )
                    },
                    value,
                ));
            }
        }
        let file = format!("agent-turn-{}.svg", graphs.len());
        write_bar_svg_with_axis(
            &stage.join(&file),
            &format!("{collector}.{metric}"),
            &points,
            &BTreeMap::new(),
            match unit.as_str() {
                "milliseconds" => "turn_ms",
                "bytes" => "turn_bytes",
                "count" | "samples" => "turn_count",
                "percent" => "turn_pct",
                _ => &metric,
            },
        )?;
        let presentation = ChartPresentation {
            title: format!("{collector}.{metric} · {scope} · {unit}"),
            collector: crate::collectors::find(&collector)
                .map_or("Other collectors", |adapter| adapter.id()),
            description: format!(
                "Scope: {scope}. Unit: {unit}. Aggregation: {}. {} Only attributed observations are included; unsampled portions remain unavailable.",
                if semantics == "gauge" {
                    "sampled maximum"
                } else {
                    "attributed delta sum"
                },
                if collector == "landlock" {
                    "Landlock scalar turn observations are recorded, not independently verified."
                } else {
                    ""
                }
            ),
        };
        let svg = fs::read_to_string(stage.join(&file)).map_err(crate::io_error)?;
        let figure = chart_figure_html(&file, &svg, &presentation);
        graphs.push((presentation, figure));
    }
    html.push_str(&collector_chart_entries_html(graphs, &[]));
    html.push_str(&folded_section_html(
        "turn-details",
        "Turn tables, coverage and provenance",
        detail_html,
    ));
    html.push_str("</main>");
    html.push_str(INTERACTIVE_SCRIPT);
    fs::write(stage.join("agent-turn-report.html"), html).map_err(crate::io_error)
}

fn turn_accounting_from_stage(stage: &Path, name: &str) -> Option<Value> {
    use std::io::Read;
    let file = fs::File::open(stage.join(name)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn render_turn_collector_summary(stage: &Path, rows: &[BenchmarkData]) -> String {
    let mut groups = BTreeMap::<&str, Vec<(usize, &BenchmarkData)>>::new();
    for (index, row) in rows.iter().enumerate() {
        groups.entry(&row.agent).or_default().push((index, row));
    }
    let mut html = String::from(
        "<section><h2>Security collector observations by agent</h2><p>Each row is a separate attempt; counts are retained records associated by time with completed turn windows, not causal ownership. Both collectors observe admitted task contexts; full process-tree scope and ancestry are unproven. AppArmor hook/audit records and Landlock candidate records are different observation surfaces. Capture and shutdown completeness remain unproven, even when recorded loss counters are zero. Missing or unverified evidence is unavailable, not zero.</p>",
    );
    for (agent, attempts) in groups {
        html.push_str(&format!("<h3>{}</h3>", escape(agent)));
        for (index, row) in attempts {
            let apparmor = turn_accounting_from_stage(
                stage,
                &format!("apparmor-details-{index}-attribution.json"),
            );
            let landlock = turn_accounting_from_stage(
                stage,
                &format!("landlock-candidate-{index}-attribution.json"),
            );
            html.push_str(&format!(
                "<details><summary>{} / replica {}</summary>",
                escape(trial_label(row)),
                row.replica_index.unwrap_or(1)
            ));
            html.push_str(&render_turn_collector_evidence(
                apparmor.as_ref(),
                landlock.as_ref(),
                row.collector_documents
                    .get("apparmor-analysis")
                    .and_then(|document| document["coverage"].get("transport_losses")),
                row.collector_documents
                    .get("landlock-raw-verification")
                    .and_then(|document| document.get("integrity_losses")),
                row.collector_documents.get("apparmor-analysis"),
                row.collector_documents.get("landlock-raw-verification"),
            ));
            let apparmor_analysis = usable_collector_document(
                &row.collector_documents,
                "apparmor",
                "apparmor-analysis",
            );
            html.push_str(&apparmor_accounting_denominators(
                apparmor.as_ref(),
                apparmor_analysis,
                row.collector_documents
                    .get("apparmor-complete-event-details"),
            ));
            html.push_str(&render_session_temporal_summaries(&row.collector_documents));
            html.push_str(&render_supervisor_observations(
                row.collector_documents.get("supervisor-observation-report"),
            ));
            html.push_str("</details>");
        }
    }
    html.push_str("</section>");
    html
}

fn render_turn_collector_evidence(
    apparmor: Option<&Value>,
    landlock: Option<&Value>,
    apparmor_losses: Option<&Value>,
    landlock_losses: Option<&Value>,
    apparmor_analysis: Option<&Value>,
    landlock_verification: Option<&Value>,
) -> String {
    let mut html = if apparmor.is_some() || landlock.is_some() {
        render_context_comparison(apparmor, landlock)
    } else {
        "<p>AppArmor and Landlock lifecycle-turn accounting unavailable. Separate recorded session-window and replay-supervisor observations, when available, are shown below.</p>".into()
    };
    html.push_str(&context_capture_losses("AppArmor", apparmor_losses));
    html.push_str(&context_capture_losses("Landlock", landlock_losses));
    fn lifecycle(value: Option<&Value>) -> &str {
        value
            .and_then(Value::as_str)
            .filter(|value| {
                matches!(
                    *value,
                    "unavailable-identity-limit"
                        | "unavailable-recorded-loss"
                        | "unqualified-live-attach"
                        | "no-contradiction-observed"
                )
            })
            .unwrap_or("unavailable or unverified")
    }
    html.push_str(&format!(
        "<p>AppArmor recorded collection status: {}. Landlock lifecycle reconciliation: {}. Neither establishes complete ancestry.</p>",
        escape(apparmor_analysis.and_then(|value| value["status"].as_str()).unwrap_or("unavailable")),
        lifecycle(landlock_verification.and_then(|value| value.get("lifecycle_reconciliation")))
    ));
    if let Some(verification) = landlock.and_then(|value| value.get("verification")) {
        html.push_str(&landlock_artifact_qualification_html(Some(verification)));
    }
    html
}

fn render_agent_reports(stage: &Path, prepared: &PreparedReport) -> Result<(), Error> {
    let values = agent_metric_values(&prepared.data.rows);
    for plan in agent_report_plans(prepared) {
        for (metric, files) in &plan.graphs {
            let agents = values.get(metric).cloned().unwrap_or_default();
            match plan.kind {
                AgentReportKind::Summary => {
                    for (statistic, file) in files {
                        let points = agents
                            .iter()
                            .map(|(agent, values)| {
                                (agent.clone(), summary_value(statistic, values))
                            })
                            .collect::<Vec<_>>();
                        write_bar_svg(
                            &stage.join(file),
                            &format!("{metric} · {statistic}"),
                            &points,
                            &BTreeMap::new(),
                        )?;
                    }
                }
                AgentReportKind::Distribution => {
                    let series = agents
                        .iter()
                        .map(|(agent, values)| {
                            (
                                agent.clone(),
                                TimeSeries {
                                    values: values.iter().copied().map(Some).collect(),
                                    timestamps_ms: None,
                                },
                            )
                        })
                        .collect::<Vec<_>>();
                    let borrowed = series
                        .iter()
                        .map(|(agent, series)| (agent.clone(), Some(series)))
                        .collect::<Vec<_>>();
                    write_series_svg_with_labels(
                        &stage.join(&files[0].1),
                        &format!("{metric} · sorted values"),
                        &borrowed,
                        &BTreeMap::new(),
                    )?;
                }
                AgentReportKind::Histogram => write_histogram_svg(
                    &stage.join(&files[0].1),
                    &format!("{metric} · histogram"),
                    &agents,
                )?,
            }
        }
        write_agent_html_report(
            stage,
            &plan,
            &values,
            &prepared.collector_graphs,
            &prepared.data.rows,
        )?;
    }
    Ok(())
}

fn agent_metric_values(rows: &[BenchmarkData]) -> BTreeMap<String, BTreeMap<String, Vec<f64>>> {
    let mut grouped = BTreeMap::<String, BTreeMap<String, Vec<f64>>>::new();
    for row in rows {
        for (metric, value) in &row.metrics {
            if value.is_finite() && planning::graphable_metric(metric) {
                grouped
                    .entry(metric.clone())
                    .or_default()
                    .entry(row.agent.clone())
                    .or_default()
                    .push(*value);
            }
        }
    }
    for agents in grouped.values_mut() {
        for values in agents.values_mut() {
            values.sort_by(f64::total_cmp);
        }
    }
    grouped
}

fn summary_value(statistic: &str, values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    match statistic {
        "mean" => Some(values.iter().sum::<f64>() / values.len() as f64),
        "median" => Some(percentile(values, 0.5)),
        "p95" => Some(percentile(values, 0.95)),
        _ => None,
    }
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    let index = fraction.clamp(0.0, 1.0) * sorted.len().saturating_sub(1) as f64;
    let lower = index.floor() as usize;
    let upper = index.ceil() as usize;
    sorted[lower] + (sorted[upper] - sorted[lower]) * (index - lower as f64)
}

fn write_agent_html_report(
    stage: &Path,
    plan: &AgentReportPlan,
    values: &BTreeMap<String, BTreeMap<String, Vec<f64>>>,
    collector_graphs: &[crate::collectors::ReportGraph],
    rows: &[BenchmarkData],
) -> Result<(), Error> {
    let agents = values
        .values()
        .flat_map(|metric| metric.keys().cloned())
        .collect::<BTreeSet<_>>();
    let mut graphs = plan
        .graphs
        .iter()
        .flat_map(|(_, graphs)| graphs.iter().map(|(_, file)| file.clone()))
        .collect::<Vec<_>>();
    // Collector-owned graphs are already published with the comparison's
    // immutable graph set.  Include them in every derived agent report too:
    // they are diagnostic cross-run views, not scalar agent aggregates, and
    // hiding them behind the main report made the report family inconsistent.
    graphs.extend(collector_graphs.iter().map(|graph| graph.filename.clone()));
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
    html.push_str(&format!("<header class=\"hero\"><p class=\"eyebrow\">ASB AGENT REPORT</p><h1>{}</h1><p>{}</p></header>", escape(plan.kind.title()), escape(plan.kind.description())));
    html.push_str("<section class=\"explain\"><strong>Agent-only aggregation</strong><p>These derived views use the same validated sweep records and SVG/HTML interaction pipeline as the benchmark report. They group every finite observation by agent; provider, model, workload, and task detail stay in the original report and comparison.json.</p></section>");
    html.push_str(&collector_commands_html(rows));
    if !collector_graphs.is_empty() {
        html.push_str("<section class=\"explain\"><strong>Collector diagnostics</strong><p>Specialized collector graphs are included below with their original cross-run scope. They are diagnostic evidence, not per-agent scalar aggregates or benchmark scores.</p></section>");
    }
    let mut filters = String::from(
        "<div class=\"section-title\"><h2>Filter agents</h2><div><button type=\"button\" data-action=\"all\">Select all</button><button type=\"button\" data-action=\"none\">Clear all</button></div></div><div class=\"filter-grid\"><fieldset><legend>Agent</legend>",
    );
    for agent in &agents {
        filters.push_str(&format!("<label><input type=\"checkbox\" data-group=\"agent\" value=\"{}\" checked><span>{}</span></label>", escape(agent), escape(agent)));
    }
    filters.push_str("</fieldset></div><p class=\"filter-count\" id=\"filter-count\"></p>");
    html.push_str("<section class=\"filters\">");
    html.push_str(&folded_section_html(
        "folded-filter-pane",
        "Filter agents",
        filters,
    ));
    html.push_str("</section>");
    let mut picker = String::from(
        "<div class=\"table-wrap\"><table><thead><tr><th>Chart</th><th>Highlight</th></tr></thead><tbody>",
    );
    for graph in &graphs {
        let title = graph_presentation(stage, graph)?.title;
        picker.push_str(&chart_picker_row(graph, &title));
    }
    picker.push_str("</tbody></table></div>");
    html.push_str("<section class=\"chart-picker\"><div class=\"section-title\"><h2>Chart highlights</h2><p class=\"muted\">Highlight a chart here or from its own toolbar.</p></div>");
    html.push_str(&folded_table_html("Chart highlights", picker));
    html.push_str("</section>");
    let mut observations = String::from(
        "<div class=\"table-wrap\"><table><thead><tr><th>Agent</th><th>Metric</th><th>Samples</th><th>Mean</th><th>Median</th><th>P95</th></tr></thead><tbody id=\"results\">",
    );
    for (metric, by_agent) in values {
        for (agent, samples) in by_agent {
            observations.push_str(&format!("<tr data-dimension-benchmark=\"{}\" data-dimension-agent=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", escape(agent), escape(agent), escape(agent), escape(metric), samples.len(), summary_value("mean", samples).map_or_else(|| "—".into(), format_tick), summary_value("median", samples).map_or_else(|| "—".into(), format_tick), summary_value("p95", samples).map_or_else(|| "—".into(), format_tick)));
        }
    }
    observations.push_str("</tbody></table></div>");
    html.push_str("<section><div class=\"section-title\"><h2>Agent observations</h2><p class=\"muted\">Per-agent count, mean, median, and p95 for every collected scalar.</p></div>");
    html.push_str(&folded_table_html("Agent observations", observations));
    html.push_str("</section><section><div class=\"section-title\"><h2>Charts</h2><p class=\"muted\">Hover values, zoom with the wheel, drag to pan, or enlarge a graph.</p></div>");
    let report_agents = rows
        .iter()
        .map(|row| row.agent.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    html.push_str(&collector_chart_groups_html(
        stage,
        &graphs,
        &report_agents,
    )?);
    html.push_str("</section><footer>Generated locally by <code>asb compare</code>. No provider or agent was contacted.</footer></main>");
    html.push_str(INTERACTIVE_SCRIPT);
    html.push_str(HTML_SCRIPT);
    fs::write(stage.join(&plan.report_file), html).map_err(|error| {
        Error::Run(format!(
            "cannot write aggregate agent HTML report {}: {error}",
            plan.report_file
        ))
    })
}

fn write_histogram_svg(
    path: &Path,
    title: &str,
    agents: &BTreeMap<String, Vec<f64>>,
) -> Result<(), Error> {
    const WIDTH: f64 = 1_100.0;
    const LEFT: f64 = 88.0;
    const RIGHT: f64 = 1_060.0;
    const TOP: f64 = 108.0;
    const BOTTOM: f64 = 390.0;
    const BINS: usize = 12;
    let all = agents
        .values()
        .flat_map(|values| values.iter().copied())
        .collect::<Vec<_>>();
    let min = all.iter().copied().reduce(f64::min).unwrap_or(0.0);
    let mut max = all.iter().copied().reduce(f64::max).unwrap_or(1.0);
    if max <= min {
        max = min + 1.0;
    }
    let x_axis = numeric_axis((min, max), title);
    let width = (x_axis.max - x_axis.min) / BINS as f64;
    let counts = agents
        .iter()
        .map(|(agent, values)| {
            let mut bins = vec![0usize; BINS];
            for value in values {
                let index = (((*value - x_axis.min) / width).floor() as usize).min(BINS - 1);
                bins[index] += 1;
            }
            (agent.clone(), bins)
        })
        .collect::<Vec<_>>();
    let maximum = counts
        .iter()
        .flat_map(|(_, bins)| bins)
        .copied()
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let y_axis = numeric_axis((0.0, maximum), "sample_count");
    let mut svg = svg_header(WIDTH, 470.0, title);
    svg.push_str("<text x=\"20\" y=\"52\" font-size=\"11\">Every color is one agent. Each metric uses a shared numeric range and twelve equal-width bins.</text>");
    append_y_axis(&mut svg, LEFT, TOP, BOTTOM, RIGHT, &y_axis);
    let colors = [
        "#4472c4", "#ed7d31", "#70ad47", "#a5a5a5", "#ffc000", "#5b9bd5",
    ];
    let group_width = (RIGHT - LEFT) / BINS as f64;
    let bar_width = (group_width - 8.0) / counts.len().max(1) as f64;
    for (agent_index, (agent, bins)) in counts.iter().enumerate() {
        let color = colors[agent_index % colors.len()];
        svg.push_str(&format!(
            "<g data-benchmark=\"{}\" data-series-index=\"{agent_index}\">",
            escape(agent)
        ));
        for (bin, count) in bins.iter().enumerate() {
            let height = domain_fraction(*count as f64, y_axis.min, y_axis.max) * (BOTTOM - TOP);
            let x = LEFT + bin as f64 * group_width + 4.0 + agent_index as f64 * bar_width;
            let y = BOTTOM - height;
            let start = x_axis.min + bin as f64 * (x_axis.max - x_axis.min) / BINS as f64;
            let end = start + (x_axis.max - x_axis.min) / BINS as f64;
            svg.push_str(&format!("<rect class=\"bar\" data-series-index=\"{agent_index}\" data-label=\"{}\" data-value=\"{}\" x=\"{x:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{height:.1}\" fill=\"{color}\"><title>{}: {} samples in {}–{}</title></rect>", escape(agent), count, (bar_width - 1.0).max(1.0), escape(agent), count, x_axis.format(start), x_axis.format(end)));
        }
        let legend_x = 90.0 + (agent_index % 3) as f64 * 300.0;
        let legend_y = 74.0 + (agent_index / 3) as f64 * 18.0;
        svg.push_str(&format!("<rect class=\"legend-swatch\" data-series-index=\"{agent_index}\" role=\"button\" tabindex=\"0\" x=\"{legend_x:.1}\" y=\"{:.1}\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{color}\"/><text class=\"legend-item\" data-series-index=\"{agent_index}\" role=\"button\" tabindex=\"0\" x=\"{:.1}\" y=\"{legend_y:.1}\" font-size=\"12\">{}</text></g>", legend_y - 9.0, legend_x + 16.0, escape(agent)));
    }
    for value in &x_axis.ticks {
        let x = LEFT + domain_fraction(*value, x_axis.min, x_axis.max) * (RIGHT - LEFT);
        svg.push_str(&format!("<line x1=\"{x:.1}\" y1=\"{BOTTOM}\" x2=\"{x:.1}\" y2=\"{:.1}\" stroke=\"#18212b\"/><text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"10\">{}</text>", BOTTOM + 5.0, BOTTOM + 22.0, x_axis.format(*value)));
    }
    svg.push_str(&format!("<text x=\"574\" y=\"452\" text-anchor=\"middle\" font-size=\"12\">metric value bin ({})</text></svg>\n", escape(&x_axis.unit)));
    fs::write(path, svg)
        .map_err(|error| Error::Run(format!("cannot write {}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_generation_report_requires_bounded_consistent_noncausal_counts() {
        let valid = json!({"schema_version":1,"status":"observed-partial",
            "capture_and_ancestry":"unqualified","causal_ownership":"unknown",
            "unknown_identity":1,"unretained_generation_events":0,"root_identity_ambiguous":true,
            "generations":[{"pid":42,"process_start_boottime_ns":123,"role":"unknown",
                "events":3,"outside_observed_windows":1,"other_or_unretained":0,
                "by_session_turn":[{"session":1,"turn":2,"events":2}]}]});
        let turns = std::collections::BTreeMap::from([((1, 2), 2)]);
        let html = render_process_generation_observations(&valid, 4, 2, &turns).unwrap();
        assert!(html.contains("not causal"));
        assert!(html.contains("<td>42</td><td>123</td><td>unknown</td>"));
        let mut malformed = valid.clone();
        malformed["generations"][0]["role"] = "capture-root-tick-match".into();
        assert!(render_process_generation_observations(&malformed, 4, 2, &turns).is_none());
        malformed = valid.clone();
        malformed["generations"][0]["by_session_turn"][0]["events"] = 3.into();
        assert!(render_process_generation_observations(&malformed, 4, 2, &turns).is_none());
        malformed = valid.clone();
        malformed["generations"][0]["role"] = "<script>".into();
        assert!(render_process_generation_observations(&malformed, 4, 2, &turns).is_none());
    }

    #[test]
    fn streamed_replay_apply_report_checks_counts_and_does_not_render_untrusted_text() {
        let valid = serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":3,"assigned":[{"turn":1,"hook":7,"count":2}],
            "unmatched":{"outside-observed-apply":1}});
        let html = render_streamed_apply_observation(&valid);
        assert!(html.contains("Replay apply interval observations"));
        assert!(html.contains("not causal ownership"));
        assert!(html.contains("<td>7</td><td>2</td>"));
        assert!(html.contains("recorded hook loss: unknown"));
        let mut replay_child = valid.clone();
        replay_child["preexec_launch"] = serde_json::json!({"status":"partial",
            "scope":"<script>untrusted</script>","assigned":[{"turn":1,"hook":7,"count":1}]});
        replay_child["direct_child_temporal"] = serde_json::json!({"status":"partial",
            "assigned":[{"turn":1,"hook":7,"count":1}]});
        replay_child["replay_descendants"] = serde_json::json!({"status":"partial",
            "assigned":[{"turn":1,"hook":7,"count":1}]});
        let html = render_streamed_apply_observation(&replay_child);
        assert!(html.contains("Correlated child-origin observations"));
        assert!(html.contains("namespace PID and start ticks are not reconciled"));
        assert!(html.contains("launch identity is unverified"));
        assert!(html.contains("The root child's launch identity is unverified"));
        assert!(html.contains("diagnostic views can overlap each other"));
        assert!(html.contains("primary assigned or unmatched counts; do not add them"));
        assert!(html.contains("<td>1</td><td>7</td><td>1</td>"));
        assert!(!html.contains("<script>"));
        let mut lost_hooks = valid.clone();
        lost_hooks["recorded_hook_loss"] = true.into();
        let html = render_streamed_apply_observation(&lost_hooks);
        assert!(html.contains("recorded hook loss: yes"));
        assert!(html.contains("<td>7</td><td>2</td>"));
        lost_hooks["recorded_hook_loss"] = false.into();
        assert!(
            render_streamed_apply_observation(&lost_hooks)
                .contains("recorded hook loss: none reported; capture may still be incomplete")
        );
        let mut malformed = valid.clone();
        malformed["observed"] = 4.into();
        assert!(render_streamed_apply_observation(&malformed).contains("unavailable or invalid"));
        for quality in ["recorded-loss", "not-recorded"] {
            let mut lost = valid.clone();
            lost["marker_quality"] = quality.into();
            assert!(render_streamed_apply_observation(&lost).contains("unavailable or invalid"));
            lost["assigned"] = serde_json::json!([]);
            lost["unmatched"] = serde_json::json!({"marker-unavailable-or-loss":3});
            assert!(
                render_streamed_apply_observation(&lost)
                    .contains("Replay apply interval observations")
            );
        }
        malformed = valid;
        malformed["unmatched"] = serde_json::json!({"<script>":1});
        assert!(!render_streamed_apply_observation(&malformed).contains("<script>"));
    }

    #[test]
    fn session_temporal_report_is_bounded_and_unverified() {
        let valid = serde_json::json!({
            "schema_version":1,"collector":"apparmor","status":"temporal-observation",
            "observed":5,"by_session_turn":[{"session":1,"turn":2,"events":2}],
            "outside_observed_windows":1,"boundary":1,"overlapping_windows":1,
            "invalid_clock_or_interval":0,"untrusted":"<script>private</script>"
        });
        let documents = BTreeMap::from([("apparmor-session-temporal".to_owned(), valid.clone())]);
        let html = render_session_temporal_summaries(&documents);
        assert!(html.contains("AppArmor observed session timing (recorded, unverified)"));
        assert!(html.contains("<td>1</td><td>2</td><td>2</td>"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("private"));
        assert!(html.contains("do not establish causal ownership"));
        let mut matched = valid.clone();
        matched["controller_consistency"] = json!({"status":"matched-retained-raw-and-run"});
        let html = render_session_temporal_summaries(&BTreeMap::from([(
            "apparmor-session-temporal".to_owned(),
            matched,
        )]));
        assert!(html.contains("matches this run and the retained raw capture"));
        assert!(html.contains("not authentication, complete coverage or causal attribution"));
        assert!(render_session_temporal_summaries(&BTreeMap::new()).is_empty());
        let unavailable = BTreeMap::from([(
            "apparmor-supervisor-session-temporal".to_owned(),
            json!({"status":"unavailable",
                "reason":"supervisor stream admission or handoff unavailable"}),
        )]);
        let html = render_session_temporal_summaries(&unavailable);
        assert!(html.contains("supervisor stream admission or handoff unavailable"));
        let untrusted = BTreeMap::from([(
            "apparmor-supervisor-session-temporal".to_owned(),
            json!({"status":"unavailable","reason":"<script>private</script>"}),
        )]);
        let html = render_session_temporal_summaries(&untrusted);
        assert!(html.contains("reason unavailable"));
        assert!(!html.contains("private"));
        let mut malformed = valid.clone();
        malformed["observed"] = 6.into();
        assert!(session_temporal_summary(&malformed, "apparmor").is_none());
        malformed = valid.clone();
        malformed["by_session_turn"] = serde_json::json!([
            {"session":1,"turn":2,"events":1}, {"session":1,"turn":2,"events":1}
        ]);
        assert!(session_temporal_summary(&malformed, "apparmor").is_none());
        assert!(session_temporal_summary(&valid, "landlock").is_none());
        let mut quality = valid.clone();
        quality["capture_quality"] = serde_json::json!({"live_attach":true,
            "admission_precedes_execution":false,"reader_drained":false,
            "transport_losses":[1,2,3,4,5],"lifecycle_consistency":"unavailable-live-attach"});
        let summary = session_temporal_summary(&quality, "apparmor").unwrap();
        assert!(summary.contains("live attach yes"));
        assert!(summary.contains("Transport loss counters: 1, 2, 3, 4, 5"));
        assert!(summary.contains("Lifecycle consistency: unavailable-live-attach"));
        quality["capture_quality"]["lifecycle_consistency"] = "<script>private</script>".into();
        assert!(
            session_temporal_summary(&quality, "apparmor")
                .unwrap()
                .contains("Lifecycle consistency: unknown")
        );
        quality["collector"] = "landlock".into();
        quality["capture_quality"] = serde_json::json!({"ring_buffer_drops":7,"reader_truncations":1,
            "lifecycle_reconciliation":"unavailable-recorded-loss"});
        let summary = session_temporal_summary(&quality, "landlock").unwrap();
        assert!(summary.contains("ring buffer drops: 7"));
        assert!(summary.contains("correlation overflows: unknown"));
        assert!(summary.contains("reader truncations: 1"));
        assert!(summary.contains("Lifecycle reconciliation: unavailable-recorded-loss"));
    }

    #[test]
    fn failed_landlock_diagnostic_is_typed_and_never_qualifies_observations() {
        let value = json!({"schema_version":1,"status":"recorded-unverified",
            "attempt_association":"unverified","capture_association":"unverified",
            "integrity":{"ring_buffer_drops":0,"correlation_overflows":0,"unmatched_entries":0,
                "lifecycle_gaps":1,"reader_truncations":0},"lifecycle_causes":["residual_admitted"]});
        let html = render_landlock_failure_diagnostic(&value);
        assert!(html.contains("Lifecycle gaps: 1"));
        assert!(html.contains("residual_admitted"));
        assert!(html.contains("collector result remains unavailable"));
        assert!(
            html.contains(
                "association with this run and the failed collector receipt is unverified"
            )
        );
        assert!(html.contains("may be stale or may have changed during or after reading"));
        let mut bad_association = value.clone();
        bad_association["attempt_association"] = json!("verified");
        assert!(render_landlock_failure_diagnostic(&bad_association).contains("unavailable"));
        let mut bad = value;
        bad["lifecycle_causes"] = json!(["<script>private</script>"]);
        let html = render_landlock_failure_diagnostic(&bad);
        assert!(html.contains("unavailable"));
        assert!(!html.contains("private"));
    }

    #[test]
    fn failed_landlock_real_html_report_when_supplied() {
        let Some(capture) = std::env::var_os("ASB_TEST_LANDLOCK_FAILURE_CAPTURE") else {
            return;
        };
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-failure-html-")
                .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='opencode'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"failed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in ["landlock.stdout", "landlock.json", "execution-target.json"] {
            fs::copy(Path::new(&capture).join(name), measurements.join(name)).unwrap();
        }
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let prepared = PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        write_landlock_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains("Landlock failure diagnostic (recorded, unverified)"));
        assert!(html.contains("Lifecycle gaps: 1"));
        assert!(html.contains("residual_admitted"));
        assert!(html.contains("collector result remains unavailable"));
        assert!(
            html.contains(
                "association with this run and the failed collector receipt is unverified"
            )
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn final_lifecycle_report_preserves_unknowns_and_legacy_evidence() {
        let receipt = serde_json::json!({"final_lifecycle": {
            "schema_version": 1,
            "interruption_requested": true,
            "interruption_acknowledged": false,
            "stop_preceded_terminal_observation": null,
            "collector_guardian_cleanup_confirmed": true,
            "producer_capture_complete": true,
            "producer_pipe_buffer_drain": "observed",
            "probe_detach": "confirmed",
            "kernel_callback_quiescence": "confirmed"
        }});
        let analysis = serde_json::json!({"coverage":{"shutdown_evidence":{
            "final_ring_poll":"observed-empty","probe_detach_calls":"unconfirmed",
            "kernel_callback_quiescence":"unknown"}}});
        let html = render_final_lifecycle("landlock", Some(&receipt), Some(&analysis), true);
        assert!(html.contains("interruption requested: yes; acknowledged: no; stop preceded terminal observation: unknown"));
        assert!(html.contains(
            "Buffered producer pipe drain: observed after collector guardian settlement"
        ));
        assert!(html.contains("Probe detach: unverified"));
        assert!(html.contains("Final ring poll: observed empty"));
        assert!(html.contains("not EOF or kernel ring drain"));
        assert!(html.contains("Kernel callback quiescence: unknown"));
        assert!(
            render_final_lifecycle("apparmor", Some(&serde_json::json!({})), None, false)
                .contains("legacy, missing or unsupported")
        );
        let mut malformed = receipt.clone();
        malformed["final_lifecycle"]["collector_guardian_cleanup_confirmed"] =
            serde_json::json!("true");
        assert!(
            render_final_lifecycle("apparmor", Some(&malformed), None, false)
                .contains("Buffered producer pipe drain: unconfirmed")
        );
        malformed["final_lifecycle"]["schema_version"] = serde_json::json!(2);
        assert!(
            render_final_lifecycle("apparmor", Some(&malformed), None, false)
                .contains("legacy, missing or unsupported")
        );
        let unexpected = serde_json::json!({"coverage":{"shutdown_evidence":{
            "final_ring_poll":"<script>"}}});
        let fallback = render_final_lifecycle("apparmor", Some(&receipt), Some(&unexpected), true);
        assert!(fallback.contains("Final ring poll: unconfirmed"));
        assert!(!fallback.contains("<script>"));
    }

    #[test]
    fn final_lifecycle_landlock_requires_loader_verified_raw_poll() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-shutdown-raw-verification-",
        )
        .unwrap();
        let receipt = json!({"status":"observed-incomplete", "final_lifecycle": {
            "schema_version":1,
            "producer_capture_complete":true,
            "collector_guardian_cleanup_confirmed":true,
            "producer_pipe_buffer_drain":"observed"
        }});
        let analysis = json!({"status":"observed-incomplete", "coverage": {
            "shutdown_evidence":{"final_ring_poll":"observed-empty"}
        }});
        fs::write(root.join("landlock.json"), receipt.to_string()).unwrap();
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        for status in [None, Some("failed"), Some("unavailable")] {
            let mut receipt = receipt.clone();
            if let Some(status) = status {
                receipt["status"] = json!(status);
            }
            fs::write(root.join("landlock.json"), receipt.to_string()).unwrap();
            let (_, _, _, documents) =
                source::load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
            assert!(!shutdown_raw_verified(&documents, "landlock"));
            let html = render_final_lifecycle(
                "landlock",
                documents.get("landlock"),
                documents.get("landlock-analysis"),
                shutdown_raw_verified(&documents, "landlock"),
            );
            assert!(html.contains("Final ring poll: unconfirmed"), "{status:?}");
            assert!(!html.contains("Final ring poll: observed empty"));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn turn_collector_evidence_exposes_loss_without_claiming_completeness() {
        let accounting = json!({"schema_version":1,"events":3,"excluded_events":0,
            "source_qualified":true,"context_available":true,
            "execution_envelope_available":false,"phases":{"turn":2,"inter-turn":1},
            "raw_turns":{"1":2},"allocated_turns":{"1":3}});
        let mut landlock = accounting.clone();
        landlock["verification"] = json!({"status":"verified-retained-with-losses",
            "raw_capture_bound":true,"turn_clock_reconciled":true,
            "integrity_losses":{"ring_buffer_drops":2}});
        let html = render_turn_collector_evidence(
            Some(&accounting),
            Some(&landlock),
            Some(&json!([1, 0, 0, 0, 0])),
            Some(&json!({"ring_buffer_drops":2})),
            Some(&json!({"status":"incomplete-live-attach-observations"})),
            Some(&json!({"lifecycle_reconciliation":"unavailable-recorded-loss"})),
        );
        assert!(html.contains("<td>1</td><td>2</td><td>3</td><td>2</td><td>3</td>"));
        assert!(html.contains("incomplete-live-attach-observations"));
        assert!(html.contains("unavailable-recorded-loss"));
        assert!(html.contains("recorded capture loss counters: [1,0,0,0,0]"));
        assert!(html.contains("raw capture recorded integrity losses"));
        assert!(html.contains("Neither establishes causal ownership"));
        assert!(html.contains("shutdown completeness is unproven"));
    }

    #[test]
    fn turn_collector_evidence_keeps_missing_legacy_and_invalid_data_unavailable() {
        let missing = render_turn_collector_evidence(None, None, None, None, None, None);
        assert!(missing.contains("lifecycle-turn accounting unavailable"));
        assert!(missing.contains("unavailable or unverified"));
        assert!(missing.contains("capture loss counters: unavailable"));
        let malformed = json!({"events":1,"context_available":true,
            "execution_envelope_available":false,"phases":{"turn":1},
            "raw_turns":{"1":2},"allocated_turns":{"1":2}});
        let unverified = json!({"events":1,"source_qualified":false,"context_available":true,
            "execution_envelope_available":false,"phases":{"turn":1},
            "raw_turns":{"1":1},"allocated_turns":{"1":1}});
        let html = render_turn_collector_evidence(
            Some(&malformed),
            Some(&unverified),
            None,
            None,
            Some(&json!({"status":"<script>"})),
            Some(&json!({"lifecycle_reconciliation":"<script>"})),
        );
        assert!(html.contains("accounting incomplete or inconsistent"));
        assert!(html.contains("source unverified"));
        assert!(!html.contains("<td>1</td><td>2"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn security_turn_summary_visibility_is_independent_of_interface_page() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "security-turn-presence-")
                .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='pi'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        let cases = [
            (
                "apparmor",
                json!({"apparmor":{"status":"unavailable"}}),
                true,
                true,
            ),
            (
                "landlock",
                json!({"landlock":{"status":"unavailable"}}),
                true,
                true,
            ),
            ("both", json!({"apparmor":{},"landlock":{}}), true, true),
            (
                "apparmor-temporal",
                json!({"apparmor-session-temporal":{"status":"unavailable"}}),
                true,
                true,
            ),
            (
                "landlock-temporal",
                json!({"landlock-session-temporal":{"status":"unavailable"}}),
                true,
                true,
            ),
            (
                "apparmor-supervisor-temporal",
                json!({"apparmor-supervisor-session-temporal":{"status":"unavailable"}}),
                true,
                true,
            ),
            (
                "landlock-supervisor-temporal",
                json!({"landlock-supervisor-session-temporal":{"status":"unavailable"}}),
                true,
                true,
            ),
            (
                "both-temporal",
                json!({"apparmor-session-temporal":{},"landlock-supervisor-session-temporal":{}}),
                true,
                true,
            ),
            ("absent", json!({"runtime":{}}), false, false),
            (
                "legacy-turn-only",
                json!({"turn-measurements":{"collectors":{"landlock":{"status":"partial"}}}}),
                true,
                false,
            ),
            (
                "malformed-turns",
                json!({"turn-measurements":{"collectors":"apparmor"}}),
                false,
                false,
            ),
            (
                "malformed-apparmor",
                json!({"apparmor":"invalid"}),
                true,
                true,
            ),
        ];
        for (name, value, summary, link) in cases {
            prepared.data.rows[0].collector_documents = serde_json::from_value(value).unwrap();
            let stage = root.join(name);
            fs::create_dir(&stage).unwrap();
            write_turn_report(&stage, &prepared).unwrap();
            let html = fs::read_to_string(stage.join("agent-turn-report.html")).unwrap();
            assert_eq!(
                html.contains("Security collector observations by agent"),
                summary,
                "{name}"
            );
            assert_eq!(
                html.contains("href=\"landlock-analysis-report.html\""),
                link,
                "{name}"
            );
            if summary {
                assert!(
                    html.contains("lifecycle-turn accounting unavailable"),
                    "{name}"
                );
            }
            write_landlock_report(&stage, &prepared).unwrap();
            assert_eq!(
                stage.join("landlock-analysis-report.html").exists(),
                link,
                "{name}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supervisor_only_evidence_produces_an_interface_report() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "supervisor-interface-report-",
        )
        .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='pi'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        prepared.data.rows[0].collector_documents.insert(
            "supervisor-observation-report".into(),
            json!({"status":"unavailable","reason":"not recorded"}),
        );
        write_landlock_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains("Replay supervisor observations"));
        assert!(html.contains("Unavailable: not recorded"));
        write_turn_report(&root, &prepared).unwrap();
        let turn_html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(turn_html.contains("Security collector observations by agent"));
        assert!(turn_html.contains("Replay supervisor observations"));
        assert!(turn_html.contains("Unavailable: not recorded"));
        assert!(turn_html.contains("not causal attribution"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn turn_report_explains_interturn_allocation_and_opencode_step_scope() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "opencode-turn-report-scope-",
        )
        .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='opencode'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        write_turn_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(html.contains("allocate inter-turn observations to the previous turn"));
        assert!(html.contains("previous turn without an execution envelope"));
        assert!(html.contains("only when an execution envelope is validated"));
        assert!(html.contains("accounting conventions, not evidence of ownership"));
        assert!(
            html.contains("OpenCode recorded turns are observed step-start to step-finish windows")
        );
        assert!(
            html.contains(
                "Inter-turn timing alone cannot determine which step caused an observation"
            )
        );
        assert!(
            !html.contains("interior-gap evidence remains retained without invented allocation")
        );

        prepared.data.rows[0].agent = "pi".into();
        write_turn_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(!html.contains("OpenCode recorded turns"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn turn_report_shows_session_observations_and_rejects_malformed_summaries() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "security-turn-session-observations-",
        )
        .unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='pi'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        let valid = json!({
            "schema_version":1,"collector":"apparmor","status":"temporal-observation",
            "observed":5,"by_session_turn":[{"session":1,"turn":2,"events":2}],
            "outside_observed_windows":1,"boundary":1,"overlapping_windows":1,
            "invalid_clock_or_interval":0,"untrusted":"<script>private</script>"
        });
        let docs = &mut prepared.data.rows[0].collector_documents;
        docs.insert("apparmor-session-temporal".into(), valid.clone());
        docs.insert(
            "landlock-supervisor-session-temporal".into(),
            json!({"status":"unavailable","reason":"supervisor stream admission or handoff unavailable"}),
        );
        write_turn_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(html.contains("AppArmor observed session timing (recorded, unverified)"));
        assert!(html.contains("<td>1</td><td>2</td><td>2</td>"));
        assert!(html.contains("Landlock supervisor observed session timing unavailable"));
        assert!(html.contains("supervisor stream admission or handoff unavailable"));
        assert!(html.contains("do not establish causal ownership"));
        assert!(html.contains("lifecycle-turn accounting unavailable"));
        assert!(!html.contains("<script>private</script>"));
        assert!(!html.contains("private"));

        let docs = &mut prepared.data.rows[0].collector_documents;
        let mut malformed = valid;
        malformed["observed"] = 6.into();
        docs.insert("apparmor-session-temporal".into(), malformed);
        docs.insert(
            "landlock-supervisor-session-temporal".into(),
            json!({"status":"unavailable","reason":"<script>private</script>"}),
        );
        write_turn_report(&root, &prepared).unwrap();
        let html = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(html.contains("invalid recorded summary"));
        assert!(html.contains("Reason: reason unavailable"));
        assert!(!html.contains("<td>1</td><td>2</td><td>2</td>"));
        assert!(!html.contains("<script>private</script>"));
        assert!(!html.contains("private"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_context_comparison_labels_allocation_and_missing_evidence() {
        let apparmor = json!({"events":15,"context_available":true,"execution_envelope_available":false,"phases":{"turn":7,"inter-turn":8},"raw_turns":{"1":4,"2":3},"allocated_turns":{"1":10,"2":5}});
        let landlock = json!({"events":7,"context_available":true,"execution_envelope_available":true,"phases":{"turn":2,"inter-turn":5},"raw_turns":{"1":2},"allocated_turns":{"1":7}});
        let html = render_context_comparison(Some(&apparmor), Some(&landlock));
        assert!(html.contains("<td>1</td><td>4</td><td>10</td><td>2</td><td>7</td>"));
        assert!(html.contains("<td>2</td><td>3</td><td>5</td><td>0</td><td>0</td>"));
        assert!(html.contains("shutdown completeness is unproven"));
        assert!(html.contains("zero means zero retained records"));
        assert!(html.contains("Neither establishes causal ownership"));
        assert!(html.contains("AppArmor allocation: partial: execution envelope unavailable"));
        assert!(html.contains("Landlock allocation: execution envelope verified"));
        let unavailable = json!({"phases":{"clock-or-context-unavailable":1},"raw_turns":{},"allocated_turns":{}});
        let html = render_context_comparison(Some(&apparmor), Some(&unavailable));
        assert!(
            html.contains(
                "<td>1</td><td>4</td><td>10</td><td>Unavailable</td><td>Unavailable</td>"
            )
        );
        assert!(render_context_comparison(None, Some(&unavailable)).contains("unavailable"));
        let wrong_clock =
            json!({"phases":{"clock-unavailable":1},"raw_turns":{"1":4},"allocated_turns":{"1":4}});
        assert!(
            render_context_comparison(Some(&wrong_clock), Some(&landlock))
                .contains("<td>Unavailable</td><td>Unavailable</td>")
        );
        let empty_verified = json!({"events":0,"context_available":true,"execution_envelope_available":false,"phases":{},"raw_turns":{},"allocated_turns":{}});
        assert!(
            render_context_comparison(Some(&apparmor), Some(&empty_verified))
                .contains("<td>1</td><td>4</td><td>10</td><td>0</td><td>0</td>")
        );
        let empty_unverified =
            json!({"context_available":false,"phases":{},"raw_turns":{},"allocated_turns":{}});
        assert!(
            render_context_comparison(Some(&apparmor), Some(&empty_unverified)).contains(
                "<td>1</td><td>4</td><td>10</td><td>Unavailable</td><td>Unavailable</td>"
            )
        );
        assert!(html.contains("different observation surfaces"));
    }

    #[test]
    fn inconsistent_context_accounting_never_populates_turn_table() {
        let good = json!({"events":3,"context_available":true,"execution_envelope_available":true,"phases":{"turn":1,"inter-turn":1,"outside-execution":1},
            "raw_turns":{"1":1},"allocated_turns":{"1":2}});
        for bad in [
            json!({"events":1,"context_available":true,"phases":{"turn":1},"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
            json!({"events":3,"context_available":true,"phases":{"turn":3},"raw_turns":{"1":2},"allocated_turns":{"1":1}}),
            json!({"events":3,"context_available":true,"phases":{"turn":3},"raw_turns":{"1":"invalid"},"allocated_turns":{"1":1}}),
            json!({"events":3,"context_available":true,"phases":{"turn":1,"clock-unavailable":2},"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
            json!({"events":3,"context_available":true,"phases":{"turn":3},"raw_turns":{"1":1},"allocated_turns":{"2":2}}),
            json!({"events":3,"context_available":true,"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
            json!({"events":3,"context_available":true,"phases":null,"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
            json!({"events":3,"context_available":true,"phases":{"turn":3,"clock-unavailable":"bad"},"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
            json!({"events":3,"context_available":true,"phases":{"turn":2},"raw_turns":{"1":1},"allocated_turns":{"1":2}}),
        ] {
            let html = render_context_comparison(Some(&bad), Some(&good));
            assert!(html.contains("accounting incomplete or inconsistent"));
            assert!(html.contains(
                "<td>1</td><td>Unavailable</td><td>Unavailable</td><td>1</td><td>2</td>"
            ));
        }
    }

    #[test]
    fn phase_allocation_matches_classifier_and_envelope() {
        let accounting = |phases: Value, raw: u64, allocated: u64, envelope: bool| {
            let events = phases
                .as_object()
                .unwrap()
                .values()
                .map(|value| value.as_u64().unwrap())
                .sum::<u64>();
            json!({"events":events,"context_available":true,"execution_envelope_available":envelope,
                "phases":phases,"raw_turns":{"1":raw},"allocated_turns":{"1":allocated}})
        };
        for value in [
            accounting(
                json!({"turn":1,"inter-turn":1,"startup":1,"teardown":1,"boundary-crossing":1,"execution-boundary-crossing":1,"outside-execution":1}),
                1,
                4,
                true,
            ),
            accounting(
                json!({"turn":1,"inter-turn":1,"before-first-turn":1,"after-last-turn":1,"boundary-crossing":1}),
                1,
                2,
                false,
            ),
        ] {
            assert!(context_accounting_totals(&value).is_some());
        }
        for value in [
            accounting(json!({"outside-execution":1}), 1, 1, true),
            accounting(json!({"turn":1}), 0, 0, true),
            accounting(json!({"future-unknown":1}), 0, 0, true),
            accounting(json!({"startup":1}), 0, 1, false),
            accounting(json!({"teardown":1}), 0, 1, false),
            accounting(json!({"before-first-turn":1}), 0, 0, true),
            accounting(json!({"boundary-crossing":1}), 0, 1, true),
        ] {
            assert!(context_accounting_totals(&value).is_none(), "{value}");
        }
    }

    #[test]
    fn temporal_summary_reports_denominators_exclusions_and_unknowns() {
        let value = json!({"events":10,"excluded_events":2,"context_available":true,
            "execution_envelope_available":true,"phases":{"turn":3,"inter-turn":4,"outside-execution":2,"clock-unavailable":1},
            "raw_turns":{"1":3},"allocated_turns":{"1":7}});
        let html = context_accounting_summary("Landlock", Some(&value));
        assert!(html.contains(
            "retained eligible 10; unqualified records excluded from the retained input stream 2"
        ));
        assert!(html.contains("raw-turn 3 (30.0%"));
        assert!(html.contains("temporally allocated 7 (70.0%"));
        assert!(html.contains("unallocated 3 (30.0%"));
        assert!(html.contains("including unknown clock or context 1 (10.0%"));
        assert!(html.contains("Attribution is incomplete"));
        assert!(html.contains("clock-unavailable: 1"));
        let empty = json!({"events":0,"context_available":true,"execution_envelope_available":false,"raw_turns":{},"allocated_turns":{},"phases":{}});
        let html = render_context_comparison(Some(&empty), None);
        assert!(html.contains("percentage unavailable: no eligible retained observations"));
        assert!(html.contains("No per-turn counts are available"));
        let unavailable = json!({"events":3,"context_available":false,"raw_turns":{},"allocated_turns":{},"phases":{}});
        let html = render_context_comparison(Some(&unavailable), None);
        assert!(html.contains("turn attribution unavailable"));
        assert!(html.contains("unqualified records excluded from the retained input stream 0"));
        assert!(!html.contains("100.0%"));
        let unverified = json!({"events":3,"excluded_events":1,"source_qualified":false,"context_available":true,"raw_turns":{"1":3},"allocated_turns":{"1":3},"phases":{"turn":3}});
        let html = render_context_comparison(None, Some(&unverified));
        assert!(html.contains("source unverified"));
        assert!(html.contains("not verified eligible counts"));
        assert!(html.contains("1 unqualified records excluded from the retained input stream"));
        assert!(html.contains("not all unqualified raw observations"));
        assert!(!html.contains("100.0%"));
        assert!(!html.contains("<td>3</td>"));
    }

    #[test]
    fn temporal_summary_partitions_raw_windows_without_causal_claims() {
        for (envelope, phases, before, after) in [
            (
                true,
                json!({"turn":2,"boundary-crossing":1,"inter-turn":3,"startup":4,"teardown":5,"outside-execution":6,"execution-boundary-crossing":7,"unclassified":8,"clock-unavailable":9}),
                4,
                5,
            ),
            (
                false,
                json!({"turn":2,"boundary-crossing":1,"inter-turn":3,"before-first-turn":4,"after-last-turn":5,"unclassified":8,"clock-unavailable":9}),
                4,
                5,
            ),
        ] {
            let events = phases
                .as_object()
                .unwrap()
                .values()
                .map(|value| value.as_u64().unwrap())
                .sum::<u64>();
            let allocated = if envelope { 14 } else { 5 };
            let value = json!({"events":events,"excluded_events":0,"source_qualified":true,"context_available":true,
                "execution_envelope_available":envelope,"phases":phases,"raw_turns":{"1":2},"allocated_turns":{"1":allocated}});
            let html = context_accounting_summary("Landlock", Some(&value));
            assert!(html.contains(&format!("wholly inside a turn 2; crossing a turn boundary 1; between turns 3; before first turn {before}; after last turn {after}")));
            assert!(html.contains("unclassified 8; clock or context unavailable 9"));
            assert!(html.contains("Attribution is incomplete"));
        }
        let missing = json!({"events":4,"source_qualified":true,"context_available":false});
        assert!(
            !context_accounting_summary("Landlock", Some(&missing))
                .contains("Raw-window partition")
        );
        let unverified = json!({"events":4,"source_qualified":false,"context_available":true});
        assert!(
            !context_accounting_summary("Landlock", Some(&unverified))
                .contains("Raw-window partition")
        );
        assert!(context_capture_losses("AppArmor", None).contains("unavailable"));
        assert!(
            context_capture_losses("Landlock", Some(&json!({"lost":2})))
                .contains("&quot;lost&quot;:2")
        );
    }

    #[test]
    fn inline_and_paged_landlock_use_identical_context_accounting() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-inline-accounting-",
        )
        .unwrap();
        let details = root.join("landlock-candidate-details");
        fs::create_dir(&details).unwrap();
        let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,"edge_attribution_envelope":{"source":"pi-extension-active-phase-v1","start_ns":55,"end_ns":405},"completed":true,"turn_end_events":2,"total_turns":2,"turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":300,"end_ns":400}]});
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let execution = json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase","clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":50,"exit_bound_ns":450,"phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let events = vec![
            json!({"id":1,"entry_kernel_ns":60,"exit_kernel_ns":70}),
            json!({"id":2,"entry_kernel_ns":120,"exit_kernel_ns":130}),
            json!({"id":3,"entry_kernel_ns":220,"exit_kernel_ns":230}),
            json!({"id":4,"entry_kernel_ns":190,"exit_kernel_ns":210}),
            json!({"id":5,"dispatcher":"file_send_sigiotask","classification":"unavailable","entry_kernel_ns":220,"exit_kernel_ns":230}),
            json!({"id":6,"entry_kernel_ns":40,"exit_kernel_ns":45}),
            json!({"id":7,"entry_kernel_ns":410,"exit_kernel_ns":420}),
        ];
        let encoded = serde_json::to_vec(&json!({"schema_version":1,"events":events})).unwrap();
        fs::write(details.join("page-00001.json"), &encoded).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-candidate-details","events":7,"detail_bytes":encoded.len(),"pages":[{"file":"page-00001.json","count":7,"sha256":format!("{:x}", Sha256::digest(&encoded))}]});
        write_landlock_detail_pages(
            &root,
            0,
            "candidate",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":true})),
        )
        .unwrap();
        let mut paged: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-0-attribution.json")).unwrap(),
        )
        .unwrap();
        let windows = AppArmorPhaseWindows::from_evidence(&root).unwrap();
        let inline =
            serde_json::to_value(landlock_inline_accounting(&events, Some(&windows))).unwrap();
        assert_eq!(paged["verification"]["raw_capture_bound"], true);
        paged.as_object_mut().unwrap().remove("verification");
        assert_eq!(inline, paged);
        assert_eq!(inline["events"], 6);
        assert_eq!(inline["excluded_events"], 1);
        assert_eq!(inline["phases"]["inter-turn"], 1);
        assert_eq!(inline["phases"]["boundary-crossing"], 1);
        assert_eq!(inline["allocated_turns"]["1"], 2);
        assert_eq!(inline["phases"]["before-first-turn"], 2);
        assert_eq!(inline["phases"]["after-last-turn"], 1);
        assert!(inline["phases"].get("outside-execution").is_none());
        assert_eq!(inline["execution_envelope_available"], false);
        let missing_clock = json!({"status":"sigio-classifier-unverifiable","raw_capture_bound":true,"turn_clock_reconciled":false});
        assert!(landlock_source_qualified(Some(&missing_clock)));
        assert!(!landlock_clock_qualified(Some(&missing_clock)));
        let verified = json!({"status":"sigio-classifier-unverifiable","raw_capture_bound":true,"turn_clock_reconciled":true});
        assert!(landlock_clock_qualified(Some(&verified)));
        let legacy = json!({"status":"legacy-unbound","raw_capture_bound":false,"turn_clock_reconciled":true});
        assert!(!landlock_clock_qualified(Some(&legacy)));
        assert!(!landlock_turn_partition_verified(Some(&legacy)));
        for bound in [false, true] {
            for clock in [false, true] {
                let lossy = json!({"status":"verified-retained-with-losses","raw_capture_bound":bound,"turn_clock_reconciled":clock});
                assert_eq!(
                    landlock_turn_partition_verified(Some(&lossy)),
                    bound && clock
                );
            }
        }
        write_landlock_detail_pages(
            &root,
            1,
            "candidate",
            &root,
            &manifest,
            Some(&missing_clock),
        )
        .unwrap();
        let unavailable: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-1-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(unavailable["context_available"], false);
        assert_eq!(unavailable["events"], 6);
        assert_eq!(unavailable["excluded_events"], 1);
        assert_eq!(unavailable["phases"]["clock-or-context-unavailable"], 6);
        write_landlock_detail_pages(&root, 2, "candidate", &root, &manifest, Some(&legacy))
            .unwrap();
        let unbound: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-2-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(unbound["source_qualified"], false);
        assert!(
            context_accounting_summary("Landlock", Some(&unbound)).contains("source unverified")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_renders_mixed_sigio_inline_and_paged_without_promoting_unknowns() {
        use sha2::{Digest, Sha256};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-mixed-report-")
                .unwrap();
        let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,"completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":100,"end_ns":200}]});
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let execution = json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase","clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":50,"exit_bound_ns":250,"phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let manifest = root.join("sweep.toml");
        fs::write(&manifest, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurement_dir = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurement_dir).unwrap();
        fs::write(
            measurement_dir.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(manifest.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        let events = vec![
            json!({"id":1,"dispatcher":"file_open","entry_kernel_ns":110,"exit_kernel_ns":120}),
            json!({"id":2,"dispatcher":"file_send_sigiotask","entry_kernel_ns":130,"exit_kernel_ns":140}),
        ];
        let details = root.join("landlock-candidate-details");
        fs::create_dir(&details).unwrap();
        let bytes = serde_json::to_vec(&json!({"schema_version":1,"events":events})).unwrap();
        fs::write(details.join("page-00001.json"), &bytes).unwrap();
        let pages = json!({"schema_version":1,"directory":"landlock-candidate-details","events":2,"detail_bytes":bytes.len(),"pages":[{"file":"page-00001.json","count":2,"sha256":format!("{:x}", Sha256::digest(&bytes))}]});
        for paged in [false, true] {
            for (bound, clock) in [(true, true), (true, false), (false, true)] {
                let docs = &mut prepared.data.rows[0].collector_documents;
                docs.insert("agent-turns".into(), boundaries.clone());
                docs.insert("execution-window".into(), execution.clone());
                let mut analysis = json!({"collector":"landlock","status":"observed-partial","candidate_interface_events":events});
                if paged {
                    analysis["candidate_interface_events"] = json!([]);
                    analysis["candidate_event_pages"] = pages.clone();
                }
                docs.insert("landlock-analysis".into(), analysis);
                docs.insert("landlock-page-directory".into(), json!(root));
                docs.insert("landlock-raw-verification".into(), json!({"status":"sigio-classifier-unverifiable","raw_capture_bound":bound,"turn_clock_reconciled":clock,"classification_complete":false}));
                let stage = root.join(format!("stage-{paged}-{bound}-{clock}"));
                fs::create_dir(&stage).unwrap();
                write_landlock_report(&stage, &prepared).unwrap();
                write_turn_report(&stage, &prepared).unwrap();
                let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
                let turns = fs::read_to_string(stage.join("agent-turn-report.html")).unwrap();
                assert!(turns.contains("Security collector observations by agent"));
                assert!(turns.contains("<h3>fixture</h3>"));
                assert_eq!(turns.contains("raw-turn 1 (100.0%"), bound && clock);
                let accounting: Value = serde_json::from_slice(
                    &fs::read(stage.join("landlock-candidate-0-attribution.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(accounting["events"], 1);
                assert_eq!(accounting["excluded_events"], 1);
                assert_eq!(accounting["context_available"], bound && clock);
                assert_eq!(accounting["verification"]["raw_capture_bound"], bound);
                assert_eq!(
                    accounting["verification"]["observation_completeness"],
                    "unproven"
                );
                assert_eq!(
                    html.contains("No collection-time capture digest is available"),
                    !bound
                );
                assert!(html.contains("not all unqualified raw observations"));
                if bound && clock {
                    assert!(html.contains("raw-turn 1 (100.0%"));
                } else if bound {
                    assert!(html.contains("turn attribution unavailable"));
                } else {
                    assert!(html.contains("source unverified"));
                    assert!(!html.contains("raw-turn 1 (100.0%"));
                }
            }
        }
        // Current classifiers omit SIGIO before publishing the candidate
        // stream. Zero exclusions here must not claim zero raw SIGIO events.
        for paged in [false, true] {
            let docs = &mut prepared.data.rows[0].collector_documents;
            let mut analysis = json!({"collector":"landlock","status":"observed-partial","candidate_interface_events":[events[0]]});
            if paged {
                let bytes =
                    serde_json::to_vec(&json!({"schema_version":1,"events":[events[0]]})).unwrap();
                fs::write(details.join("page-00001.json"), &bytes).unwrap();
                analysis["candidate_interface_events"] = json!([]);
                analysis["candidate_event_pages"] = json!({"schema_version":1,"directory":"landlock-candidate-details","events":1,"detail_bytes":bytes.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&bytes))}]});
            }
            docs.insert("landlock-analysis".into(), analysis);
            docs.insert("landlock-raw-verification".into(), json!({"status":"sigio-classifier-unverifiable","raw_capture_bound":true,"turn_clock_reconciled":true,"classification_complete":false}));
            let stage = root.join(format!("stage-current-{paged}"));
            fs::create_dir(&stage).unwrap();
            write_landlock_report(&stage, &prepared).unwrap();
            let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
            let accounting: Value = serde_json::from_slice(
                &fs::read(stage.join("landlock-candidate-0-attribution.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(accounting["excluded_events"], 0);
            assert!(html.contains("unqualified records excluded from the retained input stream 0"));
            assert!(html.contains("not all unqualified raw observations"));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn landlock_hook_page_exposes_exempt_event_without_inventing_turn() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-hook-page-")
            .unwrap();
        let details = root.join("landlock-hook-details");
        fs::create_dir(&details).unwrap();
        let encoded = serde_json::to_vec(&json!({"schema_version":1,"events":[{"id":1,"classification":"exempt","entry_kernel_ns":10,"exit_kernel_ns":20}]})).unwrap();
        fs::write(details.join("page-00001.json"), &encoded).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-hook-details","events":1,"detail_bytes":encoded.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&encoded))}]});
        write_landlock_detail_pages(
            &root,
            0,
            "hook",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":false})),
        )
        .unwrap();
        let html = fs::read_to_string(root.join("landlock-hook-0-0.html")).unwrap();
        assert!(html.contains("exempt"));
        let data: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-hook-0-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(data["events"][0]["partition"], "hook");
        assert!(data["events"][0]["context"].is_null());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn landlock_hook_page_corrects_historical_setter_provenance() {
        use sha2::{Digest, Sha256};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-setter-page-")
                .unwrap();
        let details = root.join("landlock-hook-details");
        fs::create_dir(&details).unwrap();
        let encoded = serde_json::to_vec(&json!({"schema_version":1,"events":[{"id":1,"source_context":{"kind":"registered-file-owner","registered_kernel_ns":19,"actor_is_owner_not_delivery_task":true},"operation_attributes":{"kind":"async-signal","owner_same_thread_group":false}}]})).unwrap();
        fs::write(details.join("page-00001.json"), &encoded).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-hook-details","events":1,"detail_bytes":encoded.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&encoded))}]});
        write_landlock_detail_pages(
            &root,
            0,
            "hook",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":false})),
        )
        .unwrap();
        let html = fs::read_to_string(root.join("landlock-hook-0-0.html")).unwrap();
        assert!(html.contains("file-owner-setter"));
        assert!(html.contains("setter_same_thread_group"));
        assert!(!html.contains("registered-file-owner"));
        assert!(!html.contains("actor_is_owner_not_delivery_task"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn landlock_detail_page_links_json_and_labels_candidate_partition() {
        use sha2::{Digest, Sha256};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-context-page-")
                .unwrap();
        let details = root.join("landlock-candidate-details");
        fs::create_dir(&details).unwrap();
        let encoded = serde_json::to_vec(&json!({"schema_version":1,"events":[{"id":1}]})).unwrap();
        fs::write(details.join("page-00001.json"), &encoded).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-candidate-details","events":1,"detail_bytes":encoded.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&encoded))}]});
        write_landlock_detail_pages(
            &root,
            0,
            "candidate",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":false})),
        )
        .unwrap();
        let html = fs::read_to_string(root.join("landlock-candidate-0-0.html")).unwrap();
        assert!(html.contains("href=\"landlock-candidate-0-0-attribution.json\""));
        let data: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-0-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(data["events"][0]["partition"], "candidate");
        assert!(data["events"][0]["context"].is_null());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn landlock_candidate_page_uses_verified_nonzero_clock_offset() {
        use sha2::{Digest, Sha256};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-clock-page-")
                .unwrap();
        let details = root.join("landlock-candidate-details");
        fs::create_dir(&details).unwrap();
        let boundaries = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":1,"kernel_monotonic_offset_nanos":0,"completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":1000000050u64,"end_ns":1000000250u64}]});
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":1,"offset_nanos":0});
        let execution = json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase","clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":1000000000u64,"exit_bound_ns":1000000300u64,"phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let encoded = serde_json::to_vec(&json!({"schema_version":1,"events":[{"id":1,"entry_kernel_ns":100,"exit_kernel_ns":200}]})).unwrap();
        fs::write(details.join("page-00001.json"), &encoded).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-candidate-details","events":1,"detail_bytes":encoded.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&encoded))}]});
        write_landlock_detail_pages(
            &root,
            0,
            "candidate",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":true})),
        )
        .unwrap();
        let data: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-0-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(data["events"][0]["context"]["turn"], 1);
        write_landlock_detail_pages(
            &root,
            1,
            "candidate",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":false})),
        )
        .unwrap();
        let data: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-candidate-1-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert!(data["events"][0]["context"].is_null());
        let hook_dir = root.join("landlock-hook-details");
        fs::create_dir(&hook_dir).unwrap();
        fs::write(hook_dir.join("page-00001.json"), &encoded).unwrap();
        let mut hook_manifest = manifest.clone();
        hook_manifest["directory"] = json!("landlock-hook-details");
        write_landlock_detail_pages(
            &root,
            2,
            "hook",
            &root,
            &hook_manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":true})),
        )
        .unwrap();
        let data: Value = serde_json::from_slice(
            &fs::read(root.join("landlock-hook-2-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(data["events"][0]["context"]["turn"], 1);
        assert_eq!(data["events"][0]["context"]["causal_ownership"], "unknown");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn historical_complete_claims_do_not_prove_shutdown_completeness() {
        for status in [
            "observed-complete",
            "observed-partial",
            "observed-incomplete",
        ] {
            let document = json!({"collector":"landlock"});
            let coverage = json!({"status":status,"complete_for_available_surface":true,
                "integrity":{"reader_drained":true}});
            let explanation = landlock_qualification(&document, &coverage);
            assert!(explanation.contains("shutdown callback quiescence is unproven"));
            assert!(!explanation.contains("complete bounded CO-RE evidence"));
        }
        assert!(
            landlock_verification_explanation("verified")
                .contains("does not prove complete observation")
        );
        let apparmor = render_apparmor_section(
            Some(&json!({"status":"attached-symbol-observations",
            "captured_hook_events":0,"coverage":{"reader_drained":true}})),
            None,
            None,
        );
        assert!(apparmor.contains("Shutdown completeness is unproven"));
        assert!(apparmor.contains("zero does not establish absence"));
    }

    #[test]
    fn legacy_landlock_verification_warning_explains_missing_identity_binding() {
        let explanation = landlock_verification_explanation("legacy-unbound");
        assert!(explanation.contains("no collection-time capture digest"));
        assert!(explanation.contains("original capture identity cannot be verified"));
        assert_ne!(explanation, landlock_verification_explanation("verified"));
    }

    #[test]
    fn opt_in_apparmor_browser_fixture() {
        let Some(output) = std::env::var_os("ASB_TEST_APPARMOR_BROWSER_FIXTURE") else {
            return;
        };
        let root = std::path::PathBuf::from(output);
        let details = root.join("details");
        std::fs::create_dir_all(&details).unwrap();
        let events = [
            serde_json::json!({"id":1,"hook_id":0,"turn":null,"adjacent_turns":[1,2],"attribution":"crosses-turn-boundary","hook":"audit"}),
            serde_json::json!({"id":2,"hook_id":0,"turn":null,"adjacent_turns":[],"attribution":"outside-completed-turn","hook":"audit"}),
            serde_json::json!({"id":3,"hook_id":1,"turn":1,"adjacent_turns":[],"attribution":"whole-interval-time-window","hook":"file_open"}),
        ];
        let mut pages = Vec::new();
        for (index, event) in events.iter().enumerate() {
            use sha2::{Digest, Sha256};
            let name = format!("page-{:05}.json", index + 1);
            let text = serde_json::to_string(&serde_json::json!({"events":[event]})).unwrap();
            std::fs::write(details.join(&name), &text).unwrap();
            pages.push(serde_json::json!({"file":name,"count":1,"sha256":format!("{:x}", Sha256::digest(text.as_bytes()))}));
        }
        write_apparmor_detail_pages(&root, 0, &serde_json::json!({"measurement_directory":root,"manifest":{"directory":"details","pages":pages}})).unwrap();
    }

    #[test]
    fn apparmor_turn_filters_include_crossing_adjacent_turns() {
        assert_eq!(
            apparmor_event_turns(&serde_json::json!({"turn":null,"adjacent_turns":[1,2]})),
            [1, 2].into_iter().collect()
        );
        assert_eq!(
            apparmor_event_turns(&serde_json::json!({"turn":3,"adjacent_turns":[]})),
            [3].into_iter().collect()
        );
        assert!(
            apparmor_event_turns(&serde_json::json!({"turn":null,"adjacent_turns":[]})).is_empty()
        );
    }

    #[test]
    fn apparmor_filter_script_executes_raw_phase_and_navigation_cases() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/compare");
        let result = std::process::Command::new("node")
            .arg(directory.join("apparmor_filters.test.js"))
            .arg(directory.join("apparmor_filters.js"))
            .output();
        match result {
            Ok(output) => assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("node unavailable; AppArmor browser-filter test skipped")
            }
            Err(error) => panic!("cannot run AppArmor browser-filter test: {error}"),
        }
    }

    #[test]
    fn apparmor_phase_view_preserves_raw_turns_and_ambiguous_intervals() {
        use crate::measurements::turns::Boundaries;
        let raw: Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]
        })).unwrap();
        let phase = raw.with_edge_attribution_envelope(Some(
            crate::measurements::turns::EdgeAttributionEnvelope {
                source: "asb-controller-execution-phase-v1".into(),
                start_ns: 90,
                end_ns: 310,
            },
        ));
        let timeline = crate::measurements::turns::ContextTimeline::new(
            &raw,
            phase.edge_attribution_envelope.clone(),
        )
        .unwrap();
        let windows = AppArmorPhaseWindows {
            raw,
            phase,
            timeline,
        };
        let event = |start, end| serde_json::json!({"normalized_interval_ns":[start,end]});
        assert_eq!(
            windows.classify(&event(100, 200)),
            (Some(1), "raw-turn-window")
        );
        assert_eq!(
            windows.classify(&event(90, 100)),
            (None, "execution-edge-window")
        );
        assert_eq!(
            windows.classify(&event(300, 310)),
            (None, "execution-edge-window")
        );
        assert_eq!(
            windows.classify(&event(200, 210)),
            (None, "outside-or-crossing")
        );
        assert_eq!(
            windows.classify(&event(199, 211)),
            (None, "outside-or-crossing")
        );
        assert_eq!(
            windows.classify(&event(89, 91)),
            (None, "outside-or-crossing")
        );
        assert_eq!(windows.classify(&event(1, 1)), (None, "clock-unavailable"));
        for sample in [
            event(100, 200),
            event(90, 100),
            event(200, 210),
            event(1, 1),
        ] {
            let context = windows.context(&sample);
            assert_eq!(
                AppArmorPhaseWindows::classify_context(&context),
                windows.classify(&sample)
            );
        }
        assert_eq!(
            windows.classify(&serde_json::json!({})),
            (None, "clock-unavailable")
        );
        assert_eq!(windows.raw.turns[0].start_ns, 100);
        let turns = windows.phase.attribution_turns();
        let overlap =
            |start, end| AppArmorPhaseWindows::overlapping_turns(&turns, &event(start, end), None);
        assert_eq!(overlap(89, 91), [1].into_iter().collect());
        assert_eq!(overlap(199, 211), [1, 2].into_iter().collect());
        assert!(overlap(200, 210).is_empty());
        assert!(overlap(310, 311).is_empty());
        assert!(overlap(100, 100).is_empty());
        assert!(
            AppArmorPhaseWindows::overlapping_turns(&turns, &serde_json::json!({}), None)
                .is_empty()
        );
    }

    #[test]
    fn apparmor_phase_view_requires_valid_independent_clock_witnesses() {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&parent).unwrap();
        let root = crate::fixture_namespace::allocate(&parent, "apparmor-phase-").unwrap();
        assert!(AppArmorPhaseWindows::from_evidence(&root).is_none());
        let witness =
            serde_json::json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let mut raw = serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":1,"total_turns":1,"turns":[{"index":1,"start_ns":100,"end_ns":200}]});
        let mut execution = serde_json::json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase",
            "clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":90,"exit_bound_ns":210,
            "phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("agent-turns.json"), raw.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let legacy = AppArmorPhaseWindows::from_evidence(&root).unwrap();
        assert!(legacy.phase.edge_attribution_envelope.is_none());
        assert_eq!(
            legacy
                .timeline
                .classify(&legacy.raw.clock_domain, 85, 88)
                .phase,
            "before-first-turn"
        );
        assert_eq!(
            legacy
                .timeline
                .classify(&legacy.raw.clock_domain, 91, 95)
                .phase,
            "before-first-turn"
        );
        assert_eq!(
            legacy
                .timeline
                .classify(&legacy.raw.clock_domain, 201, 205)
                .phase,
            "after-last-turn"
        );
        raw["edge_attribution_envelope"] =
            serde_json::json!({"source":"pi-extension-active-phase-v1","start_ns":80,"end_ns":220});
        fs::write(root.join("agent-turns.json"), raw.to_string()).unwrap();
        let adapter = AppArmorPhaseWindows::from_evidence(&root).unwrap();
        assert!(adapter.phase.edge_attribution_envelope.is_none());
        for (start, end, expected) in [
            (75, 79, "before-first-turn"),
            (85, 88, "before-first-turn"),
            (201, 205, "after-last-turn"),
            (221, 225, "after-last-turn"),
        ] {
            let context = adapter
                .timeline
                .classify(&adapter.raw.clock_domain, start, end);
            assert_eq!((context.phase, context.allocated_turn), (expected, None));
        }
        raw.as_object_mut()
            .unwrap()
            .remove("edge_attribution_envelope");
        fs::write(root.join("agent-turns.json"), raw.to_string()).unwrap();
        execution["scope"] = serde_json::json!("native-execution");
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let native = AppArmorPhaseWindows::from_evidence(&root).unwrap();
        assert_eq!(
            native
                .timeline
                .classify(&native.raw.clock_domain, 110, 120)
                .turn,
            Some(1)
        );
        assert_eq!(
            native
                .timeline
                .classify(&native.raw.clock_domain, 90, 95)
                .turn,
            None
        );
        let before = native.timeline.classify(&native.raw.clock_domain, 90, 95);
        let after = native.timeline.classify(&native.raw.clock_domain, 201, 205);
        assert_eq!(
            (before.phase, before.allocated_turn),
            ("before-first-turn", None)
        );
        assert_eq!(
            (after.phase, after.allocated_turn),
            ("after-last-turn", None)
        );
        let mut counts = ContextAccounting::default();
        for context in [
            &before,
            &native.timeline.classify(&native.raw.clock_domain, 110, 120),
            &after,
        ] {
            counts.observe(Some(context));
        }
        assert_eq!(counts.allocated_turns.get(&1), Some(&1));
        execution["scope"] = serde_json::json!("verified-native-agent-principal-lifetime");
        execution["root"] = serde_json::json!({"pid":1,"start_time_ticks":1});
        execution["live_observations"] = serde_json::json!(2);
        execution["release_bound_ns"] = serde_json::json!(91);
        execution["start_bound_ns"] = serde_json::json!(92);
        execution["end_bound_ns"] = serde_json::json!(208);
        execution["exit_bound_ns"] = serde_json::json!(209);
        execution["controller_phase"] = serde_json::json!({"schema_version":1,
            "scope":"controller-observed-execution-phase","clock":"CLOCK_MONOTONIC",
            "start_ns":90,"end_ns":210});
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let native = AppArmorPhaseWindows::from_evidence(&root).unwrap();
        let before = native.timeline.classify(&native.raw.clock_domain, 90, 95);
        let after = native.timeline.classify(&native.raw.clock_domain, 201, 205);
        assert_eq!((before.phase, before.allocated_turn), ("startup", Some(1)));
        assert_eq!((after.phase, after.allocated_turn), ("teardown", Some(1)));
        assert_eq!(native.raw.turns[0].start_ns, 100);
        for (field, invalid) in [
            ("release_bound_ns", 89),
            ("start_bound_ns", 90),
            ("end_bound_ns", 92),
            ("exit_bound_ns", 207),
            ("exit_bound_ns", 211),
        ] {
            let mut contradictory = execution.clone();
            contradictory[field] = serde_json::json!(invalid);
            fs::write(
                root.join("execution-window.json"),
                contradictory.to_string(),
            )
            .unwrap();
            let partial = AppArmorPhaseWindows::from_evidence(&root).unwrap();
            let before = partial.timeline.classify(&partial.raw.clock_domain, 90, 95);
            assert_eq!(
                (before.phase, before.allocated_turn),
                ("before-first-turn", None)
            );
        }
        execution["scope"] = serde_json::json!("controller-observed-execution-phase");
        execution["phase_clock_end"]["offset_seconds"] = serde_json::json!(1);
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert!(AppArmorPhaseWindows::from_evidence(&root).is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apparmor_phase_filter_indexes_edge_and_crossing_without_rewriting_raw() {
        use sha2::{Digest, Sha256};
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&parent).unwrap();
        let root = crate::fixture_namespace::allocate(&parent, "apparmor-phase-filter-").unwrap();
        let details = root.join("details");
        fs::create_dir(&details).unwrap();
        let witness =
            serde_json::json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let raw = serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "edge_attribution_envelope":{"source":"pi-extension-active-phase-v1","start_ns":90,"end_ns":310},
            "completed":true,"turn_end_events":2,"total_turns":2,"turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]});
        let execution = serde_json::json!({"schema_version":1,"status":"observed","scope":"verified-native-agent-principal-lifetime",
            "clock":"CLOCK_MONOTONIC","root":{"pid":1,"start_time_ticks":1},"live_observations":2,"release_bound_ns":91,"start_bound_ns":92,"end_bound_ns":308,"exit_bound_ns":309,
            "controller_phase":{"schema_version":1,"scope":"controller-observed-execution-phase","clock":"CLOCK_MONOTONIC","start_ns":90,"end_ns":310},
            "phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("agent-turns.json"), raw.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let events = [
            serde_json::json!({"id":1,"hook_id":0,"turn":null,"adjacent_turns":[],"normalized_interval_ns":[91,95]}),
            serde_json::json!({"id":2,"hook_id":0,"turn":null,"adjacent_turns":[1,2],"normalized_interval_ns":[199,211]}),
            serde_json::json!({"id":3,"hook_id":1,"turn":1,"adjacent_turns":[],"normalized_interval_ns":[110,120]}),
            serde_json::json!({"id":4,"hook_id":0,"turn":null,"adjacent_turns":[],"normalized_interval_ns":[301,305]}),
        ];
        let mut pages = Vec::new();
        for (index, event) in events.iter().enumerate() {
            let name = format!("page-{:05}.json", index + 1);
            let text = serde_json::json!({"events":[event]}).to_string();
            fs::write(details.join(&name), &text).unwrap();
            pages.push(serde_json::json!({"file":name,"count":1,"sha256":format!("{:x}", Sha256::digest(text.as_bytes()))}));
        }
        write_apparmor_detail_pages(&root, 0, &serde_json::json!({"measurement_directory":root,"phase_windows":{"agent_turns":raw,"execution_window":execution},"manifest":{"directory":"details","pages":pages,"events":4,"attribution":{"clock_unavailable":0}}})).unwrap();
        // Exercise the report consumer using the actual checksum-checked page
        // accounting, including the independent clock qualification.
        let sweep = root.join("sweep.toml");
        fs::write(&sweep, "configs=['0.toml']\n").unwrap();
        fs::write(
            root.join("0.toml"),
            "agent='opencode'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            r#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let loaded = source::load_at(sweep.to_str().unwrap(), None, None).unwrap();
        let mut prepared =
            PreparedReport::prepare(ValidatedReport::validate(loaded).unwrap()).unwrap();
        prepared.data.rows[0].collector_documents.insert("apparmor-analysis".into(), json!({"status":"incomplete-live-attach-observations","coverage":{"transport_losses":[1,0,0,0,0]}}));
        prepared.data.rows[0].collector_documents.insert("apparmor-complete-event-details".into(),
            json!({"clock_verified":true,"manifest":{"status":"complete-captured-events","events":4,"audit_events":3}}));
        prepared.data.rows[0]
            .collector_documents
            .get_mut("apparmor-analysis")
            .unwrap()["captured_hook_events"] = json!(4);
        prepared.data.rows[0]
            .collector_documents
            .get_mut("apparmor-analysis")
            .unwrap()["audit_events"] = json!(3);
        prepared.data.rows[0]
            .collector_documents
            .get_mut("apparmor-analysis")
            .unwrap()["retained_audit_events"] = json!(2);
        write_turn_report(&root, &prepared).unwrap();
        let turn_report = fs::read_to_string(root.join("agent-turn-report.html")).unwrap();
        assert!(turn_report.contains("<h3>opencode</h3>"));
        assert!(
            turn_report
                .contains("<td>1</td><td>1</td><td>2</td><td>Unavailable</td><td>Unavailable</td>")
        );
        assert!(
            turn_report
                .contains("<td>2</td><td>0</td><td>1</td><td>Unavailable</td><td>Unavailable</td>")
        );
        assert!(turn_report.contains("incomplete-live-attach-observations"));
        assert!(turn_report.contains("capture loss counters: [1,0,0,0,0]"));
        assert!(turn_report.contains("denominator: 4 captured hook and audit records"));
        assert!(turn_report.contains("Inline audit detail sample: 2 of 3 captured audit records"));
        for invalid_clock in [false, true] {
            let mut phase_execution = execution.clone();
            if invalid_clock {
                phase_execution["phase_clock_end"]["boot_domain"] = json!("c".repeat(64));
            }
            let unqualified = root.join(format!("unqualified-{invalid_clock}"));
            fs::create_dir(&unqualified).unwrap();
            write_apparmor_detail_pages(&unqualified, 0, &json!({"measurement_directory":root,
                "clock_verified":invalid_clock,"phase_windows":{"agent_turns":raw,"execution_window":phase_execution},
                "manifest":{"directory":"details","pages":pages,"events":4,"attribution":{"clock_unavailable":0}}})).unwrap();
            write_turn_report(&unqualified, &prepared).unwrap();
            let html = fs::read_to_string(unqualified.join("agent-turn-report.html")).unwrap();
            assert!(html.contains("turn attribution unavailable"));
            assert!(!html.contains("<td>1</td><td>1</td><td>2"));
        }
        let index = fs::read_to_string(root.join("apparmor-details-0-index.html")).unwrap();
        assert!(index.contains("data-turns=\"\" data-audit-turns=\"\" data-unassigned-turns=\"\""));
        let edge_index = index
            .lines()
            .find(|line| line.contains("Page 1</a>"))
            .unwrap();
        assert!(edge_index.contains(
            "data-phase-turns=\"\" data-phase-audit-turns=\"\" data-phase-unassigned-turns=\"\""
        ));
        assert!(edge_index.contains("data-phase-unassigned-count=\"1\""));
        assert!(index.contains("data-phase-turns=\"1,2\" data-phase-audit-turns=\"1,2\" data-phase-unassigned-turns=\"1,2\""));
        let crossing_index = index
            .lines()
            .find(|line| line.contains("Page 2</a>"))
            .unwrap();
        assert!(crossing_index.contains("data-allocated-turns=\"\" data-allocated-audit-turns=\"\" data-allocated-unassigned-turns=\"1,2\" data-allocated-unassigned-audit-turns=\"1,2\""));
        let edge = fs::read_to_string(root.join("apparmor-details-0-0.html")).unwrap();
        assert!(
            edge.contains("checked against the retained capture and raw lifecycle turn windows")
        );
        assert!(!edge.contains("turn attribution is unavailable"));
        assert!(edge.contains("data-unassigned=\"true\" data-turns=\"\" data-phase-unassigned=\"true\" data-phase-turns=\"\""));
        assert!(edge.contains("Unassigned (execution-edge-window)"));
        assert!(edge.contains("does not assign them to a turn"));
        assert!(edge.contains("data-allocated-unassigned=\"false\" data-allocated-turns=\"1\""));
        let teardown = fs::read_to_string(root.join("apparmor-details-0-3.html")).unwrap();
        assert!(teardown.contains("data-phase-unassigned=\"true\" data-phase-turns=\"\""));
        assert!(teardown.contains("Unassigned (execution-edge-window)"));
        assert!(
            teardown.contains("data-allocated-unassigned=\"false\" data-allocated-turns=\"2\"")
        );
        let crossing = fs::read_to_string(root.join("apparmor-details-0-1.html")).unwrap();
        assert!(crossing.contains("data-unassigned=\"true\" data-turns=\"1,2\" data-phase-unassigned=\"true\" data-phase-turns=\"1,2\""));
        assert!(crossing.contains("data-allocated-unassigned=\"true\" data-allocated-turns=\"\" data-allocated-unassigned-turns=\"1,2\""));
        assert!(crossing.contains("Unassigned (outside-or-crossing)"));

        // A legacy controller receipt and Pi's narrower active phase cannot
        // establish the complete execution edges.
        let legacy_execution = serde_json::json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase",
            "clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":90,"exit_bound_ns":310,
            "phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(
            root.join("execution-window.json"),
            legacy_execution.to_string(),
        )
        .unwrap();
        write_apparmor_detail_pages(&root, 1, &serde_json::json!({"measurement_directory":root,"phase_windows":{"agent_turns":raw,"execution_window":legacy_execution},"manifest":{"directory":"details","pages":pages,"events":4,"attribution":{"clock_unavailable":0}}})).unwrap();
        let legacy: Value = serde_json::from_slice(
            &fs::read(root.join("apparmor-details-1-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(legacy["execution_envelope_available"], false);
        assert_eq!(legacy["phases"]["before-first-turn"], 1);
        assert_eq!(legacy["phases"]["after-last-turn"], 1);
        assert_eq!(legacy["allocated_turns"]["1"], 1);
        assert!(legacy["allocated_turns"].get("2").is_none());
        let legacy_edge = fs::read_to_string(root.join("apparmor-details-1-0.html")).unwrap();
        assert!(legacy_edge.contains("data-allocated-unassigned=\"true\""));
        fs::write(details.join("page-00001.json"), "{}").unwrap();
        let changed = root.join("changed-page");
        fs::create_dir(&changed).unwrap();
        assert!(write_apparmor_detail_pages(&changed, 0, &json!({"measurement_directory":root,
            "phase_windows":{"agent_turns":raw,"execution_window":execution},
            "manifest":{"directory":"details","pages":pages,"events":4,"attribution":{"clock_unavailable":0}}})).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires retained AppArmor replay evidence"]
    fn apparmor_phase_view_reconciles_retained_replay() {
        use sha2::{Digest, Sha256};
        let directory = std::env::var_os("ASB_APPARMOR_REPLAY_MEASUREMENTS")
            .map(std::path::PathBuf::from)
            .expect("ASB_APPARMOR_REPLAY_MEASUREMENTS is required");
        let analysis =
            source::read_apparmor_evidence(&directory, "apparmor-analysis.json", 64 * 1024 * 1024)
                .unwrap();
        let analysis: Value = serde_json::from_slice(&analysis).unwrap();
        let manifest = &analysis["complete_event_details"];
        crate::collectors::adapters::apparmor::verify_report_details(&directory, manifest).unwrap();
        let windows = AppArmorPhaseWindows::from_evidence(&directory).unwrap();
        let mut counts = [0u64; 4];
        let mut audit = [0u64; 4];
        for page in manifest["pages"].as_array().unwrap() {
            let name = page["file"].as_str().unwrap();
            let data = source::read_apparmor_detail_page(
                &directory.join(manifest["directory"].as_str().unwrap()),
                name,
            )
            .unwrap();
            assert_eq!(
                page["sha256"].as_str(),
                Some(format!("{:x}", Sha256::digest(data.as_bytes())).as_str())
            );
            let document: Value = serde_json::from_str(&data).unwrap();
            for event in document["events"].as_array().unwrap() {
                let bucket = match windows.classify(event).1 {
                    "raw-turn-window" => 0,
                    "execution-edge-window" => 1,
                    "outside-or-crossing" => 2,
                    _ => 3,
                };
                counts[bucket] += 1;
                if event["hook_id"] == 0 {
                    audit[bucket] += 1;
                }
            }
        }
        assert_eq!(
            counts.iter().sum::<u64>(),
            manifest["events"].as_u64().unwrap()
        );
        if let Some(recorded_audits) = manifest["audit_events"].as_u64() {
            assert_eq!(audit.iter().sum::<u64>(), recorded_audits);
        }
        eprintln!("AppArmor phase partition all={counts:?}, audit={audit:?}");
    }

    #[test]
    fn apparmor_index_streams_many_pages_and_preserves_filter_links() {
        use sha2::{Digest, Sha256};
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&parent).unwrap();
        let root = crate::fixture_namespace::allocate(&parent, "apparmor-index-").unwrap();
        let details = root.join("details");
        fs::create_dir(&details).unwrap();
        let mut pages = Vec::new();
        for index in 0..256 {
            let name = format!("page-{:05}.json", index + 1);
            let event = serde_json::json!({"id":index+1,"hook_id":0,"turn":null,
                "adjacent_turns":[index+1,index+2],"attribution":"crosses-turn-boundary","hook":"audit"});
            let text = serde_json::to_string(&serde_json::json!({"events":[event]})).unwrap();
            fs::write(details.join(&name), &text).unwrap();
            pages.push(serde_json::json!({"file":name,"count":1,"sha256":format!("{:x}", Sha256::digest(text.as_bytes()))}));
        }
        let document = serde_json::json!({"measurement_directory":root,"manifest":{"directory":"details","pages":pages}});
        write_apparmor_detail_pages(&root, 4, &document).unwrap();
        let index = fs::read_to_string(root.join("apparmor-details-4-index.html")).unwrap();
        assert_eq!(index.matches("class=\"apparmor-page\"").count(), 256);
        assert!(
            index.contains(
                "data-turns=\"1,2\" data-audit-turns=\"1,2\" data-unassigned-turns=\"1,2\""
            )
        );
        assert!(index.contains("href=\"apparmor-details-4-255.html\">Page 256"));
        assert!(index.contains("params.get('unassigned')"));
        assert!(index.contains("data-phase-unassigned-count=\"1\""));
        assert!(index.contains("data-phase-turns=\"\""));
        let last = fs::read_to_string(root.join("apparmor-details-4-255.html")).unwrap();
        assert!(last.contains("href=\"apparmor-details-4-index.html\""));
        assert!(last.contains("href=\"apparmor-details-4-255-attribution.json\""));
        assert!(last.contains("href=\"apparmor-details-4-254.html\""));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apparmor_index_empty_and_write_failure_do_not_succeed_silently() {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&parent).unwrap();
        let root = crate::fixture_namespace::allocate(&parent, "apparmor-index-error-").unwrap();
        let empty = serde_json::json!({"measurement_directory":root,"manifest":{"directory":"details","pages":[]}});
        write_apparmor_detail_pages(&root, 1, &empty).unwrap();
        assert!(!root.join("apparmor-details-1-index.html").exists());
        let blocked = root.join("apparmor-details-1-index.html");
        fs::create_dir(&blocked).unwrap();
        let accounting: Value = serde_json::from_slice(
            &fs::read(root.join("apparmor-details-1-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(accounting["events"], 0);
        assert_eq!(accounting["context_available"], false);
        let nonempty = serde_json::json!({"measurement_directory":root,"manifest":{"directory":"details","pages":[{}]}});
        assert!(write_apparmor_detail_pages(&root, 1, &nonempty).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supervisor_observations_show_quality_and_unmatched_counts() {
        let report = serde_json::json!({"status":"partial","collectors":{
            "apparmor":{"status":"partial","quality":"unqualified-live-attach","observed":3,"assigned":[{"turn":2,"hook_id":7,"count":1}],"unmatched":{"outside-observed-window":2}},
            "landlock":{"status":"unavailable","reason":"not recorded"}
        }});
        let html = render_supervisor_observations(Some(&report));
        assert!(html.contains("not causal attribution"));
        assert!(html.contains("outside-observed-window: 2"));
        assert!(html.contains("Unavailable: not recorded"));
        assert!(html.contains("<td>2</td><td>7</td><td>1</td>"));
        assert!(render_supervisor_observations(None).is_empty());
    }

    #[test]
    fn replay_apply_report_renders_operation_counts_and_receipt_as_unverified() {
        let join = serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":1,"assigned":[{"turn":1,"hook":7,"count":1}],"unmatched":{},
            "operations":[{"turn":1,"semantic_operation":"turn-1-tool-1","ordinal":0,"snapshot_sequence":2,"hook":7,"count":1}],
            "apply_receipt":{"status":"observed-operations-matched-unverified","matching_operations":1,"observed_operations":1,"receipt_without_observed_hooks":2,"receipt_completed_without_ordinal":3}});
        let html = render_streamed_apply_observation(&join);
        assert!(
            html.contains(
                "<td>1</td><td>turn-1-tool-1</td><td>0</td><td>2</td><td>7</td><td>1</td>"
            )
        );
        assert!(html.contains("not observations of the original agent tool"));
        assert!(html.contains("Previously recorded, unverified apply receipt comparison"));
        assert!(html.contains("receipt is not revalidated when this report is generated"));
        assert!(html.contains("matched 1 of 1 operations with observed hooks; 2 completed receipt operations with known ordinals had no matched observed hooks; 3 completed receipt operations had unknown ordinals"));
        assert!(html.contains("not proof of completeness or causality"));
        let mut legacy = join;
        legacy["operations"][0]
            .as_object_mut()
            .unwrap()
            .remove("semantic_operation");
        assert!(render_streamed_apply_observation(&legacy).contains("<td>unavailable</td>"));
    }

    #[test]
    fn replay_apply_report_labels_acknowledged_descendants() {
        let join = serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":1,"assigned":[],"unmatched":{"outside-observed-apply":1},
            "acknowledged_replay_descendants":{"status":"partial","assigned":[{"turn":1,"hook":7,"count":1}]}});
        let html = render_streamed_apply_observation(&join);
        assert!(html.contains("Acknowledged replay descendant observations"));
        assert!(html.contains("not original agent-tool execution"));
        assert!(html.contains("<td>1</td><td>7</td><td>1</td>"));
        let mut malformed = join;
        malformed["acknowledged_replay_descendants"]["assigned"] = serde_json::json!([{}]);
        assert!(render_streamed_apply_observation(&malformed).contains("unavailable or invalid"));
    }

    #[test]
    fn landlock_turn_details_keep_unassigned_events_and_escape_fields() {
        let collector = serde_json::json!({"events":[
            {"id":7,"turn":1,"name":"file_open","start_ns":10,"end_ns":12,
             "fields":{"interfaces":["read<script>"]}}
        ],"unattributed_events":[
            {"id":8,"name":"path_mkdir","start_ns":19,"end_ns":21,
             "reason":"crosses-turn-boundary","adjacent_turns":[1,2],"fields":{"actor":{"pid":42}}},
            {"id":9,"name":"socket_bind","start_ns":40,"end_ns":41,
             "reason":"outside-completed-turn","adjacent_turns":[],"fields":{}}
        ],"source_evidence":{"clock_domain":"test-clock","events_observed":3}});
        let document = serde_json::json!({"phase_enrichment_applies_to":[],"clock_domain":"test-clock","total_turns":2,"turns":[
            {"index":1,"start_ns":1,"end_ns":20},{"index":2,"start_ns":20,"end_ns":40}
        ]});
        let html =
            render_landlock_event_attribution(Some(&collector), Some(&document), "landlock", false);
        assert!(html.contains("<td>7</td><td>1</td><td>whole-interval-time-window</td>"));
        assert!(html.contains("<td>8</td><td>Unavailable</td><td>crosses-turn-boundary</td>"));
        assert!(html.contains("<td>9</td><td>Unavailable</td><td>outside-completed-turn</td>"));
        assert!(html.contains("read&lt;script&gt;"));
        assert!(!html.contains("read<script>"));
        assert!(html.contains("not proof of causal ownership"));
        assert!(html.contains("not independently revalidated"));
        let verified =
            render_landlock_event_attribution(Some(&collector), Some(&document), "landlock", true);
        assert!(verified.contains("reconciled against the retained raw capture"));
        assert!(!verified.contains("not independently revalidated"));
    }

    #[test]
    fn landlock_turn_details_reject_ambiguous_or_malformed_attribution() {
        let document = serde_json::json!({"phase_enrichment_applies_to":[],"clock_domain":"test-clock","total_turns":1,"turns":[
            {"index":1,"start_ns":1,"end_ns":20}
        ]});
        for mut collector in [
            serde_json::json!({"events":[{"id":1,"turn":1,"start_ns":2,"end_ns":3}],"unattributed_events":[{"id":1,"start_ns":20,"end_ns":21,"reason":"outside-completed-turn","adjacent_turns":[]}]}),
            serde_json::json!({"events":[{"id":1,"turn":0,"start_ns":2,"end_ns":3}],"unattributed_events":[]}),
            serde_json::json!({"events":[],"unattributed_events":[{"id":2,"turn":1,"start_ns":20,"end_ns":21,"reason":"outside-completed-turn","adjacent_turns":[]}]}),
            serde_json::json!({"events":[],"unattributed_events":[{"id":2,"start_ns":20,"end_ns":21,"reason":"invented","adjacent_turns":[]}]}),
            serde_json::json!({"events":[{"id":3,"turn":1,"start_ns":19,"end_ns":21}],"unattributed_events":[]}),
        ] {
            let total = collector["events"].as_array().unwrap().len()
                + collector["unattributed_events"].as_array().unwrap().len();
            collector["source_evidence"] =
                serde_json::json!({"clock_domain":"test-clock","events_observed":total});
            let html = render_landlock_event_attribution(
                Some(&collector),
                Some(&document),
                "landlock",
                false,
            );
            assert!(html.contains("invalid or duplicated"));
            assert!(!html.contains("<table>"));
        }
        assert!(
            render_landlock_event_attribution(None, Some(&document), "landlock", false).is_empty()
        );
    }

    #[test]
    fn landlock_turn_details_require_complete_counted_partition() {
        let document = serde_json::json!({"clock_domain":"test-clock","total_turns":1,"turns":[{"index":1,"start_ns":1,"end_ns":20}]});
        for collector in [
            serde_json::json!({"events":[],"source_evidence":{"events_observed":0}}),
            serde_json::json!({"events":[],"unattributed_events":null,"source_evidence":{"events_observed":0}}),
            serde_json::json!({"events":[],"unattributed_events":[],"source_evidence":{"events_observed":1}}),
            serde_json::json!({"events":[],"unattributed_events":[],"source_evidence":{}}),
        ] {
            let html = render_landlock_event_attribution(
                Some(&collector),
                Some(&document),
                "landlock",
                false,
            );
            assert!(html.contains("unavailable"));
            assert!(!html.contains("<table>"));
        }
    }

    #[test]
    fn landlock_turn_scope_requires_unambiguous_metadata() {
        for collector in ["landlock", "landlock-filesystem-diagnostic"] {
            assert_eq!(
                landlock_turn_scope(&json!({"phase_enrichment_applies_to":[]}), collector),
                Some(LandlockTurnScope::Raw)
            );
            assert_eq!(
                landlock_turn_scope(
                    &json!({"phase_enrichment_applies_to":[],"landlock_turn_attribution":"raw-logical-v1"}),
                    collector
                ),
                Some(LandlockTurnScope::Raw)
            );
            assert_eq!(
                landlock_turn_scope(
                    &json!({"phase_enrichment_applies_to":[collector]}),
                    collector
                ),
                Some(LandlockTurnScope::Legacy)
            );
            for value in [
                json!({}),
                json!({"phase_enrichment_applies_to":null}),
                json!({"phase_enrichment_applies_to":[collector,collector]}),
                json!({"phase_enrichment_applies_to":[],"landlock_turn_attribution":false}),
                json!({"phase_enrichment_applies_to":[collector],"landlock_turn_attribution":"raw-logical-v1"}),
            ] {
                assert_eq!(
                    landlock_turn_scope(&value, collector),
                    Some(LandlockTurnScope::Unknown)
                );
            }
        }
        assert_eq!(landlock_turn_scope(&json!({}), "other"), None);
        assert_eq!(
            landlock_turn_scope(&json!({}), "apparmor"),
            Some(LandlockTurnScope::Unknown)
        );
        assert_eq!(
            landlock_turn_scope(&json!({"phase_enrichment_applies_to":[]}), "apparmor"),
            Some(LandlockTurnScope::Raw)
        );
        assert_eq!(
            landlock_turn_scope(
                &json!({"phase_enrichment_applies_to":["apparmor"]}),
                "apparmor"
            ),
            Some(LandlockTurnScope::Legacy)
        );
        assert_eq!(
            landlock_turn_scope(
                &json!({"phase_enrichment_applies_to":["apparmor","apparmor"]}),
                "apparmor"
            ),
            Some(LandlockTurnScope::Unknown)
        );
    }

    #[test]
    fn failed_collector_receipt_suppresses_stale_analysis() {
        let mut documents = BTreeMap::new();
        documents.insert(
            "apparmor-analysis".into(),
            serde_json::json!({"status":"attached-symbol-observations","observations":[{"id":1}]}),
        );
        assert_eq!(
            usable_collector_document(&documents, "apparmor", "apparmor-analysis").unwrap()["observations"]
                [0]["id"],
            1
        );
        documents.insert("apparmor".into(), serde_json::json!({"status":"failed"}));
        let selected =
            usable_collector_document(&documents, "apparmor", "apparmor-analysis").unwrap();
        assert_eq!(selected["status"], "failed");
        assert!(selected.get("observations").is_none());
        documents.insert("apparmor".into(), serde_json::json!({"status":"completed"}));
        assert_eq!(
            usable_collector_document(&documents, "apparmor", "apparmor-analysis").unwrap()["observations"]
                [0]["id"],
            1
        );
        documents.remove("apparmor-analysis");
        assert_eq!(
            usable_collector_document(&documents, "apparmor", "apparmor-analysis").unwrap()["status"],
            "completed"
        );
    }

    #[test]
    fn apparmor_report_exposes_truncated_event_details() {
        let partial = serde_json::json!({
            "status":"partial-audit-details", "audit_details_truncated":true,
            "retained_audit_events":4096, "audit_events":5000
        });
        let html = render_apparmor_section(Some(&partial), None, None);
        assert!(html.contains("4096 of 5000 audit events"));
        assert!(html.contains("inline counts exclude the remaining events"));
        assert!(html.contains("when verified and available"));
        assert!(html.contains("Inline audit sample events in recorded turn windows"));
        assert!(html.contains("not the full-stream count"));
        assert!(!html.contains("Attributed completed-turn events"));
        let complete = serde_json::json!({"audit_details_truncated":false});
        assert!(
            !render_apparmor_section(Some(&complete), None, None)
                .contains("inline counts exclude the remaining events")
        );
    }

    #[test]
    fn apparmor_retained_details_do_not_contradict_window_totals() {
        let typed =
            serde_json::json!({"unattributed_events":[{"id":1,"reason":"causal-turn-unknown"}]});
        let html = render_apparmor_section(None, Some(&typed), None);
        assert!(html.contains("Contained checks can contribute to time-window totals"));
        assert!(html.contains("causal ownership is unknown"));
        assert!(!html.contains("These checks are not included in the per-turn counts"));
    }

    #[test]
    fn landlock_report_never_promotes_recorded_completeness() {
        let complete = serde_json::json!({"collector":"landlock"});
        let observed_complete = serde_json::json!({"status":"observed-complete"});
        let diagnostic = serde_json::json!({"collector":"landlock-filesystem-diagnostic"});
        let observed_partial =
            serde_json::json!({"status":"observed-partial","complete_for_available_surface":true});
        for document in [&complete, &diagnostic] {
            for coverage in [&observed_complete, &observed_partial] {
                assert!(landlock_qualification(document, coverage).contains("unproven"));
                assert!(
                    landlock_qualification(document, coverage)
                        .contains("pre-attachment registrations and owner clears")
                );
            }
        }
        assert!(
            landlock_turn_qualification("observed-complete", &serde_json::json!({}))
                .contains("unproven")
        );
        assert_eq!(landlock_turn_collector(&complete), "landlock");
        assert_eq!(
            landlock_turn_collector(&diagnostic),
            "landlock-filesystem-diagnostic"
        );
    }

    #[test]
    fn landlock_hook_display_recovers_legacy_and_deduplicates_receipts() {
        let legacy = serde_json::json!({"unavailable_hooks": [], "coverage": {
            "hooks":[{"hook":"socket_bind","state":"unsupported"},
                     {"hook":"file_open","state":"attached"},
                     {"hook":"unqualified","state":"unqualified"}],
            "receipt":{"hooks":[{"hook":"socket_bind","state":"unsupported"},
                                 {"hook":"socket_connect","state":"verifier-rejected"}]}
        }});
        assert_eq!(
            landlock_unavailable_hooks(&legacy)
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["socket_bind", "socket_connect"]
        );
        assert!(landlock_unavailable_hooks(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn missing_semantics_cannot_reach_report_with_assigned_provider_links() {
        let link = json!({"id":"proxy-1","kind":"tool.call","source":"provider-proxy",
            "evidence":"observed","turn":1,"semantic_operation":"turn-1-tool-1",
            "attribution":"unique-tool-result-call-id-digest"});
        let mut documents = BTreeMap::from([(
            "operation-events".to_owned(),
            json!({
                "status":"partial","assigned_proxy_observations":[link],
                "unassigned_proxy_observations":[]
            }),
        )]);
        assert!(source::validate_recorded_semantic_operations(&mut documents).is_err());
        // The rejected document must not be handed to the report renderer.
        let html = render_landlock_turn_section(None, None, None, None, None, None);
        assert!(!html.contains("1 linked"));
        documents.get_mut("operation-events").unwrap()["assigned_proxy_observations"] = json!([]);
        assert!(source::validate_recorded_semantic_operations(&mut documents).is_ok());
    }

    #[test]
    fn landlock_turn_summaries_join_semantics_with_observed_interfaces_only() {
        let events = vec![
            serde_json::json!({
                "turn": 1,
                "fields":{"interfaces":["landlock_access_fs_read_file", "landlock_access_fs_read_file"]}
            }),
            serde_json::json!({
                "turn": 2,
                "interfaces":["landlock_access_net_connect_tcp"]
            }),
        ];
        let operations = serde_json::json!({
            "status":"observed",
            "semantic_operations":[
                {"turn":1,"kind":"agent.turn"},
                {"turn":1,"kind":"model.response"},
                {"turn":1,"kind":"filesystem.read"},
                {"turn":2,"kind":"agent.turn"}
            ],
            "observed_operations":[{"turn":1,"kind":"other","evidence":"observed"}]
        });
        let summaries = landlock_turn_summaries(Some(&events), None, None, Some(&operations));
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].turn, 1);
        assert_eq!(
            summaries[0].operations,
            ["agent.turn", "model.response", "filesystem.read"]
        );
        assert_eq!(summaries[0].event_count, 1);
        assert_eq!(
            summaries[0].elements,
            BTreeMap::from([("landlock_access_fs_read_file".into(), 2)])
        );
        assert_eq!(summaries[1].turn, 2);
        assert_eq!(summaries[1].operations, ["agent.turn"]);
        assert_eq!(summaries[1].event_count, 1);
        assert_eq!(
            summaries[1].elements,
            BTreeMap::from([("landlock_access_net_connect_tcp".into(), 1)])
        );
    }

    #[test]
    fn landlock_turn_summaries_reject_unobserved_semantic_documents() {
        let events = vec![serde_json::json!({
            "turn": 1,
            "fields":{"interfaces":["landlock_access_fs_read_file"]}
        })];
        let operations = serde_json::json!({
            "status":"unavailable",
            "semantic_operations":[{"turn":1,"kind":"filesystem.read"}]
        });
        let summaries = landlock_turn_summaries(Some(&events), None, None, Some(&operations));
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].operations.is_empty());
        assert_eq!(summaries[0].event_count, 1);
    }

    #[test]
    fn landlock_turn_summaries_keep_semantics_when_proxy_evidence_is_partial() {
        let operations = serde_json::json!({
            "status":"partial",
            "semantic_operations":[{"turn":1,"kind":"filesystem.write"}],
            "unassigned_proxy_observations":[{"kind":"tool.call"}]
        });
        let summaries = landlock_turn_summaries(None, None, None, Some(&operations));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].operations, ["filesystem.write"]);
    }

    #[test]
    fn landlock_report_labels_proxy_identity_links_without_claiming_replay_causation() {
        let document = serde_json::json!({"status":"partial", "semantic_operations":[{"turn":1,"kind":"process.execute"}],
            "assigned_proxy_observations":[{"turn":1}],"unassigned_proxy_observations":[{"kind":"tool.call"}]});
        let summaries = landlock_turn_summaries(None, None, None, Some(&document));
        assert_eq!(summaries[0].proxy_links, 1);
        let html = render_landlock_turn_section(None, None, None, Some(&document), None, None);
        assert!(html.contains("1 linked to adapter tool-result turns, 1 unassigned"));
        assert!(html.contains("does not establish replay-time provider delivery or causation"));
        assert!(html.contains("<th>Provider cassette identity links</th>"));
    }

    #[test]
    fn landlock_turn_section_renders_partial_semantics_and_observed_interfaces() {
        let events = vec![serde_json::json!({
            "turn": 7,
            "fields":{"interfaces":["landlock_access_fs_read_file"]}
        })];
        let operations = serde_json::json!({
            "status":"partial",
            "semantic_operations":[
                {"turn":7,"kind":"agent.turn"},
                {"turn":7,"kind":"model.response"},
                {"turn":7,"kind":"filesystem.read"}
            ],
            "unassigned_proxy_observations":[{"kind":"tool.call"}]
        });
        let html =
            render_landlock_turn_section(Some(&events), None, None, Some(&operations), None, None);
        assert!(html.contains("Per-turn semantic operations and Landlock-restrictable elements"));
        assert!(html.contains("<code>filesystem.read</code>"));
        assert!(html.contains("<code>landlock_access_fs_read_file</code> (1)"));
        assert!(!html.contains("tool.call"));
    }

    #[test]
    fn paged_landlock_turn_summary_keeps_semantics_and_does_not_count_retained_events() {
        let root = std::env::temp_dir().join(format!(
            "asb-paged-report-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        let entries = vec![
            json!({"partition":"assigned","event":{"turn":1,"start_ns":100,"end_ns":110,"fields":{"interfaces":["landlock_access_fs_read_file"]}}}),
            json!({"partition":"assigned","event":{"id":99,"name":"file_send_sigiotask","turn":1,"start_ns":105,"end_ns":109,"fields":{"interfaces":["landlock_scope_signal"]}}}),
            json!({"partition":"assigned","event":{"turn":1,"start_ns":120,"end_ns":130,"fields":{"interfaces":["landlock_access_fs_read_file"]}}}),
            json!({"partition":"assigned","event":{"turn":1,"start_ns":90,"end_ns":95,"fields":{"interfaces":["landlock_access_fs_write_file"]}}}),
            json!({"partition":"retained","event":{"turn":7,"fields":{"interfaces":["landlock_access_fs_write_file"]}}}),
        ];
        let manifest = crate::collectors::adapters::landlock::implementation::publish_turn_pages(
            &root,
            entries.into_iter(),
        )
        .unwrap();
        let raw: crate::measurements::turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}]
        }))
        .unwrap();
        let phase = raw.with_edge_attribution_envelope(Some(
            crate::measurements::turns::EdgeAttributionEnvelope {
                source: "asb-controller-execution-phase-v1".into(),
                start_ns: 90,
                end_ns: 210,
            },
        ));
        let timeline = crate::measurements::turns::ContextTimeline::new(
            &raw,
            phase.edge_attribution_envelope.clone(),
        )
        .unwrap();
        let windows = AppArmorPhaseWindows {
            raw,
            phase,
            timeline,
        };
        let summary = landlock_paged_turn_summaries(&root, &manifest, &windows).unwrap();
        let inline = vec![
            json!({"turn":1,"start_ns":100,"end_ns":110,"fields":{"interfaces":["landlock_access_fs_read_file"]}}),
            json!({"turn":1,"start_ns":90,"end_ns":95,"fields":{"interfaces":["landlock_access_fs_write_file"]}}),
        ];
        let inline_summary = landlock_inline_turn_summaries(&inline, &windows);
        assert_eq!(inline_summary[&1].0, 1);
        assert!(
            !inline_summary[&1]
                .1
                .contains_key("landlock_access_fs_write_file")
        );
        let operations =
            json!({"status":"partial","semantic_operations":[{"turn":1,"kind":"filesystem.read"}]});
        let html =
            render_landlock_turn_section(None, None, None, Some(&operations), Some(summary), None);
        assert!(html.contains("<code>filesystem.read</code>"));
        assert!(html.contains("<code>landlock_access_fs_read_file</code> (2)"));
        assert!(!html.contains("landlock_access_fs_write_file"));
        write_landlock_detail_pages(
            &root,
            0,
            "turn",
            &root,
            &manifest,
            Some(&json!({"raw_capture_bound":true,"turn_clock_reconciled":false})),
        )
        .unwrap();
        let detail = fs::read_to_string(root.join("landlock-turn-0-0.html")).unwrap();
        assert!(detail.contains("historical phase-enriched windows"));
        assert!(detail.contains("landlock_access_fs_write_file"));
        assert!(detail.contains("Recorded turn"));
        assert!(detail.contains("historical-unqualified"));
        assert!(detail.contains("Unavailable (historical)"));
        assert!(!detail.contains("landlock_scope_signal"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unqualified_landlock_disables_turn_graphs_and_candidate_interpretation() {
        let docs = BTreeMap::from([(
            "landlock-effective-qualification".to_owned(),
            json!({"classification_complete":false}),
        )]);
        assert!(!turn_collector_usable(
            &docs,
            "landlock",
            &json!({"status":"observed"})
        ));
        let events = vec![
            json!({"name":"file_send_sigiotask","turn":1,"fields":{"interfaces":["landlock_scope_signal"]}}),
        ];
        let html = render_landlock_turn_section(Some(&events), None, None, None, None, None);
        assert!(!html.contains("landlock_scope_signal"));
        let mut display = events[0].clone();
        crate::collectors::adapters::landlock::implementation::normalize_legacy_setter_display(
            &mut display,
        );
        assert_eq!(display["classification"], "unavailable");
        assert_eq!(display["fields"]["interfaces"], json!([]));
        assert!(display.get("turn").is_none());
        assert_eq!(display["turn_attribution"], "historical-unqualified");
    }

    #[test]
    fn landlock_artifact_exports_binding_and_losses_for_all_statuses() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-export-qualification-",
        )
        .unwrap();
        let details = root.join("landlock-candidate-details");
        fs::create_dir(&details).unwrap();
        let bytes = serde_json::to_vec(&json!({"schema_version":1,"events":[{"id":1,"entry_kernel_ns":10,"exit_kernel_ns":20}]})).unwrap();
        fs::write(details.join("page-00001.json"), &bytes).unwrap();
        let manifest = json!({"schema_version":1,"directory":"landlock-candidate-details","events":1,"detail_bytes":bytes.len(),"pages":[{"file":"page-00001.json","count":1,"sha256":format!("{:x}", Sha256::digest(&bytes))}]});
        for (index, status, bound) in [
            (0, "turn-evidence-unavailable", true),
            (1, "turn-evidence-unavailable", false),
            (2, "sigio-classifier-unverifiable", false),
            (3, "operation-classifier-unverifiable", false),
        ] {
            let verification = json!({"status":status,"raw_capture_bound":bound,"turn_clock_reconciled":false,"classification_complete":false,"integrity_losses":{"ring_buffer_drops":1,"correlation_overflows":0,"unmatched_entries":0,"lifecycle_gaps":0,"reader_truncations":0}});
            write_landlock_detail_pages(
                &root,
                index,
                "candidate",
                &root,
                &manifest,
                Some(&verification),
            )
            .unwrap();
            let html = fs::read_to_string(root.join(format!("landlock-candidate-{index}-0.html")))
                .unwrap();
            assert!(html.contains("ring_buffer_drops"));
            assert!(html.contains("Observation completeness remains unproven"));
            assert_eq!(
                html.contains("No collection-time capture digest is available"),
                !bound
            );
            let page: Value = serde_json::from_slice(
                &fs::read(root.join(format!("landlock-candidate-{index}-0-attribution.json")))
                    .unwrap(),
            )
            .unwrap();
            let aggregate: Value = serde_json::from_slice(
                &fs::read(root.join(format!("landlock-candidate-{index}-attribution.json")))
                    .unwrap(),
            )
            .unwrap();
            for output in [&page, &aggregate] {
                assert_eq!(output["verification"]["raw_capture_bound"], bound);
                assert_eq!(
                    output["verification"]["integrity_losses"]["ring_buffer_drops"],
                    1
                );
                assert_eq!(
                    output["verification"]["observation_completeness"],
                    "unproven"
                );
            }
        }
        let unavailable = json!({"status":"raw-capture-unavailable","raw_capture_bound":false});
        assert!(landlock_artifact_qualification(Some(&unavailable))["raw_capture_bound"].is_null());
        assert!(
            !landlock_capture_binding_explanation(Some(&unavailable))
                .contains("No collection-time")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apparmor_turn_counts_do_not_change_landlock_attribution() {
        let landlock = vec![
            serde_json::json!({"turn": 1, "fields": {"interfaces": ["landlock_access_fs_read_file"]}}),
        ];
        let apparmor = vec![
            serde_json::json!({"turn": 1, "fields": {"rule_candidate": "/tmp/* r,"}}),
            serde_json::json!({"turn": 2, "rule_candidate": "/tmp/* w,"}),
        ];
        let summaries = landlock_turn_summaries(Some(&landlock), Some(&apparmor), None, None);
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].event_count, 1);
        assert_eq!(summaries[0].elements["landlock_access_fs_read_file"], 1);
        assert_eq!(summaries[0].apparmor_events, Some(1));
        assert_eq!(summaries[0].apparmor_rules["/tmp/* r,"], 1);
        assert_eq!(summaries[1].event_count, 0);
        assert_eq!(summaries[1].apparmor_rules["/tmp/* w,"], 1);
        let html =
            render_landlock_turn_section(Some(&landlock), Some(&apparmor), None, None, None, None);
        assert!(html.contains("<code>landlock_access_fs_read_file</code> (1)"));
        assert!(html.contains("<code>/tmp/* r,</code> (1)"));
    }

    #[test]
    fn apparmor_stream_counts_are_reported_separately_from_retained_details() {
        let details = vec![serde_json::json!({"turn":1})];
        let observations = vec![serde_json::json!({
            "turn":1,"metric":"apparmor.audit_attempts","value":52.0
        })];
        let summaries = landlock_turn_summaries(None, Some(&details), Some(&observations), None);
        assert_eq!(summaries[0].apparmor_events, Some(1));
        assert_eq!(summaries[0].apparmor_audit_attempts, Some(52));
        let html = render_landlock_turn_section(
            None,
            Some(&details),
            Some(&observations),
            None,
            None,
            None,
        );
        assert!(html.contains("AppArmor audit attempts (time window)"));
        assert!(html.contains("<td>52</td><td>1</td>"));
    }

    #[test]
    fn apparmor_complete_audit_counts_require_verified_reconciled_pages() {
        let document = json!({"clock_verified":true,"phase_windows":{"agent_turns":{"turns":[{"index":1},{"index":2}]}},"manifest":{"audit_attribution":{"inside":7}}});
        let accounting = json!({"context_available":true,"raw_audit_turns":{"1":4,"2":3}});
        let counts = apparmor_complete_audit_turns(&document, &accounting).unwrap();
        let sampled = vec![json!({"turn":1})];
        let observations = vec![json!({"turn":1,"metric":"apparmor.audit_attempts","value":1.0})];
        let html = render_landlock_turn_section(
            None,
            Some(&sampled),
            Some(&observations),
            None,
            None,
            Some(&counts),
        );
        assert!(html.contains("all retained audit records"));
        assert!(html.contains("<td>4</td><td>1</td>"));
        assert!(html.contains("<td>3</td><td>Unavailable</td>"));
        let paged = [(3, (1, BTreeMap::new()))].into_iter().collect();
        let unrelated = vec![json!({"turn":3,"metric":"apparmor.audit_attempts","value":99.0})];
        let html = render_landlock_turn_section(
            None,
            None,
            Some(&unrelated),
            None,
            Some(paged),
            Some(&counts),
        );
        assert!(html.contains("<td>Unavailable</td><td>Unavailable</td>"));
        assert!(!html.contains("<td>99</td>"));
        let empty_turn = json!({"clock_verified":true,"phase_windows":{"agent_turns":{"turns":[{"index":1},{"index":2}]}},"manifest":{"audit_attribution":{"inside":4}}});
        let empty_counts = apparmor_complete_audit_turns(
            &empty_turn,
            &json!({"context_available":true,"raw_audit_turns":{"1":4}}),
        )
        .unwrap();
        assert_eq!(empty_counts.get(&2), Some(&0));
        for invalid in [
            json!({"context_available":false,"raw_audit_turns":{"1":4,"2":3}}),
            json!({"context_available":true,"raw_audit_turns":{"1":4,"2":2}}),
            json!({"context_available":true,"raw_audit_turns":{"01":4,"2":3}}),
            json!({"context_available":true,"raw_audit_turns":{"0":7}}),
            json!({"context_available":true,"raw_audit_turns":{"3":7}}),
        ] {
            assert!(apparmor_complete_audit_turns(&document, &invalid).is_none());
        }
        assert!(
            apparmor_complete_audit_turns(
                &json!({"clock_verified":false,"manifest":{"audit_attribution":{"inside":7}}}),
                &accounting
            )
            .is_none()
        );
        assert!(
            apparmor_complete_audit_turns(
                &json!({"clock_verified":true,"manifest":{}}),
                &accounting
            )
            .is_none()
        );
    }

    #[test]
    fn apparmor_complete_audit_counts_stream_all_pages() {
        use sha2::{Digest, Sha256};
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&parent).unwrap();
        let root = crate::fixture_namespace::allocate(&parent, "apparmor-audit-pages-").unwrap();
        fs::create_dir(root.join("details")).unwrap();
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let turns = json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_boot_domain":"b".repeat(64),"kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":2,"total_turns":2,"turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]});
        let execution = json!({"schema_version":1,"status":"observed","scope":"controller-observed-execution-phase",
            "clock":"CLOCK_MONOTONIC","root":null,"live_observations":0,"release_bound_ns":90,"exit_bound_ns":310,
            "phase_clock_begin":witness,"phase_clock_end":witness});
        let mut pages = Vec::new();
        for (index, interval) in [[110, 120], [220, 230], [201, 205]].iter().enumerate() {
            let name = format!("page-{:05}.json", index + 1);
            let data = json!({"events":[{"id":index+1,"hook_id":0,"turn":null,"adjacent_turns":[],"normalized_interval_ns":interval}]}).to_string();
            fs::write(root.join("details").join(&name), &data).unwrap();
            pages.push(json!({"file":name,"count":1,"sha256":format!("{:x}", Sha256::digest(data.as_bytes()))}));
        }
        let document = json!({"clock_verified":true,"measurement_directory":root,"phase_windows":{"agent_turns":turns,"execution_window":execution},"manifest":{"directory":"details","pages":pages,"events":3,"attribution":{"clock_unavailable":0},"audit_attribution":{"inside":2}}});
        write_apparmor_detail_pages(&root, 0, &document).unwrap();
        let accounting: Value = serde_json::from_slice(
            &fs::read(root.join("apparmor-details-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(accounting["captured_audit_events"], 3);
        assert_eq!(accounting["raw_audit_turns"], json!({"1":1,"2":1}));
        assert_eq!(
            apparmor_complete_audit_turns(&document, &accounting)
                .unwrap()
                .len(),
            2
        );
        fs::write(root.join("details/page-00002.json"), "{}").unwrap();
        assert!(write_apparmor_detail_pages(&root, 1, &document).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apparmor_full_stream_denominator_requires_reconciled_evidence() {
        let accounting = json!({"events":5,"captured_audit_events":3,"source_qualified":true,"context_available":true,
            "execution_envelope_available":false,"phases":{"turn":2,"inter-turn":1,"before-first-turn":2},
            "raw_turns":{"1":2},"allocated_turns":{"1":3}});
        let analysis = json!({"status":"attached","captured_hook_events":5,
            "audit_events":3,"retained_audit_events":1});
        let details = json!({"clock_verified":true,"manifest":{"status":"complete-captured-events",
            "events":5,"audit_events":3}});
        let describe = |accounting: &Value, analysis: &Value, details: &Value| {
            apparmor_accounting_denominators(Some(accounting), Some(analysis), Some(details))
        };
        let html = describe(&accounting, &analysis, &details);
        assert!(html.contains("denominator: 5 captured hook and audit records"));
        assert!(html.contains("Inline audit detail sample: 1 of 3 captured audit records"));
        assert!(html.contains("causal ownership remain unproven"));

        for invalid in [
            json!({"clock_verified":false,"manifest":details["manifest"]}),
            json!({"clock_verified":true,"manifest":{"status":"complete-captured-events","events":4}}),
            json!({"clock_verified":true,"manifest":{"status":"partial","events":5}}),
        ] {
            assert!(describe(&accounting, &analysis, &invalid).contains("accounting unavailable"));
        }
        let mut bad_accounting = accounting.clone();
        bad_accounting["source_qualified"] = json!(false);
        assert!(describe(&bad_accounting, &analysis, &details).contains("accounting unavailable"));
        bad_accounting["source_qualified"] = json!(true);
        bad_accounting["phases"]["turn"] = json!(4);
        assert!(describe(&bad_accounting, &analysis, &details).contains("accounting unavailable"));
        let mut bad_analysis = analysis.clone();
        bad_analysis["retained_audit_events"] = json!(4);
        assert!(
            describe(&accounting, &bad_analysis, &details).contains("not independently reconciled")
        );
        bad_analysis["status"] = json!("failed");
        assert!(describe(&accounting, &bad_analysis, &details).contains("accounting unavailable"));
        assert!(
            apparmor_accounting_denominators(None, Some(&analysis), Some(&details))
                .contains("accounting unavailable")
        );
    }

    #[test]
    fn phase_task_accounting_requires_exact_generation_totals() {
        use crate::measurements::turn_attribution::PHASE_NAMES;
        let mut phases = serde_json::Map::new();
        for name in PHASE_NAMES {
            phases.insert(name.into(), json!(u64::from(name == "turn")));
        }
        let doc = json!({"schema_version":1,"status":"temporal-accounting","causal_ownership":"unknown",
            "session_scope":"primary-session","incomplete_sessions":false,"observed":1,
            "unknown_identity":0,"unretained_generation_events":0,"phases":phases,
            "generations":[{"pid":7,"process_start_boottime_ns":9,"phases":phases}]});
        let process = json!({"unknown_identity":0,"unretained_generation_events":0,
            "generations":[{"pid":7,"process_start_boottime_ns":9,"events":1}]});
        assert!(render_phase_task_accounting(&doc, 1, Some(&process), Some(false)).is_some());
        let mut mismatch = process.clone();
        mismatch["generations"][0]["events"] = json!(2);
        assert!(render_phase_task_accounting(&doc, 1, Some(&mismatch), Some(false)).is_none());
        assert!(render_phase_task_accounting(&doc, 1, Some(&process), Some(true)).is_none());
        assert!(render_phase_task_accounting(&doc, 1, None, Some(false)).is_none());
        let mut malformed = doc.clone();
        malformed["phases"]["turn"] = json!(2);
        assert!(render_phase_task_accounting(&malformed, 1, Some(&process), Some(false)).is_none());
    }

    #[test]
    fn every_agent_report_embeds_collector_diagnostics() {
        let root = std::env::temp_dir().join(format!(
            "asb-agent-report-collector-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let graphs = [
            crate::collectors::ReportGraph {
                filename: "agentsysperf-bottleneck-findings.svg".into(),
                svg: "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>AgentSysPerf bottleneck diagnostic</title></svg>"
                    .into(),
            },
            crate::collectors::ReportGraph {
                filename: "agentsysperf-scaling-fixture.svg".into(),
                svg: "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>AgentSysPerf scaling diagnostic</title></svg>"
                    .into(),
            },
        ];
        for graph in &graphs {
            fs::write(root.join(&graph.filename), &graph.svg).unwrap();
        }
        let values = BTreeMap::new();
        for kind in AgentReportKind::ALL {
            let plan = AgentReportPlan {
                kind,
                report_file: kind.report_file().into(),
                graphs: Vec::new(),
            };
            write_agent_html_report(&root, &plan, &values, &graphs, &[]).unwrap();
            let html = fs::read_to_string(root.join(kind.report_file())).unwrap();
            assert!(html.contains("Collector diagnostics"));
            assert!(html.contains("agentsysperf-bottleneck-findings.svg"));
            assert!(html.contains("AgentSysPerf bottleneck diagnostic"));
            assert!(html.contains("agentsysperf-scaling-fixture.svg"));
            assert!(html.contains("AgentSysPerf scaling diagnostic"));
            assert!(html.contains("<details class=\"folded-table\"><summary>Chart highlights"));
            assert!(html.contains("<details class=\"folded-table\"><summary>Agent observations"));
            assert!(html.contains("<details class=\"folded-filter-pane\"><summary>Filter agents"));
            assert!(html.contains(
                "<details class=\"collector-graph-group\"><summary>AgentSysPerf (2 graphs)"
            ));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
