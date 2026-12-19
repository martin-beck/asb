//! Structured agent tool-call observations are published by measurement finalization.

use super::super::{
    CollectorAdapter, ReportCommand, ReportGraph, ReportRow, configuration_label,
    report_filename_component,
};
use crate::compare::{domain_fraction, numeric_axis};
use std::collections::BTreeSet;

pub(super) struct ToolCallsCollector;
pub(super) static ADAPTER: ToolCallsCollector = ToolCallsCollector;

impl CollectorAdapter for ToolCallsCollector {
    fn turn_source(
        &self,
        session: &mut crate::measurements::Session,
    ) -> crate::measurements::turns::Source {
        let boundaries = session
            .state::<crate::measurements::turns::State>()
            .borrow()
            .boundaries
            .clone();
        crate::measurements::turns::Source {
            scope: "agent-turn-completed-tools".into(),
            source: "adapter-turn_end-tool-results".into(),
            clock_domain: boundaries.as_ref().map(|b| b.clock_domain.clone()),
            intervals_observed: boundaries.as_ref().map_or(0, |b| b.turns.len()),
            events_observed: None,
            classification: None,
            reason: None,
        }
    }
    fn turn_observations(
        &self,
        _: &mut crate::measurements::Session,
        boundaries: &crate::measurements::turns::Boundaries,
    ) -> Vec<crate::measurements::turns::Observation> {
        boundaries
            .turns
            .iter()
            .filter_map(|turn| {
                Some(crate::measurements::turns::Observation {
                    turn: turn.index,
                    metric: "completed_tool_count".into(),
                    start_ns: turn.start_ns,
                    end_ns: turn.end_ns,
                    value: turn.tool_calls? as f64,
                    unit: crate::measurements::turns::Unit::Count,
                    semantics: crate::measurements::turns::Semantics::Delta,
                })
            })
            .collect()
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "ASB adapter event stream: record observed tool-call request and completion events",
            scope: "selected agent adapter and its admitted descendants",
        }
    }
    fn description(&self) -> &'static str {
        "structured agent tool-call observations"
    }
    fn id(&self) -> &'static str {
        "tool-calls"
    }
    fn report_graphs(&self, rows: &[ReportRow<'_>]) -> Vec<ReportGraph> {
        rows.iter()
            .enumerate()
            .filter_map(|(index, row)| heatmap(index, row))
            .collect()
    }
}

fn heatmap(index: usize, row: &ReportRow<'_>) -> Option<ReportGraph> {
    let calls = row.documents.get("tool-calls")?.get("calls")?.as_array()?;
    let mut classes = BTreeSet::new();
    let mut maximum = 0u64;
    for call in calls {
        maximum = maximum.max(call.get("response_observed_unix_ms")?.as_u64()?);
        for class in call
            .get("classes")?
            .as_array()?
            .iter()
            .filter_map(serde_json::Value::as_str)
        {
            classes.insert(class.to_owned());
        }
    }
    if classes.is_empty() {
        return None;
    }
    let minimum = calls
        .iter()
        .filter_map(|call| {
            call.get("response_observed_unix_ms")
                .and_then(serde_json::Value::as_u64)
        })
        .min()?;
    let span = (maximum.saturating_sub(minimum)).max(1) as f64;
    let time_axis = numeric_axis((0.0, span), "elapsed_ms");
    let classes = classes.into_iter().collect::<Vec<_>>();
    let width = 920.0;
    let left = 190.0;
    let plot_width = 700.0;
    let row_height = 30.0;
    let height = 116.0 + row_height * classes.len() as f64;
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}"><title>LLM tool-call classes over provider-response time</title><style>text{{font:12px sans-serif;fill:#18212b}}.axis{{stroke:#9aa5b1}}.cell{{fill:#2563eb}}.duration{{stroke:#f59e0b;stroke-width:3}}</style><text x="20" y="25" font-size="16">LLM tool-call classes over provider-response time — {}</text><text x="{}" y="48">response-observed time ({} from first tool call); orange extension = observed tool execution duration</text>"#,
        escape(&configuration_label(row)),
        left,
        escape(&time_axis.unit)
    );
    for (class_index, class) in classes.iter().enumerate() {
        let y = 65.0 + class_index as f64 * row_height;
        svg.push_str(&format!(
            r#"<text x="10" y="{}">{}</text><line class="axis" x1="{}" y1="{}" x2="{}" y2="{}"/>"#,
            y + 5.0,
            escape(class),
            left,
            y + 8.0,
            left + plot_width,
            y + 8.0
        ));
    }
    for call in calls {
        let Some(time) = call
            .get("response_observed_unix_ms")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };
        let relative = time.saturating_sub(minimum) as f64;
        let x = left
            + domain_fraction(relative, time_axis.min, time_axis.max).clamp(0.0, 1.0) * plot_width;
        let duration = call
            .get("execution_duration_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as f64;
        for class in call
            .get("classes")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
        {
            if let Some(class_index) = classes.iter().position(|candidate| candidate == class) {
                let y = 65.0 + class_index as f64 * row_height + 3.0;
                let title = format!(
                    "{}: response {} ms; execution {}",
                    call.get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("tool call"),
                    time,
                    call.get("execution_duration_ms")
                        .map_or("unavailable".into(), |value| format!("{} ms", value))
                );
                svg.push_str(&format!(r#"<rect class="cell" x="{x:.2}" y="{y:.2}" width="8" height="10"><title>{}</title></rect>"#, escape(&title)));
                if duration > 0.0 {
                    let end = left
                        + domain_fraction(relative + duration, time_axis.min, time_axis.max)
                            .clamp(0.0, 1.0)
                            * plot_width;
                    svg.push_str(&format!(r#"<line class="duration" x1="{x:.2}" y1="{:.2}" x2="{end:.2}" y2="{:.2}"><title>{}</title></line>"#, y + 5.0, y + 5.0, escape(&title)));
                }
            }
        }
    }
    let axis_y = height - 18.0;
    for value in &time_axis.ticks {
        let x = left
            + domain_fraction(*value, time_axis.min, time_axis.max).clamp(0.0, 1.0) * plot_width;
        svg.push_str(&format!(r#"<line class="axis" x1="{x:.2}" y1="{:.2}" x2="{x:.2}" y2="{:.2}"/><text x="{x:.2}" y="{:.2}" text-anchor="middle">{}</text>"#, axis_y - 14.0, axis_y - 9.0, axis_y, time_axis.format(*value)));
    }
    svg.push_str(&format!(
        r#"<text x="{}" y="{}" text-anchor="middle">time ({})</text>"#,
        left + plot_width / 2.0,
        height - 2.0,
        escape(&time_axis.unit)
    ));
    svg.push_str("</svg>");
    Some(ReportGraph {
        filename: format!(
            "tool-call-heatmap-{index:04}-{}.svg",
            report_filename_component(&configuration_label(row))
        ),
        svg,
    })
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn heatmap_uses_provider_response_timestamps_and_execution_durations() {
        let metrics = BTreeMap::new();
        let documents = BTreeMap::from([(
            "tool-calls".into(),
            serde_json::json!({"calls":[{"name":"read_file","response_observed_unix_ms":100,"execution_duration_ms":25,"classes":["filesystem.read"]}]}),
        )]);
        let graph = heatmap(
            0,
            &ReportRow {
                label: "agent",
                agent: "agent",
                provider: "fixture-provider",
                model: "fixture-model",
                thinking_effort: Some(crate::benchmark::ThinkingEffort::High),
                workload: "fixture-workload",
                trial: "fixture-trial",
                configured_concurrency: 1,
                replica_index: None,
                execution_cohort: None,
                metrics: &metrics,
                components: None,
                documents: &documents,
            },
        )
        .expect("tool call graph");
        assert!(graph.filename.starts_with("tool-call-heatmap-0000-"));
        assert!(
            graph
                .svg
                .contains("<title>LLM tool-call classes over provider-response time</title>")
        );
        assert!(graph.svg.contains("fixture-model:high"));
        assert!(graph.svg.contains("filesystem.read"));
        assert!(graph.svg.contains("execution 25 ms"));
    }

    #[test]
    fn heatmap_scales_long_response_windows_to_seconds() {
        let metrics = BTreeMap::new();
        let documents = BTreeMap::from([(
            "tool-calls".into(),
            serde_json::json!({"calls":[
                {"name":"first","response_observed_unix_ms":100,"classes":["filesystem.read"]},
                {"name":"second","response_observed_unix_ms":10101,"classes":["filesystem.read"]}
            ]}),
        )]);
        let graph = heatmap(
            0,
            &ReportRow {
                label: "agent",
                agent: "agent",
                provider: "fixture-provider",
                model: "fixture-model",
                thinking_effort: None,
                workload: "fixture-workload",
                trial: "fixture-trial",
                configured_concurrency: 1,
                replica_index: None,
                execution_cohort: None,
                metrics: &metrics,
                components: None,
                documents: &documents,
            },
        )
        .expect("tool call graph");
        assert!(graph.svg.contains("time (s)"));
        assert!(graph.svg.contains(">10</text>"));
    }
}
