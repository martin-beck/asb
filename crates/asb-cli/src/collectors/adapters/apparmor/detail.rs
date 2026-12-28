//! Bounded complete AppArmor event pages. The ordinary turn document remains
//! a bounded audit sample; these pages preserve every validated wire event.
#[cfg(test)]
use super::measurements;
use super::{protocol, turns};
use serde_json::{Value, json};
use std::{io::Read, path::Path};

const PAGE_EVENTS: usize = super::DETAIL_PAGE_EVENTS;
const MAX_PAGES: usize = super::DETAIL_MAX_PAGES;
const MAX_DETAIL_BYTES: usize = super::DETAIL_MAX_BYTES;
const MAX_PAGE_BYTES: usize = super::DETAIL_MAX_PAGE_BYTES;
const DETAIL_DIR: &str = "apparmor-event-details";

pub(super) fn visit_pages(
    directory: &Path,
    manifest: &Value,
    mut visit: impl FnMut(&[Value]) -> Result<(), String>,
) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let page_dir = manifest["directory"]
        .as_str()
        .filter(|name| matches!(*name, DETAIL_DIR | "apparmor-attributed-event-details"))
        .ok_or("invalid AppArmor page directory")?;
    if manifest["schema_version"] != 1 {
        return Err("invalid AppArmor page manifest".into());
    }
    let pages = manifest["pages"]
        .as_array()
        .ok_or("AppArmor pages missing")?;
    if pages.len() > MAX_PAGES {
        return Err("AppArmor page count exceeds its bound".into());
    }
    let mut total_bytes = 0usize;
    let mut total_events = 0u64;
    for (index, page) in pages.iter().enumerate() {
        let filename = format!("page-{:05}.json", index + 1);
        if page["file"] != filename {
            return Err("AppArmor page name or order mismatch".into());
        }
        let text = crate::compare::read_apparmor_detail_page(&directory.join(page_dir), &filename)
            .map_err(|error| error.to_string())?;
        total_bytes = check_page_limits(index, total_bytes, text.len())?;
        if page["sha256"].as_str()
            != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
        {
            return Err("AppArmor page checksum mismatch".into());
        }
        let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        let entries = document["events"]
            .as_array()
            .ok_or("AppArmor page events missing")?;
        if document["schema_version"] != 1
            || entries.is_empty()
            || entries.len() > PAGE_EVENTS
            || page["count"].as_u64() != Some(entries.len() as u64)
        {
            return Err("AppArmor page count or schema mismatch".into());
        }
        total_events += entries.len() as u64;
        visit(entries)?;
    }
    if manifest["events"].as_u64() != Some(total_events)
        || manifest["detail_bytes"].as_u64() != Some(total_bytes as u64)
    {
        return Err("AppArmor page totals mismatch".into());
    }
    Ok(())
}

fn check_page_limits(pages: usize, total_bytes: usize, next_bytes: usize) -> Result<usize, String> {
    if next_bytes > MAX_PAGE_BYTES {
        return Err("AppArmor event detail page exceeds the 2 MiB page bound; preserve raw capture and partial pages".into());
    }
    if pages >= MAX_PAGES {
        return Err(format!(
            "AppArmor event details exceed the {MAX_PAGES}-page capture-derived bound; preserve raw capture and partial pages"
        ));
    }
    let total = total_bytes
        .checked_add(next_bytes)
        .ok_or("AppArmor detail byte count overflow")?;
    if total > MAX_DETAIL_BYTES {
        return Err(format!(
            "AppArmor event details exceed the {} MiB capture-derived bound; preserve raw capture and partial pages",
            MAX_DETAIL_BYTES / (1024 * 1024)
        ));
    }
    Ok(total)
}

pub(super) struct Published {
    pub total: u64,
    pub manifest: Value,
    pub raw_sha256: [u8; 32],
    pub raw_bytes: u64,
}

type IntervalAttribution = (Option<u64>, &'static str, Vec<u64>, Option<(u64, u64)>);

struct AttributionIndex<'a> {
    clock: &'a turns::KernelMonotonicClock,
    turns: Vec<turns::Turn>,
}

fn verify_analysis_receipts(
    analysis: &Value,
    manifest: &Value,
    inventory: &[String],
    stream: &protocol::Stream,
) -> Result<(), String> {
    let partial = protocol::partial_version(stream.version.into());
    let modern = partial
        || ["portability_scope", "hook_receipts", "inventory_release"]
            .iter()
            .any(|field| analysis["coverage"].get(*field).is_some())
        || analysis.get("audit_availability").is_some();
    let hook_name = |id: u16| -> Result<&str, String> {
        if id == 0 {
            Ok("common_lsm_audit:apparmor")
        } else {
            inventory
                .get(usize::from(id) - 1)
                .map(String::as_str)
                .ok_or_else(|| format!("AppArmor hook {id} is missing from inventory"))
        }
    };
    let check = |object: &Value, key: &str, expected: Value, required: bool| match object.get(key) {
        Some(actual) if *actual == expected => Ok(()),
        None if !required => Ok(()),
        _ => Err(format!("AppArmor {key} differs from raw capture")),
    };
    let receipts = if modern {
        stream
            .receipts
            .iter()
            .map(|(id, status)| {
                Ok(json!({"hook":hook_name(*id)?,"state":match status {
                    1 => "attached", 2 => "unavailable", 3 => "attach-failed", _ => "invalid"
                }}))
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        Vec::new()
    };
    let counts = stream
        .hook_counts
        .iter()
        .map(|(id, count)| Ok((hook_name(*id)?.to_owned(), *count)))
        .collect::<Result<std::collections::BTreeMap<_, _>, String>>()?;
    let coverage = &analysis["coverage"];
    check(coverage, "hook_receipts", json!(receipts), modern)?;
    check(
        coverage,
        "attached_hook_and_audit_receipts",
        json!(
            stream
                .receipts
                .values()
                .filter(|status| **status == 1)
                .count()
        ),
        modern,
    )?;
    check(coverage, "inventory_hooks", json!(inventory.len()), modern)?;
    check(coverage, "transport_losses", json!(stream.losses), modern)?;
    if stream.version >= 19 {
        check(
            coverage,
            "task_exit_records",
            json!(stream.total_exits),
            true,
        )?;
        check(
            coverage,
            "task_exit_records_retained",
            json!(stream.exits.len()),
            true,
        )?;
        check(
            coverage,
            "task_lifecycle_consistency",
            json!(stream.lifecycle.label()),
            true,
        )?;
        check(
            coverage,
            "task_exit_scope",
            json!("Observed task exits only; no completeness or causal ownership is established"),
            true,
        )?;
    }
    check(coverage, "reader_drained", json!(false), modern)?;
    check(
        coverage,
        "shutdown_scope",
        json!(super::SHUTDOWN_SCOPE),
        modern,
    )?;
    check(
        analysis,
        "captured_hook_events",
        json!(stream.total_events),
        modern,
    )?;
    check(analysis, "hook_counts", json!(counts), modern)?;

    let portability = if partial {
        "Partial symbol observations only; the inventory, hook signatures and audit decoding are not qualified for this kernel. Hook return values and audit details are unavailable."
    } else {
        "Reviewed 7.3.8 inventory; runtime registration and completeness remain unproven."
    };
    check(coverage, "portability_scope", json!(portability), modern)?;
    let mechanism = super::probe_mechanism(stream.version)
        .map(|(exec, hooks)| json!({"exec":exec,"hooks":hooks}));
    check(
        coverage,
        "exec_lifecycle_scope",
        json!(if partial {
            super::EXEC_SCOPE_PARTIAL
        } else {
            super::EXEC_SCOPE_REVIEWED
        }),
        mechanism.is_some(),
    )?;
    check(
        coverage,
        "probe_loss_scope",
        json!(if partial {
            super::PROBE_LOSS_SCOPE_PARTIAL
        } else {
            super::PROBE_LOSS_SCOPE_REVIEWED
        }),
        mechanism.is_some(),
    )?;
    check(
        coverage,
        "probe_mechanism",
        json!(mechanism),
        mechanism.is_some(),
    )?;
    let audit_count = stream.hook_counts.get(&0).copied().unwrap_or(0);
    let retained = stream.events.len();
    let availability = if partial {
        "unavailable-unqualified-kernel"
    } else {
        "attached"
    };
    check(analysis, "audit_availability", json!(availability), modern)?;
    check(
        analysis,
        "audit_events",
        if partial {
            Value::Null
        } else {
            json!(audit_count)
        },
        modern,
    )?;
    check(
        analysis,
        "retained_audit_events",
        if partial {
            Value::Null
        } else {
            json!(retained)
        },
        modern,
    )?;
    check(
        analysis,
        "audit_details_truncated",
        if partial {
            Value::Null
        } else {
            json!(audit_count > retained as u64)
        },
        modern,
    )?;
    let audit_scope = if partial {
        "audit probe unavailable on this kernel; zero captured records is not evidence that no audits occurred"
    } else {
        "inline observations are a bounded sample; complete captured audit records are in complete_event_details pages"
    };
    let candidate_scope = if partial {
        "unavailable: audit probe is not qualified for this kernel"
    } else {
        "partial literal file-permission suggestions from retained audit details only; not a complete profile or proof of effective policy"
    };
    check(analysis, "audit_detail_scope", json!(audit_scope), modern)?;
    check(
        analysis,
        "candidate_rule_scope",
        json!(candidate_scope),
        modern,
    )?;
    if !partial {
        let candidate_rules = stream
            .events
            .iter()
            .filter_map(super::file_rule_candidate)
            .collect::<std::collections::BTreeSet<_>>();
        check(
            analysis,
            "candidate_rules",
            json!(candidate_rules),
            modern || stream.version >= 7,
        )?;
    }
    if partial {
        check(manifest, "audit_availability", json!(availability), true)?;
        if manifest.get("audit_events").is_some()
            || manifest.get("audit_attribution").is_some()
            || analysis.get("candidate_rules") != Some(&Value::Null)
        {
            return Err("AppArmor partial capture cannot claim audit observations or rules".into());
        }
    } else if manifest.get("audit_availability").is_some() {
        return Err("AppArmor audit availability differs from raw capture".into());
    }
    let expected_status = if analysis["status"] == "incomplete-live-attach-observations" {
        "incomplete-live-attach-observations"
    } else if partial {
        "partial-hook-observations"
    } else if audit_count > retained as u64 {
        "partial-audit-details"
    } else {
        "attached-symbol-observations"
    };
    check(analysis, "status", json!(expected_status), modern)?;
    Ok(())
}

/// Verify pages against the retained wire stream and the recorded raw lifecycle
/// windows. This establishes internal consistency, not a causal relationship.
#[cfg(test)]
pub(super) fn verify_report(
    directory: &Path,
    manifest: &Value,
    inventory: &[String],
) -> Result<bool, String> {
    verify_report_with_analysis(directory, manifest, inventory, None)
}

pub(super) fn verify_report_with_analysis(
    directory: &Path,
    manifest: &Value,
    inventory: &[String],
    analysis: Option<&Value>,
) -> Result<bool, String> {
    let documents = crate::compare::read_evidence_snapshots(
        directory,
        &[
            ("agent-turns", 1024 * 1024),
            ("turn-measurements", 64 * 1024 * 1024),
            ("execution-window", 1024 * 1024),
            ("operation-events", 8 * 1024 * 1024),
            ("measurement-target", 1024 * 1024),
            ("execution-target", 1024 * 1024),
            ("live-attach", 1024 * 1024),
        ],
    )?;
    verify_report_with_snapshots(directory, manifest, inventory, analysis, &documents)
}

pub(super) fn verify_report_with_snapshots(
    directory: &Path,
    manifest: &Value,
    inventory: &[String],
    analysis: Option<&Value>,
    documents: &std::collections::BTreeMap<String, Value>,
) -> Result<bool, String> {
    verify_report_with_lifecycle(directory, manifest, inventory, analysis, documents, None)
        .map(|(clock, _)| clock)
}

pub(super) fn verify_report_with_lifecycle(
    directory: &Path,
    manifest: &Value,
    inventory: &[String],
    analysis: Option<&Value>,
    documents: &std::collections::BTreeMap<String, Value>,
    lifecycle_sample: Option<&Value>,
) -> Result<(bool, bool), String> {
    verify_report_with_lifecycle_hook(
        directory,
        manifest,
        inventory,
        analysis,
        documents,
        lifecycle_sample,
        || {},
    )
}

fn verify_report_with_lifecycle_hook(
    directory: &Path,
    manifest: &Value,
    inventory: &[String],
    analysis: Option<&Value>,
    documents: &std::collections::BTreeMap<String, Value>,
    lifecycle_sample: Option<&Value>,
    before_consistency_check: impl FnOnce(),
) -> Result<(bool, bool), String> {
    let pages = manifest["pages"]
        .as_array()
        .ok_or("AppArmor page manifest missing")?;
    let detail_dir = manifest["directory"]
        .as_str()
        .ok_or("AppArmor page directory missing")?;
    let clock_unavailable = manifest["attribution"]["clock_unavailable"]
        .as_u64()
        .ok_or("AppArmor clock partition missing")?;
    let field_version = match manifest.get("audit_field_detail_version") {
        None => false,
        Some(version) if version == 1 => true,
        Some(_) => return Err("unsupported AppArmor audit field detail version".into()),
    };
    let boundaries_missing = !documents.contains_key("agent-turns");
    let event_count = manifest["events"]
        .as_u64()
        .ok_or("AppArmor event count missing")?;
    let boundaries = if boundaries_missing || (event_count > 0 && clock_unavailable == event_count)
    {
        None
    } else {
        let document = &documents["agent-turns"];
        if event_count == 0 && document["status"] == "unavailable" {
            None
        } else {
            let boundaries: turns::Boundaries = serde_json::from_value(document.clone())
                .map_err(|error| format!("invalid AppArmor raw turn boundaries: {error}"))?;
            boundaries.validate(Some(boundaries.total_turns))?;
            Some(boundaries)
        }
    };
    let clock = boundaries.as_ref().and_then(|value| {
        turns::KernelMonotonicClock::from_recorded_domain(
            value.clock_domain.clone(),
            value.kernel_monotonic_offset_seconds?,
            value.kernel_monotonic_offset_nanos?,
        )
    });
    let (observations, turn_measurements_missing) = match documents.get("turn-measurements") {
        None => (None, true),
        Some(document) => {
            let collector = document["collectors"].get("apparmor");
            if collector.is_some_and(|value| !value.is_object()) {
                return Err("invalid AppArmor turn collector document".into());
            }
            let observations = match collector.and_then(|value| value.get("observations")) {
                None if collector.is_some()
                    && (manifest.get("lineage_receipt_required").is_some()
                        || analysis.is_some_and(|value| {
                            value["coverage"].get("lineage_receipt_version").is_some()
                        })
                        || collector.and_then(|value| value.get("status")).is_some()) =>
                {
                    return Err("AppArmor turn observations are missing".into());
                }
                None => None,
                Some(value) => {
                    let values = value
                        .as_array()
                        .ok_or("invalid AppArmor turn observations")?;
                    if values.len() > 65_536 {
                        return Err("AppArmor turn observations exceed capture bound".into());
                    }
                    Some(values.clone())
                }
            };
            (observations, false)
        }
    };
    let (boundaries, clock) = if event_count == 0 && turn_measurements_missing {
        (None, None)
    } else {
        (boundaries, clock)
    };
    if boundaries.is_some() && clock.is_none() {
        return Err("AppArmor recorded turn clock offset is unavailable".into());
    }
    if boundaries.is_none()
        && observations
            .as_ref()
            .is_some_and(|values| !values.is_empty())
    {
        return Err(
            "AppArmor turn observations cannot be reconciled without a usable clock".into(),
        );
    }
    let mut counter = match (clock.as_ref(), boundaries.as_ref()) {
        (Some(clock), Some(boundaries)) if observations.is_some() => Some(
            super::TurnCounter::new(clock.clone(), boundaries)
                .ok_or("AppArmor turn observation clock or boundaries are invalid")?,
        ),
        _ => None,
    };
    let mut source_events = std::collections::BTreeMap::new();
    let mut retained_source_events = std::collections::BTreeMap::new();
    let source_version = match documents.get("operation-events") {
        Some(document) => turns::observed_provenance_version(document)?,
        None => false,
    };
    let lineage_version = analysis
        .and_then(|value| value["coverage"].get("lineage_receipt_version"))
        .is_some();
    // Historical target-bearing streams predate the JSON lineage receipt. Their
    // retained raw target can still be used to check recorded lineage hints.
    let target_lineage = analysis
        .and_then(|value| value.get("raw_target"))
        .is_some_and(|target| !target.is_null());
    let check_lineage_samples = lineage_version || target_lineage;
    let turn_collector = documents
        .get("turn-measurements")
        .and_then(|value| value["collectors"].get("apparmor"));
    let active_turn_collector = turn_collector.filter(|collector| {
        !matches!(collector["status"].as_str(), Some("failed" | "unavailable"))
    });
    let sample_present = active_turn_collector.is_some_and(|collector| {
        collector.get("events").is_some() || collector.get("unattributed_events").is_some()
    });
    let turn_samples = source_version || sample_present;
    if boundaries.is_none()
        && !source_version
        && let Some(collector) = active_turn_collector
        && ["events", "unattributed_events"].iter().any(|key| {
            collector[*key]
                .as_array()
                .is_some_and(|events| !events.is_empty())
        })
    {
        return Err("AppArmor source clock unavailable; turn events cannot be reconciled without a usable clock".into());
    }
    let mut independent_clock = false;
    if let Some(boundaries) = &boundaries {
        let expected = json!({
            "boot_domain": boundaries.kernel_monotonic_boot_domain,
            "offset_seconds": boundaries.kernel_monotonic_offset_seconds,
            "offset_nanos": boundaries.kernel_monotonic_offset_nanos,
        });
        if let Some(execution) = documents.get("execution-window")
            && !execution["phase_clock_begin"].is_null()
            && !execution["phase_clock_end"].is_null()
        {
            if expected["boot_domain"].is_null()
                || execution["phase_clock_begin"] != expected
                || execution["phase_clock_end"] != expected
            {
                return Err("AppArmor recorded turn clock offset does not match the independent execution clock witnesses".into());
            }
            independent_clock = true;
        }
        let turns = documents
            .get("turn-measurements")
            .ok_or("AppArmor turn measurement evidence missing")?;
        if turns["clock_domain"] != boundaries.clock_domain
            || turns["collectors"]["apparmor"]["source_evidence"]["clock_domain"]
                != boundaries.clock_domain
        {
            return Err("AppArmor recorded collector and turn clock domains do not match".into());
        }
        if observations.is_some()
            && !matches!(
                turns["collectors"]["apparmor"]["status"].as_str(),
                Some("failed" | "unavailable")
            )
            && turns["turns"] != json!(boundaries.turns)
        {
            return Err("AppArmor turn windows differ from recorded agent boundaries".into());
        }
        if observations.is_some()
            && !matches!(
                turns["collectors"]["apparmor"]["status"].as_str(),
                Some("failed" | "unavailable")
            )
            && turns
                .get("turn_end_events")
                .is_some_and(|count| count.as_u64() != Some(boundaries.turn_end_events))
        {
            return Err("AppArmor turn end count differs from recorded agent boundaries".into());
        }
    }
    let attribution = boundaries
        .as_ref()
        .zip(clock.as_ref())
        .map(|(boundaries, clock)| AttributionIndex::new(boundaries, clock))
        .transpose()?;
    if turn_samples {
        let turns = documents
            .get("turn-measurements")
            .ok_or("AppArmor turn measurement evidence missing")?;
        let collector = &turns["collectors"]["apparmor"];
        let events = match collector.get("events") {
            Some(value) => value
                .as_array()
                .ok_or("invalid AppArmor inline turn events")?
                .as_slice(),
            None if !source_version && !lineage_version => &[],
            None => return Err("AppArmor inline turn events missing".into()),
        };
        if events.len() > protocol::MAX_EVENT_DETAILS {
            return Err("AppArmor inline turn event sample exceeds capture bound".into());
        }
        if attribution.is_none() && !events.is_empty() {
            return Err(
                "AppArmor source clock unavailable; assigned source events cannot be reconciled"
                    .into(),
            );
        }
        for event in events.iter().filter(|_| attribution.is_some()) {
            let id = event["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or("invalid AppArmor turn event ID")?;
            if source_events.insert(id, event.clone()).is_some() {
                return Err("duplicate AppArmor turn event ID".into());
            }
        }
        {
            let retained = match collector.get("unattributed_events") {
                Some(value) => value
                    .as_array()
                    .ok_or("invalid AppArmor retained turn events")?
                    .as_slice(),
                None if !lineage_version => &[],
                None => return Err("AppArmor retained turn events missing".into()),
            };
            if events.len().saturating_add(retained.len()) > protocol::MAX_EVENT_DETAILS {
                return Err("AppArmor turn event partitions exceed capture bound".into());
            }
            if attribution.is_none() && !retained.is_empty() {
                return Err("AppArmor source clock unavailable; retained source events cannot be reconciled".into());
            }
            for event in retained {
                let id = event["id"]
                    .as_u64()
                    .filter(|id| *id > 0)
                    .ok_or("invalid AppArmor retained turn event ID")?;
                if source_events.contains_key(&id)
                    || retained_source_events.insert(id, event.clone()).is_some()
                {
                    return Err("duplicate AppArmor turn event ID".into());
                }
            }
        }
    }
    let mut raw = crate::compare::open_apparmor_capture(directory)?;
    let before = raw.metadata().map_err(|error| error.to_string())?;
    let mut page_index = 0usize;
    let mut position = 0usize;
    let mut entries = Vec::<Value>::new();
    let mut lineage_events = Vec::new();
    let mut validated = 0u64;
    let mut counts = [0u64; 4];
    let mut audit_counts = [0u64; 4];
    let mut retained_audits = 0usize;
    let allow_losses = analysis.is_some_and(|value| {
        value["status"] == "incomplete-live-attach-observations"
            && value["coverage"]["admission_precedes_execution"] == false
            && value["coverage"]["live_attach_unmatched_return_accounting_qualified"] == false
            && value["live_attach_root"]["pid"]
                .as_u64()
                .is_some_and(|pid| pid != 0)
            && value["live_attach_root"]["start_time_ticks"]
                .as_u64()
                .is_some_and(|ticks| ticks != 0)
    });
    if allow_losses {
        let marker = documents
            .get("live-attach")
            .ok_or("AppArmor live-attach identity is missing")?;
        let target = documents
            .get("measurement-target")
            .ok_or("AppArmor measurement identity is missing")?;
        if marker["schema_version"] != 1
            || marker["complete"] != false
            || marker["root"] != *target
            || analysis.unwrap()["live_attach_root"] != *target
        {
            return Err("AppArmor live-attach identity receipts disagree".into());
        }
    }
    let stream = protocol::decode_reader_events_with_losses(&mut raw, allow_losses, |event| {
        if let Some(counter) = counter.as_mut() {
            counter.observe(event.id, event.entry_ns, event.exit_ns)?;
            if counter.counts.len() > 65_536 {
                return Err("AppArmor turn observations exceed capture bound".into());
            }
        }
        if event.id == 0 {
            retained_audits += 1;
        }
        let recorded_assigned = source_events.remove(&event.sequence);
        let recorded_retained = retained_source_events.remove(&event.sequence);
        let recorded = recorded_assigned.as_ref().or(recorded_retained.as_ref());
        if turn_samples
            && !boundaries_missing
            && event.id == 0
            && retained_audits <= protocol::MAX_EVENT_DETAILS
        {
            let (turn, _, _, _) =
                classify_interval(event.entry_ns, event.exit_ns, attribution.as_ref())?;
            if turn.is_some()
                && recorded_assigned.is_none()
                && (source_version
                    || check_lineage_samples
                    || turn_collector.is_some_and(|collector| collector.get("events").is_some()))
            {
                return Err(
                    "AppArmor assigned retained audit event missing from turn sample".into(),
                );
            }
            if turn.is_none()
                && attribution.is_some()
                && documents["turn-measurements"]["collectors"]["apparmor"]
                    .get("unattributed_events")
                    .is_some()
                && recorded_retained.is_none()
            {
                return Err(
                    "AppArmor non-exclusive retained audit event missing from turn sample".into(),
                );
            }
        }
        if let Some(recorded) = recorded {
            let index = attribution
                .as_ref()
                .ok_or("AppArmor source clock unavailable")?;
            let (turn, _, adjacent, normalized) =
                classify_interval(event.entry_ns, event.exit_ns, Some(index))?;
            if recorded_assigned.is_some() != turn.is_some() {
                return Err("AppArmor source event has incorrect turn partition".into());
            }
            if recorded_retained.is_some()
                && (recorded.get("turn").is_some()
                    || recorded["adjacent_turns"] != json!(adjacent)
                    || recorded["reason"]
                        != json!(if adjacent.is_empty() {
                            "outside-completed-turn"
                        } else {
                            "crosses-turn-boundary"
                        }))
            {
                return Err(
                    "AppArmor retained event partition details differ from raw capture".into(),
                );
            }
            let name = if event.id == 0 {
                "common_lsm_audit:apparmor"
            } else {
                inventory
                    .get(event.id as usize - 1)
                    .ok_or("AppArmor source hook missing")?
            };
            if event.id != 0
                || retained_audits > protocol::MAX_EVENT_DETAILS
                || (recorded_assigned.is_some() && recorded["turn"] != json!(turn))
                || recorded["start_ns"] != json!(normalized.map(|value| value.0))
                || recorded["end_ns"] != json!(normalized.map(|value| value.1))
                || recorded["name"] != name
            {
                return Err("AppArmor turn source differs from retained raw event".into());
            }
            let mut fields = recorded["fields"]
                .as_object()
                .cloned()
                .ok_or("AppArmor source fields missing")?;
            // A markerless pre-target capture has no independent root binding;
            // its lineage hint remains unverified even when other fields match.
            let lineage = fields
                .remove("lineage_spawn_turn")
                .ok_or("AppArmor source lineage field missing")?;
            if !lineage.is_null() && lineage.as_u64().filter(|value| *value > 0).is_none() {
                return Err("invalid AppArmor source lineage field".into());
            }
            lineage_events.push((
                event.tid,
                event.start_ticks,
                event.start_boottime_ns,
                lineage,
            ));
            let mut expected = super::event_fields(event, name, None);
            expected.remove("lineage_spawn_turn");
            if !field_version {
                expected.remove("operation_detail");
                expected.remove("object_detail");
            }
            reconcile_lineage_note(&fields, &mut expected);
            let expected = serde_json::to_value(expected).map_err(|error| error.to_string())?;
            if Value::Object(fields) != expected {
                return Err("AppArmor source fields differ from retained raw event".into());
            }
        }
        if position == entries.len() {
            let page = pages
                .get(page_index)
                .ok_or("AppArmor raw capture contains additional events")?;
            let name = format!("page-{:05}.json", page_index + 1);
            let text =
                crate::compare::read_apparmor_detail_page(&directory.join(detail_dir), &name)
                    .map_err(|error| error.to_string())?;
            use sha2::{Digest, Sha256};
            if page["file"] != name
                || page["sha256"].as_str()
                    != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
            {
                return Err("AppArmor detail page changed during raw capture validation".into());
            }
            let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
            entries = document["events"]
                .as_array()
                .ok_or("AppArmor detail events missing")?
                .clone();
            if entries.is_empty()
                || entries.len() > PAGE_EVENTS
                || page["count"].as_u64() != Some(entries.len() as u64)
            {
                return Err("AppArmor detail page count mismatch".into());
            }
            page_index += 1;
            position = 0;
        }
        let mut expected = detail_event(event, inventory, attribution.as_ref())?;
        if boundaries_missing {
            for name in [
                "normalized_interval_ns",
                "turn",
                "attribution",
                "adjacent_turns",
            ] {
                expected[name] = entries[position][name].clone();
            }
        }
        if !field_version {
            let expected = expected.as_object_mut().unwrap();
            expected.remove("audit_operation_detail");
            expected.remove("audit_object_detail");
        }
        if entries[position] != expected {
            return Err(format!(
                "AppArmor detail event {} does not match raw capture and raw turn windows",
                event.sequence
            ));
        }
        let bucket = match expected["attribution"].as_str() {
            Some("whole-interval-time-window") => 0,
            Some("crosses-turn-boundary") => 1,
            Some("outside-completed-turn") => 2,
            _ => 3,
        };
        counts[bucket] += 1;
        if event.id == 0 {
            audit_counts[bucket] += 1;
        }
        position += 1;
        validated += 1;
        Ok(())
    })?;
    if let Some(target) = stream.target {
        let analysis = analysis.ok_or("AppArmor target receipt requires analysis")?;
        if analysis["raw_target"]
            != json!({"pid":target.pid,"start_time_ticks":target.start_ticks,"attach":target.attach,"ticks_per_second":target.ticks_per_second})
            || target.attach != allow_losses
        {
            return Err(
                "AppArmor raw target receipt differs from report identity or capture mode".into(),
            );
        }
        if target.attach
            && analysis["live_attach_root"]
                != json!({"pid":target.pid,"start_time_ticks":target.start_ticks})
        {
            return Err("AppArmor live-attach root differs from raw target receipt".into());
        }
    } else if allow_losses {
        return Err("AppArmor live-attach raw target receipt is unavailable".into());
    }
    if let (Some(observed), Some(counter)) = (&observations, &counter) {
        let expected = serde_json::to_value(counter.observations(inventory))
            .map_err(|error| format!("cannot encode AppArmor turn observations: {error}"))?;
        if expected.as_array() != Some(observed) {
            return Err("AppArmor turn observations differ from raw capture".into());
        }
    }
    let coverage = analysis.and_then(|value| value.get("coverage"));
    if let Some(required) = manifest.get("lineage_receipt_required") {
        if required != 1 {
            return Err("unsupported AppArmor required lineage receipt version".into());
        }
        if analysis.is_some()
            && coverage.and_then(|value| value.get("lineage_receipt_version")) != Some(&json!(1))
        {
            return Err("AppArmor required lineage receipt is missing or unsupported".into());
        }
    }
    let receipt_root = if lineage_version
        || coverage.is_some_and(|value| value.get("lineage_root_identity_v1").is_some())
    {
        if lineage_version
            && coverage.and_then(|value| value.get("lineage_receipt_version")) != Some(&json!(1))
        {
            return Err("unsupported AppArmor lineage receipt version".into());
        }
        let identity = coverage
            .and_then(|value| value.get("lineage_root_identity_v1"))
            .ok_or("AppArmor lineage root receipt missing")?;
        if let Some(target) = stream.target
            && *identity != json!({"pid":target.pid,"start_time_ticks":target.start_ticks})
        {
            return Err("AppArmor lineage root differs from raw target receipt".into());
        }
        if !lineage_version && stream.target.is_none() {
            return Err("AppArmor unversioned lineage root has no raw target receipt".into());
        }
        let root = if identity.is_null() {
            None
        } else {
            let fields = identity
                .as_object()
                .filter(|fields| {
                    fields.len() == 2
                        && fields.contains_key("pid")
                        && fields.contains_key("start_time_ticks")
                })
                .ok_or("invalid AppArmor lineage root identity")?;
            Some(crate::measurements::ProcessIdentity {
                pid: fields["pid"]
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .filter(|value| *value != 0)
                    .ok_or("invalid AppArmor lineage root PID")?,
                start_time_ticks: fields["start_time_ticks"]
                    .as_u64()
                    .filter(|value| *value != 0)
                    .ok_or("invalid AppArmor lineage root generation")?,
            })
        };
        for name in ["measurement-target", "execution-window", "execution-target"] {
            let Some(witness) = documents.get(name) else {
                continue;
            };
            let isolated;
            let other = if name == "execution-target" {
                isolated = json!({"pid":witness["host_pid"],"start_time_ticks":witness["start_time_ticks"]});
                Some(&isolated)
            } else {
                witness.get("root").filter(|other| !other.is_null())
            };
            if let Some(other) = other
                && other != identity
            {
                return Err("AppArmor lineage root differs from retained target witness".into());
            }
        }
        root
    } else {
        None
    };
    if lineage_version || (analysis.is_some() && stream.target.is_some()) {
        let root = if lineage_version {
            receipt_root
        } else {
            stream
                .target
                .map(|target| crate::measurements::ProcessIdentity {
                    pid: target.pid,
                    start_time_ticks: target.start_ticks,
                })
        };
        let origins = boundaries
            .as_ref()
            .zip(clock.as_ref())
            .and_then(|(boundaries, clock)| {
                super::lineage_origins(&stream.forks, root, clock, boundaries)
            })
            .unwrap_or_default();
        for (tid, ticks, generation, recorded) in lineage_events {
            let expected = origins.get(&(tid, ticks, generation)).copied().flatten();
            if recorded != json!(expected) {
                return Err("AppArmor source lineage differs from retained fork evidence".into());
            }
        }
    }
    if let Some(analysis) = analysis {
        verify_analysis_receipts(analysis, manifest, inventory, &stream)?;
        if let Some(shutdown) = analysis["coverage"].get("shutdown_evidence") {
            crate::collectors::CollectorShutdownEvidence::verify_receipt(
                shutdown,
                stream.terminal_ring_poll_zero,
            )?;
        }
        if allow_losses && analysis["coverage"]["transport_losses"] != json!(stream.losses) {
            return Err("AppArmor live-attach loss counters differ from the raw capture".into());
        }
        if let Some(residuals) = stream.shutdown_residuals
            && analysis["coverage"]["shutdown_residuals"]
                != json!({"inflight":residuals[0],"depths":residuals[1]})
        {
            return Err("AppArmor shutdown residuals differ from the raw capture".into());
        }
        if let Some(causes) = stream.correlation_causes
            && analysis["coverage"]["correlation_causes"] != json!(causes)
        {
            return Err("AppArmor correlation causes differ from the raw capture".into());
        }
        match (
            analysis["coverage"].get("terminal_ring_poll_zero"),
            stream.terminal_ring_poll_zero,
        ) {
            (None, None) => {}
            (Some(value), outcome) if *value == json!(outcome) => {}
            _ => {
                return Err(
                    "AppArmor terminal ring poll outcome differs from the raw capture".into(),
                );
            }
        }
    }
    if !source_events.is_empty() || !retained_source_events.is_empty() {
        return Err("AppArmor turn source is missing from retained raw capture".into());
    }
    if page_index != pages.len()
        || position != entries.len()
        || Some(validated) != manifest["events"].as_u64()
        || validated != stream.total_events
    {
        return Err("AppArmor detail pages do not cover the retained raw capture exactly".into());
    }
    if ["inside", "crossing", "outside", "clock_unavailable"]
        .iter()
        .enumerate()
        .any(|(index, key)| manifest["attribution"][*key].as_u64() != Some(counts[index]))
    {
        return Err("AppArmor page turn partition differs from raw capture".into());
    }
    if manifest.get("audit_events").is_some() != manifest.get("audit_attribution").is_some() {
        return Err("AppArmor audit page partition is incomplete".into());
    }
    if manifest.get("audit_events").is_some()
        && (manifest["audit_events"].as_u64() != Some(audit_counts.iter().sum())
            || ["inside", "crossing", "outside", "clock_unavailable"]
                .iter()
                .enumerate()
                .any(|(index, key)| {
                    manifest["audit_attribution"][*key].as_u64() != Some(audit_counts[index])
                }))
    {
        return Err("AppArmor audit page partition differs from raw capture".into());
    }
    before_consistency_check();
    let lifecycle_matches = lifecycle_sample.is_some_and(|sample| {
        if !super::lifecycle_matches_stream(sample, &stream) {
            return false;
        }
        #[cfg(unix)]
        {
            use std::io::Seek;
            use std::os::unix::fs::MetadataExt;
            let Ok(after) = raw.metadata() else {
                return false;
            };
            let Ok(current) = crate::compare::open_apparmor_capture(directory) else {
                return false;
            };
            let Ok(current) = current.metadata() else {
                return false;
            };
            if before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.len() != after.len()
                || before.modified().ok() != after.modified().ok()
                || after.dev() != current.dev()
                || after.ino() != current.ino()
                || after.len() != current.len()
                || after.modified().ok() != current.modified().ok()
                || raw.rewind().is_err()
            {
                return false;
            }
            let Ok(replayed) =
                protocol::decode_reader_events_with_losses(&mut raw, allow_losses, |_| Ok(()))
            else {
                return false;
            };
            let Ok(final_meta) = raw.metadata() else {
                return false;
            };
            let Ok(final_path) = crate::compare::open_apparmor_capture(directory) else {
                return false;
            };
            let Ok(final_path) = final_path.metadata() else {
                return false;
            };
            stream.raw_sha256 == replayed.raw_sha256
                && stream.raw_bytes == replayed.raw_bytes
                && after.len() == final_meta.len()
                && after.modified().ok() == final_meta.modified().ok()
                && final_meta.dev() == final_path.dev()
                && final_meta.ino() == final_path.ino()
                && final_meta.len() == final_path.len()
                && final_meta.modified().ok() == final_path.modified().ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    });
    Ok((independent_clock, lifecycle_matches))
}

fn reconcile_lineage_note(
    recorded: &serde_json::Map<String, Value>,
    expected: &mut std::collections::BTreeMap<String, Value>,
) {
    for note in [super::LEGACY_LINEAGE_NOTE, super::PREVIOUS_LINEAGE_NOTE] {
        if recorded.get("lineage_note") == Some(&json!(note)) {
            expected.insert("lineage_note".into(), json!(note));
        }
    }
}

impl<'a> AttributionIndex<'a> {
    fn new(
        boundaries: &turns::Boundaries,
        clock: &'a turns::KernelMonotonicClock,
    ) -> Result<Self, String> {
        boundaries.validate(Some(boundaries.total_turns))?;
        if boundaries.clock_domain != clock.domain {
            return Err("AppArmor detail turn clock mismatch".into());
        }
        Ok(Self {
            clock,
            turns: boundaries.turns.clone(),
        })
    }
}

fn classify_interval(
    start_kernel_ns: u64,
    end_kernel_ns: u64,
    attribution: Option<&AttributionIndex<'_>>,
) -> Result<IntervalAttribution, String> {
    if let Some(index) = attribution {
        let start = index
            .clock
            .normalize(start_kernel_ns)
            .ok_or("AppArmor detail entry clock overflow")?;
        let end = index
            .clock
            .normalize(end_kernel_ns)
            .ok_or("AppArmor detail exit clock overflow")?;
        if end <= start {
            return Err("AppArmor detail interval is empty after clock normalization".into());
        }
        let first = index.turns.partition_point(|turn| turn.end_ns <= start);
        let last = index.turns.partition_point(|turn| turn.start_ns < end);
        let overlapping = &index.turns[first..last];
        let turn = overlapping
            .first()
            .and_then(|turn| (start >= turn.start_ns && end <= turn.end_ns).then_some(turn.index));
        let adjacent = overlapping
            .iter()
            .map(|turn| turn.index)
            .collect::<Vec<_>>();
        let reason = if turn.is_some() {
            "whole-interval-time-window"
        } else if !adjacent.is_empty() {
            "crosses-turn-boundary"
        } else {
            "outside-completed-turn"
        };
        Ok((turn, reason, adjacent, Some((start, end))))
    } else {
        Ok((None, "turn-clock-unavailable", Vec::new(), None))
    }
}

fn detail_event(
    event: &protocol::Event,
    inventory: &[String],
    attribution: Option<&AttributionIndex<'_>>,
) -> Result<Value, String> {
    let hook = if event.id == 0 {
        "common_lsm_audit:apparmor"
    } else {
        inventory
            .get(event.id as usize - 1)
            .ok_or("AppArmor event hook is absent from the inventory")?
    };
    let (turn, reason, adjacent, normalized) =
        classify_interval(event.entry_ns, event.exit_ns, attribution)?;
    Ok(json!({
        "id":event.sequence,"hook_id":event.id,"hook":hook,
        "actor":super::actor_identity(event),
        "entry_kernel_ns":event.entry_ns,"exit_kernel_ns":event.exit_ns,
        "normalized_interval_ns":normalized,"turn":turn,"attribution":reason,"adjacent_turns":adjacent,
        "causal_ownership":"unknown","wire_operation":event.operation,"flags":event.flags,
        "observed_result":if event.id == 0 || event.unqualified_return { None } else { Some(event.result) },
        "audit_type_and_class":(event.id == 0).then_some(event.values[0]),
        "requested_and_denied_masks":(event.id == 0).then_some(event.values[1]),
        "operation_hash":(event.id == 0 && event.flags & 1 == 0).then(|| format!("{:016x}",event.values[2])),
        "name_hash":(event.id == 0 && event.flags & 2 == 0).then(|| format!("{:016x}",event.values[3])),
        "audit_operation":event.audit_op,"audit_object":event.audit_name,
        "audit_operation_detail":(event.id == 0).then(|| json!({"prefix":event.audit_op_detail.prefix,"status":event.audit_op_detail.status})),
        "audit_object_detail":(event.id == 0).then(|| json!({"prefix":event.audit_name_detail.prefix,"status":event.audit_name_detail.status})),
        "subject_profile":event.profile_name,"subject_namespace":event.profile_namespace,
        "configured_profile_mode":event.profile_mode,
        "rule_candidate":super::file_rule_candidate(event),
    }))
}

pub(super) fn publish(
    directory: &Path,
    reader: impl Read,
    inventory: &[String],
    boundaries: Option<&turns::Boundaries>,
    root_clock: Option<&turns::KernelMonotonicClock>,
) -> Result<Published, String> {
    let clock = boundaries.and_then(|boundary| {
        turns::qualified_turn_clock(root_clock, boundary.kernel_monotonic_clock())
    });
    let attribution = boundaries
        .zip(clock.as_ref())
        .map(|(boundaries, clock)| AttributionIndex::new(boundaries, clock))
        .transpose()?;
    let details_dir = directory.join(DETAIL_DIR);
    std::fs::create_dir(&details_dir).map_err(|error| {
        format!(
            "cannot create AppArmor event-detail directory {}: {error}; preserve existing evidence",
            details_dir.display()
        )
    })?;
    let mut page = Vec::with_capacity(PAGE_EVENTS);
    let mut pages = Vec::new();
    let mut counts = [0u64; 4];
    let mut audit_counts = [0u64; 4];
    let mut audit_total = 0u64;
    let mut previous_sequence = 0u64;
    let mut total_bytes = 0usize;
    let mut flush = |page: &mut Vec<Value>| -> Result<(), String> {
        if page.is_empty() {
            return Ok(());
        }
        let target = details_dir.join(format!("page-{:05}.json", pages.len() + 1));
        let name = format!("page-{:05}.json", pages.len() + 1);
        let count = page.len();
        let document = json!({"schema_version":1,"events":page});
        let encoded = crate::evidence::json_bytes(&document)?;
        total_bytes = check_page_limits(pages.len(), total_bytes, encoded.len())?;
        use sha2::{Digest, Sha256};
        let digest = format!("{:x}", Sha256::digest(&encoded));
        crate::evidence::write_prepared_json(&target, &encoded)?;
        pages.push(json!({"file":name,"count":count,"sha256":digest}));
        page.clear();
        Ok(())
    };
    let allow_losses = directory.join("live-attach.json").is_file();
    let stream = protocol::decode_reader_events_with_losses(reader, allow_losses, |event| {
        if event.sequence <= previous_sequence {
            return Err("AppArmor event sequence is duplicated or out of order".into());
        }
        previous_sequence = event.sequence;
        let is_audit = event.id == 0;
        let event = detail_event(event, inventory, attribution.as_ref())?;
        let bucket = match event["attribution"].as_str() {
            Some("whole-interval-time-window") => 0,
            Some("crosses-turn-boundary") => 1,
            Some("outside-completed-turn") => 2,
            _ => 3,
        };
        counts[bucket] += 1;
        if is_audit {
            audit_total += 1;
            audit_counts[bucket] += 1;
        }
        page.push(event);
        if page.len() == PAGE_EVENTS {
            flush(&mut page)?;
        }
        Ok(())
    })?;
    flush(&mut page)?;
    let count = counts.iter().sum::<u64>();
    if count != stream.total_events {
        return Err("AppArmor event details failed the complete-stream partition check".into());
    }
    let mut manifest = json!({
        "schema_version":1,"audit_field_detail_version":1,"lineage_receipt_required":1,"status":"complete-captured-events","directory":DETAIL_DIR,
        "events":count,"page_events":PAGE_EVENTS,"pages":pages,"detail_bytes":total_bytes,
        "attribution":{"inside":counts[0],"crossing":counts[1],"outside":counts[2],"clock_unavailable":counts[3]},
        "audit_events":audit_total,
        "audit_attribution":{"inside":audit_counts[0],"crossing":audit_counts[1],"outside":audit_counts[2],"clock_unavailable":audit_counts[3]},
        "limitations":"Captured hook events only; temporal turn membership does not establish causal ownership, syscall outcomes, or complete policy requirements."
    });
    if protocol::partial_version(stream.version.into()) {
        manifest.as_object_mut().unwrap().remove("audit_events");
        manifest
            .as_object_mut()
            .unwrap()
            .remove("audit_attribution");
        manifest["audit_availability"] = json!("unavailable-unqualified-kernel");
    }
    Ok(Published {
        total: count,
        manifest,
        raw_sha256: stream.raw_sha256,
        raw_bytes: stream.raw_bytes,
    })
}

pub(super) fn attribute_existing(
    directory: &Path,
    manifest: &Value,
    boundaries: &turns::Boundaries,
    clock: &turns::KernelMonotonicClock,
) -> Result<Value, String> {
    use sha2::{Digest, Sha256};
    let attribution = AttributionIndex::new(boundaries, clock)?;
    let mut rewritten = Vec::new();
    let staging_dir = directory.join("apparmor-attributed-event-details");
    std::fs::create_dir(&staging_dir).map_err(|error| format!("cannot create attributed AppArmor detail directory: {error}; preserve existing evidence"))?;
    let mut counts = [0u64; 4];
    let mut audit_counts = [0u64; 4];
    let mut audit_total = 0u64;
    let mut total_bytes = 0usize;
    let mut total_events = 0u64;
    visit_pages(directory, manifest, |source_events| {
        let index = rewritten.len();
        let expected = format!("page-{:05}.json", index + 1);
        let mut document = json!({"schema_version": 1, "events": source_events});
        let events = document["events"]
            .as_array_mut()
            .ok_or("AppArmor detail page events missing")?;
        let count = events.len();
        total_events += events.len() as u64;
        for event in events {
            let start = event["entry_kernel_ns"]
                .as_u64()
                .ok_or("AppArmor detail entry missing")?;
            let end = event["exit_kernel_ns"]
                .as_u64()
                .ok_or("AppArmor detail exit missing")?;
            let (turn, reason, adjacent, normalized) =
                classify_interval(start, end, Some(&attribution))?;
            let bucket = match reason {
                "whole-interval-time-window" => 0,
                "crosses-turn-boundary" => 1,
                _ => 2,
            };
            counts[bucket] += 1;
            if event["hook_id"] == 0 {
                audit_total += 1;
                audit_counts[bucket] += 1;
            }
            event["turn"] = json!(turn);
            event["attribution"] = json!(reason);
            event["adjacent_turns"] = json!(adjacent);
            event["normalized_interval_ns"] = json!(normalized);
        }
        let encoded = crate::evidence::json_bytes(&document)?;
        total_bytes = check_page_limits(index, total_bytes, encoded.len())?;
        crate::evidence::write_prepared_json(&staging_dir.join(&expected), &encoded)?;
        rewritten.push(json!({"file":expected,"count":count,"sha256":format!("{:x}",Sha256::digest(&encoded))}));
        Ok(())
    })?;
    if manifest["events"].as_u64() != Some(total_events) {
        return Err("AppArmor detail event count mismatch".into());
    }
    if manifest.get("audit_events").is_some()
        && manifest["audit_events"].as_u64() != Some(audit_total)
    {
        return Err("AppArmor detail audit count mismatch".into());
    }
    let mut result = manifest.clone();
    result["directory"] = json!("apparmor-attributed-event-details");
    result["pages"] = json!(rewritten);
    result["detail_bytes"] = json!(total_bytes);
    result["attribution"] =
        json!({"inside":counts[0],"crossing":counts[1],"outside":counts[2],"clock_unavailable":0});
    if manifest.get("audit_events").is_some() {
        result["audit_events"] = json!(audit_total);
        result["audit_attribution"] = json!({"inside":audit_counts[0],"crossing":audit_counts[1],"outside":audit_counts[2],"clock_unavailable":0});
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn matching_turns_reuse_one_tree_and_remain_raw_verifiable() {
        use crate::collectors::CollectorAdapter;
        use sha2::Digest;
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = turns::TestBoundaryBoot::new(boot);
        let clock = turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let witness = turns::MonotonicClockEvidence {
            boot_domain: format!(
                "{:x}",
                sha2::Sha256::digest(format!("asb-turn-boot-v1\0{boot}"))
            ),
            offset_seconds: 0,
            offset_nanos: 0,
        };
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":witness.offset_seconds,
            "kernel_monotonic_offset_nanos":witness.offset_nanos,
            "kernel_monotonic_boot_domain":witness.boot_domain,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        let mut event = [0u8; 80];
        event[0..2].copy_from_slice(&1u16.to_le_bytes());
        event[4..8].copy_from_slice(&12u32.to_le_bytes());
        event[8..12].copy_from_slice(&12u32.to_le_bytes());
        event[16..24].copy_from_slice(&1u64.to_le_bytes());
        event[24..32].copy_from_slice(&10u64.to_le_bytes());
        event[32..40].copy_from_slice(&11u64.to_le_bytes());
        bytes.extend(frame(2, 84, &event));
        bytes.extend(frame(3, 85, &[0; 48]));
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-apparmor-reuse-")
            .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(
            &root,
            &bytes[..],
            &["file_open".into()],
            Some(&boundaries),
            Some(&clock),
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        {
            let cell = session.state::<super::super::State>();
            let mut state = cell.borrow_mut();
            state.enabled = true;
            state.root_clock = Some(clock.clone());
            state.detail_manifest = Some(published.manifest.clone());
            state.detail_attribution = Some((boundaries.clone(), clock.clone()));
        }
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&json!({"complete_event_details":published.manifest})).unwrap(),
        )
        .unwrap();
        super::super::ADAPTER.turn_observations(&mut session, &boundaries);
        super::super::ADAPTER
            .validate_turn_artifacts(&mut session)
            .unwrap();
        assert!(!root.join("apparmor-attributed-event-details").exists());
        let document: Value =
            serde_json::from_slice(&std::fs::read(root.join("apparmor-analysis.json")).unwrap())
                .unwrap();
        assert_eq!(document["complete_event_details"]["directory"], DETAIL_DIR);
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("turn-measurements.json"), serde_json::to_vec(&json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{"source_evidence":{"clock_domain":clock.domain},"observations":[{"turn":1,"metric":"apparmor.hook.file_open","start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}]}}})).unwrap()).unwrap();
        std::fs::write(
            root.join("execution-window.json"),
            serde_json::to_vec(&json!({"phase_clock_begin":witness,"phase_clock_end":witness}))
                .unwrap(),
        )
        .unwrap();
        verify_report(
            &root,
            &document["complete_event_details"],
            &["file_open".into()],
        )
        .unwrap();
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires retained same-boot AppArmor capture and ample disk"]
    fn retained_capture_reuses_attributed_tree_and_reconciles_every_event() {
        use crate::collectors::CollectorAdapter;
        let source = std::path::PathBuf::from(
            std::env::var_os("ASB_TEST_APPARMOR_REUSE_SOURCE")
                .expect("set ASB_TEST_APPARMOR_REUSE_SOURCE"),
        );
        let output = std::path::PathBuf::from(
            std::env::var_os("ASB_TEST_APPARMOR_REUSE_OUTPUT")
                .expect("set ASB_TEST_APPARMOR_REUSE_OUTPUT to a fresh directory"),
        );
        std::fs::create_dir(&output).unwrap();
        for name in [
            "apparmor.stdout",
            "agent-turns.json",
            "turn-measurements.json",
            "execution-window.json",
        ] {
            std::fs::copy(source.join(name), output.join(name)).unwrap();
        }
        let boundaries: turns::Boundaries =
            serde_json::from_slice(&std::fs::read(output.join("agent-turns.json")).unwrap())
                .unwrap();
        let clock = boundaries
            .kernel_monotonic_clock()
            .expect("capture must be from the current boot");
        let inventory = super::super::hooks().unwrap();
        let published = publish(
            &output,
            std::fs::File::open(output.join("apparmor.stdout")).unwrap(),
            &inventory,
            Some(&boundaries),
            Some(&clock),
        )
        .unwrap();
        let mut session = measurements::Session::start_with_collectors(&output, &[], None).unwrap();
        {
            let cell = session.state::<super::super::State>();
            let mut state = cell.borrow_mut();
            state.enabled = true;
            state.root_clock = Some(clock.clone());
            state.detail_manifest = Some(published.manifest.clone());
            state.detail_attribution =
                Some((boundaries.with_edge_attribution_envelope(None), clock));
        }
        std::fs::write(
            output.join("apparmor-analysis.json"),
            serde_json::to_vec(&json!({"complete_event_details":published.manifest})).unwrap(),
        )
        .unwrap();
        super::super::ADAPTER.turn_observations(
            &mut session,
            &boundaries.with_edge_attribution_envelope(None),
        );
        super::super::ADAPTER
            .validate_turn_artifacts(&mut session)
            .unwrap();
        assert!(!output.join("apparmor-attributed-event-details").exists());
        let document: Value =
            serde_json::from_slice(&std::fs::read(output.join("apparmor-analysis.json")).unwrap())
                .unwrap();
        let manifest = &document["complete_event_details"];
        assert_eq!(manifest["directory"], DETAIL_DIR);
        verify_report(&output, manifest, &inventory).unwrap();
        println!(
            "reconciled {} events across {} pages, {} detail bytes; retained {}",
            published.total,
            manifest["pages"].as_array().unwrap().len(),
            manifest["detail_bytes"],
            output.display()
        );
    }

    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        versioned_frame(4, kind, sequence, body)
    }

    fn versioned_frame(version: u16, kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 32 + body.len()];
        bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
        bytes[4..6].copy_from_slice(&version.to_le_bytes());
        bytes[6..8].copy_from_slice(&kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
        bytes[32..].copy_from_slice(body);
        bytes
    }

    fn receipt_test_stream(version: u16) -> Vec<u8> {
        let partial = protocol::partial_version(version.into());
        let mut target = [0u8; 24];
        target[..4].copy_from_slice(&12u32.to_le_bytes());
        target[8..16].copy_from_slice(&3u64.to_le_bytes());
        target[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, if version >= 9 { &target } else { &[] });
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = if partial && id == 2 {
                3
            } else if partial && id != 1 {
                2
            } else {
                1
            };
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        let mut event = [0u8; 96];
        event[..2].copy_from_slice(&1u16.to_le_bytes());
        event[4..8].copy_from_slice(&12u32.to_le_bytes());
        event[8..12].copy_from_slice(&12u32.to_le_bytes());
        event[16..24].copy_from_slice(&3u64.to_le_bytes());
        event[24..32].copy_from_slice(&10u64.to_le_bytes());
        event[32..40].copy_from_slice(&11u64.to_le_bytes());
        if partial {
            event[42..44].copy_from_slice(&4u16.to_le_bytes());
        }
        let (birth, leader_birth) = if version >= 19 {
            (30_000_000u64, 30_000_000u64)
        } else {
            (123u64, 100u64)
        };
        event[80..88].copy_from_slice(&birth.to_le_bytes());
        event[88..96].copy_from_slice(&leader_birth.to_le_bytes());
        bytes.extend(versioned_frame(version, 2, 84, &event));
        let terminal_size = if version >= 13 {
            104
        } else if version >= 11 {
            64
        } else {
            48
        };
        let mut terminal = vec![0u8; terminal_size];
        terminal[40] = 1;
        bytes.extend(versioned_frame(version, 3, 85, &terminal));
        bytes
    }

    fn receipt_test_analysis(version: u16, inventory: &[String], manifest: &Value) -> Value {
        let partial = protocol::partial_version(version.into());
        let receipts: Vec<_> = (0..82usize)
            .map(|id| {
                json!({
                    "hook": if id == 0 { "common_lsm_audit:apparmor" } else { &inventory[id - 1] },
                    "state": if partial && id == 2 { "attach-failed" }
                        else if partial && id != 1 { "unavailable" } else { "attached" }
                })
            })
            .collect();
        json!({
            "status": if partial { "partial-hook-observations" } else { "attached-symbol-observations" },
            "raw_target": if version >= 9 { json!({"pid":12,"start_time_ticks":3,"attach":false,"ticks_per_second":100}) } else { Value::Null },
            "coverage": {
                "lineage_receipt_version":1,
                "lineage_root_identity_v1":if version >= 9 { json!({"pid":12,"start_time_ticks":3}) } else { Value::Null },
                "hook_receipts":receipts,
                "attached_hook_and_audit_receipts":if partial { 1 } else { 82 },
                "inventory_hooks":inventory.len(),
                "transport_losses":[0,0,0,0,0],
                "task_exit_records":if version >= 19 { Some(0) } else { None },
                "task_exit_records_retained":if version >= 19 { Some(0) } else { None },
                "task_lifecycle_consistency":if version >= 19 { Some("no-contradiction-observed") } else { None },
                "task_exit_scope":"Observed task exits only; no completeness or causal ownership is established",
                "shutdown_residuals":if version >= 11 { json!({"inflight":0,"depths":0}) } else { Value::Null },
                "correlation_causes":if version >= 11 { json!([0,0,0,0,0]) } else { Value::Null },
                "reader_drained":false,
                "shutdown_scope":super::super::SHUTDOWN_SCOPE,
                "terminal_ring_poll_zero":true,
                "portability_scope":if partial {
                    "Partial symbol observations only; the inventory, hook signatures and audit decoding are not qualified for this kernel. Hook return values and audit details are unavailable."
                } else {
                    "Reviewed 7.3.8 inventory; runtime registration and completeness remain unproven."
                },
                "exec_lifecycle_scope":if partial { super::super::EXEC_SCOPE_PARTIAL } else { super::super::EXEC_SCOPE_REVIEWED },
                "probe_loss_scope":if partial { super::super::PROBE_LOSS_SCOPE_PARTIAL } else { super::super::PROBE_LOSS_SCOPE_REVIEWED },
                "probe_mechanism":super::super::probe_mechanism(version).map(|(exec, hooks)| json!({"exec":exec,"hooks":hooks}))
            },
            "complete_event_details":manifest,
            "captured_hook_events":1,
            "hook_counts":{inventory[0].clone():1},
            "audit_availability":if partial { "unavailable-unqualified-kernel" } else { "attached" },
            "audit_events":if partial { Value::Null } else { json!(0) },
            "retained_audit_events":if partial { Value::Null } else { json!(0) },
            "audit_details_truncated":if partial { Value::Null } else { json!(false) },
            "audit_detail_scope":if partial {
                "audit probe unavailable on this kernel; zero captured records is not evidence that no audits occurred"
            } else {
                "inline observations are a bounded sample; complete captured audit records are in complete_event_details pages"
            },
            "candidate_rule_scope":if partial {
                "unavailable: audit probe is not qualified for this kernel"
            } else {
                "partial literal file-permission suggestions from retained audit details only; not a complete profile or proof of effective policy"
            },
            "candidate_rules":if partial { Value::Null } else { json!([]) }
        })
    }

    #[test]
    fn apparmor_lifecycle_report_rejects_replaced_or_mutated_capture() {
        let version = 19;
        let inventory = super::super::hooks().unwrap();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "apparmor-lifecycle-consistency-",
        )
        .unwrap();
        let path = root.join("apparmor.stdout");
        let old = root.join("apparmor.previous.stdout");
        let bytes = receipt_test_stream(version);
        std::fs::write(&path, &bytes).unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        let mut sample = super::super::lifecycle_document(&stream, false);
        sample["capture_receipt"] = super::super::lifecycle_capture_receipt(&stream).unwrap();
        let analysis = receipt_test_analysis(version, &inventory, &published.manifest);
        let documents = std::collections::BTreeMap::new();
        let verify = |sample: &Value| {
            verify_report_with_lifecycle_hook(
                &root,
                &published.manifest,
                &inventory,
                Some(&analysis),
                &documents,
                Some(sample),
                || {},
            )
        };
        assert!(verify(&sample).unwrap().1);
        let mut changed = sample.clone();
        changed["capture_receipt"]["raw_sha256"] = json!("forged");
        assert!(!verify(&changed).unwrap().1);
        let mut missing = sample.clone();
        missing.as_object_mut().unwrap().remove("capture_receipt");
        assert!(!verify(&missing).unwrap().1);
        let replaced = verify_report_with_lifecycle_hook(
            &root,
            &published.manifest,
            &inventory,
            Some(&analysis),
            &documents,
            Some(&sample),
            || {
                std::fs::rename(&path, &old).unwrap();
                std::fs::write(&path, &bytes).unwrap();
            },
        )
        .unwrap();
        assert!(!replaced.1);
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&old, &path).unwrap();
        let changed = verify_report_with_lifecycle_hook(
            &root,
            &published.manifest,
            &inventory,
            Some(&analysis),
            &documents,
            Some(&sample),
            || {
                let mut modified = bytes.clone();
                let last = modified.len() - 1;
                modified[last] ^= 1;
                std::fs::write(&path, modified).unwrap();
            },
        )
        .unwrap();
        assert!(!changed.1);
        std::fs::write(&path, &bytes).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(verify(&sample).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", &path).unwrap();
            assert!(verify(&sample).is_err());
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_reconciles_nonzero_and_truncated_exit_counts() {
        let version = 19;
        let inventory = super::super::hooks().unwrap();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-exit-receipts-")
                .unwrap();
        let mut bytes = receipt_test_stream(version);
        bytes.truncate(bytes.len() - (32 + 104));
        for index in 0..=65_536u32 {
            let mut exit = [0u8; 40];
            exit[0..4].copy_from_slice(&12u32.to_le_bytes());
            exit[4..8].copy_from_slice(&(index + 1).to_le_bytes());
            for (offset, value) in [
                (8, 3u64),
                (16, 30_000_000),
                (24, 30_000_000),
                (32, 40_000_000),
            ] {
                exit[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            bytes.extend(versioned_frame(version, 6, u64::from(index) + 85, &exit));
        }
        let mut terminal = [0u8; 104];
        terminal[40] = 1;
        bytes.extend(versioned_frame(version, 3, 65_622, &terminal));
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        assert_eq!(stream.total_exits, 65_537);
        assert_eq!(stream.exits.len(), 65_536);
        assert_eq!(stream.lifecycle.label(), "unavailable-identity-bound");
        let mut analysis = receipt_test_analysis(version, &inventory, &published.manifest);
        analysis["coverage"]["task_exit_records"] = json!(stream.total_exits);
        analysis["coverage"]["task_exit_records_retained"] = json!(stream.exits.len());
        analysis["coverage"]["task_lifecycle_consistency"] = json!(stream.lifecycle.label());
        let verify = |value: &Value| {
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(value))
        };
        verify(&analysis).unwrap();
        analysis["coverage"]["task_exit_records_retained"] = json!(stream.total_exits);
        assert!(verify(&analysis).is_err());
        analysis["coverage"]["task_exit_records_retained"] = json!(stream.exits.len());
        analysis["coverage"]["task_exit_records"] = json!(stream.exits.len());
        assert!(verify(&analysis).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn turn_observations_reconcile_full_raw_counts_and_unavailable_attribution() {
        let inventory = super::super::hooks().unwrap();
        let mut bytes = versioned_frame(7, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(7, 4, u64::from(id) + 2, &receipt));
        }
        let mut audit = [0u8; 648];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&10u64.to_le_bytes());
        audit[32..40].copy_from_slice(&11u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[632..640].copy_from_slice(&123u64.to_le_bytes());
        audit[640..648].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(7, 2, 84, &audit));
        bytes.extend(versioned_frame(7, 2, 85, &audit));
        audit[24..32].copy_from_slice(&19u64.to_le_bytes());
        audit[32..40].copy_from_slice(&22u64.to_le_bytes());
        bytes.extend(versioned_frame(7, 2, 86, &audit));
        audit[24..32].copy_from_slice(&20u64.to_le_bytes());
        audit[32..40].copy_from_slice(&21u64.to_le_bytes());
        bytes.extend(versioned_frame(7, 2, 87, &audit));
        let mut hook = [0u8; 96];
        hook[..2].copy_from_slice(&1u16.to_le_bytes());
        hook[4..8].copy_from_slice(&12u32.to_le_bytes());
        hook[8..12].copy_from_slice(&13u32.to_le_bytes());
        hook[16..24].copy_from_slice(&3u64.to_le_bytes());
        hook[24..32].copy_from_slice(&23u64.to_le_bytes());
        hook[32..40].copy_from_slice(&24u64.to_le_bytes());
        hook[80..88].copy_from_slice(&123u64.to_le_bytes());
        hook[88..96].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(7, 2, 88, &hook));
        let mut terminal = [0u8; 48];
        terminal[40] = 1;
        bytes.extend(versioned_frame(7, 3, 89, &terminal));

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-counts-").unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":1,"end_ns":20},{"index":2,"start_ns":22,"end_ns":30}]
        }))
        .unwrap();
        let unqualified = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let attributed =
            attribute_existing(&root, &unqualified.manifest, &boundaries, &clock).unwrap();
        for manifest in [&unqualified.manifest, &attributed] {
            let mut observed = 0;
            visit_pages(&root, manifest, |events| {
                observed += events.len();
                Ok(())
            })
            .unwrap();
            assert_eq!(observed, 5);
        }
        let mut invalid_directory = attributed.clone();
        invalid_directory["directory"] = json!("../apparmor-event-details");
        assert!(visit_pages(&root, &invalid_directory, |_| Ok(())).is_err());
        #[cfg(target_os = "linux")]
        {
            let _boot = turns::TestBoundaryBoot::new("12345678-1234-1234-1234-123456789abc");
            let mut session =
                measurements::Session::start_with_collectors(&root, &[], None).unwrap();
            {
                let cell = session.state::<super::super::State>();
                let mut state = cell.borrow_mut();
                state.enabled = true;
                state.attached = true;
                state.root_clock = Some(clock.clone());
                state.detail_manifest = Some(attributed.clone());
            }
            let sessions = turns::SessionTimeline::pi_root(&boundaries);
            use crate::collectors::CollectorAdapter;
            let job = super::super::AppArmorCollector
                .session_temporal_job(
                    &mut session,
                    &boundaries,
                    Some(&sessions),
                    "first",
                    Some(&crate::measurements::callback_windows::fixture_projection(
                        1, 30,
                    )),
                    None,
                )
                .unwrap()
                .unwrap();
            let summary = job().unwrap();
            assert_eq!(summary["observed"], 5);
            assert_eq!(summary["phase_task_accounting"]["observed"], 5);
            assert_eq!(
                summary["phase_task_accounting"]["causal_ownership"],
                "unknown"
            );
            let processes = &summary["process_generations"];
            let retained: u64 = processes["generations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["events"].as_u64().unwrap())
                .sum();
            assert_eq!(
                retained
                    + processes["unknown_identity"].as_u64().unwrap()
                    + processes["unretained_generation_events"].as_u64().unwrap(),
                5
            );
            assert!(retained > 0);
            assert_eq!(processes["causal_ownership"], "unknown");
            assert_eq!(summary["callback_candidates"]["observed"], 5);
            assert_eq!(summary["callback_candidates"]["primary_quality"], "partial");
            assert_eq!(
                summary["callback_candidates"]["delegation_coverage"],
                "unknown"
            );
            assert_eq!(
                summary["by_session_turn"],
                json!([
                    {"session":1,"turn":1,"events":2,"hooks":[]},
                    {"session":1,"turn":2,"events":1,"hooks":[]}
                ])
            );
            session
                .state::<super::super::State>()
                .borrow_mut()
                .root_clock = None;
            assert!(
                super::super::AppArmorCollector
                    .session_temporal_job(
                        &mut session,
                        &boundaries,
                        Some(&sessions),
                        "second",
                        None,
                        None,
                    )
                    .is_err()
            );
            assert!(!root.join("apparmor-session-temporal.json").exists());
            drop(session);
        }
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        let observations = json!([
            {"turn":1,"metric":"apparmor.audit_attempts","start_ns":1,"end_ns":20,"value":2.0,"unit":"count","semantics":"delta"},
            {"turn":2,"metric":format!("apparmor.hook.{}", inventory[0]),"start_ns":22,"end_ns":30,"value":1.0,"unit":"count","semantics":"delta"}
        ]);
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{
            "source_evidence":{"clock_domain":clock.domain},"observations":observations
        }}});
        let write_document = |document: &Value| {
            std::fs::write(
                root.join("turn-measurements.json"),
                serde_json::to_vec(document).unwrap(),
            )
            .unwrap();
        };
        write_document(&document);
        verify_report(&root, &attributed, &inventory).unwrap();
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        let fields = |index| {
            super::super::event_fields(&stream.events[index], "common_lsm_audit:apparmor", None)
        };
        document["collectors"]["apparmor"]["events"] = json!([
            {"id":84,"turn":1,"start_ns":10,"end_ns":11,"name":"common_lsm_audit:apparmor","fields":fields(0)},
            {"id":85,"turn":1,"start_ns":10,"end_ns":11,"name":"common_lsm_audit:apparmor","fields":fields(1)}
        ]);
        document["collectors"]["apparmor"]["unattributed_events"] = json!([
            {"id":86,"start_ns":19,"end_ns":22,"name":"common_lsm_audit:apparmor","fields":fields(2),"reason":"crosses-turn-boundary","adjacent_turns":[1]},
            {"id":87,"start_ns":20,"end_ns":21,"name":"common_lsm_audit:apparmor","fields":fields(3),"reason":"outside-completed-turn","adjacent_turns":[]}
        ]);
        write_document(&document);
        let report_analysis = json!({
            "collector":"apparmor", "status":"attached-symbol-observations",
            "coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null,"terminal_ring_poll_zero":true},
            "captured_hook_events":5,"audit_events":4,"candidate_rules":[],"complete_event_details":attributed
        });
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&report_analysis).unwrap(),
        )
        .unwrap();
        let report_dir = root.join("report");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        for (index, field, value) in [
            (0, "value", json!(3)),
            (0, "turn", json!(2)),
            (0, "start_ns", json!(2)),
            (0, "unit", json!("bytes")),
            (1, "metric", json!("apparmor.audit_attempts")),
        ] {
            let mut altered = document.clone();
            altered["collectors"]["apparmor"]["observations"][index][field] = value;
            write_document(&altered);
            assert!(
                verify_report(&root, &attributed, &inventory)
                    .unwrap_err()
                    .contains("turn observations")
            );
        }
        let original = document["collectors"]["apparmor"]["observations"]
            .as_array()
            .unwrap()
            .clone();
        for altered in [
            json!([original[0]]),
            json!([original[0], original[1], original[1]]),
            Value::Null,
        ] {
            document["collectors"]["apparmor"]["observations"] = altered;
            write_document(&document);
            assert!(verify_report(&root, &attributed, &inventory).is_err());
        }
        document["collectors"]["apparmor"]["status"] = json!("partial");
        document["collectors"]["apparmor"]
            .as_object_mut()
            .unwrap()
            .remove("observations");
        write_document(&document);
        assert!(
            verify_report(&root, &attributed, &inventory)
                .unwrap_err()
                .contains("observations are missing")
        );
        document["collectors"]["apparmor"]
            .as_object_mut()
            .unwrap()
            .remove("status");
        write_document(&document);
        assert!(
            verify_report(&root, &attributed, &inventory)
                .unwrap_err()
                .contains("observations are missing")
        );
        assert!(
            crate::compare::test_render_apparmor_details(&root, &report_dir)
                .unwrap_err()
                .to_string()
                .contains("observations are missing")
        );
        let mut legacy_manifest = attributed.clone();
        legacy_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        verify_report(&root, &legacy_manifest, &inventory).unwrap();
        assert!(
            verify_report_with_analysis(
                &root,
                &legacy_manifest,
                &inventory,
                Some(&report_analysis)
            )
            .unwrap_err()
            .contains("observations are missing")
        );
        document.as_object_mut().unwrap().remove("turns");
        write_document(&document);
        verify_report(&root, &legacy_manifest, &inventory).unwrap();
        document["turns"] = json!(boundaries.turns);
        document["collectors"]["apparmor"]["observations"] = json!(original);
        write_document(&document);
        assert!(
            verify_report(&root, &unqualified.manifest, &inventory)
                .unwrap_err()
                .contains("without a usable clock")
        );
        document["collectors"]["apparmor"]["observations"] = json!([]);
        write_document(&document);
        assert!(
            verify_report(&root, &unqualified.manifest, &inventory)
                .unwrap_err()
                .contains("source clock unavailable")
        );
        document["collectors"]["apparmor"]["events"] = json!([]);
        document["collectors"]["apparmor"]["unattributed_events"] = json!([]);
        write_document(&document);
        verify_report(&root, &unqualified.manifest, &inventory).unwrap();
        document["collectors"]["apparmor"]["status"] = json!("unavailable");
        document["collectors"]["apparmor"]["observations"] = json!(original);
        document.as_object_mut().unwrap().remove("turns");
        write_document(&document);
        verify_report(&root, &attributed, &inventory).unwrap();
        document["collectors"] = json!({});
        write_document(&document);
        verify_report(&root, &unqualified.manifest, &inventory).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qualified_candidate_rules_are_reconciled_with_retained_raw_audits() {
        let inventory = super::super::hooks().unwrap();
        let mut bytes = versioned_frame(7, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(7, 4, u64::from(id) + 2, &receipt));
        }
        let mut audit = [0u8; 648];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&12u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&10u64.to_le_bytes());
        audit[32..40].copy_from_slice(&11u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[48..56].copy_from_slice(&(2u64 << 32).to_le_bytes());
        audit[56..64].copy_from_slice(&4u64.to_le_bytes());
        audit[80..84].copy_from_slice(b"open");
        audit[112..118].copy_from_slice(b"/tmp/b");
        audit[368..372].copy_from_slice(&1u32.to_le_bytes());
        audit[372..376].copy_from_slice(&1u32.to_le_bytes());
        let profile = b"asb-observe-complain";
        audit[376..376 + profile.len()].copy_from_slice(profile);
        audit[504..508].copy_from_slice(b"root");
        audit[632..640].copy_from_slice(&123u64.to_le_bytes());
        audit[640..648].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(7, 2, 84, &audit));
        bytes.extend(versioned_frame(7, 2, 85, &audit));
        audit[112..118].copy_from_slice(b"/tmp/a");
        bytes.extend(versioned_frame(7, 2, 86, &audit));
        audit[112..118].copy_from_slice(b"/tmp/*");
        bytes.extend(versioned_frame(7, 2, 87, &audit));
        let mut terminal = [0u8; 48];
        terminal[40] = 1;
        bytes.extend(versioned_frame(7, 3, 88, &terminal));

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-rules-").unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let mut analysis = receipt_test_analysis(7, &inventory, &published.manifest);
        analysis["captured_hook_events"] = json!(4);
        analysis["hook_counts"] = json!({"common_lsm_audit:apparmor":4});
        analysis["audit_events"] = json!(4);
        analysis["retained_audit_events"] = json!(4);
        analysis["candidate_rules"] = json!(["\"/tmp/a\" r,", "\"/tmp/b\" r,"]);
        let verify = |value: &Value| {
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(value))
        };
        verify(&analysis).unwrap();
        for forged in [
            json!(["\"/tmp/a\" r,"]),
            json!(["\"/tmp/a\" r,", "\"/tmp/b\" rw,"]),
            json!(["\"/tmp/b\" r,", "\"/tmp/a\" r,"]),
            json!(["\"/tmp/a\" r,", "\"/tmp/b\" r,", "\"/tmp/*\" r,"]),
            Value::Null,
        ] {
            let mut value = analysis.clone();
            value["candidate_rules"] = forged;
            assert!(verify(&value).unwrap_err().contains("candidate_rules"));
        }
        let mut missing = analysis.clone();
        missing.as_object_mut().unwrap().remove("candidate_rules");
        assert!(verify(&missing).unwrap_err().contains("candidate_rules"));

        // A reviewed wire stream remains subject to this check even when
        // attacker-controlled modern analysis markers are stripped.
        let legacy_shaped = json!({
            "captured_hook_events":4,
            "coverage":{"terminal_ring_poll_zero":true},
            "candidate_rules":["\"/tmp/a\" r,", "\"/tmp/b\" r,"]
        });
        let mut legacy_manifest = published.manifest.clone();
        legacy_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        let verify_legacy = |value: &Value| {
            verify_report_with_analysis(&root, &legacy_manifest, &inventory, Some(value))
        };
        verify_legacy(&legacy_shaped).unwrap();
        let mut forged_legacy = legacy_shaped.clone();
        forged_legacy["candidate_rules"] = json!(["\"/tmp/forged\" rw,"]);
        assert!(
            verify_legacy(&forged_legacy)
                .unwrap_err()
                .contains("candidate_rules")
        );
        forged_legacy
            .as_object_mut()
            .unwrap()
            .remove("candidate_rules");
        assert!(
            verify_legacy(&forged_legacy)
                .unwrap_err()
                .contains("candidate_rules")
        );

        let mut historical_stream = protocol::decode_reader(&bytes[..]).unwrap();
        historical_stream.version = 6;
        let mut historical = legacy_shaped.clone();
        historical
            .as_object_mut()
            .unwrap()
            .remove("candidate_rules");
        verify_analysis_receipts(
            &historical,
            &legacy_manifest,
            &inventory,
            &historical_stream,
        )
        .unwrap();
        historical["candidate_rules"] = json!(["\"/tmp/forged\" rw,"]);
        assert!(
            verify_analysis_receipts(
                &historical,
                &legacy_manifest,
                &inventory,
                &historical_stream
            )
            .unwrap_err()
            .contains("candidate_rules")
        );

        analysis["collector"] = json!("apparmor");
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        let report_dir = root.join("report");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        let mut forged_report = analysis.clone();
        forged_report["candidate_rules"] = json!(["\"/tmp/forged\" rw,"]);
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&forged_report).unwrap(),
        )
        .unwrap();
        assert!(
            crate::compare::test_render_apparmor_details(&root, &report_dir)
                .unwrap_err()
                .to_string()
                .contains("candidate_rules")
        );
        use crate::collectors::CollectorAdapter;
        assert!(
            super::super::ADAPTER
                .standalone_events(&root, &forged_report, &mut |_| Ok(()))
                .unwrap_err()
                .contains("candidate_rules")
        );

        let mut stream = protocol::decode_reader(&bytes[..]).unwrap();
        stream.events.truncate(2);
        analysis["retained_audit_events"] = json!(2);
        analysis["audit_details_truncated"] = json!(true);
        analysis["status"] = json!("partial-audit-details");
        analysis["candidate_rules"] = json!(["\"/tmp/b\" r,"]);
        verify_analysis_receipts(&analysis, &published.manifest, &inventory, &stream).unwrap();
        analysis["candidate_rules"] = json!(["\"/tmp/a\" r,", "\"/tmp/b\" r,"]);
        assert!(
            verify_analysis_receipts(&analysis, &published.manifest, &inventory, &stream)
                .unwrap_err()
                .contains("candidate_rules")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_reconciles_hook_receipts_and_qualifications() {
        let inventory = super::super::hooks().unwrap();
        for version in [
            7, 8, 10, 12, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            33, 34, 35,
        ] {
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-receipts-")
                    .unwrap();
            let bytes = receipt_test_stream(version);
            std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
            let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
            let analysis = receipt_test_analysis(version, &inventory, &published.manifest);
            let verify = |value: &Value, manifest: &Value| {
                verify_report_with_analysis(&root, manifest, &inventory, Some(value))
            };
            verify(&analysis, &published.manifest).unwrap();
            if version >= 19 {
                let mut missing = analysis.clone();
                missing["coverage"]
                    .as_object_mut()
                    .unwrap()
                    .remove("task_exit_records");
                assert!(verify(&missing, &published.manifest).is_err());
                let mut forged = analysis.clone();
                forged["coverage"]["task_exit_records"] = json!(1);
                assert!(verify(&forged, &published.manifest).is_err());
                let mut missing = analysis.clone();
                missing["coverage"]
                    .as_object_mut()
                    .unwrap()
                    .remove("task_exit_records_retained");
                assert!(verify(&missing, &published.manifest).is_err());
                let mut forged = analysis.clone();
                forged["coverage"]["task_exit_records_retained"] = json!(1);
                assert!(verify(&forged, &published.manifest).is_err());
            }
            if matches!(
                version,
                15 | 16 | 18 | 21 | 22 | 23 | 25 | 26 | 28 | 29 | 31 | 32 | 34 | 35
            ) {
                for field in [
                    "probe_mechanism",
                    "exec_lifecycle_scope",
                    "probe_loss_scope",
                ] {
                    let mut missing = analysis.clone();
                    missing["coverage"].as_object_mut().unwrap().remove(field);
                    assert!(verify(&missing, &published.manifest).is_err());
                }
                let mut forged = analysis.clone();
                forged["coverage"]["probe_mechanism"]["hooks"] = json!("forged");
                assert!(verify(&forged, &published.manifest).is_err());
            }

            let mut tampered = Vec::new();
            let mut value = analysis.clone();
            value["coverage"]["hook_receipts"][1]["state"] = json!("unavailable");
            tampered.push(value);
            let mut value = analysis.clone();
            value["coverage"]["hook_receipts"]
                .as_array_mut()
                .unwrap()
                .swap(1, 2);
            tampered.push(value);
            for (field, replacement) in [
                ("attached_hook_and_audit_receipts", json!(999)),
                ("inventory_hooks", json!(1)),
                ("transport_losses", json!([1, 0, 0, 0, 0])),
                ("portability_scope", json!("reviewed and complete")),
                ("exec_lifecycle_scope", json!("complete")),
                ("probe_loss_scope", json!("no losses")),
                ("reader_drained", json!(true)),
                ("reader_drained", Value::Null),
                ("shutdown_scope", json!("shutdown complete")),
                ("shutdown_scope", Value::Null),
            ] {
                let mut value = analysis.clone();
                value["coverage"][field] = replacement;
                tampered.push(value);
            }
            for (field, replacement) in [
                ("captured_hook_events", json!(2)),
                ("hook_counts", json!({})),
                ("audit_availability", json!("wrong")),
                ("audit_events", json!(123)),
                ("retained_audit_events", json!(123)),
                ("audit_details_truncated", json!("wrong")),
                ("audit_detail_scope", json!("wrong")),
                ("candidate_rule_scope", json!("wrong")),
                ("status", json!("wrong")),
            ] {
                let mut value = analysis.clone();
                value[field] = replacement;
                tampered.push(value);
            }
            for value in tampered {
                assert!(
                    verify(&value, &published.manifest).is_err(),
                    "accepted {value}"
                );
            }
            for field in [
                "hook_receipts",
                "portability_scope",
                "reader_drained",
                "shutdown_scope",
                "lineage_receipt_version",
            ] {
                let mut missing = analysis.clone();
                missing["coverage"].as_object_mut().unwrap().remove(field);
                assert!(
                    verify(&missing, &published.manifest).is_err(),
                    "accepted missing {field}"
                );
            }
            let mut manifest = published.manifest.clone();
            manifest["lineage_receipt_required"] = json!(2);
            assert!(verify(&analysis, &manifest).is_err());
            assert!(verify_report(&root, &manifest, &inventory).is_err());
            if version < 9 {
                verify_report(&root, &published.manifest, &inventory).unwrap();
            } else {
                assert!(verify_report(&root, &published.manifest, &inventory).is_err());
            }
            if protocol::partial_version(version.into()) {
                let mut value = analysis.clone();
                value["candidate_rules"] = json!([]);
                assert!(verify(&value, &published.manifest).is_err());
                assert_eq!(
                    published.manifest["audit_availability"],
                    "unavailable-unqualified-kernel"
                );
                assert!(published.manifest.get("audit_events").is_none());
                assert_eq!(analysis["audit_events"], Value::Null);
                assert_eq!(analysis["retained_audit_events"], Value::Null);
                for field in ["audit_events", "audit_attribution"] {
                    let mut manifest = published.manifest.clone();
                    manifest[field] = json!(0);
                    assert!(verify(&analysis, &manifest).is_err());
                }
            } else if version == 7 {
                let mut manifest = published.manifest.clone();
                manifest
                    .as_object_mut()
                    .unwrap()
                    .remove("lineage_receipt_required");
                let legacy = json!({"coverage":{"terminal_ring_poll_zero":true},
                    "captured_hook_events":1,"audit_events":0,"candidate_rules":[]});
                verify(&legacy, &manifest).unwrap();
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn attach_report_reconciles_identity_losses_and_shutdown_receipts() {
        let inventory = super::super::hooks().unwrap();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-attach-").unwrap();
        let target = json!({"pid":42,"start_time_ticks":123});
        let marker = json!({"schema_version":1,"complete":false,"root":target});
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[4..8].copy_from_slice(&1u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(13, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(13, 4, u64::from(id) + 2, &receipt));
        }
        let mut event = [0u8; 96];
        event[..2].copy_from_slice(&1u16.to_le_bytes());
        event[4..8].copy_from_slice(&12u32.to_le_bytes());
        event[8..12].copy_from_slice(&12u32.to_le_bytes());
        event[16..24].copy_from_slice(&3u64.to_le_bytes());
        event[24..32].copy_from_slice(&10u64.to_le_bytes());
        event[32..40].copy_from_slice(&11u64.to_le_bytes());
        event[80..88].copy_from_slice(&123u64.to_le_bytes());
        event[88..96].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(13, 2, 84, &event));
        let mut terminal = [0u8; 104];
        terminal[8..16].copy_from_slice(&4u64.to_le_bytes());
        terminal[16..24].copy_from_slice(&3u64.to_le_bytes());
        terminal[40..48].copy_from_slice(&1u64.to_le_bytes());
        terminal[48..56].copy_from_slice(&3u64.to_le_bytes());
        terminal[56..64].copy_from_slice(&4u64.to_le_bytes());
        bytes.extend(versioned_frame(13, 3, 85, &terminal));
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        std::fs::write(
            root.join("live-attach.json"),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("measurement-target.json"),
            serde_json::to_vec(&target).unwrap(),
        )
        .unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let mut analysis = receipt_test_analysis(7, &inventory, &published.manifest);
        analysis["status"] = json!("incomplete-live-attach-observations");
        analysis["live_attach_root"] = target.clone();
        analysis["raw_target"] =
            json!({"pid":42,"start_time_ticks":123,"attach":true,"ticks_per_second":100});
        analysis["coverage"]["lineage_root_identity_v1"] = target.clone();
        analysis["coverage"]["admission_precedes_execution"] = json!(false);
        analysis["coverage"]["live_attach_unmatched_return_accounting_qualified"] = json!(false);
        analysis["coverage"]["transport_losses"] = json!([0, 4, 3, 0, 0]);
        analysis["coverage"]["shutdown_residuals"] = json!({"inflight":3,"depths":4});
        analysis["coverage"]["correlation_causes"] = json!([0, 0, 0, 0, 0]);
        verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
            .unwrap();

        let mut downgraded_manifest = published.manifest.clone();
        downgraded_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        let mut downgraded_analysis = analysis.clone();
        downgraded_analysis["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_version");
        verify_report_with_analysis(
            &root,
            &downgraded_manifest,
            &inventory,
            Some(&downgraded_analysis),
        )
        .unwrap();
        assert!(
            verify_report_with_analysis(
                &root,
                &published.manifest,
                &inventory,
                Some(&downgraded_analysis)
            )
            .unwrap_err()
            .contains("required lineage receipt")
        );

        for (field, replacement) in [
            ("transport_losses", json!([0, 0, 0, 0, 0])),
            ("shutdown_residuals", json!({"inflight":0,"depths":4})),
            ("correlation_causes", json!([1, 0, 0, 0, 0])),
        ] {
            let mut forged = analysis.clone();
            forged["coverage"][field] = replacement;
            assert!(
                verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&forged))
                    .is_err()
            );
        }
        for replacement in [Value::Null, json!({"pid":43,"start_time_ticks":123})] {
            let mut forged = analysis.clone();
            forged["coverage"]["lineage_root_identity_v1"] = replacement;
            assert!(
                verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&forged))
                    .unwrap_err()
                    .contains("lineage root differs from raw target")
            );
        }
        let run_root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-run-target-")
                .unwrap();
        let mut run_bytes = bytes.clone();
        run_bytes[32 + 4..32 + 8].fill(0);
        let terminal_offset = run_bytes.len() - 104;
        run_bytes[terminal_offset + 8..terminal_offset + 40].fill(0);
        run_bytes[terminal_offset + 48..terminal_offset + 104].fill(0);
        std::fs::write(run_root.join("apparmor.stdout"), &run_bytes).unwrap();
        let run_published = publish(&run_root, &run_bytes[..], &inventory, None, None).unwrap();
        let mut run_analysis = receipt_test_analysis(7, &inventory, &run_published.manifest);
        run_analysis["raw_target"] =
            json!({"pid":42,"start_time_ticks":123,"attach":false,"ticks_per_second":100});
        run_analysis["coverage"]["lineage_root_identity_v1"] = target.clone();
        run_analysis["coverage"]["shutdown_residuals"] = json!({"inflight":0,"depths":0});
        run_analysis["coverage"]["correlation_causes"] = json!([0, 0, 0, 0, 0]);
        verify_report_with_analysis(
            &run_root,
            &run_published.manifest,
            &inventory,
            Some(&run_analysis),
        )
        .unwrap();
        for replacement in [Value::Null, json!({"pid":43,"start_time_ticks":123})] {
            let mut forged = run_analysis.clone();
            forged["coverage"]["lineage_root_identity_v1"] = replacement;
            assert!(
                verify_report_with_analysis(
                    &run_root,
                    &run_published.manifest,
                    &inventory,
                    Some(&forged)
                )
                .unwrap_err()
                .contains("lineage root differs from raw target")
            );
        }
        std::fs::remove_dir_all(run_root).unwrap();
        let mut documents = std::collections::BTreeMap::new();
        documents.insert("live-attach".to_owned(), marker);
        documents.insert("measurement-target".to_owned(), target);
        let mut forged = analysis.clone();
        forged["raw_target"]["pid"] = json!(43);
        assert!(
            verify_report_with_snapshots(
                &root,
                &published.manifest,
                &inventory,
                Some(&forged),
                &documents
            )
            .is_err()
        );
        documents.get_mut("measurement-target").unwrap()["pid"] = json!(43);
        assert!(
            verify_report_with_snapshots(
                &root,
                &published.manifest,
                &inventory,
                Some(&analysis),
                &documents
            )
            .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn standalone_events_verifies_raw_capture_and_analysis_before_visiting() {
        use crate::collectors::CollectorAdapter;
        let inventory = super::super::hooks().unwrap();
        for version in [
            7, 8, 10, 12, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
        ] {
            let root = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "apparmor-standalone-receipts-",
            )
            .unwrap();
            let bytes = receipt_test_stream(version);
            std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
            let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
            let analysis = receipt_test_analysis(version, &inventory, &published.manifest);
            let mut count = 0;
            let qualification = super::super::ADAPTER
                .standalone_events(&root, &analysis, &mut |_| {
                    count += 1;
                    Ok(())
                })
                .unwrap();
            assert!(
                qualification.unwrap()["process_attribution"]
                    .as_str()
                    .unwrap()
                    .contains("not independently verified")
            );
            assert_eq!(count, 1);
            let mut forged = analysis.clone();
            forged["coverage"]["hook_receipts"][1]["state"] = json!("unavailable");
            count = 0;
            assert!(
                super::super::ADAPTER
                    .standalone_events(&root, &forged, &mut |_| {
                        count += 1;
                        Ok(())
                    })
                    .is_err()
            );
            assert_eq!(count, 0);
            let mut changed = bytes.clone();
            changed.truncate(changed.len() - 1);
            std::fs::write(root.join("apparmor.stdout"), changed).unwrap();
            assert!(
                super::super::ADAPTER
                    .standalone_events(&root, &analysis, &mut |_| Ok(()))
                    .is_err()
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn zero_event_capture_checks_available_turn_clock_witnesses() {
        let inventory = super::super::hooks().unwrap();
        let mut bytes = versioned_frame(7, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(7, 4, u64::from(id) + 2, &receipt));
        }
        let mut terminal = [0u8; 48];
        terminal[40] = 1;
        bytes.extend(versioned_frame(7, 3, 84, &terminal));
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-empty-clock-")
                .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let published = publish(
            &root,
            &bytes[..],
            &inventory,
            Some(&boundaries),
            Some(&clock),
        )
        .unwrap();
        let mut analysis = receipt_test_analysis(7, &inventory, &published.manifest);
        analysis["captured_hook_events"] = json!(0);
        analysis["hook_counts"] = json!({});
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{
            "source_evidence":{"clock_domain":clock.domain},"observations":[],"events":[],"unattributed_events":[]
        }}});
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        std::fs::write(
            root.join("execution-window.json"),
            serde_json::to_vec(&json!({"phase_clock_begin":witness,"phase_clock_end":witness}))
                .unwrap(),
        )
        .unwrap();
        analysis["collector"] = json!("apparmor");
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        let names = [
            "agent-turns",
            "turn-measurements",
            "execution-window",
            "operation-events",
        ];
        let originals: Vec<_> = names
            .iter()
            .map(|name| std::fs::read(root.join(format!("{name}.json"))).unwrap())
            .collect();
        let report_dir = root.join("snapshot-report");
        std::fs::create_dir(&report_dir).unwrap();
        crate::compare::test_render_apparmor_after_replacement(
            &root,
            &report_dir,
            || {
                for name in names {
                    std::fs::write(root.join(format!("{name}.json")), b"{}").unwrap();
                }
            },
            || {},
        )
        .unwrap();
        let attribution: Value = serde_json::from_slice(
            &std::fs::read(report_dir.join("apparmor-details-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(attribution["context_available"], true);
        for (name, original) in names.iter().zip(&originals) {
            std::fs::write(root.join(format!("{name}.json")), original).unwrap();
        }
        crate::compare::test_render_apparmor_after_replacement(
            &root,
            &report_dir,
            || {},
            || {
                std::fs::write(root.join("agent-turns.json"), b"{}").unwrap();
                std::fs::write(root.join("execution-window.json"), b"{}").unwrap();
            },
        )
        .unwrap();
        let attribution: Value = serde_json::from_slice(
            &std::fs::read(report_dir.join("apparmor-details-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(attribution["context_available"], true);
        for (name, original) in names.iter().zip(&originals) {
            std::fs::write(root.join(format!("{name}.json")), original).unwrap();
        }
        document["collectors"]["apparmor"]["observations"] = json!([
            {"turn":1,"metric":"apparmor.hook.file_open","start_ns":1,"end_ns":20,
             "value":99.0,"unit":"count","semantics":"delta"}
        ]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(
            crate::compare::test_render_apparmor_after_replacement(
                &root,
                &report_dir,
                || std::fs::write(root.join("turn-measurements.json"), &originals[1]).unwrap(),
                || {},
            )
            .is_err()
        );
        document["collectors"]["apparmor"]["observations"] = json!([]);
        assert!(
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap()
        );
        analysis["collector"] = json!("apparmor");
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(root.join("turn-measurements.json")).unwrap();
        assert!(
            !verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap()
        );
        let report_dir = root.join("rendered");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        let attribution: Value = serde_json::from_slice(
            &std::fs::read(report_dir.join("apparmor-details-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(attribution["context_available"], false);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        document["collectors"]["apparmor"]["source_evidence"]["clock_domain"] = json!("forged");
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("clock domains")
        );
        document["collectors"]["apparmor"]["source_evidence"]["clock_domain"] = json!(clock.domain);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("execution-window.json"), serde_json::to_vec(&json!({"phase_clock_begin":witness,"phase_clock_end":{"boot_domain":"c".repeat(64),"offset_seconds":0,"offset_nanos":0}})).unwrap()).unwrap();
        assert!(
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("independent execution clock witnesses")
        );
        std::fs::remove_file(root.join("execution-window.json")).unwrap();
        assert!(
            !verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap()
        );
        std::fs::write(
            root.join("agent-turns.json"),
            br#"{"schema_version":1,"status":"unavailable"}"#,
        )
        .unwrap();
        assert!(
            !verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap()
        );
        std::fs::remove_file(root.join("agent-turns.json")).unwrap();
        assert!(
            !verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_accepts_published_unavailable_turn_boundaries() {
        let inventory = super::super::hooks().unwrap();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "apparmor-unavailable-turn-report-",
        )
        .unwrap();
        let bytes = receipt_test_stream(7);
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let mut analysis = receipt_test_analysis(7, &inventory, &published.manifest);
        analysis["collector"] = json!("apparmor");
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("agent-turns.json"),
            br#"{"schema_version":1,"status":"unavailable","reason":"no completed turn boundaries"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"schema_version":1,"status":"unavailable"}"#,
        )
        .unwrap();
        let report_dir = root.join("rendered");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        for partition in ["events", "unattributed_events"] {
            let turns = json!({"collectors":{"apparmor":{"observations":[],partition:[{"id":1}]}}});
            std::fs::write(
                root.join("turn-measurements.json"),
                serde_json::to_vec(&turns).unwrap(),
            )
            .unwrap();
            assert!(
                verify_report_with_analysis(
                    &root,
                    &published.manifest,
                    &inventory,
                    Some(&analysis)
                )
                .is_err()
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    fn event(start: u64, end: u64) -> protocol::Event {
        protocol::Event {
            sequence: 84,
            id: 1,
            result: -13,
            pid: 4,
            tid: 5,
            start_ticks: 6,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: start,
            exit_ns: end,
            operation: 0,
            flags: 0,
            unqualified_return: false,
            values: [0; 4],
            audit_op: None,
            audit_name: None,
            audit_op_detail: protocol::AuditText::default(),
            audit_name_detail: protocol::AuditText::default(),
            profile_name: None,
            profile_namespace: None,
            profile_mode: None,
        }
    }

    #[test]
    fn partial_stream_reattribution_keeps_audit_unavailable() {
        let mut bytes = versioned_frame(8, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = if id == 1 { 1 } else { 2 };
            bytes.extend(versioned_frame(8, 4, u64::from(id) + 2, &receipt));
        }
        let mut event = [0u8; 96];
        event[0..2].copy_from_slice(&1u16.to_le_bytes());
        event[4..8].copy_from_slice(&12u32.to_le_bytes());
        event[8..12].copy_from_slice(&12u32.to_le_bytes());
        event[16..24].copy_from_slice(&3u64.to_le_bytes());
        event[24..32].copy_from_slice(&10u64.to_le_bytes());
        event[32..40].copy_from_slice(&11u64.to_le_bytes());
        event[42..44].copy_from_slice(&4u16.to_le_bytes());
        event[80..88].copy_from_slice(&123u64.to_le_bytes());
        event[88..96].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(8, 2, 84, &event));
        let mut final_body = [0; 48];
        final_body[40] = 1;
        bytes.extend(versioned_frame(8, 3, 85, &final_body));
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-partial-reattribution-")
                .unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        assert!(published.manifest.get("audit_events").is_none());
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let attributed =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        assert!(attributed.get("audit_events").is_none());
        assert!(attributed.get("audit_attribution").is_none());
        assert_eq!(
            attributed["audit_availability"],
            "unavailable-unqualified-kernel"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn captured_hook_attributes_and_unavailable_clock_are_explicit() {
        let value = detail_event(&event(10, 20), &["file_open".into()], None).unwrap();
        assert_eq!(value["hook"], "file_open");
        assert_eq!(value["actor"]["tid"], 5);
        assert!(value["actor"].get("start_boottime_ns").is_none());
        assert_eq!(value["observed_result"], -13);
        assert_eq!(value["attribution"], "turn-clock-unavailable");
        assert!(value["turn"].is_null());
        assert!(detail_event(&event(10, 20), &[], None).is_err());
    }

    #[test]
    fn full_task_generation_is_reported_only_when_present() {
        let mut captured = event(10, 20);
        captured.start_boottime_ns = Some(123456789);
        let value = detail_event(&captured, &["file_open".into()], None).unwrap();
        assert_eq!(value["actor"]["start_boottime_ns"], 123456789);
        assert_eq!(value["causal_ownership"], "unknown");
    }

    #[test]
    fn v5_generation_survives_paged_report_verification_and_rendering() {
        let mut bytes = versioned_frame(5, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(5, 4, id as u64 + 2, &receipt));
        }
        let mut audit = [0u8; 640];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[632..640].copy_from_slice(&123456789u64.to_le_bytes());
        bytes.extend(versioned_frame(5, 2, 84, &audit));
        bytes.extend(versioned_frame(5, 3, 85, &[0; 48]));
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-v5-pages-")
            .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &[], None, None).unwrap();
        verify_report(&root, &published.manifest, &[]).unwrap();
        let first: Value = serde_json::from_slice(
            &std::fs::read(root.join(DETAIL_DIR).join("page-00001.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(first["events"][0]["actor"]["start_boottime_ns"], 123456789);
        assert_eq!(first["events"][0]["causal_ownership"], "unknown");
        measurements::write_json(&root.join("apparmor-analysis.json"), &json!({"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null},"captured_hook_events":published.total,"audit_events":published.manifest["audit_events"],"complete_event_details":published.manifest})).unwrap();
        let report_dir = root.join("rendered");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn markerless_target_stream_reconciles_lineage_from_raw_evidence() {
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&12u32.to_le_bytes());
        identity[8..16].copy_from_slice(&1u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(13, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(13, 4, u64::from(id) + 2, &receipt));
        }
        let mut fork = [0u8; 56];
        fork[0..4].copy_from_slice(&12u32.to_le_bytes());
        fork[4..8].copy_from_slice(&12u32.to_le_bytes());
        fork[8..12].copy_from_slice(&13u32.to_le_bytes());
        fork[12..16].copy_from_slice(&13u32.to_le_bytes());
        fork[16..24].copy_from_slice(&1u64.to_le_bytes());
        fork[24..32].copy_from_slice(&2u64.to_le_bytes());
        fork[32..40].copy_from_slice(&5u64.to_le_bytes());
        fork[40..48].copy_from_slice(&100u64.to_le_bytes());
        fork[48..56].copy_from_slice(&200u64.to_le_bytes());
        bytes.extend(versioned_frame(13, 5, 84, &fork));
        let mut audit = [0u8; 648];
        audit[4..8].copy_from_slice(&13u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&2u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[632..640].copy_from_slice(&200u64.to_le_bytes());
        audit[640..648].copy_from_slice(&200u64.to_le_bytes());
        bytes.extend(versioned_frame(13, 2, 85, &audit));
        let mut terminal = [0u8; 104];
        terminal[40] = 1;
        bytes.extend(versioned_frame(13, 3, 86, &terminal));
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-legacy-target-")
                .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let mut manifest =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        let mut analysis = receipt_test_analysis(7, &inventory, &manifest);
        analysis["raw_target"] =
            json!({"pid":12,"start_time_ticks":1,"attach":false,"ticks_per_second":100});
        analysis["coverage"]["lineage_root_identity_v1"] = json!({"pid":12,"start_time_ticks":1});
        analysis["coverage"]["shutdown_residuals"] = json!({"inflight":0,"depths":0});
        analysis["coverage"]["correlation_causes"] = json!([0, 0, 0, 0, 0]);
        analysis["hook_counts"] = json!({"common_lsm_audit:apparmor":1});
        analysis["audit_events"] = json!(1);
        analysis["retained_audit_events"] = json!(1);
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{
            "source_evidence":{"clock_domain":clock.domain,"events_observed":1},
            "observations":[{"turn":1,"metric":"apparmor.audit_attempts","start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}],
            "unattributed_events":[],
            "events":[{"id":85,"turn":1,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor",
                "fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", Some(1))}]
        }}});
        let mut documents = std::collections::BTreeMap::new();
        documents.insert("agent-turns".into(), json!(boundaries));
        documents.insert("turn-measurements".into(), document.clone());
        documents.insert("operation-events".into(), json!({"status":"unavailable"}));
        verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
            .unwrap();

        manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        analysis["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_version");
        let mut orphan = analysis.clone();
        orphan["coverage"]["lineage_root_identity_v1"] = json!({"pid":99,"start_time_ticks":1});
        assert!(
            verify_report_with_snapshots(&root, &manifest, &inventory, Some(&orphan), &documents)
                .unwrap_err()
                .contains("root differs from raw target")
        );
        verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
            .unwrap();
        analysis["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("lineage_root_identity_v1");
        verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
            .unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(2);
        documents.insert("turn-measurements".into(), document.clone());
        assert!(
            verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
                .unwrap_err()
                .contains("lineage differs")
        );

        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(1);
        document["collectors"]["apparmor"]
            .as_object_mut()
            .unwrap()
            .remove("unattributed_events");
        documents.insert("turn-measurements".into(), document.clone());
        verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
            .unwrap();

        let mut later = boundaries.clone();
        later.turns[0].end_ns = 11;
        std::fs::remove_dir_all(root.join("apparmor-attributed-event-details")).unwrap();
        let later_manifest =
            attribute_existing(&root, &published.manifest, &later, &clock).unwrap();
        let mut later_manifest = later_manifest;
        later_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        document["turns"] = json!(later.turns);
        document["collectors"]["apparmor"]["events"] = json!([]);
        document["collectors"]["apparmor"]["observations"] = json!([]);
        document["collectors"]["apparmor"]["unattributed_events"] = json!([{
            "id":85,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor",
            "fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", Some(1)),
            "reason":"outside-completed-turn","adjacent_turns":[]
        }]);
        documents.insert("agent-turns".into(), json!(later));
        documents.insert("turn-measurements".into(), document.clone());
        verify_report_with_snapshots(
            &root,
            &later_manifest,
            &inventory,
            Some(&analysis),
            &documents,
        )
        .unwrap();
        document["collectors"]["apparmor"]["unattributed_events"][0]["fields"]["lineage_spawn_turn"] =
            json!(2);
        documents.insert("turn-measurements".into(), document);
        assert!(
            verify_report_with_snapshots(
                &root,
                &later_manifest,
                &inventory,
                Some(&analysis),
                &documents
            )
            .unwrap_err()
            .contains("lineage differs")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn lineage_receipt_reconciles_real_fork_generations_and_preserves_legacy() {
        let mut bytes = versioned_frame(5, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(5, 4, u64::from(id) + 2, &receipt));
        }
        let mut fork = [0u8; 56];
        fork[0..4].copy_from_slice(&12u32.to_le_bytes());
        fork[4..8].copy_from_slice(&12u32.to_le_bytes());
        fork[8..12].copy_from_slice(&13u32.to_le_bytes());
        fork[12..16].copy_from_slice(&13u32.to_le_bytes());
        fork[16..24].copy_from_slice(&1u64.to_le_bytes());
        fork[24..32].copy_from_slice(&2u64.to_le_bytes());
        fork[32..40].copy_from_slice(&5u64.to_le_bytes());
        fork[40..48].copy_from_slice(&100u64.to_le_bytes());
        fork[48..56].copy_from_slice(&200u64.to_le_bytes());
        bytes.extend(versioned_frame(5, 5, 84, &fork));
        let mut audit = [0u8; 640];
        audit[4..8].copy_from_slice(&13u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&2u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[632..640].copy_from_slice(&200u64.to_le_bytes());
        bytes.extend(versioned_frame(5, 2, 85, &audit));
        bytes.extend(versioned_frame(5, 3, 86, &[0; 48]));
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-lineage-").unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let attributed =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{
            "source_evidence":{"clock_domain":clock.domain,"events_observed":1},
            "observations":[{"turn":1,"metric":"apparmor.audit_attempts","start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}],
            "unattributed_events":[],
            "events":[{"id":85,"turn":1,"start_ns":12,"end_ns":13,
                "name":"common_lsm_audit:apparmor",
                "fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", Some(1))}]
        }}});
        let write_document = |document: &Value| {
            std::fs::write(
                root.join("turn-measurements.json"),
                serde_json::to_vec(document).unwrap(),
            )
            .unwrap()
        };
        write_document(&document);
        let mut analysis = json!({"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":{"pid":12,"start_time_ticks":1}}});
        verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis)).unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis)).unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(2);
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis)).is_err()
        );
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(1);
        write_document(&document);
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        let mut missing_receipt = analysis.clone();
        missing_receipt["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_version");
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&missing_receipt))
                .is_err()
        );
        let mut legacy_manifest = attributed.clone();
        legacy_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        assert!(
            verify_report_with_analysis(
                &root,
                &legacy_manifest,
                &inventory,
                Some(&missing_receipt)
            )
            .unwrap_err()
            .contains("unversioned lineage root has no raw target")
        );
        missing_receipt["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("lineage_root_identity_v1");
        verify_report_with_analysis(&root, &legacy_manifest, &inventory, Some(&missing_receipt))
            .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        verify_report_with_analysis(&root, &legacy_manifest, &inventory, Some(&missing_receipt))
            .unwrap();
        for (field, replacement) in [
            ("id", json!(999)),
            ("turn", json!(2)),
            ("start_ns", json!(11)),
            ("name", json!("forged-hook")),
        ] {
            let mut forged = document.clone();
            forged["collectors"]["apparmor"]["events"][0][field] = replacement;
            write_document(&forged);
            assert!(
                verify_report_with_analysis(
                    &root,
                    &legacy_manifest,
                    &inventory,
                    Some(&missing_receipt)
                )
                .is_err(),
                "accepted forged {field}"
            );
        }
        let mut forged = document.clone();
        forged["collectors"]["apparmor"]["events"][0]["fields"]["rule_candidate"] =
            json!("/forged rw,");
        write_document(&forged);
        assert!(
            verify_report_with_analysis(
                &root,
                &legacy_manifest,
                &inventory,
                Some(&missing_receipt)
            )
            .is_err()
        );
        write_document(&document);
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("execution-target.json"),
            br#"{"host_pid":13,"start_time_ticks":1}"#,
        )
        .unwrap();
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("root differs")
        );
        std::fs::write(
            root.join("execution-target.json"),
            br#"{"host_pid":12,"start_time_ticks":1}"#,
        )
        .unwrap();
        verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis)).unwrap();
        for path in ["measurement-target.json", "execution-window.json"] {
            std::fs::write(
                root.join(path),
                br#"{"root":{"pid":12,"start_time_ticks":1}}"#,
            )
            .unwrap();
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis)).unwrap();
            std::fs::write(
                root.join(path),
                br#"{"root":{"pid":12,"start_time_ticks":2}}"#,
            )
            .unwrap();
            assert!(
                verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                    .unwrap_err()
                    .contains("root differs")
            );
            std::fs::remove_file(root.join(path)).unwrap();
        }
        std::fs::write(
            root.join("measurement-target.json"),
            br#"{"root":{"pid":12,"start_time_ticks":1}}"#,
        )
        .unwrap();
        let report_analysis = json!({"collector":"apparmor","status":"attached-symbol-observations",
            "captured_hook_events":1,"audit_events":1,"coverage":analysis["coverage"],
            "complete_event_details":attributed});
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&report_analysis).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        for (name, correct, forged) in [
            (
                "measurement-target",
                json!({"root":{"pid":12,"start_time_ticks":1}}),
                json!({"root":{"pid":13,"start_time_ticks":1}}),
            ),
            (
                "execution-target",
                json!({"host_pid":12,"start_time_ticks":1}),
                json!({"host_pid":13,"start_time_ticks":1}),
            ),
        ] {
            let path = root.join(format!("{name}.json"));
            let documents = crate::compare::test_load_collectors_after_replacement(&root, || {
                std::fs::write(&path, serde_json::to_vec(&forged).unwrap()).unwrap();
            })
            .unwrap();
            assert_eq!(documents[name], correct);
            assert!(
                crate::compare::test_load_collectors_after_replacement(&root, || {
                    std::fs::write(&path, serde_json::to_vec(&correct).unwrap()).unwrap();
                })
                .unwrap_err()
                .to_string()
                .contains("root differs")
            );
        }
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("execution-window.json"),
            br#"{"root":{"pid":13,"start_time_ticks":1}}"#,
        )
        .unwrap();
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("root differs")
        );
        std::fs::remove_file(root.join("measurement-target.json")).unwrap();
        std::fs::remove_file(root.join("execution-window.json")).unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(2);
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("lineage differs")
        );
        // Historical captures had no root receipt and keep their original, unverified hint.
        verify_report(&root, &attributed, &inventory).unwrap();
        std::fs::remove_file(root.join("execution-target.json")).unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(1);
        write_document(&document);
        analysis["coverage"]["lineage_root_identity_v1"]["start_time_ticks"] = json!(2);
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("lineage differs")
        );
        for invalid in [
            json!("invalid"),
            json!({"pid":0,"start_time_ticks":1}),
            json!({"pid":12,"start_time_ticks":0}),
            json!({"pid":12}),
            json!({"pid":12,"start_time_ticks":1,"extra":true}),
        ] {
            analysis["coverage"]["lineage_root_identity_v1"] = invalid;
            assert!(
                verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                    .is_err()
            );
        }
        analysis["coverage"] = json!({"lineage_receipt_version":1});
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("receipt missing")
        );

        analysis["coverage"] = json!({"lineage_receipt_version":1,"lineage_root_identity_v1":{"pid":12,"start_time_ticks":1}});
        let mut later = boundaries.clone();
        later.turns[0].end_ns = 11;
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&later).unwrap(),
        )
        .unwrap();
        std::fs::remove_dir_all(root.join("apparmor-attributed-event-details")).unwrap();
        let later_manifest =
            attribute_existing(&root, &published.manifest, &later, &clock).unwrap();
        let retained = json!({"id":85,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor",
            "fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", Some(1)),
            "reason":"outside-completed-turn","adjacent_turns":[]});
        document["collectors"]["apparmor"]["events"] = json!([]);
        document["collectors"]["apparmor"]["unattributed_events"] = json!([retained.clone()]);
        document["collectors"]["apparmor"]["observations"] = json!([]);
        document["turns"] = json!(later.turns);
        write_document(&document);
        verify_report_with_analysis(&root, &later_manifest, &inventory, Some(&analysis)).unwrap();
        let mut legacy_retained_manifest = later_manifest.clone();
        legacy_retained_manifest
            .as_object_mut()
            .unwrap()
            .remove("lineage_receipt_required");
        let legacy_retained_analysis = json!({"coverage":{}});
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        verify_report_with_analysis(
            &root,
            &legacy_retained_manifest,
            &inventory,
            Some(&legacy_retained_analysis),
        )
        .unwrap();
        let mut forged_retained = document.clone();
        forged_retained["collectors"]["apparmor"]["unattributed_events"][0]["fields"]["object"] =
            json!("/forged");
        write_document(&forged_retained);
        assert!(
            verify_report_with_analysis(
                &root,
                &legacy_retained_manifest,
                &inventory,
                Some(&legacy_retained_analysis)
            )
            .is_err()
        );
        write_document(&document);
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        document["collectors"]["apparmor"]["unattributed_events"][0]["fields"]["lineage_spawn_turn"] =
            json!(2);
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &later_manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("lineage differs")
        );
        document["collectors"]["apparmor"]["unattributed_events"][0]["fields"]["lineage_spawn_turn"] =
            json!(1);
        document["collectors"]["apparmor"]["unattributed_events"][0]["reason"] =
            json!("crosses-turn-boundary");
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &later_manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("partition details")
        );
        document["collectors"]["apparmor"]["unattributed_events"] = json!([]);
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &later_manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("missing from turn sample")
        );
        // A missing qualified collector clock publishes empty partitions even
        // when the adapter supplied completed boundaries.
        verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
            .unwrap();
        document["collectors"]["apparmor"]["unattributed_events"] = json!([retained]);
        write_document(&document);
        assert!(
            verify_report_with_analysis(&root, &published.manifest, &inventory, Some(&analysis))
                .unwrap_err()
                .contains("source clock unavailable")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn terminal_ring_poll_is_reconciled_with_retained_capture() {
        let mut bytes = versioned_frame(7, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(7, 4, id as u64 + 2, &receipt));
        }
        let mut terminal = [0u8; 48];
        terminal[40] = 1;
        bytes.extend(versioned_frame(7, 3, 84, &terminal));
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-ring-poll-")
            .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &[], None, None).unwrap();
        for (analysis, expected) in [
            (
                json!({"candidate_rules":[],"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null,"terminal_ring_poll_zero":true}}),
                true,
            ),
            (
                json!({"candidate_rules":[],"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null,"terminal_ring_poll_zero":false}}),
                false,
            ),
            (
                json!({"candidate_rules":[],"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null}}),
                false,
            ),
        ] {
            assert_eq!(
                verify_report_with_analysis(&root, &published.manifest, &[], Some(&analysis))
                    .is_ok(),
                expected
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn turn_partition_retains_edges_and_gaps_without_claiming_ownership() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]
        })).unwrap();
        let inventory = ["file_open".into()];
        let index = AttributionIndex::new(&boundaries, &clock).unwrap();
        let classify =
            |start, end| detail_event(&event(start, end), &inventory, Some(&index)).unwrap();
        assert_eq!(classify(110, 120)["turn"], 1);
        assert_eq!(classify(195, 205)["attribution"], "crosses-turn-boundary");
        assert_eq!(classify(195, 220)["adjacent_turns"], json!([1, 2]));
        assert_eq!(classify(200, 210)["attribution"], "outside-completed-turn");
        assert!(detail_event(&event(110, 110), &inventory, Some(&index)).is_err());
        assert_eq!(classify(110, 120)["causal_ownership"], "unknown");
    }

    #[test]
    fn indexed_attribution_matches_linear_reference_at_all_edges() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":3,"total_turns":3,
            "turns":[{"index":1,"start_ns":10,"end_ns":20},{"index":2,"start_ns":20,"end_ns":30},{"index":3,"start_ns":40,"end_ns":50}]
        })).unwrap();
        let index = AttributionIndex::new(&boundaries, &clock).unwrap();
        for start in 1..55 {
            for end in start + 1..56 {
                let (turn, reason, adjacent, normalized) =
                    classify_interval(start, end, Some(&index)).unwrap();
                let expected = boundaries
                    .attribution_turns()
                    .into_iter()
                    .filter(|turn| start < turn.end_ns && end > turn.start_ns)
                    .map(|turn| turn.index)
                    .collect::<Vec<_>>();
                assert_eq!(turn, boundaries.interval_turn(&clock.domain, start, end));
                assert_eq!(adjacent, expected);
                assert_eq!(normalized, Some((start, end)));
                assert_eq!(
                    reason,
                    if turn.is_some() {
                        "whole-interval-time-window"
                    } else if adjacent.is_empty() {
                        "outside-completed-turn"
                    } else {
                        "crosses-turn-boundary"
                    }
                );
            }
        }
    }

    #[test]
    fn expanded_envelope_does_not_assign_outside_logical_turn_events() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200}],
            "edge_attribution_envelope":{"source":"pi-extension-active-phase-v1","start_ns":90,"end_ns":210}
        })).unwrap();
        let index = AttributionIndex::new(&boundaries, &clock).unwrap();
        assert_eq!(
            classify_interval(91, 95, Some(&index)).unwrap().1,
            "outside-completed-turn"
        );
        assert_eq!(
            classify_interval(205, 209, Some(&index)).unwrap().1,
            "outside-completed-turn"
        );
        assert_eq!(
            classify_interval(95, 105, Some(&index)).unwrap().1,
            "crosses-turn-boundary"
        );
        assert_eq!(
            classify_interval(100, 200, Some(&index)).unwrap().0,
            Some(1)
        );
    }

    #[test]
    fn invalid_or_truncated_stream_never_produces_a_complete_manifest() {
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-detail-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        assert!(publish(&root, &b"bad"[..], &[], None, None).is_err());
        assert!(root.join(DETAIL_DIR).is_dir());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn attribution_rejects_fifo_and_oversized_input_without_blocking() {
        use std::{os::unix::fs::symlink, process::Command};
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        for kind in ["fifo", "oversized", "symlink"] {
            let root = std::env::temp_dir().join(format!(
                "asb-apparmor-bad-page-{}",
                crate::tools::runtime::unique_id()
            ));
            let details = root.join(DETAIL_DIR);
            std::fs::create_dir_all(&details).unwrap();
            let page = details.join("page-00001.json");
            match kind {
                "fifo" => assert!(
                    Command::new("mkfifo")
                        .arg(&page)
                        .status()
                        .unwrap()
                        .success()
                ),
                "oversized" => std::fs::write(&page, vec![b' '; MAX_PAGE_BYTES + 1]).unwrap(),
                _ => symlink("missing", &page).unwrap(),
            }
            let manifest =
                json!({"events":1,"pages":[{"file":"page-00001.json","count":1,"sha256":"00"}]});
            let started = std::time::Instant::now();
            assert!(attribute_existing(&root, &manifest, &boundaries, &clock).is_err());
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn limits_fail_explicitly_without_a_partial_complete_receipt() {
        assert_eq!(
            check_page_limits(MAX_PAGES - 1, MAX_DETAIL_BYTES - 1, 1).unwrap(),
            MAX_DETAIL_BYTES
        );
        assert!(
            check_page_limits(MAX_PAGES, 0, 1)
                .unwrap_err()
                .contains("page capture-derived bound")
        );
        assert!(
            check_page_limits(0, MAX_DETAIL_BYTES, 1)
                .unwrap_err()
                .contains("capture-derived bound")
        );
        assert!(
            check_page_limits(0, usize::MAX, 1)
                .unwrap_err()
                .contains("overflow")
        );
        assert!(
            check_page_limits(0, 0, MAX_PAGE_BYTES + 1)
                .unwrap_err()
                .contains("page bound")
        );
    }

    #[test]
    fn limits_allow_json_expansion_of_the_entire_bounded_wire_capture() {
        let previous_limit = 256 * 1024 * 1024;
        assert_eq!(
            check_page_limits(1120, previous_limit, 1).unwrap(),
            previous_limit + 1
        );
        let maximum_events = protocol::MAX_BYTES / 112;
        assert!(MAX_PAGES as u64 * PAGE_EVENTS as u64 >= maximum_events);
        assert_eq!(MAX_DETAIL_BYTES, MAX_PAGES.saturating_mul(MAX_PAGE_BYTES));
        assert!(check_page_limits(4096, 0, 1).is_ok());
    }

    #[test]
    fn complete_pages_reconcile_more_audit_events_than_the_inline_sample() {
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        let mut audit = [0u8; 632];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[80..84].copy_from_slice(b"open");
        audit[42..44].copy_from_slice(&32u16.to_le_bytes());
        audit[112..120].copy_from_slice(b"/partial");
        let count = 4_096 + 5;
        for index in 0..count {
            bytes.extend(frame(2, 84 + index as u64, &audit));
        }
        bytes.extend(frame(3, 84 + count as u64, &[0; 48]));
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-audit-pages-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        assert_eq!(stream.events.len(), 4_096);
        let published = publish(&root, &bytes[..], &["audit".into()], None, None).unwrap();
        assert_eq!(published.manifest["audit_events"], count);
        assert_eq!(
            published.manifest["audit_attribution"]["clock_unavailable"],
            count
        );
        assert!(published.manifest["pages"].as_array().unwrap().len() > 8);
        verify_report(&root, &published.manifest, &["audit".into()]).unwrap();
        let first: Value = serde_json::from_slice(
            &std::fs::read(root.join(DETAIL_DIR).join("page-00001.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(first["events"][0]["audit_object"], Value::Null);
        assert_eq!(
            first["events"][0]["audit_object_detail"]["prefix"],
            "/partial"
        );
        assert_eq!(
            first["events"][0]["audit_object_detail"]["status"],
            "read_error_or_full_buffer"
        );
        assert_eq!(first["events"][0]["rule_candidate"], Value::Null);
        measurements::write_json(
            &root.join("apparmor-analysis.json"),
            &json!({"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null},"captured_hook_events":published.total,"audit_events":published.manifest["audit_events"],"complete_event_details":published.manifest}),
        )
        .unwrap();
        let report_dir = root.join("rendered");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        let mut forged = published.manifest.clone();
        forged["audit_events"] = json!(count - 1);
        assert!(
            verify_report(&root, &forged, &["audit".into()])
                .unwrap_err()
                .contains("audit page partition")
        );
        let mut incomplete = published.manifest.clone();
        incomplete
            .as_object_mut()
            .unwrap()
            .remove("audit_attribution");
        assert!(
            verify_report(&root, &incomplete, &["audit".into()])
                .unwrap_err()
                .contains("incomplete")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_turn_samples_verify_without_audit_detail_fields() {
        use sha2::{Digest, Sha256};

        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, u64::from(id) + 2, &receipt));
        }
        for (sequence, start) in [(84, 12u64), (85, 22)] {
            let mut audit = [0u8; 632];
            audit[4..8].copy_from_slice(&12u32.to_le_bytes());
            audit[8..12].copy_from_slice(&13u32.to_le_bytes());
            audit[16..24].copy_from_slice(&3u64.to_le_bytes());
            audit[24..32].copy_from_slice(&start.to_le_bytes());
            audit[32..40].copy_from_slice(&(start + 1).to_le_bytes());
            audit[40..42].copy_from_slice(&1u16.to_le_bytes());
            audit[80..84].copy_from_slice(b"open");
            audit[112..120].copy_from_slice(b"/tmp/old");
            bytes.extend(frame(2, sequence, &audit));
        }
        bytes.extend(frame(3, 86, &[0; 48]));
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "apparmor-legacy-turn-fields-",
        )
        .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let mut manifest =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        let modern = manifest.clone();
        let page_path = root
            .join(manifest["directory"].as_str().unwrap())
            .join("page-00001.json");
        let modern_page = std::fs::read(&page_path).unwrap();
        let mut page: Value = serde_json::from_slice(&modern_page).unwrap();
        for event in page["events"].as_array_mut().unwrap() {
            let fields = event.as_object_mut().unwrap();
            fields.remove("audit_operation_detail");
            fields.remove("audit_object_detail");
        }
        let encoded = crate::evidence::json_bytes(&page).unwrap();
        std::fs::write(&page_path, &encoded).unwrap();
        manifest["pages"][0]["sha256"] = json!(format!("{:x}", Sha256::digest(&encoded)));
        manifest["detail_bytes"] = json!(encoded.len());
        let fields = manifest.as_object_mut().unwrap();
        fields.remove("audit_field_detail_version");
        fields.remove("lineage_receipt_required");

        let legacy_fields = |event: &protocol::Event| {
            let mut fields = super::super::event_fields(event, "common_lsm_audit:apparmor", None);
            fields.remove("operation_detail");
            fields.remove("object_detail");
            fields.insert(
                "lineage_note".into(),
                json!(super::super::LEGACY_LINEAGE_NOTE),
            );
            fields
        };
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,
        "collectors":{"apparmor":{
            "status":"partial","source_evidence":{"clock_domain":clock.domain},
            "observations":[{"turn":1,"metric":"apparmor.audit_attempts","start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}],
            "events":[{"id":84,"turn":1,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor","fields":legacy_fields(&stream.events[0])}],
            "unattributed_events":[{"id":85,"start_ns":22,"end_ns":23,"name":"common_lsm_audit:apparmor","fields":legacy_fields(&stream.events[1]),"reason":"outside-completed-turn","adjacent_turns":[]}]
        }}});
        let mut documents = std::collections::BTreeMap::new();
        documents.insert("agent-turns".into(), json!(boundaries));
        documents.insert("operation-events".into(), json!({"status":"unavailable"}));
        documents.insert("turn-measurements".into(), document.clone());
        let analysis = json!({"coverage":{}});
        verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
            .unwrap();

        for partition in ["events", "unattributed_events"] {
            document["collectors"]["apparmor"][partition][0]["fields"]["object"] = json!("/forged");
            documents.insert("turn-measurements".into(), document.clone());
            assert!(
                verify_report_with_snapshots(
                    &root,
                    &manifest,
                    &inventory,
                    Some(&analysis),
                    &documents
                )
                .unwrap_err()
                .contains("source fields differ")
            );
            document["collectors"]["apparmor"][partition][0]["fields"]["object"] =
                json!("/tmp/old");
        }
        document["collectors"]["apparmor"]["events"][0]["fields"]["operation_detail"] =
            json!({"prefix":"forged","status":"complete"});
        documents.insert("turn-measurements".into(), document.clone());
        assert!(
            verify_report_with_snapshots(&root, &manifest, &inventory, Some(&analysis), &documents)
                .unwrap_err()
                .contains("source fields differ")
        );
        document["collectors"]["apparmor"]["events"][0]["fields"]
            .as_object_mut()
            .unwrap()
            .remove("operation_detail");
        documents.insert("turn-measurements".into(), document);
        std::fs::write(&page_path, modern_page).unwrap();
        assert!(
            verify_report_with_snapshots(&root, &modern, &inventory, Some(&analysis), &documents)
                .unwrap_err()
                .contains("source fields differ")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_pages_verify_without_new_fields_but_unknown_versions_fail() {
        use sha2::{Digest, Sha256};
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        let mut audit = [0u8; 632];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[42..44].copy_from_slice(&32u16.to_le_bytes());
        audit[80..84].copy_from_slice(b"open");
        audit[112..120].copy_from_slice(b"/partial");
        bytes.extend(frame(2, 84, &audit));
        bytes.extend(frame(3, 85, &[0; 48]));
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-legacy-audit-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &[], None, None).unwrap();
        let path = root.join(DETAIL_DIR).join("page-00001.json");
        let mut page: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let event = page["events"][0].as_object_mut().unwrap();
        event.remove("audit_operation_detail");
        event.remove("audit_object_detail");
        let encoded = crate::evidence::json_bytes(&page).unwrap();
        std::fs::write(&path, &encoded).unwrap();
        let mut legacy = published.manifest;
        legacy
            .as_object_mut()
            .unwrap()
            .remove("audit_field_detail_version");
        legacy["pages"][0]["sha256"] = json!(format!("{:x}", Sha256::digest(&encoded)));
        verify_report(&root, &legacy, &[]).unwrap();
        legacy["audit_field_detail_version"] = json!(1);
        assert!(
            verify_report(&root, &legacy, &[])
                .unwrap_err()
                .contains("does not match raw")
        );
        legacy["audit_field_detail_version"] = json!(2);
        assert!(
            verify_report(&root, &legacy, &[])
                .unwrap_err()
                .contains("unsupported")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn observed_source_is_a_retained_audit_not_a_regular_hook() {
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        let mut hook = [0u8; 80];
        hook[0..2].copy_from_slice(&1u16.to_le_bytes());
        hook[4..8].copy_from_slice(&12u32.to_le_bytes());
        hook[8..12].copy_from_slice(&12u32.to_le_bytes());
        hook[16..24].copy_from_slice(&1u64.to_le_bytes());
        hook[24..32].copy_from_slice(&10u64.to_le_bytes());
        hook[32..40].copy_from_slice(&11u64.to_le_bytes());
        bytes.extend(frame(2, 84, &hook));
        let mut audit = [0u8; 632];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&12u32.to_le_bytes());
        audit[16..24].copy_from_slice(&1u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        bytes.extend(frame(2, 85, &audit));
        bytes.extend(frame(3, 86, &[0; 48]));
        let stream = protocol::decode_reader(&bytes[..]).unwrap();
        assert_eq!(stream.events.len(), 1);
        assert_eq!(stream.events[0].sequence, 85);
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-apparmor-source-")
                .unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(&root, &bytes[..], &inventory, None, None).unwrap();
        let attributed =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        std::fs::write(
            root.join("execution-window.json"),
            serde_json::to_vec(&json!({"phase_clock_begin":witness,"phase_clock_end":witness}))
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        let mut document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{"source_evidence":{"clock_domain":clock.domain,"events_observed":1},"observations":[],"events":[{"id":85,"turn":1,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor","fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", None)}]}}});
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        document["collectors"]["apparmor"]["events"] = json!([]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(!verify_report(&root, &published.manifest, &inventory).unwrap());
        document["collectors"]["apparmor"]["events"] = json!([{"id":85,"turn":1,"start_ns":12,"end_ns":13,"name":"common_lsm_audit:apparmor","fields":super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", None)}]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        // A nonempty source sample cannot be silently treated as reconciled
        // when all retained raw events have no usable turn clock.
        assert!(
            verify_report(&root, &published.manifest, &inventory)
                .unwrap_err()
                .contains("source clock unavailable")
        );
        document["collectors"]["apparmor"]["observations"] = json!([
            {"turn":1,"metric":"apparmor.audit_attempts","start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"},
            {"turn":1,"metric":format!("apparmor.hook.{}", inventory[0]),"start_ns":1,"end_ns":20,"value":1.0,"unit":"count","semantics":"delta"}
        ]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        verify_report(&root, &attributed, &inventory).unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_note"] =
            json!(super::super::LEGACY_LINEAGE_NOTE);
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] = json!(1);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        verify_report(&root, &attributed, &inventory).unwrap();
        document["collectors"]["apparmor"]["unattributed_events"] = json!([]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let lineage_analysis =
            json!({"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null}});
        assert!(
            verify_report_with_analysis(&root, &attributed, &inventory, Some(&lineage_analysis))
                .unwrap_err()
                .contains("lineage differs")
        );
        document["collectors"]["apparmor"]["events"][0]["fields"]["lineage_spawn_turn"] =
            Value::Null;
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        verify_report_with_analysis(&root, &attributed, &inventory, Some(&lineage_analysis))
            .unwrap();
        document["collectors"]["apparmor"]["events"][0]["fields"]["operation"] = json!("tampered");
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(verify_report(&root, &attributed, &inventory).is_err());
        document["collectors"]["apparmor"]["events"][0]["fields"] = json!(
            super::super::event_fields(&stream.events[0], "common_lsm_audit:apparmor", None)
        );
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let operation = json!({"id":"observed-1","turn":1,"kind":"other","evidence":"observed","source":{"collector":"apparmor","event_id":85}});
        let mut operations = json!({"observed_source_version":1,"observed_collector_order":["apparmor"],"observed_operations":[operation]});
        std::fs::write(
            root.join("operation-events.json"),
            serde_json::to_vec(&operations).unwrap(),
        )
        .unwrap();
        let mut analysis = json!({"coverage":{"lineage_receipt_version":1,"lineage_root_identity_v1":null},"status":"attached-symbol-observations","captured_hook_events":published.total,"audit_events":attributed["audit_events"],"complete_event_details":attributed});
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        crate::compare::test_validate_collector_sources(&root).unwrap();
        std::fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        std::fs::create_dir_all(&measurements).unwrap();
        std::fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "apparmor.stdout",
            "agent-turns.json",
            "turn-measurements.json",
            "operation-events.json",
            "apparmor-analysis.json",
        ] {
            std::fs::copy(root.join(name), measurements.join(name)).unwrap();
        }
        std::fs::write(
            measurements.join("apparmor-analysis.json"),
            serde_json::to_vec(&json!({"status":"attached-symbol-observations","captured_hook_events":published.total,"audit_events":published.manifest["audit_events"],"complete_event_details":published.manifest})).unwrap(),
        ).unwrap();
        let mut unqualified_document = document.clone();
        unqualified_document["collectors"]["apparmor"]["observations"] = json!([]);
        std::fs::write(
            measurements.join("turn-measurements.json"),
            serde_json::to_vec(&unqualified_document).unwrap(),
        )
        .unwrap();
        std::fs::create_dir(measurements.join("apparmor-event-details")).unwrap();
        std::fs::copy(
            root.join("apparmor-event-details/page-00001.json"),
            measurements.join("apparmor-event-details/page-00001.json"),
        )
        .unwrap();
        let error = crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new())
            .unwrap_err();
        assert!(error.to_string().contains("source clock unavailable"));
        std::fs::copy(
            root.join("turn-measurements.json"),
            measurements.join("turn-measurements.json"),
        )
        .unwrap();
        std::fs::copy(
            root.join("apparmor-analysis.json"),
            measurements.join("apparmor-analysis.json"),
        )
        .unwrap();
        std::fs::create_dir(measurements.join("apparmor-attributed-event-details")).unwrap();
        std::fs::copy(
            root.join("apparmor-attributed-event-details/page-00001.json"),
            measurements.join("apparmor-attributed-event-details/page-00001.json"),
        )
        .unwrap();
        std::fs::write(
            measurements.join("execution-window.json"),
            br#"{"phase_clock_begin":null,"phase_clock_end":null}"#,
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let report = root.join("results/sweep-comparison");
        let html = std::fs::read_to_string(report.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains("All 2 retained records remain unassigned"));
        let page = std::fs::read_to_string(report.join("apparmor-details-0-0.html")).unwrap();
        assert!(page.contains("data-unassigned=\"true\""));
        assert!(page.contains("data-phase-unassigned=\"true\""));
        assert!(page.contains("data-allocated-unassigned=\"true\""));
        assert!(!page.contains("data-turns=\"1\""));
        assert!(!page.contains("data-phase-turns=\"1\""));
        assert!(!page.contains("data-allocated-turns=\"1\""));
        let context: Value = serde_json::from_slice(
            &std::fs::read(report.join("apparmor-details-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(context["context_available"], false);
        assert_eq!(context["events"], 2);
        assert_eq!(context["raw_turns"], json!({}));
        assert_eq!(context["allocated_turns"], json!({}));
        std::fs::remove_file(measurements.join("agent-turns.json")).unwrap();
        std::fs::write(
            measurements.join("turn-measurements.json"),
            serde_json::to_vec(&unqualified_document).unwrap(),
        )
        .unwrap();
        let error = crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new())
            .unwrap_err();
        assert!(error.to_string().contains("source clock unavailable"));
        let mut no_source_document = document.clone();
        no_source_document["collectors"]["apparmor"]["events"] = json!([]);
        no_source_document["collectors"]["apparmor"]["source_evidence"]["events_observed"] =
            json!(0);
        no_source_document["collectors"]["apparmor"]["observations"] = json!([]);
        std::fs::write(
            measurements.join("turn-measurements.json"),
            serde_json::to_vec(&no_source_document).unwrap(),
        )
        .unwrap();
        let mut no_source_operations = operations.clone();
        no_source_operations["observed_operations"] = json!([]);
        std::fs::write(
            measurements.join("operation-events.json"),
            serde_json::to_vec(&no_source_operations).unwrap(),
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let absent_page =
            std::fs::read_to_string(report.join("apparmor-details-0-0.html")).unwrap();
        assert!(absent_page.contains("data-unassigned=\"true\""));
        assert!(!absent_page.contains("data-turns=\"1\""));
        let original = document["collectors"]["apparmor"]["events"][0].clone();
        document["collectors"]["apparmor"]["events"] = json!([]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(
            verify_report(&root, &attributed, &inventory)
                .unwrap_err()
                .contains("missing from turn sample")
        );
        operations["observed_operations"] = json!([]);
        std::fs::write(
            root.join("operation-events.json"),
            serde_json::to_vec(&operations).unwrap(),
        )
        .unwrap();
        assert!(crate::compare::test_validate_collector_sources(&root).is_err());
        analysis
            .as_object_mut()
            .unwrap()
            .remove("complete_event_details");
        std::fs::write(
            root.join("apparmor-analysis.json"),
            serde_json::to_vec(&analysis).unwrap(),
        )
        .unwrap();
        assert!(
            crate::compare::test_validate_collector_sources(&root)
                .unwrap_err()
                .to_string()
                .contains("retained source count differs")
        );
        std::fs::write(
            root.join("operation-events.json"),
            br#"{"observed_source_version":1}"#,
        )
        .unwrap();
        document["collectors"]["apparmor"]["events"] = json!([original]);
        document["collectors"]["apparmor"]["events"][0]["fields"]["rule_candidate"] =
            json!({"forged":true});
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(
            verify_report(&root, &attributed, &inventory)
                .unwrap_err()
                .contains("fields differ")
        );
        document["collectors"]["apparmor"]["events"][0] = original;
        document["collectors"]["apparmor"]["events"][0] =
            json!({"id":84,"turn":1,"start_ns":10,"end_ns":11,"name":"file_open"});
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(verify_report(&root, &attributed, &inventory).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pages_cover_every_event_across_page_boundaries() {
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        let mut event = [0u8; 80];
        event[0..2].copy_from_slice(&1u16.to_le_bytes());
        event[4..8].copy_from_slice(&12u32.to_le_bytes());
        event[8..12].copy_from_slice(&12u32.to_le_bytes());
        event[16..24].copy_from_slice(&1u64.to_le_bytes());
        event[24..32].copy_from_slice(&10u64.to_le_bytes());
        event[32..40].copy_from_slice(&11u64.to_le_bytes());
        for index in 0..PAGE_EVENTS + 1 {
            bytes.extend(frame(2, 84 + index as u64, &event));
        }
        bytes.extend(frame(3, 85 + PAGE_EVENTS as u64, &[0; 48]));
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-pages-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("apparmor.stdout"), &bytes).unwrap();
        let published = publish(&root, &bytes[..], &["file_open".into()], None, None).unwrap();
        verify_report(&root, &published.manifest, &["file_open".into()]).unwrap();
        assert_eq!(published.total, (PAGE_EVENTS + 1) as u64);
        assert_eq!(published.manifest["pages"][0]["count"], PAGE_EVENTS);
        assert_eq!(published.manifest["pages"][1]["count"], 1);
        let last: Value = serde_json::from_slice(
            &std::fs::read(root.join(DETAIL_DIR).join("page-00002.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(last["events"][0]["id"], 84 + PAGE_EVENTS as u64);
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":1,"end_ns":20}]
        }))
        .unwrap();
        let attributed =
            attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        let turn_document = json!({"turns":boundaries.turns,"clock_domain":clock.domain,"collectors":{"apparmor":{"source_evidence":{"clock_domain":clock.domain},"observations":[{"turn":1,"metric":"apparmor.hook.file_open","start_ns":1,"end_ns":20,"value":(PAGE_EVENTS + 1) as f64,"unit":"count","semantics":"delta"}]}}});
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&turn_document).unwrap(),
        )
        .unwrap();
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        std::fs::write(
            root.join("execution-window.json"),
            serde_json::to_vec(&json!({"phase_clock_begin":witness,"phase_clock_end":witness}))
                .unwrap(),
        )
        .unwrap();
        verify_report(&root, &attributed, &["file_open".into()]).unwrap();
        // A forged summary must not be trusted even when its total remains
        // unchanged and every individual event still matches the capture.
        let mut forged_partition = attributed.clone();
        forged_partition["attribution"]["inside"] = json!(PAGE_EVENTS);
        forged_partition["attribution"]["outside"] = json!(1);
        assert!(
            verify_report(&root, &forged_partition, &["file_open".into()])
                .unwrap_err()
                .contains("turn partition")
        );
        let mut missing_partition = attributed.clone();
        missing_partition["attribution"]
            .as_object_mut()
            .unwrap()
            .remove("crossing");
        assert!(
            verify_report(&root, &missing_partition, &["file_open".into()])
                .unwrap_err()
                .contains("turn partition")
        );
        let mut changed_offset = boundaries.clone();
        changed_offset.kernel_monotonic_offset_seconds = Some(1);
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&changed_offset).unwrap(),
        )
        .unwrap();
        assert!(
            verify_report(&root, &attributed, &["file_open".into()])
                .unwrap_err()
                .contains("independent execution clock witnesses")
        );
        std::fs::write(
            root.join("agent-turns.json"),
            serde_json::to_vec(&boundaries).unwrap(),
        )
        .unwrap();
        assert_eq!(attributed["attribution"]["inside"], PAGE_EVENTS + 1);
        assert_eq!(attributed["attribution"]["clock_unavailable"], 0);
        let last: Value = serde_json::from_slice(
            &std::fs::read(
                root.join("apparmor-attributed-event-details")
                    .join("page-00002.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(last["events"][0]["turn"], 1);
        let mut wrong_clock = turn_document.clone();
        wrong_clock["clock_domain"] = json!("wrong");
        wrong_clock["collectors"]["apparmor"]["source_evidence"]["clock_domain"] = json!("wrong");
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&wrong_clock).unwrap(),
        )
        .unwrap();
        assert!(
            verify_report(&root, &attributed, &["file_open".into()])
                .unwrap_err()
                .contains("clock domains")
        );
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&turn_document).unwrap(),
        )
        .unwrap();
        let page_path = root.join("apparmor-attributed-event-details/page-00002.json");
        let mut altered = last;
        altered["events"][0]["turn"] = json!(9999);
        let encoded = crate::evidence::json_bytes(&altered).unwrap();
        std::fs::write(&page_path, &encoded).unwrap();
        use sha2::{Digest, Sha256};
        let mut forged = attributed.clone();
        forged["pages"][1]["sha256"] = json!(format!("{:x}", Sha256::digest(&encoded)));
        assert!(
            verify_report(&root, &forged, &["file_open".into()])
                .unwrap_err()
                .contains("raw capture and raw turn windows")
        );
        let mut unqualified_turn_document = turn_document.clone();
        unqualified_turn_document["collectors"]["apparmor"]["observations"] = json!([]);
        std::fs::write(
            root.join("turn-measurements.json"),
            serde_json::to_vec(&unqualified_turn_document).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(root.join("apparmor.stdout")).unwrap();
        assert!(
            verify_report(&root, &published.manifest, &["file_open".into()])
                .unwrap_err()
                .contains("raw capture")
        );
        assert!(attribute_existing(&root, &published.manifest, &boundaries, &clock).is_err());
        assert!(publish(&root, &bytes[..], &["file_open".into()], None, None).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn opt_in_real_capture_retains_every_event() {
        let Some(path) = std::env::var_os("ASB_TEST_APPARMOR_CAPTURE") else {
            return;
        };
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-real-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        let published = publish(
            &root,
            std::fs::File::open(path).unwrap(),
            &super::super::hooks().unwrap(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            published.total,
            published.manifest["events"].as_u64().unwrap()
        );
        assert_eq!(
            published.total,
            published.manifest["attribution"]["clock_unavailable"]
                .as_u64()
                .unwrap()
        );
        assert!(published.manifest["pages"].as_array().unwrap().len() > 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn opt_in_large_capture_validates_every_attributed_page() {
        let Some(directory) = std::env::var_os("ASB_TEST_APPARMOR_LARGE_CAPTURE_DIR") else {
            return;
        };
        let source = std::path::PathBuf::from(directory);
        let boundaries: turns::Boundaries =
            serde_json::from_slice(&std::fs::read(source.join("agent-turns.json")).unwrap())
                .unwrap();
        let clock = turns::KernelMonotonicClock::from_recorded_domain(
            boundaries.clock_domain.clone(),
            boundaries.kernel_monotonic_offset_seconds.unwrap(),
            boundaries.kernel_monotonic_offset_nanos.unwrap(),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-large-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        let inventory = super::super::hooks().unwrap();
        let published = publish(
            &root,
            std::fs::File::open(source.join("apparmor.stdout")).unwrap(),
            &inventory,
            None,
            None,
        )
        .unwrap();
        assert!(published.manifest["detail_bytes"].as_u64().unwrap() > 256 * 1024 * 1024);
        let manifest = attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        for name in [
            "apparmor.stdout",
            "agent-turns.json",
            "turn-measurements.json",
            "execution-window.json",
        ] {
            std::fs::copy(source.join(name), root.join(name)).unwrap();
        }
        verify_report(&root, &manifest, &inventory).unwrap();
        measurements::write_json(
            &root.join("apparmor-analysis.json"),
            &json!({"captured_hook_events":published.total,"audit_events":manifest["audit_events"],"complete_event_details":manifest}),
        )
        .unwrap();
        let report_dir = root.join("rendered");
        std::fs::create_dir(&report_dir).unwrap();
        assert!(crate::compare::test_render_apparmor_details(&root, &report_dir).unwrap());
        let mut html_bytes = 0u64;
        let mut html_files = 0usize;
        for entry in std::fs::read_dir(&report_dir).unwrap() {
            let entry = entry.unwrap();
            html_bytes += entry.metadata().unwrap().len();
            html_files += 1;
        }
        assert_eq!(html_files, manifest["pages"].as_array().unwrap().len() + 1);
        eprintln!(
            "validated {} events across {} pages, {} detail bytes; attribution {}; rendered {} HTML files, {} bytes",
            published.total,
            manifest["pages"].as_array().unwrap().len(),
            manifest["detail_bytes"],
            manifest["attribution"],
            html_files,
            html_bytes,
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn opt_in_real_capture_uses_recorded_logical_boundaries() {
        let (Some(path), Some(boundary_path), Some(boot)) = (
            std::env::var_os("ASB_TEST_APPARMOR_CAPTURE"),
            std::env::var_os("ASB_TEST_APPARMOR_BOUNDARIES"),
            std::env::var_os("ASB_TEST_APPARMOR_BOOT_ID"),
        ) else {
            return;
        };
        let boundaries: turns::Boundaries =
            serde_json::from_slice(&std::fs::read(&boundary_path).unwrap()).unwrap();
        let clock = turns::KernelMonotonicClock::new(
            &boot.to_string_lossy(),
            boundaries.kernel_monotonic_offset_seconds.unwrap(),
            boundaries.kernel_monotonic_offset_nanos.unwrap(),
        )
        .unwrap();
        assert_eq!(boundaries.clock_domain, clock.domain);
        let root = std::env::temp_dir().join(format!(
            "asb-apparmor-qualified-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        let published = publish(
            &root,
            std::fs::File::open(&path).unwrap(),
            &super::super::hooks().unwrap(),
            None,
            None,
        )
        .unwrap();
        let manifest = attribute_existing(&root, &published.manifest, &boundaries, &clock).unwrap();
        std::fs::copy(&path, root.join("apparmor.stdout")).unwrap();
        std::fs::copy(&boundary_path, root.join("agent-turns.json")).unwrap();
        if let Some(turn_measurements) = std::env::var_os("ASB_TEST_APPARMOR_TURN_MEASUREMENTS") {
            std::fs::copy(turn_measurements, root.join("turn-measurements.json")).unwrap();
            let execution = std::env::var_os("ASB_TEST_APPARMOR_EXECUTION_WINDOW").unwrap();
            std::fs::copy(execution, root.join("execution-window.json")).unwrap();
            verify_report(&root, &manifest, &super::super::hooks().unwrap()).unwrap();
        }
        let mut counts = vec![0u64; boundaries.total_turns as usize];
        for page in manifest["pages"].as_array().unwrap() {
            let filename = page["file"].as_str().unwrap();
            let data: Value = serde_json::from_str(
                &crate::compare::read_apparmor_detail_page(
                    &root.join("apparmor-attributed-event-details"),
                    filename,
                )
                .unwrap(),
            )
            .unwrap();
            for event in data["events"].as_array().unwrap() {
                if let Some(turn) = event["turn"].as_u64() {
                    counts[turn as usize - 1] += 1;
                }
            }
        }
        assert_eq!(published.total, 48750);
        assert_eq!(
            manifest["attribution"],
            json!({"inside":17086,"crossing":0,"outside":31664,"clock_unavailable":0})
        );
        assert_eq!(
            counts,
            [
                3378, 735, 567, 590, 628, 589, 1630, 591, 575, 682, 656, 1189, 1136, 1111, 584,
                1150, 578, 634, 83
            ]
        );
        eprintln!(
            "Retained qualified AppArmor event pages: {}",
            root.display()
        );
    }
}
