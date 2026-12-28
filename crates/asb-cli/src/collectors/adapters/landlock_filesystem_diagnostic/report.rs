//! Reconcile retained candidate and turn evidence against the bounded wire stream.
use super::{core_protocol, coverage, detail, inventory};
use crate::measurements::turns::{self, Boundaries, KernelMonotonicClock};
use serde_json::{Value, json};
use std::io::{BufReader, Seek, SeekFrom};
use std::path::Path;

// Previous captures called the setter an owner. Reconcile only the known old
// representation, then render the corrected meaning without changing evidence.
pub(crate) fn normalize_legacy_setter(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(normalize_legacy_setter),
        Value::Object(object) => {
            if object.get("dispatcher") == Some(&json!("file_send_sigiotask"))
                && object.get("wire_operation") == Some(&json!(22))
                && ((object.get("classification") == Some(&json!("exempt"))
                    && matches!(
                        object.get("classification_reason").and_then(Value::as_str),
                        Some(
                            "asynchronous signal targets owner's own thread group"
                                | "asynchronous signal targets setter's own thread group"
                        )
                    ))
                    || (object.get("classification") == Some(&json!("candidate"))
                        && object.get("classification_reason") == Some(&Value::Null)
                        && object.get("candidate_interfaces")
                            == Some(&json!(["landlock_scope_signal"]))))
                && object
                    .get("operation_attributes")
                    .is_some_and(|attributes| {
                        attributes["kind"] == "async-signal"
                            && if object["classification"] == "exempt" {
                                attributes["owner_same_thread_group"] == true
                                    || attributes["setter_same_thread_group"] == true
                            } else {
                                attributes["owner_same_thread_group"] == false
                                    || attributes["setter_same_thread_group"] == false
                            }
                    })
            {
                object.insert("classification".into(), json!("unavailable"));
                object.insert(
                    "classification_reason".into(),
                    json!("SIGIO classification is not qualified for this kernel"),
                );
                object.insert("candidate_interfaces".into(), json!([]));
            }
            if object.get("kind") == Some(&json!("registered-file-owner")) {
                object.insert("kind".into(), json!("file-owner-setter"));
                if !object.contains_key("setter")
                    && let Some(setter) = object.remove("owner")
                {
                    object.insert("setter".into(), setter);
                }
                if object.get("actor_is_owner_not_delivery_task") == Some(&json!(true))
                    && !object.contains_key("actor_is_setter")
                    && !object.contains_key("owner_identity")
                    && !object.contains_key("delivery_identity")
                {
                    object.remove("actor_is_owner_not_delivery_task");
                    object.insert("actor_is_setter".into(), json!(true));
                    object.insert("owner_identity".into(), json!("unknown"));
                    object.insert("delivery_identity".into(), json!("unknown"));
                }
            }
            if object.get("kind") == Some(&json!("async-signal"))
                && !object.contains_key("setter_same_thread_group")
                && let Some(same) = object.remove("owner_same_thread_group")
            {
                object.insert("setter_same_thread_group".into(), same);
            }
            object.values_mut().for_each(normalize_legacy_setter);
        }
        _ => {}
    }
}

fn normalize_legacy_display_task(object: &mut serde_json::Map<String, Value>) {
    let Some(actor) = object.get("actor") else {
        return;
    };
    if object.get("object").is_some_and(|target| {
        *target
            == json!({"kind":"task", "pid":actor["pid"],
            "start_ticks":actor["start_ticks"], "signal":null})
    }) {
        object.insert("object".into(), json!({"kind":"unknown-task"}));
    }
}

pub(crate) fn normalize_legacy_setter_display(value: &mut Value) {
    normalize_legacy_setter(value);
    match value {
        Value::Array(values) => values.iter_mut().for_each(normalize_legacy_setter_display),
        Value::Object(object) => {
            if object.get("dispatcher") == Some(&json!("file_send_sigiotask"))
                || object.get("name") == Some(&json!("file_send_sigiotask"))
            {
                if object.remove("turn").is_some() {
                    object.insert("turn_attribution".into(), json!("historical-unqualified"));
                }
                object.insert("classification".into(), json!("unavailable"));
                object.insert(
                    "classification_reason".into(),
                    json!("SIGIO classification is not qualified for this kernel"),
                );
                if object.contains_key("interfaces") {
                    object.insert("interfaces".into(), json!([]));
                }
                if let Some(fields) = object.get_mut("fields").and_then(Value::as_object_mut) {
                    fields.insert("interfaces".into(), json!([]));
                    fields.insert("classification".into(), json!("unavailable"));
                    fields.insert(
                        "classification_reason".into(),
                        json!("SIGIO classification is not qualified for this kernel"),
                    );
                }
            }
            if object.get("dispatcher") == Some(&json!("file_send_sigiotask")) {
                normalize_legacy_display_task(object);
            }
            if object.get("name") == Some(&json!("file_send_sigiotask"))
                && let Some(fields) = object.get_mut("fields").and_then(Value::as_object_mut)
            {
                normalize_legacy_display_task(fields);
            }
            object
                .values_mut()
                .for_each(normalize_legacy_setter_display);
        }
        _ => {}
    }
}

fn compatible_evidence(actual: Option<Value>, expected: Value) -> bool {
    let Some(mut actual) = actual else {
        return false;
    };
    normalize_legacy_setter(&mut actual);
    normalize_legacy_task_object(&mut actual, &expected);
    normalize_legacy_process_generation(&mut actual, &expected, &["usage", "actor"]);
    normalize_legacy_process_generation(
        &mut actual,
        &expected,
        &["usage", "source_context", "setter"],
    );
    actual == expected
}

// Older candidate and turn records omitted this field even when the raw
// capture had it. A present field must still match the raw-derived value.
fn normalize_legacy_process_generation(actual: &mut Value, expected: &Value, path: &[&str]) {
    let mut actual = actual;
    let mut expected = expected;
    for key in path {
        let Some(next_actual) = actual.get_mut(*key) else {
            return;
        };
        let Some(next_expected) = expected.get(*key) else {
            return;
        };
        actual = next_actual;
        expected = next_expected;
    }
    if let (Some(actual), Some(generation)) = (
        actual.as_object_mut(),
        expected.get("process_start_boottime_ns"),
    ) && !actual.contains_key("process_start_boottime_ns")
    {
        actual.insert("process_start_boottime_ns".into(), generation.clone());
    }
}

// Older async records placed the setter in the target-object field. Only
// accept that exact historical duplication, and never present it as a target.
fn normalize_legacy_task_object(actual: &mut Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => {
            if expected.get("dispatcher") == Some(&json!("file_send_sigiotask"))
                && expected.get("object") == Some(&json!({"kind":"unknown-task"}))
                && actual.get("object").is_some_and(|object| {
                    *object
                        == json!({"kind":"task", "pid":expected["actor"]["pid"],
                        "start_ticks":expected["actor"]["start_ticks"], "signal":null})
                })
            {
                actual.insert("object".into(), json!({"kind":"unknown-task"}));
            }
            for (key, value) in actual {
                if let Some(expected) = expected.get(key) {
                    normalize_legacy_task_object(value, expected);
                }
            }
        }
        (Value::Array(actual), Value::Array(expected)) => {
            for (actual, expected) in actual.iter_mut().zip(expected) {
                normalize_legacy_task_object(actual, expected);
            }
        }
        _ => {}
    }
}

// Old receipts classified a one-edge crossing as outside. The raw-derived
// event still has to match exactly in every other field.
fn compatible_turn_event(actual: Option<Value>, expected: Value) -> bool {
    let Some(mut actual) = actual else {
        return false;
    };
    normalize_legacy_setter(&mut actual);
    normalize_legacy_process_generation(&mut actual, &expected, &["fields", "actor"]);
    normalize_legacy_process_generation(
        &mut actual,
        &expected,
        &["fields", "source_context", "setter"],
    );
    if expected["name"] == "file_send_sigiotask"
        && expected["fields"]["object"] == json!({"kind":"unknown-task"})
        && actual["fields"]["object"]
            == json!({"kind":"task", "pid":expected["fields"]["actor"]["pid"],
            "start_ticks":expected["fields"]["actor"]["start_ticks"], "signal":null})
    {
        actual["fields"]["object"] = json!({"kind":"unknown-task"});
    }
    if actual == expected {
        return true;
    }
    if expected["reason"] == "crosses-turn-boundary"
        && expected["adjacent_turns"]
            .as_array()
            .is_some_and(|turns| turns.len() == 1)
        && actual["reason"] == "outside-completed-turn"
    {
        actual["reason"] = json!("crosses-turn-boundary");
        return actual == expected;
    }
    false
}

#[derive(Debug)]
pub(crate) struct ReportVerification {
    pub status: &'static str,
    pub classification_complete: bool,
    pub classification_reconciled: bool,
    pub raw_capture_bound: bool,
    pub turn_clock_reconciled: bool,
    pub integrity_losses: Option<IntegrityLosses>,
    pub lifecycle_reconciliation: Option<&'static str>,
    pub captured_events: Option<u64>,
    pub candidate_events: Option<u64>,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(crate) struct IntegrityLosses {
    pub ring_buffer_drops: u64,
    pub correlation_overflows: u64,
    pub unmatched_entries: u64,
    pub lifecycle_gaps: u64,
    pub reader_truncations: u64,
}

impl IntegrityLosses {
    pub(crate) fn has_losses(self) -> bool {
        self.ring_buffer_drops != 0
            || self.correlation_overflows != 0
            || self.unmatched_entries != 0
            || self.lifecycle_gaps != 0
            || self.reader_truncations != 0
    }
}

#[cfg(test)]
pub(crate) fn verify_report_details(
    directory: &Path,
    analysis: &Value,
    turn_document: Option<&Value>,
) -> Result<&'static str, String> {
    verify_report_details_and_qualification_from_files(directory, analysis, turn_document)
        .map(|result| result.status)
}

pub(super) fn verify_report_details_and_qualification_from_files(
    directory: &Path,
    analysis: &Value,
    turn_document: Option<&Value>,
) -> Result<ReportVerification, String> {
    let documents = crate::compare::read_evidence_snapshots(
        directory,
        &[
            ("agent-turns", 1024 * 1024),
            ("execution-window", 1024 * 1024),
            ("operation-events", 8 * 1024 * 1024),
            ("live-attach", 1024 * 1024),
            ("measurement-target", 1024 * 1024),
        ],
    )?;
    verify_report_details_and_qualification(directory, analysis, turn_document, &documents)
}

pub(crate) fn verify_report_details_and_qualification(
    directory: &Path,
    analysis: &Value,
    turn_document: Option<&Value>,
    documents: &std::collections::BTreeMap<String, Value>,
) -> Result<ReportVerification, String> {
    let raw = crate::compare::open_landlock_capture(directory)?;
    verify_report_details_with_capture(directory, analysis, turn_document, documents, raw)
}

pub(crate) fn verify_report_details_with_capture(
    directory: &Path,
    analysis: &Value,
    turn_document: Option<&Value>,
    documents: &std::collections::BTreeMap<String, Value>,
    raw: Option<std::fs::File>,
) -> Result<ReportVerification, String> {
    let turn_document = turn_document.filter(|document| {
        document["status"] == "observed"
            && !matches!(
                document["collectors"]["landlock"]["status"].as_str(),
                Some("failed" | "unavailable")
            )
            || (document["status"] == "observed"
                && document["collectors"]["landlock"]["status"] == "unavailable"
                && document["collectors"]["landlock"]["source_evidence"]["clock_domain"]
                    .is_string()
                && document["collectors"]["landlock"]["source_evidence"]["events_observed"] == 0)
    });
    if analysis.get("raw_capture_sha256").is_some()
        && let Some(collector) =
            turn_document.and_then(|document| document["collectors"].get("landlock"))
        && collector.get("observations").is_some_and(|value| {
            value
                .as_array()
                .is_none_or(|observations| !observations.is_empty())
        })
    {
        return Err("Landlock collector cannot publish scalar turn observations".into());
    }
    let Some(mut raw) = raw else {
        if analysis.get("candidate_event_pages").is_some()
            || analysis.get("captured_hook_event_pages").is_some()
            || turn_document
                .is_some_and(|doc| doc["collectors"]["landlock"].get("event_pages").is_some())
        {
            return Err(
                "Landlock paged evidence requires the retained raw capture for reconciliation"
                    .into(),
            );
        }
        return Ok(ReportVerification {
            status: "raw-capture-unavailable",
            classification_complete: false,
            classification_reconciled: false,
            raw_capture_bound: false,
            turn_clock_reconciled: false,
            integrity_losses: None,
            lifecycle_reconciliation: None,
            captured_events: None,
            candidate_events: None,
        });
    };
    let inventory = inventory::Inventory::bundled()?;
    let mut pages = if let Some(manifest) = analysis.get("candidate_event_pages") {
        if analysis["candidate_interface_events"]
            .as_array()
            .is_none_or(|items| !items.is_empty())
        {
            return Err("Landlock candidate evidence mixes inline and paged events".into());
        }
        Some(detail::PageCursor::new(
            directory,
            manifest,
            "landlock-candidate-details",
        )?)
    } else {
        None
    };
    let mut inline = analysis["candidate_interface_events"]
        .as_array()
        .ok_or("Landlock candidate events missing")?
        .iter();
    let mut hooks = analysis
        .get("captured_hook_event_pages")
        .map(|manifest| detail::PageCursor::new(directory, manifest, "landlock-hook-details"))
        .transpose()?;
    let mut derived_event_count = 0usize;
    let mut classification_complete = true;
    let mut unavailable_operation = false;
    let historical_classification =
        analysis["coverage"]["integrity"]["classification_complete"] == true;
    let live_attach = analysis["coverage"]["live_attach_unmatched_return_accounting_qualified"]
        == false
        && analysis["coverage"]["integrity"]["admission_precedes_execution"] == false;
    if live_attach {
        let marker = documents
            .get("live-attach")
            .ok_or("Landlock live-attach identity is missing")?;
        let target = documents
            .get("measurement-target")
            .ok_or("Landlock measurement identity is missing")?;
        if marker["schema_version"] != 1
            || marker["complete"] != false
            || marker["root"] != *target
            || analysis["live_attach_root"] != *target
        {
            return Err("Landlock live-attach identity receipts disagree".into());
        }
    }
    let stream =
        core_protocol::visit_with_losses(BufReader::new(&mut raw), live_attach, |event| {
            classification_complete &= !event.classification_unqualified(&inventory);
            unavailable_operation |= event.candidate_classification_unavailable();
            if let Some(cursor) = hooks.as_mut()
                && !compatible_evidence(cursor.next()?, event.captured_detail(&inventory)?)
            {
                return Err("Landlock captured hook details differ from raw capture".into());
            }
            let usage = if historical_classification {
                event.historical_usage(&inventory)?
            } else {
                event.usage(&inventory)?
            };
            if let Some(usage) = usage {
                usage.validate(&inventory)?;
                derived_event_count += 1;
                let actual = match pages.as_mut() {
                    Some(cursor) => cursor.next()?,
                    None => inline.next().cloned(),
                };
                if !compatible_evidence(actual, super::candidate_event(event.sequence, &usage)) {
                    return Err("Landlock candidate events differ from raw capture".into());
                }
            }
            Ok(())
        })?;
    if let Some(target) = stream.target {
        if analysis["raw_target"]
            != json!({"pid":target.pid,"start_time_ticks":target.start_ticks,"attach":target.attach,"ticks_per_second":target.ticks_per_second})
            || target.attach != live_attach
        {
            return Err(
                "Landlock raw target receipt differs from report identity or capture mode".into(),
            );
        }
        if live_attach
            && analysis["live_attach_root"]
                != json!({"pid":target.pid,"start_time_ticks":target.start_ticks})
        {
            return Err("Landlock live-attach root differs from raw target receipt".into());
        }
    } else if live_attach {
        return Err("Landlock live-attach raw target receipt is unavailable".into());
    }
    if let Some(cursor) = hooks.as_mut()
        && cursor.next()?.is_some()
    {
        return Err("Landlock captured hook details differ from raw capture".into());
    }
    let version = analysis.get("schema_version");
    let legacy = version.is_none() || version == Some(&json!(1));
    if !legacy && version != Some(&json!(2)) {
        return Err("unsupported Landlock analysis schema version".into());
    }
    if !legacy && analysis.get("raw_capture_sha256").is_none() {
        return Err("Landlock raw capture digest required by schema 2 is missing".into());
    }
    if let Some(expected) = analysis.get("raw_capture_sha256") {
        let actual = format!(
            "{:x}",
            sha2::digest::Output::<sha2::Sha256>::from(stream.sha256)
        );
        if expected.as_str() != Some(actual.as_str()) {
            return Err("Landlock raw capture digest differs from collection".into());
        }
    }
    if analysis["captured_hook_events"].as_u64() != Some(stream.event_count as u64) {
        return Err("Landlock raw capture event count differs from analysis".into());
    }
    if let Some(shutdown) = analysis["coverage"].get("shutdown_evidence") {
        crate::collectors::CollectorShutdownEvidence::verify_receipt(
            shutdown,
            stream.integrity.terminal_ring_poll_zero,
        )?;
    }
    match (
        stream.lifecycle,
        analysis["coverage"].get("lifecycle_records"),
    ) {
        (Some(counts), Some(record))
            if record
                == &json!({
                    "forks": counts.forks, "exits": counts.exits, "complete_ancestry": false
                }) => {}
        (None, None) => {}
        _ => return Err("Landlock lifecycle coverage differs from raw capture".into()),
    }
    if analysis["coverage"].get("lifecycle_reconciliation")
        != stream
            .lifecycle_reconciliation
            .map(|status| json!(status))
            .as_ref()
    {
        return Err("Landlock lifecycle reconciliation status differs from raw capture".into());
    }
    verify_lifecycle_completeness(&analysis["coverage"], stream.lifecycle_reconciliation)?;
    if match pages.as_mut() {
        Some(cursor) => cursor.next()?.is_some(),
        None => inline.next().is_some(),
    } {
        return Err("Landlock candidate events differ from raw capture".into());
    }
    let hooks = analysis["coverage"]["hooks"]
        .as_array()
        .ok_or("Landlock coverage hook receipts are missing")?;
    if hooks.len() != stream.hooks.len() {
        return Err("Landlock hook receipt count differs from raw capture".into());
    }
    for receipt in &stream.hooks {
        let hook = hooks
            .iter()
            .find(|hook| {
                hook["hook"]
                    .as_str()
                    .and_then(|name| core_protocol::hook_id(name).ok())
                    == Some(receipt.hook_id)
            })
            .ok_or("Landlock hook coverage differs from raw capture")?;
        let status = match receipt.status {
            core_protocol::HookStatus::Attached => "attached",
            core_protocol::HookStatus::Unsupported => "unsupported",
            core_protocol::HookStatus::AttachFailed => "attach-failed",
            core_protocol::HookStatus::VerifierRejected => "verifier-rejected",
        };
        if hook["state"] != status {
            return Err("Landlock hook state differs from raw capture".into());
        }
        let fallback = match receipt.hook_id {
            28 => "security_capable",
            29 => "security_capset",
            30 => "security_mmap_addr",
            31 => "security_vm_enough_memory_mm",
            32 => "copy_namespaces",
            _ => "",
        };
        if receipt.generic_dispatcher != 0 {
            if hook["generic_probe"] != fallback
                || hook["generic_probe_status"] != receipt.generic_status().unwrap()
            {
                return Err("Landlock generic probe differs from raw receipt".into());
            }
        } else if hook.get("generic_probe").is_some() || hook.get("generic_probe_status").is_some()
        {
            return Err("Landlock generic probe differs from raw receipt".into());
        }
    }
    let unavailable = hooks
        .iter()
        .filter(|hook| hook["state"] != "attached")
        .map(|hook| hook["hook"].clone())
        .collect::<Vec<_>>();
    if analysis["unavailable_hooks"].as_array() != Some(&unavailable) {
        return Err("Landlock unavailable hook list differs from capture receipts".into());
    }
    let integrity = &analysis["coverage"]["integrity"];
    for (field, expected) in [
        ("ring_buffer_drops", stream.integrity.ring_buffer_drops),
        (
            "correlation_overflows",
            stream.integrity.correlation_overflows,
        ),
        ("unmatched_entries", stream.integrity.unmatched_entries),
        ("lifecycle_gaps", stream.integrity.lifecycle_gaps),
        ("reader_truncations", stream.integrity.reader_truncations),
    ] {
        if integrity[field].as_u64() != Some(expected) {
            return Err("Landlock integrity evidence differs from raw receipt".into());
        }
    }
    let integrity_losses = IntegrityLosses {
        ring_buffer_drops: stream.integrity.ring_buffer_drops,
        correlation_overflows: stream.integrity.correlation_overflows,
        unmatched_entries: stream.integrity.unmatched_entries,
        lifecycle_gaps: stream.integrity.lifecycle_gaps,
        reader_truncations: stream.integrity.reader_truncations,
    };
    let declared = inventory.declared_hooks();
    let qualified_hooks = declared
        .iter()
        .map(|name| {
            let id = core_protocol::hook_id(name)?;
            let receipt = stream
                .hooks
                .iter()
                .find(|receipt| receipt.hook_id == id)
                .ok_or("Landlock declared hook is absent from raw receipts")?;
            let state = match receipt.status {
                core_protocol::HookStatus::Attached => coverage::HookQualification::Attached,
                core_protocol::HookStatus::Unsupported => coverage::HookQualification::Unsupported,
                core_protocol::HookStatus::AttachFailed => {
                    coverage::HookQualification::AttachFailed
                }
                core_protocol::HookStatus::VerifierRejected => {
                    coverage::HookQualification::VerifierRejected
                }
            };
            Ok(coverage::HookCoverage {
                hook: (*name).into(),
                state,
                generic_probe: (receipt.generic_dispatcher != 0).then(|| {
                    match id {
                        28 => "security_capable",
                        29 => "security_capset",
                        30 => "security_mmap_addr",
                        31 => "security_vm_enough_memory_mm",
                        32 => "copy_namespaces",
                        _ => unreachable!("validated fallback receipt"),
                    }
                    .to_owned()
                }),
                generic_probe_status: receipt.generic_status().map(str::to_owned),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    verify_terminal_ring_poll(
        &analysis["coverage"],
        stream.integrity.terminal_ring_poll_zero,
    )?;
    let qualification = coverage::Coverage::new(
        declared,
        qualified_hooks,
        coverage::Integrity {
            ring_buffer_drops: Some(stream.integrity.ring_buffer_drops),
            correlation_overflows: Some(stream.integrity.correlation_overflows),
            unmatched_entries: Some(stream.integrity.unmatched_entries),
            lifecycle_gaps: Some(stream.integrity.lifecycle_gaps),
            reader_truncations: Some(stream.integrity.reader_truncations),
            admission_precedes_execution: integrity["admission_precedes_execution"] == true,
            root_clock_proven: integrity["root_clock_proven"] == true,
            reader_drained: integrity["reader_drained"] == true,
            classification_complete: integrity["classification_complete"] == true,
        },
        "",
    );
    if analysis["coverage"]["requested_hooks"] != json!(qualification.requested_hooks)
        || analysis["coverage"]["hooks"] != json!(qualification.hooks)
        || analysis["coverage"]["status"] != qualification.status
        || analysis["status"] != qualification.status
        || analysis["coverage"]["complete_for_declared_surface"]
            != qualification.complete_for_declared_surface
        || analysis["coverage"]["complete_for_available_surface"]
            != qualification.complete_for_available_surface
    {
        return Err("Landlock coverage completeness or status differs from capture receipts and integrity evidence".into());
    }
    // Recorded completeness is reconciled as historical metadata only. The
    // report qualification remains incomplete when raw SIGIO is unqualified.
    // Historical documents can claim a drained reader, but the retained wire
    // protocol contains no independently verifiable shutdown barrier. Keep
    // reconciliation separate from completeness qualification.
    // Rendering must never promote this self-reported flag to proof.
    let Some(document) = turn_document.filter(|doc| doc["status"] == "observed") else {
        return Ok(ReportVerification {
            status: if classification_complete {
                "turn-evidence-unavailable"
            } else if unavailable_operation {
                "operation-classifier-unverifiable"
            } else {
                "sigio-classifier-unverifiable"
            },
            classification_complete,
            classification_reconciled: classification_complete || !historical_classification,
            raw_capture_bound: analysis.get("raw_capture_sha256").is_some(),
            turn_clock_reconciled: false,
            integrity_losses: Some(integrity_losses),
            lifecycle_reconciliation: stream.lifecycle_reconciliation,
            captured_events: Some(stream.event_count as u64),
            candidate_events: Some(derived_event_count as u64),
        });
    };
    let expected_classification =
        json!({"complete":classification_complete,"count_scope":"classified-candidate-subset"});
    let turn_classification =
        document["collectors"]["landlock"]["source_evidence"].get("classification");
    let historical_unavailable_classification = unavailable_operation
        && historical_classification
        && turn_classification
            == Some(&json!({"complete":true,"count_scope":"classified-candidate-subset"}));
    if turn_classification.is_some_and(|value| *value != expected_classification)
        && !historical_unavailable_classification
    {
        return Err("Landlock turn source classification differs from raw capture".into());
    }
    match documents.get("operation-events") {
        Some(operations) => {
            if let Some(map) = operations.get("observed_source_classification") {
                let map = map
                    .as_object()
                    .ok_or("invalid operation source classification map")?;
                let operation_classification = map
                    .get("landlock")
                    .ok_or("Landlock operation source classification is missing")?;
                if (*operation_classification != expected_classification
                    && !(historical_unavailable_classification
                        && Some(operation_classification) == turn_classification))
                    || turn_classification != Some(operation_classification)
                {
                    return Err("Landlock operation source classification differs from raw capture or turn evidence".into());
                }
            } else if turn_classification.is_some()
                && !(operations["status"] == "unavailable"
                    && operations.get("observed_source_version").is_none())
            {
                return Err("Landlock operation source classification is missing".into());
            }
        }
        None if turn_classification.is_none() => {}
        None => {
            return Err("Landlock operation source classification is missing".into());
        }
    }
    let unavailable = || {
        Ok(ReportVerification {
            status: if classification_complete {
                "turn-evidence-unavailable"
            } else if unavailable_operation {
                "operation-classifier-unverifiable"
            } else {
                "sigio-classifier-unverifiable"
            },
            classification_complete,
            classification_reconciled: classification_complete || !historical_classification,
            raw_capture_bound: analysis.get("raw_capture_sha256").is_some(),
            turn_clock_reconciled: false,
            integrity_losses: Some(integrity_losses),
            lifecycle_reconciliation: stream.lifecycle_reconciliation,
            captured_events: Some(stream.event_count as u64),
            candidate_events: Some(derived_event_count as u64),
        })
    };
    let Some(boundaries) = documents.get("agent-turns") else {
        return unavailable();
    };
    let boundaries: Boundaries = serde_json::from_value(boundaries.clone())
        .map_err(|error| format!("invalid Landlock turn boundaries: {error}"))?;
    boundaries.validate(Some(boundaries.total_turns))?;
    let (Some(seconds), Some(nanos), Some(_)) = (
        boundaries.kernel_monotonic_offset_seconds,
        boundaries.kernel_monotonic_offset_nanos,
        &boundaries.kernel_monotonic_boot_domain,
    ) else {
        return unavailable();
    };
    let clock =
        KernelMonotonicClock::from_recorded_domain(boundaries.clock_domain.clone(), seconds, nanos)
            .ok_or("Landlock turn clock offset invalid")?;
    let Some(execution) = documents.get("execution-window") else {
        return unavailable();
    };
    let witness = json!({"boot_domain":boundaries.kernel_monotonic_boot_domain,
        "offset_seconds":boundaries.kernel_monotonic_offset_seconds,
        "offset_nanos":boundaries.kernel_monotonic_offset_nanos});
    if execution["phase_clock_begin"].is_null() || execution["phase_clock_end"].is_null() {
        return unavailable();
    }
    if execution["phase_clock_begin"] != witness || execution["phase_clock_end"] != witness {
        return Err(
            "Landlock turn clock does not match independent execution clock witnesses".into(),
        );
    }
    let controller = turns::controller_execution_envelope_from_document(execution, &boundaries);
    let envelope = turns::recorded_attribution_envelope(execution, &boundaries, controller.clone());
    let phase = boundaries.with_edge_attribution_envelope(envelope.clone());
    phase.validate(Some(boundaries.total_turns))?;
    let phase_collectors = document["phase_enrichment_applies_to"]
        .as_array()
        .ok_or("Landlock phase attribution scope is missing or malformed")?;
    let legacy_phase_attribution = phase_collectors.iter().any(|item| item == "landlock");
    match document.get("landlock_turn_attribution") {
        None => {} // Retained schema-1 documents recorded their choice in the scope list.
        Some(value) if value == "raw-logical-v1" && !legacy_phase_attribution => {}
        _ => {
            return Err(
                "Landlock turn attribution mode conflicts with recorded phase scope".into(),
            );
        }
    }
    let logical = boundaries.with_edge_attribution_envelope(None);
    let attribution = if legacy_phase_attribution {
        &phase
    } else {
        &logical
    };
    if document["clock_domain"] != boundaries.clock_domain
        || document["collectors"]["landlock"]["source_evidence"]["clock_domain"]
            != boundaries.clock_domain
        || document["turns"] != json!(boundaries.turns)
        || document["phase_enriched_turns"] != json!(phase.attribution_turns())
        || document["adapter_edge_attribution_envelope"]
            != json!(boundaries.edge_attribution_envelope)
        || document["controller_execution_envelope"] != json!(controller)
        || document["attribution_edge_envelope"] != json!(envelope)
    {
        return Err("Landlock turn windows, envelope or clock evidence differs from independently recorded boundaries".into());
    }
    let collector = &document["collectors"]["landlock"];
    let mut assigned_count = 0usize;
    let mut retained_count = 0usize;
    let mut recorded_crossing_count = 0usize;
    let mut assigned_turns = std::collections::BTreeSet::new();
    let mut pages = if let Some(manifest) = collector.get("event_pages") {
        if collector["events"]
            .as_array()
            .is_none_or(|items| !items.is_empty())
            || collector["unattributed_events"]
                .as_array()
                .is_none_or(|items| !items.is_empty())
        {
            return Err("Landlock turn evidence mixes inline and paged events".into());
        }
        Some(detail::PageCursor::new(
            directory,
            manifest,
            "landlock-turn-details",
        )?)
    } else {
        None
    };
    for (name, partition) in [("events", "assigned"), ("unattributed_events", "retained")] {
        let mut inline = collector[name]
            .as_array()
            .ok_or("Landlock inline turn events missing")?
            .iter();
        raw.seek(SeekFrom::Start(0))
            .map_err(|error| error.to_string())?;
        let verified =
            core_protocol::visit_with_losses(BufReader::new(&mut raw), live_attach, |event| {
                let usage = if historical_classification {
                    event.historical_usage(&inventory)?
                } else {
                    event.usage(&inventory)?
                };
                let Some(usage) = usage else {
                    return Ok(());
                };
                let expected = if partition == "assigned" {
                    usage
                        .turn_event(event.sequence, &inventory, &clock, attribution)?
                        .map(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
                        .transpose()?
                } else {
                    usage
                        .retained_turn_event(event.sequence, &inventory, &clock, attribution)?
                        .map(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
                        .transpose()?
                };
                if let Some(expected) = expected {
                    let actual = match pages.as_mut() {
                        Some(cursor) => cursor.next()?.and_then(|entry| {
                            if entry["partition"] == partition {
                                Some(entry["event"].clone())
                            } else {
                                None
                            }
                        }),
                        None => inline.next().cloned(),
                    };
                    let expected_turn = expected["turn"].as_u64();
                    let recorded_crossing = actual
                        .as_ref()
                        .is_some_and(|event| event["reason"] == "crosses-turn-boundary");
                    if !compatible_turn_event(actual, expected) {
                        return Err("Landlock turn event differs from raw capture".into());
                    }
                    if partition == "assigned" {
                        assigned_count += 1;
                        assigned_turns
                            .insert(expected_turn.ok_or("Landlock assigned event turn missing")?);
                    } else {
                        retained_count += 1;
                        if recorded_crossing {
                            recorded_crossing_count += 1;
                        }
                    }
                }
                Ok(())
            })?;
        if verified != stream || inline.next().is_some() {
            return Err(
                "Landlock raw capture or turn partition changed during reconciliation".into(),
            );
        }
    }
    if let Some(cursor) = pages.as_mut()
        && cursor.next()?.is_some()
    {
        return Err("Landlock paged partition incomplete".into());
    }
    if collector["source_evidence"]["events_observed"].as_u64() != Some(derived_event_count as u64)
        || assigned_count + retained_count != derived_event_count
    {
        return Err(
            "Landlock turn events do not exactly partition the raw candidate events".into(),
        );
    }
    if collector["event_coverage"]["accepted_events"].as_u64() != Some(assigned_count as u64)
        || collector["retained_event_coverage"]["accepted_events"].as_u64()
            != Some(assigned_count as u64)
    {
        return Err(
            "Landlock accepted event coverage differs from verified assigned events".into(),
        );
    }
    let optional_count = |object: &Value, name: &str, expected: usize| {
        object
            .get(name)
            .is_none_or(|value| value.as_u64() == Some(expected as u64))
    };
    let retained = &collector["retained_event_coverage"];
    if !optional_count(
        &collector["event_coverage"],
        "turns_with_events",
        assigned_turns.len(),
    ) || !optional_count(retained, "decoded_events", derived_event_count)
        || !optional_count(retained, "non_exclusive_events", retained_count)
        || !optional_count(retained, "crosses_turn_boundary", recorded_crossing_count)
    {
        return Err("Landlock event coverage differs from verified raw event partition".into());
    }
    if collector.get("event_pages").is_some() || documents.contains_key("operation-events") {
        let operations = documents
            .get("operation-events")
            .ok_or("Landlock operation evidence missing")?;
        let provenance = turns::observed_provenance_version(operations)?;
        if !provenance
            && (collector.get("event_pages").is_none() || operations["status"] == "unavailable")
        {
            return Ok(ReportVerification {
                status: if !classification_complete {
                    if unavailable_operation {
                        "operation-classifier-unverifiable"
                    } else {
                        "sigio-classifier-unverifiable"
                    }
                } else if analysis.get("raw_capture_sha256").is_none() {
                    "legacy-unbound"
                } else if integrity_losses.has_losses() {
                    "verified-retained-with-losses"
                } else {
                    "verified"
                },
                classification_complete,
                classification_reconciled: classification_complete || !historical_classification,
                raw_capture_bound: analysis.get("raw_capture_sha256").is_some(),
                turn_clock_reconciled: true,
                integrity_losses: Some(integrity_losses),
                lifecycle_reconciliation: stream.lifecycle_reconciliation,
                captured_events: Some(stream.event_count as u64),
                candidate_events: Some(derived_event_count as u64),
            });
        }
        let manifest = operations
            .get("observed_operation_pages")
            .filter(|value| !value.is_null());
        if collector.get("event_pages").is_some() != manifest.is_some() {
            return Err(
                "Landlock observed operation page layout differs from turn evidence".into(),
            );
        }
        let inline = operations["observed_operations"]
            .as_array()
            .ok_or("inline observed operations missing")?;
        let collectors = document["collectors"]
            .as_object()
            .ok_or("turn collectors missing")?;
        let order = operations["observed_collector_order"]
            .as_array()
            .ok_or("observed collector order missing")?;
        detail::verify_operations_streamed(
            directory,
            manifest,
            inline,
            collectors,
            order,
            provenance,
            |visit| {
                raw.seek(SeekFrom::Start(0))
                    .map_err(|error| error.to_string())?;
                let verified = core_protocol::visit_with_losses(
                    BufReader::new(&mut raw),
                    live_attach,
                    |event| {
                        let usage = if historical_classification {
                            event.historical_usage(&inventory)?
                        } else {
                            event.usage(&inventory)?
                        };
                        if let Some(usage) = usage
                            && let Some(value) =
                                usage.turn_event(event.sequence, &inventory, &clock, attribution)?
                        {
                            visit(serde_json::to_value(value).map_err(|error| error.to_string())?)?;
                        }
                        Ok(())
                    },
                )?;
                if verified != stream {
                    return Err("Landlock raw capture changed during operation verification".into());
                }
                Ok(())
            },
        )?;
    }
    Ok(ReportVerification {
        status: if !classification_complete {
            if unavailable_operation {
                "operation-classifier-unverifiable"
            } else {
                "sigio-classifier-unverifiable"
            }
        } else if analysis.get("raw_capture_sha256").is_none() {
            "legacy-unbound"
        } else if integrity_losses.has_losses() {
            "verified-retained-with-losses"
        } else {
            "verified"
        },
        classification_complete,
        classification_reconciled: classification_complete || !historical_classification,
        raw_capture_bound: analysis.get("raw_capture_sha256").is_some(),
        turn_clock_reconciled: true,
        integrity_losses: Some(integrity_losses),
        lifecycle_reconciliation: stream.lifecycle_reconciliation,
        captured_events: Some(stream.event_count as u64),
        candidate_events: Some(derived_event_count as u64),
    })
}

fn verify_lifecycle_completeness(
    coverage: &Value,
    reconciliation: Option<&str>,
) -> Result<(), String> {
    if matches!(
        reconciliation,
        Some(
            "unavailable-identity-limit" | "unavailable-recorded-loss" | "unqualified-live-attach"
        )
    ) && (coverage["complete_for_declared_surface"] == true
        || coverage["complete_for_available_surface"] == true)
    {
        return Err(
            "Landlock coverage cannot be complete when lifecycle reconciliation is unavailable"
                .into(),
        );
    }
    Ok(())
}

fn verify_terminal_ring_poll(coverage: &Value, outcome: Option<bool>) -> Result<(), String> {
    match (coverage.get("terminal_ring_poll_zero"), outcome) {
        (None, None) => Ok(()),
        (Some(value), outcome) if *value == json!(outcome) => Ok(()),
        _ => Err("Landlock terminal ring poll outcome differs from the raw capture".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn incomplete_lifecycle_cannot_claim_complete_coverage() {
        let incomplete =
            json!({"complete_for_declared_surface":false,"complete_for_available_surface":false});
        let complete =
            json!({"complete_for_declared_surface":true,"complete_for_available_surface":true});
        for status in [
            "unavailable-identity-limit",
            "unavailable-recorded-loss",
            "unqualified-live-attach",
        ] {
            assert!(verify_lifecycle_completeness(&incomplete, Some(status)).is_ok());
            assert!(verify_lifecycle_completeness(&complete, Some(status)).is_err());
        }
        assert!(verify_lifecycle_completeness(&complete, None).is_ok());
        assert!(
            verify_lifecycle_completeness(&complete, Some("no-contradiction-observed")).is_ok()
        );
    }

    fn assert_coverage_reconciles(root: &Path, analysis: &Value, document: &Value) {
        let mut complete = document.clone();
        let collector = &mut complete["collectors"]["landlock"];
        collector["event_coverage"]["turns_with_events"] = json!(1);
        collector["retained_event_coverage"]["decoded_events"] = json!(1);
        collector["retained_event_coverage"]["non_exclusive_events"] = json!(0);
        collector["retained_event_coverage"]["crosses_turn_boundary"] = json!(0);
        assert!(verify_report_details(root, analysis, Some(&complete)).is_ok());

        for (group, field, altered) in [
            ("event_coverage", "turns_with_events", json!(2)),
            ("retained_event_coverage", "decoded_events", json!(2)),
            ("retained_event_coverage", "non_exclusive_events", json!(1)),
            ("retained_event_coverage", "crosses_turn_boundary", json!(1)),
        ] {
            for value in [altered, Value::Null, json!("1")] {
                let mut changed = complete.clone();
                changed["collectors"]["landlock"][group][field] = value;
                assert!(
                    verify_report_details(root, analysis, Some(&changed))
                        .unwrap_err()
                        .contains("event coverage differs"),
                    "accepted altered {group}.{field}"
                );
            }
        }
    }

    #[test]
    fn legacy_setter_provenance_is_reconciled_without_weakening_checks() {
        let legacy = json!({"usage":{"source_context":{"kind":"registered-file-owner", "owner":{"pid":42}, "registered_kernel_ns":19}},"operation_attributes":{"kind":"async-signal","owner_same_thread_group":false}});
        let expected = json!({"usage":{"source_context":{"kind":"file-owner-setter", "setter":{"pid":42}, "registered_kernel_ns":19}},"operation_attributes":{"kind":"async-signal","setter_same_thread_group":false}});
        assert!(compatible_evidence(Some(legacy.clone()), expected.clone()));
        let mut wrong = legacy.clone();
        wrong["usage"]["source_context"]["owner"]["pid"] = json!(43);
        assert!(!compatible_evidence(Some(wrong), expected.clone()));
        let mut ambiguous = legacy.clone();
        ambiguous["usage"]["source_context"]["setter"] = json!({"pid":42});
        assert!(!compatible_evidence(Some(ambiguous), expected));

        let legacy_detail = json!({"kind":"registered-file-owner", "registered_kernel_ns":19,"actor_is_owner_not_delivery_task":true});
        let expected_detail = json!({"kind":"file-owner-setter", "registered_kernel_ns":19,"actor_is_setter":true,"owner_identity":"unknown","delivery_identity":"unknown"});
        assert!(compatible_evidence(
            Some(legacy_detail.clone()),
            expected_detail.clone()
        ));
        let mut forged = legacy_detail;
        forged["actor_is_owner_not_delivery_task"] = json!(false);
        assert!(!compatible_evidence(Some(forged), expected_detail));

        let legacy_target = json!({"usage":{"dispatcher":"file_send_sigiotask", "actor":{"pid":42,"start_ticks":7},"object":{"kind":"task","pid":42,"start_ticks":7,"signal":null}}});
        let expected_target = json!({"usage":{"dispatcher":"file_send_sigiotask", "actor":{"pid":42,"start_ticks":7},"object":{"kind":"unknown-task"}}});
        assert!(compatible_evidence(
            Some(legacy_target.clone()),
            expected_target.clone()
        ));
        let mut wrong_target = legacy_target.clone();
        wrong_target["usage"]["object"]["pid"] = json!(99);
        assert!(!compatible_evidence(Some(wrong_target), expected_target));
        let mut display = legacy_target;
        normalize_legacy_setter_display(&mut display);
        assert_eq!(display["usage"]["object"]["kind"], "unknown-task");
    }

    #[test]
    fn legacy_process_generation_is_optional_only_at_actor_and_setter_paths() {
        let expected = json!({"usage":{"actor":{"pid":42,"tid":43,"start_ticks":7,"process_start_boottime_ns":100},"source_context":{"kind":"file-owner-setter","setter":{"pid":42,"tid":43,"start_ticks":7,"process_start_boottime_ns":100}}}});
        let mut legacy = expected.clone();
        legacy["usage"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        legacy["usage"]["source_context"]["setter"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        assert!(compatible_evidence(Some(legacy.clone()), expected.clone()));
        for value in [Value::Null, json!(0), json!(101)] {
            let mut changed = legacy.clone();
            changed["usage"]["actor"]["process_start_boottime_ns"] = value.clone();
            assert!(!compatible_evidence(Some(changed), expected.clone()));
            let mut changed = legacy.clone();
            changed["usage"]["source_context"]["setter"]["process_start_boottime_ns"] = value;
            assert!(!compatible_evidence(Some(changed), expected.clone()));
        }
        let mut absent_expected = expected.clone();
        absent_expected["usage"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        assert!(!compatible_evidence(
            Some(expected.clone()),
            absent_expected
        ));
        let mut unrelated_expected = expected.clone();
        unrelated_expected["usage"]["object"] =
            json!({"pid":42,"tid":43,"start_ticks":7,"process_start_boottime_ns":100});
        let mut unrelated_legacy = unrelated_expected.clone();
        unrelated_legacy["usage"]["object"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        assert!(!compatible_evidence(
            Some(unrelated_legacy),
            unrelated_expected
        ));
    }

    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(0x4153_4c4cu32.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(((32 + body.len()) as u32).to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(body);
        bytes
    }

    #[test]
    fn terminal_ring_poll_report_requires_matching_wire_receipt() {
        assert!(verify_terminal_ring_poll(&json!({}), None).is_ok());
        assert!(verify_terminal_ring_poll(&json!({"terminal_ring_poll_zero":null}), None).is_ok());
        assert!(
            verify_terminal_ring_poll(&json!({"terminal_ring_poll_zero":true}), Some(true)).is_ok()
        );
        assert!(verify_terminal_ring_poll(&json!({}), Some(true)).is_err());
        assert!(
            verify_terminal_ring_poll(&json!({"terminal_ring_poll_zero":false}), Some(true))
                .is_err()
        );
        assert!(verify_terminal_ring_poll(&json!({"terminal_ring_poll_zero":true}), None).is_err());
    }

    fn fixture() -> (Vec<u8>, Value, Value, Value, Value) {
        let inventory = inventory::Inventory::bundled().unwrap();
        let mut bytes = frame(1, 1, &[]);
        for id in 1..=33u16 {
            let mut receipt = [0u8; 8];
            receipt[..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, u64::from(id) + 1, &receipt));
        }
        let mut event = [0u8; 80];
        event[..2].copy_from_slice(&28u16.to_le_bytes());
        event[2..4].copy_from_slice(&(-13i16).to_le_bytes());
        event[4..8].copy_from_slice(&10u32.to_le_bytes());
        event[8..12].copy_from_slice(&11u32.to_le_bytes());
        event[16..24].copy_from_slice(&12u64.to_le_bytes());
        event[24..32].copy_from_slice(&20u64.to_le_bytes());
        event[32..40].copy_from_slice(&30u64.to_le_bytes());
        event[40..42].copy_from_slice(&1u16.to_le_bytes());
        event[48..56].copy_from_slice(&12u64.to_le_bytes());
        bytes.extend(frame(2, 35, &event));
        bytes.extend(frame(3, 36, &[0; 48]));
        let stream = core_protocol::decode(&bytes).unwrap();
        let usage = stream.events[0].usage(&inventory).unwrap().unwrap();
        let hooks = inventory
            .declared_hooks()
            .into_iter()
            .map(|hook| json!({"hook":hook,"state":"attached"}))
            .collect::<Vec<_>>();
        let analysis = json!({"status":"observed-complete","captured_hook_events":1,"coverage":{
            "status":"observed-complete","requested_hooks":inventory.declared_hooks(),"hooks":hooks,
            "complete_for_declared_surface":true,"complete_for_available_surface":true,"integrity":{
            "ring_buffer_drops":0,"correlation_overflows":0,"unmatched_entries":0,
            "lifecycle_gaps":0,"reader_truncations":0,"admission_precedes_execution":true,
            "root_clock_proven":true,"reader_drained":true,"classification_complete":true}},"unavailable_hooks":[],
            "candidate_interface_events":[{"id":35,"dispatcher":usage.dispatcher,"usage":usage,
                "interfaces":usage.interfaces,"entry_kernel_ns":usage.entry_kernel_ns,
                "exit_kernel_ns":usage.exit_kernel_ns,"observed_result":usage.observed_result}]});
        let boundaries: Boundaries =
            serde_json::from_value(json!({"schema_version":1,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"kernel_monotonic_boot_domain":"b".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":100}]}))
            .unwrap();
        let clock =
            KernelMonotonicClock::from_recorded_domain(boundaries.clock_domain.clone(), 0, 0)
                .unwrap();
        let assigned = usage
            .turn_event(35, &inventory, &clock, &boundaries)
            .unwrap()
            .unwrap();
        let witness = json!({"boot_domain":"b".repeat(64),"offset_seconds":0,"offset_nanos":0});
        let execution = json!({"phase_clock_begin":witness,"phase_clock_end":witness});
        let document = json!({"status":"observed","clock_domain":boundaries.clock_domain,
            "turns":boundaries.turns,"phase_enriched_turns":boundaries.turns,
            "adapter_edge_attribution_envelope":null,"controller_execution_envelope":null,
            "attribution_edge_envelope":null,"phase_enrichment_applies_to":["landlock"],
            "collectors":{"landlock":{"events":[assigned],"unattributed_events":[],
                "event_coverage":{"accepted_events":1},
                "retained_event_coverage":{"accepted_events":1},
                "source_evidence":{"clock_domain":boundaries.clock_domain,"events_observed":1}}}});
        (
            bytes,
            analysis,
            serde_json::to_value(boundaries).unwrap(),
            execution,
            document,
        )
    }

    fn current_capture(bytes: &[u8], target: crate::measurements::ProcessIdentity) -> Vec<u8> {
        let mut output = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap());
            let mut body = bytes[offset + 32..offset + length].to_vec();
            match kind {
                1 => {
                    body.extend(target.pid.to_le_bytes());
                    body.extend(0u32.to_le_bytes());
                    body.extend(target.start_time_ticks.to_le_bytes());
                    body.extend(100u64.to_le_bytes());
                }
                2 => {
                    body.extend(1u64.to_le_bytes());
                    body.extend(1u64.to_le_bytes());
                }
                3 => body.extend(1u64.to_le_bytes()),
                _ => {}
            }
            let sequence = u64::from_le_bytes(bytes[offset + 16..offset + 24].try_into().unwrap());
            let mut frame = frame(kind, sequence, &body);
            frame[4..6].copy_from_slice(&5u16.to_le_bytes());
            output.extend(frame);
            offset += length;
        }
        output
    }

    fn attach_snapshot_fixture(root: &Path) -> (Value, Value, Value) {
        use sha2::{Digest, Sha256};

        let target_identity = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let target = json!(target_identity);
        let marker = json!({"schema_version":1,"root":target,"complete":false});
        let (bytes, mut analysis, _, _, _) = fixture();
        let mut bytes = current_capture(&bytes, target_identity);
        bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
        let final_body = bytes.len() - 56;
        bytes[final_body..final_body + 8].copy_from_slice(&1u64.to_le_bytes());
        let inventory = inventory::Inventory::bundled().unwrap();
        let mut hook_pages = detail::PageWriter::hooks(root).unwrap();
        let mut candidates = Vec::new();
        let stream = core_protocol::visit_with_losses(&bytes[..], true, |event| {
            if let Some(usage) = event.usage(&inventory)? {
                candidates.push(super::super::candidate_event(event.sequence, &usage));
            }
            hook_pages.push(event.captured_detail(&inventory)?)
        })
        .unwrap();
        assert_eq!(stream.integrity.ring_buffer_drops, 1);
        analysis["schema_version"] = json!(2);
        analysis["collector"] = json!("landlock");
        analysis["status"] = json!("observed-incomplete");
        analysis["coverage"]["status"] = json!("observed-incomplete");
        analysis["coverage"]["complete_for_declared_surface"] = json!(false);
        analysis["coverage"]["complete_for_available_surface"] = json!(false);
        analysis["coverage"]["integrity"]["ring_buffer_drops"] = json!(1);
        analysis["coverage"]["integrity"]["admission_precedes_execution"] = json!(false);
        analysis["coverage"]["live_attach_unmatched_return_accounting_qualified"] = json!(false);
        analysis["coverage"]["terminal_ring_poll_zero"] = json!(true);
        analysis["candidate_interface_events"] = json!(candidates);
        analysis["raw_target"] =
            json!({"pid":42,"start_time_ticks":123,"attach":true,"ticks_per_second":100});
        analysis["live_attach_root"] = target.clone();
        analysis["captured_hook_event_pages"] = hook_pages.finish().unwrap();
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        fs::write(root.join("landlock.stdout"), bytes).unwrap();
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        fs::write(root.join("live-attach.json"), marker.to_string()).unwrap();
        fs::write(root.join("measurement-target.json"), target.to_string()).unwrap();
        (analysis, marker, target)
    }

    #[test]
    fn attach_identity_uses_snapshots_and_preserves_partial_losses() {
        use crate::collectors::CollectorAdapter;

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-attach-").unwrap();
        let (analysis, marker, target) = attach_snapshot_fixture(&root);
        let mut count = 0;
        let qualification = super::super::CORE_ADAPTER
            .standalone_events(&root, &analysis, &mut |_| {
                count += 1;
                Ok(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(count, 1);
        let verified =
            verify_report_details_and_qualification_from_files(&root, &analysis, None).unwrap();
        assert!(verified.raw_capture_bound);
        assert!(!verified.turn_clock_reconciled);
        assert_eq!(verified.integrity_losses.unwrap().ring_buffer_drops, 1);
        assert!(verified.integrity_losses.unwrap().has_losses());
        assert_eq!(qualification["raw_capture_bound"], true);
        assert_eq!(qualification["integrity_losses"]["ring_buffer_drops"], 1);
        assert_eq!(qualification["observation_complete"], false);
        assert_eq!(qualification["capture_mode"], "attach");
        assert_eq!(
            qualification["unmatched_return_accounting_qualified"],
            false
        );
        let documents =
            crate::compare::test_load_collectors_after_replacement(&root, || {}).unwrap();
        assert_eq!(
            documents["landlock-raw-verification"]["status"],
            "turn-evidence-unavailable"
        );
        assert_eq!(
            documents["landlock-effective-qualification"]["integrity_losses"]["ring_buffer_drops"],
            1
        );
        assert_eq!(
            documents["landlock-effective-qualification"]["raw_capture_bound"],
            true
        );
        assert!(
            documents["landlock-effective-qualification"]["reason"]
                .as_str()
                .unwrap()
                .contains("integrity losses")
        );
        assert!(
            core_protocol::visit_with_losses(
                &fs::read(root.join("landlock.stdout")).unwrap()[..],
                false,
                |_| Ok(())
            )
            .is_err()
        );
        let mut forged = analysis.clone();
        forged["coverage"]["integrity"]["ring_buffer_drops"] = json!(0);
        assert!(verify_report_details_and_qualification_from_files(&root, &forged, None).is_err());
        assert!(
            super::super::CORE_ADAPTER
                .standalone_events(&root, &forged, &mut |_| Ok(()))
                .is_err()
        );
        forged = analysis.clone();
        forged["coverage"]["live_attach_unmatched_return_accounting_qualified"] = json!(true);
        assert!(verify_report_details_and_qualification_from_files(&root, &forged, None).is_err());

        let mut legacy = analysis.clone();
        legacy["schema_version"] = json!(1);
        legacy.as_object_mut().unwrap().remove("raw_capture_sha256");
        fs::write(root.join("landlock-analysis.json"), legacy.to_string()).unwrap();
        let legacy_documents =
            crate::compare::test_load_collectors_after_replacement(&root, || {}).unwrap();
        assert_eq!(
            legacy_documents["landlock-raw-verification"]["status"],
            "turn-evidence-unavailable"
        );
        assert_eq!(
            legacy_documents["landlock-effective-qualification"]["raw_capture_bound"],
            false
        );
        assert_eq!(
            legacy_documents["landlock-effective-qualification"]["integrity_losses"]["ring_buffer_drops"],
            1
        );
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();

        let snapshots = crate::compare::read_evidence_snapshots(
            &root,
            &[
                ("live-attach", 1024 * 1024),
                ("measurement-target", 1024 * 1024),
            ],
        )
        .unwrap();
        for (name, original) in [("live-attach", &marker), ("measurement-target", &target)] {
            let path = root.join(format!("{name}.json"));
            let documents = crate::compare::test_load_collectors_after_replacement(&root, || {
                fs::write(&path, b"{}").unwrap();
            })
            .unwrap();
            assert_eq!(documents[name], *original);
            assert_eq!(
                documents["landlock-raw-verification"]["raw_capture_bound"],
                true
            );
            assert!(
                verify_report_details_and_qualification(&root, &analysis, None, &snapshots).is_ok()
            );
            assert!(
                verify_report_details_and_qualification_from_files(&root, &analysis, None).is_err()
            );
            fs::write(&path, original.to_string()).unwrap();

            fs::write(&path, b"{}").unwrap();
            assert!(
                crate::compare::test_load_collectors_after_replacement(&root, || {
                    fs::write(&path, original.to_string()).unwrap();
                })
                .is_err()
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn attach_qualification_preserves_each_loss_counter_and_zero_losses() {
        use sha2::{Digest, Sha256};

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-loss-counters-")
                .unwrap();
        let (original_analysis, _, _) = attach_snapshot_fixture(&root);
        let original = fs::read(root.join("landlock.stdout")).unwrap();
        let terminal_body = original.len() - 56;
        let fields = [
            "ring_buffer_drops",
            "correlation_overflows",
            "unmatched_entries",
            "lifecycle_gaps",
            "reader_truncations",
        ];
        for selected in 0..=fields.len() {
            let mut raw = original.clone();
            raw[terminal_body..terminal_body + 40].fill(0);
            if selected < fields.len() {
                raw[terminal_body + selected * 8..terminal_body + (selected + 1) * 8]
                    .copy_from_slice(&7u64.to_le_bytes());
            }
            let mut analysis = original_analysis.clone();
            for (index, field) in fields.iter().enumerate() {
                analysis["coverage"]["integrity"][*field] =
                    json!(if selected == index { 7 } else { 0 });
            }
            analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&raw)));
            fs::write(root.join("landlock.stdout"), raw).unwrap();
            fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
            let result =
                verify_report_details_and_qualification_from_files(&root, &analysis, None).unwrap();
            assert_eq!(
                result.integrity_losses.unwrap().has_losses(),
                selected < fields.len()
            );
            let documents =
                crate::compare::test_load_collectors_after_replacement(&root, || {}).unwrap();
            let losses = &documents["landlock-effective-qualification"]["integrity_losses"];
            for (index, field) in fields.iter().enumerate() {
                assert_eq!(losses[*field], if selected == index { 7 } else { 0 });
            }
            assert_eq!(
                documents["landlock-effective-qualification"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("integrity losses"),
                selected < fields.len()
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_raw_capture_has_unknown_loss_counters() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-loss-unknown-")
                .unwrap();
        let analysis = json!({"collector":"landlock","status":"observed-incomplete","candidate_interface_events":[]});
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        let result =
            verify_report_details_and_qualification_from_files(&root, &analysis, None).unwrap();
        assert_eq!(result.status, "raw-capture-unavailable");
        assert!(result.integrity_losses.is_none());
        let documents =
            crate::compare::test_load_collectors_after_replacement(&root, || {}).unwrap();
        assert_eq!(
            documents["landlock-effective-qualification"]["integrity_losses"],
            Value::Null
        );
        assert_eq!(
            documents["landlock-raw-verification"]["integrity_losses"],
            Value::Null
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unreconciled_turn_observations_are_rejected_without_clock_witnesses() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-unverified-observations-",
        )
        .unwrap();
        use sha2::{Digest, Sha256};
        let (bytes, mut analysis, _, _, mut turns) = fixture();
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        fs::write(root.join("landlock.stdout"), bytes).unwrap();
        turns["collectors"]["landlock"]["observations"] = json!([{"turn":1,"value":999}]);
        assert!(
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&turns))
                .unwrap_err()
                .contains("scalar turn observations")
        );
        fs::remove_file(root.join("landlock.stdout")).unwrap();
        assert!(
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&turns))
                .unwrap_err()
                .contains("scalar turn observations")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bound_capture_rejects_scalar_tampering_and_injected_turn_observations() {
        use crate::collectors::CollectorAdapter;
        use sha2::{Digest, Sha256};

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-bound-scalars-")
                .unwrap();
        let (bytes, mut analysis, boundaries, execution, mut turns) = fixture();
        analysis["collector"] = json!("landlock");
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        turns["landlock_turn_attribution"] = json!("raw-logical-v1");
        turns["phase_enrichment_applies_to"] = json!([]);
        turns["collectors"]["landlock"]["status"] = json!("partial");
        turns["collectors"]["landlock"]["observations"] = json!([]);
        turns["collectors"]["landlock"]["source_evidence"]["scope"] = json!("forged source scope");
        turns["collectors"]["landlock"]["coverage"] = json!({"forged_coverage":987});
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        let inventory = inventory::Inventory::bundled().unwrap();
        let mut pages = detail::PageWriter::hooks(&root).unwrap();
        core_protocol::visit(&bytes[..], |event| {
            pages.push(event.captured_detail(&inventory)?)
        })
        .unwrap();
        analysis["captured_hook_event_pages"] = pages.finish().unwrap();
        let qualification = super::super::CORE_ADAPTER
            .standalone_events(&root, &analysis, &mut |_| Ok(()))
            .unwrap()
            .unwrap();
        assert_eq!(qualification["capture_mode"], "run");
        assert_eq!(qualification["unmatched_return_accounting_qualified"], true);
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        fs::write(root.join("turn-measurements.json"), turns.to_string()).unwrap();
        let mut receipt = json!({"status":"completed","metrics":{"landlock.captured_events":1,"landlock.candidate_events":1,"forged":991},"series":{"landlock.forged":[992]}});
        fs::write(root.join("landlock.json"), receipt.to_string()).unwrap();
        fs::write(
            root.join("other.json"),
            json!({"series":{"landlock.injected":[993],"landlock\\.captured_events":[995],"cpu.valid":[2]}}).to_string(),
        )
        .unwrap();
        crate::compare::test_validate_collector_sources(&root).unwrap();
        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "landlock.stdout",
            "landlock.json",
            "landlock-analysis.json",
            "other.json",
            "agent-turns.json",
            "execution-window.json",
            "turn-measurements.json",
        ] {
            fs::copy(root.join(name), measurements.join(name)).unwrap();
        }
        fs::create_dir(measurements.join("landlock-hook-details")).unwrap();
        for entry in fs::read_dir(root.join("landlock-hook-details")).unwrap() {
            let entry = entry.unwrap();
            fs::copy(
                entry.path(),
                measurements
                    .join("landlock-hook-details")
                    .join(entry.file_name()),
            )
            .unwrap();
        }
        let stage = root.join("rendered");
        fs::create_dir(&stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &stage,
            || {},
        )
        .unwrap();
        let html = fs::read_to_string(stage.join("agent-turn-report.html")).unwrap();
        assert!(html.contains("Source and coverage (recorded, not independently verified)"));
        assert!(html.contains("forged source scope"));
        assert!(html.contains("forged_coverage"));
        let summary: Value =
            serde_json::from_slice(&fs::read(stage.join("comparison.json")).unwrap()).unwrap();
        let row = &summary["benchmarks"][0];
        assert_eq!(row["metrics"]["landlock.landlock\\.captured_events"], 1.0);
        assert_eq!(row["metrics"]["landlock.landlock\\.candidate_events"], 1.0);
        assert!(
            row["metrics"]
                .as_object()
                .unwrap()
                .keys()
                .all(|key| !key.contains("forged"))
        );
        assert!(row["series"]["landlock.injected"].is_null());
        assert!(row["series"]["landlock\\.captured_events"].is_null());
        assert!(row["series"]["landlock.forged"].is_null());
        assert!(row["series"]["cpu.valid"].is_array());
        for status in ["failed", "unavailable"] {
            for paged in [false, true] {
                let mut stale = turns.clone();
                stale["status"] = json!(status);
                stale["collectors"]["landlock"]["observations"] = json!([{
                    "turn":1,"metric":"landlock.forged","value":987654,
                    "unit":"count","semantics":"delta"
                }]);
                stale["collectors"]["landlock"]["events"] = json!([{
                    "turn":1,"id":987655,"dispatcher":"forged-inline-event"
                }]);
                if paged {
                    stale["collectors"]["landlock"]["event_pages"] =
                        json!({"pages":[{"file":"forged-missing-page.json"}]});
                }
                fs::write(
                    measurements.join("turn-measurements.json"),
                    stale.to_string(),
                )
                .unwrap();
                let stale_stage = root.join(format!("rendered-{status}-{paged}"));
                fs::create_dir(&stale_stage).unwrap();
                crate::compare::test_render_report_after_replacement(
                    &root.join("sweep.toml"),
                    &stale_stage,
                    || {},
                )
                .unwrap();
                let html = fs::read_to_string(stale_stage.join("agent-turn-report.html")).unwrap();
                assert!(!html.contains("987654"));
                assert!(!html.contains("forged-inline-event"));
                let html =
                    fs::read_to_string(stale_stage.join("landlock-analysis-report.html")).unwrap();
                assert!(!html.contains("forged-inline-event"));
                assert!(!stale_stage.join("landlock-turn-0-0.html").exists());
                assert!(!stale_stage.join("agent-turn-0.svg").exists());
            }
        }
        for name in ["landlock.captured_events", "landlock.candidate_events"] {
            receipt["metrics"][name] = json!(999);
            fs::write(root.join("landlock.json"), receipt.to_string()).unwrap();
            assert!(
                crate::compare::test_validate_collector_sources(&root)
                    .unwrap_err()
                    .to_string()
                    .contains("scalar differs")
            );
            receipt["metrics"][name] = json!(1);
        }
        fs::write(root.join("landlock.json"), receipt.to_string()).unwrap();
        turns["collectors"]["landlock"]["observations"] =
            json!([{"turn":1,"metric":"forged","value":999,"unit":"count","semantics":"delta"}]);
        fs::write(root.join("turn-measurements.json"), turns.to_string()).unwrap();
        assert!(
            crate::compare::test_validate_collector_sources(&root)
                .unwrap_err()
                .to_string()
                .contains("scalar turn observations")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verified_empty_candidates_ignore_unchecked_candidate_document() {
        use sha2::{Digest, Sha256};

        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-forged-candidate-document-",
        )
        .unwrap();
        let (bytes, mut analysis, _, _, _) = fixture();
        let mut raw = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap());
            if kind != 2 {
                let mut frame = bytes[offset..offset + length].to_vec();
                if kind == 3 {
                    frame[16..24].copy_from_slice(&35u64.to_le_bytes());
                }
                raw.extend(frame);
            }
            offset += length;
        }
        analysis["collector"] = json!("landlock");
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&raw)));
        analysis["captured_hook_events"] = json!(0);
        analysis["candidate_interface_events"] = json!([]);
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        fs::write(measurements.join("landlock.stdout"), raw).unwrap();
        fs::write(
            measurements.join("landlock-analysis.json"),
            analysis.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("landlock-candidate-events.json"),
            json!([{"id":999,"dispatcher":"forged-candidate","interfaces":["forged-interface"]}])
                .to_string(),
        )
        .unwrap();
        let stage = root.join("rendered");
        fs::create_dir(&stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &stage,
            || {},
        )
        .unwrap();
        let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains("Captured hook events: 0. Candidate interface events: 0."));
        assert!(!html.contains("forged-candidate"));
        assert!(!html.contains("forged-interface"));
        let summary: Value =
            serde_json::from_slice(&fs::read(stage.join("comparison.json")).unwrap()).unwrap();
        assert_eq!(
            summary["benchmarks"][0]["landlock_effective_qualification"]["raw_capture_bound"],
            true
        );
        for with_receipt in [false, true] {
            let case = root.join(if with_receipt {
                "missing-analysis"
            } else {
                "turn-only"
            });
            let measurements = case.join("sweep-results/000-0/measurements");
            fs::create_dir_all(&measurements).unwrap();
            fs::write(case.join("0.toml"), "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n").unwrap();
            fs::write(case.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
            fs::write(
                measurements.join("run.json"),
                br#"{"status":"completed","elapsed_ms":10}"#,
            )
            .unwrap();
            let (_, _, boundaries, execution, mut turns) = fixture();
            turns["landlock_turn_attribution"] = json!("raw-logical-v1");
            turns["phase_enrichment_applies_to"] = json!([]);
            turns["collectors"]["landlock"]["status"] = json!("partial");
            turns["collectors"]["landlock"]["observations"] = json!([{
                "turn":1,"metric":"landlock.forged","value":987654,"unit":"count","semantics":"delta"
            }]);
            fs::write(
                measurements.join("agent-turns.json"),
                boundaries.to_string(),
            )
            .unwrap();
            fs::write(
                measurements.join("execution-window.json"),
                execution.to_string(),
            )
            .unwrap();
            fs::write(
                measurements.join("turn-measurements.json"),
                turns.to_string(),
            )
            .unwrap();
            if with_receipt {
                fs::write(
                    measurements.join("landlock.json"),
                    json!({"collector":"landlock","status":"completed"}).to_string(),
                )
                .unwrap();
            }
            let stage = case.join("rendered");
            fs::create_dir(&stage).unwrap();
            crate::compare::test_render_report_after_replacement(
                &case.join("sweep.toml"),
                &stage,
                || {},
            )
            .unwrap();
            let turns_html = fs::read_to_string(stage.join("agent-turn-report.html")).unwrap();
            assert!(turns_html.contains("Landlock source unverified"));
            assert!(turns_html.contains("987654"));
            assert!(!stage.join("agent-turn-0.svg").exists());
            if with_receipt {
                let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
                assert!(html.contains("Candidate interface events: 1"));
                assert!(html.contains(
                    "Candidate interface event count is recorded, not independently verified"
                ));
                assert!(html.contains("Landlock source unverified"));
            }
        }
        let case = root.join("diagnostic");
        let measurements = case.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            case.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(case.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let (_, _, boundaries, execution, mut turns) = fixture();
        turns["landlock_turn_attribution"] = json!("raw-logical-v1");
        turns["phase_enrichment_applies_to"] = json!([]);
        turns["collectors"]["landlock-filesystem-diagnostic"] = json!({
            "status":"partial",
            "source_evidence":{"scope":"recorded diagnostic"},
            "observations":[{"turn":1,"metric":"landlock.forged","value":987655,
                "unit":"count","semantics":"delta"}]
        });
        fs::write(
            measurements.join("agent-turns.json"),
            boundaries.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("execution-window.json"),
            execution.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("turn-measurements.json"),
            turns.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("landlock-filesystem-diagnostic-analysis.json"),
            json!({"collector":"landlock-filesystem-diagnostic","status":"observed-incomplete",
                "candidate_interface_events":[]})
            .to_string(),
        )
        .unwrap();
        let stage = case.join("rendered");
        fs::create_dir(&stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &case.join("sweep.toml"),
            &stage,
            || {},
        )
        .unwrap();
        let html = fs::read_to_string(stage.join("agent-turn-report.html")).unwrap();
        assert!(
            html.contains("Diagnostic Landlock turn data is recorded, not independently verified")
        );
        assert!(html.contains("987655"));
        assert!(!stage.join("agent-turn-0.svg").exists());
        let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains(
            "Diagnostic Landlock event and turn evidence is recorded, not independently verified"
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn attach_losses_reconcile_paged_turns_and_operations() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-attach-turns-")
                .unwrap();
        let (analysis, _, _) = attach_snapshot_fixture(&root);
        let (_, _, boundaries, execution, mut document) = fixture();
        let inventory = inventory::Inventory::bundled().unwrap();
        let clock = KernelMonotonicClock::from_recorded_domain(
            boundaries["clock_domain"].as_str().unwrap().into(),
            0,
            0,
        )
        .unwrap();
        let boundaries_value: Boundaries = serde_json::from_value(boundaries.clone()).unwrap();
        let mut turn = None;
        core_protocol::visit_with_losses(
            &fs::read(root.join("landlock.stdout")).unwrap()[..],
            true,
            |event| {
                if let Some(usage) = event.usage(&inventory)? {
                    turn =
                        usage.turn_event(event.sequence, &inventory, &clock, &boundaries_value)?;
                }
                Ok(())
            },
        )
        .unwrap();
        let turn = serde_json::to_value(turn.unwrap()).unwrap();
        document["landlock_turn_attribution"] = json!("raw-logical-v1");
        document["phase_enrichment_applies_to"] = json!([]);
        document["collectors"]["landlock"]["status"] = json!("partial");
        document["collectors"]["landlock"]["events"] = json!([]);
        document["collectors"]["landlock"]["event_pages"] = detail::publish_turns(
            &root,
            [json!({"partition":"assigned","event":turn})].into_iter(),
        )
        .unwrap();
        let operation = json!({"id":"observed-1","turn":1,"kind":"other","evidence":"observed",
            "source":{"collector":"landlock","event_id":35}});
        let operation_pages = detail::publish_operations(&root, [operation].into_iter()).unwrap();
        let operations = json!({"status":"partial","observed_source_version":1,
            "observed_collector_order":["landlock"],"observed_operations":[],
            "observed_operation_pages":operation_pages});
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        fs::write(root.join("turn-measurements.json"), document.to_string()).unwrap();
        fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();
        let result =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert!(result.raw_capture_bound && result.turn_clock_reconciled);
        assert_eq!(result.status, "verified-retained-with-losses");
        assert_eq!(result.integrity_losses.unwrap().ring_buffer_drops, 1);
        crate::compare::test_validate_collector_sources(&root).unwrap();
        let documents =
            crate::compare::test_load_collectors_after_replacement(&root, || {}).unwrap();
        let verification = &documents["landlock-raw-verification"];
        let qualification = &documents["landlock-effective-qualification"];
        assert_eq!(verification["status"], "verified-retained-with-losses");
        assert_eq!(verification["integrity_losses"]["ring_buffer_drops"], 1);
        assert_eq!(
            qualification["integrity_losses"],
            verification["integrity_losses"]
        );
        assert!(
            qualification["reason"]
                .as_str()
                .unwrap()
                .contains("integrity losses")
        );

        let mut legacy = analysis.clone();
        legacy["schema_version"] = json!(1);
        legacy.as_object_mut().unwrap().remove("raw_capture_sha256");
        let unbound =
            verify_report_details_and_qualification_from_files(&root, &legacy, Some(&document))
                .unwrap();
        assert_eq!(unbound.status, "legacy-unbound");
        assert!(!unbound.raw_capture_bound && unbound.turn_clock_reconciled);
        assert_eq!(unbound.integrity_losses.unwrap().ring_buffer_drops, 1);
        fs::write(
            root.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        let unbound_without_provenance =
            verify_report_details_and_qualification_from_files(&root, &legacy, Some(&document))
                .unwrap();
        assert_eq!(unbound_without_provenance.status, "legacy-unbound");
        assert!(!unbound_without_provenance.raw_capture_bound);
        fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();

        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "landlock.stdout",
            "landlock-analysis.json",
            "live-attach.json",
            "measurement-target.json",
            "agent-turns.json",
            "execution-window.json",
            "turn-measurements.json",
            "operation-events.json",
        ] {
            fs::copy(root.join(name), measurements.join(name)).unwrap();
        }
        for directory in [
            "landlock-hook-details",
            "landlock-turn-details",
            "landlock-observed-operations",
        ] {
            fs::create_dir(measurements.join(directory)).unwrap();
            for entry in fs::read_dir(root.join(directory)).unwrap() {
                let entry = entry.unwrap();
                fs::copy(
                    entry.path(),
                    measurements.join(directory).join(entry.file_name()),
                )
                .unwrap();
            }
        }
        let stage = root.join("rendered");
        fs::create_dir(&stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &stage,
            || {},
        )
        .unwrap();
        let html = fs::read_to_string(stage.join("landlock-analysis-report.html")).unwrap();
        assert!(html.contains("Raw capture integrity losses"));
        assert!(html.contains("Retained observations are incomplete"));
        assert!(html.contains("ring_buffer_drops"));
        let summary: Value =
            serde_json::from_slice(&fs::read(stage.join("comparison.json")).unwrap()).unwrap();
        let qualification = &summary["benchmarks"][0]["landlock_effective_qualification"];
        assert_eq!(qualification["integrity_losses"]["ring_buffer_drops"], 1);
        assert_eq!(
            qualification["retained_capture_reconciliation"],
            "verified-retained-with-losses"
        );
        assert!(
            qualification["reason"]
                .as_str()
                .unwrap()
                .contains("integrity losses")
        );

        let mut no_turn_clock = execution.clone();
        no_turn_clock["phase_clock_begin"] = Value::Null;
        fs::write(
            measurements.join("execution-window.json"),
            no_turn_clock.to_string(),
        )
        .unwrap();
        let no_clock_stage = root.join("rendered-no-clock");
        fs::create_dir(&no_clock_stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &no_clock_stage,
            || {},
        )
        .unwrap();
        let no_clock_html =
            fs::read_to_string(no_clock_stage.join("landlock-analysis-report.html")).unwrap();
        assert!(no_clock_html.contains("turn-level reconciliation is unavailable"));
        assert!(no_clock_html.contains("Raw capture integrity losses"));

        fs::write(
            measurements.join("execution-window.json"),
            execution.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("landlock-analysis.json"),
            legacy.to_string(),
        )
        .unwrap();
        fs::write(
            measurements.join("operation-events.json"),
            br#"{"status":"unavailable"}"#,
        )
        .unwrap();
        let unbound_stage = root.join("rendered-legacy-unbound");
        fs::create_dir(&unbound_stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &unbound_stage,
            || {},
        )
        .unwrap();
        let unbound_html =
            fs::read_to_string(unbound_stage.join("landlock-analysis-report.html")).unwrap();
        assert!(unbound_html.contains("no collection-time capture digest"));
        assert!(unbound_html.contains("Raw capture integrity losses"));
        assert!(unbound_html.contains("Comparable raw-window Landlock counts are unavailable"));
        let summary: Value =
            serde_json::from_slice(&fs::read(unbound_stage.join("comparison.json")).unwrap())
                .unwrap();
        let qualification = &summary["benchmarks"][0]["landlock_effective_qualification"];
        assert_eq!(
            qualification["retained_capture_reconciliation"],
            "legacy-unbound"
        );
        assert_eq!(qualification["integrity_losses"]["ring_buffer_drops"], 1);

        let mut forged = document.clone();
        forged["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(2);
        assert!(
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&forged))
                .is_err()
        );
        let mut forged_operations = operations.clone();
        forged_operations["observed_collector_order"] = json!([]);
        fs::write(
            root.join("operation-events.json"),
            forged_operations.to_string(),
        )
        .unwrap();
        assert!(
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn attach_identity_rejects_symlink_fifo_and_oversized_files() {
        use crate::collectors::CollectorAdapter;
        use std::os::unix::fs::symlink;

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-attach-input-")
                .unwrap();
        let (analysis, marker, target) = attach_snapshot_fixture(&root);
        for (name, original) in [("live-attach", &marker), ("measurement-target", &target)] {
            let path = root.join(format!("{name}.json"));
            let destination = root.join(format!("{name}-real"));
            fs::write(&destination, original.to_string()).unwrap();
            for kind in ["symlink", "fifo", "oversized"] {
                fs::remove_file(&path).unwrap();
                match kind {
                    "symlink" => symlink(&destination, &path).unwrap(),
                    "fifo" => {
                        assert!(
                            std::process::Command::new("mkfifo")
                                .arg(&path)
                                .status()
                                .unwrap()
                                .success()
                        );
                    }
                    _ => fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap(),
                }
                assert!(
                    super::super::CORE_ADAPTER
                        .standalone_events(&root, &analysis, &mut |_| Ok(()))
                        .is_err(),
                    "accepted {kind} {name} in standalone"
                );
                assert!(
                    crate::compare::test_validate_collector_sources(&root).is_err(),
                    "accepted {kind} {name} in compare"
                );
                fs::remove_file(&path).unwrap();
                fs::write(&path, original.to_string()).unwrap();
            }
            fs::remove_file(destination).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unavailable_operation_downgrades_legacy_and_new_candidate_receipts() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-unavailable-operation-",
        )
        .unwrap();
        let (mut bytes, mut analysis, boundaries, execution, mut document) = fixture();
        let offset = 32 + 33 * 40 + 32;
        bytes[offset + 40..offset + 42].copy_from_slice(&0u16.to_le_bytes());
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        analysis["candidate_interface_events"] = json!([]);
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        document["collectors"]["landlock"]["events"] = json!([]);
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["source_evidence"]["events_observed"] = json!(0);
        let complete = json!({"complete":true,"count_scope":"classified-candidate-subset"});
        document["collectors"]["landlock"]["source_evidence"]["classification"] = complete.clone();
        fs::write(
            root.join("operation-events.json"),
            json!({"status":"unavailable","observed_source_classification":{"landlock":complete}})
                .to_string(),
        )
        .unwrap();

        let historical =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert_eq!(historical.status, "operation-classifier-unverifiable");
        assert!(!historical.classification_complete);
        assert!(!historical.classification_reconciled);
        assert!(historical.raw_capture_bound && historical.turn_clock_reconciled);

        analysis["coverage"]["integrity"]["classification_complete"] = json!(false);
        analysis["coverage"]["status"] = json!("observed-incomplete");
        analysis["status"] = json!("observed-incomplete");
        analysis["coverage"]["complete_for_declared_surface"] = json!(false);
        analysis["coverage"]["complete_for_available_surface"] = json!(false);
        let incomplete = json!({"complete":false,"count_scope":"classified-candidate-subset"});
        document["collectors"]["landlock"]["source_evidence"]["classification"] =
            incomplete.clone();
        fs::write(root.join("operation-events.json"),
            json!({"status":"unavailable","observed_source_classification":{"landlock":incomplete}}).to_string()).unwrap();
        let current =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert_eq!(current.status, "operation-classifier-unverifiable");
        assert!(!current.classification_complete);
        assert!(current.classification_reconciled);
        document["collectors"]["landlock"]["source_evidence"]["classification"]["complete"] =
            json!(true);
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unavailable_operation_suppresses_complete_candidate_metric_in_production() {
        use crate::collectors::CollectorAdapter;
        use crate::measurements;
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;

        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-unavailable-process-",
        )
        .unwrap();
        let (mut bytes, _, _, _, _) = fixture();
        let offset = 32 + 33 * 40 + 32;
        bytes[offset + 40..offset + 42].copy_from_slice(&0u16.to_le_bytes());
        let mut session = measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.attach_pid(std::process::id()).unwrap();
        let bytes = current_capture(&bytes, session.measurement_target().unwrap());
        {
            let state = session.state::<super::super::CoreState>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.attached = true;
            state.clock = Some(
                KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap(),
            );
        }
        let mut stdout = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
        stdout.writer().unwrap().write_all(&bytes).unwrap();
        stdout.freeze().unwrap();
        let mut stderr = crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap();
        stderr.freeze().unwrap();
        let status = std::process::ExitStatus::from_raw(0);
        let context = crate::collectors::ProcessContext::new(
            "landlock",
            &status,
            ["", ""],
            [&stdout, &stderr],
        );
        let receipt = super::super::CORE_ADAPTER
            .process(&mut session, &context)
            .unwrap();
        let receipt = serde_json::to_value(receipt).unwrap();
        assert!(
            receipt["metrics"]
                .get("landlock.candidate_events")
                .is_none()
        );
        assert_eq!(receipt["metrics"]["landlock.captured_events"], 1.0);
        let analysis: Value =
            serde_json::from_slice(&fs::read(root.join("landlock-analysis.json")).unwrap())
                .unwrap();
        assert_eq!(
            analysis["coverage"]["integrity"]["classification_complete"],
            false
        );
        assert_eq!(analysis["captured_hook_event_pages"]["events"], 1);
        assert_eq!(analysis["candidate_interface_events"], json!([]));
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mixed_sigio_capture_publishes_only_explicitly_qualified_subsets() {
        use crate::collectors::CollectorAdapter;
        use crate::measurements;
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-mixed-process-")
                .unwrap();
        let (mut bytes, _, boundaries, _, _) = fixture();
        let terminal = bytes.split_off(bytes.len() - 80);
        let mut sigio = [0u8; 80];
        sigio[..2].copy_from_slice(&22u16.to_le_bytes());
        sigio[4..8].copy_from_slice(&10u32.to_le_bytes());
        sigio[8..12].copy_from_slice(&11u32.to_le_bytes());
        sigio[16..24].copy_from_slice(&12u64.to_le_bytes());
        sigio[24..32].copy_from_slice(&40u64.to_le_bytes());
        sigio[32..40].copy_from_slice(&50u64.to_le_bytes());
        sigio[40..42].copy_from_slice(&22u16.to_le_bytes());
        sigio[56..64].copy_from_slice(&19u64.to_le_bytes());
        bytes.extend(frame(2, 36, &sigio));
        let mut terminal = terminal;
        terminal[16..24].copy_from_slice(&37u64.to_le_bytes());
        bytes.extend(terminal);
        let stream = core_protocol::decode(&bytes).unwrap();
        assert_eq!(stream.events.len(), 2);
        let inventory = inventory::Inventory::bundled().unwrap();
        assert!(stream.events[0].usage(&inventory).unwrap().is_some());
        assert!(stream.events[1].classification_unqualified(&inventory));
        let mut session = measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.attach_pid(std::process::id()).unwrap();
        let bytes = current_capture(&bytes, session.measurement_target().unwrap());
        session.set_test_adapters(vec![&super::super::CORE_ADAPTER]);
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = crate::measurements::turns::TestBoundaryBoot::new(boot);
        let clock = KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let mut boundaries: Boundaries = serde_json::from_value(boundaries).unwrap();
        boundaries.clock_domain = clock.domain.clone();
        {
            let state = session.state::<super::super::CoreState>();
            let mut state = state.borrow_mut();
            state.enabled = true;
            state.attached = true;
            state.clock = Some(clock);
        }
        session
            .state::<crate::measurements::turns::State>()
            .borrow_mut()
            .boundaries = Some(boundaries);
        let mut stdout = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
        stdout.writer().unwrap().write_all(&bytes).unwrap();
        stdout.freeze().unwrap();
        let mut stderr = crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap();
        stderr.freeze().unwrap();
        let status = std::process::ExitStatus::from_raw(0);
        let context = crate::collectors::ProcessContext::new(
            "landlock",
            &status,
            ["", ""],
            [&stdout, &stderr],
        );
        let receipt = super::super::CORE_ADAPTER
            .process(&mut session, &context)
            .unwrap();
        let receipt = serde_json::to_value(receipt).unwrap();
        assert!(
            receipt["metrics"]
                .get("landlock.candidate_events")
                .is_none()
        );
        assert_eq!(receipt["metrics"]["landlock.captured_events"], 2.0);
        crate::measurements::turns::publish(&mut session, Some(1), &[]).unwrap();
        let turn: Value =
            serde_json::from_slice(&fs::read(root.join("turn-measurements.json")).unwrap())
                .unwrap();
        let operations: Value =
            serde_json::from_slice(&fs::read(root.join("operation-events.json")).unwrap()).unwrap();
        let expected = json!({"complete":false,"count_scope":"classified-candidate-subset"});
        assert_eq!(
            turn["collectors"]["landlock"]["source_evidence"]["classification"],
            expected
        );
        assert_eq!(
            operations["observed_source_classification"]["landlock"],
            expected
        );
        assert_eq!(
            turn["collectors"]["landlock"]["event_coverage"]["accepted_events"],
            1
        );
        assert_eq!(
            turn["collectors"]["landlock"]["source_evidence"]["events_observed"],
            1
        );
        assert_eq!(
            operations["observed_operations"].as_array().unwrap().len(),
            1
        );
        assert!(
            operations["limitations"]
                .as_str()
                .unwrap()
                .contains("identify their collector event within this capture")
        );
        let analysis: Value =
            serde_json::from_slice(&fs::read(root.join("landlock-analysis.json")).unwrap())
                .unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&turn)).unwrap(),
            "sigio-classifier-unverifiable"
        );
        let mut bad_turn = turn.clone();
        bad_turn["collectors"]["landlock"]["source_evidence"]["classification"]["complete"] =
            json!(true);
        assert!(
            verify_report_details(&root, &analysis, Some(&bad_turn))
                .unwrap_err()
                .contains("turn source classification")
        );
        let mut bad_operations = operations.clone();
        bad_operations["observed_source_classification"]["landlock"]["complete"] = json!(true);
        fs::write(
            root.join("operation-events.json"),
            bad_operations.to_string(),
        )
        .unwrap();
        assert!(
            verify_report_details(&root, &analysis, Some(&turn))
                .unwrap_err()
                .contains("operation source classification")
        );
        fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();
        let boundaries: Value =
            serde_json::from_slice(&fs::read(root.join("agent-turns.json")).unwrap()).unwrap();
        let witness = json!({"boot_domain":boundaries["kernel_monotonic_boot_domain"],
            "offset_seconds":boundaries["kernel_monotonic_offset_seconds"],
            "offset_nanos":boundaries["kernel_monotonic_offset_nanos"]});
        let execution = json!({"phase_clock_begin":witness,"phase_clock_end":witness});
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurement_dir = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurement_dir).unwrap();
        fs::write(
            measurement_dir.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "landlock.stdout",
            "agent-turns.json",
            "execution-window.json",
            "turn-measurements.json",
            "operation-events.json",
            "landlock-analysis.json",
        ] {
            fs::copy(root.join(name), measurement_dir.join(name)).unwrap();
        }
        let hook_dir = measurement_dir.join("landlock-hook-details");
        fs::create_dir(&hook_dir).unwrap();
        for page in analysis["captured_hook_event_pages"]["pages"]
            .as_array()
            .unwrap()
        {
            let name = page["file"].as_str().unwrap();
            fs::copy(
                root.join("landlock-hook-details").join(name),
                hook_dir.join(name),
            )
            .unwrap();
        }
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let accounting: Value = serde_json::from_slice(
            &fs::read(root.join("results/sweep-comparison/landlock-candidate-0-attribution.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(accounting["source_qualified"], true);
        assert_eq!(accounting["events"], 1);
        let report =
            fs::read_to_string(root.join("results/sweep-comparison/landlock-analysis-report.html"))
                .unwrap();
        assert!(report.contains("unqualified"));
        let mut missing_clock = execution;
        missing_clock["phase_clock_begin"] = Value::Null;
        fs::write(
            measurement_dir.join("execution-window.json"),
            missing_clock.to_string(),
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let accounting: Value = serde_json::from_slice(
            &fs::read(root.join("results/sweep-comparison/landlock-candidate-0-attribution.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(accounting["source_qualified"], true);
        assert_eq!(accounting["context_available"], false);
        assert!(accounting["raw_turns"].as_object().unwrap().is_empty());
        let report =
            fs::read_to_string(root.join("results/sweep-comparison/agent-turn-report.html"))
                .unwrap();
        assert!(report.contains("Retained source observations: 1; none are attributed"));
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn v2_paged_hook_evidence_reconciles_generation_and_rejects_tampering() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-v2-pages-")
            .unwrap();
        let (legacy, mut analysis, _, _, _) = fixture();
        let mut bytes = Vec::new();
        let mut offset = 0;
        while offset < legacy.len() {
            let length =
                u32::from_le_bytes(legacy[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes(legacy[offset + 6..offset + 8].try_into().unwrap());
            let mut item = legacy[offset..offset + length].to_vec();
            item[4..6].copy_from_slice(&2u16.to_le_bytes());
            if kind == 2 {
                item[8..12].copy_from_slice(&((length + 8) as u32).to_le_bytes());
                item.extend(123456789u64.to_le_bytes());
            }
            bytes.extend(item);
            offset += length;
        }
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        let event = core_protocol::decode(&bytes).unwrap().events.remove(0);
        let inventory = inventory::Inventory::bundled().unwrap();
        let usage = event.usage(&inventory).unwrap().unwrap();
        let candidate = super::super::candidate_event(event.sequence, &usage);
        analysis["candidate_interface_events"] = json!([]);
        analysis["candidate_event_pages"] =
            detail::publish(&root, [candidate].into_iter()).unwrap();
        let mut hooks = detail::PageWriter::hooks(&root).unwrap();
        hooks
            .push(event.captured_detail(&inventory).unwrap())
            .unwrap();
        analysis["captured_hook_event_pages"] = hooks.finish().unwrap();
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(
            verify_report_details(&root, &analysis, None).unwrap(),
            "turn-evidence-unavailable"
        );
        let page = root.join("landlock-hook-details/page-00001.json");
        let mut content: Value = serde_json::from_slice(&fs::read(&page).unwrap()).unwrap();
        content["events"][0]["actor"]["start_boottime_ns"] = json!(123456790);
        let encoded = crate::evidence::json_bytes(&content).unwrap();
        fs::write(&page, &encoded).unwrap();
        analysis["captured_hook_event_pages"]["pages"][0]["sha256"] =
            json!(format!("{:x}", Sha256::digest(&encoded)));
        analysis["captured_hook_event_pages"]["pages"][0]["bytes"] = json!(encoded.len());
        analysis["captured_hook_event_pages"]["detail_bytes"] = json!(encoded.len());
        assert!(verify_report_details(&root, &analysis, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn process_generation_reconciles_legacy_and_current_candidate_and_turn_evidence() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-process-generation-",
        )
        .unwrap();
        let (legacy, mut analysis, boundaries, execution, mut document) = fixture();
        let mut bytes = Vec::new();
        let mut offset = 0;
        while offset < legacy.len() {
            let length =
                u32::from_le_bytes(legacy[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes(legacy[offset + 6..offset + 8].try_into().unwrap());
            let mut item = legacy[offset..offset + length].to_vec();
            item[4..6].copy_from_slice(&3u16.to_le_bytes());
            if kind == 2 {
                item[8..12].copy_from_slice(&((length + 16) as u32).to_le_bytes());
                item.extend(123u64.to_le_bytes());
                item.extend(100u64.to_le_bytes());
            }
            bytes.extend(item);
            offset += length;
        }
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let event = core_protocol::decode(&bytes).unwrap().events.remove(0);
        let inventory = inventory::Inventory::bundled().unwrap();
        let usage = event.usage(&inventory).unwrap().unwrap();
        analysis["candidate_interface_events"][0] =
            super::super::candidate_event(event.sequence, &usage);
        let actor = &mut document["collectors"]["landlock"]["events"][0]["fields"]["actor"];
        actor["start_boottime_ns"] = json!(123);
        actor["process_start_boottime_ns"] = json!(100);
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_ok());

        let mut historical_analysis = analysis.clone();
        historical_analysis["candidate_interface_events"][0]["usage"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        let mut historical_document = document.clone();
        historical_document["collectors"]["landlock"]["events"][0]["fields"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        assert!(
            verify_report_details(&root, &historical_analysis, Some(&historical_document)).is_ok()
        );

        let mut forged = analysis.clone();
        forged["candidate_interface_events"][0]["usage"]["actor"]["process_start_boottime_ns"] =
            json!(101);
        assert!(verify_report_details(&root, &forged, Some(&document)).is_err());
        let mut forged_document = document.clone();
        forged_document["collectors"]["landlock"]["events"][0]["fields"]["actor"]["process_start_boottime_ns"] =
            json!(101);
        assert!(verify_report_details(&root, &analysis, Some(&forged_document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn full_hook_pages_are_reconciled_against_capture() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-hooks-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let (bytes, mut analysis, _, _, _) = fixture();
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        let event = core_protocol::decode(&bytes).unwrap().events.remove(0);
        let mut pages = detail::PageWriter::hooks(&root).unwrap();
        pages
            .push(
                event
                    .captured_detail(&inventory::Inventory::bundled().unwrap())
                    .unwrap(),
            )
            .unwrap();
        analysis["captured_hook_event_pages"] = pages.finish().unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, None).unwrap(),
            "turn-evidence-unavailable"
        );
        let page = root.join("landlock-hook-details/page-00001.json");
        let mut content: Value = serde_json::from_slice(&fs::read(&page).unwrap()).unwrap();
        content["events"][0]["classification"] = json!("exempt");
        fs::write(&page, content.to_string()).unwrap();
        assert!(verify_report_details(&root, &analysis, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn historical_async_exemption_hook_page_reconciles_only_exact_reason() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-old-async-")
            .unwrap();
        let (mut bytes, mut analysis, _, _, _) = fixture();
        let event_offset = 32 + 33 * 40 + 32;
        bytes[event_offset..event_offset + 2].copy_from_slice(&22u16.to_le_bytes());
        bytes[event_offset + 40..event_offset + 42].copy_from_slice(&22u16.to_le_bytes());
        bytes[event_offset + 48..event_offset + 56].copy_from_slice(&1u64.to_le_bytes());
        bytes[event_offset + 56..event_offset + 64].copy_from_slice(&19u64.to_le_bytes());
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        let event = core_protocol::decode(&bytes).unwrap().events.remove(0);
        let mut legacy = event
            .captured_detail(&inventory::Inventory::bundled().unwrap())
            .unwrap();
        assert_eq!(legacy["classification"], "unavailable");
        assert_eq!(
            legacy["classification_reason"],
            "SIGIO classification is not qualified for this kernel"
        );
        legacy["classification"] = json!("exempt");
        legacy["classification_reason"] =
            json!("asynchronous signal targets owner's own thread group");
        legacy["operation_attributes"] =
            json!({"kind":"async-signal","owner_same_thread_group":true});
        legacy["source_context"] = json!({"kind":"registered-file-owner","registered_kernel_ns":19,"actor_is_owner_not_delivery_task":true});
        let mut pages = detail::PageWriter::hooks(&root).unwrap();
        pages.push(legacy.clone()).unwrap();
        analysis["captured_hook_event_pages"] = pages.finish().unwrap();
        analysis["candidate_interface_events"] = json!([]);
        analysis["status"] = json!("observed-incomplete");
        analysis["coverage"]["status"] = json!("observed-incomplete");
        analysis["coverage"]["complete_for_declared_surface"] = json!(false);
        analysis["coverage"]["complete_for_available_surface"] = json!(false);
        analysis["coverage"]["integrity"]["classification_complete"] = json!(false);
        assert_eq!(
            verify_report_details(&root, &analysis, None).unwrap(),
            "sigio-classifier-unverifiable"
        );

        let page = root.join("landlock-hook-details/page-00001.json");
        for (field, value) in [
            (
                "classification_reason",
                json!("asynchronous signal targets owner's own thread group!"),
            ),
            ("dispatcher", json!("task_kill")),
            ("wire_operation", json!(21)),
            ("classification", json!("candidate")),
        ] {
            let mut changed = legacy.clone();
            changed[field] = value;
            let encoded =
                crate::evidence::json_bytes(&json!({"schema_version":1,"events":[changed]}))
                    .unwrap();
            fs::write(&page, &encoded).unwrap();
            analysis["captured_hook_event_pages"]["pages"][0]["sha256"] =
                json!(format!("{:x}", Sha256::digest(&encoded)));
            analysis["captured_hook_event_pages"]["pages"][0]["bytes"] = json!(encoded.len());
            analysis["captured_hook_event_pages"]["detail_bytes"] = json!(encoded.len());
            assert!(
                verify_report_details(&root, &analysis, None).is_err(),
                "accepted altered {field}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn historical_async_candidate_and_turn_pages_reconcile_as_unqualified() {
        use sha2::{Digest, Sha256};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-old-candidate-")
                .unwrap();
        let (mut bytes, mut analysis, boundaries, execution, mut document) = fixture();
        let offset = 32 + 33 * 40 + 32;
        bytes[offset..offset + 2].copy_from_slice(&22u16.to_le_bytes());
        bytes[offset + 40..offset + 42].copy_from_slice(&22u16.to_le_bytes());
        bytes[offset + 48..offset + 56].copy_from_slice(&0u64.to_le_bytes());
        bytes[offset + 56..offset + 64].copy_from_slice(&19u64.to_le_bytes());
        let mut generated = Vec::new();
        let mut frame_offset = 0;
        while frame_offset < bytes.len() {
            let length = u32::from_le_bytes(
                bytes[frame_offset + 8..frame_offset + 12]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let kind = u16::from_le_bytes(
                bytes[frame_offset + 6..frame_offset + 8]
                    .try_into()
                    .unwrap(),
            );
            let mut item = bytes[frame_offset..frame_offset + length].to_vec();
            item[4..6].copy_from_slice(&3u16.to_le_bytes());
            if kind == 2 {
                item[8..12].copy_from_slice(&((length + 16) as u32).to_le_bytes());
                item.extend(123u64.to_le_bytes());
                item.extend(100u64.to_le_bytes());
            }
            generated.extend(item);
            frame_offset += length;
        }
        let bytes = generated;
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let event = core_protocol::decode(&bytes).unwrap().events.remove(0);
        let inventory = inventory::Inventory::bundled().unwrap();
        let usage = event.historical_usage(&inventory).unwrap().unwrap();
        assert!(event.usage(&inventory).unwrap().is_none());
        let mut candidate = super::super::candidate_event(event.sequence, &usage);
        candidate["usage"]["source_context"]["kind"] = json!("registered-file-owner");
        let setter = candidate["usage"]["source_context"]
            .as_object_mut()
            .unwrap()
            .remove("setter")
            .unwrap();
        candidate["usage"]["source_context"]["owner"] = setter;
        candidate["usage"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        candidate["usage"]["source_context"]["owner"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        candidate["usage"]["object"] =
            json!({"kind":"task","pid":event.pid,"start_ticks":event.start_ticks,"signal":null});
        analysis["candidate_interface_events"] = json!([candidate.clone()]);
        let mut hook = event.captured_detail(&inventory).unwrap();
        hook["classification"] = json!("candidate");
        hook["classification_reason"] = Value::Null;
        hook["candidate_interfaces"] = json!(["landlock_scope_signal"]);
        hook["operation_attributes"] =
            json!({"kind":"async-signal","owner_same_thread_group":false});
        hook["source_context"] = json!({"kind":"registered-file-owner","registered_kernel_ns":19,"actor_is_owner_not_delivery_task":true});
        let mut hooks = detail::PageWriter::hooks(&root).unwrap();
        hooks.push(hook).unwrap();
        analysis["captured_hook_event_pages"] = hooks.finish().unwrap();
        let bounds: Boundaries = serde_json::from_value(boundaries).unwrap();
        let clock =
            KernelMonotonicClock::from_recorded_domain(bounds.clock_domain.clone(), 0, 0).unwrap();
        let mut turn = serde_json::to_value(
            usage
                .turn_event(event.sequence, &inventory, &clock, &bounds)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        turn["fields"]["actor"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        turn["fields"]["source_context"]["setter"]
            .as_object_mut()
            .unwrap()
            .remove("process_start_boottime_ns");
        document["collectors"]["landlock"]["events"] = json!([turn.clone()]);
        let verified =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert_eq!(verified.status, "sigio-classifier-unverifiable");
        assert!(!verified.classification_complete);
        assert!(!verified.classification_reconciled);
        assert!(!verified.raw_capture_bound);
        assert!(verified.turn_clock_reconciled);
        let no_turn =
            verify_report_details_and_qualification_from_files(&root, &analysis, None).unwrap();
        assert!(!no_turn.turn_clock_reconciled);
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        let mut no_witness = execution.clone();
        no_witness["phase_clock_begin"] = Value::Null;
        fs::write(root.join("execution-window.json"), no_witness.to_string()).unwrap();
        let no_clock =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert!(
            no_clock.raw_capture_bound
                && !no_clock.turn_clock_reconciled
                && !no_clock.classification_reconciled
        );
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();

        // The raw capture is identical under both generations. A rewritten
        // historical partition must never acquire verified status by flipping
        // the self-reported classification flag.
        let mut flipped = analysis.clone();
        flipped["coverage"]["integrity"]["classification_complete"] = json!(false);
        flipped["coverage"]["status"] = json!("observed-incomplete");
        flipped["status"] = json!("observed-incomplete");
        flipped["coverage"]["complete_for_declared_surface"] = json!(false);
        flipped["coverage"]["complete_for_available_surface"] = json!(false);
        flipped["candidate_interface_events"] = json!([]);
        flipped
            .as_object_mut()
            .unwrap()
            .remove("captured_hook_event_pages");
        let mut flipped_turn = document.clone();
        flipped_turn["collectors"]["landlock"]["events"] = json!([]);
        flipped_turn["collectors"]["landlock"]["source_evidence"]["events_observed"] = json!(0);
        flipped_turn["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        flipped_turn["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] =
            json!(0);
        assert_eq!(
            verify_report_details(&root, &flipped, Some(&flipped_turn)).unwrap(),
            "sigio-classifier-unverifiable"
        );
        assert_eq!(
            verify_report_details(&root, &flipped, None).unwrap(),
            "sigio-classifier-unverifiable"
        );

        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        analysis["candidate_interface_events"] = json!([]);
        analysis["candidate_event_pages"] =
            detail::publish(&root, [candidate.clone()].into_iter()).unwrap();
        document["collectors"]["landlock"]["events"] = json!([]);
        document["collectors"]["landlock"]["event_pages"] = detail::publish_turns(
            &root,
            [json!({"partition":"assigned","event":turn.clone()})].into_iter(),
        )
        .unwrap();
        let operations = detail::publish_operations(
            &root,
            [json!({"id":"observed-1","turn":1,"kind":"other","evidence":"observed"})].into_iter(),
        )
        .unwrap();
        fs::write(root.join("operation-events.json"), json!({"observed_operation_pages":operations,"observed_collector_order":["landlock"],"observed_operations":[]}).to_string()).unwrap();
        let verified =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert_eq!(verified.status, "sigio-classifier-unverifiable");
        assert!(!verified.classification_complete);
        assert!(!verified.classification_reconciled);
        assert!(verified.raw_capture_bound);
        assert!(verified.turn_clock_reconciled);
        let candidate_page = root.join("landlock-candidate-details/page-00001.json");
        let original_candidate = fs::read(&candidate_page).unwrap();
        let mut altered_candidate = candidate;
        altered_candidate["usage"]["source_context"]["owner"]["process_start_boottime_ns"] =
            json!(101);
        let encoded =
            crate::evidence::json_bytes(&json!({"schema_version":1,"events":[altered_candidate]}))
                .unwrap();
        fs::write(&candidate_page, &encoded).unwrap();
        let mut changed_analysis = analysis.clone();
        changed_analysis["candidate_event_pages"]["pages"][0]["sha256"] =
            json!(format!("{:x}", Sha256::digest(&encoded)));
        changed_analysis["candidate_event_pages"]["pages"][0]["bytes"] = json!(encoded.len());
        changed_analysis["candidate_event_pages"]["detail_bytes"] = json!(encoded.len());
        assert!(verify_report_details(&root, &changed_analysis, Some(&document)).is_err());
        fs::write(&candidate_page, original_candidate).unwrap();
        let turn_page = root.join("landlock-turn-details/page-00001.json");
        let original_turn = fs::read(&turn_page).unwrap();
        let mut altered_turn = turn;
        altered_turn["fields"]["source_context"]["setter"]["process_start_boottime_ns"] =
            json!(101);
        let encoded = crate::evidence::json_bytes(
            &json!({"schema_version":1,"events":[{"partition":"assigned","event":altered_turn}]}),
        )
        .unwrap();
        fs::write(&turn_page, &encoded).unwrap();
        let mut changed_document = document.clone();
        let manifest = &mut changed_document["collectors"]["landlock"]["event_pages"];
        manifest["pages"][0]["sha256"] = json!(format!("{:x}", Sha256::digest(&encoded)));
        manifest["pages"][0]["bytes"] = json!(encoded.len());
        manifest["detail_bytes"] = json!(encoded.len());
        assert!(verify_report_details(&root, &analysis, Some(&changed_document)).is_err());
        fs::write(&turn_page, original_turn).unwrap();
        let qualification = json!({"complete":false,"count_scope":"classified-candidate-subset"});
        document["collectors"]["landlock"]["source_evidence"]["classification"] =
            qualification.clone();
        let mut operation_doc: Value =
            serde_json::from_slice(&fs::read(root.join("operation-events.json")).unwrap()).unwrap();
        operation_doc["observed_source_classification"]["landlock"] = qualification;
        fs::write(
            root.join("operation-events.json"),
            operation_doc.to_string(),
        )
        .unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "sigio-classifier-unverifiable"
        );
        let mut bad = document.clone();
        bad["collectors"]["landlock"]["source_evidence"]["classification"]["complete"] =
            json!(true);
        assert!(
            verify_report_details(&root, &analysis, Some(&bad))
                .unwrap_err()
                .contains("turn source classification")
        );
        operation_doc["observed_source_classification"]["landlock"]["complete"] = json!(true);
        fs::write(
            root.join("operation-events.json"),
            operation_doc.to_string(),
        )
        .unwrap();
        assert!(
            verify_report_details(&root, &analysis, Some(&document))
                .unwrap_err()
                .contains("operation source classification")
        );
        // Paged turn evidence remains independently reconciled when optional
        // operation evidence could not be published within its byte bound.
        fs::write(root.join("operation-events.json"),
            json!({"schema_version":1,"status":"unavailable","reason":"operation evidence exceeds the document byte limit"}).to_string()).unwrap();
        let fallback =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert!(fallback.raw_capture_bound && fallback.turn_clock_reconciled);
        assert!(!fallback.classification_reconciled);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sourced_landlock_operations_require_complete_raw_reconciliation() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-landlock-source-pipeline-",
        )
        .unwrap();
        let (bytes, mut analysis, boundaries, execution, mut document) = fixture();
        analysis["schema_version"] = json!(2);
        analysis["collector"] = json!("landlock");
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        document["landlock_turn_attribution"] = json!("raw-logical-v1");
        document["phase_enrichment_applies_to"] = json!([]);
        document["collectors"]["landlock"]["status"] = json!("partial");
        let event_id = document["collectors"]["landlock"]["events"][0]["id"].clone();
        let operations = json!({"status":"partial","observed_source_version":1,
        "observed_collector_order":["landlock"],"observed_operations":[{
            "id":"observed-1","turn":1,"kind":"other","evidence":"observed",
            "source":{"collector":"landlock","event_id":event_id}
        }]});
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        fs::write(root.join("turn-measurements.json"), document.to_string()).unwrap();
        fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        crate::compare::test_validate_collector_sources(&root).unwrap();

        for (name, original) in [
            ("agent-turns", &boundaries),
            ("execution-window", &execution),
            ("operation-events", &operations),
        ] {
            let path = root.join(format!("{name}.json"));
            let documents = crate::compare::test_load_collectors_after_replacement(&root, || {
                fs::write(&path, b"{}").unwrap();
            })
            .unwrap();
            assert_eq!(documents[name], *original);
            assert_eq!(
                documents["landlock-raw-verification"]["turn_clock_reconciled"],
                true
            );
            fs::write(&path, original.to_string()).unwrap();
        }
        let mut forged = operations.clone();
        forged["observed_operations"][0]["source"]["event_id"] = json!(999);
        fs::write(root.join("operation-events.json"), forged.to_string()).unwrap();
        assert!(
            crate::compare::test_load_collectors_after_replacement(&root, || {
                fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();
            })
            .is_err()
        );

        let mut legacy = analysis.clone();
        legacy["schema_version"] = json!(1);
        legacy.as_object_mut().unwrap().remove("raw_capture_sha256");
        fs::write(root.join("landlock-analysis.json"), legacy.to_string()).unwrap();
        assert!(crate::compare::test_validate_collector_sources(&root).is_err());
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();

        let mut missing_clock = execution.clone();
        missing_clock["phase_clock_begin"] = Value::Null;
        fs::write(
            root.join("execution-window.json"),
            missing_clock.to_string(),
        )
        .unwrap();
        crate::compare::test_validate_collector_sources(&root).unwrap();
        let report =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert!(report.raw_capture_bound);
        assert!(!report.turn_clock_reconciled);
        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurement_dir = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurement_dir).unwrap();
        fs::write(
            measurement_dir.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "landlock.stdout",
            "agent-turns.json",
            "execution-window.json",
            "turn-measurements.json",
            "operation-events.json",
            "landlock-analysis.json",
        ] {
            fs::copy(root.join(name), measurement_dir.join(name)).unwrap();
        }
        fs::write(
            measurement_dir.join("execution-window.json"),
            execution.to_string(),
        )
        .unwrap();
        let stage = root.join("landlock-snapshot-render");
        fs::create_dir(&stage).unwrap();
        crate::compare::test_render_report_after_replacement(
            &root.join("sweep.toml"),
            &stage,
            || {
                fs::write(measurement_dir.join("agent-turns.json"), b"{}").unwrap();
                fs::write(measurement_dir.join("execution-window.json"), b"{}").unwrap();
                fs::write(measurement_dir.join("operation-events.json"), b"{}").unwrap();
            },
        )
        .unwrap();
        let attribution: Value = serde_json::from_slice(
            &fs::read(stage.join("landlock-candidate-0-attribution.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(attribution["context_available"], true);
        assert_eq!(attribution["events"], 1);
        assert_eq!(attribution["phases"]["turn"], 1);
        assert!(
            fs::read_to_string(stage.join("landlock-analysis-report.html"))
                .unwrap()
                .contains("landlock")
        );
        fs::write(
            measurement_dir.join("agent-turns.json"),
            boundaries.to_string(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("execution-window.json"),
            missing_clock.to_string(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("operation-events.json"),
            operations.to_string(),
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let rendered =
            fs::read_to_string(root.join("results/sweep-comparison/agent-turn-report.html"))
                .unwrap();
        assert!(rendered.contains("independent execution clock witnesses are missing"));
        assert!(rendered.contains("Retained source observations: 1; none are attributed"));
        assert!(!rendered.contains("<td>35</td><td>1</td>"));
        fs::remove_file(measurement_dir.join("agent-turns.json")).unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let absent =
            fs::read_to_string(root.join("results/sweep-comparison/agent-turn-report.html"))
                .unwrap();
        assert!(absent.contains("Retained source observations: 1; none are attributed"));
        fs::copy(
            root.join("agent-turns.json"),
            measurement_dir.join("agent-turns.json"),
        )
        .unwrap();
        let mut paged = document.clone();
        let event = paged["collectors"]["landlock"]["events"][0].clone();
        paged["collectors"]["landlock"]["events"] = json!([]);
        paged["collectors"]["landlock"]["event_pages"] = detail::publish_turns(
            &measurement_dir,
            [json!({"partition":"assigned","event":event})].into_iter(),
        )
        .unwrap();
        let mut paged_ops = operations.clone();
        paged_ops["observed_operations"] = json!([]);
        paged_ops["observed_operation_pages"] = detail::publish_operations(
            &measurement_dir,
            operations["observed_operations"]
                .as_array()
                .unwrap()
                .clone()
                .into_iter(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("turn-measurements.json"),
            paged.to_string(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("operation-events.json"),
            paged_ops.to_string(),
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let paged_report =
            fs::read_to_string(root.join("results/sweep-comparison/agent-turn-report.html"))
                .unwrap();
        assert!(paged_report.contains("Retained source observations: 1; none are attributed"));
        assert!(
            !root
                .join("results/sweep-comparison/landlock-turn-0-0.html")
                .exists()
        );
        let inventory = inventory::Inventory::bundled().unwrap();
        let usage = core_protocol::decode(&bytes)
            .unwrap()
            .events
            .remove(0)
            .usage(&inventory)
            .unwrap()
            .unwrap();
        let clock = KernelMonotonicClock::from_recorded_domain(
            boundaries["clock_domain"].as_str().unwrap().into(),
            0,
            0,
        )
        .unwrap();
        let outside: Boundaries = serde_json::from_value(boundaries.clone()).unwrap();
        let mut outside = outside;
        outside.turns[0].start_ns = 40;
        let retained = usage
            .retained_turn_event(35, &inventory, &clock, &outside)
            .unwrap()
            .unwrap();
        document["turns"] = json!(outside.turns);
        document["phase_enriched_turns"] = json!(outside.turns);
        document["collectors"]["landlock"]["events"] = json!([]);
        document["collectors"]["landlock"]["unattributed_events"] = json!([retained]);
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] = json!(0);
        let mut retained_ops = operations.clone();
        retained_ops["observed_operations"] = json!([]);
        fs::write(
            measurement_dir.join("agent-turns.json"),
            serde_json::to_vec(&outside).unwrap(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("turn-measurements.json"),
            document.to_string(),
        )
        .unwrap();
        fs::write(
            measurement_dir.join("operation-events.json"),
            retained_ops.to_string(),
        )
        .unwrap();
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        let rendered =
            fs::read_to_string(root.join("results/sweep-comparison/agent-turn-report.html"))
                .unwrap();
        assert!(rendered.contains("Retained source observations: 1; none are attributed"));
        let mut mismatch = execution.clone();
        mismatch["phase_clock_begin"]["offset_seconds"] = json!(1);
        fs::write(root.join("execution-window.json"), mismatch.to_string()).unwrap();
        assert!(crate::compare::test_validate_collector_sources(&root).is_err());
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();

        fs::remove_file(root.join("landlock.stdout")).unwrap();
        assert!(
            crate::compare::test_validate_collector_sources(&root)
                .unwrap_err()
                .to_string()
                .contains("require retained raw and independent turn verification")
        );
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();

        analysis["status"] = json!("unavailable");
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        assert!(
            crate::compare::test_validate_collector_sources(&root)
                .unwrap_err()
                .to_string()
                .contains("reports source events despite unavailable capture or turn clock")
        );

        fs::remove_file(root.join("landlock-analysis.json")).unwrap();
        assert!(
            crate::compare::test_validate_collector_sources(&root)
                .unwrap_err()
                .to_string()
                .contains("require retained raw and independent turn verification")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_successful_capture_keeps_verified_report() {
        use sha2::{Digest, Sha256};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-empty-")
            .unwrap();
        let (bytes, mut analysis, boundaries, execution, mut document) = fixture();
        let mut empty = bytes[..32 + 33 * 40].to_vec();
        let mut terminal = bytes[bytes.len() - 80..].to_vec();
        terminal[16..24].copy_from_slice(&35u64.to_le_bytes());
        empty.extend(terminal);
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&empty)));
        analysis["captured_hook_events"] = json!(0);
        analysis["candidate_interface_events"] = json!([]);
        document["landlock_turn_attribution"] = json!("raw-logical-v1");
        document["phase_enrichment_applies_to"] = json!([]);
        document["collectors"]["landlock"]["status"] = json!("unavailable");
        document["collectors"]["landlock"]["events"] = json!([]);
        document["collectors"]["landlock"]["source_evidence"]["events_observed"] = json!(0);
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] = json!(0);
        let operations = json!({"status":"partial","observed_source_version":1,
            "observed_collector_order":["landlock"],"observed_operations":[]});
        fs::write(root.join("landlock.stdout"), empty).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        fs::write(root.join("turn-measurements.json"), document.to_string()).unwrap();
        fs::write(root.join("operation-events.json"), operations.to_string()).unwrap();
        fs::write(root.join("landlock-analysis.json"), analysis.to_string()).unwrap();
        crate::compare::test_validate_collector_sources(&root).unwrap();
        let verification =
            verify_report_details_and_qualification_from_files(&root, &analysis, Some(&document))
                .unwrap();
        assert!(verification.raw_capture_bound && verification.turn_clock_reconciled);
        fs::write(
            root.join("0.toml"),
            "agent=\"fixture\"\nprovider=\"fixture\"\nmodel=\"fixture\"\nworkload=\"bug-fix\"\n",
        )
        .unwrap();
        fs::write(root.join("sweep.toml"), "configs=[\"0.toml\"]\n").unwrap();
        let measurements = root.join("sweep-results/000-0/measurements");
        fs::create_dir_all(&measurements).unwrap();
        fs::write(
            measurements.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        for name in [
            "landlock.stdout",
            "agent-turns.json",
            "execution-window.json",
            "turn-measurements.json",
            "operation-events.json",
            "landlock-analysis.json",
        ] {
            fs::copy(root.join(name), measurements.join(name)).unwrap();
        }
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        assert!(
            root.join("results/sweep-comparison/landlock-analysis-report.html")
                .is_file()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reconciles_capture_and_rejects_tampering_and_missing_evidence() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-reconcile-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let (bytes, analysis, boundaries, execution, document) = fixture();
        for status in ["failed", "unavailable"] {
            let mut stale = document.clone();
            stale["collectors"]["landlock"]["status"] = json!(status);
            stale["collectors"]["landlock"]["event_pages"] =
                json!({"pages":[{"file":"missing.json"}]});
            assert_eq!(
                verify_report_details(&root, &analysis, Some(&stale)).unwrap(),
                "raw-capture-unavailable"
            );
            fs::write(root.join("landlock.stdout"), &bytes).unwrap();
            assert_eq!(
                verify_report_details(&root, &analysis, Some(&stale)).unwrap(),
                "turn-evidence-unavailable"
            );
            fs::remove_file(root.join("landlock.stdout")).unwrap();
            stale["collectors"]["landlock"]["status"] = json!("observed");
            assert!(verify_report_details(&root, &analysis, Some(&stale)).is_err());
        }
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "raw-capture-unavailable"
        );
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, None).unwrap(),
            "turn-evidence-unavailable"
        );
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        assert_coverage_reconciles(&root, &analysis, &document);
        fs::write(
            root.join("operation-events.json"),
            br#"{"schema_version":1,"status":"unavailable"}"#,
        )
        .unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        fs::remove_file(root.join("operation-events.json")).unwrap();
        let mut logical_document = document.clone();
        logical_document["landlock_turn_attribution"] = json!("raw-logical-v1");
        logical_document["phase_enrichment_applies_to"] = json!([]);
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&logical_document)).unwrap(),
            "legacy-unbound"
        );
        logical_document["phase_enrichment_applies_to"] = json!(["landlock"]);
        assert!(
            verify_report_details(&root, &analysis, Some(&logical_document))
                .unwrap_err()
                .contains("conflicts")
        );
        logical_document["phase_enrichment_applies_to"] = json!([]);
        logical_document["landlock_turn_attribution"] = json!("unrecognized");
        assert!(
            verify_report_details(&root, &analysis, Some(&logical_document))
                .unwrap_err()
                .contains("conflicts")
        );
        let mut changed = document.clone();
        changed["collectors"]["landlock"]["events"][0]["turn"] = json!(2);
        assert!(verify_report_details(&root, &analysis, Some(&changed)).is_err());
        changed = document.clone();
        changed["collectors"]["landlock"]["events"] = json!([]);
        assert!(verify_report_details(&root, &analysis, Some(&changed)).is_err());
        let mut changed_analysis = analysis.clone();
        changed_analysis["candidate_interface_events"][0]["observed_result"] = json!(0);
        assert!(verify_report_details(&root, &changed_analysis, Some(&document)).is_err());
        changed_analysis = analysis.clone();
        changed_analysis["coverage"]["hooks"][0]["state"] = json!("unsupported");
        assert!(verify_report_details(&root, &changed_analysis, Some(&document)).is_err());
        changed_analysis = analysis.clone();
        changed_analysis["coverage"]["status"] = json!("observed-partial");
        assert!(verify_report_details(&root, &changed_analysis, Some(&document)).is_err());
        changed_analysis = analysis.clone();
        changed_analysis["coverage"]["complete_for_declared_surface"] = json!(false);
        assert!(verify_report_details(&root, &changed_analysis, Some(&document)).is_err());
        fs::remove_file(root.join("execution-window.json")).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "turn-evidence-unavailable"
        );
        fs::write(
            root.join("execution-window.json"),
            json!({"phase_clock_begin":null,"phase_clock_end":null}).to_string(),
        )
        .unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "turn-evidence-unavailable"
        );
        let mut changed_execution = execution.clone();
        changed_execution["phase_clock_end"]["offset_seconds"] = json!(1);
        fs::write(
            root.join("execution-window.json"),
            changed_execution.to_string(),
        )
        .unwrap();
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::write(root.join("landlock.stdout"), &bytes[..bytes.len() - 1]).unwrap();
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn post_resume_receipts_reject_adapter_fallback_but_legacy_receipts_reconcile() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-post-ack-")
            .unwrap();
        let (bytes, analysis, mut boundaries, mut execution, mut document) = fixture();
        let adapter = json!({"source":"pi-extension-active-phase-v1","start_ns":5,"end_ns":105});
        boundaries["edge_attribution_envelope"] = adapter.clone();
        document["adapter_edge_attribution_envelope"] = adapter.clone();
        document["phase_enrichment_applies_to"] = json!([]);
        document["landlock_turn_attribution"] = json!("raw-logical-v1");
        execution["scope"] = json!("controller-post-resume-observation-v1");
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );

        let mut incorrectly_promoted = document.clone();
        incorrectly_promoted["attribution_edge_envelope"] = adapter.clone();
        incorrectly_promoted["phase_enriched_turns"][0]["start_ns"] = json!(5);
        incorrectly_promoted["phase_enriched_turns"][0]["end_ns"] = json!(105);
        assert!(verify_report_details(&root, &analysis, Some(&incorrectly_promoted)).is_err());

        // The isolated scope is authoritative even when the host never
        // observed a complete post-resume interval.
        execution["status"] = json!("unavailable");
        execution["release_bound_ns"] = Value::Null;
        execution["start_bound_ns"] = Value::Null;
        execution["end_bound_ns"] = Value::Null;
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        assert!(verify_report_details(&root, &analysis, Some(&incorrectly_promoted)).is_err());

        execution["status"] = json!("observed");
        execution["scope"] = json!("controller-observed-execution-phase");
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&incorrectly_promoted)).unwrap(),
            "legacy-unbound"
        );
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verifies_paged_candidate_turn_and_operation_evidence() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-paged-reconcile-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir(&root).unwrap();
        let (bytes, mut analysis, boundaries, execution, mut document) = fixture();
        fs::write(root.join("landlock.stdout"), &bytes).unwrap();
        use sha2::{Digest, Sha256};
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        let candidates = analysis["candidate_interface_events"]
            .as_array()
            .unwrap()
            .clone();
        analysis["candidate_event_pages"] =
            detail::publish(&root, candidates.iter().cloned()).unwrap();
        analysis["candidate_interface_events"] = json!([]);
        let mut missing_digest = analysis.clone();
        missing_digest
            .as_object_mut()
            .unwrap()
            .remove("raw_capture_sha256");
        assert!(
            verify_report_details(&root, &missing_digest, Some(&document))
                .unwrap_err()
                .contains("digest required")
        );
        missing_digest["schema_version"] = json!(1);
        assert_eq!(
            verify_report_details(&root, &missing_digest, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        missing_digest["schema_version"] = json!(3);
        assert!(
            verify_report_details(&root, &missing_digest, Some(&document))
                .unwrap_err()
                .contains("schema version")
        );
        let assigned = document["collectors"]["landlock"]["events"]
            .as_array()
            .unwrap()
            .clone();
        let retained = document["collectors"]["landlock"]["unattributed_events"]
            .as_array()
            .unwrap()
            .clone();
        let entries = assigned
            .iter()
            .map(|event| json!({"partition":"assigned","event":event}))
            .chain(
                retained
                    .iter()
                    .map(|event| json!({"partition":"retained","event":event})),
            )
            .collect::<Vec<_>>();
        let collector = &mut document["collectors"]["landlock"];
        collector["event_pages"] = detail::publish_turns(&root, entries.into_iter()).unwrap();
        collector["events"] = json!([]);
        collector["unattributed_events"] = json!([]);
        document["collectors"]["test-other"] = json!({"events":[{"turn":1}]});
        let operations = assigned.iter().enumerate().map(|(index, event)| json!({"id":format!("observed-{}", index + 1),"turn":event["turn"],"kind":"other","evidence":"observed"})).collect::<Vec<_>>();
        let manifest = detail::publish_operations(&root, operations.iter().cloned()).unwrap();
        document["collectors"]["z-first"] = json!({"events":[]});
        fs::write(
            root.join("operation-events.json"),
            json!({"observed_operation_pages":manifest,"observed_collector_order":["z-first","landlock","test-other"],"observed_operations":[{"id":"observed-2","turn":1,"kind":"other","evidence":"observed"}]}).to_string(),
        ).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "verified"
        );
        assert_coverage_reconciles(&root, &analysis, &document);
        let mut legacy_paged = analysis.clone();
        legacy_paged["schema_version"] = json!(1);
        legacy_paged
            .as_object_mut()
            .unwrap()
            .remove("raw_capture_sha256");
        assert_eq!(
            verify_report_details(&root, &legacy_paged, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        document["collectors"]
            .as_object_mut()
            .unwrap()
            .remove("z-first");
        fs::write(
            root.join("operation-events.json"),
            json!({"observed_operation_pages":manifest,"observed_collector_order":["landlock","test-other"],"observed_operations":[{"id":"observed-2","turn":1,"kind":"other","evidence":"observed"}]}).to_string(),
        )
        .unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "verified"
        );
        for field in ["event_coverage", "retained_event_coverage"] {
            let mut changed = document.clone();
            changed["collectors"]["landlock"][field]["accepted_events"] = json!(2);
            assert!(
                verify_report_details(&root, &analysis, Some(&changed))
                    .unwrap_err()
                    .contains("accepted event coverage")
            );
        }
        fs::write(
            root.join("operation-events.json"),
            json!({"observed_operation_pages":manifest,"observed_collector_order":["landlock","test-other"],"observed_operations":[{"id":"observed-1","turn":1,"kind":"other","evidence":"observed"}]}).to_string(),
        ).unwrap();
        assert!(
            verify_report_details(&root, &analysis, Some(&document))
                .unwrap_err()
                .contains("duplicate observed operation id")
        );
        fs::write(
            root.join("operation-events.json"),
            json!({"observed_operation_pages":manifest,"observed_collector_order":["landlock","test-other"],"observed_operations":[{"id":"observed-2","turn":1,"kind":"other","evidence":"observed"}]}).to_string(),
        ).unwrap();
        document["collectors"]["test-other"]["events"][0]["turn"] = json!(2);
        assert!(
            verify_report_details(&root, &analysis, Some(&document))
                .unwrap_err()
                .contains("differs from collector event")
        );
        document["collectors"]["test-other"]["events"][0]["turn"] = json!(1);
        for directory in [
            "landlock-candidate-details",
            "landlock-turn-details",
            "landlock-observed-operations",
        ] {
            let page = root.join(directory).join("page-00001.json");
            let original = fs::read(&page).unwrap();
            fs::write(&page, "{}").unwrap();
            assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
            fs::remove_file(&page).unwrap();
            assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
            fs::write(page, original).unwrap();
        }
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "verified"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsupported_hook_cannot_claim_complete_declared_coverage() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-unsupported-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let (mut bytes, mut analysis, boundaries, execution, document) = fixture();
        bytes[32 + 32 + 2] = 2;
        let hook_id = 1u16;
        let hooks = analysis["coverage"]["hooks"].as_array_mut().unwrap();
        let hook = hooks
            .iter_mut()
            .find(|hook| core_protocol::hook_id(hook["hook"].as_str().unwrap()).unwrap() == hook_id)
            .unwrap();
        hook["state"] = json!("unsupported");
        analysis["unavailable_hooks"] = json!([hook["hook"].clone()]);
        analysis["status"] = json!("observed-partial");
        analysis["coverage"]["status"] = json!("observed-partial");
        analysis["coverage"]["complete_for_declared_surface"] = json!(false);
        fs::write(root.join("landlock.stdout"), bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        analysis["status"] = json!("observed-complete");
        analysis["coverage"]["status"] = json!("observed-complete");
        analysis["coverage"]["complete_for_declared_surface"] = json!(true);
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retains_and_verifies_events_outside_turns() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-unassigned-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let (bytes, analysis, mut boundaries, execution, mut document) = fixture();
        boundaries["turns"][0]["start_ns"] = json!(40);
        document["turns"][0]["start_ns"] = json!(40);
        document["phase_enriched_turns"][0]["start_ns"] = json!(40);
        let event = document["collectors"]["landlock"]["events"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        let mut unassigned = event;
        unassigned.as_object_mut().unwrap().remove("turn");
        unassigned["reason"] = json!("outside-completed-turn");
        unassigned["adjacent_turns"] = json!([]);
        document["collectors"]["landlock"]["unattributed_events"] = json!([unassigned]);
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] = json!(0);
        fs::write(root.join("landlock.stdout"), bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "legacy-unbound"
        );
        document["collectors"]["landlock"]["unattributed_events"][0]["reason"] =
            json!("crosses-turn-boundary");
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_single_edge_crossing_receipts_reconcile_inline_and_paged() {
        use sha2::{Digest, Sha256};
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-old-crossing-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir_all(&root).unwrap();
        let (bytes, mut analysis, mut boundaries, execution, mut document) = fixture();
        boundaries["turns"][0]["start_ns"] = json!(25);
        document["turns"][0]["start_ns"] = json!(25);
        document["phase_enriched_turns"][0]["start_ns"] = json!(25);
        let mut event = document["collectors"]["landlock"]["events"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        event.as_object_mut().unwrap().remove("turn");
        event["reason"] = json!("outside-completed-turn");
        event["adjacent_turns"] = json!([1]);
        document["collectors"]["landlock"]["unattributed_events"] = json!([event]);
        document["collectors"]["landlock"]["event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["accepted_events"] = json!(0);
        document["collectors"]["landlock"]["event_coverage"]["turns_with_events"] = json!(0);
        document["collectors"]["landlock"]["retained_event_coverage"]["decoded_events"] = json!(1);
        document["collectors"]["landlock"]["retained_event_coverage"]["non_exclusive_events"] =
            json!(1);
        document["collectors"]["landlock"]["retained_event_coverage"]["crosses_turn_boundary"] =
            json!(0);
        analysis["schema_version"] = json!(2);
        analysis["raw_capture_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        fs::write(root.join("landlock.stdout"), bytes).unwrap();
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("execution-window.json"), execution.to_string()).unwrap();
        assert_eq!(
            verify_report_details(&root, &analysis, Some(&document)).unwrap(),
            "verified"
        );
        document["collectors"]["landlock"]["retained_event_coverage"]["crosses_turn_boundary"] =
            json!(1);
        assert!(verify_report_details(&root, &analysis, Some(&document)).is_err());
        document["collectors"]["landlock"]["retained_event_coverage"]["crosses_turn_boundary"] =
            json!(0);
        let event = document["collectors"]["landlock"]["unattributed_events"][0].clone();
        for (reason, count) in [("outside-completed-turn", 0), ("crosses-turn-boundary", 1)] {
            let case_root = root.join(reason);
            fs::create_dir(&case_root).unwrap();
            for name in [
                "landlock.stdout",
                "agent-turns.json",
                "execution-window.json",
            ] {
                fs::copy(root.join(name), case_root.join(name)).unwrap();
            }
            let operations = detail::publish_operations(&case_root, std::iter::empty()).unwrap();
            fs::write(
                case_root.join("operation-events.json"),
                json!({"observed_operation_pages":operations,
                "observed_operations":[],"observed_collector_order":["landlock"]})
                .to_string(),
            )
            .unwrap();
            let mut item = event.clone();
            item["reason"] = json!(reason);
            let manifest = detail::publish_turns(
                &case_root,
                std::iter::once(json!({"partition":"retained","event":item.clone()})),
            )
            .unwrap();
            for paged in [false, true] {
                let mut candidate = document.clone();
                candidate["collectors"]["landlock"]["retained_event_coverage"]["crosses_turn_boundary"] =
                    json!(count);
                if paged {
                    candidate["collectors"]["landlock"]["event_pages"] = manifest.clone();
                    candidate["collectors"]["landlock"]["unattributed_events"] = json!([]);
                } else {
                    candidate["collectors"]["landlock"]["unattributed_events"] =
                        json!([item.clone()]);
                }
                assert_eq!(
                    verify_report_details(&case_root, &analysis, Some(&candidate)).unwrap(),
                    "verified"
                );
                candidate["collectors"]["landlock"]["retained_event_coverage"]["crosses_turn_boundary"] =
                    json!(1 - count);
                assert!(verify_report_details(&case_root, &analysis, Some(&candidate)).is_err());
            }
        }
        let mut changed = event.clone();
        changed["start_ns"] = json!(21);
        assert!(!compatible_turn_event(Some(changed), {
            let mut expected = event.clone();
            expected["reason"] = json!("crosses-turn-boundary");
            expected
        }));
        fs::remove_dir_all(root).unwrap();
    }
}
