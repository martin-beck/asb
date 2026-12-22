//! Bounded, integrity-checked pages for complete Landlock candidate evidence.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

const DIRECTORY: &str = "landlock-candidate-details";
const HOOK_DIRECTORY: &str = "landlock-hook-details";
const TURN_DIRECTORY: &str = "landlock-turn-details";
const OPERATION_DIRECTORY: &str = "landlock-observed-operations";
const PAGE_EVENTS: usize = 64;
// Count capacity covers the wire bound; encoded details have a separate byte bound.
const MAX_PAGES: usize = (super::core_protocol::MAX_BYTES / 112).div_ceil(PAGE_EVENTS);
// The 64 MiB wire limit permits nearly 600k events; decoded, classified
// evidence can be considerably larger than its fixed-width wire frames.
const MAX_BYTES: usize = 1024 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
pub(super) fn publish(
    directory: &Path,
    events: impl Iterator<Item = Value>,
) -> Result<Value, String> {
    publish_pages_iter(directory, DIRECTORY, events)
}

pub(crate) fn publish_turns(
    directory: &Path,
    events: impl Iterator<Item = Value>,
) -> Result<Value, String> {
    publish_pages_iter(directory, TURN_DIRECTORY, events)
}

pub(crate) fn publish_operations(
    directory: &Path,
    events: impl Iterator<Item = Value>,
) -> Result<Value, String> {
    publish_pages_iter(directory, OPERATION_DIRECTORY, events)
}

#[cfg(test)]
pub(crate) fn verify_operations(
    directory: &Path,
    manifest: &Value,
    assigned: impl IntoIterator<Item = Result<Value, String>>,
    inline: &[Value],
    collectors: &serde_json::Map<String, Value>,
    order: &[Value],
) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    for operation in inline {
        let id = operation["id"]
            .as_str()
            .and_then(|id| id.strip_prefix("observed-"))
            .and_then(|id| id.parse::<u64>().ok())
            .filter(|id| *id > 0)
            .ok_or("invalid inline observed operation id")?;
        if !ids.insert(id) {
            return Err("duplicate inline observed operation id".into());
        }
        if operation["kind"] != "other" || operation["evidence"] != "observed" {
            return Err("invalid inline observed operation fields".into());
        }
    }
    let mut assigned = assigned.into_iter();
    let mut offset = 0usize;
    let mut first = None;
    for_each_page_in(directory, manifest, Some(OPERATION_DIRECTORY), |page| {
        for operation in page {
            let id = operation["id"]
                .as_str()
                .and_then(|id| id.strip_prefix("observed-"))
                .and_then(|id| id.parse::<u64>().ok())
                .filter(|id| *id > 0)
                .ok_or("invalid Landlock observed operation id")?;
            let first_id = *first.get_or_insert(id);
            if !ids.insert(id) {
                return Err(
                    "duplicate observed operation id across inline and paged evidence".into(),
                );
            }
            let event = assigned
                .next()
                .ok_or("too many Landlock observed operations")??;
            if first_id.checked_add(offset as u64) != Some(id)
                || operation["turn"] != event["turn"]
                || operation["kind"] != "other"
                || operation["evidence"] != "observed"
            {
                return Err("Landlock operation pages do not match verified turn events".into());
            }
            offset += 1;
        }
        Ok(())
    })?;
    if assigned.next().transpose()?.is_some() {
        return Err("Landlock observed operations incomplete".into());
    }
    if ids
        .iter()
        .enumerate()
        .any(|(index, id)| *id != index as u64 + 1)
    {
        return Err("observed operation sequence has a gap".into());
    }
    let mut inline_operations = inline.iter();
    let mut collector_names = std::collections::BTreeSet::new();
    let mut expected_id = 1u64;
    for name in order {
        let name = name.as_str().ok_or("invalid observed collector order")?;
        if !collector_names.insert(name) {
            return Err("duplicate observed collector order entry".into());
        }
        let collector = collectors
            .get(name)
            .ok_or("observed collector order references unknown collector")?;
        if name == "landlock" {
            if first.is_some_and(|id| id != expected_id) {
                return Err("Landlock observed operations are out of collector order".into());
            }
            expected_id = expected_id
                .checked_add(offset as u64)
                .ok_or("observed operation count overflow")?;
            continue;
        }
        for event in collector["events"]
            .as_array()
            .ok_or("inline collector events missing")?
        {
            let operation = inline_operations
                .next()
                .ok_or("inline observed operations incomplete")?;
            if operation["turn"] != event["turn"]
                || operation["id"] != format!("observed-{expected_id}")
            {
                return Err("inline observed operations differ from collector events".into());
            }
            expected_id = expected_id
                .checked_add(1)
                .ok_or("observed operation count overflow")?;
        }
    }
    if collector_names.len() != collectors.len() || inline_operations.next().is_some() {
        return Err("inline observed operations differ from collector events".into());
    }
    Ok(())
}

pub(super) fn verify_operations_streamed(
    directory: &Path,
    manifest: Option<&Value>,
    inline: &[Value],
    collectors: &serde_json::Map<String, Value>,
    order: &[Value],
    provenance: bool,
    visit_assigned: impl FnOnce(&mut dyn FnMut(Value) -> Result<(), String>) -> Result<(), String>,
) -> Result<(), String> {
    let mut cursor = manifest
        .map(|value| PageCursor::new(directory, value, OPERATION_DIRECTORY))
        .transpose()?;
    let mut inline_operations = inline.iter();
    let mut names = std::collections::BTreeSet::new();
    let mut inline_ids = std::collections::BTreeSet::new();
    let mut expected = 1u64;
    let mut first_landlock = None;
    let mut landlock_count = 0u64;
    for name in order {
        let name = name.as_str().ok_or("invalid observed collector order")?;
        if !names.insert(name) {
            return Err("duplicate observed collector order entry".into());
        }
        let collector = collectors
            .get(name)
            .ok_or("observed collector order references unknown collector")?;
        if name == "landlock" && cursor.is_some() {
            let count = collector["event_coverage"]["accepted_events"]
                .as_u64()
                .ok_or("Landlock accepted count missing")?;
            first_landlock = Some(expected);
            landlock_count = count;
            expected = expected
                .checked_add(count)
                .ok_or("observed operation count overflow")?;
        } else {
            for event in collector["events"]
                .as_array()
                .ok_or("inline collector events missing")?
            {
                let operation = inline_operations
                    .next()
                    .ok_or("inline observed operations incomplete")?;
                let id = operation["id"]
                    .as_str()
                    .ok_or("invalid inline observed operation id")?;
                if !inline_ids.insert(id) {
                    return Err("duplicate inline observed operation id".into());
                }
                if let Some(first) = first_landlock
                    && id
                        .strip_prefix("observed-")
                        .and_then(|id| id.parse::<u64>().ok())
                        .is_some_and(|id| id >= first && id < first.saturating_add(landlock_count))
                {
                    return Err(
                        "duplicate observed operation id across inline and paged evidence".into(),
                    );
                }
                crate::measurements::turns::validate_observed_operation(
                    operation, expected, name, event, provenance,
                )?;
                expected = expected
                    .checked_add(1)
                    .ok_or("observed operation count overflow")?;
            }
        }
    }
    if names.len() != collectors.len() || inline_operations.next().is_some() {
        return Err("inline observed operations differ from collector events".into());
    }
    let Some(first) = first_landlock else {
        return Ok(());
    };
    let mut count = 0u64;
    visit_assigned(&mut |event| {
        let operation = cursor
            .as_mut()
            .expect("paged Landlock cursor")
            .next()?
            .ok_or("Landlock observed operations incomplete")?;
        if operation["id"]
            .as_str()
            .is_some_and(|id| inline_ids.contains(id))
        {
            return Err("duplicate observed operation id across inline and paged evidence".into());
        }
        let id = first
            .checked_add(count)
            .ok_or("observed operation count overflow")?;
        crate::measurements::turns::validate_observed_operation(
            &operation, id, "landlock", &event, provenance,
        )?;
        count += 1;
        Ok(())
    })?;
    if count != landlock_count
        || cursor
            .as_mut()
            .expect("paged Landlock cursor")
            .next()?
            .is_some()
    {
        return Err("Landlock observed operations incomplete".into());
    }
    Ok(())
}

pub(super) struct PageWriter {
    details: std::path::PathBuf,
    name: &'static str,
    pages: Vec<Value>,
    chunk: Vec<Value>,
    total_bytes: usize,
    total_events: usize,
}

impl PageWriter {
    pub(super) fn hooks(directory: &Path) -> Result<Self, String> {
        Self::new(directory, HOOK_DIRECTORY)
    }
    pub(super) fn candidates(directory: &Path) -> Result<Self, String> {
        Self::new(directory, DIRECTORY)
    }

    pub(super) fn turns(directory: &Path) -> Result<Self, String> {
        Self::new(directory, TURN_DIRECTORY)
    }

    pub(super) fn operations(directory: &Path) -> Result<Self, String> {
        Self::new(directory, OPERATION_DIRECTORY)
    }

    fn new(directory: &Path, name: &'static str) -> Result<Self, String> {
        let details = directory.join(name);
        std::fs::create_dir(&details).map_err(|error| {
            format!("cannot create Landlock candidate details: {error}; preserve existing evidence")
        })?;
        Ok(Self {
            details,
            name,
            pages: Vec::new(),
            chunk: Vec::with_capacity(PAGE_EVENTS),
            total_bytes: 0,
            total_events: 0,
        })
    }

    pub(super) fn push(&mut self, event: Value) -> Result<(), String> {
        self.chunk.push(event);
        if self.chunk.len() == PAGE_EVENTS {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        let index = self.pages.len();
        if index >= MAX_PAGES {
            return Err(
                "Landlock candidate details exceed the page count limit; preserve evidence".into(),
            );
        }
        let document = json!({"schema_version":1,"events":&self.chunk});
        let encoded = crate::evidence::json_bytes(&document)?;
        self.total_bytes = self
            .total_bytes
            .checked_add(encoded.len())
            .ok_or("Landlock detail size overflow")?;
        if encoded.len() > MAX_PAGE_BYTES || self.total_bytes > MAX_BYTES {
            return Err(
                "Landlock candidate details exceed the byte limit; preserve evidence".into(),
            );
        }
        let filename = format!("page-{:05}.json", index + 1);
        crate::evidence::write_json(&self.details.join(&filename), &document)?;
        self.total_events += self.chunk.len();
        self.pages.push(json!({"file":filename,"count":self.chunk.len(),"sha256":format!("{:x}", Sha256::digest(&encoded))}));
        self.chunk.clear();
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Value, String> {
        self.flush()?;
        Ok(
            json!({"schema_version":1,"directory":self.name,"events":self.total_events,"detail_bytes":self.total_bytes,"pages":self.pages}),
        )
    }
}

fn publish_pages_iter(
    directory: &Path,
    name: &'static str,
    events: impl Iterator<Item = Value>,
) -> Result<Value, String> {
    let mut writer = PageWriter::new(directory, name)?;
    for event in events {
        writer.push(event)?;
    }
    writer.finish()
}

pub(crate) fn for_each_page(
    directory: &Path,
    manifest: &Value,
    mut visit: impl FnMut(&[Value]) -> Result<(), String>,
) -> Result<(), String> {
    for_each_page_in(directory, manifest, None, &mut visit)
}

pub(crate) fn for_each_page_in(
    directory: &Path,
    manifest: &Value,
    expected_directory: Option<&str>,
    mut visit: impl FnMut(&[Value]) -> Result<(), String>,
) -> Result<(), String> {
    let name = manifest["directory"]
        .as_str()
        .ok_or("Landlock page directory missing")?;
    if !matches!(
        name,
        DIRECTORY | HOOK_DIRECTORY | TURN_DIRECTORY | OPERATION_DIRECTORY
    ) || manifest["schema_version"] != 1
        || expected_directory.is_some_and(|expected| expected != name)
    {
        return Err("invalid Landlock page manifest".into());
    }
    let pages = manifest["pages"]
        .as_array()
        .ok_or("Landlock pages missing")?;
    if pages.len() > MAX_PAGES {
        return Err("Landlock page count exceeds its bound".into());
    }
    let mut total_bytes = 0usize;
    let mut total_events = 0usize;
    for (index, page) in pages.iter().enumerate() {
        let filename = format!("page-{:05}.json", index + 1);
        if page["file"] != filename {
            return Err("Landlock page name or order mismatch".into());
        }
        let text = crate::compare::read_apparmor_detail_page(&directory.join(name), &filename)
            .map_err(|error| error.to_string())?;
        total_bytes = total_bytes
            .checked_add(text.len())
            .ok_or("Landlock detail size overflow")?;
        if total_bytes > MAX_BYTES
            || page["sha256"].as_str()
                != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
        {
            return Err("Landlock page size or checksum mismatch".into());
        }
        let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        let entries = document["events"]
            .as_array()
            .ok_or("Landlock page events missing")?;
        if document["schema_version"] != 1
            || entries.is_empty()
            || entries.len() > PAGE_EVENTS
            || page["count"].as_u64() != Some(entries.len() as u64)
        {
            return Err("Landlock page count or schema mismatch".into());
        }
        total_events += entries.len();
        visit(entries)?;
    }
    if manifest["events"].as_u64() != Some(total_events as u64)
        || manifest["detail_bytes"].as_u64() != Some(total_bytes as u64)
    {
        return Err("Landlock page totals mismatch".into());
    }
    Ok(())
}

/// A checked page cursor for reconciling streamed raw events without
/// materializing the full page set.
pub(super) struct PageCursor<'a> {
    directory: &'a Path,
    manifest: &'a Value,
    name: &'static str,
    index: usize,
    entries: std::vec::IntoIter<Value>,
    bytes: usize,
    events: usize,
}

impl<'a> PageCursor<'a> {
    pub(super) fn new(
        directory: &'a Path,
        manifest: &'a Value,
        name: &'static str,
    ) -> Result<Self, String> {
        if !matches!(
            name,
            DIRECTORY | HOOK_DIRECTORY | TURN_DIRECTORY | OPERATION_DIRECTORY
        ) || manifest["directory"] != name
            || manifest["schema_version"] != 1
            || manifest["pages"]
                .as_array()
                .is_none_or(|pages| pages.len() > MAX_PAGES)
        {
            return Err("invalid Landlock page manifest".into());
        }
        Ok(Self {
            directory,
            manifest,
            name,
            index: 0,
            entries: Vec::new().into_iter(),
            bytes: 0,
            events: 0,
        })
    }

    pub(super) fn next(&mut self) -> Result<Option<Value>, String> {
        if let Some(value) = self.entries.next() {
            return Ok(Some(value));
        }
        let pages = self.manifest["pages"].as_array().expect("checked manifest");
        let Some(page) = pages.get(self.index) else {
            if self.manifest["events"].as_u64() != Some(self.events as u64)
                || self.manifest["detail_bytes"].as_u64() != Some(self.bytes as u64)
            {
                return Err("Landlock page totals mismatch".into());
            }
            return Ok(None);
        };
        let filename = format!("page-{:05}.json", self.index + 1);
        if page["file"] != filename {
            return Err("Landlock page name or order mismatch".into());
        }
        let text =
            crate::compare::read_apparmor_detail_page(&self.directory.join(self.name), &filename)
                .map_err(|error| error.to_string())?;
        self.bytes = self
            .bytes
            .checked_add(text.len())
            .ok_or("Landlock detail size overflow")?;
        if self.bytes > MAX_BYTES
            || page["sha256"].as_str()
                != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
        {
            return Err("Landlock page size or checksum mismatch".into());
        }
        let mut document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        if document["schema_version"] != 1 {
            return Err("Landlock page schema mismatch".into());
        }
        let entries = document["events"]
            .take()
            .as_array_mut()
            .map(std::mem::take)
            .ok_or("Landlock page events missing")?;
        if entries.is_empty()
            || entries.len() > PAGE_EVENTS
            || page["count"].as_u64() != Some(entries.len() as u64)
        {
            return Err("Landlock page count or schema mismatch".into());
        }
        self.events += entries.len();
        self.index += 1;
        self.entries = entries.into_iter();
        Ok(self.entries.next())
    }
}

#[cfg(test)]
fn read_pages(directory: &Path, name: &str, manifest: &Value) -> Result<Vec<Value>, String> {
    let mut events = Vec::new();
    for_each_page_in(directory, manifest, Some(name), |entries| {
        events.extend(entries.iter().cloned());
        Ok(())
    })?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_count_covers_every_possible_wire_event() {
        const { assert!(MAX_PAGES * PAGE_EVENTS >= super::super::core_protocol::MAX_BYTES / 112) };
    }

    #[test]
    fn encoded_capacity_covers_largest_current_hook_representation() {
        use super::super::{core_protocol::Event, inventory::Inventory};
        let inventory = Inventory::bundled().unwrap();
        let event = Event {
            stream: 0,
            sequence: u64::MAX,
            monotonic_ns: u64::MAX,
            hook_id: 9,
            outcome: i16::MIN,
            pid: u32::MAX,
            tid: u32::MAX,
            start_ticks: u64::MAX,
            start_boottime_ns: Some(u64::MAX),
            process_start_boottime_ns: None,
            entry_ns: u64::MAX - 2,
            exit_ns: u64::MAX - 1,
            operation: 11,
            values: [u64::MAX; 4],
        };
        let detail = event.captured_detail(&inventory).unwrap();
        assert!(detail["operation_attributes"].is_object());
        let bytes = serde_json::to_vec(&detail).unwrap().len();
        let max_events = super::super::core_protocol::MAX_BYTES / 112;
        assert!(
            (bytes + 1) * max_events + MAX_PAGES * 64 < MAX_BYTES,
            "encoded bound too small for representative event size {bytes}"
        );
    }

    #[test]
    fn pages_round_trip_and_reject_missing_tampered_or_reordered_evidence() {
        let root = std::env::temp_dir().join(format!("asb-landlock-pages-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let events = (0..700).map(|id| json!({"id":id})).collect::<Vec<_>>();
        let manifest = publish(&root, events.iter().cloned()).unwrap();
        assert_eq!(read_pages(&root, DIRECTORY, &manifest).unwrap(), events);
        let mut reordered = manifest.clone();
        reordered["pages"].as_array_mut().unwrap().swap(0, 1);
        assert!(read_pages(&root, DIRECTORY, &reordered).is_err());
        let path = root.join(DIRECTORY).join("page-00001.json");
        let original = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"{}").unwrap();
        assert!(read_pages(&root, DIRECTORY, &manifest).is_err());
        std::fs::write(&path, original).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(read_pages(&root, DIRECTORY, &manifest).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn observed_sources_reconcile_paged_links_and_detect_downgrade() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-provenance-")
                .unwrap();
        let events = (1..=65)
            .map(|id| json!({"partition":"assigned","event":{"id":id,"turn":1}}))
            .collect::<Vec<_>>();
        let event_pages = publish_turns(&root, events.into_iter()).unwrap();
        let operations = (1..=65).map(|id| json!({"id":format!("observed-{id}"),"turn":1,"kind":"other","evidence":"observed","source":{"collector":"landlock","event_id":id}})).collect::<Vec<_>>();
        let manifest = publish_operations(&root, operations.into_iter()).unwrap();
        let turns = json!({"collectors":{"landlock":{"events":[],"event_pages":event_pages,"event_coverage":{"accepted_events":65}}}});
        let mut document = json!({"observed_source_version":1,"observed_collector_order":["landlock"],"observed_operations":[],"observed_operation_pages":manifest});
        assert!(
            crate::measurements::turns::validate_observed_sources(&root, &document, &turns)
                .unwrap()
        );
        document
            .as_object_mut()
            .unwrap()
            .remove("observed_source_version");
        assert!(
            crate::measurements::turns::validate_observed_sources(&root, &document, &turns)
                .is_err()
        );
        document["observed_source_version"] = json!(1);
        document["observed_operation_pages"]["pages"][0]["sha256"] = json!("0".repeat(64));
        assert!(
            crate::measurements::turns::validate_observed_sources(&root, &document, &turns)
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pages_support_more_than_document_limits_and_verify_all_operations() {
        let root = std::env::temp_dir().join(format!(
            "asb-landlock-large-pages-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&root).unwrap();
        let events = (0..70_000)
            .map(|id| json!({"id":id,"turn":1,"fields":"x".repeat(256)}))
            .collect::<Vec<_>>();
        assert!(crate::evidence::json_bytes(&events).is_err());
        let manifest = publish_turns(&root, events.iter().cloned()).unwrap();
        let mut count = 0;
        for_each_page(&root, &manifest, |page| {
            count += page.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(count, events.len());
        let operations = (0..events.len()).map(|index| json!({"id":format!("observed-{}", index + 1),"turn":1,"kind":"other","evidence":"observed"})).collect::<Vec<_>>();
        let manifest = publish_operations(&root, operations.iter().cloned()).unwrap();
        verify_operations(
            &root,
            &manifest,
            events.iter().cloned().map(Ok),
            &[],
            &serde_json::Map::from_iter([("landlock".into(), json!({}))]),
            &[json!("landlock")],
        )
        .unwrap();
        let mut changed = events.clone();
        changed[100]["turn"] = json!(2);
        assert!(
            verify_operations(
                &root,
                &manifest,
                changed.into_iter().map(Ok),
                &[],
                &serde_json::Map::from_iter([("landlock".into(), json!({}))]),
                &[json!("landlock")]
            )
            .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
