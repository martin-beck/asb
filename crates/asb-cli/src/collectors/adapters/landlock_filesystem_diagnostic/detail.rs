//! Bounded, integrity-checked pages for complete Landlock candidate evidence.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

const DIRECTORY: &str = "landlock-candidate-details";
const TURN_DIRECTORY: &str = "landlock-turn-details";
const OPERATION_DIRECTORY: &str = "landlock-observed-operations";
const PAGE_EVENTS: usize = 64;
const MAX_PAGES: usize = 4096;
const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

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

fn publish_pages_iter(
    directory: &Path,
    name: &str,
    events: impl Iterator<Item = Value>,
) -> Result<Value, String> {
    let details = directory.join(name);
    std::fs::create_dir(&details).map_err(|error| {
        format!("cannot create Landlock candidate details: {error}; preserve existing evidence")
    })?;
    let mut pages = Vec::new();
    let mut total_bytes = 0usize;
    let mut total_events = 0usize;
    let mut events = events.peekable();
    while events.peek().is_some() {
        let index = pages.len();
        let chunk = events.by_ref().take(PAGE_EVENTS).collect::<Vec<_>>();
        total_events += chunk.len();
        if index >= MAX_PAGES {
            return Err(
                "Landlock candidate details exceed the page count limit; preserve evidence".into(),
            );
        }
        let document = json!({"schema_version":1,"events":&chunk});
        let encoded = crate::evidence::json_bytes(&document)?;
        total_bytes = total_bytes
            .checked_add(encoded.len())
            .ok_or("Landlock detail size overflow")?;
        if encoded.len() > MAX_PAGE_BYTES || total_bytes > MAX_BYTES {
            return Err(
                "Landlock candidate details exceed the byte limit; preserve evidence".into(),
            );
        }
        let name = format!("page-{:05}.json", index + 1);
        crate::evidence::write_json(&details.join(&name), &document)?;
        pages.push(json!({"file":name,"count":chunk.len(),"sha256":format!("{:x}", Sha256::digest(&encoded))}));
    }
    Ok(
        json!({"schema_version":1,"directory":name,"events":total_events,"detail_bytes":total_bytes,"pages":pages}),
    )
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
    if !matches!(name, DIRECTORY | TURN_DIRECTORY | OPERATION_DIRECTORY)
        || manifest["schema_version"] != 1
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
