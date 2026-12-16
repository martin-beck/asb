//! Bounded, integrity-checked pages for complete Landlock candidate evidence.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

const DIRECTORY: &str = "landlock-candidate-details";
const PAGE_EVENTS: usize = 512;
const MAX_PAGES: usize = 4096;
const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn publish(directory: &Path, events: &[Value]) -> Result<Value, String> {
    let details = directory.join(DIRECTORY);
    std::fs::create_dir(&details).map_err(|error| {
        format!("cannot create Landlock candidate details: {error}; preserve existing evidence")
    })?;
    let mut pages = Vec::new();
    let mut total_bytes = 0usize;
    for (index, chunk) in events.chunks(PAGE_EVENTS).enumerate() {
        if index >= MAX_PAGES {
            return Err(
                "Landlock candidate details exceed the page count limit; preserve evidence".into(),
            );
        }
        let document = json!({"schema_version":1,"events":chunk});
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
        json!({"schema_version":1,"directory":DIRECTORY,"events":events.len(),"detail_bytes":total_bytes,"pages":pages}),
    )
}

pub(super) fn read(directory: &Path, manifest: &Value) -> Result<Vec<Value>, String> {
    if manifest["schema_version"] != 1 || manifest["directory"] != DIRECTORY {
        return Err("invalid Landlock candidate page manifest".into());
    }
    let pages = manifest["pages"]
        .as_array()
        .ok_or("Landlock candidate pages missing")?;
    if pages.len() > MAX_PAGES {
        return Err("Landlock candidate page count exceeds its bound".into());
    }
    let mut events = Vec::new();
    let mut total_bytes = 0usize;
    for (index, page) in pages.iter().enumerate() {
        let name = format!("page-{:05}.json", index + 1);
        if page["file"] != name {
            return Err("Landlock candidate page name or order mismatch".into());
        }
        let text = crate::compare::read_apparmor_detail_page(&directory.join(DIRECTORY), &name)
            .map_err(|error| error.to_string())?;
        total_bytes = total_bytes
            .checked_add(text.len())
            .ok_or("Landlock detail size overflow")?;
        if text.len() > MAX_PAGE_BYTES
            || total_bytes > MAX_BYTES
            || page["sha256"].as_str()
                != Some(format!("{:x}", Sha256::digest(text.as_bytes())).as_str())
        {
            return Err("Landlock candidate page size or checksum mismatch".into());
        }
        let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        let entries = document["events"]
            .as_array()
            .ok_or("Landlock candidate page events missing")?;
        if document["schema_version"] != 1
            || entries.is_empty()
            || entries.len() > PAGE_EVENTS
            || page["count"].as_u64() != Some(entries.len() as u64)
        {
            return Err("Landlock candidate page count or schema mismatch".into());
        }
        events.extend(entries.iter().cloned());
    }
    if manifest["events"].as_u64() != Some(events.len() as u64)
        || manifest["detail_bytes"].as_u64() != Some(total_bytes as u64)
    {
        return Err("Landlock candidate page totals mismatch".into());
    }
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
        let manifest = publish(&root, &events).unwrap();
        assert_eq!(read(&root, &manifest).unwrap(), events);
        let mut reordered = manifest.clone();
        reordered["pages"].as_array_mut().unwrap().swap(0, 1);
        assert!(read(&root, &reordered).is_err());
        let path = root.join(DIRECTORY).join("page-00001.json");
        let original = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"{}").unwrap();
        assert!(read(&root, &manifest).is_err());
        std::fs::write(&path, original).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(read(&root, &manifest).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
