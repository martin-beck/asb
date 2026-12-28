//! Read-only report inputs and per-record decoding. Never publishes report files.
use super::*;
use std::io::{Read, Seek};
mod campaign;

/// A small optional artifact, held across raw-capture verification. This checks
/// consistency of the observed file, not its authenticity or future stability.
struct CaptureAdmissionSnapshot {
    file: fs::File,
    path: PathBuf,
    metadata: fs::Metadata,
    bytes: Vec<u8>,
    value: Value,
}

impl CaptureAdmissionSnapshot {
    fn open(path: PathBuf) -> Option<Self> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > 4096 {
            return None;
        }
        let mut bytes = Vec::new();
        (&mut file).take(4097).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 4096 {
            return None;
        }
        let value = serde_json::from_slice(&bytes).ok()?;
        let snapshot = Self {
            file,
            path,
            metadata,
            bytes,
            value,
        };
        snapshot.stable_metadata().then_some(snapshot)
    }

    fn stable_metadata(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(opened) = self.file.metadata() else {
                return false;
            };
            let Ok(current) = fs::symlink_metadata(&self.path) else {
                return false;
            };
            let same = |left: &fs::Metadata, right: &fs::Metadata| {
                left.is_file()
                    && right.is_file()
                    && left.dev() == right.dev()
                    && left.ino() == right.ino()
                    && left.len() == right.len()
                    && left.mtime() == right.mtime()
                    && left.mtime_nsec() == right.mtime_nsec()
                    && left.ctime() == right.ctime()
                    && left.ctime_nsec() == right.ctime_nsec()
            };
            same(&self.metadata, &opened) && same(&opened, &current)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn revalidated(&mut self) -> Option<&Value> {
        if !self.stable_metadata() || self.file.rewind().is_err() {
            return None;
        }
        let mut bytes = Vec::new();
        (&mut self.file).take(4097).read_to_end(&mut bytes).ok()?;
        (bytes == self.bytes && self.stable_metadata()).then_some(&self.value)
    }
}

pub(crate) fn open_landlock_capture(directory: &Path) -> Result<Option<fs::File>, String> {
    let path = directory.join("landlock.stdout");
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "cannot open Landlock raw capture {}: {error}",
                path.display()
            ));
        }
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    const LIMIT: u64 = 64 * 1024 * 1024;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err("Landlock raw capture must be a regular file within the 64 MiB bound".into());
    }
    Ok(Some(file))
}

fn failed_landlock_diagnostic(directory: &Path, documents: &BTreeMap<String, Value>) -> Value {
    failed_landlock_diagnostic_with_hook(directory, documents, |_| {})
}

fn failed_landlock_diagnostic_with_hook(
    directory: &Path,
    documents: &BTreeMap<String, Value>,
    between_reads: impl FnOnce(&fs::File),
) -> Value {
    let unavailable = || serde_json::json!({"schema_version":1,"status":"unavailable"});
    let Some(receipt) = documents.get("landlock") else {
        return unavailable();
    };
    if receipt["status"] != "failed"
        || receipt["final_lifecycle"]["schema_version"] != 1
        || receipt["final_lifecycle"]["producer_capture_complete"] != true
        || receipt["final_lifecycle"]["collector_guardian_cleanup_confirmed"] != true
    {
        return unavailable();
    }
    let identity = |value: &Value| {
        Some((
            u32::try_from(value["pid"].as_u64()?)
                .ok()
                .filter(|pid| *pid != 0)?,
            value["start_time_ticks"]
                .as_u64()
                .filter(|ticks| *ticks != 0)?,
        ))
    };
    let direct = documents.get("execution-target").and_then(|value| {
        (value["schema_version"] == 1).then(|| {
            identity(&serde_json::json!({"pid":value["host_pid"],"start_time_ticks":value["start_time_ticks"]}))
        }).flatten()
    });
    let attached = documents.get("measurement-target").and_then(|value| {
        (value["schema_version"] == 1)
            .then(|| identity(&value["root"]))
            .flatten()
    });
    if documents.contains_key("execution-target") && direct.is_none()
        || documents.contains_key("measurement-target") && attached.is_none()
    {
        return unavailable();
    }
    if direct.is_some() && attached.is_some() && direct != attached {
        return unavailable();
    }
    let Some((pid, ticks, attach)) = attached
        .map(|(pid, ticks)| (pid, ticks, true))
        .or_else(|| direct.map(|(pid, ticks)| (pid, ticks, false)))
    else {
        return unavailable();
    };
    let Some(mut raw) = open_landlock_capture(directory).ok().flatten() else {
        return unavailable();
    };
    let decode = |file: &mut fs::File| {
        crate::collectors::adapters::landlock::failed_capture_diagnostic(
            std::io::BufReader::new(file),
            pid,
            ticks,
            attach,
        )
    };
    let Ok(first) = decode(&mut raw) else {
        return unavailable();
    };
    between_reads(&raw);
    use std::io::Seek;
    if raw.rewind().is_err() {
        return unavailable();
    }
    let Ok(second) = decode(&mut raw) else {
        return unavailable();
    };
    if first != second {
        return unavailable();
    }
    first
}

pub(crate) fn open_apparmor_capture(directory: &Path) -> Result<fs::File, String> {
    let path = directory.join("apparmor.stdout");
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(|error| {
        format!(
            "cannot open retained AppArmor raw capture {}: {error}",
            path.display()
        )
    })?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_file() || meta.len() > crate::measurements::MAX_PRODUCER_STREAM_BYTES {
        return Err("AppArmor raw capture must be a regular file within the 4 GiB bound".into());
    }
    Ok(file)
}

pub(crate) fn read_apparmor_evidence(
    directory: &Path,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    read_collector_evidence(directory, name, limit)
}

pub(crate) fn read_evidence_snapshots(
    directory: &Path,
    files: &[(&str, u64)],
) -> Result<BTreeMap<String, Value>, String> {
    let mut documents = BTreeMap::new();
    for (name, limit) in files {
        let filename = format!("{name}.json");
        match fs::symlink_metadata(directory.join(&filename)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("cannot inspect {name} evidence: {error}")),
            Ok(_) => {}
        }
        let bytes = read_collector_evidence(directory, &filename, *limit)?;
        let document = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid {name} evidence: {error}"))?;
        documents.insert((*name).to_owned(), document);
    }
    Ok(documents)
}

pub(crate) fn read_collector_evidence(
    directory: &Path,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let text =
        read_text_limit_with_policy(&directory.join(name), "collector evidence", limit, true)
            .map_err(|error| error.to_string())?;
    Ok(text.into_bytes())
}

/// Open once, reject nonregular sources, and bound the actual read even if the
/// file grows after metadata inspection. Nonblocking open avoids FIFO hangs.
pub(super) fn read_text(path: &Path, kind: &str) -> Result<String, Error> {
    read_text_limit(path, kind, MAX_BYTES)
}
fn read_text_limit(path: &Path, kind: &str, limit: u64) -> Result<String, Error> {
    read_text_limit_with_policy(path, kind, limit, false)
}
fn read_text_limit_with_policy(
    path: &Path,
    kind: &str,
    limit: u64,
    nofollow: bool,
) -> Result<String, Error> {
    read_text_checked(path, kind, limit, nofollow, None)
}
fn read_text_checked(
    path: &Path,
    kind: &str,
    limit: u64,
    nofollow: bool,
    private: Option<&super::PrivateArtifactIdentities>,
) -> Result<String, Error> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | if nofollow { libc::O_NOFOLLOW } else { 0 });
    }
    #[cfg(not(unix))]
    let _ = nofollow;
    let file = options
        .open(path)
        .map_err(|error| Error::Input(format!("cannot read {kind} {}: {error}", path.display())))?;
    if let Some(private) = private
        && private.contains_opened(&file).map_err(|error| {
            Error::Input(format!("cannot inspect measurement identity: {error}"))
        })?
    {
        return Err(Error::Input(
            "private measurement artifact cannot be parsed".into(),
        ));
    }
    let metadata = file.metadata().map_err(|error| {
        Error::Input(format!("cannot inspect {kind} {}: {error}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(Error::Input(format!(
            "{kind} {} must be a regular file",
            path.display()
        )));
    }
    if metadata.len() > limit {
        return Err(Error::Input(format!(
            "{kind} {} exceeds {}",
            path.display(),
            limit_label(limit)
        )));
    }
    #[cfg(test)]
    super::pipeline_tests::after_open(&file, path);
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::Input(format!("cannot read {kind} {}: {error}", path.display())))?;
    if let Some(private) = private {
        private.validate_directories().map_err(|error| {
            Error::Input(format!("cannot inspect measurement identity: {error}"))
        })?;
    }
    if bytes.len() as u64 > limit {
        return Err(Error::Input(format!(
            "{kind} {} exceeds {}",
            path.display(),
            limit_label(limit)
        )));
    }
    String::from_utf8(bytes)
        .map_err(|error| Error::Input(format!("cannot read {kind} {}: {error}", path.display())))
}
fn limit_label(limit: u64) -> String {
    if limit.is_multiple_of(1024 * 1024) {
        format!("{} MiB", limit / (1024 * 1024))
    } else {
        format!("{} KiB", limit / 1024)
    }
}
pub(super) fn read_benchmark_text(path: &Path) -> Result<String, Error> {
    read_text_limit(path, "benchmark configuration", 64 * 1024)
}
pub(super) fn read_json(path: &Path) -> Result<Value, Error> {
    let value = serde_json::from_str(&read_text(path, "measurement file")?).map_err(|error| {
        Error::Input(format!(
            "invalid measurement JSON {}: {error}",
            path.display()
        ))
    })?;
    crate::process_termination::recorded(&value).map_err(|error| Error::Input(error.into()))?;
    Ok(value)
}

#[allow(unsafe_code)]
pub(crate) fn read_apparmor_detail_page(directory: &Path, name: &str) -> Result<String, Error> {
    read_detail_page_bounded(
        directory,
        name,
        crate::collectors::adapters::apparmor::DETAIL_MAX_PAGE_BYTES as u64,
    )
}

#[cfg(any(unix, test))]
fn read_detail_page_bytes(reader: impl Read, limit: u64) -> Result<String, Error> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(crate::io_error)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Input(
            "detail page exceeds the page size limit".into(),
        ));
    }
    String::from_utf8(bytes).map_err(|_| Error::Input("detail page is not UTF-8".into()))
}

#[allow(unsafe_code)]
pub(crate) fn read_detail_page_bounded(
    directory: &Path,
    name: &str,
    limit: u64,
) -> Result<String, Error> {
    #[cfg(unix)]
    {
        use std::{
            ffi::CString,
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::{ffi::OsStrExt, fs::OpenOptionsExt},
            },
        };
        let parent = directory
            .parent()
            .ok_or_else(|| Error::Input("AppArmor detail parent is missing".into()))?;
        let component = directory
            .file_name()
            .ok_or_else(|| Error::Input("AppArmor detail directory is missing".into()))?;
        let component = CString::new(component.as_bytes())
            .map_err(|_| Error::Input("invalid AppArmor detail directory".into()))?;
        let filename = CString::new(name)
            .map_err(|_| Error::Input("invalid AppArmor detail page name".into()))?;
        let root = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .map_err(|error| {
                Error::Input(format!(
                    "cannot open AppArmor measurement directory: {error}"
                ))
            })?;
        // SAFETY: descriptors remain owned by File, and both names are NUL-terminated.
        let dir_fd = unsafe {
            libc::openat(
                root.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(Error::Input(format!(
                "cannot open AppArmor detail directory: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: successful openat returns a fresh descriptor owned by this File.
        let detail = unsafe { fs::File::from_raw_fd(dir_fd) };
        // SAFETY: detail remains open and filename is NUL-terminated.
        let page_fd = unsafe {
            libc::openat(
                detail.as_raw_fd(),
                filename.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if page_fd < 0 {
            return Err(Error::Input(format!(
                "cannot open AppArmor detail page: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: successful openat returns a fresh descriptor owned by this File.
        let page = unsafe { fs::File::from_raw_fd(page_fd) };
        if !page.metadata().map_err(crate::io_error)?.is_file() {
            return Err(Error::Input(
                "AppArmor detail page must be a regular file".into(),
            ));
        }
        read_detail_page_bytes(page, limit)
    }
    #[cfg(not(unix))]
    {
        let path = directory.join(name);
        for component in [directory, path.as_path()] {
            if fs::symlink_metadata(component)
                .map_err(crate::io_error)?
                .file_type()
                .is_symlink()
            {
                return Err(Error::Input(
                    "AppArmor detail paths must not use symlinks".into(),
                ));
            }
        }
        read_text_limit_with_policy(&path, "AppArmor event detail page", limit, true)
    }
}
pub(super) fn read_svg(path: &Path, artifact: &str) -> Result<String, Error> {
    read_svg_limit(path, artifact, MAX_BYTES, None)
}

/// Load a flamegraph only when it is small enough to inline safely. Larger
/// graphs remain validated external assets so report generation cannot fail
/// after a successful benchmark merely because an SVG is too large to embed.
pub(super) fn read_flamegraph_preview(
    path: &Path,
    artifact: &str,
) -> Result<Option<String>, Error> {
    read_flamegraph_preview_checked(path, artifact, None)
}

fn read_flamegraph_preview_checked(
    path: &Path,
    artifact: &str,
    private: Option<&super::PrivateArtifactIdentities>,
) -> Result<Option<String>, Error> {
    const MAX_INLINE_FLAMEGRAPH_BYTES: u64 = 64 * 1024 * 1024;
    let metadata = fs::metadata(path).map_err(|error| {
        Error::Run(format!(
            "cannot inspect embedded SVG artifact {artifact}: {error}"
        ))
    })?;
    if metadata.len() > MAX_INLINE_FLAMEGRAPH_BYTES {
        validate_external_svg_checked(path, artifact, private)?;
        return Ok(None);
    }
    read_svg_limit(path, artifact, MAX_INLINE_FLAMEGRAPH_BYTES, private).map(Some)
}

fn read_svg_limit(
    path: &Path,
    artifact: &str,
    limit: u64,
    private: Option<&super::PrivateArtifactIdentities>,
) -> Result<String, Error> {
    let svg = read_text_checked(path, "embedded SVG artifact", limit, true, private).map_err(
        |error| {
            Error::Run(format!(
                "cannot read embedded SVG artifact {artifact}: {error}"
            ))
        },
    )?;
    let trimmed = svg.trim_start();
    if !trimmed.starts_with("<svg") && !trimmed.starts_with("<?xml") {
        return Err(Error::Run(format!(
            "embedded SVG artifact {artifact} does not contain an SVG document"
        )));
    }
    Ok(svg)
}

/// Validate a report-relative SVG which remains external to the report HTML.
///
/// Flamegraphs can be substantially larger than the bounded inline-preview
/// limit. They are referenced from a CSP-constrained image wrapper, so validate
/// their regular-file shape and SVG prefix without retaining the whole document
/// in memory.
pub(super) fn validate_external_svg(path: &Path, artifact: &str) -> Result<(), Error> {
    validate_external_svg_checked(path, artifact, None)
}

fn validate_external_svg_checked(
    path: &Path,
    artifact: &str,
    private: Option<&super::PrivateArtifactIdentities>,
) -> Result<(), Error> {
    // Derived aggregate flamegraphs can legitimately exceed 512 MiB at high
    // replay concurrency. Keep a finite 4 GiB bound while allowing the largest
    // supported aggregate to remain an external, sandboxed asset; files above
    // the 64 MiB inline limit are never retained in report memory.
    const MAX_EXTERNAL_SVG_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|error| {
        Error::Run(format!(
            "cannot read external SVG artifact {artifact}: {error}"
        ))
    })?;
    if let Some(private) = private
        && private.contains_opened(&file).map_err(|error| {
            Error::Input(format!("cannot inspect measurement identity: {error}"))
        })?
    {
        return Err(Error::Input(
            "private measurement artifact cannot be parsed".into(),
        ));
    }
    let metadata = file.metadata().map_err(|error| {
        Error::Run(format!(
            "cannot inspect external SVG artifact {artifact}: {error}"
        ))
    })?;
    if !metadata.is_file() || metadata.len() > MAX_EXTERNAL_SVG_BYTES {
        return Err(Error::Run(format!(
            "external SVG artifact {artifact} is not a bounded regular SVG file"
        )));
    }
    let mut prefix = [0_u8; 1024];
    let count = file.read(&mut prefix).map_err(|error| {
        Error::Run(format!(
            "cannot read external SVG artifact {artifact}: {error}"
        ))
    })?;
    if let Some(private) = private {
        private.validate_directories().map_err(|error| {
            Error::Input(format!("cannot inspect measurement identity: {error}"))
        })?;
    }
    let prefix = std::str::from_utf8(&prefix[..count]).map_err(|error| {
        Error::Run(format!(
            "cannot read external SVG artifact {artifact}: {error}"
        ))
    })?;
    let trimmed = prefix.trim_start();
    if !trimmed.starts_with("<svg") && !trimmed.starts_with("<?xml") {
        return Err(Error::Run(format!(
            "external SVG artifact {artifact} does not contain an SVG document"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn preview_open_rejects_private_hardlink_and_symlink_replacement() {
        use std::os::unix::fs::symlink;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-preview-private-")
                .unwrap();
        let measurements = root.join("measurements");
        let owned = measurements.join("opencode-tool-hook-diagnostic-owned");
        std::fs::create_dir_all(&owned).unwrap();
        let private = owned.join("diagnostic.json");
        std::fs::write(&private, "<svg>private-clock</svg>").unwrap();
        let candidate = root.join("flamegraph.svg");
        for hard in [true, false] {
            std::fs::write(&candidate, "<svg>public</svg>").unwrap();
            let identities = super::super::private_artifact_identities(&measurements).unwrap();
            std::fs::remove_file(&candidate).unwrap();
            if hard {
                std::fs::hard_link(&private, &candidate).unwrap();
            } else {
                symlink(&private, &candidate).unwrap();
            }
            assert!(
                super::read_svg_limit(&candidate, "flamegraph.svg", 1024, Some(&identities))
                    .is_err()
            );
            assert!(
                super::read_flamegraph_preview_checked(
                    &candidate,
                    "flamegraph.svg",
                    Some(&identities)
                )
                .is_err()
            );
            std::fs::remove_file(&candidate).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    use super::*;

    #[test]
    fn controller_consistency_is_visible_only_after_existing_raw_reconciliation() {
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        for collector in ["apparmor", "landlock"] {
            let raw = serde_json::json!({"collector":collector,"raw_bytes":17,
                "raw_sha256":"c".repeat(64),"target":{"pid":42,"start_time_ticks":123,
                "attach":false,"ticks_per_second":100}});
            let receipt = crate::measurements::capture_consistency::Admission::fixture(
                target,
                "attempt-1",
                "session-1",
            )
            .finish(collector, &raw)
            .unwrap();
            let receipt = serde_json::to_value(receipt).unwrap();
            let sample = serde_json::json!({"capture_receipt":raw});
            let run = serde_json::json!({"task":{"attempt_id":"attempt-1"},
                "session_temporal_publication":"session-1"});
            let name = format!("{collector}-session-temporal");
            for matched in [false, true] {
                let mut documents = BTreeMap::from([(
                    name.clone(),
                    serde_json::json!({
                    "controller_consistency":{"status":"unavailable"}}),
                )]);
                reconcile_controller_consistency(
                    &mut documents,
                    collector,
                    Some(&sample),
                    Some(&receipt),
                    Some(
                        &serde_json::json!({"schema_version":1,"collector":collector,"admission":receipt["admission"]}),
                    ),
                    Some(&run),
                    matched,
                );
                assert_eq!(
                    documents[&name]["controller_consistency"]["status"],
                    if matched {
                        "matched-retained-raw-and-run"
                    } else {
                        "unavailable"
                    }
                );
                assert!(
                    documents[&name]["controller_consistency"]
                        .get("admission")
                        .is_none()
                );
            }
            let mut denied = BTreeMap::from([(
                name.clone(),
                serde_json::json!({
                "controller_consistency":{"status":"unavailable"}}),
            )]);
            reconcile_controller_consistency(
                &mut denied,
                collector,
                Some(&sample),
                Some(&receipt),
                None,
                Some(&run),
                true,
            );
            assert_eq!(
                denied[&name]["controller_consistency"]["status"],
                "unavailable"
            );
        }
    }

    fn temporal_timeline_fixture(token: &str) -> (Value, Value) {
        let boundaries = serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC",
            "clock_domain":"a".repeat(64),"completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":20}]});
        let timeline = serde_json::json!({"schema_version":1,"source":"pi-extension-turn-end-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"publication":token,
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":boundaries["turns"]}]});
        (boundaries, timeline)
    }

    fn write_temporal_timeline(root: &Path, token: &str) {
        let (boundaries, timeline) = temporal_timeline_fixture(token);
        fs::write(root.join("agent-turns.json"), boundaries.to_string()).unwrap();
        fs::write(root.join("agent-sessions.json"), timeline.to_string()).unwrap();
    }

    #[test]
    fn turn_observation_partition_requires_current_session_turn() {
        let token = "current";
        let (boundaries, timeline) = temporal_timeline_fixture(token);
        let summary = serde_json::json!({"publication":token,"incomplete_sessions":false,
            "status":"temporal-observation","by_session_turn":[{"session":1,"turn":1,"events":2}],
            "turn_observation_partition":{"status":"temporal-partition",
                "by_session_turn":[{"session":1,"turn":1,"events":1}]}});
        let run = serde_json::json!({"agent_temporal_schema":1,
            "session_temporal_publication":token,"agent_temporal_timeline":timeline,
            "agent_temporal_observations":{"apparmor":summary}});
        let documents = BTreeMap::from([
            ("agent-turns".into(), boundaries),
            (
                "turn-measurements".into(),
                serde_json::json!({"session_temporal_publication":token}),
            ),
        ]);
        let mut valid = documents.clone();
        validate_session_temporal_publication(&mut valid, Some(&run));
        assert_eq!(
            valid["apparmor-session-temporal"]["turn_observation_partition"]["status"],
            "temporal-partition"
        );
        for case in [
            "stale-turn",
            "missing-parent",
            "excess-count",
            "duplicate",
            "duplicate-parent",
        ] {
            let mut stale = run.clone();
            let summary = &mut stale["agent_temporal_observations"]["apparmor"];
            match case {
                "stale-turn" => {
                    summary["turn_observation_partition"]["by_session_turn"][0]["turn"] = 2.into()
                }
                "missing-parent" => summary["by_session_turn"] = serde_json::json!([]),
                "excess-count" => {
                    summary["turn_observation_partition"]["by_session_turn"][0]["events"] = 3.into()
                }
                "duplicate" => summary["turn_observation_partition"]["by_session_turn"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"session":1,"turn":1,"events":1})),
                _ => summary["by_session_turn"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"session":1,"turn":1,"events":2})),
            }
            let mut invalid = documents.clone();
            validate_session_temporal_publication(&mut invalid, Some(&stale));
            assert_eq!(
                invalid["apparmor-session-temporal"]["status"], "temporal-observation",
                "{case}"
            );
            assert_eq!(
                invalid["apparmor-session-temporal"]["turn_observation_partition"]["status"],
                "unavailable",
                "{case}"
            );
        }
    }

    #[test]
    fn callback_candidates_require_current_published_session_turn() {
        let token = "current";
        let (boundaries, timeline, evidence, candidates) =
            crate::measurements::callback_windows::tests::report_fixture(token);
        assert_eq!(candidates["delegated_quality"], "partial");
        assert_eq!(
            candidates["candidates"][0]["operation"],
            "session-2-turn-1-tool-1"
        );
        assert_eq!(candidates["incomplete_turn"], 1);
        let base = BTreeMap::from([
            ("agent-turns".into(), boundaries),
            ("agent-sessions".into(), timeline),
            ("callback-window-evidence".into(), evidence),
            (
                "turn-measurements".into(),
                serde_json::json!({"session_temporal_publication":token}),
            ),
            (
                "apparmor-session-temporal".into(),
                serde_json::json!({"publication":token,"incomplete_sessions":true,
                "status":"temporal-observation","by_session_turn":[],"callback_candidates":candidates}),
            ),
        ]);
        let run = serde_json::json!({"session_temporal_publication":token});
        let mut documents = base.clone();
        validate_session_temporal_publication(&mut documents, Some(&run));
        assert_eq!(
            documents["apparmor-session-temporal"]["callback_candidates"]["status"],
            "candidate-temporal-observation"
        );
        for case in [
            "wrong-session",
            "wrong-turn",
            "stale-operation",
            "private",
            "missing",
            "malformed",
            "stale-evidence",
        ] {
            let mut documents = base.clone();
            match case {
                "wrong-session" => {
                    documents.get_mut("apparmor-session-temporal").unwrap()["callback_candidates"]
                        ["candidates"][0]["session"] = 1.into()
                }
                "wrong-turn" => {
                    documents.get_mut("apparmor-session-temporal").unwrap()["callback_candidates"]
                        ["candidates"][0]["turn"] = 2.into()
                }
                "stale-operation" => {
                    documents.get_mut("apparmor-session-temporal").unwrap()["callback_candidates"]
                        ["candidates"][0]["operation"] = "session-2-turn-1-tool-2".into()
                }
                "private" => {
                    documents.get_mut("apparmor-session-temporal").unwrap()["callback_candidates"]
                        ["candidates"][0]["operation"] = "private-secret-value".into()
                }
                "missing" => {
                    documents.remove("callback-window-evidence");
                }
                "malformed" => {
                    documents.get_mut("callback-window-evidence").unwrap()["delegated"]["unexpected"] =
                        true.into()
                }
                _ => {
                    documents.get_mut("callback-window-evidence").unwrap()["publication"] =
                        "old".into()
                }
            }
            validate_session_temporal_publication(&mut documents, Some(&run));
            assert_eq!(
                documents["apparmor-session-temporal"]["callback_candidates"]["status"],
                "unavailable",
                "{case}"
            );
            assert_eq!(
                documents["apparmor-session-temporal"]["status"], "temporal-observation",
                "{case}"
            );
        }
    }

    #[test]
    fn callback_candidates_validate_embedded_current_run() {
        let token = "current";
        let (boundaries, timeline, evidence, candidates) =
            crate::measurements::callback_windows::tests::report_fixture(token);
        let summary = serde_json::json!({"publication":token,"incomplete_sessions":true,
            "status":"temporal-observation","by_session_turn":[],"callback_candidates":candidates});
        let run = serde_json::json!({"agent_temporal_schema":1,
            "session_temporal_publication":token,"agent_temporal_timeline":timeline,
            "agent_temporal_observations":{"apparmor":summary}});
        let documents = BTreeMap::from([
            ("agent-turns".into(), boundaries),
            ("callback-window-evidence".into(), evidence),
            (
                "turn-measurements".into(),
                serde_json::json!({"session_temporal_publication":token}),
            ),
        ]);
        let mut valid = documents.clone();
        validate_session_temporal_publication(&mut valid, Some(&run));
        assert_eq!(
            valid["apparmor-session-temporal"]["callback_candidates"]["status"],
            "candidate-temporal-observation"
        );
        let mut invalid_rows = run.clone();
        invalid_rows["agent_temporal_observations"]["apparmor"]["by_session_turn"] =
            serde_json::json!([{"session":1,"turn":1,"events":1}]);
        let mut actual = documents.clone();
        validate_session_temporal_publication(&mut actual, Some(&invalid_rows));
        assert_eq!(actual["apparmor-session-temporal"]["status"], "unavailable");
        for flag in [
            serde_json::json!(false),
            serde_json::Value::Null,
            serde_json::json!("true"),
        ] {
            let mut actual = documents.clone();
            let mut current = run.clone();
            current["agent_temporal_observations"]["apparmor"]["incomplete_sessions"] = flag;
            current["agent_temporal_observations"]["apparmor"]["by_session_turn"] =
                serde_json::json!([{"session":1,"turn":1,"events":1}]);
            validate_session_temporal_publication(&mut actual, Some(&current));
            assert_eq!(actual["apparmor-session-temporal"]["status"], "unavailable");
        }
        for case in ["stale-operation", "stale-evidence", "stale-timeline"] {
            let mut actual = documents.clone();
            let mut current = run.clone();
            match case {
                "stale-operation" => {
                    current["agent_temporal_observations"]["apparmor"]["callback_candidates"]["candidates"]
                        [0]["operation"] = "private-secret".into()
                }
                "stale-evidence" => {
                    actual.get_mut("callback-window-evidence").unwrap()["publication"] =
                        "old".into()
                }
                _ => current["agent_temporal_timeline"]["publication"] = "old".into(),
            }
            validate_session_temporal_publication(&mut actual, Some(&current));
            assert_ne!(
                actual["apparmor-session-temporal"]["callback_candidates"]["status"],
                "candidate-temporal-observation",
                "{case}"
            );
        }
    }

    #[test]
    fn unreconciled_lifecycle_diagnostic_is_not_exposed_on_report_reload() {
        let token = "current";
        let (boundaries, timeline, evidence, candidates) =
            crate::measurements::callback_windows::tests::report_fixture(token);
        for sample in [
            serde_json::json!({"schema_version":1,"status":"unverified-diagnostic",
                "records":[{"kind":"fork"}]}),
            serde_json::json!({"schema_version":1,"status":"observed-partial",
                "records":[{"kind":"exit"}],"causal_ownership":"verified"}),
            serde_json::json!("malformed"),
        ] {
            let summary = serde_json::json!({"publication":token,"incomplete_sessions":true,
                "status":"temporal-observation","by_session_turn":[],
                "callback_candidates":candidates,"process_lifecycle":sample});
            let run = serde_json::json!({"agent_temporal_schema":1,
                "session_temporal_publication":token,"agent_temporal_timeline":timeline,
                "agent_temporal_observations":{"apparmor":summary}});
            let mut documents = BTreeMap::from([
                ("agent-turns".into(), boundaries.clone()),
                ("callback-window-evidence".into(), evidence.clone()),
                (
                    "turn-measurements".into(),
                    serde_json::json!({"session_temporal_publication":token}),
                ),
            ]);
            validate_session_temporal_publication(&mut documents, Some(&run));
            assert_eq!(
                documents["apparmor-session-temporal"]["status"],
                "temporal-observation"
            );
            assert_eq!(
                documents["apparmor-session-temporal"]["process_lifecycle"]["status"],
                "unavailable"
            );
            assert!(
                documents["apparmor-session-temporal"]["process_lifecycle"]
                    .get("records")
                    .is_none()
            );
        }
        // Even identical numeric identities from another run, missing raw
        // capture, or an altered sample never acquire provenance on reload.
        for case in ["stale-publication", "missing-raw", "cross-run"] {
            let summary = serde_json::json!({"publication":if case == "stale-publication" {"old"} else {token},
                "incomplete_sessions":true,"status":"temporal-observation","by_session_turn":[],
                "process_lifecycle":{"schema_version":1,"status":"unverified-diagnostic",
                    "records":[{"kind":"exit","task":{"tgid":42,"tid":42,"task_start_boottime_ns":123}}]}});
            let run = serde_json::json!({"agent_temporal_schema":1,
                "session_temporal_publication":token,"agent_temporal_timeline":timeline,
                "agent_temporal_observations":{"apparmor":summary}});
            let mut documents = BTreeMap::from([
                ("agent-turns".into(), boundaries.clone()),
                ("callback-window-evidence".into(), evidence.clone()),
                (
                    "turn-measurements".into(),
                    serde_json::json!({"session_temporal_publication":token}),
                ),
            ]);
            validate_session_temporal_publication(&mut documents, Some(&run));
            assert_ne!(
                documents["apparmor-session-temporal"]["process_lifecycle"]["status"],
                "unverified-diagnostic",
                "{case}"
            );
        }
    }

    #[test]
    fn lifecycle_candidates_require_matching_publication() {
        let token = "current";
        let (boundaries, timeline, _, _) =
            crate::measurements::callback_windows::tests::report_fixture(token);
        let sample = serde_json::json!({"schema_version":1,"status":"unverified-diagnostic"});
        let summary = serde_json::json!({"publication":token,"incomplete_sessions":true,
            "status":"temporal-observation","by_session_turn":[],"process_lifecycle":sample});
        for collector in ["apparmor", "landlock"] {
            let run = serde_json::json!({"agent_temporal_schema":1,
            "session_temporal_publication":token,"agent_temporal_timeline":timeline,
            "agent_temporal_observations":{collector:summary}});
            let documents = BTreeMap::from([
                ("agent-turns".into(), boundaries.clone()),
                (
                    "turn-measurements".into(),
                    serde_json::json!({"session_temporal_publication":token}),
                ),
            ]);
            let mut valid = documents.clone();
            assert_eq!(
                validate_session_temporal_publication(&mut valid, Some(&run)),
                if collector == "apparmor" {
                    (Some(sample.clone()), None)
                } else {
                    (None, Some(sample.clone()))
                }
            );
            assert_eq!(
                valid[&format!("{collector}-session-temporal")]["process_lifecycle"]["status"],
                "unavailable"
            );
            if collector == "landlock" {
                for (bound, matches) in [(false, true), (true, false)] {
                    let mut denied = valid.clone();
                    reconcile_landlock_lifecycle(&mut denied, Some(&sample), bound, |_| matches);
                    assert_eq!(
                        denied["landlock-session-temporal"]["process_lifecycle"]["status"],
                        "unavailable"
                    );
                }
                reconcile_landlock_lifecycle(&mut valid, Some(&sample), true, |_| true);
                let result = &valid["landlock-session-temporal"]["process_lifecycle"];
                assert_eq!(result["capture_consistency"], "matched-retained-raw");
                assert_eq!(result["status"], "unverified-diagnostic");
                assert_eq!(result["attempt_identity"], "unknown");
                assert_eq!(result["join_qualification"], "unavailable");
                assert!(result.get("records").is_none());
            }
            let mut stale = run.clone();
            stale["agent_temporal_observations"][collector]["publication"] =
                serde_json::json!("old");
            assert_eq!(
                validate_session_temporal_publication(&mut documents.clone(), Some(&stale)),
                (None, None)
            );
        }
        let run = serde_json::json!({"agent_temporal_schema":1,
            "session_temporal_publication":token,"agent_temporal_timeline":timeline,
            "agent_temporal_observations":{"apparmor":summary,"landlock":summary}});
        let mut documents = BTreeMap::from([
            ("agent-turns".into(), boundaries),
            (
                "turn-measurements".into(),
                serde_json::json!({"session_temporal_publication":token}),
            ),
        ]);
        assert_eq!(
            validate_session_temporal_publication(&mut documents, Some(&run)),
            (Some(sample.clone()), Some(sample))
        );
    }

    #[test]
    fn callback_candidates_actual_loader_and_report_reject_private_and_stale_sources() {
        use serde_json::json;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-callback-load-")
            .unwrap();
        let (boundaries, timeline, evidence, candidates) =
            crate::measurements::callback_windows::tests::report_fixture("current");
        let write =
            |name: &str, value: &Value| fs::write(root.join(name), value.to_string()).unwrap();
        write(
            "run.json",
            &json!({"session_temporal_publication":"current"}),
        );
        write(
            "turn-measurements.json",
            &json!({"session_temporal_publication":"current"}),
        );
        write("agent-turns.json", &boundaries);
        write("agent-sessions.json", &timeline);
        write("callback-window-evidence.json", &evidence);
        let mut summary = json!({"schema_version":1,"collector":"apparmor","status":"temporal-observation","incomplete_sessions":true,"incomplete_session_uncertain":0,
            "publication":"current","observed":0,"outside_observed_windows":0,"boundary":0,
            "overlapping_windows":0,"invalid_clock_or_interval":0,"by_session_turn":[],"callback_candidates":candidates});
        write("apparmor-session-temporal.json", &summary);
        let render = || {
            let documents = load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap()
                .3;
            super::super::rendering::render_session_temporal_summaries(&documents)
        };
        let html = render();
        assert!(html.contains("session-2-turn-1-tool-1"));
        assert!(html.contains("incomplete turn: 1"));
        let valid_html = super::super::rendering::render_session_temporal_summaries(
            &load_collectors_for_run(
                &root,
                true,
                &mut BTreeMap::new(),
                &json!({"session_temporal_publication":"current"}),
            )
            .unwrap()
            .3,
        );
        assert!(valid_html.contains("session-2-turn-1-tool-1"));
        let stale_run_html = super::super::rendering::render_session_temporal_summaries(
            &load_collectors_for_run(
                &root,
                true,
                &mut BTreeMap::new(),
                &json!({"session_temporal_publication":"other"}),
            )
            .unwrap()
            .3,
        );
        assert!(!stale_run_html.contains("session-2-turn-1-tool-1"));
        summary["callback_candidates"]["candidates"][0]["operation"] =
            "private-secret-value".into();
        write("apparmor-session-temporal.json", &summary);
        let html = render();
        assert!(!html.contains("private-secret-value"));
        assert!(html.contains("Callback candidate observations unavailable or invalid"));
        summary["callback_candidates"]["candidates"][0]["operation"] =
            "session-2-turn-1-tool-1".into();
        write("apparmor-session-temporal.json", &summary);
        let mut stale = evidence.clone();
        stale["publication"] = "old".into();
        write("callback-window-evidence.json", &stale);
        assert!(!render().contains("session-2-turn-1-tool-1"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supervisor_temporal_uses_only_embedded_current_run() {
        let summary = serde_json::json!({"publication":"old","status":"temporal-observation"});
        let name = "apparmor-supervisor-session-temporal".to_owned();
        for run in [
            serde_json::json!({}),
            serde_json::json!({"supervisor_temporal_publication":"new"}),
        ] {
            let mut docs = BTreeMap::from([(name.clone(), summary.clone())]);
            validate_supervisor_temporal_publication(&run, &mut docs);
            assert_eq!(docs[&name]["status"], "unavailable");
        }
        let mut docs = BTreeMap::from([(name.clone(), summary.clone())]);
        validate_supervisor_temporal_publication(
            &serde_json::json!({"supervisor_temporal_publication":"old"}),
            &mut docs,
        );
        assert_eq!(docs[&name]["status"], "unavailable");
        let current = serde_json::json!({"collector":"apparmor", "status":"temporal-observation"});
        let mut docs = BTreeMap::from([(name.clone(), summary)]);
        validate_supervisor_temporal_publication(
            &serde_json::json!({"supervisor_temporal_observations":{
                "apparmor":current,"landlock":{"status":"unavailable"}}}),
            &mut docs,
        );
        assert_eq!(docs[&name], current);
        assert_eq!(
            docs["landlock-supervisor-session-temporal"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn embedded_agent_summary_requires_matching_timeline_and_publication() {
        let current = serde_json::json!({"schema_version":1,"collector":"apparmor",
            "status":"temporal-observation","publication":"current","observed":0,
            "by_session_turn":[{"session":1,"turn":1}],"outside_observed_windows":0,"boundary":0,
            "overlapping_windows":0,"invalid_clock_or_interval":0});
        let (boundaries, timeline) = temporal_timeline_fixture("current");
        let run = serde_json::json!({"agent_temporal_schema":1,
            "session_temporal_publication":"current", "agent_temporal_timeline":timeline,
            "agent_temporal_observations":{"apparmor":current}});
        let documents = BTreeMap::from([
            (
                "apparmor-session-temporal".into(),
                serde_json::json!({"status":"old"}),
            ),
            (
                "landlock-session-temporal".into(),
                serde_json::json!({"status":"old"}),
            ),
            ("agent-turns".into(), boundaries),
            (
                "turn-measurements".into(),
                serde_json::json!({"session_temporal_publication":"current"}),
            ),
        ]);
        let mut valid = documents.clone();
        validate_session_temporal_publication(&mut valid, Some(&run));
        assert_eq!(valid["apparmor-session-temporal"], current);
        assert_eq!(valid["landlock-session-temporal"]["status"], "unavailable");
        for invalid in [
            serde_json::json!({"agent_temporal_schema":1,"agent_temporal_observations":{"apparmor":current}}),
            {
                let mut value = run.clone();
                value["agent_temporal_timeline"]["publication"] = "old".into();
                value
            },
            {
                let mut value = run.clone();
                value["agent_temporal_observations"]["apparmor"]["by_session_turn"][0]["session"] =
                    999.into();
                value
            },
            {
                let mut value = run.clone();
                value["session_temporal_publication"] = "old".into();
                value
            },
        ] {
            let mut actual = documents.clone();
            validate_session_temporal_publication(&mut actual, Some(&invalid));
            assert_eq!(actual["apparmor-session-temporal"]["status"], "unavailable");
        }
        let mut no_security_retry = documents;
        validate_session_temporal_publication(
            &mut no_security_retry,
            Some(&serde_json::json!({"agent_temporal_schema":1,
                "session_temporal_publication":"current"})),
        );
        assert_eq!(
            no_security_retry["apparmor-session-temporal"]["status"],
            "unavailable"
        );
        assert_eq!(
            no_security_retry["landlock-session-temporal"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn optional_session_temporal_evidence_never_blocks_historical_comparison() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-optional-session-")
                .unwrap();
        let load = || {
            load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap()
                .3
        };
        assert!(!load().contains_key("apparmor-session-temporal"));
        let path = root.join("apparmor-session-temporal.json");
        fs::write(&path, b"{invalid").unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(&path, br#"{"schema_version":1,"status":"unavailable"}"#).unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            &path,
            br#"{"schema_version":1,"status":"temporal-observation","publication":"old"}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            root.join("turn-measurements.json"),
            br#"{"session_temporal_publication":"new"}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            &path,
            br#"{"schema_version":1,"status":"temporal-observation","publication":"new","by_session_turn":[]}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            root.join("run.json"),
            br#"{"session_temporal_publication":"new"}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            root.join("agent-sessions.json"),
            br#"{"publication":"new"}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        write_temporal_timeline(&root, "new");
        assert_eq!(
            load()["apparmor-session-temporal"]["status"],
            "temporal-observation"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn optional_session_timeline_is_not_loaded_or_trusted() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-optional-timeline-")
                .unwrap();
        let timeline = root.join("agent-sessions.json");
        for bytes in [
            b"{invalid".as_slice(),
            br#"{"schema_version":1}"#.as_slice(),
        ] {
            fs::write(&timeline, bytes).unwrap();
            let mut documents = load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap()
                .3;
            validate_session_temporal_publication(&mut documents, None);
            assert!(!documents.contains_key("apparmor-session-temporal"));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn new_session_binds_optional_pair_to_the_committed_run_and_retry() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-retry-")
            .unwrap();
        let load = || {
            load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap()
                .3
        };
        let write_pair = |token: &str| {
            write_temporal_timeline(&root, token);
            fs::write(
                root.join("turn-measurements.json"),
                serde_json::json!({"session_temporal_publication":token}).to_string(),
            )
            .unwrap();
            fs::write(root.join("apparmor-session-temporal.json"),
                serde_json::json!({"schema_version":1,"status":"temporal-observation","publication":token,"by_session_turn":[]}).to_string()).unwrap();
        };
        let first = crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let first_token = first.session_temporal_publication.clone();
        fs::write(
            root.join("run.json"),
            serde_json::json!({"session_temporal_publication":first_token}).to_string(),
        )
        .unwrap();
        write_pair(&first_token);
        assert_eq!(
            load()["apparmor-session-temporal"]["status"],
            "temporal-observation"
        );
        fs::write(
            root.join("agent-sessions.json"),
            br#"{"publication":"other"}"#,
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(root.join("agent-sessions.json"), b"malformed").unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        write_pair(&first_token);
        let (_, mut mismatched) = temporal_timeline_fixture(&first_token);
        mismatched["sessions"][0]["turns"][0]["end_ns"] = serde_json::json!(19);
        fs::write(root.join("agent-sessions.json"), mismatched.to_string()).unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        write_pair(&first_token);
        for (session, turn, expected) in [
            (1, 1, "temporal-observation"),
            (2, 1, "unavailable"),
            (1, 2, "unavailable"),
        ] {
            let summary = serde_json::json!({"schema_version":1,"status":"temporal-observation",
                "publication":first_token,"by_session_turn":[{"session":session,"turn":turn,"events":1}]});
            fs::write(
                root.join("apparmor-session-temporal.json"),
                summary.to_string(),
            )
            .unwrap();
            assert_eq!(load()["apparmor-session-temporal"]["status"], expected);
        }
        write_pair(&first_token);
        drop(first);

        let mut second =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let second_token = second.session_temporal_publication.clone();
        assert_ne!(first_token, second_token);
        crate::measurements::turns::publish(&mut second, Some(1), &[]).unwrap();
        let unchanged: Value =
            serde_json::from_slice(&fs::read(root.join("turn-measurements.json")).unwrap())
                .unwrap();
        assert_eq!(unchanged["session_temporal_publication"], first_token);
        // The retry replaced root turns with an unavailable record, so the
        // old summary no longer has matching timeline evidence, even before
        // the new run record commits.
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            root.join("run.json"),
            serde_json::json!({"session_temporal_publication":second_token}).to_string(),
        )
        .unwrap();
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        drop(second);

        let retry = crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        let retry_token = retry.session_temporal_publication.clone();
        assert_ne!(second_token, retry_token);
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        write_pair(&retry_token);
        assert_eq!(load()["apparmor-session-temporal"]["status"], "unavailable");
        fs::write(
            root.join("run.json"),
            serde_json::json!({"session_temporal_publication":retry_token}).to_string(),
        )
        .unwrap();
        assert_eq!(
            load()["apparmor-session-temporal"]["status"],
            "temporal-observation"
        );
        drop(retry);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn optional_temporal_identity_needs_no_startup_file_or_security_collector() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-temporal-obstruction-")
                .unwrap();
        fs::create_dir(root.join("session-temporal-current.json")).unwrap();
        let session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        assert!(!session.session_temporal_publication.is_empty());
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn temporal_summary_requires_the_selected_run_snapshot() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-temporal-snapshot-")
                .unwrap();
        for (name, value) in [
            (
                "run.json",
                serde_json::json!({"session_temporal_publication":"new"}),
            ),
            (
                "turn-measurements.json",
                serde_json::json!({"session_temporal_publication":"new"}),
            ),
            (
                "agent-sessions.json",
                serde_json::json!({"publication":"new"}),
            ),
            (
                "apparmor-session-temporal.json",
                serde_json::json!({"schema_version":1,"status":"temporal-observation","publication":"new","by_session_turn":[]}),
            ),
        ] {
            fs::write(root.join(name), value.to_string()).unwrap();
        }
        write_temporal_timeline(&root, "new");
        let mut documents = load_collectors(&root, true, &mut BTreeMap::new())
            .unwrap()
            .3;
        assert_eq!(
            documents["apparmor-session-temporal"]["status"],
            "temporal-observation"
        );
        validate_session_temporal_publication(
            &mut documents,
            Some(&serde_json::json!({"session_temporal_publication":"old"})),
        );
        assert_eq!(
            documents["apparmor-session-temporal"]["status"],
            "unavailable"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_run_publication_never_authorizes_a_new_optional_summary() {
        use crate::evidence::{FaultPoint, tests::Scope};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-temporal-failure-")
                .unwrap();
        let run = root.join("run.json");
        for point in [FaultPoint::FileSync, FaultPoint::DirectorySync] {
            write_temporal_timeline(&root, "new");
            fs::write(&run, br#"{"session_temporal_publication":"old"}"#).unwrap();
            fs::write(
                root.join("turn-measurements.json"),
                br#"{"session_temporal_publication":"new"}"#,
            )
            .unwrap();
            fs::write(
                root.join("apparmor-session-temporal.json"),
                br#"{"schema_version":1,"status":"temporal-observation","publication":"new","by_session_turn":[]}"#,
            )
            .unwrap();
            let fault = Scope::new(run.clone(), Some(point), vec![]);
            let result = crate::evidence::write_json(
                &run,
                &serde_json::json!({"session_temporal_publication":"new"}),
            );
            assert!(result.is_err());
            assert_eq!(fault.hits(), 1);
            drop(fault);
            let docs = load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap()
                .3;
            let actual: Value = serde_json::from_slice(&fs::read(&run).unwrap()).unwrap();
            let expected = if actual["session_temporal_publication"] == "new" {
                "temporal-observation"
            } else {
                "unavailable"
            };
            assert_eq!(docs["apparmor-session-temporal"]["status"], expected);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn shared_evidence_snapshots_reject_symlinks_and_oversized_targets() {
        use std::os::unix::fs::symlink;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-snapshot-target-")
                .unwrap();
        fs::write(root.join("source.json"), "{}").unwrap();
        for name in [
            "measurement-target",
            "execution-target",
            "agent-turns",
            "execution-window",
            "operation-events",
        ] {
            let path = root.join(format!("{name}.json"));
            symlink("source.json", &path).unwrap();
            assert!(read_evidence_snapshots(&root, &[(name, 1024 * 1024)]).is_err());
            assert!(load_collectors(&root, true, &mut BTreeMap::new()).is_err());
            fs::remove_file(&path).unwrap();
            fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
            assert!(read_evidence_snapshots(&root, &[(name, 1024 * 1024)]).is_err());
            fs::remove_file(&path).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn apparmor_detail_open_rejects_symlinked_directory_and_page() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!(
            "asb-detail-nofollow-{}",
            crate::tools::runtime::unique_id()
        ));
        fs::create_dir(&root).unwrap();
        let actual = root.join("actual");
        fs::create_dir(&actual).unwrap();
        fs::write(actual.join("page.json"), "{}").unwrap();
        assert_eq!(
            read_apparmor_detail_page(&actual, "page.json").unwrap(),
            "{}"
        );
        symlink(&actual, root.join("linked")).unwrap();
        assert!(read_apparmor_detail_page(&root.join("linked"), "page.json").is_err());
        symlink("page.json", actual.join("linked.json")).unwrap();
        assert!(read_apparmor_detail_page(&actual, "linked.json").is_err());
        fs::write(actual.join("identity.json"), vec![b' '; 16 * 1024 + 1]).unwrap();
        assert!(read_detail_page_bounded(&actual, "identity.json", 16 * 1024).is_err());
        assert!(read_apparmor_detail_page(&actual, "identity.json").is_ok());
        fs::write(actual.join("large.json"), vec![b' '; 2 * 1024 * 1024 + 1]).unwrap();
        assert!(read_apparmor_detail_page(&actual, "large.json").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bounded_detail_reader_stops_after_limit_plus_one() {
        let mut oversized = std::io::Cursor::new(vec![b'x'; 1024 * 1024]);
        assert!(read_detail_page_bytes(&mut oversized, 16 * 1024).is_err());
        assert_eq!(oversized.position(), 16 * 1024 + 1);
        assert_eq!(read_detail_page_bytes(&b"ok"[..], 2).unwrap(), "ok");
    }

    #[test]
    fn oversized_flamegraph_is_validated_without_being_inlined() {
        let path = std::env::temp_dir().join(format!(
            "asb-large-flamegraph-{}-{}.svg",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let mut file = fs::File::create(&path).unwrap();
        use std::io::Write;
        file.write_all(b"<svg xmlns=\"http://www.w3.org/2000/svg\">")
            .unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
        drop(file);
        let result = read_flamegraph_preview(&path, "flamegraph.svg");
        assert!(result.is_ok(), "{result:?}");
        assert!(result.unwrap().is_none());
        let _ = fs::remove_file(path);
    }
}

pub(super) struct Request {
    pub path: String,
    pub parent: PathBuf,
    pub single: bool,
    pub sweep: crate::sweep::SweepFile,
    pub sweep_results: PathBuf,
    pub comparison_dir: PathBuf,
    pub plan: Option<crate::sweep::plan::SweepPlan>,
    pub campaign: Option<Value>,
    configurations: BTreeMap<PathBuf, String>,
}
pub(super) struct LoadedReport {
    pub request: Request,
    pub rows: Vec<BenchmarkData>,
    pub previews: BTreeMap<String, String>,
}

impl Request {
    fn read(
        path: &str,
        output_parent: Option<&Path>,
        invocation: Option<&Path>,
    ) -> Result<Self, Error> {
        let sweep_path = Path::new(path);
        let input_text = read_text(sweep_path, "TOML")?;
        let input: toml::Value = toml::from_str(&input_text)
            .map_err(|error| Error::Input(format!("cannot parse {path}: {error}")))?;
        let single = !input
            .as_table()
            .is_some_and(|table| table.contains_key("configs"));
        let mut sweep = if single {
            crate::sweep::SweepFile {
                sampled_trials: Vec::new(),
                resources: None,
                repeat: None,
                configs: vec![
                    sweep_path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                ],
            }
        } else {
            crate::sweep::parse_manifest(sweep_path, input)?
        };
        let original_parent = sweep_path.parent().unwrap_or_else(|| Path::new("."));
        let stem = sweep_path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("sweep");
        let output_parent = output_parent.unwrap_or(original_parent);
        let sweep_results = output_parent.join(format!("{stem}-results"));
        // Reopen the exact prepared winner set when reporting a sampled replay.
        // Resolving validates the retained ledgers and archives and never records.
        let plan_path = sweep_results.join("plan.json");
        let may_be_prepared = !sweep.sampled_trials.is_empty()
            || crate::sweep::sampled::has_preparation(
                sweep_path,
                crate::sweep::Options {
                    invocation_dir: invocation.or(Some(output_parent)),
                    ..Default::default()
                },
            )?;
        let sampled_replay = may_be_prepared
            && match fs::symlink_metadata(&plan_path) {
                Ok(_) => {
                    let text = read_text_limit(
                        &plan_path,
                        "sweep plan",
                        crate::sweep::plan::MAX_PLAN_BYTES as u64,
                    )?;
                    let value: Value = serde_json::from_str(&text)
                        .map_err(|error| Error::Input(format!("invalid sweep plan: {error}")))?;
                    let replay =
                        value.get("execution_mode").and_then(Value::as_str) == Some("replay");
                    let references =
                        value
                            .get("entries")
                            .and_then(Value::as_array)
                            .map(|entries| {
                                entries
                                    .iter()
                                    .filter_map(|entry| {
                                        entry.get("reference").and_then(Value::as_str)
                                    })
                                    .collect::<Vec<_>>()
                            });
                    let originals = sweep.configs.iter().map(String::as_str).collect::<Vec<_>>();
                    replay
                        && (!sweep.sampled_trials.is_empty()
                            || references.is_some_and(|refs| refs != originals))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => {
                    return Err(Error::Input(format!(
                        "cannot inspect sweep plan {}: {error}",
                        plan_path.display()
                    )));
                }
            };
        let selected = if sampled_replay {
            Some(crate::sweep::sampled::resolve(
                sweep_path,
                &sweep,
                crate::sweep::Options {
                    invocation_dir: invocation.or(Some(output_parent)),
                    ..Default::default()
                },
            )?)
        } else {
            None
        };
        let parent = if let Some(ref selected) = selected {
            sweep.configs = selected.references.clone();
            sweep.sampled_trials.clear();
            selected.parent.as_path()
        } else {
            original_parent
        };
        let mut configurations = BTreeMap::new();
        let mut configuration_bytes = 0usize;
        for reference in &sweep.configs {
            let config = checked_benchmark_reference(parent, reference, path)?;
            if configurations.contains_key(&config) {
                continue;
            }
            let text = if single {
                if input_text.len() > 64 * 1024 {
                    return Err(Error::Input(format!(
                        "benchmark configuration {} exceeds 64 KiB",
                        sweep_path.display()
                    )));
                }
                input_text.clone()
            } else {
                read_benchmark_text(&config)?
            };
            configuration_bytes = configuration_bytes.saturating_add(text.len());
            if configuration_bytes > 32 * 1024 * 1024 {
                return Err(Error::Input("comparison configuration inputs exceed 32 MiB; select a smaller task/model batch".into()));
            }
            configurations.insert(config, text);
        }
        let plan = if single {
            None
        } else {
            let plan_path = sweep_results.join("plan.json");
            match fs::symlink_metadata(&plan_path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(Error::Input(format!(
                        "cannot inspect sweep plan {}: {error}",
                        plan_path.display()
                    )));
                }
                Ok(_) => {
                    let bytes = read_text_limit(
                        &plan_path,
                        "sweep plan",
                        crate::sweep::plan::MAX_PLAN_BYTES as u64,
                    )?;
                    Some(crate::sweep::plan::SweepPlan::decode(
                        &plan_path,
                        bytes.as_bytes(),
                        parent,
                        &sweep,
                        |path| {
                            let text = configurations.get(path).ok_or_else(|| {
                                Error::Input(
                                    "sweep plan requested an uncaptured configuration".into(),
                                )
                            })?;
                            toml::from_str(text).map_err(|error| Error::Input(error.to_string()))
                        },
                    )?)
                }
            }
        };
        let comparison_dir = output_parent
            .join("results")
            .join(format!("{stem}-comparison"));
        Ok(Request {
            campaign: None,
            path: path.to_owned(),
            parent: parent.to_path_buf(),
            single,
            sweep,
            sweep_results,
            comparison_dir,
            plan,
            configurations,
        })
    }
}

#[cfg(test)]
pub(super) fn load(path: &str) -> Result<LoadedReport, Error> {
    load_at(path, None, None)
}

pub(super) fn load_at(
    path: &str,
    output_parent: Option<&Path>,
    invocation: Option<&Path>,
) -> Result<LoadedReport, Error> {
    if Path::new(path)
        .file_name()
        .is_some_and(|name| name == "plan.json")
    {
        return campaign::load(path);
    }
    let request = Request::read(path, output_parent, invocation)?;
    if request
        .plan
        .as_ref()
        .is_some_and(|plan| plan.execution.is_some())
    {
        return load_campaign_sweep(request);
    }
    let mut rows = Vec::new();
    let mut proofs = Vec::new();
    for (index, reference) in request.sweep.configs.iter().enumerate() {
        let configuration = load_configuration(&request, index, reference)?;
        for replica in 1..=configuration.concurrency {
            rows.push(load_attempt(
                &request,
                &configuration,
                replica,
                &mut proofs,
                None,
            )?);
        }
    }
    apply_pricing(&request, &mut rows)?;
    let mut previews = BTreeMap::new();
    for row in &rows {
        if row.result_source == ResultSource::RecoveredOfficialGrade {
            continue;
        }
        let private = if row.artifact_sources.is_empty() {
            None
        } else {
            row.preview_measurement_dir
                .as_deref()
                .map(super::private_artifact_identities)
                .transpose()
                .map_err(|error| {
                    Error::Input(format!(
                        "cannot inspect private measurement artifacts: {error}"
                    ))
                })?
        };
        for (href, physical) in &row.artifact_sources {
            let name = href.rsplit('/').next().unwrap_or(href);
            if matches!(
                crate::collectors::display_artifact(name),
                Some(crate::collectors::ArtifactDisplay::Svg { .. })
            ) && !previews.contains_key(href)
            {
                if name == "flamegraph.svg" {
                    if row.id.replica == 1
                        && row.replica_index.is_none_or(|replica| replica == 1)
                        && let Some(svg) =
                            read_flamegraph_preview_checked(physical, href, private.as_ref())?
                    {
                        previews.insert(href.clone(), svg);
                    }
                } else {
                    previews.insert(
                        href.clone(),
                        read_svg_limit(physical, href, MAX_BYTES, private.as_ref())?,
                    );
                }
            }
        }
    }
    Ok(LoadedReport {
        request,
        rows,
        previews,
    })
}

fn load_campaign_sweep(request: Request) -> Result<LoadedReport, Error> {
    let plan = request.plan.as_ref().expect("campaign sweep plan");
    let mut layouts = plan.read_campaigns(&request.sweep_results)?;
    let catalog = plan.generation_catalog(&request.sweep_results, &layouts)?;
    let budget = std::rc::Rc::new(std::cell::Cell::new(256 * 1024 * 1024));
    for layout in &mut layouts {
        layout.share_observation_budget(budget.clone());
    }
    let mut primary_bytes = 0u64;
    for layout in &layouts {
        primary_bytes = primary_bytes
            .checked_add(layout.preflight()?)
            .filter(|bytes| *bytes <= 256 * 1024 * 1024)
            .ok_or_else(|| {
                Error::Input("sweep primary observations exceed aggregate 256 MiB limit".into())
            })?;
    }
    let mut rows = Vec::new();
    let mut previews = BTreeMap::new();
    let mut proofs = Vec::new();
    for (index, (entry, layout)) in plan.entries.iter().zip(&layouts).enumerate() {
        let config = request.parent.join(&entry.reference);
        let (mut selected, artifacts) = campaign::rows(
            layout,
            &request,
            index,
            config,
            Some(&entry.selection),
            &mut proofs,
            catalog.as_ref(),
        )?;
        rows.append(&mut selected);
        previews.extend(artifacts);
    }
    campaign::verify_proofs(&proofs)?;
    apply_pricing(&request, &mut rows)?;
    Ok(LoadedReport {
        request,
        rows,
        previews,
    })
}

/// Derive a cost estimate from the price schedule captured when this sweep
/// started. Report generation never contacts a live provider.
fn apply_pricing(request: &Request, rows: &mut [BenchmarkData]) -> Result<(), Error> {
    for provider in crate::providers::names() {
        let Some(filename) = crate::providers::pricing_filename(provider) else {
            continue;
        };
        apply_provider_pricing(&request.sweep_results, provider, filename, rows)?;
    }
    Ok(())
}

fn apply_provider_pricing(
    root: &Path,
    provider: &str,
    filename: &str,
    rows: &mut [BenchmarkData],
) -> Result<(), Error> {
    let path = root.join(filename);
    let text = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::Input(format!(
                "cannot inspect pricing snapshot {}: {error}",
                path.display()
            )));
        }
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(Error::Input(
                "pricing snapshot must be a regular file".into(),
            ));
        }
        Ok(_) => read_text_limit_with_policy(&path, "pricing snapshot", MAX_BYTES, true)?,
    };
    let snapshot: Value = serde_json::from_str(&text)
        .map_err(|_| Error::Input(format!("invalid {provider} pricing snapshot")))?;
    crate::providers::validate_pricing(provider, &snapshot)?;
    for row in rows.iter_mut().filter(|row| row.provider == provider) {
        if let Some(estimate) =
            crate::providers::estimate_cost(provider, &snapshot, &row.model, &row.metrics)
        {
            row.metrics.insert("estimated_cost_usd".into(), estimate);
        }
    }
    Ok(())
}
struct Configuration {
    index: usize,
    config: PathBuf,
    result_dir: PathBuf,
    agent: String,
    workload: String,
    provider: String,
    model: String,
    thinking_effort: Option<crate::benchmark::ThinkingEffort>,
    concurrency: usize,
    batch: Option<u64>,
    expected_execution: Option<Value>,
    measurement_snapshot: Option<Value>,
    measurement_override: Option<Option<PathBuf>>,
    standalone: Option<crate::benchmark::BenchmarkConfig>,
    selection: Option<crate::workloads::TaskSelection>,
    outcomes: BTreeMap<usize, outcomes::Recorded>,
}
fn load_configuration(
    request: &Request,
    index: usize,
    reference: &str,
) -> Result<Configuration, Error> {
    let path = request.path.as_str();
    let parent = request.parent.as_path();
    let sweep_results = &request.sweep_results;
    let single = request.single;
    let plan = &request.plan;
    let config = checked_benchmark_reference(parent, reference, path)?;
    let mut result_dir = sweep_results.join(format!("{index:03}-{}", benchmark_stem(&config)));
    let text = &request.configurations[&config];
    let (agent, workload, provider, model, concurrency) = benchmark_identity_text(&config, text)?;
    let configuration =
        toml::from_str::<crate::benchmark::BenchmarkConfig>(text).map_err(|error| {
            Error::Input(format!(
                "cannot parse benchmark {}: {error}",
                config.display()
            ))
        })?;
    let config = if single {
        sweep_results
            .parent()
            .unwrap_or(parent)
            .join(config.file_name().unwrap_or_default())
    } else {
        config
    };
    let standalone = single.then(|| configuration.clone());
    if let Some(configuration) = &standalone {
        result_dir = crate::runner::resolve_log_path(&config, &configuration.log_file)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }
    let selection = plan
        .as_ref()
        .map(|plan| plan.entries[index].selection.clone());
    let mut outcomes = if let Some(configuration) = &standalone {
        outcomes::load_run(&config, configuration)?
    } else {
        outcomes::load(&result_dir, concurrency)?
    };
    if let Some(plan) = &plan {
        let mut imports = crate::sweep::recovered::load(
            &sweep_results.join(".checkpoint"),
            &result_dir,
            index,
            &plan.entries[index],
        )?;
        let closed = crate::sweep::closed_slot_reports(
            &sweep_results.join(".checkpoint"),
            &result_dir,
            index,
            &plan.entries[index],
        )?;
        for (slot, (_, value)) in &closed {
            if let Some((_, imported)) = imports.get(slot) {
                if imported["task"] != value["task"]
                    || imported["workload_success"] != value["workload_success"]
                {
                    return Err(Error::Input(
                        "closed slot conflicts with its imported grade; preserve both records"
                            .into(),
                    ));
                }
                imports.remove(slot);
            }
        }
        outcomes::add_imports(&mut outcomes, imports)?;
        outcomes::add_closed(&mut outcomes, closed)?;
    } else if !single
        && (result_dir.join(".asb-imported-grades").exists()
            || sweep_results.join(".checkpoint/closed-slots").exists())
    {
        return Err(Error::Input(
            "retained grades require their original saved sweep plan".into(),
        ));
    }
    if !single {
        outcomes::add_sweep_logs(&mut outcomes, &result_dir, &configuration)?;
    }
    Ok(Configuration {
        index,
        config,
        result_dir,
        agent,
        workload,
        provider,
        model,
        thinking_effort: configuration.thinking_effort,
        concurrency,
        batch: None,
        expected_execution: None,
        measurement_snapshot: None,
        measurement_override: None,
        standalone,
        selection,
        outcomes,
    })
}
fn load_attempt(
    request: &Request,
    context: &Configuration,
    replica: usize,
    proofs: &mut Vec<crate::cassette::TrackEvidence>,
    recording_owner: Option<&campaign::RecordingContext<'_>>,
) -> Result<BenchmarkData, Error> {
    let index = context.index;
    let config = &context.config;
    let result_dir = &context.result_dir;
    let (agent, workload, provider, model, thinking_effort) = (
        context.agent.clone(),
        context.workload.clone(),
        context.provider.clone(),
        context.model.clone(),
        context.thinking_effort,
    );
    let concurrency = context.concurrency;
    let standalone = &context.standalone;
    let selection = &context.selection;
    let outcomes = &context.outcomes;
    let parent = request.parent.as_path();
    let single = request.single;
    let sweep_results = &request.sweep_results;
    let label = if concurrency == 1 {
        format!("{index:03}-{}", benchmark_stem(config))
    } else {
        format!(
            "{index:03}-{}-concurrency-{replica}",
            benchmark_stem(config)
        )
    };
    let measurement_dir = if let Some(directory) = &context.measurement_override {
        directory.clone()
    } else if let Some(configuration) = &standalone {
        let selected = crate::runner::replica::configuration(
            configuration,
            crate::runner::replica::Identity {
                index: replica,
                total: concurrency,
            },
        )?;
        let (root, _) = crate::project::load(config)?;
        selected
            .measurements
            .as_ref()
            .filter(|value| value.enabled)
            .map(|value| crate::project::resolve(&root, &value.directory))
    } else {
        Some(result_dir.join(if concurrency == 1 {
            "measurements".to_owned()
        } else {
            format!("measurements-concurrency-{replica}")
        }))
    };
    let measurement_dir = if single && context.measurement_override.is_none() {
        outcomes
            .get(&replica)
            .and_then(|record| record.summary.get("measurement_directory"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .or(measurement_dir)
    } else {
        measurement_dir
    };
    let capture_enabled = measurement_dir.is_some();
    let measurement_dir =
        measurement_dir.unwrap_or_else(|| result_dir.join(".disabled-measurements"));
    let mut run_path = measurement_dir.join("run.json");
    let artifact_sources: BTreeMap<_, _> = if capture_enabled {
        artifact_inventory(parent, &measurement_dir)
            .into_iter()
            .collect()
    } else {
        BTreeMap::new()
    };
    let artifacts = artifact_sources.keys().cloned().collect();
    let outcome = outcomes.get(&replica);
    let grade_only_closed =
        outcome.is_some_and(|record| record.source == "recovered-official-grade");
    let measured = capture_enabled
        && (if context.expected_execution.is_some() {
            context.measurement_snapshot.is_some()
        } else {
            run_path.is_file()
        })
        && !grade_only_closed;
    if !measured && outcome.is_none() {
        let workload_evaluation = selection.as_ref().map_or_else(
            || {
                crate::workloads::evaluation_kind(&workload, Path::new(""))
                    .as_str()
                    .into()
            },
            |selection| selection.evaluation_kind.clone(),
        );
        return Ok(BenchmarkData {
            approximate_replay: false,
            replay_selection: None,
            native_replay_consumed: None,
            execution: None,
            planned_normalization_policy: None,
            normalization_observation: None,
            observation: Default::default(),
            id: RowId {
                configuration: context.index,
                batch: context.batch,
                replica,
            },
            legacy_evaluation_provenance: None,
            execution_plan_fingerprint: None,
            module: selection.as_ref().and_then(|s| s.module.clone()),
            benchmark_outcome: None,
            planning: None,
            effective_budgets: None,
            result_source: ResultSource::Missing,
            reconciled: false,
            replica_index: None,
            execution_cohort: None,
            label,
            directory: result_dir.clone(),
            agent: agent.clone(),
            workload: workload.clone(),
            configured_concurrency: concurrency,
            task: None,
            selection: selection.clone(),
            evaluation_completed: false,
            workload_evaluation,
            provider: provider.clone(),
            thinking_effort,
            model: model.clone(),
            metrics: BTreeMap::new(),
            series: BTreeMap::new(),
            host_metadata: None,
            components: None,
            collector_documents: BTreeMap::new(),
            status: Some(format!(
                "missing measurements: expected {} (measurement collection may be disabled, or the run stopped before writing results)",
                run_path.display()
            )),
            artifacts,
            artifact_sources,
            preview_measurement_dir: capture_enabled.then_some(measurement_dir.clone()),
        });
    }
    let mut run_value = if measured {
        let measured = if let Some(snapshot) = &context.measurement_snapshot {
            snapshot.clone()
        } else {
            read_json(&run_path)?
        };
        if let Some(outcome) = outcome {
            outcome.check_measurement(&measured)?;
        }
        measured
    } else {
        let outcome = outcome.expect("a recorded outcome is required without measurements");
        run_path = outcome.path.clone();
        outcome.summary.clone()
    };
    // Measurement agreement above binds the same task/execution/cohort before
    // borrowing optional historical policy objects. Never consult today's
    // configuration/defaults or a different/older attempt for hash inputs.
    let planning = outcomes::recorded_object(&run_value, outcome, "planning")?;
    let effective_budgets = outcomes::recorded_object(&run_value, outcome, "effective_budgets")?;
    for (field, value) in [
        ("planning", &planning),
        ("effective_budgets", &effective_budgets),
    ] {
        if let Some(value) = value {
            run_value[field] = value.clone();
        }
    }
    let DecodedRecord {
        task,
        replica_index,
        execution_cohort,
        workload_evaluation,
        identity_bound,
        run_status,
    } = decode_record(
        &run_value,
        &AttemptContext {
            configuration: context,
            replica,
            path: &run_path,
            measured,
            outcome,
        },
    )?;
    if context.expected_execution.is_some() {
        campaign::collect_summary_recording(&run_value, proofs, recording_owner)?;
    }
    let mut metrics = BTreeMap::new();
    let legacy_evaluation_provenance: Option<
        crate::workloads::outcome::LegacyEvaluationProvenance,
    > = run_value
        .get("legacy_evaluation_provenance")
        .filter(|value| !value.is_null())
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(|_| Error::Input("invalid retained grade provenance".into()))?;
    if let Some(provenance) = &legacy_evaluation_provenance
        && (provenance.execution_attempt.as_deref() != task.as_ref().map(|t| t.attempt_id.as_str())
            || provenance.evaluation_id.is_some()
            || provenance.supersedes.is_some()
            || provenance
                .evidence_manifest_sha256
                .as_ref()
                .is_some_and(|hash| {
                    hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                }))
    {
        return Err(Error::Input("retained grade provenance differs from original attempt or invents evaluation identity".into()));
    }
    let execution_plan_fingerprint: Option<String> = run_value
        .get("execution_plan_fingerprint")
        .filter(|v| !v.is_null())
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(|_| Error::Input("malformed recorded execution plan fingerprint".into()))?;
    if execution_plan_fingerprint.as_ref().is_some_and(|v| {
        v.is_empty()
            || v.len() > 256
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
    }) {
        return Err(Error::Input(
            "invalid recorded execution plan fingerprint".into(),
        ));
    }
    let module: Option<crate::workloads::contracts::ModuleDescriptor> = run_value
        .get("module")
        .filter(|v| !v.is_null())
        .map(|value| serde_json::from_value(value.clone()))
        .transpose()
        .map_err(|e| Error::Input(format!("invalid recorded module descriptor: {e}")))?;
    if module.as_ref().is_some_and(|m| {
        !m.valid() || m.id != workload || task.as_ref().is_some_and(|t| m.dataset != t.dataset)
    }) {
        return Err(Error::Input(
            "recorded module differs from task identity".into(),
        ));
    }
    if let (Some(recorded), Some(planned)) =
        (&module, selection.as_ref().and_then(|s| s.module.as_ref()))
        && recorded != planned
    {
        return Err(Error::Input(
            "recorded module differs from saved protocol selection".into(),
        ));
    }
    let module = module.or_else(|| selection.as_ref().and_then(|s| s.module.clone()));
    let benchmark_outcome =
        crate::workloads::outcome::BenchmarkOutcome::read(&run_value).map_err(Error::Input)?;
    if benchmark_outcome.is_some() && task.is_none() {
        return Err(Error::Input(
            "structured benchmark outcome has no execution task identity".into(),
        ));
    }
    if module.is_none()
        && benchmark_outcome
            .as_ref()
            .is_some_and(|o| o.policy != crate::workloads::outcome::MetricPolicy::default())
    {
        return Err(Error::Input(
            "custom metric policy has no recorded module provenance".into(),
        ));
    }
    if let (Some(module), Some(outcome)) = (&module, &benchmark_outcome)
        && !outcome.policy.matches_module(module)
    {
        return Err(Error::Input(
            "recorded metric policy differs from recorded module protocol".into(),
        ));
    }
    if let (Some(outcome), Some(task)) = (&benchmark_outcome, &task)
        && outcome.lineage.execution_attempt != task.attempt_id
    {
        return Err(Error::Input(
            "evaluation lineage differs from execution attempt".into(),
        ));
    }
    if let Some(outcome) = &benchmark_outcome
        && (outcome.execution_success != run_value["process_success"].as_bool()
            || (crate::workloads::resolution_eligible(&workload_evaluation)
                && outcome.evaluation.resolution() != run_value["workload_success"].as_bool()))
    {
        return Err(Error::Input(
            "structured outcome conflicts with legacy execution or resolution".into(),
        ));
    }
    let evaluation_completed = identity_bound
        && crate::workloads::resolution_eligible(&workload_evaluation)
        && benchmark_outcome.as_ref().map_or_else(
            || {
                run_value
                    .get("workload_success")
                    .and_then(Value::as_bool)
                    .is_some()
            },
            |outcome| outcome.evaluation.completed(),
        );
    flatten_numbers("", &run_value, &mut metrics)?;
    metrics.retain(|key, _| {
        ![
            "benchmark_outcome.",
            "module.",
            "planning.",
            "effective_budgets.",
            "supervisor_observation.",
            "supervisor_temporal_observations.",
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix))
    });
    if let Some(outcome) = &benchmark_outcome
        && crate::workloads::resolution_eligible(&workload_evaluation)
        && let crate::workloads::outcome::EvaluationOutcome::Completed { rewards, .. } =
            &outcome.evaluation
    {
        for (name, value) in rewards {
            let unit = &outcome.policy.rewards[name].unit;
            metrics.insert(
                format!(
                    "benchmark_rewards.{}@{}.{}.{}",
                    path_key(&outcome.policy.id),
                    outcome.policy.version,
                    path_key(name),
                    path_key(unit)
                ),
                *value,
            );
        }
    }
    // Correct old presentations without rewriting their raw evidence.
    if !crate::workloads::resolution_eligible(&workload_evaluation)
        || benchmark_outcome
            .as_ref()
            .is_some_and(|o| o.evaluation.resolution().is_none())
    {
        metrics.remove("success_rate");
    } else {
        let resolved = evaluation_completed
            && run_value.get("workload_success").and_then(Value::as_bool) == Some(true);
        metrics.insert("success_rate".into(), if resolved { 1.0 } else { 0.0 });
    }
    if run_value
        .get("schema_version")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        < 2
    {
        metrics.remove("steps");
    }
    let (series, host_metadata, components, mut collector_documents) =
        load_collectors_for_run(&measurement_dir, measured, &mut metrics, &run_value)?;
    validate_supervisor_temporal_publication(&run_value, &mut collector_documents);
    collector_documents.remove("agent-sessions");
    attach_supervisor_run_observation(&run_value, &mut collector_documents);
    super::analysis::regenerate(&mut collector_documents, &mut metrics)?;
    let replay_selection = if grade_only_closed
        || outcome.is_some_and(|record| record.source == "imported-official-grade")
    {
        None
    } else {
        run_value
            .get("replay_selection")
            .filter(|value| !value.is_null())
            .map(|value| serde_json::from_value::<crate::runner::ReplaySelection>(value.clone()))
            .transpose()
            .map_err(|_| Error::Input("invalid replay selection evidence".into()))?
    };
    if replay_selection.is_some_and(|selection| {
        (!selection.provider_replay
            && !selection.mcp_replay
            && selection.tools == crate::runner::ReplayToolSelection::NotSelected)
            || (selection.tools == crate::runner::ReplayToolSelection::PiAdapterLocal
                && agent != "pi")
    }) {
        return Err(Error::Input(
            "inconsistent replay selection evidence".into(),
        ));
    }
    if !grade_only_closed
        && outcome.is_none_or(|record| record.source != "imported-official-grade")
        && run_value.get("native_replay_consumed") == Some(&Value::Bool(true))
        && replay_selection.is_some_and(|selection| {
            selection.tools != crate::runner::ReplayToolSelection::NativeSnapshot
        })
    {
        return Err(Error::Input(
            "native replay consumption conflicts with selected transport".into(),
        ));
    }
    Ok(BenchmarkData {
        approximate_replay: run_value["approximate_replay"] == true
            || run_value["ignored_failures"]
                .as_array()
                .is_some_and(|events| {
                    events.iter().any(|event| {
                        event["kind"] == "replay_compatibility"
                            && event["ignored"] == true
                            && event["severity"] == "warning"
                    })
                }),
        replay_selection,
        native_replay_consumed: if grade_only_closed
            || outcome.is_some_and(|record| record.source == "imported-official-grade")
        {
            None
        } else {
            match run_value.get("native_replay_consumed") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(value)) => Some(*value),
                Some(_) => {
                    return Err(Error::Input(
                        "invalid native replay consumption evidence".into(),
                    ));
                }
            }
        },
        planned_normalization_policy: None,
        normalization_observation: None,
        execution: run_value
            .get("execution")
            .filter(|value| !value.is_null())
            .cloned(),
        observation: if grade_only_closed
            || outcome.is_some_and(|record| record.source == "imported-official-grade")
        {
            Default::default()
        } else {
            outcomes::recorded_observation(&run_value, outcome)?
        },
        id: RowId {
            configuration: index,
            batch: context.batch,
            replica,
        },
        planning,
        effective_budgets,
        legacy_evaluation_provenance,
        execution_plan_fingerprint,
        module,
        benchmark_outcome,
        result_source: if measured {
            ResultSource::Measurements
        } else {
            ResultSource::parse(outcome.expect("recorded outcome").source)?
        },
        reconciled: if grade_only_closed {
            true
        } else if single
            || outcome.is_some_and(|outcome| outcome.source == "imported-official-grade")
        {
            false
        } else {
            reconciliation::recorded(
                sweep_results,
                result_dir,
                index,
                replica,
                concurrency,
                task.as_ref(),
            )?
        },
        replica_index,
        execution_cohort,
        label,
        directory: result_dir.clone(),
        agent: agent.clone(),
        workload: workload.clone(),
        configured_concurrency: concurrency,
        task,
        selection: selection.clone(),
        evaluation_completed,
        workload_evaluation,
        provider: provider.clone(),
        thinking_effort,
        model: model.clone(),
        metrics,
        series,
        host_metadata,
        components,
        collector_documents,
        status: if run_value["approximate_replay"] == true {
            Some(format!(
                "approximate replay; {}",
                run_status.as_deref().unwrap_or("recorded outcome")
            ))
        } else {
            run_status
        },
        artifacts,
        artifact_sources,
        preview_measurement_dir: capture_enabled.then_some(measurement_dir.clone()),
    })
}

fn validate_supervisor_temporal_publication(run: &Value, documents: &mut BTreeMap<String, Value>) {
    let embedded = run
        .get("supervisor_temporal_observations")
        .and_then(Value::as_object)
        .filter(|value| {
            value.len() == 2 && value.contains_key("apparmor") && value.contains_key("landlock")
        });
    for (name, collector) in [
        ("apparmor-supervisor-session-temporal", "apparmor"),
        ("landlock-supervisor-session-temporal", "landlock"),
    ] {
        // Standalone files are not current-run evidence. Replace even a
        // matching legacy token with the atomic run-record snapshot.
        let had_file = documents.remove(name).is_some();
        if let Some(value) = embedded.and_then(|items| items.get(collector)) {
            documents.insert(name.into(), value.clone());
        } else if had_file {
            documents.insert(
                name.into(),
                serde_json::json!({"schema_version":1,"status":"unavailable"}),
            );
        }
    }
}
struct AttemptContext<'a> {
    configuration: &'a Configuration,
    replica: usize,
    path: &'a Path,
    measured: bool,
    outcome: Option<&'a outcomes::Recorded>,
}
struct DecodedRecord {
    task: Option<crate::workloads::TaskIdentity>,
    replica_index: Option<usize>,
    execution_cohort: Option<crate::measurements::ExecutionCohort>,
    workload_evaluation: String,
    identity_bound: bool,
    run_status: Option<String>,
}
fn decode_record(run_value: &Value, attempt: &AttemptContext<'_>) -> Result<DecodedRecord, Error> {
    let context = attempt.configuration;
    let replica = attempt.replica;
    let run_path = attempt.path;
    let measured = attempt.measured;
    let outcome = attempt.outcome;
    let Configuration {
        agent,
        workload,
        provider,
        model,
        concurrency,
        standalone,
        selection,
        ..
    } = context;
    let concurrency = *concurrency;
    if let Some(expected) = &context.expected_execution
        && run_value.get("execution") != Some(expected)
    {
        return Err(Error::Input(
            "campaign result differs from its planned execution identity".into(),
        ));
    }
    let single = standalone.is_some();
    let has_plan = selection.is_some();
    if single || has_plan || outcome.is_some() {
        for (field, expected) in [
            ("agent", &agent),
            ("workload", &workload),
            ("provider", &provider),
            ("model", &model),
        ] {
            if run_value.get(field).and_then(Value::as_str) != Some(expected.as_str()) {
                return Err(Error::Input(format!(
                    "result {} does not match selected `{field}`; inspect the attempt instead of mixing results from another configuration",
                    run_path.display()
                )));
            }
        }
    }
    let execution_cohort = run_value
        .get("execution_cohort")
        .filter(|value| !value.is_null())
        .map(|value| serde_json::from_value::<crate::measurements::ExecutionCohort>(value.clone()))
        .transpose()
        .map_err(|error| {
            Error::Input(format!(
                "invalid execution cohort in {}: {error}",
                run_path.display()
            ))
        })?;
    let replica_index = run_value
        .get("replica_index")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| {
                    Error::Input(format!("invalid replica index in {}", run_path.display()))
                })
        })
        .transpose()?;
    if execution_cohort.is_some() != replica_index.is_some()
        || execution_cohort.as_ref().is_some_and(|cohort| {
            replica_index != Some(replica) || !cohort.admits(replica, concurrency)
        })
    {
        return Err(Error::Input(format!(
            "execution cohort does not match replica selection in {}",
            run_path.display()
        )));
    }
    if let Some(cohort) = &execution_cohort {
        crate::planning::validate_recorded_dispatch(run_value, cohort, replica, concurrency)?;
    }
    let task = run_value
        .get("task")
        .filter(|value| !value.is_null())
        .map(|value| serde_json::from_value::<crate::workloads::TaskIdentity>(value.clone()))
        .transpose()
        .map_err(|error| {
            Error::Input(format!(
                "invalid task identity in {}: {error}",
                run_path.display()
            ))
        })?;
    if context.expected_execution.is_some()
        && (task.is_none() || replica_index != Some(replica) || execution_cohort.is_none())
    {
        return Err(Error::Input(
            "campaign result lacks its actual task or replica/cohort identity".into(),
        ));
    }
    if let Some(configuration) = &standalone
        && task.as_ref().is_some_and(|task| {
            task.workload != *workload
                || configuration
                    .trial
                    .as_ref()
                    .is_some_and(|trial| trial != &task.task_id)
        })
    {
        return Err(Error::Input(format!(
            "result {} does not match the benchmark's selected task",
            run_path.display()
        )));
    }
    if let (Some(selection), Some(task)) = (&selection, &task)
        && !selection.matches(task)
    {
        return Err(Error::Input(format!(
            "measurement {} does not match the planned dataset instance",
            run_path.display()
        )));
    }
    if (single || has_plan || outcome.is_some())
        && let Some(task) = &task
        && (task.attempt_id.is_empty() || task.attempt_id.len() > 256 || task.workload != *workload)
    {
        return Err(Error::Input(format!(
            "result {} has a mismatched, missing, oversized or duplicate actual attempt identity; an attempt cannot be counted twice",
            run_path.display()
        )));
    }
    let identity_bound = selection
        .as_ref()
        .is_none_or(|selection| task.as_ref().is_some_and(|task| selection.matches(task)));
    // The legacy success flag is grade-derived, not operational disposition.
    // Keep historical category strings display-only; only actual recorded
    // failures/cleanup uncertainty override healthy pending or native rewards.
    let recorded_failure = run_value
        .get("failure_reason")
        .and_then(Value::as_str)
        .is_some()
        || run_value
            .get("failure_kind")
            .and_then(Value::as_str)
            .is_some()
        || run_value["benchmark_outcome"]["cleanup_confirmed"].as_bool() == Some(false);
    let healthy_unresolved_evaluation = !recorded_failure
        && run_value["process_success"] == true
        && ((run_value["benchmark_outcome"]["evaluation"]["status"] == "completed"
            && run_value["benchmark_outcome"]["evaluation"]["resolution"].is_null())
            || (run_value["status"] == "evaluation-pending"
                && run_value["benchmark_outcome"]["evaluation"]["status"] == "pending"));
    let run_status = if !measured {
        outcome.map(outcomes::Recorded::status)
    } else {
        match run_value.get("status").and_then(Value::as_str) {
            Some(status)
                if !recorded_failure
                    && run_value.get("workload_evaluation").and_then(Value::as_str)
                        == Some("adapter-smoke") =>
            {
                Some(format!(
                    "{status}: adapter smoke only; upstream task resolution not measured"
                ))
            }
            Some("unscored") if !recorded_failure => Some(
                "unscored: initial task was already passing or its baseline could not be verified"
                    .into(),
            ),
            Some(status)
                if recorded_failure
                    || (run_value.get("success") == Some(&Value::Bool(false))
                        && !healthy_unresolved_evaluation) =>
            {
                Some(
                    if let Some(reason) = run_value.get("failure_reason").and_then(Value::as_str) {
                        format!("benchmark run failed: {reason}")
                    } else {
                        format!(
                            "benchmark run failed (status={status}, exit_code={})",
                            run_value
                                .get("exit_code")
                                .map(Value::to_string)
                                .unwrap_or_else(|| "null".into())
                        )
                    },
                )
            }
            Some(status) => Some(status.to_owned()),
            None => Some("unknown".into()),
        }
    };
    let workload_evaluation = run_value
        .get("workload_evaluation")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let workload_evaluation = crate::workloads::scored_kind(
        &workload_evaluation,
        &crate::workloads::BaselineEvidence::from_record(run_value),
    )
    .to_owned();
    if let Some(selection) = selection
        .as_ref()
        .filter(|selection| selection.dataset.is_some())
        && crate::workloads::resolution_eligible(&workload_evaluation)
        && workload_evaluation != selection.evaluation_kind
    {
        return Err(Error::Input(format!(
            "measurement {} does not match the planned evaluator; a different task grader cannot earn this benchmark's score",
            run_path.display()
        )));
    }
    Ok(DecodedRecord {
        task,
        replica_index,
        execution_cohort,
        workload_evaluation,
        identity_bound,
        run_status,
    })
}
type CollectorRecords = (
    BTreeMap<String, TimeSeries>,
    Option<Value>,
    Option<Value>,
    BTreeMap<String, Value>,
);

fn independent_turn_witness_available(documents: &BTreeMap<String, Value>) -> bool {
    let Some(turns) = documents.get("agent-turns") else {
        return false;
    };
    let Some(execution) = documents.get("execution-window") else {
        return false;
    };
    let expected = serde_json::json!({
        "boot_domain": turns["kernel_monotonic_boot_domain"],
        "offset_seconds": turns["kernel_monotonic_offset_seconds"],
        "offset_nanos": turns["kernel_monotonic_offset_nanos"],
    });
    !expected["boot_domain"].is_null()
        && !expected["offset_seconds"].is_null()
        && !expected["offset_nanos"].is_null()
        && execution["phase_clock_begin"] == expected
        && execution["phase_clock_end"] == expected
}

fn provenance_source_requires_verification(
    documents: &BTreeMap<String, Value>,
    turns: &Value,
    collector_name: &str,
    witness_available: bool,
    capture_exists: bool,
) -> Result<bool, Error> {
    let collector = &turns["collectors"][collector_name];
    let failed = [
        collector_name.to_owned(),
        format!("{collector_name}-analysis"),
    ]
    .iter()
    .filter_map(|name| documents.get(name))
    .any(|document| matches!(document["status"].as_str(), Some("failed" | "unavailable")));
    let assigned = collector["events"]
        .as_array()
        .is_some_and(|events| !events.is_empty())
        || collector
            .get("event_pages")
            .is_some_and(|pages| !pages.is_null())
        || collector["source_evidence"]["events_observed"]
            .as_u64()
            .unwrap_or(0)
            > 0;
    let clock_available = collector["source_evidence"]["clock_domain"].is_string();
    let partitioned = collector["events"].as_array().map(Vec::len).unwrap_or(0)
        + collector["unattributed_events"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0);
    if collector.get("event_pages").is_none()
        && collector["source_evidence"]["events_observed"]
            .as_u64()
            .is_some_and(|count| count != partitioned as u64)
    {
        return Err(Error::Input(format!(
            "{collector_name} retained source count differs from its event partition"
        )));
    }
    if failed || (collector.is_object() && !clock_available) {
        if assigned {
            return Err(Error::Input(format!(
                "{collector_name} reports source events despite unavailable capture or turn clock"
            )));
        }
        return Ok(false);
    }
    if !witness_available {
        return Ok(false);
    }
    Ok(assigned || clock_available || capture_exists)
}

pub(super) fn validate_recorded_semantic_operations(
    documents: &mut BTreeMap<String, Value>,
) -> Result<(), Error> {
    use crate::measurements::turns::{Boundaries, SemanticOperation, validate_semantic_operations};

    let Some(document) = documents.get_mut("operation-events") else {
        return Ok(());
    };
    let strict = match document.get("semantic_validation_version") {
        None => false,
        Some(value) if value == 1 => true,
        Some(_) => {
            return Err(Error::Input(
                "unsupported semantic validation version".into(),
            ));
        }
    };
    // Historical records and unavailable publications need not contain the
    // optional semantic stream. Versioned records must contain their stream.
    let Some(value) = document.get("semantic_operations") else {
        validate_recorded_proxy_links(document, &[], strict)?;
        return if strict {
            Err(Error::Input(
                "versioned semantic operation stream is missing".into(),
            ))
        } else {
            Ok(())
        };
    };
    let mut operations: Vec<SemanticOperation> = serde_json::from_value(value.clone())
        .map_err(|error| Error::Input(format!("invalid recorded semantic operations: {error}")))?;
    validate_recorded_proxy_links(document, &operations, strict)?;
    if operations.is_empty() {
        return Ok(());
    }
    if strict
        && operations.iter().any(|operation| {
            operation.proxy_call_id_sha256.is_some() || operation.native_call_id_sha256.is_some()
        })
    {
        return Err(Error::Input(
            "recorded semantic operations must not contain private call identity digests".into(),
        ));
    }
    // Older releases persisted call digests. Remove them from the in-memory
    // report document without mutating the retained historical artifact.
    if !strict {
        for operation in &mut operations {
            operation.proxy_call_id_sha256 = None;
            operation.native_call_id_sha256 = None;
        }
        document["semantic_operations"] =
            serde_json::to_value(&operations).map_err(|error| Error::Input(error.to_string()))?;
    }
    let value = documents.get("agent-turns").ok_or_else(|| {
        Error::Input("recorded semantic operations require agent turn boundaries".into())
    })?;
    let boundaries: Boundaries = serde_json::from_value(value.clone()).map_err(|error| {
        Error::Input(format!("invalid recorded agent turn boundaries: {error}"))
    })?;
    let validation = if strict {
        boundaries.validate(Some(boundaries.total_turns))
    } else {
        boundaries.validate_historical(Some(boundaries.total_turns))
    };
    validation
        .and_then(|()| {
            if strict {
                validate_semantic_operations(&operations, &boundaries)
            } else {
                validate_historical_semantic_operations(&operations, &boundaries)
            }
        })
        .map_err(|error| {
            Error::Input(format!(
                "recorded semantic operation validation failed: {error}"
            ))
        })
}

fn validate_recorded_proxy_links(
    document: &Value,
    operations: &[crate::measurements::turns::SemanticOperation],
    strict: bool,
) -> Result<(), Error> {
    let Some(links) = document.get("assigned_proxy_observations") else {
        return Ok(());
    };
    let links = links
        .as_array()
        .ok_or_else(|| Error::Input("invalid assigned provider links".into()))?;
    if links.len() > 65_536 {
        return Err(Error::Input(
            "assigned provider links exceed the record limit".into(),
        ));
    }
    let operations_by_id: BTreeMap<_, _> = operations
        .iter()
        .map(|operation| (operation.id.as_str(), operation))
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    let mut targets = std::collections::BTreeSet::new();
    for link in links {
        let id = link["id"]
            .as_str()
            .ok_or_else(|| Error::Input("assigned provider link id is missing".into()))?;
        let ordinal = id
            .strip_prefix("proxy-")
            .and_then(|value| value.parse::<u64>().ok());
        let target = link["semantic_operation"]
            .as_str()
            .ok_or_else(|| Error::Input("assigned provider link target is missing".into()))?;
        let operation = operations_by_id.get(target);
        if ordinal.is_none_or(|value| value == 0 || id != format!("proxy-{value}"))
            || !ids.insert(id)
            || !targets.insert(target)
            || link["kind"] != "tool.call"
            || link["source"] != "provider-proxy"
            || link["evidence"] != "observed"
            || !(link["attribution"] == "unique-tool-result-call-id-hmac"
                || !strict && link["attribution"] == "unique-tool-result-call-id-digest")
            || operation.is_none_or(|operation| {
                link["turn"].as_u64() != Some(operation.turn)
                    || matches!(operation.kind.as_str(), "agent.turn" | "model.response")
            })
        {
            return Err(Error::Input(
                "invalid or inconsistent assigned provider link".into(),
            ));
        }
    }
    Ok(())
}

fn validate_historical_semantic_operations(
    operations: &[crate::measurements::turns::SemanticOperation],
    boundaries: &crate::measurements::turns::Boundaries,
) -> Result<(), String> {
    if operations.len() > 65_536 {
        return Err("historical semantic operation stream exceeds its record limit".into());
    }
    let bounded = |value: &str, max| {
        !value.is_empty() && value.len() <= max && value.bytes().all(|byte| byte.is_ascii_graphic())
    };
    let mut ids = BTreeMap::new();
    for operation in operations {
        if !bounded(&operation.id, 160)
            || !bounded(&operation.source, 96)
            || !matches!(
                operation.kind.as_str(),
                "agent.turn"
                    | "model.response"
                    | "tool.call"
                    | "filesystem.read"
                    | "filesystem.write"
                    | "process.execute"
                    | "network.request"
                    | "source_control.operation"
                    | "package.install"
                    | "build.execute"
                    | "test.execute"
                    | "agent.delegate"
                    | "other"
            )
            || !boundaries
                .turns
                .iter()
                .any(|turn| turn.index == operation.turn)
            || ids.insert(operation.id.as_str(), operation).is_some()
        {
            return Err("invalid historical semantic operation".into());
        }
    }
    for operation in operations {
        let mut cursor = operation.parent.as_deref();
        let mut seen = std::collections::BTreeSet::from([operation.id.as_str()]);
        while let Some(parent) = cursor {
            if !seen.insert(parent) {
                return Err("historical semantic operation parent cycle".into());
            }
            let parent = ids
                .get(parent)
                .ok_or("historical semantic operation parent is missing")?;
            if parent.turn != operation.turn {
                return Err("historical semantic operation parent crosses a turn".into());
            }
            cursor = parent.parent.as_deref();
        }
    }
    Ok(())
}

fn reconcile_landlock_lifecycle(
    documents: &mut BTreeMap<String, Value>,
    sample: Option<&Value>,
    raw_capture_bound: bool,
    matches_capture: impl FnOnce(&Value) -> bool,
) -> bool {
    if raw_capture_bound
        && let Some(sample) = sample
        && matches_capture(sample)
        && let Some(temporal) = documents.get_mut("landlock-session-temporal")
    {
        temporal["process_lifecycle"] = serde_json::json!({"schema_version":1,
            "status":"unverified-diagnostic", "capture_consistency":"matched-retained-raw",
            "attempt_identity":"unknown", "boot_identity":"unknown", "pid_namespace":"unknown",
            "capture_identity":"unknown", "join_qualification":"unavailable",
            "roles":"unknown", "causal_ownership":"unknown"});
        return true;
    }
    false
}

fn reconcile_controller_consistency(
    documents: &mut BTreeMap<String, Value>,
    collector: &str,
    sample: Option<&Value>,
    binding: Option<&Value>,
    admission: Option<&Value>,
    run: Option<&Value>,
    lifecycle_matches: bool,
) {
    let name = format!("{collector}-session-temporal");
    let Some(temporal) = documents.get_mut(&name) else {
        return;
    };
    let Some(binding) = binding else {
        return;
    };
    let valid = lifecycle_matches
        && admission.is_some_and(|admission| {
            crate::measurements::capture_consistency::admission_matches(admission, binding)
        })
        && sample.zip(run).is_some_and(|(sample, run)| {
            crate::measurements::capture_consistency::matches(
                binding,
                collector,
                &sample["capture_receipt"],
                run,
            )
        });
    temporal["controller_consistency"] = if valid {
        serde_json::json!({"schema_version":1,"status":"matched-retained-raw-and-run",
            "scope":"controller-recorded consistency only; not authentication or causal attribution"})
    } else {
        serde_json::json!({"schema_version":1,"status":"unavailable"})
    };
}

fn validate_session_temporal_publication(
    documents: &mut BTreeMap<String, Value>,
    run: Option<&Value>,
) -> (Option<Value>, Option<Value>) {
    let mut apparmor_lifecycle = None;
    let mut landlock_lifecycle = None;
    let embedded = run
        .and_then(|run| run.get("agent_temporal_observations"))
        .and_then(Value::as_object);
    let embedded_mode =
        embedded.is_some() || run.is_some_and(|run| run["agent_temporal_schema"] == 1);
    if embedded_mode {
        for collector in ["apparmor", "landlock"] {
            let name = format!("{collector}-session-temporal");
            documents.remove(&name);
            if let Some(value) = embedded.and_then(|items| items.get(collector)) {
                documents.insert(name, value.clone());
            } else {
                documents.insert(
                    name,
                    serde_json::json!({"schema_version":1,
                    "collector":collector,"status":"unavailable"}),
                );
            }
        }
    }
    let publication = documents
        .get("turn-measurements")
        .and_then(|value| value.get("session_temporal_publication"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned);
    let run_publication = run
        .and_then(|value| value.get("session_temporal_publication"))
        .and_then(Value::as_str);
    let boundaries = documents
        .get("agent-turns")
        .and_then(|value| {
            serde_json::from_value::<crate::measurements::turns::Boundaries>(value.clone()).ok()
        })
        .filter(|boundaries| boundaries.validate(Some(boundaries.total_turns)).is_ok());
    let timeline = (if embedded_mode {
        run.and_then(|run| run.get("agent_temporal_timeline"))
    } else {
        documents.get("agent-sessions")
    })
    .and_then(|value| {
        serde_json::from_value::<crate::measurements::turns::SessionTimeline>(value.clone()).ok()
    })
    .filter(|timeline| {
        boundaries
            .as_ref()
            .is_some_and(|boundaries| timeline.observed_temporal_windows(boundaries).is_ok())
    });
    let inventory = publication
        .as_deref()
        .zip(boundaries.as_ref())
        .zip(timeline.as_ref())
        .and_then(|((publication, boundaries), timeline)| {
            let evidence: crate::measurements::callback_windows::Evidence =
                serde_json::from_value(documents.get("callback-window-evidence")?.clone()).ok()?;
            evidence.validated_projection(publication, boundaries, timeline)
        });
    for name in ["apparmor-session-temporal", "landlock-session-temporal"] {
        if let Some(value) = documents.get_mut(name)
            && !(embedded_mode && value["status"] == "unavailable")
            && (publication.is_none()
                || publication.as_deref() != run_publication
                || timeline.as_ref().and_then(|value| value.publication())
                    != publication.as_deref()
                || !timeline.as_ref().is_some_and(|timeline| {
                    match value.get("incomplete_sessions") {
                        Some(flag) => flag.as_bool() == Some(timeline.incomplete_sessions()),
                        None => !timeline.incomplete_sessions(),
                    }
                })
                || !value["by_session_turn"].as_array().is_some_and(|rows| {
                    rows.len() <= 4096
                        && (!timeline
                            .as_ref()
                            .is_some_and(|timeline| timeline.incomplete_sessions())
                            || rows.is_empty())
                        && rows.iter().all(|row| {
                            row["session"]
                                .as_u64()
                                .zip(row["turn"].as_u64())
                                .is_some_and(|(session, turn)| {
                                    timeline.as_ref().is_some_and(|timeline| {
                                        timeline.contains_turn(session, turn)
                                    })
                                })
                        })
                })
                || value.get("publication").and_then(Value::as_str) != publication.as_deref())
        {
            *value = serde_json::json!({"schema_version":1,"status":"unavailable"});
        }
        // The nested sample has no independently verifiable capture/attempt
        // binding. Never expose it as usable evidence from an on-disk report.
        if let Some(value) = documents.get_mut(name)
            && value.get("process_lifecycle").is_some()
        {
            if name == "apparmor-session-temporal" && value["status"] == "temporal-observation" {
                apparmor_lifecycle = value.get("process_lifecycle").cloned();
            }
            if name == "landlock-session-temporal" && value["status"] == "temporal-observation" {
                landlock_lifecycle = value.get("process_lifecycle").cloned();
            }
            value["process_lifecycle"] = serde_json::json!({"schema_version":1,
                "status":"unavailable","reason":"diagnostic sample not reconciled against capture"});
        }
        if let Some(value) = documents.get_mut(name)
            && value["callback_candidates"]["status"] == "candidate-temporal-observation"
            && (inventory.is_none()
                || !value["callback_candidates"]["candidates"]
                    .as_array()
                    .is_some_and(|rows| {
                        rows.len() <= 4096
                            && rows.iter().all(|row| {
                                row["session"]
                                    .as_u64()
                                    .zip(row["turn"].as_u64())
                                    .zip(row["operation"].as_str())
                                    .is_some_and(|((session, turn), operation)| {
                                        timeline.as_ref().is_some_and(|timeline| {
                                            timeline.contains_turn(session, turn)
                                        }) && inventory.as_ref().is_some_and(|projection| {
                                            projection.windows.iter().any(|window| {
                                                window.session == session
                                                    && window.turn == turn
                                                    && window.operation == operation
                                            })
                                        })
                                    })
                            })
                    }))
        {
            value["callback_candidates"] =
                serde_json::json!({"schema_version":1,"status":"unavailable"});
        }
        if let Some(value) = documents.get_mut(name)
            && value["turn_observation_partition"]["status"] == "temporal-partition"
            && !(|| {
                let mut parent = BTreeMap::new();
                for row in value["by_session_turn"].as_array()? {
                    let session = row["session"].as_u64()?;
                    let turn = row["turn"].as_u64()?;
                    let count = row["events"].as_u64()?;
                    if session == 0
                        || turn == 0
                        || count == 0
                        || parent.insert((session, turn), count).is_some()
                    {
                        return None;
                    }
                }
                let rows = value["turn_observation_partition"]["by_session_turn"].as_array()?;
                let mut seen = std::collections::BTreeSet::new();
                Some(
                    rows.len() <= 4096
                        && (!timeline
                            .as_ref()
                            .is_some_and(|timeline| timeline.incomplete_sessions())
                            || rows.is_empty())
                        && rows.iter().all(|row| {
                            row["session"]
                                .as_u64()
                                .zip(row["turn"].as_u64())
                                .zip(row["events"].as_u64())
                                .is_some_and(|((session, turn), count)| {
                                    count > 0
                                        && seen.insert((session, turn))
                                        && parent
                                            .get(&(session, turn))
                                            .is_some_and(|parent| count <= *parent)
                                        && timeline.as_ref().is_some_and(|timeline| {
                                            timeline.contains_turn(session, turn)
                                        })
                                })
                        }),
                )
            })()
            .unwrap_or(false)
        {
            value["turn_observation_partition"] =
                serde_json::json!({"schema_version":1,"status":"unavailable"});
        }
    }
    (apparmor_lifecycle, landlock_lifecycle)
}

fn discard_stale_replay_identity(run: &Value, documents: &mut BTreeMap<String, Value>) {
    let attempt = (run["native_replay_consumed"] == true
        && run["replay_selection"]["tools"] == "native-snapshot")
        .then(|| run["task"]["attempt_id"].as_str())
        .flatten();
    if let Some(document) = documents.get_mut("operation-events") {
        let binding = &document["native_replay_controller_attempt_v1"];
        let matches_attempt = binding.as_object().is_some_and(|object| object.len() == 2)
            && binding["schema_version"] == 1
            && attempt.is_some()
            && binding["attempt_id"].as_str() == attempt;
        if !matches_attempt && let Some(object) = document.as_object_mut() {
            object.remove("native_replay_observation");
            object.remove("native_replay_observation_pages");
            object.remove("native_replay_snapshot_sequences_v1");
            object.remove("native_replay_controller_attempt_v1");
        }
    }
}

pub(super) fn attach_supervisor_run_observation(
    run: &Value,
    documents: &mut BTreeMap<String, Value>,
) {
    discard_stale_replay_identity(run, documents);
    let attempt = (run["native_replay_consumed"] == true
        && run["replay_selection"]["tools"] == "native-snapshot")
        .then(|| run["task"]["attempt_id"].as_str())
        .flatten();
    // This derived report belongs to this run, even when the map is reused.
    documents.remove("supervisor-observation-report");
    let observation = run.get("supervisor_observation").unwrap_or(&Value::Null);
    let identity = documents
        .get("operation-events")
        .filter(|document| {
            let binding = &document["native_replay_controller_attempt_v1"];
            binding.as_object().is_some_and(|object| object.len() == 2)
                && binding["schema_version"] == 1
                && attempt.is_some()
                && binding["attempt_id"].as_str() == attempt
        })
        .and_then(|document| document.get("native_replay_observation"))
        .and_then(|value| {
            serde_json::from_value::<crate::measurements::turns::NativeReplayIdentity>(
                value.clone(),
            )
            .ok()
        });
    let turns = documents
        .get("agent-turns")
        .and_then(|value| {
            serde_json::from_value::<crate::measurements::turns::Boundaries>(value.clone()).ok()
        })
        .filter(|boundaries| boundaries.validate(Some(boundaries.total_turns)).is_ok());
    let operation_document = documents.get("operation-events");
    let valid_identity = operation_document
        .and_then(|document| identity.as_ref().map(|identity| (document, identity)))
        .filter(|(document, identity)| {
            let operations: Option<Vec<crate::measurements::turns::SemanticOperation>> = document
                .get("semantic_operations")
                .cloned()
                .and_then(|value| serde_json::from_value(value).ok());
            operations.is_some_and(|operations| {
                let matching = identity.operation_match_counts(&operations);
                turns.as_ref().is_some_and(|bounds| {
                    crate::measurements::turns::validate_semantic_operations(&operations, bounds)
                        .is_ok()
                }) && identity.valid()
                    && identity
                        .join_assignments()
                        .all(|(_, id, turn, _)| matching.get(&(id, turn)) == Some(&1))
            })
        });
    let identity_valid = valid_identity.is_some();
    let boundary_turns: std::collections::BTreeSet<u64> = turns
        .iter()
        .flat_map(|bounds| bounds.turns.iter().map(|entry| entry.index))
        .collect();
    let valid_turns: std::collections::BTreeSet<u64> = valid_identity
        .into_iter()
        .flat_map(|(_, identity)| identity.join_assignments())
        .filter_map(|(_, _, turn, sequence)| sequence.map(|_| turn))
        .filter(|turn| boundary_turns.contains(turn))
        .collect();
    let valid_operations: std::collections::BTreeSet<(u64, u64, u64)> = valid_identity
        .into_iter()
        .flat_map(|(_, identity)| identity.join_assignments())
        .filter_map(|(ordinal, _, turn, sequence)| {
            sequence.map(|sequence| (turn, ordinal, sequence))
        })
        .collect();
    let semantic_operations: BTreeMap<(u64, u64, u64), String> = valid_identity
        .into_iter()
        .flat_map(|(_, identity)| identity.join_assignments())
        .filter_map(|(ordinal, id, turn, sequence)| {
            sequence.map(|sequence| ((turn, ordinal, sequence), id.to_owned()))
        })
        .collect();
    for (collector, name) in [
        ("apparmor", "apparmor-supervisor-session-temporal"),
        ("landlock", "landlock-supervisor-session-temporal"),
    ] {
        if let Some(value) = documents.get_mut(name)
            && let Some(join) = value.get("replay_apply_observation")
            && join["status"] == "partial"
        {
            let current_attempt = attempt.is_some()
                && observation["controller_attempt"].as_str() == attempt
                && observation["settlement_status"] == "settled-unqualified"
                && matches!(observation["schema_version"].as_u64(), Some(1..=3))
                && observation["scope"] == "live-attach-unqualified"
                && observation["target"]["pid"]
                    .as_u64()
                    .is_some_and(|pid| pid > 0 && u32::try_from(pid).is_ok())
                && observation["target"]["start_time_ticks"]
                    .as_u64()
                    .is_some_and(|ticks| ticks > 0)
                && observation["target"] == value["target"];
            let assigned = join["assigned"].as_array();
            let receipt = &observation["collectors"][collector];
            let marker_quality = match receipt["quality"].as_str() {
                Some("unqualified-live-attach") => Some("unqualified-live-attach"),
                Some("unavailable-recorded-loss") => Some("recorded-loss"),
                Some("not-recorded") => Some("not-recorded"),
                _ => None,
            };
            let hook_loss = match receipt["hook_quality"].as_str() {
                Some("unqualified-live-attach") => Some(false),
                Some("unavailable-recorded-loss") => Some(true),
                _ => None,
            };
            // Older documents may omit the parent quality, but any explicit
            // value must agree with the current collector receipt.
            let hook_loss_consistent = hook_loss.is_some()
                && match value.get("capture_quality") {
                    None => true,
                    Some(Value::Object(quality)) => quality
                        .get("recorded_hook_loss")
                        .is_none_or(|recorded| recorded.as_bool() == hook_loss),
                    Some(_) => false,
                }
                && join
                    .get("recorded_hook_loss")
                    .is_none_or(|recorded| recorded.as_bool() == hook_loss);
            let collector_valid = receipt["status"] == "observed"
                && marker_quality.is_some()
                && join["marker_quality"].as_str() == marker_quality
                && hook_loss_consistent
                && crate::measurements::supervisor_observation::valid_streamed_partition(join);
            let totals_valid = observation["schema_version"]
                .as_u64()
                .zip(
                    observation["target"]["pid"]
                        .as_u64()
                        .and_then(|pid| u32::try_from(pid).ok()),
                )
                .and_then(|(version, pid)| {
                    crate::measurements::supervisor_observation::receipt_hook_distribution(
                        version, pid, receipt,
                    )
                })
                .is_some_and(|(observed, limits)| {
                    if join["observed"].as_u64() != Some(observed) {
                        return false;
                    }
                    let mut assigned = BTreeMap::<u64, u64>::new();
                    join["assigned"].as_array().is_some_and(|rows| {
                        rows.iter().all(|row| {
                            let (Some(hook), Some(count)) =
                                (row["hook"].as_u64(), row["count"].as_u64())
                            else {
                                return false;
                            };
                            let total = assigned.entry(hook).or_default();
                            let Some(next) = total.checked_add(count) else {
                                return false;
                            };
                            *total = next;
                            limits.get(&hook).is_some_and(|limit| next <= *limit)
                        })
                    })
                });
            let rows_valid = assigned.is_some_and(|rows| {
                rows.len() <= 16_384
                    && rows.iter().all(|row| {
                        row["turn"]
                            .as_u64()
                            .is_some_and(|turn| valid_turns.contains(&turn))
                    })
            });
            let operations_valid = join.get("operations").is_none_or(|operations| {
                operations.as_array().is_some_and(|rows| {
                    rows.iter().all(|row| {
                        row["turn"]
                            .as_u64()
                            .zip(row["ordinal"].as_u64())
                            .zip(row["snapshot_sequence"].as_u64())
                            .is_some_and(|((turn, ordinal), sequence)| {
                                valid_operations.contains(&(turn, ordinal, sequence))
                            })
                    })
                })
            });
            let apply_receipt_valid = join.get("apply_receipt").is_none_or(|receipt| {
                crate::measurements::supervisor_observation::valid_apply_receipt_consistency(
                    receipt, join,
                )
            });
            let child_valid = [
                "direct_child_temporal",
                "preexec_launch",
                "replay_descendants",
                "acknowledged_replay_child",
                "acknowledged_replay_descendants",
            ]
            .iter()
            .all(|key| {
                join.get(*key).is_none_or(|child| {
                    // Older reports explicitly marked pre-exec evidence unavailable
                    // before this bounded projection existed.
                    if *key == "preexec_launch"
                        && child["status"] == "unavailable"
                        && child.get("assigned").is_none()
                    {
                        return true;
                    }
                    let Some(rows) = child["assigned"].as_array() else {
                        return false;
                    };
                    let status = child["status"].as_str();
                    if rows.len() > 16_384
                        || !matches!(status, Some("partial" | "unavailable"))
                        || (status == Some("unavailable") && !rows.is_empty())
                        || (status == Some("partial")
                            && (hook_loss != Some(false)
                                || marker_quality != Some("unqualified-live-attach")))
                    {
                        return false;
                    }
                    let mut seen = std::collections::BTreeSet::new();
                    let mut by_hook = BTreeMap::<u64, u64>::new();
                    let limits = observation["schema_version"]
                        .as_u64()
                        .zip(
                            observation["target"]["pid"]
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok()),
                        )
                        .and_then(|(version, pid)| {
                            crate::measurements::supervisor_observation::receipt_hook_distribution(
                                version, pid, receipt,
                            )
                        })
                        .map(|(_, limits)| limits);
                    let Some(limits) = limits else { return false };
                    rows.iter().all(|row| {
                        let (Some(turn), Some(hook), Some(count)) = (
                            row["turn"].as_u64(),
                            row["hook"].as_u64(),
                            row["count"].as_u64(),
                        ) else {
                            return false;
                        };
                        if !valid_turns.contains(&turn) || count == 0 || !seen.insert((turn, hook))
                        {
                            return false;
                        }
                        let total = by_hook.entry(hook).or_default();
                        let Some(next) = total.checked_add(count) else {
                            return false;
                        };
                        *total = next;
                        limits.get(&hook).is_some_and(|limit| next <= *limit)
                    })
                })
            });
            let acknowledged_subset_valid =
                join.get("acknowledged_replay_child").is_none_or(|child| {
                    let Some(rows) = child["assigned"].as_array() else {
                        return false;
                    };
                    rows.iter().all(|row| {
                        join["preexec_launch"]["assigned"]
                            .as_array()
                            .is_some_and(|parent| {
                                parent.iter().any(|candidate| {
                                    candidate["turn"] == row["turn"]
                                        && candidate["hook"] == row["hook"]
                                        && candidate["count"]
                                            .as_u64()
                                            .zip(row["count"].as_u64())
                                            .is_some_and(|(available, count)| count <= available)
                                })
                            })
                    })
                });
            let acknowledged_descendants_valid = join
                .get("acknowledged_replay_descendants")
                .is_none_or(|child| {
                    child["assigned"].as_array().is_some_and(|rows| {
                        rows.iter().all(|row| {
                            join["replay_descendants"]["assigned"]
                                .as_array()
                                .is_some_and(|parent| {
                                    parent.iter().any(|candidate| {
                                        candidate["turn"] == row["turn"]
                                            && candidate["hook"] == row["hook"]
                                            && candidate["count"]
                                                .as_u64()
                                                .zip(row["count"].as_u64())
                                                .is_some_and(|(available, count)| {
                                                    count <= available
                                                })
                                    })
                                })
                        })
                    })
                });
            // These are disjoint task populations, even though each may
            // overlap the primary assigned/unmatched partition.
            let descendant_union_valid = join
                .get("preexec_launch")
                .zip(join.get("replay_descendants"))
                .is_none_or(|(child, descendants)| {
                    let limits = observation["schema_version"]
                        .as_u64()
                        .zip(
                            observation["target"]["pid"]
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok()),
                        )
                        .and_then(|(version, pid)| {
                            crate::measurements::supervisor_observation::receipt_hook_distribution(
                                version, pid, receipt,
                            )
                        })
                        .map(|(_, limits)| limits);
                    let Some(limits) = limits else { return false };
                    let mut totals = BTreeMap::<u64, u64>::new();
                    // Legacy pre-exec reports marked unavailable predate
                    // the assigned array and are equivalent to an empty one.
                    let legacy_empty = Vec::new();
                    let child_rows = child["assigned"].as_array().or_else(|| {
                        (child["status"] == "unavailable" && child.get("assigned").is_none())
                            .then_some(&legacy_empty)
                    });
                    child_rows
                        .zip(descendants["assigned"].as_array())
                        .is_some_and(|(children, descendants)| {
                            children.iter().chain(descendants).all(|row| {
                                let Some((hook, count)) =
                                    row["hook"].as_u64().zip(row["count"].as_u64())
                                else {
                                    return false;
                                };
                                let total = totals.entry(hook).or_default();
                                let Some(next) = total.checked_add(count) else {
                                    return false;
                                };
                                *total = next;
                                limits.get(&hook).is_some_and(|limit| next <= *limit)
                            })
                        })
                });
            if !current_attempt
                || !collector_valid
                || !totals_valid
                || !rows_valid
                || !operations_valid
                || !apply_receipt_valid
                || !child_valid
                || !acknowledged_subset_valid
                || !acknowledged_descendants_valid
                || !descendant_union_valid
                || !identity_valid
            {
                value["replay_apply_observation"] = serde_json::json!({"status":"unavailable","reason":"current replay identity or turn binding unavailable"});
            } else {
                // This copy is derived from the validated current receipt,
                // including when a historical document omitted the parent flag.
                value["replay_apply_observation"]["recorded_hook_loss"] =
                    serde_json::json!(hook_loss);
                // Never trust a saved display label: derive each semantic ID
                // from the current, independently validated replay identity.
                if let Some(rows) = value["replay_apply_observation"]["operations"].as_array_mut() {
                    for row in rows {
                        if let Some(object) = row.as_object_mut() {
                            object.remove("semantic_operation");
                            let key = object
                                .get("turn")
                                .and_then(Value::as_u64)
                                .zip(object.get("ordinal").and_then(Value::as_u64))
                                .zip(object.get("snapshot_sequence").and_then(Value::as_u64))
                                .map(|((turn, ordinal), sequence)| (turn, ordinal, sequence));
                            if let Some(id) = key.and_then(|key| semantic_operations.get(&key)) {
                                object.insert("semantic_operation".into(), serde_json::json!(id));
                            }
                        }
                    }
                }
            }
        }
    }
    if observation.is_null() {
        return;
    }
    documents.insert(
        "supervisor-observation-report".into(),
        crate::measurements::supervisor_observation::summarize_with_attempt(
            observation,
            identity.as_ref(),
            attempt,
        ),
    );
}

#[cfg(test)]
pub(super) fn load_collectors(
    measurement_dir: &Path,
    measured: bool,
    metrics: &mut BTreeMap<String, f64>,
) -> Result<CollectorRecords, Error> {
    load_collectors_inner(measurement_dir, measured, metrics, None, || {})
}

pub(super) fn load_collectors_for_run(
    measurement_dir: &Path,
    measured: bool,
    metrics: &mut BTreeMap<String, f64>,
    run: &Value,
) -> Result<CollectorRecords, Error> {
    load_collectors_inner(measurement_dir, measured, metrics, Some(run), || {})
}

#[cfg(test)]
pub(super) fn load_collectors_for_run_with_admission_hook(
    measurement_dir: &Path,
    run: &Value,
    hook: impl FnOnce(),
) -> Result<CollectorRecords, Error> {
    load_collectors_inner_with_hooks(
        measurement_dir,
        true,
        &mut BTreeMap::new(),
        Some(run),
        || {},
        hook,
    )
}

#[cfg(test)]
pub(super) fn load_collectors_with_hook(
    measurement_dir: &Path,
    measured: bool,
    metrics: &mut BTreeMap<String, f64>,
    after_load: impl FnOnce(),
) -> Result<CollectorRecords, Error> {
    load_collectors_inner(measurement_dir, measured, metrics, None, after_load)
}

fn load_collectors_inner(
    measurement_dir: &Path,
    measured: bool,
    metrics: &mut BTreeMap<String, f64>,
    run: Option<&Value>,
    after_load: impl FnOnce(),
) -> Result<CollectorRecords, Error> {
    load_collectors_inner_with_hooks(measurement_dir, measured, metrics, run, after_load, || {})
}

fn load_collectors_inner_with_hooks(
    measurement_dir: &Path,
    measured: bool,
    metrics: &mut BTreeMap<String, f64>,
    run: Option<&Value>,
    after_load: impl FnOnce(),
    after_admissions: impl FnOnce(),
) -> Result<CollectorRecords, Error> {
    let mut series = BTreeMap::new();
    let mut host_metadata = None;
    let mut components = None;
    let mut documents = BTreeMap::new();
    let collector_files = if measured {
        Some(fs::read_dir(measurement_dir).map_err(|error| Error::Input(error.to_string()))?)
    } else {
        None
    };
    let private_identities = if measured {
        Some(
            super::private_artifact_identities(measurement_dir).map_err(|error| {
                Error::Input(format!(
                    "cannot inspect private measurement artifacts: {error}"
                ))
            })?,
        )
    } else {
        None
    };
    let mut pending_apparmor_analysis = None;
    let mut apparmor_metrics = BTreeMap::new();
    let mut landlock_metrics = BTreeMap::new();
    let mut snapshot_sizes = BTreeMap::new();
    for entry in collector_files.into_iter().flatten() {
        let file = entry
            .map_err(|error| Error::Input(error.to_string()))?
            .path();
        if file.extension().and_then(|value| value.to_str()) != Some("json")
            || matches!(
                file.file_name().and_then(|value| value.to_str()),
                Some(
                    "run.json"
                        | "session-temporal-current.json"
                        | "opencode-tool-hook-diagnostic.json"
                        | "apparmor-capture-admission.json"
                        | "landlock-capture-admission.json"
                        | "apparmor-complete-event-details.json"
                        | "landlock-raw-verification.json"
                        | "landlock-effective-qualification.json"
                        | "landlock-failure-diagnostic.json"
                        | "landlock-page-directory.json"
                        | "landlock-candidate-events.json"
                )
            )
        {
            continue;
        }
        let private = private_identities
            .as_ref()
            .expect("measured collector files have private identities");
        if private.contains(&file).map_err(|error| {
            Error::Input(format!("cannot inspect measurement identity: {error}"))
        })? {
            continue;
        }
        #[cfg(test)]
        super::pipeline_tests::before_collector_open(&file);
        let name = file
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("collector");
        if matches!(name, "agent-sessions" | "callback-window-evidence") {
            let value = read_text_checked(
                &file,
                "optional session timeline",
                crate::measurements::callback_windows::Evidence::MAX_BYTES as u64,
                true,
                Some(private),
            )
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok());
            if let Some(value) = value {
                documents.insert(name.to_owned(), value);
            }
            continue;
        }
        if matches!(
            name,
            "apparmor-session-temporal"
                | "landlock-session-temporal"
                | "apparmor-supervisor-session-temporal"
                | "landlock-supervisor-session-temporal"
        ) {
            let value = read_text_checked(
                &file,
                "optional session temporal evidence",
                1024 * 1024,
                true,
                Some(private),
            )
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or_else(|| serde_json::json!({"schema_version":1,"status":"unavailable"}));
            documents.insert(name.to_owned(), value);
            continue;
        }
        if matches!(
            name,
            "supervisor-marker-observation" | "supervisor-observation-report"
        ) {
            // Only a run-bound observation may supply the synthesized report.
            continue;
        }
        let collector = if matches!(
            name,
            "agent-turns"
                | "execution-window"
                | "operation-events"
                | "turn-measurements"
                | "live-attach"
                | "measurement-target"
                | "execution-target"
        ) {
            let limit = if matches!(name, "live-attach" | "measurement-target") {
                1024 * 1024
            } else {
                MAX_BYTES
            };
            let text = read_text_checked(&file, "measurement file", limit, true, Some(private))?;
            snapshot_sizes.insert(name.to_owned(), text.len());
            let value = serde_json::from_str(&text).map_err(|error| {
                Error::Input(format!(
                    "invalid measurement JSON {}: {error}",
                    file.display()
                ))
            })?;
            crate::process_termination::recorded(&value)
                .map_err(|error| Error::Input(error.into()))?;
            value
        } else {
            let text =
                read_text_checked(&file, "measurement file", MAX_BYTES, false, Some(private))?;
            let value = serde_json::from_str(&text).map_err(|error| {
                Error::Input(format!(
                    "invalid measurement JSON {}: {error}",
                    file.display()
                ))
            })?;
            crate::process_termination::recorded(&value)
                .map_err(|error| Error::Input(error.into()))?;
            value
        };
        documents.insert(name.to_owned(), collector.clone());
        if name == "apparmor-analysis" {
            pending_apparmor_analysis = Some(collector.clone());
        }
        if name == "system" {
            host_metadata = Some(collector.clone());
            flatten_numbers("host", &collector, metrics)?;
        }
        if name == "components" {
            components = Some(collector.clone());
            if let Some(component_values) = collector.get("components") {
                flatten_numbers("component", component_values, metrics)?;
            }
        }
        if let Some(collector_metrics) = collector.get("metrics") {
            if name.starts_with("landlock.") {
                continue;
            }
            let destination = if matches!(name, "apparmor" | "apparmor-analysis") {
                &mut apparmor_metrics
            } else if name == "landlock" {
                &mut landlock_metrics
            } else if name == "landlock-analysis" {
                continue;
            } else {
                &mut *metrics
            };
            flatten_numbers(&path_key(name), collector_metrics, destination)?;
        }
        if let Some(collector_series) = collector.get("series") {
            if matches!(
                name,
                "apparmor" | "apparmor-analysis" | "landlock" | "landlock-analysis"
            ) || name.starts_with("apparmor.")
                || name.starts_with("landlock.")
                || name.starts_with("landlock\\.")
            {
                continue;
            }
            let unit =
                crate::collectors::time_unit::resolve(name, collector.get("series_timestamp_unit"))
                    .map_err(|reason| {
                        Error::Input(format!(
                            "invalid timestamp unit in {}: {reason}",
                            file.display()
                        ))
                    })?;
            let collector_timestamps = collector.get("series_timestamps");
            let timestamp_map = collector_timestamps.and_then(Value::as_object);
            if let Some(series_map) = collector_series.as_object() {
                if collector_timestamps.is_some_and(|value| !value.is_object()) {
                    return Err(Error::Input(format!(
                        "invalid series timestamps in {}: an object keyed by metric name is required for object-valued series",
                        file.display()
                    )));
                }
                for (metric, raw_values) in series_map {
                    if metric == "apparmor"
                        || metric.starts_with("apparmor.")
                        || metric == "landlock"
                        || metric.starts_with("landlock.")
                        || metric.starts_with("landlock\\.")
                    {
                        continue;
                    }
                    insert_unique(
                        &mut series,
                        metric.clone(),
                        TimeSeries::parse(
                            raw_values,
                            timestamp_map.and_then(|map| map.get(metric)),
                            &file,
                            metric,
                            unit,
                        )?,
                    )?;
                }
            } else {
                insert_unique(
                    &mut series,
                    name.to_owned(),
                    TimeSeries::parse(collector_series, collector_timestamps, &file, name, unit)?,
                )?;
            }
        }
    }
    after_load();
    let temporal_run = run
        .cloned()
        .or_else(|| documents.get("run").cloned())
        .or_else(|| {
            read_text_limit_with_policy(
                &measurement_dir.join("run.json"),
                "run measurement",
                MAX_BYTES,
                true,
            )
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        });
    let (apparmor_lifecycle, landlock_lifecycle) =
        validate_session_temporal_publication(&mut documents, temporal_run.as_ref());
    let mut consistency_receipts = BTreeMap::new();
    let mut consistency_admissions = BTreeMap::new();
    for collector in ["apparmor", "landlock"] {
        if let Some(temporal) = documents.get_mut(&format!("{collector}-session-temporal"))
            && let Some(receipt) = temporal.get_mut("controller_consistency")
        {
            consistency_receipts.insert(
                collector,
                std::mem::replace(
                    receipt,
                    serde_json::json!({"schema_version":1,"status":"unavailable"}),
                ),
            );
            let filename = format!("{collector}-capture-admission.json");
            if let Some(admission) = CaptureAdmissionSnapshot::open(measurement_dir.join(filename))
            {
                consistency_admissions.insert(collector, admission);
            }
        }
    }
    after_admissions();
    documents.remove("callback-window-evidence");
    validate_recorded_semantic_operations(&mut documents)?;
    let mut apparmor_details_verified = false;
    if let Some(collector) = pending_apparmor_analysis
        && !matches!(collector["status"].as_str(), Some("failed" | "unavailable"))
        && !documents.get("apparmor").is_some_and(|receipt| {
            matches!(receipt["status"].as_str(), Some("failed" | "unavailable"))
        })
        && let Some(manifest) = collector.get("complete_event_details")
    {
        for (name, limit) in [
            ("agent-turns", 1024 * 1024),
            ("execution-window", 1024 * 1024),
            ("operation-events", 8 * 1024 * 1024),
            ("measurement-target", 1024 * 1024),
            ("execution-target", 1024 * 1024),
        ] {
            if snapshot_sizes.get(name).is_some_and(|size| *size > limit) {
                return Err(Error::Input(format!(
                    "AppArmor {name} evidence exceeds its size bound"
                )));
            }
        }
        let pages = manifest["pages"]
            .as_array()
            .ok_or_else(|| Error::Input("invalid AppArmor detail page manifest".into()))?;
        if manifest["schema_version"] != 1
            || manifest["status"] != "complete-captured-events"
            || !matches!(
                manifest["directory"].as_str(),
                Some("apparmor-event-details" | "apparmor-attributed-event-details")
            )
            || pages.len() > crate::collectors::adapters::apparmor::DETAIL_MAX_PAGES
        {
            return Err(Error::Input("invalid AppArmor detail page manifest".into()));
        }
        let mut event_count = 0u64;
        let detail_directory = manifest["directory"].as_str().unwrap();
        let mut total_bytes = 0usize;
        let mut last_id = 0u64;
        let mut counts = [0u64; 4];
        let mut audit_counts = [0u64; 4];
        for (index, page) in pages.iter().enumerate() {
            let expected = format!("page-{:05}.json", index + 1);
            if page["file"] != expected {
                return Err(Error::Input("invalid AppArmor detail page name".into()));
            }
            let text =
                read_apparmor_detail_page(&measurement_dir.join(detail_directory), &expected)?;
            use sha2::{Digest, Sha256};
            let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
            if page["sha256"].as_str() != Some(digest.as_str()) {
                return Err(Error::Input(
                    "AppArmor detail page checksum does not match the capture receipt".into(),
                ));
            }
            total_bytes = total_bytes
                .checked_add(text.len())
                .ok_or_else(|| Error::Input("AppArmor detail byte count overflow".into()))?;
            if total_bytes > crate::collectors::adapters::apparmor::DETAIL_MAX_BYTES {
                return Err(Error::Input(
                    "AppArmor event details exceed the capture-derived detail bound".into(),
                ));
            }
            let value: Value = serde_json::from_str(&text)
                .map_err(|error| Error::Input(format!("invalid AppArmor detail page: {error}")))?;
            let entries = value["events"]
                .as_array()
                .ok_or_else(|| Error::Input("invalid AppArmor detail page events".into()))?;
            if value["schema_version"] != 1
                || entries.is_empty()
                || entries.len() > crate::collectors::adapters::apparmor::DETAIL_PAGE_EVENTS
                || (index + 1 != pages.len()
                    && entries.len() != crate::collectors::adapters::apparmor::DETAIL_PAGE_EVENTS)
                || page["count"].as_u64() != Some(entries.len() as u64)
            {
                return Err(Error::Input("invalid AppArmor detail page count".into()));
            }
            for event in entries {
                let id = event["id"]
                    .as_u64()
                    .ok_or_else(|| Error::Input("invalid AppArmor detail event id".into()))?;
                if id <= last_id {
                    return Err(Error::Input(
                        "AppArmor detail event ids are duplicated or out of order".into(),
                    ));
                }
                last_id = id;
                let bucket = match event["attribution"].as_str() {
                    Some("whole-interval-time-window")
                        if event["turn"].as_u64().is_some_and(|turn| turn > 0) =>
                    {
                        0
                    }
                    Some("crosses-turn-boundary") if event["turn"].is_null() => 1,
                    Some("outside-completed-turn") if event["turn"].is_null() => 2,
                    Some("turn-clock-unavailable") if event["turn"].is_null() => 3,
                    _ => {
                        return Err(Error::Input(
                            "invalid AppArmor detail turn attribution".into(),
                        ));
                    }
                };
                counts[bucket] += 1;
                if event["hook_id"] == 0 {
                    audit_counts[bucket] += 1;
                }
            }
            event_count += entries.len() as u64;
        }
        if manifest["events"].as_u64() != Some(event_count)
            || manifest["events"] != collector["captured_hook_events"]
            || manifest["detail_bytes"].as_u64() != Some(total_bytes as u64)
            || ["inside", "crossing", "outside", "clock_unavailable"]
                .iter()
                .enumerate()
                .any(|(index, key)| manifest["attribution"][*key].as_u64() != Some(counts[index]))
            || (manifest.get("audit_events").is_some()
                != manifest.get("audit_attribution").is_some())
            || (manifest.get("audit_events").is_some()
                && (manifest["audit_events"].as_u64() != Some(audit_counts.iter().sum())
                    || ["inside", "crossing", "outside", "clock_unavailable"]
                        .iter()
                        .enumerate()
                        .any(|(index, key)| {
                            manifest["audit_attribution"][*key].as_u64()
                                != Some(audit_counts[index])
                        })
                    || manifest["audit_events"] != collector["audit_events"]))
            || event_count
                > (crate::collectors::adapters::apparmor::DETAIL_MAX_PAGES
                    * crate::collectors::adapters::apparmor::DETAIL_PAGE_EVENTS)
                    as u64
        {
            return Err(Error::Input(
                "AppArmor detail page partition is incomplete".into(),
            ));
        }
        let (clock_verified, lifecycle_matches) =
            crate::collectors::adapters::apparmor::verify_report_details_with_lifecycle(
                measurement_dir,
                manifest,
                &collector,
                &documents,
                apparmor_lifecycle.as_ref(),
            )
            .map_err(|reason| {
                Error::Input(format!("AppArmor report validation failed: {reason}"))
            })?;
        if lifecycle_matches && let Some(temporal) = documents.get_mut("apparmor-session-temporal")
        {
            temporal["process_lifecycle"] = serde_json::json!({"schema_version":1,
                "status":"unverified-diagnostic","capture_consistency":"matched-retained-raw",
                "attempt_identity":"unknown","boot_identity":"unknown","pid_namespace":"unknown",
                "capture_identity":"unknown","join_qualification":"unavailable",
                "roles":"unknown","causal_ownership":"unknown"});
        }
        reconcile_controller_consistency(
            &mut documents,
            "apparmor",
            apparmor_lifecycle.as_ref(),
            consistency_receipts.get("apparmor"),
            consistency_admissions
                .get_mut("apparmor")
                .and_then(CaptureAdmissionSnapshot::revalidated),
            temporal_run.as_ref(),
            lifecycle_matches,
        );
        documents.insert(
            "apparmor-complete-event-details".into(),
            serde_json::json!({"manifest":manifest,"measurement_directory":measurement_dir,
                "clock_verified":clock_verified,
                "phase_windows":{"agent_turns":documents.get("agent-turns"),
                    "execution_window":documents.get("execution-window")}}),
        );
        apparmor_details_verified = true;
    }
    let mut unverified_current_apparmor = false;
    if !apparmor_details_verified {
        let analysis = documents.get("apparmor-analysis");
        let current_receipt = analysis.is_some_and(|value| {
            value["coverage"].get("lineage_receipt_version").is_some()
                || value["coverage"].get("lineage_root_identity_v1").is_some()
                || value["coverage"].get("hook_receipts").is_some()
                || value["coverage"].get("portability_scope").is_some()
                || value.get("audit_availability").is_some()
        });
        let failed = [documents.get("apparmor"), analysis]
            .into_iter()
            .flatten()
            .any(|value| matches!(value["status"].as_str(), Some("failed" | "unavailable")));
        unverified_current_apparmor = current_receipt && !failed;
    }
    let witness_available = independent_turn_witness_available(&documents);
    if !witness_available {
        if let (Some(turns), Some(execution)) = (
            documents.get("agent-turns"),
            documents.get("execution-window"),
        ) {
            let expected = serde_json::json!({"boot_domain":turns["kernel_monotonic_boot_domain"],
                "offset_seconds":turns["kernel_monotonic_offset_seconds"],
                "offset_nanos":turns["kernel_monotonic_offset_nanos"]});
            if !expected["boot_domain"].is_null()
                && !execution["phase_clock_begin"].is_null()
                && !execution["phase_clock_end"].is_null()
            {
                return Err(Error::Input(
                    "independent execution clock witnesses do not match agent turns".into(),
                ));
            }
        }
        documents.insert("security-turn-attribution".into(), serde_json::json!({
            "status":"unavailable", "reason":"independent execution clock witnesses are unavailable"
        }));
    }
    if let Some(run) = run {
        discard_stale_replay_identity(run, &mut documents);
    }
    let mut resolved_replay_identity = None;
    if let Some(operations) = documents.get("operation-events") {
        crate::measurements::turns::validate_native_replay_identity_document(operations)
            .map_err(|error| Error::Input(format!("replay identity validation failed: {error}")))?;
        resolved_replay_identity =
            crate::measurements::turns::validate_native_replay_identity_pages(
                measurement_dir,
                operations,
            )
            .map_err(|error| {
                Error::Input(format!("replay identity page validation failed: {error}"))
            })?;
        let provenance = crate::measurements::turns::observed_provenance_version(operations)
            .map_err(|error| {
                Error::Input(format!("observed operation validation failed: {error}"))
            })?;
        if provenance {
            let turns = documents.get("turn-measurements").ok_or_else(|| {
                Error::Input("observed operation source requires turn evidence".into())
            })?;
            crate::measurements::turns::validate_observed_sources(
                measurement_dir,
                operations,
                turns,
            )
            .map_err(|error| {
                Error::Input(format!("observed operation validation failed: {error}"))
            })?;
            if provenance_source_requires_verification(
                &documents,
                turns,
                "apparmor",
                witness_available,
                fs::symlink_metadata(measurement_dir.join("apparmor.stdout")).is_ok(),
            )? && !apparmor_details_verified
            {
                return Err(Error::Input(
                    "AppArmor observed operation sources require retained raw verification".into(),
                ));
            }
            if provenance_source_requires_verification(
                &documents,
                turns,
                "landlock-filesystem-diagnostic",
                witness_available,
                fs::symlink_metadata(measurement_dir.join("landlock-filesystem-diagnostic.stdout"))
                    .is_ok(),
            )? {
                for name in ["agent-turns", "execution-window"] {
                    if snapshot_sizes
                        .get(name)
                        .is_some_and(|size| *size > 1024 * 1024)
                    {
                        return Err(Error::Input(format!(
                            "diagnostic {name} evidence exceeds its size bound"
                        )));
                    }
                }
                crate::collectors::adapters::landlock::implementation::verify_diagnostic_sources(
                    measurement_dir,
                    turns,
                    &documents,
                )
                .map_err(|error| {
                    Error::Input(format!(
                        "diagnostic observed source validation failed: {error}"
                    ))
                })?;
            }
        } else if let Some(manifest) = operations
            .get("observed_operation_pages")
            .filter(|value| !value.is_null())
        {
            if manifest["directory"] != "landlock-observed-operations" {
                return Err(Error::Input(
                    "invalid historical observed operation page directory".into(),
                ));
            }
            crate::collectors::adapters::landlock::implementation::visit_pages(
                measurement_dir,
                manifest,
                |page| {
                    if page
                        .iter()
                        .any(|operation| operation.get("source").is_some())
                    {
                        return Err("observed operation source version is missing".into());
                    }
                    Ok(())
                },
            )
            .map_err(Error::Input)?;
        }
    }
    if let Some(identity) = resolved_replay_identity {
        documents
            .get_mut("operation-events")
            .expect("validated operation document")["native_replay_observation"] = identity;
    }
    if unverified_current_apparmor {
        return Err(Error::Input(
            "AppArmor analysis requires retained raw verification".into(),
        ));
    }
    metrics.retain(|key, _| {
        !key.starts_with("apparmor.")
            && !key.starts_with("apparmor\\.")
            && !key.starts_with("apparmor-analysis.")
    });
    if apparmor_details_verified {
        let key = format!("apparmor.{}", path_key("apparmor.hook_events"));
        if let Some(value) = documents
            .get("apparmor")
            .and_then(|document| document.get("metrics"))
            .and_then(|values| values.get("apparmor.hook_events"))
        {
            let count = documents["apparmor-complete-event-details"]["manifest"]["events"]
                .as_u64()
                .ok_or_else(|| Error::Input("AppArmor verified event count is missing".into()))?;
            if value.as_f64() != Some(count as f64)
                || apparmor_metrics.get(&key).copied() != Some(count as f64)
            {
                return Err(Error::Input(
                    "AppArmor hook event scalar differs from retained raw capture".into(),
                ));
            }
            insert_unique(metrics, key, count as f64)?;
        }
    } else {
        let failed_status = [
            documents.get("apparmor"),
            documents.get("apparmor-analysis"),
        ]
        .into_iter()
        .flatten()
        .find_map(|value| {
            value["status"]
                .as_str()
                .filter(|status| matches!(*status, "failed" | "unavailable"))
        })
        .map(str::to_owned);
        for name in ["apparmor", "apparmor-analysis"] {
            if let Some(document) = documents.get_mut(name) {
                let status = document["status"]
                    .as_str()
                    .filter(|status| matches!(*status, "failed" | "unavailable"))
                    .or(failed_status.as_deref())
                    .unwrap_or("unavailable");
                *document = serde_json::json!({"status":status,
                    "reason":"AppArmor evidence is unavailable without retained raw verification"});
            }
        }
    }
    if !apparmor_details_verified
        && let Some(collector) = documents
            .get_mut("turn-measurements")
            .and_then(|turns| turns.get_mut("collectors"))
            .and_then(|collectors| collectors.get_mut("apparmor"))
            .and_then(Value::as_object_mut)
    {
        collector.insert("status".into(), serde_json::json!("unavailable"));
        collector.insert(
            "reason".into(),
            serde_json::json!(
                "AppArmor turn data is unavailable without retained raw verification"
            ),
        );
        for key in [
            "observations",
            "events",
            "unattributed_events",
            "event_pages",
        ] {
            collector.remove(key);
        }
    }
    if let Some(collector) = documents
        .get_mut("turn-measurements")
        .and_then(|turns| turns.get_mut("collectors"))
        .and_then(|collectors| collectors.get_mut("apparmor"))
        .and_then(Value::as_object_mut)
    {
        // These receipt fields are not reconciled against the raw stream.
        collector.remove("source_evidence");
        collector.remove("coverage");
    }
    let landlock_failure = documents
        .get("landlock")
        .into_iter()
        .chain(documents.get("landlock-analysis"))
        .find_map(|value| {
            value["status"]
                .as_str()
                .filter(|status| matches!(*status, "failed" | "unavailable"))
        })
        .map(str::to_owned);
    let provenance_requires_landlock = if let (Some(operations), Some(turns)) = (
        documents.get("operation-events"),
        documents.get("turn-measurements"),
    ) {
        crate::measurements::turns::observed_provenance_version(operations).map_err(Error::Input)?
            && provenance_source_requires_verification(
                &documents,
                turns,
                "landlock",
                witness_available,
                fs::symlink_metadata(measurement_dir.join("landlock.stdout")).is_ok(),
            )?
    } else {
        false
    };
    let mut landlock_verified = false;
    let mut verified_landlock_scalars = BTreeMap::new();
    metrics.retain(|key, _| {
        !key.starts_with("landlock.")
            && !key.starts_with("landlock\\.")
            && !key.starts_with("landlock-analysis.")
    });
    if let Some(status) = &landlock_failure {
        let diagnostic = failed_landlock_diagnostic(measurement_dir, &documents);
        documents.insert("landlock-failure-diagnostic".into(), diagnostic);
        documents.insert(
            "landlock-effective-qualification".into(),
            serde_json::json!({
                "status":status,"reason":"collector receipt or analysis reports failure or unavailability",
                "classification_complete":false,"raw_capture_bound":null,
                "integrity_losses":null,"count_scope":"unknown"
            }),
        );
    } else if documents.contains_key("landlock") && !documents.contains_key("landlock-analysis") {
        documents.insert(
            "landlock-effective-qualification".into(),
            serde_json::json!({"status":"unavailable",
                "reason":"Landlock analysis is missing; recorded turn evidence is unverified",
                "raw_capture_bound":null,
                "integrity_losses":null,"count_scope":"unknown"}),
        );
    }
    if let Some(analysis) = documents.get("landlock-analysis").cloned()
        && !matches!(analysis["status"].as_str(), Some("failed" | "unavailable"))
        && landlock_failure.is_none()
    {
        for (name, limit) in [
            ("agent-turns", 1024 * 1024),
            ("execution-window", 1024 * 1024),
            ("operation-events", 8 * 1024 * 1024),
        ] {
            if snapshot_sizes.get(name).is_some_and(|size| *size > limit) {
                return Err(Error::Input(format!(
                    "Landlock {name} evidence exceeds its size bound"
                )));
            }
        }
        let mut lifecycle_capture = open_landlock_capture(measurement_dir).map_err(Error::Input)?;
        let verification_capture = lifecycle_capture
            .as_ref()
            .map(fs::File::try_clone)
            .transpose()
            .map_err(|error| Error::Input(error.to_string()))?;
        let verification =
            crate::collectors::adapters::landlock::implementation::verify_report_details_with_capture(
                measurement_dir,
                &analysis,
                documents.get("turn-measurements"),
                &documents,
                verification_capture,
            )
            .map_err(|error| Error::Input(format!("Landlock report validation failed: {error}")))?;
        let status = verification.status;
        let has_losses = verification
            .integrity_losses
            .is_some_and(|losses| losses.has_losses());
        landlock_verified = verification.raw_capture_bound
            && verification.turn_clock_reconciled
            && verification.classification_reconciled;
        let lifecycle_matches = reconcile_landlock_lifecycle(
            &mut documents,
            landlock_lifecycle.as_ref(),
            verification.raw_capture_bound,
            |sample| {
                lifecycle_capture.as_mut().is_some_and(|capture|
                crate::collectors::adapters::landlock::implementation::lifecycle_capture_matches(
                    measurement_dir, capture, &analysis, sample,
                ))
            },
        );
        reconcile_controller_consistency(
            &mut documents,
            "landlock",
            landlock_lifecycle.as_ref(),
            consistency_receipts.get("landlock"),
            consistency_admissions
                .get_mut("landlock")
                .and_then(CaptureAdmissionSnapshot::revalidated),
            temporal_run.as_ref(),
            lifecycle_matches,
        );
        if verification.raw_capture_bound {
            for (name, expected) in [
                ("landlock.captured_events", verification.captured_events),
                (
                    "landlock.candidate_events",
                    verification
                        .candidate_events
                        .filter(|_| verification.classification_complete),
                ),
            ] {
                if let Some(expected) = expected
                    && let Some(value) = documents
                        .get("landlock")
                        .and_then(|document| document.get("metrics"))
                        .and_then(|values| values.get(name))
                {
                    let key = format!("landlock.{}", path_key(name));
                    if value.as_f64() != Some(expected as f64)
                        || landlock_metrics.get(&key).copied() != Some(expected as f64)
                    {
                        return Err(Error::Input(format!(
                            "Landlock {name} scalar differs from retained raw capture"
                        )));
                    }
                    insert_unique(metrics, key, expected as f64)?;
                    verified_landlock_scalars.insert(name.to_owned(), serde_json::json!(expected));
                }
            }
        }
        if !verification.classification_complete {
            metrics.retain(|name, _| {
                !(name.contains("landlock") && name.contains("candidate_events"))
            });
        }
        documents.insert(
            "landlock-page-directory".into(),
            serde_json::json!(measurement_dir),
        );
        documents.insert(
            "landlock-raw-verification".into(),
            serde_json::json!({"status":status,"classification_complete":verification.classification_complete,
                "classification_reconciled":verification.classification_reconciled,
                "raw_capture_bound":verification.raw_capture_bound,"turn_clock_reconciled":verification.turn_clock_reconciled,
                "lifecycle_reconciliation":verification.lifecycle_reconciliation,
                "integrity_losses":verification.integrity_losses}),
        );
        documents.insert(
            "landlock-effective-qualification".into(),
            serde_json::json!({"status":if status == "raw-capture-unavailable" {"unavailable"} else {"observed-incomplete"},
                "reason":if status == "raw-capture-unavailable" {"retained raw capture is unavailable for reconciliation"} else if has_losses && !verification.classification_complete {"raw capture recorded integrity losses; some captured operations are unclassified or unqualified; shutdown callback quiescence is unproven"} else if has_losses {"raw capture recorded integrity losses; retained events are incomplete and shutdown callback quiescence is unproven"} else if !verification.classification_complete {"some captured operations are unclassified or unqualified; shutdown callback quiescence is also unproven"} else {"shutdown callback quiescence has no independently verifiable witness"},
                "classification_complete":verification.classification_complete,
                "raw_capture_bound":if status == "raw-capture-unavailable" {None} else {Some(verification.raw_capture_bound)},
                "integrity_losses":verification.integrity_losses,
                "lifecycle_reconciliation":verification.lifecycle_reconciliation,
                "count_scope":if status == "raw-capture-unavailable" || !verification.classification_complete {"unknown"} else {"classified-candidate-subset"},
                "recorded_status":analysis["coverage"]["status"],
                "retained_capture_reconciliation":status}),
        );
    }
    if provenance_requires_landlock && !landlock_verified {
        return Err(Error::Input(
            "Landlock observed operation sources require retained raw and independent turn verification".into(),
        ));
    }
    for name in ["landlock", "landlock-analysis"] {
        if let Some(document) = documents.get_mut(name).and_then(Value::as_object_mut) {
            document.remove("series");
            document.remove("series_timestamps");
            if name == "landlock" {
                let recorded = document
                    .get("metrics")
                    .and_then(|value| value.get("landlock.captured_events"))
                    .and_then(Value::as_f64);
                let display_metrics = verified_landlock_scalars.clone();
                document.remove("recorded_unverified_captured_events");
                if !display_metrics.contains_key("landlock.captured_events")
                    && landlock_failure.is_none()
                    && let Some(recorded) = recorded
                {
                    document.insert(
                        "recorded_unverified_captured_events".into(),
                        serde_json::json!(recorded),
                    );
                }
                document.insert("metrics".into(), serde_json::json!(display_metrics));
            } else {
                document.remove("metrics");
            }
        }
    }
    Ok((series, host_metadata, components, documents))
}

#[cfg(test)]
mod landlock_qualification_tests {
    use super::*;

    #[test]
    fn failed_landlock_diagnostic_is_optional_and_cannot_be_forged() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-failure-diagnostic-",
        )
        .unwrap();
        fs::write(
            root.join("landlock.json"),
            serde_json::json!({"status":"failed",
            "final_lifecycle":{"schema_version":1,"producer_capture_complete":true,
                "collector_guardian_cleanup_confirmed":true}})
            .to_string(),
        )
        .unwrap();
        fs::write(
            root.join("execution-target.json"),
            serde_json::json!({"schema_version":1,"host_pid":42,"start_time_ticks":123})
                .to_string(),
        )
        .unwrap();
        fs::write(
            root.join("landlock-failure-diagnostic.json"),
            serde_json::json!({"status":"recorded-unverified","private":"forged"}).to_string(),
        )
        .unwrap();
        let mut metrics = BTreeMap::new();
        let (_, _, _, documents) = load_collectors(&root, true, &mut metrics).unwrap();
        assert_eq!(
            documents["landlock-failure-diagnostic"]["status"],
            "unavailable"
        );
        assert!(
            documents["landlock-failure-diagnostic"]
                .get("private")
                .is_none()
        );
        fs::write(root.join("landlock.stdout"), b"malformed").unwrap();
        let (_, _, _, documents) = load_collectors(&root, true, &mut metrics).unwrap();
        assert_eq!(
            documents["landlock-failure-diagnostic"]["status"],
            "unavailable"
        );
        assert!(metrics.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_landlock_real_report_diagnostic_when_supplied() {
        let Some(directory) = std::env::var_os("ASB_TEST_LANDLOCK_FAILURE_CAPTURE") else {
            return;
        };
        let mut metrics = BTreeMap::new();
        let (_, _, _, documents) =
            load_collectors(Path::new(&directory), true, &mut metrics).unwrap();
        let diagnostic = &documents["landlock-failure-diagnostic"];
        assert_eq!(diagnostic["status"], "recorded-unverified");
        assert_eq!(diagnostic["attempt_association"], "unverified");
        assert_eq!(diagnostic["capture_association"], "unverified");
        assert_eq!(diagnostic["integrity"]["lifecycle_gaps"], 1);
        assert_eq!(
            diagnostic["lifecycle_causes"],
            serde_json::json!(["residual_admitted"])
        );
        assert_eq!(
            documents["landlock-effective-qualification"]["status"],
            "failed"
        );
        assert!(metrics.is_empty());
    }

    #[test]
    fn failed_landlock_stale_receipt_and_capture_races_are_unverified_when_supplied() {
        let Some(directory) = std::env::var_os("ASB_TEST_LANDLOCK_FAILURE_CAPTURE") else {
            return;
        };
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-failure-races-")
                .unwrap();
        for name in ["landlock.stdout", "landlock.json", "execution-target.json"] {
            fs::copy(Path::new(&directory).join(name), root.join(name)).unwrap();
        }
        let mut metrics = BTreeMap::new();
        let (_, _, _, documents) = load_collectors_for_run(
            &root,
            true,
            &mut metrics,
            &serde_json::json!({"task":{"attempt_id":"different-attempt"}}),
        )
        .unwrap();
        let diagnostic = &documents["landlock-failure-diagnostic"];
        assert_eq!(diagnostic["status"], "recorded-unverified");
        assert_eq!(diagnostic["attempt_association"], "unverified");
        assert_eq!(diagnostic["capture_association"], "unverified");

        let receipt = documents["landlock"].clone();
        let target = documents["execution-target"].clone();
        let evidence = BTreeMap::from([
            ("landlock".to_owned(), receipt),
            ("execution-target".to_owned(), target),
        ]);
        let changed = failed_landlock_diagnostic_with_hook(&root, &evidence, |_| {
            use std::io::Write;
            fs::OpenOptions::new()
                .append(true)
                .open(root.join("landlock.stdout"))
                .unwrap()
                .write_all(b"changed")
                .unwrap();
        });
        assert_eq!(changed["status"], "unavailable");

        fs::copy(
            Path::new(&directory).join("landlock.stdout"),
            root.join("landlock.stdout"),
        )
        .unwrap();
        let replaced = failed_landlock_diagnostic_with_hook(&root, &evidence, |_| {
            fs::rename(root.join("landlock.stdout"), root.join("old.stdout")).unwrap();
            fs::write(root.join("landlock.stdout"), b"replacement").unwrap();
        });
        assert_eq!(replaced["status"], "recorded-unverified");
        assert_eq!(replaced["capture_association"], "unverified");
        assert_eq!(replaced["attempt_association"], "unverified");
        fs::copy(
            Path::new(&directory).join("landlock.stdout"),
            root.join("landlock.stdout"),
        )
        .unwrap();
        let changed_after = failed_landlock_diagnostic(&root, &evidence);
        fs::write(root.join("landlock.stdout"), b"changed after reading").unwrap();
        assert_eq!(changed_after["status"], "recorded-unverified");
        assert_eq!(changed_after["capture_association"], "unverified");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn streamed_apply_rows_require_current_attempt_identity_and_turns() {
        use crate::measurements::turns::{Boundaries, Turn};
        let attempt = "asb-00000000000000010000000000000002";
        let boundaries = Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: "a".repeat(64),
            kernel_monotonic_offset_seconds: None,
            kernel_monotonic_offset_nanos: None,
            kernel_monotonic_boot_domain: None,
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 1,
            total_turns: 1,
            turns: vec![Turn {
                index: 1,
                start_ns: 10,
                end_ns: 20,
                tool_calls: Some(1),
            }],
        };
        let operation = serde_json::json!({"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"tool.call","source":"pi-extension-turn-end-v1"});
        let identity = serde_json::json!({"schema_version":1,"agent":"pi","completed_exchanges":1,"overflow":false,"unassigned_count":0,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1,"broker_observed_snapshot_sequence":2}]});
        let run = serde_json::json!({"native_replay_consumed":true,"replay_selection":{"tools":"native-snapshot"},
            "task":{"attempt_id":attempt},"supervisor_observation":{"schema_version":3,"scope":"live-attach-unqualified",
                "target":{"pid":42,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified",
                "collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach","hook_totals":{"observed":1,"counts":[{"hook_id":7,"count":1}]}},
                    "landlock":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach","hook_totals":{"observed":1,"counts":[{"hook_id":7,"count":1}]}}}}});
        let join = serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach",
            "observed":1,"unmatched":{},"assigned":[{"turn":1,"hook":7,"count":1}]});
        let initial = BTreeMap::from([
            (
                "agent-turns".into(),
                serde_json::to_value(boundaries).unwrap(),
            ),
            (
                "operation-events".into(),
                serde_json::json!({"semantic_operations":[
                    {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
                    {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
                    operation],"native_replay_observation":identity,
                "native_replay_controller_attempt_v1":{"schema_version":1,"attempt_id":attempt}}),
            ),
            (
                "apparmor-supervisor-session-temporal".into(),
                serde_json::json!({"target":{"pid":42,"start_time_ticks":100},"replay_apply_observation":join}),
            ),
            (
                "landlock-supervisor-session-temporal".into(),
                serde_json::json!({"target":{"pid":42,"start_time_ticks":100},"replay_apply_observation":join}),
            ),
        ]);
        let mut valid = initial.clone();
        attach_supervisor_run_observation(&run, &mut valid);
        for (ordinal, status) in [(0, "partial"), (1, "unavailable")] {
            let mut documents = initial.clone();
            documents
                .get_mut("apparmor-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"]["operations"] = serde_json::json!([{"turn":1,"ordinal":ordinal,"snapshot_sequence":2,"hook":7,"count":1}]);
            attach_supervisor_run_observation(&run, &mut documents);
            assert_eq!(
                documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
                status
            );
            if ordinal == 0 {
                assert_eq!(
                    documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["operations"]
                        [0]["semantic_operation"],
                    "turn-1-tool-1"
                );
            }
        }
        let mut forged = initial.clone();
        forged
            .get_mut("landlock-supervisor-session-temporal")
            .unwrap()["replay_apply_observation"]["operations"] = serde_json::json!([{"turn":1,"ordinal":0,"snapshot_sequence":2,"hook":7,"count":1,"semantic_operation":"private-forged-value"}]);
        attach_supervisor_run_observation(&run, &mut forged);
        assert_eq!(
            forged["landlock-supervisor-session-temporal"]["replay_apply_observation"]["operations"]
                [0]["semantic_operation"],
            "turn-1-tool-1"
        );
        for invalid in ["missing-identity", "unmatched-operation"] {
            let mut documents = initial.clone();
            documents
                .get_mut("landlock-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"]["operations"] = serde_json::json!([{
                "turn":1,"ordinal":if invalid == "unmatched-operation" {1} else {0},
                "snapshot_sequence":2,"hook":7,"count":1,
                "semantic_operation":"private-forged-value"
            }]);
            if invalid == "missing-identity" {
                documents
                    .get_mut("operation-events")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove("native_replay_observation");
            }
            attach_supervisor_run_observation(&run, &mut documents);
            let observation =
                &documents["landlock-supervisor-session-temporal"]["replay_apply_observation"];
            assert_eq!(observation["status"], "unavailable", "{invalid}");
            assert!(!observation.to_string().contains("private-forged-value"));
        }
        assert_eq!(
            valid["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "partial"
        );
        assert_eq!(
            valid["landlock-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "partial"
        );
        for invalid in 0..4 {
            let mut child = initial.clone();
            child
                .get_mut("apparmor-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"]["direct_child_temporal"] = serde_json::json!({"status":"partial","assigned":[{"turn":if invalid == 1 {2} else {1},"hook":if invalid == 2 {8} else {7},"count":if invalid == 3 {2} else {1}}]});
            attach_supervisor_run_observation(&run, &mut child);
            assert_eq!(
                child["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
                if invalid != 0 {
                    "unavailable"
                } else {
                    "partial"
                }
            );
        }
        for invalid in 0..5 {
            let mut child = initial.clone();
            child
                .get_mut("apparmor-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"]["preexec_launch"] = serde_json::json!({"status":if invalid == 4 {"unavailable"} else {"partial"},
                    "assigned":[{"turn":if invalid == 1 {2} else {1},"hook":if invalid == 2 {8} else {7},"count":if invalid == 3 {2} else {1}}]});
            attach_supervisor_run_observation(&run, &mut child);
            assert_eq!(
                child["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
                if invalid == 0 {
                    "partial"
                } else {
                    "unavailable"
                }
            );
        }
        for invalid in 0..3 {
            let mut child = initial.clone();
            let join = &mut child
                .get_mut("apparmor-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"];
            if invalid != 1 {
                join["preexec_launch"] = serde_json::json!({"status":"partial","assigned":[{"turn":1,"hook":7,"count":1}]});
            }
            join["acknowledged_replay_child"] = serde_json::json!({"status":"partial","assigned":[{"turn":1,"hook":7,"count":if invalid == 2 {2} else {1}}]});
            attach_supervisor_run_observation(&run, &mut child);
            assert_eq!(
                child["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
                if invalid == 0 {
                    "partial"
                } else {
                    "unavailable"
                }
            );
        }
        for invalid in 0..4 {
            let mut child = initial.clone();
            let join = &mut child
                .get_mut("apparmor-supervisor-session-temporal")
                .unwrap()["replay_apply_observation"];
            if invalid != 1 {
                join["replay_descendants"] = serde_json::json!({"status":"partial","assigned":[{"turn":1,"hook":7,"count":1}]});
            }
            join["acknowledged_replay_descendants"] = serde_json::json!({"status":"partial",
                "assigned":[{"turn":if invalid == 3 {2} else {1},"hook":7,"count":if invalid == 2 {2} else {1}}]});
            attach_supervisor_run_observation(&run, &mut child);
            assert_eq!(
                child["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
                if invalid == 0 {
                    "partial"
                } else {
                    "unavailable"
                }
            );
        }
        for collector in ["apparmor", "landlock"] {
            let name = format!("{collector}-supervisor-session-temporal");
            for descendant_count in [0, 1] {
                let mut documents = initial.clone();
                let join = &mut documents.get_mut(&name).unwrap()["replay_apply_observation"];
                join["preexec_launch"] = serde_json::json!({"status":"partial",
                    "assigned":[{"turn":1,"hook":7,"count":1}]});
                join["replay_descendants"] = if descendant_count == 0 {
                    serde_json::json!({"status":"unavailable","assigned":[]})
                } else {
                    serde_json::json!({"status":"partial",
                        "assigned":[{"turn":1,"hook":7,"count":descendant_count}]})
                };
                attach_supervisor_run_observation(&run, &mut documents);
                assert_eq!(
                    documents[&name]["replay_apply_observation"]["status"],
                    if descendant_count == 0 {
                        "partial"
                    } else {
                        "unavailable"
                    }
                );
            }
            let mut legacy = initial.clone();
            let join = &mut legacy.get_mut(&name).unwrap()["replay_apply_observation"];
            join["preexec_launch"] = serde_json::json!({"status":"unavailable"});
            join["replay_descendants"] = serde_json::json!({"status":"partial",
                "assigned":[{"turn":1,"hook":7,"count":1}]});
            attach_supervisor_run_observation(&run, &mut legacy);
            assert_eq!(
                legacy[&name]["replay_apply_observation"]["status"],
                "partial"
            );
        }
        for collector in ["apparmor", "landlock"] {
            let name = format!("{collector}-supervisor-session-temporal");
            assert_eq!(
                valid[&name]["replay_apply_observation"]["recorded_hook_loss"],
                false
            );
            let mut lost_run = run.clone();
            lost_run["supervisor_observation"]["collectors"][collector]["hook_quality"] =
                "unavailable-recorded-loss".into();
            let mut lost = initial.clone();
            attach_supervisor_run_observation(&lost_run, &mut lost);
            assert_eq!(lost[&name]["replay_apply_observation"]["status"], "partial");
            assert_eq!(
                lost[&name]["replay_apply_observation"]["recorded_hook_loss"],
                true
            );
            assert_eq!(
                lost[&name]["replay_apply_observation"]["assigned"][0]["count"],
                1
            );

            for recorded in [
                serde_json::json!(false),
                serde_json::json!("unknown"),
                serde_json::json!(null),
            ] {
                let mut contradictory = initial.clone();
                contradictory.get_mut(&name).unwrap()["capture_quality"] =
                    serde_json::json!({"recorded_hook_loss":recorded});
                attach_supervisor_run_observation(&lost_run, &mut contradictory);
                assert_eq!(
                    contradictory[&name]["replay_apply_observation"]["status"],
                    "unavailable"
                );
            }
            let mut matching = initial.clone();
            matching.get_mut(&name).unwrap()["capture_quality"] =
                serde_json::json!({"recorded_hook_loss":true});
            attach_supervisor_run_observation(&lost_run, &mut matching);
            assert_eq!(
                matching[&name]["replay_apply_observation"]["recorded_hook_loss"],
                true
            );
            let mut malformed_quality = initial.clone();
            malformed_quality.get_mut(&name).unwrap()["capture_quality"] = "invalid".into();
            attach_supervisor_run_observation(&lost_run, &mut malformed_quality);
            assert_eq!(
                malformed_quality[&name]["replay_apply_observation"]["status"],
                "unavailable"
            );
            let mut contradictory_join = initial.clone();
            contradictory_join.get_mut(&name).unwrap()["replay_apply_observation"]["recorded_hook_loss"] =
                false.into();
            attach_supervisor_run_observation(&lost_run, &mut contradictory_join);
            assert_eq!(
                contradictory_join[&name]["replay_apply_observation"]["status"],
                "unavailable"
            );
        }
        let detailed = serde_json::json!({"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach",
            "markers":[{"sequence":1,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":1,"generation":1,"leader_generation":1,"monotonic_ns":10,"pid":42,"tid":42},
                {"sequence":3,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":2,"generation":1,"leader_generation":1,"monotonic_ns":15,"pid":42,"tid":42}],
            "events":[{"sequence":2,"pid":42,"tid":42,"generation":1,"leader_generation":1,"hook_id":7,"entry_ns":11,"exit_ns":12}]});
        let mut v2 = run.clone();
        v2["supervisor_observation"]["schema_version"] = 2.into();
        for collector in ["apparmor", "landlock"] {
            v2["supervisor_observation"]["collectors"][collector] = detailed.clone();
        }
        let mut documents = initial.clone();
        attach_supervisor_run_observation(&v2, &mut documents);
        for collector in ["apparmor", "landlock"] {
            let name = format!("{collector}-supervisor-session-temporal");
            assert_eq!(
                documents[&name]["replay_apply_observation"]["status"],
                "partial"
            );
            for invalid in [
                serde_json::json!([]),
                serde_json::json!([{"sequence":2,"pid":42,"tid":42,"generation":1,"leader_generation":1,"hook_id":8,"entry_ns":11,"exit_ns":12}]),
                serde_json::json!([{"sequence":2,"pid":42,"tid":42,"generation":1,"leader_generation":1,"hook_id":7,"entry_ns":12,"exit_ns":11}]),
                serde_json::json!([{"sequence":2,"pid":42,"tid":42,"generation":1,"leader_generation":1,"hook_id":7,"entry_ns":11,"exit_ns":12,"extra":"private"}]),
            ] {
                let mut altered = v2.clone();
                altered["supervisor_observation"]["collectors"][collector]["events"] = invalid;
                let mut documents = initial.clone();
                attach_supervisor_run_observation(&altered, &mut documents);
                assert_eq!(
                    documents[&name]["replay_apply_observation"]["status"],
                    "unavailable"
                );
            }
        }
        for collector in ["apparmor", "landlock"] {
            let name = format!("{collector}-supervisor-session-temporal");
            for (field, invalid) in [
                ("status", serde_json::json!("unavailable")),
                ("quality", serde_json::json!("not-recorded")),
                ("quality", serde_json::json!("unavailable-recorded-loss")),
                ("hook_quality", serde_json::json!(null)),
                ("hook_totals", serde_json::json!(null)),
                (
                    "hook_totals",
                    serde_json::json!({"observed":2,"counts":[{"hook_id":7,"count":2}]}),
                ),
                (
                    "hook_totals",
                    serde_json::json!({"observed":1,"counts":[{"hook_id":8,"count":1}]}),
                ),
                (
                    "hook_totals",
                    serde_json::json!({"observed":1,"counts":[{"hook_id":7,"count":2}]}),
                ),
            ] {
                let mut altered = run.clone();
                altered["supervisor_observation"]["collectors"][collector][field] = invalid;
                let mut documents = initial.clone();
                attach_supervisor_run_observation(&altered, &mut documents);
                assert_eq!(
                    documents[&name]["replay_apply_observation"]["status"],
                    "unavailable"
                );
            }
            for invalid in [
                serde_json::json!({"status":"partial","marker_quality":"recorded-loss","observed":1,"assigned":[{"turn":1,"hook":7,"count":1}],"unmatched":{}}),
                serde_json::json!({"status":"partial","marker_quality":"not-recorded","observed":1,"assigned":[{"turn":1,"hook":7,"count":1}],"unmatched":{}}),
                serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach","observed":2,"assigned":[{"turn":1,"hook":7,"count":1}],"unmatched":{}}),
                serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach","observed":1,"assigned":[{"turn":1,"hook":7,"count":1}],"unmatched":{"outside-observed-apply":1}}),
                serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach","observed":1,"assigned":[{"turn":1,"hook":8,"count":1}],"unmatched":{}}),
            ] {
                let mut documents = initial.clone();
                documents.get_mut(&name).unwrap()["replay_apply_observation"] = invalid;
                attach_supervisor_run_observation(&run, &mut documents);
                assert_eq!(
                    documents[&name]["replay_apply_observation"]["status"],
                    "unavailable"
                );
            }
            let mut documents = initial.clone();
            documents.get_mut(&name).unwrap()["replay_apply_observation"] = serde_json::json!({"status":"partial","marker_quality":"unqualified-live-attach","observed":1,"assigned":[{"turn":1,"hook":7,"count":2}],"unmatched":{}});
            attach_supervisor_run_observation(&run, &mut documents);
            assert_eq!(
                documents[&name]["replay_apply_observation"]["status"],
                "unavailable"
            );
        }
        for invalid in [
            serde_json::json!(null),
            serde_json::json!({"schema_version":3,"target":{"pid":42,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":3,"scope":"other","target":{"pid":42,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":4,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":{"pid":0,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":0},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":{"pid":43,"start_time_ticks":100},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
            serde_json::json!({"schema_version":3,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":101},"controller_attempt":attempt,"settlement_status":"settled-unqualified"}),
        ] {
            let mut altered = run.clone();
            altered["supervisor_observation"] = invalid;
            let mut documents = initial.clone();
            attach_supervisor_run_observation(&altered, &mut documents);
            for name in [
                "apparmor-supervisor-session-temporal",
                "landlock-supervisor-session-temporal",
            ] {
                assert_eq!(
                    documents[name]["replay_apply_observation"]["status"],
                    "unavailable"
                );
            }
        }
        let mut stale = run.clone();
        stale["task"]["attempt_id"] = "asb-00000000000000010000000000000003".into();
        let mut documents = initial.clone();
        attach_supervisor_run_observation(&stale, &mut documents);
        assert_eq!(
            documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "unavailable"
        );
        let mut documents = initial.clone();
        documents
            .get_mut("apparmor-supervisor-session-temporal")
            .unwrap()["replay_apply_observation"]["assigned"][0]["turn"] = 2.into();
        attach_supervisor_run_observation(&run, &mut documents);
        assert_eq!(
            documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "unavailable"
        );
        let mut documents = initial.clone();
        documents.get_mut("operation-events").unwrap()["semantic_operations"][0]["source"] =
            "opencode-step-finish-v1".into();
        attach_supervisor_run_observation(&run, &mut documents);
        assert_eq!(
            documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "unavailable"
        );
        let mut missing = run;
        missing
            .as_object_mut()
            .unwrap()
            .remove("supervisor_observation");
        let mut documents = initial;
        attach_supervisor_run_observation(&missing, &mut documents);
        assert_eq!(
            documents["apparmor-supervisor-session-temporal"]["replay_apply_observation"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn supervisor_correspondence_requires_current_native_replay_attempt() {
        let attempt = "asb-00000000000000010000000000000002";
        let observation = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified",
            "controller_attempt":attempt,"settlement_status":"settled-unqualified",
            "target":{"pid":42,"start_time_ticks":100},"collectors":{
              "apparmor":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach",
                "markers":[
                  {"sequence":1,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":1,"generation":10,"leader_generation":10,"monotonic_ns":100,"pid":42,"tid":42},
                  {"sequence":3,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":2,"generation":10,"leader_generation":10,"monotonic_ns":200,"pid":42,"tid":42}],
                "events":[{"sequence":2,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":7,"entry_ns":120,"exit_ns":130}]},
              "landlock":{"status":"unavailable"}}});
        let identity = serde_json::json!({"schema_version":1,"agent":"pi","completed_exchanges":1,"overflow":false,"unassigned_count":0,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-0","turn":1,"broker_observed_snapshot_sequence":2}]});
        let mut run = serde_json::json!({"supervisor_observation":observation,"native_replay_consumed":true,
            "replay_selection":{"tools":"native-snapshot"},"task":{"attempt_id":attempt}});
        let mut documents = BTreeMap::from([(
            "operation-events".to_owned(),
            serde_json::json!({"native_replay_observation":identity,
                "native_replay_controller_attempt_v1":{"schema_version":1,"attempt_id":attempt}}),
        )]);
        attach_supervisor_run_observation(&run, &mut documents);
        assert_eq!(
            documents["supervisor-observation-report"]["collectors"]["apparmor"]["assigned"],
            serde_json::json!([{"turn":1,"hook_id":7,"count":1}])
        );
        let valid_documents = documents.clone();
        for (field, value) in [
            ("native_replay_consumed", serde_json::json!(false)),
            (
                "replay_selection",
                serde_json::json!({"tools":"other-selected"}),
            ),
            (
                "task",
                serde_json::json!({"attempt_id":"asb-00000000000000010000000000000003"}),
            ),
        ] {
            documents = valid_documents.clone();
            let original = run[field].clone();
            run[field] = value;
            attach_supervisor_run_observation(&run, &mut documents);
            assert_eq!(
                documents["supervisor-observation-report"]["collectors"]["apparmor"]["assigned"],
                serde_json::json!([])
            );
            assert!(
                documents["operation-events"]
                    .get("native_replay_observation")
                    .is_none()
            );
            run[field] = original;
        }
        for binding in [
            serde_json::Value::Null,
            serde_json::json!({"schema_version":1,"attempt_id":"asb-00000000000000010000000000000003"}),
            serde_json::json!({"schema_version":2,"attempt_id":attempt}),
            serde_json::json!({"schema_version":1,"attempt_id":attempt,"unexpected":true}),
        ] {
            documents = valid_documents.clone();
            documents.get_mut("operation-events").unwrap()["native_replay_controller_attempt_v1"] =
                binding;
            attach_supervisor_run_observation(&run, &mut documents);
            assert_eq!(
                documents["supervisor-observation-report"]["collectors"]["apparmor"]["assigned"],
                serde_json::json!([])
            );
            assert!(
                documents["operation-events"]
                    .get("native_replay_observation")
                    .is_none()
            );
        }
    }

    #[test]
    fn supervisor_stop_signal_failure_reaches_report_without_accepting_arbitrary_reason() {
        for (reason, expected) in [
            ("unavailable-stop-signal", "unavailable-stop-signal"),
            (
                "private-user-controlled-value",
                "invalid observation schema",
            ),
        ] {
            let run = serde_json::json!({"supervisor_observation":{
                "status":"unavailable", "reason":reason
            }});
            let mut documents = BTreeMap::new();
            attach_supervisor_run_observation(&run, &mut documents);
            let report = &documents["supervisor-observation-report"];
            assert_eq!(report["status"], "unavailable");
            assert_eq!(report["reason"], expected);
            let html = super::super::rendering::render_supervisor_observations(Some(report));
            assert!(html.contains(expected));
            assert!(!html.contains("private-user-controlled-value"));
        }
    }

    #[test]
    fn embedded_supervisor_observation_is_rendered_without_unverified_attribution() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-run-")
            .unwrap();
        let path = root.join("run.json");
        let capture = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified",
        "settlement_status":"unavailable-settlement-timeout","target":{"pid":42,"start_time_ticks":100},
        "collectors":{
            "apparmor":{"status":"observed","quality":"unavailable-recorded-loss",
                "hook_quality":"unqualified-live-attach","markers":[],
                "events":[{"sequence":1,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":7,"entry_ns":101,"exit_ns":102}]},
            "landlock":{"status":"unavailable","reason":"observation-size-limit"}
        }});
        fs::write(
            &path,
            serde_json::json!({"supervisor_observation":capture}).to_string(),
        )
        .unwrap();
        let run = read_json(&path).unwrap();
        let mut documents = BTreeMap::new();
        attach_supervisor_run_observation(&run, &mut documents);
        let report = &documents["supervisor-observation-report"];
        assert_eq!(
            report["collectors"]["apparmor"]["assigned"],
            serde_json::json!([])
        );
        assert_eq!(
            report["collectors"]["apparmor"]["unmatched"]["marker-loss"],
            1
        );
        let html = super::super::rendering::render_supervisor_observations(Some(report));
        assert!(html.contains("unavailable-settlement-timeout"));
        assert!(html.contains("unqualified-live-attach"));
        assert!(html.contains("marker-loss"));
        assert!(html.contains("observation-size-limit"));
        assert!(html.contains("Attempt correspondence is unverified"));
        assert!(!html.contains("start_time_ticks"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_standalone_supervisor_receipt_is_ignored() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-report-")
                .unwrap();
        let path = root.join("supervisor-marker-observation.json");
        fs::write(&path, serde_json::json!({"schema_version":1,"scope":"live-attach-unqualified","target":{"pid":42,"start_time_ticks":100},"collectors":{"apparmor":{"status":"observed","quality":"not-recorded","markers":[]},"landlock":{"status":"unavailable"}}}).to_string()).unwrap();
        let (_, _, _, documents) = load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
        assert!(!documents.contains_key("supervisor-marker-observation"));
        assert!(!documents.contains_key("supervisor-observation-report"));
        fs::write(&path, "malformed").unwrap();
        let (_, _, _, documents) = load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
        assert!(!documents.contains_key("supervisor-observation-report"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn synthetic_supervisor_report_cannot_be_loaded_from_disk() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-reserved-report-",
        )
        .unwrap();
        let path = root.join("supervisor-observation-report.json");
        for contents in [
            r#"{"collectors":{"apparmor":{"assigned":[{"turn":17,"hook_id":7,"count":5}]}}}"#,
            "malformed",
        ] {
            fs::write(&path, contents).unwrap();
            let (_, _, _, mut documents) =
                load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
            assert!(!documents.contains_key("supervisor-observation-report"));
            attach_supervisor_run_observation(&serde_json::json!({}), &mut documents);
            assert!(!documents.contains_key("supervisor-observation-report"));
            attach_supervisor_run_observation(
                &serde_json::json!({"supervisor_observation":{"invalid":true}}),
                &mut documents,
            );
            assert!(documents.contains_key("supervisor-observation-report"));
            let report = &documents["supervisor-observation-report"];
            assert!(!report.to_string().contains("\"turn\":17"));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_current_supervisor_observation_never_reuses_previous_evidence() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-retry-")
                .unwrap();
        let old_path = root.join("supervisor-marker-observation.json");
        let old_capture = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified",
            "controller_attempt":"asb-00000000000000010000000000000002",
            "settlement_status":"settled-unqualified","target":{"pid":42,"start_time_ticks":100},
            "collectors":{"apparmor":{"status":"observed","quality":"unqualified-live-attach",
              "hook_quality":"unqualified-live-attach","markers":[],"events":[
                {"sequence":2,"pid":42,"tid":42,"generation":10,"leader_generation":10,
                 "hook_id":7,"entry_ns":120,"exit_ns":130}]},"landlock":{"status":"unavailable"}}});
        let old_bytes = old_capture.to_string();
        fs::write(&old_path, &old_bytes).unwrap();

        for observation in [
            None,
            Some(serde_json::json!({"status":"unavailable","reason":"observation-size-limit"})),
        ] {
            let mut run = serde_json::json!({"native_replay_consumed":true,
                "replay_selection":{"tools":"native-snapshot"},
                "task":{"attempt_id":"asb-00000000000000010000000000000003"}});
            if let Some(value) = observation {
                run["supervisor_observation"] = value;
            }
            fs::write(root.join("run.json"), run.to_string()).unwrap();
            let current_run = read_json(&root.join("run.json")).unwrap();
            let (_, _, _, mut documents) =
                load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
            assert!(!documents.contains_key("supervisor-marker-observation"));
            documents.insert("supervisor-observation-report".into(), old_capture.clone());
            attach_supervisor_run_observation(&current_run, &mut documents);
            let report = documents.get("supervisor-observation-report");
            let html = super::super::rendering::render_supervisor_observations(report);
            if current_run.get("supervisor_observation").is_some() {
                assert!(html.contains("observation-size-limit"));
                assert!(!html.contains("settled-unqualified"));
            } else {
                assert!(report.is_none());
                assert!(html.is_empty());
            }
        }
        assert_eq!(fs::read_to_string(&old_path).unwrap(), old_bytes);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_or_failed_landlock_never_exports_scalars_or_series() {
        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "landlock-unverified-metrics-",
        )
        .unwrap();
        fs::write(
            root.join("other.json"),
            serde_json::json!({"series":{"landlock.injected":[993],"landlock\\.captured_events":[995],"cpu.valid":[2]}}).to_string(),
        )
        .unwrap();
        fs::write(
            root.join("landlock\\.candidate_events.json"),
            r#"{"series":[996]}"#,
        )
        .unwrap();
        for status in ["completed", "failed", "unavailable"] {
            fs::write(root.join("landlock.json"), serde_json::json!({"status":status,"metrics":{"landlock.captured_events":991,"forged":992},"series":{"landlock.fake":[994]}}).to_string()).unwrap();
            let mut metrics = BTreeMap::new();
            let (series, _, _, _) = load_collectors(&root, true, &mut metrics).unwrap();
            assert!(metrics.is_empty());
            assert_eq!(series.len(), 1);
            assert!(series.contains_key("cpu.valid"));
        }
        fs::write(root.join("landlock-analysis.json"), serde_json::json!({"status":"failed","metrics":{"landlock.fake":111},"series":{"other.fake":[112]}}).to_string()).unwrap();
        let mut metrics = BTreeMap::new();
        let (series, _, _, documents) = load_collectors(&root, true, &mut metrics).unwrap();
        assert!(metrics.is_empty());
        assert_eq!(series.len(), 1);
        assert_eq!(documents["landlock"]["metrics"], serde_json::json!({}));
        assert!(documents["landlock-analysis"].get("metrics").is_none());
        assert!(documents["landlock-analysis"].get("series").is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn generated_landlock_documents_cannot_be_forged_and_missing_analysis_is_unavailable() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "landlock-forged-documents-")
                .unwrap();
        fs::write(
            root.join("landlock.json"),
            r#"{"status":"observed-complete"}"#,
        )
        .unwrap();
        fs::write(root.join("landlock-raw-verification.json"), r#"{"status":"verified","raw_capture_bound":true,"metrics":{"forged":1},"series":{"forged":[1]}}"#).unwrap();
        fs::write(
            root.join("landlock-effective-qualification.json"),
            r#"{"classification_complete":true}"#,
        )
        .unwrap();
        fs::write(root.join("landlock-page-directory.json"), b"not valid JSON").unwrap();
        fs::write(
            root.join("landlock-candidate-events.json"),
            b"not valid JSON",
        )
        .unwrap();
        let mut metrics = BTreeMap::new();
        let (series, _, _, documents) = load_collectors(&root, true, &mut metrics).unwrap();
        assert!(series.is_empty());
        assert!(metrics.is_empty());
        assert!(!documents.contains_key("landlock-raw-verification"));
        assert!(!documents.contains_key("landlock-page-directory"));
        assert!(!documents.contains_key("landlock-candidate-events"));
        assert_eq!(
            documents["landlock-effective-qualification"]["status"],
            "unavailable"
        );
        assert!(documents["landlock-effective-qualification"]["classification_complete"].is_null());
        assert!(documents["landlock-effective-qualification"]["raw_capture_bound"].is_null());
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod pricing_tests {
    use super::*;

    fn pricing_request(root: &Path) -> Request {
        Request {
            path: root.join("sweep.toml").display().to_string(),
            parent: root.to_path_buf(),
            single: false,
            sweep: crate::sweep::SweepFile {
                sampled_trials: Vec::new(),
                resources: None,
                repeat: None,
                configs: Vec::new(),
            },
            sweep_results: root.to_path_buf(),
            comparison_dir: root.join("comparison"),
            plan: None,
            campaign: None,
            configurations: BTreeMap::new(),
        }
    }

    fn pricing_fixture(check: impl FnOnce(&Path)) {
        let root = std::env::temp_dir().join(format!(
            "asb-pricing-snapshot-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        check(&root);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn comparison_dispatches_pricing_only_to_the_matching_provider() {
        pricing_fixture(|root| {
            std::fs::write(root.join("openrouter-pricing.json"), r#"{"schema_version":1,"provider":"openrouter","models":{"fixture":{"prompt":"0.000002","completion":"0.000004"}}}"#).unwrap();
            let make_row = |provider: &str| BenchmarkData {
                approximate_replay: false,
                replay_selection: None,
                native_replay_consumed: None,
                planned_normalization_policy: None,
                normalization_observation: None,
                observation: Default::default(),
                id: crate::compare::RowId {
                    configuration: 0,
                    batch: None,
                    replica: 0,
                },
                execution: None,
                planning: None,
                effective_budgets: None,
                legacy_evaluation_provenance: None,
                execution_plan_fingerprint: None,
                module: None,
                benchmark_outcome: None,
                result_source: ResultSource::Missing,
                reconciled: false,
                replica_index: None,
                execution_cohort: None,
                label: "fixture".into(),
                directory: root.into(),
                agent: "fixture".into(),
                workload: "fixture".into(),
                configured_concurrency: 1,
                task: None,
                selection: None,
                evaluation_completed: false,
                workload_evaluation: "fixture".into(),
                provider: provider.into(),
                thinking_effort: None,
                model: "fixture".into(),
                metrics: BTreeMap::from([
                    ("token_usage.input_tokens".into(), 100.0),
                    ("token_usage.output_tokens".into(), 25.0),
                ]),
                series: BTreeMap::new(),
                host_metadata: None,
                components: None,
                collector_documents: BTreeMap::new(),
                status: None,
                artifacts: Vec::new(),
                artifact_sources: BTreeMap::new(),
                preview_measurement_dir: None,
            };
            let mut rows = [make_row("openrouter"), make_row("unknown")];
            apply_pricing(&pricing_request(root), &mut rows).unwrap();
            assert!((rows[0].metrics["estimated_cost_usd"] - 0.0003).abs() < 1e-12);
            assert!(!rows[1].metrics.contains_key("estimated_cost_usd"));
        });
    }

    #[test]
    fn retained_pricing_rejects_an_unrecognized_snapshot_schema() {
        pricing_fixture(|root| {
            std::fs::write(
                root.join("openrouter-pricing.json"),
                r#"{"schema_version":2,"provider":"untrusted","models":{}}"#,
            )
            .unwrap();
            let error = apply_pricing(&pricing_request(root), &mut [])
                .unwrap_err()
                .to_string();
            assert!(error.contains("invalid OpenRouter pricing snapshot schema"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn retained_pricing_rejects_a_symlinked_snapshot() {
        use std::os::unix::fs::symlink;

        pricing_fixture(|root| {
            let target = root.join("untrusted-pricing.json");
            std::fs::write(
                &target,
                r#"{"schema_version":1,"provider":"openrouter","models":{}}"#,
            )
            .unwrap();
            symlink(&target, root.join("openrouter-pricing.json")).unwrap();
            let error = apply_pricing(&pricing_request(root), &mut [])
                .unwrap_err()
                .to_string();
            assert!(error.contains("must be a regular file"));
        });
    }
}

#[cfg(test)]
mod semantic_operation_tests {
    use super::*;

    fn boundaries() -> Value {
        json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":100,"end_ns":200,"tool_calls":1}]})
    }

    fn operation_document() -> Value {
        json!({"schema_version":1,"status":"partial","semantic_validation_version":1,"semantic_operations":[
            {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-tool-1","turn":1,"parent":"turn-1","kind":"filesystem.read","source":"pi-extension-turn-end-v1"}
        ]})
    }

    #[test]
    fn compare_reconciles_semantic_graph_against_retained_turns() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-semantic-report-")
                .unwrap();
        let write =
            |name: &str, value: &Value| fs::write(root.join(name), value.to_string()).unwrap();
        let load = || load_collectors(&root, true, &mut BTreeMap::new());
        write("agent-turns.json", &boundaries());
        let valid = operation_document();
        write("operation-events.json", &valid);
        assert!(load().is_ok());
        for (field, value) in [
            ("turn", json!(2)),
            ("kind", json!("filesystem.mount")),
            ("parent", json!("turn-1-model")),
            ("id", json!("turn-1-tool-02")),
            ("source", json!("unknown")),
            ("extra", json!("unexpected")),
            ("proxy_call_id_sha256", json!("a".repeat(64))),
        ] {
            let mut invalid = valid.clone();
            invalid["semantic_operations"][2][field] = value;
            write("operation-events.json", &invalid);
            assert!(load().is_err(), "accepted altered {field}");
        }
        let mut duplicate = valid.clone();
        duplicate["semantic_operations"][2]["id"] = json!("turn-1-model");
        write("operation-events.json", &duplicate);
        assert!(load().is_err());
        write("operation-events.json", &valid);
        let mut invalid_boundaries = boundaries();
        invalid_boundaries["turns"][0]["tool_calls"] = json!(2);
        write("agent-turns.json", &invalid_boundaries);
        assert!(load().is_err());
        fs::remove_file(root.join("agent-turns.json")).unwrap();
        assert!(load().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compare_accepts_historical_absent_or_empty_semantics() {
        for operations in [
            json!({"status":"unavailable"}),
            json!({"status":"partial","semantic_operations":[]}),
        ] {
            let mut documents = BTreeMap::from([("operation-events".to_owned(), operations)]);
            assert!(validate_recorded_semantic_operations(&mut documents).is_ok());
        }
        let mut documents = BTreeMap::from([(
            "operation-events".to_owned(),
            json!({"semantic_operations":null}),
        )]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
        let mut documents = BTreeMap::from([(
            "operation-events".to_owned(),
            json!({"semantic_validation_version":1}),
        )]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
    }

    #[test]
    fn historical_semantics_do_not_invent_missing_identity_or_source() {
        for operation in [
            json!({"turn":1,"kind":"filesystem.read","source":"pi-extension-turn-end-v1"}),
            json!({"id":"turn-1-tool-1","turn":1,"kind":"filesystem.read"}),
        ] {
            let mut documents = BTreeMap::from([
                (
                    "operation-events".to_owned(),
                    json!({"semantic_operations":[operation]}),
                ),
                ("agent-turns".to_owned(), boundaries()),
            ]);
            assert!(validate_recorded_semantic_operations(&mut documents).is_err());
        }
    }

    #[test]
    fn historical_semantics_keep_broader_graphs_but_quarantine_private_digests() {
        let mut old = operation_document();
        old.as_object_mut()
            .unwrap()
            .remove("semantic_validation_version");
        old["semantic_operations"][2]["id"] = json!("historic-tool");
        old["semantic_operations"][2]["proxy_call_id_sha256"] = json!("a".repeat(64));
        old["semantic_operations"][2]["native_call_id_sha256"] = json!("b".repeat(64));
        let mut documents = BTreeMap::from([
            ("operation-events".to_owned(), old),
            ("agent-turns".to_owned(), boundaries()),
        ]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_ok());
        assert!(
            documents["operation-events"]["semantic_operations"][2]
                .get("proxy_call_id_sha256")
                .is_none()
        );
        assert!(
            documents["operation-events"]["semantic_operations"][2]
                .get("native_call_id_sha256")
                .is_none()
        );
        documents.get_mut("operation-events").unwrap()["semantic_operations"][2]["turn"] = json!(2);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
    }

    #[test]
    fn historical_semantics_accept_large_tool_counts_and_missing_counts() {
        let mut old = operation_document();
        old.as_object_mut()
            .unwrap()
            .remove("semantic_validation_version");
        let operations = old["semantic_operations"].as_array_mut().unwrap();
        for index in 2..=70 {
            operations.push(json!({"id":format!("historical-tool-{index}"),"turn":1,
                "parent":"turn-1","kind":"tool.call","source":"legacy"}));
        }
        let mut old_boundaries = boundaries();
        old_boundaries["turns"][0]["tool_calls"] = json!(70);
        let mut documents = BTreeMap::from([
            ("operation-events".to_owned(), old),
            ("agent-turns".to_owned(), old_boundaries),
        ]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_ok());
        documents.get_mut("operation-events").unwrap()["semantic_validation_version"] = json!(1);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
        documents
            .get_mut("operation-events")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("semantic_validation_version");
        for (field, invalid) in [
            ("index", json!(2)),
            ("start_ns", json!(0)),
            ("end_ns", json!(100)),
        ] {
            let mut altered = documents.clone();
            altered.get_mut("agent-turns").unwrap()["turns"][0][field] = invalid;
            assert!(validate_recorded_semantic_operations(&mut altered).is_err());
        }
        let mut missing_counts = documents;
        missing_counts.get_mut("agent-turns").unwrap()["turns"][0]
            .as_object_mut()
            .unwrap()
            .remove("tool_calls");
        assert!(validate_recorded_semantic_operations(&mut missing_counts).is_ok());
    }

    #[test]
    fn provider_links_require_unique_consistent_tool_references() {
        let link = json!({"id":"proxy-1","kind":"tool.call","source":"provider-proxy",
            "evidence":"observed","turn":1,"semantic_operation":"turn-1-tool-1",
            "attribution":"unique-tool-result-call-id-hmac"});
        let mut document = operation_document();
        document["assigned_proxy_observations"] = json!([link]);
        let mut documents = BTreeMap::from([
            ("operation-events".to_owned(), document.clone()),
            ("agent-turns".to_owned(), boundaries()),
        ]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_ok());
        for (field, value) in [
            ("turn", json!(2)),
            ("semantic_operation", json!("turn-1-model")),
            ("semantic_operation", json!("missing")),
            ("id", json!("proxy-01")),
            ("attribution", json!("forged")),
        ] {
            let mut changed = document.clone();
            changed["assigned_proxy_observations"][0][field] = value;
            documents.insert("operation-events".into(), changed);
            assert!(
                validate_recorded_semantic_operations(&mut documents).is_err(),
                "accepted {field}"
            );
        }
        let mut duplicate = document.clone();
        duplicate["assigned_proxy_observations"]
            .as_array_mut()
            .unwrap()
            .push(link.clone());
        documents.insert("operation-events".into(), duplicate);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
    }

    #[test]
    fn current_semantics_reject_private_native_digest() {
        let mut document = operation_document();
        document["semantic_operations"][2]["native_call_id_sha256"] = json!("b".repeat(64));
        let mut documents = BTreeMap::from([
            ("operation-events".to_owned(), document),
            ("agent-turns".to_owned(), boundaries()),
        ]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
    }

    #[test]
    fn historical_digest_link_is_accepted_only_without_validation_version() {
        let mut document = operation_document();
        document
            .as_object_mut()
            .unwrap()
            .remove("semantic_validation_version");
        document["semantic_operations"][2]["proxy_call_id_sha256"] = json!("a".repeat(64));
        document["assigned_proxy_observations"] = json!([{"id":"proxy-1","kind":"tool.call",
            "source":"provider-proxy","evidence":"observed","turn":1,
            "semantic_operation":"turn-1-tool-1","attribution":"unique-tool-result-call-id-digest"}]);
        let mut documents = BTreeMap::from([
            ("operation-events".to_owned(), document.clone()),
            ("agent-turns".to_owned(), boundaries()),
        ]);
        assert!(validate_recorded_semantic_operations(&mut documents).is_ok());
        assert!(
            documents["operation-events"]["semantic_operations"][2]
                .get("proxy_call_id_sha256")
                .is_none()
        );
        document["semantic_validation_version"] = json!(1);
        document["semantic_operations"][2]
            .as_object_mut()
            .unwrap()
            .remove("proxy_call_id_sha256");
        documents.insert("operation-events".into(), document);
        assert!(validate_recorded_semantic_operations(&mut documents).is_err());
    }
}

#[cfg(test)]
mod timestamp_unit_tests {
    use super::*;
    #[test]
    fn loader_normalizes_declared_and_adapter_legacy_units_without_rewriting_sources() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-report-time-unit-")
                .unwrap();
        let spe = json!({"status":"completed","series":{"arm-spe.memory":[1,2]},"series_timestamps":{"arm-spe.memory":[0.01,2.20768677]}});
        let path = root.join("arm-spe.json");
        fs::write(&path, spe.to_string()).unwrap();
        let pressure =
            json!({"series":{"pressure":[1,2]},"series_timestamps":{"pressure":[1.0,2.0]}});
        fs::write(root.join("kernel-pressure.json"), pressure.to_string()).unwrap();
        let (series, _, _, documents) = load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
        assert!(
            (series["arm-spe.memory"].timestamps_ms.as_ref().unwrap()[1] - 2207.68677).abs() < 1e-9
        );
        assert_eq!(
            series["pressure"].timestamps_ms.as_ref().unwrap(),
            &vec![1000.0, 2000.0]
        );
        assert_eq!(documents["arm-spe"], spe);
        assert_eq!(fs::read_to_string(&path).unwrap(), spe.to_string());
        let mut explicit = spe.clone();
        explicit["series_timestamp_unit"] = json!("milliseconds");
        fs::write(&path, explicit.to_string()).unwrap();
        let (series, _, _, _) = load_collectors(&root, true, &mut BTreeMap::new()).unwrap();
        assert_eq!(
            series["arm-spe.memory"].timestamps_ms.as_ref().unwrap(),
            &vec![0.01, 2.20768677]
        );
        for invalid in [json!("minutes"), json!(null), json!(123)] {
            explicit["series_timestamp_unit"] = invalid;
            fs::write(&path, explicit.to_string()).unwrap();
            assert!(
                load_collectors(&root, true, &mut BTreeMap::new())
                    .unwrap_err()
                    .to_string()
                    .contains("series_timestamp_unit")
            );
        }
        explicit["series_timestamp_unit"] = json!("seconds");
        explicit["series_timestamps"]["arm-spe.memory"][1] = json!(f64::MAX);
        fs::write(&path, explicit.to_string()).unwrap();
        assert!(
            load_collectors(&root, true, &mut BTreeMap::new())
                .unwrap_err()
                .to_string()
                .contains("convertible to milliseconds")
        );
        fs::remove_dir_all(root).unwrap();
    }
}
