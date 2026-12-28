//! Bounded, path-free supervisor event spool. Temporal matches are not causality.
use super::{
    ProcessIdentity, SupervisorHookObservation, marker_descriptor,
    turn_attribution::SessionCounter,
    turns::{Boundaries, SessionTimeline},
};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;

/// Bound the adapter-selected startup prefix before allocating or decoding it.
const MAX_CAPTURE_PREFIX_BYTES: u64 = 4096;
const CAPTURE_MAGIC: &[u8; 8] = b"ASBGZ001";

/// Decode the private supervisor format without materializing its contents.
/// Existing collector parsers still impose their decoded-byte limits.
pub(crate) fn capture_reader<R: Read>(
    mut source: R,
    prefix_bytes: u64,
) -> Result<impl Read, String> {
    if prefix_bytes == 0 || prefix_bytes > MAX_CAPTURE_PREFIX_BYTES {
        return Err("invalid supervisor capture prefix length".into());
    }
    let mut prefix = vec![0; prefix_bytes as usize];
    source
        .read_exact(&mut prefix)
        .map_err(|error| format!("truncated supervisor capture prefix: {error}"))?;
    let mut magic = [0; 8];
    source
        .read_exact(&mut magic)
        .map_err(|error| format!("missing supervisor capture format: {error}"))?;
    if &magic != CAPTURE_MAGIC {
        return Err("invalid supervisor compressed capture format".into());
    }
    Ok(std::io::Cursor::new(prefix).chain(StrictGzip {
        decoder: flate2::bufread::GzDecoder::new(BufReader::new(source)),
        finished: false,
    }))
}

struct StrictGzip<R: BufRead> {
    decoder: flate2::bufread::GzDecoder<R>,
    finished: bool,
}

impl<R: BufRead> Read for StrictGzip<R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.finished || output.is_empty() {
            return Ok(0);
        }
        let count = self.decoder.read(output)?;
        if count == 0 {
            if !self.decoder.get_mut().fill_buf()?.is_empty() {
                return Err(std::io::Error::other(
                    "trailing supervisor compressed capture data",
                ));
            }
            self.finished = true;
        }
        Ok(count)
    }
}

/// Called once after the exact plain-text readiness prefix has been written.
pub(crate) fn write_capture_magic(output: &mut impl Write) -> std::io::Result<()> {
    output.write_all(CAPTURE_MAGIC)
}

#[cfg(test)]
pub(crate) fn compressed_fixture(bytes: &[u8], prefix_bytes: usize) -> Vec<u8> {
    assert!(bytes.len() >= prefix_bytes);
    let mut result = bytes[..prefix_bytes].to_vec();
    write_capture_magic(&mut result).unwrap();
    let mut encoder = flate2::write::GzEncoder::new(result, flate2::Compression::fast());
    encoder.write_all(&bytes[prefix_bytes..]).unwrap();
    encoder.finish().unwrap()
}

type Fingerprint = (u64, [u8; 32]);

struct CheckedReader<R> {
    inner: R,
    hash: Sha256,
    count: u64,
    limit: u64,
}

impl<R: Read> Read for CheckedReader<R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(output)?;
        self.count = self
            .count
            .checked_add(count as u64)
            .filter(|count| *count <= self.limit)
            .ok_or_else(|| std::io::Error::other("supervisor spool exceeds its bound"))?;
        self.hash.update(&output[..count]);
        Ok(count)
    }
}

impl<R> CheckedReader<R> {
    fn fingerprint(self) -> Fingerprint {
        (self.count, self.hash.finalize().into())
    }
}

fn checked_reader(
    file: &std::fs::File,
    limit: u64,
) -> Result<CheckedReader<BufReader<std::fs::File>>, String> {
    let reopened = std::fs::File::open(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(file)
    ))
    .map_err(|error| error.to_string())?;
    Ok(CheckedReader {
        inner: BufReader::new(reopened),
        hash: Sha256::new(),
        count: 0,
        limit,
    })
}

fn validate_passes(
    initial: u64,
    final_size: u64,
    first: Fingerprint,
    second: Fingerprint,
) -> Result<(), String> {
    if first != second || first.0 != initial || final_size != initial {
        return Err("supervisor spool changed between complete reads".into());
    }
    Ok(())
}

// memfd pages consume system memory. High-volume captures exceeding this
// per-replica budget remain explicitly unavailable, never silently truncated.
#[cfg(test)]
pub(crate) const MAX_BYTES: usize = 16 * 1024 * 1024;
/// A single anonymous disk spool is admitted per ASB process.
pub(crate) const MAX_DISK_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub(crate) const SPOOL_QUOTA_ENV: &str = "ASB_SUPERVISOR_SPOOL_MIB";
const MAX_SPOOL_MIB: u64 = 16 * 1024;
pub(crate) const MAX_SPOOL_BYTES: u64 = MAX_SPOOL_MIB * 1024 * 1024;
pub(crate) const APPARMOR_QUOTA_ENV: &str = "ASB_SUPERVISOR_APPARMOR_CAPTURE_MIB";
pub(crate) const LANDLOCK_QUOTA_ENV: &str = "ASB_SUPERVISOR_LANDLOCK_CAPTURE_MIB";
pub(crate) const APPARMOR_STORED_ENV: &str = "ASB_SUPERVISOR_APPARMOR_STORED_MIB";
pub(crate) const LANDLOCK_STORED_ENV: &str = "ASB_SUPERVISOR_LANDLOCK_STORED_MIB";
const DEFAULT_QUOTA_MIB: u64 = 1024;
const MAX_QUOTA_MIB: u64 = 4096;
const MAX_DECODED_QUOTA_MIB: u64 = 16 * 1024;
pub(crate) const MAX_DECODED_BYTES: u64 = MAX_DECODED_QUOTA_MIB * 1024 * 1024;

fn parse_quota(name: &str, value: Option<&str>, maximum: u64) -> Result<u64, String> {
    let mib = match value {
        None => DEFAULT_QUOTA_MIB,
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("{name} must be an integer from 1 to {maximum} MiB"))?,
    };
    if !(1..=maximum).contains(&mib) {
        return Err(format!("{name} must be an integer from 1 to {maximum} MiB"));
    }
    Ok(mib * 1024 * 1024)
}

fn parse_spool(value: Option<&str>) -> Result<usize, String> {
    let bytes = match value {
        None => MAX_DISK_BYTES as u64,
        Some(value) => parse_quota(SPOOL_QUOTA_ENV, Some(value), MAX_SPOOL_MIB)?,
    };
    usize::try_from(bytes)
        .map_err(|_| format!("{SPOOL_QUOTA_ENV} exceeds this platform's addressable size"))
}

pub(crate) fn spool_limit() -> Result<usize, String> {
    match std::env::var(SPOOL_QUOTA_ENV) {
        Ok(value) => parse_spool(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_spool(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{SPOOL_QUOTA_ENV} must be a UTF-8 integer in MiB"))
        }
    }
}

pub(crate) fn spool_estimate_mib() -> u64 {
    spool_limit().map_or(MAX_SPOOL_MIB, |bytes| (bytes as u64).div_ceil(1024 * 1024))
}

pub(crate) fn processing_budget_for(decoded_bytes: u64) -> std::time::Duration {
    let mib = decoded_bytes.div_ceil(1024 * 1024);
    std::time::Duration::from_secs(300u64.max(30u64.saturating_add(mib.div_ceil(8))).min(1800))
}

pub(crate) fn processing_budget() -> std::time::Duration {
    let decoded = [APPARMOR_QUOTA_ENV, LANDLOCK_QUOTA_ENV]
        .into_iter()
        .map(|name| capture_quota(name).unwrap_or(MAX_DECODED_BYTES))
        .fold(0u64, u64::saturating_add);
    processing_budget_for(decoded)
}

pub(crate) fn capture_quota(name: &str) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(value) => parse_quota(name, Some(&value), MAX_DECODED_QUOTA_MIB),
        Err(std::env::VarError::NotPresent) => parse_quota(name, None, MAX_DECODED_QUOTA_MIB),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} must be a UTF-8 integer in MiB"))
        }
    }
}

fn stored_quota_value(name: &str, value: Option<&str>, decoded: u64) -> Result<u64, String> {
    value.map_or(Ok(decoded), |value| {
        parse_quota(name, Some(value), MAX_QUOTA_MIB)
    })
}

pub(crate) fn stored_quota(name: &str, decoded: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(value) => stored_quota_value(name, Some(&value), decoded),
        Err(std::env::VarError::NotPresent) => stored_quota_value(name, None, decoded),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} must be a UTF-8 integer in MiB"))
        }
    }
}

pub(crate) fn collector_budget(decoded: u64, stored: u64) -> u64 {
    decoded.saturating_add(stored)
}

fn estimate_budgets_mib(budgets: [(u64, u64); 2]) -> u64 {
    budgets.into_iter().fold(0u64, |total, (decoded, stored)| {
        let bytes = collector_budget(decoded, stored);
        total.saturating_add(bytes.div_ceil(1024 * 1024))
    })
}

pub(crate) fn capture_estimate_mib() -> u64 {
    let budgets = [
        (APPARMOR_QUOTA_ENV, APPARMOR_STORED_ENV),
        (LANDLOCK_QUOTA_ENV, LANDLOCK_STORED_ENV),
    ]
    .map(|(name, stored_name)| {
        let decoded = capture_quota(name).unwrap_or(MAX_DECODED_BYTES);
        let stored = stored_quota(stored_name, decoded).unwrap_or(MAX_QUOTA_MIB * 1024 * 1024);
        (decoded, stored)
    });
    estimate_budgets_mib(budgets)
}

fn capture_space_check(
    apparmor: u64,
    landlock: u64,
    spool: u64,
    available: u64,
) -> Result<(), String> {
    let required = apparmor
        .saturating_add(landlock)
        .div_ceil(1024 * 1024)
        .saturating_add(spool.div_ceil(1024 * 1024));
    if available < required {
        return Err(format!(
            "supervisor capture needs {required} MiB for four raw streams and the disk spool, but only {available} MiB is available; lower the supervisor capture or stored quotas, or free space"
        ));
    }
    Ok(())
}

pub(crate) fn validate_capture_space(path: &std::path::Path, spool: u64) -> Result<(), String> {
    if spool == 0 || spool > MAX_SPOOL_BYTES {
        return Err("invalid supervisor spool bound".into());
    }
    let apparmor = capture_quota(APPARMOR_QUOTA_ENV)?;
    let landlock = capture_quota(LANDLOCK_QUOTA_ENV)?;
    let available = crate::disk_space::available_mib(path)
        .ok_or("cannot check free space for supervisor capture")?;
    let apparmor_stored = stored_quota(APPARMOR_STORED_ENV, apparmor)?;
    let landlock_stored = stored_quota(LANDLOCK_STORED_ENV, landlock)?;
    capture_space_check(
        collector_budget(apparmor, apparmor_stored),
        collector_budget(landlock, landlock_stored),
        spool,
        available,
    )
}
// Small captures keep a minimum budget; larger captures scale up to five minutes.
pub(crate) const SUMMARY_BUDGET: std::time::Duration = std::time::Duration::from_secs(34);

pub(crate) fn summary_budget(bytes: u64) -> std::time::Duration {
    let mib = bytes.div_ceil(1024 * 1024);
    std::time::Duration::from_secs(34u64.max(2u64.saturating_add(mib.div_ceil(4))).min(1800))
}

/// Bound aggregate retained stream storage within one ASB process. Contended
/// replicas skip optional capture rather than delaying benchmark execution.
static ACTIVE_STREAMS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// No stream is constructed unless the controller has reserved capacity.
#[allow(unsafe_code)] // The borrowed socket and poll/recv buffers remain live for both syscalls.
pub(crate) fn await_stream_admission(
    socket: std::os::fd::BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if crate::interruption::requested() {
            return Err("supervisor stream admission interrupted".into());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("supervisor stream admission timed out".into());
        }
        let millis = remaining
            .min(std::time::Duration::from_millis(50))
            .as_millis()
            .max(1) as i32;
        let result = unsafe { libc::poll(&mut poll, 1, millis) };
        if result > 0 {
            break;
        }
        if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err("supervisor stream admission unavailable".into());
        }
    }
    let mut byte = [0u8; 1];
    let count = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            byte.as_mut_ptr().cast(),
            1,
            libc::MSG_DONTWAIT,
        )
    };
    if count != 1 || byte[0] != b'S' {
        return Err("supervisor stream admission unavailable".into());
    }
    Ok(())
}

pub(crate) struct StreamPermit;

static ACTIVE_AGENT_SUMMARY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static ACTIVE_PROJECTION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct AgentSummaryPermit;

struct ProjectionPermit;

impl ProjectionPermit {
    fn try_acquire() -> Option<Self> {
        ACTIVE_PROJECTION
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ProjectionPermit {
    fn drop(&mut self) {
        ACTIVE_PROJECTION.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn project_bounded<T: Send + 'static>(
    deadline: std::time::Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    if crate::interruption::requested() || std::time::Instant::now() >= deadline {
        return Err("supervisor projection unavailable after deadline or interruption".into());
    }
    let permit = ProjectionPermit::try_acquire().ok_or("optional supervisor projection busy")?;
    wait_bounded(deadline, move || {
        let _permit = permit;
        work()
    })
}

/// Distinguish rejection before ownership transfer from a running worker.
pub(crate) fn project_bounded_owned<T: Send + 'static, O: Send + 'static>(
    deadline: std::time::Instant,
    owner: O,
    work: impl FnOnce(O) -> T + Send + 'static,
) -> Result<T, (String, Option<O>)> {
    if crate::interruption::requested() || std::time::Instant::now() >= deadline {
        return Err((
            "supervisor projection unavailable after deadline or interruption".into(),
            Some(owner),
        ));
    }
    let Some(permit) = ProjectionPermit::try_acquire() else {
        return Err(("optional supervisor projection busy".into(), Some(owner)));
    };
    // The slot remains recoverable if spawning the thread itself fails.
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some((owner, permit, work))));
    let worker_slot = slot.clone();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    if let Err(error) = std::thread::Builder::new()
        .name("asb-supervisor-projection".into())
        .spawn(move || {
            let (owner, _permit, work) = worker_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .expect("projection worker owns slot");
            let _ = sender.send(work(owner));
        })
    {
        let (owner, _, _) = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("failed spawn retains slot");
        return Err((error.to_string(), Some(owner)));
    }
    loop {
        if crate::interruption::requested() {
            return Err(("supervisor summary interrupted".into(), None));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(("supervisor summary deadline exceeded".into(), None));
        }
        match receiver.recv_timeout(remaining.min(std::time::Duration::from_millis(50))) {
            Ok(value) => return Ok(value),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(("supervisor summary worker exited".into(), None));
            }
        }
    }
}

impl AgentSummaryPermit {
    fn try_acquire() -> Option<Self> {
        ACTIVE_AGENT_SUMMARY
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| Self)
    }
}

impl Drop for AgentSummaryPermit {
    fn drop(&mut self) {
        ACTIVE_AGENT_SUMMARY.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn summarize_agent_bounded(
    job: crate::collectors::SessionTemporalJob,
    deadline: std::time::Instant,
) -> Result<serde_json::Value, String> {
    let permit = AgentSummaryPermit::try_acquire().ok_or("optional agent summary busy")?;
    wait_bounded(deadline, move || {
        let _permit = permit;
        job()
    })?
}

/// Allow large validated inputs more processing time while bounding stalled readers.
pub(crate) fn agent_summary_budget(bytes: u64) -> std::time::Duration {
    const MIB: u64 = 1024 * 1024;
    let seconds = 2u64.saturating_add(bytes.saturating_add(4 * MIB - 1) / (4 * MIB));
    std::time::Duration::from_secs(seconds.min(300))
}

impl StreamPermit {
    pub(crate) fn try_acquire() -> Option<Self> {
        ACTIVE_STREAMS
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| Self)
    }

    #[cfg(test)]
    pub(crate) fn acquire_for_test() -> Self {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(permit) = Self::try_acquire() {
                return permit;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "stream permit remained occupied"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

pub(crate) struct ReservedStream {
    pub(crate) file: std::fs::File,
    _permit: StreamPermit,
    integrity: StreamIntegrity,
}

#[derive(Clone, Copy)]
enum StreamIntegrity {
    #[cfg(test)]
    Sealed,
    Disk(u64),
}

/// A producer with an unconfirmed exit may still hold its spool. Keep the
/// process-wide reservation unavailable rather than admitting another spool.
pub(crate) fn retain_unconfirmed(permit: StreamPermit) {
    std::mem::forget(permit);
}

impl ReservedStream {
    #[cfg(test)]
    pub(crate) fn new(file: std::fs::File, permit: StreamPermit) -> Self {
        Self {
            file,
            _permit: permit,
            integrity: StreamIntegrity::Sealed,
        }
    }

    pub(crate) fn disk(file: std::fs::File, permit: StreamPermit, limit: u64) -> Self {
        Self {
            file,
            _permit: permit,
            integrity: StreamIntegrity::Disk(limit),
        }
    }

    pub(crate) fn summary_budget(&self) -> std::time::Duration {
        self.file
            .metadata()
            .ok()
            .map_or(SUMMARY_BUDGET, |metadata| summary_budget(metadata.len()))
    }

    /// The peer may retain its descriptor even after handing this one off.
    pub(crate) fn retain_unconfirmed(self) {
        let Self { file, _permit, .. } = self;
        drop(file);
        retain_unconfirmed(_permit);
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        ACTIVE_STREAMS.store(false, std::sync::atomic::Ordering::Release);
    }
}
const MAGIC: &[u8; 8] = b"ASBSUP06";
const CHILD_MAGIC: &[u8; 8] = b"ASBSUP05";
const LAUNCH_MAGIC: &[u8; 8] = b"ASBSUP04";
const LIFECYCLE_MAGIC: &[u8; 8] = b"ASBSUP03";
const PREVIOUS_MAGIC: &[u8; 8] = b"ASBSUP02";
const LEGACY_MAGIC: &[u8; 8] = b"ASBSUP01";
const EVENT_BYTES: usize = 51;

fn write(output: &mut dyn Write, bytes: &[u8]) -> Result<(), String> {
    output.write_all(bytes).map_err(|error| error.to_string())
}

pub(crate) fn header(output: &mut dyn Write, target: ProcessIdentity) -> Result<(), String> {
    write(output, MAGIC)?;
    write(output, &target.pid.to_le_bytes())?;
    write(output, &target.start_time_ticks.to_le_bytes())
}

pub(crate) fn event(
    output: &mut dyn Write,
    collector: u8,
    event: &SupervisorHookObservation,
) -> Result<(), String> {
    write(output, &[1, collector])?;
    write(output, &event.sequence.to_le_bytes())?;
    write(output, &event.pid.to_le_bytes())?;
    write(output, &event.tid.to_le_bytes())?;
    write(output, &event.generation.to_le_bytes())?;
    write(output, &event.leader_generation.to_le_bytes())?;
    write(output, &event.hook_id.to_le_bytes())?;
    write(output, &event.entry_ns.to_le_bytes())?;
    write(output, &event.exit_ns.to_le_bytes())
}

pub(crate) fn marker(
    output: &mut dyn Write,
    collector: u8,
    marker: &super::replay_marker::Marker,
) -> Result<(), String> {
    write(output, &[5, collector])?;
    for value in [
        marker.sequence,
        marker.attempt_hi,
        marker.attempt_lo,
        marker.ordinal,
        marker.operation,
        marker.phase,
        marker.generation,
        marker.leader_generation,
        marker.monotonic_ns,
    ] {
        write(output, &value.to_le_bytes())?;
    }
    write(output, &marker.pid.to_le_bytes())?;
    write(output, &marker.tid.to_le_bytes())
}

pub(crate) fn launch(
    output: &mut dyn Write,
    collector: u8,
    launch: &super::replay_marker::Launch,
) -> Result<(), String> {
    write(output, &[7, collector])?;
    for value in [
        launch.sequence,
        launch.attempt_hi,
        launch.attempt_lo,
        launch.ordinal,
        launch.operation,
        u64::from(launch.child_namespace_pid),
        launch.child_start_ticks,
        launch.parent_generation,
        launch.parent_leader_generation,
        launch.monotonic_ns,
    ] {
        write(output, &value.to_le_bytes())?;
    }
    write(output, &launch.pid.to_le_bytes())?;
    write(output, &launch.tid.to_le_bytes())
}

pub(crate) fn child_launch(
    output: &mut dyn Write,
    collector: u8,
    child: &super::replay_marker::ChildLaunch,
) -> Result<(), String> {
    write(output, &[8, collector])?;
    for value in [
        child.sequence,
        child.attempt_hi,
        child.attempt_lo,
        child.ordinal,
        child.operation,
        child.generation,
        child.leader_generation,
        child.monotonic_ns,
    ] {
        write(output, &value.to_le_bytes())?;
    }
    write(output, &child.pid.to_le_bytes())?;
    write(output, &child.tid.to_le_bytes())
}

pub(crate) fn launch_nonce(
    output: &mut dyn Write,
    collector: u8,
    value: &super::replay_marker::LaunchNonce,
) -> Result<(), String> {
    write(output, &[10, collector, u8::from(value.parent)])?;
    for word in [
        value.sequence,
        value.attempt_hi,
        value.attempt_lo,
        value.ordinal,
        value.operation,
        value.nonce,
        value.generation,
        value.leader_generation,
        value.monotonic_ns,
    ] {
        write(output, &word.to_le_bytes())?;
    }
    write(output, &value.pid.to_le_bytes())?;
    write(output, &value.tid.to_le_bytes())
}

pub(crate) fn lifecycle(
    output: &mut dyn Write,
    collector: u8,
    record: &super::SupervisorLifecycleObservation,
) -> Result<(), String> {
    write(output, &[6, collector, u8::from(record.fork)])?;
    write(output, &record.sequence.to_le_bytes())?;
    for value in [
        record.parent_pid,
        record.parent_tid,
        record.child_pid,
        record.child_tid,
    ] {
        write(output, &value.to_le_bytes())?;
    }
    for value in [
        record.parent_generation,
        record.parent_leader_generation,
        record.child_generation,
        record.child_leader_generation,
        record.timestamp_ns,
    ] {
        write(output, &value.to_le_bytes())?;
    }
    Ok(())
}

pub(crate) fn collector_end(
    output: &mut dyn Write,
    collector: u8,
    totals: &serde_json::Value,
) -> Result<(), String> {
    if let Some(hz) = totals["clock_ticks_per_second"]
        .as_u64()
        .filter(|hz| *hz != 0)
    {
        write(output, &[9, collector])?;
        write(output, &hz.to_le_bytes())?;
    }
    let count = totals["hook_totals"]["observed"]
        .as_u64()
        .ok_or("missing supervisor count")?;
    let loss = match totals["hook_quality"].as_str() {
        Some("unqualified-live-attach") => 0,
        Some("unavailable-recorded-loss") => 1,
        _ => return Err("invalid supervisor hook quality".into()),
    };
    let marker_quality = match totals["quality"].as_str() {
        Some("unqualified-live-attach") => 0,
        Some("unavailable-recorded-loss") => 1,
        Some("not-recorded") => 2,
        _ => return Err("invalid supervisor marker quality".into()),
    };
    write(output, &[2, collector, loss, marker_quality])?;
    write(output, &count.to_le_bytes())
}

pub(crate) fn end(output: &mut dyn Write) -> Result<(), String> {
    write(output, &[3])
}

/// A failed section can follow partial events; the receiver discards them.
pub(crate) fn collector_unavailable(output: &mut dyn Write, collector: u8) -> Result<(), String> {
    write(output, &[4, collector])
}

pub(crate) fn section(
    output: &mut marker_descriptor::SectionWriter<'_>,
    collector: u8,
    build: impl FnOnce(&mut marker_descriptor::SectionWriter<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let checkpoint = output.position();
    let capacity = output.capacity();
    output.set_limit(capacity)?;
    // Reserve half the available event payload for the second collector;
    // unused first-section space is available to the second section.
    let remaining = capacity.saturating_sub(checkpoint);
    let limit = if collector == 0 {
        checkpoint.saturating_add(remaining / 2)
    } else {
        capacity.saturating_sub(1)
    };
    let result = capacity
        .checked_sub(1)
        .map(|maximum| limit.min(maximum))
        .ok_or_else(|| "supervisor section budget exhausted".to_owned())
        .and_then(|limit| output.set_limit(limit))
        .and_then(|()| build(output));
    if result.is_err() {
        output.rollback(checkpoint)?;
        output.set_limit(capacity)?;
        collector_unavailable(output, collector)?;
    }
    output.set_limit(capacity)?;
    Ok(())
}

const MAX_MARKERS: usize = 8192;
const MAX_JOIN_GROUPS: usize = 16_384;

type JoinOperation = Option<(u64, u64, u64)>;
type JoinWindows = std::collections::BTreeMap<
    super::turn_attribution::Task,
    Vec<(super::turn_attribution::Interval, JoinOperation)>,
>;
type JoinIndex = std::collections::BTreeMap<
    super::turn_attribution::Task,
    super::turn_attribution::WindowIndex<JoinOperation>,
>;
type LaunchKey = (u64, u64, u64, u64);
type LaunchIndex<'a> = std::collections::BTreeMap<LaunchKey, &'a super::replay_marker::Launch>;
type NonceIndex<'a> = std::collections::BTreeMap<u64, Vec<&'a super::replay_marker::LaunchNonce>>;
type ExitIndex<'a> =
    std::collections::BTreeMap<(u32, u32, u64, u64), &'a super::SupervisorLifecycleObservation>;

#[derive(Default)]
struct MarkerJoin {
    validator: super::replay_marker::Validator,
    active: std::collections::BTreeMap<u64, super::replay_marker::Marker>,
    ordinals: std::collections::BTreeSet<u64>,
    windows: JoinWindows,
    seen: usize,
    launches: usize,
    launch_observations: Vec<super::replay_marker::Launch>,
    has_launch_format: bool,
    child_launches: usize,
    child_invalid: bool,
    child_seen: std::collections::BTreeSet<u64>,
    child_observations: Vec<super::replay_marker::ChildLaunch>,
    nonce_observations: Vec<super::replay_marker::LaunchNonce>,
    invalid: bool,
    lifecycle: Vec<super::SupervisorLifecycleObservation>,
    fork_index: std::collections::BTreeMap<
        (u32, u32, u64, u64),
        Option<super::SupervisorLifecycleObservation>,
    >,
    lifecycle_invalid: bool,
    has_lifecycle_format: bool,
    marker_order: std::collections::BTreeMap<
        super::turn_attribution::Task,
        Vec<(super::turn_attribution::Interval, u64, u64)>,
    >,
}

impl MarkerJoin {
    fn index_fork(&mut self, fork: &super::SupervisorLifecycleObservation) {
        if !fork.fork {
            return;
        }
        let key = (
            fork.child_pid,
            fork.child_tid,
            fork.child_generation,
            fork.child_leader_generation,
        );
        if !self.fork_index.contains_key(&key) && self.fork_index.len() >= MAX_JOIN_GROUPS {
            self.lifecycle_invalid = true;
            return;
        }
        self.fork_index
            .entry(key)
            .and_modify(|value| *value = None)
            .or_insert_with(|| Some(fork.clone()));
    }
    fn observe_child(&mut self, child: &super::replay_marker::ChildLaunch) {
        let key = (
            child.pid,
            child.tid,
            child.generation,
            child.leader_generation,
        );
        let matching_fork = self
            .fork_index
            .get(&key)
            .and_then(Option::as_ref)
            .is_some_and(|fork| {
                fork.sequence < child.sequence
                    && fork.timestamp_ns <= child.monotonic_ns
                    && self.active.get(&child.operation).is_some_and(|parent| {
                        parent.attempt_hi == child.attempt_hi
                            && parent.attempt_lo == child.attempt_lo
                            && parent.ordinal == child.ordinal
                            && parent.tid == fork.parent_tid
                            && parent.pid == fork.parent_pid
                            && parent.generation == fork.parent_generation
                            && (fork.parent_leader_generation == 0
                                || parent.leader_generation == fork.parent_leader_generation)
                            && parent.sequence < fork.sequence
                            && parent.monotonic_ns <= fork.timestamp_ns
                    })
            });
        if self.validator.observe_child_launch(child).is_err()
            || self.lifecycle_invalid
            || !matching_fork
            || self.active.len() != 1
            || !self.child_seen.insert(child.operation)
            || self.child_seen.len() > MAX_MARKERS
        {
            self.child_invalid = true;
        } else {
            self.child_launches += 1;
            self.child_observations.push(child.clone());
        }
    }
    fn observe(&mut self, marker: super::replay_marker::Marker, binding: &JoinBinding) {
        let Some(seen) = self.seen.checked_add(1) else {
            self.invalid = true;
            return;
        };
        self.seen = seen;
        if self.seen > MAX_MARKERS || self.invalid || self.validator.observe(&marker).is_err() {
            self.invalid = true;
            return;
        }
        if marker.phase == 1 {
            if !self.ordinals.insert(marker.ordinal) {
                self.invalid = true;
            } else {
                self.active.insert(marker.operation, marker);
            }
            return;
        }
        let Some(begin) = self.active.remove(&marker.operation) else {
            self.invalid = true;
            return;
        };
        if begin.monotonic_ns >= marker.monotonic_ns {
            self.invalid = true;
            return;
        }
        let task = super::turn_attribution::Task {
            tgid: marker.pid,
            tid: marker.tid,
            leader_start_boottime_ns: marker.leader_generation,
            task_start_boottime_ns: marker.generation,
        };
        let turn = (marker.phase == 2
            && binding.attempt == Some((marker.attempt_hi, marker.attempt_lo)))
        .then(|| binding.assignments.get(&marker.ordinal))
        .flatten()
        .and_then(|(turn, sequence)| {
            (*sequence == marker.operation).then_some((*turn, marker.ordinal, *sequence))
        });
        self.windows.entry(task).or_default().push((
            super::turn_attribution::Interval {
                start: begin.monotonic_ns,
                end: marker.monotonic_ns,
            },
            turn,
        ));
        self.marker_order.entry(task).or_default().push((
            super::turn_attribution::Interval {
                start: begin.monotonic_ns,
                end: marker.monotonic_ns,
            },
            begin.sequence,
            marker.sequence,
        ));
    }

    fn validator_for_task_sequence(
        &self,
        task: &super::turn_attribution::Task,
        sequence: u64,
    ) -> Option<super::turn_attribution::Interval> {
        let mut matches = self
            .marker_order
            .get(task)?
            .iter()
            .filter(|(_, start, end)| *start < sequence && sequence < *end);
        let first = matches.next()?.0;
        matches.next().is_none().then_some(first)
    }

    // Older AppArmor fork records omit the parent leader generation for a
    // worker thread. Recover it only from this capture's uniquely matching
    // marker identity, not from a PID-only or timestamp-only match.
    fn marker_task_for_fork(
        &self,
        fork: &super::SupervisorLifecycleObservation,
    ) -> Option<super::turn_attribution::Task> {
        use super::turn_attribution::Task;
        if fork.parent_generation == 0 {
            return None;
        }
        let parent = Task {
            tgid: fork.parent_pid,
            tid: fork.parent_tid,
            task_start_boottime_ns: fork.parent_generation,
            leader_start_boottime_ns: fork.parent_leader_generation,
        };
        if parent.leader_start_boottime_ns != 0 {
            return Some(parent);
        }
        let mut candidates = self.marker_order.keys().filter(|task| {
            task.tgid == parent.tgid
                && task.tid == parent.tid
                && task.task_start_boottime_ns == parent.task_start_boottime_ns
                && task.leader_start_boottime_ns != 0
        });
        let candidate = *candidates.next()?;
        candidates.next().is_none().then_some(candidate)
    }
}

fn decode_lifecycle(body: &[u8; 66]) -> Result<super::SupervisorLifecycleObservation, String> {
    let record = super::SupervisorLifecycleObservation {
        sequence: read_u64(&body[2..10]),
        fork: body[1] == 1,
        parent_pid: read_u32(&body[10..14]),
        parent_tid: read_u32(&body[14..18]),
        child_pid: read_u32(&body[18..22]),
        child_tid: read_u32(&body[22..26]),
        parent_generation: read_u64(&body[26..34]),
        parent_leader_generation: read_u64(&body[34..42]),
        child_generation: read_u64(&body[42..50]),
        child_leader_generation: read_u64(&body[50..58]),
        timestamp_ns: read_u64(&body[58..66]),
    };
    if body[1] > 1
        || record.sequence == 0
        || record.child_pid == 0
        || record.child_tid == 0
        || (!record.fork && record.child_generation == 0)
        || record.timestamp_ns == 0
        || (record.child_pid == record.child_tid
            && record.child_leader_generation != record.child_generation)
        || (record.fork
            && (record.parent_pid == 0
                || record.parent_tid == 0
                || record.parent_tid == record.child_tid
                || (record.parent_pid == record.parent_tid
                    && record.parent_leader_generation != record.parent_generation)))
        || (!record.fork
            && (record.parent_pid != 0
                || record.parent_tid != 0
                || record.parent_generation != 0
                || record.parent_leader_generation != 0
                || record.child_leader_generation == 0))
    {
        return Err("invalid supervisor lifecycle record".into());
    }
    Ok(record)
}

#[derive(Default)]
pub(crate) struct JoinBinding {
    attempt: Option<(u64, u64)>,
    assignments: std::collections::BTreeMap<u64, (u64, u64)>,
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("fixed field"))
}
fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("fixed field"))
}

impl JoinBinding {
    pub(crate) fn from_observation(
        value: Option<&serde_json::Value>,
        target: ProcessIdentity,
        replay_attempt: Option<&str>,
        identity: Option<&super::turns::NativeReplayIdentity>,
        operations: &[super::turns::SemanticOperation],
    ) -> Self {
        let attempt = value
            .filter(|value| {
                value["scope"] == "live-attach-unqualified"
                    && value["target"]["pid"] == target.pid
                    && value["target"]["start_time_ticks"] == target.start_time_ticks
                    && value["controller_attempt"].as_str() == replay_attempt
            })
            .and_then(|value| {
                (value["settlement_status"] == "settled-unqualified")
                    .then(|| value["controller_attempt"].as_str())
                    .flatten()
                    .and_then(super::supervisor_observation::parse_attempt)
            });
        let mut assignments = std::collections::BTreeMap::new();
        let mut sequences = std::collections::BTreeSet::new();
        if attempt.is_some()
            && let Some(identity) = identity.filter(|identity| identity.valid())
        {
            let matching = identity.operation_match_counts(operations);
            for (ordinal, id, turn, sequence) in identity.join_assignments() {
                let Some(sequence) = sequence else { continue };
                if matching.get(&(id, turn)) != Some(&1)
                    || !sequences.insert(sequence)
                    || assignments.len() >= MAX_MARKERS
                {
                    assignments.clear();
                    break;
                }
                assignments.insert(ordinal, (turn, sequence));
            }
        }
        Self {
            attempt,
            assignments,
        }
    }
}

#[derive(Default)]
struct JoinCounts {
    assigned: std::collections::BTreeMap<(u64, u16), u64>,
    operations: std::collections::BTreeMap<(u64, u64, u64, u16), u64>,
    unmatched: std::collections::BTreeMap<&'static str, u64>,
    observed: u64,
    invalid: bool,
}

/// Consume only an immutable descriptor and require complete ordered collector frames.
#[cfg(test)]
pub(crate) fn summarize(
    file: &std::fs::File,
    target: ProcessIdentity,
    boundaries: &Boundaries,
    sessions: &SessionTimeline,
    execution: &serde_json::Value,
) -> Result<[serde_json::Value; 2], String> {
    summarize_with_binding(
        file,
        target,
        boundaries,
        sessions,
        execution,
        &JoinBinding::default(),
        StreamIntegrity::Sealed,
    )
}

fn summarize_with_binding(
    file: &std::fs::File,
    target: ProcessIdentity,
    boundaries: &Boundaries,
    sessions: &SessionTimeline,
    execution: &serde_json::Value,
    binding: &JoinBinding,
    integrity: StreamIntegrity,
) -> Result<[serde_json::Value; 2], String> {
    let limit = match integrity {
        #[cfg(test)]
        StreamIntegrity::Sealed => {
            marker_descriptor::validate_sealed(file.as_fd(), MAX_BYTES as i64)
                .map_err(|error| error.to_string())?;
            MAX_BYTES as u64
        }
        StreamIntegrity::Disk(limit) => {
            let bound = i64::try_from(limit).map_err(|_| "invalid supervisor spool bound")?;
            marker_descriptor::validate_disk_stream(file.as_fd(), bound)
                .map_err(|error| error.to_string())?;
            limit
        }
    };
    let initial_size = file.metadata().map_err(|error| error.to_string())?.len();
    let clock = super::turns::supervisor_kernel_clock(boundaries, execution)
        .ok_or("supervisor/agent clock correspondence unavailable")?;
    let mut counters = [
        SessionCounter::new(boundaries, sessions)?,
        SessionCounter::new(boundaries, sessions)?,
    ];
    let mut reader = checked_reader(file, limit)?;
    let mut head = [0; 20];
    reader
        .read_exact(&mut head)
        .map_err(|_| "truncated supervisor stream")?;
    if (&head[..8] != MAGIC
        && &head[..8] != CHILD_MAGIC
        && &head[..8] != LAUNCH_MAGIC
        && &head[..8] != LIFECYCLE_MAGIC
        && &head[..8] != PREVIOUS_MAGIC
        && &head[..8] != LEGACY_MAGIC)
        || read_u32(&head[8..12]) != target.pid
        || read_u64(&head[12..20]) != target.start_time_ticks
    {
        return Err("supervisor stream target mismatch".into());
    }
    let mut current = 0usize;
    let legacy = &head[..8] == LEGACY_MAGIC;
    let mut seen = [0u64; 2];
    let mut previous = [0u64; 2];
    let mut losses = [false; 2];
    let mut unavailable = [false; 2];
    let mut marker_quality = [2u8; 2];
    let mut clock_ticks = [None; 2];
    let mut marker_joins = [MarkerJoin::default(), MarkerJoin::default()];
    let mut lifecycle_last = [
        std::collections::BTreeMap::<u32, (u64, u64, bool)>::new(),
        std::collections::BTreeMap::new(),
    ];
    for join in &mut marker_joins {
        join.has_lifecycle_format = &head[..8] == MAGIC
            || &head[..8] == CHILD_MAGIC
            || &head[..8] == LAUNCH_MAGIC
            || &head[..8] == LIFECYCLE_MAGIC;
    }
    loop {
        let mut tag = [0u8; 1];
        reader
            .read_exact(&mut tag)
            .map_err(|_| "truncated supervisor stream")?;
        match tag[0] {
            1 if current < 2 => {
                let mut body = [0u8; EVENT_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor event")?;
                if body[0] as usize != current {
                    return Err("supervisor collector order mismatch".into());
                }
                let event = SupervisorHookObservation {
                    sequence: read_u64(&body[1..9]),
                    pid: read_u32(&body[9..13]),
                    tid: read_u32(&body[13..17]),
                    generation: read_u64(&body[17..25]),
                    leader_generation: read_u64(&body[25..33]),
                    hook_id: u16::from_le_bytes(body[33..35].try_into().unwrap()),
                    entry_ns: read_u64(&body[35..43]),
                    exit_ns: read_u64(&body[43..51]),
                };
                if !event.valid()
                    || usize::from(event.hook_id) > super::MAX_SUPERVISOR_HOOK_KIND
                    || event.sequence <= previous[current]
                {
                    return Err("invalid supervisor event".into());
                }
                previous[current] = event.sequence;
                seen[current] = seen[current]
                    .checked_add(1)
                    .ok_or("supervisor event count overflow")?;
                counters[current].observe_hook(
                    clock.normalize(event.entry_ns),
                    clock.normalize(event.exit_ns),
                    Some(event.hook_id),
                );
            }
            5 if current < 2 && !legacy => {
                let mut body = [0u8; 81];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor marker")?;
                let marker = super::replay_marker::Marker {
                    sequence: read_u64(&body[1..9]),
                    attempt_hi: read_u64(&body[9..17]),
                    attempt_lo: read_u64(&body[17..25]),
                    ordinal: read_u64(&body[25..33]),
                    operation: read_u64(&body[33..41]),
                    phase: read_u64(&body[41..49]),
                    generation: read_u64(&body[49..57]),
                    leader_generation: read_u64(&body[57..65]),
                    monotonic_ns: read_u64(&body[65..73]),
                    pid: read_u32(&body[73..77]),
                    tid: read_u32(&body[77..81]),
                };
                if body[0] as usize != current
                    || marker.sequence <= previous[current]
                    || marker.pid != target.pid
                    || marker.tid == 0
                    || marker.generation == 0
                    || marker.leader_generation == 0
                    || marker.pid == marker.tid && marker.generation != marker.leader_generation
                    || marker.attempt_hi == 0 && marker.attempt_lo == 0
                    || marker.ordinal > 9_007_199_254_740_991
                    || marker.operation == 0
                    || marker.operation > 9_007_199_254_740_991
                    || !(1..=3).contains(&marker.phase)
                    || marker.monotonic_ns == 0
                {
                    return Err("invalid supervisor marker".into());
                }
                previous[current] = marker.sequence;
                if lifecycle_last[current].get(&marker.tid).is_some_and(
                    |(generation, _, exited)| *generation == marker.generation && *exited,
                ) {
                    marker_joins[current].lifecycle_invalid = true;
                }
                marker_joins[current].observe(marker, binding);
            }
            6 if current < 2
                && (&head[..8] == MAGIC
                    || &head[..8] == CHILD_MAGIC
                    || &head[..8] == LAUNCH_MAGIC
                    || &head[..8] == LIFECYCLE_MAGIC) =>
            {
                let mut body = [0u8; 66];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor lifecycle")?;
                let record = decode_lifecycle(&body)?;
                if body[0] as usize != current || record.sequence <= previous[current] {
                    return Err("invalid supervisor lifecycle order".into());
                }
                previous[current] = record.sequence;
                let join = &mut marker_joins[current];
                join.index_fork(&record);
                let last = &mut lifecycle_last[current];
                if record.fork && (record.parent_generation == 0 || record.child_generation == 0) {
                    join.lifecycle_invalid = true;
                }
                if join.active.values().any(|marker| {
                    marker.tid == record.child_tid
                        && marker.generation == record.child_generation
                        && !record.fork
                }) {
                    join.lifecycle_invalid = true;
                }
                if last
                    .get(&record.child_tid)
                    .is_some_and(|(generation, timestamp, exited)| {
                        (*generation == record.child_generation
                            && (record.fork || *exited || record.timestamp_ns < *timestamp))
                            || (*generation != record.child_generation
                                && (!*exited || record.timestamp_ns <= *timestamp))
                    })
                {
                    join.lifecycle_invalid = true;
                }
                if !last.contains_key(&record.child_tid) && last.len() == MAX_JOIN_GROUPS {
                    join.lifecycle_invalid = true;
                } else {
                    last.insert(
                        record.child_tid,
                        (record.child_generation, record.timestamp_ns, !record.fork),
                    );
                }
                if join.lifecycle.len() == MAX_JOIN_GROUPS {
                    join.lifecycle_invalid = true;
                } else if !join.lifecycle_invalid {
                    join.lifecycle.push(record);
                }
            }
            7 if current < 2
                && (&head[..8] == MAGIC
                    || &head[..8] == CHILD_MAGIC
                    || &head[..8] == LAUNCH_MAGIC) =>
            {
                let mut body = [0u8; 89];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor launch")?;
                let mut raw = [0u8; 96];
                raw[0..8].copy_from_slice(&0x4153_424cu64.to_le_bytes());
                raw[8..16].copy_from_slice(&1u64.to_le_bytes());
                raw[16..48].copy_from_slice(&body[9..41]);
                raw[48..88].copy_from_slice(&body[41..81]);
                raw[88..96].copy_from_slice(&body[81..89]);
                let launch =
                    super::replay_marker::decode_launch(&raw, read_u64(&body[1..9]), u64::MAX)?;
                if body[0] as usize != current
                    || launch.sequence <= previous[current]
                    || launch.pid != target.pid
                {
                    return Err("invalid supervisor launch order".into());
                }
                previous[current] = launch.sequence;
                let join = &mut marker_joins[current];
                join.has_launch_format = true;
                if join.launches == MAX_MARKERS || join.validator.observe_launch(&launch).is_err() {
                    join.invalid = true;
                } else {
                    join.launches += 1;
                    join.launch_observations.push(launch);
                }
            }
            8 if current < 2 && (&head[..8] == MAGIC || &head[..8] == CHILD_MAGIC) => {
                let mut body = [0u8; 73];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor child launch")?;
                let mut raw = [0u8; 80];
                raw[0..8].copy_from_slice(&0x4153_4243u64.to_le_bytes());
                raw[8..16].copy_from_slice(&1u64.to_le_bytes());
                raw[16..72].copy_from_slice(&body[9..65]);
                raw[72..80].copy_from_slice(&body[65..73]);
                let child = super::replay_marker::decode_child_launch(
                    &raw,
                    read_u64(&body[1..9]),
                    u64::MAX,
                )?;
                if body[0] as usize != current || child.sequence <= previous[current] {
                    return Err("invalid supervisor child launch order".into());
                }
                previous[current] = child.sequence;
                let join = &mut marker_joins[current];
                join.observe_child(&child);
            }
            9 if current < 2 && &head[..8] == MAGIC => {
                let mut body = [0u8; 9];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor clock rate")?;
                let hz = read_u64(&body[1..9]);
                if body[0] as usize != current
                    || hz == 0
                    || clock_ticks[current].replace(hz).is_some()
                {
                    return Err("invalid supervisor clock rate".into());
                }
            }
            10 if current < 2 && &head[..8] == MAGIC => {
                let mut body = [0u8; 82];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor nonce")?;
                if body[0] as usize != current || body[1] > 1 {
                    return Err("invalid supervisor nonce collector".into());
                }
                let mut raw = [0u8; 88];
                let tag: u64 = if body[1] == 1 {
                    0x4153_4250
                } else {
                    0x4153_424e
                };
                raw[..8].copy_from_slice(&tag.to_le_bytes());
                raw[8..16].copy_from_slice(&1u64.to_le_bytes());
                raw[16..88].copy_from_slice(&body[10..82]);
                let nonce = super::replay_marker::decode_launch_nonce(
                    &raw,
                    read_u64(&body[2..10]),
                    u64::MAX,
                )?;
                if nonce.sequence <= previous[current] {
                    return Err("invalid supervisor nonce order".into());
                }
                previous[current] = nonce.sequence;
                let join = &mut marker_joins[current];
                if join.nonce_observations.len() >= MAX_MARKERS {
                    join.child_invalid = true;
                } else {
                    join.nonce_observations.push(nonce);
                }
            }
            2 if current < 2 => {
                let mut body = [0u8; 11];
                reader
                    .read_exact(&mut body[..if legacy { 10 } else { 11 }])
                    .map_err(|_| "truncated supervisor collector end")?;
                if body[0] as usize != current
                    || body[1] > 1
                    || (!legacy && body[2] > 2)
                    || read_u64(&body[if legacy { 2 } else { 3 }..if legacy { 10 } else { 11 }])
                        != seen[current]
                {
                    return Err("supervisor collector count or quality mismatch".into());
                }
                losses[current] = body[1] != 0;
                marker_quality[current] = if legacy { 2 } else { body[2] };
                current += 1;
            }
            3 if current == 2 => {
                let mut trailing = [0u8; 1];
                if reader
                    .read(&mut trailing)
                    .map_err(|error| error.to_string())?
                    != 0
                {
                    return Err("trailing supervisor stream data".into());
                }
                break;
            }
            4 if current < 2 => {
                let mut collector = [0u8; 1];
                reader
                    .read_exact(&mut collector)
                    .map_err(|_| "truncated supervisor unavailable frame")?;
                if collector[0] as usize != current {
                    return Err("supervisor collector order mismatch".into());
                }
                unavailable[current] = true;
                current += 1;
            }
            _ => return Err("invalid supervisor stream order".into()),
        }
    }
    let first = reader.fingerprint();
    let (joined, second) = summarize_marker_join(
        file,
        target,
        (binding, &marker_joins, clock_ticks),
        marker_quality,
        losses,
        unavailable,
        limit,
    )?;
    validate_passes(
        initial_size,
        file.metadata().map_err(|error| error.to_string())?.len(),
        first,
        second,
    )?;
    Ok(std::array::from_fn(|index| {
        let name = ["apparmor", "landlock"][index];
        if unavailable[index] {
            return serde_json::json!({"schema_version":1,"collector":name,"status":"unavailable",
                "reason":"supervisor collector capture unavailable"});
        }
        let mut document = counters[index].document(name);
        document["scope"] = serde_json::json!(
            "live-attached supervisor hook intervals; temporal overlap is not causal ownership"
        );
        document["target"] = serde_json::json!(target);
        document["replay_apply_observation"] = joined[index].clone();
        document["capture_quality"] = serde_json::json!({"live_attach":true,"admission_precedes_execution":false,"reader_drained":false,"recorded_hook_loss":losses[index]});
        document["spool_consistency"] = serde_json::json!(match integrity {
            #[cfg(test)]
            StreamIntegrity::Sealed => "sealed",
            StreamIntegrity::Disk(_) => "unsealed-two-pass-digest-match",
        });
        document
    }))
}

fn summarize_marker_join(
    file: &std::fs::File,
    target: ProcessIdentity,
    context: (&JoinBinding, &[MarkerJoin; 2], [Option<u64>; 2]),
    quality: [u8; 2],
    hook_loss: [bool; 2],
    unavailable: [bool; 2],
    limit: u64,
) -> Result<([serde_json::Value; 2], Fingerprint), String> {
    use super::turn_attribution::{Association, Interval, Task, Unattributed, WindowIndex};
    use std::collections::BTreeMap;
    let (binding, joins, clock_ticks) = context;

    let indexes: [JoinIndex; 2] = std::array::from_fn(|i| {
        joins[i]
            .windows
            .iter()
            .map(|(task, windows)| (*task, WindowIndex::new(windows.clone())))
            .collect()
    });
    // A fork in a marker window is an observed temporal relationship, not an
    // operation-specific launch witness. Preserve it separately from assignments.
    let child_windows: [JoinWindows; 2] = std::array::from_fn(|i| {
        let mut children = BTreeMap::<Task, Vec<(Interval, JoinOperation)>>::new();
        if !joins[i].has_lifecycle_format
            || joins[i].lifecycle_invalid
            || quality[i] != 0
            || hook_loss[i]
            || joins[i].invalid
            || !joins[i].active.is_empty()
        {
            return children;
        }
        let mut forks = BTreeMap::<(u32, u64), usize>::new();
        let mut exits = BTreeMap::<(u32, u64), Vec<&super::SupervisorLifecycleObservation>>::new();
        for item in &joins[i].lifecycle {
            let key = (item.child_tid, item.child_generation);
            if item.fork {
                *forks.entry(key).or_default() += 1;
            } else {
                exits.entry(key).or_default().push(item);
            }
        }
        let mut last_exit_by_tid = BTreeMap::<u32, u64>::new();
        let mut ambiguous_tids = std::collections::BTreeSet::new();
        for item in &joins[i].lifecycle {
            if item.fork {
                if last_exit_by_tid
                    .get(&item.child_tid)
                    .is_some_and(|end| *end >= item.timestamp_ns)
                {
                    ambiguous_tids.insert(item.child_tid);
                }
            } else {
                last_exit_by_tid.insert(item.child_tid, item.timestamp_ns);
            }
        }
        for fork in joins[i].lifecycle.iter().filter(|item| item.fork) {
            if fork.child_leader_generation == 0 || ambiguous_tids.contains(&fork.child_tid) {
                continue;
            }
            let Some(parent) = joins[i].marker_task_for_fork(fork) else {
                continue;
            };
            let child = Task {
                tgid: fork.child_pid,
                tid: fork.child_tid,
                task_start_boottime_ns: fork.child_generation,
                leader_start_boottime_ns: fork.child_leader_generation,
            };
            if forks.get(&(fork.child_tid, fork.child_generation)) != Some(&1) {
                continue;
            }
            let Some(exits) = exits.get(&(fork.child_tid, fork.child_generation)) else {
                continue;
            };
            if exits.len() != 1
                || exits[0].child_pid != fork.child_pid
                || exits[0].child_leader_generation != fork.child_leader_generation
                || exits[0].sequence <= fork.sequence
                || exits[0].timestamp_ns <= fork.timestamp_ns
            {
                continue;
            }
            let Some(windows) = joins[i].windows.get(&parent) else {
                continue;
            };
            let Some(begin) = joins[i].validator_for_task_sequence(&parent, fork.sequence) else {
                continue;
            };
            let Some(Association::Associated(turn_at_fork)) =
                indexes[i].get(&parent).map(|index| {
                    index.classify(Interval {
                        start: fork.timestamp_ns,
                        end: fork.timestamp_ns,
                    })
                })
            else {
                continue;
            };
            for (window, turn) in windows {
                if *window == begin
                    && *turn == turn_at_fork
                    && window.start < fork.timestamp_ns
                    && fork.timestamp_ns < window.end
                {
                    children.entry(child).or_default().push((
                        Interval {
                            start: fork.timestamp_ns,
                            end: window.end.min(exits[0].timestamp_ns),
                        },
                        *turn,
                    ));
                }
            }
        }
        children
    });
    let child_indexes: [JoinIndex; 2] = std::array::from_fn(|i| {
        child_windows[i]
            .iter()
            .map(|(task, windows)| (*task, WindowIndex::new(windows.clone())))
            .collect()
    });
    // Keep the first launch/exit just as the original ordered scans did.
    // Nonces are indexed by identity and operation to avoid scanning the
    // entire marker stream for every observed child.
    let launch_indexes: [LaunchIndex<'_>; 2] = std::array::from_fn(|i| {
        let mut index = BTreeMap::new();
        for launch in &joins[i].launch_observations {
            index
                .entry((
                    launch.attempt_hi,
                    launch.attempt_lo,
                    launch.ordinal,
                    launch.operation,
                ))
                .or_insert(launch);
        }
        index
    });
    let nonce_indexes: [NonceIndex<'_>; 2] = std::array::from_fn(|i| {
        let mut index = NonceIndex::new();
        for nonce in &joins[i].nonce_observations {
            index.entry(nonce.nonce).or_default().push(nonce);
        }
        index
    });
    let parent_nonce_indexes: [std::collections::BTreeMap<
        LaunchKey,
        Vec<&super::replay_marker::LaunchNonce>,
    >; 2] = std::array::from_fn(|i| {
        let mut index = std::collections::BTreeMap::<LaunchKey, Vec<_>>::new();
        for nonce in joins[i]
            .nonce_observations
            .iter()
            .filter(|nonce| nonce.parent)
        {
            index
                .entry((
                    nonce.attempt_hi,
                    nonce.attempt_lo,
                    nonce.ordinal,
                    nonce.operation,
                ))
                .or_default()
                .push(nonce);
        }
        index
    });
    let exit_indexes: [ExitIndex<'_>; 2] = std::array::from_fn(|i| {
        let mut index = BTreeMap::new();
        for exit in joins[i].lifecycle.iter().filter(|item| !item.fork) {
            index
                .entry((
                    exit.child_pid,
                    exit.child_tid,
                    exit.child_generation,
                    exit.child_leader_generation,
                ))
                .or_insert(exit);
        }
        index
    });
    let qualified_children: [BTreeMap<Task, (u64, u64)>; 2] = std::array::from_fn(|i| {
        let join = &joins[i];
        let Some(hz) = clock_ticks[i] else {
            return Default::default();
        };
        let mut qualified = BTreeMap::new();
        if unavailable[i]
            || quality[i] != 0
            || hook_loss[i]
            || join.invalid
            || join.child_invalid
            || join.lifecycle_invalid
            || !join.has_lifecycle_format
            || !join.active.is_empty()
        {
            return qualified;
        }
        for child in &join.child_observations {
            let launch_key = (
                child.attempt_hi,
                child.attempt_lo,
                child.ordinal,
                child.operation,
            );
            let Some(receipt) = launch_indexes[i].get(&launch_key).copied() else {
                continue;
            };
            let key = (
                child.pid,
                child.tid,
                child.generation,
                child.leader_generation,
            );
            let Some(fork) = join.fork_index.get(&key).and_then(Option::as_ref) else {
                continue;
            };
            let mut candidates = parent_nonce_indexes[i]
                .get(&launch_key)
                .into_iter()
                .flatten()
                .copied()
                .filter(|nonce| {
                    nonce.pid == receipt.pid
                        && nonce.tid == receipt.tid
                        && nonce.generation == receipt.parent_generation
                        && nonce.leader_generation == receipt.parent_leader_generation
                        && receipt.sequence < nonce.sequence
                        && receipt.monotonic_ns <= nonce.monotonic_ns
                        && nonce.sequence < child.sequence
                        && nonce.monotonic_ns <= child.monotonic_ns
                });
            let Some(parent_nonce) = candidates.next() else {
                continue;
            };
            let Some(nonce_pair) = nonce_indexes[i].get(&parent_nonce.nonce) else {
                continue;
            };
            if candidates.next().is_some() || nonce_pair.len() != 2 {
                continue;
            }
            let mut matches = nonce_pair.iter().copied().filter(|nonce| {
                !nonce.parent
                    && nonce.nonce == parent_nonce.nonce
                    && nonce.attempt_hi == child.attempt_hi
                    && nonce.attempt_lo == child.attempt_lo
                    && nonce.ordinal == child.ordinal
                    && nonce.operation == child.operation
                    && nonce.pid == child.pid
                    && nonce.tid == child.tid
                    && nonce.generation == child.generation
                    && nonce.leader_generation == child.leader_generation
                    && child.sequence < nonce.sequence
                    && child.monotonic_ns <= nonce.monotonic_ns
            });
            let Some(child_nonce) = matches.next() else {
                continue;
            };
            if matches.next().is_some() {
                continue;
            }
            // Namespace PID cannot be compared directly to the host PID. The
            // checked pidfd handshake and ordered marker identify the child;
            // boot-time generation must also match its pinned proc start tick.
            if u128::from(child.generation) * u128::from(hz) / 1_000_000_000
                != u128::from(receipt.child_start_ticks)
                || receipt.sequence <= fork.sequence
                || receipt.sequence >= child.sequence
                || receipt.monotonic_ns < fork.timestamp_ns
                || receipt.monotonic_ns > child.monotonic_ns
                || receipt.pid != fork.parent_pid
                || receipt.tid != fork.parent_tid
                || receipt.parent_generation != fork.parent_generation
                || (fork.parent_leader_generation != 0
                    && receipt.parent_leader_generation != fork.parent_leader_generation)
                || binding.attempt != Some((child.attempt_hi, child.attempt_lo))
                || binding
                    .assignments
                    .get(&child.ordinal)
                    .is_none_or(|(_, operation)| *operation != child.operation)
            {
                continue;
            }
            qualified.insert(
                Task {
                    tgid: child.pid,
                    tid: child.tid,
                    task_start_boottime_ns: child.generation,
                    leader_start_boottime_ns: child.leader_generation,
                },
                (child_nonce.sequence, child_nonce.monotonic_ns),
            );
        }
        qualified
    });
    // The marker and fork share a collector-local task generation. The parent
    // receipt's namespace PID and start ticks cannot yet be joined to it.
    let correlated_children: [BTreeMap<Task, (Interval, u64, u64, u64)>; 2] =
        std::array::from_fn(|i| {
            let join = &joins[i];
            let mut children = BTreeMap::new();
            if unavailable[i]
                || quality[i] != 0
                || hook_loss[i]
                || join.invalid
                || join.child_invalid
                || join.lifecycle_invalid
                || !join.has_lifecycle_format
                || !join.active.is_empty()
            {
                return children;
            }
            for child in &join.child_observations {
                if binding.attempt != Some((child.attempt_hi, child.attempt_lo)) {
                    continue;
                }
                let Some(&(turn, operation)) = binding.assignments.get(&child.ordinal) else {
                    continue;
                };
                if operation != child.operation {
                    continue;
                }
                // The staging child can run before its parent receives the
                // handshake. A matching receipt is necessary for this
                // correlation but does not prove it names this same child.
                let Some(parent_receipt) = launch_indexes[i]
                    .get(&(
                        child.attempt_hi,
                        child.attempt_lo,
                        child.ordinal,
                        child.operation,
                    ))
                    .copied()
                else {
                    continue;
                };
                let Some(fork) = join
                    .fork_index
                    .get(&(
                        child.pid,
                        child.tid,
                        child.generation,
                        child.leader_generation,
                    ))
                    .and_then(Option::as_ref)
                else {
                    continue;
                };
                if parent_receipt.sequence <= fork.sequence
                    || parent_receipt.sequence >= child.sequence
                    || parent_receipt.monotonic_ns < fork.timestamp_ns
                    || parent_receipt.monotonic_ns > child.monotonic_ns
                    || parent_receipt.pid != fork.parent_pid
                    || parent_receipt.tid != fork.parent_tid
                    || parent_receipt.parent_generation != fork.parent_generation
                    || (fork.parent_leader_generation != 0
                        && parent_receipt.parent_leader_generation != fork.parent_leader_generation)
                {
                    continue;
                }
                let task = Task {
                    tgid: child.pid,
                    tid: child.tid,
                    task_start_boottime_ns: child.generation,
                    leader_start_boottime_ns: child.leader_generation,
                };
                if child.pid != child.tid || child.generation != child.leader_generation {
                    continue;
                }
                let Some(&[(_, Some((window_turn, window_ordinal, window_operation)))]) =
                    child_windows[i].get(&task).map(Vec::as_slice)
                else {
                    continue;
                };
                if (window_turn, window_ordinal, window_operation)
                    != (turn, child.ordinal, operation)
                {
                    continue;
                }
                let (window, _) = child_windows[i][&task][0];
                let Some(exit) = exit_indexes[i]
                    .get(&(
                        child.pid,
                        child.tid,
                        child.generation,
                        child.leader_generation,
                    ))
                    .copied()
                else {
                    continue;
                };
                if child.sequence >= exit.sequence || child.monotonic_ns >= window.end {
                    continue;
                }
                children.insert(
                    task,
                    (
                        Interval {
                            start: child.monotonic_ns,
                            end: window.end,
                        },
                        turn,
                        child.sequence,
                        exit.sequence,
                    ),
                );
            }
            children
        });
    // Descendants inherit the unverified correlation of the root task.
    let correlated_descendants: [BTreeMap<Task, (Interval, u64, u64, u64)>; 2] =
        std::array::from_fn(|i| {
            let join = &joins[i];
            let mut active = correlated_children[i].clone();
            let mut descendants = BTreeMap::new();
            let mut exits =
                BTreeMap::<(u32, u64), Vec<&super::SupervisorLifecycleObservation>>::new();
            for record in &join.lifecycle {
                if !record.fork {
                    exits
                        .entry((record.child_tid, record.child_generation))
                        .or_default()
                        .push(record);
                }
            }
            for fork in join.lifecycle.iter().filter(|record| record.fork) {
                if fork.parent_leader_generation == 0 || fork.child_leader_generation == 0 {
                    continue;
                }
                let parent = Task {
                    tgid: fork.parent_pid,
                    tid: fork.parent_tid,
                    task_start_boottime_ns: fork.parent_generation,
                    leader_start_boottime_ns: fork.parent_leader_generation,
                };
                let Some(&(parent_window, turn, parent_begin, parent_end)) = active.get(&parent)
                else {
                    continue;
                };
                if !(parent_begin < fork.sequence
                    && fork.sequence < parent_end
                    && parent_window.start < fork.timestamp_ns
                    && fork.timestamp_ns < parent_window.end)
                {
                    continue;
                }
                let child = Task {
                    tgid: fork.child_pid,
                    tid: fork.child_tid,
                    task_start_boottime_ns: fork.child_generation,
                    leader_start_boottime_ns: fork.child_leader_generation,
                };
                if active.contains_key(&child)
                    || join
                        .fork_index
                        .get(&(
                            child.tgid,
                            child.tid,
                            child.task_start_boottime_ns,
                            child.leader_start_boottime_ns,
                        ))
                        .and_then(Option::as_ref)
                        .is_none()
                {
                    continue;
                }
                let Some(&[exit]) = exits
                    .get(&(child.tid, child.task_start_boottime_ns))
                    .map(Vec::as_slice)
                else {
                    continue;
                };
                if exit.child_pid != child.tgid
                    || exit.child_leader_generation != child.leader_start_boottime_ns
                    || exit.sequence <= fork.sequence
                    || exit.timestamp_ns <= fork.timestamp_ns
                {
                    continue;
                }
                let end = parent_window.end.min(exit.timestamp_ns);
                if end <= fork.timestamp_ns {
                    continue;
                }
                let window = (
                    Interval {
                        start: fork.timestamp_ns,
                        end,
                    },
                    turn,
                    fork.sequence,
                    exit.sequence.min(parent_end),
                );
                active.insert(child, window);
                descendants.insert(child, window);
            }
            descendants
        });
    // A descendant can inherit the acknowledged root's identity only when
    // every observed fork follows its parent's already-qualified interval.
    let qualified_descendants: [BTreeMap<Task, (u64, u64)>; 2] = std::array::from_fn(|i| {
        let mut active = qualified_children[i].clone();
        let mut descendants = BTreeMap::new();
        for fork in joins[i].lifecycle.iter().filter(|record| record.fork) {
            let parent = Task {
                tgid: fork.parent_pid,
                tid: fork.parent_tid,
                task_start_boottime_ns: fork.parent_generation,
                leader_start_boottime_ns: fork.parent_leader_generation,
            };
            let Some(&(parent_sequence, parent_ns)) = active.get(&parent) else {
                continue;
            };
            let child = Task {
                tgid: fork.child_pid,
                tid: fork.child_tid,
                task_start_boottime_ns: fork.child_generation,
                leader_start_boottime_ns: fork.child_leader_generation,
            };
            if parent_sequence < fork.sequence
                && parent_ns < fork.timestamp_ns
                && correlated_descendants[i]
                    .get(&child)
                    .is_some_and(|(_, _, begin, _)| *begin == fork.sequence)
            {
                let start = (fork.sequence, fork.timestamp_ns);
                active.insert(child, start);
                descendants.insert(child, start);
            }
        }
        descendants
    });
    let lifecycle_ranges: [BTreeMap<(u32, u64), (u64, u64)>; 2] = std::array::from_fn(|i| {
        let mut ranges = BTreeMap::<(u32, u64), (u64, u64)>::new();
        for item in &joins[i].lifecycle {
            let range = ranges
                .entry((item.child_tid, item.child_generation))
                .or_default();
            if item.fork {
                range.0 = item.sequence;
            } else {
                range.1 = item.sequence;
            }
        }
        ranges
    });
    let mut child_counts: [BTreeMap<(u64, u16), u64>; 2] = std::array::from_fn(|_| BTreeMap::new());
    let mut correlated_counts: [BTreeMap<(u64, u16), u64>; 2] =
        std::array::from_fn(|_| BTreeMap::new());
    let mut qualified_counts: [BTreeMap<(u64, u16), u64>; 2] =
        std::array::from_fn(|_| BTreeMap::new());
    let mut descendant_counts: [BTreeMap<(u64, u16), u64>; 2] =
        std::array::from_fn(|_| BTreeMap::new());
    let mut qualified_descendant_counts: [BTreeMap<(u64, u16), u64>; 2] =
        std::array::from_fn(|_| BTreeMap::new());
    let mut counts = [JoinCounts::default(), JoinCounts::default()];
    let mut reader = checked_reader(file, limit)?;
    let mut header = [0; 20];
    reader
        .read_exact(&mut header)
        .map_err(|_| "truncated supervisor stream")?;
    if read_u32(&header[8..12]) != target.pid
        || read_u64(&header[12..20]) != target.start_time_ticks
    {
        return Err("supervisor stream target mismatch".into());
    }
    let legacy = &header[..8] == LEGACY_MAGIC;
    let mut current = 0usize;
    loop {
        let mut tag = [0u8; 1];
        reader
            .read_exact(&mut tag)
            .map_err(|_| "truncated supervisor stream")?;
        match tag[0] {
            1 if current < 2 => {
                let mut body = [0u8; EVENT_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor event")?;
                let count = &mut counts[current];
                count.observed = count
                    .observed
                    .checked_add(1)
                    .ok_or("supervisor join count overflow")?;
                let task = Task {
                    tgid: read_u32(&body[9..13]),
                    tid: read_u32(&body[13..17]),
                    task_start_boottime_ns: read_u64(&body[17..25]),
                    leader_start_boottime_ns: read_u64(&body[25..33]),
                };
                let interval = Interval {
                    start: read_u64(&body[35..43]),
                    end: read_u64(&body[43..51]),
                };
                let hook = u16::from_le_bytes(body[33..35].try_into().unwrap());
                let event_sequence = read_u64(&body[1..9]);
                if let Some((window, turn, begin, end)) = correlated_descendants[current].get(&task)
                    && *begin < event_sequence
                    && event_sequence < *end
                    && window.start < interval.start
                    && interval.end < window.end
                {
                    let counts = &mut descendant_counts[current];
                    if !counts.contains_key(&(*turn, hook)) && counts.len() == MAX_JOIN_GROUPS {
                        return Err("supervisor descendant group limit exceeded".into());
                    }
                    let count = counts.entry((*turn, hook)).or_insert(0);
                    *count = count
                        .checked_add(1)
                        .ok_or("supervisor descendant count overflow")?;
                    if qualified_descendants[current].get(&task).is_some_and(
                        |(sequence, timestamp)| {
                            *sequence < event_sequence && *timestamp < interval.start
                        },
                    ) {
                        let counts = &mut qualified_descendant_counts[current];
                        if !counts.contains_key(&(*turn, hook)) && counts.len() == MAX_JOIN_GROUPS {
                            return Err(
                                "supervisor qualified descendant group limit exceeded".into()
                            );
                        }
                        let count = counts.entry((*turn, hook)).or_insert(0);
                        *count = count
                            .checked_add(1)
                            .ok_or("supervisor qualified descendant count overflow")?;
                    }
                }
                if let Some((window, turn, begin, end)) = correlated_children[current].get(&task)
                    && *begin < event_sequence
                    && event_sequence < *end
                    && window.start < interval.start
                    && interval.end < window.end
                {
                    let counts = &mut correlated_counts[current];
                    if !counts.contains_key(&(*turn, hook)) && counts.len() == MAX_JOIN_GROUPS {
                        return Err("supervisor correlated child group limit exceeded".into());
                    }
                    let count = counts.entry((*turn, hook)).or_insert(0);
                    *count = count
                        .checked_add(1)
                        .ok_or("supervisor correlated child count overflow")?;
                    if qualified_children[current].get(&task).is_some_and(
                        |(sequence, timestamp)| {
                            *sequence < event_sequence && *timestamp < interval.start
                        },
                    ) {
                        let counts = &mut qualified_counts[current];
                        if !counts.contains_key(&(*turn, hook)) && counts.len() == MAX_JOIN_GROUPS {
                            return Err("supervisor qualified child group limit exceeded".into());
                        }
                        let count = counts.entry((*turn, hook)).or_insert(0);
                        *count = count
                            .checked_add(1)
                            .ok_or("supervisor qualified child count overflow")?;
                    }
                }
                if quality[current] == 0
                    && !hook_loss[current]
                    && !joins[current].lifecycle_invalid
                    && lifecycle_ranges[current]
                        .get(&(task.tid, task.task_start_boottime_ns))
                        .is_some_and(|(fork, exit)| {
                            *fork < event_sequence && event_sequence < *exit
                        })
                    && let Some(Association::Associated(Some((turn, _, _)))) = child_indexes
                        [current]
                        .get(&task)
                        .map(|index| index.classify(interval))
                {
                    let counts = &mut child_counts[current];
                    if counts.contains_key(&(turn, hook)) || counts.len() < MAX_JOIN_GROUPS {
                        let count = counts.entry((turn, hook)).or_insert(0);
                        *count = count
                            .checked_add(1)
                            .ok_or("supervisor child count overflow")?;
                    } else {
                        counts.clear();
                        return Err("supervisor child group limit exceeded".into());
                    }
                }
                let association = if quality[current] != 0
                    || joins[current].invalid
                    || !joins[current].active.is_empty()
                {
                    Err("marker-unavailable-or-loss")
                } else {
                    match indexes[current]
                        .get(&task)
                        .map(|index| index.classify(interval))
                    {
                        Some(Association::Associated(Some(operation))) => Ok(operation),
                        Some(Association::Associated(None)) => Err("unbound-or-failed-apply"),
                        Some(Association::Unattributed(Unattributed::Boundary)) => Err("boundary"),
                        Some(Association::Unattributed(Unattributed::OverlappingWindows)) => {
                            Err("overlapping-apply-windows")
                        }
                        _ => Err("outside-observed-apply"),
                    }
                };
                if count.invalid {
                    continue;
                }
                let item = match association {
                    Ok((turn, ordinal, sequence)) => {
                        if !count.assigned.contains_key(&(turn, hook))
                            && count.assigned.len() == MAX_JOIN_GROUPS
                        {
                            count.invalid = true;
                            continue;
                        }
                        let operation = (turn, ordinal, sequence, hook);
                        if !count.operations.contains_key(&operation)
                            && count.operations.len() == MAX_JOIN_GROUPS
                        {
                            count.invalid = true;
                            continue;
                        }
                        let item = count.operations.entry(operation).or_insert(0);
                        *item = item
                            .checked_add(1)
                            .ok_or("supervisor operation count overflow")?;
                        count.assigned.entry((turn, hook)).or_insert(0)
                    }
                    Err(reason) => count.unmatched.entry(reason).or_insert(0),
                };
                *item = item
                    .checked_add(1)
                    .ok_or("supervisor join count overflow")?;
            }
            5 if current < 2 && !legacy => {
                let mut body = [0u8; 81];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor marker")?;
            }
            6 if current < 2
                && (&header[..8] == MAGIC
                    || &header[..8] == CHILD_MAGIC
                    || &header[..8] == LAUNCH_MAGIC
                    || &header[..8] == LIFECYCLE_MAGIC) =>
            {
                let mut body = [0u8; 66];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor lifecycle")?;
            }
            7 if current < 2
                && (&header[..8] == MAGIC
                    || &header[..8] == CHILD_MAGIC
                    || &header[..8] == LAUNCH_MAGIC) =>
            {
                let mut body = [0u8; 89];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor launch")?;
            }
            8 if current < 2 && (&header[..8] == MAGIC || &header[..8] == CHILD_MAGIC) => {
                let mut body = [0u8; 73];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor child launch")?;
            }
            9 if current < 2 && &header[..8] == MAGIC => {
                let mut body = [0u8; 9];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor clock rate")?;
            }
            10 if current < 2 && &header[..8] == MAGIC => {
                let mut body = [0u8; 82];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor nonce")?;
            }
            2 if current < 2 => {
                let mut body = [0u8; 11];
                reader
                    .read_exact(&mut body[..if legacy { 10 } else { 11 }])
                    .map_err(|_| "truncated supervisor collector end")?;
                current += 1;
            }
            4 if current < 2 => {
                let mut body = [0u8; 1];
                reader
                    .read_exact(&mut body)
                    .map_err(|_| "truncated supervisor unavailable frame")?;
                current += 1;
            }
            3 if current == 2 => {
                let mut trailing = [0u8; 1];
                if reader
                    .read(&mut trailing)
                    .map_err(|error| error.to_string())?
                    != 0
                {
                    return Err("trailing supervisor stream data".into());
                }
                break;
            }
            _ => return Err("invalid supervisor stream order".into()),
        }
    }
    let fingerprint = reader.fingerprint();
    Ok((
        std::array::from_fn(|i| {
            if unavailable[i] || counts[i].invalid {
                return serde_json::json!({"status":"unavailable","reason":"collector unavailable or join group limit exceeded"});
            }
            let assigned: Vec<_> = counts[i]
            .assigned
            .iter()
            .map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count}))
            .collect();
            serde_json::json!({
                "status":"partial", "scope":"observed supervisor apply intervals; temporal association is not causality",
                "projection_overlap":"diagnostic child and descendant views can overlap each other and the primary assigned or unmatched counts; do not add them",
                "marker_quality":match quality[i] {0=>"unqualified-live-attach",1=>"recorded-loss",_=>"not-recorded"},
                "observed":counts[i].observed, "assigned":assigned, "unmatched":counts[i].unmatched,
                "operations":counts[i].operations.iter().map(|((turn, ordinal, sequence, hook), count)| serde_json::json!({"turn":turn,"ordinal":ordinal,"snapshot_sequence":sequence,"hook":hook,"count":count})).collect::<Vec<_>>(),
                "preexec_launch": {
                    "status": if correlated_children[i].is_empty() { "unavailable" } else { "partial" },
                    "identity_correlation":"unverified",
                    "scope":"observed child-origin marker and collector-local fork correlated to an apply; the parent receipt namespace PID and start ticks are not reconciled with that child generation. This does not establish launch identity, the original agent tool, successful exec, causality or complete coverage. Counts can overlap other projections and primary counts",
                    "assigned":correlated_counts[i].iter().map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count})).collect::<Vec<_>>(),
                },
                "acknowledged_replay_child": {
                "status": if qualified_counts[i].is_empty() { "unavailable" } else { "partial" },
                "scope":"collector-local child matched to a pidfd-backed acknowledged snapshot-apply launch by unique nonce, ordered fork and start tick. Replay apply observation only; not original agent-tool execution, successful exec, causal ownership or complete capture. Counts overlap other projections",
                    "assigned":qualified_counts[i].iter().map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count})).collect::<Vec<_>>(),
                },
                "replay_descendants": {
                    "status": if correlated_descendants[i].is_empty() { "unavailable" } else { "partial" },
                    "identity_correlation":"unverified",
                    "scope":"observed ordered descendants of a child correlated to an apply; root launch identity is unverified. Ancestry is not original tool execution or causal ownership. Counts can overlap other projections and primary counts",
                    "assigned":descendant_counts[i].iter().map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count})).collect::<Vec<_>>(),
                },
                "acknowledged_replay_descendants": {
                    "status": if qualified_descendant_counts[i].is_empty() { "unavailable" } else { "partial" },
                    "scope":"observed generation-matched descendant chain of an acknowledged snapshot-apply child after its nonce witness. Replay apply observations only; not original agent-tool execution, causal ownership or complete capture. Counts overlap other projections",
                    "assigned":qualified_descendant_counts[i].iter().map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count})).collect::<Vec<_>>(),
                },
                "direct_child_temporal": {
                    "status": if !joins[i].has_lifecycle_format || joins[i].lifecycle_invalid || quality[i] != 0 || hook_loss[i] || joins[i].invalid || !joins[i].active.is_empty() { "unavailable" } else { "partial" },
                    "scope":"direct observed child born during supervisor apply; temporal relationship is not an operation launch or causal ownership witness. Counts can overlap other projections and primary counts",
                    "assigned":child_counts[i].iter().map(|((turn, hook), count)| serde_json::json!({"turn":turn,"hook":hook,"count":count})).collect::<Vec<_>>(),
                },
            })
        }),
        fingerprint,
    ))
}

pub(crate) fn has_valid_turn_evidence(
    boundaries: Option<&Boundaries>,
    reported: Option<u64>,
    operations: &[super::turns::SemanticOperation],
) -> bool {
    boundaries.is_some_and(|boundaries| {
        boundaries.validate(reported).is_ok()
            && super::turns::validate_semantic_operations(operations, boundaries).is_ok()
    })
}

/// Bound the caller's wait for optional aggregation. A timed-out worker keeps
/// its stream reservation until it exits and cannot publish a late result.
pub(crate) fn summarize_bounded(
    stream: ReservedStream,
    target: ProcessIdentity,
    boundaries: Boundaries,
    sessions: SessionTimeline,
    execution: serde_json::Value,
    binding: JoinBinding,
    deadline: std::time::Instant,
) -> Result<[serde_json::Value; 2], String> {
    wait_bounded(deadline, move || {
        summarize_with_binding(
            &stream.file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &binding,
            stream.integrity,
        )
    })?
}

pub(crate) fn wait_bounded<T: Send + 'static>(
    deadline: std::time::Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("asb-supervisor-summary".into())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .map_err(|error| error.to_string())?;
    loop {
        if crate::interruption::requested() {
            return Err("supervisor summary interrupted".into());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("supervisor summary deadline exceeded".into());
        }
        match receiver.recv_timeout(remaining.min(std::time::Duration::from_millis(50))) {
            Ok(value) => return Ok(value),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("supervisor summary worker exited".into());
            }
        }
    }
}

/// Start cleanup even if the caller is interrupted; custody stays with the
/// worker until it returns, while the caller waits for at most the deadline.
pub(crate) fn cleanup_bounded<O: Send + 'static>(
    deadline: std::time::Instant,
    owner: O,
    work: impl FnOnce(O) + Send + 'static,
) -> Result<(), (String, Option<O>)> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some((owner, work))));
    let worker_slot = slot.clone();
    if let Err(error) = std::thread::Builder::new()
        .name("asb-supervisor-cleanup".into())
        .spawn(move || {
            let (owner, work) = worker_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .expect("cleanup worker owns slot");
            work(owner);
            let _ = sender.send(());
        })
    {
        let (owner, _) = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("failed spawn retains cleanup");
        return Err((error.to_string(), Some(owner)));
    }
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    receiver
        .recv_timeout(remaining)
        .map_err(|error| (error.to_string(), None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurements::turns::{self, Turn};

    #[test]
    fn indexed_nonce_candidates_preserve_order_and_duplicates() {
        use super::super::replay_marker::LaunchNonce;
        let make = |sequence, parent, nonce, operation| LaunchNonce {
            sequence,
            parent,
            attempt_hi: 1,
            attempt_lo: 2,
            ordinal: 3,
            operation,
            nonce,
            generation: 1,
            leader_generation: 1,
            monotonic_ns: sequence,
            pid: 42,
            tid: 42,
        };
        let mut join = MarkerJoin::default();
        for operation in 1..=4096 {
            join.nonce_observations
                .push(make(operation * 2, true, operation, operation));
            join.nonce_observations
                .push(make(operation * 2 + 1, false, operation, operation));
        }
        join.nonce_observations.push(make(9000, true, 12, 12));
        let mut by_nonce = NonceIndex::new();
        let mut by_parent = std::collections::BTreeMap::<LaunchKey, Vec<_>>::new();
        for nonce in &join.nonce_observations {
            by_nonce.entry(nonce.nonce).or_default().push(nonce);
            if nonce.parent {
                by_parent
                    .entry((
                        nonce.attempt_hi,
                        nonce.attempt_lo,
                        nonce.ordinal,
                        nonce.operation,
                    ))
                    .or_default()
                    .push(nonce);
            }
        }
        for operation in 1..=4096 {
            let key = (1, 2, 3, operation);
            let original: Vec<_> = join
                .nonce_observations
                .iter()
                .filter(|nonce| {
                    nonce.parent
                        && (
                            nonce.attempt_hi,
                            nonce.attempt_lo,
                            nonce.ordinal,
                            nonce.operation,
                        ) == key
                })
                .collect();
            assert_eq!(by_parent[&key], original);
            let original: Vec<_> = join
                .nonce_observations
                .iter()
                .filter(|nonce| nonce.nonce == operation)
                .collect();
            assert_eq!(by_nonce[&operation], original);
        }
        assert_eq!(by_nonce[&12].len(), 3);
        assert_eq!(by_parent[&(1, 2, 3, 12)].len(), 2);
    }

    #[test]
    fn child_launch_join_requires_exact_unique_parent_fork() {
        use super::super::replay_marker::{ChildLaunch, Marker};
        let parent = Marker {
            sequence: 1,
            attempt_hi: 1,
            attempt_lo: 2,
            ordinal: 3,
            operation: 4,
            phase: 1,
            generation: 100,
            leader_generation: 100,
            monotonic_ns: 10,
            pid: 42,
            tid: 42,
        };
        let fork = super::super::SupervisorLifecycleObservation {
            sequence: 2,
            fork: true,
            parent_pid: 42,
            parent_tid: 42,
            parent_generation: 100,
            parent_leader_generation: 100,
            child_pid: 99,
            child_tid: 99,
            child_generation: 200,
            child_leader_generation: 200,
            timestamp_ns: 11,
        };
        let child = ChildLaunch {
            sequence: 3,
            attempt_hi: 1,
            attempt_lo: 2,
            ordinal: 3,
            operation: 4,
            generation: 200,
            leader_generation: 200,
            monotonic_ns: 12,
            pid: 99,
            tid: 99,
        };
        let make = || {
            let mut join = MarkerJoin::default();
            join.observe(parent.clone(), &JoinBinding::default());
            join
        };
        let mut valid = make();
        valid.index_fork(&fork);
        valid.observe_child(&child);
        assert_eq!(valid.child_launches, 1);
        assert!(!valid.child_invalid);
        let mut missing = make();
        missing.observe_child(&child);
        assert!(missing.child_invalid);
        let mut duplicate = make();
        duplicate.index_fork(&fork);
        duplicate.index_fork(&fork);
        duplicate.observe_child(&child);
        assert!(duplicate.child_invalid);
        let mut wrong = make();
        let mut other = fork.clone();
        other.parent_generation += 1;
        wrong.index_fork(&other);
        wrong.observe_child(&child);
        assert!(wrong.child_invalid);
        let mut lost = make();
        lost.index_fork(&fork);
        lost.lifecycle_invalid = true;
        lost.observe_child(&child);
        assert!(lost.child_invalid);
        let mut overlap = make();
        let mut other_parent = parent.clone();
        other_parent.sequence = 2;
        other_parent.ordinal = 5;
        other_parent.operation = 6;
        overlap.observe(other_parent, &JoinBinding::default());
        let second_fork = super::super::SupervisorLifecycleObservation {
            sequence: 3,
            fork: true,
            parent_pid: 42,
            parent_tid: 42,
            parent_generation: 100,
            parent_leader_generation: 100,
            child_pid: 99,
            child_tid: 99,
            child_generation: 200,
            child_leader_generation: 200,
            timestamp_ns: 11,
        };
        overlap.index_fork(&second_fork);
        let mut ambiguous = child.clone();
        ambiguous.sequence = 4;
        overlap.observe_child(&ambiguous);
        // A fork in overlapping operations cannot establish which operation
        // caused the child merely from timestamps and actor identity.
        assert!(overlap.child_invalid);
    }

    #[test]
    fn supervisor_capture_quotas_are_bounded_and_independent() {
        assert_eq!(
            parse_quota(APPARMOR_QUOTA_ENV, None, MAX_DECODED_QUOTA_MIB).unwrap(),
            1024 * 1024 * 1024
        );
        assert_eq!(
            parse_quota(LANDLOCK_QUOTA_ENV, Some("2048"), MAX_DECODED_QUOTA_MIB).unwrap(),
            2048 * 1024 * 1024
        );
        assert_eq!(
            parse_quota(APPARMOR_QUOTA_ENV, Some("16384"), MAX_DECODED_QUOTA_MIB).unwrap(),
            MAX_DECODED_BYTES
        );
        for value in ["0", "16385", "-1", "bad", ""] {
            assert!(
                parse_quota(APPARMOR_QUOTA_ENV, Some(value), MAX_DECODED_QUOTA_MIB)
                    .unwrap_err()
                    .contains(APPARMOR_QUOTA_ENV)
            );
            assert!(
                parse_quota(LANDLOCK_QUOTA_ENV, Some(value), MAX_DECODED_QUOTA_MIB)
                    .unwrap_err()
                    .contains(LANDLOCK_QUOTA_ENV)
            );
        }
        let mib = 1024 * 1024;
        assert_eq!(
            stored_quota_value(APPARMOR_STORED_ENV, None, 7 * mib).unwrap(),
            7 * mib
        );
        assert_eq!(
            stored_quota_value(LANDLOCK_STORED_ENV, Some("2"), 7 * mib).unwrap(),
            2 * mib
        );
        for value in ["0", "4097", "bad"] {
            assert!(
                stored_quota_value(APPARMOR_STORED_ENV, Some(value), mib)
                    .unwrap_err()
                    .contains(APPARMOR_STORED_ENV)
            );
        }
        assert!(capture_space_check(4 * mib, 6 * mib, MAX_DISK_BYTES as u64, 2058).is_ok());
        assert_eq!(
            estimate_budgets_mib([(4 * mib, mib), (3 * mib, 2 * mib)]),
            10
        );
        assert!(
            capture_space_check(4 * mib, 6 * mib, MAX_DISK_BYTES as u64, 2057)
                .unwrap_err()
                .contains("2058 MiB")
        );
        assert_eq!(parse_spool(None).unwrap(), MAX_DISK_BYTES);
        match usize::try_from(8192 * mib) {
            Ok(expected) => assert_eq!(parse_spool(Some("8192")).unwrap(), expected),
            Err(_) => assert!(parse_spool(Some("8192")).is_err()),
        }
        for value in ["0", "16385", "bad"] {
            assert!(parse_spool(Some(value)).is_err());
        }
        assert!(capture_space_check(4 * mib, 6 * mib, 8 * mib, 18).is_ok());
        assert!(capture_space_check(4 * mib, 6 * mib, 8 * mib, 17).is_err());
        assert_eq!(
            processing_budget_for(0),
            std::time::Duration::from_secs(300)
        );
        assert_eq!(
            processing_budget_for(u64::MAX),
            std::time::Duration::from_secs(1800)
        );
        assert_eq!(summary_budget(0), std::time::Duration::from_secs(34));
        assert_eq!(
            summary_budget(u64::MAX),
            std::time::Duration::from_secs(1800)
        );
    }

    #[test]
    fn stalled_summary_is_bounded_and_late_result_is_not_published() {
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let result = wait_bounded(start + std::time::Duration::from_millis(50), move || {
            let _ = blocked.recv();
            "late summary"
        });
        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        release.send(()).unwrap();
    }

    #[test]
    fn stalled_projection_keeps_capture_custody_and_rejects_late_result() {
        if std::env::var_os("ASB_TEST_STALLED_PROJECTION").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::supervisor_stream::tests::stalled_projection_keeps_capture_custody_and_rejects_late_result"])
                .env("ASB_TEST_STALLED_PROJECTION", "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-projection-custody-")
                .unwrap();
        let lock = root.join("lock");
        let owner =
            std::sync::Arc::new(crate::output_lock::OutputLock::acquire(&lock, "busy").unwrap());
        let capture = crate::evidence::Capture::create(&root.join("capture")).unwrap();
        let copied = capture.duplicate_quiesced().unwrap();
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let worker_owner = owner.clone();
        let start = std::time::Instant::now();
        let result = project_bounded(start + std::time::Duration::from_millis(100), move || {
            let _capture = copied;
            let _owner = worker_owner;
            entered.send(()).unwrap();
            release_rx.recv().unwrap();
            "private late result"
        });
        assert!(result.is_err());
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        drop(owner);
        assert!(crate::output_lock::OutputLock::acquire(&lock, "busy").is_err());
        assert!(ProjectionPermit::try_acquire().is_none());
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Some(permit) = ProjectionPermit::try_acquire() {
                drop(permit);
                if let Ok(owner) = crate::output_lock::OutputLock::acquire(&lock, "busy") {
                    drop(owner);
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(capture);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stalled_agent_read_is_bounded_and_holds_its_reservation() {
        if std::env::var_os("ASB_TEST_STALLED_AGENT_SUMMARY").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::supervisor_stream::tests::stalled_agent_read_is_bounded_and_holds_its_reservation"])
                .env("ASB_TEST_STALLED_AGENT_SUMMARY", "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let result = summarize_agent_bounded(
            Box::new(move || {
                blocked.recv().unwrap();
                Ok(serde_json::json!({"status":"late"}))
            }),
            start + std::time::Duration::from_millis(50),
        );
        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(AgentSummaryPermit::try_acquire().is_none());
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while AgentSummaryPermit::try_acquire().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn agent_summary_budget_scales_and_is_capped() {
        assert_eq!(agent_summary_budget(0), std::time::Duration::from_secs(2));
        assert_eq!(
            agent_summary_budget(653_857_981),
            std::time::Duration::from_secs(158)
        );
        assert!(agent_summary_budget(1_020_000_000) >= std::time::Duration::from_secs(240));
        assert_eq!(
            agent_summary_budget(u64::MAX),
            std::time::Duration::from_secs(300)
        );
    }

    #[test]
    fn interrupted_summary_stops_waiting_and_keeps_worker_custody() {
        if std::env::var_os("ASB_TEST_INTERRUPTED_SUMMARY").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::supervisor_stream::tests::interrupted_summary_stops_waiting_and_keeps_worker_custody"])
                .env("ASB_TEST_INTERRUPTED_SUMMARY", "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let interrupted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        crate::interruption::request_from_for_test(interrupted);
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let result = summarize_agent_bounded(
            Box::new(move || {
                let _ = blocked.recv();
                Ok(serde_json::json!({"status":"late"}))
            }),
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        crate::interruption::clear_for_test();
        assert!(result.unwrap_err().contains("interrupted"));
        assert!(AgentSummaryPermit::try_acquire().is_none());
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while AgentSummaryPermit::try_acquire().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn fixture() -> (Boundaries, SessionTimeline, serde_json::Value) {
        let evidence = turns::current_monotonic_clock_evidence().unwrap();
        let boundaries = Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: turns::clock_domain().unwrap(),
            kernel_monotonic_offset_seconds: Some(evidence.offset_seconds),
            kernel_monotonic_offset_nanos: Some(evidence.offset_nanos),
            kernel_monotonic_boot_domain: Some(evidence.boot_domain.clone()),
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 2,
            total_turns: 2,
            turns: vec![
                Turn {
                    index: 1,
                    start_ns: 10,
                    end_ns: 20,
                    tool_calls: None,
                },
                Turn {
                    index: 2,
                    start_ns: 20,
                    end_ns: 30,
                    tool_calls: None,
                },
            ],
        };
        let sessions = SessionTimeline::pi_root(&boundaries);
        let execution = serde_json::json!({"schema_version":1,"status":"observed",
            "scope":"controller-post-resume-observation-v1","clock":"CLOCK_MONOTONIC",
            "root":null,"live_observations":0,"start_bound_ns":1,"end_bound_ns":40,
            "phase_clock_begin":evidence,"phase_clock_end":evidence});
        assert_eq!(evidence.offset_seconds, 0);
        assert_eq!(evidence.offset_nanos, 0);
        (boundaries, sessions, execution)
    }

    fn make_stream(extra: usize) -> std::fs::File {
        marker_descriptor::sealed_stream(MAX_BYTES, |output| {
            header(output, ProcessIdentity { pid: 42, start_time_ticks: 100 })?;
            for collector in 0..2u8 {
                for index in 0..extra {
                    event(output, collector, &SupervisorHookObservation {
                        sequence: index as u64 + 1, pid: 42, tid: 42, generation: 1,
                        leader_generation: 1, hook_id: 7, entry_ns: 11, exit_ns: 12,
                    })?;
                }
                collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":extra},
                    "quality":"unqualified-live-attach","hook_quality":if collector == 0 { "unqualified-live-attach" } else { "unavailable-recorded-loss" }}))?;
            }
            end(output)
        }).unwrap()
    }

    #[test]
    fn disk_spool_summarizes_more_than_memory_limit_and_reports_consistency() {
        use std::os::fd::AsFd;
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let count = 325_000usize;
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            32 * 1024 * 1024,
            std::time::Instant::now() + std::time::Duration::from_secs(60),
            |output| {
                header(output, target)?;
                for index in 0..count {
                    event(
                        output,
                        0,
                        &SupervisorHookObservation {
                            sequence: index as u64 + 1,
                            pid: 42,
                            tid: 42,
                            generation: 1,
                            leader_generation: 1,
                            hook_id: 7,
                            entry_ns: 11,
                            exit_ns: 12,
                        },
                    )?;
                }
                collector_end(
                    output,
                    0,
                    &serde_json::json!({"hook_totals":{"observed":count},
                    "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                )?;
                collector_unavailable(output, 1)?;
                end(output)
            },
        )
        .unwrap();
        assert!(file.metadata().unwrap().len() > MAX_BYTES as u64);
        marker_descriptor::validate_disk_stream(file.as_fd(), MAX_DISK_BYTES as i64).unwrap();
        assert!(marker_descriptor::validate_sealed(file.as_fd(), MAX_DISK_BYTES as i64).is_err());
        let (boundaries, sessions, execution) = fixture();
        let result = summarize_with_binding(
            &file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        assert_eq!(result[0]["observed"], count);
        assert_eq!(
            result[0]["spool_consistency"],
            "unsealed-two-pass-digest-match"
        );
        assert_eq!(result[1]["status"], "unavailable");
    }

    /// Opt-in throughput fixture with millions of ordered hooks in both
    /// collector sections. No kernel collector is started.
    #[test]
    #[ignore = "manual high-volume spool throughput measurement"]
    fn disk_spool_large_mixed_throughput() {
        let count = std::env::var("ASB_TEST_SUPERVISOR_EVENTS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(1_000_000);
        assert!((1..=15_000_000).contains(&count));
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let capacity = count.checked_mul(2 * 52).unwrap() + 1024 * 1024;
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let start = std::time::Instant::now();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            capacity,
            start + std::time::Duration::from_secs(300),
            |output| {
                header(output, target)?;
                for collector in 0..2 {
                    section(output, collector, |output| {
                        for index in 0..count {
                            event(
                                output,
                                collector,
                                &SupervisorHookObservation {
                                    sequence: index as u64 + 1,
                                    pid: 42,
                                    tid: 42,
                                    generation: 1,
                                    leader_generation: 1,
                                    hook_id: 7,
                                    entry_ns: 11,
                                    exit_ns: 12,
                                },
                            )?;
                        }
                        collector_end(
                            output,
                            collector,
                            &serde_json::json!({"hook_totals":{"observed":count},
                            "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                        )
                    })?;
                }
                end(output)
            },
        )
        .unwrap();
        let built = start.elapsed();
        let bytes = file.metadata().unwrap().len();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize_with_binding(
            &file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(result[0]["observed"], count);
        assert_eq!(result[1]["observed"], count);
        eprintln!(
            "events={} bytes={bytes} build_ms={} summary_ms={}",
            count * 2,
            built.as_millis(),
            (elapsed - built).as_millis()
        );
    }

    /// Exercise the actual Landlock adapter decoder and disk transport above
    /// its legacy 64 MiB limit, followed by both summary passes.
    #[test]
    #[ignore = "manual large raw Landlock handoff qualification"]
    fn large_raw_landlock_handoff_and_summary() {
        use std::io::{BufWriter, Write};

        fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
            let mut frame = vec![0u8; 32 + body.len()];
            frame[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
            frame[4..6].copy_from_slice(&7u16.to_le_bytes());
            frame[6..8].copy_from_slice(&kind.to_le_bytes());
            frame[8..12].copy_from_slice(&((32 + body.len()) as u32).to_le_bytes());
            frame[16..24].copy_from_slice(&sequence.to_le_bytes());
            frame[24..32].copy_from_slice(&100u64.to_le_bytes());
            frame[32..].copy_from_slice(body);
            frame
        }

        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let fixture_root = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&fixture_root).unwrap();
        let directory =
            crate::fixture_namespace::allocate(&fixture_root, "landlock-large-handoff-").unwrap();
        let capture = crate::evidence::Capture::create(&directory.join("landlock.raw")).unwrap();
        let count = std::env::var("ASB_TEST_RAW_LANDLOCK_EVENTS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(525_000);
        assert!((524_288..=8_000_000).contains(&count));
        {
            let mut output = BufWriter::with_capacity(256 * 1024, capture.writer().unwrap());
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[4..8].copy_from_slice(&1u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            output.write_all(&frame(1, 1, &identity)).unwrap();
            let mut sequence = 2;
            for hook in 1..=33u16 {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&hook.to_le_bytes());
                receipt[2] = 1;
                output.write_all(&frame(4, sequence, &receipt)).unwrap();
                sequence += 1;
            }
            let mut hook = [0u8; 96];
            hook[0..2].copy_from_slice(&7u16.to_le_bytes());
            hook[4..8].copy_from_slice(&42u32.to_le_bytes());
            hook[8..12].copy_from_slice(&42u32.to_le_bytes());
            hook[16..24].copy_from_slice(&123u64.to_le_bytes());
            hook[24..32].copy_from_slice(&11u64.to_le_bytes());
            hook[32..40].copy_from_slice(&12u64.to_le_bytes());
            hook[80..88].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            hook[88..96].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            let mut event = frame(2, sequence, &hook);
            for _ in 0..count {
                event[16..24].copy_from_slice(&sequence.to_le_bytes());
                output.write_all(&event).unwrap();
                sequence += 1;
            }
            let mut final_body = [0u8; 56];
            final_body[48] = 1;
            output.write_all(&frame(3, sequence, &final_body)).unwrap();
            output.flush().unwrap();
        }
        let raw_bytes = std::fs::metadata(directory.join("landlock.raw"))
            .unwrap()
            .len();
        assert!(raw_bytes > 64 * 1024 * 1024);
        crate::collectors::adapters::landlock::implementation::supervisor_hook_totals(
            BufReader::with_capacity(
                256 * 1024,
                std::fs::File::open(directory.join("landlock.raw")).unwrap(),
            ),
            target,
        )
        .expect("large raw Landlock capture must decode");
        let projection = super::super::SupervisorProjection {
            captures: [None, Some(capture)],
            _directory_owner: std::sync::Arc::new(
                crate::output_lock::OutputLock::acquire(&directory.join("owner.lock"), "busy")
                    .unwrap(),
            ),
        };
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(300);
        let (observation, projection) = projection.marker_bounded(target, deadline).unwrap();
        let marker_ms = started.elapsed().as_millis();
        assert_eq!(
            observation["collectors"]["landlock"]["status"], "observed",
            "Landlock marker observation: {observation}"
        );
        let spool = projection
            .disk_stream_bounded(target, directory.clone(), deadline)
            .unwrap();
        let spool_ms = started.elapsed().as_millis() - marker_ms;
        let spool_bytes = spool.metadata().unwrap().len();
        let (boundaries, sessions, execution) = fixture();
        let summary_started = std::time::Instant::now();
        let result = summarize_with_binding(
            &spool,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], count);
        assert_eq!(
            result[1]["spool_consistency"],
            "unsealed-two-pass-digest-match"
        );
        eprintln!(
            "raw_bytes={raw_bytes} events={count} spool_bytes={spool_bytes} marker_ms={marker_ms} spool_ms={spool_ms} summary_ms={}",
            summary_started.elapsed().as_millis()
        );
    }

    /// Validate captured collector bytes through the production disk handoff.
    #[test]
    #[ignore = "requires retained AppArmor and Landlock collector streams"]
    fn retained_collector_handoff_and_summary() {
        use std::io::Write;

        let input = std::path::PathBuf::from(
            std::env::var_os("ASB_TEST_SUPERVISOR_CAPTURE_DIR")
                .expect("set ASB_TEST_SUPERVISOR_CAPTURE_DIR"),
        );
        let target: serde_json::Value =
            serde_json::from_slice(&std::fs::read(input.join("measurement-target.json")).unwrap())
                .unwrap();
        let target = ProcessIdentity {
            pid: target["pid"].as_u64().unwrap().try_into().unwrap(),
            start_time_ticks: target["start_time_ticks"].as_u64().unwrap(),
        };
        let fixture_root = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&fixture_root).unwrap();
        let directory =
            crate::fixture_namespace::allocate(&fixture_root, "collector-handoff-").unwrap();
        let mut captures = [None, None];
        for (index, name) in ["apparmor", "landlock"].iter().enumerate() {
            let capture = crate::evidence::Capture::create(&directory.join(name)).unwrap();
            let mut reader = BufReader::with_capacity(
                256 * 1024,
                std::fs::File::open(input.join(format!("{name}.stdout"))).unwrap(),
            );
            let mut writer = capture.writer().unwrap();
            std::io::copy(&mut reader, &mut writer).unwrap();
            writer.flush().unwrap();
            captures[index] = Some(capture);
        }
        let projection = super::super::SupervisorProjection {
            captures,
            _directory_owner: std::sync::Arc::new(
                crate::output_lock::OutputLock::acquire(&directory.join("owner.lock"), "busy")
                    .unwrap(),
            ),
        };
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(300);
        let (observation, projection) = projection.marker_bounded(target, deadline).unwrap();
        let marker_ms = started.elapsed().as_millis();
        let spool = projection
            .disk_stream_bounded(target, directory, deadline)
            .unwrap();
        let spool_ms = started.elapsed().as_millis() - marker_ms;
        let spool_bytes = spool.metadata().unwrap().len();
        let (boundaries, sessions, execution) = fixture();
        let summary_started = std::time::Instant::now();
        let result = summarize_with_binding(
            &spool,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        eprintln!(
            "observation={observation} result={result:?} spool_bytes={spool_bytes} marker_ms={marker_ms} spool_ms={spool_ms} summary_ms={}",
            summary_started.elapsed().as_millis()
        );
        for item in &result {
            assert_ne!(item["status"], "unavailable", "{item}");
            assert!(item["observed"].as_u64().unwrap_or(0) > 0, "{item}");
            assert_eq!(item["spool_consistency"], "unsealed-two-pass-digest-match");
        }
    }

    #[test]
    fn disk_spool_rejects_bad_descriptor_and_exhausted_budget() {
        use std::os::fd::AsFd;
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        assert!(
            marker_descriptor::disk_section_stream_until(&directory, 3, deadline, |output| {
                output.write_all(b"four").map_err(|error| error.to_string())
            })
            .is_err()
        );
        assert!(
            marker_descriptor::disk_section_stream_until(
                &directory,
                8,
                std::time::Instant::now(),
                |output| { output.write_all(b"late").map_err(|error| error.to_string()) }
            )
            .is_err()
        );
        let writable_path = directory.join(format!("asb-spool-writable-{}", std::process::id()));
        let mut writable = std::fs::File::create(&writable_path).unwrap();
        writable.write_all(b"test").unwrap();
        assert!(
            marker_descriptor::validate_disk_stream(writable.as_fd(), MAX_DISK_BYTES as i64)
                .is_err()
        );
        let named = std::fs::File::open(&writable_path).unwrap();
        assert!(
            marker_descriptor::validate_disk_stream(named.as_fd(), MAX_DISK_BYTES as i64).is_err()
        );
        drop(named);
        drop(writable);
        std::fs::remove_file(writable_path).unwrap();
    }

    #[test]
    fn disk_spool_two_complete_passes_detect_changes() {
        use std::os::fd::AsRawFd;
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            100,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            |output| {
                output
                    .write_all(b"abcdefgh")
                    .map_err(|error| error.to_string())
            },
        )
        .unwrap();
        let mut first = checked_reader(&file, 100).unwrap();
        std::io::copy(&mut first, &mut std::io::sink()).unwrap();
        let first = first.fingerprint();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .unwrap();
        writer.write_all(b"AB").unwrap();
        drop(writer);
        let mut second = checked_reader(&file, 100).unwrap();
        std::io::copy(&mut second, &mut std::io::sink()).unwrap();
        assert!(validate_passes(8, 8, first, second.fingerprint()).is_err());
        assert!(validate_passes(8, 9, first, first).is_err());
        assert!(validate_passes(8, 8, first, first).is_ok());
    }

    #[test]
    fn disk_spool_rechecks_admitted_limit_after_growth() {
        use std::os::fd::{AsFd, AsRawFd};
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            8,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            |output| {
                output
                    .write_all(b"abcdefgh")
                    .map_err(|error| error.to_string())
            },
        )
        .unwrap();
        assert!(marker_descriptor::validate_disk_stream(file.as_fd(), 8).is_ok());
        assert!(marker_descriptor::validate_disk_stream(file.as_fd(), 7).is_err());
        std::io::copy(&mut checked_reader(&file, 8).unwrap(), &mut std::io::sink()).unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .append(true)
            .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .unwrap();
        writer.write_all(b"i").unwrap();
        assert!(
            std::io::copy(&mut checked_reader(&file, 8).unwrap(), &mut std::io::sink()).is_err()
        );
        assert!(marker_descriptor::validate_disk_stream(file.as_fd(), 8).is_err());
    }

    #[test]
    fn stalled_disk_summary_holds_admitted_reservation() {
        if std::env::var_os("ASB_TEST_STALLED_DISK_SUMMARY").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::supervisor_stream::tests::stalled_disk_summary_holds_admitted_reservation"])
                .env("ASB_TEST_STALLED_DISK_SUMMARY", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            8,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            |output| {
                output
                    .write_all(b"abcdefgh")
                    .map_err(|error| error.to_string())
            },
        )
        .unwrap();
        let reserved = ReservedStream::disk(file, StreamPermit::acquire_for_test(), 8);
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (entered, entered_rx) = std::sync::mpsc::channel::<()>();
        let result = wait_bounded(
            std::time::Instant::now() + std::time::Duration::from_millis(100),
            move || {
                let _reserved = reserved;
                entered.send(()).unwrap();
                blocked.recv().unwrap();
            },
        );
        assert!(result.is_err());
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        assert!(StreamPermit::try_acquire().is_none());
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while StreamPermit::try_acquire().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn disk_spool_rollback_after_buffer_flush_preserves_next_section() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let directory = std::env::current_dir().unwrap().join("target");
        std::fs::create_dir_all(&directory).unwrap();
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            2 * 1024 * 1024,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
            |output| {
                header(output, target)?;
                section(output, 0, |output| {
                    output
                        .write_all(&vec![1; 300 * 1024])
                        .map_err(|error| error.to_string())?;
                    Err("injected section failure".into())
                })?;
                section(output, 1, |output| {
                    collector_end(
                        output,
                        1,
                        &serde_json::json!({"hook_totals":{"observed":0},
                        "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize_with_binding(
            &file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], 0);
    }
    #[test]
    fn mixed_stream_correlates_only_matching_attempt_and_reports_marker_loss() {
        use super::super::replay_marker::Marker;
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let attempt = "asb-00000000000000010000000000000002";
        let observation = serde_json::json!({"scope":"live-attach-unqualified", "settlement_status":"settled-unqualified",
            "target":{"pid":42,"start_time_ticks":100}, "controller_attempt":attempt});
        let identity: turns::NativeReplayIdentity = serde_json::from_value(serde_json::json!({"schema_version":1,
            "agent":"pi","completed_exchanges":1,"overflow":false,"unassigned_count":0,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1,"broker_observed_snapshot_sequence":2}]})).unwrap();
        let operation: turns::SemanticOperation =
            serde_json::from_value(serde_json::json!({"id":"turn-1-tool-1",
            "turn":1,"parent":"turn-1","kind":"tool.call","source":"pi-extension-turn-end-v1"}))
            .unwrap();
        let operations: Vec<turns::SemanticOperation> = serde_json::from_value(serde_json::json!([
            {"id":"turn-1","turn":1,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
            {"id":"turn-1-model","turn":1,"parent":"turn-1","kind":"model.response","source":"pi-extension-turn-end-v1"},
            operation,
            {"id":"turn-2","turn":2,"kind":"agent.turn","source":"pi-extension-turn-end-v1"},
            {"id":"turn-2-model","turn":2,"parent":"turn-2","kind":"model.response","source":"pi-extension-turn-end-v1"}
        ])).unwrap();
        let (mut boundaries, _, execution) = fixture();
        boundaries.turns[0].tool_calls = Some(1);
        let sessions = SessionTimeline::pi_root(&boundaries);
        assert!(has_valid_turn_evidence(
            Some(&boundaries),
            Some(2),
            &operations
        ));
        let operation = operations[2].clone();
        let binding = JoinBinding::from_observation(
            Some(&observation),
            target,
            Some(attempt),
            Some(&identity),
            std::slice::from_ref(&operation),
        );
        let mismatched = JoinBinding::from_observation(
            Some(&observation),
            target,
            Some("asb-00000000000000010000000000000003"),
            Some(&identity),
            std::slice::from_ref(&operation),
        );
        let mut other_agent: turns::NativeReplayIdentity = serde_json::from_value(serde_json::json!({"schema_version":1,
            "agent":"opencode","completed_exchanges":1,"overflow":false,"unassigned_count":0,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1,"broker_observed_snapshot_sequence":2}]})).unwrap();
        let wrong_agent = JoinBinding::from_observation(
            Some(&observation),
            target,
            Some(attempt),
            Some(&other_agent),
            std::slice::from_ref(&operation),
        );
        assert!(wrong_agent.assignments.is_empty());
        other_agent = serde_json::from_value(serde_json::json!({"schema_version":1,
            "agent":"pi","completed_exchanges":1,"overflow":false,"unassigned_count":0,
            "assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1,"broker_observed_snapshot_sequence":2}]})).unwrap();
        let duplicate_operation = JoinBinding::from_observation(
            Some(&observation),
            target,
            Some(attempt),
            Some(&other_agent),
            &[operation.clone(), operation],
        );
        assert!(duplicate_operation.assignments.is_empty());
        for marker_loss in [false, true] {
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence:1, attempt_hi:1, attempt_lo:2, ordinal:0, operation:2, phase:1,
                        generation:1, leader_generation:1, monotonic_ns:10, pid:42, tid:42 };
                    marker(output, collector, &begin)?;
                    launch(output, collector, &super::super::replay_marker::Launch { sequence:2, attempt_hi:1, attempt_lo:2,
                        ordinal:0, operation:2, child_namespace_pid:9, child_start_ticks:50,
                        parent_generation:1, parent_leader_generation:1, monotonic_ns:11, pid:42, tid:42 })?;
                    event(output, collector, &SupervisorHookObservation { sequence:3, pid:42, tid:42,
                        generation:1, leader_generation:1, hook_id:7, entry_ns:11, exit_ns:12 })?;
                    marker(output, collector, &Marker { sequence:4, phase:2, monotonic_ns:15, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":if marker_loss {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":"unavailable-recorded-loss"}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            let joined = &result[0]["replay_apply_observation"];
            assert_eq!(joined["preexec_launch"]["status"], "unavailable");
            assert_eq!(result[0]["capture_quality"]["recorded_hook_loss"], true);
            if marker_loss {
                assert_eq!(joined["assigned"], serde_json::json!([]));
                assert_eq!(joined["unmatched"]["marker-unavailable-or-loss"], 1);
            } else {
                assert_eq!(
                    joined["assigned"],
                    serde_json::json!([{"turn":1,"hook":7,"count":1}])
                );
                assert_eq!(
                    joined["operations"],
                    serde_json::json!([
                        {"turn":1,"ordinal":0,"snapshot_sequence":2,"hook":7,"count":1}
                    ])
                );
                let result = summarize_with_binding(
                    &file,
                    target,
                    &boundaries,
                    &sessions,
                    &execution,
                    &mismatched,
                    StreamIntegrity::Sealed,
                )
                .unwrap();
                assert_eq!(
                    result[0]["replay_apply_observation"]["unmatched"]["unbound-or-failed-apply"],
                    1
                );
            }
        }
    }

    #[test]
    fn supervisor_direct_child_requires_matching_lifecycle_and_loss_free_capture() {
        use super::super::{SupervisorLifecycleObservation, replay_marker::Marker};
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        let binding = JoinBinding {
            attempt: Some((1, 2)),
            assignments: [(0, (1, 2))].into(),
        };
        for case in 0..7 {
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence:1, attempt_hi:1, attempt_lo:2, ordinal:0, operation:2, phase:1,
                        generation:1, leader_generation:1, monotonic_ns:10, pid:42, tid:42 };
                    marker(output, collector, &begin)?;
                    let fork = SupervisorLifecycleObservation { sequence:2, fork:true, parent_pid:42,
                        parent_tid:42, parent_generation:1, parent_leader_generation:1,
                        child_pid:43, child_tid:43, child_generation:2, child_leader_generation:2,
                        timestamp_ns:11 };
                    lifecycle(output, collector, &fork)?;
                    event(output, collector, &SupervisorHookObservation { sequence:3, pid:43, tid:43,
                        generation:if case == 1 {3} else {2}, leader_generation:if case == 1 {3} else {2},
                        hook_id:7, entry_ns:if case == 2 {11} else {12}, exit_ns:13 })?;
                    if case != 3 {
                        let exit = SupervisorLifecycleObservation { sequence:4, fork:false, parent_pid:0,
                            parent_tid:0, parent_generation:0, parent_leader_generation:0,
                            child_pid:43, child_tid:43, child_generation:2, child_leader_generation:2,
                            timestamp_ns:if case == 4 {12} else {14} };
                        lifecycle(output, collector, &exit)?;
                    }
                    marker(output, collector, &Marker { sequence:5, phase:2, monotonic_ns:15, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":if case == 6 {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":if case == 5 {"unavailable-recorded-loss"} else {"unqualified-live-attach"}}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in &result {
                let child = &collector["replay_apply_observation"]["direct_child_temporal"];
                assert_eq!(
                    child["assigned"],
                    if case == 0 {
                        serde_json::json!([{"turn":1,"hook":7,"count":1}])
                    } else {
                        serde_json::json!([])
                    },
                    "case {case}"
                );
                if case >= 5 {
                    assert_eq!(child["status"], "unavailable");
                }
            }
        }
    }

    #[test]
    fn acknowledged_replay_child_requires_exact_ordered_nonce_and_loss_free_capture() {
        use super::super::{
            SupervisorLifecycleObservation as Life,
            replay_marker::{ChildLaunch, Launch, LaunchNonce, Marker},
        };
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        for case in 0..17 {
            let binding = JoinBinding {
                attempt: Some((1, 2)),
                assignments: [(0, (1, 2))].into(),
            };
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence: 1, attempt_hi: 1, attempt_lo: 2, ordinal: 0,
                        operation: 2, phase: 1, generation: 1, leader_generation: 1,
                        monotonic_ns: 10, pid: 42, tid: 42 };
                    marker(output, collector, &begin)?;
                    lifecycle(output, collector, &Life { sequence: 20, fork: true,
                        parent_pid: if case == 12 { 44 } else { 42 }, parent_tid: if case == 12 { 44 } else { 42 }, parent_generation: 1, parent_leader_generation: 1,
                        child_pid: 43, child_tid: 43, child_generation: 500_000_000,
                        child_leader_generation: 500_000_000, timestamp_ns: 11 })?;
                    if case == 13 {
                        lifecycle(output, collector, &Life { sequence: 21, fork: true,
                            parent_pid: 42, parent_tid: 42, parent_generation: 1, parent_leader_generation: 1,
                            child_pid: 44, child_tid: 44, child_generation: 500_000_001,
                            child_leader_generation: 500_000_001, timestamp_ns: 11 })?;
                    }
                    launch(output, collector, &Launch { sequence: 30, attempt_hi: 1, attempt_lo: 2,
                        ordinal: 0, operation: 2, child_namespace_pid: 9,
                        child_start_ticks: if case == 3 { 51 } else { 50 }, parent_generation: 1,
                        parent_leader_generation: 1, monotonic_ns: 12, pid: 42, tid: 42 })?;
                    let parent_nonce = LaunchNonce { sequence: 40, parent: true, attempt_hi: 1,
                        attempt_lo: 2, ordinal: 0, operation: 2, nonce: 77, generation: 1,
                        leader_generation: 1, monotonic_ns: 13, pid: 42, tid: 42 };
                    if case != 1 { launch_nonce(output, collector, &parent_nonce)?; }
                    child_launch(output, collector, &ChildLaunch { sequence: 50, attempt_hi: 1,
                        attempt_lo: 2, ordinal: 0, operation: 2, generation: 500_000_000,
                        leader_generation: 500_000_000, monotonic_ns: 14, pid: 43, tid: 43 })?;
                    if case != 2 {
                        launch_nonce(output, collector, &LaunchNonce { sequence: 60, parent: false,
                            attempt_hi: if case == 6 { 9 } else { 1 }, attempt_lo: 2,
                            ordinal: if case == 16 { 1 } else { 0 }, operation: if case == 7 { 3 } else { 2 },
                            nonce: if case == 4 { 78 } else { 77 },
                            generation: if case == 8 { 500_000_001 } else { 500_000_000 },
                            leader_generation: if case == 8 { 500_000_001 } else { 500_000_000 },
                            monotonic_ns: if case == 9 { 13 } else { 15 }, pid: 43, tid: 43 })?;
                    }
                    if case == 5 { launch_nonce(output, collector, &LaunchNonce { sequence: 70, ..parent_nonce })?; }
                    event(output, collector, &SupervisorHookObservation { sequence: 80, pid: 43, tid: 43,
                        generation: 500_000_000, leader_generation: 500_000_000, hook_id: 7,
                        entry_ns: if case == 10 { 15 } else { 16 }, exit_ns: 17 })?;
                    lifecycle(output, collector, &Life { sequence: 90, fork: false, parent_pid: 0,
                        parent_tid: 0, parent_generation: 0, parent_leader_generation: 0,
                        child_pid: 43, child_tid: 43, child_generation: 500_000_000,
                        child_leader_generation: 500_000_000, timestamp_ns: 18 })?;
                    if case == 13 {
                        lifecycle(output, collector, &Life { sequence: 91, fork: false, parent_pid: 0,
                            parent_tid: 0, parent_generation: 0, parent_leader_generation: 0,
                            child_pid: 44, child_tid: 44, child_generation: 500_000_001,
                            child_leader_generation: 500_000_001, timestamp_ns: 18 })?;
                    }
                    marker(output, collector, &Marker { sequence: 100, phase: 2, monotonic_ns: 19, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"clock_ticks_per_second":if case == 14 {0} else {100},
                        "hook_totals":{"observed":1}, "quality":if case == 15 {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":if case == 11 {"unavailable-recorded-loss"} else {"unqualified-live-attach"}}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let observed = &collector["replay_apply_observation"]["acknowledged_replay_child"];
                assert_eq!(
                    observed["assigned"],
                    if case == 0 || case == 13 {
                        serde_json::json!([{"turn":1,"hook":7,"count":1}])
                    } else {
                        serde_json::json!([])
                    },
                    "case {case}"
                );
            }
        }
    }

    #[test]
    fn acknowledged_replay_descendants_require_witnessed_ordered_ancestry() {
        use super::super::{
            SupervisorLifecycleObservation as Life,
            replay_marker::{ChildLaunch, Launch, LaunchNonce, Marker},
        };
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        for case in 0..10 {
            let binding = JoinBinding {
                attempt: Some((1, 2)),
                assignments: [(0, (1, 2))].into(),
            };
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence: 1, attempt_hi: 1, attempt_lo: 2, ordinal: 0,
                        operation: 2, phase: 1, generation: 1, leader_generation: 1,
                        monotonic_ns: 10, pid: 42, tid: 42 };
                    let fork = |sequence, parent, child, parent_generation, child_generation, timestamp_ns| Life {
                        sequence, fork: true, parent_pid: parent, parent_tid: parent,
                        parent_generation, parent_leader_generation: parent_generation,
                        child_pid: child, child_tid: child, child_generation,
                        child_leader_generation: child_generation, timestamp_ns };
                    let exit = |sequence, child, generation, timestamp_ns| Life {
                        sequence, fork: false, parent_pid: 0, parent_tid: 0,
                        parent_generation: 0, parent_leader_generation: 0,
                        child_pid: child, child_tid: child, child_generation: generation,
                        child_leader_generation: generation, timestamp_ns };
                    marker(output, collector, &begin)?;
                    lifecycle(output, collector, &fork(2, 42, 43, 1, 500_000_000, 11))?;
                    launch(output, collector, &Launch { sequence: 3, attempt_hi: 1, attempt_lo: 2,
                        ordinal: 0, operation: 2, child_namespace_pid: 9, child_start_ticks: 50,
                        parent_generation: 1, parent_leader_generation: 1, monotonic_ns: 12, pid: 42, tid: 42 })?;
                    launch_nonce(output, collector, &LaunchNonce { sequence: 4, parent: true,
                        attempt_hi: 1, attempt_lo: 2, ordinal: 0, operation: 2, nonce: 77,
                        generation: 1, leader_generation: 1, monotonic_ns: 13, pid: 42, tid: 42 })?;
                    child_launch(output, collector, &ChildLaunch { sequence: 5, attempt_hi: 1, attempt_lo: 2,
                        ordinal: 0, operation: 2, generation: 500_000_000, leader_generation: 500_000_000,
                        monotonic_ns: 14, pid: 43, tid: 43 })?;
                    if case == 3 {
                        lifecycle(output, collector, &fork(6, 43, 44, 500_000_000, 3, 15))?;
                    }
                    if case != 1 {
                        launch_nonce(output, collector, &LaunchNonce { sequence: 7, parent: false,
                            attempt_hi: 1, attempt_lo: 2, ordinal: 0, operation: 2,
                            nonce: if case == 2 { 78 } else { 77 }, generation: 500_000_000,
                            leader_generation: 500_000_000, monotonic_ns: 16, pid: 43, tid: 43 })?;
                    }
                    if case != 3 {
                        lifecycle(output, collector, &fork(8, 43, 44,
                            if case == 4 { 500_000_001 } else { 500_000_000 }, 3, 17))?;
                    }
                    lifecycle(output, collector, &fork(9, 44, 45, 3, 4, 18))?;
                    event(output, collector, &SupervisorHookObservation { sequence: 10, pid: 45, tid: 45,
                        generation: if case == 5 { 5 } else { 4 }, leader_generation: if case == 5 { 5 } else { 4 },
                        hook_id: 7, entry_ns: 19, exit_ns: 20 })?;
                    if case != 6 { lifecycle(output, collector, &exit(11, 45, 4, 21))?; }
                    lifecycle(output, collector, &exit(12, 44, 3, 22))?;
                    lifecycle(output, collector, &exit(13, 43, 500_000_000, 23))?;
                    marker(output, collector, &Marker { sequence: 14, phase: 2, monotonic_ns: 24, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"clock_ticks_per_second":100,
                        "hook_totals":{"observed":1},
                        "quality":if case == 7 {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":if case == 8 {"unavailable-recorded-loss"} else {"unqualified-live-attach"}}))?;
                }
                end(output)
            }).unwrap();
            let selected_binding = if case == 9 {
                JoinBinding {
                    attempt: Some((1, 3)),
                    ..binding
                }
            } else {
                binding
            };
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &selected_binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let join = &collector["replay_apply_observation"];
                let observed = &join["acknowledged_replay_descendants"];
                assert_eq!(
                    observed["assigned"],
                    if case == 0 {
                        serde_json::json!([{"turn":1,"hook":7,"count":1}])
                    } else {
                        serde_json::json!([])
                    },
                    "case {case}"
                );
                assert_eq!(
                    observed["status"],
                    if case == 0 { "partial" } else { "unavailable" }
                );
                assert!(
                    observed["scope"]
                        .as_str()
                        .unwrap()
                        .contains("not original agent-tool")
                );
            }
        }
    }

    #[test]
    fn replay_child_marker_is_bound_to_fork_turn_and_loss_free_collector() {
        use super::super::{
            SupervisorLifecycleObservation,
            replay_marker::{ChildLaunch, Marker},
        };
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        for case in 0..9 {
            let binding = JoinBinding {
                attempt: Some(if case == 4 { (1, 3) } else { (1, 2) }),
                assignments: [(0, (1, 2))].into(),
            };
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence: 1, attempt_hi: 1, attempt_lo: 2, ordinal: 0,
                        operation: 2, phase: 1, generation: 1, leader_generation: 1,
                        monotonic_ns: 10, pid: 42, tid: 42 };
                    marker(output, collector, &begin)?;
                    lifecycle(output, collector, &SupervisorLifecycleObservation {
                        sequence: 2, fork: true, parent_pid: 42, parent_tid: 42,
                        parent_generation: 1, parent_leader_generation: 1, child_pid: 43,
                        child_tid: 43, child_generation: 2, child_leader_generation: 2, timestamp_ns: 11,
                    })?;
                    if case != 7 {
                        launch(output, collector, &super::super::replay_marker::Launch {
                            sequence: 3, attempt_hi: 1, attempt_lo: 2, ordinal: 0, operation: 2,
                            child_namespace_pid: if case == 8 { 999 } else { 9 },
                            child_start_ticks: if case == 8 { 999 } else { 50 },
                            parent_generation: 1, parent_leader_generation: 1,
                            monotonic_ns: 12, pid: 42, tid: 42,
                        })?;
                    }
                    if case != 1 {
                        child_launch(output, collector, &ChildLaunch {
                            sequence: 4, attempt_hi: 1, attempt_lo: 2, ordinal: 0, operation: 2,
                            generation: if case == 2 { 3 } else { 2 },
                            leader_generation: if case == 2 { 3 } else { 2 },
                            monotonic_ns: 13, pid: 43, tid: 43,
                        })?;
                    }
                    event(output, collector, &SupervisorHookObservation {
                        sequence: 5, pid: 43, tid: 43, generation: 2, leader_generation: 2,
                        hook_id: 7, entry_ns: if case == 3 { 13 } else { 14 }, exit_ns: 15,
                    })?;
                    lifecycle(output, collector, &SupervisorLifecycleObservation {
                        sequence: 6, fork: false, parent_pid: 0, parent_tid: 0, parent_generation: 0,
                        parent_leader_generation: 0, child_pid: 43, child_tid: 43,
                        child_generation: 2, child_leader_generation: 2, timestamp_ns: 16,
                    })?;
                    marker(output, collector, &Marker { sequence: 7, phase: 2, monotonic_ns: 17, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":if case == 5 {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":if case == 6 {"unavailable-recorded-loss"} else {"unqualified-live-attach"}}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let observed = &collector["replay_apply_observation"]["preexec_launch"];
                assert_eq!(
                    observed["assigned"],
                    if case == 0 || case == 8 {
                        serde_json::json!([{"turn":1,"hook":7,"count":1}])
                    } else {
                        serde_json::json!([])
                    },
                    "case {case}"
                );
                assert!(
                    observed["scope"]
                        .as_str()
                        .unwrap()
                        .contains("original agent tool")
                );
                assert_eq!(observed["identity_correlation"], "unverified");
                assert!(
                    observed["scope"]
                        .as_str()
                        .unwrap()
                        .contains("not reconciled")
                );
                assert!(
                    collector["replay_apply_observation"]["projection_overlap"]
                        .as_str()
                        .unwrap()
                        .contains("do not add")
                );
                if case == 0 || case == 8 {
                    let join = &collector["replay_apply_observation"];
                    assert_eq!(
                        join["direct_child_temporal"]["assigned"],
                        observed["assigned"]
                    );
                    assert_eq!(join["unmatched"]["outside-observed-apply"], 1);
                }
            }
        }
    }

    #[test]
    fn replay_descendants_require_complete_ordered_generation_chain() {
        use super::super::{
            SupervisorLifecycleObservation as Life,
            replay_marker::{ChildLaunch, Launch, Marker},
        };
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        for case in 0..9 {
            let binding = JoinBinding {
                attempt: (case != 7).then_some((1, 2)),
                assignments: [(0, (1, 2))].into(),
            };
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence: 1, attempt_hi: 1, attempt_lo: 2, ordinal: 0,
                        operation: 2, phase: 1, generation: 1, leader_generation: 1,
                        monotonic_ns: 10, pid: 42, tid: 42 };
                    marker(output, collector, &begin)?;
                    let fork = |sequence, parent, child, parent_generation, child_generation, timestamp_ns| Life {
                        sequence, fork: true, parent_pid: parent, parent_tid: parent,
                        parent_generation, parent_leader_generation: parent_generation,
                        child_pid: child, child_tid: child, child_generation,
                        child_leader_generation: child_generation, timestamp_ns };
                    let exit = |sequence, child, generation, timestamp_ns| Life {
                        sequence, fork: false, parent_pid: 0, parent_tid: 0, parent_generation: 0,
                        parent_leader_generation: 0, child_pid: child, child_tid: child,
                        child_generation: generation, child_leader_generation: generation, timestamp_ns };
                    lifecycle(output, collector, &fork(2, 42, 43, 1, 2, 11))?;
                    launch(output, collector, &Launch { sequence: 3, attempt_hi: 1, attempt_lo: 2,
                        ordinal: 0, operation: 2, child_namespace_pid: if case == 8 { 999 } else { 9 },
                        child_start_ticks: if case == 8 { 999 } else { 50 },
                        parent_generation: 1, parent_leader_generation: 1, monotonic_ns: 12, pid: 42, tid: 42 })?;
                    child_launch(output, collector, &ChildLaunch { sequence: 4, attempt_hi: 1, attempt_lo: 2,
                        ordinal: 0, operation: 2, generation: 2, leader_generation: 2,
                        monotonic_ns: 13, pid: 43, tid: 43 })?;
                    lifecycle(output, collector, &fork(5, 43, 44, if case == 1 { 3 } else { 2 }, 3, 14))?;
                    lifecycle(output, collector, &fork(6, 44, 45, 3, 4, 15))?;
                    event(output, collector, &SupervisorHookObservation { sequence: 7, pid: 45, tid: 45,
                        generation: if case == 2 { 5 } else { 4 }, leader_generation: if case == 2 { 5 } else { 4 },
                        hook_id: 7, entry_ns: if case == 3 { 15 } else { 16 }, exit_ns: 17 })?;
                    if case != 4 { lifecycle(output, collector, &exit(8, 45, 4, 18))?; }
                    lifecycle(output, collector, &exit(9, 44, 3, 19))?;
                    lifecycle(output, collector, &exit(10, 43, 2, 20))?;
                    marker(output, collector, &Marker { sequence: 11, phase: 2, monotonic_ns: 21, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":if case == 5 {"unavailable-recorded-loss"} else {"unqualified-live-attach"},
                        "hook_quality":if case == 6 {"unavailable-recorded-loss"} else {"unqualified-live-attach"}}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let observed = &collector["replay_apply_observation"]["replay_descendants"];
                assert_eq!(
                    observed["assigned"],
                    if case == 0 || case == 8 {
                        serde_json::json!([{"turn":1,"hook":7,"count":1}])
                    } else {
                        serde_json::json!([])
                    },
                    "case {case}"
                );
                assert_eq!(observed["identity_correlation"], "unverified");
                assert!(
                    observed["scope"]
                        .as_str()
                        .unwrap()
                        .contains("identity is unverified")
                );
            }
        }
    }

    #[test]
    fn supervisor_direct_child_handles_sequential_and_ambiguous_apply_windows() {
        use super::super::{SupervisorLifecycleObservation, replay_marker::Marker};
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        let binding = JoinBinding {
            attempt: Some((1, 2)),
            assignments: [(0, (1, 2)), (1, (2, 4))].into(),
        };
        // Distinct transport order alone is insufficient if the retained
        // monotonic timestamps overlap or meet at the child's fork.
        for case in 0..3 {
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    for ordinal in 0..2 {
                        let first = ordinal == 0;
                        let sequence = ordinal * 5 + 1;
                        let (start, finish, fork_ns) = if first {
                            (10, if case == 1 { 24 } else if case == 2 { 21 } else { 15 }, 11)
                        } else {
                            (20, 25, 21)
                        };
                        let begin = Marker {
                            sequence,
                            attempt_hi: 1,
                            attempt_lo: 2,
                            ordinal,
                            operation: 2 + ordinal * 2,
                            phase: 1,
                            generation: 1,
                            leader_generation: 1,
                            monotonic_ns: start,
                            pid: 42,
                            tid: 42,
                        };
                        let child = 43 + ordinal as u32;
                        let generation = 2 + ordinal;
                        marker(output, collector, &begin)?;
                        lifecycle(output, collector, &SupervisorLifecycleObservation {
                            sequence: sequence + 1, fork: true, parent_pid: 42, parent_tid: 42,
                            parent_generation: 1, parent_leader_generation: 1,
                            child_pid: child, child_tid: child, child_generation: generation,
                            child_leader_generation: generation, timestamp_ns: fork_ns,
                        })?;
                        event(output, collector, &SupervisorHookObservation {
                            sequence: sequence + 2, pid: child, tid: child, generation,
                            leader_generation: generation, hook_id: 7,
                            entry_ns: fork_ns + 1, exit_ns: fork_ns + 2,
                        })?;
                        lifecycle(output, collector, &SupervisorLifecycleObservation {
                            sequence: sequence + 3, fork: false, parent_pid: 0, parent_tid: 0,
                            parent_generation: 0, parent_leader_generation: 0,
                            child_pid: child, child_tid: child, child_generation: generation,
                            child_leader_generation: generation, timestamp_ns: fork_ns + 3,
                        })?;
                        marker(output, collector, &Marker {
                            sequence: sequence + 4, phase: 2, monotonic_ns: finish, ..begin
                        })?;
                    }
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":2},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let expected = if case == 0 {
                    serde_json::json!([{"turn":1,"hook":7,"count":1},{"turn":2,"hook":7,"count":1}])
                } else {
                    serde_json::json!([{"turn":1,"hook":7,"count":1}])
                };
                assert_eq!(
                    collector["replay_apply_observation"]["direct_child_temporal"]["assigned"],
                    expected,
                    "case {case}"
                );
            }
        }
    }

    #[test]
    fn supervisor_thread_fork_can_use_unique_same_stream_marker_generation() {
        use super::super::{SupervisorLifecycleObservation, replay_marker::Marker};
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        let binding = JoinBinding {
            attempt: Some((1, 2)),
            assignments: [(0, (1, 2))].into(),
        };
        // A missing generation can be recovered only for the exact marked
        // worker thread; a different generation remains unavailable.
        for case in 0..3 {
            let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                for collector in 0..2 {
                    let begin = Marker { sequence: 1, attempt_hi: 1, attempt_lo: 2, ordinal: 0,
                        operation: 2, phase: 1, generation: 5, leader_generation: 1,
                        monotonic_ns: 10, pid: 42, tid: 44 };
                    marker(output, collector, &begin)?;
                    lifecycle(output, collector, &SupervisorLifecycleObservation {
                        sequence: 2, fork: true, parent_pid: 42, parent_tid: 44,
                        parent_generation: if case == 1 { 6 } else { 5 },
                        parent_leader_generation: if case == 2 { 3 } else { 0 },
                        child_pid: 43, child_tid: 43, child_generation: 2,
                        child_leader_generation: 2, timestamp_ns: 11,
                    })?;
                    event(output, collector, &SupervisorHookObservation {
                        sequence: 3, pid: 43, tid: 43, generation: 2, leader_generation: 2,
                        hook_id: 7, entry_ns: 12, exit_ns: 13,
                    })?;
                    lifecycle(output, collector, &SupervisorLifecycleObservation {
                        sequence: 4, fork: false, parent_pid: 0, parent_tid: 0,
                        parent_generation: 0, parent_leader_generation: 0,
                        child_pid: 43, child_tid: 43, child_generation: 2,
                        child_leader_generation: 2, timestamp_ns: 14,
                    })?;
                    marker(output, collector, &Marker { sequence: 5, phase: 2, monotonic_ns: 15, ..begin })?;
                    collector_end(output, collector, &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}))?;
                }
                end(output)
            }).unwrap();
            let result = summarize_with_binding(
                &file,
                target,
                &boundaries,
                &sessions,
                &execution,
                &binding,
                StreamIntegrity::Sealed,
            )
            .unwrap();
            for collector in result {
                let expected = if case == 0 {
                    serde_json::json!([{"turn":1,"hook":7,"count":1}])
                } else {
                    serde_json::json!([])
                };
                assert_eq!(
                    collector["replay_apply_observation"]["direct_child_temporal"]["assigned"],
                    expected,
                    "case {case}"
                );
            }
        }
    }

    #[test]
    fn legacy_fork_generations_remain_unknown_without_invalidating_hook_summary() {
        use super::super::SupervisorLifecycleObservation;
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let (boundaries, _, execution) = fixture();
        let sessions = SessionTimeline::pi_root(&boundaries);
        let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
            header(output, target)?;
            for collector in 0..2 {
                lifecycle(
                    output,
                    collector,
                    &SupervisorLifecycleObservation {
                        sequence: 1,
                        fork: true,
                        parent_pid: 42,
                        parent_tid: 42,
                        parent_generation: 0,
                        parent_leader_generation: 0,
                        child_pid: 43,
                        child_tid: 43,
                        child_generation: 0,
                        child_leader_generation: 0,
                        timestamp_ns: 11,
                    },
                )?;
                event(
                    output,
                    collector,
                    &SupervisorHookObservation {
                        sequence: 2,
                        pid: 42,
                        tid: 42,
                        generation: 1,
                        leader_generation: 1,
                        hook_id: 7,
                        entry_ns: 12,
                        exit_ns: 13,
                    },
                )?;
                collector_end(
                    output,
                    collector,
                    &serde_json::json!({"hook_totals":{"observed":1},
                    "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                )?;
            }
            end(output)
        })
        .unwrap();
        let result = summarize_with_binding(
            &file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Sealed,
        )
        .unwrap();
        assert_eq!(result[0]["observed"], 1);
        assert_eq!(
            result[0]["replay_apply_observation"]["direct_child_temporal"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn marker_not_recorded_keeps_hook_totals_and_reports_unmatched() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let file = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
            header(output, target)?;
            for collector in 0..2 {
                event(
                    output,
                    collector,
                    &SupervisorHookObservation {
                        sequence: 1,
                        pid: 42,
                        tid: 42,
                        generation: 1,
                        leader_generation: 1,
                        hook_id: 7,
                        entry_ns: 11,
                        exit_ns: 12,
                    },
                )?;
                collector_end(
                    output,
                    collector,
                    &serde_json::json!({"hook_totals":{"observed":1},
                    "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                )?;
            }
            end(output)
        })
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize(&file, target, &boundaries, &sessions, &execution).unwrap();
        for collector in result {
            let join = &collector["replay_apply_observation"];
            assert_eq!(join["marker_quality"], "not-recorded");
            assert_eq!(join["unmatched"]["marker-unavailable-or-loss"], 1);
            assert_eq!(collector["observed"], 1);
        }
    }

    #[test]
    fn marker_windows_preserve_ambiguity_and_task_generation() {
        use super::super::{
            replay_marker::Marker,
            turn_attribution::{Association, Interval, Task, Unattributed, WindowIndex},
        };
        let binding = JoinBinding {
            attempt: Some((1, 2)),
            assignments: std::collections::BTreeMap::from([(0, (1, 2)), (1, (2, 4))]),
        };
        let base = Marker {
            sequence: 1,
            attempt_hi: 1,
            attempt_lo: 2,
            ordinal: 0,
            operation: 2,
            phase: 1,
            generation: 1,
            leader_generation: 1,
            monotonic_ns: 10,
            pid: 42,
            tid: 42,
        };
        let mut join = MarkerJoin::default();
        join.observe(base.clone(), &binding);
        join.observe(
            Marker {
                sequence: 2,
                phase: 2,
                monotonic_ns: 30,
                ..base.clone()
            },
            &binding,
        );
        join.observe(
            Marker {
                sequence: 3,
                ordinal: 1,
                operation: 4,
                phase: 1,
                tid: 43,
                generation: 2,
                monotonic_ns: 15,
                ..base.clone()
            },
            &binding,
        );
        join.observe(
            Marker {
                sequence: 4,
                ordinal: 1,
                operation: 4,
                phase: 3,
                tid: 43,
                generation: 2,
                monotonic_ns: 25,
                ..base.clone()
            },
            &binding,
        );
        assert!(!join.invalid && join.active.is_empty());
        let target = Task {
            tgid: 42,
            tid: 42,
            leader_start_boottime_ns: 1,
            task_start_boottime_ns: 1,
        };
        let other = Task {
            tid: 43,
            task_start_boottime_ns: 2,
            ..target
        };
        let target_index = WindowIndex::new(join.windows[&target].clone());
        let other_index = WindowIndex::new(join.windows[&other].clone());
        assert_eq!(
            target_index.classify(Interval { start: 20, end: 21 }),
            Association::Associated(Some((1, 0, 2)))
        );
        assert_eq!(
            other_index.classify(Interval { start: 20, end: 21 }),
            Association::Associated(None)
        );
        assert_eq!(
            target_index.classify(Interval { start: 10, end: 11 }),
            Association::Unattributed(Unattributed::Boundary)
        );
        let mut overlapping = join.windows[&target].clone();
        overlapping.push((Interval { start: 15, end: 25 }, None));
        assert_eq!(
            WindowIndex::new(overlapping).classify(Interval { start: 20, end: 21 }),
            Association::Unattributed(Unattributed::OverlappingWindows)
        );
        join.observe(
            Marker {
                sequence: 5,
                attempt_lo: 3,
                phase: 1,
                ..base
            },
            &binding,
        );
        assert!(join.invalid);
    }

    #[test]
    fn near_capacity_stream_summarizes_within_bounded_budget() {
        if std::env::var_os("ASB_TEST_NEAR_CAPACITY").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::supervisor_stream::tests::near_capacity_stream_summarizes_within_bounded_budget"])
                .env("ASB_TEST_NEAR_CAPACITY", "1")
                .status().unwrap();
            assert!(status.success());
            return;
        }
        let file = make_stream(150_000);
        assert!(file.metadata().unwrap().len() > 14 * 1024 * 1024);
        let stream = ReservedStream::new(file, StreamPermit::try_acquire().unwrap());
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let result = summarize_bounded(
            stream,
            target,
            boundaries,
            sessions,
            execution,
            JoinBinding::default(),
            std::time::Instant::now() + SUMMARY_BUDGET,
        )
        .unwrap();
        assert_eq!(result[0]["observed"], 150_000);
        assert_eq!(result[1]["observed"], 150_000);
    }

    #[test]
    fn supervisor_stream_classifies_large_validated_capture_and_rejects_bad_clock() {
        let (boundaries, sessions, mut execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let stream = make_stream(100_001);
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["observed"], 100_001);
        assert_eq!(result[0]["by_session_turn"][0]["events"], 100_001);
        assert_eq!(result[1]["capture_quality"]["recorded_hook_loss"], true);
        assert!(
            summarize(
                &stream,
                ProcessIdentity {
                    pid: 43,
                    start_time_ticks: 100
                },
                &boundaries,
                &sessions,
                &execution
            )
            .is_err()
        );
        execution["phase_clock_end"]["offset_nanos"] = serde_json::json!(999);
        assert!(summarize(&stream, target, &boundaries, &sessions, &execution).is_err());
    }

    #[test]
    fn supervisor_stream_rejects_truncation_and_unsealed_data() {
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let truncated =
            marker_descriptor::sealed_stream(MAX_BYTES, |output| header(output, target)).unwrap();
        assert!(summarize(&truncated, target, &boundaries, &sessions, &execution).is_err());
        assert!(marker_descriptor::sealed_stream(4, |output| header(output, target)).is_err());
        let bad_count = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
            header(output, target)?;
            collector_end(output, 0, &serde_json::json!({"hook_totals":{"observed":1},"quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}))?;
            collector_end(output, 1, &serde_json::json!({"hook_totals":{"observed":0},"quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}))?;
            end(output)
        }).unwrap();
        assert!(summarize(&bad_count, target, &boundaries, &sessions, &execution).is_err());
    }

    #[test]
    fn supervisor_stream_discards_partial_collector_and_keeps_other_hook_counts() {
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let stream = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
            header(output, target)?;
            let mut item = SupervisorHookObservation {
                sequence: 1,
                pid: 100,
                tid: 101,
                generation: 1,
                leader_generation: 1,
                hook_id: 7,
                entry_ns: 11,
                exit_ns: 12,
            };
            event(output, 0, &item)?;
            collector_unavailable(output, 0)?;
            event(output, 1, &item)?;
            item.sequence = 2;
            item.hook_id = 8;
            event(output, 1, &item)?;
            collector_end(
                output,
                1,
                &serde_json::json!({"hook_totals":{"observed":2},
                "quality":"unqualified-live-attach","hook_quality":"unavailable-recorded-loss"}),
            )?;
            end(output)
        })
        .unwrap();
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], 2);
        assert_eq!(
            result[1]["by_session_turn"][0]["hooks"],
            serde_json::json!([
            {"hook_id":7,"events":1}, {"hook_id":8,"events":1}])
        );
        assert_eq!(result[1]["capture_quality"]["recorded_hook_loss"], true);
        assert!(result[1]["scope"].as_str().unwrap().contains("not causal"));
    }

    #[test]
    fn supervisor_stream_rejects_wrong_partial_collector_and_truncated_frames() {
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        for bytes in [&[4, 1][..], &[4][..]] {
            let stream = marker_descriptor::sealed_stream(MAX_BYTES, |output| {
                header(output, target)?;
                write(output, bytes)
            })
            .unwrap();
            assert!(summarize(&stream, target, &boundaries, &sessions, &execution).is_err());
        }
    }

    #[test]
    fn failed_collector_section_rolls_back_every_partial_frame_offset() {
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        for offset in 0..52 {
            let stream = marker_descriptor::sealed_section_stream_until(
                256,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                |output| {
                    header(output, target)?;
                    section(output, 0, |output| {
                        output
                            .write_all(&vec![1; offset])
                            .map_err(|e| e.to_string())?;
                        Err("injected partial write".into())
                    })?;
                    section(output, 1, |output| {
                        event(output, 1, &item)?;
                        collector_end(
                            output,
                            1,
                            &serde_json::json!({"hook_totals":{"observed":1},
                            "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                        )
                    })?;
                    end(output)
                },
            )
            .unwrap();
            let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
            assert_eq!(result[0]["status"], "unavailable", "offset {offset}");
            assert_eq!(result[1]["observed"], 1, "offset {offset}");
        }
    }

    #[test]
    fn overflowing_first_collector_leaves_room_for_second_collector() {
        let (boundaries, sessions, execution) = fixture();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        for capacity in 87..=139 {
            let stream = marker_descriptor::sealed_section_stream_until(
                capacity,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                |output| {
                    header(output, target)?;
                    section(output, 0, |output| {
                        for _ in 0..10 {
                            event(output, 0, &item)?;
                        }
                        Ok(())
                    })?;
                    section(output, 1, |output| {
                        event(output, 1, &item)?;
                        collector_end(
                            output,
                            1,
                            &serde_json::json!({"hook_totals":{"observed":1},
                            "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                        )
                    })?;
                    end(output)
                },
            )
            .unwrap();
            let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
            assert_eq!(result[0]["status"], "unavailable", "capacity {capacity}");
            assert_eq!(result[1]["observed"], 1, "capacity {capacity}");
        }
    }

    #[test]
    fn fairness_preserves_second_collector_when_first_needs_too_much() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let stream = marker_descriptor::sealed_section_stream_until(
            35,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            |output| {
                header(output, target)?;
                section(output, 0, |output| {
                    collector_end(
                        output,
                        0,
                        &serde_json::json!({"hook_totals":{"observed":0},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                section(output, 1, |output| {
                    collector_end(
                        output,
                        1,
                        &serde_json::json!({"hook_totals":{"observed":0},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], 0);
    }

    #[test]
    fn first_section_cannot_starve_second_when_both_need_most_of_capacity() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        let stream = marker_descriptor::sealed_section_stream_until(
            87,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            |output| {
                header(output, target)?;
                section(output, 0, |output| {
                    event(output, 0, &item)?;
                    collector_end(
                        output,
                        0,
                        &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                section(output, 1, |output| {
                    collector_end(
                        output,
                        1,
                        &serde_json::json!({"hook_totals":{"observed":0},
                        "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], 0);
    }

    #[test]
    fn disk_spool_capacity_preserves_collector_fairness() {
        let directory =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-spool-fair-").unwrap();
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        let totals = serde_json::json!({"hook_totals":{"observed":0},
            "quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach"});
        let file = marker_descriptor::disk_section_stream_until(
            &directory,
            87,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            |output| {
                header(output, target)?;
                section(output, 0, |output| event(output, 0, &item))?;
                section(output, 1, |output| collector_end(output, 1, &totals))?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize_with_binding(
            &file,
            target,
            &boundaries,
            &sessions,
            &execution,
            &JoinBinding::default(),
            StreamIntegrity::Disk(MAX_SPOOL_BYTES),
        )
        .unwrap();
        assert_eq!(result[0]["status"], "unavailable");
        assert_eq!(result[1]["observed"], 0);
        drop(file);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn first_section_respects_reserved_second_half_and_second_borrows_unused_space() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        let stream = marker_descriptor::sealed_section_stream_until(
            180,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            |output| {
                header(output, target)?;
                section(output, 0, |output| {
                    collector_end(
                        output,
                        0,
                        &serde_json::json!({"hook_totals":{"observed":0},
                        "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                section(output, 1, |output| {
                    for sequence in 1..=2 {
                        event(output, 1, &SupervisorHookObservation { sequence, ..item })?;
                    }
                    collector_end(
                        output,
                        1,
                        &serde_json::json!({"hook_totals":{"observed":2},
                        "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["observed"], 0);
        assert_eq!(result[1]["observed"], 2);
    }

    #[test]
    fn second_collector_overflow_keeps_complete_first_section() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        };
        let item = SupervisorHookObservation {
            sequence: 1,
            pid: 42,
            tid: 42,
            generation: 1,
            leader_generation: 1,
            hook_id: 7,
            entry_ns: 11,
            exit_ns: 12,
        };
        let stream = marker_descriptor::sealed_section_stream_until(
            180,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            |output| {
                header(output, target)?;
                section(output, 0, |output| {
                    event(output, 0, &item)?;
                    collector_end(
                        output,
                        0,
                        &serde_json::json!({"hook_totals":{"observed":1},
                        "quality":"not-recorded","hook_quality":"unqualified-live-attach"}),
                    )
                })?;
                section(output, 1, |output| {
                    for sequence in 1..=4 {
                        event(output, 1, &SupervisorHookObservation { sequence, ..item })?;
                    }
                    Ok(())
                })?;
                end(output)
            },
        )
        .unwrap();
        let (boundaries, sessions, execution) = fixture();
        let result = summarize(&stream, target, &boundaries, &sessions, &execution).unwrap();
        assert_eq!(result[0]["observed"], 1);
        assert_eq!(result[1]["status"], "unavailable");
    }

    #[test]
    fn supervisor_stream_requires_valid_reported_turns_and_semantic_operations() {
        let (boundaries, _, _) = fixture();
        assert!(has_valid_turn_evidence(Some(&boundaries), Some(2), &[]));
        assert!(!has_valid_turn_evidence(Some(&boundaries), Some(3), &[]));
        assert!(!has_valid_turn_evidence(None, Some(2), &[]));
        let bad = super::super::turns::SemanticOperation {
            id: "invalid".into(),
            turn: 999,
            parent: None,
            kind: "agent.turn".into(),
            source: "invalid".into(),
            proxy_call_id_sha256: None,
            native_call_id_sha256: None,
        };
        assert!(!has_valid_turn_evidence(Some(&boundaries), Some(2), &[bad]));
    }

    #[test]
    fn stream_permit_excludes_competitors_and_releases_with_descriptor() {
        // Other tests may temporarily hold the process-wide permit.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let permit = loop {
            if let Some(permit) = StreamPermit::try_acquire() {
                break permit;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        };
        let stream = ReservedStream::new(std::fs::File::open("/dev/null").unwrap(), permit);
        let denied = std::thread::spawn(|| StreamPermit::try_acquire().is_none())
            .join()
            .unwrap();
        assert!(denied);
        drop(stream);
        assert!(StreamPermit::try_acquire().is_some());
    }

    #[test]
    fn stream_admission_requires_explicit_controller_byte() {
        use std::os::fd::AsFd;
        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(await_stream_admission(reader.as_fd(), std::time::Instant::now()).is_err());
        writer.write_all(b"X").unwrap();
        assert!(
            await_stream_admission(
                reader.as_fd(),
                std::time::Instant::now() + std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        writer.write_all(b"S").unwrap();
        assert!(
            await_stream_admission(
                reader.as_fd(),
                std::time::Instant::now() + std::time::Duration::from_secs(1)
            )
            .is_ok()
        );
    }

    #[test]
    fn stream_admission_observes_interruption_while_waiting() {
        use std::os::fd::AsFd;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let interrupted = std::sync::Arc::new(AtomicBool::new(false));
        let signal = interrupted.clone();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            signal.store(true, Ordering::Release);
        });
        crate::interruption::request_from_for_test(interrupted);
        let start = std::time::Instant::now();
        let result =
            await_stream_admission(reader.as_fd(), start + std::time::Duration::from_secs(30));
        crate::interruption::clear_for_test();
        trigger.join().unwrap();
        assert!(result.unwrap_err().contains("interrupted"));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn supervisor_stream_explicitly_fails_above_memory_budget() {
        assert!(
            marker_descriptor::sealed_stream(128, |output| {
                header(
                    output,
                    ProcessIdentity {
                        pid: 42,
                        start_time_ticks: 100,
                    },
                )?;
                let event = SupervisorHookObservation {
                    sequence: 1,
                    pid: 42,
                    tid: 42,
                    generation: 1,
                    leader_generation: 1,
                    hook_id: 7,
                    entry_ns: 11,
                    exit_ns: 12,
                };
                for _ in 0..10 {
                    super::event(output, 0, &event)?;
                }
                Ok(())
            })
            .is_err()
        );
    }
}
