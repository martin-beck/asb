//! Bounded AppArmor CO-RE wire decoder. An incomplete stream never authorizes
//! an observed-complete result.
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;

pub(super) const MAX_BYTES: u64 = crate::measurements::MAX_PRODUCER_STREAM_BYTES;
pub(super) const MAX_EVENT_DETAILS: usize = 4_096;
const MAX_FORKS: usize = 65_536;
const MAX_EXITS: usize = 65_536;
const MAX_LIFECYCLE_IDENTITIES: usize = 65_536;
const HEADER: usize = 32;
const HOOKS: u16 = 81;
pub(super) const SUPERVISOR_READINESS_BYTES: usize =
    HEADER + 24 + (HOOKS as usize + 1) * (HEADER + 8);

#[derive(Clone, Debug)]
pub(super) struct Event {
    pub sequence: u64,
    pub id: u16,
    pub result: i64,
    pub pid: u32,
    pub tid: u32,
    pub start_ticks: u64,
    pub start_boottime_ns: Option<u64>,
    pub process_start_boottime_ns: Option<u64>,
    pub entry_ns: u64,
    pub exit_ns: u64,
    pub operation: u16,
    pub flags: u16,
    pub unqualified_return: bool,
    pub values: [u64; 4],
    pub audit_op: Option<String>,
    pub audit_name: Option<String>,
    pub audit_op_detail: AuditText,
    pub audit_name_detail: AuditText,
    pub profile_name: Option<String>,
    pub profile_namespace: Option<String>,
    pub profile_mode: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct AuditText {
    pub prefix: Option<String>,
    pub status: &'static str,
}

impl AuditText {
    pub fn complete(&self) -> Option<String> {
        (self.status == "complete")
            .then(|| self.prefix.clone())
            .flatten()
    }
}

#[derive(Clone, Debug)]
pub(super) struct Fork {
    pub parent_tgid: u32,
    pub parent_tid: u32,
    pub child_tgid: u32,
    pub child_tid: u32,
    pub parent_start_ticks: u64,
    pub child_start_ticks: u64,
    pub parent_start_boottime_ns: Option<u64>,
    pub child_start_boottime_ns: Option<u64>,
    pub fork_ns: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Exit {
    pub sequence: u64,
    pub tgid: u32,
    pub tid: u32,
    pub start_ticks: u64,
    pub start_boottime_ns: u64,
    pub process_start_boottime_ns: u64,
    pub exit_ns: u64,
}

#[derive(Debug)]
pub(super) struct Stream {
    pub raw_sha256: [u8; 32],
    pub raw_bytes: u64,
    pub version: u16,
    pub target: Option<TargetReceipt>,
    pub events: Vec<Event>,
    pub forks: Vec<Fork>,
    pub exits: Vec<Exit>,
    #[allow(dead_code)] // Retained for the separately qualified attribution join.
    pub replay_markers: Vec<crate::measurements::replay_marker::Marker>,
    #[allow(dead_code)] // Consumed by the pending attribution join.
    pub replay_marker_status: &'static str,
    pub total_exits: u64,
    pub lifecycle: LifecycleConsistency,
    pub receipts: BTreeMap<u16, u8>,
    pub losses: [u64; 5],
    pub shutdown_residuals: Option<[u64; 2]>,
    pub correlation_causes: Option<[u64; 5]>,
    pub terminal_ring_poll_zero: Option<bool>,
    pub total_events: u64,
    pub hook_counts: BTreeMap<u16, u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LifecycleConsistency {
    Legacy,
    LiveAttach,
    ObservedConsistent,
    Contradictory,
    AmbiguousOrder,
    Overflow,
}

impl LifecycleConsistency {
    pub fn label(self) -> &'static str {
        match self {
            Self::Legacy => "unavailable-legacy",
            Self::LiveAttach => "unavailable-live-attach",
            Self::ObservedConsistent => "no-contradiction-observed",
            Self::Contradictory => "contradictory-observations",
            Self::AmbiguousOrder => "unavailable-order-ambiguity",
            Self::Overflow => "unavailable-identity-bound",
        }
    }
}

#[derive(Clone, Copy)]
struct LifecycleTask {
    tgid: u32,
    ticks: u64,
    birth: u64,
    exit_ns: Option<u64>,
}

#[derive(Default)]
struct LifecycleCheck {
    tasks: BTreeMap<u32, LifecycleTask>,
    forks: std::collections::BTreeSet<(u32, u64)>,
    overflow: bool,
    contradictory: bool,
    ambiguous_order: bool,
    attach: bool,
    root: u32,
    root_ticks: u64,
    hz: u64,
}

impl LifecycleCheck {
    fn task(&mut self, tid: u32, tgid: u32, ticks: u64, birth: u64, time: u64, exiting: bool) {
        if self.overflow {
            return;
        }
        if tid == self.root && (tgid != self.root || ticks != self.root_ticks) {
            self.contradictory = true;
        }
        if self.hz != 0
            && u128::from(birth) * u128::from(self.hz) / 1_000_000_000u128 != u128::from(ticks)
        {
            self.contradictory = true;
        }
        if let Some(old) = self.tasks.get(&tid) {
            if old.birth == birth {
                if old.tgid != tgid
                    || old.ticks != ticks
                    || old.exit_ns.is_some_and(|end| time >= end || exiting)
                {
                    self.contradictory = true;
                }
            } else {
                if self.forks.contains(&(tid, birth)) {
                    self.ambiguous_order = true;
                    return;
                }
                if old.exit_ns.is_none_or(|end| time < end) {
                    self.ambiguous_order = true;
                }
            }
        } else if self.tasks.len() == MAX_LIFECYCLE_IDENTITIES {
            self.overflow = true;
            return;
        }
        let task = self.tasks.entry(tid).or_insert(LifecycleTask {
            tgid,
            ticks,
            birth,
            exit_ns: None,
        });
        if task.birth != birth {
            *task = LifecycleTask {
                tgid,
                ticks,
                birth,
                exit_ns: None,
            };
        }
        if exiting {
            task.exit_ns = Some(time);
        }
    }

    fn fork(&mut self, fork: &Fork) {
        if self.overflow {
            return;
        }
        if self.forks.len() == MAX_LIFECYCLE_IDENTITIES {
            self.overflow = true;
            return;
        }
        self.parent_fork(fork);
        if self
            .forks
            .contains(&(fork.child_tid, fork.child_start_boottime_ns.unwrap()))
        {
            self.contradictory = true;
        }
        let parent = self.tasks.get(&fork.parent_tid).copied();
        let child = self.tasks.get(&fork.child_tid).copied();
        if !self.attach && parent.is_none() && fork.parent_tid != self.root {
            self.ambiguous_order = true;
        }
        if let Some(old) = child {
            if old.birth == fork.child_start_boottime_ns.unwrap() && old.exit_ns.is_some() {
                self.contradictory = true;
            } else if old.birth != fork.child_start_boottime_ns.unwrap()
                && old.exit_ns.is_none_or(|end| fork.fork_ns < end)
            {
                self.ambiguous_order = true;
            }
        }
        self.task(
            fork.parent_tid,
            fork.parent_tgid,
            fork.parent_start_ticks,
            fork.parent_start_boottime_ns.unwrap(),
            fork.fork_ns,
            false,
        );
        self.task(
            fork.child_tid,
            fork.child_tgid,
            fork.child_start_ticks,
            fork.child_start_boottime_ns.unwrap(),
            fork.fork_ns,
            false,
        );
        self.forks
            .insert((fork.child_tid, fork.child_start_boottime_ns.unwrap()));
    }

    fn result(&self, version: u16, attach: bool) -> LifecycleConsistency {
        if version < 19 {
            LifecycleConsistency::Legacy
        } else if self.contradictory {
            LifecycleConsistency::Contradictory
        } else if self.overflow {
            LifecycleConsistency::Overflow
        } else if self.ambiguous_order {
            LifecycleConsistency::AmbiguousOrder
        } else if attach {
            LifecycleConsistency::LiveAttach
        } else {
            LifecycleConsistency::ObservedConsistent
        }
    }

    fn parent_fork(&mut self, fork: &Fork) {
        if let Some(task) = self.tasks.get(&fork.parent_tid)
            && task.birth == fork.parent_start_boottime_ns.unwrap()
            && task.exit_ns.is_some_and(|end| fork.fork_ns >= end)
        {
            self.contradictory = true;
        }
    }

    fn event(&mut self, event: &Event) {
        if event.pid == event.tid && event.process_start_boottime_ns != event.start_boottime_ns {
            self.contradictory = true;
        }
        if let Some(task) = self.tasks.get(&event.tid)
            && task.birth == event.start_boottime_ns.unwrap()
            && task.exit_ns.is_some_and(|end| event.exit_ns >= end)
        {
            self.contradictory = true;
        }
        self.task(
            event.tid,
            event.pid,
            event.start_ticks,
            event.start_boottime_ns.unwrap(),
            event.exit_ns,
            false,
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TargetReceipt {
    pub pid: u32,
    pub attach: bool,
    pub start_ticks: u64,
    pub ticks_per_second: u64,
}

fn target_receipt(body: &[u8]) -> Result<TargetReceipt, String> {
    if body.len() != 24
        || number(body, 0, 4) == 0
        || number(body, 4, 4) > 1
        || number(body, 8, 8) == 0
        || number(body, 16, 8) == 0
    {
        return Err("invalid AppArmor target identity receipt".into());
    }
    Ok(TargetReceipt {
        pid: number(body, 0, 4) as u32,
        attach: number(body, 4, 4) == 1,
        start_ticks: number(body, 8, 8),
        ticks_per_second: number(body, 16, 8),
    })
}

fn number(bytes: &[u8], offset: usize, len: usize) -> u64 {
    let mut buffer = [0; 8];
    buffer[..len].copy_from_slice(&bytes[offset..offset + len]);
    u64::from_le_bytes(buffer)
}

fn audit_text(bytes: &[u8], flagged: bool) -> Result<AuditText, String> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("unterminated AppArmor audit field")?;
    if bytes[end..].iter().any(|byte| *byte != 0) {
        return Err("nonzero AppArmor audit field padding".into());
    }
    let text = std::str::from_utf8(&bytes[..end]);
    let status = if flagged {
        "read_error_or_full_buffer"
    } else if end == 0 {
        "empty_or_unavailable"
    } else if text.is_err() {
        "invalid_utf8"
    } else {
        "complete"
    };
    Ok(AuditText {
        prefix: text
            .ok()
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        status,
    })
}

pub(super) fn partial_version(version: u64) -> bool {
    matches!(version, 8 | 10 | 12 | 14..=16 | 18 | 20..=23 | 25..=26 | 28..=29 | 31..=32 | 34..=35)
}

pub(super) fn ready(prefix: &[u8]) -> Result<bool, String> {
    if prefix.len() < HEADER {
        return Ok(false);
    }
    let version = number(prefix, 4, 2);
    if number(prefix, 0, 4) != 0x4153_4c4c
        || !matches!(version, 4..=16 | 18..=35)
        || number(prefix, 6, 2) != 1
        || number(prefix, 8, 4) != (HEADER + if version >= 9 { 24 } else { 0 }) as u64
        || number(prefix, 12, 4) != 0
        || number(prefix, 16, 8) != 1
        || number(prefix, 24, 8) == 0
    {
        return Err("invalid AppArmor CO-RE ready frame".into());
    }
    let ready_bytes = HEADER + if version >= 9 { 24 } else { 0 };
    let required = ready_bytes + 82 * (HEADER + 8);
    if prefix.len() < required {
        return Ok(false);
    }
    if version >= 9 {
        target_receipt(&prefix[HEADER..ready_bytes])?;
    }
    for i in 0..82 {
        let at = ready_bytes + i * (HEADER + 8);
        let frame = &prefix[at..at + HEADER + 8];
        if number(frame, 0, 4) != 0x4153_4c4c
            || number(frame, 4, 2) != version
            || number(frame, 6, 2) != 4
            || number(frame, 8, 4) != 40
            || number(frame, 12, 4) != 0
            || number(frame, 16, 8) != (i + 2) as u64
            || number(frame, 24, 8) == 0
            || number(frame, HEADER, 2) != i as u64
            || if partial_version(version) {
                !matches!(frame[HEADER + 2], 1..=3)
            } else {
                frame[HEADER + 2] != 1
            }
            || (partial_version(version) && i == 0 && frame[HEADER + 2] != 2)
            || frame[HEADER + 3..HEADER + 8] != [0; 5]
        {
            return Err(format!("AppArmor hook/audit receipt {i} is not attached"));
        }
    }
    if partial_version(version)
        && !(1..82).any(|i| prefix[ready_bytes + i * (HEADER + 8) + HEADER + 2] == 1)
    {
        return Err("no compatible AppArmor hooks were attached".into());
    }
    Ok(true)
}

pub(super) fn ready_target(prefix: &[u8]) -> Result<TargetReceipt, String> {
    if !ready(prefix)? || number(prefix, 4, 2) < 9 {
        return Err("AppArmor helper lacks a target identity receipt".into());
    }
    target_receipt(&prefix[HEADER..HEADER + 24])
}

#[cfg(test)]
pub(super) fn decode(bytes: &[u8]) -> Result<Stream, String> {
    decode_reader(bytes)
}

#[cfg(test)]
pub(super) fn decode_reader(reader: impl Read) -> Result<Stream, String> {
    decode_reader_with(reader, |_, _, _| Ok(()))
}

#[cfg(test)]
pub(super) fn decode_reader_with(
    mut reader: impl Read,
    mut observe: impl FnMut(u16, u64, u64) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_events(&mut reader, |event| {
        observe(event.id, event.entry_ns, event.exit_ns)
    })
}

pub(super) fn decode_reader_with_losses(
    reader: impl Read,
    allow_losses: bool,
    mut observe: impl FnMut(u16, u64, u64) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_events_with_losses(reader, allow_losses, |event| {
        observe(event.id, event.entry_ns, event.exit_ns)
    })
}

#[cfg(test)]
pub(super) fn decode_reader_events(
    reader: impl Read,
    observe: impl FnMut(&Event) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_events_with_losses(reader, false, observe)
}

pub(super) fn decode_reader_events_with_losses(
    reader: impl Read,
    allow_losses: bool,
    observe: impl FnMut(&Event) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_mixed_with_losses(reader, allow_losses, observe, |_| Ok(()))
}

pub(super) fn decode_reader_mixed_with_losses(
    reader: impl Read,
    allow_losses: bool,
    observe: impl FnMut(&Event) -> Result<(), String>,
    observe_marker: impl FnMut(&crate::measurements::replay_marker::Marker) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_mixed_with_limit(
        reader,
        allow_losses,
        MAX_BYTES,
        observe,
        observe_marker,
        |_, _, _| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
    )
}

pub(super) fn decode_supervisor_reader(
    reader: impl Read,
    observe: impl FnMut(&Event) -> Result<(), String>,
    observe_marker: impl FnMut(&crate::measurements::replay_marker::Marker) -> Result<(), String>,
    observe_lifecycle: impl FnMut(u64, Option<&Fork>, Option<&Exit>) -> Result<(), String>,
    observe_launch: impl FnMut(&crate::measurements::replay_marker::Launch) -> Result<(), String>,
    observe_child: impl FnMut(&crate::measurements::replay_marker::ChildLaunch) -> Result<(), String>,
    observe_nonce: impl FnMut(&crate::measurements::replay_marker::LaunchNonce) -> Result<(), String>,
) -> Result<Stream, String> {
    decode_reader_mixed_with_limit(
        reader,
        true,
        crate::measurements::supervisor_stream::MAX_DECODED_BYTES,
        observe,
        observe_marker,
        observe_lifecycle,
        observe_launch,
        observe_child,
        observe_nonce,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_reader_mixed_with_limit(
    reader: impl Read,
    allow_losses: bool,
    limit: u64,
    mut observe: impl FnMut(&Event) -> Result<(), String>,
    mut observe_marker: impl FnMut(&crate::measurements::replay_marker::Marker) -> Result<(), String>,
    mut observe_lifecycle: impl FnMut(u64, Option<&Fork>, Option<&Exit>) -> Result<(), String>,
    mut observe_launch: impl FnMut(&crate::measurements::replay_marker::Launch) -> Result<(), String>,
    mut observe_child: impl FnMut(
        &crate::measurements::replay_marker::ChildLaunch,
    ) -> Result<(), String>,
    mut observe_nonce: impl FnMut(
        &crate::measurements::replay_marker::LaunchNonce,
    ) -> Result<(), String>,
) -> Result<Stream, String> {
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, reader);
    let mut consumed = 0u64;
    let mut digest = Sha256::new();
    let mut sequence = 0;
    let mut version = None;
    let mut target = None;
    let mut receipts = BTreeMap::new();
    let mut events = Vec::new();
    let mut replay_markers = Vec::new();
    let mut marker_validator = crate::measurements::replay_marker::Validator::default();
    let mut marker_uncertainty = None;
    let mut forks = Vec::new();
    let mut exits = Vec::new();
    let mut total_exits = 0u64;
    let mut lifecycle = LifecycleCheck::default();
    let mut losses = None;
    let mut shutdown_residuals = None;
    let mut correlation_causes = None;
    let mut terminal_ring_poll_zero = None;
    let mut total_events = 0u64;
    let mut hook_counts = BTreeMap::<u16, u64>::new();
    loop {
        let mut h = [0u8; HEADER];
        let read = reader
            .read(&mut h[..1])
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        reader
            .read_exact(&mut h[1..])
            .map_err(|_| "truncated AppArmor frame header")?;
        let length = number(&h, 8, 4) as usize;
        let kind = number(&h, 6, 2);
        sequence += 1;
        let frame_version = number(&h, 4, 2);
        let allowed_length = match frame_version {
            4 => matches!(
                (kind, length),
                (1, 32) | (2, 112) | (2, 664) | (3, 80) | (4, 40) | (5, 72)
            ),
            5 => matches!(
                (kind, length),
                (1, 32) | (2, 120) | (2, 672) | (3, 80) | (4, 40) | (5, 88)
            ),
            6..=8 => matches!(
                (kind, length),
                (1, 32) | (2, 128) | (2, 680) | (3, 80) | (4, 40) | (5, 88)
            ),
            9..=10 => matches!(
                (kind, length),
                (1, 56) | (2, 128) | (2, 680) | (3, 80) | (4, 40) | (5, 88)
            ),
            11..=12 => matches!(
                (kind, length),
                (1, 56) | (2, 128) | (2, 680) | (3, 96) | (4, 40) | (5, 88)
            ),
            13..=16 | 18 => matches!(
                (kind, length),
                (1, 56) | (2, 128) | (2, 680) | (3, 136) | (4, 40) | (5, 88)
            ),
            19..=35 => {
                matches!(
                    (kind, length),
                    (1, 56) | (2, 128) | (2, 680) | (3, 136) | (4, 40) | (5, 88) | (6, 72)
                ) || (frame_version >= 24 && kind == 7 && length == 112)
                    || (frame_version >= 27 && kind == 8 && length == 128)
                    || (frame_version >= 30 && kind == 9 && length == 112)
                    || (frame_version >= 33 && kind == 10 && length == 120)
            }
            _ => false,
        };
        if version.is_none() {
            version = Some(frame_version);
        }
        if number(&h, 0, 4) != 0x4153_4c4c
            || version != Some(frame_version)
            || number(&h, 12, 4) != 0
            || number(&h, 16, 8) != sequence
            || number(&h, 24, 8) == 0
            || !allowed_length
        {
            return Err(format!("invalid AppArmor frame {sequence}"));
        }
        consumed = consumed
            .checked_add(length as u64)
            .ok_or("AppArmor capture size overflow")?;
        if consumed > limit {
            return Err(format!(
                "AppArmor capture exceeds its {limit}-byte decoded bound"
            ));
        }
        let mut payload = [0u8; 648];
        reader
            .read_exact(&mut payload[..length - HEADER])
            .map_err(|_| "truncated AppArmor frame body")?;
        digest.update(h);
        digest.update(&payload[..length - HEADER]);
        let body = &payload[..length - HEADER];
        match kind {
            1 if sequence == 1 => {
                if frame_version >= 9 {
                    target = Some(target_receipt(body)?);
                    lifecycle.attach = target.unwrap().attach;
                    lifecycle.root = target.unwrap().pid;
                    lifecycle.root_ticks = target.unwrap().start_ticks;
                    lifecycle.hz = target.unwrap().ticks_per_second;
                }
            }
            4 if sequence <= 83 && losses.is_none() => {
                let id = number(body, 0, 2) as u16;
                if id > HOOKS
                    || id as u64 != sequence - 2
                    || if partial_version(frame_version) {
                        !matches!(body[2], 1..=3)
                    } else {
                        body[2] != 1
                    }
                    || (partial_version(frame_version) && id == 0 && body[2] != 2)
                    || body[3..8] != [0; 5]
                    || receipts.insert(id, body[2]).is_some()
                {
                    return Err("AppArmor hook receipt is missing, failed or duplicated".into());
                }
            }
            2 if sequence > 83 && losses.is_none() => {
                let id = number(body, 0, 2) as u16;
                let operation = number(body, 40, 2) as u16;
                let flags = number(body, 42, 2) as u16;
                let result = number(body, 48, 8) as i64;
                let outcome = number(body, 2, 2) as u16 as i16;
                let entry_ns = number(body, 24, 8);
                let exit_ns = number(body, 32, 8);
                if id > HOOKS
                    || (id == 0
                        && length
                            != match frame_version {
                                6..=16 | 18..=35 => 680,
                                5 => 672,
                                _ => 664,
                            })
                    || (id != 0 && frame_version == 5 && length != 120)
                    || (id != 0 && frame_version >= 6 && length != 128)
                    || receipts.get(&id) != Some(&1)
                    || (partial_version(frame_version) && (id == 0 || flags & 4 == 0))
                    || operation != u16::from(id == 0)
                    || flags & !63 != 0
                    || (id != 0 && flags & 51 != 0)
                    || (id == 0 && flags & 12 != 0)
                    || (id == 0 && outcome != 0)
                    || (id != 0 && flags & 8 == 0 && outcome as i64 != result)
                    || (id != 0
                        && flags & 8 != 0
                        && (i16::MIN as i64..=i16::MAX as i64).contains(&result))
                    || number(body, 4, 4) == 0
                    || number(body, 8, 4) == 0
                    || number(body, 12, 4) != 0
                    || number(body, 16, 8) == 0
                    || (frame_version >= 5
                        && number(
                            body,
                            body.len() - if frame_version >= 6 { 16 } else { 8 },
                            8,
                        ) == 0)
                    || (frame_version >= 6 && number(body, body.len() - 8, 8) == 0)
                    || entry_ns == 0
                    || exit_ns < entry_ns
                    || number(body, 44, 4) != 0
                    || (id != 0 && body[56..80] != [0; 24])
                    || (id != 0 && frame_version == 4 && body[80..].iter().any(|byte| *byte != 0))
                {
                    return Err(format!("invalid AppArmor event at frame {sequence}"));
                }
                total_events = total_events
                    .checked_add(1)
                    .ok_or("AppArmor event count overflow")?;
                let count = hook_counts.entry(id).or_default();
                *count = count.checked_add(1).ok_or("AppArmor hook count overflow")?;
                // Preserve the wire's bounded prefix, but never promote a flagged
                // value to a complete audit field or a literal rule candidate.
                let (audit_op_detail, audit_name_detail) = if id == 0 {
                    (
                        audit_text(&body[80..112], flags & 16 != 0)?,
                        audit_text(&body[112..368], flags & 32 != 0)?,
                    )
                } else {
                    (AuditText::default(), AuditText::default())
                };
                let audit_op = audit_op_detail.complete();
                let audit_name = audit_name_detail.complete();
                let (profile_name, profile_namespace, profile_mode) = if id == 0 {
                    let status = number(body, 368, 4);
                    if status > 1 {
                        return Err("invalid AppArmor subject profile status".into());
                    }
                    let name = audit_text(&body[376..504], false)?.complete();
                    let namespace = audit_text(&body[504..632], false)?.complete();
                    if status == 1 && name.is_some() && namespace.is_some() {
                        (name, namespace, Some(number(body, 372, 4) as u32))
                    } else {
                        (None, None, None)
                    }
                } else {
                    (None, None, None)
                };
                let event = Event {
                    sequence,
                    id,
                    result,
                    pid: number(body, 4, 4) as u32,
                    tid: number(body, 8, 4) as u32,
                    start_ticks: number(body, 16, 8),
                    start_boottime_ns: (frame_version >= 5).then(|| {
                        number(
                            body,
                            body.len() - if frame_version >= 6 { 16 } else { 8 },
                            8,
                        )
                    }),
                    process_start_boottime_ns: (frame_version >= 6)
                        .then(|| number(body, body.len() - 8, 8)),
                    entry_ns,
                    exit_ns,
                    operation,
                    flags,
                    unqualified_return: partial_version(frame_version),
                    values: std::array::from_fn(|i| number(body, 48 + i * 8, 8)),
                    audit_op,
                    audit_name,
                    audit_op_detail,
                    audit_name_detail,
                    profile_name,
                    profile_namespace,
                    profile_mode,
                };
                if frame_version >= 19 {
                    lifecycle.event(&event);
                }
                observe(&event)?;
                if id == 0 && events.len() < MAX_EVENT_DETAILS {
                    events.push(event);
                }
            }
            5 if sequence > 83 && losses.is_none() => {
                if forks.len() == MAX_FORKS {
                    return Err("AppArmor process-lineage bound exceeded".into());
                }
                let fork = Fork {
                    parent_tgid: number(body, 0, 4) as u32,
                    parent_tid: number(body, 4, 4) as u32,
                    child_tgid: number(body, 8, 4) as u32,
                    child_tid: number(body, 12, 4) as u32,
                    parent_start_ticks: number(body, 16, 8),
                    child_start_ticks: number(body, 24, 8),
                    parent_start_boottime_ns: (frame_version >= 5).then(|| number(body, 40, 8)),
                    child_start_boottime_ns: (frame_version >= 5).then(|| number(body, 48, 8)),
                    fork_ns: number(body, 32, 8),
                };
                if fork.parent_tgid == 0
                    || fork.parent_tid == 0
                    || fork.child_tgid == 0
                    || fork.child_tid == 0
                    || fork.parent_tid == fork.child_tid
                    || fork.parent_start_ticks == 0
                    || fork.child_start_ticks == 0
                    || fork.parent_start_boottime_ns == Some(0)
                    || fork.child_start_boottime_ns == Some(0)
                    || fork.fork_ns == 0
                {
                    return Err(format!("invalid AppArmor fork at frame {sequence}"));
                }
                if frame_version >= 19 {
                    lifecycle.fork(&fork);
                }
                observe_lifecycle(sequence, Some(&fork), None)?;
                forks.push(fork);
            }
            6 if sequence > 83 && losses.is_none() => {
                let exit = Exit {
                    sequence,
                    tgid: number(body, 0, 4) as u32,
                    tid: number(body, 4, 4) as u32,
                    start_ticks: number(body, 8, 8),
                    start_boottime_ns: number(body, 16, 8),
                    process_start_boottime_ns: number(body, 24, 8),
                    exit_ns: number(body, 32, 8),
                };
                if exit.tgid == 0
                    || exit.tid == 0
                    || exit.start_ticks == 0
                    || exit.start_boottime_ns == 0
                    || exit.process_start_boottime_ns == 0
                    || exit.exit_ns == 0
                {
                    return Err(format!(
                        "invalid or duplicate AppArmor task exit at frame {sequence}"
                    ));
                }
                total_exits = total_exits
                    .checked_add(1)
                    .ok_or("AppArmor task-exit count overflow")?;
                if exit.tgid == exit.tid && exit.start_boottime_ns != exit.process_start_boottime_ns
                {
                    lifecycle.contradictory = true;
                }
                lifecycle.task(
                    exit.tid,
                    exit.tgid,
                    exit.start_ticks,
                    exit.start_boottime_ns,
                    exit.exit_ns,
                    true,
                );
                observe_lifecycle(sequence, None, Some(&exit))?;
                if exits.len() < MAX_EXITS {
                    exits.push(exit);
                } else {
                    lifecycle.overflow = true;
                }
            }
            7 if frame_version >= 24 && sequence > 83 && losses.is_none() => {
                if replay_markers.len() == 100_000 {
                    return Err("AppArmor replay marker limit exceeded".into());
                }
                let marker =
                    crate::measurements::replay_marker::decode(body, sequence, number(&h, 24, 8))?;
                let expected = target.ok_or("replay marker lacks target receipt")?;
                if !crate::measurements::replay_marker::matches_target(
                    &marker,
                    expected.pid,
                    expected.start_ticks,
                    expected.ticks_per_second,
                ) {
                    return Err("replay marker differs from target receipt".into());
                }
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe(&marker)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                observe_marker(&marker)?;
                replay_markers.push(marker);
            }
            8 if frame_version >= 27 && sequence > 83 && losses.is_none() => {
                let launch = crate::measurements::replay_marker::decode_launch(
                    body,
                    sequence,
                    number(&h, 24, 8),
                )?;
                let expected = target.ok_or("replay launch lacks target receipt")?;
                if launch.pid != expected.pid
                    || u128::from(launch.parent_leader_generation)
                        * u128::from(expected.ticks_per_second)
                        / 1_000_000_000
                        != u128::from(expected.start_ticks)
                {
                    return Err("replay launch differs from target receipt".into());
                }
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe_launch(&launch)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                observe_launch(&launch)?;
            }
            9 if frame_version >= 30 && sequence > 83 && losses.is_none() => {
                let child = crate::measurements::replay_marker::decode_child_launch(
                    body,
                    sequence,
                    number(&h, 24, 8),
                )?;
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe_child_launch(&child)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                observe_child(&child)?;
            }
            10 if frame_version >= 33 && sequence > 83 && losses.is_none() => {
                let nonce = crate::measurements::replay_marker::decode_launch_nonce(
                    body,
                    sequence,
                    number(&h, 24, 8),
                )?;
                observe_nonce(&nonce)?;
            }
            3 if sequence > 83 && losses.is_none() => {
                terminal_ring_poll_zero = match (frame_version, number(body, 40, 8)) {
                    (4..=6, 0) => None,
                    (7..=16 | 18..=35, 1) => Some(true),
                    (7..=16 | 18..=35, 2) => Some(false),
                    _ => return Err("invalid AppArmor terminal ring poll receipt".into()),
                };
                let counters: [u64; 5] = std::array::from_fn(|i| number(body, i * 8, 8));
                if frame_version >= 11 {
                    let residuals = [number(body, 48, 8), number(body, 56, 8)];
                    if residuals[0] > counters[2] || residuals[1] > counters[1] {
                        return Err("AppArmor shutdown residuals exceed their loss counters".into());
                    }
                    shutdown_residuals = Some(residuals);
                }
                if frame_version >= 13 {
                    let causes: [u64; 5] = std::array::from_fn(|i| number(body, 64 + i * 8, 8));
                    let sum = causes
                        .iter()
                        .try_fold(0u64, |sum, value| sum.checked_add(*value))
                        .ok_or("AppArmor correlation cause count overflow")?;
                    if sum
                        .checked_add(shutdown_residuals.unwrap()[1])
                        .is_none_or(|total| total > counters[1])
                    {
                        return Err(
                            "AppArmor correlation causes and residuals exceed the overflow count"
                                .into(),
                        );
                    }
                    correlation_causes = Some(causes);
                }
                if !allow_losses && counters.iter().any(|value| *value != 0) {
                    return Err(format!(
                        "AppArmor transport or lifecycle losses: {counters:?}"
                    ));
                }
                if terminal_ring_poll_zero == Some(false) {
                    return Err("AppArmor terminal ring poll did not complete".into());
                }
                losses = Some(counters);
            }
            _ => {
                return Err(format!(
                    "unexpected AppArmor frame kind/order at {sequence}"
                ));
            }
        }
    }
    if receipts.len() != 82
        || losses.is_none()
        || (version.is_some_and(partial_version)
            && !receipts.iter().any(|(id, status)| *id != 0 && *status == 1))
    {
        return Err("AppArmor stream lacks complete receipts/final integrity".into());
    }
    if marker_uncertainty.is_none() {
        marker_uncertainty = marker_validator.finish().err();
    }
    let marker_loss = losses.unwrap()[0] != 0 || losses.unwrap()[3] != 0 || losses.unwrap()[4] != 0;
    if let Some(error) = &marker_uncertainty
        && (!allow_losses || !marker_loss)
    {
        return Err(error.clone());
    }
    let replay_marker_status = if version.is_none_or(|version| version < 24) {
        "not-recorded"
    } else if marker_loss {
        "unavailable-recorded-loss"
    } else {
        "unqualified-live-attach"
    };
    let lifecycle = lifecycle.result(
        version.unwrap() as u16,
        target.is_some_and(|value| value.attach),
    );
    Ok(Stream {
        raw_sha256: digest.finalize().into(),
        raw_bytes: consumed,
        version: version.unwrap() as u16,
        target,
        events,
        forks,
        exits,
        replay_markers,
        replay_marker_status,
        total_exits,
        lifecycle,
        receipts,
        losses: losses.unwrap(),
        shutdown_residuals,
        correlation_causes,
        terminal_ring_poll_zero,
        total_events,
        hook_counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_stream_limit_preserves_four_gib_on_32_bit_targets() {
        let limit: u64 = MAX_BYTES;
        assert_eq!(limit, 4_294_967_296);
        assert_eq!(limit, crate::measurements::MAX_PRODUCER_STREAM_BYTES);
        assert!(limit > u64::from(u32::MAX));
        assert!(
            decode_reader_mixed_with_losses(&complete()[..], true, |_| Ok(()), |_| Ok(())).is_ok()
        );
        assert!(
            decode_reader_mixed_with_limit(
                &complete()[..],
                true,
                0,
                |_| Ok(()),
                |_| Ok(()),
                |_, _, _| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(())
            )
            .is_err()
        );
    }

    #[test]
    fn replay_marker_is_versioned_bounded_and_loss_checked() {
        assert_eq!(
            decode(&complete()).unwrap().replay_marker_status,
            "not-recorded"
        );
        let version = 24;
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        let mut marker = [0u8; 80];
        for (index, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 84, &marker));
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 85, &marker));
        let mut final_body = [0u8; 104];
        final_body[40] = 1;
        bytes.extend(versioned_frame(version, 3, 86, &final_body));
        assert_eq!(decode(&bytes).unwrap().replay_markers.len(), 2);
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        assert!(super::super::supervisor_marker_observations(&bytes[..], target).is_err());
        let mut attached = bytes.clone();
        attached[HEADER + 4..HEADER + 8].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            decode_reader_mixed_with_limit(
                &attached[..],
                true,
                attached.len() as u64,
                |_| Ok(()),
                |_| Ok(()),
                |_, _, _| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(())
            )
            .is_ok()
        );
        assert!(
            decode_reader_mixed_with_limit(
                &attached[..],
                true,
                attached.len() as u64 - 1,
                |_| Ok(()),
                |_| Ok(()),
                |_, _, _| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(())
            )
            .unwrap_err()
            .contains("decoded bound")
        );
        assert!(ready(&attached[..SUPERVISOR_READINESS_BYTES]).unwrap());
        assert!(!ready(&attached[..SUPERVISOR_READINESS_BYTES - 1]).unwrap());
        let short_compressed = crate::measurements::supervisor_stream::compressed_fixture(
            &attached,
            SUPERVISOR_READINESS_BYTES,
        );
        let short_decoded = crate::measurements::supervisor_stream::capture_reader(
            &short_compressed[..],
            SUPERVISOR_READINESS_BYTES as u64,
        )
        .unwrap();
        assert!(super::super::supervisor_hook_totals(short_decoded, target).is_ok());
        let (markers, _events, quality, hook_quality) =
            super::super::supervisor_marker_observations(&attached[..], target).unwrap();
        assert_eq!(markers.len(), 2);
        assert_eq!(quality, "unqualified-live-attach");
        assert_eq!(hook_quality, "unqualified-live-attach");
        let streamed = super::super::supervisor_hook_totals(&attached[..], target).unwrap();
        assert_eq!(streamed["hook_totals"]["observed"], 0);
        assert_eq!(streamed["hook_quality"], "unqualified-live-attach");
        let many = 65_537u64;
        let mut high_volume = attached[..attached.len() - 136].to_vec();
        for index in 0..many {
            let mut payload = [0u8; 96];
            payload[0..2].copy_from_slice(&1u16.to_le_bytes());
            payload[4..8].copy_from_slice(&42u32.to_le_bytes());
            payload[8..12].copy_from_slice(&42u32.to_le_bytes());
            payload[16..24].copy_from_slice(&123u64.to_le_bytes());
            payload[24..32].copy_from_slice(&10u64.to_le_bytes());
            payload[32..40].copy_from_slice(&11u64.to_le_bytes());
            payload[80..88].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            payload[88..96].copy_from_slice(&1_230_000_000u64.to_le_bytes());
            high_volume.extend(versioned_frame(version, 2, 86 + index, &payload));
        }
        high_volume.extend(versioned_frame(version, 3, 86 + many, &final_body));
        let streamed = super::super::supervisor_hook_totals(&high_volume[..], target).unwrap();
        assert_eq!(streamed["hook_totals"]["observed"], many);
        let compressed = crate::measurements::supervisor_stream::compressed_fixture(
            &high_volume,
            SUPERVISOR_READINESS_BYTES,
        );
        let decoded = crate::measurements::supervisor_stream::capture_reader(
            &compressed[..],
            SUPERVISOR_READINESS_BYTES as u64,
        )
        .unwrap();
        assert_eq!(
            super::super::supervisor_hook_totals(decoded, target).unwrap(),
            streamed
        );
        let truncated = &compressed[..compressed.len() - 1];
        let decoded = crate::measurements::supervisor_stream::capture_reader(
            truncated,
            SUPERVISOR_READINESS_BYTES as u64,
        )
        .unwrap();
        assert!(super::super::supervisor_hook_totals(decoded, target).is_err());
        let mut order = Vec::new();
        let mixed = super::super::supervisor_mixed_stream(&high_volume[..], target, |record| {
            match record {
                crate::measurements::SupervisorStreamRecord::Marker(marker) => {
                    order.push(("marker", marker.sequence))
                }
                crate::measurements::SupervisorStreamRecord::Hook(event) if event.sequence < 90 => {
                    order.push(("hook", event.sequence))
                }
                _ => {}
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(mixed["hook_totals"]["observed"], many);
        assert_eq!(&order[..3], &[("marker", 84), ("marker", 85), ("hook", 86)]);
        for index in 0..5 {
            let mut lost = attached.clone();
            let offset = lost.len() - 136 + HEADER + index * 8;
            lost[offset] = 1;
            let (_, _, marker_quality, hook_quality) =
                super::super::supervisor_marker_observations(&lost[..], target).unwrap();
            assert_eq!(hook_quality, "unavailable-recorded-loss");
            let streamed = super::super::supervisor_hook_totals(&lost[..], target).unwrap();
            assert_eq!(streamed["hook_quality"], "unavailable-recorded-loss");
            assert_eq!(
                marker_quality,
                if index == 1 || index == 2 {
                    "unqualified-live-attach"
                } else {
                    "unavailable-recorded-loss"
                }
            );
        }
        assert!(
            super::super::supervisor_marker_observations(
                &attached[..],
                crate::measurements::ProcessIdentity {
                    pid: 42,
                    start_time_ticks: 124
                }
            )
            .is_err()
        );
        let offset = bytes.len() - 136 - 224;
        let mut forged = attached.clone();
        for marker_offset in [offset, offset + 112] {
            forged[marker_offset + HEADER + 48..marker_offset + HEADER + 56]
                .copy_from_slice(&1_240_000_000u64.to_le_bytes());
            forged[marker_offset + HEADER + 56..marker_offset + HEADER + 64]
                .copy_from_slice(&1_240_000_000u64.to_le_bytes());
        }
        assert!(super::super::supervisor_mixed_stream(&forged[..], target, |_| Ok(())).is_err());
        let mut invalid = bytes.clone();
        invalid[offset + HEADER + 40] = 9;
        assert!(decode(&invalid).is_err());
        let mut lossy = bytes.clone();
        let last = lossy.len() - 136;
        lossy[last + HEADER] = 1;
        assert!(decode(&lossy).is_err());
        assert!(decode_reader_with_losses(&lossy[..], true, |_, _, _| Ok(())).is_ok());
        let mut missing = bytes.clone();
        missing.drain(offset + 112..offset + 224);
        let final_offset = missing.len() - 136;
        missing[final_offset + 16..final_offset + 24].copy_from_slice(&85u64.to_le_bytes());
        assert!(decode_reader_with_losses(&missing[..], true, |_, _, _| Ok(())).is_err());
        missing[final_offset + HEADER] = 1;
        let partial = decode_reader_with_losses(&missing[..], true, |_, _, _| Ok(())).unwrap();
        assert_eq!(partial.replay_marker_status, "unavailable-recorded-loss");
    }

    #[test]
    fn replay_launch_v27_requires_matching_active_operation() {
        let version = 27;
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        let mut marker = [0u8; 80];
        for (index, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 84, &marker));
        let mut launch = [0u8; 96];
        for (index, value) in [
            0x4153_424cu64,
            1,
            1,
            2,
            3,
            4,
            99,
            100,
            1_230_000_000,
            1_230_000_000,
            21,
        ]
        .iter()
        .enumerate()
        {
            launch[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        launch[88..92].copy_from_slice(&42u32.to_le_bytes());
        launch[92..96].copy_from_slice(&42u32.to_le_bytes());
        bytes.extend(versioned_frame(version, 8, 85, &launch));
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 86, &marker));
        let mut final_body = [0u8; 104];
        final_body[40] = 1;
        bytes.extend(versioned_frame(version, 3, 87, &final_body));
        let mut launches = Vec::new();
        decode_supervisor_reader(
            &bytes[..],
            |_| Ok(()),
            |_| Ok(()),
            |_, _, _| Ok(()),
            |item| {
                launches.push(item.clone());
                Ok(())
            },
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(launches.len(), 1);
        let start = HEADER + 24 + 82 * (HEADER + 8) + (HEADER + 80) + HEADER;
        bytes[start + 32..start + 40].copy_from_slice(&8u64.to_le_bytes());
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn replay_child_v30_preserves_child_identity() {
        let version = 30;
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        let mut marker = [0u8; 80];
        for (i, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 84, &marker));
        let mut child = [0u8; 80];
        for (i, value) in [
            0x4153_4243u64,
            1,
            1,
            2,
            3,
            4,
            1_400_000_000,
            1_400_000_000,
            21,
        ]
        .iter()
        .enumerate()
        {
            child[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        child[72..76].copy_from_slice(&99u32.to_le_bytes());
        child[76..80].copy_from_slice(&99u32.to_le_bytes());
        bytes.extend(versioned_frame(version, 9, 85, &child));
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        bytes.extend(versioned_frame(version, 7, 86, &marker));
        let mut final_body = [0u8; 104];
        final_body[40] = 1;
        bytes.extend(versioned_frame(version, 3, 87, &final_body));
        let mut children = Vec::new();
        decode_supervisor_reader(
            &bytes[..],
            |_| Ok(()),
            |_| Ok(()),
            |_, _, _| Ok(()),
            |_| Ok(()),
            |child| {
                children.push(child.clone());
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(
            (children[0].pid, children[0].generation),
            (99, 1_400_000_000)
        );
    }

    #[test]
    fn replay_nonce_requires_v33_and_round_trips() {
        for version in [30, 33] {
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = versioned_frame(version, 1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = 1;
                bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
            }
            let mut nonce = [0u8; 88];
            for (index, word) in [
                0x4153_4250u64,
                1,
                1,
                2,
                0,
                2,
                77,
                1_230_000_000,
                1_230_000_000,
                20,
            ]
            .iter()
            .enumerate()
            {
                nonce[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
            }
            nonce[80..84].copy_from_slice(&42u32.to_le_bytes());
            nonce[84..88].copy_from_slice(&42u32.to_le_bytes());
            bytes.extend(versioned_frame(version, 10, 84, &nonce));
            let mut final_body = [0u8; 104];
            final_body[40] = 1;
            bytes.extend(versioned_frame(version, 3, 85, &final_body));
            let mut observed = Vec::new();
            let result = decode_supervisor_reader(
                &bytes[..],
                |_| Ok(()),
                |_| Ok(()),
                |_, _, _| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |item| {
                    observed.push(item.clone());
                    Ok(())
                },
            );
            if version == 30 {
                assert!(result.is_err());
            } else {
                result.unwrap();
                assert_eq!(observed.len(), 1);
                assert!(observed[0].parent);
                assert_eq!(observed[0].nonce, 77);
            }
        }
    }
    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        versioned_frame(4, kind, sequence, body)
    }
    fn versioned_frame(version: u16, kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; HEADER + body.len()];
        bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
        bytes[4..6].copy_from_slice(&version.to_le_bytes());
        bytes[6..8].copy_from_slice(&kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
        bytes[HEADER..].copy_from_slice(body);
        bytes
    }
    fn complete() -> Vec<u8> {
        complete_version(4)
    }
    fn complete_version(version: u16) -> Vec<u8> {
        let mut bytes = versioned_frame(version, 1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, id as u64 + 2, &receipt));
        }
        bytes.extend(versioned_frame(version, 3, 84, &[0; 48]));
        bytes
    }

    #[test]
    fn target_receipt_is_required_and_round_trips() {
        for version in [9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23] {
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[4..8].copy_from_slice(&1u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = versioned_frame(version, 1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = if matches!(version, 10 | 12 | 14 | 15 | 16 | 18 | 20..=23 | 25..=26 | 28..=29 | 31..=32 | 34..=35)
                    && id == 0
                {
                    2
                } else {
                    1
                };
                bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
            }
            let mut final_body = vec![
                0u8;
                if version >= 13 {
                    104
                } else if version >= 11 {
                    64
                } else {
                    48
                }
            ];
            final_body[40..48].copy_from_slice(&1u64.to_le_bytes());
            if version >= 11 {
                final_body[8..16].copy_from_slice(&4u64.to_le_bytes());
                final_body[16..24].copy_from_slice(&3u64.to_le_bytes());
                final_body[48..56].copy_from_slice(&3u64.to_le_bytes());
                final_body[56..64].copy_from_slice(&4u64.to_le_bytes());
            }
            bytes.extend(versioned_frame(version, 3, 84, &final_body));
            let expected = TargetReceipt {
                pid: 42,
                attach: true,
                start_ticks: 123,
                ticks_per_second: 100,
            };
            assert_eq!(ready_target(&bytes).unwrap(), expected);
            let decoded = decode_reader_events_with_losses(&bytes[..], true, |_| Ok(())).unwrap();
            assert_eq!(decoded.target, Some(expected));
            assert_eq!(
                decoded.shutdown_residuals,
                (version >= 11).then_some([3, 4])
            );
            assert_eq!(
                decoded.correlation_causes,
                (version >= 13).then_some([0; 5])
            );
            if version >= 11 {
                let final_offset = bytes.len() - final_body.len();
                let mut invalid = bytes.clone();
                invalid[final_offset + 16..final_offset + 24].fill(0);
                assert!(decode_reader_events_with_losses(&invalid[..], true, |_| Ok(())).is_err());
                let mut invalid = bytes.clone();
                invalid[final_offset + 8..final_offset + 16].fill(0);
                assert!(decode_reader_events_with_losses(&invalid[..], true, |_| Ok(())).is_err());
                if version >= 13 {
                    let mut invalid = bytes.clone();
                    invalid[final_offset + 64..final_offset + 72]
                        .copy_from_slice(&1u64.to_le_bytes());
                    assert!(
                        decode_reader_events_with_losses(&invalid[..], true, |_| Ok(())).is_err()
                    );
                    invalid[final_offset + 64..final_offset + 72]
                        .copy_from_slice(&u64::MAX.to_le_bytes());
                    assert!(
                        decode_reader_events_with_losses(&invalid[..], true, |_| Ok(())).is_err()
                    );
                    invalid[final_offset + 8..final_offset + 16]
                        .copy_from_slice(&5u64.to_le_bytes());
                    invalid[final_offset + 64..final_offset + 72]
                        .copy_from_slice(&1u64.to_le_bytes());
                    assert!(
                        decode_reader_events_with_losses(&invalid[..], true, |_| Ok(())).is_ok()
                    );
                }
            }
            bytes[HEADER + 4] = 2;
            assert!(ready(&bytes).is_err());
            assert!(decode(&bytes).is_err());
        }
    }

    #[test]
    fn versioned_exit_records_are_bounded_and_generation_qualified() {
        for version in 19..=26 {
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut prefix = versioned_frame(version, 1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = if matches!(version, 20..=23 | 25..=26 | 28..=29 | 31..=32 | 34..=35)
                    && id == 0
                {
                    2
                } else {
                    1
                };
                prefix.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
            }
            let mut exit = [0u8; 40];
            exit[0..4].copy_from_slice(&42u32.to_le_bytes());
            exit[4..8].copy_from_slice(&43u32.to_le_bytes());
            for (offset, value) in [(8, 123u64), (16, 1234), (24, 1200), (32, 5000)] {
                exit[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            let mut final_body = [0u8; 104];
            final_body[40] = 1;
            let mut bytes = prefix.clone();
            bytes.extend(versioned_frame(version, 6, 84, &exit));
            bytes.extend(versioned_frame(version, 3, 85, &final_body));
            let stream = decode(&bytes).unwrap();
            let mut supervisor_lifecycle = Vec::new();
            decode_supervisor_reader(
                &bytes[..],
                |_| Ok(()),
                |_| Ok(()),
                |sequence, fork, exit| {
                    supervisor_lifecycle.push((sequence, fork.is_some(), exit.is_some()));
                    Ok(())
                },
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(supervisor_lifecycle, vec![(84, false, true)]);
            assert_eq!(
                stream.exits,
                vec![Exit {
                    sequence: 84,
                    tgid: 42,
                    tid: 43,
                    start_ticks: 123,
                    start_boottime_ns: 1234,
                    process_start_boottime_ns: 1200,
                    exit_ns: 5000
                }]
            );
            let evidence = super::super::lifecycle_document(&stream, true);
            assert_eq!(evidence["records"][0]["task"]["tid"], 43);
            assert_eq!(
                evidence["records"][0]["task"]["process_start_boottime_ns"],
                1200
            );
            assert_eq!(evidence["quality"]["live_attach"], true);
            assert_eq!(evidence["exec_events"], "unavailable");
            for offset in [0, 4, 8, 16, 24, 32] {
                let mut invalid = exit;
                invalid[offset..offset + if offset < 8 { 4 } else { 8 }].fill(0);
                let mut candidate = prefix.clone();
                candidate.extend(versioned_frame(version, 6, 84, &invalid));
                candidate.extend(versioned_frame(version, 3, 85, &final_body));
                assert!(decode(&candidate).is_err());
            }
            let mut duplicate = prefix.clone();
            duplicate.extend(versioned_frame(version, 6, 84, &exit));
            duplicate.extend(versioned_frame(version, 6, 85, &exit));
            duplicate.extend(versioned_frame(version, 3, 86, &final_body));
            assert_eq!(
                decode(&duplicate).unwrap().lifecycle,
                LifecycleConsistency::Contradictory
            );
            final_body[0] = 1;
            let mut lossy = prefix;
            lossy.extend(versioned_frame(version, 6, 84, &exit));
            lossy.extend(versioned_frame(version, 3, 85, &final_body));
            assert!(decode(&lossy).is_err());
            assert_eq!(
                decode_reader_events_with_losses(&lossy[..], true, |_| Ok(()))
                    .unwrap()
                    .losses[0],
                1
            );
        }
        let mut legacy = complete_version(4);
        legacy.truncate(legacy.len() - 80);
        legacy.extend(versioned_frame(4, 6, 84, &[0; 40]));
        legacy.extend(versioned_frame(4, 3, 85, &[0; 48]));
        assert!(decode(&legacy).is_err());
    }

    #[test]
    fn exit_frame_count_limit_preserves_totals_and_marks_identity_overflow() {
        let version = 19;
        let mut target = [0u8; 24];
        target[0..4].copy_from_slice(&100_000u32.to_le_bytes());
        target[8..16].copy_from_slice(&1u64.to_le_bytes());
        target[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &target);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        for index in 0..=MAX_EXITS {
            let mut exit = [0u8; 40];
            exit[0..4].copy_from_slice(&42u32.to_le_bytes());
            exit[4..8].copy_from_slice(&(index as u32 + 1).to_le_bytes());
            for (offset, value) in [
                (8, 1u64),
                (16, 10_000_000),
                (24, 10_000_000),
                (32, 20_000_000),
            ] {
                exit[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            bytes.extend(versioned_frame(version, 6, index as u64 + 84, &exit));
        }
        let mut terminal = [0u8; 104];
        terminal[40] = 1;
        bytes.extend(versioned_frame(
            version,
            3,
            MAX_EXITS as u64 + 85,
            &terminal,
        ));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.total_exits, MAX_EXITS as u64 + 1);
        assert_eq!(stream.exits.len(), MAX_EXITS);
        assert_eq!(stream.lifecycle, LifecycleConsistency::Overflow);
        let evidence = super::super::lifecycle_document(&stream, false);
        assert_eq!(evidence["observed_exits"], MAX_EXITS as u64 + 1);
        assert_eq!(evidence["unretained_exits"], MAX_EXITS as u64 + 1 - 128);
    }

    #[test]
    fn lifecycle_fork_limit_rejects_excess_without_consistency_receipt() {
        let version = 19;
        let mut target = [0u8; 24];
        target[0..4].copy_from_slice(&100_000u32.to_le_bytes());
        target[8..16].copy_from_slice(&1u64.to_le_bytes());
        target[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &target);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        for index in 0..=MAX_FORKS {
            let mut fork = [0u8; 56];
            for (offset, value) in [
                (0, 100_000u32),
                (4, 100_000),
                (8, index as u32 + 1),
                (12, index as u32 + 1),
            ] {
                fork[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            for (offset, value) in [
                (16, 1u64),
                (24, 1),
                (32, 20_000_000),
                (40, 10_000_000),
                (48, 10_000_000),
            ] {
                fork[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            bytes.extend(versioned_frame(version, 5, index as u64 + 84, &fork));
        }
        let error = decode(&bytes).unwrap_err();
        assert!(error.contains("process-lineage bound exceeded"), "{error}");
    }

    #[test]
    fn apparmor_lifecycle_fork_preserves_missing_leader_generation() {
        let version = 19;
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = versioned_frame(version, 1, 1, &identity);
        for id in 0..82u16 {
            let mut receipt = [0u8; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(versioned_frame(version, 4, u64::from(id) + 2, &receipt));
        }
        let mut final_body = [0u8; 104];
        final_body[40] = 1;
        bytes.extend(versioned_frame(version, 3, 84, &final_body));
        let mut stream = decode(&bytes).unwrap();
        stream.forks.push(Fork {
            parent_tgid: 10,
            parent_tid: 11,
            child_tgid: 20,
            child_tid: 20,
            parent_start_ticks: 100,
            child_start_ticks: 200,
            parent_start_boottime_ns: Some(1000),
            child_start_boottime_ns: Some(2000),
            fork_ns: 3000,
        });
        let evidence = super::super::lifecycle_document(&stream, false);
        assert!(evidence["records"][0]["parent"]["process_start_boottime_ns"].is_null());
        assert_eq!(
            evidence["records"][0]["child"]["process_start_boottime_ns"],
            2000
        );
        assert_eq!(evidence["missing_generation_records"], 1);
        assert_eq!(evidence["causal_ownership"], "unknown");
        stream.version = 18;
        assert_eq!(
            super::super::lifecycle_document(&stream, false)["status"],
            "unavailable"
        );
    }

    #[test]
    fn lifecycle_consistency_preserves_unknown_and_detects_conflicts() {
        let mut check = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        let fork = Fork {
            parent_tgid: 1,
            parent_tid: 1,
            child_tgid: 2,
            child_tid: 2,
            parent_start_ticks: 1,
            child_start_ticks: 2,
            parent_start_boottime_ns: Some(11),
            child_start_boottime_ns: Some(22),
            fork_ns: 30,
        };
        check.fork(&fork);
        check.task(2, 2, 2, 22, 40, true);
        assert_eq!(
            check.result(19, false),
            LifecycleConsistency::ObservedConsistent
        );
        assert_eq!(check.result(19, true), LifecycleConsistency::LiveAttach);
        check.task(2, 2, 2, 22, 41, false);
        assert_eq!(check.result(19, false), LifecycleConsistency::Contradictory);
        let mut wrong = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        wrong.task(2, 2, 2, 22, 25, true);
        wrong.fork(&fork);
        assert_eq!(wrong.result(19, false), LifecycleConsistency::Contradictory);
        let mut mismatch = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        mismatch.fork(&fork);
        mismatch.task(2, 3, 2, 22, 40, false);
        assert_eq!(
            mismatch.result(19, false),
            LifecycleConsistency::Contradictory
        );
        let mut reused = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        reused.fork(&fork);
        reused.task(2, 2, 2, 22, 40, true);
        reused.task(2, 2, 3, 33, 50, false);
        assert_eq!(
            reused.result(19, false),
            LifecycleConsistency::ObservedConsistent
        );
        let mut duplicate = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        duplicate.fork(&fork);
        duplicate.fork(&fork);
        assert_eq!(
            duplicate.result(19, false),
            LifecycleConsistency::Contradictory
        );
        let mut delayed = LifecycleCheck {
            root: 1,
            root_ticks: 1,
            ..Default::default()
        };
        delayed.fork(&fork);
        delayed.task(2, 2, 2, 22, 40, true);
        delayed.task(2, 2, 3, 33, 50, false);
        delayed.task(2, 2, 2, 22, 35, false);
        assert_eq!(
            delayed.result(19, false),
            LifecycleConsistency::AmbiguousOrder
        );
    }

    #[test]
    fn opt_in_real_exit_capture_decodes_with_consistency() {
        let Some(path) = std::env::var_os("ASB_TEST_APPARMOR_EXIT_CAPTURE") else {
            return;
        };
        let stream = decode_reader(std::fs::File::open(path).unwrap()).unwrap();
        assert_eq!(stream.version, 19);
        assert!(stream.total_exits >= 2 && !stream.forks.is_empty());
        assert_eq!(stream.lifecycle, LifecycleConsistency::ObservedConsistent);
    }

    #[test]
    fn opt_in_real_replay_capture_decodes_nonce_observations() {
        let Some(path) = std::env::var_os("ASB_TEST_APPARMOR_REPLAY_CAPTURE") else {
            return;
        };
        let mut nonces = Vec::new();
        let stream = decode_supervisor_reader(
            std::fs::File::open(path).unwrap(),
            |_| Ok(()),
            |_| Ok(()),
            |_, _, _| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |item| {
                nonces.push(item.clone());
                Ok(())
            },
        )
        .unwrap();
        assert!((33..=35).contains(&stream.version));
        assert_eq!(nonces.len(), 2);
        assert!(nonces[0].parent && !nonces[1].parent);
        assert_eq!(nonces[0].nonce, nonces[1].nonce);
        assert!(nonces[0].sequence < nonces[1].sequence);
    }

    #[test]
    fn buffered_decoder_handles_short_reads_and_reduces_source_calls() {
        struct Counted<'a> {
            bytes: &'a [u8],
            calls: usize,
            max: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                let count = self.bytes.len().min(out.len()).min(self.max);
                out[..count].copy_from_slice(&self.bytes[..count]);
                self.bytes = &self.bytes[count..];
                Ok(count)
            }
        }
        let bytes = complete();
        let mut full = Counted {
            bytes: &bytes,
            calls: 0,
            max: usize::MAX,
        };
        assert_eq!(decode_reader(&mut full).unwrap().receipts.len(), 82);
        assert!(full.calls <= 3, "unexpected reads: {}", full.calls);
        let mut short = Counted {
            bytes: &bytes,
            calls: 0,
            max: 3,
        };
        assert_eq!(decode_reader(&mut short).unwrap().receipts.len(), 82);
        for invalid in [
            bytes[..bytes.len() - 1].to_vec(),
            {
                let mut lost = bytes.clone();
                let end = lost.len() - 48;
                lost[end] = 1;
                lost
            },
            {
                let mut corrupt = bytes.clone();
                corrupt[0] = 0;
                corrupt
            },
        ] {
            let mut input = Counted {
                bytes: &invalid,
                calls: 0,
                max: 3,
            };
            assert!(decode_reader(&mut input).is_err());
        }
    }

    #[test]
    fn complete_empty_stream() {
        assert_eq!(decode(&complete()).unwrap().receipts.len(), 82);
    }

    #[test]
    fn partial_receipts_require_attached_hooks_and_qualified_events() {
        let mut bytes = complete_version(8);
        let outcome = bytes.len() - 8;
        bytes[outcome] = 1;
        for id in 0..82 {
            bytes[HEADER + id * (HEADER + 8) + HEADER + 2] = 2;
        }
        assert!(ready(&bytes).is_err());
        assert!(decode(&bytes).is_err());
        bytes[HEADER + (HEADER + 8) + HEADER + 2] = 1;
        assert!(ready(&bytes).unwrap());
        assert_eq!(decode(&bytes).unwrap().receipts[&1], 1);
        bytes[HEADER + HEADER + 2] = 1;
        assert!(ready(&bytes).is_err());
        assert!(decode(&bytes).is_err());
        bytes[HEADER + HEADER + 2] = 2;
        bytes.truncate(bytes.len() - 80);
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
        assert_eq!(decode(&bytes).unwrap().total_events, 1);
        let event_start = bytes.len() - 80 - 128;
        bytes[event_start + HEADER] = 2;
        assert!(decode(&bytes).is_err());
        bytes[event_start + HEADER] = 1;
        bytes[event_start + HEADER + 42] = 0;
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn terminal_ring_poll_is_versioned_and_never_accepts_failure_as_empty() {
        for version in 4..=6 {
            assert_eq!(
                decode(&complete_version(version))
                    .unwrap()
                    .terminal_ring_poll_zero,
                None
            );
        }
        let mut bytes = complete_version(7);
        let outcome = bytes.len() - 8;
        assert!(decode(&bytes).is_err());
        bytes[outcome] = 1;
        assert_eq!(decode(&bytes).unwrap().terminal_ring_poll_zero, Some(true));
        assert!(ready(&bytes).unwrap());
        bytes.extend(versioned_frame(7, 3, 85, &[0; 48]));
        assert!(decode(&bytes).is_err());
        bytes.truncate(bytes.len() - 80);
        bytes[outcome] = 2;
        assert!(decode(&bytes).is_err());
        bytes[outcome] = 3;
        assert!(decode(&bytes).is_err());
        bytes[outcome] = 1;
        bytes[outcome - 8] = 1;
        assert!(decode(&bytes).is_err());
        bytes.truncate(bytes.len() - 1);
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn v6_preserves_process_and_thread_generations() {
        let mut bytes = complete_version(6);
        bytes.truncate(bytes.len() - 80);
        let mut hook = [0u8; 96];
        hook[0..2].copy_from_slice(&1u16.to_le_bytes());
        hook[4..8].copy_from_slice(&12u32.to_le_bytes());
        hook[8..12].copy_from_slice(&13u32.to_le_bytes());
        hook[16..24].copy_from_slice(&3u64.to_le_bytes());
        hook[24..32].copy_from_slice(&10u64.to_le_bytes());
        hook[32..40].copy_from_slice(&11u64.to_le_bytes());
        hook[80..88].copy_from_slice(&123u64.to_le_bytes());
        hook[88..96].copy_from_slice(&100u64.to_le_bytes());
        bytes.extend(versioned_frame(6, 2, 84, &hook));
        bytes.extend(versioned_frame(6, 3, 85, &[0; 48]));
        let mut observed = Vec::new();
        decode_reader_events(bytes.as_slice(), |event| {
            observed.push(event.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(observed[0].start_boottime_ns, Some(123));
        assert_eq!(observed[0].process_start_boottime_ns, Some(100));
        let offset = bytes.len() - 80 - 8;
        bytes[offset..offset + 8].fill(0);
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn v5_preserves_full_task_generations_and_rejects_bad_witnesses() {
        let mut bytes = complete_version(5);
        assert!(ready(&bytes).unwrap());
        bytes.truncate(bytes.len() - 80);
        let mut hook = [0u8; 88];
        hook[0..2].copy_from_slice(&1u16.to_le_bytes());
        hook[4..8].copy_from_slice(&12u32.to_le_bytes());
        hook[8..12].copy_from_slice(&13u32.to_le_bytes());
        hook[16..24].copy_from_slice(&3u64.to_le_bytes());
        hook[24..32].copy_from_slice(&10u64.to_le_bytes());
        hook[32..40].copy_from_slice(&11u64.to_le_bytes());
        hook[80..88].copy_from_slice(&123456789u64.to_le_bytes());
        let event_at = bytes.len();
        bytes.extend(versioned_frame(5, 2, 84, &hook));
        let mut audit = [0u8; 640];
        audit[..80].copy_from_slice(&hook[..80]);
        audit[0..2].fill(0);
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[632..640].copy_from_slice(&123456789u64.to_le_bytes());
        bytes.extend(versioned_frame(5, 2, 85, &audit));
        let mut fork = [0u8; 56];
        for (offset, value) in [(0, 12u32), (4, 13), (8, 14), (12, 14)] {
            fork[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (16, 3u64),
            (24, 4),
            (32, 12),
            (40, 123456789),
            (48, 123456790),
        ] {
            fork[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let fork_at = bytes.len();
        bytes.extend(versioned_frame(5, 5, 86, &fork));
        bytes.extend(versioned_frame(5, 3, 87, &[0; 48]));
        let mut observed = Vec::new();
        let stream = decode_reader_events(&bytes[..], |event| {
            observed.push(event.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[0].start_boottime_ns, Some(123456789));
        assert_eq!(observed[1].start_boottime_ns, Some(123456789));
        assert_eq!(stream.forks[0].parent_start_boottime_ns, Some(123456789));
        assert_eq!(stream.forks[0].child_start_boottime_ns, Some(123456790));

        let mut invalid = bytes.clone();
        invalid[event_at + HEADER + 80..event_at + HEADER + 88].fill(0);
        assert!(decode(&invalid).is_err());
        let mut invalid = bytes.clone();
        invalid[fork_at + HEADER + 48..fork_at + HEADER + 56].fill(0);
        assert!(decode(&invalid).is_err());
        let mut mixed = bytes.clone();
        mixed[event_at + 4..event_at + 6].copy_from_slice(&4u16.to_le_bytes());
        assert!(decode(&mixed).is_err());
        let mut mixed = bytes.clone();
        mixed[HEADER + 4..HEADER + 6].copy_from_slice(&4u16.to_le_bytes());
        assert!(ready(&mixed).is_err());
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    }
    #[test]
    fn fork_frames_preserve_lifetimes_and_reject_invalid_identity() {
        let mut body = [0u8; 40];
        for (offset, value) in [(0, 10u32), (4, 10), (8, 20), (12, 20)] {
            body[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [(16, 1u64), (24, 2), (32, 150)] {
            body[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut bytes = complete();
        bytes.truncate(bytes.len() - 80);
        bytes.extend(frame(5, 84, &body));
        bytes.extend(frame(3, 85, &[0; 48]));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.forks.len(), 1);
        assert_eq!(stream.forks[0].child_start_ticks, 2);
        assert_eq!(stream.forks[0].parent_start_boottime_ns, None);
        assert_eq!(stream.forks[0].child_start_boottime_ns, None);
        assert_eq!(stream.forks[0].fork_ns, 150);
        let mut lifecycle = Vec::new();
        let result = super::super::supervisor_mixed_stream(
            &bytes[..],
            crate::measurements::ProcessIdentity {
                pid: 10,
                start_time_ticks: 1,
            },
            |record| {
                if let crate::measurements::SupervisorStreamRecord::Lifecycle(record) = record {
                    lifecycle.push((record.parent_generation, record.child_generation));
                }
                Ok(())
            },
        );
        assert!(result.is_err(), "legacy v4 has no capture target receipt");
        assert_eq!(lifecycle, vec![(0, 0)]);
        body[12..16].copy_from_slice(&10u32.to_le_bytes());
        let mut invalid = complete();
        invalid.truncate(invalid.len() - 80);
        invalid.extend(frame(5, 84, &body));
        invalid.extend(frame(3, 85, &[0; 48]));
        assert!(decode(&invalid).is_err());
    }
    #[test]
    fn compact_hook_frames_are_counted_and_never_treated_as_audit_text() {
        let mut bytes = complete();
        bytes.truncate(bytes.len() - 80);
        let mut body = [0u8; 80];
        body[0..2].copy_from_slice(&1u16.to_le_bytes());
        body[4..8].copy_from_slice(&12u32.to_le_bytes());
        body[8..12].copy_from_slice(&12u32.to_le_bytes());
        body[16..24].copy_from_slice(&1u64.to_le_bytes());
        body[24..32].copy_from_slice(&10u64.to_le_bytes());
        body[32..40].copy_from_slice(&11u64.to_le_bytes());
        bytes.extend(frame(2, 84, &body));
        bytes.extend(frame(3, 85, &[0; 48]));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.total_events, 1);
        assert_eq!(stream.hook_counts.get(&1), Some(&1));
        assert!(stream.events.is_empty());
        let mut full = [0u8; 632];
        full[..80].copy_from_slice(&body);
        let mut legacy = complete();
        legacy.truncate(legacy.len() - 80);
        legacy.extend(frame(2, 84, &full));
        legacy.extend(frame(3, 85, &[0; 48]));
        assert_eq!(decode(&legacy).unwrap().total_events, 1);
        full[80] = 1;
        let mut invalid_full = complete();
        invalid_full.truncate(invalid_full.len() - 80);
        invalid_full.extend(frame(2, 84, &full));
        invalid_full.extend(frame(3, 85, &[0; 48]));
        assert!(decode(&invalid_full).is_err());
        body[0..2].copy_from_slice(&0u16.to_le_bytes());
        let mut invalid = complete();
        invalid.truncate(invalid.len() - 80);
        invalid.extend(frame(2, 84, &body));
        invalid.extend(frame(3, 85, &[0; 48]));
        assert!(decode(&invalid).is_err());
        bytes.pop();
        assert!(decode(&bytes).is_err());
    }
    #[test]
    fn callback_receives_complete_compact_and_audit_records() {
        let mut bytes = complete();
        bytes.truncate(bytes.len() - 80);
        let mut hook = [0u8; 80];
        hook[0..2].copy_from_slice(&1u16.to_le_bytes());
        hook[4..8].copy_from_slice(&12u32.to_le_bytes());
        hook[8..12].copy_from_slice(&13u32.to_le_bytes());
        hook[16..24].copy_from_slice(&3u64.to_le_bytes());
        hook[24..32].copy_from_slice(&10u64.to_le_bytes());
        hook[32..40].copy_from_slice(&11u64.to_le_bytes());
        bytes.extend(frame(2, 84, &hook));
        let mut audit = [0u8; 632];
        audit[4..8].copy_from_slice(&12u32.to_le_bytes());
        audit[8..12].copy_from_slice(&13u32.to_le_bytes());
        audit[16..24].copy_from_slice(&3u64.to_le_bytes());
        audit[24..32].copy_from_slice(&12u64.to_le_bytes());
        audit[32..40].copy_from_slice(&13u64.to_le_bytes());
        audit[40..42].copy_from_slice(&1u16.to_le_bytes());
        audit[80..84].copy_from_slice(b"open");
        bytes.extend(frame(2, 85, &audit));
        bytes.extend(frame(3, 86, &[0; 48]));
        let mut observed = Vec::new();
        let stream = decode_reader_events(&bytes[..], |event| {
            observed.push(event.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(stream.total_events, 2);
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[0].start_boottime_ns, None);
        assert_eq!(observed[1].start_boottime_ns, None);
        assert_eq!(
            (observed[0].id, observed[0].tid, observed[0].start_ticks),
            (1, 13, 3)
        );
        assert_eq!(observed[1].audit_op.as_deref(), Some("open"));
        assert!(
            decode_reader_events(&bytes[..], |_| Err("detail limit exceeded".into()))
                .unwrap_err()
                .contains("detail limit exceeded")
        );
    }
    #[test]
    fn audit_fields_are_bounded_and_truncation_is_not_a_literal() {
        let mut bytes = complete();
        bytes.truncate(bytes.len() - 80);
        let mut body = [0u8; 632];
        body[4..8].copy_from_slice(&12u32.to_le_bytes());
        body[8..12].copy_from_slice(&12u32.to_le_bytes());
        body[16..24].copy_from_slice(&1u64.to_le_bytes());
        body[24..32].copy_from_slice(&10u64.to_le_bytes());
        body[32..40].copy_from_slice(&11u64.to_le_bytes());
        body[40..42].copy_from_slice(&1u16.to_le_bytes());
        body[80..84].copy_from_slice(b"open");
        body[112..120].copy_from_slice(b"/tmp/foo");
        body[368..372].copy_from_slice(&1u32.to_le_bytes());
        body[372..376].copy_from_slice(&1u32.to_le_bytes());
        body[376..396].copy_from_slice(b"asb-observe-complain");
        body[504..508].copy_from_slice(b"root");
        bytes.extend(frame(2, 84, &body));
        bytes.extend(frame(3, 85, &[0; 48]));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.events[0].audit_op.as_deref(), Some("open"));
        assert_eq!(stream.events[0].audit_name.as_deref(), Some("/tmp/foo"));
        assert_eq!(
            stream.events[0].profile_name.as_deref(),
            Some("asb-observe-complain")
        );
        assert_eq!(stream.events[0].profile_namespace.as_deref(), Some("root"));
        assert_eq!(stream.events[0].profile_mode, Some(1));
        let mut unknown = body;
        unknown[368..372].copy_from_slice(&0u32.to_le_bytes());
        let mut unknown_stream = complete();
        unknown_stream.truncate(unknown_stream.len() - 80);
        unknown_stream.extend(frame(2, 84, &unknown));
        unknown_stream.extend(frame(3, 85, &[0; 48]));
        assert!(
            decode(&unknown_stream).unwrap().events[0]
                .profile_name
                .is_none()
        );
        // A 127-byte name fills the payload and terminates in the final byte.
        // The helper marks it unknown because it cannot distinguish exact fit
        // from truncation, even though a bounded UTF-8 string is present.
        let mut long = body;
        long[368..372].copy_from_slice(&0u32.to_le_bytes());
        long[376..503].fill(b'x');
        long[503] = 0;
        let mut long_stream = complete();
        long_stream.truncate(long_stream.len() - 80);
        long_stream.extend(frame(2, 84, &long));
        long_stream.extend(frame(3, 85, &[0; 48]));
        assert!(
            decode(&long_stream).unwrap().events[0]
                .profile_name
                .is_none()
        );
        let mut invalid_text = [0u8; 128];
        invalid_text[0] = 0;
        invalid_text[127] = 1;
        assert!(audit_text(&invalid_text, false).is_err());
        let mut bad = body;
        bad[368..372].copy_from_slice(&2u32.to_le_bytes());
        let mut invalid_stream = complete();
        invalid_stream.truncate(invalid_stream.len() - 80);
        invalid_stream.extend(frame(2, 84, &bad));
        invalid_stream.extend(frame(3, 85, &[0; 48]));
        assert!(decode(&invalid_stream).is_err());
        let mut truncated = body;
        truncated[42..44].copy_from_slice(&32u16.to_le_bytes());
        let detail = audit_text(&truncated[112..368], true).unwrap();
        assert_eq!(detail.prefix.as_deref(), Some("/tmp/foo"));
        assert_eq!(detail.status, "read_error_or_full_buffer");
        assert_eq!(detail.complete(), None);
        let mut invalid = [0u8; 32];
        invalid[0] = 0xff;
        let detail = audit_text(&invalid, false).unwrap();
        assert_eq!(detail.prefix, None);
        assert_eq!(detail.status, "invalid_utf8");
        assert_eq!(detail.complete(), None);
        let empty = audit_text(&[0; 32], false).unwrap();
        assert_eq!(empty.status, "empty_or_unavailable");
        assert_eq!(empty.complete(), None);
        let flagged_empty = audit_text(&[0; 32], true).unwrap();
        assert_eq!(flagged_empty.status, "read_error_or_full_buffer");
        assert_eq!(flagged_empty.prefix, None);
        let mut exact_or_truncated = [b'x'; 32];
        exact_or_truncated[31] = 0;
        let detail = audit_text(&exact_or_truncated, true).unwrap();
        assert_eq!(
            detail.prefix.as_deref(),
            Some("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        );
        assert_eq!(detail.status, "read_error_or_full_buffer");
        assert_eq!(detail.complete(), None);
    }
    #[test]
    fn capped_details_keep_total_counts_and_validate_later_events() {
        let mut bytes = complete();
        bytes.truncate(bytes.len() - 80);
        let mut body = [0u8; 632];
        body[4..8].copy_from_slice(&12u32.to_le_bytes());
        body[8..12].copy_from_slice(&12u32.to_le_bytes());
        body[16..24].copy_from_slice(&1u64.to_le_bytes());
        body[24..32].copy_from_slice(&10u64.to_le_bytes());
        body[32..40].copy_from_slice(&11u64.to_le_bytes());
        body[40..42].copy_from_slice(&1u16.to_le_bytes());
        for index in 0..=MAX_EVENT_DETAILS {
            bytes.extend(frame(2, 84 + index as u64, &body));
        }
        bytes.extend(frame(3, 85 + MAX_EVENT_DETAILS as u64, &[0; 48]));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.events.len(), MAX_EVENT_DETAILS);
        assert_eq!(stream.total_events, (MAX_EVENT_DETAILS + 1) as u64);
        assert_eq!(stream.hook_counts.get(&0), Some(&stream.total_events));

        let last_event = bytes.len() - 80 - 664;
        bytes[last_event + HEADER + 80..last_event + HEADER + 112].fill(b'x');
        assert!(decode(&bytes).is_err());
    }
    #[test]
    fn missing_or_failed_receipt() {
        let mut bytes = complete();
        bytes[HEADER + HEADER + 2] = 3;
        assert!(ready(&bytes).is_err());
        bytes[HEADER + HEADER + 2] = 1;
        bytes.truncate(bytes.len() - 80);
        assert!(decode(&bytes).is_err());
    }
    #[test]
    fn loss_and_sequence_are_rejected() {
        let mut bytes = complete();
        let end = bytes.len() - 48;
        bytes[end] = 1;
        assert!(decode(&bytes).is_err());
        let incomplete = decode_reader_events_with_losses(&bytes[..], true, |_| Ok(())).unwrap();
        assert_eq!(incomplete.losses[0], 1);
        bytes[end] = 0;
        bytes[16] = 2;
        assert!(decode(&bytes).is_err());
    }
}
