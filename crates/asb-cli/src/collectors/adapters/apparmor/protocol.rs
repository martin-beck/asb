//! Bounded AppArmor CO-RE wire decoder. An incomplete stream never authorizes
//! an observed-complete result.
use std::collections::BTreeMap;
use std::io::Read;

pub(super) const MAX_BYTES: usize = crate::measurements::MAX_PRODUCER_STREAM_BYTES as usize;
pub(super) const MAX_EVENT_DETAILS: usize = 4_096;
const MAX_FORKS: usize = 65_536;
const HEADER: usize = 32;
const HOOKS: u16 = 81;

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

#[derive(Debug)]
pub(super) struct Stream {
    pub version: u16,
    pub target: Option<TargetReceipt>,
    pub events: Vec<Event>,
    pub forks: Vec<Fork>,
    pub receipts: BTreeMap<u16, u8>,
    pub losses: [u64; 5],
    pub shutdown_residuals: Option<[u64; 2]>,
    pub correlation_causes: Option<[u64; 5]>,
    pub terminal_ring_poll_zero: Option<bool>,
    pub total_events: u64,
    pub hook_counts: BTreeMap<u16, u64>,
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

pub(super) fn ready(prefix: &[u8]) -> Result<bool, String> {
    if prefix.len() < HEADER {
        return Ok(false);
    }
    let version = number(prefix, 4, 2);
    if number(prefix, 0, 4) != 0x4153_4c4c
        || !matches!(version, 4..=16 | 18)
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
            || if matches!(version, 8 | 10 | 12 | 14 | 15 | 16 | 18) {
                !matches!(frame[HEADER + 2], 1..=3)
            } else {
                frame[HEADER + 2] != 1
            }
            || (matches!(version, 8 | 10 | 12 | 14 | 15 | 16 | 18)
                && i == 0
                && frame[HEADER + 2] != 2)
            || frame[HEADER + 3..HEADER + 8] != [0; 5]
        {
            return Err(format!("AppArmor hook/audit receipt {i} is not attached"));
        }
    }
    if matches!(version, 8 | 10 | 12 | 14 | 15 | 16 | 18)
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
    mut observe: impl FnMut(&Event) -> Result<(), String>,
) -> Result<Stream, String> {
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, reader);
    let mut consumed = 0usize;
    let mut sequence = 0;
    let mut version = None;
    let mut target = None;
    let mut receipts = BTreeMap::new();
    let mut events = Vec::new();
    let mut forks = Vec::new();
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
            .checked_add(length)
            .ok_or("AppArmor capture size overflow")?;
        if consumed > MAX_BYTES {
            return Err("AppArmor capture exceeds the 4 GiB supported producer bound".into());
        }
        let mut payload = [0u8; 648];
        reader
            .read_exact(&mut payload[..length - HEADER])
            .map_err(|_| "truncated AppArmor frame body")?;
        let body = &payload[..length - HEADER];
        match kind {
            1 if sequence == 1 => {
                if frame_version >= 9 {
                    target = Some(target_receipt(body)?);
                }
            }
            4 if sequence <= 83 && losses.is_none() => {
                let id = number(body, 0, 2) as u16;
                if id > HOOKS
                    || id as u64 != sequence - 2
                    || if matches!(frame_version, 8 | 10 | 12 | 14 | 15 | 16 | 18) {
                        !matches!(body[2], 1..=3)
                    } else {
                        body[2] != 1
                    }
                    || (matches!(frame_version, 8 | 10 | 12 | 14 | 15 | 16 | 18)
                        && id == 0
                        && body[2] != 2)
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
                                6..=16 | 18 => 680,
                                5 => 672,
                                _ => 664,
                            })
                    || (id != 0 && frame_version == 5 && length != 120)
                    || (id != 0 && frame_version >= 6 && length != 128)
                    || receipts.get(&id) != Some(&1)
                    || (matches!(frame_version, 8 | 10 | 12 | 14 | 15 | 16 | 18)
                        && (id == 0 || flags & 4 == 0))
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
                    unqualified_return: matches!(frame_version, 8 | 10 | 12 | 14 | 15 | 16 | 18),
                    values: std::array::from_fn(|i| number(body, 48 + i * 8, 8)),
                    audit_op,
                    audit_name,
                    audit_op_detail,
                    audit_name_detail,
                    profile_name,
                    profile_namespace,
                    profile_mode,
                };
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
                forks.push(fork);
            }
            3 if sequence > 83 && losses.is_none() => {
                terminal_ring_poll_zero = match (frame_version, number(body, 40, 8)) {
                    (4..=6, 0) => None,
                    (7..=16 | 18, 1) => Some(true),
                    (7..=16 | 18, 2) => Some(false),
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
        || (matches!(version, Some(8 | 10 | 12 | 14 | 15 | 16 | 18))
            && !receipts.iter().any(|(id, status)| *id != 0 && *status == 1))
    {
        return Err("AppArmor stream lacks complete receipts/final integrity".into());
    }
    Ok(Stream {
        version: version.unwrap() as u16,
        target,
        events,
        forks,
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
        for version in [9, 10, 11, 12, 13, 14, 15, 16, 18] {
            let mut identity = [0u8; 24];
            identity[0..4].copy_from_slice(&42u32.to_le_bytes());
            identity[4..8].copy_from_slice(&1u32.to_le_bytes());
            identity[8..16].copy_from_slice(&123u64.to_le_bytes());
            identity[16..24].copy_from_slice(&100u64.to_le_bytes());
            let mut bytes = versioned_frame(version, 1, 1, &identity);
            for id in 0..82u16 {
                let mut receipt = [0u8; 8];
                receipt[0..2].copy_from_slice(&id.to_le_bytes());
                receipt[2] = if matches!(version, 10 | 12 | 14 | 15 | 16 | 18) && id == 0 {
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
