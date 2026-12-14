//! Bounded AppArmor CO-RE wire decoder. An incomplete stream never authorizes
//! an observed-complete result.
use std::collections::BTreeMap;

pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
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
    pub entry_ns: u64,
    pub exit_ns: u64,
    pub operation: u16,
    pub flags: u16,
    pub values: [u64; 4],
}

#[derive(Debug)]
pub(super) struct Stream {
    pub events: Vec<Event>,
    pub receipts: BTreeMap<u16, u8>,
    pub losses: [u64; 5],
}

fn number(bytes: &[u8], offset: usize, len: usize) -> u64 {
    let mut buffer = [0; 8];
    buffer[..len].copy_from_slice(&bytes[offset..offset + len]);
    u64::from_le_bytes(buffer)
}

pub(super) fn ready(prefix: &[u8]) -> Result<bool, String> {
    if prefix.len() < HEADER {
        return Ok(false);
    }
    if number(prefix, 0, 4) != 0x4153_4c4c
        || number(prefix, 4, 2) != 1
        || number(prefix, 6, 2) != 1
        || number(prefix, 8, 4) != HEADER as u64
        || number(prefix, 12, 4) != 0
        || number(prefix, 16, 8) != 1
        || number(prefix, 24, 8) == 0
    {
        return Err("invalid AppArmor CO-RE ready frame".into());
    }
    let required = HEADER + 82 * (HEADER + 8);
    if prefix.len() < required {
        return Ok(false);
    }
    for i in 0..82 {
        let at = HEADER + i * (HEADER + 8);
        let frame = &prefix[at..at + HEADER + 8];
        if number(frame, 0, 4) != 0x4153_4c4c
            || number(frame, 4, 2) != 1
            || number(frame, 6, 2) != 4
            || number(frame, 8, 4) != 40
            || number(frame, 12, 4) != 0
            || number(frame, 16, 8) != (i + 2) as u64
            || number(frame, 24, 8) == 0
            || number(frame, HEADER, 2) != i as u64
            || frame[HEADER + 2] != 1
            || frame[HEADER + 3..HEADER + 8] != [0; 5]
        {
            return Err(format!("AppArmor hook/audit receipt {i} is not attached"));
        }
    }
    Ok(true)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Stream, String> {
    if bytes.len() > MAX_BYTES || !ready(bytes)? {
        return Err("AppArmor CO-RE startup receipts are incomplete".into());
    }
    let mut cursor = 0;
    let mut sequence = 0;
    let mut receipts = BTreeMap::new();
    let mut events = Vec::new();
    let mut losses = None;
    while cursor < bytes.len() {
        if bytes.len() - cursor < HEADER {
            return Err("truncated AppArmor frame header".into());
        }
        let h = &bytes[cursor..cursor + HEADER];
        let length = number(h, 8, 4) as usize;
        let kind = number(h, 6, 2);
        sequence += 1;
        if number(h, 0, 4) != 0x4153_4c4c
            || number(h, 4, 2) != 1
            || number(h, 12, 4) != 0
            || number(h, 16, 8) != sequence
            || number(h, 24, 8) == 0
            || !matches!((kind, length), (1, 32) | (2, 112) | (3, 80) | (4, 40))
            || length > bytes.len() - cursor
        {
            return Err(format!("invalid AppArmor frame {sequence}"));
        }
        let body = &bytes[cursor + HEADER..cursor + length];
        match kind {
            1 if sequence == 1 => {}
            4 if sequence <= 83 && losses.is_none() => {
                let id = number(body, 0, 2) as u16;
                if id > HOOKS
                    || id as u64 != sequence - 2
                    || body[2] != 1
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
                    || !receipts.contains_key(&id)
                    || operation != u16::from(id == 0)
                    || flags & !15 != 0
                    || (id != 0 && flags & 3 != 0)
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
                    || entry_ns == 0
                    || exit_ns < entry_ns
                    || number(body, 44, 4) != 0
                    || (id != 0 && body[56..80] != [0; 24])
                {
                    return Err(format!("invalid AppArmor event at frame {sequence}"));
                }
                events.push(Event {
                    sequence,
                    id,
                    result,
                    pid: number(body, 4, 4) as u32,
                    tid: number(body, 8, 4) as u32,
                    start_ticks: number(body, 16, 8),
                    entry_ns,
                    exit_ns,
                    operation,
                    flags,
                    values: std::array::from_fn(|i| number(body, 48 + i * 8, 8)),
                });
            }
            3 if sequence > 83 && losses.is_none() => {
                if number(body, 40, 8) != 0 {
                    return Err("reserved AppArmor loss counter is nonzero".into());
                }
                let counters: [u64; 5] = std::array::from_fn(|i| number(body, i * 8, 8));
                if counters.iter().any(|value| *value != 0) {
                    return Err(format!(
                        "AppArmor transport or lifecycle losses: {counters:?}"
                    ));
                }
                losses = Some(counters);
            }
            _ => {
                return Err(format!(
                    "unexpected AppArmor frame kind/order at {sequence}"
                ));
            }
        }
        cursor += length;
    }
    if receipts.len() != 82 || losses.is_none() {
        return Err("AppArmor stream lacks complete receipts/final integrity".into());
    }
    Ok(Stream {
        events,
        receipts,
        losses: losses.unwrap(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; HEADER + body.len()];
        bytes[0..4].copy_from_slice(&0x4153_4c4cu32.to_le_bytes());
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes[24..32].copy_from_slice(&100u64.to_le_bytes());
        bytes[HEADER..].copy_from_slice(body);
        bytes
    }
    fn complete() -> Vec<u8> {
        let mut bytes = frame(1, 1, &[]);
        for id in 0..82u16 {
            let mut receipt = [0; 8];
            receipt[0..2].copy_from_slice(&id.to_le_bytes());
            receipt[2] = 1;
            bytes.extend(frame(4, id as u64 + 2, &receipt));
        }
        bytes.extend(frame(3, 84, &[0; 48]));
        bytes
    }
    #[test]
    fn complete_empty_stream() {
        assert_eq!(decode(&complete()).unwrap().receipts.len(), 82);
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
        bytes[end] = 0;
        bytes[16] = 2;
        assert!(decode(&bytes).is_err());
    }
}
