//! Kernel-observed snapshot-apply markers. These records are not causal proof.

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Marker {
    pub sequence: u64,
    pub attempt_hi: u64,
    pub attempt_lo: u64,
    pub ordinal: u64,
    pub operation: u64,
    pub phase: u64,
    pub generation: u64,
    pub leader_generation: u64,
    pub monotonic_ns: u64,
    pub pid: u32,
    pub tid: u32,
}

/// Bounded, path-free hook observation from the same collector stream.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookObservation {
    pub sequence: u64,
    pub pid: u32,
    pub tid: u32,
    pub generation: u64,
    pub leader_generation: u64,
    pub hook_id: u16,
    pub entry_ns: u64,
    pub exit_ns: u64,
}

pub(crate) const MAX_HOOK_OBSERVATIONS: usize = 65_536;

impl HookObservation {
    pub(crate) fn valid(&self) -> bool {
        self.sequence != 0
            && self.pid != 0
            && self.tid != 0
            && self.generation != 0
            && self.leader_generation != 0
            && (self.pid != self.tid || self.generation == self.leader_generation)
            && self.entry_ns != 0
            && self.entry_ns <= self.exit_ns
    }
}

pub(crate) fn retain_hook(
    events: &mut Vec<HookObservation>,
    observation: HookObservation,
) -> Result<(), String> {
    if events.len() >= MAX_HOOK_OBSERVATIONS {
        return Err("supervisor hook observation limit exceeded".into());
    }
    if !observation.valid() {
        return Err("invalid supervisor hook observation".into());
    }
    events.push(observation);
    Ok(())
}

#[cfg(test)]
#[test]
fn hook_projection_rejects_invalid_and_overflow_without_partial_append() {
    let event = HookObservation {
        sequence: 1,
        pid: 1,
        tid: 1,
        generation: 2,
        leader_generation: 2,
        hook_id: 1,
        entry_ns: 3,
        exit_ns: 4,
    };
    let mut invalid = event.clone();
    invalid.leader_generation = 3;
    let mut observations = Vec::new();
    assert!(retain_hook(&mut observations, invalid).is_err());
    assert!(observations.is_empty());
    observations.resize(MAX_HOOK_OBSERVATIONS, event.clone());
    assert!(retain_hook(&mut observations, event).is_err());
    assert_eq!(observations.len(), MAX_HOOK_OBSERVATIONS);
}

#[derive(Eq, PartialEq)]
struct PairIdentity {
    ordinal: u64,
    operation: u64,
    pid: u32,
    tid: u32,
    leader_generation: u64,
    generation: u64,
}

/// A provisional syntax/order check; it does not prove causality or capture completeness.
#[derive(Default)]
pub(crate) struct Validator {
    attempt: Option<(u64, u64)>,
    process: Option<(u32, u64)>,
    last_sequence: u64,
    active: std::collections::BTreeMap<u64, (PairIdentity, u64)>,
    seen: std::collections::BTreeSet<u64>,
}

impl Validator {
    pub(crate) fn observe(&mut self, marker: &Marker) -> Result<(), String> {
        let attempt = (marker.attempt_hi, marker.attempt_lo);
        if self.attempt.is_some_and(|known| known != attempt) {
            return Err("replay marker attempt changed".into());
        }
        if marker.sequence <= self.last_sequence {
            return Err("replay marker transport sequence is not increasing".into());
        }
        self.attempt = Some(attempt);
        let process = (marker.pid, marker.leader_generation);
        if self.process.is_some_and(|known| known != process) {
            return Err("replay marker supervisor process changed".into());
        }
        self.process = Some(process);
        let task = marker.operation;
        let identity = PairIdentity {
            ordinal: marker.ordinal,
            operation: marker.operation,
            pid: marker.pid,
            tid: marker.tid,
            leader_generation: marker.leader_generation,
            generation: marker.generation,
        };
        if marker.phase == 1 {
            if self.active.contains_key(&task)
                || self.seen.contains(&marker.operation)
                || self.active.len() >= 8192
                || self.seen.len() >= 100_000
            {
                return Err("replay marker begin is duplicated or out of order".into());
            }
            self.active.insert(task, (identity, marker.monotonic_ns));
            self.seen.insert(marker.operation);
        } else {
            if !self.active.get(&task).is_some_and(|(active, timestamp)| {
                *active == identity && marker.monotonic_ns >= *timestamp
            }) {
                return Err("replay marker end lacks its exact begin".into());
            }
            self.active.remove(&task);
        }
        self.last_sequence = marker.sequence;
        Ok(())
    }

    pub(crate) fn finish(&self) -> Result<(), String> {
        if !self.active.is_empty() {
            Err("replay marker stream ended during an operation".into())
        } else {
            Ok(())
        }
    }
}

pub(crate) fn matches_target(marker: &Marker, pid: u32, start_ticks: u64, hz: u64) -> bool {
    hz != 0
        && marker.pid == pid
        && u128::from(marker.leader_generation) * u128::from(hz) / 1_000_000_000
            == u128::from(start_ticks)
}

pub(crate) fn decode(bytes: &[u8], sequence: u64, observed_ns: u64) -> Result<Marker, String> {
    if bytes.len() != 80 {
        return Err("invalid replay marker length".into());
    }
    let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let dword = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let marker = Marker {
        sequence,
        attempt_hi: word(8),
        attempt_lo: word(16),
        ordinal: word(24),
        operation: word(32),
        phase: word(40),
        generation: word(48),
        leader_generation: word(56),
        monotonic_ns: word(64),
        pid: dword(72),
        tid: dword(76),
    };
    if word(0) != 0x4153_4252
        || marker.attempt_hi == 0 && marker.attempt_lo == 0
        || marker.ordinal > 9_007_199_254_740_991
        || marker.operation == 0
        || marker.operation > 9_007_199_254_740_991
        || !(1..=3).contains(&marker.phase)
        || marker.generation == 0
        || marker.leader_generation == 0
        || marker.monotonic_ns == 0
        || marker.monotonic_ns > observed_ns
        || marker.pid == 0
        || marker.tid == 0
        || sequence == 0
        || marker.pid == marker.tid && marker.generation != marker.leader_generation
    {
        return Err("invalid replay marker payload".into());
    }
    Ok(marker)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Vec<u8> {
        let mut bytes = Vec::new();
        for value in [0x4153_4252u64, 1, 2, 3, 4, 1, 10, 10, 20] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(7u32.to_le_bytes());
        bytes.extend(7u32.to_le_bytes());
        bytes
    }

    #[test]
    fn validates_marker_and_rejects_bad_fields() {
        let bytes = body();
        assert_eq!(decode(&bytes, 9, 20).unwrap().operation, 4);
        let mut zero_ordinal = bytes.clone();
        zero_ordinal[24..32].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode(&zero_ordinal, 9, 20).unwrap().ordinal, 0);
        let mut suspended = bytes.clone();
        suspended[48..56].copy_from_slice(&1000u64.to_le_bytes());
        suspended[56..64].copy_from_slice(&1000u64.to_le_bytes());
        assert!(decode(&suspended, 9, 20).is_ok());
        assert!(decode(&bytes[..79], 9, 20).is_err());
        assert!(decode(&bytes, 9, 19).is_err());
        for (offset, value) in [
            (0, 0),
            (24, 9_007_199_254_740_992),
            (32, 0),
            (32, 9_007_199_254_740_992),
            (40, 4),
            (48, 0),
            (56, 11),
        ] {
            let mut bad = bytes.clone();
            bad[offset..offset + 8].copy_from_slice(&u64::to_le_bytes(value));
            assert!(decode(&bad, 9, 20).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn marker_pairing_rejects_missing_changed_duplicate_and_reordered_events() {
        let begin = decode(&body(), 1, 20).unwrap();
        let mut end = begin.clone();
        end.phase = 2;
        end.sequence = 2;
        end.monotonic_ns = 21;
        let mut valid = Validator::default();
        valid.observe(&begin).unwrap();
        valid.observe(&end).unwrap();
        valid.finish().unwrap();
        assert!(valid.observe(&begin).is_err());
        let mut missing = Validator::default();
        assert!(missing.observe(&end).is_err());
        missing.observe(&begin).unwrap();
        assert!(missing.finish().is_err());
        let mut wrong = end.clone();
        wrong.ordinal += 1;
        assert!(missing.observe(&wrong).is_err());
        wrong = end.clone();
        wrong.monotonic_ns = 19;
        assert!(missing.observe(&wrong).is_err());
        wrong = end.clone();
        wrong.attempt_lo += 1;
        assert!(missing.observe(&wrong).is_err());
        wrong = end.clone();
        wrong.sequence = begin.sequence;
        assert!(missing.observe(&wrong).is_err());
    }

    #[test]
    fn concurrent_operations_can_complete_out_of_order() {
        let first = decode(&body(), 1, 20).unwrap();
        let mut second = first.clone();
        second.sequence = 2;
        second.tid = 8;
        second.operation = 5;
        let mut first_end = first.clone();
        first_end.sequence = 3;
        first_end.phase = 2;
        let mut second_end = second.clone();
        second_end.sequence = 4;
        second_end.phase = 3;
        let mut validator = Validator::default();
        for marker in [&first, &second, &first_end, &second_end] {
            validator.observe(marker).unwrap();
        }
        validator.finish().unwrap();
    }

    #[test]
    fn marker_pair_cannot_cross_threads_within_the_same_supervisor() {
        let begin = decode(&body(), 1, 20).unwrap();
        let mut end = begin.clone();
        end.sequence = 2;
        end.tid = 8;
        end.generation = 12;
        end.phase = 2;
        let mut validator = Validator::default();
        validator.observe(&begin).unwrap();
        assert!(validator.observe(&end).is_err());
    }
}
