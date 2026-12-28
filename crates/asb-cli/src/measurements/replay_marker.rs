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

/// A supervisor-reported child candidate. The child may have passed its
/// deadline before this marker; it is not proof of pre-exec ordering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Launch {
    pub sequence: u64,
    pub attempt_hi: u64,
    pub attempt_lo: u64,
    pub ordinal: u64,
    pub operation: u64,
    pub child_namespace_pid: u32,
    pub child_start_ticks: u64,
    pub parent_generation: u64,
    pub parent_leader_generation: u64,
    pub monotonic_ns: u64,
    pub pid: u32,
    pub tid: u32,
}

/// A marker emitted in the staged child before its exec attempt. This does not
/// prove a successful exec or operation ownership without an exact fork join.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChildLaunch {
    pub sequence: u64,
    pub attempt_hi: u64,
    pub attempt_lo: u64,
    pub ordinal: u64,
    pub operation: u64,
    pub generation: u64,
    pub leader_generation: u64,
    pub monotonic_ns: u64,
    pub pid: u32,
    pub tid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LaunchNonce {
    pub sequence: u64,
    pub parent: bool,
    pub attempt_hi: u64,
    pub attempt_lo: u64,
    pub ordinal: u64,
    pub operation: u64,
    pub nonce: u64,
    pub generation: u64,
    pub leader_generation: u64,
    pub monotonic_ns: u64,
    pub pid: u32,
    pub tid: u32,
}

pub(crate) fn decode_launch_nonce(
    bytes: &[u8],
    sequence: u64,
    observed_ns: u64,
) -> Result<LaunchNonce, String> {
    if bytes.len() != 88 {
        return Err("invalid replay nonce length".into());
    }
    let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let dword = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let parent = match word(0) {
        0x4153_4250 => true,
        0x4153_424e => false,
        _ => return Err("invalid replay nonce tag".into()),
    };
    if word(8) != 1
        || word(16) == 0 && word(24) == 0
        || word(32) > 9_007_199_254_740_991
        || word(40) == 0
        || word(40) > 9_007_199_254_740_991
        || word(48) == 0
        || word(56) == 0
        || word(64) == 0
        || word(72) == 0
        || word(72) > observed_ns
        || dword(80) == 0
        || dword(84) == 0
        || sequence == 0
        || dword(80) == dword(84) && word(56) != word(64)
    {
        return Err("invalid replay nonce payload".into());
    }
    Ok(LaunchNonce {
        sequence,
        parent,
        attempt_hi: word(16),
        attempt_lo: word(24),
        ordinal: word(32),
        operation: word(40),
        nonce: word(48),
        generation: word(56),
        leader_generation: word(64),
        monotonic_ns: word(72),
        pid: dword(80),
        tid: dword(84),
    })
}

pub(crate) fn decode_child_launch(
    bytes: &[u8],
    sequence: u64,
    observed_ns: u64,
) -> Result<ChildLaunch, String> {
    if bytes.len() != 80 {
        return Err("invalid replay child launch length".into());
    }
    let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let dword = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    if word(0) != 0x4153_4243
        || word(8) != 1
        || word(16) == 0 && word(24) == 0
        || word(32) > 9_007_199_254_740_991
        || word(40) == 0
        || word(40) > 9_007_199_254_740_991
        || word(48) == 0
        || word(56) == 0
        || word(64) == 0
        || word(64) > observed_ns
        || dword(72) == 0
        || dword(76) == 0
        || sequence == 0
        || dword(72) == dword(76) && word(48) != word(56)
    {
        return Err("invalid replay child launch payload".into());
    }
    Ok(ChildLaunch {
        sequence,
        attempt_hi: word(16),
        attempt_lo: word(24),
        ordinal: word(32),
        operation: word(40),
        generation: word(48),
        leader_generation: word(56),
        monotonic_ns: word(64),
        pid: dword(72),
        tid: dword(76),
    })
}

pub(crate) fn decode_launch(
    bytes: &[u8],
    sequence: u64,
    observed_ns: u64,
) -> Result<Launch, String> {
    if bytes.len() != 96 {
        return Err("invalid replay launch length".into());
    }
    let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let dword = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let child = word(48);
    if word(0) != 0x4153_424c
        || word(8) != 1
        || word(16) == 0 && word(24) == 0
        || word(32) > 9_007_199_254_740_991
        || word(40) == 0
        || word(40) > 9_007_199_254_740_991
        || child == 0
        || child > u64::from(u32::MAX)
        || word(56) == 0
        || word(64) == 0
        || word(72) == 0
        || word(80) == 0
        || word(80) > observed_ns
        || dword(88) == 0
        || dword(92) == 0
        || sequence == 0
        || dword(88) == dword(92) && word(64) != word(72)
    {
        return Err("invalid replay launch payload".into());
    }
    Ok(Launch {
        sequence,
        attempt_hi: word(16),
        attempt_lo: word(24),
        ordinal: word(32),
        operation: word(40),
        child_namespace_pid: child as u32,
        child_start_ticks: word(56),
        parent_generation: word(64),
        parent_leader_generation: word(72),
        monotonic_ns: word(80),
        pid: dword(88),
        tid: dword(92),
    })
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
    launched: std::collections::BTreeSet<u64>,
}

impl Validator {
    pub(crate) fn observe_child_launch(&mut self, child: &ChildLaunch) -> Result<(), String> {
        let valid = self
            .active
            .get(&child.operation)
            .is_some_and(|(active, timestamp)| {
                self.attempt == Some((child.attempt_hi, child.attempt_lo))
                    && active.ordinal == child.ordinal
                    && child.monotonic_ns >= *timestamp
            });
        if !valid || child.sequence <= self.last_sequence {
            return Err("replay child marker lacks an active operation".into());
        }
        self.last_sequence = child.sequence;
        Ok(())
    }
    pub(crate) fn observe_launch(&mut self, launch: &Launch) -> Result<(), String> {
        let valid = self
            .active
            .get(&launch.operation)
            .is_some_and(|(active, timestamp)| {
                self.attempt == Some((launch.attempt_hi, launch.attempt_lo))
                    && active.ordinal == launch.ordinal
                    && active.pid == launch.pid
                    && active.tid == launch.tid
                    && active.generation == launch.parent_generation
                    && active.leader_generation == launch.parent_leader_generation
                    && launch.monotonic_ns >= *timestamp
            });
        if !valid
            || launch.sequence <= self.last_sequence
            || self.launched.contains(&launch.operation)
        {
            return Err("replay launch lacks its exact active operation".into());
        }
        self.launched.insert(launch.operation);
        self.last_sequence = launch.sequence;
        Ok(())
    }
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

    #[test]
    fn launch_requires_live_matching_operation_and_generation() {
        let begin = decode(&body(), 1, 20).unwrap();
        let mut bytes = Vec::new();
        for value in [0x4153_424cu64, 1, 1, 2, 3, 4, 99, 123, 10, 10, 21] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(7u32.to_le_bytes());
        bytes.extend(7u32.to_le_bytes());
        let launch = decode_launch(&bytes, 2, 21).unwrap();
        assert!(Validator::default().observe_launch(&launch).is_err());
        let mut validator = Validator::default();
        validator.observe(&begin).unwrap();
        let mut wrong = launch.clone();
        wrong.parent_generation += 1;
        assert!(validator.observe_launch(&wrong).is_err());
        wrong = launch.clone();
        wrong.attempt_lo += 1;
        assert!(validator.observe_launch(&wrong).is_err());
        validator.observe_launch(&launch).unwrap();
        wrong = launch.clone();
        wrong.sequence = 3;
        assert!(validator.observe_launch(&wrong).is_err());
        let mut end = begin.clone();
        end.sequence = 3;
        end.phase = 2;
        end.monotonic_ns = 22;
        validator.observe(&end).unwrap();
        validator.finish().unwrap();
        for offset in [0, 8, 40, 48, 56, 64, 72, 80] {
            let mut bad = bytes.clone();
            bad[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes());
            assert!(decode_launch(&bad, 2, 21).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn launch_wire_uses_the_c_layout() {
        assert_eq!(
            std::mem::size_of::<[u64; 11]>() + 2 * std::mem::size_of::<u32>(),
            96
        );
    }
}
