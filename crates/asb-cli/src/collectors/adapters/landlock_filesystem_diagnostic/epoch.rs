//! Experimental logical admission ordering for direct Landlock observations.
//!
//! This model is not connected to the collector or an agent lifecycle. It
//! cannot establish hook-start timing, causal ownership, or a complete capture.
#![allow(dead_code)] // The collector transport has not been implemented.

use std::collections::BTreeMap;

const MAX_TURNS: usize = 4096;
const MAX_EPOCH: u64 = 0x7fff_ffff;
const WIRE_BYTES: usize = 48;
const WIRE_MAGIC: [u8; 4] = *b"ASEP";
const WIRE_VERSION: u8 = 1;

/// A v2 hook body is the existing fixed 80-byte payload followed by the two
/// kernel admission epochs. These are provisional until the whole capture and
/// independent completion evidence have been validated.
pub(super) fn hook_epochs(body: &[u8]) -> Result<(u64, u64), &'static str> {
    if body.len() != 96 {
        return Err("invalid Landlock epoch hook body length");
    }
    let read = |offset| {
        u64::from_le_bytes(
            body[offset..offset + 8]
                .try_into()
                .expect("fixed hook body length"),
        )
    };
    let entry = read(80);
    let exit = read(88);
    if entry > MAX_EPOCH || exit > MAX_EPOCH {
        return Err("Landlock epoch exceeds the kernel generation range");
    }
    Ok((entry, exit))
}

/// A proposed receipt carrying the reader's last observed boundary and loss
/// counters. Its fields are not proof that the producer settled, the reader
/// observed every marker, or kernel callbacks quiesced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Terminal {
    /// Sequence of the last boundary marker observed by the ring reader.
    pub sequence: u64,
    pub contention: u64,
    pub overflow: u64,
    pub marker_failures: u64,
    pub ring_buffer_drops: u64,
    pub correlation_overflows: u64,
    pub unmatched_entries: u64,
    pub lifecycle_gaps: u64,
    pub reader_truncations: u64,
}

impl Terminal {
    pub fn decode(body: &[u8]) -> Result<Self, &'static str> {
        if body.len() != 72 {
            return Err("invalid Landlock epoch terminal receipt length");
        }
        let read = |offset| {
            u64::from_le_bytes(
                body[offset..offset + 8]
                    .try_into()
                    .expect("fixed terminal receipt length"),
            )
        };
        let receipt = Self {
            sequence: read(0),
            contention: read(8),
            overflow: read(16),
            marker_failures: read(24),
            ring_buffer_drops: read(32),
            correlation_overflows: read(40),
            unmatched_entries: read(48),
            lifecycle_gaps: read(56),
            reader_truncations: read(64),
        };
        if receipt.sequence == 0 {
            return Err("Landlock epoch terminal marker sequence is missing");
        }
        Ok(receipt)
    }

    pub fn loss_free(self) -> bool {
        self.contention == 0
            && self.overflow == 0
            && self.marker_failures == 0
            && self.ring_buffer_drops == 0
            && self.correlation_overflows == 0
            && self.unmatched_entries == 0
            && self.lifecycle_gaps == 0
            && self.reader_truncations == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Boundary {
    Begin,
    End,
}

/// Collector-admission order, not hook-start time or causation.
/// Crossing and unknown observations remain visible rather than being
/// attributed to either adjacent turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LogicalObservation {
    /// Provisional admission order only. This is not a final attribution.
    ObservedWithin {
        turn: u64,
    },
    Crossing {
        entry_epoch: u64,
        exit_epoch: u64,
    },
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Marker {
    pub sequence: u64,
    pub turn: u64,
    pub epoch: u64,
    pub boundary: Boundary,
}

/// A proposed bounded marker request or acknowledgement. The nonce correlates
/// frames but does not authenticate them. An acknowledgement bit and matching
/// fields alone do not prove that a collector observed a same-ring marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Frame {
    pub nonce: [u8; 16],
    pub marker: Marker,
    pub acknowledged: bool,
}

impl Frame {
    pub fn encode(self) -> [u8; WIRE_BYTES] {
        let mut bytes = [0; WIRE_BYTES];
        bytes[..4].copy_from_slice(&WIRE_MAGIC);
        bytes[4] = WIRE_VERSION;
        bytes[5] = match self.marker.boundary {
            Boundary::Begin => 1,
            Boundary::End => 2,
        };
        bytes[6] = u8::from(self.acknowledged);
        bytes[8..24].copy_from_slice(&self.nonce);
        bytes[24..32].copy_from_slice(&self.marker.sequence.to_be_bytes());
        bytes[32..40].copy_from_slice(&self.marker.turn.to_be_bytes());
        bytes[40..48].copy_from_slice(&self.marker.epoch.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != WIRE_BYTES
            || bytes[..4] != WIRE_MAGIC
            || bytes[4] != WIRE_VERSION
            || bytes[6] > 1
            || bytes[7] != 0
        {
            return Err("invalid marker frame header or length");
        }
        let boundary = match bytes[5] {
            1 => Boundary::Begin,
            2 => Boundary::End,
            _ => return Err("unknown marker boundary"),
        };
        let nonce: [u8; 16] = bytes[8..24].try_into().expect("fixed frame length");
        let read = |offset| {
            u64::from_be_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .expect("fixed frame length"),
            )
        };
        let marker = Marker {
            sequence: read(24),
            turn: read(32),
            epoch: read(40),
            boundary,
        };
        if nonce == [0; 16]
            || marker.sequence == 0
            || marker.turn == 0
            || !(1..=MAX_EPOCH).contains(&marker.epoch)
        {
            return Err("marker frame contains an invalid identity or epoch");
        }
        Ok(Self {
            nonce,
            marker,
            acknowledged: bytes[6] == 1,
        })
    }

    pub fn validate_ack(self, request: Self) -> Result<(), &'static str> {
        if !request.acknowledged
            && self.acknowledged
            && self.nonce == request.nonce
            && self.marker == request.marker
        {
            Ok(())
        } else {
            Err("marker acknowledgement does not match its request")
        }
    }
}

/// A provisional marker prefix only. Classification labels admission order;
/// it does not establish final turn attribution or completion. A clean
/// receipt cannot settle callbacks that have not reserved a record.
#[derive(Default)]
pub(super) struct Timeline {
    next_sequence: u64,
    next_turn: u64,
    active: Option<(u64, u64)>,
    completed: BTreeMap<u64, u64>,
    invalid: bool,
}

impl Timeline {
    pub fn new() -> Self {
        Self {
            next_sequence: 1,
            next_turn: 1,
            ..Self::default()
        }
    }

    /// Record a marker supplied by the caller. A future integration must prove
    /// it came from the same-ring reader; this method cannot verify provenance.
    /// Once the stream is invalid it cannot become trustworthy again.
    pub fn observe(&mut self, marker: Marker) -> Result<(), &'static str> {
        if self.invalid {
            return Err("marker stream is already invalid");
        }
        let valid = marker.sequence == self.next_sequence
            && marker.turn == self.next_turn
            && (1..=MAX_EPOCH).contains(&marker.epoch)
            && match marker.boundary {
                Boundary::Begin => {
                    self.active.is_none()
                        && self.completed.len() < MAX_TURNS
                        && self
                            .completed
                            .last_key_value()
                            .is_none_or(|(&previous, _)| marker.epoch > previous)
                }
                Boundary::End => self.active == Some((marker.turn, marker.epoch)),
            };
        if !valid {
            self.invalid = true;
            return Err("invalid, duplicate, overlapping or out-of-order marker");
        }
        let Some(next_sequence) = self.next_sequence.checked_add(1) else {
            self.invalid = true;
            return Err("marker sequence overflow");
        };
        match marker.boundary {
            Boundary::Begin => self.active = Some((marker.turn, marker.epoch)),
            Boundary::End => {
                let Some(next_turn) = self.next_turn.checked_add(1) else {
                    self.invalid = true;
                    return Err("turn number overflow");
                };
                self.completed.insert(marker.epoch, marker.turn);
                self.active = None;
                self.next_turn = next_turn;
            }
        }
        self.next_sequence = next_sequence;
        Ok(())
    }

    /// Any unaccounted loss invalidates all assignments for this stream.
    pub fn mark_loss(&mut self) {
        self.invalid = true;
    }

    /// Check only a provisional prefix against clock-free adapter evidence.
    /// This does not certify kernel callback quiescence or permit attribution.
    pub fn matches_completed_turns(
        &self,
        markers: &crate::measurements::turns::SemanticMarkers,
    ) -> bool {
        !self.invalid
            && self.active.is_none()
            && markers.completed_turn_count() == Some(self.completed.len())
    }

    /// Label provisional admission order when completed adapter turn counts,
    /// marker sequence and receipt counters agree. Counts do not bind
    /// individual lifecycle boundaries to markers. This does not certify
    /// marker provenance, producer settlement, kernel callback quiescence,
    /// hook start, causation, or that a later callback cannot be emitted.
    pub fn classify(
        &self,
        entry_epoch: u64,
        exit_epoch: u64,
        markers: &crate::measurements::turns::SemanticMarkers,
        receipt: Terminal,
    ) -> LogicalObservation {
        if !self.matches_completed_turns(markers)
            || self.next_sequence.checked_sub(1) != Some(receipt.sequence)
            || !receipt.loss_free()
        {
            return LogicalObservation::Unknown;
        }
        if !(1..=MAX_EPOCH).contains(&entry_epoch) || !(1..=MAX_EPOCH).contains(&exit_epoch) {
            return LogicalObservation::Unknown;
        }
        if entry_epoch != exit_epoch {
            return LogicalObservation::Crossing {
                entry_epoch,
                exit_epoch,
            };
        }
        self.completed
            .get(&entry_epoch)
            .copied()
            .map_or(LogicalObservation::Unknown, |turn| {
                LogicalObservation::ObservedWithin { turn }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(sequence: u64, turn: u64, epoch: u64, boundary: Boundary) -> Marker {
        Marker {
            sequence,
            turn,
            epoch,
            boundary,
        }
    }

    #[test]
    fn marker_frames_are_exact_and_acknowledgements_are_bound_to_requests() {
        let request = Frame {
            nonce: [7; 16],
            marker: marker(1, 1, 3, Boundary::Begin),
            acknowledged: false,
        };
        let bytes = request.encode();
        assert_eq!(Frame::decode(&bytes).unwrap(), request);
        assert!(Frame::decode(&bytes[..WIRE_BYTES - 1]).is_err());
        for (index, replacement) in [(0, 0), (4, 2), (5, 3), (6, 2), (7, 1)] {
            let mut bad = bytes;
            bad[index] = replacement;
            assert!(Frame::decode(&bad).is_err());
        }
        for range in [8..24, 24..32, 32..40, 40..48] {
            let mut bad = bytes;
            bad[range].fill(0);
            assert!(Frame::decode(&bad).is_err());
        }
        let mut bad = bytes;
        bad[40..48].copy_from_slice(&(MAX_EPOCH + 1).to_be_bytes());
        assert!(Frame::decode(&bad).is_err());
        bad[40..48].copy_from_slice(&MAX_EPOCH.to_be_bytes());
        assert!(Frame::decode(&bad).is_ok());
        let ack = Frame {
            acknowledged: true,
            ..request
        };
        assert!(
            Frame::decode(&ack.encode())
                .unwrap()
                .validate_ack(request)
                .is_ok()
        );
        assert!(request.validate_ack(request).is_err());
        assert!(
            Frame {
                nonce: [8; 16],
                ..ack
            }
            .validate_ack(request)
            .is_err()
        );
        assert!(
            Frame {
                marker: marker(2, 1, 3, Boundary::Begin),
                ..ack
            }
            .validate_ack(request)
            .is_err()
        );
        assert!(ack.validate_ack(ack).is_err());
    }

    #[test]
    fn epoch_hook_body_is_fixed_width_and_retains_unknown_and_crossing() {
        let mut body = [0; 96];
        assert_eq!(hook_epochs(&body).unwrap(), (0, 0));
        body[80..88].copy_from_slice(&7u64.to_le_bytes());
        body[88..96].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(hook_epochs(&body).unwrap(), (7, 8));
        assert!(hook_epochs(&body[..95]).is_err());
        body[88..96].copy_from_slice(&0x8000_0000u64.to_le_bytes());
        assert!(hook_epochs(&body).is_err());
    }

    #[test]
    fn terminal_receipt_is_not_a_quiescence_proof_and_rejects_loss() {
        let mut bytes = [0; 72];
        assert!(Terminal::decode(&bytes).is_err());
        bytes[..8].copy_from_slice(&7u64.to_le_bytes());
        assert!(Terminal::decode(&bytes).unwrap().loss_free());
        assert!(Terminal::decode(&bytes[..71]).is_err());
        for offset in [8, 16, 24, 32, 40, 48, 56, 64] {
            let mut lost = bytes;
            lost[offset] = 1;
            assert!(!Terminal::decode(&lost).unwrap().loss_free());
        }
    }

    #[test]
    fn completed_distinct_epochs_are_retained_only_as_a_prefix() {
        let mut timeline = Timeline::new();
        for item in [
            marker(1, 1, 3, Boundary::Begin),
            marker(2, 1, 3, Boundary::End),
            marker(3, 2, 5, Boundary::Begin),
            marker(4, 2, 5, Boundary::End),
        ] {
            timeline.observe(item).unwrap();
        }
        assert_eq!(timeline.completed.get(&3), Some(&1));
        assert_eq!(timeline.completed.get(&5), Some(&2));
        assert!(timeline.active.is_none());
    }

    #[test]
    fn invalid_or_missing_boundaries_never_recover() {
        for bad in [
            marker(2, 1, 3, Boundary::Begin),
            marker(1, 1, 0, Boundary::Begin),
            marker(1, 1, MAX_EPOCH + 1, Boundary::Begin),
            marker(1, 1, 3, Boundary::End),
            marker(1, 2, 3, Boundary::Begin),
        ] {
            let mut timeline = Timeline::new();
            assert!(timeline.observe(bad).is_err());
            assert!(timeline.observe(marker(1, 1, 3, Boundary::Begin)).is_err());
            assert!(timeline.invalid);
        }
        let mut timeline = Timeline::new();
        timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
        assert!(timeline.active.is_some());
    }

    #[test]
    fn overlapping_duplicate_reused_and_lossy_streams_are_unavailable() {
        for bad in [
            marker(2, 1, 3, Boundary::Begin),
            marker(2, 1, 4, Boundary::End),
            marker(3, 1, 3, Boundary::End),
        ] {
            let mut timeline = Timeline::new();
            timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
            assert!(timeline.observe(bad).is_err());
            assert!(timeline.invalid);
        }
        for invalid_epoch in [2, 3, MAX_EPOCH + 1] {
            let mut timeline = Timeline::new();
            timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
            timeline.observe(marker(2, 1, 3, Boundary::End)).unwrap();
            assert!(
                timeline
                    .observe(marker(3, 2, invalid_epoch, Boundary::Begin))
                    .is_err()
            );
            assert!(timeline.invalid);
        }
        let mut timeline = Timeline::new();
        timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
        timeline.observe(marker(2, 1, 3, Boundary::End)).unwrap();
        timeline.mark_loss();
        assert!(timeline.invalid);
    }

    #[test]
    fn a_valid_prefix_or_empty_stream_has_no_completion_proof() {
        assert!(Timeline::new().completed.is_empty());
        let mut timeline = Timeline::new();
        timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
        timeline.observe(marker(2, 1, 3, Boundary::End)).unwrap();
        assert_eq!(timeline.completed.len(), 1);
        // A later marker or terminal proof may still be missing.
    }

    #[test]
    fn prefix_count_uses_clock_free_completed_semantic_markers() {
        let parse = |completed: bool, turns: usize| {
            let mut markers = Vec::new();
            for turn in 1..=turns {
                markers.push(
                    serde_json::json!({"sequence":markers.len()+1,"kind":"turn-start","turn":turn}),
                );
                markers.push(
                    serde_json::json!({"sequence":markers.len()+1,"kind":"turn-end","turn":turn}),
                );
            }
            serde_json::from_value::<crate::measurements::turns::SemanticMarkers>(
                serde_json::json!({
                    "schema_version":1,"source":"pi-extension-lifecycle-v1","completed":completed,
                    "observed_sequences":markers.len(),"overflow":false,"anomaly_count":0,
                    "active_tools":0,"markers":markers
                }),
            )
            .unwrap()
        };
        let mut timeline = Timeline::new();
        timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
        timeline.observe(marker(2, 1, 3, Boundary::End)).unwrap();
        assert!(timeline.matches_completed_turns(&parse(true, 1)));
        assert!(!timeline.matches_completed_turns(&parse(true, 2)));
        assert!(!timeline.matches_completed_turns(&parse(false, 1)));
        timeline.mark_loss();
        assert!(!timeline.matches_completed_turns(&parse(true, 1)));
    }

    #[test]
    fn logical_observation_never_promotes_unknown_crossing_or_loss() {
        let markers = serde_json::from_value::<crate::measurements::turns::SemanticMarkers>(
            serde_json::json!({"schema_version":1,"source":"pi-extension-lifecycle-v1",
                "completed":true,"observed_sequences":2,"overflow":false,"anomaly_count":0,
                "active_tools":0,"markers":[
                    {"sequence":1,"kind":"turn-start","turn":1},
                    {"sequence":2,"kind":"turn-end","turn":1}] }),
        )
        .unwrap();
        let mut timeline = Timeline::new();
        timeline.observe(marker(1, 1, 3, Boundary::Begin)).unwrap();
        timeline.observe(marker(2, 1, 3, Boundary::End)).unwrap();
        let clean = Terminal {
            sequence: 2,
            contention: 0,
            overflow: 0,
            marker_failures: 0,
            ring_buffer_drops: 0,
            correlation_overflows: 0,
            unmatched_entries: 0,
            lifecycle_gaps: 0,
            reader_truncations: 0,
        };
        assert_eq!(
            timeline.classify(3, 3, &markers, clean),
            LogicalObservation::ObservedWithin { turn: 1 }
        );
        assert_eq!(
            timeline.classify(3, 4, &markers, clean),
            LogicalObservation::Crossing {
                entry_epoch: 3,
                exit_epoch: 4
            }
        );
        for (entry, exit) in [
            (0, 3),
            (3, 0),
            (0, 0),
            (4, 4),
            (MAX_EPOCH + 1, 3),
            (3, MAX_EPOCH + 1),
            (MAX_EPOCH + 1, MAX_EPOCH + 2),
        ] {
            assert_eq!(
                timeline.classify(entry, exit, &markers, clean),
                LogicalObservation::Unknown
            );
        }
        for receipt in [
            Terminal {
                sequence: 1,
                ..clean
            },
            Terminal {
                sequence: 3,
                ..clean
            },
            Terminal {
                contention: 1,
                ..clean
            },
            Terminal {
                overflow: 1,
                ..clean
            },
            Terminal {
                marker_failures: 1,
                ..clean
            },
            Terminal {
                ring_buffer_drops: 1,
                ..clean
            },
            Terminal {
                correlation_overflows: 1,
                ..clean
            },
            Terminal {
                unmatched_entries: 1,
                ..clean
            },
            Terminal {
                lifecycle_gaps: 1,
                ..clean
            },
            Terminal {
                reader_truncations: 1,
                ..clean
            },
        ] {
            assert_eq!(
                timeline.classify(3, 3, &markers, receipt),
                LogicalObservation::Unknown
            );
            assert_eq!(
                timeline.classify(3, 4, &markers, receipt),
                LogicalObservation::Unknown
            );
        }
        timeline.mark_loss();
        assert_eq!(
            timeline.classify(3, 3, &markers, clean),
            LogicalObservation::Unknown
        );
    }
}
