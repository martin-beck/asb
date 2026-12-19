//! Test-only bridge between the coordinator and proposed ASEP markers.
//!
//! An ASEP acknowledgement is a peer assertion, not proof of ring-reader
//! provenance. Unknown and failed outcomes stay explicit; they cannot be
//! encoded as an ASEP success acknowledgement. Nothing here launches a peer.

use super::{Boundary, BoundaryKind, Receipt};
use crate::collectors::adapters::landlock::implementation::epoch::{
    Boundary as EpochBoundary, Frame, Marker,
};

const MAX_EPOCH: u64 = 0x7fff_ffff;
const MAX_TURNS: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply<'a> {
    Frame(&'a [u8]),
    Unknown,
    Failed,
}

struct Bridge {
    nonce: [u8; 16],
    next_sequence: u64,
    next_turn: u64,
    last_epoch: u64,
    active_epoch: Option<u64>,
    pending: Option<Frame>,
    failed: bool,
}

impl Bridge {
    fn new(nonce: [u8; 16]) -> Result<Self, &'static str> {
        if nonce == [0; 16] {
            return Err("invalid attempt identity");
        }
        Ok(Self {
            nonce,
            next_sequence: 1,
            next_turn: 1,
            last_epoch: 0,
            active_epoch: None,
            pending: None,
            failed: false,
        })
    }

    fn invalidate<T>(&mut self) -> Result<T, &'static str> {
        self.failed = true;
        self.pending = None;
        Err("invalid or incomplete epoch boundary exchange")
    }

    fn request(&mut self, boundary: Boundary, epoch: u64) -> Result<[u8; 48], &'static str> {
        let valid_epoch = (1..=MAX_EPOCH).contains(&epoch)
            && match boundary.kind {
                BoundaryKind::Begin => self.active_epoch.is_none() && epoch > self.last_epoch,
                BoundaryKind::End => self.active_epoch == Some(epoch),
            };
        if self.failed
            || self.pending.is_some()
            || boundary.nonce != self.nonce
            || boundary.sequence != self.next_sequence
            || boundary.turn != self.next_turn
            || boundary.turn > MAX_TURNS
            || !valid_epoch
        {
            return self.invalidate();
        }
        let request = Frame {
            nonce: boundary.nonce,
            marker: Marker {
                sequence: boundary.sequence,
                turn: boundary.turn,
                epoch,
                boundary: match boundary.kind {
                    BoundaryKind::Begin => EpochBoundary::Begin,
                    BoundaryKind::End => EpochBoundary::End,
                },
            },
            acknowledged: false,
        };
        self.pending = Some(request);
        Ok(request.encode())
    }

    fn reply(&mut self, reply: Reply<'_>) -> Result<Receipt, &'static str> {
        if self.failed {
            return self.invalidate();
        }
        let Some(request) = self.pending else {
            return self.invalidate();
        };
        match reply {
            Reply::Unknown => {
                self.failed = true;
                self.pending = None;
                Ok(Receipt::Unknown)
            }
            Reply::Failed => {
                self.failed = true;
                self.pending = None;
                Ok(Receipt::Failed)
            }
            Reply::Frame(bytes) => {
                let Ok(response) = Frame::decode(bytes) else {
                    return self.invalidate();
                };
                if response.validate_ack(request).is_err() {
                    return self.invalidate();
                }
                self.pending = None;
                self.next_sequence += 1;
                match request.marker.boundary {
                    EpochBoundary::Begin => self.active_epoch = Some(request.marker.epoch),
                    EpochBoundary::End => {
                        self.active_epoch = None;
                        self.last_epoch = request.marker.epoch;
                        self.next_turn += 1;
                    }
                }
                Ok(Receipt::Observed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Coordinator, Status, Unavailable};
    use super::*;

    const NONCE: [u8; 16] = [7; 16];

    fn boundary(sequence: u64, turn: u64, kind: BoundaryKind) -> Boundary {
        Boundary {
            nonce: NONCE,
            sequence,
            turn,
            kind,
        }
    }

    fn ack(mut frame: [u8; 48]) -> [u8; 48] {
        frame[6] = 1;
        frame
    }

    #[test]
    fn maps_exact_asep_requests_and_acknowledgements_across_turns() {
        let mut bridge = Bridge::new(NONCE).unwrap();
        for (sequence, turn, kind, epoch) in [
            (1, 1, BoundaryKind::Begin, 5),
            (2, 1, BoundaryKind::End, 5),
            (3, 2, BoundaryKind::Begin, 9),
            (4, 2, BoundaryKind::End, 9),
        ] {
            let request = bridge
                .request(boundary(sequence, turn, kind), epoch)
                .unwrap();
            assert_eq!(
                bridge.reply(Reply::Frame(&ack(request))),
                Ok(Receipt::Observed)
            );
        }
    }

    #[test]
    fn malformed_mismatched_and_duplicate_frames_are_sticky_failures() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for index in [0, 4, 5, 6, 7, 8, 24, 32, 40] {
            let mut bridge = Bridge::new(NONCE).unwrap();
            let mut response = ack(bridge.request(begin, 1).unwrap());
            response[index] ^= 0x80;
            assert!(bridge.reply(Reply::Frame(&response)).is_err());
            assert!(bridge.request(begin, 1).is_err());
        }
        let mut bridge = Bridge::new(NONCE).unwrap();
        let response = ack(bridge.request(begin, 1).unwrap());
        assert!(bridge.reply(Reply::Frame(&response[..47])).is_err());
        let mut bridge = Bridge::new(NONCE).unwrap();
        let response = ack(bridge.request(begin, 1).unwrap());
        assert_eq!(bridge.reply(Reply::Frame(&response)), Ok(Receipt::Observed));
        assert!(bridge.reply(Reply::Frame(&response)).is_err());
    }

    #[test]
    fn invalid_order_or_epoch_never_maps_to_success() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for epoch in [0, MAX_EPOCH + 1] {
            assert!(Bridge::new(NONCE).unwrap().request(begin, epoch).is_err());
        }
        assert!(Bridge::new([0; 16]).is_err());
        assert!(
            Bridge::new(NONCE)
                .unwrap()
                .request(boundary(1, 1, BoundaryKind::End), 1)
                .is_err()
        );
        let mut bridge = Bridge::new(NONCE).unwrap();
        let response = ack(bridge.request(begin, 2).unwrap());
        bridge.reply(Reply::Frame(&response)).unwrap();
        assert!(
            bridge
                .request(boundary(2, 1, BoundaryKind::End), 3)
                .is_err()
        );
        let mut bridge = Bridge::new(NONCE).unwrap();
        for (sequence, kind) in [(1, BoundaryKind::Begin), (2, BoundaryKind::End)] {
            let response = ack(bridge.request(boundary(sequence, 1, kind), 2).unwrap());
            bridge.reply(Reply::Frame(&response)).unwrap();
        }
        assert!(
            bridge
                .request(boundary(3, 2, BoundaryKind::Begin), 2)
                .is_err()
        );
    }

    #[test]
    fn unknown_and_failed_are_preserved_and_terminal() {
        for (reply, expected) in [
            (Reply::Unknown, Receipt::Unknown),
            (Reply::Failed, Receipt::Failed),
        ] {
            let mut bridge = Bridge::new(NONCE).unwrap();
            let request = bridge
                .request(boundary(1, 1, BoundaryKind::Begin), 1)
                .unwrap();
            assert_eq!(bridge.reply(reply), Ok(expected));
            assert!(bridge.reply(Reply::Frame(&ack(request))).is_err());
        }
    }

    #[test]
    fn translated_replies_still_require_all_registered_collectors() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let mut coordinator = Coordinator::new(NONCE, &["landlock", "apparmor"]).unwrap();
        let mut landlock = Bridge::new(NONCE).unwrap();
        let mut apparmor = Bridge::new(NONCE).unwrap();
        assert!(matches!(coordinator.request(begin), Status::Pending { .. }));
        let first = landlock.request(begin, 1).unwrap();
        let second = apparmor.request(begin, 1).unwrap();
        let first_receipt = landlock.reply(Reply::Frame(&ack(first))).unwrap();
        assert!(matches!(
            coordinator.receipt("landlock", begin, first_receipt),
            Status::Pending { .. }
        ));
        let second_receipt = apparmor.reply(Reply::Unknown).unwrap();
        assert_eq!(
            coordinator.receipt("apparmor", begin, second_receipt),
            Status::Unavailable(Unavailable::UnknownReceipt)
        );
        assert!(apparmor.reply(Reply::Frame(&ack(second))).is_err());
    }
}
