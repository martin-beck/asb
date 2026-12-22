//! Standalone model of a multi-collector logical boundary handshake.
//!
//! This unwired state machine does not start collectors or verify their
//! evidence. An acknowledged boundary is not proof of kernel quiescence,
//! event causality, or complete capture. A driver must serialize calls and
//! independently establish that the producer has settled before finishing;
//! the nonce is a correlation identifier, not authentication.

use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod epoch_bridge;
#[cfg(target_os = "linux")]
#[allow(dead_code, reason = "dormant managed boundary startup infrastructure")]
mod managed_startup;
#[cfg(all(test, unix))]
mod pi_integration;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "session-owned channel integration is not yet activated"
)]
pub(super) mod session;
#[cfg(unix)]
mod transport;

const MAX_COLLECTORS: usize = 32;
const MAX_COLLECTOR_NAME: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BoundaryKind {
    Begin,
    End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Boundary {
    nonce: [u8; 16],
    sequence: u64,
    turn: u64,
    kind: BoundaryKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Receipt {
    Observed,
    Unknown,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Unavailable {
    InvalidBoundary,
    UnexpectedReceipt,
    UnknownReceipt,
    CollectorFailed,
    MissingReceipt,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Status {
    Ready,
    Finished,
    Pending {
        boundary: Boundary,
        waiting: BTreeSet<String>,
    },
    Unavailable(Unavailable),
}

struct Coordinator {
    nonce: [u8; 16],
    collectors: BTreeSet<String>,
    next_sequence: u64,
    next_turn: u64,
    active_turn: bool,
    pending: Option<(Boundary, BTreeMap<String, bool>)>,
    unavailable: Option<Unavailable>,
    finished: bool,
}

impl Coordinator {
    fn new(nonce: [u8; 16], collectors: &[&str]) -> Result<Self, &'static str> {
        if nonce == [0; 16] || collectors.is_empty() || collectors.len() > MAX_COLLECTORS {
            return Err("invalid attempt identity or collector count");
        }
        let mut registered = BTreeSet::new();
        for &name in collectors {
            if name.is_empty()
                || name.len() > MAX_COLLECTOR_NAME
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                || !registered.insert(name.to_owned())
            {
                return Err("invalid or duplicate collector identity");
            }
        }
        Ok(Self {
            nonce,
            collectors: registered,
            next_sequence: 1,
            next_turn: 1,
            active_turn: false,
            pending: None,
            unavailable: None,
            finished: false,
        })
    }

    fn status(&self) -> Status {
        if let Some(reason) = self.unavailable {
            return Status::Unavailable(reason);
        }
        if self.finished {
            return Status::Finished;
        }
        match &self.pending {
            Some((boundary, receipts)) => Status::Pending {
                boundary: *boundary,
                waiting: receipts
                    .iter()
                    .filter_map(|(name, received)| (!received).then_some(name.clone()))
                    .collect(),
            },
            None => Status::Ready,
        }
    }

    fn fail(&mut self, reason: Unavailable) -> Status {
        if self.unavailable.is_none() {
            self.unavailable = Some(reason);
        }
        self.pending = None;
        self.status()
    }

    fn request(&mut self, boundary: Boundary) -> Status {
        if self.unavailable.is_some() {
            return self.status();
        }
        if self.finished
            || self.pending.is_some()
            || boundary.nonce != self.nonce
            || boundary.sequence != self.next_sequence
            || boundary.turn != self.next_turn
            || boundary.sequence == u64::MAX
            || (boundary.kind == BoundaryKind::Begin) == self.active_turn
            || (boundary.kind == BoundaryKind::End && boundary.turn == u64::MAX)
        {
            return self.fail(Unavailable::InvalidBoundary);
        }
        self.pending = Some((
            boundary,
            self.collectors
                .iter()
                .map(|name| (name.clone(), false))
                .collect(),
        ));
        self.status()
    }

    fn receipt(&mut self, collector: &str, boundary: Boundary, receipt: Receipt) -> Status {
        if self.unavailable.is_some() {
            return self.status();
        }
        let Some((expected, receipts)) = self.pending.as_mut() else {
            return self.fail(Unavailable::UnexpectedReceipt);
        };
        let Some(received) = receipts.get_mut(collector) else {
            return self.fail(Unavailable::UnexpectedReceipt);
        };
        if *expected != boundary || *received {
            return self.fail(Unavailable::UnexpectedReceipt);
        }
        match receipt {
            Receipt::Unknown => return self.fail(Unavailable::UnknownReceipt),
            Receipt::Failed => return self.fail(Unavailable::CollectorFailed),
            Receipt::Observed => *received = true,
        }
        if receipts.values().all(|received| *received) {
            self.pending = None;
            self.next_sequence += 1;
            match boundary.kind {
                BoundaryKind::Begin => self.active_turn = true,
                BoundaryKind::End => {
                    self.active_turn = false;
                    self.next_turn += 1;
                }
            }
        }
        self.status()
    }

    /// The caller decides when a missing response is terminal; no clock is
    /// consulted by this model. An incomplete turn is also unavailable.
    /// Finished means the modeled sequence closed, not that this model has
    /// independently established producer termination or capture completeness.
    fn finish(&mut self) -> Status {
        if self.unavailable.is_some() {
            return self.status();
        }
        if self.pending.is_some() || self.active_turn || self.next_turn == 1 {
            return self.fail(Unavailable::MissingReceipt);
        }
        self.finished = true;
        self.status()
    }

    fn cancel(&mut self) -> Status {
        self.fail(Unavailable::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 16] = [7; 16];

    fn coordinator() -> Coordinator {
        Coordinator::new(NONCE, &["landlock", "apparmor"]).unwrap()
    }

    fn boundary(sequence: u64, turn: u64, kind: BoundaryKind) -> Boundary {
        Boundary {
            nonce: NONCE,
            sequence,
            turn,
            kind,
        }
    }

    #[test]
    fn requires_every_registered_collector_for_every_boundary() {
        let mut coordinator = coordinator();
        let begin = boundary(1, 1, BoundaryKind::Begin);
        assert!(matches!(coordinator.request(begin), Status::Pending { .. }));
        assert_eq!(
            coordinator.receipt("landlock", begin, Receipt::Observed),
            Status::Pending {
                boundary: begin,
                waiting: BTreeSet::from(["apparmor".into()])
            }
        );
        assert_eq!(
            coordinator.receipt("apparmor", begin, Receipt::Observed),
            Status::Ready
        );
        let end = boundary(2, 1, BoundaryKind::End);
        assert!(matches!(coordinator.request(end), Status::Pending { .. }));
        assert!(matches!(
            coordinator.receipt("apparmor", end, Receipt::Observed),
            Status::Pending { .. }
        ));
        assert_eq!(
            coordinator.receipt("landlock", end, Receipt::Observed),
            Status::Ready
        );
        let next = boundary(3, 2, BoundaryKind::Begin);
        assert!(matches!(coordinator.request(next), Status::Pending { .. }));
        coordinator.receipt("landlock", next, Receipt::Observed);
        coordinator.receipt("apparmor", next, Receipt::Observed);
        let next_end = boundary(4, 2, BoundaryKind::End);
        coordinator.request(next_end);
        coordinator.receipt("landlock", next_end, Receipt::Observed);
        coordinator.receipt("apparmor", next_end, Receipt::Observed);
        assert_eq!(coordinator.finish(), Status::Finished);
        assert_eq!(coordinator.finish(), Status::Finished);
        assert_eq!(
            coordinator.request(boundary(5, 3, BoundaryKind::Begin)),
            Status::Unavailable(Unavailable::InvalidBoundary)
        );
    }

    #[test]
    fn invalid_registration_is_rejected() {
        for names in [
            vec![],
            vec!["landlock", "landlock"],
            vec![""],
            vec!["Landlock"],
            vec!["bad/name"],
        ] {
            assert!(Coordinator::new(NONCE, &names).is_err());
        }
        assert!(Coordinator::new([0; 16], &["landlock"]).is_err());
        assert!(Coordinator::new(NONCE, &vec!["a"; MAX_COLLECTORS + 1]).is_err());
        assert!(Coordinator::new(NONCE, &[&"a".repeat(MAX_COLLECTOR_NAME + 1)]).is_err());
    }

    #[test]
    fn rejects_bad_boundaries_and_never_recovers() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for bad in [
            Boundary {
                nonce: [8; 16],
                ..begin
            },
            boundary(2, 1, BoundaryKind::Begin),
            boundary(1, 2, BoundaryKind::Begin),
            boundary(1, 1, BoundaryKind::End),
        ] {
            let mut coordinator = coordinator();
            assert_eq!(
                coordinator.request(bad),
                Status::Unavailable(Unavailable::InvalidBoundary)
            );
            assert_eq!(
                coordinator.request(begin),
                Status::Unavailable(Unavailable::InvalidBoundary)
            );
        }
        let mut coordinator = coordinator();
        coordinator.request(begin);
        assert_eq!(
            coordinator.request(begin),
            Status::Unavailable(Unavailable::InvalidBoundary)
        );
    }

    #[test]
    fn rejects_duplicate_unknown_and_mismatched_receipts() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for (name, supplied) in [
            ("other", begin),
            (
                "landlock",
                Boundary {
                    nonce: [8; 16],
                    ..begin
                },
            ),
            ("landlock", boundary(2, 1, BoundaryKind::Begin)),
            ("landlock", boundary(1, 2, BoundaryKind::Begin)),
            ("landlock", boundary(1, 1, BoundaryKind::End)),
        ] {
            let mut coordinator = coordinator();
            coordinator.request(begin);
            assert_eq!(
                coordinator.receipt(name, supplied, Receipt::Observed),
                Status::Unavailable(Unavailable::UnexpectedReceipt)
            );
        }
        let mut coordinator = coordinator();
        coordinator.request(begin);
        coordinator.receipt("landlock", begin, Receipt::Observed);
        assert_eq!(
            coordinator.receipt("landlock", begin, Receipt::Observed),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
        let mut unsolicited = self::coordinator();
        assert_eq!(
            unsolicited.receipt("landlock", begin, Receipt::Observed),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn unknown_failed_missing_and_cancelled_stay_unavailable() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for (receipt, reason) in [
            (Receipt::Unknown, Unavailable::UnknownReceipt),
            (Receipt::Failed, Unavailable::CollectorFailed),
        ] {
            let mut coordinator = coordinator();
            coordinator.request(begin);
            assert_eq!(
                coordinator.receipt("landlock", begin, receipt),
                Status::Unavailable(reason)
            );
            assert_eq!(coordinator.cancel(), Status::Unavailable(reason));
            assert_eq!(coordinator.finish(), Status::Unavailable(reason));
        }
        let mut missing = coordinator();
        missing.request(begin);
        missing.receipt("landlock", begin, Receipt::Observed);
        assert_eq!(
            missing.finish(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );
        let mut incomplete = coordinator();
        incomplete.request(begin);
        incomplete.receipt("landlock", begin, Receipt::Observed);
        incomplete.receipt("apparmor", begin, Receipt::Observed);
        assert_eq!(
            incomplete.finish(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );
        let mut cancelled = coordinator();
        cancelled.request(begin);
        assert_eq!(
            cancelled.cancel(),
            Status::Unavailable(Unavailable::Cancelled)
        );
        assert_eq!(
            cancelled.receipt("landlock", begin, Receipt::Observed),
            Status::Unavailable(Unavailable::Cancelled)
        );
        let mut empty = coordinator();
        assert_eq!(
            empty.finish(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );
    }

    #[test]
    fn late_receipts_cannot_be_credited_to_a_later_boundary() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let end = boundary(2, 1, BoundaryKind::End);
        let mut coordinator = coordinator();
        coordinator.request(begin);
        coordinator.receipt("landlock", begin, Receipt::Observed);
        coordinator.receipt("apparmor", begin, Receipt::Observed);
        coordinator.request(end);
        assert_eq!(
            coordinator.receipt("landlock", begin, Receipt::Observed),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn rejects_counter_overflow_without_advancing() {
        let mut coordinator = coordinator();
        coordinator.next_sequence = u64::MAX;
        assert_eq!(
            coordinator.request(boundary(u64::MAX, 1, BoundaryKind::Begin)),
            Status::Unavailable(Unavailable::InvalidBoundary)
        );
        let mut last_turn = self::coordinator();
        last_turn.next_turn = u64::MAX;
        last_turn.active_turn = true;
        assert_eq!(
            last_turn.request(boundary(1, u64::MAX, BoundaryKind::End)),
            Status::Unavailable(Unavailable::InvalidBoundary)
        );
    }
}
