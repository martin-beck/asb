//! Test-only negotiation against an actual measurement session's adapter and
//! producer sets. This does not establish collector readiness, marker
//! provenance, quiescence, or attribution and is not called by production.

use super::transport::Driver;
use crate::measurements::Session;
use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;

impl Session {
    fn test_boundary_driver(
        &self,
        nonce: [u8; 16],
        requested: &[&str],
        channels: Vec<(&str, UnixStream)>,
        cancel: UnixStream,
    ) -> Result<Driver, &'static str> {
        if self.run_failed || self.run_finishing {
            return Err("session is not available for boundary negotiation");
        }
        let requested_set: BTreeSet<_> = requested.iter().copied().collect();
        let channel_set: BTreeSet<_> = channels.iter().map(|(name, _)| *name).collect();
        if requested_set.is_empty()
            || requested_set.len() != requested.len()
            || channel_set.len() != channels.len()
            || requested_set != channel_set
        {
            return Err("requested collectors and channels do not match");
        }
        for name in &requested_set {
            if self
                .adapters
                .iter()
                .filter(|adapter| adapter.id() == *name)
                .count()
                != 1
                || self
                    .collectors
                    .iter()
                    .filter(|collector| collector.adapter.id() == *name && collector.name == *name)
                    .count()
                    != 1
            {
                return Err("collector adapter and producer record must each appear exactly once");
            }
        }
        Driver::new(nonce, channels, cancel).map_err(|_| "invalid boundary transport")
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Boundary, BoundaryKind, Status, Unavailable, transport};
    use super::*;
    use crate::collectors::CollectorAdapter;
    use crate::measurements::{Collector, Producer};
    use std::io::{Read, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::time::Instant;

    const NONCE: [u8; 16] = [3; 16];

    struct Adapter;
    impl CollectorAdapter for Adapter {
        fn id(&self) -> &'static str {
            "landlock"
        }
    }
    static ADAPTER: Adapter = Adapter;

    fn session(root: &std::path::Path) -> Session {
        let mut session = Session::start_with_collectors(root, &[], None).unwrap();
        session.set_test_adapters(vec![&ADAPTER]);
        session
    }

    fn collector(root: &std::path::Path) -> Collector {
        Collector {
            name: "landlock".into(),
            adapter: &ADAPTER,
            producer: Producer::completed(std::process::ExitStatus::from_raw(0)),
            started: Instant::now(),
            captures: [
                crate::evidence::Capture::create(&root.join("fixture.stdout")).unwrap(),
                crate::evidence::Capture::create(&root.join("fixture.stderr")).unwrap(),
            ],
        }
    }

    fn sockets() -> (
        Vec<(&'static str, UnixStream)>,
        UnixStream,
        UnixStream,
        UnixStream,
    ) {
        let (driver, peer) = UnixStream::pair().unwrap();
        let (cancel, cancel_peer) = UnixStream::pair().unwrap();
        (vec![("landlock", driver)], peer, cancel, cancel_peer)
    }

    #[test]
    fn session_requires_negotiated_producer_record_and_exact_channel() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-boundary-session-")
                .unwrap();
        let mut session = session(&root);
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
                .is_err()
        );
        session.collectors.push(collector(&root));
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["apparmor"], channels, cancel)
                .is_err()
        );
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock", "landlock"], channels, cancel)
                .is_err()
        );
        let (channels, _peer, cancel, _cancel_peer) = sockets();
        assert!(
            session
                .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
                .is_ok()
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn negotiated_fixture_socket_requires_matching_receipt_and_cancels() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-boundary-session-")
                .unwrap();
        let mut session = session(&root);
        session.collectors.push(collector(&root));
        let (channels, mut peer, cancel, mut cancel_peer) = sockets();
        let mut driver = session
            .test_boundary_driver(NONCE, &["landlock"], channels, cancel)
            .unwrap();
        let begin = Boundary {
            nonce: NONCE,
            sequence: 1,
            turn: 1,
            kind: BoundaryKind::Begin,
        };
        assert!(matches!(driver.request(begin), Status::Pending { .. }));
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        let mut request = [0; 40];
        peer.read_exact(&mut request).unwrap();
        peer.write_all(&transport::fixture_reply(begin)).unwrap();
        assert_eq!(driver.drive(), Status::Ready);
        cancel_peer.write_all(&[1]).unwrap();
        assert_eq!(driver.drive(), Status::Unavailable(Unavailable::Cancelled));
        drop(driver);
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }
}
