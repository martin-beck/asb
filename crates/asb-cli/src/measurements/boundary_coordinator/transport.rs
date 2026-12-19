//! Experimental socket driver for the test-only boundary model.
//!
//! The transport correlates replies to a collector-bound socket. It cannot
//! verify that a peer actually saw a same-ring marker or that hooks settled.
//! There is no production caller, and no receipt is evidence of causality.
//! This collector-facing framing is not the proposed ASEP epoch framing; an
//! explicit reviewed adapter or a unified protocol is required to join them.
#![allow(unsafe_code)] // poll requires the native descriptor API.

use super::{Boundary, BoundaryKind, Coordinator, Receipt, Status, Unavailable};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

const FRAME_BYTES: usize = 40;
const MAGIC: [u8; 4] = *b"ASBC";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Message {
    Request,
    Observed,
    Unknown,
    Failed,
}

fn encode(boundary: Boundary, message: Message) -> [u8; FRAME_BYTES] {
    let mut bytes = [0; FRAME_BYTES];
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4] = 1;
    bytes[5] = match message {
        Message::Request => 1,
        Message::Observed => 2,
        Message::Unknown => 3,
        Message::Failed => 4,
    };
    bytes[6] = match boundary.kind {
        BoundaryKind::Begin => 1,
        BoundaryKind::End => 2,
    };
    bytes[8..24].copy_from_slice(&boundary.nonce);
    bytes[24..32].copy_from_slice(&boundary.sequence.to_be_bytes());
    bytes[32..40].copy_from_slice(&boundary.turn.to_be_bytes());
    bytes
}

pub(super) fn fixture_reply(boundary: Boundary) -> [u8; FRAME_BYTES] {
    encode(boundary, Message::Observed)
}

fn decode(bytes: &[u8; FRAME_BYTES]) -> Result<(Boundary, Message), ()> {
    if bytes[..4] != MAGIC || bytes[4] != 1 || bytes[7] != 0 {
        return Err(());
    }
    let message = match bytes[5] {
        1 => Message::Request,
        2 => Message::Observed,
        3 => Message::Unknown,
        4 => Message::Failed,
        _ => return Err(()),
    };
    let kind = match bytes[6] {
        1 => BoundaryKind::Begin,
        2 => BoundaryKind::End,
        _ => return Err(()),
    };
    let nonce = bytes[8..24].try_into().unwrap();
    let sequence = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
    let turn = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
    if nonce == [0; 16] || sequence == 0 || turn == 0 {
        return Err(());
    }
    Ok((
        Boundary {
            nonce,
            sequence,
            turn,
            kind,
        },
        message,
    ))
}

struct Peer {
    socket: UnixStream,
    incoming: [u8; FRAME_BYTES],
    incoming_len: usize,
    outgoing: Option<([u8; FRAME_BYTES], usize)>,
}

pub(super) struct Driver {
    coordinator: Coordinator,
    peers: BTreeMap<String, Peer>,
    cancel: UnixStream,
}

impl Driver {
    pub(super) fn new(
        nonce: [u8; 16],
        peers: Vec<(&str, UnixStream)>,
        cancel: UnixStream,
    ) -> io::Result<Self> {
        let names = peers.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        let coordinator = Coordinator::new(nonce, &names)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        cancel.set_nonblocking(true)?;
        let mut registered = BTreeMap::new();
        for (name, socket) in peers {
            socket.set_nonblocking(true)?;
            registered.insert(
                name.to_owned(),
                Peer {
                    socket,
                    incoming: [0; FRAME_BYTES],
                    incoming_len: 0,
                    outgoing: None,
                },
            );
        }
        Ok(Self {
            coordinator,
            peers: registered,
            cancel,
        })
    }

    pub(super) fn request(&mut self, boundary: Boundary) -> Status {
        let status = self.coordinator.request(boundary);
        if matches!(status, Status::Pending { .. }) {
            for peer in self.peers.values_mut() {
                peer.outgoing = Some((encode(boundary, Message::Request), 0));
            }
        }
        status
    }

    /// Blocks on readiness, not a clock. Cancellation is a byte or closure of
    /// the cancellation socket; a peer EOF is a missing receipt. A caller
    /// must keep driving after an acknowledgement to observe late messages.
    pub(super) fn drive(&mut self) -> Status {
        let state = self.coordinator.status();
        if matches!(state, Status::Unavailable(_) | Status::Finished) {
            return state;
        }
        let mut descriptors = Vec::with_capacity(self.peers.len() + 1);
        descriptors.push(libc::pollfd {
            fd: self.cancel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for peer in self.peers.values() {
            descriptors.push(libc::pollfd {
                fd: peer.socket.as_raw_fd(),
                events: libc::POLLIN
                    | if peer.outgoing.is_some() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            });
        }
        loop {
            // SAFETY: descriptors points to initialized pollfd values for the call.
            let result = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    -1,
                )
            };
            if result >= 0 {
                break;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return self.coordinator.fail(Unavailable::CollectorFailed);
            }
        }
        if descriptors[0].revents != 0 {
            return self.coordinator.cancel();
        }
        for ((name, peer), descriptor) in self.peers.iter_mut().zip(&descriptors[1..]) {
            if descriptor.revents & libc::POLLIN != 0 {
                loop {
                    match peer.socket.read(&mut peer.incoming[peer.incoming_len..]) {
                        Ok(0) => return self.coordinator.fail(Unavailable::MissingReceipt),
                        Ok(count) => peer.incoming_len += count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
                    }
                    if peer.incoming_len == FRAME_BYTES {
                        peer.incoming_len = 0;
                        if peer.outgoing.is_some() {
                            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
                        }
                        let Ok((boundary, message)) = decode(&peer.incoming) else {
                            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
                        };
                        let receipt = match message {
                            Message::Observed => Receipt::Observed,
                            Message::Unknown => Receipt::Unknown,
                            Message::Failed => Receipt::Failed,
                            Message::Request => {
                                return self.coordinator.fail(Unavailable::UnexpectedReceipt);
                            }
                        };
                        if let Status::Unavailable(reason) =
                            self.coordinator.receipt(name, boundary, receipt)
                        {
                            return Status::Unavailable(reason);
                        }
                    }
                }
            }
            if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return self.coordinator.fail(Unavailable::MissingReceipt);
            }
            if descriptor.revents & libc::POLLOUT != 0 {
                while let Some((bytes, offset)) = &mut peer.outgoing {
                    match peer.socket.write(&bytes[*offset..]) {
                        Ok(0) => return self.coordinator.fail(Unavailable::CollectorFailed),
                        Ok(count) => *offset += count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
                    }
                    if *offset == FRAME_BYTES {
                        peer.outgoing = None;
                    }
                }
            }
        }
        self.coordinator.status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 16] = [9; 16];

    fn boundary(sequence: u64, turn: u64, kind: BoundaryKind) -> Boundary {
        Boundary {
            nonce: NONCE,
            sequence,
            turn,
            kind,
        }
    }

    fn setup() -> (Driver, UnixStream, UnixStream, UnixStream) {
        let (landlock, landlock_peer) = UnixStream::pair().unwrap();
        let (apparmor, apparmor_peer) = UnixStream::pair().unwrap();
        let (cancel, cancel_peer) = UnixStream::pair().unwrap();
        let driver = Driver::new(
            NONCE,
            vec![("landlock", landlock), ("apparmor", apparmor)],
            cancel,
        )
        .unwrap();
        (driver, landlock_peer, apparmor_peer, cancel_peer)
    }

    fn request(driver: &mut Driver, a: &mut UnixStream, b: &mut UnixStream, boundary: Boundary) {
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        while driver.peers.values().any(|peer| peer.outgoing.is_some()) {
            assert!(matches!(driver.drive(), Status::Pending { .. }));
        }
        let mut frame = [0; FRAME_BYTES];
        a.read_exact(&mut frame).unwrap();
        assert_eq!(decode(&frame), Ok((boundary, Message::Request)));
        b.read_exact(&mut frame).unwrap();
        assert_eq!(decode(&frame), Ok((boundary, Message::Request)));
    }

    #[test]
    fn both_sockets_must_observe_each_exact_boundary() {
        let (mut driver, mut a, mut b, _cancel) = setup();
        let begin = boundary(1, 1, BoundaryKind::Begin);
        request(&mut driver, &mut a, &mut b, begin);
        let ack = encode(begin, Message::Observed);
        a.write_all(&ack[..17]).unwrap();
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        a.write_all(&ack[17..]).unwrap();
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        b.write_all(&ack).unwrap();
        assert_eq!(driver.drive(), Status::Ready);
        let end = boundary(2, 1, BoundaryKind::End);
        request(&mut driver, &mut a, &mut b, end);
        a.write_all(&encode(end, Message::Observed)).unwrap();
        b.write_all(&encode(end, Message::Observed)).unwrap();
        assert_eq!(driver.drive(), Status::Ready);
        assert_eq!(driver.coordinator.finish(), Status::Finished);
    }

    #[test]
    fn malformed_stale_unknown_and_duplicate_replies_fail_closed() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for reply in [
            [0; FRAME_BYTES],
            encode(boundary(2, 1, BoundaryKind::Begin), Message::Observed),
            encode(begin, Message::Request),
        ] {
            let (mut driver, mut a, mut b, _cancel) = setup();
            request(&mut driver, &mut a, &mut b, begin);
            a.write_all(&reply).unwrap();
            assert_eq!(
                driver.drive(),
                Status::Unavailable(Unavailable::UnexpectedReceipt)
            );
        }
        for (message, reason) in [
            (Message::Unknown, Unavailable::UnknownReceipt),
            (Message::Failed, Unavailable::CollectorFailed),
        ] {
            let (mut driver, mut a, mut b, _cancel) = setup();
            request(&mut driver, &mut a, &mut b, begin);
            a.write_all(&encode(begin, message)).unwrap();
            assert_eq!(driver.drive(), Status::Unavailable(reason));
        }
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        let ack = encode(begin, Message::Observed);
        a.write_all(&ack).unwrap();
        a.write_all(&ack).unwrap();
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn peer_closure_and_cancellation_end_a_pending_boundary() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        drop(a);
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );

        let (mut driver, mut a, mut b, mut cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        cancel.write_all(&[1]).unwrap();
        assert_eq!(driver.drive(), Status::Unavailable(Unavailable::Cancelled));
        assert_eq!(driver.drive(), Status::Unavailable(Unavailable::Cancelled));
    }

    #[test]
    fn partial_frame_then_eof_is_missing_not_success() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        a.write_all(&encode(begin, Message::Observed)[..7]).unwrap();
        drop(a);
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );
    }

    #[test]
    fn late_reply_after_acknowledgement_is_not_silently_accepted() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        let ack = encode(begin, Message::Observed);
        a.write_all(&ack).unwrap();
        b.write_all(&ack).unwrap();
        assert_eq!(driver.drive(), Status::Ready);
        a.write_all(&ack).unwrap();
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn unsolicited_receipt_before_full_request_is_rejected() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        for offset in [0, FRAME_BYTES - 1] {
            let (mut driver, mut a, _b, _cancel) = setup();
            assert!(matches!(driver.request(begin), Status::Pending { .. }));
            driver
                .peers
                .get_mut("landlock")
                .unwrap()
                .outgoing
                .as_mut()
                .unwrap()
                .1 = offset;
            a.write_all(&encode(begin, Message::Observed)).unwrap();
            assert_eq!(
                driver.drive(),
                Status::Unavailable(Unavailable::UnexpectedReceipt)
            );
        }
    }
}
