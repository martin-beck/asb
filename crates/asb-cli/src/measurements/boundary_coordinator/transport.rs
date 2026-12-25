//! Experimental socket driver for the unwired boundary model.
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
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub(super) const FRAME_BYTES: usize = 40;
const MAGIC: [u8; 4] = *b"ASBC";

fn poll_before(fds: &mut [libc::pollfd], deadline: Instant) -> io::Result<bool> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        // SAFETY: the slice contains initialized pollfd values for the call.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        if result > 0 {
            return Ok(true);
        }
        if result == 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Message {
    Request,
    Observed,
    Unknown,
    Failed,
}

pub(super) fn encode(boundary: Boundary, message: Message) -> [u8; FRAME_BYTES] {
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

pub(super) fn decode(bytes: &[u8; FRAME_BYTES]) -> Result<(Boundary, Message), ()> {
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

enum Endpoint<'a> {
    Socket(UnixStream),
    #[cfg(target_os = "linux")]
    Producer(crate::measurements::Producer),
    #[cfg(target_os = "linux")]
    BorrowedProducer(&'a mut crate::measurements::Producer),
    #[cfg(not(target_os = "linux"))]
    Borrowed(std::marker::PhantomData<&'a mut ()>),
}

impl Endpoint<'_> {
    fn fd(&mut self) -> io::Result<RawFd> {
        match self {
            Self::Socket(socket) => Ok(socket.as_raw_fd()),
            #[cfg(target_os = "linux")]
            Self::Producer(producer) => producer.channel_poll_fd().map_err(io::Error::other),
            #[cfg(target_os = "linux")]
            Self::BorrowedProducer(producer) => {
                producer.channel_poll_fd().map_err(io::Error::other)
            }
            #[cfg(not(target_os = "linux"))]
            Self::Borrowed(_) => unreachable!(),
        }
    }

    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.read(data),
            #[cfg(target_os = "linux")]
            Self::Producer(producer) => producer.channel_read(data).map_err(|error| {
                if error.starts_with("collector channel read pending:") {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    io::Error::other(error)
                }
            }),
            #[cfg(target_os = "linux")]
            Self::BorrowedProducer(producer) => {
                producer.channel_read(data).map_err(channel_read_error)
            }
            #[cfg(not(target_os = "linux"))]
            Self::Borrowed(_) => unreachable!(),
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.write(data),
            #[cfg(target_os = "linux")]
            Self::Producer(producer) => producer.channel_write(data).map_err(|error| {
                if error.starts_with("collector channel write pending:") {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    io::Error::other(error)
                }
            }),
            #[cfg(target_os = "linux")]
            Self::BorrowedProducer(producer) => {
                producer.channel_write(data).map_err(channel_write_error)
            }
            #[cfg(not(target_os = "linux"))]
            Self::Borrowed(_) => unreachable!(),
        }
    }
}

#[cfg(target_os = "linux")]
fn channel_read_error(error: String) -> io::Error {
    if error.starts_with("collector channel read pending:") {
        io::ErrorKind::WouldBlock.into()
    } else {
        io::Error::other(error)
    }
}

#[cfg(target_os = "linux")]
fn channel_write_error(error: String) -> io::Error {
    if error.starts_with("collector channel write pending:") {
        io::ErrorKind::WouldBlock.into()
    } else {
        io::Error::other(error)
    }
}

struct Peer<'a> {
    endpoint: Endpoint<'a>,
    incoming: [u8; FRAME_BYTES],
    incoming_len: usize,
    outgoing: Option<([u8; FRAME_BYTES], usize)>,
}

pub(super) struct Driver<'a> {
    coordinator: Coordinator,
    peers: BTreeMap<String, Peer<'a>>,
    cancel: UnixStream,
    closing: bool,
    eof_observed: bool,
    pending_deadline: Option<Instant>,
}

impl<'a> Driver<'a> {
    #[cfg(test)]
    pub(super) fn finish_fixture(&mut self) -> Status {
        self.coordinator.finish()
    }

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
                    endpoint: Endpoint::Socket(socket),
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
            closing: false,
            eof_observed: false,
            pending_deadline: None,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_producers(
        nonce: [u8; 16],
        producers: Vec<(&str, crate::measurements::Producer)>,
        cancel: UnixStream,
    ) -> io::Result<Self> {
        Self::with_named_producers(
            nonce,
            producers
                .into_iter()
                .map(|(name, producer)| (name.to_owned(), producer))
                .collect(),
            cancel,
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_named_producers(
        nonce: [u8; 16],
        producers: Vec<(String, crate::measurements::Producer)>,
        cancel: UnixStream,
    ) -> io::Result<Self> {
        let names = producers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        let coordinator = Coordinator::new(nonce, &names)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        cancel.set_nonblocking(true)?;
        Ok(Self::with_prevalidated_producers(
            coordinator,
            producers,
            cancel,
        ))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_prevalidated_producers(
        coordinator: Coordinator,
        producers: Vec<(String, crate::measurements::Producer)>,
        cancel: UnixStream,
    ) -> Self {
        let peers = producers
            .into_iter()
            .map(|(name, producer)| {
                (
                    name,
                    Peer {
                        endpoint: Endpoint::Producer(producer),
                        incoming: [0; FRAME_BYTES],
                        incoming_len: 0,
                        outgoing: None,
                    },
                )
            })
            .collect();
        Self {
            coordinator,
            peers,
            cancel,
            closing: false,
            eof_observed: false,
            pending_deadline: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_borrowed_producers(
        nonce: [u8; 16],
        mut producers: Vec<(&str, &'a mut crate::measurements::Producer)>,
        cancel: UnixStream,
    ) -> io::Result<Self> {
        let names = producers.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        let coordinator = Coordinator::new(nonce, &names)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        cancel.set_nonblocking(true)?;
        for (_, producer) in &mut producers {
            producer.channel_poll_fd().map_err(io::Error::other)?;
        }
        let peers = producers
            .into_iter()
            .map(|(name, producer)| {
                (
                    name.to_owned(),
                    Peer {
                        endpoint: Endpoint::BorrowedProducer(producer),
                        incoming: [0; FRAME_BYTES],
                        incoming_len: 0,
                        outgoing: None,
                    },
                )
            })
            .collect();
        Ok(Self {
            coordinator,
            peers,
            cancel,
            closing: false,
            eof_observed: false,
            pending_deadline: None,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn close_producer_writes(&mut self) -> Status {
        if self.closing {
            return self.coordinator.fail(Unavailable::InvalidBoundary);
        }
        if self
            .peers
            .values()
            .any(|peer| peer.incoming_len != 0 || peer.outgoing.is_some())
        {
            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
        }
        if self.coordinator.finish() != Status::Finished {
            return self.coordinator.status();
        }
        for peer in self.peers.values_mut() {
            match &mut peer.endpoint {
                Endpoint::Producer(producer) => {
                    if producer.channel_close_writes().is_err() {
                        return self.coordinator.fail(Unavailable::CollectorFailed);
                    }
                }
                Endpoint::BorrowedProducer(producer) => {
                    if producer.channel_close_writes().is_err() {
                        return self.coordinator.fail(Unavailable::CollectorFailed);
                    }
                }
                _ => return self.coordinator.fail(Unavailable::CollectorFailed),
            }
        }
        self.closing = true;
        self.coordinator.status()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn await_producer_eof(&mut self) -> Status {
        self.await_producer_eof_before(Instant::now() + Duration::from_secs(30))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn await_producer_eof_before(&mut self, deadline: Instant) -> Status {
        if !self.closing || self.coordinator.status() != Status::Finished {
            return self.coordinator.fail(Unavailable::MissingReceipt);
        }
        if self
            .peers
            .values()
            .any(|peer| peer.incoming_len != 0 || peer.outgoing.is_some())
        {
            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
        }
        let mut pending = self
            .peers
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        while !pending.is_empty() {
            let mut fds = vec![libc::pollfd {
                fd: self.cancel.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            for name in &pending {
                let peer = self.peers.get_mut(name).expect("registered peer");
                let Ok(fd) = peer.endpoint.fd() else {
                    return self.coordinator.fail(Unavailable::CollectorFailed);
                };
                fds.push(libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            match poll_before(&mut fds, deadline) {
                Ok(true) => {}
                Ok(false) => return self.coordinator.fail(Unavailable::TimedOut),
                Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
            }
            if fds[0].revents != 0 {
                return self.coordinator.cancel();
            }
            let names = pending.iter().cloned().collect::<Vec<_>>();
            for (name, fd) in names.into_iter().zip(&fds[1..]) {
                if fd.revents == 0 {
                    continue;
                }
                let mut byte = [0];
                match self
                    .peers
                    .get_mut(&name)
                    .expect("registered peer")
                    .endpoint
                    .read(&mut byte)
                {
                    Ok(0) => {
                        pending.remove(&name);
                    }
                    Ok(_) => return self.coordinator.fail(Unavailable::UnexpectedReceipt),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
                }
            }
        }
        self.eof_observed = true;
        self.coordinator.status()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stop_producers(
        &mut self,
    ) -> Vec<(String, crate::measurements::ProducerCompletion)> {
        self.stop_producers_with_owner(None)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stop_producers_with_owner(
        &mut self,
        owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
    ) -> Vec<(String, crate::measurements::ProducerCompletion)> {
        let deadline = std::time::Instant::now()
            + self
                .peers
                .values()
                .filter_map(|peer| match &peer.endpoint {
                    Endpoint::Producer(producer) => Some(producer.stop_budget()),
                    Endpoint::BorrowedProducer(_) => None,
                    Endpoint::Socket(_) => None,
                })
                .max()
                .unwrap_or_default();
        self.stop_producers_before(owner, deadline)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stop_producers_before(
        &mut self,
        owner: Option<std::sync::Arc<crate::output_lock::OutputLock>>,
        deadline: std::time::Instant,
    ) -> Vec<(String, crate::measurements::ProducerCompletion)> {
        assert!(
            !self
                .peers
                .values()
                .any(|peer| matches!(peer.endpoint, Endpoint::BorrowedProducer(_))),
            "borrowed producers must be stopped by their owning Session"
        );
        if !self.eof_observed {
            self.coordinator.fail(Unavailable::MissingReceipt);
        }
        for peer in self.peers.values() {
            if let Endpoint::Producer(producer) = &peer.endpoint {
                producer.request_stop();
            }
        }
        self.peers
            .iter_mut()
            .filter_map(|(name, peer)| match &mut peer.endpoint {
                Endpoint::Producer(producer) => Some((
                    name.clone(),
                    producer.stop_before_with_owner(deadline, owner.clone()),
                )),
                Endpoint::BorrowedProducer(_) => None,
                Endpoint::Socket(_) => None,
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn status(&self) -> Status {
        self.coordinator.status()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn completed_with_eof(&self) -> bool {
        self.closing && self.eof_observed && self.coordinator.status() == Status::Finished
    }

    pub(super) fn request(&mut self, boundary: Boundary) -> Status {
        if self.peers.values().any(|peer| peer.incoming_len != 0) {
            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
        }
        let status = self.coordinator.request(boundary);
        if matches!(status, Status::Pending { .. }) {
            self.pending_deadline = Some(Instant::now() + Duration::from_secs(30));
            for peer in self.peers.values_mut() {
                peer.outgoing = Some((encode(boundary, Message::Request), 0));
            }
        }
        status
    }

    /// Blocks on readiness up to a deadline. Cancellation is a byte or closure of
    /// the cancellation socket; a peer EOF is a missing receipt. A caller
    /// must keep driving after an acknowledgement to observe late messages.
    pub(super) fn drive(&mut self) -> Status {
        self.drive_before(
            self.pending_deadline
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(30)),
        )
    }

    pub(super) fn drive_before(&mut self, deadline: Instant) -> Status {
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
        for peer in self.peers.values_mut() {
            let fd = match peer.endpoint.fd() {
                Ok(fd) => fd,
                Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
            };
            descriptors.push(libc::pollfd {
                fd,
                events: libc::POLLIN
                    | if peer.outgoing.is_some() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            });
        }
        let deadline = self
            .pending_deadline
            .map_or(deadline, |stored| stored.min(deadline));
        let pending = matches!(state, Status::Pending { .. });
        if pending {
            self.pending_deadline = Some(deadline);
        }
        match poll_before(&mut descriptors, deadline) {
            Ok(true) => {}
            Ok(false) if !pending => return self.coordinator.status(),
            Ok(false) => return self.coordinator.fail(Unavailable::TimedOut),
            Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
        }
        if descriptors[0].revents != 0 {
            return self.coordinator.cancel();
        }
        for ((name, peer), descriptor) in self.peers.iter_mut().zip(&descriptors[1..]) {
            if descriptor.revents & libc::POLLIN != 0 {
                loop {
                    if Instant::now() >= deadline {
                        return if pending {
                            self.coordinator.fail(Unavailable::TimedOut)
                        } else {
                            self.coordinator.status()
                        };
                    }
                    match peer.endpoint.read(&mut peer.incoming[peer.incoming_len..]) {
                        Ok(0) => return self.coordinator.fail(Unavailable::MissingReceipt),
                        Ok(_)
                            if !matches!(
                                self.coordinator.status(),
                                Status::Pending { waiting, .. } if waiting.contains(name)
                            ) =>
                        {
                            return self.coordinator.fail(Unavailable::UnexpectedReceipt);
                        }
                        Ok(count) => peer.incoming_len += count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                            if Instant::now() >= deadline {
                                return if pending {
                                    self.coordinator.fail(Unavailable::TimedOut)
                                } else {
                                    self.coordinator.status()
                                };
                            }
                            continue;
                        }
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
                    if Instant::now() >= deadline {
                        return self.coordinator.fail(Unavailable::TimedOut);
                    }
                    match peer.endpoint.write(&bytes[*offset..]) {
                        Ok(0) => return self.coordinator.fail(Unavailable::CollectorFailed),
                        Ok(count) => *offset += count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                            if Instant::now() >= deadline {
                                return self.coordinator.fail(Unavailable::TimedOut);
                            }
                            continue;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return self.coordinator.fail(Unavailable::CollectorFailed),
                    }
                    if *offset == FRAME_BYTES {
                        peer.outgoing = None;
                    }
                }
            }
        }
        let status = self.coordinator.status();
        if status == Status::Ready {
            if self.peers.values().any(|peer| peer.incoming_len != 0) {
                return self.coordinator.fail(Unavailable::UnexpectedReceipt);
            }
            self.pending_deadline = None;
        }
        status
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    use std::{
        io::{BufRead, BufReader},
        process::{Child, ChildStdout},
        sync::mpsc,
        time::{Duration, Instant},
    };

    const NONCE: [u8; 16] = [9; 16];

    #[cfg(target_os = "linux")]
    pub(in crate::measurements::boundary_coordinator) struct FixtureWatchdog {
        stop: mpsc::Sender<()>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(target_os = "linux")]
    impl FixtureWatchdog {
        pub(in crate::measurements::boundary_coordinator) fn start(
            mut cancel: UnixStream,
            timeout: Duration,
        ) -> Self {
            let (stop, receiver) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                if matches!(
                    receiver.recv_timeout(timeout),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    let _ = cancel.write_all(&[1]);
                }
            });
            Self {
                stop,
                thread: Some(thread),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for FixtureWatchdog {
        fn drop(&mut self) {
            let _ = self.stop.send(());
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    #[cfg(target_os = "linux")]
    struct FixtureRoot {
        child: Option<Child>,
        keeper: crate::process_cleanup::OwnedReaper,
        unconfirmed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    #[cfg(target_os = "linux")]
    impl FixtureRoot {
        fn spawn(command: &mut std::process::Command) -> io::Result<Self> {
            let keeper = crate::process_cleanup::OwnedReaper::new("dual-fixture-root")
                .map_err(io::Error::other)?;
            Ok(Self {
                child: Some(command.spawn()?),
                keeper,
                unconfirmed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            })
        }

        fn child(&mut self) -> &mut Child {
            self.child
                .as_mut()
                .expect("fixture root in cleanup custody")
        }

        fn stop_with(
            &mut self,
            timeout: Duration,
            mut observe: impl FnMut(&mut Child) -> io::Result<Option<std::process::ExitStatus>>,
        ) -> io::Result<()> {
            let Some(mut child) = self.child.take() else {
                return Ok(());
            };
            match observe(&mut child) {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {}
                Err(error) => {
                    self.unconfirmed
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.keeper.adopt_wait_only(child);
                    return Err(io::Error::other(format!(
                        "fixture root cleanup unconfirmed; exact child retained in wait-only custody; observation={error}"
                    )));
                }
            }
            let signal = child.kill();
            let deadline = Instant::now() + timeout;
            loop {
                match observe(&mut child) {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    result => {
                        self.unconfirmed
                            .store(true, std::sync::atomic::Ordering::Release);
                        self.keeper.adopt_wait_only(child);
                        return Err(io::Error::other(format!(
                            "fixture root cleanup unconfirmed; exact child retained in wait-only custody; observation={result:?}; signal={signal:?}"
                        )));
                    }
                }
            }
        }

        fn stop(&mut self) -> io::Result<()> {
            self.stop_with(Duration::from_secs(5), Child::try_wait)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements::boundary_coordinator) fn fixture_line(
        root: &mut Child,
        output: &mut BufReader<ChildStdout>,
        timeout: Duration,
    ) -> io::Result<String> {
        fixture_line_with(|| root.try_wait(), output, timeout)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements::boundary_coordinator) fn fixture_line_with(
        mut observe: impl FnMut() -> io::Result<Option<std::process::ExitStatus>>,
        output: &mut BufReader<ChildStdout>,
        timeout: Duration,
    ) -> io::Result<String> {
        let deadline = Instant::now() + timeout;
        let mut bytes = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixture root output deadline exceeded",
                ));
            }
            let mut fd = libc::pollfd {
                fd: output.get_ref().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // Buffered bytes must be consumed before polling the underlying pipe.
            if output.buffer().is_empty() {
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100));
                let result = unsafe { libc::poll(&mut fd, 1, wait.as_millis().max(1) as i32) };
                if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return Err(io::Error::last_os_error());
                }
                if result <= 0 {
                    if observe()?.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "fixture root exited before output",
                        ));
                    }
                    continue;
                }
            }
            let available = output.fill_buf()?;
            if available.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "fixture root closed output",
                ));
            }
            let used = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(available.len(), |index| index + 1);
            if bytes.len() + used > 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fixture root output exceeds limit",
                ));
            }
            bytes.extend_from_slice(&available[..used]);
            output.consume(used);
            if bytes.last() == Some(&b'\n') {
                return String::from_utf8(bytes)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements::boundary_coordinator) fn fixture_wait(
        root: &mut Child,
        timeout: Duration,
    ) -> io::Result<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = root.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixture root exit deadline exceeded",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(target_os = "linux")]
    pub(in crate::measurements::boundary_coordinator) fn fixture_start_ticks(
        pid: u32,
    ) -> io::Result<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        stat.rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(19))
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid fixture process start identity",
                )
            })
    }

    fn boundary(sequence: u64, turn: u64, kind: BoundaryKind) -> Boundary {
        Boundary {
            nonce: NONCE,
            sequence,
            turn,
            kind,
        }
    }

    fn setup() -> (Driver<'static>, UnixStream, UnixStream, UnixStream) {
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

    #[test]
    fn silent_peer_times_out_without_cancellation() {
        let (mut driver, _landlock, _apparmor, _cancel) = setup();
        let boundary = Boundary {
            nonce: NONCE,
            sequence: 1,
            turn: 1,
            kind: BoundaryKind::Begin,
        };
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        let deadline = Instant::now() + Duration::from_millis(100);
        while matches!(driver.drive_before(deadline), Status::Pending { .. }) {}
        assert_eq!(
            driver.coordinator.status(),
            Status::Unavailable(Unavailable::TimedOut)
        );
    }

    #[test]
    fn trickled_partial_receipt_cannot_extend_pending_deadline() {
        let (mut driver, mut landlock, _apparmor, _cancel) = setup();
        let boundary = Boundary {
            nonce: NONCE,
            sequence: 1,
            turn: 1,
            kind: BoundaryKind::Begin,
        };
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        let start = Instant::now();
        driver.pending_deadline = Some(start + Duration::from_millis(150));
        let sender = std::thread::spawn(move || {
            for byte in encode(boundary, Message::Observed) {
                if landlock.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        while matches!(driver.drive(), Status::Pending { .. }) {}
        assert_eq!(
            driver.coordinator.status(),
            Status::Unavailable(Unavailable::TimedOut)
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(driver);
        sender.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn silent_peer_times_out_during_eof_settlement() {
        let (mut driver, _landlock, _apparmor, _cancel) = setup();
        driver.coordinator.finished = true;
        driver.closing = true;
        assert_eq!(
            driver.await_producer_eof_before(Instant::now() + Duration::from_millis(100)),
            Status::Unavailable(Unavailable::TimedOut)
        );
    }

    fn request(
        driver: &mut Driver<'_>,
        a: &mut UnixStream,
        b: &mut UnixStream,
        boundary: Boundary,
    ) {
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
    fn ready_clears_previous_deadline_and_late_receipt_is_still_rejected() {
        let (mut driver, mut a, mut b, _cancel) = setup();
        let begin = boundary(1, 1, BoundaryKind::Begin);
        request(&mut driver, &mut a, &mut b, begin);
        driver.pending_deadline = Some(Instant::now() + Duration::from_millis(100));
        a.write_all(&encode(begin, Message::Observed)).unwrap();
        b.write_all(&encode(begin, Message::Observed)).unwrap();
        while matches!(driver.drive(), Status::Pending { .. }) {}
        assert_eq!(driver.coordinator.status(), Status::Ready);
        assert!(driver.pending_deadline.is_none());
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            driver.drive_before(Instant::now() + Duration::from_millis(10)),
            Status::Ready
        );
        assert!(driver.pending_deadline.is_none());
        a.write_all(&encode(begin, Message::Observed)).unwrap();
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn ready_idle_timeout_does_not_prevent_next_boundary() {
        let (mut driver, mut a, mut b, _cancel) = setup();
        let begin = boundary(1, 1, BoundaryKind::Begin);
        request(&mut driver, &mut a, &mut b, begin);
        a.write_all(&encode(begin, Message::Observed)).unwrap();
        b.write_all(&encode(begin, Message::Observed)).unwrap();
        while matches!(driver.drive(), Status::Pending { .. }) {}
        for _ in 0..2 {
            assert_eq!(
                driver.drive_before(Instant::now() + Duration::from_millis(10)),
                Status::Ready
            );
            assert!(driver.pending_deadline.is_none());
        }
        let end = boundary(2, 1, BoundaryKind::End);
        request(&mut driver, &mut a, &mut b, end);
        a.write_all(&encode(end, Message::Observed)).unwrap();
        b.write_all(&encode(end, Message::Observed)).unwrap();
        while matches!(driver.drive(), Status::Pending { .. }) {}
        assert_eq!(driver.coordinator.status(), Status::Ready);
    }

    #[test]
    fn late_partial_receipt_while_idle_cannot_reach_next_boundary() {
        let (mut driver, mut a, mut b, _cancel) = setup();
        let begin = boundary(1, 1, BoundaryKind::Begin);
        request(&mut driver, &mut a, &mut b, begin);
        a.write_all(&encode(begin, Message::Observed)).unwrap();
        b.write_all(&encode(begin, Message::Observed)).unwrap();
        while matches!(driver.drive(), Status::Pending { .. }) {}
        assert_eq!(
            driver.drive_before(Instant::now() + Duration::from_millis(10)),
            Status::Ready
        );
        a.write_all(&encode(begin, Message::Observed)[..5]).unwrap();
        assert_eq!(
            driver.drive_before(Instant::now() + Duration::from_secs(1)),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
        assert_eq!(
            driver.request(boundary(2, 1, BoundaryKind::End)),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_watchdog_cancels_silent_peer() {
        let (mut driver, _a, _b, cancel) = setup();
        let _watchdog = FixtureWatchdog::start(cancel, Duration::from_millis(100));
        assert!(matches!(
            driver.request(boundary(1, 1, BoundaryKind::Begin)),
            Status::Pending { .. }
        ));
        while matches!(driver.coordinator.status(), Status::Pending { .. }) {
            driver.drive();
        }
        assert_eq!(
            driver.coordinator.status(),
            Status::Unavailable(Unavailable::Cancelled)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_silent_root_times_out_and_is_reaped() {
        use std::process::{Command, Stdio};
        let mut root = FixtureRoot::spawn(
            Command::new("python3")
                .args(["-I", "-S", "-c", "import time; time.sleep(60)"])
                .stdout(Stdio::piped()),
        )
        .unwrap();
        let pid = root.child().id();
        let unconfirmed = std::sync::Arc::clone(&root.unconfirmed);
        let mut output = BufReader::new(root.child().stdout.take().unwrap());
        assert_eq!(
            fixture_line(root.child(), &mut output, Duration::from_millis(100))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        drop(root);
        assert!(!unconfirmed.load(std::sync::atomic::Ordering::Acquire));
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_unconfirmed_root_cleanup_retains_custody() {
        use std::process::Command;
        let workers = crate::process_cleanup::test_support::Scope::new();
        let mut root = FixtureRoot::spawn(Command::new("python3").args([
            "-I",
            "-S",
            "-c",
            "import time; time.sleep(60)",
        ]))
        .unwrap();
        let error = root
            .stop_with(Duration::from_millis(20), |_| Ok(None))
            .unwrap_err();
        assert!(error.to_string().contains("cleanup unconfirmed"));
        assert!(root.child.is_none());
        let unconfirmed = std::sync::Arc::clone(&root.unconfirmed);
        assert_eq!(workers.count(), 1);
        drop(root);
        assert!(unconfirmed.load(std::sync::atomic::Ordering::Acquire));
        workers.wait_finished();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_observation_failure_preserves_live_child_without_signalling() {
        use std::process::{Command, Stdio};
        let workers = crate::process_cleanup::test_support::Scope::new();
        let mut root = FixtureRoot::spawn(
            Command::new("python3")
                .args(["-I", "-S", "-c", "import sys; sys.stdin.read(1)"])
                .stdin(Stdio::piped()),
        )
        .unwrap();
        let pid = root.child().id();
        let unconfirmed = std::sync::Arc::clone(&root.unconfirmed);
        let mut input = root.child().stdin.take().unwrap();
        let error = root
            .stop_with(Duration::from_millis(20), |_| {
                Err(io::Error::other("injected observation failure"))
            })
            .unwrap_err();
        assert!(error.to_string().contains("wait-only custody"));
        assert!(root.child.is_none());
        drop(root);
        assert!(unconfirmed.load(std::sync::atomic::Ordering::Acquire));
        assert!(!workers.finished());
        assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
        input.write_all(b"x").unwrap();
        drop(input);
        workers.wait_finished();
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_cleanup_outcome_survives_unwind_without_output() {
        use std::process::{Command, Stdio};
        let workers = crate::process_cleanup::test_support::Scope::new();
        let mut root = FixtureRoot::spawn(
            Command::new("python3")
                .args(["-I", "-S", "-c", "import sys; sys.stdin.read(1)"])
                .stdin(Stdio::piped()),
        )
        .unwrap();
        let mut input = root.child().stdin.take().unwrap();
        let unconfirmed = std::sync::Arc::clone(&root.unconfirmed);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = root.stop_with(Duration::ZERO, |_| Err(io::Error::other("injected")));
            panic!("fixture failed");
        }));
        assert!(unwind.is_err());
        assert!(unconfirmed.load(std::sync::atomic::Ordering::Acquire));
        assert!(!workers.finished());
        input.write_all(b"x").unwrap();
        drop(input);
        workers.wait_finished();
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
        // Forked fixture processes can temporarily inherit this socket.
        // Half-close guarantees EOF even if an inherited copy remains open.
        a.shutdown(std::net::Shutdown::Write).unwrap();
        #[cfg(target_os = "linux")]
        let _watchdog = FixtureWatchdog::start(_cancel, Duration::from_secs(5));
        let mut status = driver.drive();
        while matches!(status, Status::Pending { .. }) {
            status = driver.drive();
        }
        assert_eq!(status, Status::Unavailable(Unavailable::MissingReceipt));
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::MissingReceipt)
        );
    }

    #[test]
    fn partial_frame_on_open_socket_remains_pending_until_completed() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        let ack = encode(begin, Message::Observed);
        #[cfg(target_os = "linux")]
        let _watchdog = FixtureWatchdog::start(_cancel, Duration::from_secs(5));
        a.write_all(&ack[..7]).unwrap();
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        a.write_all(&ack[7..]).unwrap();
        b.write_all(&ack).unwrap();
        while matches!(driver.coordinator.status(), Status::Pending { .. }) {
            driver.drive();
        }
        assert_eq!(driver.coordinator.status(), Status::Ready);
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
    fn partial_unsolicited_frame_after_last_ack_fails_immediately() {
        let begin = boundary(1, 1, BoundaryKind::Begin);
        let (mut driver, mut a, mut b, _cancel) = setup();
        request(&mut driver, &mut a, &mut b, begin);
        let ack = encode(begin, Message::Observed);
        a.write_all(&ack).unwrap();
        assert!(matches!(driver.drive(), Status::Pending { .. }));
        b.write_all(&ack).unwrap();
        b.write_all(&ack[..1]).unwrap();
        assert_eq!(
            driver.drive(),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[test]
    fn partial_duplicate_from_acknowledged_peer_fails_before_other_receipt() {
        for first_is_a in [true, false] {
            for separate_read in [true, false] {
                let begin = boundary(1, 1, BoundaryKind::Begin);
                let (mut driver, mut a, mut b, _cancel) = setup();
                request(&mut driver, &mut a, &mut b, begin);
                let ack = encode(begin, Message::Observed);
                let (first, other) = if first_is_a {
                    (&mut a, &mut b)
                } else {
                    (&mut b, &mut a)
                };
                first.write_all(&ack).unwrap();
                if separate_read {
                    assert!(matches!(driver.drive(), Status::Pending { .. }));
                }
                first.write_all(&ack[..1]).unwrap();
                assert_eq!(
                    driver.drive(),
                    Status::Unavailable(Unavailable::UnexpectedReceipt),
                    "first_is_a={first_is_a}, separate_read={separate_read}"
                );
                other.write_all(&ack).unwrap();
                assert_eq!(
                    driver.request(boundary(2, 1, BoundaryKind::End)),
                    Status::Unavailable(Unavailable::UnexpectedReceipt)
                );
            }
        }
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

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_producer_channel_drives_two_boundaries_and_settles() {
        use crate::measurements::producer::{Policy, command};
        use std::fs::File;
        use std::path::Path;
        use std::time::Duration;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-owned-boundary-")
            .unwrap();
        let runtime = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let python = crate::tools::host_executable(Path::new("python3")).unwrap();
        let script = "import os,sys,time\nf=int(sys.argv[-1])\nprint('READY',flush=True)\nfor _ in range(2):\n b=b''\n while len(b)<40:\n  p=os.read(f,40-len(b))\n  if not p: sys.exit(2)\n  b+=p\n b=bytearray(b); b[5]=2\n os.write(f,b[:13]); os.write(f,b[13:])\nassert os.read(f,1)==b''\nos.close(f)\nwhile True: time.sleep(1)";
        let mut launch = crate::launch::ProcessLaunch::new(&runtime);
        launch
            .arg("__asb-collector-channel")
            .arg(&python)
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg(script);
        let (mut command, route) = command(&mut launch).unwrap();
        let producer = crate::measurements::Producer::spawn_with_owned_channel(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(2)),
            },
            [
                File::create(root.join("stdout")).unwrap(),
                File::create(root.join("stderr")).unwrap(),
            ],
            None,
            None,
            &python,
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !std::fs::read(root.join("stdout"))
            .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let (cancel, _cancel_peer) = UnixStream::pair().unwrap();
        let mut driver =
            Driver::with_producers(NONCE, vec![("landlock", producer)], cancel).unwrap();
        for boundary in [
            boundary(1, 1, BoundaryKind::Begin),
            boundary(2, 1, BoundaryKind::End),
        ] {
            assert!(matches!(driver.request(boundary), Status::Pending { .. }));
            while matches!(driver.coordinator.status(), Status::Pending { .. }) {
                assert!(!matches!(driver.drive(), Status::Unavailable(_)));
            }
            assert_eq!(driver.coordinator.status(), Status::Ready);
        }
        assert_eq!(driver.close_producer_writes(), Status::Finished);
        assert_eq!(driver.await_producer_eof(), Status::Finished);
        let completions = driver.stop_producers();
        assert_eq!(completions.len(), 1);
        assert!(completions[0].1.capture_complete);
        assert_eq!(completions[0].1.guardian_cleanup_confirmed, Some(true));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_producer_rejects_trailing_partial_receipt_before_close() {
        use crate::measurements::producer::{Policy, command};
        use std::{fs::File, path::Path, time::Duration};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-owned-trailing-")
            .unwrap();
        let runtime = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let python = crate::tools::host_executable(Path::new("python3")).unwrap();
        let script = "import os,sys,time\nf=int(sys.argv[-1]); print('READY',flush=True)\nfor i in range(2):\n b=b''\n while len(b)<40: b+=os.read(f,40-len(b))\n b=bytearray(b); b[5]=2\n os.write(f,b+(b'x' if i==1 else b''))\nwhile True: time.sleep(1)";
        let mut launch = crate::launch::ProcessLaunch::new(&runtime);
        launch
            .arg("__asb-collector-channel")
            .arg(&python)
            .arg("-I")
            .arg("-S")
            .arg("-u")
            .arg("-c")
            .arg(script);
        let (mut command, route) = command(&mut launch).unwrap();
        let producer = crate::measurements::Producer::spawn_with_owned_channel(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(2)),
            },
            [
                File::create(root.join("stdout")).unwrap(),
                File::create(root.join("stderr")).unwrap(),
            ],
            None,
            None,
            &python,
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !std::fs::read(root.join("stdout"))
            .is_ok_and(|data| data.windows(5).any(|window| window == b"READY"))
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let (cancel, _cancel_peer) = UnixStream::pair().unwrap();
        let mut driver =
            Driver::with_producers(NONCE, vec![("landlock", producer)], cancel).unwrap();
        assert!(matches!(
            driver.request(boundary(1, 1, BoundaryKind::Begin)),
            Status::Pending { .. }
        ));
        while matches!(driver.coordinator.status(), Status::Pending { .. }) {
            assert!(!matches!(driver.drive(), Status::Unavailable(_)));
        }
        assert!(matches!(
            driver.request(boundary(2, 1, BoundaryKind::End)),
            Status::Pending { .. }
        ));
        let mut status = driver.drive();
        while matches!(status, Status::Pending { .. }) {
            status = driver.drive();
        }
        // The extra byte can arrive in the same read cycle or later. Once
        // observed, it must invalidate the handshake before close succeeds.
        if status == Status::Ready {
            status = driver.drive();
        }
        assert_eq!(status, Status::Unavailable(Unavailable::UnexpectedReceipt));
        let completions = driver.stop_producers();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].1.guardian_cleanup_confirmed, Some(true));
        assert_eq!(
            driver.coordinator.status(),
            Status::Unavailable(Unavailable::UnexpectedReceipt)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires real Landlock helper and BPF object in a disposable KVM guest"]
    fn managed_real_landlock_coordinator_handshake() {
        use crate::measurements::producer::{Policy, command};
        use std::fs::File;
        use std::time::Duration;
        let helper =
            std::path::PathBuf::from(std::env::var_os("ASB_TEST_LANDLOCK_HELPER").unwrap());
        let object =
            std::path::PathBuf::from(std::env::var_os("ASB_TEST_LANDLOCK_OBJECT").unwrap());
        let root =
            std::path::PathBuf::from(std::env::var_os("ASB_TEST_COLLECTOR_FIXTURE_ROOT").unwrap())
                .join(format!("coordinator-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let runtime = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let mut launch = if std::env::var_os("ASB_TEST_LANDLOCK_DIRECT").is_some() {
            crate::launch::ProcessLaunch::new(&runtime)
        } else {
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(&runtime);
            launch
        };
        launch
            .arg("__asb-collector-channel")
            .arg(&helper)
            .arg(&object)
            .arg(std::process::id().to_string());
        let (mut command, route) = command(&mut launch).unwrap();
        let producer = crate::measurements::Producer::spawn_with_owned_channel(
            &mut command,
            route,
            Policy {
                stream_bytes: 1024 * 1024,
                graceful: Some(Duration::from_secs(5)),
            },
            [
                File::create(root.join("stdout")).unwrap(),
                File::create(root.join("stderr")).unwrap(),
            ],
            None,
            None,
            &helper,
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !std::fs::metadata(root.join("stdout"))
            .is_ok_and(|metadata| metadata.len() >= 32 + 33 * 40)
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let (cancel, _cancel_peer) = UnixStream::pair().unwrap();
        let mut driver =
            Driver::with_producers(NONCE, vec![("landlock", producer)], cancel).unwrap();
        for boundary in [
            boundary(1, 1, BoundaryKind::Begin),
            boundary(2, 1, BoundaryKind::End),
        ] {
            assert!(matches!(driver.request(boundary), Status::Pending { .. }));
            while matches!(driver.coordinator.status(), Status::Pending { .. }) {
                assert!(!matches!(driver.drive(), Status::Unavailable(_)));
            }
        }
        assert_eq!(driver.close_producer_writes(), Status::Finished);
        assert_eq!(driver.await_producer_eof(), Status::Finished);
        let completions = driver.stop_producers();
        assert!(completions[0].1.capture_complete);
        assert_eq!(completions[0].1.guardian_cleanup_confirmed, Some(true));
        assert!(completions[0].1.exit.is_some_and(|status| status.success()));
        let capture = std::fs::read(root.join("stdout")).unwrap();
        crate::measurements::producer::tests::validate_landlock_fixture_capture(&capture)
            .expect("valid complete Landlock capture");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires both real helpers and BPF objects in a disposable KVM guest"]
    fn managed_real_dual_collector_handshake() {
        let unconfirmed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            managed_real_dual_collector_handshake_inner(std::sync::Arc::clone(&unconfirmed));
        }));
        assert!(
            !unconfirmed.load(std::sync::atomic::Ordering::Acquire),
            "fixture root cleanup unconfirmed; exact child retained in wait-only custody"
        );
        if let Err(failure) = result {
            std::panic::resume_unwind(failure);
        }
    }

    #[cfg(target_os = "linux")]
    fn managed_real_dual_collector_handshake_inner(
        unconfirmed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use crate::measurements::producer::{Policy, command};
        use std::fs::File;
        use std::process::{Command, Stdio};

        let fixture_root =
            std::path::PathBuf::from(std::env::var_os("ASB_TEST_COLLECTOR_FIXTURE_ROOT").unwrap())
                .join(format!("dual-{}", std::process::id()));
        std::fs::create_dir(&fixture_root).unwrap();
        let script = "import subprocess,sys\nprint('READY',flush=True)\nfor _ in range(2):\n assert sys.stdin.readline().strip()=='run'\n p=subprocess.Popen([sys.executable,'-I','-S','-c',\"open('/dev/null','rb').read()\"])\n print('CHILD',p.pid,flush=True)\n assert sys.stdin.readline().strip()=='continue'\n assert p.wait()==0\n print('DONE',flush=True)\nassert sys.stdin.readline().strip()=='exit'\n";
        let mut root = FixtureRoot::spawn(
            Command::new("python3")
                .args(["-I", "-S", "-u", "-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped()),
        )
        .unwrap();
        root.unconfirmed = unconfirmed;
        let mut input = root.child().stdin.take().unwrap();
        let mut output = BufReader::new(root.child().stdout.take().unwrap());
        let line = fixture_line(root.child(), &mut output, Duration::from_secs(10)).unwrap();
        assert_eq!(line.trim(), "READY");
        let root_pid = root.child().id().to_string();
        let root_identity = (
            root.child().id(),
            fixture_start_ticks(root.child().id()).unwrap(),
        );
        let runtime = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("asb");
        let direct = std::env::var_os("ASB_TEST_LANDLOCK_DIRECT").is_some();
        let mut producers = Vec::new();
        for (name, helper_var, object_var) in [
            (
                "landlock",
                "ASB_TEST_LANDLOCK_HELPER",
                "ASB_TEST_LANDLOCK_OBJECT",
            ),
            (
                "apparmor",
                "ASB_TEST_APPARMOR_HELPER",
                "ASB_TEST_APPARMOR_OBJECT",
            ),
        ] {
            let helper = std::path::PathBuf::from(std::env::var_os(helper_var).unwrap());
            let object = std::path::PathBuf::from(std::env::var_os(object_var).unwrap());
            let mut launch = if direct {
                crate::launch::ProcessLaunch::new(&runtime)
            } else {
                let mut launch = crate::launch::ProcessLaunch::new("sudo");
                launch.arg("-n").arg("--").arg(&runtime);
                launch
            };
            launch
                .arg("__asb-collector-channel")
                .arg(&helper)
                .arg(&object)
                .arg(&root_pid);
            let (mut cmd, route) = command(&mut launch).unwrap();
            let producer = crate::measurements::Producer::spawn_with_owned_channel(
                &mut cmd,
                route,
                Policy {
                    stream_bytes: 8 * 1024 * 1024,
                    graceful: Some(Duration::from_secs(5)),
                },
                [
                    File::create(fixture_root.join(format!("{name}.stdout"))).unwrap(),
                    File::create(fixture_root.join(format!("{name}.stderr"))).unwrap(),
                ],
                None,
                Some(Duration::from_secs(20)),
                &helper,
            )
            .unwrap();
            producers.push((name, producer));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        for (name, count) in [("landlock", 33), ("apparmor", 82)] {
            let path = fixture_root.join(format!("{name}.stdout"));
            while !std::fs::metadata(&path).is_ok_and(|metadata| metadata.len() >= 32 + count * 40)
            {
                assert!(
                    Instant::now() < deadline,
                    "{name} startup receipts unavailable"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let prefix = std::fs::read(path).unwrap();
            let ready = if name == "landlock" {
                crate::collectors::adapters::landlock::implementation::boundary_fixture_ready(
                    &prefix,
                )
            } else {
                crate::collectors::adapters::apparmor::boundary_fixture_ready(&prefix)
            };
            assert!(ready.unwrap(), "{name} startup receipts incomplete");
        }
        let (cancel, cancel_peer) = UnixStream::pair().unwrap();
        let _watchdog = FixtureWatchdog::start(cancel_peer, Duration::from_secs(90));
        let mut driver = Driver::with_producers(NONCE, producers, cancel).unwrap();
        let mut children = Vec::new();
        for sequence in 1..=4 {
            let kind = if sequence % 2 == 1 {
                BoundaryKind::Begin
            } else {
                BoundaryKind::End
            };
            assert!(matches!(
                driver.request(boundary(sequence, sequence.div_ceil(2), kind)),
                Status::Pending { .. }
            ));
            while matches!(driver.coordinator.status(), Status::Pending { .. }) {
                assert!(!matches!(driver.drive(), Status::Unavailable(_)));
            }
            assert_eq!(driver.coordinator.status(), Status::Ready);
            if kind == BoundaryKind::Begin {
                writeln!(input, "run").unwrap();
                input.flush().unwrap();
                let line =
                    fixture_line(root.child(), &mut output, Duration::from_secs(10)).unwrap();
                let pid = line.trim().strip_prefix("CHILD ").unwrap().parse().unwrap();
                children.push((pid, fixture_start_ticks(pid).unwrap()));
                writeln!(input, "continue").unwrap();
                input.flush().unwrap();
                let line =
                    fixture_line(root.child(), &mut output, Duration::from_secs(10)).unwrap();
                assert_eq!(line.trim(), "DONE");
            }
        }
        assert_eq!(driver.close_producer_writes(), Status::Finished);
        assert_eq!(driver.await_producer_eof(), Status::Finished);
        for (name, completion) in driver.stop_producers() {
            assert!(
                completion.capture_complete,
                "{name}: {:?}",
                completion.error
            );
            assert_eq!(completion.guardian_cleanup_confirmed, Some(true));
            assert!(completion.exit.is_some_and(|status| status.success()));
        }
        writeln!(input, "exit").unwrap();
        input.flush().unwrap();
        assert!(
            fixture_wait(root.child(), Duration::from_secs(10))
                .unwrap()
                .success()
        );
        root.stop().expect("fixture root cleanup must be confirmed");
        let landlock = std::fs::read(fixture_root.join("landlock.stdout")).unwrap();
        crate::measurements::producer::tests::validate_landlock_fixture_capture(&landlock).unwrap();
        let landlock_events =
            crate::collectors::adapters::landlock::implementation::validate_boundary_fixture(
                &landlock, &children,
            )
            .unwrap();
        let apparmor = std::fs::read(fixture_root.join("apparmor.stdout")).unwrap();
        let apparmor_events = crate::collectors::adapters::apparmor::validate_boundary_fixture(
            &apparmor,
            root_identity,
            &children,
        )
        .unwrap();
        eprintln!(
            "root={root_pid} children={children:?} landlock_events={landlock_events} apparmor_events={apparmor_events}"
        );
        eprintln!("dual collector evidence: {}", fixture_root.display());
    }
}
