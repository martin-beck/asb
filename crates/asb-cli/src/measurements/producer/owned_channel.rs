//! Opt-in, producer-owned private channel. Not a marker or readiness proof.
//!
//! The guardian and launcher can inherit the peer descriptor. Possession of
//! this channel is not a principal identity, liveness or provenance proof.
//! Protocols must authenticate their own messages and validate loss, exit,
//! ordering and kernel-ring evidence before using responses for attribution.
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Stdio;

pub(super) struct OwnedChannel {
    socket: UnixStream,
}

impl OwnedChannel {
    pub(super) fn pair() -> io::Result<(Self, Stdio)> {
        let (parent, child) = UnixStream::pair()?;
        parent.set_nonblocking(true)?;
        Ok((Self { socket: parent }, Stdio::from(OwnedFd::from(child))))
    }

    pub(super) fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.write(data)
    }

    pub(super) fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.socket.read(data)
    }
}
