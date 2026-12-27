//! Cooperative per-attempt transport, not an identity or completion proof.
//!
//! The caller must validate ordered protocol frames, final capture integrity,
//! and producer settlement. EOF and channel possession prove none of those.
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Stdio;

pub(super) struct OwnedChannel {
    socket: UnixStream,
    write_closed: bool,
}

impl OwnedChannel {
    #[cfg(test)]
    pub(super) fn from_test_stream(socket: UnixStream) -> Self {
        Self {
            socket,
            write_closed: false,
        }
    }

    #[allow(dead_code)] // Infrastructure only; no production caller has been qualified.
    pub(super) fn raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
    pub(super) fn pair() -> io::Result<(Self, Stdio)> {
        let (parent, child) = UnixStream::pair()?;
        parent.set_nonblocking(true)?;
        Ok((
            Self {
                socket: parent,
                write_closed: false,
            },
            Stdio::from(OwnedFd::from(child)),
        ))
    }

    pub(super) fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "collector channel write side is closed",
            ));
        }
        self.socket.write(data)
    }

    #[allow(dead_code)] // Marker startup remains opt-in until integration is qualified.
    pub(super) fn send_marker(
        &mut self,
        descriptor: BorrowedFd<'_>,
        deadline: std::time::Instant,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "collector channel write side is closed",
            ));
        }
        crate::measurements::marker_descriptor::send_with_check(
            self.socket.as_fd(),
            descriptor,
            deadline,
            check,
        )
    }

    pub(super) fn close_writes(&mut self) -> io::Result<()> {
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "collector channel write side is already closed",
            ));
        }
        self.write_closed = true;
        self.socket.shutdown(Shutdown::Write)
    }

    pub(super) fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty collector receive buffer",
            ));
        }
        self.socket.read(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn write_half_close_preserves_read_side_and_rejects_later_writes() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut owner = OwnedChannel {
            socket,
            write_closed: false,
        };
        owner.close_writes().unwrap();
        assert_eq!(
            owner.write(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            owner.close_writes().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
        peer.write_all(b"x").unwrap();
        assert_eq!(owner.read(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"x");
    }
}
