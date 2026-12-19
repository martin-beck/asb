//! Opt-in, producer-owned private channel. Not a marker or readiness proof.
//!
//! The guardian and launcher can inherit the peer descriptor. Possession of
//! this channel is not a principal identity, liveness or provenance proof.
//! Protocols must authenticate their own messages and validate loss, exit,
//! ordering and kernel-ring evidence before using responses for attribution.
#![allow(unsafe_code)] // Linux ancillary data and pidfd operations.
use std::io::{self, Write};
use std::mem;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;

pub(super) struct OwnedChannel {
    socket: UnixStream,
    sender: Option<Sender>,
    expected_executable: (u64, u64),
    write_closed: bool,
}

struct Sender {
    pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
    pidfd: OwnedFd,
}

// Added in Linux 6.5; older kernels reject the option and cannot qualify this
// transport. Do not silently substitute pidfd_open on a recycled numeric PID.
const SO_PASSPIDFD: libc::c_int = 76;
const SCM_PIDFD: libc::c_int = 4;

impl OwnedChannel {
    pub(super) fn pair(expected_helper: &Path) -> io::Result<(Self, Stdio)> {
        let metadata = std::fs::metadata(expected_helper)?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "collector helper is not a regular file",
            ));
        }
        let (parent, child) = UnixStream::pair()?;
        parent.set_nonblocking(true)?;
        for option in [libc::SO_PASSCRED, SO_PASSPIDFD] {
            let enabled: libc::c_int = 1;
            // SAFETY: enabled is a valid integer option for the owned socket.
            if unsafe {
                libc::setsockopt(
                    parent.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&enabled as *const libc::c_int).cast(),
                    mem::size_of_val(&enabled) as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((
            Self {
                socket: parent,
                sender: None,
                expected_executable: (metadata.dev(), metadata.ino()),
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
        // The aligned control buffer has room for credentials, a pidfd and
        // unexpected descriptors. Any received descriptors are closed.
        let mut control = [0usize; 64];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        // SAFETY: zero is a valid initial msghdr; pointers reference live buffers.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = mem::size_of_val(&control);
        // SAFETY: message and its pointed-to buffers are valid for this call.
        let count = unsafe {
            libc::recvmsg(
                self.socket.as_raw_fd(),
                &mut message,
                libc::MSG_CMSG_CLOEXEC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 0 {
            return Ok(0);
        }
        let mut credential = None;
        let mut pidfd = None;
        let mut invalid = message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
        // SAFETY: recvmsg initialized the bounded control region and libc's
        // CMSG helpers validate traversal against msg_controllen.
        unsafe {
            let mut item = libc::CMSG_FIRSTHDR(&message);
            while !item.is_null() {
                let header = &*item;
                let base = libc::CMSG_LEN(0) as usize;
                if header.cmsg_len < base {
                    invalid = true;
                    break;
                }
                let len = header.cmsg_len - base;
                let payload = libc::CMSG_DATA(item);
                if header.cmsg_level == libc::SOL_SOCKET
                    && header.cmsg_type == libc::SCM_CREDENTIALS
                    && len == mem::size_of::<libc::ucred>()
                    && credential.is_none()
                {
                    credential = Some(std::ptr::read_unaligned(payload.cast::<libc::ucred>()));
                } else if header.cmsg_level == libc::SOL_SOCKET
                    && (header.cmsg_type == SCM_PIDFD || header.cmsg_type == libc::SCM_RIGHTS)
                {
                    if !len.is_multiple_of(mem::size_of::<libc::c_int>()) {
                        invalid = true;
                    }
                    for index in 0..len / mem::size_of::<libc::c_int>() {
                        let raw = std::ptr::read_unaligned(
                            payload
                                .add(index * mem::size_of::<libc::c_int>())
                                .cast::<libc::c_int>(),
                        );
                        let fd = OwnedFd::from_raw_fd(raw);
                        if header.cmsg_type == SCM_PIDFD
                            && len == mem::size_of::<libc::c_int>()
                            && pidfd.is_none()
                        {
                            pidfd = Some(fd);
                        } else {
                            invalid = true;
                        }
                    }
                } else {
                    invalid = true;
                }
                item = libc::CMSG_NXTHDR(&message, item);
            }
        }
        let (Some(credential), Some(pidfd)) = (credential, pidfd) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "collector sender credentials or pidfd missing",
            ));
        };
        if invalid || credential.pid <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid collector sender ancillary data",
            ));
        }
        let sender = Sender {
            pid: credential.pid,
            uid: credential.uid,
            gid: credential.gid,
            pidfd,
        };
        if !sender.live()? {
            return Err(io::Error::other("collector sender has exited"));
        }
        let executable = std::fs::metadata(format!("/proc/{}/exe", sender.pid))?;
        if (executable.dev(), executable.ino()) != self.expected_executable {
            return Err(io::Error::other(
                "collector channel sender is not the expected helper executable",
            ));
        }
        if !sender.live()? {
            return Err(io::Error::other(
                "collector sender exited during executable observation",
            ));
        }
        if let Some(expected) = &self.sender {
            if !expected.live()?
                || (expected.pid, expected.uid, expected.gid)
                    != (sender.pid, sender.uid, sender.gid)
            {
                return Err(io::Error::other(
                    "collector channel sender changed or exited",
                ));
            }
        } else {
            self.sender = Some(sender);
        }
        Ok(count as usize)
    }
}

impl Sender {
    fn live(&self) -> io::Result<bool> {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll references one initialized descriptor and does not block.
        let result = unsafe { libc::poll(&mut poll, 1, 0) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result == 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn read_until(channel: &mut OwnedChannel) -> io::Result<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut byte = [0];
            match channel.read(&mut byte) {
                Ok(1) => return Ok(byte[0]),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(_) => return Err(io::Error::other("collector channel closed")),
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn inherited_channel_rejects_a_different_sender() {
        let helper = crate::tools::host_executable(Path::new("python3")).unwrap();
        let (mut channel, child) = OwnedChannel::pair(&helper).unwrap();
        let script = "import os,time\np=os.fork()\nif p==0:\n time.sleep(.2); os.write(0,b'b'); time.sleep(2); os._exit(0)\nos.write(0,b'a')\ntime.sleep(2)\nos.waitpid(p,0)";
        let mut process = Command::new("python3")
            .args(["-I", "-S", "-c", script])
            .stdin(child)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(read_until(&mut channel).unwrap(), b'a');
        assert!(
            read_until(&mut channel)
                .unwrap_err()
                .to_string()
                .contains("sender changed")
        );
        let _ = process.kill();
        let _ = process.wait();
    }

    #[test]
    fn rejects_reply_from_sender_that_has_already_exited() {
        let helper = crate::tools::host_executable(Path::new("python3")).unwrap();
        let (mut channel, child) = OwnedChannel::pair(&helper).unwrap();
        let mut process = Command::new("python3")
            .args(["-I", "-S", "-c", "import os; os.write(0,b'x')"])
            .stdin(child)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        process.wait().unwrap();
        assert!(
            read_until(&mut channel)
                .unwrap_err()
                .to_string()
                .contains("exited")
        );
    }

    #[test]
    fn rejects_first_sender_with_unexpected_executable() {
        let helper = crate::tools::host_executable(Path::new("sleep")).unwrap();
        let (mut channel, child) = OwnedChannel::pair(&helper).unwrap();
        let mut process = Command::new("python3")
            .args([
                "-I",
                "-S",
                "-c",
                "import os,time; os.write(0,b'x'); time.sleep(2)",
            ])
            .stdin(child)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert!(
            read_until(&mut channel)
                .unwrap_err()
                .to_string()
                .contains("expected helper")
        );
        let _ = process.kill();
        let _ = process.wait();
    }

    #[test]
    fn write_half_close_preserves_read_side_and_rejects_later_writes() {
        let helper = crate::tools::host_executable(Path::new("python3")).unwrap();
        let (mut channel, child) = OwnedChannel::pair(&helper).unwrap();
        let mut process = Command::new("python3")
            .args([
                "-I",
                "-S",
                "-c",
                "import os,time; assert os.read(0,1)==b''; os.write(0,b'x'); time.sleep(2)",
            ])
            .stdin(child)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        channel.close_writes().unwrap();
        assert_eq!(
            channel.write(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            channel.close_writes().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(read_until(&mut channel).unwrap(), b'x');
        let _ = process.kill();
        let _ = process.wait();
    }
}
