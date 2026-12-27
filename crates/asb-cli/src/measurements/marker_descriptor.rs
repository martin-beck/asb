//! Descriptor transport for an opt-in replay marker. Possession is not proof
//! of operation ownership or of a complete collector stream.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

const FRAME: u8 = b'M';

/// Send precisely one descriptor. A successful send is not an attachment receipt.
#[allow(dead_code)] // Used by the opt-in supervisor marker handoff.
pub(crate) fn send(socket: BorrowedFd<'_>, descriptor: BorrowedFd<'_>) -> io::Result<()> {
    send_with_deadline(
        socket,
        descriptor,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    )
}

/// Send a sealed marker descriptor without extending the caller's deadline.
pub(crate) fn send_sealed_until(
    socket: BorrowedFd<'_>,
    descriptor: BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> io::Result<()> {
    validate_sealed(descriptor, 1_048_576)?;
    send_with_deadline(socket, descriptor, deadline)
}

/// Verify an immutable bounded regular file received over a private channel.
pub(crate) fn validate_sealed(descriptor: BorrowedFd<'_>, limit: i64) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(descriptor.as_raw_fd(), &mut stat) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let seals = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GET_SEALS) };
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || !(1..=limit).contains(&stat.st_size)
        || seals < 0
        || seals & required != required
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || flags & libc::O_PATH != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "marker descriptor must be a bounded read-only sealed file",
        ));
    }
    Ok(())
}

/// Create a read-only sealed snapshot before handing it to another process.
pub(crate) fn sealed_snapshot(bytes: &[u8], limit: usize) -> io::Result<std::fs::File> {
    use std::io::Write;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot size exceeds limit",
        ));
    }
    let name = std::ffi::CString::new("asb-supervisor-observations").unwrap();
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Build an immutable snapshot incrementally without buffering it in memory.
#[cfg(test)]
pub(crate) fn sealed_stream(
    limit: usize,
    build: impl FnOnce(&mut dyn io::Write) -> Result<(), String>,
) -> Result<std::fs::File, String> {
    use std::io::Write;
    struct Bounded<'a> {
        file: &'a mut std::fs::File,
        written: usize,
        limit: usize,
    }
    impl Write for Bounded<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.written) {
                return Err(io::Error::other("supervisor spool exceeds its bound"));
            }
            let count = self.file.write(bytes)?;
            self.written += count;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }
    let name = std::ffi::CString::new("asb-supervisor-stream").unwrap();
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    build(&mut Bounded {
        file: &mut file,
        written: 0,
        limit,
    })?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|error| error.to_string())
}

/// Bound construction as well as transport; a stalled filesystem operation may
/// still be interrupted by the service guardian at the outer deadline.
#[cfg(test)]
pub(crate) fn sealed_stream_until(
    limit: usize,
    deadline: std::time::Instant,
    build: impl FnOnce(&mut dyn io::Write) -> Result<(), String>,
) -> Result<std::fs::File, String> {
    struct DeadlineWriter<'a> {
        output: &'a mut dyn io::Write,
        deadline: std::time::Instant,
    }
    impl io::Write for DeadlineWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if std::time::Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "supervisor stream budget expired",
                ));
            }
            self.output.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.output.flush()
        }
    }
    sealed_stream(limit, |output| {
        build(&mut DeadlineWriter { output, deadline })
    })
}

/// Build independently rollbackable sections in one bounded immutable stream.
#[cfg(test)]
pub(crate) fn sealed_section_stream_until(
    limit: usize,
    deadline: std::time::Instant,
    build: impl FnOnce(&mut SectionWriter<'_>) -> Result<(), String>,
) -> Result<std::fs::File, String> {
    let name = std::ffi::CString::new("asb-supervisor-stream").unwrap();
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut file = std::io::BufWriter::with_capacity(256 * 1024, file);
    build(&mut SectionWriter {
        file: &mut file,
        written: 0,
        limit,
        capacity: limit,
        deadline,
    })?;
    use std::io::Write;
    file.flush().map_err(|error| error.to_string())?;
    let file = file.into_inner().map_err(|error| error.to_string())?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|error| error.to_string())
}

/// Build a bounded anonymous file on the selected filesystem. Unlike a memfd,
/// the returned read-only descriptor is not sealed and must be checked across
/// every complete read before using its contents.
pub(crate) fn disk_section_stream_until(
    directory: &std::path::Path,
    limit: usize,
    deadline: std::time::Instant,
    build: impl FnOnce(&mut SectionWriter<'_>) -> Result<(), String>,
) -> Result<std::fs::File, String> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(directory.as_os_str().as_bytes())
        .map_err(|_| "invalid supervisor spool directory")?;
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot create supervisor spool: {}",
            io::Error::last_os_error()
        ));
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // Reserve the maximum admitted spool before writing any events, so an
    // optional handoff cannot consume space promised to another collector.
    let result = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_KEEP_SIZE,
            0,
            i64::try_from(limit).map_err(|_| "supervisor spool limit is too large")?,
        )
    };
    if result < 0 {
        return Err(format!(
            "cannot reserve supervisor spool: {}",
            io::Error::last_os_error()
        ));
    }
    let mut file = std::io::BufWriter::with_capacity(256 * 1024, file);
    build(&mut SectionWriter {
        file: &mut file,
        written: 0,
        limit,
        capacity: limit,
        deadline,
    })?;
    use std::io::Write;
    file.flush().map_err(|error| error.to_string())?;
    let file = file.into_inner().map_err(|error| error.to_string())?;
    // Release unused preallocated blocks without changing the written bytes.
    let length = file.metadata().map_err(|error| error.to_string())?.len();
    file.set_len(length).map_err(|error| error.to_string())?;
    let readonly = std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|error| error.to_string())?;
    drop(file);
    Ok(readonly)
}

/// The descriptor is bounded and read-only, but another descriptor may still
/// modify it. Callers must not treat this check as an immutability guarantee.
pub(crate) fn validate_disk_stream(descriptor: BorrowedFd<'_>, limit: i64) -> io::Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(descriptor.as_raw_fd(), &mut stat) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || !(1..=limit).contains(&stat.st_size)
        || stat.st_nlink != 0
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || flags & libc::O_PATH != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid supervisor disk spool",
        ));
    }
    Ok(())
}

pub(crate) struct SectionWriter<'a> {
    file: &'a mut std::io::BufWriter<std::fs::File>,
    written: usize,
    limit: usize,
    capacity: usize,
    deadline: std::time::Instant,
}

impl SectionWriter<'_> {
    pub(crate) fn position(&self) -> usize {
        self.written
    }

    pub(crate) fn rollback(&mut self, position: usize) -> Result<(), String> {
        use std::io::Seek;
        if position > self.written {
            return Err("invalid supervisor stream rollback".into());
        }
        self.file
            .seek(io::SeekFrom::Start(position as u64))
            .map_err(|e| e.to_string())?;
        self.file
            .get_ref()
            .set_len(position as u64)
            .map_err(|e| e.to_string())?;
        self.written = position;
        Ok(())
    }

    pub(crate) fn set_limit(&mut self, limit: usize) -> Result<(), String> {
        if limit < self.written || limit > self.capacity {
            return Err("supervisor section budget exhausted".into());
        }
        self.limit = limit;
        Ok(())
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }
}

impl io::Write for SectionWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if std::time::Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "supervisor stream budget expired",
            ));
        }
        if bytes.len() > self.limit.saturating_sub(self.written) {
            return Err(io::Error::other("supervisor spool exceeds its bound"));
        }
        let count = self.file.write(bytes)?;
        self.written += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn send_snapshot_until(
    socket: BorrowedFd<'_>,
    descriptor: BorrowedFd<'_>,
    deadline: std::time::Instant,
    limit: i64,
) -> io::Result<()> {
    validate_sealed(descriptor, limit)?;
    send_with_deadline(socket, descriptor, deadline)
}

fn send_with_deadline(
    socket: BorrowedFd<'_>,
    descriptor: BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> io::Result<()> {
    send_with_check(socket, descriptor, deadline, &mut || Ok(()))
}

pub(crate) fn send_with_check(
    socket: BorrowedFd<'_>,
    descriptor: BorrowedFd<'_>,
    deadline: std::time::Instant,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let mut byte = FRAME;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    // Use word-aligned storage for cmsghdr and SCM_RIGHTS.
    let mut control = [0usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        if header.is_null() {
            return Err(io::Error::other(
                "cannot construct marker descriptor message",
            ));
        }
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
        libc::CMSG_DATA(header)
            .cast::<libc::c_int>()
            .write_unaligned(descriptor.as_raw_fd());
        loop {
            wait_with_check(socket, libc::POLLOUT, deadline, check)?;
            let count = libc::sendmsg(
                socket.as_raw_fd(),
                &message,
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            );
            if count == 1 {
                return Ok(());
            }
            if count < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(error);
            }
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "marker descriptor frame was not sent",
            ));
        }
    }
}

fn wait(socket: BorrowedFd<'_>, events: i16, deadline: std::time::Instant) -> io::Result<()> {
    wait_with_check(socket, events, deadline, &mut || Ok(()))
}

fn wait_with_check(
    socket: BorrowedFd<'_>,
    events: i16,
    deadline: std::time::Instant,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    loop {
        check()?;
        if crate::interruption::requested() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "marker descriptor handoff interrupted",
            ));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "marker descriptor handoff timed out",
            ));
        }
        let mut pollfd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events,
            revents: 0,
        };
        let millis = remaining.as_millis().saturating_add(1).min(50) as i32;
        let result = unsafe { libc::poll(&mut pollfd, 1, millis) };
        if result > 0 {
            return Ok(());
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Receive one bounded frame and close all received descriptors on failure.
#[allow(dead_code)] // Used by the opt-in supervisor marker handoff.
pub(crate) fn receive(socket: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    receive_until(
        socket,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    )
}

pub(crate) fn receive_until(
    socket: BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> io::Result<OwnedFd> {
    wait(socket, libc::POLLIN, deadline)?;
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 32];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control);
    let count = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut message,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptors = Vec::new();
    let mut ancillary_valid = true;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let length = (*header).cmsg_len;
            let base = libc::CMSG_LEN(0) as usize;
            if (*header).cmsg_level != libc::SOL_SOCKET
                || (*header).cmsg_type != libc::SCM_RIGHTS
                || length < base
            {
                ancillary_valid = false;
            } else {
                let bytes = length - base;
                if !bytes.is_multiple_of(std::mem::size_of::<libc::c_int>()) {
                    ancillary_valid = false;
                }
                let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
                let start = message.msg_control as usize;
                let end = start.saturating_add(message.msg_controllen);
                let position = data as usize;
                if position < start || position > end || bytes > end - position {
                    ancillary_valid = false;
                    break;
                }
                for index in 0..bytes / std::mem::size_of::<libc::c_int>() {
                    let fd = data.add(index).read_unaligned();
                    if fd >= 0 {
                        descriptors.push(OwnedFd::from_raw_fd(fd));
                    } else {
                        ancillary_valid = false;
                    }
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    if count != 1
        || byte != FRAME
        || message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || !ancillary_valid
        || descriptors.len() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid marker descriptor frame",
        ));
    }
    Ok(descriptors.pop().expect("one descriptor checked"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn sealed_stream_construction_respects_expired_budget() {
        let result = sealed_stream_until(1024, std::time::Instant::now(), |output| {
            output
                .write_all(b"event")
                .map_err(|error| error.to_string())
        });
        assert!(result.unwrap_err().contains("budget expired"));
    }

    #[test]
    fn sealed_snapshot_is_bounded_immutable_and_roundtrips() {
        use std::io::{Read, Seek, SeekFrom};
        use std::time::{Duration, Instant};
        assert!(sealed_snapshot(&[], 3).is_err());
        assert!(sealed_snapshot(b"large", 3).is_err());
        let file = sealed_snapshot(b"observations", 32).unwrap();
        validate_sealed(file.as_fd(), 32).unwrap();
        assert!(validate_sealed(file.as_fd(), 3).is_err());
        let (sender, receiver) = UnixStream::pair().unwrap();
        send_snapshot_until(
            sender.as_fd(),
            file.as_fd(),
            Instant::now() + Duration::from_secs(1),
            32,
        )
        .unwrap();
        let received = receive(receiver.as_fd()).unwrap();
        validate_sealed(received.as_fd(), 32).unwrap();
        let mut received = std::fs::File::from(received);
        received.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        received.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"observations");
        assert!(received.write_all(b"changed").is_err());
    }

    #[test]
    fn sealed_marker_send_rejects_unsealed_and_respects_deadline() {
        use std::os::fd::FromRawFd;
        use std::time::{Duration, Instant};
        let (sender, receiver) = UnixStream::pair().unwrap();
        let plain = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            send_sealed_until(
                sender.as_fd(),
                plain.as_fd(),
                Instant::now() + Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        let name = std::ffi::CString::new("asb-marker-test").unwrap();
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        assert!(fd >= 0);
        let mut marker = unsafe { std::fs::File::from_raw_fd(fd) };
        marker.write_all(b"fixture").unwrap();
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        assert_eq!(
            unsafe { libc::fcntl(marker.as_raw_fd(), libc::F_ADD_SEALS, seals) },
            0
        );
        assert_eq!(
            send_sealed_until(
                sender.as_fd(),
                marker.as_fd(),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        let marker = std::fs::File::open(format!("/proc/self/fd/{}", marker.as_raw_fd())).unwrap();
        send_sealed_until(
            sender.as_fd(),
            marker.as_fd(),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let received = receive(receiver.as_fd()).unwrap();
        assert_eq!(std::fs::File::from(received).metadata().unwrap().len(), 7);
        assert_eq!(
            send_sealed_until(sender.as_fd(), marker.as_fd(), Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        sender.set_nonblocking(true).unwrap();
        let mut stream = &sender;
        loop {
            match stream.write(&[0; 4096]) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("fill socket: {error}"),
            }
        }
        let deadline = Instant::now() + Duration::from_millis(100);
        assert_eq!(
            send_sealed_until(sender.as_fd(), marker.as_fd(), deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(Instant::now() < deadline + Duration::from_secs(1));
    }

    #[test]
    fn marker_descriptor_roundtrip_preserves_inode_and_cloexec() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        send(sender.as_fd(), file.as_fd()).unwrap();
        let received = receive(receiver.as_fd()).unwrap();
        let before = file.metadata().unwrap();
        let after = std::fs::File::from(received).metadata().unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    }

    #[test]
    fn marker_descriptor_wait_is_bounded_and_disconnect_is_reported() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        assert_eq!(
            receive_until(
                receiver.as_fd(),
                std::time::Instant::now() + std::time::Duration::from_millis(10)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
        drop(sender);
        assert_eq!(
            receive_until(
                receiver.as_fd(),
                std::time::Instant::now() + std::time::Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn blocked_marker_io_observes_interruption() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::{Duration, Instant};
        for sending in [false, true] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            if sending {
                sender.set_nonblocking(true).unwrap();
                let mut stream = &sender;
                while stream.write(&[0; 4096]).is_ok() {}
            }
            let flag = Arc::new(AtomicBool::new(false));
            crate::interruption::request_from_for_test(Arc::clone(&flag));
            let trigger = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                flag.store(true, Ordering::Release);
            });
            let start = Instant::now();
            let deadline = start + Duration::from_secs(5);
            let error = if sending {
                let file = std::fs::File::open("/dev/null").unwrap();
                send_with_deadline(sender.as_fd(), file.as_fd(), deadline).unwrap_err()
            } else {
                receive_until(receiver.as_fd(), deadline).unwrap_err()
            };
            crate::interruption::clear_for_test();
            trigger.join().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn marker_descriptor_rejects_missing_descriptor() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender.write_all(b"M").unwrap();
        assert_eq!(
            receive(receiver.as_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        send(sender.as_fd(), file.as_fd()).unwrap();
        let received = receive(receiver.as_fd()).unwrap();
        assert!(
            unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0
        );
    }

    #[test]
    fn marker_descriptor_rejects_multiple_descriptors() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let first = std::fs::File::open("/dev/null").unwrap();
        let second = std::fs::File::open("/dev/null").unwrap();
        let mut byte = FRAME;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen =
            unsafe { libc::CMSG_SPACE((2 * std::mem::size_of::<libc::c_int>()) as u32) } as usize;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len =
                libc::CMSG_LEN((2 * std::mem::size_of::<libc::c_int>()) as u32) as usize;
            let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
            data.write_unaligned(first.as_raw_fd());
            data.add(1).write_unaligned(second.as_raw_fd());
            assert_eq!(
                libc::sendmsg(sender.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
                1
            );
        }
        assert_eq!(
            receive(receiver.as_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn marker_descriptor_rejects_truncated_ancillary_data() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let descriptors = [file.as_raw_fd(); 100];
        let mut byte = FRAME;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 128];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        let size = std::mem::size_of_val(&descriptors) as u32;
        message.msg_controllen = unsafe { libc::CMSG_SPACE(size) } as usize;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size) as usize;
            std::ptr::copy_nonoverlapping(
                descriptors.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                size as usize,
            );
            assert_eq!(
                libc::sendmsg(sender.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
                1
            );
        }
        assert_eq!(
            receive(receiver.as_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn marker_descriptor_rejects_wrong_byte_with_descriptor() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let mut byte = b'X';
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
            libc::CMSG_DATA(header)
                .cast::<libc::c_int>()
                .write_unaligned(file.as_raw_fd());
            assert_eq!(
                libc::sendmsg(sender.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
                1
            );
        }
        assert_eq!(
            receive(receiver.as_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
