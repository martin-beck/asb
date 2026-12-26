//! Bounded immutable copies of an opened capture, without publication authority.
//!
//! This Linux-only building block is deliberately unwired. A sealed copy says
//! nothing about whether its source was stable while copied, who owned the
//! producer, or whether the underlying capture is complete and attributable.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;

const MAX_SNAPSHOT: u64 = 64 * 1024 * 1024;
const REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

/// Owns an anonymous kernel-sealed byte sequence; never a publication receipt.
pub(super) struct SealedCaptureSnapshot {
    file: File,
    length: u64,
}

impl SealedCaptureSnapshot {
    /// Copy at most `limit` bytes from the opened source without using its
    /// shared file offset. The observed length is not a producer-stop proof.
    #[allow(unsafe_code)] // Owned memfd and source descriptors remain live throughout.
    pub(super) fn copy_opened(source: &File, limit: u64) -> io::Result<Self> {
        if limit > MAX_SNAPSHOT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed snapshot limit exceeds 64 MiB",
            ));
        }
        let metadata = source.metadata()?;
        if !metadata.is_file() || metadata.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot source is not a bounded regular file",
            ));
        }
        let name = c"asb-capture-snapshot";
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned a new, uniquely owned descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let length = metadata.len();
        let mut offset = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        while offset < length {
            let count = (length - offset).min(buffer.len() as u64) as usize;
            let read = source.read_at(&mut buffer[..count], offset)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "capture shortened while copying",
                ));
            }
            file.write_all(&buffer[..read])?;
            offset += read as u64;
        }
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 || seals & REQUIRED_SEALS != REQUIRED_SEALS {
            return Err(io::Error::other("capture snapshot seals are unavailable"));
        }
        Ok(Self { file, length })
    }

    pub(super) fn reader(&self) -> impl Read + '_ {
        SnapshotReader {
            file: &self.file,
            offset: 0,
            length: self.length,
        }
    }
}

struct SnapshotReader<'a> {
    file: &'a File,
    offset: u64,
    length: u64,
}

impl Read for SnapshotReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = (self.length - self.offset).min(bytes.len() as u64) as usize;
        let read = self.file.read_at(&mut bytes[..count], self.offset)?;
        if read == 0 && count != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sealed snapshot shortened",
            ));
        }
        self.offset += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};
    use std::os::fd::FromRawFd;

    fn source(contents: &[u8]) -> File {
        // SAFETY: the successful call returns a newly owned descriptor.
        #[allow(unsafe_code)]
        let mut file = unsafe {
            let fd = libc::memfd_create(c"asb-test-source".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0);
            File::from_raw_fd(fd)
        };
        file.write_all(contents).unwrap();
        file
    }

    #[test]
    fn sealed_snapshot_is_bounded_immutable_and_does_not_move_source_offset() {
        let mut source = source(b"first");
        let snapshot = SealedCaptureSnapshot::copy_opened(&source, 5).unwrap();
        assert_eq!(source.stream_position().unwrap(), 5);
        source.seek(SeekFrom::Start(0)).unwrap();
        source.write_all(b"other").unwrap();
        let mut result = String::new();
        snapshot.reader().read_to_string(&mut result).unwrap();
        assert_eq!(result, "first");
        assert!(snapshot.file.write_at(b"x", 0).is_err());
        assert!(snapshot.file.set_len(0).is_err());
        assert!(snapshot.file.set_len(6).is_err());
        assert!(SealedCaptureSnapshot::copy_opened(&source, 4).is_err());
        assert!(SealedCaptureSnapshot::copy_opened(&source, MAX_SNAPSHOT + 1).is_err());
    }

    #[test]
    fn sealed_snapshot_accepts_empty_and_rejects_non_regular_source() {
        let source = source(b"");
        let snapshot = SealedCaptureSnapshot::copy_opened(&source, 0).unwrap();
        assert_eq!(snapshot.reader().read(&mut [0]).unwrap(), 0);
        assert!(SealedCaptureSnapshot::copy_opened(&File::open("/dev/null").unwrap(), 0).is_err());
    }

    #[test]
    fn sealed_snapshot_is_bound_to_opened_file_after_path_replacement() {
        use std::fs::OpenOptions;
        let directory = std::env::temp_dir().join(format!(
            "asb-sealed-source-{}",
            crate::tools::runtime::unique_id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("capture");
        let replacement = directory.join("replacement");
        let mut original = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        original.write_all(b"original").unwrap();
        std::fs::write(&replacement, b"other").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        let snapshot = SealedCaptureSnapshot::copy_opened(&original, 8).unwrap();
        let mut contents = String::new();
        snapshot.reader().read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "original");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
