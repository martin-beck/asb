//! Controller-owned disk sink for a single collector byte stream.
//!
//! The unwired primitive never publishes files or treats EOF as a writer proof.
//! A settled file represents only the bounded bytes the pump observed.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_SINK_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub(super) struct ControllerSink {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<SettledSink>>>,
}

/// A point-in-time captured prefix, not a complete stream or publication proof.
pub(super) struct SettledSink {
    file: File,
    length: u64,
    eof_observed: bool,
}

impl SettledSink {
    pub(super) fn len(&self) -> u64 {
        self.length
    }

    pub(super) fn eof_observed(&self) -> bool {
        self.eof_observed
    }

    /// A duplicate of the controller-owned source for bounded snapshotting.
    /// It does not imply that another actor cannot alter the backing file.
    pub(super) fn snapshot_source(&self) -> io::Result<File> {
        self.file.try_clone()
    }
}

impl ControllerSink {
    /// Create a fresh private sink and hand only the pipe writer to the caller.
    #[allow(unsafe_code)] // Owned pipe descriptors are transferred to one File each.
    pub(super) fn start(path: &Path, limit: u64) -> io::Result<(Self, File)> {
        if limit == 0 || limit > MAX_SINK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sink quota",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let mut descriptors = [-1; 2];
        if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pipe2 returns two newly owned descriptors.
        let reader = unsafe { File::from_raw_fd(descriptors[0]) };
        let writer = unsafe { File::from_raw_fd(descriptors[1]) };
        let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(io::Error::last_os_error());
        }
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("asb-controller-capture".into())
            .spawn(move || pump(reader, file, limit, worker_stop))?;
        Ok((
            Self {
                stop,
                worker: Some(worker),
            },
            writer,
        ))
    }

    /// Wait for producer EOF until the deadline. On timeout, request bounded
    /// cancellation without exposing the still-owned sink or claiming drain.
    pub(super) fn settle(mut self, deadline: Instant) -> io::Result<SettledSink> {
        let worker = self.worker.take().expect("sink worker is owned");
        while !worker.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if !worker.is_finished() {
            self.stop.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sink pump did not settle",
            ));
        }
        worker
            .join()
            .map_err(|_| io::Error::other("sink pump panicked"))?
    }
}

impl Drop for ControllerSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn pump(
    mut reader: File,
    mut file: File,
    limit: u64,
    stop: Arc<AtomicBool>,
) -> io::Result<SettledSink> {
    let mut length = 0u64;
    let mut eof_observed = false;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                eof_observed = true;
                break;
            }
            Ok(count) => {
                length = length
                    .checked_add(count as u64)
                    .ok_or_else(|| io::Error::other("sink size overflow"))?;
                if length > limit {
                    return Err(io::Error::other("sink quota exceeded"));
                }
                file.write_all(&buffer[..count])?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
    file.flush()?;
    Ok(SettledSink {
        file,
        length,
        eof_observed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "asb-controller-sink-{}",
            crate::tools::runtime::unique_id()
        ))
    }

    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(Instant::now() < deadline, "sink fixture timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn controller_sink_drains_buffered_data_before_join() {
        use std::os::unix::fs::FileExt;
        let path = path();
        let (sink, mut writer) = ControllerSink::start(&path, 1024).unwrap();
        writer.write_all(b"observed").unwrap();
        drop(writer);
        let result = sink
            .settle(Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(result.len(), 8);
        assert!(result.eof_observed());
        let mut bytes = [0; 8];
        assert_eq!(result.file.read_at(&mut bytes, 0).unwrap(), 8);
        assert_eq!(&bytes, b"observed");
        drop(result);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn controller_sink_timeout_does_not_return_unsettled_capture() {
        let path = path();
        let (sink, writer) = ControllerSink::start(&path, 1024).unwrap();
        assert_eq!(
            sink.settle(Instant::now() + Duration::from_millis(20))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::TimedOut
        );
        drop(writer);
        // The worker still owns the file after timeout; preserve it.
    }

    #[test]
    fn controller_sink_eof_is_observation_not_completeness() {
        let path = path();
        let (sink, mut writer) = ControllerSink::start(&path, 1024).unwrap();
        writer.write_all(b"done").unwrap();
        drop(writer);
        until(|| sink.worker.as_ref().is_some_and(JoinHandle::is_finished));
        let result = sink
            .settle(Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(result.eof_observed());
        assert_eq!(result.len(), 4);
        drop(result);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn controller_sink_rejects_quota_and_existing_path() {
        let path = path();
        assert!(ControllerSink::start(&path, 0).is_err());
        let (sink, mut writer) = ControllerSink::start(&path, 4).unwrap();
        assert!(ControllerSink::start(&path, 4).is_err());
        writer.write_all(b"oversized").unwrap();
        until(|| sink.worker.as_ref().is_some_and(JoinHandle::is_finished));
        assert!(
            sink.settle(Instant::now() + Duration::from_secs(2))
                .is_err()
        );
        std::fs::remove_file(path).unwrap();
    }
}
