//! Private persistent-inode output ownership shared by sweeps and cassettes.
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

pub(crate) struct OutputLock {
    file: File,
    unlock_on_drop: bool,
}

impl Drop for OutputLock {
    fn drop(&mut self) {
        // Ordinary output ownership releases even if a fork inherited a handle.
        // Installer custody instead ends only when the last inherited handle closes.
        // Never unlink the persistent inode.
        if self.unlock_on_drop {
            let _ = self.file.unlock();
        }
    }
}

impl OutputLock {
    #[cfg(target_os = "linux")]
    pub(crate) fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.file.as_raw_fd()
    }
    pub(crate) fn acquire(path: &Path, busy: &str) -> Result<Self, String> {
        Self::acquire_for(path, busy, std::time::Duration::ZERO)
    }

    /// Keep a shared open-file-description lock until its last inherited handle closes.
    pub(crate) fn acquire_retained(path: &Path, busy: &str) -> Result<Self, String> {
        let mut lock = Self::open(path, busy, std::time::Duration::ZERO, true, false)?;
        lock.unlock_on_drop = false;
        Ok(lock)
    }

    /// Permit concurrent readers while excluding an installer.
    pub(crate) fn acquire_shared_for(
        path: &Path,
        busy: &str,
        timeout: std::time::Duration,
    ) -> Result<Self, String> {
        Self::open(path, busy, timeout, true, true)
    }

    pub(crate) fn acquire_shared_for_with_check(
        path: &Path,
        busy: &str,
        timeout: std::time::Duration,
        mut check: impl FnMut() -> Result<(), String>,
    ) -> Result<Self, String> {
        Self::open_with_check(path, busy, timeout, true, true, &mut check)
    }

    /// Contention is a typed OS result, not a diagnostic-string predicate.
    pub(crate) fn acquire_for(
        path: &Path,
        busy: &str,
        timeout: std::time::Duration,
    ) -> Result<Self, String> {
        Self::open(path, busy, timeout, true, false)
    }

    /// Continuation must not recreate a missing historical ownership inode.
    pub(crate) fn acquire_existing(path: &Path, busy: &str) -> Result<Self, String> {
        Self::open(path, busy, std::time::Duration::ZERO, false, false)
    }

    fn open(
        path: &Path,
        busy: &str,
        timeout: std::time::Duration,
        create: bool,
        shared: bool,
    ) -> Result<Self, String> {
        Self::open_with_check(path, busy, timeout, create, shared, &mut || Ok(()))
    }

    fn open_with_check(
        path: &Path,
        busy: &str,
        timeout: std::time::Duration,
        create: bool,
        shared: bool,
        check: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<Self, String> {
        let failure = |error| format!("cannot lock output at {}: {error}", path.display());
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(format!(
                    "output lock {} must be a regular file, not a symlink or directory",
                    path.display()
                ));
            }
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(failure(error)),
        }
        let open = |read_only: bool| {
            let mut options = OpenOptions::new();
            options.read(true);
            if !read_only {
                options.create(create).write(true).truncate(false);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            options.open(path)
        };
        let file = match open(false) {
            Err(error)
                if shared
                    && (error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(libc::EROFS)) =>
            {
                open(true).map_err(failure)?
            }
            result => result.map_err(failure)?,
        };
        if !file.metadata().map_err(failure)?.is_file() {
            return Err(format!(
                "output lock {} is not a regular file",
                path.display()
            ));
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            check()?;
            if shared && crate::interruption::requested() {
                check()?;
                return Err(format!(
                    "interrupted while acquiring output lock {}",
                    path.display()
                ));
            }
            match if shared {
                file.try_lock_shared()
            } else {
                file.try_lock()
            } {
                Ok(()) => {
                    check()?;
                    return Ok(Self {
                        file,
                        unlock_on_drop: true,
                    });
                }
                Err(TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(format!("{busy} (lock: {})", path.display()));
                }
                Err(TryLockError::Error(error)) => return Err(failure(error)),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn cloned_descriptor(&self) -> File {
        self.file
            .try_clone()
            .expect("clone locked fixture descriptor")
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::OutputLock;
    use std::fs;
    use std::fs::OpenOptions;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    #[test]
    fn contended_shared_lock_runs_health_check_before_release() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-checked-lock-").unwrap();
        let path = root.join("lock");
        let owner = OutputLock::acquire(&path, "busy").unwrap();
        let mut checks = 0;
        let result = OutputLock::acquire_shared_for_with_check(
            &path,
            "busy",
            Duration::from_secs(2),
            || {
                checks += 1;
                if checks >= 2 {
                    Err("peer failed".into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(matches!(result, Err(error) if error == "peer failed"));
        assert!(
            matches!(OutputLock::acquire_shared_for(&path, "busy", Duration::ZERO), Err(error) if error.contains("busy"))
        );
        drop(owner);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn contended_lock_health_failure_takes_precedence_over_interruption() {
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-lock-interrupt-")
            .unwrap();
        let path = root.join("lock");
        let owner = OutputLock::acquire(&path, "busy").unwrap();
        crate::interruption::request_for_test();
        let result = OutputLock::acquire_shared_for_with_check(
            &path,
            "busy",
            Duration::from_secs(1),
            || Err("peer capture failed".into()),
        );
        crate::interruption::clear_for_test();
        assert!(matches!(result, Err(error) if error == "peer capture failed"));
        drop(owner);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_readonly_lock_coordinates_with_installer_and_rejects_symlink() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-read-lock-").unwrap();
        let path = root.join("lock");
        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let reader = OpenOptions::new().read(true).open(&path).unwrap();
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        reader.try_lock_shared().unwrap();
        assert!(matches!(
            writer.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        reader.unlock().unwrap();
        writer.try_lock().unwrap();
        assert!(matches!(
            reader.try_lock_shared(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        assert!(matches!(
            OutputLock::acquire_shared_for(&path, "busy", Duration::ZERO),
            Err(error) if error.contains("busy")
        ));
        writer.unlock().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let first = OutputLock::acquire_shared_for(&path, "busy", Duration::ZERO).unwrap();
        let second = OutputLock::acquire_shared_for(&path, "busy", Duration::ZERO).unwrap();
        assert!(matches!(
            writer.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(first);
        drop(second);
        symlink(&path, root.join("link")).unwrap();
        assert!(
            OutputLock::acquire_shared_for(&root.join("link"), "busy", Duration::ZERO).is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
