#![allow(unsafe_code)]

//! Internal process start gate used to close the collector attachment race.

use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "linux")]
const GATE_RELEASE: &str = "ASB_GATE_RELEASE";
#[cfg(target_os = "linux")]
pub(crate) const APPARMOR_PROFILE_REQUEST: &str = "ASB_GATE_APPARMOR_COMPLAIN";

#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
const TRACE_READY_FD: &str = "ASB_NATIVE_TRACE_READY_FD";
#[cfg(target_os = "linux")]
const TRACE_STARTED_FD: &str = "ASB_NATIVE_TRACE_STARTED_FD";
#[cfg(target_os = "linux")]
const MEASURE_PRINCIPAL: &str = "ASB_GATE_MEASURE_PRINCIPAL";
#[cfg(target_os = "linux")]
const PROBE_PRINCIPAL: &str = "ASB_GATE_PROBE_PRINCIPAL";
#[cfg(target_os = "linux")]
const PROBE_WITNESS_FD: &str = "ASB_GATE_PROBE_WITNESS_FD";
#[cfg(target_os = "linux")]
const NATURAL_DESCENDANTS: &str = "ASB_GATE_NATURAL_DESCENDANTS";
#[cfg(target_os = "linux")]
const RETRY_BUSY_EXEC: &str = "ASB_GATE_RETRY_BUSY_EXEC";
#[cfg(target_os = "linux")]
const ORIGINAL_TERM_BLOCKED: &str = "ASB_GATE_ORIGINAL_TERM_BLOCKED";
#[cfg(target_os = "linux")]
pub(crate) const COLLECTOR_CHANNEL_STDIN: &str = "ASB_GATE_COLLECTOR_CHANNEL_STDIN";
#[cfg(target_os = "linux")]
const WORKLOAD_CLEANUP: &str = "ASB_GATE_WORKLOAD_CLEANUP";

#[cfg(target_os = "linux")]
const INSTALL_LOCK_FDS: &str = "ASB_GATE_INSTALL_LOCK_FDS";
#[cfg(target_os = "linux")]
pub(crate) const CONTROLLER_MARKER_FD: &str = "ASB_CONTROLLER_MARKER_FD";

#[cfg(target_os = "linux")]
pub(crate) fn marker_channel_environment(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<String> {
    use std::os::fd::AsRawFd;
    let fd = fd.as_raw_fd();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(format!("{fd}:{}:{}", stat.st_dev, stat.st_ino))
}

#[cfg(target_os = "linux")]
fn validated_marker_channel(value: &std::ffi::OsStr) -> Option<i32> {
    let mut parts = value.to_str()?.split(':');
    let fd = parts.next()?.parse::<i32>().ok()?;
    let device = parts.next()?.parse::<u64>().ok()?;
    let inode = parts.next()?.parse::<u64>().ok()?;
    if fd < 3 || parts.next().is_some() {
        return None;
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let mut socket_type = 0;
    let mut socket_type_len = std::mem::size_of::<i32>() as libc::socklen_t;
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe { libc::fstat(fd, &mut stat) } != 0
        || stat.st_dev != device
        || stat.st_ino != inode
        || unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut i32).cast(),
                &mut socket_type_len,
            )
        } != 0
        || socket_type != libc::SOCK_STREAM
        || unsafe {
            libc::getpeername(
                fd,
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut peer_len,
            )
        } != 0
        || peer.ss_family != libc::AF_UNIX as libc::sa_family_t
    {
        return None;
    }
    Some(fd)
}

/// Transfer installation ownership to the guardian until descendant cleanup.
#[cfg(target_os = "linux")]
pub(crate) fn retain_install_locks(command: &mut Command, fds: &[i32]) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    if fds.len() > 64 {
        return Err(io::Error::other(
            "too many installation ownership descriptors",
        ));
    }
    if fds.is_empty() {
        command.env_remove(INSTALL_LOCK_FDS);
        return Ok(());
    }
    command.env(
        INSTALL_LOCK_FDS,
        fds.iter().map(i32::to_string).collect::<Vec<_>>().join(","),
    );
    let fds = fds.to_vec();
    unsafe {
        command.pre_exec(move || {
            for fd in &fds {
                let flags = libc::fcntl(*fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(*fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn retain_guardian_install_locks() -> io::Result<()> {
    let value = std::env::var(INSTALL_LOCK_FDS).ok();
    unsafe { std::env::remove_var(INSTALL_LOCK_FDS) };
    let Some(value) = value else { return Ok(()) };
    let mut seen = std::collections::BTreeSet::new();
    for part in value.split(',') {
        let fd: i32 = part
            .parse()
            .map_err(|_| io::Error::other("invalid installer ownership descriptor"))?;
        if fd < 3 || !seen.insert(fd) || seen.len() > 64 {
            return Err(io::Error::other("invalid installer ownership descriptor"));
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// A root executable identity is provenance for a later replay capsule, not
/// executable capture.  Reading no more than this amount keeps lifecycle
/// tracing lightweight and never adds a second copy of a large client binary
/// to the run directory.
#[cfg(target_os = "linux")]
const MAX_ROOT_EXECUTABLE_IDENTITY_BYTES: u64 = 8 * 1024 * 1024;

#[cfg(target_os = "linux")]
mod control;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use control::observation_fault;
#[cfg(target_os = "linux")]
mod descendants;
#[cfg(target_os = "linux")]
mod managed;
#[cfg(target_os = "linux")]
mod owner;
#[cfg(target_os = "linux")]
mod receipt;
#[cfg(target_os = "linux")]
pub(crate) use descendants::DescendantScope;
#[cfg(target_os = "linux")]
pub(crate) use managed::{Admission, ManagedGate};

/// A loader-bundled runtime uses its launcher for recursive ASB execution.
pub(crate) fn executable() -> io::Result<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("ASB_RUNTIME_EXECUTABLE") {
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() || !path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ASB runtime launcher",
            ));
        }
        return Ok(path);
    }
    // The pre-exec child still runs this exact ASB image. Its kernel handle
    // remains valid if a simultaneous installation replaces the original
    // pathname; current_exe() can otherwise return an unusable '(deleted)' path.
    #[cfg(target_os = "linux")]
    return Ok(std::path::PathBuf::from("/proc/self/exe"));
    #[cfg(not(target_os = "linux"))]
    std::env::current_exe()
}

#[cfg(target_os = "linux")]
fn install_receipt(command: &mut Command, receipt_fd: i32) {
    use std::os::unix::process::CommandExt;
    command.env("ASB_GATE_OWNER_PID", std::process::id().to_string());
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(receipt_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(receipt_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
pub(crate) fn resume(child: &mut std::process::Child) -> io::Result<()> {
    wait_stopped(child)?;
    if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGCONT) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
pub(crate) fn wait_stopped(child: &mut std::process::Child) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other(
                    "native process gate exited before readiness",
                ));
            }
            let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
            if status.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("T")
            }) {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other(
                    "native process gate readiness deadline exceeded",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = child;
    Ok(())
}

#[cfg(target_os = "linux")]
fn wait_probe_witness(
    child: &mut std::process::Child,
    mut witness: std::os::unix::net::UnixStream,
    cancelled: impl Fn() -> io::Result<bool>,
) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    witness.set_nonblocking(true)?;
    let mut bytes = [0; 8];
    let mut received = 0;
    let mut stopped = false;
    loop {
        if cancelled()? {
            return Err(io::Error::other("probe principal startup cancelled"));
        }
        if child.try_wait()?.is_some() {
            return Err(io::Error::other("probe principal exited before readiness"));
        }
        if !stopped {
            let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
            stopped = status.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("T")
            });
        }
        if received < bytes.len() {
            match witness.read(&mut bytes[received..]) {
                Ok(0) => return Err(io::Error::other("probe principal witness closed")),
                Ok(count) => received += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if stopped && received == bytes.len() {
            return if &bytes == b"ASBPRB01" {
                Ok(())
            } else {
                Err(io::Error::other("invalid probe principal witness"))
            };
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::other(
                "probe principal readiness deadline exceeded",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[cfg(unix)]
pub(crate) fn pause_current() -> io::Result<()> {
    if unsafe { libc::raise(libc::SIGSTOP) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Resume exactly one already-stopped principal in this private PID namespace.
///
/// Docker cannot signal an individual `exec` process through its archive API.
/// The workload controller has already bound this namespace PID to its owned
/// container and the host controller re-verifies the PID generation and cgroup
/// before accepting any execution output. This internal helper keeps the
/// in-container signal targeted and avoids a shell command or host-wide PID.
#[cfg(unix)]
pub(crate) fn resume_namespace_target(args: &[OsString]) -> std::process::ExitCode {
    let result = (|| -> io::Result<()> {
        let [value] = args else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid target",
            ));
        };
        let pid = value
            .to_str()
            .and_then(|value| value.parse::<libc::pid_t>().ok())
            .filter(|pid| *pid > 1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target"))?;
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
            if !status.lines().any(|line| {
                line.starts_with("State:") && line.split_whitespace().nth(1) == Some("T")
            }) {
                return Err(io::Error::other("target is not stopped"));
            }
        }
        if unsafe { libc::kill(pid, libc::SIGCONT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        // This internal command deliberately emits no target or request data.
        std::process::ExitCode::from(2)
    }
}

/// Consume the archive-created release capability before starting a target.
/// The outer guest shell has already waited for the marker before it execs
/// this gate.  Descendant gates must not inherit that admission state: they
/// have their own stopped-principal handshake and otherwise can wait on a
/// marker that belongs only to the outer Docker execution.
#[cfg(target_os = "linux")]
fn consume_archive_gate_release() -> io::Result<()> {
    let Some(value) = std::env::var_os(GATE_RELEASE) else {
        return Ok(());
    };
    let path = std::path::PathBuf::from(value);
    let valid = path.parent() == Some(Path::new("/tmp"))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.len() == ".asb-gate-release-".len() + 32
                    && name.starts_with(".asb-gate-release-")
                    && name[".asb-gate-release-".len()..]
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            });
    if !valid {
        return Err(io::Error::other("invalid private guest gate release path"));
    }
    loop {
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                // Retain the archive evidence for container teardown, but do
                // not forward its environment capability into nested gates.
                unsafe { std::env::remove_var(GATE_RELEASE) }
                return Ok(());
            }
            Ok(_) => return Err(io::Error::other("guest gate release is not a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => {
                return Err(io::Error::other(format!(
                    "cannot inspect guest gate release: {error}"
                )));
            }
        }
    }
}

/// Cooperatively cancel an owned gate, allowing its subreaper to finish.
/// Repeated CONT closes cancellation racing with the gate's initial STOP.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn cancel_gate(child: &mut std::process::Child) -> io::Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::other(
                "native gate cleanup deadline exceeded; descendant cleanup is unconfirmed; supervision must remain owned",
            ));
        }
        // This unreaped Child belongs exclusively to this caller; its PID
        // cannot be reused until the caller waits for it.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            libc::kill(child.id() as libc::pid_t, libc::SIGCONT);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[cfg(unix)]
pub(crate) fn run_gate(args: &[OsString]) -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if let Err(error) = retain_guardian_install_locks() {
        eprintln!("asb process gate cannot retain installer ownership: {error}");
        return std::process::ExitCode::from(2);
    }
    let (args, arg0) = if args
        .first()
        .is_some_and(|value| value == crate::launch::FORMAT)
    {
        match args.get(1).and_then(|value| value.to_str()) {
            Some("0") => (&args[2..], None),
            Some("1") if args.len() >= 4 => (&args[3..], Some(&args[2])),
            _ => return std::process::ExitCode::from(2),
        }
    } else {
        (args, None)
    };
    let Some((program, target_args)) = args.split_first() else {
        return std::process::ExitCode::from(2);
    };
    #[cfg(target_os = "linux")]
    let measured_principal = match std::env::var(MEASURE_PRINCIPAL) {
        Ok(value) if value == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(MEASURE_PRINCIPAL)
    };
    #[cfg(target_os = "linux")]
    let probe_principal = match std::env::var(PROBE_PRINCIPAL) {
        Ok(value) if value == "1" && measured_principal => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(PROBE_PRINCIPAL)
    };
    #[cfg(target_os = "linux")]
    let natural_descendants = match std::env::var(NATURAL_DESCENDANTS) {
        Ok(value) if value == "1" && measured_principal => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(NATURAL_DESCENDANTS)
    };
    #[cfg(target_os = "linux")]
    let retry_busy_exec = match std::env::var(RETRY_BUSY_EXEC) {
        Ok(value) if value == "direct" && !measured_principal => true,
        Ok(value) if value == "measured" && natural_descendants => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    if !natural_descendants {
        unsafe { std::env::remove_var(RETRY_BUSY_EXEC) };
    }
    #[cfg(target_os = "linux")]
    let original_term_blocked = match std::env::var(ORIGINAL_TERM_BLOCKED) {
        Ok(value) if value == "1" && natural_descendants => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(ORIGINAL_TERM_BLOCKED)
    };
    #[cfg(target_os = "linux")]
    let collector_channel_stdin = match std::env::var(COLLECTOR_CHANNEL_STDIN) {
        Ok(value) if value == "1" && measured_principal => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(COLLECTOR_CHANNEL_STDIN)
    };
    #[cfg(target_os = "linux")]
    let workload_cleanup = match std::env::var(WORKLOAD_CLEANUP) {
        Ok(value) if value == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(WORKLOAD_CLEANUP)
    };
    #[cfg(target_os = "linux")]
    let mut receipt = match receipt::Sender::from_environment() {
        Ok(receipt) => receipt,
        Err(error) => {
            eprintln!("asb process gate receipt setup failed: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    let mut descendants = match DescendantScope::new() {
        Ok(scope) => scope,
        Err(error) => {
            eprintln!("asb process gate could not retain orphaned descendants: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    let mut control = match control::ChildControl::from_environment() {
        Ok(control) => control,
        Err(error) => {
            eprintln!("asb process gate control setup failed: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    let owner = match owner::Owner::bind(
        receipt.as_ref().map(receipt::Sender::descriptor),
        control.as_ref().map(control::ChildControl::descriptor),
    ) {
        Ok(owner) => owner,
        Err(error) => {
            eprintln!("asb process gate could not bind its owner: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    let mut trace = match crate::agents::native_trace::GateWriter::from_environment() {
        Ok(trace) => trace,
        Err(error) => {
            eprintln!("asb process gate trace setup failed: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(control) = control.as_mut()
        && let Err(error) = control.ready()
    {
        eprintln!("asb process gate control capability failed: {error}");
        return std::process::ExitCode::from(2);
    }
    #[cfg(target_os = "linux")]
    if let Some(receipt) = receipt.as_mut()
        && let Err(error) = if natural_descendants {
            receipt.hello_natural()
        } else {
            receipt.hello()
        }
    {
        eprintln!("asb process gate admission receipt failed: {error}");
        return std::process::ExitCode::from(2);
    }
    if pause_current().is_err() {
        return std::process::ExitCode::from(2);
    }
    #[cfg(target_os = "linux")]
    let mut status = (|| {
        consume_archive_gate_release()?;
        if owner.cancelled()? {
            return Err(io::Error::other(
                "native gate owner exited before client execution",
            ));
        }
        // This is deliberately best-effort provenance.  A missing, changing,
        // non-regular, PATH-resolved, or oversized target must never block a
        // live agent.  The trace records only a digest and size, never the
        // target pathname or executable bytes.
        let root_executable = trace
            .as_ref()
            .and_then(|_| root_executable_identity(program));
        let mut command = if measured_principal {
            measured_target_command(program, target_args, arg0)?
        } else {
            target_command(program, target_args, arg0, trace.is_some())?
        };
        let (probe_parent, probe_child) = if probe_principal {
            let (parent, child) = std::os::unix::net::UnixStream::pair()?;
            command.env(PROBE_PRINCIPAL, "1");
            command.env(PROBE_WITNESS_FD, child.as_raw_fd().to_string());
            install_receipt(&mut command, child.as_raw_fd());
            (Some(parent), Some(child))
        } else {
            (None, None)
        };
        if original_term_blocked {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    let mut signals = std::mem::zeroed::<libc::sigset_t>();
                    libc::sigemptyset(&mut signals);
                    libc::sigaddset(&mut signals, libc::SIGTERM);
                    if libc::sigprocmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        if std::env::var_os("ASB_GATE_SEPARATE_PRINCIPAL_GROUP").is_some() {
            use std::os::unix::process::CommandExt;
            command.env_remove("ASB_GATE_SEPARATE_PRINCIPAL_GROUP");
            command.process_group(0);
        }
        let mut marker_channel = None;
        if workload_cleanup && let Some(value) = std::env::var_os(CONTROLLER_MARKER_FD) {
            if let Some(fd) = validated_marker_channel(&value) {
                command.env(CONTROLLER_MARKER_FD, fd.to_string());
                marker_channel = Some(fd);
            } else {
                command.env_remove(CONTROLLER_MARKER_FD);
            }
        }
        let trace_ready = trace
            .is_some()
            .then(|| prepare_trace_readiness(&mut command))
            .transpose()?;
        let mut child = if retry_busy_exec {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
            loop {
                match command.spawn() {
                    Err(error)
                        if error.raw_os_error() == Some(libc::ETXTBSY)
                            && std::time::Instant::now() < deadline =>
                    {
                        if owner.cancelled()? {
                            return Err(io::Error::other("native gate execution cancelled"));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    result => break result?,
                }
            }
        } else {
            command.spawn()?
        };
        drop(probe_child);
        if workload_cleanup {
            if let Some(fd) = marker_channel {
                unsafe { libc::close(fd) };
            }
            unsafe { std::env::remove_var(CONTROLLER_MARKER_FD) };
        }
        if collector_channel_stdin {
            // The guardian must not keep the cooperative peer alive after the
            // principal closes it; its stdin is not needed for supervision.
            unsafe { libc::close(libc::STDIN_FILENO) };
        }
        if measured_principal {
            if let Some(probe_parent) = probe_parent {
                wait_probe_witness(&mut child, probe_parent, || owner.cancelled())?;
            } else {
                wait_stopped(&mut child)?;
            }
            let principal_control = control
                .as_mut()
                .ok_or_else(|| io::Error::other("agent-only measurement control is missing"))?;
            if probe_principal {
                principal_control.probe_principal(child.id())?;
            } else {
                principal_control.principal(child.id())?;
            }
            if trace.is_some() && !owner.wait_for_principal_resume(&mut child, control.as_mut())? {
                return owner.interrupt_before_trace(&mut child, control.as_mut());
            }
        }
        let status = if let Some(trace) = trace.as_mut() {
            owner.wait_traced(
                &mut child,
                control.as_mut(),
                trace,
                trace_ready
                    .as_ref()
                    .expect("trace channel requires readiness"),
                root_executable,
            )?
        } else {
            owner.wait(&mut child, control.as_mut())?
        };
        Ok(status)
    })();
    #[cfg(not(target_os = "linux"))]
    let status =
        target_command(program, target_args, arg0, false).and_then(|mut command| command.status());
    #[cfg(target_os = "linux")]
    if natural_descendants && status.is_ok() {
        loop {
            match descendants.is_empty_except(owner.watcher_id()) {
                Ok(true) => break,
                Ok(false) => match owner.cancelled() {
                    Ok(false) => std::thread::sleep(std::time::Duration::from_millis(20)),
                    Ok(true) => {
                        status = Err(io::Error::other("descendant observation cancelled"));
                        break;
                    }
                    Err(error) => {
                        status = Err(error);
                        break;
                    }
                },
                Err(error) => {
                    status = Err(error);
                    break;
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    owner.stop_waker();
    #[cfg(target_os = "linux")]
    {
        let mut reported = false;
        while let Err(error) = if workload_cleanup && status.is_err() {
            descendants.quiesce_cancelled_workload(trace.is_some())
        } else if trace.is_some() {
            descendants.quiesce_traced()
        } else {
            descendants.quiesce()
        } {
            if !reported {
                eprintln!(
                    "asb process gate retains supervision: owned descendants are not yet quiescent: {error}"
                );
                reported = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    #[cfg(target_os = "linux")]
    let guardian_failed = status.is_err();
    let code = match status {
        Ok(status) => status.code().unwrap_or(1).clamp(0, 255) as u8,
        Err(error) => {
            eprintln!("asb process gate: {error}");
            127
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(receipt) = receipt.as_mut()
        && let Err(error) = if natural_descendants {
            receipt.quiescent_with_failure(code, guardian_failed)
        } else {
            receipt.quiescent(code)
        }
    {
        eprintln!("asb process gate completion receipt failed: {error}");
        return std::process::ExitCode::from(2);
    }
    std::process::ExitCode::from(code)
}

/// Return an opaque content identity for a direct regular-file launch target.
///
/// Bare names intentionally remain unavailable: resolving them through a
/// possibly mutable PATH would make the evidence claim stronger than what this
/// gate observed.  The execution itself retains normal PATH behavior.
#[cfg(target_os = "linux")]
fn root_executable_identity(
    program: &std::ffi::OsStr,
) -> Option<crate::agents::native_trace::Blob> {
    let path = Path::new(program);
    if !path.is_absolute() {
        return None;
    }
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_ROOT_EXECUTABLE_IDENTITY_BYTES {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut digest = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        bytes = bytes.checked_add(read as u64)?;
        if bytes > MAX_ROOT_EXECUTABLE_IDENTITY_BYTES {
            return None;
        }
        digest.update(&buffer[..read]);
    }
    // Do not claim an identity if the target changed while it was being read.
    // This is an observational hint only, but rejecting an unstable target
    // avoids attaching an incorrect digest to a later replay capsule.
    if bytes != metadata.len() || std::fs::metadata(path).ok()?.len() != metadata.len() {
        return None;
    }
    Some(crate::agents::native_trace::Blob {
        sha256: format!("{:x}", digest.finalize()),
        bytes,
    })
}

#[cfg(unix)]
fn target_command(
    program: &std::ffi::OsStr,
    args: &[OsString],
    arg0: Option<&OsString>,
    trace_lifecycle: bool,
) -> io::Result<Command> {
    #[cfg(target_os = "linux")]
    if trace_lifecycle {
        // The launcher stops before it can execute any client instruction.
        // That lets the gate seize this exact root with lifecycle options and
        // avoids a post-exec race or a per-syscall ptrace mode.
        let mut command = Command::new(executable()?);
        command
            .arg("__asb-native-trace-launch")
            .arg(crate::launch::FORMAT);
        match arg0 {
            Some(arg0) => {
                command.arg("1").arg(arg0);
            }
            None => {
                command.arg("0");
            }
        }
        command.arg(program).args(args);
        return Ok(command);
    }
    let mut launch = crate::launch::ProcessLaunch::new(program);
    for arg in args {
        launch.arg(arg);
    }
    if let Some(arg0) = arg0 {
        launch.arg0(arg0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = trace_lifecycle;
    Ok(launch.direct())
}

#[cfg(target_os = "linux")]
fn measured_target_command(
    program: &std::ffi::OsStr,
    args: &[OsString],
    arg0: Option<&OsString>,
) -> io::Result<Command> {
    let mut command = Command::new(executable()?);
    command.env_remove(TRACE_READY_FD);
    command.env_remove(TRACE_STARTED_FD);
    command
        .arg("__asb-measure-launch")
        .arg(crate::launch::FORMAT);
    match arg0 {
        Some(value) => {
            command.arg("1").arg(value);
        }
        None => {
            command.arg("0");
        }
    }
    command.arg(program).args(args);
    Ok(command)
}

#[cfg(target_os = "linux")]
fn apparmor_transition_required(label: &str) -> io::Result<bool> {
    match label.trim() {
        "asb-observe-complain (complain)" => Ok(false),
        "unconfined" | "unconfined (unconfined)" => Ok(true),
        _ => Err(io::Error::other(format!(
            "AppArmor measurement cannot replace the existing profile {label:?}; use a disposable, unconfined execution environment"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn prepare_apparmor_transition() -> io::Result<()> {
    use std::io::Write;
    let request = std::env::var_os(APPARMOR_PROFILE_REQUEST);
    unsafe { std::env::remove_var(APPARMOR_PROFILE_REQUEST) };
    match request {
        None => Ok(()),
        Some(value) if value == "1" => {
            let label = std::fs::read_to_string("/proc/self/attr/apparmor/current")?;
            if apparmor_transition_required(&label)? {
                let mut attr = std::fs::OpenOptions::new()
                    .write(true)
                    .open("/proc/self/attr/apparmor/current")?;
                attr.write_all(b"changeprofile asb-observe-complain")?;
            }
            Ok(())
        }
        Some(_) => Err(io::Error::other("invalid AppArmor measurement request")),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod apparmor_transition_tests {
    use super::apparmor_transition_required;

    #[test]
    fn refuses_to_replace_existing_confinement() {
        assert!(apparmor_transition_required("unconfined\n").unwrap());
        assert!(!apparmor_transition_required("asb-observe-complain (complain)\n").unwrap());
        for label in [
            "docker-default (enforce)",
            "other (complain)",
            "",
            "unconfined//&other (enforce)",
        ] {
            assert!(apparmor_transition_required(label).is_err(), "{label}");
        }
    }
}

/// A stopped principal retains its PID when it execs the agent. Its guardian
/// and auxiliary services remain outside the principal's descendant tree.
#[cfg(unix)]
pub(crate) fn measure_launch(args: &[OsString]) -> std::process::ExitCode {
    use std::os::unix::process::CommandExt;
    let (args, arg0) = if args
        .first()
        .is_some_and(|value| value == crate::launch::FORMAT)
    {
        match args.get(1).and_then(|value| value.to_str()) {
            Some("0") => (&args[2..], None),
            Some("1") if args.len() >= 4 => (&args[3..], Some(&args[2])),
            _ => return std::process::ExitCode::from(2),
        }
    } else {
        return std::process::ExitCode::from(2);
    };
    let Some((program, target_args)) = args.split_first() else {
        return std::process::ExitCode::from(2);
    };
    #[cfg(target_os = "linux")]
    let retry_busy_exec = match std::env::var(RETRY_BUSY_EXEC) {
        Ok(value) if value == "measured" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(RETRY_BUSY_EXEC)
    };
    #[cfg(target_os = "linux")]
    let probe_principal = match std::env::var(PROBE_PRINCIPAL) {
        Ok(value) if value == "1" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return std::process::ExitCode::from(2),
    };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::remove_var(PROBE_PRINCIPAL)
    };
    #[cfg(target_os = "linux")]
    if probe_principal {
        use std::io::Write;
        use std::os::unix::fs::FileTypeExt;
        let fd = std::env::var(PROBE_WITNESS_FD)
            .ok()
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|fd| *fd >= 3);
        unsafe { std::env::remove_var(PROBE_WITNESS_FD) };
        let Some(fd) = fd else {
            return std::process::ExitCode::from(2);
        };
        let mut witness = unsafe { File::from_raw_fd(fd) };
        if !witness
            .metadata()
            .is_ok_and(|metadata| metadata.file_type().is_socket())
            || witness.write_all(b"ASBPRB01").is_err()
        {
            return std::process::ExitCode::from(2);
        }
    }
    #[cfg(target_os = "linux")]
    if let Err(error) = prepare_apparmor_transition() {
        eprintln!(
            "asb AppArmor complain-mode transition failed: {error}; check the container's existing AppArmor policy"
        );
        return std::process::ExitCode::from(2);
    }
    if pause_current().is_err() {
        return std::process::ExitCode::from(2);
    }
    #[cfg(target_os = "linux")]
    if probe_principal {
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if (std::env::var_os(TRACE_READY_FD).is_some() || std::env::var_os(TRACE_STARTED_FD).is_some())
        && !wait_for_trace_attachment()
    {
        return std::process::ExitCode::from(2);
    }
    let mut launch = crate::launch::ProcessLaunch::new(program);
    for arg in target_args {
        launch.arg(arg);
    }
    if let Some(arg0) = arg0 {
        launch.arg0(arg0);
    }
    let mut command = launch.direct();
    #[cfg(target_os = "linux")]
    let error = if retry_busy_exec {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        loop {
            let error = command.exec();
            if error.raw_os_error() != Some(libc::ETXTBSY) || std::time::Instant::now() >= deadline
            {
                break error;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    } else {
        command.exec()
    };
    #[cfg(not(target_os = "linux"))]
    let error = command.exec();
    eprintln!("asb measurement launcher could not execute client: {error}");
    std::process::ExitCode::from(127)
}

/// Stop before replacing this small ASB launcher with the actual client.
///
/// This is an execution-order handshake, not a sandbox or policy boundary:
/// the client receives its original argv, environment and descriptors after
/// the gate has attached its lifecycle-only tracer.
#[cfg(unix)]
pub(crate) fn trace_launch(args: &[OsString]) -> std::process::ExitCode {
    use std::os::unix::process::CommandExt;

    let (args, arg0) = if args
        .first()
        .is_some_and(|value| value == crate::launch::FORMAT)
    {
        match args.get(1).and_then(|value| value.to_str()) {
            Some("0") => (&args[2..], None),
            Some("1") if args.len() >= 4 => (&args[3..], Some(&args[2])),
            _ => return std::process::ExitCode::from(2),
        }
    } else {
        return std::process::ExitCode::from(2);
    };
    let Some((program, target_args)) = args.split_first() else {
        return std::process::ExitCode::from(2);
    };
    #[cfg(target_os = "linux")]
    if !wait_for_trace_attachment() {
        return std::process::ExitCode::from(2);
    }
    let mut launch = crate::launch::ProcessLaunch::new(program);
    for arg in target_args {
        launch.arg(arg);
    }
    if let Some(arg0) = arg0 {
        launch.arg0(arg0);
    }
    let error = launch.direct().exec();
    eprintln!("asb native trace launcher could not execute client: {error}");
    std::process::ExitCode::from(127)
}

#[cfg(target_os = "linux")]
struct TraceReadiness {
    release: OwnedFd,
    started: OwnedFd,
}

#[cfg(target_os = "linux")]
fn prepare_trace_readiness(command: &mut Command) -> io::Result<TraceReadiness> {
    use std::os::unix::process::CommandExt;

    let event = || {
        let descriptor = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if descriptor < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
        }
    };
    use std::os::fd::AsRawFd;
    let release = event()?;
    let started = event()?;
    let descriptors = [release.as_raw_fd(), started.as_raw_fd()];
    command.env(TRACE_READY_FD, descriptors[0].to_string());
    command.env(TRACE_STARTED_FD, descriptors[1].to_string());
    unsafe {
        command.pre_exec(move || {
            for descriptor in descriptors {
                let flags = libc::fcntl(descriptor, libc::F_GETFD);
                if flags < 0
                    || libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(TraceReadiness { release, started })
}

#[cfg(target_os = "linux")]
fn wait_for_trace_attachment() -> bool {
    let result = (|| -> io::Result<()> {
        let parse = |name| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|fd| *fd >= 3)
                .ok_or_else(|| io::Error::other("invalid native trace readiness descriptor"))
        };
        let started = parse(TRACE_STARTED_FD)?;
        let release = parse(TRACE_READY_FD)?;
        unsafe {
            std::env::remove_var(TRACE_STARTED_FD);
            std::env::remove_var(TRACE_READY_FD);
        }
        if started == release {
            return Err(io::Error::other(
                "aliased native trace readiness descriptors",
            ));
        }
        for descriptor in [started, release] {
            let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
            if flags < 0
                || unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let value = 1_u64;
        loop {
            let written = unsafe {
                libc::write(
                    started,
                    (&value as *const u64).cast(),
                    std::mem::size_of_val(&value),
                )
            };
            if written == std::mem::size_of_val(&value) as isize {
                break;
            }
            let error = io::Error::last_os_error();
            if written < 0 && error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        unsafe { libc::close(started) };
        let mut value = 0_u64;
        loop {
            let read = unsafe {
                libc::read(
                    release,
                    (&mut value as *mut u64).cast(),
                    std::mem::size_of_val(&value),
                )
            };
            if read == std::mem::size_of_val(&value) as isize && value == 1 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if read < 0 && error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(if read < 0 {
                error
            } else {
                io::Error::other("invalid native trace release")
            });
        }
    })();
    if let Err(error) = result {
        eprintln!("asb native trace readiness failed: {error}");
        false
    } else {
        true
    }
}

/// Keep descendants that daemonize or outlive an intermediate helper attached
/// to the measured root. Without a subreaper, Linux reparents those helpers
/// to PID 1 and process-tree collectors can no longer observe them. This is
/// set only in the short-lived gate child, never in the coordinator process.
#[cfg(target_os = "linux")]
fn become_child_subreaper() -> io::Result<()> {
    // SAFETY: prctl does not dereference pointers for these operations and is
    // scoped to the gate process.
    let result = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "process_gate/coverage_tests.rs"]
mod coverage_tests;

#[cfg(all(test, target_os = "linux"))]
mod probe_witness_tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    #[test]
    fn probe_witness_cancellation_handles_running_and_stopped_launchers() {
        for script in ["sleep 30", "kill -STOP $$; sleep 30"] {
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .spawn()
                .unwrap();
            let (parent, _peer) = UnixStream::pair().unwrap();
            if script.starts_with("kill") {
                wait_stopped(&mut child).unwrap();
            }
            let started = Instant::now();
            let result = wait_probe_witness(&mut child, parent, || {
                Ok(started.elapsed() >= Duration::from_millis(30))
            });
            assert!(result.unwrap_err().to_string().contains("cancelled"));
            assert!(started.elapsed() < Duration::from_secs(2));
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn probe_witness_rejects_malformed_and_missing_launcher_evidence() {
        for bytes in [Some(b"BADPROBE".as_slice()), None] {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "kill -STOP $$; exit 0"])
                .spawn()
                .unwrap();
            wait_stopped(&mut child).unwrap();
            let (parent, mut peer) = UnixStream::pair().unwrap();
            if let Some(bytes) = bytes {
                peer.write_all(bytes).unwrap();
            }
            drop(peer);
            assert!(wait_probe_witness(&mut child, parent, || Ok(false)).is_err());
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }
}
