//! Opt-in post-sudo descriptor adapter. Not a helper identity proof.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::ExitCode;

pub(crate) fn entry(args: &[OsString]) -> ExitCode {
    match launch(args) {
        Ok(()) => unreachable!("exec does not return on success"),
        Err(error) => {
            eprintln!("collector channel launcher failed: {error}");
            ExitCode::from(2)
        }
    }
}

fn launch(args: &[OsString]) -> io::Result<()> {
    let Some((helper, helper_args)) = args.split_first() else {
        return Err(io::Error::other("missing collector helper"));
    };
    if !std::path::Path::new(helper).is_absolute() {
        return Err(io::Error::other(
            "collector helper must be an absolute path",
        ));
    }
    let mut socket_type: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer_size = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: all pointers reference initialized, correctly sized objects.
    if unsafe {
        libc::getsockopt(
            0,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut size,
        )
    } != 0
        || socket_type != libc::SOCK_STREAM
        || unsafe {
            libc::getpeername(
                0,
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut peer_size,
            )
        } != 0
        || peer.ss_family != libc::AF_UNIX as libc::sa_family_t
    {
        return Err(io::Error::other("stdin must be a connected Unix stream"));
    }
    // SAFETY: duplicate the inherited socket into the first available FD >=3.
    let boundary_fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if boundary_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: fcntl returned a newly owned descriptor.
    let boundary = unsafe { OwnedFd::from_raw_fd(boundary_fd) };
    let null = std::fs::File::open("/dev/null")?;
    // SAFETY: null is open and dup2 atomically replaces stdin.
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let executable = std::fs::File::open(helper)?;
    if !executable.metadata()?.is_file() {
        return Err(io::Error::other("collector helper is not a regular file"));
    }
    let mut arguments = vec![helper.clone()];
    arguments.extend_from_slice(helper_args);
    arguments.push(OsString::from("--boundary-fd"));
    arguments.push(OsString::from(boundary_fd.to_string()));
    let arguments = arguments
        .iter()
        .map(|arg| std::ffi::CString::new(arg.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::other("collector argument contains NUL"))?;
    let environment = std::env::vars_os()
        .map(|(key, value)| {
            let mut item = key.into_vec();
            item.push(b'=');
            item.extend_from_slice(value.as_bytes());
            std::ffi::CString::new(item)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::other("collector environment contains NUL"))?;
    let mut argv = arguments.iter().map(|arg| arg.as_ptr()).collect::<Vec<_>>();
    argv.push(std::ptr::null());
    let mut envp = environment
        .iter()
        .map(|arg| arg.as_ptr())
        .collect::<Vec<_>>();
    envp.push(std::ptr::null());
    unsafe { exec_pinned(&executable, &argv, &envp, boundary_fd) }?;
    drop(boundary);
    Ok(())
}

/// The argv and envp pointers must remain valid and null-terminated for exec.
unsafe fn exec_pinned(
    executable: &std::fs::File,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
    boundary_fd: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the pinned executable and NUL-terminated argument arrays remain
    // alive throughout execveat. Only the dedicated boundary FD survives exec.
    if unsafe { libc::fcntl(boundary_fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            executable.as_raw_fd(),
            c"".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    fn runtime() -> std::path::PathBuf {
        super::super::snapshot::runtime().unwrap()
    }

    fn exercise(elevated: bool) {
        let (mut owner, peer) = UnixStream::pair().unwrap();
        owner
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut command = if elevated {
            let mut command = Command::new("sudo");
            command.args(["-n", "--"]).arg(runtime());
            command
        } else {
            Command::new(runtime())
        };
        let python = crate::tools::host_executable(std::path::Path::new("python3")).unwrap();
        let script = "import os,sys\nassert sys.argv[-2]=='--boundary-fd'\nf=int(sys.argv[-1]); assert f>=3\nassert os.read(0,1)==b''\ns=os.fstat(f)\nfor n in (0,1,2):\n t=os.fstat(n); assert (s.st_dev,s.st_ino)!=(t.st_dev,t.st_ino)\nos.write(f,b'R')\nassert os.read(f,1)==b'Q'\n";
        let mut process = command
            .arg("__asb-collector-channel")
            .arg(python)
            .args(["-I", "-S", "-c", script])
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        owner.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        owner.write_all(b"Q").unwrap();
        let status = process.wait().unwrap();
        let mut diagnostic = String::new();
        process
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut diagnostic)
            .unwrap();
        assert!(status.success(), "{diagnostic}");
    }

    #[test]
    fn direct_launcher_supplies_dedicated_socket() {
        exercise(false);
    }

    #[test]
    #[ignore = "requires local passwordless sudo; run explicitly in a disposable environment"]
    fn sudo_launcher_supplies_dedicated_socket() {
        exercise(true);
    }

    #[test]
    fn invalid_launcher_inputs_fail() {
        for args in [
            vec![],
            vec![OsString::from("relative-helper")],
            vec![OsString::from("/bin/true")],
        ] {
            let output = Command::new(runtime())
                .arg("__asb-collector-channel")
                .args(args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(!output.status.success());
        }
    }

    #[test]
    fn exec_failure_closes_channel_and_reports_error() {
        let (mut owner, peer) = UnixStream::pair().unwrap();
        owner
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let output = Command::new(runtime())
            .arg("__asb-collector-channel")
            .arg("/definitely/missing/asb-collector-helper")
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("collector channel launcher failed")
        );
        let mut byte = [0];
        assert_eq!(owner.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn pinned_exec_ignores_path_replacement() {
        use std::os::unix::process::CommandExt;
        let directory =
            std::env::temp_dir().join(format!("asb-pinned-exec-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("helper");
        std::os::unix::fs::symlink("/bin/true", &path).unwrap();
        let pinned = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/bin/false", &path).unwrap();
        let mut command = Command::new("/proc/self/exe");
        command
            .arg("--exact")
            .arg("measurements::collector_channel_launcher::tests::pinned_exec_child")
            .env("ASB_TEST_PINNED_EXEC", "1");
        let fd = pinned.as_raw_fd();
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.env("ASB_TEST_PINNED_FD", fd.to_string());
        let status = command.status().unwrap();
        assert!(status.success());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn pinned_exec_child() {
        if std::env::var_os("ASB_TEST_PINNED_EXEC").is_none() {
            return;
        }
        use std::os::fd::FromRawFd;
        let fd: i32 = std::env::var("ASB_TEST_PINNED_FD")
            .unwrap()
            .parse()
            .unwrap();
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let argv = [c"helper".as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        // SAFETY: argv and envp remain valid and null-terminated during exec.
        unsafe { exec_pinned(&file, &argv, &envp, libc::STDOUT_FILENO) }.unwrap();
    }
}
