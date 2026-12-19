//! Opt-in post-sudo descriptor adapter. Not a helper identity proof.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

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
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: fcntl returned a newly owned descriptor.
    let boundary = unsafe { OwnedFd::from_raw_fd(boundary_fd) };
    let null = std::fs::File::open("/dev/null")?;
    // SAFETY: null is open and dup2 atomically replaces stdin.
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut command = Command::new(helper);
    command
        .args(helper_args)
        .arg("--boundary-fd")
        .arg(boundary_fd.to_string());
    // SAFETY: the launcher is single-threaded; only this descriptor must
    // survive its successful exec. Failure still closes it via OwnedFd.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(boundary_fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let error = command.exec();
    drop(boundary);
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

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
}
