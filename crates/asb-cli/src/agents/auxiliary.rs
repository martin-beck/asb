//! Lifecycle of one adapter-owned sibling service in the guest supervisor.
use crate::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) struct AuxiliaryService {
    child: Child,
    diagnostics: std::sync::mpsc::Receiver<Vec<u8>>,
    diagnostic_path: Option<PathBuf>,
}

/// Validated adapter service command, held until collectors are attached.
pub(crate) struct AuxiliaryPlan(Command);

impl AuxiliaryPlan {
    pub(crate) fn new(command: Command) -> Self {
        Self(command)
    }

    #[cfg(test)]
    pub(crate) fn start(mut self) -> Result<AuxiliaryService, Error> {
        AuxiliaryService::start(&mut self.0)
    }

    pub(crate) fn start_with_diagnostic(
        mut self,
        diagnostic_path: &Path,
    ) -> Result<AuxiliaryService, Error> {
        AuxiliaryService::start_with_diagnostic(&mut self.0, Some(diagnostic_path.to_path_buf()))
    }
}

impl AuxiliaryService {
    #[cfg(test)]
    pub(crate) fn start(command: &mut Command) -> Result<Self, Error> {
        Self::start_with_diagnostic(command, None)
    }

    fn start_with_diagnostic(
        command: &mut Command,
        diagnostic_path: Option<PathBuf>,
    ) -> Result<Self, Error> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Run("cannot start adapter auxiliary service".into()))?;
        let stdout = child.stdout.take().expect("piped service stdout");
        let stderr = child.stderr.take().expect("piped service stderr");
        let (diagnostics_send, diagnostics) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut stderr = stderr;
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                match stderr.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        let retained = count.min(8192usize.saturating_sub(bytes.len()));
                        bytes.extend_from_slice(&buffer[..retained]);
                    }
                }
            }
            let _ = diagnostics_send.send(bytes);
        });
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            let mut line = String::new();
            let result = (&mut stdout).take(8193).read_line(&mut line).map(|_| line);
            let _ = send.send(result);
            // Keep the pipe open after readiness. A service that writes a
            // diagnostic later must not receive SIGPIPE from its supervisor.
            let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        });
        match receive.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(line)) if line == "READY\n" => Ok(Self {
                child,
                diagnostics,
                diagnostic_path,
            }),
            result => {
                let timed_out = matches!(result, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
                let _ = child.kill();
                let _ = child.wait();
                let diagnostic = diagnostics
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_default();
                retain_diagnostic(diagnostic_path.as_deref(), &diagnostic);
                let text = String::from_utf8_lossy(&diagnostic);
                let reason = if timed_out {
                    "readiness timed out"
                } else if text.contains("does not match the selected program and workspace effects")
                {
                    "recorded program or snapshot digest does not match"
                } else if text.contains("ENOENT") {
                    "required service input is missing"
                } else if text.contains("sidecar") {
                    "native sidecar validation failed"
                } else {
                    "service exited before readiness"
                };
                Err(Error::Run(format!(
                    "adapter auxiliary service did not become ready: {reason}"
                )))
            }
        }
    }
    pub(crate) fn child(&mut self) -> &mut Child {
        &mut self.child
    }
    /// Classify an early service exit without publishing its private output.
    pub(crate) fn early_exit(&mut self) -> Option<String> {
        let status = self.child.try_wait().ok().flatten()?;
        let reason = early_exit_reason(&self.diagnostic());
        Some(format!(
            "adapter auxiliary service exited early ({}; {reason})",
            termination(&status)
        ))
    }
    pub(crate) fn settle(&mut self) -> Result<(), Error> {
        if let Some(status) = self.child.try_wait().map_err(crate::io_error)? {
            return Err(self.settlement_exit(status));
        }
        let write_result = self
            .child
            .stdin
            .take()
            .ok_or_else(|| Error::Run("adapter service settlement channel is unavailable".into()))?
            .write_all(b"S\n");
        if write_result.is_err() {
            return Err(self.settlement_write_failure());
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().map_err(crate::io_error)? {
                return if status.success() {
                    Ok(())
                } else {
                    let reason = settlement_reason(&self.diagnostic());
                    Err(Error::Run(format!(
                        "adapter auxiliary service did not settle ({}): {reason}",
                        termination(&status)
                    )))
                };
            }
            if Instant::now() >= deadline {
                return Err(Error::Run(
                    "adapter auxiliary service settlement timed out".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn diagnostic(&self) -> Vec<u8> {
        let diagnostic = self
            .diagnostics
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default();
        retain_diagnostic(self.diagnostic_path.as_deref(), &diagnostic);
        diagnostic
    }

    fn settlement_write_failure(&mut self) -> Error {
        match self.child.try_wait() {
            Ok(Some(status)) => self.settlement_exit(status),
            Ok(None) | Err(_) => Error::Run("adapter service settlement channel failed".into()),
        }
    }

    fn settlement_exit(&mut self, status: std::process::ExitStatus) -> Error {
        let reason = early_exit_reason(&self.diagnostic());
        Error::Run(format!(
            "adapter auxiliary service exited before settlement ({}; {reason})",
            termination(&status)
        ))
    }
}

fn retain_diagnostic(path: Option<&Path>, diagnostic: &[u8]) {
    if diagnostic.is_empty() {
        return;
    }
    let Some(path) = path else { return };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(path) {
        let _ = file.write_all(diagnostic);
    }
}

fn early_exit_reason(diagnostic: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(diagnostic);
    if text.contains("EPIPE") {
        "broken pipe"
    } else if text.contains("ECONNREFUSED") || text.contains("connection refused") {
        "connection refused"
    } else if text.contains("ECONNRESET") {
        "connection reset"
    } else if text.contains("ERR_UNHANDLED_REJECTION") || text.contains("UnhandledPromiseRejection")
    {
        "unhandled promise rejection"
    } else if text.contains("out of memory") || text.contains("heap out of memory") {
        "out of memory"
    } else if text.contains("TypeError") {
        "type error"
    } else if text.contains("SyntaxError") {
        "syntax error"
    } else {
        "unclassified error"
    }
}

fn settlement_reason(diagnostic: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(diagnostic);
    if text.contains("payload exceeds supported bounds") {
        "native tool exchanges exceed the current recording size limit"
    } else if text.contains("Claude WebFetch proxy has unconsumed recorded responses") {
        "Claude WebFetch replay left recorded responses unconsumed"
    } else if text.contains("Claude WebFetch proxy request has no recorded response") {
        "Claude WebFetch replay requested a response absent from its recording"
    } else if text.contains("Claude WebFetch tunnel has no recorded target") {
        "Claude WebFetch replay requested a tunnel absent from its recording"
    } else if text.contains("Claude WebFetch proxy TLS failed") {
        "Claude WebFetch replay TLS connection failed"
    } else if text.contains("Claude WebFetch TLS request is malformed")
        || text.contains("Claude WebFetch proxy request is malformed")
        || text.contains("Claude WebFetch tunnel target is malformed")
    {
        "Claude WebFetch replay received a malformed request"
    } else if text.contains("Native tool replay left tool calls incomplete") {
        "native tool replay left recorded calls incomplete"
    } else if text.contains("unfinished") {
        "native tool calls were left unfinished"
    } else if text.contains("exchange count is invalid") {
        "native tool recording had no supported exchanges or too many exchanges"
    } else if text.contains("not representable as JSON") {
        "a native tool exchange could not be represented"
    } else {
        "inspect the retained guest and snapshot diagnostics"
    }
}

fn termination(status: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.code().map_or_else(
            || format!("signal {}", status.signal().unwrap_or_default()),
            |code| format!("exit {code}"),
        )
    }
    #[cfg(not(unix))]
    {
        format!("exit {}", status.code().unwrap_or_default())
    }
}
impl Drop for AuxiliaryService {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::AuxiliaryService;
    #[test]
    fn early_service_exit_reports_classification_without_private_output() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'READY\\n'; printf 'Error: EPIPE private-value\\n' >&2; exit 42",
        ]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        service.child().wait().unwrap();
        let detail = service.early_exit().unwrap();
        assert!(detail.contains("exit 42"));
        assert!(detail.contains("broken pipe"));
        assert!(!detail.contains("private-value"));
    }

    #[test]
    fn failed_service_retains_bounded_private_diagnostic_without_public_disclosure() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "auxiliary-diagnostic")
                .unwrap();
        let path = root.join("error.log");
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'READY\\n'; printf 'Error: private-value\\n' >&2; exit 42",
        ]);
        let mut service =
            super::AuxiliaryService::start_with_diagnostic(&mut command, Some(path.clone()))
                .unwrap();
        service.child().wait().unwrap();
        let detail = service.early_exit().unwrap();
        assert!(!detail.contains("private-value"));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("private-value")
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn diagnostics_are_bounded_and_do_not_replace_existing_evidence() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "auxiliary-bound").unwrap();
        let path = root.join("error.log");
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'READY\\n'; head -c 10000 /dev/zero >&2; exit 1",
        ]);
        let mut service =
            super::AuxiliaryService::start_with_diagnostic(&mut command, Some(path.clone()))
                .unwrap();
        service.child().wait().unwrap();
        service.early_exit().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8192);
        super::retain_diagnostic(Some(&path), b"replacement");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8192);
    }

    #[test]
    fn readiness_failure_retains_private_diagnostic() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "auxiliary-start").unwrap();
        let path = root.join("error.log");
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "printf 'private-value' >&2; exit 1"]);
        let error = match super::AuxiliaryService::start_with_diagnostic(
            &mut command,
            Some(path.clone()),
        ) {
            Ok(_) => panic!("service unexpectedly started"),
            Err(error) => error.to_string(),
        };
        assert!(!error.contains("private-value"));
        assert_eq!(std::fs::read(&path).unwrap(), b"private-value");
    }

    #[test]
    fn live_service_is_not_misreported_as_early_exit() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "printf 'READY\\n'; read line"]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        assert!(service.early_exit().is_none());
        service.settle().unwrap();
    }
    #[test]
    fn service_stderr_is_drained_after_the_diagnostic_limit() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "set -e; printf 'READY\\n'; head -c 65536 /dev/zero >&2; read line",
        ]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        service.settle().unwrap();
    }
    #[test]
    fn service_stdout_remains_open_after_readiness() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "set -e; printf 'READY\\n'; head -c 65536 /dev/zero; read line",
        ]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        service.settle().unwrap();
    }
    #[test]
    fn oversized_readiness_is_rejected() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "head -c 16384 /dev/zero; sleep 1"]);
        assert!(AuxiliaryService::start(&mut command).is_err());
    }
    #[test]
    fn service_failure_reports_only_the_classified_problem() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "printf 'READY\\n'; read line; printf 'Continue sidecar payload exceeds supported bounds private-value\\n' >&2; exit 1"]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        let error = service.settle().unwrap_err().to_string();
        assert!(error.contains("size limit"));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn settlement_write_reports_a_sanitized_service_exit() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'READY\\n'; printf 'Error: ECONNREFUSED private-value\\n' >&2; exit 42",
        ]);
        let mut service = AuxiliaryService::start(&mut command).unwrap();
        service.child().wait().unwrap();
        let error = service.settle().unwrap_err().to_string();
        assert!(error.contains("exited before settlement"));
        assert!(error.contains("exit 42"));
        assert!(error.contains("connection refused"));
        assert!(!error.contains("private-value"));
    }
    #[test]
    fn replay_settlement_reports_classified_failure_without_private_output() {
        for (diagnostic, expected) in [
            (
                "Claude WebFetch proxy has unconsumed recorded responses",
                "WebFetch replay left recorded responses unconsumed",
            ),
            (
                "Native tool replay left tool calls incomplete",
                "native tool replay left recorded calls incomplete",
            ),
            (
                "Claude WebFetch proxy request has no recorded response",
                "response absent from its recording",
            ),
            (
                "Claude WebFetch tunnel has no recorded target",
                "tunnel absent from its recording",
            ),
            ("Claude WebFetch proxy TLS failed", "TLS connection failed"),
            (
                "Claude WebFetch TLS request is malformed",
                "received a malformed request",
            ),
            (
                "Claude WebFetch proxy request is malformed",
                "received a malformed request",
            ),
            (
                "Claude WebFetch tunnel target is malformed",
                "received a malformed request",
            ),
        ] {
            let mut command = std::process::Command::new("/bin/sh");
            command.args([
                "-c",
                "printf 'READY\\n'; read line; printf '%s private-value\\n' \"$1\" >&2; exit 1",
                "fixture",
                diagnostic,
            ]);
            let mut service = AuxiliaryService::start(&mut command).unwrap();
            let error = service.settle().unwrap_err().to_string();
            assert!(error.contains(expected));
            assert!(!error.contains("private-value"));
        }
    }
    #[test]
    fn service_startup_classifies_mismatch_without_exposing_output() {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "printf 'does not match the selected program and workspace effects private-value\\n' >&2; exit 1"]);
        let error = match AuxiliaryService::start(&mut command) {
            Ok(_) => panic!("service unexpectedly started"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("digest does not match"));
        assert!(!error.contains("private-value"));
    }
}
