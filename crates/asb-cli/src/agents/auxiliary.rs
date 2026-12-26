//! Lifecycle of one adapter-owned sibling service in the guest supervisor.
use crate::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// The sidecar admits at most floor((8192 - 4) / 3) exchanges.
pub(crate) const MAX_REPLAY_OBSERVATIONS: usize = (8192 - 4) / 3;
const OBSERVATION_LIMIT: usize = 512 * 1024;
const OBSERVATION_PAGE_BYTES: usize = 16 * 1024;
const OBSERVATION_PAGE_ENTRIES: usize = 64;

#[derive(serde::Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum ObservationFrame {
    #[serde(rename = "page")]
    Page {
        schema_version: u8,
        index: usize,
        entries: Vec<ReplayExchange>,
    },
    #[serde(rename = "end")]
    End {
        schema_version: u8,
        pages: usize,
        agent: String,
        completed_exchanges: u64,
        overflow: bool,
    },
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplayObservation {
    pub(crate) schema_version: u8,
    pub(crate) agent: String,
    pub(crate) completed_exchanges: u64,
    pub(crate) overflow: bool,
    pub(crate) entries: Vec<ReplayExchange>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplayExchange {
    pub(crate) ordinal: u64,
    pub(crate) digest: Option<String>,
    /// Broker-observed socket response; not independent supervisor evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) snapshot_sequence: Option<u64>,
}

impl ReplayObservation {
    pub(super) fn valid(&self) -> bool {
        self.schema_version == 2
            && matches!(self.agent.as_str(), "pi" | "opencode")
            && self.completed_exchanges <= 65_536
            && self.entries.len() <= MAX_REPLAY_OBSERVATIONS
            && (self.overflow || self.entries.len() as u64 == self.completed_exchanges)
            && self.entries.iter().enumerate().all(|(index, entry)| {
                entry.ordinal == index as u64
                    && entry.ordinal < self.completed_exchanges
                    && entry
                        .snapshot_sequence
                        .is_none_or(|sequence| (2..=9_007_199_254_740_991).contains(&sequence))
                    && entry.digest.as_ref().is_none_or(|digest| {
                        digest.len() == 64
                            && digest
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    })
            })
    }
}

#[cfg(test)]
mod replay_observation_limits_test {
    use super::*;

    #[test]
    fn bounded_receipts_accept_full_sidecar_and_reject_incomplete_frames() {
        let observation = ReplayObservation {
            schema_version: 2,
            agent: "pi".into(),
            completed_exchanges: MAX_REPLAY_OBSERVATIONS as u64,
            overflow: false,
            entries: (0..MAX_REPLAY_OBSERVATIONS)
                .map(|ordinal| ReplayExchange {
                    ordinal: ordinal as u64,
                    digest: Some(format!("{ordinal:064x}")),
                    snapshot_sequence: Some(9_007_199_254_740_991),
                })
                .collect(),
        };
        let mut bytes = Vec::new();
        for (index, entries) in observation
            .entries
            .chunks(OBSERVATION_PAGE_ENTRIES)
            .enumerate()
        {
            bytes.extend(serde_json::to_vec(&serde_json::json!({"schema_version":3,"kind":"page","index":index,"entries":entries})).unwrap());
            bytes.push(b'\n');
        }
        let end = serde_json::json!({"schema_version":3,"kind":"end","pages":observation.entries.len().div_ceil(OBSERVATION_PAGE_ENTRIES),"agent":"pi","completed_exchanges":MAX_REPLAY_OBSERVATIONS,"overflow":false});
        bytes.extend(serde_json::to_vec(&end).unwrap());
        bytes.push(b'\n');
        assert!(bytes.len() <= OBSERVATION_LIMIT);
        assert_eq!(
            ReplayObservation::decode(&bytes).unwrap().entries.len(),
            MAX_REPLAY_OBSERVATIONS
        );
        assert!(ReplayObservation::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut duplicate = observation.clone();
        duplicate.entries[1].ordinal = 0;
        assert!(!duplicate.valid());
        let mut oversized = observation;
        oversized.completed_exchanges += 1;
        oversized.entries.push(ReplayExchange {
            ordinal: MAX_REPLAY_OBSERVATIONS as u64,
            digest: None,
            snapshot_sequence: None,
        });
        assert!(!oversized.valid());
        assert!(ReplayObservation::decode(&vec![b'x'; OBSERVATION_LIMIT + 1]).is_none());
    }

    #[test]
    fn paged_receipts_reject_missing_duplicate_or_reordered_frames() {
        for count in [0, 64, 65, 2048] {
            let entries = (0..count)
                .map(|ordinal| ReplayExchange {
                    ordinal,
                    digest: None,
                    snapshot_sequence: None,
                })
                .collect::<Vec<_>>();
            let mut frames = entries.chunks(64).enumerate().map(|(index, entries)| serde_json::json!({"schema_version":3,"kind":"page","index":index,"entries":entries})).collect::<Vec<_>>();
            frames.push(serde_json::json!({"schema_version":3,"kind":"end","pages":frames.len(),"agent":"pi","completed_exchanges":count,"overflow":false}));
            let encode = |values: &[serde_json::Value]| -> Vec<u8> {
                values
                    .iter()
                    .flat_map(|value| {
                        let mut bytes = serde_json::to_vec(value).unwrap();
                        bytes.push(b'\n');
                        bytes
                    })
                    .collect()
            };
            let bytes = encode(&frames);
            assert_eq!(
                ReplayObservation::decode(&bytes).unwrap().entries.len(),
                count as usize
            );
            assert!(ReplayObservation::decode(&bytes[..bytes.len() - 1]).is_none());
            if count > 64 {
                let mut reordered = frames.clone();
                reordered.swap(0, 1);
                assert!(ReplayObservation::decode(&encode(&reordered)).is_none());
                let mut duplicate = frames.clone();
                duplicate.insert(1, duplicate[0].clone());
                assert!(ReplayObservation::decode(&encode(&duplicate)).is_none());
                let mut missing = frames.clone();
                missing.remove(0);
                assert!(ReplayObservation::decode(&encode(&missing)).is_none());
            }
            let mut bad_end = frames.clone();
            bad_end.last_mut().unwrap()["pages"] = serde_json::json!(999);
            assert!(ReplayObservation::decode(&encode(&bad_end)).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn nonblocking_service_transfers_large_complete_receipt() {
        use std::process::{Command, Stdio};
        if Command::new("node").arg("--version").output().is_err() {
            return;
        }
        let script = format!(
            "import {{writeSync}} from 'node:fs'; import {{writeReplayObservation}} from '{}'; \
             process.stdout.write('READY\\n'); \
             process.stdin.once('data',async()=>{{ \
             const entries=Array.from({{length:{MAX_REPLAY_OBSERVATIONS}}},(_,ordinal)=>({{ordinal,digest:'a'.repeat(64),snapshot_sequence:Number.MAX_SAFE_INTEGER}})); \
             const frames=[]; for(let i=0;i<entries.length;i+=64) frames.push({{schema_version:3,kind:'page',index:frames.length,entries:entries.slice(i,i+64)}}); \
             frames.push({{schema_version:3,kind:'end',pages:frames.length,agent:'pi',completed_exchanges:entries.length,overflow:false}}); \
             for(const item of frames) await writeReplayObservation(Number(process.env.ASB_NATIVE_REPLAY_OBSERVATION_FD),Buffer.from(JSON.stringify(item)+'\\n'),writeSync,()=>new Promise(r=>setTimeout(r,5))); }});",
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("assets/scripts/native-replay-observation.mjs")
                .display()
        );
        let mut command = Command::new("node");
        command.args(["--input-type=module", "-e", &script]);
        command.stdout(Stdio::piped());
        let mut service = super::AuxiliaryPlan::new(command)
            .observe_replay(&"2a".repeat(32), "exact")
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        service.settle().unwrap();
        assert_eq!(
            service.take_replay_observation().unwrap().entries.len(),
            MAX_REPLAY_OBSERVATIONS
        );
    }
}

impl ReplayObservation {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > OBSERVATION_LIMIT || !bytes.ends_with(b"\n") {
            return None;
        }
        // Accept an older single-frame broker during rolling guest upgrades.
        if bytes.iter().filter(|byte| **byte == b'\n').count() == 1
            && let Ok(value) = serde_json::from_slice::<Self>(&bytes[..bytes.len() - 1])
        {
            return (value.entries.len() <= 64 && value.valid()).then_some(value);
        }
        let mut entries = Vec::new();
        let mut pages = 0usize;
        let mut result = None;
        for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
            if line.is_empty() || line.len() > OBSERVATION_PAGE_BYTES || result.is_some() {
                return None;
            }
            match serde_json::from_slice::<ObservationFrame>(line).ok()? {
                ObservationFrame::Page {
                    schema_version: 3,
                    index,
                    entries: page,
                } if index == pages
                    && (pages == 0 || entries.len() == pages * OBSERVATION_PAGE_ENTRIES)
                    && !page.is_empty()
                    && page.len() <= OBSERVATION_PAGE_ENTRIES
                    && entries.len().checked_add(page.len())? <= MAX_REPLAY_OBSERVATIONS =>
                {
                    pages += 1;
                    entries.extend(page);
                }
                ObservationFrame::End {
                    schema_version: 3,
                    pages: end_pages,
                    agent,
                    completed_exchanges,
                    overflow,
                } if end_pages == pages => {
                    let value = Self {
                        schema_version: 2,
                        agent,
                        completed_exchanges,
                        overflow,
                        entries: std::mem::take(&mut entries),
                    };
                    if !value.valid() {
                        return None;
                    }
                    result = Some(value);
                }
                _ => return None,
            }
        }
        result
    }
}

#[cfg(unix)]
struct ObservationChannel {
    reader: std::os::unix::net::UnixStream,
    bytes: Vec<u8>,
    invalid: bool,
    eof: bool,
}

#[cfg(unix)]
impl ObservationChannel {
    fn pair() -> std::io::Result<(Self, std::os::unix::net::UnixStream)> {
        let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        Ok((
            Self {
                reader,
                bytes: Vec::new(),
                invalid: false,
                eof: false,
            },
            writer,
        ))
    }

    fn drain(&mut self) {
        let mut bytes = [0; 1024];
        loop {
            if self.invalid {
                break;
            }
            match self.reader.read(&mut bytes) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(count) if self.bytes.len().saturating_add(count) <= OBSERVATION_LIMIT => {
                    self.bytes.extend_from_slice(&bytes[..count]);
                }
                Ok(_) => {
                    self.invalid = true;
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.invalid = true;
                    break;
                }
            }
        }
    }

    fn finish(mut self) -> Option<ReplayObservation> {
        self.drain();
        let result = (!self.invalid && self.eof)
            .then(|| ReplayObservation::decode(&self.bytes))
            .flatten();
        if result.is_none() {
            eprintln!("ASB: optional replay identity stream was incomplete or invalid");
        }
        result
    }
}

pub(crate) struct AuxiliaryService {
    child: Child,
    diagnostics: std::sync::mpsc::Receiver<Vec<u8>>,
    diagnostic_path: Option<PathBuf>,
    #[cfg(unix)]
    observation: Option<ObservationChannel>,
}

/// Validated adapter service command, held until collectors are attached.
pub(crate) struct AuxiliaryPlan(Command, bool, Option<(String, String)>);

impl AuxiliaryPlan {
    pub(crate) fn new(command: Command) -> Self {
        Self(command, false, None)
    }

    pub(crate) fn observe_replay(mut self, key: &str, format: &str) -> Self {
        self.0.env("ASB_NATIVE_REPLAY_OBSERVATION_KEY", key);
        self.0.env("ASB_NATIVE_REPLAY_OBSERVATION_FORMAT", format);
        self.1 = true;
        self
    }

    pub(crate) fn broker_diagnostic(mut self, value: Option<(String, String)>) -> Self {
        self.2 = value;
        self
    }

    #[cfg(test)]
    pub(crate) fn start(mut self) -> Result<AuxiliaryService, Error> {
        AuxiliaryService::start(&mut self.0)
    }

    pub(crate) fn start_with_diagnostic(
        mut self,
        diagnostic_path: &Path,
    ) -> Result<AuxiliaryService, Error> {
        AuxiliaryService::start_inner(
            &mut self.0,
            Some(diagnostic_path.to_path_buf()),
            self.1,
            self.2,
        )
    }
}

impl AuxiliaryService {
    #[cfg(test)]
    pub(crate) fn start(command: &mut Command) -> Result<Self, Error> {
        Self::start_with_diagnostic(command, None)
    }

    #[cfg(test)]
    fn start_with_diagnostic(
        command: &mut Command,
        diagnostic_path: Option<PathBuf>,
    ) -> Result<Self, Error> {
        Self::start_inner(command, diagnostic_path, false, None)
    }

    fn start_inner(
        command: &mut Command,
        diagnostic_path: Option<PathBuf>,
        observe_replay: bool,
        broker_diagnostic: Option<(String, String)>,
    ) -> Result<Self, Error> {
        command.env_remove("ASB_NATIVE_REPLAY_OBSERVATION_FD");
        command.env_remove("ASB_NATIVE_REPLAY_OBSERVATION_DEV");
        command.env_remove("ASB_NATIVE_REPLAY_OBSERVATION_INO");
        command.env_remove("ASB_GUEST_AGENT_REQUEST");
        // Only the sibling broker service receives this optional diagnostic
        // endpoint; it does not authenticate the guest sender.
        command.env_remove("ASB_BROKER_DIAGNOSTIC_PORT");
        command.env_remove("ASB_BROKER_DIAGNOSTIC_ATTEMPT");
        if observe_replay && let Some((port, attempt)) = broker_diagnostic {
            command.env("ASB_BROKER_DIAGNOSTIC_PORT", port);
            command.env("ASB_BROKER_DIAGNOSTIC_ATTEMPT", attempt);
        }
        if !observe_replay {
            command.env_remove("ASB_NATIVE_REPLAY_OBSERVATION_KEY");
            command.env_remove("ASB_NATIVE_REPLAY_OBSERVATION_FORMAT");
        }
        #[cfg(unix)]
        let (observation, writer) = if observe_replay {
            ObservationChannel::pair().map_or((None, None), |(reader, writer)| {
                use std::os::fd::AsRawFd;
                use std::os::unix::process::CommandExt;
                let fd = writer.as_raw_fd();
                use std::os::unix::fs::MetadataExt;
                let identity = writer.try_clone().ok().and_then(|file| {
                    std::fs::File::from(std::os::fd::OwnedFd::from(file))
                        .metadata()
                        .ok()
                });
                let Some(identity) = identity else {
                    return (None, None);
                };
                command
                    .env("ASB_NATIVE_REPLAY_OBSERVATION_FD", fd.to_string())
                    .env(
                        "ASB_NATIVE_REPLAY_OBSERVATION_DEV",
                        identity.dev().to_string(),
                    )
                    .env(
                        "ASB_NATIVE_REPLAY_OBSERVATION_INO",
                        identity.ino().to_string(),
                    );
                // This flag change occurs only in the forked service child.
                // A failed optional handoff must not prevent service startup.
                #[allow(unsafe_code)]
                unsafe {
                    command.pre_exec(move || {
                        let flags = libc::fcntl(fd, libc::F_GETFD);
                        if flags >= 0 {
                            libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                        }
                        Ok(())
                    });
                }
                (Some(reader), Some(writer))
            })
        } else {
            (None, None)
        };
        #[cfg(not(unix))]
        let _ = observe_replay;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Run("cannot start adapter auxiliary service".into()))?;
        #[cfg(unix)]
        drop(writer);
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
                #[cfg(unix)]
                observation,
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
            #[cfg(unix)]
            if let Some(observation) = &mut self.observation {
                observation.drain();
            }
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

    pub(crate) fn take_replay_observation(&mut self) -> Option<ReplayObservation> {
        #[cfg(unix)]
        {
            self.observation.take().and_then(ObservationChannel::finish)
        }
        #[cfg(not(unix))]
        {
            None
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

    #[cfg(unix)]
    #[test]
    fn optional_broker_settings_only_reach_observing_service() {
        use std::process::Command;
        let settings = Some(("1234".to_owned(), format!("asb-{}", "a".repeat(32))));
        let mut service = Command::new("/bin/sh");
        service.args(["-c", "test \"$ASB_BROKER_DIAGNOSTIC_PORT\" = 1234 || exit 1; printf 'READY\\n'; read ignored"]);
        let mut service = super::AuxiliaryPlan::new(service)
            .observe_replay(&"2a".repeat(32), "exact")
            .broker_diagnostic(settings.clone())
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        service.settle().unwrap();
        let mut other = Command::new("/bin/sh");
        other.env("ASB_BROKER_DIAGNOSTIC_PORT", "inherited");
        other.args([
            "-c",
            "test -z \"$ASB_BROKER_DIAGNOSTIC_PORT\" || exit 1; printf 'READY\\n'; read ignored",
        ]);
        let mut other = super::AuxiliaryPlan::new(other)
            .broker_diagnostic(settings)
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        other.settle().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn native_replay_observation_javascript_fixture() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/native_replay_observation.mjs");
        let status = std::process::Command::new("node").arg(script).status();
        match status {
            Ok(status) => assert!(status.success()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("cannot run native replay fixture: {error}"),
        }
    }

    #[test]
    fn optional_replay_channel_survives_only_service_exec() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};
        let (mut owner, writer) = super::ObservationChannel::pair().unwrap();
        let fd = writer.as_raw_fd();
        let probe = format!("test -e /proc/self/fd/{fd}");
        assert!(
            !Command::new("/bin/sh")
                .args(["-c", &probe])
                .status()
                .unwrap()
                .success()
        );
        let mut service = Command::new("/bin/sh");
        service.args(["-c", "printf 'READY\\n'; read ignored; python3 -c 'import os,json; f=int(os.environ[\"ASB_NATIVE_REPLAY_OBSERVATION_FD\"]); p={\"schema_version\":3,\"kind\":\"page\",\"index\":0,\"entries\":[{\"ordinal\":i,\"digest\":None} for i in range(3)]}; e={\"schema_version\":3,\"kind\":\"end\",\"pages\":1,\"agent\":\"pi\",\"completed_exchanges\":3,\"overflow\":False}; os.write(f,(json.dumps(p)+\"\\n\"+json.dumps(e)+\"\\n\").encode())'"]);
        service.stdout(Stdio::piped());
        let mut service = super::AuxiliaryPlan::new(service)
            .observe_replay(&"2a".repeat(32), "exact")
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        service.settle().unwrap();
        assert_eq!(
            service
                .take_replay_observation()
                .unwrap()
                .completed_exchanges,
            3
        );
        drop(writer);
        let mut data = [0; 1];
        assert_eq!(owner.reader.read(&mut data).unwrap(), 0);
    }

    #[test]
    fn optional_replay_channel_rejects_partial_duplicate_and_oversized_frames() {
        use std::io::Write;
        for bytes in [
            b"{\"schema_version\":1,\"completed_exchanges\":1}".to_vec(),
            b"{\"schema_version\":1,\"completed_exchanges\":1}\n{}\n".to_vec(),
            vec![b'x'; super::OBSERVATION_LIMIT + 1],
            b"{\"schema_version\":1,\"completed_exchanges\":65537}\n".to_vec(),
            b"{\"schema_version\":1,\"completed_exchanges\":1,\"raw_id\":\"secret\"}\n".to_vec(),
        ] {
            let (mut owner, mut writer) = super::ObservationChannel::pair().unwrap();
            let mut offset = 0;
            while offset < bytes.len() {
                match writer.write(&bytes[offset..]) {
                    Ok(0) => panic!("socket write made no progress"),
                    Ok(count) => offset += count,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => owner.drain(),
                    Err(error) => panic!("socket write failed: {error}"),
                }
                owner.drain();
                if owner.invalid {
                    break;
                }
            }
            drop(writer);
            owner.drain();
            assert!(owner.finish().is_none());
        }
    }

    #[test]
    fn optional_replay_channel_never_blocks_on_saturation_or_closed_reader() {
        use std::io::Write;
        let (reader, mut writer) = super::ObservationChannel::pair().unwrap();
        let bytes = [0; 4096];
        let mut saturated = false;
        for _ in 0..4096 {
            match writer.write(&bytes) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    saturated = true;
                    break;
                }
                Err(error) => panic!("unexpected channel error: {error}"),
            }
        }
        assert!(saturated);
        drop(reader);
        drop(writer);
        let (reader, mut writer) = super::ObservationChannel::pair().unwrap();
        drop(reader);
        assert_eq!(
            writer.write(b"x").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn optional_replay_channel_failure_does_not_change_service_settlement() {
        use std::process::Command;
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf 'READY\\n'; read ignored; python3 -c 'import os;\ntry: os.write(int(os.environ[\"ASB_NATIVE_REPLAY_OBSERVATION_FD\"]),b\"x\")\nexcept OSError: pass'; exit 0"]);
        let mut service = super::AuxiliaryPlan::new(command)
            .observe_replay(&"2a".repeat(32), "exact")
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        service.observation.take();
        assert!(service.settle().is_ok());
        assert!(service.take_replay_observation().is_none());
    }

    #[test]
    fn optional_real_native_replay_service_emits_private_identity_receipt() {
        use std::process::Command;
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let test = project.join("tests/native_replay_receipt_service.mjs");
        let mut command = Command::new("node");
        command.arg(test).env("ASB_NATIVE_TOOL_AGENT", "opencode");
        let mut service = super::AuxiliaryPlan::new(command)
            .observe_replay(&"2a".repeat(32), "exact")
            .start_with_diagnostic(std::path::Path::new("/dev/null"))
            .unwrap();
        service.settle().unwrap();
        let receipt = service.take_replay_observation().unwrap();
        assert_eq!(receipt.agent, "opencode");
        assert_eq!(receipt.completed_exchanges, 1);
        assert_eq!(receipt.entries[0].ordinal, 0);
        assert_eq!(receipt.entries[0].snapshot_sequence, Some(2));
        assert_eq!(
            receipt.entries[0].digest.as_deref(),
            Some("476e566e92fbae2a0a2a96b2703e99b8d7dd1c1a39b61c97b66223bbca7605e1")
        );
    }

    #[test]
    fn optional_observation_malformed_json_value_does_not_invalidate_guest_result() {
        #[derive(serde::Deserialize)]
        struct Record {
            #[serde(
                default,
                deserialize_with = "super::super::driver::optional_replay_observation"
            )]
            observation: Option<crate::measurements::turns::NativeReplayIdentity>,
            result: u8,
        }
        for value in [
            serde_json::json!(null),
            serde_json::json!("bad"),
            serde_json::json!({"schema_version":1,"completed_exchanges":"bad"}),
        ] {
            let record: Record =
                serde_json::from_value(serde_json::json!({"observation":value,"result":7}))
                    .unwrap();
            assert!(record.observation.is_none());
            assert_eq!(record.result, 7);
        }
    }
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
