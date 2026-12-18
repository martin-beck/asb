//! Best-effort replay observation, independent of configured collector gates.
use super::{CORE_ADAPTER, core_protocol, inventory, network_observation};
use crate::measurements::{self, Collector, ProcessIdentity};
use serde_json::{Value, json};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const STARTUP: Duration = Duration::from_secs(3);
const STOP: Duration = Duration::from_secs(3);

pub(crate) struct Observer {
    collector: Option<Collector>,
    target: Option<ProcessIdentity>,
    reason: &'static str,
    output: PathBuf,
    owner: Arc<crate::output_lock::OutputLock>,
    attach_finished: bool,
}

impl Observer {
    pub(crate) fn new(output: &Path, owner: Arc<crate::output_lock::OutputLock>) -> Self {
        Self {
            collector: None,
            target: None,
            reason: "not-started",
            output: output.into(),
            owner,
            attach_finished: false,
        }
    }

    /// Called only after root identity verification and before release. Failure
    /// is deliberately not returned to the workload's launch gate.
    pub(crate) fn attach(&mut self, session: &mut measurements::Session, target: ProcessIdentity) {
        if self.target.is_some() {
            self.reason = "multiple-targets-unavailable";
            return;
        }
        self.target = Some(target);
        if !target.matches() {
            self.reason = "target-identity-unavailable";
            return;
        }
        let Some(tools) = session.tool_directory() else {
            self.reason = "tool-directory-unavailable";
            return;
        };
        let executable = measurements::resolve_executable(Some(tools), "landlock-core");
        let object = tools.join("landlock-core/landlock_core.bpf.o");
        if !executable.is_file() || !object.is_file() {
            self.reason = "helper-unavailable";
            return;
        }
        if crate::tools::landlock_core::require_current_sources(&tools.join("landlock-core"))
            .is_err()
        {
            self.reason = "helper-build-unverified";
            return;
        }
        // Reuse only a sudo route already approved during collector preflight.
        // Otherwise try ambient capabilities without prompting or probing sudo.
        let mut launch = if session.collector_sudo_approved("landlock-core") {
            let mut launch = crate::launch::ProcessLaunch::new("sudo");
            launch.arg("-n").arg("--").arg(executable);
            launch
        } else {
            crate::launch::ProcessLaunch::new(executable)
        };
        launch.arg(object).arg(target.pid.to_string());
        let Ok((command, route)) = measurements::producer_command(&mut launch) else {
            self.reason = "producer-route-unavailable";
            return;
        };
        let captures = (|| {
            Some([
                crate::evidence::Capture::create(&self.output.join("replay-observer.stdout"))
                    .ok()?,
                crate::evidence::Capture::create(&self.output.join("replay-observer.stderr"))
                    .ok()?,
            ])
        })();
        let Some(captures) = captures else {
            self.reason = "capture-unavailable";
            return;
        };
        let policy = measurements::ProducerPolicy {
            stream_bytes: 64 * 1024 * 1024,
            graceful: Some(STOP),
        };
        let Ok(mut collector) = Collector::spawn_with_startup_timeout_and_policy(
            "replay-observer",
            &CORE_ADAPTER,
            command,
            route,
            captures,
            STARTUP,
            policy,
        ) else {
            self.reason = "producer-unavailable";
            return;
        };
        let deadline = Instant::now() + STARTUP;
        loop {
            if !target.matches() {
                self.reason = "target-changed-during-attachment";
                break;
            }
            match collector.producer.poll() {
                Ok(None) => (),
                _ => {
                    self.reason = "producer-exited-during-attachment";
                    break;
                }
            }
            match collector.captures[0]
                .startup_bytes(4096)
                .and_then(|bytes| core_protocol::startup_ready(&bytes))
            {
                Ok(true) if target.matches() => {
                    self.reason = "attached";
                    self.attach_finished = true;
                    break;
                }
                Ok(true) => {
                    self.reason = "target-changed-during-attachment";
                    break;
                }
                Ok(false) => (),
                Err(_) => {
                    self.reason = "attachment-receipt-unavailable";
                    break;
                }
            }
            if Instant::now() >= deadline {
                self.reason = "attachment-timeout";
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if self.reason != "attached" {
            collector.producer.request_stop();
        }
        self.collector = Some(collector);
    }

    pub(crate) fn finish(&mut self) {
        let mut receipt = unavailable(if self.reason == "attached" {
            "capture-or-settlement-unavailable"
        } else {
            self.reason
        });
        if let Some(mut collector) = self.collector.take() {
            collector.producer.request_stop();
            let completion =
                collector.stop_optional_before(Instant::now() + STOP, self.owner.clone());
            if self.reason == "attached"
                && completion.capture_complete
                && completion.guardian_cleanup_confirmed == Some(true)
                && completion.error.is_none()
                && collector.captures[0].freeze().is_ok()
                && let Ok(value) = self.analyze(&collector.captures[0])
            {
                receipt = value;
            }
        }
        let _ = measurements::write_json(
            &self.output.join("replay-agent-network-observation.json"),
            &receipt,
        );
    }

    fn analyze(&self, capture: &crate::evidence::Capture) -> Result<Value, String> {
        let inventory = inventory::Inventory::bundled()?;
        let mut observation = network_observation::NetworkObservation::default();
        let stream = core_protocol::visit(BufReader::new(capture.reader()?), |event| {
            if let Some(usage) = event.usage(&inventory)? {
                usage.validate(&inventory)?;
                observation.observe(&usage);
            }
            Ok(())
        })?;
        capture.verify_stopped()?;
        let hooks = stream
            .hooks
            .iter()
            .filter(|hook| (19..=21).contains(&hook.hook_id))
            .map(|hook| {
                let name = match hook.hook_id {
                    19 => "socket_bind",
                    20 => "socket_connect",
                    21 => "socket_sendmsg",
                    _ => unreachable!(),
                };
                let state = match hook.status {
                    core_protocol::HookStatus::Attached => {
                        super::coverage::HookQualification::Attached
                    }
                    core_protocol::HookStatus::Unsupported => {
                        super::coverage::HookQualification::Unsupported
                    }
                    core_protocol::HookStatus::AttachFailed => {
                        super::coverage::HookQualification::AttachFailed
                    }
                    core_protocol::HookStatus::VerifierRejected => {
                        super::coverage::HookQualification::VerifierRejected
                    }
                };
                Ok(super::coverage::HookCoverage {
                    hook: name.into(),
                    state,
                    generic_probe: None,
                    generic_probe_status: None,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let integrity = super::coverage::Integrity {
            ring_buffer_drops: Some(stream.integrity.ring_buffer_drops),
            correlation_overflows: Some(stream.integrity.correlation_overflows),
            unmatched_entries: Some(stream.integrity.unmatched_entries),
            lifecycle_gaps: Some(stream.integrity.lifecycle_gaps),
            reader_truncations: Some(stream.integrity.reader_truncations),
            admission_precedes_execution: self.attach_finished,
            root_clock_proven: false,
            reader_drained: false,
            classification_complete: false,
        };
        let coverage = super::coverage::Coverage::new(
            ["socket_bind", "socket_connect", "socket_sendmsg"],
            hooks,
            integrity,
            "shutdown boundary not independently proven",
        );
        let mut receipt = observation.receipt(&coverage);
        receipt["source"] = json!("best-effort-prerelease-landlock-core");
        receipt["pre_release_attachment"] = json!(self.attach_finished);
        receipt["shutdown_boundary"] = json!("unproven");
        Ok(receipt)
    }
}

fn unavailable(reason: &str) -> Value {
    json!({"schema_version":1,"status":"unavailable","reason":reason,
        "scope":"verified-agent-tree","hooks":null,"integrity":null,
        "proxy_roots":"unobserved","offline_proof":false})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/replay-observer-fixtures")
                .join(crate::workloads::TaskIdentity::local("observer", None).attempt_id);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn frame(kind: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(0x4153_4c4cu32.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(((32 + body.len()) as u32).to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(body);
        bytes
    }

    fn stream(unsupported_connect: bool, lost_events: bool) -> Vec<u8> {
        let mut bytes = frame(1, 1, &[]);
        let mut sequence = 1;
        for id in 1u16..=33 {
            sequence += 1;
            let mut hook = [0; 8];
            hook[..2].copy_from_slice(&id.to_le_bytes());
            hook[2] = if id == 20 && unsupported_connect {
                2
            } else {
                1
            };
            bytes.extend(frame(4, sequence, &hook));
        }
        let mut final_receipt = [0; 48];
        if lost_events {
            final_receipt[..8].copy_from_slice(&1u64.to_le_bytes());
        }
        bytes.extend(frame(3, sequence + 1, &final_receipt));
        bytes
    }

    #[test]
    fn valid_capture_is_partial_and_unsupported_hooks_never_claim_zero() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let mut observer = Observer::new(&directory.0, owner);
        observer.attach_finished = true;
        let mut capture = crate::evidence::Capture::create(&directory.0.join("capture")).unwrap();
        capture
            .writer()
            .unwrap()
            .write_all(&stream(true, false))
            .unwrap();
        capture.freeze().unwrap();
        let result = observer.analyze(&capture).unwrap();
        assert_eq!(result["status"], "partial");
        assert_eq!(result["hooks"][0]["observed_events"], 0);
        assert_eq!(result["hooks"][1]["status"], "unsupported");
        assert!(result["hooks"][1]["observed_events"].is_null());
        assert_eq!(result["pre_release_attachment"], true);
        assert_eq!(result["integrity"]["reader_drained"], false);
        assert_eq!(result["host_relay"], "unobserved");
        assert_eq!(result["offline_proof"], false);
    }

    #[test]
    fn incomplete_or_lossy_capture_never_produces_counts() {
        let directory = Directory::new();
        let owner = Arc::new(
            crate::output_lock::OutputLock::acquire(&directory.0.join("lock"), "busy").unwrap(),
        );
        let observer = Observer::new(&directory.0, owner);
        for (index, bytes) in [stream(false, true), {
            let mut truncated = stream(false, false);
            truncated.truncate(truncated.len() - 3);
            truncated
        }]
        .into_iter()
        .enumerate()
        {
            let mut capture =
                crate::evidence::Capture::create(&directory.0.join(format!("capture-{index}")))
                    .unwrap();
            capture.writer().unwrap().write_all(&bytes).unwrap();
            capture.freeze().unwrap();
            assert!(observer.analyze(&capture).is_err());
        }
    }
}
