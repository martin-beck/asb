//! Controller-observed associations, not authentication or causal evidence.
use super::{ProcessIdentity, turns::KernelMonotonicClock};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admission {
    attempt_id: String,
    publication: String,
    target: ProcessIdentity,
    clock_domain: Option<String>,
    pid_namespace: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pid: u32,
    start_time_ticks: u64,
    attach: bool,
    ticks_per_second: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    schema_version: u32,
    collector: String,
    admission: Admission,
    raw_bytes: u64,
    raw_sha256: String,
    target: Target,
}

fn bounded_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn observation_requires_live_target_and_bounded_attempt() {
    let target = ProcessIdentity::read(std::process::id()).unwrap();
    let observed = Admission::observe(Some("attempt-1"), "session-1", target).unwrap();
    let stale = ProcessIdentity {
        start_time_ticks: target.start_time_ticks + 1,
        ..target
    };
    assert!(Admission::observe(Some("attempt-1"), "session-1", stale).is_none());
    assert!(Admission::observe(None, "session-1", target).is_none());
    assert!(Admission::observe(Some(&"x".repeat(129)), "session-1", target).is_none());
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-capture-admission-")
        .unwrap();
    observed.publish(&root, "apparmor").unwrap();
    let saved: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("apparmor-capture-admission.json")).unwrap(),
    )
    .unwrap();
    let raw = serde_json::json!({"collector":"apparmor","raw_bytes":17,
            "raw_sha256":"c".repeat(64),"target":{"pid":target.pid,
            "start_time_ticks":target.start_time_ticks,"attach":false,"ticks_per_second":100}});
    let receipt = serde_json::to_value(observed.finish("apparmor", &raw).unwrap()).unwrap();
    assert!(admission_matches(&saved, &receipt));
    assert!(
        Admission::fixture(target, "attempt-2", "session-2")
            .publish(&root, "apparmor")
            .is_err()
    );
    let unchanged: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("apparmor-capture-admission.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved, unchanged);
    assert!(Admission::observe_and_publish(None, "session-1", target, &root, "landlock").is_none());
    assert!(!root.join("landlock-capture-admission.json").exists());
    assert!(
        Admission::observe_and_publish(Some("attempt-1"), "session-1", target, &root, "landlock")
            .is_some()
    );
    assert!(
        Admission::observe_and_publish(Some("attempt-2"), "session-2", target, &root, "landlock")
            .is_none()
    );
    std::fs::remove_dir_all(root).unwrap();
}
impl Admission {
    #[cfg(test)]
    pub(crate) fn fixture(target: ProcessIdentity, attempt: &str, publication: &str) -> Self {
        Self {
            attempt_id: attempt.into(),
            publication: publication.into(),
            target,
            clock_domain: Some("a".repeat(64)),
            pid_namespace: Some("b".repeat(64)),
        }
    }
    /// Called while the stopped target and the newly created capture are owned,
    /// before the producer receives the output handle. Optional proc observations
    /// are discarded if the target generation changes while sampling.
    pub(crate) fn observe(
        attempt: Option<&str>,
        publication: &str,
        target: ProcessIdentity,
    ) -> Option<Self> {
        let attempt = attempt.filter(|value| bounded_id(value))?;
        if !bounded_id(publication) || !target.matches() {
            return None;
        }
        let clock = KernelMonotonicClock::for_pid(target.pid);
        #[cfg(target_os = "linux")]
        let pid_namespace = {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(format!("/proc/{}/ns/pid", target.pid)).ok();
            metadata.zip(clock.as_ref()).map(|(metadata, clock)| {
                format!(
                    "{:x}",
                    Sha256::digest(format!(
                        "asb-pid-namespace-observation-v1\0{}\0{}\0{}",
                        clock.domain,
                        metadata.dev(),
                        metadata.ino()
                    ))
                )
            })
        };
        #[cfg(not(target_os = "linux"))]
        let pid_namespace = None;
        if !target.matches() {
            return None;
        }
        Some(Self {
            attempt_id: attempt.to_owned(),
            publication: publication.to_owned(),
            target,
            clock_domain: clock.map(|value| value.domain),
            pid_namespace,
        })
    }

    /// Sample and persist the optional observation without changing collector startup.
    pub(crate) fn observe_and_publish(
        attempt: Option<&str>,
        publication: &str,
        target: ProcessIdentity,
        directory: &std::path::Path,
        collector: &str,
    ) -> Option<Self> {
        Self::observe(attempt, publication, target)
            .filter(|admission| admission.publish(directory, collector).is_ok())
    }

    pub(crate) fn finish(
        self,
        collector: &str,
        lifecycle_receipt: &serde_json::Value,
    ) -> Option<Receipt> {
        let target: Target =
            serde_json::from_value(lifecycle_receipt.get("target")?.clone()).ok()?;
        let raw_sha256 = lifecycle_receipt.get("raw_sha256")?.as_str()?;
        let raw_bytes = lifecycle_receipt.get("raw_bytes")?.as_u64()?;
        if !matches!(collector, "apparmor" | "landlock")
            || lifecycle_receipt["collector"] != collector
            || self.target.pid != target.pid
            || self.target.start_time_ticks != target.start_time_ticks
            || target.ticks_per_second == 0
            || raw_bytes == 0
            || !digest(raw_sha256)
        {
            return None;
        }
        Some(Receipt {
            schema_version: 1,
            collector: collector.to_owned(),
            admission: self,
            raw_bytes,
            raw_sha256: raw_sha256.to_owned(),
            target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_matches_only_its_run_target_and_retained_capture() {
        let target = ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let run = serde_json::json!({"task":{"attempt_id":"attempt-1"},
            "session_temporal_publication":"session-1"});
        for collector in ["apparmor", "landlock"] {
            let raw = serde_json::json!({"collector":collector,"raw_bytes":17,
                "raw_sha256":"c".repeat(64),"target":{"pid":42,"start_time_ticks":123,
                "attach":false,"ticks_per_second":100}});
            let binding = serde_json::to_value(
                Admission::fixture(target, "attempt-1", "session-1")
                    .finish(collector, &raw)
                    .unwrap(),
            )
            .unwrap();
            assert!(matches(&binding, collector, &raw, &run));
            let admission = serde_json::json!({"schema_version":1,"collector":collector,
                "admission":binding["admission"]});
            assert!(admission_matches(&admission, &binding));
            let mut changed_admission = admission.clone();
            changed_admission["admission"]["attempt_id"] = serde_json::json!("other");
            assert!(!admission_matches(&changed_admission, &binding));
            assert!(!admission_matches(&serde_json::Value::Null, &binding));
            for pointer in [
                "/admission/attempt_id",
                "/admission/publication",
                "/admission/target/start_time_ticks",
                "/raw_bytes",
                "/raw_sha256",
                "/target/pid",
                "/collector",
                "/admission/clock_domain",
                "/admission/pid_namespace",
            ] {
                let mut changed = binding.clone();
                *changed.pointer_mut(pointer).unwrap() = serde_json::json!("bad");
                assert!(!matches(&changed, collector, &raw, &run), "{pointer}");
            }
            let mut changed = run.clone();
            changed["task"]["attempt_id"] = serde_json::json!("attempt-2");
            assert!(!matches(&binding, collector, &raw, &changed));
            let mut changed = raw.clone();
            changed["raw_sha256"] = serde_json::json!("d".repeat(64));
            assert!(!matches(&binding, collector, &changed, &run));
            let mut extra = binding.clone();
            extra["unexpected"] = serde_json::json!(true);
            assert!(!matches(&extra, collector, &raw, &run));
            assert!(!matches(&serde_json::Value::Null, collector, &raw, &run));
        }
    }
}

/// The caller must first reconcile the lifecycle receipt with the retained raw
/// stream using its existing opened-handle and mutation checks.
pub(crate) fn matches(
    value: &serde_json::Value,
    collector: &str,
    lifecycle_receipt: &serde_json::Value,
    run: &serde_json::Value,
) -> bool {
    let Ok(receipt) = serde_json::from_value::<Receipt>(value.clone()) else {
        return false;
    };
    let admission = &receipt.admission;
    receipt.schema_version == 1
        && receipt.collector == collector
        && matches!(collector, "apparmor" | "landlock")
        && bounded_id(&admission.attempt_id)
        && bounded_id(&admission.publication)
        && run["task"]["attempt_id"].as_str() == Some(admission.attempt_id.as_str())
        && run["session_temporal_publication"].as_str() == Some(admission.publication.as_str())
        && admission.target.pid == receipt.target.pid
        && admission.target.start_time_ticks == receipt.target.start_time_ticks
        && receipt.target.ticks_per_second > 0
        && receipt.raw_bytes > 0
        && admission.clock_domain.as_deref().is_none_or(digest)
        && admission.pid_namespace.as_deref().is_none_or(digest)
        && (admission.pid_namespace.is_none() || admission.clock_domain.is_some())
        && digest(&receipt.raw_sha256)
        && lifecycle_receipt["collector"] == collector
        && lifecycle_receipt["raw_bytes"].as_u64() == Some(receipt.raw_bytes)
        && lifecycle_receipt["raw_sha256"].as_str() == Some(receipt.raw_sha256.as_str())
        && serde_json::to_value(&receipt.target).ok().as_ref() == lifecycle_receipt.get("target")
}

/// A separate admission artifact was committed before the writer was handed to
/// the helper. It contains no final digest; do not infer authenticity from it.
pub(crate) fn admission_matches(value: &serde_json::Value, binding: &serde_json::Value) -> bool {
    let Ok(receipt) = serde_json::from_value::<Receipt>(binding.clone()) else {
        return false;
    };
    value["schema_version"] == 1
        && value["collector"] == receipt.collector
        && value.get("admission") == serde_json::to_value(&receipt.admission).ok().as_ref()
        && value.as_object().is_some_and(|object| object.len() == 3)
}

impl Admission {
    pub(crate) fn publish(
        &self,
        directory: &std::path::Path,
        collector: &str,
    ) -> Result<(), String> {
        use std::io::Write;
        let value = serde_json::json!({"schema_version":1,"collector":collector,"admission":self});
        let bytes = crate::evidence::json_bytes(&value)?;
        if bytes.len() > 4096 {
            return Err("capture admission exceeds its size bound".into());
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options
            .open(directory.join(format!("{collector}-capture-admission.json")))
            .map_err(|error| error.to_string())?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| error.to_string())
    }
}
