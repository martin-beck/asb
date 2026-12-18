//! Coverage receipt shared by the staged diagnostic and the completed CO-RE
//! collector. A nonzero or unknown integrity counter never permits a zero-use
//! statement.
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)] // The CO-RE loader will emit every required failure state.
pub(super) enum HookQualification {
    Attached,
    Unsupported,
    AttachFailed,
    VerifierRejected,
    Unqualified,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct HookCoverage {
    pub hook: String,
    pub state: HookQualification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generic_probe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generic_probe_status: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct Integrity {
    /// `None` means the transport cannot prove a zero loss count.
    pub ring_buffer_drops: Option<u64>,
    pub correlation_overflows: Option<u64>,
    pub unmatched_entries: Option<u64>,
    pub lifecycle_gaps: Option<u64>,
    pub reader_truncations: Option<u64>,
    pub admission_precedes_execution: bool,
    pub root_clock_proven: bool,
    pub reader_drained: bool,
    pub classification_complete: bool,
}

impl Integrity {
    fn complete(&self) -> bool {
        [
            self.ring_buffer_drops,
            self.correlation_overflows,
            self.unmatched_entries,
            self.lifecycle_gaps,
            self.reader_truncations,
        ]
        .into_iter()
        .all(|count| count == Some(0))
            && self.admission_precedes_execution
            && self.root_clock_proven
            && self.reader_drained
            && self.classification_complete
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Coverage {
    pub status: &'static str,
    pub requested_hooks: Vec<String>,
    pub hooks: Vec<HookCoverage>,
    pub integrity: Integrity,
    pub complete_for_declared_surface: bool,
    /// Every hook this kernel exposes was attached and observed without loss.
    /// Explicitly unsupported hooks remain visible and never support a
    /// zero-use claim for the full declared ABI surface.
    pub complete_for_available_surface: bool,
    pub reason: &'static str,
}

impl Coverage {
    pub(super) fn new(
        requested_hooks: impl IntoIterator<Item = impl Into<String>>,
        hooks: Vec<HookCoverage>,
        integrity: Integrity,
        reason: &'static str,
    ) -> Self {
        let requested_hooks = requested_hooks
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        let hook_set_matches = !requested_hooks.is_empty()
            && requested_hooks.len() == hooks.len()
            && requested_hooks
                .iter()
                .zip(&hooks)
                .all(|(requested, hook)| requested == &hook.hook);
        let complete_for_declared_surface = hook_set_matches
            && hooks
                .iter()
                .all(|hook| hook.state == HookQualification::Attached)
            && integrity.complete();
        let complete_for_available_surface = hook_set_matches
            && hooks.iter().all(|hook| {
                matches!(
                    hook.state,
                    HookQualification::Attached | HookQualification::Unsupported
                )
            })
            && hooks
                .iter()
                .any(|hook| hook.state == HookQualification::Attached)
            && integrity.complete();
        Self {
            status: if complete_for_declared_surface {
                "observed-complete"
            } else if complete_for_available_surface {
                "observed-partial"
            } else {
                "observed-incomplete"
            },
            requested_hooks,
            hooks,
            integrity,
            complete_for_declared_surface,
            complete_for_available_surface,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_integrity() -> Integrity {
        Integrity {
            ring_buffer_drops: Some(0),
            correlation_overflows: Some(0),
            unmatched_entries: Some(0),
            lifecycle_gaps: Some(0),
            reader_truncations: Some(0),
            admission_precedes_execution: true,
            root_clock_proven: true,
            reader_drained: true,
            classification_complete: true,
        }
    }

    #[test]
    fn unproven_shutdown_never_certifies_even_empty_observation() {
        let mut integrity = complete_integrity();
        integrity.reader_drained = false;
        let coverage = Coverage::new(
            ["file_open"],
            vec![HookCoverage {
                hook: "file_open".into(),
                state: HookQualification::Attached,
                generic_probe: None,
                generic_probe_status: None,
            }],
            integrity,
            "shutdown boundary unproven",
        );
        assert_eq!(coverage.status, "observed-incomplete");
        assert!(!coverage.complete_for_available_surface);
        assert!(!coverage.complete_for_declared_surface);
    }

    #[test]
    fn completeness_requires_every_hook_and_every_integrity_proof() {
        let requested = ["hook_one", "hook_two"];
        let hooks = requested
            .iter()
            .map(|hook| HookCoverage {
                hook: (*hook).into(),
                generic_probe: None,
                generic_probe_status: None,
                state: HookQualification::Attached,
            })
            .collect();
        let complete = Coverage::new(requested, hooks, complete_integrity(), "qualified");
        assert_eq!(complete.status, "observed-complete");
        assert!(complete.complete_for_declared_surface);
        assert!(complete.complete_for_available_surface);

        let partial = Coverage::new(
            requested,
            vec![
                HookCoverage {
                    hook: "hook_one".into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state: HookQualification::Attached,
                },
                HookCoverage {
                    hook: "hook_two".into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state: HookQualification::Unsupported,
                },
            ],
            complete_integrity(),
            "one kernel hook is unavailable",
        );
        assert_eq!(partial.status, "observed-partial");
        assert!(!partial.complete_for_declared_surface);
        assert!(partial.complete_for_available_surface);

        let fallback = Coverage::new(
            ["capable"],
            vec![HookCoverage {
                hook: "capable".into(),
                state: HookQualification::Unsupported,
                generic_probe: Some("security_capable".into()),
                generic_probe_status: Some("attached".into()),
            }],
            complete_integrity(),
            "generic observation only",
        );
        assert!(!fallback.complete_for_declared_surface);
        assert!(!fallback.complete_for_available_surface);
        assert_eq!(fallback.status, "observed-incomplete");

        let incomplete = Coverage::new(
            requested,
            vec![
                HookCoverage {
                    hook: "hook_one".into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state: HookQualification::Attached,
                },
                HookCoverage {
                    hook: "hook_two".into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state: HookQualification::VerifierRejected,
                },
            ],
            complete_integrity(),
            "hook rejected",
        );
        assert_eq!(incomplete.status, "observed-incomplete");
        assert!(!incomplete.complete_for_declared_surface);
        assert!(!incomplete.complete_for_available_surface);

        let mut loss = complete_integrity();
        loss.ring_buffer_drops = None;
        let incomplete = Coverage::new(
            ["hook_one"],
            vec![HookCoverage {
                hook: "hook_one".into(),
                generic_probe: None,
                generic_probe_status: None,
                state: HookQualification::Attached,
            }],
            loss,
            "loss counter unavailable",
        );
        assert_eq!(incomplete.status, "observed-incomplete");
    }

    #[test]
    fn core_analysis_status_and_unavailable_hooks_follow_coverage() {
        use super::super::core_analysis_document;

        let requested = ["file_open", "file_ioctl", "socket_bind"];
        for (states, expected_status, unavailable) in [
            (
                [HookQualification::Attached; 3],
                "observed-complete",
                vec![],
            ),
            (
                [
                    HookQualification::Attached,
                    HookQualification::Unsupported,
                    HookQualification::Unsupported,
                ],
                "observed-partial",
                vec!["file_ioctl", "socket_bind"],
            ),
            (
                [
                    HookQualification::Attached,
                    HookQualification::AttachFailed,
                    HookQualification::VerifierRejected,
                ],
                "observed-incomplete",
                vec!["file_ioctl", "socket_bind"],
            ),
        ] {
            let hooks = requested
                .iter()
                .zip(states)
                .map(|(hook, state)| HookCoverage {
                    hook: (*hook).into(),
                    generic_probe: None,
                    generic_probe_status: None,
                    state,
                })
                .collect();
            let coverage = Coverage::new(requested, hooks, complete_integrity(), "fixture");
            let document = core_analysis_document(&coverage, 0, &[]);
            assert_eq!(document["status"], expected_status);
            assert_eq!(document["status"], document["coverage"]["status"]);
            assert_eq!(
                document["unavailable_hooks"],
                serde_json::json!(unavailable)
            );
        }
    }
}
