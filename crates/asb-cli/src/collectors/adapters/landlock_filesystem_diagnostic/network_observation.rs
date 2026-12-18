//! Bounded summary of network-relevant hooks in the verified agent tree.
//! This is not a network monitor or an offline-execution verdict.
use super::{coverage, events, inventory};
use serde_json::{Value, json};

const HOOKS: [&str; 3] = ["socket_bind", "socket_connect", "socket_sendmsg"];

#[derive(Default)]
pub(super) struct NetworkObservation {
    counts: [u64; 3],
    saturated: bool,
}

impl NetworkObservation {
    pub(super) fn observe(&mut self, usage: &events::Usage) {
        if usage.subsystem != inventory::Subsystem::Network {
            return;
        }
        if let Some(index) = HOOKS.iter().position(|hook| *hook == usage.dispatcher) {
            match self.counts[index].checked_add(1) {
                Some(count) => self.counts[index] = count,
                None => self.saturated = true,
            }
        }
    }

    pub(super) fn receipt(&self, coverage: &coverage::Coverage) -> Value {
        let hooks = HOOKS
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                let state = coverage
                    .hooks
                    .iter()
                    .find(|hook| hook.hook == name)
                    .map(|hook| hook.state);
                let available = state == Some(coverage::HookQualification::Attached);
                json!({
                    "hook": name,
                    "status": match state {
                        Some(coverage::HookQualification::Attached) => "attached",
                        Some(coverage::HookQualification::Unsupported) => "unsupported",
                        Some(coverage::HookQualification::AttachFailed) => "attach-failed",
                        Some(coverage::HookQualification::VerifierRejected) => "verifier-rejected",
                        _ => "unavailable",
                    },
                    "observed_events": if available { Some(self.counts[index]) } else { None },
                })
            })
            .collect::<Vec<_>>();
        json!({
            "schema_version": 1,
            "status": "partial",
            "scope": "verified-agent-process-tree-landlock-relevant-hooks",
            "hooks": hooks,
            "integrity": coverage.integrity,
            "counter_saturated": self.saturated,
            "result_semantics": "security-dispatcher-observations-not-syscall-completion",
            "network_coverage": "partial; Landlock hooks do not cover all network activity",
            "host_relay": "unobserved",
            "external_proxy_and_provider": "unobserved",
            "offline_proof": false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage_with(states: [coverage::HookQualification; 3]) -> coverage::Coverage {
        coverage::Coverage::new(
            HOOKS,
            HOOKS
                .into_iter()
                .zip(states)
                .map(|(name, state)| coverage::HookCoverage {
                    hook: name.into(),
                    state,
                    generic_probe: None,
                    generic_probe_status: None,
                })
                .collect(),
            coverage::Integrity::default(),
            "test",
        )
    }

    fn usage(dispatcher: &str) -> events::Usage {
        serde_json::from_value(json!({
            "subsystem":"network", "dispatcher":dispatcher,
            "actor":{"pid":10,"tid":11,"start_ticks":12},
            "source_context":{"kind":"admitted-agent-tree"},
            "entry_kernel_ns":12,"exit_kernel_ns":18,"observed_result":0,
            "result_semantics":"generic-security-dispatcher",
            "interfaces":[], "object":{"kind":"socket","family":2,"protocol":6,
            "port":null,"local_port":null,"inode":null,"peer_inode":null}
        }))
        .unwrap()
    }

    #[test]
    fn receipt_counts_attached_hooks_without_claiming_full_coverage() {
        let mut observation = NetworkObservation::default();
        observation.observe(&usage("socket_connect"));
        observation.observe(&usage("socket_connect"));
        let receipt =
            observation.receipt(&coverage_with([coverage::HookQualification::Attached; 3]));
        assert_eq!(receipt["hooks"][1]["observed_events"], 2);
        assert_eq!(receipt["hooks"][0]["observed_events"], 0);
        assert_eq!(receipt["offline_proof"], false);
        assert_eq!(receipt["external_proxy_and_provider"], "unobserved");
    }

    #[test]
    fn unavailable_hooks_never_report_zero_and_saturation_is_visible() {
        let mut observation = NetworkObservation {
            counts: [0, u64::MAX, 0],
            saturated: false,
        };
        observation.observe(&usage("socket_connect"));
        let receipt = observation.receipt(&coverage_with([
            coverage::HookQualification::Unsupported,
            coverage::HookQualification::Attached,
            coverage::HookQualification::AttachFailed,
        ]));
        assert!(receipt["hooks"][0]["observed_events"].is_null());
        assert!(receipt["hooks"][2]["observed_events"].is_null());
        assert_eq!(receipt["counter_saturated"], true);
        assert_eq!(receipt["integrity"]["ring_buffer_drops"], Value::Null);
    }
}
