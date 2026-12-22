//! Typed operation records and normalization to the reference agent's clock.
use super::inventory::{Inventory, Subsystem};
use crate::measurements::turns::{Boundaries, KernelMonotonicClock};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskLifetime {
    pub pid: u32,
    pub tid: u32,
    pub start_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_boottime_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_boottime_ns: Option<u64>,
}

/// A checked interval at a generic security entry point. Dispatcher results
/// can reflect any LSM; memory accounting returns are labelled separately.
/// Neither establishes a Landlock allow decision or syscall completion.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Usage {
    pub subsystem: Subsystem,
    pub dispatcher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generic_probe: Option<String>,
    pub actor: TaskLifetime,
    pub source_context: SourceContext,
    pub entry_kernel_ns: u64,
    pub exit_kernel_ns: u64,
    pub observed_result: i32,
    pub result_semantics: ResultSemantics,
    /// Multi-interface operations (e.g. rename or UDP autobind) retain all
    /// relevant elements; they are not reduced to one arbitrary right.
    pub interfaces: Vec<String>,
    pub object: Object,
}

/// A delayed SIGIO record identifies the admitted task that set the file
/// owner. That task may differ from both the owner and the delivery task.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum SourceContext {
    AdmittedAgentTree,
    #[serde(alias = "registered-file-owner")]
    FileOwnerSetter {
        #[serde(alias = "owner")]
        setter: TaskLifetime,
        registered_kernel_ns: u64,
    },
}

impl Usage {
    pub fn validate(&self, inventory: &Inventory) -> Result<(), String> {
        let hook = if self.dispatcher == "vm_enough_memory" {
            "vm_enough_memory"
        } else {
            self.dispatcher.as_str()
        };
        let object_matches = matches!(
            (self.subsystem, &self.object),
            (Subsystem::Filesystem, Object::Filesystem { .. })
                | (Subsystem::Network, Object::Socket { .. })
                | (
                    Subsystem::Ipc,
                    Object::Socket { .. } | Object::Task { .. } | Object::UnknownTask
                )
                | (Subsystem::Capabilities, Object::Capability { .. })
                | (Subsystem::Namespaces, Object::Namespace { .. })
        );
        let valid_actor = |actor: &TaskLifetime| {
            actor.pid > 0
                && actor.tid > 0
                && actor.start_ticks > 0
                && actor.start_boottime_ns != Some(0)
                && actor.process_start_boottime_ns != Some(0)
        };
        let mut ids = std::collections::BTreeSet::new();
        if !valid_actor(&self.actor)
            || self.entry_kernel_ns == 0
            || self.exit_kernel_ns <= self.entry_kernel_ns
            || !object_matches
            || self.interfaces.is_empty()
            || self.generic_probe.as_deref().is_some_and(|probe| {
                !matches!(
                    (self.dispatcher.as_str(), probe),
                    ("capable", "security_capable")
                        | ("capset", "security_capset")
                        | ("mmap_addr", "security_mmap_addr")
                        | ("vm_enough_memory", "security_vm_enough_memory_mm")
                )
            })
            || self.interfaces.iter().any(|id| {
                !ids.insert(id)
                    || !inventory.interfaces.iter().any(|entry| {
                        &entry.id == id
                            && (entry.subsystem == self.subsystem
                                || (self.subsystem == Subsystem::Ipc
                                    && self.dispatcher == "unix_find"
                                    && entry.id == "landlock_access_fs_resolve_unix"
                                    && entry.subsystem == Subsystem::Filesystem))
                            && entry.hooks.iter().any(|candidate| candidate == hook)
                    })
            })
            || (self.dispatcher == "vm_enough_memory")
                != matches!(
                    self.result_semantics,
                    ResultSemantics::MemoryAllocationAccounting
                )
        {
            return Err("unclassified Landlock candidate, invalid object/interval or inconsistent result semantics".into());
        }
        match &self.source_context {
            SourceContext::AdmittedAgentTree if self.dispatcher == "file_send_sigiotask" => {
                return Err("SIGIO delivery requires a proven file-owner setter".into());
            }
            SourceContext::FileOwnerSetter {
                setter,
                registered_kernel_ns,
            } if self.dispatcher != "file_send_sigiotask"
                || !valid_actor(setter)
                || setter != &self.actor
                || *registered_kernel_ns == 0
                || *registered_kernel_ns > self.entry_kernel_ns =>
            {
                return Err("invalid asynchronous file-owner setter provenance".into());
            }
            _ => {}
        }
        Ok(())
    }

    pub fn turn_event(
        &self,
        id: u64,
        inventory: &Inventory,
        clock: &ReferenceClock,
        boundaries: &Boundaries,
    ) -> Result<Option<crate::measurements::turns::Event>, String> {
        self.validate(inventory)?;
        if id == 0 {
            return Err("Landlock event sequence must be nonzero".into());
        }
        let Some(turn) = self.turn(clock, boundaries) else {
            return Ok(None);
        };
        Ok(Some(crate::measurements::turns::Event {
            id,
            turn,
            start_ns: clock
                .normalize(self.entry_kernel_ns)
                .ok_or("Landlock entry clock overflow")?,
            end_ns: clock
                .normalize(self.exit_kernel_ns)
                .ok_or("Landlock exit clock overflow")?,
            name: self.dispatcher.clone(),
            fields: self.event_fields()?,
        }))
    }

    /// Preserve a captured event that cannot truthfully belong to one
    /// completed turn. The event remains available to reports; callers must
    /// never turn this into a per-turn count or split it proportionally.
    pub fn retained_turn_event(
        &self,
        id: u64,
        inventory: &Inventory,
        clock: &ReferenceClock,
        boundaries: &Boundaries,
    ) -> Result<Option<crate::measurements::turns::UnattributedEvent>, String> {
        self.validate(inventory)?;
        if id == 0 {
            return Err("Landlock event sequence must be nonzero".into());
        }
        if self.turn(clock, boundaries).is_some() {
            return Ok(None);
        }
        let start_ns = clock
            .normalize(self.entry_kernel_ns)
            .ok_or("Landlock entry clock overflow")?;
        let end_ns = clock
            .normalize(self.exit_kernel_ns)
            .ok_or("Landlock exit clock overflow")?;
        let adjacent_turns = boundaries
            .attribution_turns()
            .iter()
            .filter(|turn| start_ns < turn.end_ns && end_ns > turn.start_ns)
            .map(|turn| turn.index)
            .collect::<Vec<_>>();
        let reason = if !adjacent_turns.is_empty() {
            crate::measurements::turns::UnattributedReason::CrossesTurnBoundary
        } else {
            crate::measurements::turns::UnattributedReason::OutsideCompletedTurn
        };
        Ok(Some(crate::measurements::turns::UnattributedEvent {
            id,
            start_ns,
            end_ns,
            name: self.dispatcher.clone(),
            fields: self.event_fields()?,
            reason,
            adjacent_turns,
        }))
    }

    pub fn event_fields(
        &self,
    ) -> Result<std::collections::BTreeMap<String, serde_json::Value>, String> {
        let mut fields = std::collections::BTreeMap::from([
            (
                "subsystem".into(),
                serde_json::to_value(self.subsystem).map_err(|error| error.to_string())?,
            ),
            ("interfaces".into(), serde_json::json!(self.interfaces)),
            (
                "object".into(),
                serde_json::to_value(&self.object).map_err(|error| error.to_string())?,
            ),
            (
                "actor".into(),
                serde_json::to_value(&self.actor).map_err(|error| error.to_string())?,
            ),
            (
                "source_context".into(),
                serde_json::to_value(&self.source_context).map_err(|error| error.to_string())?,
            ),
            (
                "observed_result".into(),
                serde_json::json!(self.observed_result),
            ),
            (
                "result_semantics".into(),
                serde_json::to_value(self.result_semantics).map_err(|error| error.to_string())?,
            ),
            (
                "classification".into(),
                serde_json::json!("potential-landlock-interface-check; no policy verdict"),
            ),
        ]);
        if let Some(probe) = &self.generic_probe {
            fields.insert("generic_probe".into(), serde_json::json!(probe));
        }
        Ok(fields)
    }
}

/// `security_vm_enough_memory_mm` also performs allocation accounting after
/// invoking LSMs. Its return is not an LSM-dispatcher result.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum ResultSemantics {
    GenericSecurityDispatcher,
    MemoryAllocationAccounting,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Object {
    Filesystem {
        device: u64,
        inode: u64,
        parent_inode: Option<u64>,
        other_device: Option<u64>,
        other_inode: Option<u64>,
    },
    Socket {
        family: u32,
        protocol: u32,
        port: Option<u16>,
        local_port: Option<u16>,
        inode: Option<u64>,
        peer_inode: Option<u64>,
    },
    Task {
        pid: u32,
        start_ticks: u64,
        signal: Option<i32>,
    },
    UnknownTask,
    Namespace {
        namespace_type: u64,
        namespace_id: u64,
    },
    Capability {
        number: u32,
        user_namespace_id: Option<u64>,
    },
}

pub(super) type ReferenceClock = KernelMonotonicClock;

impl Usage {
    fn turn(&self, clock: &ReferenceClock, boundaries: &Boundaries) -> Option<u64> {
        if self.actor.pid == 0
            || self.actor.tid == 0
            || self.actor.start_ticks == 0
            || self.exit_kernel_ns <= self.entry_kernel_ns
        {
            return None;
        }
        clock.interval_turn(boundaries, self.entry_kernel_ns, self.exit_kernel_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BOOT: &str = "12345678-1234-1234-1234-123456789abc";
    fn event(start: u64, end: u64) -> Usage {
        Usage {
            subsystem: Subsystem::Network,
            dispatcher: "socket_sendmsg".into(),
            generic_probe: None,
            actor: TaskLifetime {
                pid: 42,
                tid: 43,
                start_ticks: 9,
                start_boottime_ns: None,
                process_start_boottime_ns: None,
            },
            source_context: SourceContext::AdmittedAgentTree,
            entry_kernel_ns: start,
            exit_kernel_ns: end,
            observed_result: 0,
            result_semantics: ResultSemantics::GenericSecurityDispatcher,
            interfaces: vec![
                "landlock_access_net_connect_send_udp".into(),
                "landlock_access_net_bind_udp".into(),
            ],
            object: Object::Socket {
                family: 2,
                protocol: 17,
                port: Some(53),
                local_port: Some(0),
                inode: Some(12),
                peer_inode: None,
            },
        }
    }
    fn boundaries(clock: &ReferenceClock) -> Boundaries {
        serde_json::from_value(serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,"completed":true,"turn_end_events":2,"total_turns":2,"turns":[{"index":1,"start_ns":1000000010u64,"end_ns":1000000020u64},{"index":2,"start_ns":1000000020u64,"end_ns":1000000040u64}]})).unwrap()
    }

    #[test]
    fn descendants_use_root_time_not_their_independent_namespace() {
        let root = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let boundaries = boundaries(&root);
        assert_eq!(event(11, 19).turn(&root, &boundaries), Some(1));
        assert_eq!(
            event(11, 19).turn(&ReferenceClock::new(BOOT, 20, 0).unwrap(), &boundaries),
            None
        );
        assert_eq!(event(19, 21).turn(&root, &boundaries), None);
        assert_eq!(event(20, 30).turn(&root, &boundaries), Some(2));
    }

    #[test]
    fn bad_clock_ranges_lifetimes_and_wrapping_offsets_are_unattributed() {
        let root = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let boundaries = boundaries(&root);
        assert_eq!(event(11, 11).turn(&root, &boundaries), None);
        let mut invalid = event(11, 12);
        invalid.actor.start_ticks = 0;
        assert_eq!(invalid.turn(&root, &boundaries), None);
        assert!(ReferenceClock::new(BOOT, 0, 1_000_000_000).is_err());
        assert_eq!(ReferenceClock::new(BOOT, -1, 0).unwrap().normalize(1), None);
        assert_eq!(root.normalize(u64::MAX), None);
    }

    #[test]
    fn typed_events_validate_inventory_hooks_objects_and_turn_details() {
        let inventory = Inventory::bundled().unwrap();
        let clock = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let boundaries = boundaries(&clock);
        let mut usage = event(11, 19);
        let detail = usage
            .turn_event(1, &inventory, &clock, &boundaries)
            .unwrap()
            .unwrap();
        assert_eq!(detail.turn, 1);
        assert_eq!(detail.fields["interfaces"].as_array().unwrap().len(), 2);
        assert!(
            event(19, 21)
                .turn_event(2, &inventory, &clock, &boundaries)
                .unwrap()
                .is_none()
        );
        usage.interfaces.push("unreviewed-interface".into());
        assert!(usage.validate(&inventory).is_err());
        usage.interfaces.pop();
        usage.dispatcher = "file_open".into();
        assert!(usage.validate(&inventory).is_err());
        usage.dispatcher = "socket_sendmsg".into();
        usage.result_semantics = ResultSemantics::MemoryAllocationAccounting;
        assert!(usage.validate(&inventory).is_err());
        usage.result_semantics = ResultSemantics::GenericSecurityDispatcher;
        usage.source_context = SourceContext::FileOwnerSetter {
            setter: usage.actor.clone(),
            registered_kernel_ns: 10,
        };
        assert!(usage.validate(&inventory).is_err());
    }

    #[test]
    fn process_generation_survives_turn_evidence_and_legacy_remains_unknown() {
        let inventory = Inventory::bundled().unwrap();
        let clock = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let bounds = boundaries(&clock);
        let mut usage = event(11, 19);
        let legacy = serde_json::to_value(&usage).unwrap();
        assert!(legacy["actor"].get("process_start_boottime_ns").is_none());
        let restored: Usage = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored.actor.process_start_boottime_ns, None);

        usage.actor.start_boottime_ns = Some(123);
        usage.actor.process_start_boottime_ns = Some(100);
        let assigned = usage
            .turn_event(1, &inventory, &clock, &bounds)
            .unwrap()
            .unwrap();
        assert_eq!(assigned.fields["actor"]["process_start_boottime_ns"], 100);
        usage.entry_kernel_ns = 19;
        usage.exit_kernel_ns = 21;
        let retained = usage
            .retained_turn_event(2, &inventory, &clock, &bounds)
            .unwrap()
            .unwrap();
        assert_eq!(retained.fields["actor"]["process_start_boottime_ns"], 100);
        let mut reused = usage.actor.clone();
        reused.process_start_boottime_ns = Some(101);
        assert_ne!(usage.actor, reused);
        usage.actor.process_start_boottime_ns = Some(0);
        assert!(usage.validate(&inventory).is_err());
    }

    #[test]
    fn memory_accounting_uses_the_canonical_vm_enough_memory_hook_name() {
        let inventory = Inventory::bundled().unwrap();
        let mut usage = event(11, 19);
        usage.subsystem = Subsystem::Capabilities;
        usage.dispatcher = "vm_enough_memory".into();
        usage.interfaces = vec!["cap_sys_admin".into()];
        usage.object = Object::Capability {
            number: 21,
            user_namespace_id: None,
        };
        usage.result_semantics = ResultSemantics::MemoryAllocationAccounting;
        assert!(usage.validate(&inventory).is_ok());
        usage.result_semantics = ResultSemantics::GenericSecurityDispatcher;
        assert!(usage.validate(&inventory).is_err());
    }

    #[test]
    fn crossing_operation_is_retained_instead_of_being_silently_dropped() {
        let inventory = Inventory::bundled().unwrap();
        let clock = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let boundaries = boundaries(&clock);
        let retained = event(19, 21)
            .retained_turn_event(9, &inventory, &clock, &boundaries)
            .unwrap()
            .expect("crossing operation must remain in retained evidence");
        assert_eq!(retained.id, 9);
        assert_eq!(retained.adjacent_turns, vec![1, 2]);
        assert!(matches!(
            retained.reason,
            crate::measurements::turns::UnattributedReason::CrossesTurnBoundary
        ));
        assert!(
            event(11, 19)
                .retained_turn_event(10, &inventory, &clock, &boundaries)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn logical_boundaries_retain_startup_teardown_gaps_and_crossings() {
        let inventory = Inventory::bundled().unwrap();
        let clock = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let boundaries: Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":1000000010u64,"end_ns":1000000020u64},
                     {"index":2,"start_ns":1000000030u64,"end_ns":1000000040u64}]
        }))
        .unwrap();
        for (start, end) in [(1, 5), (21, 29), (41, 45), (19, 31)] {
            assert!(
                event(start, end)
                    .turn_event(1, &inventory, &clock, &boundaries)
                    .unwrap()
                    .is_none()
            );
            assert!(
                event(start, end)
                    .retained_turn_event(1, &inventory, &clock, &boundaries)
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(
            event(11, 19)
                .turn_event(1, &inventory, &clock, &boundaries)
                .unwrap()
                .unwrap()
                .turn,
            1
        );
        assert_eq!(
            event(31, 39)
                .turn_event(2, &inventory, &clock, &boundaries)
                .unwrap()
                .unwrap()
                .turn,
            2
        );
    }

    #[test]
    fn crossing_outer_envelope_uses_phase_enriched_adjacent_turns() {
        let inventory = Inventory::bundled().unwrap();
        let clock = ReferenceClock::new(BOOT, 1, 0).unwrap();
        let mut boundaries = boundaries(&clock);
        boundaries.edge_attribution_envelope = Some(
            serde_json::from_value(serde_json::json!({
                "source":"pi-extension-active-phase-v1",
                "start_ns":1000000005u64,
                "end_ns":1000000045u64
            }))
            .unwrap(),
        );
        let retained = event(4, 6)
            .retained_turn_event(1, &inventory, &clock, &boundaries)
            .unwrap()
            .unwrap();
        assert_eq!(retained.adjacent_turns, vec![1]);
        assert!(matches!(
            retained.reason,
            crate::measurements::turns::UnattributedReason::CrossesTurnBoundary
        ));
    }

    #[test]
    fn asynchronous_delivery_requires_admitted_setter_lifetime_and_registration_before_event() {
        let inventory = Inventory::bundled().unwrap();
        let mut event = event(11, 19);
        event.subsystem = Subsystem::Ipc;
        event.dispatcher = "file_send_sigiotask".into();
        event.interfaces = vec!["landlock_scope_signal".into()];
        event.object = Object::Task {
            pid: 99,
            start_ticks: 8,
            signal: Some(29),
        };
        assert!(event.validate(&inventory).is_err());
        event.source_context = SourceContext::FileOwnerSetter {
            setter: event.actor.clone(),
            registered_kernel_ns: 10,
        };
        assert!(event.validate(&inventory).is_ok());
        let serialized = serde_json::to_value(&event).unwrap();
        assert_eq!(serialized["source_context"]["kind"], "file-owner-setter");
        assert_eq!(
            serialized["source_context"]["setter"]["pid"],
            event.actor.pid
        );
        assert!(serialized["source_context"].get("owner").is_none());
        let mut legacy = serialized.clone();
        legacy["source_context"]["kind"] = serde_json::json!("registered-file-owner");
        let setter = legacy["source_context"]
            .as_object_mut()
            .unwrap()
            .remove("setter")
            .unwrap();
        legacy["source_context"]["owner"] = setter;
        let decoded: Usage = serde_json::from_value(legacy).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), serialized);
        event.source_context = SourceContext::FileOwnerSetter {
            setter: event.actor.clone(),
            registered_kernel_ns: 12,
        };
        assert!(event.validate(&inventory).is_err());
    }

    #[test]
    fn object_types_multiple_interfaces_and_generic_result_survive_serialization() {
        let mut event = event(10, 12);
        event.observed_result = -13;
        let decoded: Usage = serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
        assert_eq!(decoded.interfaces.len(), 2);
        assert_eq!(decoded.observed_result, -13);
        assert!(
            serde_json::to_value(decoded)
                .unwrap()
                .get("landlock_denied")
                .is_none()
        );
    }
}
