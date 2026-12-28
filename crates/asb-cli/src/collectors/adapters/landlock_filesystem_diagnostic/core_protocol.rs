//! Fixed-width, path-free transport for the future project-local CO-RE helper.
//!
//! The diagnostic collector deliberately does not consume this protocol yet.
//! Keeping the decoder here establishes the bounded contract that the helper
//! must satisfy before it can replace the non-authoritative bpftrace stream.
#![allow(dead_code)] // Staged until the completed CO-RE adapter owns the helper.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;

use super::classification::{Address, Classification, NetworkOperation, Operation};
use super::events::{Object, ResultSemantics, SourceContext, TaskLifetime, Usage};
use super::inventory::{Inventory, Subsystem};

const MAGIC: u32 = 0x4153_4c4c; // "ASLL"
const VERSION: u16 = 1;
const GENERATION_VERSION: u16 = 2;
const PROCESS_GENERATION_VERSION: u16 = 3;
const DRAIN_OUTCOME_VERSION: u16 = 4;
const TARGET_RECEIPT_VERSION: u16 = 5;
const LIFECYCLE_VERSION: u16 = 6;
const REPLAY_MARKER_VERSION: u16 = 7;
const REPLAY_LAUNCH_VERSION: u16 = 8;
const REPLAY_CHILD_VERSION: u16 = 9;
const REPLAY_NONCE_VERSION: u16 = 10;
const LIFECYCLE_BYTES: usize = 80;
const HEADER_BYTES: usize = 32;
// Keep decoded event storage bounded independently of the 64 MiB wire limit.
// This accommodates paged evidence beyond the former 65,536-event limit.
const MAX_EVENTS: usize = 100_000;
const MAX_LIFECYCLE_IDENTITIES: usize = 100_000;
pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
const EVENT_BYTES: usize = 80;
const GENERATION_EVENT_BYTES: usize = 88;
const PROCESS_GENERATION_EVENT_BYTES: usize = 96;
const FINAL_BYTES: usize = 48;
const HOOK_RECEIPT_BYTES: usize = 8;
const EXPECTED_HOOK_RECEIPTS: usize = 33;
pub(super) const SUPERVISOR_READINESS_BYTES: usize =
    HEADER_BYTES + 24 + EXPECTED_HOOK_RECEIPTS * (HEADER_BYTES + HOOK_RECEIPT_BYTES);
const OPERATION_NONE: u16 = 0;
const OPERATION_CAPABILITY: u16 = 1;
const OPERATION_NAMESPACE: u16 = 2;
const OPERATION_OPEN: u16 = 3;
const OPERATION_IOCTL: u16 = 4;
const OPERATION_TRUNCATE: u16 = 5;
const OPERATION_NETWORK_BIND: u16 = 6;
const OPERATION_NETWORK_CONNECT: u16 = 7;
const OPERATION_NETWORK_SEND: u16 = 8;
const OPERATION_MAKE: u16 = 9;
const OPERATION_REMOVE: u16 = 10;
const OPERATION_REFER: u16 = 11;
const OPERATION_TOPOLOGY: u16 = 12;
const OPERATION_RESOLVE_UNIX: u16 = 13;
const OPERATION_CAPSET: u16 = 14;
const OPERATION_MMAP_ADDRESS: u16 = 15;
const OPERATION_MEMORY_RESERVE: u16 = 16;
const OPERATION_PTRACE_ACCESS: u16 = 17;
const OPERATION_PTRACE_TRACEME: u16 = 18;
const OPERATION_SIGNAL: u16 = 19;
const OPERATION_ABSTRACT_UNIX_STREAM: u16 = 20;
const OPERATION_ABSTRACT_UNIX_DGRAM: u16 = 21;
const OPERATION_ASYNC_SIGNAL: u16 = 22;
const OPERATION_NAMESPACE_COPY: u16 = 23;
const COPY_NAMESPACE_FLAGS: u64 = 0x6e02_0080;
const NETWORK_ADDRESS_PRESENT: u64 = 1;
const MSG_FASTOPEN: u64 = 0x2000_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FrameKind {
    Ready,
    Event,
    Final,
    HookReceipt,
    Lifecycle,
    ReplayMarker,
    ReplayLaunch,
    ReplayChild,
    ReplayNonce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LifecycleKind {
    Fork,
    Exit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct LifecycleEvent {
    pub sequence: u64,
    pub kind: LifecycleKind,
    pub parent_tgid: u32,
    pub parent_tid: u32,
    pub child_tgid: u32,
    pub child_tid: u32,
    pub parent_start_ticks: u64,
    pub child_start_ticks: u64,
    pub parent_generation: u64,
    pub child_generation: u64,
    pub parent_process_generation: u64,
    pub child_process_generation: u64,
    pub timestamp_ns: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct LifecycleCounts {
    pub forks: usize,
    pub exits: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LifecycleIdentity {
    tgid: u32,
    ticks: u64,
    generation: u64,
    process_generation: u64,
}

#[derive(Default)]
struct LifecycleReconciler {
    tasks: BTreeMap<u32, (LifecycleIdentity, bool, u64)>,
}

fn validate_lifecycle_ticks(event: &LifecycleEvent, target: TargetReceipt) -> Result<(), String> {
    let ticks_match = |generation: u64, ticks: u64| {
        u128::from(generation) * u128::from(target.ticks_per_second) / 1_000_000_000
            == u128::from(ticks)
    };
    if !ticks_match(event.child_generation, event.child_start_ticks)
        || (event.kind == LifecycleKind::Fork
            && !ticks_match(event.parent_generation, event.parent_start_ticks))
    {
        return Err("Landlock lifecycle generation and start ticks conflict".into());
    }
    Ok(())
}

impl LifecycleReconciler {
    fn observe(
        &mut self,
        event: &LifecycleEvent,
        target: Option<TargetReceipt>,
    ) -> Result<(), String> {
        let target = target.ok_or("lifecycle record lacks a target receipt")?;
        validate_lifecycle_ticks(event, target)?;
        let child = LifecycleIdentity {
            tgid: event.child_tgid,
            ticks: event.child_start_ticks,
            generation: event.child_generation,
            process_generation: event.child_process_generation,
        };
        match event.kind {
            LifecycleKind::Fork => {
                let parent = LifecycleIdentity {
                    tgid: event.parent_tgid,
                    ticks: event.parent_start_ticks,
                    generation: event.parent_generation,
                    process_generation: event.parent_process_generation,
                };
                if let Some((known, alive, started)) = self.tasks.get(&event.parent_tid) {
                    if *known != parent || !alive || event.timestamp_ns < *started {
                        return Err(
                            "Landlock fork parent lifecycle identity or ordering conflicts".into(),
                        );
                    }
                } else if event.parent_tid == target.pid {
                    if parent.tgid != target.pid || parent.ticks != target.start_ticks {
                        return Err("Landlock fork root identity conflicts with target".into());
                    }
                } else if !target.attach {
                    return Err(
                        "Landlock fork has an unknown parent outside live attachment".into(),
                    );
                }
                if (event.parent_tid == event.parent_tgid
                    && parent.generation != parent.process_generation)
                    || (event.child_tid == event.child_tgid
                        && child.generation != child.process_generation)
                    || (event.child_tgid == event.parent_tgid
                        && child.process_generation != parent.process_generation)
                {
                    return Err("Landlock fork process generation conflicts".into());
                }
                if let Some((known, alive, last_transition)) = self.tasks.get(&event.child_tid) {
                    // A live-attach snapshot can admit a child before its fork
                    // record reaches this reader. Keep its already-observed state.
                    if target.attach && *known == child {
                        return Ok(());
                    }
                    if *alive
                        || known.generation == child.generation
                        || event.timestamp_ns < *last_transition
                    {
                        return Err("Landlock duplicate or overlapping fork identity".into());
                    }
                }
                let new_identities = usize::from(!self.tasks.contains_key(&event.parent_tid))
                    + usize::from(!self.tasks.contains_key(&event.child_tid));
                if self.tasks.len().saturating_add(new_identities) > MAX_LIFECYCLE_IDENTITIES {
                    return Err("Landlock lifecycle identity limit exceeded".into());
                }
                self.tasks
                    .entry(event.parent_tid)
                    .or_insert((parent, true, 0));
                self.tasks
                    .insert(event.child_tid, (child, true, event.timestamp_ns));
            }
            LifecycleKind::Exit => {
                if event.child_tid == event.child_tgid
                    && child.generation != child.process_generation
                {
                    return Err("Landlock exit process generation conflicts".into());
                }
                if let Some((known, alive, started)) = self.tasks.get_mut(&event.child_tid) {
                    if *known != child || !*alive || event.timestamp_ns < *started {
                        return Err("Landlock exit lifecycle identity or ordering conflicts".into());
                    }
                    *alive = false;
                    *started = event.timestamp_ns;
                } else {
                    if event.child_tid == target.pid {
                        if child.tgid != target.pid || child.ticks != target.start_ticks {
                            return Err("Landlock exit root identity conflicts with target".into());
                        }
                    } else if !target.attach {
                        return Err(
                            "Landlock exit has an unknown origin outside live attachment".into(),
                        );
                    }
                    if self.tasks.len() >= MAX_LIFECYCLE_IDENTITIES {
                        return Err("Landlock lifecycle identity limit exceeded".into());
                    }
                    self.tasks
                        .insert(event.child_tid, (child, false, event.timestamp_ns));
                }
            }
        }
        Ok(())
    }
}

fn lifecycle_event(body: &[u8], sequence: u64, observed_ns: u64) -> Result<LifecycleEvent, String> {
    if body.len() != LIFECYCLE_BYTES || u32_at(body, 20)? != 0 {
        return Err("invalid Landlock lifecycle frame length or reserved bits".into());
    }
    let kind = match u32_at(body, 0)? {
        1 => LifecycleKind::Fork,
        2 => LifecycleKind::Exit,
        _ => return Err("invalid Landlock lifecycle event kind".into()),
    };
    let event = LifecycleEvent {
        sequence,
        kind,
        parent_tgid: u32_at(body, 4)?,
        parent_tid: u32_at(body, 8)?,
        child_tgid: u32_at(body, 12)?,
        child_tid: u32_at(body, 16)?,
        parent_start_ticks: u64_at(body, 24)?,
        child_start_ticks: u64_at(body, 32)?,
        parent_generation: u64_at(body, 40)?,
        child_generation: u64_at(body, 48)?,
        parent_process_generation: u64_at(body, 56)?,
        child_process_generation: u64_at(body, 64)?,
        timestamp_ns: u64_at(body, 72)?,
    };
    if event.child_tgid == 0
        || event.child_tid == 0
        || event.child_start_ticks == 0
        || event.child_generation == 0
        || event.child_process_generation == 0
        || event.timestamp_ns == 0
        || observed_ns < event.timestamp_ns
    {
        return Err("invalid Landlock lifecycle child identity or timestamp".into());
    }
    match kind {
        LifecycleKind::Fork
            if event.parent_tgid == 0
                || event.parent_tid == 0
                || event.parent_tid == event.child_tid
                || event.parent_start_ticks == 0
                || event.parent_generation == 0
                || event.parent_process_generation == 0 =>
        {
            return Err("invalid Landlock fork parent identity".into());
        }
        LifecycleKind::Exit
            if event.parent_tgid != 0
                || event.parent_tid != 0
                || event.parent_start_ticks != 0
                || event.parent_generation != 0
                || event.parent_process_generation != 0 =>
        {
            return Err("invalid Landlock exit parent fields".into());
        }
        _ => {}
    }
    Ok(event)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HookStatus {
    Attached,
    Unsupported,
    AttachFailed,
    VerifierRejected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HookReceipt {
    pub hook_id: u16,
    pub status: HookStatus,
    pub generic_dispatcher: u8,
}

impl HookReceipt {
    pub(super) fn generic_status(&self) -> Option<&'static str> {
        match self.generic_dispatcher {
            1 => Some("attached"),
            2 => Some("disabled-after-load-failure"),
            3 => Some("attach-failed"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Event {
    pub stream: u32,
    pub sequence: u64,
    pub monotonic_ns: u64,
    pub hook_id: u16,
    pub outcome: i16,
    pub pid: u32,
    pub tid: u32,
    pub start_ticks: u64,
    pub start_boottime_ns: Option<u64>,
    pub process_start_boottime_ns: Option<u64>,
    pub entry_ns: u64,
    pub exit_ns: u64,
    pub operation: u16,
    pub values: [u64; 4],
}

impl Event {
    pub(super) fn attribution_task(&self) -> Option<crate::measurements::turn_attribution::Task> {
        // The asynchronous file-owner record identifies a setter, not the
        // task executing this hook. Do not assign it an executor identity.
        if self.operation == OPERATION_ASYNC_SIGNAL || self.hook_id == 22 {
            return None;
        }
        crate::measurements::turn_attribution::Task::from_parts(
            self.pid,
            self.tid,
            self.process_start_boottime_ns?,
            self.start_boottime_ns?,
        )
    }

    /// Path-free decoded hook evidence, including observations that have no
    /// corresponding Landlock interface candidate.
    pub(super) fn captured_detail(&self, inventory: &Inventory) -> Result<Value, String> {
        let operation = self.operation();
        let (classification, reason, interfaces) = match &operation {
            Some(operation) => match operation.classify(inventory) {
                Classification::Candidate(interfaces) => ("candidate", None, interfaces),
                Classification::Exempt(reason) => ("exempt", Some(reason), Vec::new()),
                Classification::Unavailable(reason) => ("unavailable", Some(reason), Vec::new()),
                Classification::Unqualified(reason) => ("unavailable", Some(reason), Vec::new()),
            },
            None => (
                "unavailable",
                Some("typed operation is unavailable"),
                Vec::new(),
            ),
        };
        let mut actor =
            serde_json::json!({"pid":self.pid,"tid":self.tid,"start_ticks":self.start_ticks});
        if let Some(generation) = self.start_boottime_ns {
            actor["start_boottime_ns"] = serde_json::json!(generation);
        }
        if let Some(generation) = self.process_start_boottime_ns {
            actor["process_start_boottime_ns"] = serde_json::json!(generation);
        }
        Ok(serde_json::json!({
            "id":self.sequence,"hook_id":self.hook_id,"dispatcher":dispatcher(self.hook_id)?,
            "actor":actor,
            "entry_kernel_ns":self.entry_ns,"exit_kernel_ns":self.exit_ns,
            "observed_dispatcher_result":self.outcome,"wire_operation":self.operation,
            "classification":classification,
            "classification_reason":reason,"candidate_interfaces":interfaces,
            "operation_attributes":if self.hook_id == 38 && self.operation == OPERATION_NAMESPACE_COPY {
                Some(serde_json::json!({"kind":"namespace-copy-request", "namespace_flags":self.values[0],
                    "source":"copy_namespaces", "limitations":"Not a Landlock verdict; excludes separate user-namespace creation and unshare/setns paths."}))
            } else { operation.as_ref().map(Operation::safe_attributes) },
            "source_context":if self.operation == OPERATION_ASYNC_SIGNAL
                && self.hook_id == 22 && self.pid != 0 && self.tid != 0 && self.start_ticks != 0
                && self.values[1] != 0 && self.values[1] <= self.entry_ns {
                serde_json::json!({"kind":"file-owner-setter", "registered_kernel_ns":self.values[1], "actor_is_setter":true, "owner_identity":"unknown", "delivery_identity":"unknown"})
            } else if self.operation == OPERATION_ASYNC_SIGNAL || self.hook_id == 22
                || self.pid == 0 || self.tid == 0 || self.start_ticks == 0 {
                serde_json::json!({"kind":"unavailable"})
            } else { serde_json::json!({"kind":"admitted-agent-tree"}) },
            "result_semantics":if self.hook_id == 38 {"namespace-copy-function-return"} else if matches!(self.hook_id, 31 | 37) {"memory-allocation-accounting"} else {"generic-security-dispatcher"},
            "causal_ownership":"unknown"
        }))
    }

    /// Converts only the fully captured, path-free operation families. A
    /// missing or malformed typed payload stays unavailable rather than being
    /// guessed from a shared implementation hook.
    pub(super) fn operation(&self) -> Option<Operation> {
        match self.operation {
            OPERATION_CAPABILITY => u32::try_from(self.values[0])
                .ok()
                .map(Operation::Capability),
            OPERATION_NAMESPACE => Some(Operation::Namespace(self.values[0])),
            OPERATION_OPEN => Some(Operation::Open {
                file_mode: u32::try_from(self.values[1]).ok()?,
                file_flags: u32::try_from(self.values[2]).ok()?,
                inode_mode: u32::try_from(self.values[3]).ok()?,
            }),
            OPERATION_IOCTL => Some(Operation::Ioctl {
                command: u32::try_from(self.values[0]).ok()?,
                inode_mode: u32::try_from(self.values[3]).ok()?,
            }),
            OPERATION_TRUNCATE => Some(Operation::Truncate),
            OPERATION_MAKE => Some(Operation::Make {
                mode: u32::try_from(self.values[0]).ok()?,
                device: self.values[1],
            }),
            OPERATION_REMOVE => Some(Operation::Remove {
                directory: self.values[0] != 0,
            }),
            OPERATION_REFER => {
                let state = self.values[3];
                Some(Operation::Refer {
                    source_mode: self.values[0] as u32,
                    source_device: self.values[0] >> 32,
                    destination_mode: (state & 4 != 0).then_some(self.values[1] as u32),
                    destination_device: self.values[1] >> 32,
                    same_parent: state & 1 != 0,
                    rename: state & 2 != 0,
                    exchange: self.values[2] & 2 != 0,
                    whiteout: self.values[2] & 4 != 0,
                })
            }
            OPERATION_TOPOLOGY => match self.hook_id {
                5 => Some(Operation::Topology("move_mount")),
                14 => Some(Operation::Topology("sb_mount")),
                15 => Some(Operation::Topology("sb_pivotroot")),
                16 => Some(Operation::Topology("sb_remount")),
                17 => Some(Operation::Topology("sb_umount")),
                _ => None,
            },
            OPERATION_RESOLVE_UNIX => Some(Operation::ResolveUnix {
                coredump: self.values[0] & 1 != 0,
            }),
            OPERATION_CAPSET => Some(Operation::Capset {
                inheritable: self.values[0],
                old_inheritable: self.values[1],
                old_permitted: self.values[2],
            }),
            OPERATION_MMAP_ADDRESS if self.values[2] != 0 => Some(Operation::MmapAddress {
                address: self.values[0],
                dac_minimum: self.values[1],
            }),
            OPERATION_MEMORY_RESERVE => Some(Operation::MemoryReserve),
            OPERATION_PTRACE_ACCESS => Some(Operation::Ptrace { trace_me: false }),
            OPERATION_PTRACE_TRACEME => Some(Operation::Ptrace { trace_me: true }),
            OPERATION_SIGNAL => Some(Operation::Signal {
                same_thread_group: self.values[0] != 0,
                explicit_credentials: self.values[1] != 0,
            }),
            OPERATION_ABSTRACT_UNIX_STREAM | OPERATION_ABSTRACT_UNIX_DGRAM => {
                Some(Operation::AbstractUnix {
                    operation: if self.operation == OPERATION_ABSTRACT_UNIX_STREAM {
                        super::classification::UnixOperation::StreamConnect
                    } else {
                        super::classification::UnixOperation::DatagramSend
                    },
                    abstract_peer: self.values[0] != 0,
                    connected_datagram_peer: self.values[1] != 0,
                })
            }
            OPERATION_ASYNC_SIGNAL => Some(Operation::AsyncSignal {
                setter_same_thread_group: self.values[0] != 0,
            }),
            OPERATION_NETWORK_BIND | OPERATION_NETWORK_CONNECT | OPERATION_NETWORK_SEND => {
                let socket = self.values[0];
                let address = self.values[1];
                let address_present = self.values[3] & NETWORK_ADDRESS_PRESENT != 0;
                let address_family = address as u16;
                let address_v4 = (address >> 32) as u32;
                Some(Operation::Network {
                    operation: match self.operation {
                        OPERATION_NETWORK_BIND => NetworkOperation::Bind,
                        OPERATION_NETWORK_CONNECT => NetworkOperation::Connect,
                        OPERATION_NETWORK_SEND => NetworkOperation::Send,
                        _ => return None,
                    },
                    family: socket as u16 as u32,
                    protocol: ((socket >> 16) as u16) as u32,
                    socket_type: ((socket >> 32) as u16) as u32,
                    address: if !address_present {
                        Address::Absent
                    } else {
                        match address_family {
                            0 => Address::Disconnect,
                            2 => Address::Ipv4 {
                                unspecified: address_v4 == 0,
                                any: address_v4 == 0,
                            },
                            10 => Address::Ipv6,
                            _ => Address::Other,
                        }
                    },
                    local_port: self.values[2] as u16,
                    fast_open: self.values[3] & MSG_FASTOPEN != 0,
                })
            }
            OPERATION_NONE => None,
            _ => None,
        }
    }

    /// Normalizes a complete, loss-free CO-RE frame into the same typed
    /// evidence contract used by the legacy diagnostic collector. The helper
    /// retains only numeric objects, never filesystem names or user payloads.
    pub(super) fn usage(&self, inventory: &Inventory) -> Result<Option<Usage>, String> {
        self.usage_inner(inventory, false)
    }

    pub(super) fn historical_usage(&self, inventory: &Inventory) -> Result<Option<Usage>, String> {
        self.usage_inner(inventory, true)
    }

    fn usage_inner(
        &self,
        inventory: &Inventory,
        historical: bool,
    ) -> Result<Option<Usage>, String> {
        let Some(operation) = self.operation() else {
            return Ok(None);
        };
        let interfaces = match operation.classify(inventory) {
            Classification::Candidate(interfaces) => interfaces,
            Classification::Exempt(_) => return Ok(None),
            Classification::Unqualified(_)
                if historical
                    && self.operation == OPERATION_ASYNC_SIGNAL
                    && self.values[0] == 0 =>
            {
                vec!["landlock_scope_signal".into()]
            }
            Classification::Unqualified(_) => return Ok(None),
            Classification::Unavailable(reason) => {
                return Err(format!(
                    "Landlock CO-RE event cannot be classified: {reason}"
                ));
            }
        };
        let (subsystem, object) = match &operation {
            Operation::Network {
                family,
                protocol,
                local_port,
                ..
            } => (
                Subsystem::Network,
                Object::Socket {
                    family: *family,
                    protocol: *protocol,
                    port: None,
                    local_port: Some(*local_port),
                    inode: None,
                    peer_inode: None,
                },
            ),
            Operation::Namespace(namespace_type) => (
                Subsystem::Namespaces,
                Object::Namespace {
                    namespace_type: *namespace_type,
                    namespace_id: self.values[1],
                },
            ),
            Operation::Capability(number) => (
                Subsystem::Capabilities,
                Object::Capability {
                    number: *number,
                    user_namespace_id: None,
                },
            ),
            Operation::Capset { .. } | Operation::MmapAddress { .. } | Operation::MemoryReserve => {
                (
                    Subsystem::Capabilities,
                    Object::Capability {
                        number: match operation {
                            Operation::Capset { .. } => 8,
                            Operation::MmapAddress { .. } => 17,
                            Operation::MemoryReserve => 21,
                            _ => unreachable!(),
                        },
                        user_namespace_id: None,
                    },
                )
            }
            Operation::AsyncSignal { .. } => (Subsystem::Ipc, Object::UnknownTask),
            Operation::Ptrace { .. } | Operation::Signal { .. } => (
                Subsystem::Ipc,
                Object::Task {
                    pid: self.pid,
                    start_ticks: self.start_ticks,
                    signal: (self.operation == OPERATION_SIGNAL).then_some(self.values[2] as i32),
                },
            ),
            Operation::AbstractUnix { .. } | Operation::ResolveUnix { .. } => (
                Subsystem::Ipc,
                Object::Socket {
                    family: 1,
                    protocol: 0,
                    port: None,
                    local_port: None,
                    inode: None,
                    peer_inode: None,
                },
            ),
            _ => (
                Subsystem::Filesystem,
                Object::Filesystem {
                    device: match operation {
                        Operation::Make { device, .. } => device,
                        Operation::Refer { source_device, .. } => source_device,
                        _ => 0,
                    },
                    inode: 0,
                    parent_inode: None,
                    other_device: None,
                    other_inode: None,
                },
            ),
        };
        let source_context = if self.operation == OPERATION_ASYNC_SIGNAL {
            if self.values[1] == 0 {
                return Err(
                    "Landlock asynchronous signal has no setter registration timestamp".into(),
                );
            }
            SourceContext::FileOwnerSetter {
                setter: TaskLifetime {
                    pid: self.pid,
                    tid: self.tid,
                    start_ticks: self.start_ticks,
                    start_boottime_ns: self.start_boottime_ns,
                    process_start_boottime_ns: self.process_start_boottime_ns,
                },
                registered_kernel_ns: self.values[1],
            }
        } else {
            SourceContext::AdmittedAgentTree
        };
        Ok(Some(Usage {
            subsystem,
            dispatcher: dispatcher(self.hook_id)?.into(),
            generic_probe: match self.hook_id {
                34 => Some("security_capable"),
                35 => Some("security_capset"),
                36 => Some("security_mmap_addr"),
                37 => Some("security_vm_enough_memory_mm"),
                _ => None,
            }
            .map(str::to_owned),
            actor: TaskLifetime {
                pid: self.pid,
                tid: self.tid,
                start_ticks: self.start_ticks,
                start_boottime_ns: self.start_boottime_ns,
                process_start_boottime_ns: self.process_start_boottime_ns,
            },
            source_context,
            entry_kernel_ns: self.entry_ns,
            exit_kernel_ns: self.exit_ns,
            observed_result: self.outcome.into(),
            result_semantics: if matches!(self.hook_id, 31 | 37) {
                ResultSemantics::MemoryAllocationAccounting
            } else {
                ResultSemantics::GenericSecurityDispatcher
            },
            interfaces,
            object,
        }))
    }

    pub(super) fn classification_unqualified(&self, inventory: &Inventory) -> bool {
        self.candidate_classification_unavailable()
            || matches!(
                self.operation()
                    .map(|operation| operation.classify(inventory)),
                Some(Classification::Unqualified(_))
            )
    }

    pub(super) fn candidate_classification_unavailable(&self) -> bool {
        // The namespace-copy fallback is deliberately hook-detail-only.
        self.operation().is_none()
            && !(self.hook_id == 38 && self.operation == OPERATION_NAMESPACE_COPY)
    }
}

pub(super) fn hook_id(name: &str) -> Result<u16, String> {
    (1..=EXPECTED_HOOK_RECEIPTS as u16)
        .find(|hook| dispatcher(*hook).is_ok_and(|dispatcher| dispatcher == name))
        .ok_or_else(|| format!("unknown Landlock CO-RE dispatcher {name}"))
}

fn dispatcher(hook_id: u16) -> Result<&'static str, String> {
    match hook_id {
        1 => Ok("file_open"),
        2 => Ok("file_truncate"),
        3 => Ok("file_ioctl"),
        4 => Ok("file_ioctl_compat"),
        5 => Ok("move_mount"),
        6 => Ok("path_link"),
        7 => Ok("path_mkdir"),
        8 => Ok("path_mknod"),
        9 => Ok("path_rename"),
        10 => Ok("path_rmdir"),
        11 => Ok("path_symlink"),
        12 => Ok("path_truncate"),
        13 => Ok("path_unlink"),
        14 => Ok("sb_mount"),
        15 => Ok("sb_pivotroot"),
        16 => Ok("sb_remount"),
        17 => Ok("sb_umount"),
        18 => Ok("unix_find"),
        19 => Ok("socket_bind"),
        20 => Ok("socket_connect"),
        21 => Ok("socket_sendmsg"),
        22 => Ok("file_send_sigiotask"),
        23 => Ok("ptrace_access_check"),
        24 => Ok("ptrace_traceme"),
        25 => Ok("task_kill"),
        26 => Ok("unix_may_send"),
        27 => Ok("unix_stream_connect"),
        28 => Ok("capable"),
        29 => Ok("capset"),
        30 => Ok("mmap_addr"),
        31 => Ok("vm_enough_memory"),
        32 => Ok("namespace_init"),
        33 => Ok("namespace_install"),
        34 => Ok("capable"),
        35 => Ok("capset"),
        36 => Ok("mmap_addr"),
        37 => Ok("vm_enough_memory"),
        38 => Ok("namespace_init"),
        _ => Err("unknown Landlock CO-RE hook identifier".into()),
    }
}

/// Validate the bounded attachment prefix before releasing the benchmark
/// process. The complete stream still receives full validation at teardown.
pub(super) fn startup_ready(bytes: &[u8]) -> Result<bool, String> {
    if bytes.len() < HEADER_BYTES {
        return Ok(false);
    }
    let version = u16_at(bytes, 4)?;
    let ready_body = if version >= TARGET_RECEIPT_VERSION {
        24
    } else {
        0
    };
    let required = (HEADER_BYTES + ready_body)
        .checked_add(EXPECTED_HOOK_RECEIPTS.saturating_mul(HEADER_BYTES + HOOK_RECEIPT_BYTES))
        .ok_or("Landlock CO-RE startup receipt size overflow")?;
    if bytes.len() < required {
        return Ok(false);
    }
    let mut offset = 0usize;
    let mut sequence = 0u64;
    for frame_index in 0..=EXPECTED_HOOK_RECEIPTS {
        let header = bytes
            .get(offset..offset + HEADER_BYTES)
            .ok_or("truncated Landlock CO-RE startup frame")?;
        if u32_at(header, 0)? != MAGIC
            || !matches!(
                version,
                VERSION
                    | GENERATION_VERSION
                    | PROCESS_GENERATION_VERSION
                    | DRAIN_OUTCOME_VERSION
                    | TARGET_RECEIPT_VERSION
                    | LIFECYCLE_VERSION
                    | REPLAY_MARKER_VERSION
                    | REPLAY_LAUNCH_VERSION
                    | REPLAY_CHILD_VERSION
                    | REPLAY_NONCE_VERSION
            )
            || u16_at(header, 4)? != version
            || u32_at(header, 12)? != 0
        {
            return Err("invalid Landlock CO-RE startup frame header".into());
        }
        sequence = sequence.saturating_add(1);
        if u64_at(header, 16)? != sequence || u64_at(header, 24)? == 0 {
            return Err("invalid Landlock CO-RE startup frame sequence".into());
        }
        let (kind, body_bytes) = if frame_index == 0 {
            (FrameKind::Ready, ready_body)
        } else {
            (FrameKind::HookReceipt, HOOK_RECEIPT_BYTES)
        };
        if frame_kind(u16_at(header, 6)?)? != kind
            || u32_at(header, 8)? as usize != HEADER_BYTES + body_bytes
        {
            return Err("invalid Landlock CO-RE startup frame kind or length".into());
        }
        if frame_index == 0 && body_bytes != 0 {
            target_receipt(&bytes[offset + HEADER_BYTES..offset + HEADER_BYTES + body_bytes])?;
        } else if body_bytes != 0 {
            let body = bytes
                .get(offset + HEADER_BYTES..offset + HEADER_BYTES + body_bytes)
                .ok_or("truncated Landlock CO-RE startup receipt")?;
            let expected = u16::try_from(frame_index).expect("bounded hook receipt index");
            let status = hook_status(body[2])?;
            if u16_at(body, 0)? != expected
                || !matches!(status, HookStatus::Attached | HookStatus::Unsupported)
                || !valid_fallback_receipt(expected, status, &body[3..])
            {
                return Err("Landlock CO-RE hook attachment is unavailable or failed".into());
            }
        }
        offset = offset
            .checked_add(HEADER_BYTES + body_bytes)
            .ok_or("Landlock CO-RE startup offset overflow")?;
    }
    Ok(true)
}

pub(super) fn startup_target(bytes: &[u8]) -> Result<TargetReceipt, String> {
    if !startup_ready(bytes)?
        || !matches!(
            u16_at(bytes, 4)?,
            TARGET_RECEIPT_VERSION
                | LIFECYCLE_VERSION
                | REPLAY_MARKER_VERSION
                | REPLAY_LAUNCH_VERSION
                | REPLAY_CHILD_VERSION
                | REPLAY_NONCE_VERSION
        )
    {
        return Err("Landlock helper lacks a target identity receipt".into());
    }
    target_receipt(&bytes[HEADER_BYTES..HEADER_BYTES + 24])
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(super) struct Integrity {
    pub ring_buffer_drops: u64,
    pub correlation_overflows: u64,
    pub unmatched_entries: u64,
    pub lifecycle_gaps: u64,
    pub reader_truncations: u64,
    pub lifecycle_diagnostics: u64,
    pub terminal_ring_poll_zero: Option<bool>,
}

impl Integrity {
    pub(super) fn lifecycle_causes(&self) -> Option<Vec<&'static str>> {
        (self.lifecycle_diagnostics != 0).then(|| {
            [
                (1, "admission_or_exit_identity_mismatch"),
                (2, "fork_missing_start"),
                (4, "fork_map_update"),
                (8, "residual_depth"),
                (16, "residual_admitted"),
                (32, "fork_parent_mismatch"),
                (64, "ambiguous_exec"),
                (128, "task_generation_mismatch"),
                (256, "owner_registration_race"),
            ]
            .into_iter()
            .filter_map(|(bit, name)| (self.lifecycle_diagnostics & bit != 0).then_some(name))
            .collect()
        })
    }
}

impl Integrity {
    fn validate(&self, allow_losses: bool) -> Result<(), String> {
        const DIAGNOSTIC_V1: u64 = 1 << 63;
        const CAUSE_MASK: u64 = 511;
        if self.lifecycle_diagnostics != 0
            && (self.lifecycle_diagnostics & DIAGNOSTIC_V1 == 0
                || self.lifecycle_diagnostics & !(DIAGNOSTIC_V1 | CAUSE_MASK) != 0)
        {
            return Err(
                "unrecognized Landlock lifecycle diagnostic encoding; preserve raw capture".into(),
            );
        }
        if self.lifecycle_diagnostics & CAUSE_MASK != 0 && self.lifecycle_gaps == 0 {
            return Err("Landlock lifecycle diagnostic causes conflict with zero lifecycle gaps; preserve raw capture".into());
        }
        if self.terminal_ring_poll_zero == Some(false) {
            return Err("Landlock terminal ring poll did not complete".into());
        }
        if allow_losses {
            return Ok(());
        }
        if self.ring_buffer_drops == 0
            && self.correlation_overflows == 0
            && self.unmatched_entries == 0
            && self.lifecycle_gaps == 0
            && self.reader_truncations == 0
        {
            return Ok(());
        }
        let causes = match self.lifecycle_causes() {
            None => "unavailable (legacy receipt)".to_owned(),
            Some(causes) if causes.is_empty() => "none reported".into(),
            Some(causes) => causes.join(","),
        };
        Err(format!(
            "Landlock CO-RE final integrity receipt is nonzero: ring_buffer_drops={}, correlation_overflows={}, unmatched_entries={}, lifecycle_gaps={}, reader_truncations={}; lifecycle causes: {}; preserve raw capture",
            self.ring_buffer_drops,
            self.correlation_overflows,
            self.unmatched_entries,
            self.lifecycle_gaps,
            self.reader_truncations,
            causes
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Stream {
    pub target: Option<TargetReceipt>,
    pub events: Vec<Event>,
    pub hooks: Vec<HookReceipt>,
    pub integrity: Integrity,
    pub lifecycle: Option<Vec<LifecycleEvent>>,
    pub replay_markers: Vec<crate::measurements::replay_marker::Marker>,
}

/// Summary of a fully validated stream without retaining its event payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct StreamSummary {
    pub target: Option<TargetReceipt>,
    pub event_count: usize,
    pub hooks: Vec<HookReceipt>,
    pub integrity: Integrity,
    pub lifecycle: Option<LifecycleCounts>,
    pub lifecycle_reconciliation: Option<&'static str>,
    pub replay_marker_count: usize,
    pub replay_marker_status: &'static str,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TargetReceipt {
    pub pid: u32,
    pub attach: bool,
    pub start_ticks: u64,
    pub ticks_per_second: u64,
}

fn target_receipt(body: &[u8]) -> Result<TargetReceipt, String> {
    if body.len() != 24
        || u32_at(body, 0)? == 0
        || u32_at(body, 4)? > 1
        || u64_at(body, 8)? == 0
        || u64_at(body, 16)? == 0
    {
        return Err("invalid Landlock target identity receipt".into());
    }
    Ok(TargetReceipt {
        pid: u32_at(body, 0)?,
        attach: u32_at(body, 4)? == 1,
        start_ticks: u64_at(body, 8)?,
        ticks_per_second: u64_at(body, 16)?,
    })
}

/// Decode fixed-width frames with constant event-memory usage. Callers must
/// treat visited events as provisional until this function returns successfully:
/// the final receipt can still invalidate the entire stream.
pub(super) fn visit<R: Read>(
    reader: R,
    event: impl FnMut(Event) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    visit_with_losses(reader, false, event)
}

pub(super) fn visit_with_losses<R: Read>(
    reader: R,
    allow_losses: bool,
    event: impl FnMut(Event) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    visit_lifecycle_with_losses(reader, allow_losses, event, |_| Ok(()))
}

/// Lifecycle callbacks, like hook callbacks, are provisional until the final receipt validates.
pub(super) fn visit_lifecycle_with_losses<R: Read>(
    reader: R,
    allow_losses: bool,
    event: impl FnMut(Event) -> Result<(), String>,
    lifecycle: impl FnMut(LifecycleEvent) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    visit_with_marker_observations(reader, allow_losses, event, lifecycle, |_| Ok(()))
}

/// All callbacks are provisional: stage them privately and never associate a
/// marker until the returned final integrity and marker status are checked.
/// Even a loss-free marker is a snapshot-apply observation, not causal proof.
pub(super) fn visit_with_marker_observations<R: Read>(
    reader: R,
    allow_losses: bool,
    event: impl FnMut(Event) -> Result<(), String>,
    lifecycle: impl FnMut(LifecycleEvent) -> Result<(), String>,
    marker_event: impl FnMut(crate::measurements::replay_marker::Marker) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    visit_with_marker_limit(
        reader,
        allow_losses,
        MAX_BYTES as u64,
        event,
        lifecycle,
        marker_event,
        |_| Ok(()),
        |_| Ok(()),
        |_| Ok(()),
    )
}

pub(super) fn visit_supervisor<R: Read>(
    reader: R,
    event: impl FnMut(Event) -> Result<(), String>,
    lifecycle: impl FnMut(LifecycleEvent) -> Result<(), String>,
    marker_event: impl FnMut(crate::measurements::replay_marker::Marker) -> Result<(), String>,
    launch_event: impl FnMut(crate::measurements::replay_marker::Launch) -> Result<(), String>,
    child_event: impl FnMut(crate::measurements::replay_marker::ChildLaunch) -> Result<(), String>,
    nonce_event: impl FnMut(crate::measurements::replay_marker::LaunchNonce) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    let limit = crate::measurements::supervisor_stream::MAX_DECODED_BYTES;
    visit_with_marker_limit(
        reader,
        true,
        limit,
        event,
        lifecycle,
        marker_event,
        launch_event,
        child_event,
        nonce_event,
    )
}

#[allow(clippy::too_many_arguments)]
fn visit_with_marker_limit<R: Read>(
    mut reader: R,
    allow_losses: bool,
    max_bytes: u64,
    mut event: impl FnMut(Event) -> Result<(), String>,
    mut lifecycle: impl FnMut(LifecycleEvent) -> Result<(), String>,
    mut marker_event: impl FnMut(crate::measurements::replay_marker::Marker) -> Result<(), String>,
    mut launch_event: impl FnMut(crate::measurements::replay_marker::Launch) -> Result<(), String>,
    mut child_event: impl FnMut(crate::measurements::replay_marker::ChildLaunch) -> Result<(), String>,
    mut nonce_event: impl FnMut(crate::measurements::replay_marker::LaunchNonce) -> Result<(), String>,
) -> Result<StreamSummary, String> {
    let mut consumed = 0u64;
    let mut ready = false;
    let mut target = None;
    let mut version = None;
    let mut final_receipt = None;
    let mut event_count = 0usize;
    let mut lifecycle_counts = LifecycleCounts::default();
    let mut lifecycle_state = LifecycleReconciler::default();
    let mut lifecycle_uncertainty = None;
    let mut lifecycle_limit_exceeded = false;
    let mut marker_validator = crate::measurements::replay_marker::Validator::default();
    let mut marker_uncertainty = None;
    let mut marker_count = 0usize;
    let mut hooks = BTreeMap::new();
    let mut sequence = 0u64;
    let mut digest = Sha256::new();
    loop {
        let mut header = [0u8; HEADER_BYTES];
        let first = reader
            .read(&mut header[..1])
            .map_err(|error| format!("cannot read Landlock CO-RE stream: {error}"))?;
        if first == 0 {
            break;
        }
        reader
            .read_exact(&mut header[1..])
            .map_err(|_| "truncated Landlock CO-RE frame header")?;
        digest.update(header);
        let length = u32_at(&header, 8)? as usize;
        consumed = consumed
            .checked_add(length as u64)
            .filter(|total| *total <= max_bytes)
            .ok_or("Landlock CO-RE stream exceeds its evidence bound")?;
        let kind = frame_kind(u16_at(&header, 6)?)?;
        let frame_version = u16_at(&header, 4)?;
        if !matches!(
            frame_version,
            VERSION
                | GENERATION_VERSION
                | PROCESS_GENERATION_VERSION
                | DRAIN_OUTCOME_VERSION
                | TARGET_RECEIPT_VERSION
                | LIFECYCLE_VERSION
                | REPLAY_MARKER_VERSION
                | REPLAY_LAUNCH_VERSION
                | REPLAY_CHILD_VERSION
                | REPLAY_NONCE_VERSION
        ) || version.is_some_and(|value| value != frame_version)
        {
            return Err("unknown or mixed Landlock CO-RE version".into());
        }
        version = Some(frame_version);
        let expected = match kind {
            FrameKind::Ready => {
                if frame_version >= TARGET_RECEIPT_VERSION {
                    24
                } else {
                    0
                }
            }
            FrameKind::Event => event_bytes(frame_version),
            FrameKind::Final => final_bytes(frame_version),
            FrameKind::HookReceipt => HOOK_RECEIPT_BYTES,
            FrameKind::Lifecycle if frame_version >= LIFECYCLE_VERSION => LIFECYCLE_BYTES,
            FrameKind::Lifecycle => return Err("lifecycle frame requires Landlock v6".into()),
            FrameKind::ReplayMarker if frame_version >= REPLAY_MARKER_VERSION => 80,
            FrameKind::ReplayMarker => return Err("replay marker requires Landlock v7".into()),
            FrameKind::ReplayLaunch if frame_version >= REPLAY_LAUNCH_VERSION => 96,
            FrameKind::ReplayLaunch => return Err("replay launch requires Landlock v8".into()),
            FrameKind::ReplayChild if frame_version >= REPLAY_CHILD_VERSION => 80,
            FrameKind::ReplayChild => return Err("replay child requires Landlock v9".into()),
            FrameKind::ReplayNonce if frame_version >= REPLAY_NONCE_VERSION => 88,
            FrameKind::ReplayNonce => return Err("replay nonce requires Landlock v10".into()),
        };
        if u32_at(&header, 0)? != MAGIC || length != HEADER_BYTES + expected {
            return Err("unknown or malformed Landlock CO-RE frame".into());
        }
        let stream = u32_at(&header, 12)?;
        let current_sequence = u64_at(&header, 16)?;
        let monotonic_ns = u64_at(&header, 24)?;
        if stream != 0 || current_sequence != sequence.saturating_add(1) {
            return Err("Landlock CO-RE reader-stream sequence is missing or duplicated".into());
        }
        sequence = current_sequence;
        let mut buffer = [0u8; PROCESS_GENERATION_EVENT_BYTES];
        reader
            .read_exact(&mut buffer[..expected])
            .map_err(|_| "truncated Landlock CO-RE frame body")?;
        let body = &buffer[..expected];
        digest.update(body);
        match kind {
            FrameKind::Ready if !ready && final_receipt.is_none() => {
                if frame_version >= TARGET_RECEIPT_VERSION {
                    target = Some(target_receipt(body)?);
                }
                ready = true;
            }
            FrameKind::HookReceipt if ready && final_receipt.is_none() => {
                let hook_id = u16_at(body, 0)?;
                let status = hook_status(body[2])?;
                if hook_id == 0
                    || !valid_fallback_receipt(hook_id, status, &body[3..])
                    || hooks.len() == EXPECTED_HOOK_RECEIPTS
                    || hooks.insert(hook_id, (status, body[3])).is_some()
                {
                    return Err("invalid or duplicate Landlock CO-RE hook receipt".into());
                }
            }
            FrameKind::Event
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let entry_ns = u64_at(body, 24)?;
                let exit_ns = u64_at(body, 32)?;
                let generation = task_generation(frame_version, body)?;
                if monotonic_ns == 0 || entry_ns == 0 || exit_ns <= entry_ns {
                    return Err("Landlock CO-RE event has an invalid interval".into());
                }
                let hook_id = u16_at(body, 0)?;
                if (hook_id == 38) != (u16_at(body, 40)? == OPERATION_NAMESPACE_COPY) {
                    return Err(
                        "Landlock namespace-copy probe payload does not match source".into(),
                    );
                }
                if hook_id == 38
                    && (u64_at(body, 48)? == 0 || u64_at(body, 48)? & !COPY_NAMESPACE_FLAGS != 0)
                {
                    return Err("invalid generic namespace-copy flags".into());
                }
                let (direct, fallback) = if (34..=38).contains(&hook_id) {
                    (hook_id - 6, true)
                } else {
                    (hook_id, false)
                };
                match hooks.get(&direct) {
                    Some((HookStatus::Unsupported, 1)) if fallback => {}
                    Some((HookStatus::Attached, 0)) if !fallback => {}
                    _ => {
                        return Err(
                            "Landlock event probe source differs from attachment receipt".into(),
                        );
                    }
                }
                event_count = event_count
                    .checked_add(1)
                    .ok_or("Landlock CO-RE event count overflow")?;
                event(Event {
                    stream,
                    sequence: current_sequence,
                    monotonic_ns,
                    hook_id,
                    outcome: i16_at(body, 2)?,
                    pid: u32_at(body, 4)?,
                    tid: u32_at(body, 8)?,
                    start_ticks: u64_at(body, 16)?,
                    start_boottime_ns: generation,
                    process_start_boottime_ns: process_generation(frame_version, body)?,
                    entry_ns,
                    exit_ns,
                    operation: u16_at(body, 40)?,
                    values: [
                        u64_at(body, 48)?,
                        u64_at(body, 56)?,
                        u64_at(body, 64)?,
                        u64_at(body, 72)?,
                    ],
                })?;
            }
            FrameKind::Lifecycle
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let record = lifecycle_event(body, current_sequence, monotonic_ns)?;
                validate_lifecycle_ticks(
                    &record,
                    target.ok_or("lifecycle record lacks a target receipt")?,
                )?;
                if !lifecycle_limit_exceeded
                    && lifecycle_uncertainty.is_none()
                    && let Err(error) = lifecycle_state.observe(&record, target)
                {
                    if error == "Landlock lifecycle identity limit exceeded" {
                        lifecycle_limit_exceeded = true;
                    } else if !allow_losses {
                        return Err(error);
                    } else {
                        lifecycle_uncertainty = Some(error);
                    }
                }
                let count = match record.kind {
                    LifecycleKind::Fork => &mut lifecycle_counts.forks,
                    LifecycleKind::Exit => &mut lifecycle_counts.exits,
                };
                *count = count
                    .checked_add(1)
                    .ok_or("Landlock lifecycle count overflow")?;
                lifecycle(record)?;
            }
            FrameKind::ReplayMarker
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let marker = crate::measurements::replay_marker::decode(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                let expected = target.ok_or("replay marker lacks target receipt")?;
                if !crate::measurements::replay_marker::matches_target(
                    &marker,
                    expected.pid,
                    expected.start_ticks,
                    expected.ticks_per_second,
                ) {
                    return Err("replay marker differs from target receipt".into());
                }
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe(&marker)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                marker_count = marker_count
                    .checked_add(1)
                    .filter(|count| *count <= MAX_EVENTS)
                    .ok_or("Landlock replay marker count limit exceeded")?;
                marker_event(marker)?;
            }
            FrameKind::ReplayLaunch
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let launch = crate::measurements::replay_marker::decode_launch(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                let expected = target.ok_or("replay launch lacks target receipt")?;
                if launch.pid != expected.pid
                    || u128::from(launch.parent_leader_generation)
                        * u128::from(expected.ticks_per_second)
                        / 1_000_000_000
                        != u128::from(expected.start_ticks)
                {
                    return Err("replay launch differs from target receipt".into());
                }
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe_launch(&launch)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                launch_event(launch)?;
            }
            FrameKind::ReplayChild
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let child = crate::measurements::replay_marker::decode_child_launch(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                if marker_uncertainty.is_none()
                    && let Err(error) = marker_validator.observe_child_launch(&child)
                {
                    if !allow_losses {
                        return Err(error);
                    }
                    marker_uncertainty = Some(error);
                }
                child_event(child)?;
            }
            FrameKind::ReplayNonce
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                nonce_event(crate::measurements::replay_marker::decode_launch_nonce(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?)?;
            }
            FrameKind::Final
                if ready && final_receipt.is_none() && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                final_receipt = Some(Integrity {
                    ring_buffer_drops: u64_at(body, 0)?,
                    correlation_overflows: u64_at(body, 8)?,
                    unmatched_entries: u64_at(body, 16)?,
                    lifecycle_gaps: u64_at(body, 24)?,
                    reader_truncations: u64_at(body, 32)?,
                    lifecycle_diagnostics: u64_at(body, 40)?,
                    terminal_ring_poll_zero: terminal_ring_poll(frame_version, body)?,
                });
            }
            _ => return Err("invalid Landlock CO-RE frame order or payload length".into()),
        }
    }
    if hooks.len() != EXPECTED_HOOK_RECEIPTS {
        return Err("Landlock CO-RE stream does not receipt every ABI-12 hook".into());
    }
    let integrity = final_receipt
        .ok_or_else(|| "Landlock CO-RE stream has no final integrity receipt".to_string())?;
    integrity.validate(allow_losses)?;
    if marker_uncertainty.is_none() {
        marker_uncertainty = marker_validator.finish().err();
    }
    let marker_loss = integrity.ring_buffer_drops != 0
        || integrity.lifecycle_gaps != 0
        || integrity.reader_truncations != 0;
    if let Some(error) = &marker_uncertainty
        && (!allow_losses || !marker_loss)
    {
        return Err(error.clone());
    }
    if let Some(error) = &lifecycle_uncertainty
        && integrity.ring_buffer_drops == 0
        && integrity.lifecycle_gaps == 0
    {
        return Err(error.clone());
    }
    Ok(StreamSummary {
        target,
        event_count,
        replay_marker_count: marker_count,
        replay_marker_status: if !matches!(
            version,
            Some(
                REPLAY_MARKER_VERSION
                    | REPLAY_LAUNCH_VERSION
                    | REPLAY_CHILD_VERSION
                    | REPLAY_NONCE_VERSION
            )
        ) {
            "not-recorded"
        } else if marker_loss {
            "unavailable-recorded-loss"
        } else {
            "unqualified-live-attach"
        },
        lifecycle: (version.is_some_and(|version| version >= LIFECYCLE_VERSION))
            .then_some(lifecycle_counts),
        lifecycle_reconciliation: (version.is_some_and(|version| version >= LIFECYCLE_VERSION))
            .then_some(if lifecycle_limit_exceeded {
                "unavailable-identity-limit"
            } else if lifecycle_uncertainty.is_some()
                || integrity.ring_buffer_drops != 0
                || integrity.lifecycle_gaps != 0
            {
                "unavailable-recorded-loss"
            } else if target.is_some_and(|target| target.attach) {
                "unqualified-live-attach"
            } else {
                "no-contradiction-observed"
            }),
        sha256: digest.finalize().into(),
        hooks: hooks
            .into_iter()
            .map(|(hook_id, (status, generic_dispatcher))| HookReceipt {
                hook_id,
                status,
                generic_dispatcher,
            })
            .collect(),
        integrity,
    })
}

/// Decode only the helper's fixed schema. Unknown versions, frame kinds,
/// malformed lengths, missing final receipts and reader-stream sequence gaps are a
/// hard error: partial binary data must never become Landlock evidence.
pub(super) fn decode(bytes: &[u8]) -> Result<Stream, String> {
    if bytes.len() > MAX_BYTES {
        return Err("Landlock CO-RE stream exceeds the 64 MiB evidence bound".into());
    }
    let mut offset = 0;
    let mut ready = false;
    let mut target = None;
    let mut stream_version = None;
    let mut final_receipt = None;
    let mut events = Vec::new();
    let mut lifecycle = Vec::new();
    let mut replay_markers = Vec::new();
    let mut marker_validator = crate::measurements::replay_marker::Validator::default();
    let mut lifecycle_state = LifecycleReconciler::default();
    let mut hooks = BTreeMap::new();
    let mut sequence: u64 = 0;
    while offset < bytes.len() {
        if bytes.len().saturating_sub(offset) < HEADER_BYTES {
            return Err("truncated Landlock CO-RE frame header".into());
        }
        let header = &bytes[offset..offset + HEADER_BYTES];
        let magic = u32_at(header, 0)?;
        let version = u16_at(header, 4)?;
        let kind = u16_at(header, 6)?;
        let length = u32_at(header, 8)? as usize;
        let stream = u32_at(header, 12)?;
        let current_sequence = u64_at(header, 16)?;
        let monotonic_ns = u64_at(header, 24)?;
        if magic != MAGIC
            || !matches!(
                version,
                VERSION
                    | GENERATION_VERSION
                    | PROCESS_GENERATION_VERSION
                    | DRAIN_OUTCOME_VERSION
                    | TARGET_RECEIPT_VERSION
                    | LIFECYCLE_VERSION
                    | REPLAY_MARKER_VERSION
                    | REPLAY_LAUNCH_VERSION
                    | REPLAY_CHILD_VERSION
                    | REPLAY_NONCE_VERSION
            )
            || stream_version.is_some_and(|value| value != version)
            || !(HEADER_BYTES..=MAX_BYTES).contains(&length)
        {
            return Err("unknown or malformed Landlock CO-RE frame".into());
        }
        stream_version = Some(version);
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or("truncated Landlock CO-RE frame body")?;
        if stream != 0 || current_sequence != sequence.saturating_add(1) {
            return Err("Landlock CO-RE reader-stream sequence is missing or duplicated".into());
        }
        sequence = current_sequence;
        let body = &bytes[offset + HEADER_BYTES..end];
        match frame_kind(kind)? {
            FrameKind::Ready
                if !ready
                    && final_receipt.is_none()
                    && (body.is_empty() && version < TARGET_RECEIPT_VERSION
                        || body.len() == 24 && version >= TARGET_RECEIPT_VERSION) =>
            {
                if version >= TARGET_RECEIPT_VERSION {
                    target = Some(target_receipt(body)?);
                }
                ready = true
            }
            FrameKind::HookReceipt
                if ready && final_receipt.is_none() && body.len() == HOOK_RECEIPT_BYTES =>
            {
                let hook_id = u16_at(body, 0)?;
                let status = hook_status(body[2])?;
                if hook_id == 0
                    || !valid_fallback_receipt(hook_id, status, &body[3..])
                    || hooks.len() == EXPECTED_HOOK_RECEIPTS
                    || hooks.insert(hook_id, (status, body[3])).is_some()
                {
                    return Err("invalid or duplicate Landlock CO-RE hook receipt".into());
                }
            }
            FrameKind::Event
                if ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS
                    && body.len() == event_bytes(version) =>
            {
                if events.len() == MAX_EVENTS {
                    return Err(format!(
                        "Landlock CO-RE event limit exceeded ({MAX_EVENTS}); preserve the raw capture"
                    ));
                }
                let entry_ns = u64_at(body, 24)?;
                let exit_ns = u64_at(body, 32)?;
                let generation = task_generation(version, body)?;
                if monotonic_ns == 0 || entry_ns == 0 || exit_ns <= entry_ns {
                    return Err("Landlock CO-RE event has an invalid interval".into());
                }
                events.push(Event {
                    stream,
                    sequence: current_sequence,
                    monotonic_ns,
                    hook_id: u16_at(body, 0)?,
                    outcome: i16_at(body, 2)?,
                    pid: u32_at(body, 4)?,
                    tid: u32_at(body, 8)?,
                    start_ticks: u64_at(body, 16)?,
                    start_boottime_ns: generation,
                    process_start_boottime_ns: process_generation(version, body)?,
                    entry_ns,
                    exit_ns,
                    operation: u16_at(body, 40)?,
                    values: [
                        u64_at(body, 48)?,
                        u64_at(body, 56)?,
                        u64_at(body, 64)?,
                        u64_at(body, 72)?,
                    ],
                });
            }
            FrameKind::Lifecycle
                if version >= LIFECYCLE_VERSION
                    && ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS
                    && body.len() == LIFECYCLE_BYTES =>
            {
                if lifecycle.len() == MAX_EVENTS {
                    return Err(
                        "Landlock lifecycle event limit exceeded; preserve the raw capture".into(),
                    );
                }
                let record = lifecycle_event(body, current_sequence, monotonic_ns)?;
                lifecycle_state.observe(&record, target)?;
                lifecycle.push(record);
            }
            FrameKind::ReplayMarker
                if version >= REPLAY_MARKER_VERSION
                    && ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                if replay_markers.len() == MAX_EVENTS {
                    return Err("Landlock replay marker limit exceeded".into());
                }
                let marker = crate::measurements::replay_marker::decode(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                let expected = target.ok_or("replay marker lacks target receipt")?;
                if !crate::measurements::replay_marker::matches_target(
                    &marker,
                    expected.pid,
                    expected.start_ticks,
                    expected.ticks_per_second,
                ) {
                    return Err("replay marker differs from target receipt".into());
                }
                marker_validator.observe(&marker)?;
                replay_markers.push(marker);
            }
            FrameKind::ReplayLaunch
                if version >= REPLAY_LAUNCH_VERSION
                    && ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let launch = crate::measurements::replay_marker::decode_launch(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                let expected = target.ok_or("replay launch lacks target receipt")?;
                if launch.pid != expected.pid
                    || u128::from(launch.parent_leader_generation)
                        * u128::from(expected.ticks_per_second)
                        / 1_000_000_000
                        != u128::from(expected.start_ticks)
                {
                    return Err("replay launch differs from target receipt".into());
                }
                marker_validator.observe_launch(&launch)?;
            }
            FrameKind::ReplayChild
                if version >= REPLAY_CHILD_VERSION
                    && ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                let child = crate::measurements::replay_marker::decode_child_launch(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
                marker_validator.observe_child_launch(&child)?;
            }
            FrameKind::ReplayNonce
                if version >= REPLAY_NONCE_VERSION
                    && ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS =>
            {
                crate::measurements::replay_marker::decode_launch_nonce(
                    body,
                    current_sequence,
                    monotonic_ns,
                )?;
            }
            FrameKind::Final
                if ready
                    && final_receipt.is_none()
                    && hooks.len() == EXPECTED_HOOK_RECEIPTS
                    && body.len() == final_bytes(version) =>
            {
                final_receipt = Some(Integrity {
                    ring_buffer_drops: u64_at(body, 0)?,
                    correlation_overflows: u64_at(body, 8)?,
                    unmatched_entries: u64_at(body, 16)?,
                    lifecycle_gaps: u64_at(body, 24)?,
                    reader_truncations: u64_at(body, 32)?,
                    lifecycle_diagnostics: u64_at(body, 40)?,
                    terminal_ring_poll_zero: terminal_ring_poll(version, body)?,
                });
            }
            _ => return Err("invalid Landlock CO-RE frame order or payload length".into()),
        }
        offset = end;
    }
    if hooks.len() != EXPECTED_HOOK_RECEIPTS {
        return Err("Landlock CO-RE stream does not receipt every ABI-12 hook".into());
    }
    let integrity = final_receipt
        .ok_or_else(|| "Landlock CO-RE stream has no final integrity receipt".to_string())?;
    integrity.validate(false)?;
    for event in &events {
        if (event.hook_id == 38) != (event.operation == OPERATION_NAMESPACE_COPY) {
            return Err("Landlock namespace-copy probe payload does not match source".into());
        }
        if event.hook_id == 38
            && (event.values[0] == 0 || event.values[0] & !COPY_NAMESPACE_FLAGS != 0)
        {
            return Err("invalid generic namespace-copy flags".into());
        }
        let (direct, fallback) = if (34..=38).contains(&event.hook_id) {
            (event.hook_id - 6, true)
        } else {
            (event.hook_id, false)
        };
        match hooks.get(&direct) {
            Some((HookStatus::Unsupported, 1)) if fallback => {}
            Some((HookStatus::Attached, 0)) if !fallback => {}
            _ => return Err("Landlock event probe source differs from attachment receipt".into()),
        }
    }
    marker_validator.finish()?;
    Ok(Stream {
        target,
        events,
        lifecycle: (stream_version.is_some_and(|version| version >= LIFECYCLE_VERSION))
            .then_some(lifecycle),
        replay_markers,
        hooks: hooks
            .into_iter()
            .map(|(hook_id, (status, generic_dispatcher))| HookReceipt {
                hook_id,
                status,
                generic_dispatcher,
            })
            .collect(),
        integrity,
    })
}

fn event_bytes(version: u16) -> usize {
    match version {
        PROCESS_GENERATION_VERSION
        | DRAIN_OUTCOME_VERSION
        | TARGET_RECEIPT_VERSION
        | LIFECYCLE_VERSION
        | REPLAY_MARKER_VERSION
        | REPLAY_LAUNCH_VERSION
        | REPLAY_CHILD_VERSION
        | REPLAY_NONCE_VERSION => PROCESS_GENERATION_EVENT_BYTES,
        GENERATION_VERSION => GENERATION_EVENT_BYTES,
        _ => EVENT_BYTES,
    }
}

fn process_generation(version: u16, body: &[u8]) -> Result<Option<u64>, String> {
    if version != PROCESS_GENERATION_VERSION
        && version != DRAIN_OUTCOME_VERSION
        && version != TARGET_RECEIPT_VERSION
        && version != LIFECYCLE_VERSION
        && version != REPLAY_MARKER_VERSION
        && version != REPLAY_LAUNCH_VERSION
        && version != REPLAY_CHILD_VERSION
        && version != REPLAY_NONCE_VERSION
    {
        return Ok(None);
    }
    let generation = u64_at(body, 88)?;
    if generation == 0 {
        return Err("Landlock CO-RE process generation is unavailable".into());
    }
    Ok(Some(generation))
}

fn final_bytes(version: u16) -> usize {
    FINAL_BYTES
        + usize::from(matches!(
            version,
            DRAIN_OUTCOME_VERSION
                | TARGET_RECEIPT_VERSION
                | LIFECYCLE_VERSION
                | REPLAY_MARKER_VERSION
                | REPLAY_LAUNCH_VERSION
                | REPLAY_CHILD_VERSION
                | REPLAY_NONCE_VERSION
        )) * 8
}

fn terminal_ring_poll(version: u16, body: &[u8]) -> Result<Option<bool>, String> {
    if !matches!(
        version,
        DRAIN_OUTCOME_VERSION
            | TARGET_RECEIPT_VERSION
            | LIFECYCLE_VERSION
            | REPLAY_MARKER_VERSION
            | REPLAY_LAUNCH_VERSION
            | REPLAY_CHILD_VERSION
            | REPLAY_NONCE_VERSION
    ) {
        return Ok(None);
    }
    match u64_at(body, FINAL_BYTES)? {
        1 => Ok(Some(true)),
        2 => Ok(Some(false)),
        _ => Err("invalid Landlock terminal ring poll receipt".into()),
    }
}

fn task_generation(version: u16, body: &[u8]) -> Result<Option<u64>, String> {
    if version == VERSION {
        return Ok(None);
    }
    if u32_at(body, 12)? != 0 || u16_at(body, 42)? != 0 || u32_at(body, 44)? != 0 {
        return Err("Landlock CO-RE event contains unsupported reserved fields".into());
    }
    let generation = u64_at(body, 80)?;
    if generation == 0 {
        return Err("Landlock CO-RE task generation is unavailable".into());
    }
    Ok(Some(generation))
}

fn valid_fallback_receipt(hook_id: u16, status: HookStatus, reserved: &[u8]) -> bool {
    reserved.len() == 5
        && reserved[1..].iter().all(|byte| *byte == 0)
        && match reserved[0] {
            0 => true,
            1..=3 => (28..=32).contains(&hook_id) && status == HookStatus::Unsupported,
            _ => false,
        }
}

fn frame_kind(value: u16) -> Result<FrameKind, String> {
    match value {
        1 => Ok(FrameKind::Ready),
        2 => Ok(FrameKind::Event),
        3 => Ok(FrameKind::Final),
        4 => Ok(FrameKind::HookReceipt),
        5 => Ok(FrameKind::Lifecycle),
        6 => Ok(FrameKind::ReplayMarker),
        7 => Ok(FrameKind::ReplayLaunch),
        8 => Ok(FrameKind::ReplayChild),
        9 => Ok(FrameKind::ReplayNonce),
        _ => Err("unknown Landlock CO-RE frame kind".into()),
    }
}

fn hook_status(value: u8) -> Result<HookStatus, String> {
    match value {
        1 => Ok(HookStatus::Attached),
        2 => Ok(HookStatus::Unsupported),
        3 => Ok(HookStatus::AttachFailed),
        4 => Ok(HookStatus::VerifierRejected),
        _ => Err("unknown Landlock CO-RE hook receipt status".into()),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, String> {
    bytes.get(offset..offset + 2).map_or_else(
        || Err("truncated Landlock CO-RE numeric field".into()),
        |value| Ok(u16::from_le_bytes(value.try_into().expect("fixed length"))),
    )
}
fn i16_at(bytes: &[u8], offset: usize) -> Result<i16, String> {
    u16_at(bytes, offset).map(|value| value as i16)
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    bytes.get(offset..offset + 4).map_or_else(
        || Err("truncated Landlock CO-RE numeric field".into()),
        |value| Ok(u32::from_le_bytes(value.try_into().expect("fixed length"))),
    )
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, String> {
    bytes.get(offset..offset + 8).map_or_else(
        || Err("truncated Landlock CO-RE numeric field".into()),
        |value| Ok(u64::from_le_bytes(value.try_into().expect("fixed length"))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_launch_v8_requires_matching_active_operation() {
        let (mut bytes, _) = lifecycle_stream();
        let mut offset = 0;
        let final_offset = loop {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&REPLAY_LAUNCH_VERSION.to_le_bytes());
            if u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap()) == 3 {
                break offset;
            }
            offset += length;
        };
        let sequence = u64::from_le_bytes(
            bytes[final_offset + 16..final_offset + 24]
                .try_into()
                .unwrap(),
        );
        let mut marker = [0u8; 80];
        for (index, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        let mut launch = [0u8; 96];
        for (index, value) in [
            0x4153_424cu64,
            1,
            1,
            2,
            3,
            4,
            99,
            100,
            1_230_000_000,
            1_230_000_000,
            21,
        ]
        .iter()
        .enumerate()
        {
            launch[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        launch[88..92].copy_from_slice(&42u32.to_le_bytes());
        launch[92..96].copy_from_slice(&42u32.to_le_bytes());
        let mut begin = frame(6, 0, sequence, 21, &marker);
        begin[4..6].copy_from_slice(&REPLAY_LAUNCH_VERSION.to_le_bytes());
        let mut item = frame(7, 0, sequence + 1, 21, &launch);
        item[4..6].copy_from_slice(&REPLAY_LAUNCH_VERSION.to_le_bytes());
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        let mut end = frame(6, 0, sequence + 2, 21, &marker);
        end[4..6].copy_from_slice(&REPLAY_LAUNCH_VERSION.to_le_bytes());
        begin.extend(item);
        begin.extend(end);
        bytes[final_offset + 16..final_offset + 24].copy_from_slice(&(sequence + 3).to_le_bytes());
        bytes.splice(final_offset..final_offset, begin);
        let mut launches = Vec::new();
        visit_supervisor(
            &bytes[..],
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |item| {
                launches.push(item);
                Ok(())
            },
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(launches.len(), 1);
        let start = final_offset + HEADER_BYTES + 80 + HEADER_BYTES;
        bytes[start + 32..start + 40].copy_from_slice(&8u64.to_le_bytes());
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn replay_child_v9_preserves_child_identity() {
        let (mut bytes, _) = lifecycle_stream();
        let mut offset = 0;
        let final_offset = loop {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&REPLAY_CHILD_VERSION.to_le_bytes());
            if u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap()) == 3 {
                break offset;
            }
            offset += length;
        };
        let sequence = u64::from_le_bytes(
            bytes[final_offset + 16..final_offset + 24]
                .try_into()
                .unwrap(),
        );
        let mut marker = [0u8; 80];
        for (i, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        let mut child = [0u8; 80];
        for (i, value) in [
            0x4153_4243u64,
            1,
            1,
            2,
            3,
            4,
            1_400_000_000,
            1_400_000_000,
            21,
        ]
        .iter()
        .enumerate()
        {
            child[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        child[72..76].copy_from_slice(&99u32.to_le_bytes());
        child[76..80].copy_from_slice(&99u32.to_le_bytes());
        let mut begin = frame(6, 0, sequence, 21, &marker);
        begin[4..6].copy_from_slice(&REPLAY_CHILD_VERSION.to_le_bytes());
        let mut item = frame(8, 0, sequence + 1, 21, &child);
        item[4..6].copy_from_slice(&REPLAY_CHILD_VERSION.to_le_bytes());
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        let mut end = frame(6, 0, sequence + 2, 21, &marker);
        end[4..6].copy_from_slice(&REPLAY_CHILD_VERSION.to_le_bytes());
        begin.extend(item);
        begin.extend(end);
        bytes[final_offset + 16..final_offset + 24].copy_from_slice(&(sequence + 3).to_le_bytes());
        bytes.splice(final_offset..final_offset, begin);
        let mut children = Vec::new();
        visit_supervisor(
            &bytes[..],
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |child| {
                children.push(child);
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(
            (children[0].pid, children[0].generation),
            (99, 1_400_000_000)
        );
    }

    #[test]
    fn replay_nonce_requires_v10_and_round_trips() {
        for version in [REPLAY_CHILD_VERSION, REPLAY_NONCE_VERSION] {
            let (mut bytes, _) = lifecycle_stream();
            let mut offset = 0;
            let final_offset = loop {
                let length =
                    u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
                bytes[offset + 4..offset + 6].copy_from_slice(&version.to_le_bytes());
                if u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap()) == 3 {
                    break offset;
                }
                offset += length;
            };
            let sequence = u64::from_le_bytes(
                bytes[final_offset + 16..final_offset + 24]
                    .try_into()
                    .unwrap(),
            );
            let mut nonce = [0u8; 88];
            for (index, word) in [
                0x4153_4250u64,
                1,
                1,
                2,
                0,
                2,
                77,
                1_230_000_000,
                1_230_000_000,
                20,
            ]
            .iter()
            .enumerate()
            {
                nonce[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
            }
            nonce[80..84].copy_from_slice(&42u32.to_le_bytes());
            nonce[84..88].copy_from_slice(&42u32.to_le_bytes());
            let mut item = frame(9, 0, sequence, 21, &nonce);
            item[4..6].copy_from_slice(&version.to_le_bytes());
            bytes[final_offset + 16..final_offset + 24]
                .copy_from_slice(&(sequence + 1).to_le_bytes());
            bytes.splice(final_offset..final_offset, item);
            let mut observed = Vec::new();
            let result = visit_supervisor(
                &bytes[..],
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |item| {
                    observed.push(item);
                    Ok(())
                },
            );
            if version == REPLAY_CHILD_VERSION {
                assert!(result.is_err());
            } else {
                result.unwrap();
                assert_eq!(observed.len(), 1);
                assert!(observed[0].parent);
                assert_eq!(observed[0].nonce, 77);
            }
        }
    }

    #[test]
    fn replay_marker_v7_requires_complete_ordered_loss_free_stream() {
        let (mut bytes, _) = lifecycle_stream();
        let mut offset = 0;
        let mut final_offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&REPLAY_MARKER_VERSION.to_le_bytes());
            if u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap()) == 3 {
                final_offset = offset;
                break;
            }
            offset += length;
        }
        let mut marker = [0u8; 80];
        for (index, value) in [
            0x4153_4252u64,
            1,
            2,
            3,
            4,
            1,
            1_230_000_000,
            1_230_000_000,
            20,
        ]
        .iter()
        .enumerate()
        {
            marker[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        marker[72..76].copy_from_slice(&42u32.to_le_bytes());
        marker[76..80].copy_from_slice(&42u32.to_le_bytes());
        let sequence = u64::from_le_bytes(
            bytes[final_offset + 16..final_offset + 24]
                .try_into()
                .unwrap(),
        );
        let mut record = frame(6, 0, sequence, 21, &marker);
        record[4..6].copy_from_slice(&REPLAY_MARKER_VERSION.to_le_bytes());
        marker[40..48].copy_from_slice(&2u64.to_le_bytes());
        let mut end = frame(6, 0, sequence + 1, 21, &marker);
        end[4..6].copy_from_slice(&REPLAY_MARKER_VERSION.to_le_bytes());
        record.extend(end);
        bytes[final_offset + 16..final_offset + 24].copy_from_slice(&(sequence + 2).to_le_bytes());
        bytes.splice(final_offset..final_offset, record);
        assert_eq!(decode(&bytes).unwrap().replay_markers.len(), 2);
        assert!(visit(&bytes[..], |_| Ok(())).is_ok());
        let mut captured = Vec::new();
        let summary = visit_with_marker_observations(
            &bytes[..],
            false,
            |_| Ok(()),
            |_| Ok(()),
            |marker| {
                captured.push(marker);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(summary.replay_marker_count, 2);
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let mut attached = bytes.clone();
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].copy_from_slice(&1u32.to_le_bytes());
        let readiness = SUPERVISOR_READINESS_BYTES;
        assert!(startup_ready(&attached[..readiness]).unwrap());
        assert!(!startup_ready(&attached[..readiness - 1]).unwrap());
        let short_compressed =
            crate::measurements::supervisor_stream::compressed_fixture(&attached, readiness);
        let short_decoded = crate::measurements::supervisor_stream::capture_reader(
            &short_compressed[..],
            readiness as u64,
        )
        .unwrap();
        assert!(super::super::supervisor_hook_totals(short_decoded, target).is_ok());
        let (markers, _events, quality, hook_quality) =
            super::super::supervisor_marker_observations(&attached[..], target).unwrap();
        assert_eq!(markers.len(), 2);
        assert_eq!(quality, "unqualified-live-attach");
        assert_eq!(hook_quality, "unqualified-live-attach");
        let streamed = super::super::supervisor_hook_totals(&attached[..], target).unwrap();
        assert_eq!(streamed["hook_quality"], "unqualified-live-attach");
        let attached_final_offset = final_offset + 2 * (HEADER_BYTES + 80);
        let mut many = attached.clone();
        let mut body = event();
        body.extend(1_230_000_000u64.to_le_bytes());
        body.extend(1_230_000_000u64.to_le_bytes());
        let extra = 65_537u64;
        let mut records = Vec::new();
        for index in 0..extra {
            let mut item = frame(2, 0, sequence + 2 + index, 21, &body);
            item[4..6].copy_from_slice(&REPLAY_MARKER_VERSION.to_le_bytes());
            records.extend(item);
        }
        many[attached_final_offset + 16..attached_final_offset + 24]
            .copy_from_slice(&(sequence + 2 + extra).to_le_bytes());
        many.splice(attached_final_offset..attached_final_offset, records);
        let totals = super::super::supervisor_hook_totals(&many[..], target).unwrap();
        assert_eq!(totals["hook_totals"]["observed"], extra);
        let compressed = crate::measurements::supervisor_stream::compressed_fixture(&many, 1376);
        let decoded =
            crate::measurements::supervisor_stream::capture_reader(&compressed[..], 1376).unwrap();
        assert_eq!(
            super::super::supervisor_hook_totals(decoded, target).unwrap(),
            totals
        );
        let truncated = &compressed[..compressed.len() - 1];
        let decoded =
            crate::measurements::supervisor_stream::capture_reader(truncated, 1376).unwrap();
        assert!(super::super::supervisor_hook_totals(decoded, target).is_err());
        let mut order = Vec::new();
        let mixed = super::super::supervisor_mixed_stream(&many[..], target, |record| {
            match record {
                crate::measurements::SupervisorStreamRecord::Marker(marker) => {
                    order.push(("marker", marker.sequence))
                }
                crate::measurements::SupervisorStreamRecord::Hook(event)
                    if event.sequence == sequence + 2 =>
                {
                    order.push(("hook", event.sequence))
                }
                _ => {}
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(mixed["hook_totals"]["observed"], extra);
        assert_eq!(
            order,
            [
                ("marker", sequence),
                ("marker", sequence + 1),
                ("hook", sequence + 2)
            ]
        );
        for index in 0..5 {
            let mut lost = attached.clone();
            let body = attached_final_offset + HEADER_BYTES;
            lost[body + index * 8] = 1;
            let (_, _, marker_quality, hook_quality) =
                super::super::supervisor_marker_observations(&lost[..], target).unwrap();
            assert_eq!(hook_quality, "unavailable-recorded-loss");
            let streamed = super::super::supervisor_hook_totals(&lost[..], target).unwrap();
            assert_eq!(streamed["hook_quality"], "unavailable-recorded-loss");
            assert_eq!(
                marker_quality,
                if index == 1 || index == 2 {
                    "unqualified-live-attach"
                } else {
                    "unavailable-recorded-loss"
                }
            );
        }
        assert!(
            super::super::supervisor_marker_observations(
                &attached[..],
                crate::measurements::ProcessIdentity {
                    pid: 42,
                    start_time_ticks: 124
                }
            )
            .is_err()
        );
        let mut forged = attached.clone();
        for marker_offset in [final_offset, final_offset + HEADER_BYTES + 80] {
            forged[marker_offset + HEADER_BYTES + 48..marker_offset + HEADER_BYTES + 56]
                .copy_from_slice(&1_240_000_000u64.to_le_bytes());
            forged[marker_offset + HEADER_BYTES + 56..marker_offset + HEADER_BYTES + 64]
                .copy_from_slice(&1_240_000_000u64.to_le_bytes());
        }
        assert!(super::super::supervisor_mixed_stream(&forged[..], target, |_| Ok(())).is_err());
        let mut invalid = bytes.clone();
        invalid[final_offset + HEADER_BYTES + 40] = 9;
        assert!(decode(&invalid).is_err());
        assert!(visit(&invalid[..], |_| Ok(())).is_err());
        let mut lossy = bytes.clone();
        let final_body = final_offset + 2 * (HEADER_BYTES + 80) + HEADER_BYTES;
        lossy[final_body] = 1;
        assert!(decode(&lossy).is_err());
        assert!(visit(&lossy[..], |_| Ok(())).is_err());
        let mut provisional = Vec::new();
        assert!(
            visit_with_marker_observations(
                &lossy[..],
                false,
                |_| Ok(()),
                |_| Ok(()),
                |marker| {
                    provisional.push(marker);
                    Ok(())
                }
            )
            .is_err()
        );
        assert_eq!(provisional.len(), 2);
        let mut missing = bytes.clone();
        missing.drain(final_offset + 112..final_offset + 224);
        let end = final_offset + 112;
        missing[end + 16..end + 24].copy_from_slice(&(sequence + 1).to_le_bytes());
        assert!(visit_with_losses(&missing[..], true, |_| Ok(())).is_err());
        missing[end + HEADER_BYTES] = 1;
        let summary = visit_with_losses(&missing[..], true, |_| Ok(())).unwrap();
        assert_eq!(summary.replay_marker_status, "unavailable-recorded-loss");
    }
    use crate::collectors::adapters::landlock::implementation::classification::UnixOperation;

    #[test]
    fn captured_hook_details_retain_exempt_and_unknown_operations() {
        let inventory = Inventory::bundled().unwrap();
        let mut event = Event {
            stream: 0,
            sequence: 35,
            monotonic_ns: 31,
            hook_id: 1,
            outcome: 0,
            pid: 10,
            tid: 11,
            start_ticks: 12,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 20,
            exit_ns: 30,
            operation: OPERATION_OPEN,
            values: [0, 0, 0x200000, 0],
        };
        let detail = event.captured_detail(&inventory).unwrap();
        assert_eq!(detail["classification"], "exempt");
        assert_eq!(detail["dispatcher"], "file_open");
        assert_eq!(detail["causal_ownership"], "unknown");
        assert!(detail.get("wire_values").is_none());
        assert_eq!(detail["operation_attributes"]["file_flags"], 0x200000);
        assert!(
            detail["candidate_interfaces"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        event.operation = OPERATION_NONE;
        assert_eq!(
            event.captured_detail(&inventory).unwrap()["classification"],
            "unavailable"
        );
        assert!(event.classification_unqualified(&inventory));
        event.operation = u16::MAX;
        assert!(event.classification_unqualified(&inventory));
        event.operation = OPERATION_MMAP_ADDRESS;
        event.hook_id = 30;
        event.values = [0x123456789, 0x10000, 0, 0];
        assert!(event.classification_unqualified(&inventory));
        event.values = [0x123456789, 0x10000, 1, 0];
        assert!(!event.classification_unqualified(&inventory));
        let detail = event.captured_detail(&inventory).unwrap();
        assert_eq!(detail["operation_attributes"]["below_dac_minimum"], false);
        assert!(!detail.to_string().contains("4886718345"));
        event.hook_id = 999;
        assert!(event.captured_detail(&inventory).is_err());
    }

    #[test]
    fn captured_hook_details_require_valid_async_setter_provenance() {
        let inventory = Inventory::bundled().unwrap();
        let mut event = Event {
            stream: 0,
            sequence: 1,
            monotonic_ns: 31,
            hook_id: 22,
            outcome: 0,
            pid: 10,
            tid: 11,
            start_ticks: 12,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 20,
            exit_ns: 30,
            operation: OPERATION_ASYNC_SIGNAL,
            values: [0, 19, 0, 0],
        };
        event.start_boottime_ns = Some(120);
        event.process_start_boottime_ns = Some(100);
        assert!(event.attribution_task().is_none());
        event.operation = OPERATION_OPEN;
        event.hook_id = 1;
        assert!(event.attribution_task().is_some());
        event.operation = OPERATION_ASYNC_SIGNAL;
        event.hook_id = 22;
        assert_eq!(
            event.captured_detail(&inventory).unwrap()["source_context"]["kind"],
            "file-owner-setter"
        );
        let detail = event.captured_detail(&inventory).unwrap();
        assert_eq!(detail["source_context"]["owner_identity"], "unknown");
        assert_eq!(detail["source_context"]["delivery_identity"], "unknown");
        assert!(
            detail["source_context"]
                .get("actor_is_owner_not_delivery_task")
                .is_none()
        );
        for timestamp in [0, 21] {
            event.values[1] = timestamp;
            assert_eq!(
                event.captured_detail(&inventory).unwrap()["source_context"]["kind"],
                "unavailable"
            );
        }
        event.values[1] = 19;
        event.pid = 0;
        assert_eq!(
            event.captured_detail(&inventory).unwrap()["source_context"]["kind"],
            "unavailable"
        );
        event.pid = 10;
        event.hook_id = 1;
        assert_eq!(
            event.captured_detail(&inventory).unwrap()["source_context"]["kind"],
            "unavailable"
        );
        event.hook_id = 22;
        event.operation = OPERATION_NONE;
        assert_eq!(
            event.captured_detail(&inventory).unwrap()["source_context"]["kind"],
            "unavailable"
        );
    }

    fn frame(kind: u16, stream: u32, sequence: u64, monotonic_ns: u64, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend(MAGIC.to_le_bytes());
        frame.extend(VERSION.to_le_bytes());
        frame.extend(kind.to_le_bytes());
        frame.extend(((HEADER_BYTES + body.len()) as u32).to_le_bytes());
        frame.extend(stream.to_le_bytes());
        frame.extend(sequence.to_le_bytes());
        frame.extend(monotonic_ns.to_le_bytes());
        frame.extend(body);
        frame
    }
    fn event() -> Vec<u8> {
        let mut body = vec![0; EVENT_BYTES];
        body[0..2].copy_from_slice(&7u16.to_le_bytes());
        body[2..4].copy_from_slice(&(-13i16).to_le_bytes());
        body[4..8].copy_from_slice(&10u32.to_le_bytes());
        body[8..12].copy_from_slice(&11u32.to_le_bytes());
        body[16..24].copy_from_slice(&12u64.to_le_bytes());
        body[24..32].copy_from_slice(&20u64.to_le_bytes());
        body[32..40].copy_from_slice(&30u64.to_le_bytes());
        body[40..42].copy_from_slice(&1u16.to_le_bytes());
        body[48..56].copy_from_slice(&12u64.to_le_bytes());
        body
    }
    fn hook(hook_id: u16, status: u8) -> Vec<u8> {
        let mut body = vec![0; HOOK_RECEIPT_BYTES];
        body[0..2].copy_from_slice(&hook_id.to_le_bytes());
        body[2] = status;
        body
    }
    fn matrix(sequence: &mut u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        for hook_id in 1..=EXPECTED_HOOK_RECEIPTS as u16 {
            *sequence += 1;
            bytes.extend(frame(4, 0, *sequence, *sequence, &hook(hook_id, 1)));
        }
        bytes
    }

    fn generation_stream(generation: u64, async_owner: bool) -> Vec<u8> {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        sequence += 1;
        let mut body = event();
        if async_owner {
            body[0..2].copy_from_slice(&22u16.to_le_bytes());
            body[40..42].copy_from_slice(&OPERATION_ASYNC_SIGNAL.to_le_bytes());
            body[56..64].copy_from_slice(&19u64.to_le_bytes());
        }
        body.extend(generation.to_le_bytes());
        bytes.extend(frame(2, 0, sequence, 30, &body));
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&GENERATION_VERSION.to_le_bytes());
            offset += length;
        }
        bytes
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_temporal_publication_consumes_the_validated_capture() {
        use crate::collectors::CollectorAdapter;
        use std::io::Write;

        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-session-")
                .unwrap();
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = crate::measurements::turns::TestBoundaryBoot::new(boot);
        let clock = crate::measurements::turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let boundaries: crate::measurements::turns::Boundaries = serde_json::from_value(
            serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
                "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":40}]}),
        ).unwrap();
        let sessions = crate::measurements::turns::SessionTimeline::pi_root(&boundaries);
        let bytes = generation_stream(1200, false);
        let summary = visit_with_losses(&bytes[..], false, |_| Ok(())).unwrap();
        let mut capture = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
        capture.writer().unwrap().write_all(&bytes).unwrap();
        capture.freeze().unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        {
            let cell = session.state::<super::super::CoreState>();
            let mut state = cell.borrow_mut();
            state.enabled = true;
            state.attached = true;
            state.clock = Some(clock);
            state.capture = Some(capture);
            state.capture_summary = Some(summary);
        }
        let job = super::super::CORE_ADAPTER
            .session_temporal_job(
                &mut session,
                &boundaries,
                Some(&sessions),
                "first",
                Some(&crate::measurements::callback_windows::fixture_projection(
                    10, 40,
                )),
                None,
            )
            .unwrap()
            .unwrap();
        let output = job().unwrap();
        assert_eq!(output["observed"], 1);
        assert_eq!(output["turn_observation_partition"]["observed"], 1);
        assert_eq!(
            output["turn_observation_partition"]["unknown"]["missing-task-generation"],
            1
        );
        assert_eq!(output["phase_task_accounting"]["observed"], 1);
        assert_eq!(
            output["phase_task_accounting"]["causal_ownership"],
            "unknown"
        );
        assert_eq!(output["process_generations"]["unknown_identity"], 1);
        assert_eq!(output["process_generations"]["causal_ownership"], "unknown");
        assert_eq!(output["process_lifecycle"]["status"], "unavailable");
        assert_eq!(output["callback_candidates"]["observed"], 1);
        assert_eq!(output["callback_candidates"]["primary_quality"], "partial");
        assert_eq!(
            output["callback_candidates"]["delegation_coverage"],
            "unknown"
        );
        assert_eq!(
            output["by_session_turn"],
            serde_json::json!([
                {"session":1,"turn":1,"events":1,"hooks":[]}
            ])
        );
        session
            .state::<super::super::CoreState>()
            .borrow_mut()
            .capture_summary = None;
        let job = super::super::CORE_ADAPTER
            .session_temporal_job(
                &mut session,
                &boundaries,
                Some(&sessions),
                "second",
                None,
                None,
            )
            .unwrap()
            .unwrap();
        assert!(job().is_err());
        assert!(!root.join("landlock-session-temporal.json").exists());
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_temporal_collects_current_landlock_process_generations() {
        use crate::collectors::CollectorAdapter;
        use std::io::Write;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-process-")
                .unwrap();
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = crate::measurements::turns::TestBoundaryBoot::new(boot);
        let clock = crate::measurements::turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let boundaries: crate::measurements::turns::Boundaries = serde_json::from_value(
            serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
                "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":40}]})).unwrap();
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        sequence += 1;
        let mut body = event();
        body.extend(123u64.to_le_bytes());
        body.extend(100u64.to_le_bytes());
        bytes.extend(frame(2, 0, sequence, 30, &body));
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6]
                .copy_from_slice(&PROCESS_GENERATION_VERSION.to_le_bytes());
            offset += length;
        }
        let summary = visit_with_losses(&bytes[..], false, |_| Ok(())).unwrap();
        let mut capture = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
        capture.writer().unwrap().write_all(&bytes).unwrap();
        capture.freeze().unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        {
            let cell = session.state::<super::super::CoreState>();
            let mut state = cell.borrow_mut();
            state.enabled = true;
            state.attached = true;
            state.clock = Some(clock);
            state.capture = Some(capture);
            state.capture_summary = Some(summary);
        }
        let sessions = crate::measurements::turns::SessionTimeline::pi_root(&boundaries);
        let output = super::super::CORE_ADAPTER
            .session_temporal_job(
                &mut session,
                &boundaries,
                Some(&sessions),
                "first",
                None,
                None,
            )
            .unwrap()
            .unwrap()()
        .unwrap();
        assert_eq!(output["process_generations"]["unknown_identity"], 0);
        let generation = &output["process_generations"]["generations"][0];
        assert_eq!(generation["process_start_boottime_ns"], 100);
        assert_eq!(generation["role"], "unknown");
        assert_eq!(generation["by_session_turn"][0]["events"], 1);
        assert_eq!(
            output["turn_observation_partition"]["capture_loss"],
            "no-reported-loss"
        );
        assert_eq!(
            output["turn_observation_partition"]["by_session_turn"][0]["events"],
            1
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_temporal_publishes_landlock_lifecycle_evidence() {
        use crate::collectors::CollectorAdapter;
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-landlock-lifecycle-")
                .unwrap();
        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = crate::measurements::turns::TestBoundaryBoot::new(boot);
        let clock = crate::measurements::turns::KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let boundaries: crate::measurements::turns::Boundaries = serde_json::from_value(
            serde_json::json!({"schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
                "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
                "completed":true,"turn_end_events":1,"total_turns":1,
                "turns":[{"index":1,"start_ns":10,"end_ns":40}]})).unwrap();
        let (bytes, _) = lifecycle_stream();
        let summary = visit_with_losses(&bytes[..], false, |_| Ok(())).unwrap();
        let target = summary.target.unwrap();
        let target = crate::measurements::ProcessIdentity {
            pid: target.pid,
            start_time_ticks: target.start_ticks,
        };
        let mut capture = crate::evidence::Capture::create(&root.join("landlock.stdout")).unwrap();
        let mut stderr = crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap();
        capture.writer().unwrap().write_all(&bytes).unwrap();
        capture.freeze().unwrap();
        stderr.freeze().unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.set_test_measurement_target(target);
        {
            let cell = session.state::<super::super::CoreState>();
            let mut state = cell.borrow_mut();
            state.enabled = true;
            state.attached = true;
            state.clock = Some(clock);
            state.consistency_admission = Some(
                crate::measurements::capture_consistency::Admission::fixture(
                    target,
                    "attempt-1",
                    "first",
                ),
            );
        }
        let mut completion = crate::measurements::ProducerCompletion::test_completed(
            std::process::ExitStatus::from_raw(0),
        );
        completion.guardian_cleanup_confirmed = Some(true);
        let context = crate::collectors::ProcessContext::from_completion(
            "landlock",
            &completion,
            ["", ""],
            [&capture, &stderr],
        );
        super::super::CORE_ADAPTER
            .process(&mut session, &context)
            .unwrap();
        let sessions = crate::measurements::turns::SessionTimeline::pi_root(&boundaries);
        let output = super::super::CORE_ADAPTER
            .session_temporal_job(
                &mut session,
                &boundaries,
                Some(&sessions),
                "first",
                None,
                None,
            )
            .unwrap()
            .unwrap()()
        .unwrap();
        let evidence = &output["process_lifecycle"];
        assert!(crate::measurements::capture_consistency::matches(
            &output["controller_consistency"],
            "landlock",
            &evidence["capture_receipt"],
            &serde_json::json!({"task":{"attempt_id":"attempt-1"},
                "session_temporal_publication":"first"})
        ));
        crate::measurements::capture_consistency::Admission::fixture(target, "attempt-1", "first")
            .publish(&root, "landlock")
            .unwrap();
        let mut timeline = serde_json::to_value(&sessions).unwrap();
        timeline["publication"] = serde_json::json!("first");
        let run = serde_json::json!({"task":{"attempt_id":"attempt-1"},
            "agent_temporal_schema":1,"session_temporal_publication":"first",
            "agent_temporal_timeline":timeline,
            "agent_temporal_observations":{"landlock":output}});
        crate::measurements::write_json(&root.join("agent-turns.json"), &boundaries).unwrap();
        crate::measurements::write_json(
            &root.join("turn-measurements.json"),
            &serde_json::json!({"session_temporal_publication":"first",
                "clock_domain":boundaries.clock_domain,
                "collectors":{"landlock":{"status":"unavailable",
                    "source_evidence":{"clock_domain":boundaries.clock_domain}}}}),
        )
        .unwrap();
        let (documents, html) =
            crate::compare::test_capture_consistency_report(&root, &run).unwrap();
        assert_eq!(
            documents["landlock-session-temporal"]["controller_consistency"]["status"],
            "matched-retained-raw-and-run"
        );
        assert!(html.contains("Controller capture receipt matches this run"));
        for replacement in [false, true] {
            let path = root.join("landlock-capture-admission.json");
            let original = std::fs::read(&path).unwrap();
            let documents =
                crate::compare::test_capture_consistency_report_with_hook(&root, &run, || {
                    if replacement {
                        std::fs::rename(&path, root.join("landlock-admission-old")).unwrap();
                        std::fs::write(&path, &original).unwrap();
                    } else {
                        let mut changed = original.clone();
                        changed[0] ^= 1;
                        std::fs::write(&path, changed).unwrap();
                    }
                })
                .unwrap();
            assert_eq!(
                documents["landlock-session-temporal"]["controller_consistency"]["status"],
                "unavailable"
            );
            std::fs::remove_file(&path).unwrap();
            if replacement {
                std::fs::rename(root.join("landlock-admission-old"), &path).unwrap();
            } else {
                std::fs::write(&path, original).unwrap();
            }
        }
        let mut legacy = run.clone();
        legacy["agent_temporal_observations"]["landlock"]
            .as_object_mut()
            .unwrap()
            .remove("controller_consistency");
        let (documents, html) =
            crate::compare::test_capture_consistency_report(&root, &legacy).unwrap();
        assert!(
            documents["landlock-session-temporal"]
                .get("controller_consistency")
                .is_none()
        );
        assert!(!html.contains("Controller capture receipt matches this run"));
        let mut stale = run.clone();
        stale["task"]["attempt_id"] = serde_json::json!("other");
        let (documents, html) =
            crate::compare::test_capture_consistency_report(&root, &stale).unwrap();
        assert_eq!(
            documents["landlock-session-temporal"]["controller_consistency"]["status"],
            "unavailable"
        );
        assert!(!html.contains("Controller capture receipt matches this run"));
        std::fs::remove_file(root.join("landlock-capture-admission.json")).unwrap();
        let (documents, _) = crate::compare::test_capture_consistency_report(&root, &run).unwrap();
        assert_eq!(
            documents["landlock-session-temporal"]["controller_consistency"]["status"],
            "unavailable"
        );
        std::fs::write(root.join("landlock-capture-admission.json"), b"malformed").unwrap();
        let (documents, _) = crate::compare::test_capture_consistency_report(&root, &run).unwrap();
        assert_eq!(
            documents["landlock-session-temporal"]["controller_consistency"]["status"],
            "unavailable"
        );
        std::fs::remove_file(root.join("landlock-capture-admission.json")).unwrap();
        crate::measurements::capture_consistency::Admission::fixture(target, "attempt-1", "first")
            .publish(&root, "landlock")
            .unwrap();
        let mut changed = run.clone();
        changed["agent_temporal_observations"]["landlock"]["process_lifecycle"]["capture_receipt"]
            ["raw_sha256"] = serde_json::json!("c".repeat(64));
        let (documents, _) =
            crate::compare::test_capture_consistency_report(&root, &changed).unwrap();
        assert_eq!(
            documents["landlock-session-temporal"]["controller_consistency"]["status"],
            "unavailable"
        );
        assert_eq!(evidence["observed_forks"], 1);
        assert_eq!(evidence["observed_exits"], 1);
        assert_eq!(evidence["records"][0]["parent"]["tgid"], 42);
        assert_eq!(
            evidence["records"][0]["child"]["process_start_boottime_ns"],
            1_240_000_000u64
        );
        assert_eq!(evidence["records"][1]["kind"], "exit");
        assert_eq!(evidence["exec_events"], "unavailable");
        let summary = visit_with_losses(&bytes[..], false, |_| Ok(())).unwrap();
        let target = summary.target.unwrap();
        let analysis = serde_json::json!({"raw_capture_sha256":format!("{:x}",
            sha2::digest::Output::<sha2::Sha256>::from(summary.sha256)),
            "raw_target":{"pid":target.pid,"start_time_ticks":target.start_ticks,
                "attach":target.attach,"ticks_per_second":target.ticks_per_second}});
        let matches = |analysis: &serde_json::Value, evidence: &serde_json::Value| {
            let Ok(Some(mut raw)) = crate::compare::open_landlock_capture(&root) else {
                return false;
            };
            super::super::lifecycle_capture_matches(&root, &mut raw, analysis, evidence)
        };
        assert!(matches(&analysis, evidence));
        let mut no_receipt = evidence.clone();
        no_receipt
            .as_object_mut()
            .unwrap()
            .remove("capture_receipt");
        assert!(!matches(&analysis, &no_receipt));
        let mut forged_receipt = evidence.clone();
        forged_receipt["capture_receipt"]["extra"] = serde_json::json!(true);
        assert!(!matches(&analysis, &forged_receipt));
        for field in [
            "raw_sha256",
            "raw_bytes",
            "attempt_identity",
            "boot_identity",
            "pid_namespace",
            "capture_identity",
        ] {
            let mut changed = evidence.clone();
            changed["capture_receipt"][field] = serde_json::json!("incorrect");
            assert!(!matches(&analysis, &changed), "{field}");
        }
        for field in [
            "attempt_identity",
            "boot_identity",
            "pid_namespace",
            "capture_identity",
            "join_qualification",
        ] {
            let mut changed = evidence.clone();
            changed[field] = serde_json::json!("known");
            assert!(!matches(&analysis, &changed), "{field}");
        }
        let mut changed = evidence.clone();
        changed["records"][0]["child"]["tid"] = serde_json::json!(999);
        assert!(!matches(&analysis, &changed));
        let mut wrong_analysis = analysis.clone();
        wrong_analysis["raw_target"]["pid"] = serde_json::json!(999);
        assert!(!matches(&wrong_analysis, evidence));
        let path = root.join("landlock.stdout");
        let old = root.join("landlock.previous.stdout");
        let mut opened = crate::compare::open_landlock_capture(&root)
            .unwrap()
            .unwrap();
        std::fs::rename(&path, &old).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(!super::super::lifecycle_capture_matches(
            &root,
            &mut opened,
            &analysis,
            evidence
        ));
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&old, &path).unwrap();
        let mut opened = crate::compare::open_landlock_capture(&root)
            .unwrap()
            .unwrap();
        assert!(!super::super::lifecycle_capture_matches_with_hook(
            &root,
            &mut opened,
            &analysis,
            evidence,
            || {
                std::fs::rename(&path, &old).unwrap();
                std::fs::write(&path, &bytes).unwrap();
            },
        ));
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&old, &path).unwrap();
        let mut opened = crate::compare::open_landlock_capture(&root)
            .unwrap()
            .unwrap();
        assert!(!super::super::lifecycle_capture_matches_with_hook(
            &root,
            &mut opened,
            &analysis,
            evidence,
            || {
                let mut changed = bytes.clone();
                let last = changed.len() - 1;
                changed[last] ^= 1;
                std::fs::write(&path, changed).unwrap();
            },
        ));
        std::fs::write(&path, &bytes).unwrap();
        std::fs::write(root.join("landlock.stdout"), &bytes[..bytes.len() - 1]).unwrap();
        assert!(!matches(&analysis, evidence));
        std::fs::remove_file(root.join("landlock.stdout")).unwrap();
        assert!(!matches(&analysis, evidence));
        std::os::unix::fs::symlink("missing", root.join("landlock.stdout")).unwrap();
        assert!(!matches(&analysis, evidence));
        std::fs::remove_file(root.join("landlock.stdout")).unwrap();
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn lifecycle_stream() -> (Vec<u8>, usize) {
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = frame(1, 0, 1, 1, &identity);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let fork_offset = bytes.len();
        let mut fork = [0u8; LIFECYCLE_BYTES];
        for (offset, value) in [(0, 1u32), (4, 42), (8, 42), (12, 43), (16, 43)] {
            fork[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (24, 123u64),
            (32, 124),
            (40, 1_230_000_000),
            (48, 1_240_000_000),
            (56, 1_230_000_000),
            (64, 1_240_000_000),
            (72, 20),
        ] {
            fork[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        sequence += 1;
        bytes.extend(frame(5, 0, sequence, 21, &fork));
        let mut exit = fork;
        exit[0..4].copy_from_slice(&2u32.to_le_bytes());
        exit[4..12].fill(0);
        exit[24..32].fill(0);
        exit[40..48].fill(0);
        exit[56..64].fill(0);
        exit[72..80].copy_from_slice(&22u64.to_le_bytes());
        sequence += 1;
        bytes.extend(frame(5, 0, sequence, 23, &exit));
        let mut final_body = [0u8; FINAL_BYTES + 8];
        final_body[FINAL_BYTES..].copy_from_slice(&1u64.to_le_bytes());
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 24, &final_body));
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&LIFECYCLE_VERSION.to_le_bytes());
            offset += length;
        }
        (bytes, fork_offset)
    }

    #[test]
    fn lifecycle_round_trips_and_rejects_malformed_or_lossy_streams() {
        let (bytes, fork_offset) = lifecycle_stream();
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let mut supervisor_lifecycle = Vec::new();
        let mut attached = bytes.clone();
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].copy_from_slice(&1u32.to_le_bytes());
        super::super::supervisor_mixed_stream(&attached[..], target, |record| {
            if let crate::measurements::SupervisorStreamRecord::Lifecycle(record) = record {
                supervisor_lifecycle.push((record.sequence, record.fork, record.child_generation));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(supervisor_lifecycle.len(), 2);
        assert!(supervisor_lifecycle[0].1);
        assert!(!supervisor_lifecycle[1].1);
        assert!(supervisor_lifecycle[0].0 < supervisor_lifecycle[1].0);
        assert_eq!(supervisor_lifecycle[0].2, supervisor_lifecycle[1].2);
        let decoded = decode(&bytes).unwrap();
        let records = decoded.lifecycle.unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].kind, LifecycleKind::Fork);
        assert_eq!(records[0].child_generation, 1_240_000_000);
        assert_eq!(records[1].kind, LifecycleKind::Exit);
        let mut visited = Vec::new();
        let summary = visit_lifecycle_with_losses(
            &bytes[..],
            false,
            |_| Ok(()),
            |record| {
                visited.push(record);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(visited, records);
        assert_eq!(
            summary.lifecycle,
            Some(LifecycleCounts { forks: 1, exits: 1 })
        );
        assert!(startup_target(&bytes).is_ok());
        for body_offset in [0, 4, 12, 20, 32, 40, 48, 56, 64, 72] {
            let mut malformed = bytes.clone();
            malformed[fork_offset + HEADER_BYTES + body_offset
                ..fork_offset + HEADER_BYTES + body_offset + 4]
                .fill(0);
            if body_offset == 20 {
                malformed[fork_offset + HEADER_BYTES + body_offset] = 1;
            }
            assert!(decode(&malformed).is_err(), "body offset {body_offset}");
            assert!(
                visit(&malformed[..], |_| Ok(())).is_err(),
                "body offset {body_offset}"
            );
        }
        let mut lossy = bytes.clone();
        let final_body = lossy.len() - (FINAL_BYTES + 8);
        lossy[final_body] = 1;
        assert!(decode(&lossy).is_err());
        assert!(visit(&lossy[..], |_| Ok(())).is_err());
        assert!(visit_with_losses(&lossy[..], true, |_| Ok(())).is_ok());
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn lifecycle_rejects_duplicate_and_conflicting_records_in_both_decoders() {
        let (bytes, fork_offset) = lifecycle_stream();
        let exit_offset = fork_offset + HEADER_BYTES + LIFECYCLE_BYTES;
        let mut duplicate = bytes.clone();
        duplicate[exit_offset + HEADER_BYTES..exit_offset + HEADER_BYTES + LIFECYCLE_BYTES]
            .copy_from_slice(
                &bytes[fork_offset + HEADER_BYTES..fork_offset + HEADER_BYTES + LIFECYCLE_BYTES],
            );
        let mut changed_generation = bytes.clone();
        changed_generation[exit_offset + HEADER_BYTES + 48..exit_offset + HEADER_BYTES + 56]
            .copy_from_slice(&1002u64.to_le_bytes());
        let mut early_exit = bytes.clone();
        early_exit[exit_offset + HEADER_BYTES + 72..exit_offset + HEADER_BYTES + 80]
            .copy_from_slice(&19u64.to_le_bytes());
        let mut mismatched_process = bytes.clone();
        mismatched_process[fork_offset + HEADER_BYTES + 64..fork_offset + HEADER_BYTES + 72]
            .copy_from_slice(&1003u64.to_le_bytes());
        for invalid in [
            duplicate,
            changed_generation,
            early_exit,
            mismatched_process,
        ] {
            assert!(decode(&invalid).is_err());
            assert!(visit(&invalid[..], |_| Ok(())).is_err());
        }
    }

    #[test]
    fn lifecycle_reused_tid_requires_receipted_loss_for_diagnostics() {
        let (bytes, fork_offset) = lifecycle_stream();
        let exit_offset = fork_offset + HEADER_BYTES + LIFECYCLE_BYTES;
        let mut reused = bytes.clone();
        reused[HEADER_BYTES + 4..HEADER_BYTES + 8].copy_from_slice(&1u32.to_le_bytes());
        reused[exit_offset + HEADER_BYTES..exit_offset + HEADER_BYTES + LIFECYCLE_BYTES]
            .copy_from_slice(
                &bytes[fork_offset + HEADER_BYTES..fork_offset + HEADER_BYTES + LIFECYCLE_BYTES],
            );
        for offset in [48, 64] {
            reused[exit_offset + HEADER_BYTES + offset..exit_offset + HEADER_BYTES + offset + 8]
                .copy_from_slice(&1_240_000_001u64.to_le_bytes());
        }
        assert!(visit_with_losses(&reused[..], true, |_| Ok(())).is_err());
        assert!(decode(&reused).is_err());
        let final_body = reused.len() - (FINAL_BYTES + 8);
        reused[final_body] = 1;
        assert_eq!(
            visit_with_losses(&reused[..], true, |_| Ok(()))
                .unwrap()
                .lifecycle_reconciliation,
            Some("unavailable-recorded-loss")
        );
        assert!(visit(&reused[..], |_| Ok(())).is_err());
        assert!(decode(&reused).is_err());
        reused[final_body] = 0;
        reused[final_body + 24] = 1;
        assert_eq!(
            visit_with_losses(&reused[..], true, |_| Ok(()))
                .unwrap()
                .lifecycle_reconciliation,
            Some("unavailable-recorded-loss")
        );
        assert!(visit(&reused[..], |_| Ok(())).is_err());
        reused[final_body + 24] = 0;
        reused[final_body + 8] = 1;
        assert!(visit_with_losses(&reused[..], true, |_| Ok(())).is_err());
    }

    #[test]
    fn lifecycle_reused_tid_must_not_precede_previous_exit() {
        let (bytes, fork_offset) = lifecycle_stream();
        let frame_bytes = HEADER_BYTES + LIFECYCLE_BYTES;
        let exit_offset = fork_offset + frame_bytes;
        let final_offset = exit_offset + frame_bytes;
        let mut reused = bytes.clone();
        let mut fork = bytes[fork_offset..exit_offset].to_vec();
        let exit_sequence = u64::from_le_bytes(
            bytes[exit_offset + 16..exit_offset + 24]
                .try_into()
                .unwrap(),
        );
        fork[16..24].copy_from_slice(&(exit_sequence + 1).to_le_bytes());
        fork[24..32].copy_from_slice(&24u64.to_le_bytes());
        for offset in [48, 64] {
            fork[HEADER_BYTES + offset..HEADER_BYTES + offset + 8]
                .copy_from_slice(&1_240_000_001u64.to_le_bytes());
        }
        fork[HEADER_BYTES + 72..HEADER_BYTES + 80].copy_from_slice(&21u64.to_le_bytes());
        reused.splice(final_offset..final_offset, fork);
        let final_offset = final_offset + frame_bytes;
        reused[final_offset + 16..final_offset + 24]
            .copy_from_slice(&(exit_sequence + 2).to_le_bytes());
        reused[final_offset + 24..final_offset + 32].copy_from_slice(&25u64.to_le_bytes());
        assert!(visit(&reused[..], |_| Ok(())).is_err());
        assert!(decode(&reused).is_err());

        let final_body = final_offset + HEADER_BYTES;
        reused[final_body] = 1;
        assert_eq!(
            visit_with_losses(&reused[..], true, |_| Ok(()))
                .unwrap()
                .lifecycle_reconciliation,
            Some("unavailable-recorded-loss")
        );
        reused[final_body] = 0;
        reused[final_offset - frame_bytes + HEADER_BYTES + 72
            ..final_offset - frame_bytes + HEADER_BYTES + 80]
            .copy_from_slice(&23u64.to_le_bytes());
        assert_eq!(
            visit(&reused[..], |_| Ok(()))
                .unwrap()
                .lifecycle_reconciliation,
            Some("no-contradiction-observed")
        );
        assert!(decode(&reused).is_ok());
    }

    #[test]
    fn lifecycle_receipted_loss_without_observed_conflict_still_disables_reconciliation() {
        let (mut bytes, _) = lifecycle_stream();
        let final_body = bytes.len() - (FINAL_BYTES + 8);
        for offset in [0, 24] {
            bytes[final_body + offset] = 1;
            let summary = visit_with_losses(&bytes[..], true, |_| Ok(())).unwrap();
            assert_eq!(
                summary.lifecycle_reconciliation,
                Some("unavailable-recorded-loss")
            );
            assert!(visit(&bytes[..], |_| Ok(())).is_err());
            bytes[final_body + offset] = 0;
        }
    }

    #[test]
    fn lifecycle_high_churn_preserves_partial_stream_with_explicit_limit_status() {
        let (template, fork_offset) = lifecycle_stream();
        let frame_bytes = HEADER_BYTES + LIFECYCLE_BYTES;
        let exit_offset = fork_offset + frame_bytes;
        let mut bytes = template[..fork_offset].to_vec();
        let mut sequence = u64::from_le_bytes(
            bytes[fork_offset - 40 + 16..fork_offset - 40 + 24]
                .try_into()
                .unwrap(),
        );
        for index in 0..MAX_LIFECYCLE_IDENTITIES {
            let tid = u32::try_from(index + 43).unwrap();
            let generation = 1_240_000_000 + index as u64;
            for source in [fork_offset, exit_offset] {
                let mut record = template[source..source + frame_bytes].to_vec();
                sequence += 1;
                record[16..24].copy_from_slice(&sequence.to_le_bytes());
                for offset in [12, 16] {
                    record[HEADER_BYTES + offset..HEADER_BYTES + offset + 4]
                        .copy_from_slice(&tid.to_le_bytes());
                }
                for offset in [48, 64] {
                    record[HEADER_BYTES + offset..HEADER_BYTES + offset + 8]
                        .copy_from_slice(&generation.to_le_bytes());
                }
                bytes.extend(record);
            }
        }
        let mut final_frame = template[exit_offset + frame_bytes..].to_vec();
        sequence += 1;
        final_frame[16..24].copy_from_slice(&sequence.to_le_bytes());
        bytes.extend(final_frame);
        assert!(bytes.len() < MAX_BYTES);
        let summary = visit(&bytes[..], |_| Ok(())).unwrap();
        assert_eq!(
            summary.lifecycle_reconciliation,
            Some("unavailable-identity-limit")
        );
        assert_eq!(summary.lifecycle.unwrap().forks, MAX_LIFECYCLE_IDENTITIES);
        assert_eq!(summary.lifecycle.unwrap().exits, MAX_LIFECYCLE_IDENTITIES);
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn lifecycle_unknown_live_attach_origin_remains_unknown() {
        let (bytes, fork_offset) = lifecycle_stream();
        let fork_end = fork_offset + HEADER_BYTES + LIFECYCLE_BYTES;
        let mut attached = bytes.clone();
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].copy_from_slice(&1u32.to_le_bytes());
        attached.drain(fork_offset..fork_end);
        for offset in [fork_offset, fork_offset + HEADER_BYTES + LIFECYCLE_BYTES] {
            let sequence =
                u64::from_le_bytes(attached[offset + 16..offset + 24].try_into().unwrap());
            attached[offset + 16..offset + 24].copy_from_slice(&(sequence - 1).to_le_bytes());
        }
        assert_eq!(decode(&attached).unwrap().lifecycle.unwrap().len(), 1);
        assert!(visit(&attached[..], |_| Ok(())).is_ok());
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].fill(0);
        assert!(decode(&attached).is_err());
        assert!(visit(&attached[..], |_| Ok(())).is_err());
    }

    #[test]
    fn lifecycle_live_attach_allows_delayed_birth_after_observed_child_exit() {
        let (bytes, fork_offset) = lifecycle_stream();
        let frame_bytes = HEADER_BYTES + LIFECYCLE_BYTES;
        let exit_offset = fork_offset + frame_bytes;
        let mut attached = bytes.clone();
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].copy_from_slice(&1u32.to_le_bytes());
        let fork = bytes[fork_offset..exit_offset].to_vec();
        let exit = bytes[exit_offset..exit_offset + frame_bytes].to_vec();
        attached[fork_offset..exit_offset].copy_from_slice(&exit);
        attached[exit_offset..exit_offset + frame_bytes].copy_from_slice(&fork);
        let first = u64::from_le_bytes(
            bytes[fork_offset + 16..fork_offset + 24]
                .try_into()
                .unwrap(),
        );
        attached[fork_offset + 16..fork_offset + 24].copy_from_slice(&first.to_le_bytes());
        attached[exit_offset + 16..exit_offset + 24].copy_from_slice(&(first + 1).to_le_bytes());
        let summary = visit(&attached[..], |_| Ok(())).unwrap();
        assert_eq!(
            summary.lifecycle_reconciliation,
            Some("unqualified-live-attach")
        );
        assert_eq!(
            summary.lifecycle.unwrap(),
            LifecycleCounts { forks: 1, exits: 1 }
        );
        assert!(decode(&attached).is_ok());
        attached[HEADER_BYTES + 4..HEADER_BYTES + 8].fill(0);
        assert!(visit(&attached[..], |_| Ok(())).is_err());
    }

    #[test]
    fn lifecycle_generation_ticks_must_match_even_with_recorded_loss() {
        let (bytes, fork_offset) = lifecycle_stream();
        for generation_offset in [40, 48] {
            let mut invalid = bytes.clone();
            invalid[fork_offset + HEADER_BYTES + generation_offset
                ..fork_offset + HEADER_BYTES + generation_offset + 8]
                .copy_from_slice(&1u64.to_le_bytes());
            let final_body = invalid.len() - (FINAL_BYTES + 8);
            invalid[final_body] = 1;
            assert!(visit_with_losses(&invalid[..], true, |_| Ok(())).is_err());
            assert!(decode(&invalid).is_err());
        }
        let target = TargetReceipt {
            pid: 1,
            attach: true,
            start_ticks: 1,
            ticks_per_second: u64::MAX,
        };
        let mut event = lifecycle_event(
            &bytes[fork_offset + HEADER_BYTES..fork_offset + HEADER_BYTES + LIFECYCLE_BYTES],
            1,
            21,
        )
        .unwrap();
        event.child_generation = u64::MAX;
        event.child_start_ticks = u64::MAX;
        assert!(validate_lifecycle_ticks(&event, target).is_err());
    }

    #[test]
    fn lifecycle_parent_fork_must_follow_its_own_known_fork() {
        let (bytes, fork_offset) = lifecycle_stream();
        let parent = lifecycle_event(
            &bytes[fork_offset + HEADER_BYTES..fork_offset + HEADER_BYTES + LIFECYCLE_BYTES],
            1,
            21,
        )
        .unwrap();
        let target = TargetReceipt {
            pid: 42,
            attach: false,
            start_ticks: 123,
            ticks_per_second: 100,
        };
        let mut state = LifecycleReconciler::default();
        state.observe(&parent, Some(target)).unwrap();
        let mut child_fork = parent.clone();
        child_fork.parent_tgid = 43;
        child_fork.parent_tid = 43;
        child_fork.parent_start_ticks = 124;
        child_fork.parent_generation = 1_240_000_000;
        child_fork.parent_process_generation = 1_240_000_000;
        child_fork.child_tgid = 44;
        child_fork.child_tid = 44;
        child_fork.child_start_ticks = 125;
        child_fork.child_generation = 1_250_000_000;
        child_fork.child_process_generation = 1_250_000_000;
        child_fork.timestamp_ns = 19;
        assert!(state.observe(&child_fork, Some(target)).is_err());
        child_fork.timestamp_ns = 21;
        assert!(state.observe(&child_fork, Some(target)).is_ok());
    }

    #[test]
    fn target_receipt_is_required_and_round_trips() {
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[4..8].copy_from_slice(&1u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = frame(1, 0, 1, 1, &identity);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        sequence += 1;
        let mut final_body = [0u8; FINAL_BYTES + 8];
        final_body[FINAL_BYTES..].copy_from_slice(&1u64.to_le_bytes());
        bytes.extend(frame(3, 0, sequence, sequence, &final_body));
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&TARGET_RECEIPT_VERSION.to_le_bytes());
            offset += length;
        }
        let expected = TargetReceipt {
            pid: 42,
            attach: true,
            start_ticks: 123,
            ticks_per_second: 100,
        };
        assert_eq!(startup_target(&bytes).unwrap(), expected);
        assert_eq!(decode(&bytes).unwrap().target, Some(expected));
        assert_eq!(
            visit(&bytes[..], |_| Ok(())).unwrap().target,
            Some(expected)
        );
        bytes[HEADER_BYTES + 4] = 2;
        assert!(startup_ready(&bytes).is_err());
        assert!(decode(&bytes).is_err());
        assert!(visit(&bytes[..], |_| Ok(())).is_err());
    }

    #[test]
    fn terminal_ring_poll_receipt_round_trips_in_both_decoders() {
        let mut bytes = generation_stream(123, false);
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap());
            bytes[offset + 4..offset + 6].copy_from_slice(&DRAIN_OUTCOME_VERSION.to_le_bytes());
            if kind == 2 {
                bytes.splice(offset + length..offset + length, 100u64.to_le_bytes());
                bytes[offset + 8..offset + 12]
                    .copy_from_slice(&((length + 8) as u32).to_le_bytes());
                offset += length + 8;
            } else if kind == 3 {
                bytes.extend(1u64.to_le_bytes());
                bytes[offset + 8..offset + 12]
                    .copy_from_slice(&((length + 8) as u32).to_le_bytes());
                break;
            } else {
                offset += length;
            }
        }
        assert!(startup_ready(&bytes).unwrap());
        assert_eq!(
            decode(&bytes).unwrap().integrity.terminal_ring_poll_zero,
            Some(true)
        );
        assert_eq!(
            visit(bytes.as_slice(), |_| Ok(()))
                .unwrap()
                .integrity
                .terminal_ring_poll_zero,
            Some(true)
        );
        let outcome = bytes.len() - 8;
        let terminal = bytes[bytes.len() - 88..].to_vec();
        bytes.extend(terminal);
        assert!(decode(&bytes).is_err());
        assert!(visit(bytes.as_slice(), |_| Ok(())).is_err());
        bytes.truncate(bytes.len() - 88);
        let event_generation = 32 + 33 * 40 + 32 + 88;
        bytes[event_generation] = 0;
        assert!(decode(&bytes).is_err());
        assert!(visit(bytes.as_slice(), |_| Ok(())).is_err());
        bytes[event_generation] = 100;
        for value in [0, 2, 3] {
            bytes[outcome] = value;
            assert!(decode(&bytes).is_err());
            assert!(visit(bytes.as_slice(), |_| Ok(())).is_err());
        }
        bytes[outcome] = 1;
        bytes[outcome - 16] = 1;
        assert!(decode(&bytes).is_err());
        assert!(visit(bytes.as_slice(), |_| Ok(())).is_err());
        assert_eq!(
            decode(&generation_stream(123, false))
                .unwrap()
                .integrity
                .terminal_ring_poll_zero,
            None
        );
    }

    #[test]
    fn process_generation_wire_round_trips() {
        for owner in [false, true] {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1;
            bytes.extend(matrix(&mut sequence));
            sequence += 1;
            let mut body = event();
            body[0..2].copy_from_slice(&28u16.to_le_bytes());
            if owner {
                body[0..2].copy_from_slice(&22u16.to_le_bytes());
                body[40..42].copy_from_slice(&OPERATION_ASYNC_SIGNAL.to_le_bytes());
                body[48..56].copy_from_slice(&0u64.to_le_bytes());
                body[56..64].copy_from_slice(&19u64.to_le_bytes());
            }
            body.extend(123u64.to_le_bytes());
            body.extend(100u64.to_le_bytes());
            bytes.extend(frame(2, 0, sequence, 30, &body));
            sequence += 1;
            bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
            let mut offset = 0;
            while offset < bytes.len() {
                let length =
                    u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
                bytes[offset + 4..offset + 6]
                    .copy_from_slice(&PROCESS_GENERATION_VERSION.to_le_bytes());
                offset += length;
            }
            assert!(startup_ready(&bytes).unwrap());
            let decoded = decode(&bytes).unwrap();
            let mut visited = Vec::new();
            visit(bytes.as_slice(), |event| {
                visited.push(event);
                Ok(())
            })
            .unwrap();
            assert_eq!(decoded.events, visited);
            assert_eq!(visited[0].start_boottime_ns, Some(123));
            assert_eq!(visited[0].process_start_boottime_ns, Some(100));
            let detail = visited[0]
                .captured_detail(&Inventory::bundled().unwrap())
                .unwrap();
            assert_eq!(detail["actor"]["process_start_boottime_ns"], 100);
            let usage = visited[0]
                .historical_usage(&Inventory::bundled().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(usage.actor.process_start_boottime_ns, Some(100));
            if owner {
                assert!(matches!(
                    usage.source_context,
                    SourceContext::FileOwnerSetter {
                        setter: TaskLifetime {
                            process_start_boottime_ns: Some(100),
                            ..
                        },
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn generation_wire_round_trips_and_preserves_legacy_evidence() {
        let inventory = Inventory::bundled().unwrap();
        for owner in [false, true] {
            let bytes = generation_stream(123456789, owner);
            assert!(startup_ready(&bytes).unwrap());
            let decoded = decode(&bytes).unwrap();
            let mut visited = Vec::new();
            visit(bytes.as_slice(), |event| {
                visited.push(event);
                Ok(())
            })
            .unwrap();
            assert_eq!(decoded.events, visited);
            assert_eq!(visited[0].start_boottime_ns, Some(123456789));
            let detail = visited[0].captured_detail(&inventory).unwrap();
            assert_eq!(detail["actor"]["start_boottime_ns"], 123456789);
            if owner {
                assert_eq!(detail["source_context"]["kind"], "file-owner-setter");
                assert_eq!(detail["source_context"]["actor_is_setter"], true);
            }
        }
        let mut legacy = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        legacy.extend(matrix(&mut sequence));
        sequence += 1;
        legacy.extend(frame(2, 0, sequence, 30, &event()));
        sequence += 1;
        legacy.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let event = decode(&legacy).unwrap().events.remove(0);
        assert_eq!(event.start_boottime_ns, None);
        assert!(
            event.captured_detail(&inventory).unwrap()["actor"]
                .get("start_boottime_ns")
                .is_none()
        );
    }

    #[test]
    fn generation_wire_rejects_mixed_versions_missing_and_zero_generation() {
        let good = generation_stream(123, false);
        let mut mixed = good.clone();
        mixed[HEADER_BYTES + 4..HEADER_BYTES + 6].copy_from_slice(&VERSION.to_le_bytes());
        assert!(startup_ready(&mixed).is_err());
        for bad in [
            mixed,
            generation_stream(0, false),
            good[..good.len() - 1].to_vec(),
        ] {
            assert!(decode(&bad).is_err());
            assert!(visit(bad.as_slice(), |_| Ok(())).is_err());
        }
        let event_offset =
            HEADER_BYTES + EXPECTED_HOOK_RECEIPTS * (HEADER_BYTES + HOOK_RECEIPT_BYTES);
        for offset in [12, 42, 44] {
            let mut bad = good.clone();
            bad[event_offset + HEADER_BYTES + offset] = 1;
            assert!(decode(&bad).is_err());
            assert!(visit(bad.as_slice(), |_| Ok(())).is_err());
        }
    }

    #[test]
    fn both_decoders_identify_each_nonzero_integrity_counter() {
        let names = [
            "ring_buffer_drops",
            "correlation_overflows",
            "unmatched_entries",
            "lifecycle_gaps",
            "reader_truncations",
        ];
        for (index, name) in names.iter().enumerate() {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1;
            bytes.extend(matrix(&mut sequence));
            sequence += 1;
            let mut receipt = [0u8; FINAL_BYTES];
            receipt[index * 8..index * 8 + 8].copy_from_slice(&7u64.to_le_bytes());
            bytes.extend(frame(3, 0, sequence, sequence, &receipt));
            let expected = format!("{name}=7");
            let decoded = decode(&bytes).unwrap_err();
            let streamed = visit(bytes.as_slice(), |_| Ok(())).unwrap_err();
            assert!(decoded.contains(&expected), "{decoded}");
            assert_eq!(decoded, streamed);
            assert!(decoded.contains("preserve raw capture"));
        }
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, sequence, &[0; FINAL_BYTES]));
        assert!(decode(&bytes).is_ok());
        assert!(visit(bytes.as_slice(), |_| Ok(())).is_ok());
    }

    #[test]
    fn lifecycle_cause_bitmap_is_bounded_and_never_weakens_failure() {
        for (flags, expected) in [
            (0, "unavailable (legacy receipt)"),
            ((1u64 << 63) | 1, "admission_or_exit_identity_mismatch"),
            ((1u64 << 63) | 2, "fork_missing_start"),
            ((1u64 << 63) | 4, "fork_map_update"),
            ((1u64 << 63) | 8, "residual_depth"),
            ((1u64 << 63) | 16, "residual_admitted"),
            ((1u64 << 63) | 32, "fork_parent_mismatch"),
            ((1u64 << 63) | 64, "ambiguous_exec"),
            ((1u64 << 63) | 128, "task_generation_mismatch"),
            ((1u64 << 63) | 256, "owner_registration_race"),
            (
                (1u64 << 63) | 17,
                "admission_or_exit_identity_mismatch,residual_admitted",
            ),
            (
                (1u64 << 63) | 512,
                "unrecognized Landlock lifecycle diagnostic encoding",
            ),
        ] {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1;
            bytes.extend(matrix(&mut sequence));
            sequence += 1;
            let mut receipt = [0u8; FINAL_BYTES];
            receipt[24..32].copy_from_slice(&1u64.to_le_bytes());
            receipt[40..48].copy_from_slice(&flags.to_le_bytes());
            bytes.extend(frame(3, 0, sequence, sequence, &receipt));
            let decoded = decode(&bytes).unwrap_err();
            let streamed = visit(bytes.as_slice(), |_| Ok(())).unwrap_err();
            if flags & !(1u64 << 63 | 511) == 0 {
                assert!(decoded.contains("lifecycle_gaps=1"));
            }
            assert!(decoded.contains(expected), "{decoded}");
            assert_eq!(decoded, streamed);
        }
    }

    #[test]
    fn failed_capture_diagnostic_requires_matching_target_and_valid_receipt() {
        let (mut bytes, _) = lifecycle_stream();
        let final_offset = bytes.len() - HEADER_BYTES - FINAL_BYTES - 8;
        bytes[final_offset + HEADER_BYTES + 24..final_offset + HEADER_BYTES + 32]
            .copy_from_slice(&1u64.to_le_bytes());
        bytes[final_offset + HEADER_BYTES + 40..final_offset + HEADER_BYTES + 48]
            .copy_from_slice(&((1u64 << 63) | 16).to_le_bytes());
        let value =
            super::super::failed_capture_diagnostic(bytes.as_slice(), 42, 123, false).unwrap();
        assert_eq!(value["integrity"]["lifecycle_gaps"], 1);
        assert_eq!(
            value["lifecycle_causes"],
            serde_json::json!(["residual_admitted"])
        );
        assert_eq!(value["status"], "recorded-unverified");
        assert!(super::super::failed_capture_diagnostic(bytes.as_slice(), 43, 123, false).is_err());
        assert!(super::super::failed_capture_diagnostic(bytes.as_slice(), 42, 123, true).is_err());
        assert!(
            super::super::failed_capture_diagnostic(&bytes[..bytes.len() - 1], 42, 123, false)
                .is_err()
        );
        bytes[final_offset + HEADER_BYTES + 40..final_offset + HEADER_BYTES + 48]
            .copy_from_slice(&((1u64 << 63) | 512).to_le_bytes());
        assert!(super::super::failed_capture_diagnostic(bytes.as_slice(), 42, 123, false).is_err());
    }

    #[test]
    fn failed_landlock_real_capture_diagnostic_when_supplied() {
        let Some(directory) = std::env::var_os("ASB_TEST_LANDLOCK_FAILURE_CAPTURE") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        let target: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.join("execution-target.json")).unwrap(),
        )
        .unwrap();
        let pid = u32::try_from(target["host_pid"].as_u64().unwrap()).unwrap();
        let ticks = target["start_time_ticks"].as_u64().unwrap();
        let capture = std::fs::File::open(directory.join("landlock.stdout")).unwrap();
        let value = super::super::failed_capture_diagnostic(
            std::io::BufReader::new(capture),
            pid,
            ticks,
            false,
        )
        .unwrap();
        assert_eq!(value["integrity"]["lifecycle_gaps"], 1);
        assert_eq!(
            value["lifecycle_causes"],
            serde_json::json!(["residual_admitted"])
        );
        assert_eq!(value["status"], "recorded-unverified");
    }

    #[test]
    fn lifecycle_diagnostics_reject_contradictory_or_unknown_zero_gap_receipts() {
        for (flags, valid) in [
            (0, true),
            (1u64 << 63, true),
            ((1u64 << 63) | 1, false),
            (1, false),
            ((1u64 << 63) | 128, false),
        ] {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1;
            bytes.extend(matrix(&mut sequence));
            sequence += 1;
            let mut receipt = [0u8; FINAL_BYTES];
            receipt[40..48].copy_from_slice(&flags.to_le_bytes());
            bytes.extend(frame(3, 0, sequence, sequence, &receipt));
            let decoded = decode(&bytes).map(|_| ());
            let streamed = visit(bytes.as_slice(), |_| Ok(())).map(|_| ());
            assert_eq!(decoded.is_ok(), valid, "flags={flags}");
            assert_eq!(decoded, streamed);
        }
    }

    #[test]
    fn decodes_only_complete_ordered_fixed_width_streams() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        sequence += 1;
        bytes.extend(frame(2, 0, sequence, 30, &event()));
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.events.len(), 1);
        assert_eq!(stream.hooks.len(), EXPECTED_HOOK_RECEIPTS);
        assert_eq!(
            stream.hooks[6],
            HookReceipt {
                hook_id: 7,
                status: HookStatus::Attached,
                generic_dispatcher: 0,
            }
        );
        assert_eq!(stream.events[0].hook_id, 7);
        assert_eq!(stream.events[0].outcome, -13);
        assert_eq!(stream.events[0].operation, 1);
        assert_eq!(stream.events[0].values[0], 12);
        assert_eq!(
            stream.events[0].operation(),
            Some(Operation::Capability(12))
        );
        assert_eq!(stream.integrity.ring_buffer_drops, 0);
    }

    #[test]
    fn capability_preflight_rejection_is_not_an_absent_hook() {
        let make_stream = |status| {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1u64;
            for id in 1..=EXPECTED_HOOK_RECEIPTS as u16 {
                sequence += 1;
                bytes.extend(frame(
                    4,
                    0,
                    sequence,
                    sequence,
                    &hook(id, if id == 29 { status } else { 1 }),
                ));
            }
            sequence += 1;
            bytes.extend(frame(3, 0, sequence, sequence, &[0; FINAL_BYTES]));
            bytes
        };
        let absent = make_stream(2);
        assert!(startup_ready(&absent).unwrap());
        assert_eq!(
            decode(&absent).unwrap().hooks[28].status,
            HookStatus::Unsupported
        );
        let incompatible = make_stream(4);
        assert!(startup_ready(&incompatible).is_err());
        assert_eq!(
            decode(&incompatible).unwrap().hooks[28].status,
            HookStatus::VerifierRejected
        );
    }

    #[test]
    fn generic_dispatcher_receipts_bind_only_matching_fallback_events() {
        let make_stream = |receipt_hook: u16, status: u8, fallback: u8, event_hook: u16| {
            let mut bytes = frame(1, 0, 1, 1, &[]);
            let mut sequence = 1u64;
            for id in 1..=EXPECTED_HOOK_RECEIPTS as u16 {
                let mut receipt = hook(id, if id == receipt_hook { status } else { 1 });
                if id == receipt_hook {
                    receipt[3] = fallback;
                }
                sequence += 1;
                bytes.extend(frame(4, 0, sequence, sequence, &receipt));
            }
            let mut payload = event();
            payload[0..2].copy_from_slice(&event_hook.to_le_bytes());
            if event_hook == 38 {
                payload[40..42].copy_from_slice(&OPERATION_NAMESPACE_COPY.to_le_bytes());
                payload[48..56].copy_from_slice(&0x4000_0000u64.to_le_bytes());
            }
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &payload));
            sequence += 1;
            bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
            bytes
        };
        let bytes = make_stream(28, 2, 1, 34);
        assert!(startup_ready(&bytes).unwrap());
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.hooks[27].generic_dispatcher, 1);
        let usage = stream.events[0]
            .usage(&Inventory::bundled().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(usage.generic_probe.as_deref(), Some("security_capable"));
        assert!(decode(&make_stream(28, 2, 0, 34)).is_err());
        assert!(decode(&make_stream(28, 1, 1, 34)).is_err());
        assert!(decode(&make_stream(32, 2, 1, 34)).is_err());
        assert!(decode(&make_stream(28, 2, 1, 28)).is_err());
        assert!(decode(&make_stream(28, 2, 2, 34)).is_err());
        assert!(decode(&make_stream(28, 2, 3, 34)).is_err());
        assert!(decode(&make_stream(28, 2, 4, 34)).is_err());
        assert!(visit(make_stream(28, 2, 1, 34).as_slice(), |_| Ok(())).is_ok());
        assert!(visit(make_stream(28, 2, 2, 34).as_slice(), |_| Ok(())).is_err());
        assert!(visit(make_stream(28, 2, 1, 28).as_slice(), |_| Ok(())).is_err());
        for fallback in [2, 3] {
            let stream = decode(&make_stream(28, 2, fallback, 7)).unwrap();
            assert_eq!(stream.hooks[27].generic_dispatcher, fallback);
            assert_eq!(stream.events[0].hook_id, 7);
        }
        let bytes = make_stream(32, 2, 1, 38);
        let stream = decode(&bytes).unwrap();
        assert_eq!(stream.hooks[31].status, HookStatus::Unsupported);
        assert_eq!(stream.hooks[31].generic_dispatcher, 1);
        assert!(visit(bytes.as_slice(), |_| Ok(())).is_ok());
        assert!(decode(&make_stream(32, 2, 0, 38)).is_err());
        assert!(decode(&make_stream(32, 1, 1, 38)).is_err());
        assert!(decode(&make_stream(32, 2, 2, 38)).is_err());
        assert!(decode(&make_stream(33, 2, 1, 38)).is_err());
        let mut bad_payload = bytes.clone();
        let event_start =
            HEADER_BYTES + EXPECTED_HOOK_RECEIPTS * (HEADER_BYTES + HOOK_RECEIPT_BYTES);
        bad_payload[event_start + HEADER_BYTES + 40..event_start + HEADER_BYTES + 42]
            .copy_from_slice(&OPERATION_NAMESPACE.to_le_bytes());
        assert!(decode(&bad_payload).is_err());
        assert!(visit(bad_payload.as_slice(), |_| Ok(())).is_err());
        let mut bad_flags = bytes.clone();
        bad_flags[event_start + HEADER_BYTES + 48..event_start + HEADER_BYTES + 56]
            .copy_from_slice(&0x8000_0000u64.to_le_bytes());
        assert!(decode(&bad_flags).is_err());
        assert!(visit(bad_flags.as_slice(), |_| Ok(())).is_err());
        bad_flags[event_start + HEADER_BYTES + 48..event_start + HEADER_BYTES + 56]
            .copy_from_slice(&0x1000_0000u64.to_le_bytes());
        assert!(decode(&bad_flags).is_err());
        assert!(visit(bad_flags.as_slice(), |_| Ok(())).is_err());
        bad_flags[event_start + HEADER_BYTES + 48..event_start + HEADER_BYTES + 56]
            .copy_from_slice(&0x0200_0000u64.to_le_bytes());
        assert!(decode(&bad_flags).is_ok());
        assert!(visit(bad_flags.as_slice(), |_| Ok(())).is_ok());
        let mut event = stream.events[0].clone();
        event.operation = OPERATION_NAMESPACE_COPY;
        event.values[0] = 0x4000_0000;
        let detail = event
            .captured_detail(&Inventory::bundled().unwrap())
            .unwrap();
        assert_eq!(detail["operation_attributes"]["source"], "copy_namespaces");
        assert_eq!(
            detail["operation_attributes"]["namespace_flags"],
            0x4000_0000u64
        );
        assert_eq!(detail["result_semantics"], "namespace-copy-function-return");
        assert_eq!(detail["classification"], "unavailable");
        assert!(!event.classification_unqualified(&Inventory::bundled().unwrap()));
        assert!(
            event
                .usage(&Inventory::bundled().unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn production_decoder_accepts_more_than_old_event_limit_and_rejects_excess() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let body = event();
        for _ in 0..MAX_EVENTS {
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &body));
        }
        let mut over_limit = bytes.clone();
        over_limit.extend(frame(2, 0, sequence + 1, 30, &body));
        over_limit.extend(frame(3, 0, sequence + 2, 31, &[0; FINAL_BYTES]));
        assert!(
            decode(&over_limit)
                .unwrap_err()
                .contains("event limit exceeded")
        );
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.events.len(), MAX_EVENTS);
        assert_eq!(decoded.events.last().unwrap().sequence, sequence - 1);
    }

    #[test]
    fn streaming_decoder_processes_large_stream_and_rejects_invalid_receipts() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let body = event();
        for _ in 0..100_001 {
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &body));
        }
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let mut visited = 0usize;
        let summary = visit(bytes.as_slice(), |event| {
            visited += 1;
            assert_eq!(event.sequence, visited as u64 + 34);
            Ok(())
        })
        .unwrap();
        assert_eq!(summary.event_count, 100_001);
        assert_eq!(visited, 100_001);
        assert_eq!(summary.hooks.len(), EXPECTED_HOOK_RECEIPTS);
        // A valid same-length event mutation must not compare equal merely
        // because counts, hook receipts, and final integrity still match.
        let event_start =
            HEADER_BYTES + EXPECTED_HOOK_RECEIPTS * (HEADER_BYTES + HOOK_RECEIPT_BYTES);
        bytes[event_start + HEADER_BYTES + 2] ^= 1;
        let changed = visit(bytes.as_slice(), |_| Ok(())).unwrap();
        assert_eq!(summary.event_count, changed.event_count);
        assert_eq!(summary.hooks, changed.hooks);
        assert_eq!(summary.integrity, changed.integrity);
        assert_ne!(summary.sha256, changed.sha256);
        bytes[event_start + HEADER_BYTES + 2] ^= 1;
        assert!(visit(&bytes[..bytes.len() - 1], |_| Ok(())).is_err());
        let last = bytes.len() - FINAL_BYTES;
        bytes[last] = 1;
        assert!(
            visit(bytes.as_slice(), |_| Ok(()))
                .unwrap_err()
                .contains("integrity")
        );
        bytes[last] = 0;
        bytes[16] = 2;
        assert!(
            visit(bytes.as_slice(), |_| Ok(()))
                .unwrap_err()
                .contains("sequence")
        );
    }

    #[test]
    fn supervisor_stream_limit_is_separate_and_retains_integrity_checks() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let body = event();
        for _ in 0..10 {
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &body));
        }
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let inspect = |limit| {
            visit_with_marker_limit(
                bytes.as_slice(),
                true,
                limit as u64,
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
            )
        };
        assert_eq!(inspect(bytes.len()).unwrap().event_count, 10);
        assert!(
            inspect(bytes.len() - 1)
                .unwrap_err()
                .contains("evidence bound")
        );
        assert!(
            visit_supervisor(
                &bytes[..bytes.len() - 1],
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(())
            )
            .is_err()
        );
    }

    #[test]
    fn supervisor_stream_accepts_over_legacy_bound_without_buffering_events() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let body = event();
        while bytes.len() <= MAX_BYTES {
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &body));
        }
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        assert!(
            visit(bytes.as_slice(), |_| Ok(()))
                .unwrap_err()
                .contains("evidence bound")
        );
        let mut observed = 0usize;
        let summary = visit_supervisor(
            bytes.as_slice(),
            |_| {
                observed += 1;
                Ok(())
            },
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(summary.event_count, observed);
        assert!(observed > 100_000);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_large_capture_survives_production_processing_and_rejects_loss() {
        use crate::collectors::CollectorAdapter;
        use std::io::Write;
        use std::os::unix::process::ExitStatusExt;

        let root = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-landlock-supervisor-large-",
        )
        .unwrap();
        let target = crate::measurements::ProcessIdentity {
            pid: 42,
            start_time_ticks: 123,
        };
        let mut identity = [0u8; 24];
        identity[0..4].copy_from_slice(&42u32.to_le_bytes());
        identity[4..8].copy_from_slice(&1u32.to_le_bytes());
        identity[8..16].copy_from_slice(&123u64.to_le_bytes());
        identity[16..24].copy_from_slice(&100u64.to_le_bytes());
        let mut bytes = frame(1, 0, 1, 1, &identity);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let mut body = event();
        body.extend(1_230_000_000u64.to_le_bytes());
        body.extend(1_230_000_000u64.to_le_bytes());
        while bytes.len() <= MAX_BYTES {
            sequence += 1;
            bytes.extend(frame(2, 0, sequence, 30, &body));
        }
        sequence += 1;
        let mut final_body = [0u8; FINAL_BYTES + 8];
        final_body[FINAL_BYTES..].copy_from_slice(&1u64.to_le_bytes());
        let final_offset = bytes.len();
        bytes.extend(frame(3, 0, sequence, 31, &final_body));
        let mut offset = 0;
        while offset < bytes.len() {
            let length =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            bytes[offset + 4..offset + 6].copy_from_slice(&TARGET_RECEIPT_VERSION.to_le_bytes());
            offset += length;
        }
        let stdout = root.join("landlock.stdout");
        let mut capture = crate::evidence::Capture::create(&stdout).unwrap();
        capture.writer().unwrap().write_all(&bytes).unwrap();
        capture.freeze().unwrap();
        let mut stderr = crate::evidence::Capture::create(&root.join("landlock.stderr")).unwrap();
        stderr.freeze().unwrap();
        let mut session =
            crate::measurements::Session::start_with_collectors(&root, &[], None).unwrap();
        session.set_test_measurement_target(target);
        session.set_supervisor_settlement_deadline(
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        {
            let state = session.state::<super::super::CoreState>();
            let mut state = state.borrow_mut();
            state.attach = true;
            state.attached = true;
            state.clock = crate::measurements::turns::KernelMonotonicClock::from_recorded_domain(
                "a".repeat(64),
                0,
                0,
            );
            state.capture_quota = Some(128 * 1024 * 1024);
        }
        let status = std::process::ExitStatus::from_raw(0);
        let context = crate::collectors::ProcessContext::new(
            "landlock",
            &status,
            ["", ""],
            [&capture, &stderr],
        );
        let result = super::super::CORE_ADAPTER
            .process(&mut session, &context)
            .unwrap();
        assert_eq!(
            result.metrics["landlock.captured_events"],
            (sequence - 2 - EXPECTED_HOOK_RECEIPTS as u64) as f64
        );
        assert!(stdout.exists());
        assert!(!root.join("landlock-hook-details").exists());

        // A structurally valid stream is not evidence that the collector was
        // actually attached or that its timestamps share the required clock.
        {
            let state = session.state::<super::super::CoreState>();
            state.borrow_mut().attached = false;
        }
        assert!(
            super::super::CORE_ADAPTER
                .process(&mut session, &context)
                .is_err()
        );
        {
            let state = session.state::<super::super::CoreState>();
            let mut state = state.borrow_mut();
            state.attached = true;
            state.clock = None;
        }
        assert!(
            super::super::CORE_ADAPTER
                .process(&mut session, &context)
                .is_err()
        );
        {
            let state = session.state::<super::super::CoreState>();
            state.borrow_mut().clock =
                crate::measurements::turns::KernelMonotonicClock::from_recorded_domain(
                    "a".repeat(64),
                    0,
                    0,
                );
        }

        // The hook matrix must not silently accept failed attachment.
        let hook_status = (HEADER_BYTES + identity.len()) + HEADER_BYTES + 2;
        let previous = bytes[hook_status];
        bytes[hook_status] = 3;
        assert!(
            super::super::supervisor_hook_totals(bytes.as_slice(), target)
                .unwrap_err()
                .contains("attachment is incomplete")
        );
        bytes[hook_status] = previous;

        // A final reader-loss receipt invalidates the entire optional observation.
        bytes[final_offset + HEADER_BYTES..final_offset + HEADER_BYTES + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        let mut lost = crate::evidence::Capture::create(&root.join("lost.stdout")).unwrap();
        lost.writer().unwrap().write_all(&bytes).unwrap();
        lost.freeze().unwrap();
        let context =
            crate::collectors::ProcessContext::new("landlock", &status, ["", ""], [&lost, &stderr]);
        assert!(
            super::super::CORE_ADAPTER
                .process(&mut session, &context)
                .err()
                .expect("recorded loss must fail processing")
                .contains("integrity losses")
        );
        drop(session);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_accepts_supported_receipts_before_process_release() {
        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        assert!(startup_ready(&bytes).unwrap());

        // Receipt timestamps are binary, not UTF-8 diagnostics.  A valid
        // high byte must remain valid through the startup path.
        bytes[31] = 0xff;
        assert!(startup_ready(&bytes).unwrap());

        let unsupported_offset = HEADER_BYTES
            + (EXPECTED_HOOK_RECEIPTS - 1) * (HEADER_BYTES + HOOK_RECEIPT_BYTES)
            + HEADER_BYTES
            + 2;
        bytes[unsupported_offset] = 2;
        assert!(startup_ready(&bytes).unwrap());

        let incomplete = &bytes[..bytes.len() - (HEADER_BYTES + HOOK_RECEIPT_BYTES)];
        assert!(!startup_ready(incomplete).unwrap());

        let mut rejected = bytes;
        let status_offset = HEADER_BYTES + (HOOK_RECEIPT_BYTES + HEADER_BYTES) + 2;
        rejected[status_offset] = 3;
        assert!(startup_ready(&rejected).is_err());
    }

    #[test]
    fn rejects_loss_ambiguity_and_payload_forgery() {
        let mut missing = frame(1, 0, 1, 1, &[]);
        missing.extend(frame(4, 0, 2, 2, &hook(1, 1)));
        missing.extend(frame(3, 0, 3, 2, &[0; FINAL_BYTES]));
        assert!(decode(&missing).is_err());
        let mut wrong_body = frame(1, 0, 1, 1, &[]);
        wrong_body.extend(frame(4, 0, 2, 2, &[0; 3]));
        assert!(decode(&wrong_body).is_err());
        let mut no_final = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        no_final.extend(matrix(&mut sequence));
        sequence += 1;
        no_final.extend(frame(2, 0, sequence, 30, &event()));
        assert!(decode(&no_final).is_err());
        let mut wrong_stream = frame(1, 1, 1, 1, &[]);
        wrong_stream.extend(matrix(&mut 1));
        assert!(decode(&wrong_stream).is_err());
        let mut loss = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        loss.extend(matrix(&mut sequence));
        sequence += 1;
        let mut nonzero_integrity = [0; FINAL_BYTES];
        nonzero_integrity[..8].copy_from_slice(&1u64.to_le_bytes());
        loss.extend(frame(3, 0, sequence, 31, &nonzero_integrity));
        assert!(decode(&loss).is_err());
    }

    #[test]
    fn decodes_a_bounded_ipv4_network_operation_for_classification() {
        let event = Event {
            stream: 0,
            sequence: 1,
            monotonic_ns: 2,
            hook_id: 20,
            outcome: 0,
            pid: 3,
            tid: 4,
            start_ticks: 5,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 6,
            exit_ns: 7,
            operation: OPERATION_NETWORK_CONNECT,
            values: [
                2 | (6 << 16) | (1 << 32),
                2 | (443 << 16) | (0x0100_007f << 32),
                0,
                1,
            ],
        };
        assert_eq!(
            event.operation(),
            Some(Operation::Network {
                operation: NetworkOperation::Connect,
                family: 2,
                protocol: 6,
                socket_type: 1,
                address: Address::Ipv4 {
                    unspecified: false,
                    any: false,
                },
                local_port: 0,
                fast_open: false,
            })
        );
    }

    #[test]
    fn decodes_typed_filesystem_mutations_without_path_data() {
        let base = Event {
            stream: 0,
            sequence: 1,
            monotonic_ns: 2,
            hook_id: 7,
            outcome: 0,
            pid: 3,
            tid: 4,
            start_ticks: 5,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 6,
            exit_ns: 7,
            operation: OPERATION_MAKE,
            values: [0o040755, 0, 0, 0],
        };
        assert_eq!(
            base.operation(),
            Some(Operation::Make {
                mode: 0o040755,
                device: 0,
            })
        );

        let remove = Event {
            hook_id: 13,
            operation: OPERATION_REMOVE,
            values: [0, 0, 0, 0],
            ..base.clone()
        };
        assert_eq!(
            remove.operation(),
            Some(Operation::Remove { directory: false })
        );

        let refer = Event {
            hook_id: 9,
            operation: OPERATION_REFER,
            values: [0o100644 | (11 << 32), 0o040755 | (12 << 32), 6, 7],
            ..base.clone()
        };
        assert_eq!(
            refer.operation(),
            Some(Operation::Refer {
                source_mode: 0o100644,
                source_device: 11,
                destination_mode: Some(0o040755),
                destination_device: 12,
                same_parent: true,
                rename: true,
                exchange: true,
                whiteout: true,
            })
        );

        let topology = Event {
            hook_id: 14,
            operation: OPERATION_TOPOLOGY,
            values: [0; 4],
            ..base.clone()
        };
        assert_eq!(topology.operation(), Some(Operation::Topology("sb_mount")));

        let unix = Event {
            hook_id: 18,
            operation: OPERATION_RESOLVE_UNIX,
            values: [1, 0, 0, 0],
            ..base
        };
        assert_eq!(
            unix.operation(),
            Some(Operation::ResolveUnix { coredump: true })
        );

        let capset = Event {
            hook_id: 29,
            operation: OPERATION_CAPSET,
            values: [4, 1, 2, 0],
            ..unix.clone()
        };
        assert_eq!(
            capset.operation(),
            Some(Operation::Capset {
                inheritable: 4,
                old_inheritable: 1,
                old_permitted: 2,
            })
        );
        let mmap = Event {
            hook_id: 30,
            operation: OPERATION_MMAP_ADDRESS,
            values: [0, 65_536, 1, 0],
            ..unix.clone()
        };
        assert_eq!(
            mmap.operation(),
            Some(Operation::MmapAddress {
                address: 0,
                dac_minimum: 65_536,
            })
        );
        let reserve = Event {
            hook_id: 31,
            operation: OPERATION_MEMORY_RESERVE,
            values: [0; 4],
            ..unix
        };
        assert_eq!(reserve.operation(), Some(Operation::MemoryReserve));

        let signal = Event {
            hook_id: 25,
            operation: OPERATION_SIGNAL,
            values: [1, 0, 15, 0],
            ..reserve.clone()
        };
        assert_eq!(
            signal.operation(),
            Some(Operation::Signal {
                same_thread_group: true,
                explicit_credentials: false,
            })
        );
        let unix = Event {
            hook_id: 26,
            operation: OPERATION_ABSTRACT_UNIX_DGRAM,
            values: [1, 1, 0, 0],
            ..reserve
        };
        assert_eq!(
            unix.operation(),
            Some(Operation::AbstractUnix {
                operation: UnixOperation::DatagramSend,
                abstract_peer: true,
                connected_datagram_peer: true,
            })
        );
        let async_signal = Event {
            hook_id: 22,
            operation: OPERATION_ASYNC_SIGNAL,
            values: [0, 99, 0, 0],
            ..unix
        };
        assert_eq!(
            async_signal.operation(),
            Some(Operation::AsyncSignal {
                setter_same_thread_group: false,
            })
        );
        let inventory = Inventory::bundled().unwrap();
        assert!(async_signal.classification_unqualified(&inventory));
        assert!(async_signal.usage(&inventory).unwrap().is_none());
    }

    #[test]
    fn converts_a_typed_core_event_to_valid_usage_evidence() {
        let event = Event {
            stream: 0,
            sequence: 1,
            monotonic_ns: 2,
            hook_id: 20,
            outcome: 0,
            pid: 3,
            tid: 4,
            start_ticks: 5,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
            entry_ns: 6,
            exit_ns: 7,
            operation: OPERATION_NETWORK_CONNECT,
            values: [
                2 | (6 << 16) | (1 << 32),
                2 | (443 << 16) | (0x0100_007f << 32),
                0,
                1,
            ],
        };
        let inventory = Inventory::bundled().unwrap();
        let usage = event.usage(&inventory).unwrap().unwrap();
        usage.validate(&inventory).unwrap();
        assert_eq!(usage.dispatcher, "socket_connect");
        assert_eq!(usage.subsystem, Subsystem::Network);
    }

    #[test]
    fn captured_unix_find_frame_retains_filesystem_right_and_socket_attribution() {
        use crate::measurements::turns::{Boundaries, KernelMonotonicClock};

        let mut bytes = frame(1, 0, 1, 1, &[]);
        let mut sequence = 1;
        bytes.extend(matrix(&mut sequence));
        let mut body = event();
        body[0..2].copy_from_slice(&18u16.to_le_bytes());
        body[2..4].copy_from_slice(&0i16.to_le_bytes());
        body[40..42].copy_from_slice(&OPERATION_RESOLVE_UNIX.to_le_bytes());
        body[48..80].fill(0);
        sequence += 1;
        bytes.extend(frame(2, 0, sequence, 30, &body));
        sequence += 1;
        bytes.extend(frame(3, 0, sequence, 31, &[0; FINAL_BYTES]));
        let stream = decode(&bytes).unwrap();
        let inventory = Inventory::bundled().unwrap();
        let usage = stream.events[0].usage(&inventory).unwrap().unwrap();
        assert_eq!(usage.subsystem, Subsystem::Ipc);
        assert!(matches!(usage.object, Object::Socket { family: 1, .. }));
        assert_eq!(usage.interfaces, ["landlock_access_fs_resolve_unix"]);
        let clock =
            KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":1,"total_turns":1,
            "turns":[{"index":1,"start_ns":10,"end_ns":40}]
        }))
        .unwrap();
        let event = usage
            .turn_event(stream.events[0].sequence, &inventory, &clock, &boundaries)
            .unwrap()
            .unwrap();
        assert_eq!(event.turn, 1);
        assert_eq!(event.name, "unix_find");
        assert!(
            usage
                .retained_turn_event(event.id, &inventory, &clock, &boundaries)
                .unwrap()
                .is_none()
        );

        let mut wrong_hook = usage.clone();
        wrong_hook.dispatcher = "unix_may_send".into();
        assert!(wrong_hook.validate(&inventory).is_err());
        let mut wrong_right = usage.clone();
        wrong_right.interfaces = vec!["landlock_access_fs_read_file".into()];
        assert!(wrong_right.validate(&inventory).is_err());
        let mut wrong_subsystem = usage;
        wrong_subsystem.subsystem = Subsystem::Network;
        assert!(wrong_subsystem.validate(&inventory).is_err());
    }

    #[test]
    fn every_declared_inventory_hook_has_exactly_one_core_receipt_identifier() {
        let inventory = Inventory::bundled().unwrap();
        let declared = inventory.declared_hooks();
        let ids = declared
            .iter()
            .map(|hook| hook_id(hook).unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), declared.len());
        assert_eq!(ids, (1..=EXPECTED_HOOK_RECEIPTS as u16).collect());
    }

    #[test]
    #[ignore = "opt-in local CO-RE helper capture qualification"]
    fn decodes_a_real_local_helper_capture() {
        let path = std::env::var_os("ASB_LANDLOCK_CORE_CAPTURE")
            .expect("set ASB_LANDLOCK_CORE_CAPTURE to a completed helper stream");
        let bytes = std::fs::read(path).expect("read helper stream");
        assert!(startup_ready(&bytes).expect("validate helper startup receipt"));
        let stream = decode(&bytes).expect("decode complete helper stream");
        assert_eq!(stream.hooks.len(), EXPECTED_HOOK_RECEIPTS);
        assert!(
            stream
                .hooks
                .iter()
                .all(|receipt| receipt.hook_id > 0
                    && receipt.hook_id <= EXPECTED_HOOK_RECEIPTS as u16)
        );
    }

    #[test]
    #[ignore = "opt-in retained Landlock capture and turn attribution qualification"]
    fn reconciles_real_capture_turn_partition() {
        use crate::measurements::turns::{Boundaries, KernelMonotonicClock};

        let capture = std::env::var_os("ASB_LANDLOCK_CORE_CAPTURE").unwrap();
        let turns = std::env::var_os("ASB_LANDLOCK_TURNS").unwrap();
        let capture = std::fs::File::open(capture).unwrap();
        let boundaries: Boundaries =
            serde_json::from_slice(&std::fs::read(turns).unwrap()).unwrap();
        boundaries.validate(Some(boundaries.total_turns)).unwrap();
        let clock = KernelMonotonicClock::from_recorded_domain(
            boundaries.clock_domain.clone(),
            boundaries.kernel_monotonic_offset_seconds.unwrap(),
            boundaries.kernel_monotonic_offset_nanos.unwrap(),
        )
        .unwrap();
        let inventory = Inventory::bundled().unwrap();
        let mut candidates = 0;
        let mut unix = 0;
        let mut exclusive = 0;
        let mut retained = 0;
        let summary = visit(std::io::BufReader::new(capture), |event| {
            let Some(usage) = event.usage(&inventory).unwrap() else {
                return Ok(());
            };
            candidates += 1;
            unix += usize::from(usage.dispatcher == "unix_find");
            let assigned = usage
                .turn_event(event.sequence, &inventory, &clock, &boundaries)
                .unwrap()
                .is_some();
            let unassigned = usage
                .retained_turn_event(event.sequence, &inventory, &clock, &boundaries)
                .unwrap()
                .is_some();
            assert_ne!(
                assigned, unassigned,
                "event {} must occur in exactly one partition",
                event.sequence
            );
            exclusive += usize::from(assigned);
            retained += usize::from(unassigned);
            Ok(())
        })
        .unwrap();
        assert!(summary.event_count >= candidates);
        assert!(candidates > 0, "capture must contain candidate events");
        assert_eq!(candidates, exclusive + retained);
        eprintln!(
            "verified {candidates} candidate events: {unix} unix_find, {exclusive} exclusive, {retained} retained"
        );
    }
}
