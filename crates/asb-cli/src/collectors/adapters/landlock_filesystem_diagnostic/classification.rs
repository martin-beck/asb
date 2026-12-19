//! Policy-independent classification of observed dispatcher arguments.
//!
//! These are candidate Landlock interface checks, not permission grants,
//! denials, successful syscalls, or a proposed sandbox policy. Arguments are
//! snapshots at entry: concurrent socket/path mutations remain a limitation.
use super::inventory::{Inventory, Subsystem};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NetworkOperation {
    Bind,
    Connect,
    Send,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // Network probe decoding is enabled with the next collector slice.
pub(super) enum Address {
    Absent,
    /// A valid complete IPv4 sockaddr, including its family and ANY flag.
    Ipv4 {
        unspecified: bool,
        any: bool,
    },
    /// At least SIN6_LEN_RFC2133 bytes, including family.
    Ipv6,
    /// A readable AF_UNSPEC family with no complete address payload.
    Disconnect,
    Other,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // IPC probe decoding is enabled with the next collector slice.
pub(super) enum UnixOperation {
    StreamConnect,
    DatagramSend,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(dead_code)] // The inventory is shared by staged subsystem collectors.
pub(super) enum Operation {
    Open {
        file_mode: u32,
        file_flags: u32,
        inode_mode: u32,
    },
    Ioctl {
        command: u32,
        inode_mode: u32,
    },
    Truncate,
    Make {
        mode: u32,
        device: u64,
    },
    Remove {
        directory: bool,
    },
    Refer {
        source_mode: u32,
        source_device: u64,
        destination_mode: Option<u32>,
        destination_device: u64,
        same_parent: bool,
        rename: bool,
        exchange: bool,
        whiteout: bool,
    },
    Topology(&'static str),
    ResolveUnix {
        coredump: bool,
    },
    Network {
        operation: NetworkOperation,
        family: u32,
        protocol: u32,
        socket_type: u32,
        address: Address,
        local_port: u16,
        fast_open: bool,
    },
    AbstractUnix {
        operation: UnixOperation,
        abstract_peer: bool,
        connected_datagram_peer: bool,
    },
    Signal {
        same_thread_group: bool,
        explicit_credentials: bool,
    },
    AsyncSignal {
        setter_same_thread_group: bool,
    },
    Ptrace {
        trace_me: bool,
    },
    Capability(u32),
    Capset {
        inheritable: u64,
        old_inheritable: u64,
        old_permitted: u64,
    },
    MmapAddress {
        address: u64,
        dac_minimum: u64,
    },
    MemoryReserve,
    Namespace(u64),
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Classification {
    Candidate(Vec<String>),
    Exempt(&'static str),
    Unavailable(&'static str),
    Unqualified(&'static str),
}

fn make(mode: u32, device: u64) -> &'static str {
    match mode & 0o170000 {
        0o120000 => "make_sym",
        0o040000 => "make_dir",
        0o020000 if device != 0 => "make_char",
        0o060000 => "make_block",
        0o010000 => "make_fifo",
        0o140000 => "make_sock",
        _ => "make_reg", // Includes character-device whiteouts, rdev == 0.
    }
}

// Native ioctl encodings shared by qualified Linux x86_64 and aarch64. The
// generator/VM fixture checks these against the pinned kernel UAPI headers;
// other architectures must not silently reuse this table.
pub(super) const EXEMPT_DEVICE_IOCTLS: &[u32] = &[
    21585, 21584, 21537, 21586, 21600, 3221510263, 3221510264, 3223348747, 2, 1074041865,
    1075876877, 3222836278, 2148603136, 2155943169,
];

impl Operation {
    /// Whitelisted decoded attributes. Never publish raw addresses or socket payloads.
    pub fn safe_attributes(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Self::Open {
                file_mode,
                file_flags,
                inode_mode,
            } => {
                json!({"kind":"open","file_mode":file_mode,"file_flags":file_flags,"inode_mode":inode_mode})
            }
            Self::Ioctl {
                command,
                inode_mode,
            } => json!({"kind":"ioctl","command":command,"inode_mode":inode_mode}),
            Self::Truncate => json!({"kind":"truncate"}),
            Self::Make { mode, device } => json!({"kind":"make","mode":mode,"device":device}),
            Self::Remove { directory } => json!({"kind":"remove","directory":directory}),
            Self::Refer {
                source_mode,
                source_device,
                destination_mode,
                destination_device,
                same_parent,
                rename,
                exchange,
                whiteout,
            } => {
                json!({"kind":"refer","source_mode":source_mode,"source_device":source_device,"destination_mode":destination_mode,"destination_device":destination_device,"same_parent":same_parent,"rename":rename,"exchange":exchange,"whiteout":whiteout})
            }
            Self::Topology(hook) => json!({"kind":"topology","hook":hook}),
            Self::ResolveUnix { coredump } => json!({"kind":"resolve-unix","coredump":coredump}),
            Self::Network {
                operation,
                family,
                protocol,
                socket_type,
                address,
                local_port,
                fast_open,
            } => {
                json!({"kind":"network","operation":match operation {NetworkOperation::Bind=>"bind",NetworkOperation::Connect=>"connect",NetworkOperation::Send=>"send"},"family":family,"protocol":protocol,"socket_type":socket_type,"address_kind":match address {Address::Absent=>"absent",Address::Ipv4 {..}=>"ipv4",Address::Ipv6=>"ipv6",Address::Disconnect=>"disconnect",Address::Other=>"other",Address::Invalid=>"invalid"},"address_unspecified":match address {Address::Ipv4 {unspecified,..}=>Some(*unspecified),_=>None},"local_port":local_port,"fast_open":fast_open})
            }
            Self::AbstractUnix {
                operation,
                abstract_peer,
                connected_datagram_peer,
            } => {
                json!({"kind":"abstract-unix","operation":match operation {UnixOperation::StreamConnect=>"stream-connect",UnixOperation::DatagramSend=>"datagram-send"},"abstract_peer":abstract_peer,"connected_datagram_peer":connected_datagram_peer})
            }
            Self::Signal {
                same_thread_group,
                explicit_credentials,
            } => {
                json!({"kind":"signal","same_thread_group":same_thread_group,"explicit_credentials":explicit_credentials})
            }
            Self::AsyncSignal {
                setter_same_thread_group,
            } => json!({"kind":"async-signal","setter_same_thread_group":setter_same_thread_group}),
            Self::Ptrace { trace_me } => json!({"kind":"ptrace","trace_me":trace_me}),
            Self::Capability(number) => json!({"kind":"capability","number":number}),
            Self::Capset {
                inheritable,
                old_inheritable,
                old_permitted,
            } => {
                json!({"kind":"capset","inheritable":inheritable,"old_inheritable":old_inheritable,"old_permitted":old_permitted})
            }
            Self::MmapAddress {
                address,
                dac_minimum,
            } => json!({"kind":"mmap-address","below_dac_minimum":address < dac_minimum}),
            Self::MemoryReserve => json!({"kind":"memory-reserve"}),
            Self::Namespace(namespace_type) => {
                json!({"kind":"namespace","namespace_type":namespace_type})
            }
        }
    }

    pub fn classify(&self, inventory: &Inventory) -> Classification {
        use Classification::{Candidate, Exempt, Unavailable, Unqualified};
        let fs = |right: &str| format!("landlock_access_fs_{right}");
        let net = |right: &str| format!("landlock_access_net_{right}");
        let mut rights = Vec::new();
        match *self {
            Self::Open {
                file_mode,
                file_flags,
                inode_mode,
            } => {
                if file_mode & 1 != 0 {
                    rights.push(fs(if inode_mode & 0o170000 == 0o040000 {
                        "read_dir"
                    } else {
                        "read_file"
                    }));
                }
                // Directory-read early return suppresses write/exec bits, but
                // still runs the common inventory validation below.
                if !(file_mode & 1 != 0 && inode_mode & 0o170000 == 0o040000) {
                    if file_mode & 2 != 0 {
                        rights.push(fs("write_file"));
                    }
                    if file_flags & 32 != 0 {
                        rights.push(fs("execute"));
                    }
                }
                if rights.is_empty() {
                    return Exempt("open has no required Landlock access (e.g. O_PATH)");
                }
                // Optional truncate/device-ioctl authorization at open is not use.
            }
            Self::Ioctl {
                command,
                inode_mode,
            } => {
                if !matches!(inode_mode & 0o170000, 0o020000 | 0o060000) {
                    return Exempt("device ioctl restriction does not govern this inode type");
                }
                if EXEMPT_DEVICE_IOCTLS.contains(&command) {
                    return Exempt("kernel explicitly permits this device ioctl command");
                }
                rights.push(fs("ioctl_dev"));
            }
            Self::Truncate => rights.push(fs("truncate")),
            Self::Make { mode, device } => rights.push(fs(make(mode, device))),
            Self::Remove { directory } => rights.push(fs(if directory {
                "remove_dir"
            } else {
                "remove_file"
            })),
            Self::Refer {
                source_mode,
                source_device,
                destination_mode,
                destination_device,
                same_parent,
                rename,
                exchange,
                whiteout,
            } => {
                if !rename && (exchange || whiteout) {
                    return Unavailable("link cannot request rename-only flags");
                }
                if exchange && destination_mode.is_none() {
                    return Unavailable("exchange destination has no observed inode");
                }
                rights.push(fs(make(source_mode, source_device)));
                if exchange {
                    rights.push(fs(make(destination_mode.unwrap(), destination_device)));
                }
                if rename {
                    rights.push(fs(if source_mode & 0o170000 == 0o040000 {
                        "remove_dir"
                    } else {
                        "remove_file"
                    }));
                    if let Some(mode) = destination_mode {
                        rights.push(fs(if mode & 0o170000 == 0o040000 {
                            "remove_dir"
                        } else {
                            "remove_file"
                        }));
                    }
                }
                if whiteout {
                    rights.push(fs("make_reg"));
                }
                if !same_parent {
                    rights.push(fs("refer"));
                }
            }
            Self::Topology(hook) => {
                if !matches!(
                    hook,
                    "sb_mount" | "move_mount" | "sb_umount" | "sb_remount" | "sb_pivotroot"
                ) {
                    return Unavailable("unknown filesystem topology dispatcher");
                }
                rights.push(format!("implicit_fs_{hook}"));
            }
            Self::ResolveUnix { coredump } => {
                if coredump {
                    return Exempt("kernel permits UNIX lookup for coredump");
                }
                rights.push(fs("resolve_unix"));
            }
            Self::Network {
                operation,
                family,
                protocol,
                socket_type,
                address,
                local_port,
                fast_open,
            } => {
                let tcp = matches!(family, 2 | 10) && protocol == 6 && socket_type == 1;
                let udp = matches!(family, 2 | 10) && protocol == 17 && socket_type == 2;
                if !tcp && !udp {
                    return Exempt("not an IPv4/IPv6 TCP or UDP socket");
                }
                let checking_address = operation != NetworkOperation::Send
                    || (tcp && fast_open && address != Address::Absent)
                    || (udp && address != Address::Absent);
                if checking_address {
                    let connecting = operation == NetworkOperation::Connect
                        || (tcp && operation == NetworkOperation::Send);
                    if matches!(
                        address,
                        Address::Disconnect
                            | Address::Ipv4 {
                                unspecified: true,
                                ..
                            }
                    ) && connecting
                    {
                        return Exempt("AF_UNSPEC connect disconnects the socket");
                    }
                    let valid = match address {
                        Address::Ipv4 {
                            unspecified: false, ..
                        } => family == 2,
                        Address::Ipv4 {
                            unspecified: true,
                            any,
                        } => operation != NetworkOperation::Bind || (family == 2 && any),
                        Address::Ipv6 => family == 10,
                        Address::Disconnect
                            if udp && operation == NetworkOperation::Send && family == 10 =>
                        {
                            true
                        } // Explicit AF_UNSPEC send has a Landlock restriction even on IPv6.
                        Address::Absent | Address::Other => false,
                        Address::Disconnect | Address::Invalid => {
                            return Unavailable(
                                "incomplete socket address; candidate cannot be classified safely",
                            );
                        }
                    };
                    if !valid && address != Address::Other {
                        return Exempt("address family/payload is outside the port rule interface");
                    }
                    // An unrelated family returns 0 from the address check;
                    // UDP may still check ephemeral autobind afterwards.
                    if valid {
                        rights.push(net(match (tcp, operation == NetworkOperation::Bind) {
                            (true, true) => "bind_tcp",
                            (true, false) => "connect_tcp",
                            (false, true) => "bind_udp",
                            (false, false) => "connect_send_udp",
                        }));
                    }
                }
                if udp && operation != NetworkOperation::Bind && local_port == 0 {
                    rights.push(net("bind_udp"));
                }
                if rights.is_empty() {
                    return Exempt(
                        "send uses an existing association without new destination or UDP autobind",
                    );
                }
            }
            Self::AbstractUnix {
                operation,
                abstract_peer,
                connected_datagram_peer,
            } => {
                if !abstract_peer {
                    return Exempt("peer UNIX socket is not abstract");
                }
                if connected_datagram_peer && operation == UnixOperation::DatagramSend {
                    return Exempt("UNIX datagram peer is already connected");
                }
                rights.push("landlock_scope_abstract_unix_socket".into());
            }
            Self::Signal {
                same_thread_group,
                explicit_credentials,
            } => {
                if same_thread_group && !explicit_credentials {
                    return Exempt("same-thread-group signal without explicit credentials");
                }
                rights.push("landlock_scope_signal".into());
            }
            Self::AsyncSignal {
                setter_same_thread_group,
            } => {
                let _ = setter_same_thread_group;
                return Unqualified("SIGIO classification is not qualified for this kernel");
            }
            Self::Ptrace { trace_me } => rights.push(
                if trace_me {
                    "implicit_ptrace_traceme"
                } else {
                    "implicit_ptrace_access_check"
                }
                .into(),
            ),
            Self::Capability(number) => {
                let Some(entry) = inventory.interfaces.iter().find(|e| {
                    e.subsystem == Subsystem::Capabilities && e.value == Some(number as u64)
                }) else {
                    return Unavailable("capability number is outside the reviewed inventory");
                };
                rights.push(entry.id.clone());
            }
            Self::Capset {
                inheritable,
                old_inheritable,
                old_permitted,
            } => {
                if inheritable & !(old_inheritable | old_permitted) == 0 {
                    return Exempt("inheritable expansion does not require CAP_SETPCAP");
                }
                return Self::Capability(8).classify(inventory);
            }
            Self::MmapAddress {
                address,
                dac_minimum,
            } => {
                if address >= dac_minimum {
                    return Exempt("mapping is not below dac_mmap_min_addr");
                }
                return Self::Capability(17).classify(inventory);
            }
            Self::MemoryReserve => return Self::Capability(21).classify(inventory),
            Self::Namespace(flag) => {
                let Some(entry) = inventory
                    .interfaces
                    .iter()
                    .find(|e| e.subsystem == Subsystem::Namespaces && e.value == Some(flag))
                else {
                    return Unavailable("namespace type is not one reviewed single CLONE_NEW flag");
                };
                rights.push(entry.id.clone());
            }
        }
        rights.sort();
        rights.dedup();
        if rights
            .iter()
            .any(|id| !inventory.interfaces.iter().any(|entry| &entry.id == id))
        {
            return Unavailable("classification refers to an unreviewed interface");
        }
        Candidate(rights)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    fn rights(op: Operation) -> Vec<String> {
        match op.classify(&Inventory::bundled().unwrap()) {
            Classification::Candidate(rights) => rights,
            other => panic!("expected candidate: {other:?}"),
        }
    }
    fn network(
        operation: NetworkOperation,
        family: u32,
        udp: bool,
        address: Address,
        local_port: u16,
        fast_open: bool,
    ) -> Operation {
        Operation::Network {
            operation,
            family,
            protocol: if udp { 17 } else { 6 },
            socket_type: if udp { 2 } else { 1 },
            address,
            local_port,
            fast_open,
        }
    }

    #[test]
    fn every_reviewed_interface_is_reachable_without_a_landlock_policy() {
        let inventory = Inventory::bundled().unwrap();
        let mut operations = vec![
            Operation::Open {
                file_mode: 3,
                file_flags: 32,
                inode_mode: 0o100644,
            },
            Operation::Open {
                file_mode: 1,
                file_flags: 0,
                inode_mode: 0o040755,
            },
            Operation::Ioctl {
                command: 0xdead,
                inode_mode: 0o020600,
            },
            Operation::Truncate,
            Operation::Remove { directory: false },
            Operation::Remove { directory: true },
            Operation::ResolveUnix { coredump: false },
            Operation::AbstractUnix {
                operation: UnixOperation::DatagramSend,
                abstract_peer: true,
                connected_datagram_peer: false,
            },
            Operation::Signal {
                same_thread_group: false,
                explicit_credentials: false,
            },
            Operation::Ptrace { trace_me: false },
            Operation::Ptrace { trace_me: true },
            Operation::Refer {
                source_mode: 0o100644,
                source_device: 0,
                destination_mode: None,
                destination_device: 0,
                same_parent: false,
                rename: false,
                exchange: false,
                whiteout: false,
            },
        ];
        for mode in [
            0o120777, 0o040755, 0o020600, 0o060600, 0o010600, 0o140600, 0o100644,
        ] {
            operations.push(Operation::Make { mode, device: 1 });
        }
        for hook in [
            "sb_mount",
            "move_mount",
            "sb_umount",
            "sb_remount",
            "sb_pivotroot",
        ] {
            operations.push(Operation::Topology(hook));
        }
        for udp in [false, true] {
            for operation in [NetworkOperation::Bind, NetworkOperation::Connect] {
                operations.push(network(
                    operation,
                    2,
                    udp,
                    Address::Ipv4 {
                        unspecified: false,
                        any: false,
                    },
                    9000,
                    false,
                ));
            }
        }
        for entry in &inventory.interfaces {
            if entry.subsystem == Subsystem::Capabilities {
                operations.push(Operation::Capability(entry.value.unwrap() as u32));
            }
            if entry.subsystem == Subsystem::Namespaces {
                operations.push(Operation::Namespace(entry.value.unwrap()));
            }
        }
        let observed = operations
            .into_iter()
            .flat_map(rights)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            observed,
            inventory.interfaces.iter().map(|e| e.id.clone()).collect()
        );
        assert_eq!(observed.len(), 79);
    }

    #[test]
    fn open_records_required_modes_not_optional_future_authorization() {
        assert_eq!(
            rights(Operation::Open {
                file_mode: 1,
                file_flags: 0,
                inode_mode: 0o020600
            }),
            vec!["landlock_access_fs_read_file"]
        );
        assert!(matches!(
            Operation::Open {
                file_mode: 0,
                file_flags: 0x200000,
                inode_mode: 0o100644
            }
            .classify(&Inventory::bundled().unwrap()),
            Classification::Exempt(_)
        ));
        assert_eq!(
            rights(Operation::Open {
                file_mode: 3,
                file_flags: 32,
                inode_mode: 0o040755
            }),
            vec!["landlock_access_fs_read_dir"]
        );
    }

    #[test]
    fn all_fourteen_device_ioctl_exemptions_and_inode_types_are_respected() {
        let inventory = Inventory::bundled().unwrap();
        assert_eq!(
            EXEMPT_DEVICE_IOCTLS.iter().collect::<BTreeSet<_>>().len(),
            14
        );
        for command in EXEMPT_DEVICE_IOCTLS {
            for inode_mode in [0o020600, 0o060600] {
                assert!(matches!(
                    Operation::Ioctl {
                        command: *command,
                        inode_mode
                    }
                    .classify(&inventory),
                    Classification::Exempt(_)
                ));
            }
        }
        assert!(matches!(
            Operation::Ioctl {
                command: 0xdead,
                inode_mode: 0o100644
            }
            .classify(&inventory),
            Classification::Exempt(_)
        ));
        assert_eq!(
            rights(Operation::Ioctl {
                command: 0x541b,
                inode_mode: 0o020600
            }),
            vec!["landlock_access_fs_ioctl_dev"]
        ); // FIONREAD is forwarded.
    }

    #[test]
    fn refer_keeps_all_rights_for_exchange_whiteout_and_cross_directory() {
        let operation =
            |same_parent, rename, exchange, whiteout, destination_mode| Operation::Refer {
                source_mode: 0o100644,
                source_device: 0,
                destination_mode,
                destination_device: 0,
                same_parent,
                rename,
                exchange,
                whiteout,
            };
        assert_eq!(
            rights(operation(true, false, false, false, None)),
            vec!["landlock_access_fs_make_reg"]
        );
        assert_eq!(
            rights(operation(false, true, true, true, Some(0o040755))),
            vec![
                "landlock_access_fs_make_dir",
                "landlock_access_fs_make_reg",
                "landlock_access_fs_refer",
                "landlock_access_fs_remove_dir",
                "landlock_access_fs_remove_file"
            ]
        );
        assert!(matches!(
            operation(false, true, true, false, None).classify(&Inventory::bundled().unwrap()),
            Classification::Unavailable(_)
        ));
        assert_eq!(
            rights(Operation::Make {
                mode: 0o020000,
                device: 0
            }),
            vec!["landlock_access_fs_make_reg"]
        );
    }

    #[test]
    fn udp_autobind_and_tcp_fastopen_are_not_lost_or_invented() {
        let a = Address::Ipv4 {
            unspecified: false,
            any: false,
        };
        assert_eq!(
            rights(network(NetworkOperation::Send, 2, true, a, 0, false)),
            vec![
                "landlock_access_net_bind_udp",
                "landlock_access_net_connect_send_udp"
            ]
        );
        assert_eq!(
            rights(network(
                NetworkOperation::Send,
                10,
                true,
                Address::Absent,
                0,
                false
            )),
            vec!["landlock_access_net_bind_udp"]
        );
        assert_eq!(
            rights(network(
                NetworkOperation::Send,
                10,
                true,
                Address::Ipv6,
                1,
                false
            )),
            vec!["landlock_access_net_connect_send_udp"]
        );
        assert_eq!(
            rights(network(NetworkOperation::Send, 2, false, a, 1, true)),
            vec!["landlock_access_net_connect_tcp"]
        );
        for op in [
            network(NetworkOperation::Send, 2, false, a, 1, false),
            network(NetworkOperation::Send, 2, true, Address::Absent, 1, false),
            network(
                NetworkOperation::Connect,
                2,
                true,
                Address::Disconnect,
                0,
                false,
            ),
        ] {
            assert!(matches!(
                op.classify(&Inventory::bundled().unwrap()),
                Classification::Exempt(_)
            ));
        }
        assert_eq!(
            rights(network(
                NetworkOperation::Send,
                10,
                true,
                Address::Disconnect,
                1,
                false
            )),
            vec!["landlock_access_net_connect_send_udp"]
        );
        assert!(matches!(
            network(
                NetworkOperation::Bind,
                10,
                true,
                Address::Ipv4 {
                    unspecified: true,
                    any: true
                },
                0,
                false
            )
            .classify(&Inventory::bundled().unwrap()),
            Classification::Exempt(_)
        ));
        assert!(matches!(
            network(
                NetworkOperation::Connect,
                2,
                true,
                Address::Invalid,
                0,
                false
            )
            .classify(&Inventory::bundled().unwrap()),
            Classification::Unavailable(_)
        ));
        assert!(matches!(
            network(NetworkOperation::Bind, 2, false, Address::Other, 0, false)
                .classify(&Inventory::bundled().unwrap()),
            Classification::Exempt(_)
        ));
    }

    #[test]
    fn unrecognized_udp_destination_preserves_autobind_and_stream_peer_is_not_a_datagram_exception()
    {
        for operation in [NetworkOperation::Connect, NetworkOperation::Send] {
            assert_eq!(
                rights(network(operation, 2, true, Address::Other, 0, false)),
                vec!["landlock_access_net_bind_udp"]
            );
            assert!(matches!(
                network(operation, 2, true, Address::Other, 9, false)
                    .classify(&Inventory::bundled().unwrap()),
                Classification::Exempt(_)
            ));
        }
        assert_eq!(
            rights(Operation::AbstractUnix {
                operation: UnixOperation::StreamConnect,
                abstract_peer: true,
                connected_datagram_peer: true
            }),
            vec!["landlock_scope_abstract_unix_socket"]
        );
    }

    #[test]
    fn ipc_exemptions_and_special_capability_paths_are_explicit() {
        let inventory = Inventory::bundled().unwrap();
        for operation in [
            Operation::ResolveUnix { coredump: true },
            Operation::AbstractUnix {
                operation: UnixOperation::DatagramSend,
                abstract_peer: false,
                connected_datagram_peer: false,
            },
            Operation::AbstractUnix {
                operation: UnixOperation::DatagramSend,
                abstract_peer: true,
                connected_datagram_peer: true,
            },
            Operation::Signal {
                same_thread_group: true,
                explicit_credentials: false,
            },
            Operation::Capset {
                inheritable: 3,
                old_inheritable: 1,
                old_permitted: 2,
            },
            Operation::MmapAddress {
                address: 65536,
                dac_minimum: 65536,
            },
        ] {
            assert!(matches!(
                operation.classify(&inventory),
                Classification::Exempt(_)
            ));
        }
        for setter_same_thread_group in [false, true] {
            assert!(matches!(
                Operation::AsyncSignal {
                    setter_same_thread_group
                }
                .classify(&inventory),
                Classification::Unqualified(_)
            ));
        }
        assert_eq!(
            rights(Operation::Signal {
                same_thread_group: true,
                explicit_credentials: true
            }),
            vec!["landlock_scope_signal"]
        );
        assert_eq!(
            rights(Operation::Capset {
                inheritable: 4,
                old_inheritable: 1,
                old_permitted: 2
            }),
            vec!["cap_setpcap"]
        );
        assert_eq!(
            rights(Operation::MmapAddress {
                address: 0,
                dac_minimum: 65536
            }),
            vec!["cap_sys_rawio"]
        );
        assert_eq!(rights(Operation::MemoryReserve), vec!["cap_sys_admin"]);
        for operation in [
            Operation::Namespace(0),
            Operation::Namespace(0x60000000),
            Operation::Capability(41),
            Operation::Topology("unknown"),
        ] {
            assert!(matches!(
                operation.classify(&inventory),
                Classification::Unavailable(_)
            ));
        }
    }
}
