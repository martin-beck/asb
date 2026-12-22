//! Strict decoder for bounded, pointer-free Landlock filesystem hook records.
use super::classification::{Classification, Operation};
use super::events::{Object, ResultSemantics, SourceContext, TaskLifetime, Usage};
use super::inventory::Inventory;
use super::program::Probe;
use std::collections::{BTreeMap, BTreeSet};

const MAX_EVENTS: usize = 65_536;
const MAX_CPUS: u32 = 4_096;

pub(super) struct Parsed {
    pub events: Vec<(u64, Usage)>,
    pub captured_events: usize,
}

struct CapturedEvent {
    probe: Probe,
    pid: u32,
    tid: u32,
    birth: u64,
    entry: u64,
    exit: u64,
    result: i32,
    values: Vec<u64>,
}

pub(super) fn parse(text: &str, probes: &[Probe]) -> Result<Parsed, String> {
    if text.len() > 64 * 1024 * 1024 {
        return Err("Landlock trace exceeds the 64 MiB capture limit".into());
    }
    let inventory = Inventory::bundled()?;
    let probes = probes
        .iter()
        .map(|probe| (probe.id, *probe))
        .collect::<BTreeMap<_, _>>();
    let mut ready = false;
    let mut stopped = false;
    let mut observed = BTreeMap::<u32, BTreeSet<u64>>::new();
    let mut final_counts = BTreeMap::<u32, u64>::new();
    let mut entries = BTreeMap::<(u32, u64, u32, u64), u64>::new();
    let mut events = Vec::new();
    let mut captured_events = 0usize;
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        match fields.as_slice() {
            ["ASB_BPFTRACE_READY"] if !ready => ready = true,
            ["ASB_LL_READY", _] => {}
            ["ASB_LL_CLOCK", cpu, sequence, _, _] => {
                let _ = record_sequence(&mut observed, cpu, sequence)?;
            }
            ["ASB_LL_FORK", cpu, sequence, ..] => {
                let _ = record_sequence(&mut observed, cpu, sequence)?;
            }
            ["ASB_LL_EXEC", cpu, sequence, ..] => {
                let _ = record_sequence(&mut observed, cpu, sequence)?;
            }
            ["ASB_LL_BEGIN", cpu, sequence, id, tid, birth, at] => {
                let (cpu, sequence) = record_sequence(&mut observed, cpu, sequence)?;
                let id = number(id, "probe id")?;
                let tid = number(tid, "thread id")?;
                let birth = number(birth, "task birth")?;
                let at = number(at, "entry timestamp")?;
                if !probes.contains_key(&(id as u32))
                    || at == 0
                    || entries
                        .insert((tid as u32, birth, id as u32, sequence), at)
                        .is_some()
                {
                    return Err("invalid or duplicate Landlock entry record".into());
                }
                let _ = cpu;
            }
            [
                "ASB_LL_EVENT",
                cpu,
                sequence,
                id,
                entry,
                exit,
                pid,
                tid,
                birth,
                result,
                values @ ..,
            ] => {
                let (_, sequence) = record_sequence(&mut observed, cpu, sequence)?;
                if values.len() != 12 || captured_events >= MAX_EVENTS {
                    return Err("invalid or excessive Landlock event record".into());
                }
                let id = number(id, "probe id")? as u32;
                let probe = *probes.get(&id).ok_or("unknown Landlock probe id")?;
                let entry = number(entry, "entry timestamp")?;
                let exit = number(exit, "exit timestamp")?;
                let pid = number(pid, "process id")? as u32;
                let tid = number(tid, "thread id")? as u32;
                let birth = number(birth, "task birth")?;
                let result = result
                    .parse::<i32>()
                    .map_err(|_| "invalid Landlock hook result")?;
                let values = values
                    .iter()
                    .map(|value| number(value, "snapshot value"))
                    .collect::<Result<Vec<_>, _>>()?;
                if entry == 0 || exit <= entry || pid == 0 || tid == 0 || birth == 0 {
                    return Err("invalid Landlock event lifetime or interval".into());
                }
                let matching_entry = entries.iter().find_map(
                    |(&(entry_tid, entry_birth, entry_id, entry_sequence), &stamp)| {
                        (entry_tid == tid
                            && entry_birth == birth
                            && entry_id == id
                            && stamp == entry)
                            .then_some((entry_tid, entry_birth, entry_id, entry_sequence))
                    },
                );
                if matching_entry.is_none() || sequence == 0 {
                    return Err("Landlock return record has no matching admitted entry".into());
                }
                entries.remove(&matching_entry.expect("checked above"));
                captured_events += 1;
                let record = CapturedEvent {
                    probe,
                    pid,
                    tid,
                    birth,
                    entry,
                    exit,
                    result,
                    values,
                };
                if let Some(usage) = usage_for(&record, &inventory)? {
                    events.push((captured_events as u64, usage));
                }
            }
            ["ASB_LL_STOP", cpu, sequence, _] if !stopped => {
                record_sequence(&mut observed, cpu, sequence)?;
                stopped = true;
            }
            ["ASB_LL_FINAL_COUNTS"] | ["ASB_LL_PENDING"] => {}
            [map, count] if map.starts_with("@ll_seq[") && map.ends_with("]:") => {
                let cpu = map[8..map.len() - 2]
                    .parse::<u32>()
                    .map_err(|_| "invalid final Landlock CPU")?;
                let count = number(count, "final sequence count")?;
                if cpu >= MAX_CPUS || final_counts.insert(cpu, count).is_some() {
                    return Err("invalid or duplicate final Landlock sequence".into());
                }
            }
            [map] if map.starts_with("@ll_seq") || map.starts_with("@ll_depth") => {
                return Err("incomplete final Landlock map output".into());
            }
            [tag, ..] if tag.starts_with("ASB_LL_") => {
                return Err("unexpected Landlock trace record".into());
            }
            _ => {}
        }
    }
    if !ready
        || !stopped
        || !entries.is_empty()
        || observed
            != final_counts
                .into_iter()
                .map(|(cpu, count)| (cpu, (1..=count).collect()))
                .collect()
    {
        return Err(
            "incomplete Landlock trace: missing readiness/stop record or a per-CPU sequence gap"
                .into(),
        );
    }
    Ok(Parsed {
        events,
        captured_events,
    })
}

fn record_sequence(
    observed: &mut BTreeMap<u32, BTreeSet<u64>>,
    cpu: &str,
    sequence: &str,
) -> Result<(u32, u64), String> {
    let cpu = number(cpu, "CPU")? as u32;
    let sequence = number(sequence, "sequence")?;
    if cpu >= MAX_CPUS || sequence == 0 || !observed.entry(cpu).or_default().insert(sequence) {
        return Err("invalid, duplicate or unbounded Landlock trace sequence".into());
    }
    Ok((cpu, sequence))
}

fn number(value: &str, what: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("invalid Landlock {what}"))
}

fn usage_for(record: &CapturedEvent, inventory: &Inventory) -> Result<Option<Usage>, String> {
    let operation = match record.probe.hook {
        "file_open" => Operation::Open {
            file_mode: record.values[6] as u32,
            file_flags: record.values[7] as u32,
            inode_mode: record.values[5] as u32,
        },
        "file_ioctl" | "file_ioctl_compat" => Operation::Ioctl {
            command: record.values[8] as u32,
            inode_mode: record.values[5] as u32,
        },
        "file_truncate" | "path_truncate" => Operation::Truncate,
        "path_mkdir" | "path_mknod" | "path_symlink" => Operation::Make {
            mode: record.values[6] as u32,
            device: record.values[7],
        },
        "path_unlink" => Operation::Remove { directory: false },
        "path_rmdir" => Operation::Remove { directory: true },
        "path_link" | "path_rename" => Operation::Refer {
            source_mode: record.values[5] as u32,
            source_device: record.values[0],
            destination_mode: (record.values[9] != 0).then_some(record.values[9] as u32),
            destination_device: record.values[3],
            same_parent: record.values[11] != 0,
            rename: record.probe.hook == "path_rename",
            exchange: record.values[8] & 2 != 0,
            whiteout: record.values[8] & 4 != 0,
        },
        "sb_mount" | "move_mount" | "sb_umount" | "sb_remount" | "sb_pivotroot" => {
            Operation::Topology(record.probe.hook)
        }
        "unix_find" => Operation::ResolveUnix {
            coredump: record.values[8] != 0,
        },
        _ => return Err("unhandled Landlock filesystem probe".into()),
    };
    let interfaces = match operation.classify(inventory) {
        Classification::Candidate(interfaces) => interfaces,
        Classification::Exempt(_) => return Ok(None),
        Classification::Unavailable(reason) | Classification::Unqualified(reason) => {
            return Err(format!("Landlock operation cannot be classified: {reason}"));
        }
    };
    let parent_inode = (record.values[2] != 0).then_some(record.values[2]);
    let other_device = (record.values[3] != 0).then_some(record.values[3]);
    let other_inode = (record.values[4] != 0).then_some(record.values[4]);
    let usage = Usage {
        subsystem: record.probe.subsystem,
        dispatcher: record.probe.hook.into(),
        generic_probe: None,
        actor: TaskLifetime {
            pid: record.pid,
            tid: record.tid,
            start_ticks: record.birth,
            start_boottime_ns: None,
            process_start_boottime_ns: None,
        },
        source_context: SourceContext::AdmittedAgentTree,
        entry_kernel_ns: record.entry,
        exit_kernel_ns: record.exit,
        observed_result: record.result,
        result_semantics: ResultSemantics::GenericSecurityDispatcher,
        interfaces,
        object: Object::Filesystem {
            device: record.values[0],
            inode: record.values[1],
            parent_inode,
            other_device,
            other_inode,
        },
    };
    usage.validate(inventory)?;
    Ok(Some(usage))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(lines: &str) -> String {
        format!("ASB_BPFTRACE_READY\nASB_LL_READY 1\n{lines}ASB_LL_STOP 0 3 9\n@ll_seq[0]: 3\n")
    }

    #[test]
    fn decodes_a_complete_admitted_filesystem_event_without_paths() {
        let event = "ASB_LL_BEGIN 0 1 1 11 22 100\nASB_LL_EVENT 0 2 1 100 110 11 11 22 0 7 8 0 0 0 33188 1 0 0 0 1 0\n";
        let parsed = parse(&trace(event), &super::super::program::filesystem()).unwrap();
        assert_eq!(parsed.captured_events, 1);
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(
            parsed.events[0].1.interfaces,
            vec!["landlock_access_fs_read_file"]
        );
        let encoded = serde_json::to_string(&parsed.events[0].1).unwrap();
        assert!(!encoded.contains("path"));
        assert!(!encoded.contains("comm"));
    }

    #[test]
    fn rejects_sequence_gaps_and_unmatched_returns() {
        let no_entry = "ASB_LL_EVENT 0 1 1 100 110 11 11 22 0 7 8 0 0 0 33188 1 0 0 0 1 0\n";
        assert!(parse(&trace(no_entry), &super::super::program::filesystem()).is_err());
        let gap = "ASB_LL_BEGIN 0 2 1 11 22 100\n";
        assert!(parse(&trace(gap), &super::super::program::filesystem()).is_err());
    }

    #[test]
    #[ignore = "opt-in local bpftrace capture qualification"]
    fn parses_a_real_local_capture() {
        let path = std::env::var_os("ASB_LANDLOCK_CAPTURE")
            .expect("set ASB_LANDLOCK_CAPTURE to a completed local capture");
        let text = std::fs::read_to_string(path).expect("read local capture");
        let parsed = parse(&text, &super::super::program::filesystem()).expect("parse capture");
        assert!(
            parsed.captured_events > 0,
            "capture must contain an admitted hook event"
        );
        assert!(
            !parsed.events.is_empty(),
            "capture must contain a candidate interface check"
        );
    }
}
