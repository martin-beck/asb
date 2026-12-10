//! Shared process-lifetime-scoped event capture. No Landlock policy is installed.
//!
//! This initial probe generator is qualified separately from classification;
//! having an inventory mapping is not evidence that a running kernel attached
//! every corresponding entry point.
use super::inventory::Subsystem;

#[derive(Clone, Copy, Debug)]
pub(super) struct Probe {
    pub id: u32,
    pub hook: &'static str,
    pub subsystem: Subsystem,
    // Fixed numeric snapshot slots, interpreted by the typed decoder. Never
    // publish kernel pointers, filenames, socket names or command arguments.
    snapshot: &'static str,
}

// v0=device v1=inode v2=parent inode v3=other device v4=other inode
// v5=inode mode v6/v7=operation arguments v8=flags/command
// v9=other mode v10=valid object v11=exact parent-pointer equality.
const FILE: &str = r#"
 $file=(struct file *)arg0;
 $inode=$file->f_inode;
 $v0=(uint64)$inode->i_sb->s_dev; $v1=(uint64)$inode->i_ino;
 $v5=(uint64)$inode->i_mode; $v10=(uint64)($inode!=0);
"#;
const PATH: &str = r#"
 $path=(struct path *)arg0; $dentry=$path->dentry;
 $inode=$dentry->d_inode;
 $v0=(uint64)$inode->i_sb->s_dev; $v1=(uint64)$inode->i_ino;
 $v5=(uint64)$inode->i_mode; $v10=(uint64)($inode!=0);
"#;

pub(super) fn filesystem() -> Vec<Probe> {
    use Subsystem::Filesystem;
    vec![
        Probe {
            id: 1,
            hook: "file_open",
            subsystem: Filesystem,
            snapshot: FILE,
        },
        Probe {
            id: 2,
            hook: "file_ioctl",
            subsystem: Filesystem,
            snapshot: FILE,
        },
        Probe {
            id: 3,
            hook: "file_ioctl_compat",
            subsystem: Filesystem,
            snapshot: FILE,
        },
        Probe {
            id: 4,
            hook: "file_truncate",
            subsystem: Filesystem,
            snapshot: FILE,
        },
        Probe {
            id: 5,
            hook: "path_truncate",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 6,
            hook: "path_mkdir",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 7,
            hook: "path_mknod",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 8,
            hook: "path_symlink",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 9,
            hook: "path_unlink",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 10,
            hook: "path_rmdir",
            subsystem: Filesystem,
            snapshot: PATH,
        },
        Probe {
            id: 11,
            hook: "path_link",
            subsystem: Filesystem,
            snapshot: r#"
 $old=(struct dentry *)arg0; $dir=(struct path *)arg1; $new=(struct dentry *)arg2;
"#,
        },
        Probe {
            id: 12,
            hook: "path_rename",
            subsystem: Filesystem,
            snapshot: r#"
 $old=(struct dentry *)arg1; $dir=(struct path *)arg2; $new=(struct dentry *)arg3;
 $v8=(uint64)arg4;
"#,
        },
        Probe {
            id: 13,
            hook: "sb_mount",
            subsystem: Filesystem,
            snapshot: r#"$path=(struct path *)arg1; $dentry=$path->dentry;"#,
        },
        Probe {
            id: 14,
            hook: "move_mount",
            subsystem: Filesystem,
            snapshot: r#"$path=(struct path *)arg1; $dentry=$path->dentry;"#,
        },
        Probe {
            id: 15,
            hook: "sb_umount",
            subsystem: Filesystem,
            snapshot: r#"$dentry=((struct vfsmount *)arg0)->mnt_root;"#,
        },
        Probe {
            id: 16,
            hook: "sb_remount",
            subsystem: Filesystem,
            snapshot: r#"$dentry=((struct super_block *)arg0)->s_root;"#,
        },
        Probe {
            id: 17,
            hook: "sb_pivotroot",
            subsystem: Filesystem,
            snapshot: r#"$path=(struct path *)arg1; $dentry=$path->dentry;"#,
        },
        Probe {
            id: 18,
            hook: "unix_find",
            subsystem: Filesystem,
            snapshot: PATH,
        },
    ]
}

fn snapshot(probe: &Probe) -> String {
    let mut source = probe.snapshot.to_owned();
    match probe.hook {
        "file_open" => source.push_str("$v6=(uint64)$file->f_mode; $v7=(uint64)$file->f_flags;"),
        "file_ioctl" | "file_ioctl_compat" => source.push_str("$v8=(uint64)arg1;"),
        "path_mkdir" => source.push_str("$v6=16384;"),
        "path_mknod" => source.push_str("$v6=(uint64)arg2; $v7=(uint64)arg3;"),
        "path_symlink" => source.push_str("$v6=40960;"),
        "path_unlink" | "path_rmdir" => source.push_str("$v2=$v1; $inode=((struct dentry *)arg1)->d_inode; $v1=(uint64)$inode->i_ino; $v5=(uint64)$inode->i_mode; $v10=(uint64)($inode!=0);"),
        "path_link" | "path_rename" => source.push_str(r#"
 $inode=$old->d_inode; $other=$new->d_inode; $parent=$dir->dentry->d_inode;
 $v0=(uint64)$inode->i_sb->s_dev; $v1=(uint64)$inode->i_ino;
 $v2=(uint64)$old->d_parent->d_inode->i_ino;
 $v3=(uint64)$parent->i_sb->s_dev; $v4=(uint64)$other->i_ino;
 $v5=(uint64)$inode->i_mode; $v6=(uint64)$inode->i_rdev;
 $v7=(uint64)$other->i_rdev; $v9=(uint64)$other->i_mode;
 $v10=(uint64)($inode!=0); $v11=(uint64)($old->d_parent==$dir->dentry);
"#),
        "sb_mount" | "move_mount" | "sb_umount" | "sb_remount" | "sb_pivotroot" => source.push_str("$inode=$dentry->d_inode; $v0=(uint64)$inode->i_sb->s_dev; $v1=(uint64)$inode->i_ino; $v5=(uint64)$inode->i_mode; $v10=(uint64)($inode!=0);"),
        "unix_find" => source.push_str("$v8=(uint64)arg2;"),
        _=>{}
    }
    source
}

/// The verified stopped root is identified by its host TID and /proc start
/// ticks. All descendants use raw fork/exec task lifetimes; matching a reused
/// numeric PID alone is insufficient. Root is a thread-group leader at launch.
pub(super) fn generate(
    root: u32,
    start_ticks: u64,
    ticks_per_second: u64,
    probes: &[Probe],
) -> Result<String, String> {
    if root == 0
        || start_ticks == 0
        || ticks_per_second == 0
        || ticks_per_second > 1_000_000_000
        || 1_000_000_000 % ticks_per_second != 0
        || probes.is_empty()
    {
        return Err("Landlock capture requires a verified root lifetime and an exact kernel tick conversion".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut hooks = std::collections::BTreeSet::new();
    for probe in probes {
        if probe.id == 0
            || !ids.insert(probe.id)
            || !hooks.insert(probe.hook)
            || !probe
                .hook
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err("invalid or duplicate Landlock capture probe".into());
        }
    }
    let quantum = 1_000_000_000 / ticks_per_second;
    let admitted =
        format!("((tid=={root} && $birth/{quantum}=={start_ticks}) || @ll_tree[tid]==$birth)");
    let mut source = format!(
        r#"
BEGIN {{ printf("ASB_BPFTRACE_READY\n"); printf("ASB_LL_READY %llu\n",nsecs(monotonic)); }}
rawtracepoint:sched_process_fork {{
 $parent=(struct task_struct *)arg0; $child=(struct task_struct *)arg1;
 $parent_birth=(uint64)$parent->start_boottime;
 if (($parent->pid=={root} && $parent_birth/{quantum}=={start_ticks}) || @ll_tree[$parent->pid]==$parent_birth) {{
  @ll_tree[$child->pid]=(uint64)$child->start_boottime;
  @ll_task_start[(uint64)$child]=(uint64)$child->start_boottime;
  if (@ll_tree[$child->pid]!=(uint64)$child->start_boottime) {{ printf("ASB_LL_ERROR tree_capacity\n"); }}
  printf("ASB_LL_FORK %u %llu %u %u %llu\n",$parent->pid,$parent_birth,$child->tgid,$child->pid,(uint64)$child->start_boottime);
 }}
}}
rawtracepoint:sched_process_exec {{
 $task=(struct task_struct *)arg0; $old=(uint32)arg1; $birth=(uint64)$task->start_boottime;
 $old_birth=@ll_task_start[(uint64)$task];
 if ($old_birth!=0 && @ll_tree[$old]==$old_birth) {{
  delete(@ll_tree[$old]); @ll_tree[$task->pid]=$birth;
  @ll_task_start[(uint64)$task]=$birth;
  if (@ll_tree[$task->pid]!=$birth) {{ printf("ASB_LL_ERROR exec_capacity\n"); }}
  printf("ASB_LL_EXEC %u %u %llu\n",$old,$task->pid,$birth);
 }}
}}
rawtracepoint:sched_process_exit {{
 $task=(struct task_struct *)arg0; $birth=(uint64)$task->start_boottime;
 if (@ll_tree[$task->pid]==$birth) {{ delete(@ll_tree[$task->pid]); }}
 delete(@ll_task_start[(uint64)$task]);
}}
"#
    );
    for probe in probes {
        let hook = probe.hook;
        let id = probe.id;
        let values = (0..12).map(|i| format!("$v{i}=0;")).collect::<String>();
        let tuple = (0..12)
            .map(|i| format!(",(uint64)$v{i}"))
            .collect::<String>();
        let args = (1..13).map(|i| format!(",$record.{i}")).collect::<String>();
        let formats = " %llu".repeat(12);
        source.push_str(&format!(r#"
kprobe:security_{hook} {{
 $task=(struct task_struct *)curtask; $birth=(uint64)$task->start_boottime;
 if ({admitted}) {{
  @ll_task_start[(uint64)$task]=$birth;
  if (tid=={root}) {{ printf("ASB_LL_CLOCK %lld %lld\n",(int64)$task->nsproxy->time_ns->offsets.monotonic.tv_sec,(int64)$task->nsproxy->time_ns->offsets.monotonic.tv_nsec); }}
  $depth=@ll_depth[tid,$birth,{id}]+1;
  @ll_depth[tid,$birth,{id}]=$depth;
  if (@ll_depth[tid,$birth,{id}]!=$depth || $depth>8) {{ printf("ASB_LL_ERROR depth_capacity\n"); }}
  else {{
   {values}
   {snapshot}
   $stamp=nsecs(monotonic);
   @ll_entry[tid,$birth,{id},$depth]=($stamp{tuple});
   if (@ll_entry[tid,$birth,{id},$depth].0!=$stamp) {{ printf("ASB_LL_ERROR entry_capacity\n"); }}
   printf("ASB_LL_BEGIN {id} %u %llu %llu\n",tid,$birth,$stamp);
  }}
 }}
}}
kretprobe:security_{hook} {{
 $task=(struct task_struct *)curtask; $birth=(uint64)$task->start_boottime;
 $depth=@ll_depth[tid,$birth,{id}];
 if ($depth>0) {{
  if ($depth<=8) {{
   $record=@ll_entry[tid,$birth,{id},$depth];
   if ($record.0==0) {{ printf("ASB_LL_ERROR missing_entry\n"); }}
   else {{ printf("ASB_LL_EVENT {id} %llu %llu %llu %llu %llu %lld{formats}\n",$record.0,nsecs(monotonic),(uint64)pid,(uint64)tid,$birth,(int64)retval{args}); }}
   delete(@ll_entry[tid,$birth,{id},$depth]);
  }}
  if ($depth==1) {{ delete(@ll_depth[tid,$birth,{id}]); }} else {{ @ll_depth[tid,$birth,{id}]=$depth-1; }}
 }}
}}
"#,snapshot=snapshot(probe)));
    }
    source.push_str(
        r#"
END {
 printf("ASB_LL_STOP %llu\n",nsecs(monotonic));
 printf("ASB_LL_FINAL_COUNTS\n"); print(@ll_seq);
 printf("ASB_LL_PENDING\n"); print(@ll_depth);
 clear(@ll_depth); clear(@ll_entry); clear(@ll_tree); clear(@ll_task_start); clear(@ll_seq);
}
"#,
    );
    Ok(sequence_records(&source))
}

/// One ordered producer sequence per CPU detects even loss of an entire
/// entry/return pair. At END, detached probes leave a stable final sequence
/// map which the decoder must reconcile against every received record.
fn sequence_records(source: &str) -> String {
    source
        .lines()
        .map(|line| {
            let tags = ["CLOCK", "FORK", "EXEC", "BEGIN", "EVENT", "STOP"];
            let Some(tag) = tags
                .iter()
                .find(|tag| line.contains(&format!("printf(\"ASB_LL_{tag} ")))
            else {
                return line.to_owned();
            };
            line.replacen(
                &format!("printf(\"ASB_LL_{tag} "),
                &format!("@ll_seq[cpu]=@ll_seq[cpu]+1; printf(\"ASB_LL_{tag} %u %llu "),
                1,
            )
            .replacen("\\n\",", "\\n\",(uint32)cpu,@ll_seq[cpu],", 1)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filesystem_probe_matrix_matches_inventory_and_is_paired_and_scoped() {
        let inventory = super::super::inventory::Inventory::bundled().unwrap();
        let probes = filesystem();
        let expected = inventory
            .interfaces
            .iter()
            .filter(|e| e.subsystem == Subsystem::Filesystem)
            .flat_map(|e| e.hooks.iter().map(String::as_str))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(expected, probes.iter().map(|p| p.hook).collect());
        let source = generate(1111, 2222, 100, &probes).unwrap();
        for probe in &probes {
            assert_eq!(probe.subsystem, Subsystem::Filesystem);
            assert!(source.contains(&format!("kprobe:security_{} {{", probe.hook)));
            assert!(source.contains(&format!("kretprobe:security_{} {{", probe.hook)));
        }
        assert!(source.contains("$birth/10000000==2222"));
        assert!(source.contains("rawtracepoint:sched_process_fork"));
        assert!(source.contains("rawtracepoint:sched_process_exec"));
        assert!(source.contains("ASB_LL_BEGIN"));
        assert!(source.contains("ASB_LL_ERROR entry_capacity"));
        assert!(!source.contains("str("));
        for (root, start, hz) in [(0, 1, 100), (1, 0, 100), (1, 1, 0), (1, 1, 3)] {
            assert!(generate(root, start, hz, &probes).is_err());
        }
    }

    #[test]
    #[ignore = "opt-in development source export; no collector is started"]
    fn export_filesystem_vm_probe_source() {
        let output = std::env::var_os("ASB_LANDLOCK_PROBE_OUTPUT")
            .expect("set ASB_LANDLOCK_PROBE_OUTPUT to an owned project-local file");
        let root = std::env::var("ASB_LANDLOCK_PROBE_ROOT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1111);
        let ticks = std::env::var("ASB_LANDLOCK_PROBE_TICKS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2222);
        let hz = std::env::var("ASB_LANDLOCK_PROBE_HZ")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(100);
        let requested = std::env::var("ASB_LANDLOCK_PROBE_HOOKS").ok();
        let probes = requested.map_or_else(filesystem, |requested| {
            filesystem()
                .into_iter()
                .filter(|probe| requested.split(',').any(|hook| hook == probe.hook))
                .collect()
        });
        std::fs::write(output, generate(root, ticks, hz, &probes).unwrap()).unwrap();
    }
}
