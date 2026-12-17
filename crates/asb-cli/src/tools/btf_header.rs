use std::path::Path;

pub(super) fn failure(tool: &Path, collector: &str, status_ok: bool, output_empty: bool) -> String {
    let reason = if !status_ok {
        "bpftool exited unsuccessfully"
    } else if output_empty {
        "bpftool returned an empty header"
    } else {
        "the generated header could not be written"
    };
    format!(
        "{collector} CO-RE header generation failed: {reason}. Check that /sys/kernel/btf/vmlinux is readable and that {} supports the running kernel; run `bpftool btf dump file /sys/kernel/btf/vmlinux format c` to see its diagnostic. On systems with a kernel-specific bpftool wrapper, put a working bpftool earlier in PATH, then retry `asb tool install {collector}-core`.",
        tool.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_failed_tool_empty_output_and_write_failure() {
        let tool = Path::new("/usr/sbin/bpftool");
        let failed = failure(tool, "landlock", false, true);
        assert!(failed.contains("bpftool exited unsuccessfully"));
        assert!(failed.contains("/usr/sbin/bpftool"));
        assert!(failed.contains("asb tool install landlock-core"));
        assert!(failed.contains("earlier in PATH"));
        assert!(failure(tool, "apparmor", true, true).contains("empty header"));
        assert!(failure(tool, "apparmor", true, false).contains("could not be written"));
    }
}
