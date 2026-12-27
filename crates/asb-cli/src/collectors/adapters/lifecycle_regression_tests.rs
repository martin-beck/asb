//! Run the actual BPF lifecycle bodies with deterministic helper stubs.

#[test]
fn bpf_lifecycle_handlers_preserve_mismatched_admissions_and_order_forks() {
    let status = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/collectors/adapters/lifecycle_regression_test.py"
        ))
        .status()
        .expect("python3 is required to exercise the collector lifecycle fixture");
    assert!(
        status.success(),
        "collector lifecycle regression fixture failed"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn lifecycle_miss_accounting_fails_closed() {
    if !std::path::Path::new("/usr/include/bpf/libbpf.h").is_file() {
        eprintln!("skipping lifecycle-misses fixture: libbpf headers unavailable");
        return;
    }
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-lifecycle-misses-")
        .expect("fixture directory");
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/collectors/adapters/lifecycle_misses_test.c"
    );
    let bpf_header =
        std::fs::read_to_string("/usr/include/linux/bpf.h").expect("Linux UAPI header");
    let has_recursion = bpf_header.contains("__u64 recursion_misses;");
    for (name, include_recursion) in [("current", has_recursion), ("pre-5.12", false)] {
        let include = root.join(name);
        std::fs::create_dir_all(include.join("linux")).unwrap();
        let header = if include_recursion {
            bpf_header.clone()
        } else {
            bpf_header.replace("__u64 recursion_misses;", "")
        };
        std::fs::write(include.join("linux/bpf.h"), header).unwrap();
        let binary = root.join(format!("fixture-{name}"));
        let mut command = std::process::Command::new("cc");
        command.args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-I"]);
        command.arg(&include);
        if include_recursion {
            command.arg("-DASB_TEST_HEADER_HAS_RECURSION_MISSES");
        }
        let status = command
            .arg(source)
            .arg("-o")
            .arg(&binary)
            .status()
            .expect("C compiler is required for the collector fixture");
        assert!(
            status.success(),
            "lifecycle-misses fixture failed to compile with {name} headers"
        );
        assert!(
            std::process::Command::new(&binary)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn live_thread_promotion_requires_an_admitted_matching_leader() {
    let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-live-thread-")
        .expect("fixture directory");
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/collectors/adapters/live_thread_test.c"
    );
    let binary = root.join("fixture");
    let status = std::process::Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", source, "-o"])
        .arg(&binary)
        .status()
        .expect("C compiler is required for the collector fixture");
    assert!(status.success(), "live-thread fixture failed to compile");
    assert!(
        std::process::Command::new(&binary)
            .status()
            .unwrap()
            .success()
    );
    std::fs::remove_dir_all(root).unwrap();
}
