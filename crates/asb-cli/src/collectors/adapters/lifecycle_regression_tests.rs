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
