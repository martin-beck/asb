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
