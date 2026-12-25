//! Clog setup CLI contracts with isolated projects and no system installation.
#![cfg(target_os = "linux")]

#[path = "support/fixture_namespace.rs"]
mod fixture_namespace;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn project() -> std::path::PathBuf {
    let root = fixture_namespace::allocate(&std::env::temp_dir(), "clog-setup-cli-").unwrap();
    fs::create_dir(root.join(".asb")).unwrap();
    fs::write(
        root.join(".asb/project.toml"),
        "tools_dir = 'tools'\nworkloads_dir = 'workloads'\nworkspace_dir = 'workspace'\n",
    )
    .unwrap();
    root
}

fn clog(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(root)
        .env("PATH", root.join("empty-path"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn preview_and_missing_consent_do_not_install() {
    let root = project();
    let preview = clog(&root, &["setup", "--collector", "landlock", "--json"]);
    assert!(preview.status.success());
    let value: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(value["kind"], "setup_preview");
    assert!(value["setup_effects"].as_str().unwrap().contains("logs"));
    let text = clog(&root, &["setup", "--collector", "landlock"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("lock files") && text.contains("partial files"));
    assert!(!root.join("tools").exists());
    for args in [vec!["setup", "--apply"], vec!["setup", "--yes"]] {
        assert!(!clog(&root, &args).status.success());
        assert!(!root.join("tools").exists());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_selected_install_reports_partial_state_and_preserves_other_collector() {
    let root = project();
    let result = clog(
        &root,
        &["setup", "--collector", "landlock", "--apply", "--yes"],
    );
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("installing landlock-core failed"), "{error}");
    assert!(
        error.contains("partial build or replacement files"),
        "{error}"
    );
    assert!(!root.join("tools/apparmor-core").exists());
    fs::remove_dir_all(root).unwrap();
}
