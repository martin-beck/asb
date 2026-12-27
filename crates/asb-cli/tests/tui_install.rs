//! Real CLI, kernel pipe failure and owned offline installer descendants.
#![cfg(target_os = "linux")]
mod support;
use std::{ffi::OsString, path::PathBuf, process::Command};
use support::IsolatedEnvironment;

fn validated_tmpdir(value: Option<OsString>) -> Result<Option<PathBuf>, String> {
    let Some(value) = value else { return Ok(None) };
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err("TMPDIR must be an absolute directory".into());
    }
    let resolved = path
        .canonicalize()
        .map_err(|error| format!("invalid TMPDIR: {error}"))?;
    if !resolved.is_dir() {
        return Err("TMPDIR must be a directory".into());
    }
    Ok(Some(resolved))
}

#[test]
fn isolated_fixture_tmpdir_requires_an_existing_absolute_directory() {
    assert_eq!(validated_tmpdir(None).unwrap(), None);
    assert!(validated_tmpdir(Some("".into())).is_err());
    assert!(validated_tmpdir(Some("relative".into())).is_err());
    assert!(
        validated_tmpdir(Some(
            concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml").into()
        ))
        .is_err()
    );
    assert!(
        validated_tmpdir(Some(
            concat!(env!("CARGO_MANIFEST_DIR"), "/no-such-fixture-dir").into()
        ))
        .is_err()
    );
    assert!(
        validated_tmpdir(Some(env!("CARGO_MANIFEST_DIR").into()))
            .unwrap()
            .is_some()
    );
}

#[test]
fn process_backed_installation_survives_presentation_failure_without_orphans() {
    let mut command = Command::new("python3");
    command
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tui_install.py"))
        .arg(env!("CARGO_BIN_EXE_asb"))
        .isolated_env()
        .env("PATH", "/usr/bin:/bin");
    if let Some(tmpdir) = validated_tmpdir(std::env::var_os("TMPDIR")).expect("fixture TMPDIR") {
        command.env("TMPDIR", tmpdir);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
