//! Clog setup CLI contracts with isolated projects and no system installation.
#![cfg(target_os = "linux")]

#[path = "support/fixture_namespace.rs"]
mod fixture_namespace;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn project() -> std::path::PathBuf {
    let root = fixture_namespace::allocate(&std::env::temp_dir(), "clog-setup-cli-").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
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

#[allow(unsafe_code)] // The returned pidfd is immediately owned and closed by this helper.
fn probe_pidfd(pid: u32) -> std::io::Result<()> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
    Ok(())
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
fn preview_reports_the_selected_working_directory_for_structured_commands() {
    let selected = project();
    let other = project();
    let output = Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(&other)
        .env("PATH", other.join("empty-path"))
        .args([
            "setup",
            "--project-dir",
            selected.to_str().unwrap(),
            "--collector",
            "landlock",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let helper = value["collectors"][0]["features"]
        .as_array()
        .unwrap()
        .iter()
        .find(|feature| feature["name"] == "Landlock helper")
        .unwrap();
    assert_eq!(
        helper["remediation"]["working_directory"],
        selected.to_str().unwrap()
    );
    assert_eq!(
        helper["remediation"]["command"],
        serde_json::json!(["asb", "tool", "install", "landlock-core"])
    );
    assert!(!selected.join("tools").exists());
    assert!(!other.join("tools").exists());
    fs::remove_dir_all(selected).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn check_displays_project_qualified_helper_commands_without_installing() {
    let parent = project();
    let selected = parent.join("project's $(touch SHOULD_NOT_RUN)");
    fs::create_dir(&selected).unwrap();
    fs::rename(parent.join(".asb"), selected.join(".asb")).unwrap();
    let other = project();
    for (collector, helper, excluded) in [
        ("landlock", "landlock-core", "apparmor-core"),
        ("apparmor", "apparmor-core", "landlock-core"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_clog"))
            .current_dir(&other)
            .env("PATH", other.join("empty-path"))
            .args([
                "check",
                "--project-dir",
                selected.to_str().unwrap(),
                "--collector",
                collector,
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        let command = text
            .lines()
            .map(str::trim)
            .find(|line| {
                line.starts_with("asb --project-dir ")
                    && line.ends_with(&format!(" tool install {helper}"))
            })
            .expect("check must show a project-qualified helper installation command");
        assert!(!text.contains(&format!("tool install {excluded}")));
        let decoded = Command::new("/bin/sh")
            .current_dir(&other)
            .args(["-c", &format!("set -- {command}; printf '%s\\n' \"$@\"")])
            .output()
            .unwrap();
        assert!(decoded.status.success());
        assert_eq!(
            String::from_utf8(decoded.stdout)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [
                "asb",
                "--project-dir",
                selected.to_str().unwrap(),
                "tool",
                "install",
                helper
            ]
        );
    }
    assert!(!selected.join("tools").exists());
    assert!(!other.join("tools").exists());
    assert!(!other.join("SHOULD_NOT_RUN").exists());
    fs::remove_dir_all(parent).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn check_with_uninitialized_selected_project_does_not_suggest_unqualified_install() {
    let other = project();
    let selected = other.join("missing-project");
    fs::create_dir(&selected).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(&other)
        .env("PATH", other.join("empty-path"))
        .args([
            "check",
            "--project-dir",
            selected.to_str().unwrap(),
            "--collector",
            "landlock",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Initialize the selected project first"));
    assert!(text.contains("same project and collector selections"));
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("asb tool install"))
    );
    assert!(!selected.join("tools").exists());
    assert!(!other.join("tools").exists());
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn non_utf8_check_guidance_uses_setup_without_check_only_options() {
    use std::os::unix::ffi::OsStringExt;
    let parent = project();
    let selected = parent.join(std::ffi::OsString::from_vec(b"project-\xff".to_vec()));
    fs::create_dir(&selected).unwrap();
    fs::rename(parent.join(".asb"), selected.join(".asb")).unwrap();
    let other = project();
    let output = Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(&other)
        .env("PATH", other.join("empty-path"))
        .arg("check")
        .arg("--project-dir")
        .arg(&selected)
        .args(["--collector", "landlock"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Project path is not UTF-8; use `clog setup`"));
    assert!(text.contains("Do not pass check-only options such as `--probe-output`"));
    assert!(!selected.join("tools").exists());
    assert!(!other.join("tools").exists());
    fs::remove_dir_all(parent).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn non_utf8_preview_guidance_requires_the_selected_project() {
    use std::os::unix::ffi::OsStringExt;
    let selected_parent = project();
    let selected = selected_parent.join(std::ffi::OsString::from_vec(b"project-\xff".to_vec()));
    fs::create_dir(&selected).unwrap();
    fs::rename(selected_parent.join(".asb"), selected.join(".asb")).unwrap();
    let other = project();
    let output = Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(&other)
        .env("PATH", other.join("empty-path"))
        .arg("setup")
        .arg("--project-dir")
        .arg(&selected)
        .args(["--collector", "landlock"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Project path is not UTF-8"));
    assert!(text.contains("rerun the same `clog setup` command with `--apply --yes`"));
    assert!(text.contains("preserving all original options"));
    assert!(text.contains("`--project-dir` and `--collector` arguments"));
    assert!(text.contains("Landlock helper"));
    assert!(!text.contains("AppArmor helper"));
    assert!(!selected.join("tools").exists());
    assert!(!other.join("tools").exists());
    fs::remove_dir_all(selected_parent).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn scoped_privilege_advice_is_collector_specific_and_not_applied() {
    use std::os::unix::fs::PermissionsExt;
    let root = project();
    let other = project();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let bin = root.join("sentinels");
    fs::create_dir(&bin).unwrap();
    for executable in ["clog", "sh", "mktemp"] {
        let sentinel = bin.join(executable);
        fs::write(
            &sentinel,
            "#!/bin/sh\nprintf invoked >> \"$CLOG_SENTINEL\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for collector in ["apparmor", "landlock"] {
        let output = Command::new(env!("CARGO_BIN_EXE_clog"))
            .current_dir(&other)
            .env("PATH", &bin)
            .args([
                "setup",
                "--project-dir",
                root.to_str().unwrap(),
                "--collector",
                collector,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let feature = value["collectors"][0]["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"].as_str().unwrap().ends_with("privilege"))
            .unwrap();
        let advice = &feature["remediation"]["advice"][0];
        let args: Vec<&str> = advice["command"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .collect();
        assert_eq!(args[0], "sh");
        assert_eq!(args[4], root.to_str().unwrap());
        assert_eq!(args[5], collector);
        assert_eq!(advice["requires_privilege"], true);
        assert_eq!(advice["persistent"], true);
        assert!(
            advice["description"]
                .as_str()
                .unwrap()
                .contains("not authorization for run")
        );
        let result = Command::new(env!("CARGO_BIN_EXE_clog"))
            .current_dir(&other)
            .env("PATH", &bin)
            .env("CLOG_SENTINEL", root.join("advice-executed"))
            .args([
                "setup",
                "--project-dir",
                root.to_str().unwrap(),
                "--collector",
                collector,
                "--apply",
                "--yes",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!root.join("advice-executed").exists());

        let command = Command::new("/bin/sh")
            .current_dir(&other)
            .env("CLOG_PROBE_PARENT", &other)
            .env(
                "PATH",
                format!(
                    "{}:/usr/bin:/bin",
                    env!("CARGO_BIN_EXE_clog").rsplit_once('/').unwrap().0
                ),
            )
            .args(&args[1..])
            .output()
            .unwrap();
        if !command.status.success()
            && String::from_utf8_lossy(&command.stderr).contains("unsafe probe output ancestor /")
        {
            let text = String::from_utf8_lossy(&command.stdout);
            let parent = text
                .lines()
                .find_map(|line| line.strip_prefix("Probe temporary directory: "))
                .unwrap();
            fs::remove_dir_all(parent).unwrap();
            continue;
        }
        assert!(
            command.status.success(),
            "{}",
            String::from_utf8_lossy(&command.stderr)
        );
        let text = String::from_utf8_lossy(&command.stdout);
        assert!(text.contains(&format!(
            "Probe temporary directory: {}/clog-probe.",
            other.display()
        )));
        assert!(
            text.contains(&format!("{collector} attachment probe: not_attempted")),
            "{text}"
        );
        let capture = text
            .lines()
            .find_map(|line| line.strip_prefix("Probe evidence retained in "))
            .unwrap();
        let capture = Path::new(capture);
        assert_eq!(
            fs::metadata(capture.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::remove_dir_all(capture.parent().unwrap()).unwrap();
    }
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(other).unwrap();
}

#[test]
fn apparmor_check_includes_kernel_qualification_without_changing_readiness() {
    let root = project();
    let output = clog(&root, &["check", "--collector", "apparmor", "--json"]);
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let collector = &value["collectors"][0];
    assert_eq!(collector["id"], "apparmor");
    assert_eq!(collector["readiness"], "unavailable");
    let qualification = &collector["qualifications"][0];
    assert_eq!(qualification["name"], "AppArmor kernel inventory");
    assert!(
        qualification["observation"]
            .as_str()
            .unwrap()
            .starts_with("Kernel release")
    );
    let setup = clog(&root, &["setup", "--collector", "apparmor", "--json"]);
    let setup: serde_json::Value = serde_json::from_slice(&setup.stdout).unwrap();
    assert_eq!(
        setup["collectors"][0]["qualifications"],
        collector["qualifications"]
    );
    assert_eq!(setup["collectors"][0]["readiness"], collector["readiness"]);
    let text = clog(&root, &["check", "--collector", "apparmor"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("AppArmor kernel inventory"));
    let landlock = clog(&root, &["check", "--collector", "landlock", "--json"]);
    let landlock: serde_json::Value = serde_json::from_slice(&landlock.stdout).unwrap();
    assert!(landlock["collectors"][0].get("qualifications").is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn check_reports_live_attach_prerequisite_as_unprobed() {
    let root = project();
    let output = clog(&root, &["check", "--json"]);
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema_version"], 3);
    let feature = value["features"]
        .as_array()
        .unwrap()
        .iter()
        .find(|feature| feature["name"] == "Live attach pidfd")
        .unwrap();
    assert_eq!(feature["supported"], true);
    assert!(feature["available"].is_null());
    assert!(
        feature["description"]
            .as_str()
            .unwrap()
            .contains("process descriptor")
    );
    assert!(
        feature["observation"]
            .as_str()
            .unwrap()
            .contains("Not probed by check")
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn automatic_check_does_not_infer_helper_authorization_from_broad_sudo() {
    use std::os::unix::fs::PermissionsExt;
    let root = project();
    let bin = root.join("sentinels");
    fs::create_dir(&bin).unwrap();
    let sudo = bin.join("sudo");
    fs::write(
        &sudo,
        "#!/bin/sh\nprintf invoked >> \"$CLOG_SENTINEL\"\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(sudo, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = root.join("sudo-invoked");
    let output = Command::new(env!("CARGO_BIN_EXE_clog"))
        .current_dir(&root)
        .env("PATH", &bin)
        .env("CLOG_SENTINEL", &sentinel)
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for collector in ["apparmor", "landlock"] {
        let report = value["collectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|report| report["id"] == collector)
            .unwrap();
        let privilege = report["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"].as_str().unwrap().ends_with("privilege"))
            .unwrap();
        assert_eq!(privilege["status"], "unknown");
        assert!(privilege["available"].is_null());
    }
    assert!(!sentinel.exists());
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

#[test]
fn package_advice_is_never_executed_by_preview_or_apply() {
    use std::os::unix::fs::PermissionsExt;
    for collector in ["apparmor", "landlock"] {
        let root = project();
        let bin = root.join("sentinels");
        fs::create_dir(&bin).unwrap();
        for executable in ["apt-get", "dnf"] {
            let path = bin.join(executable);
            fs::write(
                &path,
                "#!/bin/sh\nprintf invoked >> \"$CLOG_SENTINEL\"\nexit 1\n",
            )
            .unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sudo = bin.join("sudo");
        fs::write(&sudo, "#!/bin/sh\nif [ \"$1\" = '-n' ] && [ \"$2\" = 'true' ]; then exit 1; fi\nprintf invoked >> \"$CLOG_SENTINEL\"\nexit 1\n").unwrap();
        fs::set_permissions(sudo, fs::Permissions::from_mode(0o700)).unwrap();
        let invoke = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_clog"))
                .current_dir(&root)
                .env("PATH", &bin)
                .env("CLOG_SENTINEL", root.join("package-command-executed"))
                .args(args)
                .output()
                .unwrap()
        };
        let preview = invoke(&["setup", "--collector", collector, "--json"]);
        assert!(preview.status.success());
        let value: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
        let helper = value["collectors"][0]["features"]
            .as_array()
            .unwrap()
            .iter()
            .find(|feature| feature["name"].as_str().unwrap().ends_with("helper"))
            .unwrap();
        let advice = helper["remediation"]["advice"].as_array().unwrap();
        assert_eq!(advice.len(), 3);
        assert!(
            advice
                .iter()
                .all(|item| item["requires_privilege"] == true && item["persistent"] == true)
        );
        assert!(
            helper["remediation"]["observation"]
                .as_str()
                .unwrap()
                .contains("bpftool")
        );
        let text = invoke(&["setup", "--collector", collector]);
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(text.contains("sudo apt-get install") && text.contains("sudo dnf install"));
        assert!(!root.join("package-command-executed").exists());
        let apply = invoke(&["setup", "--collector", collector, "--apply", "--yes"]);
        assert!(!apply.status.success());
        assert!(!root.join("package-command-executed").exists());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn unavailable_automatic_and_explicit_selection_never_start_workload_or_attach() {
    let root = project();
    let marker = root.join("workload-started");
    let run = clog(
        &root,
        &[
            "run",
            "--output",
            "automatic",
            "--",
            "/usr/bin/touch",
            marker.to_str().unwrap(),
        ],
    );
    assert!(!run.status.success());
    let error = String::from_utf8_lossy(&run.stderr);
    assert!(
        error.contains("apparmor unavailable:") && error.contains("landlock unavailable:"),
        "{error}"
    );
    assert!(!marker.exists() && !root.join("automatic").exists());

    let required = clog(
        &root,
        &[
            "run",
            "--collector",
            "landlock",
            "--output",
            "required",
            "--",
            "/usr/bin/touch",
            marker.to_str().unwrap(),
        ],
    );
    assert!(!required.status.success());
    assert!(String::from_utf8_lossy(&required.stderr).contains("clog check --collector landlock"));
    assert!(!marker.exists() && !root.join("required").exists());

    let mut target = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
    let pid = target.id().to_string();
    // Probe independently so a Clog regression cannot masquerade as an unsupported kernel.
    if let Err(error) = probe_pidfd(target.id()) {
        assert!(
            matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EACCES | libc::EINVAL)
            ),
            "pidfd probe failed unexpectedly: {error}"
        );
        assert!(target.try_wait().unwrap().is_none());
        target.kill().unwrap();
        target.wait().unwrap();
        fs::remove_dir_all(root).unwrap();
        return;
    }
    let attach = clog(&root, &["attach", "--output", "attached", &pid]);
    assert!(!attach.status.success());
    let error = String::from_utf8_lossy(&attach.stderr);
    assert!(
        error.contains("apparmor unavailable:") && error.contains("landlock unavailable:"),
        "{error}"
    );
    assert!(target.try_wait().unwrap().is_none());
    assert!(!root.join("attached").exists());
    let required = clog(
        &root,
        &[
            "attach",
            "--collector",
            "apparmor",
            "--output",
            "required-attach",
            &pid,
        ],
    );
    assert!(!required.status.success());
    assert!(String::from_utf8_lossy(&required.stderr).contains("clog check --collector apparmor"));
    assert!(target.try_wait().unwrap().is_none());
    target.kill().unwrap();
    target.wait().unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probe_skips_unavailable_selected_collector_and_refuses_existing_output() {
    let root = project();
    let result = clog(
        &root,
        &[
            "check",
            "--collector",
            "landlock",
            "--json",
            "--probe-output",
            "probe",
        ],
    );
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["collectors"].as_array().unwrap().len(), 1);
    assert_eq!(value["collectors"][0]["probe"]["status"], "not_attempted");
    assert_eq!(value["collectors"][0]["readiness"], "unavailable");
    assert_eq!(value["collectors"][0]["ready"], false);
    assert!(root.join("probe").is_dir());
    fs::write(root.join("probe/sentinel"), b"preserve").unwrap();
    let repeated = clog(&root, &["check", "--probe-output", "probe"]);
    assert!(!repeated.status.success());
    assert_eq!(fs::read(root.join("probe/sentinel")).unwrap(), b"preserve");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probe_rejects_nonprivate_output_parent() {
    use std::os::unix::fs::PermissionsExt;
    let root = project();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let result = clog(&root, &["check", "--probe-output", "probe"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("inaccessible to group and others"));
    assert!(!root.join("probe").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probe_rejects_untrusted_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    let root = project();
    let outer = root.join("shared");
    let private = outer.join("private");
    fs::create_dir(&outer).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o777)).unwrap();
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let result = clog(&root, &["check", "--probe-output", "shared/private/probe"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsafe probe output ancestor"));
    assert!(!private.join("probe").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probe_rejects_symlink_ancestors_and_parent_traversal() {
    use std::os::unix::fs::symlink;
    let root = project();
    fs::create_dir(root.join("private")).unwrap();
    symlink("private", root.join("link")).unwrap();
    for path in ["link/probe", "private/../probe"] {
        let result = clog(&root, &["check", "--probe-output", path]);
        assert!(!result.status.success(), "unexpected success for {path}");
    }
    assert!(!root.join("private/probe").exists());
    assert!(!root.join("probe").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probe_accepts_searchable_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    let root = project();
    let outer = root.join("searchable");
    let private = outer.join("private");
    fs::create_dir(&outer).unwrap();
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o111)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let result = clog(
        &root,
        &["check", "--probe-output", "searchable/private/probe"],
    );
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(private.join("probe").is_dir());
    fs::remove_dir_all(root).unwrap();
}
