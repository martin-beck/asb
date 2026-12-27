#[cfg(test)]
use super::host_executable;
use super::{StaticTool, ToolKind};
use crate::Error;
use crate::install::{
    InstallResult, OperationContext, ProducerDirectory, Purpose, Recipe, make_executable,
    process::Capture,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
};

pub(super) static ADAPTER: StaticTool = StaticTool::new(
    "apparmor-core",
    Recipe::Custom {
        executable: "apparmor-core",
        description: "build the project-local AppArmor CO-RE collector for the running kernel",
        summary: "project-local AppArmor CO-RE helper",
        install,
        guest_assets: None,
    },
    ToolKind::Collector,
)
.with_init_runtime();

const INVENTORY: &str = include_str!("../collectors/adapters/apparmor/inventory.json");
const BPF_SOURCE: &str = include_str!("../collectors/adapters/apparmor/core/apparmor_core.bpf.c");
const HELPER_SOURCE: &str = include_str!("../collectors/adapters/apparmor/core/apparmor_core.c");
const LIVE_ATTACH_SOURCE: &str = include_str!("../collectors/adapters/live_attach.h");
const LIFECYCLE_MISSES_SOURCE: &str = include_str!("../collectors/adapters/lifecycle_misses.h");
const LIVE_THREAD_SOURCE: &str = include_str!("../collectors/adapters/live_thread.bpf.h");
const REPLAY_MARKER_FD_SOURCE: &str = include_str!("../collectors/adapters/replay_marker_fd.h");
const PROFILE: &str =
    include_str!("../collectors/adapters/apparmor/core/asb-observe-complain.profile");
const BTF_HEADER_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const BINARY_LIMIT: u64 = 128 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BuildReceipt {
    schema_version: u32,
    audit_enabled: bool,
    source_sha256: String,
    object_sha256: String,
    helper_sha256: String,
}

fn source_digest(header: &str) -> String {
    let mut digest = Sha256::new();
    for source in [
        BPF_SOURCE,
        HELPER_SOURCE,
        LIVE_ATTACH_SOURCE,
        LIFECYCLE_MISSES_SOURCE,
        LIVE_THREAD_SOURCE,
        REPLAY_MARKER_FD_SOURCE,
        INVENTORY,
        header,
    ] {
        digest.update((source.len() as u64).to_le_bytes());
        digest.update(source.as_bytes());
    }
    format!("{:x}", digest.finalize())
}

pub(super) fn binary_digest(path: &Path) -> Result<String, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > BINARY_LIMIT {
        return Err("collector binary is not a bounded nonempty regular file".into());
    }
    let mut reader = file.take(BINARY_LIMIT + 1);
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let size = reader
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if size == 0 {
            break;
        }
        count += size as u64;
        if count > BINARY_LIMIT {
            return Err("collector binary exceeds its size bound".into());
        }
        hash.update(&buffer[..size]);
    }
    if count == 0 {
        return Err("collector binary is empty".into());
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn build_receipt(root: &Path, header: &str, audit_enabled: bool) -> Result<BuildReceipt, String> {
    Ok(BuildReceipt {
        schema_version: 2,
        audit_enabled,
        source_sha256: source_digest(header),
        object_sha256: binary_digest(&root.join("apparmor_core.bpf.o"))?,
        helper_sha256: binary_digest(&root.join("bin/apparmor-core"))?,
    })
}

pub(crate) fn require_current_sources(root: &Path) -> Result<(), String> {
    let expected_header =
        hook_header(INVENTORY).map_err(|error| format!("AppArmor inventory: {error}"))?;
    for (name, expected) in [
        ("source/apparmor_core.bpf.c", BPF_SOURCE),
        ("source/apparmor_core.c", HELPER_SOURCE),
        ("source/live_attach.h", LIVE_ATTACH_SOURCE),
        ("source/lifecycle_misses.h", LIFECYCLE_MISSES_SOURCE),
        ("source/live_thread.bpf.h", LIVE_THREAD_SOURCE),
        ("source/replay_marker_fd.h", REPLAY_MARKER_FD_SOURCE),
        ("apparmor_hooks.h", expected_header.as_str()),
    ] {
        let path = Path::new(name);
        let parent = path
            .parent()
            .map_or_else(|| root.to_path_buf(), |p| root.join(p));
        let filename = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or("invalid AppArmor source name")?;
        let actual =
            crate::compare::read_apparmor_evidence(&parent, filename, expected.len() as u64 + 1);
        if actual.ok().as_deref() != Some(expected.as_bytes()) {
            return Err(format!(
                "The project-local AppArmor collector is stale or incomplete ({name} does not match this ASB build). Run `asb tool install apparmor-core` and retry. Existing captures are not modified."
            ));
        }
    }
    let receipt = crate::compare::read_apparmor_evidence(root, "build-receipt.json", 4096)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BuildReceipt>(&bytes).ok());
    let release =
        fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|error| error.to_string())?;
    let audit_enabled = crate::collectors::adapters::apparmor::reviewed_release(release.trim());
    if receipt != build_receipt(root, &expected_header, audit_enabled).ok() || receipt.is_none() {
        return Err("The project-local AppArmor collector build receipt is missing, stale or does not match the installed binaries. Run `asb tool install apparmor-core` and retry; existing captures are not modified.".into());
    }
    Ok(())
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !value.as_bytes()[0].is_ascii_digit()
}

fn hook_header(source: &str) -> Result<String, String> {
    let document: serde_json::Value = serde_json::from_str(source).map_err(|e| e.to_string())?;
    if document["schema_version"].as_u64() != Some(1)
        || document["linux_release"].as_str() != Some("7.3.8")
    {
        return Err("unsupported AppArmor inventory schema or Linux release".into());
    }
    let hooks = document["hooks"]
        .as_array()
        .ok_or("inventory has no hooks array")?;
    if hooks.len() != 81 || document["hook_count"].as_u64() != Some(81) {
        return Err("AppArmor inventory must declare exactly 81 hooks".into());
    }
    let mut names = HashSet::new();
    let mut functions = HashSet::new();
    let mut lines = Vec::with_capacity(hooks.len());
    let mut void_bits = [0u8; 11];
    for (i, hook) in hooks.iter().enumerate() {
        let name = hook["hook"].as_str().ok_or("hook name is missing")?;
        let function = hook["function"]
            .as_str()
            .ok_or("hook function is missing")?;
        let return_type = hook["return_type"]
            .as_str()
            .ok_or("hook return type is missing")?;
        if !identifier(name)
            || !identifier(function)
            || !names.insert(name)
            || !functions.insert(function)
        {
            return Err(format!(
                "invalid or duplicate AppArmor inventory hook at index {i}"
            ));
        }
        match return_type {
            "void" => void_bits[i / 8] |= 1 << (i % 8),
            "int" => {}
            _ => return Err(format!("unsupported return type for {name}: {return_type}")),
        }
        lines.push(format!("    {{\"{name}\", \"{function}\"}},"));
    }
    let bits = void_bits.map(|byte| byte.to_string()).join(", ");
    Ok(format!(
        "/* Generated from the reviewed AppArmor inventory, in receipt-ID order. */\n\
         #define APPARMOR_HOOK_COUNT 81\n\
         static const unsigned char apparmor_void_bits[11] = {{{bits}}};\n\
         #ifndef __BPF__\n\
         struct hook_spec {{ const char *name; const char *function; }};\n\
         static const struct hook_spec apparmor_hooks[81] = {{\n{}\n}};\n\
         #endif\n",
        lines.join("\n")
    ))
}

fn target_arch(arch: &str) -> InstallResult<&'static str> {
    match arch {
        "x86_64" => Ok("-D__TARGET_ARCH_x86"),
        "aarch64" => Ok("-D__TARGET_ARCH_arm64"),
        _ => Err(Error::Input(format!("unsupported AppArmor CO-RE architecture: {arch}")).into()),
    }
}

fn install(
    context: &OperationContext,
    root: &Path,
    progress: &mut dyn FnMut(u8, crate::install::ProgressStage),
) -> InstallResult<PathBuf> {
    if !cfg!(target_os = "linux") || !cfg!(target_endian = "little") {
        return Err(Error::Input("AppArmor CO-RE requires little-endian Linux".into()).into());
    }
    let header =
        hook_header(INVENTORY).map_err(|e| Error::Input(format!("AppArmor inventory: {e}")))?;
    let super::core_build::Requirements { bpftool, clang, cc } =
        super::core_build::requirements().map_err(|error| Error::Input(format!(
            "AppArmor CO-RE installation needs {error}. Install the prerequisites and rerun `asb tool install apparmor-core`.\n{}", super::core_build::package_help()
        )))?;
    let root = std::path::absolute(root).map_err(crate::io_error)?;
    let destination = root.clone();
    let stage = root.join(format!(".build-{}", super::runtime::unique_id()));
    fs::create_dir(&stage).map_err(crate::io_error)?;
    let root = stage.as_path();
    fs::create_dir_all(root.join("bin")).map_err(crate::io_error)?;
    fs::create_dir_all(root.join("source")).map_err(crate::io_error)?;
    fs::write(root.join("asb-observe-complain.profile"), PROFILE).map_err(crate::io_error)?;
    fs::write(root.join("source/apparmor_core.bpf.c"), BPF_SOURCE).map_err(crate::io_error)?;
    fs::write(root.join("source/apparmor_core.c"), HELPER_SOURCE).map_err(crate::io_error)?;
    fs::write(root.join("source/live_attach.h"), LIVE_ATTACH_SOURCE).map_err(crate::io_error)?;
    fs::write(
        root.join("source/lifecycle_misses.h"),
        LIFECYCLE_MISSES_SOURCE,
    )
    .map_err(crate::io_error)?;
    fs::write(root.join("source/live_thread.bpf.h"), LIVE_THREAD_SOURCE)
        .map_err(crate::io_error)?;
    fs::write(
        root.join("source/replay_marker_fd.h"),
        REPLAY_MARKER_FD_SOURCE,
    )
    .map_err(crate::io_error)?;
    fs::write(root.join("apparmor_hooks.h"), header).map_err(crate::io_error)?;
    let owner = ProducerDirectory::open(root)?;
    let mut scope = owner.scope(context);
    progress(15, crate::install::ProgressStage::CheckingHost);
    let mut dump = scope.prepare(&bpftool, Purpose::Probe, "AppArmor kernel BTF header")?;
    dump.capture(Capture::Inspect {
        stream_bytes: BTF_HEADER_CAPTURE_BYTES,
        total_bytes: BTF_HEADER_CAPTURE_BYTES,
    });
    dump.command_mut()
        .args([
            "btf",
            "dump",
            "file",
            "/sys/kernel/btf/vmlinux",
            "format",
            "c",
        ])
        .stderr(Stdio::null())
        .stdin(Stdio::null());
    let dump = scope.run(dump)?;
    if !dump.status.success() || dump.stdout.is_empty() {
        return Err(Error::Io(super::btf_header::failure(
            &bpftool,
            "apparmor",
            dump.status.success(),
            dump.stdout.is_empty(),
        ))
        .into());
    }
    fs::write(root.join("vmlinux.h"), dump.stdout).map_err(|error| {
        Error::Io(format!(
            "{}: {error}",
            super::btf_header::failure(&bpftool, "apparmor", true, false)
        ))
    })?;
    progress(50, crate::install::ProgressStage::Building);
    let object = root.join("apparmor_core.bpf.o");
    let mut bpf = scope.prepare(&clang, Purpose::Build, "AppArmor CO-RE BPF compilation")?;
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").map_err(crate::io_error)?;
    let audit_enabled = crate::collectors::adapters::apparmor::reviewed_release(release.trim());
    if !audit_enabled {
        bpf.command_mut().arg("-DASB_NO_AUDIT");
    }
    bpf.command_mut()
        .args([
            "-g",
            "-O2",
            "-target",
            "bpf",
            target_arch(std::env::consts::ARCH)?,
            "-D__BPF__",
            "-I",
        ])
        .arg(root)
        .args(["-I", "/usr/include", "-c"])
        .arg(root.join("source/apparmor_core.bpf.c"))
        .arg("-o")
        .arg(&object)
        .stdin(Stdio::null());
    if !scope.run(bpf)?.status.success() || !object.is_file() {
        return Err(Error::Io(
            "could not compile AppArmor CO-RE object; check clang and kernel BTF".into(),
        )
        .into());
    }
    progress(75, crate::install::ProgressStage::Building);
    let executable = root.join("bin/apparmor-core");
    let mut helper = scope.prepare(&cc, Purpose::Build, "AppArmor CO-RE helper compilation")?;
    helper
        .command_mut()
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(root)
        .arg(root.join("source/apparmor_core.c"))
        .args(["-lbpf", "-lelf", "-lz", "-o"])
        .arg(&executable)
        .stdin(Stdio::null());
    if !scope.run(helper)?.status.success() || !executable.is_file() {
        return Err(Error::Io(
            "could not link AppArmor CO-RE helper; install libbpf and libelf development packages"
                .into(),
        )
        .into());
    }
    make_executable(&executable)?;
    owner.consume(scope.finish()?)?;
    let receipt = build_receipt(
        root,
        &hook_header(INVENTORY).map_err(Error::Input)?,
        audit_enabled,
    )
    .map_err(Error::Io)?;
    let source = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Input("AppArmor build path is not valid UTF-8".into()))
    };
    for (name, label) in [
        ("source/apparmor_core.bpf.c", "AppArmor BPF source"),
        ("source/apparmor_core.c", "AppArmor helper source"),
        ("source/live_attach.h", "shared live-attach source"),
        ("source/lifecycle_misses.h", "shared lifecycle miss source"),
        ("source/live_thread.bpf.h", "shared live-thread BPF source"),
        (
            "source/replay_marker_fd.h",
            "replay marker descriptor source",
        ),
        ("apparmor_hooks.h", "AppArmor hook header"),
        ("asb-observe-complain.profile", "AppArmor profile"),
        ("vmlinux.h", "AppArmor kernel header"),
        ("apparmor_core.bpf.o", "AppArmor BPF object"),
    ] {
        let target = destination.join(name);
        fs::create_dir_all(target.parent().expect("AppArmor target parent"))
            .map_err(crate::io_error)?;
        crate::install::install_source_bounded_in(
            context,
            &source(&root.join(name))?,
            &target,
            label,
            BINARY_LIMIT,
        )?;
    }
    fs::create_dir_all(destination.join("bin")).map_err(crate::io_error)?;
    crate::install::install_executable_source_in(
        context,
        &source(&executable)?,
        &destination.join("bin/apparmor-core"),
        "AppArmor collector helper",
    )?;
    crate::evidence::write_json(&destination.join("build-receipt.json"), &receipt)
        .map_err(Error::Io)?;
    require_current_sources(&destination).map_err(Error::Io)?;
    fs::remove_dir_all(&stage).map_err(crate::io_error)?;
    progress(100, crate::install::ProgressStage::Ready);
    Ok(destination.join("bin/apparmor-core"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_collector_source_requires_reinstall() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "apparmor-source-version-")
                .unwrap();
        fs::create_dir(root.join("source")).unwrap();
        assert!(
            require_current_sources(&root)
                .unwrap_err()
                .contains("asb tool install apparmor-core")
        );
        fs::write(root.join("source/apparmor_core.bpf.c"), BPF_SOURCE).unwrap();
        fs::write(root.join("source/apparmor_core.c"), HELPER_SOURCE).unwrap();
        fs::write(root.join("source/live_attach.h"), LIVE_ATTACH_SOURCE).unwrap();
        fs::write(
            root.join("source/lifecycle_misses.h"),
            LIFECYCLE_MISSES_SOURCE,
        )
        .unwrap();
        fs::write(root.join("source/live_thread.bpf.h"), LIVE_THREAD_SOURCE).unwrap();
        fs::write(
            root.join("source/replay_marker_fd.h"),
            REPLAY_MARKER_FD_SOURCE,
        )
        .unwrap();
        fs::write(
            root.join("apparmor_hooks.h"),
            hook_header(INVENTORY).unwrap(),
        )
        .unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(root.join("apparmor_core.bpf.o"), b"new object").unwrap();
        fs::write(root.join("bin/apparmor-core"), b"new helper").unwrap();
        assert!(require_current_sources(&root).is_err());
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let audit_enabled = crate::collectors::adapters::apparmor::reviewed_release(release.trim());
        let receipt =
            build_receipt(&root, &hook_header(INVENTORY).unwrap(), audit_enabled).unwrap();
        crate::evidence::write_json(&root.join("build-receipt.json"), &receipt).unwrap();
        assert!(require_current_sources(&root).is_ok());
        fs::write(root.join("source/live_thread.bpf.h"), "outdated").unwrap();
        assert!(require_current_sources(&root).is_err());
        fs::write(root.join("source/live_thread.bpf.h"), LIVE_THREAD_SOURCE).unwrap();
        let incompatible =
            build_receipt(&root, &hook_header(INVENTORY).unwrap(), !audit_enabled).unwrap();
        crate::evidence::write_json(&root.join("build-receipt.json"), &incompatible).unwrap();
        assert!(require_current_sources(&root).is_err());
        crate::evidence::write_json(&root.join("build-receipt.json"), &receipt).unwrap();
        fs::write(root.join("apparmor_core.bpf.o"), b"old object").unwrap();
        assert!(require_current_sources(&root).is_err());
        fs::write(root.join("apparmor_core.bpf.o"), b"new object").unwrap();
        fs::write(root.join("bin/apparmor-core"), b"old helper").unwrap();
        assert!(require_current_sources(&root).is_err());
        fs::write(root.join("bin/apparmor-core"), b"new helper").unwrap();
        assert!(require_current_sources(&root).is_ok());
        fs::write(
            root.join("source/apparmor_core.c"),
            format!("{HELPER_SOURCE}\n/* outdated helper */\n"),
        )
        .unwrap();
        assert!(
            require_current_sources(&root)
                .unwrap_err()
                .contains("asb tool install apparmor-core")
        );
        fs::write(root.join("source/apparmor_core.c"), HELPER_SOURCE).unwrap();
        fs::write(root.join("source/apparmor_core.bpf.c"), "outdated").unwrap();
        assert!(
            require_current_sources(&root)
                .unwrap_err()
                .contains("stale or incomplete")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let source = root.join("source/apparmor_core.bpf.c");
            fs::remove_file(&source).unwrap();
            symlink("/dev/zero", &source).unwrap();
            assert!(require_current_sources(&root).is_err());
            fs::remove_file(&source).unwrap();
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(require_current_sources(&root).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inventory_generates_exact_shared_table() {
        let header = hook_header(INVENTORY).unwrap();
        assert!(header.contains("#define APPARMOR_HOOK_COUNT 81"));
        assert_eq!(header.matches("    {\"").count(), 81);
        assert!(header.contains("aa_audit_rule_init"));
    }

    #[test]
    fn malformed_inventory_fails_closed() {
        assert!(hook_header(r#"{"hook_count":81,"hooks":[]}"#).is_err());
        assert!(hook_header("{}").is_err());
        assert!(hook_header(&INVENTORY.replace("7.3.8", "7.4.0")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_helper_burst_and_output_failures() {
        if !Path::new("/usr/include/bpf/libbpf.h").is_file() {
            eprintln!("skipping native AppArmor helper tests: libbpf headers unavailable");
            return;
        }
        let Some(cc) = host_executable(Path::new("cc")) else {
            eprintln!("skipping native AppArmor helper tests: C compiler unavailable");
            return;
        };
        let dir = std::env::temp_dir()
            .join(crate::workloads::TaskIdentity::local("apparmor-core-test", None).attempt_id);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("apparmor_hooks.h"),
            hook_header(INVENTORY).unwrap(),
        )
        .unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/collectors/adapters/apparmor/core/apparmor_core_test.c");
        let binary = dir.join("apparmor-core-test");
        let compiled = std::process::Command::new(cc)
            .args(["-O2", "-Wall", "-Wextra", "-Werror"])
            .arg("-I")
            .arg(&dir)
            .arg("-I")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/collectors/adapters"))
            .arg(source)
            .args(["-lbpf", "-lelf", "-lz", "-o"])
            .arg(&binary)
            .status()
            .unwrap();
        assert!(
            compiled.success(),
            "native AppArmor helper test did not compile"
        );
        assert!(
            std::process::Command::new(binary)
                .status()
                .unwrap()
                .success()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn observation_profile_handles_disconnected_socket_paths() {
        assert!(PROFILE.contains("flags=(complain,attach_disconnected)"));
        assert!(PROFILE.contains("/** ix,"));
    }
}
