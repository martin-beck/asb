use super::{StaticTool, ToolKind};
use crate::Error;
use crate::install::{
    InstallResult, OperationContext, ProducerDirectory, Purpose, Recipe, make_executable,
    process::Capture,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};

pub(super) static ADAPTER: StaticTool = StaticTool::new(
    "landlock-core",
    Recipe::Custom {
        executable: "landlock-core",
        description: "build the project-local Landlock CO-RE collector for the running kernel",
        summary: "project-local Landlock CO-RE helper",
        install,
        guest_assets: None,
    },
    ToolKind::Collector,
)
.with_init_runtime();

const BPF_SOURCE: &str =
    include_str!("../collectors/adapters/landlock_filesystem_diagnostic/core/landlock_core.bpf.c");
const HELPER_SOURCE: &str =
    include_str!("../collectors/adapters/landlock_filesystem_diagnostic/core/landlock_core.c");
const LIVE_ATTACH_SOURCE: &str = include_str!("../collectors/adapters/live_attach.h");
const LIFECYCLE_MISSES_SOURCE: &str = include_str!("../collectors/adapters/lifecycle_misses.h");
const LIVE_THREAD_SOURCE: &str = include_str!("../collectors/adapters/live_thread.bpf.h");
const REPLAY_MARKER_FD_SOURCE: &str = include_str!("../collectors/adapters/replay_marker_fd.h");
const BTF_HEADER_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BuildReceipt {
    schema_version: u32,
    source_sha256: String,
    object_sha256: String,
    helper_sha256: String,
}

fn build_receipt(root: &Path) -> Result<BuildReceipt, String> {
    let mut digest = Sha256::new();
    for source in [
        BPF_SOURCE,
        HELPER_SOURCE,
        LIVE_ATTACH_SOURCE,
        LIFECYCLE_MISSES_SOURCE,
        LIVE_THREAD_SOURCE,
        REPLAY_MARKER_FD_SOURCE,
    ] {
        digest.update((source.len() as u64).to_le_bytes());
        digest.update(source.as_bytes());
    }
    Ok(BuildReceipt {
        schema_version: 1,
        source_sha256: format!("{:x}", digest.finalize()),
        object_sha256: super::apparmor_core::binary_digest(&root.join("landlock_core.bpf.o"))?,
        helper_sha256: super::apparmor_core::binary_digest(&root.join("bin/landlock-core"))?,
    })
}

pub(crate) fn require_current_sources(root: &Path) -> Result<(), String> {
    let failure = || {
        "The project-local Landlock collector is stale, incomplete, or does not match its build receipt. Run `asb tool install landlock-core` and retry; existing captures are not modified.".to_owned()
    };
    for (name, expected) in [
        ("landlock_core.bpf.c", BPF_SOURCE),
        ("landlock_core.c", HELPER_SOURCE),
        ("live_attach.h", LIVE_ATTACH_SOURCE),
        ("lifecycle_misses.h", LIFECYCLE_MISSES_SOURCE),
        ("live_thread.bpf.h", LIVE_THREAD_SOURCE),
        ("replay_marker_fd.h", REPLAY_MARKER_FD_SOURCE),
    ] {
        let actual = crate::compare::read_apparmor_evidence(
            &root.join("source"),
            name,
            expected.len() as u64 + 1,
        );
        if actual.ok().as_deref() != Some(expected.as_bytes()) {
            return Err(failure());
        }
    }
    let receipt = crate::compare::read_apparmor_evidence(root, "build-receipt.json", 4096)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BuildReceipt>(&bytes).ok());
    if receipt.is_none() || receipt != build_receipt(root).ok() {
        return Err(failure());
    }
    Ok(())
}

fn install(
    context: &OperationContext,
    root: &Path,
    progress: &mut dyn FnMut(u8, crate::install::ProgressStage),
) -> InstallResult<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Err(Error::Input("Landlock CO-RE collection requires Linux".into()).into());
    }
    let super::core_build::Requirements { bpftool, clang, cc } =
        super::core_build::requirements().map_err(|error| Error::Input(missing(&error)))?;
    let destination = std::path::absolute(root).map_err(crate::io_error)?;
    let stage = destination.join(format!(".build-{}", super::runtime::unique_id()));
    fs::create_dir(&stage).map_err(crate::io_error)?;
    let root = stage.as_path();
    fs::create_dir_all(root.join("bin")).map_err(crate::io_error)?;
    fs::create_dir_all(root.join("source")).map_err(crate::io_error)?;
    fs::write(root.join("source/landlock_core.bpf.c"), BPF_SOURCE).map_err(crate::io_error)?;
    fs::write(root.join("source/landlock_core.c"), HELPER_SOURCE).map_err(crate::io_error)?;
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
    let owner = ProducerDirectory::open(root)?;
    let mut scope = owner.scope(context);
    let vmlinux = root.join("vmlinux.h");
    progress(15, crate::install::ProgressStage::CheckingHost);
    let mut dump = scope.prepare(&bpftool, Purpose::Probe, "kernel BTF header generation")?;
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
            "landlock",
            dump.status.success(),
            dump.stdout.is_empty(),
        ))
        .into());
    }
    write_btf_header(&vmlinux, &dump.stdout).map_err(|error| {
        Error::Io(format!(
            "{}: {error}",
            super::btf_header::failure(&bpftool, "landlock", true, false)
        ))
    })?;
    progress(50, crate::install::ProgressStage::Building);
    let architecture = target_arch(std::env::consts::ARCH)?;
    let object = root.join("landlock_core.bpf.o");
    let mut bpf = scope.prepare(&clang, Purpose::Build, "Landlock CO-RE BPF compilation")?;
    bpf.command_mut()
        .args(["-g", "-O2", "-target", "bpf", architecture, "-I"])
        .arg(root)
        .args(["-I", "/usr/include", "-c"])
        .arg(root.join("source/landlock_core.bpf.c"))
        .arg("-o")
        .arg(&object)
        .stdin(Stdio::null());
    if !scope.run(bpf)?.status.success() || !object.is_file() {
        return Err(Error::Io(format!("could not compile the Landlock CO-RE object; install matching compiler and libbpf development packages, then rerun `asb tool install landlock-core`:\n\n{}", packages())).into());
    }
    progress(75, crate::install::ProgressStage::Building);
    let executable = root.join("bin/landlock-core");
    let mut helper = scope.prepare(&cc, Purpose::Build, "Landlock CO-RE helper compilation")?;
    helper
        .command_mut()
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-I", "/usr/include"])
        .arg(root.join("source/landlock_core.c"))
        .args(["-lbpf", "-lelf", "-lz", "-o"])
        .arg(&executable)
        .stdin(Stdio::null());
    if !scope.run(helper)?.status.success() || !executable.is_file() {
        return Err(Error::Io(format!("could not link the Landlock CO-RE helper; install libbpf and libelf development packages, then rerun `asb tool install landlock-core`:\n\n{}", packages())).into());
    }
    make_executable(&executable)?;
    owner.consume(scope.finish()?)?;
    let receipt = build_receipt(root).map_err(Error::Io)?;
    let source = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Input("Landlock build path is not valid UTF-8".into()))
    };
    for (name, label) in [
        ("source/landlock_core.bpf.c", "Landlock BPF source"),
        ("source/landlock_core.c", "Landlock helper source"),
        ("source/live_attach.h", "shared live-attach source"),
        ("source/lifecycle_misses.h", "shared lifecycle miss source"),
        ("source/live_thread.bpf.h", "shared live-thread BPF source"),
        (
            "source/replay_marker_fd.h",
            "replay marker descriptor source",
        ),
        ("vmlinux.h", "Landlock kernel header"),
        ("landlock_core.bpf.o", "Landlock BPF object"),
    ] {
        let target = destination.join(name);
        fs::create_dir_all(target.parent().expect("Landlock target parent"))
            .map_err(crate::io_error)?;
        crate::install::install_source_bounded_in(
            context,
            &source(&root.join(name))?,
            &target,
            label,
            128 * 1024 * 1024,
        )?;
    }
    fs::create_dir_all(destination.join("bin")).map_err(crate::io_error)?;
    crate::install::install_executable_source_in(
        context,
        &source(&executable)?,
        &destination.join("bin/landlock-core"),
        "Landlock collector helper",
    )?;
    crate::evidence::write_json(&destination.join("build-receipt.json"), &receipt)
        .map_err(Error::Io)?;
    require_current_sources(&destination).map_err(Error::Io)?;
    fs::remove_dir_all(&stage).map_err(crate::io_error)?;
    progress(100, crate::install::ProgressStage::Ready);
    Ok(destination.join("bin/landlock-core"))
}

fn write_btf_header(path: &Path, output: &[u8]) -> std::io::Result<()> {
    if output.is_empty() {
        return Err(std::io::Error::other("empty kernel BTF header"));
    }
    fs::write(path, output)
}

fn target_arch(architecture: &str) -> InstallResult<&'static str> {
    match architecture {
        "x86_64" => Ok("-D__TARGET_ARCH_x86"),
        "aarch64" => Ok("-D__TARGET_ARCH_arm64"),
        unsupported => Err(Error::Input(format!(
            "Landlock CO-RE installation does not yet support host architecture {unsupported:?}. Build or install a matching CO-RE toolchain for this architecture, or disable the `landlock` collector."
        ))
        .into()),
    }
}

fn missing(what: &str) -> String {
    format!(
        "Landlock CO-RE installation needs {what}. Install the prerequisite without changing ASB, then rerun `asb tool install landlock-core`:\n\n{}",
        packages()
    )
}

fn packages() -> String {
    super::core_build::package_help()
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    #[cfg(target_os = "linux")]
    #[test]
    fn native_helper_checks_drain_and_live_identities() {
        if !Path::new("/usr/include/bpf/libbpf.h").is_file() {
            eprintln!("skipping native Landlock helper tests: libbpf headers unavailable");
            return;
        }
        let Some(cc) = crate::tools::host_executable(Path::new("cc")) else {
            eprintln!("skipping native Landlock helper tests: C compiler unavailable");
            return;
        };
        let dir = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        fs::create_dir(&dir).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "src/collectors/adapters/landlock_filesystem_diagnostic/core/landlock_core_test.c",
        );
        let binary = dir.join("landlock-core-test");
        let compiled = std::process::Command::new(cc)
            .args(["-O2", "-Wall", "-Wextra", "-Werror"])
            .arg("-I")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/collectors/adapters"))
            .arg(source)
            .args(["-lbpf", "-lelf", "-lz", "-o"])
            .arg(&binary)
            .status()
            .unwrap();
        assert!(
            compiled.success(),
            "native Landlock helper test did not compile"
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
    fn receipt_rejects_old_and_mixed_installations() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        fs::create_dir_all(root.join("source")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("source/landlock_core.bpf.c"), "old source").unwrap();
        fs::write(root.join("source/landlock_core.c"), "old source").unwrap();
        fs::write(root.join("landlock_core.bpf.o"), b"old object").unwrap();
        fs::write(root.join("bin/landlock-core"), b"old helper").unwrap();
        assert!(super::require_current_sources(&root).is_err());
        fs::write(root.join("source/landlock_core.bpf.c"), super::BPF_SOURCE).unwrap();
        fs::write(root.join("source/landlock_core.c"), super::HELPER_SOURCE).unwrap();
        fs::write(root.join("source/live_attach.h"), super::LIVE_ATTACH_SOURCE).unwrap();
        fs::write(
            root.join("source/lifecycle_misses.h"),
            super::LIFECYCLE_MISSES_SOURCE,
        )
        .unwrap();
        fs::write(
            root.join("source/live_thread.bpf.h"),
            super::LIVE_THREAD_SOURCE,
        )
        .unwrap();
        fs::write(
            root.join("source/replay_marker_fd.h"),
            super::REPLAY_MARKER_FD_SOURCE,
        )
        .unwrap();
        let receipt = super::build_receipt(&root).unwrap();
        crate::evidence::write_json(&root.join("build-receipt.json"), &receipt).unwrap();
        assert!(super::require_current_sources(&root).is_ok());
        fs::write(root.join("source/live_thread.bpf.h"), "outdated").unwrap();
        assert!(super::require_current_sources(&root).is_err());
        fs::write(
            root.join("source/live_thread.bpf.h"),
            super::LIVE_THREAD_SOURCE,
        )
        .unwrap();
        fs::write(
            root.join("source/landlock_core.c"),
            super::HELPER_SOURCE.replace("#define VERSION 6U", "#define VERSION 5U"),
        )
        .unwrap();
        assert!(
            super::require_current_sources(&root)
                .unwrap_err()
                .contains("asb tool install landlock-core")
        );
        fs::write(root.join("source/landlock_core.c"), super::HELPER_SOURCE).unwrap();
        fs::write(root.join("landlock_core.bpf.o"), b"different object").unwrap();
        assert!(super::require_current_sources(&root).is_err());
        fs::write(root.join("landlock_core.bpf.o"), b"old object").unwrap();
        fs::write(root.join("bin/landlock-core"), b"different helper").unwrap();
        assert!(super::require_current_sources(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn installation_repairs_name_project_local_target_and_supported_arches() {
        assert!(super::packages().contains("libbpf-dev"));
        assert!(super::missing("bpftool").contains("asb tool install landlock-core"));
        assert_eq!(super::target_arch("x86_64").unwrap(), "-D__TARGET_ARCH_x86");
        assert_eq!(
            super::target_arch("aarch64").unwrap(),
            "-D__TARGET_ARCH_arm64"
        );
    }

    #[test]
    fn installation_rejects_an_unsupported_architecture_without_cross_compiling() {
        let error = super::target_arch("riscv64").unwrap_err().to_string();
        assert!(error.contains("riscv64"));
        assert!(error.contains("does not yet support"));
    }

    #[test]
    fn btf_header_materialization_rejects_empty_output_and_writes_content() {
        let root = std::env::temp_dir().join(crate::tools::runtime::unique_id());
        fs::create_dir_all(&root).unwrap();
        let header = root.join("vmlinux.h");
        assert!(super::write_btf_header(&header, b"").is_err());
        super::write_btf_header(&header, b"struct vmlinux {};").unwrap();
        assert_eq!(fs::read(&header).unwrap(), b"struct vmlinux {};");
        fs::remove_dir_all(root).unwrap();
    }
}
