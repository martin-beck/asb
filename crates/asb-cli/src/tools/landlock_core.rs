use super::{StaticTool, ToolKind, host_executable};
use crate::Error;
use crate::install::{
    InstallResult, OperationContext, ProducerDirectory, Purpose, Recipe, make_executable,
    process::Capture,
};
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
const BTF_HEADER_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

fn install(
    context: &OperationContext,
    root: &Path,
    progress: &mut dyn FnMut(u8, crate::install::ProgressStage),
) -> InstallResult<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Err(Error::Input("Landlock CO-RE collection requires Linux".into()).into());
    }
    let bpftool = prerequisite("bpftool")?;
    let clang = prerequisite("clang")?;
    let cc = host_executable(Path::new("cc"))
        .or_else(|| host_executable(Path::new("gcc")))
        .ok_or_else(|| Error::Input(missing("a C compiler")))?;
    if !Path::new("/usr/include/bpf/libbpf.h").is_file()
        || !Path::new("/usr/include/bpf/bpf_helpers.h").is_file()
    {
        return Err(Error::Input(missing("libbpf development headers")).into());
    }
    fs::create_dir_all(root.join("bin")).map_err(crate::io_error)?;
    fs::create_dir_all(root.join("source")).map_err(crate::io_error)?;
    fs::write(root.join("source/landlock_core.bpf.c"), BPF_SOURCE).map_err(crate::io_error)?;
    fs::write(root.join("source/landlock_core.c"), HELPER_SOURCE).map_err(crate::io_error)?;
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
    progress(100, crate::install::ProgressStage::Ready);
    Ok(executable)
}

fn write_btf_header(path: &Path, output: &[u8]) -> std::io::Result<()> {
    if output.is_empty() {
        return Err(std::io::Error::other("empty kernel BTF header"));
    }
    fs::write(path, output)
}

fn prerequisite(name: &str) -> InstallResult<PathBuf> {
    host_executable(Path::new(name)).ok_or_else(|| Error::Input(missing(name)).into())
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

fn packages() -> &'static str {
    "Red Hat/Fedora:\n  sudo dnf install -y bpftool clang gcc libbpf-devel elfutils-libelf-devel zlib-devel\nDebian/Ubuntu:\n  sudo apt-get update && sudo apt-get install -y bpftool clang build-essential libbpf-dev libelf-dev zlib1g-dev\nopenEuler:\n  sudo dnf install -y bpftool clang gcc libbpf-devel elfutils-libelf-devel zlib-devel"
}

#[cfg(test)]
mod tests {
    use std::fs;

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
