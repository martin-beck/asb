use super::{StaticTool, ToolKind, host_executable};
use crate::Error;
use crate::install::{
    InstallResult, OperationContext, ProducerDirectory, Purpose, Recipe, make_executable,
    process::Capture,
};
use std::{
    collections::HashSet,
    fs,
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
const PROFILE: &str =
    include_str!("../collectors/adapters/apparmor/core/asb-observe-complain.profile");
const BTF_HEADER_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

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

fn missing(what: &str) -> String {
    format!(
        "AppArmor CO-RE installation needs {what}. Install it and rerun `asb tool install apparmor-core`. Packages: bpftool clang gcc libbpf-devel libelf-devel zlib-devel (or distro equivalents)."
    )
}
fn prerequisite(name: &str) -> InstallResult<PathBuf> {
    host_executable(Path::new(name)).ok_or_else(|| Error::Input(missing(name)).into())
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
    fs::write(root.join("asb-observe-complain.profile"), PROFILE).map_err(crate::io_error)?;
    fs::write(root.join("source/apparmor_core.bpf.c"), BPF_SOURCE).map_err(crate::io_error)?;
    fs::write(root.join("source/apparmor_core.c"), HELPER_SOURCE).map_err(crate::io_error)?;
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
    progress(100, crate::install::ProgressStage::Ready);
    Ok(executable)
}

#[cfg(test)]
mod tests {
    use super::*;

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
