//! Shared build requirements for the native CO-RE collectors.

use std::path::{Path, PathBuf};

const HEADERS: [&str; 2] = [
    "/usr/include/bpf/libbpf.h",
    "/usr/include/bpf/bpf_helpers.h",
];
const DEBIAN: [&str; 6] = [
    "bpftool",
    "clang",
    "build-essential",
    "libbpf-dev",
    "libelf-dev",
    "zlib1g-dev",
];
const RPM: [&str; 6] = [
    "bpftool",
    "clang",
    "gcc",
    "libbpf-devel",
    "elfutils-libelf-devel",
    "zlib-devel",
];

pub(super) struct Requirements {
    pub bpftool: PathBuf,
    pub clang: PathBuf,
    pub cc: PathBuf,
}

fn detect<T>(
    executable: impl Fn(&str) -> Option<T>,
    file: impl Fn(&str) -> bool,
) -> (Option<RequirementsOf<T>>, Vec<&'static str>) {
    let bpftool = executable("bpftool");
    let clang = executable("clang");
    let cc = executable("cc").or_else(|| executable("gcc"));
    let headers = HEADERS.iter().all(|name| file(name));
    let mut missing = Vec::new();
    if bpftool.is_none() {
        missing.push("bpftool");
    }
    if clang.is_none() {
        missing.push("clang");
    }
    if cc.is_none() {
        missing.push("C compiler");
    }
    if !headers {
        missing.push("libbpf headers");
    }
    let requirements = match (bpftool, clang, cc, headers) {
        (Some(bpftool), Some(clang), Some(cc), true) => Some(RequirementsOf { bpftool, clang, cc }),
        _ => None,
    };
    (requirements, missing)
}

struct RequirementsOf<T> {
    bpftool: T,
    clang: T,
    cc: T,
}

fn host_requirements() -> (Option<RequirementsOf<PathBuf>>, Vec<&'static str>) {
    detect(
        |name| super::host_executable(Path::new(name)),
        |name| Path::new(name).is_file(),
    )
}

pub(super) fn requirements() -> Result<Requirements, String> {
    let (found, missing) = host_requirements();
    let found = found.ok_or_else(|| missing.join(", "))?;
    Ok(Requirements {
        bpftool: found.bpftool,
        clang: found.clang,
        cc: found.cc,
    })
}

pub(super) fn package_help() -> String {
    format!(
        "Check package names and repositories for this host.\nDebian/Ubuntu: sudo apt-get update; sudo apt-get install {}\nFedora/RHEL family and openEuler: sudo dnf install {}",
        DEBIAN.join(" "),
        RPM.join(" ")
    )
}

/// Returned commands are advice only; collectors never execute them.
pub(crate) fn advice() -> (Option<String>, Vec<crate::collectors::StandaloneAdvice>) {
    let (_, missing) = host_requirements();
    if missing.is_empty() {
        return (None, Vec::new());
    }
    let observation = format!(
        "Helper build prerequisites not found: {}. This preliminary check does not establish compiler compatibility or successful linking. If no package command is shown, consult the host's package documentation.",
        missing.join(", ")
    );
    (
        Some(observation),
        package_advice(
            super::host_executable(Path::new("apt-get")).is_some(),
            super::host_executable(Path::new("dnf")).is_some(),
        ),
    )
}

fn package_advice(apt: bool, dnf: bool) -> Vec<crate::collectors::StandaloneAdvice> {
    use crate::collectors::StandaloneAdvice;
    let mut advice = Vec::new();
    if apt {
        advice.push(StandaloneAdvice { description: "If this host uses Debian/Ubuntu packages, refresh package indexes before installing build dependencies; this changes system state.", command: ["sudo", "apt-get", "update"].into_iter().map(str::to_owned).collect(), requires_privilege: true, persistent: true });
        advice.push(StandaloneAdvice { description: "If this host uses Debian/Ubuntu packages, install the collector build dependencies; package names and repositories must match this host.", command: ["sudo", "apt-get", "install"].into_iter().chain(DEBIAN).map(str::to_owned).collect(), requires_privilege: true, persistent: true });
    }
    if dnf {
        advice.push(StandaloneAdvice { description: "If this host uses Fedora/RHEL-family or openEuler packages, install the collector build dependencies; package names and repositories must match this host.", command: ["sudo", "dnf", "install"].into_iter().chain(RPM).map(str::to_owned).collect(), requires_privilege: true, persistent: true });
    }
    advice
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_and_guidance_share_packages_and_inventory() {
        let (_, missing) = detect(|_| None::<()>, |_| false);
        assert_eq!(
            missing,
            ["bpftool", "clang", "C compiler", "libbpf headers"]
        );
        let (ready, missing) = detect(|_| Some(()), |_| true);
        assert!(ready.is_some());
        assert!(missing.is_empty());
        assert!(package_advice(false, false).is_empty());
        let advice = package_advice(true, true);
        assert_eq!(advice.len(), 3);
        assert_eq!(advice[0].command, ["sudo", "apt-get", "update"]);
        assert!(advice[1].command.contains(&"libbpf-dev".to_owned()));
        assert!(
            advice[2]
                .command
                .contains(&"elfutils-libelf-devel".to_owned())
        );
        assert!(
            advice
                .iter()
                .all(|item| item.requires_privilege && item.persistent)
        );
        assert!(package_help().contains("libbpf-dev"));
        assert!(package_help().contains("openEuler"));
    }
}
