#!/usr/bin/env python3
"""Regenerate the reviewed Landlock inventory from a pinned local Linux tree.

This development helper never downloads or executes kernel code. The running
collector consumes the bundled inventory, not this source checkout.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

REVISION = "07aa4b02beee4a457f4d96b3a26d1a51faa2538f"
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "crates/asb-cli/src/collectors/adapters/landlock_filesystem_diagnostic/inventory.json"

FS_HOOKS = {
    "EXECUTE": ["file_open"],
    "WRITE_FILE": ["file_open"],
    "READ_FILE": ["file_open"],
    "READ_DIR": ["file_open"],
    "REMOVE_DIR": ["path_rmdir", "path_rename"],
    "REMOVE_FILE": ["path_unlink", "path_rename"],
    "MAKE_CHAR": ["path_mknod", "path_link", "path_rename"],
    "MAKE_DIR": ["path_mkdir", "path_rename"],
    "MAKE_REG": ["path_mknod", "path_link", "path_rename"],
    "MAKE_SOCK": ["path_mknod", "path_link", "path_rename"],
    "MAKE_FIFO": ["path_mknod", "path_link", "path_rename"],
    "MAKE_BLOCK": ["path_mknod", "path_link", "path_rename"],
    "MAKE_SYM": ["path_symlink", "path_link", "path_rename"],
    "REFER": ["path_link", "path_rename"],
    "TRUNCATE": ["path_truncate", "file_truncate"],
    "IOCTL_DEV": ["file_ioctl", "file_ioctl_compat"],
    "RESOLVE_UNIX": ["unix_find"],
}
NET_HOOKS = {
    "BIND_TCP": ["socket_bind"],
    "CONNECT_TCP": ["socket_connect", "socket_sendmsg"],
    "BIND_UDP": ["socket_bind", "socket_connect", "socket_sendmsg"],
    "CONNECT_SEND_UDP": ["socket_connect", "socket_sendmsg"],
}

AUXILIARY_HOOKS = {
    "filesystem": {"inode_free_security_rcu", "sb_delete", "file_alloc_security",
                   "file_set_fowner", "file_free_security"},
    "network": set(), "ipc": set(), "capabilities": set(), "namespaces": set(),
}
IMPLEMENTATIONS = {"filesystem": "fs.c", "network": "net.c", "ipc": "task.c",
                   "capabilities": "cap.c", "namespaces": "ns.c"}


def source_functions(text):
    """Extract balanced function bodies for this pinned C implementation.

    This is deliberately not a generic C parser. Unknown or missing hook
    definitions fail validation instead of dropping a mapping.
    """
    text = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"', ' ', text, flags=re.S)
    functions = {}
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*\([^{};]*\)\s*\{", text):
        name = match[1]
        if name in {"if", "for", "while", "switch"}:
            continue
        start = match.end()
        depth, end = 1, start
        while depth and end < len(text):
            depth += (text[end] == "{") - (text[end] == "}")
            end += 1
        if depth:
            raise ValueError(f"unbalanced source function {name}")
        functions[name] = text[start:end - 1]
    globals_ = dict(re.findall(
        r"static\s+const\s+struct\s+access_masks\s+(\w+)\s*=\s*\{([^}]+)\}", text))
    return text, functions, globals_


def validate_mappings(source, entries):
    for subsystem, filename in IMPLEMENTATIONS.items():
        text, functions, globals_ = source_functions(
            (source / "security/landlock" / filename).read_text())
        registered = dict(re.findall(r"LSM_HOOK_INIT\(\s*(\w+),\s*(\w+)\s*\)", text))
        selected = [entry for entry in entries if entry["subsystem"] == subsystem]
        mapped = {hook for entry in selected for hook in entry["hooks"]}
        if mapped & AUXILIARY_HOOKS[subsystem] or mapped | AUXILIARY_HOOKS[subsystem] != set(registered):
            raise ValueError(f"{filename}: unmapped, stale or misclassified hooks: "
                             f"{sorted((mapped | AUXILIARY_HOOKS[subsystem]) ^ set(registered))}")

        def reachable(name, seen):
            if name in seen:
                return ""
            seen.add(name)
            if name not in functions:
                raise ValueError(f"cannot locate hook/helper body {name} in {filename}")
            body = functions[name]
            calls = set(re.findall(r"\b(\w+)\s*\(", body)) & functions.keys()
            context = "\n".join(globals_[key] for key in globals_ if re.search(rf"\b{key}\b", body))
            return body + context + "".join(reachable(callee, seen) for callee in calls)

        for entry in selected:
            for hook in entry["hooks"]:
                context = reachable(registered[hook], set())
                if entry["kind"] in {"access-right", "scope"} and entry["symbol"] not in context:
                    raise ValueError(f"{entry['symbol']} has no source-derived route through {hook}")
                if entry["kind"] == "capability-member" and hook != "capable" and entry["symbol"] not in context:
                    raise ValueError(f"{entry['symbol']} has no special capability check in {hook}")


def shifted_constants(text, prefix):
    return [(name, 1 << int(bit)) for name, bit in re.findall(
        rf"^#define\s+({prefix}[A-Z_]+)\s+\(1ULL\s*<<\s*(\d+)\)", text, re.M)]


def generate(source):
    actual = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if actual != REVISION:
        raise ValueError(f"inventory requires Linux {REVISION}; checkout is {actual}")
    header = (source / "include/uapi/linux/landlock.h").read_text()
    abi = int(re.search(r"landlock_abi_version\s*=\s*(\d+)",
                        (source / "security/landlock/syscalls.c").read_text())[1])
    entries = []

    def add(symbol, value, subsystem, abi, kind, hooks):
        entries.append(dict(id=symbol.lower(), symbol=symbol, value=value,
                            subsystem=subsystem, minimum_abi=abi, kind=kind,
                            hooks=hooks))

    for symbol, value in shifted_constants(header, "LANDLOCK_ACCESS_FS_"):
        short = symbol.removeprefix("LANDLOCK_ACCESS_FS_")
        version = {"REFER": 2, "TRUNCATE": 3, "IOCTL_DEV": 5,
                   "RESOLVE_UNIX": 9}.get(short, 1)
        add(symbol, value, "filesystem", version, "access-right", FS_HOOKS[short])
    for symbol, value in shifted_constants(header, "LANDLOCK_ACCESS_NET_"):
        short = symbol.removeprefix("LANDLOCK_ACCESS_NET_")
        add(symbol, value, "network", 10 if "UDP" in short else 4,
            "access-right", NET_HOOKS[short])
    for symbol, value in shifted_constants(header, "LANDLOCK_SCOPE_"):
        hooks = (["task_kill", "file_send_sigiotask"] if symbol.endswith("_SIGNAL")
                 else ["unix_stream_connect", "unix_may_send"])
        add(symbol, value, "ipc", 6, "scope", hooks)
    capabilities = re.findall(r"^#define\s+(CAP_[A-Z_]+)\s+(\d+)\s*$",
                              (source / "include/uapi/linux/capability.h").read_text(), re.M)
    for symbol, number in capabilities:
        hooks = ["capable"]
        hooks += {"CAP_SETPCAP": ["capset"], "CAP_SYS_RAWIO": ["mmap_addr"],
                  "CAP_SYS_ADMIN": ["vm_enough_memory"]}.get(symbol, [])
        add(symbol, int(number), "capabilities", 12, "capability-member", hooks)
    ns_types = re.findall(r"\bX\(\w+,\s*(CLONE_NEW[A-Z]+)\)",
                          (source / "include/linux/ns/ns_common_types.h").read_text())
    sched = (source / "include/uapi/linux/sched.h").read_text()
    for symbol in ns_types:
        value = int(re.search(rf"^#define\s+{symbol}\s+(0x[0-9a-fA-F]+)", sched, re.M)[1], 16)
        add(symbol, value, "namespaces", 12, "namespace-member",
            ["namespace_init", "namespace_install"])
    for name in ["sb_mount", "move_mount", "sb_umount", "sb_remount", "sb_pivotroot"]:
        add(f"IMPLICIT_FS_{name.upper()}", None, "filesystem", 1,
            "implicit-restriction", [name])
    for name in ["ptrace_access_check", "ptrace_traceme"]:
        add(f"IMPLICIT_{name.upper()}", None, "ipc", 1,
            "implicit-restriction", [name])
    validate_mappings(source, entries)
    return dict(schema_version=1, linux_revision=REVISION, linux_release="7.4-rc6",
                landlock_abi=abi, captured_on="2026-12-10",
                upstream="https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
                documentation="https://docs.kernel.org/userspace-api/landlock.html",
                enforcement_sources={filename:hashlib.sha256((source / "security/landlock" / filename).read_bytes()).hexdigest()
                                     for filename in IMPLEMENTATIONS.values()},
                permission_categories=shifted_constants(header, "LANDLOCK_PERMISSION_"),
                interfaces=entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linux_source", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    encoded = json.dumps(generate(args.linux_source), indent=2) + "\n"
    if args.check:
        if OUTPUT.read_text() != encoded:
            raise SystemExit("Landlock inventory differs; regenerate and review the interface mappings")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(encoded)


if __name__ == "__main__":
    main()
