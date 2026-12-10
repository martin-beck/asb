#!/usr/bin/env python3
"""Build an offline native-Linux collector test initramfs using host tools.

No host configuration is changed. All output stays in the supplied directory.
The guest mounts only the explicit qualification payload, not the host root.
"""
import argparse
import gzip
from pathlib import Path
import re
import stat
import subprocess

INIT = """#!/bin/sh
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /sys/kernel/tracing /sys/kernel/security /sys/kernel/debug
mount -t tracefs tracefs /sys/kernel/tracing
mount -t securityfs securityfs /sys/kernel/security
mount -t debugfs debugfs /sys/kernel/debug
mount -t tmpfs -o size=2048m tmpfs /tmp
mount -t 9p -o trans=virtio,version=9p2000.L payload /payload
ulimit -l unlimited
echo ASB_LANDLOCK_VM_BOOT
uname -a
cat /sys/kernel/security/lsm
status=0
if test -x /payload/run.sh; then /payload/run.sh || status=$?; else status=127; fi
echo ASB_LANDLOCK_VM_PAYLOAD_STATUS=$status
if test "$status" = 0; then echo ASB_LANDLOCK_VM_FINISHED; else echo ASB_LANDLOCK_VM_FAILED; fi
sync
poweroff -f
"""


def archive(entries, output):
    with gzip.open(output, "wb", compresslevel=3) as stream:
        for number, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")], 1):
            name_bytes = name.encode() + b"\0"
            fields = [number, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                      len(name_bytes), 0]
            header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
            stream.write(header + name_bytes)
            stream.write(b"\0" * (-(len(header) + len(name_bytes)) % 4))
            stream.write(data)
            stream.write(b"\0" * (-len(data) % 4))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    entries = {}

    def directory(name):
        if name and name not in entries:
            directory(str(Path(name).parent) if "/" in name else "")
            entries[name] = (name, stat.S_IFDIR | 0o755, b"")

    for name in ["bin", "usr/bin", "proc", "sys", "dev", "tmp", "run", "payload", "etc"]:
        directory(name)
    for source in [Path("/usr/bin/busybox"), Path("/usr/bin/bpftrace")]:
        targets = {source}
        result = subprocess.run(["ldd", str(source)], capture_output=True, text=True)
        targets.update(Path(value) for value in re.findall(r"(?:=>\s+|^\s*)(/\S+)", result.stdout, re.M))
        for path in targets:
            name = "bin/busybox" if path.name == "busybox" else str(path).lstrip("/")
            directory(str(Path(name).parent))
            entries[name] = (name, stat.S_IFREG | 0o755, path.read_bytes())
    for name in ["sh", "mount", "mkdir", "uname", "cat", "sleep", "sync", "poweroff", "ip", "echo", "ls", "timeout", "chmod", "rm", "cp", "kill", "date", "setsid"]:
        path = f"bin/{name}"
        entries[path] = (path, stat.S_IFLNK | 0o777, b"busybox")
    entries["init"] = ("init", stat.S_IFREG | 0o755, INIT.encode())
    archive(list(entries.values()), args.output)
    print(args.output)


if __name__ == "__main__":
    main()
