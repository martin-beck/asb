#!/usr/bin/env python3
"""Boot one bounded, offline Landlock qualification VM with an owned payload."""
import argparse
import os
from pathlib import Path
import signal
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--initrd", required=True, type=Path)
    parser.add_argument("--payload", required=True, type=Path)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 1800:
        parser.error("--timeout must be between 10 and 1800 seconds")
    for path in [args.kernel, args.initrd]:
        if not path.is_file():
            parser.error(f"missing input: {path}")
    if not args.payload.is_dir():
        parser.error("--payload must name an existing qualification directory")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    kvm_group = os.stat("/dev/kvm").st_gid
    prefix = [] if os.access("/dev/kvm", os.R_OK | os.W_OK) else [
        "sudo", "-n", "setpriv", f"--reuid={os.getuid()}",
        f"--regid={os.getgid()}", f"--groups={os.getgid()},{kvm_group}"]
    command = prefix + ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host",
                       "-m", "4096", "-smp", "4", "-nodefaults", "-display", "none",
                       "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
                       "-kernel", str(args.kernel.resolve()), "-initrd", str(args.initrd.resolve()),
                       "-append", "console=ttyS0 rdinit=/init loglevel=4 panic=-1",
                       "-virtfs", f"local,path={args.payload.resolve()},mount_tag=payload,security_model=mapped-xattr,id=payload"]
    print("Launching offline qualification VM; host settings remain unchanged", flush=True)
    with args.log.open("wb") as log:
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            deadline = time.monotonic() + args.timeout
            while child.poll() is None:
                if time.monotonic() >= deadline or args.log.stat().st_size > 8 * 1024 * 1024:
                    raise TimeoutError("VM exceeded its time or console-output budget")
                time.sleep(0.1)
            if child.returncode:
                raise RuntimeError(f"VM exited with {child.returncode}; inspect {args.log}")
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
    text = args.log.read_text(errors="replace")
    if "ASB_LANDLOCK_VM_FINISHED" not in text or "ASB_LANDLOCK_VM_PAYLOAD_STATUS=0" not in text:
        raise RuntimeError(f"Guest did not reach its completion marker; inspect {args.log}")
    print(f"VM completed and was reaped; console: {args.log}")


if __name__ == "__main__":
    main()
