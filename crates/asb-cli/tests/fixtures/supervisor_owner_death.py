#!/usr/bin/env python3
"""Exercise guardian custody after abrupt controller death, without collectors.

Run with --asb pointing to the production executable being qualified. This
uses the native gate directly, not the snapshot controller or BPF helpers.
"""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time


def wait_file(path, deadline):
    while not path.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"fixture timed out waiting for {path.name}")
        time.sleep(0.01)


def wait_exit(descriptors, timeout):
    poller = select.poll()
    for descriptor in descriptors:
        poller.register(descriptor, select.POLLIN)
    pending = set(descriptors)
    deadline = time.monotonic() + timeout
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("owned fixture processes did not exit after controller death")
        for descriptor, events in poller.poll(max(1, int(remaining * 1000))):
            if events & select.POLLIN:
                pending.discard(descriptor)


def owner(asb, directory, mode):
    principal = """import os,signal,sys,time
from pathlib import Path
root=Path(sys.argv[1])
if sys.argv[2] == 'timeout': signal.signal(signal.SIGTERM,signal.SIG_IGN)
child=os.fork()
if child == 0:
    (root/'descendant').write_text(str(os.getpid()))
    while True: time.sleep(1)
(root/'principal').write_text(str(os.getpid()))
while not (root/'descendant').exists(): time.sleep(.01)
(root/'ready').touch()
while True: time.sleep(1)
"""
    environment = os.environ.copy()
    environment["ASB_GATE_OWNER_PID"] = str(os.getpid())
    environment["ASB_GATE_WORKLOAD_CLEANUP"] = "1"
    gate = subprocess.Popen([asb, "__asb-gate", "--asb-launch-v1", "0",
                             sys.executable, "-c", principal, str(directory), mode],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=environment)
    admitted = False
    try:
        (directory / "guardian").write_text(str(gate.pid))
        deadline = time.monotonic() + 10
        while True:
            if gate.poll() is not None:
                raise RuntimeError("guardian exited before admission")
            status = Path(f"/proc/{gate.pid}/status").read_text()
            if any(line.startswith("State:") and line.split()[1] == "T" for line in status.splitlines()):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("guardian did not stop for admission")
            time.sleep(0.01)
        os.kill(gate.pid, signal.SIGCONT)
        wait_file(directory / "ready", deadline)
        admitted = True
        print("READY", flush=True)
        while True:
            time.sleep(1)
    finally:
        if not admitted and gate.poll() is None:
            gate.terminate()
            os.kill(gate.pid, signal.SIGCONT)
            try:
                gate.wait(timeout=15)
            except subprocess.TimeoutExpired:
                # Leave the guardian in custody; it alone owns the subtree.
                print("guardian cleanup remains unconfirmed", file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asb", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--mode", choices=("cooperative", "timeout"), default="cooperative")
    args = parser.parse_args()
    if not args.asb.is_absolute() or not args.asb.is_file() or not args.scratch.is_dir():
        parser.error("--asb must be an absolute executable and --scratch an existing directory")
    with tempfile.TemporaryDirectory(prefix="asb-owner-death-", dir=args.scratch) as name:
        directory = Path(name)
        process = subprocess.Popen([sys.executable, __file__, "--owner", str(args.asb), name, args.mode],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        descriptors = []
        settled = False
        try:
            readable, _, _ = select.select([process.stdout], [], [], 15)
            if not readable or process.stdout.readline() != b"READY\n":
                raise RuntimeError("fixture controller did not publish readiness")
            pids = [int((directory / name).read_text())
                    for name in ("guardian", "principal", "descendant")]
            if len(set(pids)) != 3 or min(pids) <= 1:
                raise RuntimeError("fixture process identities are invalid")
            for pid in pids:
                descriptors.append(os.pidfd_open(pid))
            process.kill()
            process.wait(timeout=5)
            if args.mode == "timeout":
                try:
                    wait_exit(descriptors, 1)
                except RuntimeError:
                    pass
                else:
                    raise RuntimeError("noncooperative fixture unexpectedly settled before timeout")
                # This is explicitly unconfirmed, not successful settlement.
                for descriptor in reversed(descriptors[1:]):
                    try:
                        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            wait_exit(descriptors, 15)
            settled = True
            print(json.dumps({"status": "passed", "mode": args.mode,
                              "scope": "guardian owner death; no collector qualification"}))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if not settled:
                # These descriptors pin only processes created by this fixture.
                # Terminate descendants before the guardian so it can reap them.
                for descriptor in reversed(descriptors[1:]):
                    try:
                        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if descriptors:
                    try:
                        wait_exit(descriptors, 5)
                    except RuntimeError:
                        try:
                            signal.pidfd_send_signal(descriptors[0], signal.SIGKILL)
                        except ProcessLookupError:
                            pass
            for descriptor in descriptors:
                os.close(descriptor)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--owner":
        owner(sys.argv[2], Path(sys.argv[3]), sys.argv[4])
    else:
        main()
