#!/usr/bin/env python3
"""Opt-in concurrent AppArmor/Landlock lifecycle test on a disposable guest."""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import threading
import time

HEADER = struct.Struct("<IHHIIQQ")
WORKLOAD = r"""
import os, signal, sys
os.kill(os.getpid(), signal.SIGSTOP)
code = '''import os, signal, sys, threading
ready = threading.Barrier(33)
def worker():
    ready.wait()
    signal.pause()
for _ in range(32): threading.Thread(target=worker).start()
ready.wait()
os._exit(0)
'''
for _ in range(100):
    child = os.fork()
    if child == 0:
        os.execv(sys.executable, [sys.executable, '-c', code])
    _, status = os.waitpid(child, 0)
    if status: os._exit(1)
"""


def read_exact(stream, size, timeout=90):
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise RuntimeError("collector readiness timed out")
        block = os.read(stream.fileno(), size - len(data))
        if not block:
            raise RuntimeError("collector exited before readiness")
        data.extend(block)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apparmor-helper", "apparmor-object", "landlock-helper", "landlock-object", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires a disposable root BPF-enabled guest")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    workload = subprocess.Popen([sys.executable, "-c", WORKLOAD])
    helpers = []
    files = []
    readers = []
    errors = []
    try:
        _, status = os.waitpid(workload.pid, os.WUNTRACED)
        if not os.WIFSTOPPED(status):
            raise RuntimeError("workload did not stop at activation barrier")
        for name, helper, obj, count in (
            ("apparmor", args.apparmor_helper, args.apparmor_object, 82),
            ("landlock", args.landlock_helper, args.landlock_object, 33),
        ):
            stderr = (args.output / f"{name}.stderr").open("xb")
            files.append(stderr)
            command = [str(helper), str(obj), str(workload.pid)]
            if name == "apparmor":
                command.append("--unchanged-profile")
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr)
            helpers.append((name, process, count))
            output = (args.output / f"{name}.stdout").open("xb")
            files.append(output)
            first = read_exact(process.stdout, 56 + count * 40)
            output.write(first)
            for index in range(count + 1):
                offset = 0 if index == 0 else 56 + (index - 1) * 40
                magic, _, kind, length, stream, sequence, stamp = HEADER.unpack_from(first, offset)
                if (magic, stream, sequence) != (0x41534C4C, 0, index + 1) or not stamp:
                    raise RuntimeError(f"{name}: invalid readiness frame")
                if (kind, length) != ((1, 56) if index == 0 else (4, 40)):
                    raise RuntimeError(f"{name}: invalid readiness framing")
                if index and first[offset + 34] in (3, 4):
                    raise RuntimeError(f"{name}: attachment failed")

            def transfer(source=process.stdout, sink=output):
                try:
                    while block := source.read(1024 * 1024):
                        sink.write(block)
                except OSError as error:
                    errors.append(str(error))

            reader = threading.Thread(target=transfer)
            reader.start()
            readers.append(reader)
        os.kill(workload.pid, signal.SIGCONT)
        if workload.wait(timeout=180):
            raise RuntimeError("workload failed")
        for _, process, _ in helpers:
            process.send_signal(signal.SIGTERM)
        for name, process, _ in helpers:
            if process.wait(timeout=90):
                raise RuntimeError(f"{name} helper failed")
        for reader in readers:
            reader.join(timeout=30)
            if reader.is_alive() or errors:
                raise RuntimeError("collector output transfer failed")
        for output in files:
            output.flush()

        summary = {}
        for name, _, _ in helpers:
            data = (args.output / f"{name}.stdout").read_bytes()
            position, sequence, final = 0, 0, None
            forks, exits = set(), set()
            while position < len(data):
                magic, _, kind, length, stream, current, stamp = HEADER.unpack_from(data, position)
                if (magic, stream, current) != (0x41534C4C, 0, sequence + 1) or not stamp or length < 32 or position + length > len(data):
                    raise RuntimeError(f"{name}: malformed frame")
                body = position + 32
                if name == "landlock" and kind == 5:
                    event = struct.unpack_from("<6I7Q", data, body)
                    identity = (event[4], event[9])
                    (forks if event[0] == 1 else exits).add(identity)
                elif name == "apparmor" and kind == 5:
                    event = struct.unpack_from("<4I5Q", data, body)
                    forks.add((event[3], event[8]))
                elif name == "apparmor" and kind == 6:
                    event = struct.unpack_from("<2I4Q", data, body)
                    exits.add((event[1], event[3]))
                elif kind == 3:
                    final = struct.unpack_from("<7Q", data, body)
                    if position + length != len(data):
                        raise RuntimeError(f"{name}: trailing frames")
                position += length
                sequence = current
            if not final or any(final[:5]) or final[6 if name == "landlock" else 5] != 1:
                raise RuntimeError(f"{name}: integrity failure {final}")
            missing = forks - exits
            if len(forks) < 3300 or missing:
                raise RuntimeError(f"{name}: forks={len(forks)} missing exits={len(missing)}")
            summary[name] = {"forks": len(forks), "exits": len(exits), "missing": len(missing), "integrity": final}
        (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, sort_keys=True))
    finally:
        if workload.poll() is None:
            workload.kill()
            workload.wait()
        for _, process, _ in helpers:
            if process.poll() is None:
                process.kill()
                process.wait()
        for reader in readers:
            reader.join(timeout=10)
        for output in files:
            output.close()


if __name__ == "__main__":
    main()
