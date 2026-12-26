#!/usr/bin/env python3
"""Opt-in real-kernel shared-file owner handoff test; run on a disposable guest."""
import argparse
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import tempfile
import time
from collections import Counter


def read_exact(stream, size, deadline):
    result = bytearray()
    while len(result) < size:
        timeout = deadline - time.monotonic()
        if timeout <= 0 or not select.select([stream], [], [], timeout)[0]:
            raise RuntimeError("Landlock helper readiness timed out")
        data = os.read(stream.fileno(), size - len(result))
        if not data:
            raise RuntimeError("Landlock helper exited before readiness")
        result.extend(data)
    return bytes(result)


def frames(data):
    offset, sequence = 0, 0
    while offset < len(data):
        if len(data) - offset < 32:
            raise ValueError("truncated frame header")
        magic, version, kind, length, stream, next_sequence, stamp = struct.unpack_from("<IHHIIQQ", data, offset)
        expected = {1: 56, 2: 128, 3: 88, 4: 40, 5: 112}.get(kind)
        if (magic != 0x41534c4c or version != 6 or stream or not stamp or
                next_sequence != sequence + 1 or length != expected or offset + length > len(data)):
            raise ValueError("invalid or truncated Landlock v6 frame")
        sequence = next_sequence
        yield kind, data[offset + 32:offset + length]
        offset += length


def verify_capture(data, child):
    events, final, hooks = [], None, set()
    for kind, body in frames(data):
        if final is not None:
            raise ValueError("frame follows final receipt")
        if kind == 4:
            hook, status = struct.unpack_from("<HB", body)
            fallback = body[3]
            if (hook in hooks or not 1 <= hook <= 33 or status not in (1, 2) or
                    any(body[4:]) or (fallback and not (28 <= hook <= 32 and status == 2 and fallback <= 3))):
                raise ValueError("invalid hook receipt")
            hooks.add(hook)
        elif kind == 2 and struct.unpack_from("<H", body)[0] == 22:
            events.append((struct.unpack_from("<I", body, 4)[0], struct.unpack_from("<Q", body, 80)[0], struct.unpack_from("<Q", body, 48)[0]))
        elif kind == 3:
            final = struct.unpack("<7Q", body)
    if len(hooks) != 33 or not events or not all(pid == child and generation > 0 for pid, generation, _ in events):
        raise ValueError(f"missing hooks or incorrect owner identity: {events}")
    if Counter(same for _pid, _generation, same in events) != {0: 2, 1: 2}:
        raise ValueError(f"incorrect owner handoff events: {events}")
    if not final or any(final[:5]) or final[6] != 1:
        raise ValueError(f"incomplete or lossy capture: {final}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--object", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root on the isolated qualification guest")
    with tempfile.TemporaryDirectory() as temporary:
        binary = Path(temporary) / "owner-handoff"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", str(Path(__file__).with_suffix(".c")), "-o", str(binary)], check=True)
        workload = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
        helper = None
        try:
            child = struct.unpack("=i", workload.stdout.read(4))[0]
            helper = subprocess.Popen([str(args.helper), str(args.object), str(child)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            prefix = bytearray()
            deadline = time.monotonic() + 30
            prefix.extend(read_exact(helper.stdout, 56 + 33 * 40, deadline))
            startup = list(frames(prefix))
            if len(startup) != 34 or startup[0][0] != 1 or any(kind != 4 for kind, _ in startup[1:]):
                raise RuntimeError("invalid Landlock helper readiness sequence")
            pid, mode, ticks, hz = struct.unpack("<IIQQ", startup[0][1])
            if pid != child or mode or not ticks or not hz:
                raise RuntimeError("Landlock helper target identity does not match the workload")
            hook_status = {struct.unpack_from("<H", body)[0]: body[2] for _, body in startup[1:]}
            if len(hook_status) != 33 or hook_status.get(22) != 1:
                raise RuntimeError("asynchronous signal hook was not attached")
            workload.stdin.write(b"x")
            workload.stdin.flush()
            assert workload.wait(timeout=30) == 0
            helper.send_signal(signal.SIGINT)
            output, error = helper.communicate(timeout=30)
            if helper.returncode:
                raise RuntimeError("Landlock helper failed: " + error.decode(errors="replace"))
            verify_capture(bytes(prefix) + output, child)
            print("verified setter identity for self, cross-process and group recipients; pre-attachment, clear and outside setter produced no stale events")
        finally:
            if helper and helper.poll() is None:
                helper.kill()
                helper.wait()
            if workload.poll() is None:
                workload.kill()
                workload.wait()


if __name__ == "__main__":
    main()
