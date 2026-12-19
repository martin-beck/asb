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
            while len(prefix) < 32 + 33 * 40:
                timeout = deadline - time.monotonic()
                if timeout <= 0 or not select.select([helper.stdout], [], [], timeout)[0]:
                    raise RuntimeError("Landlock helper readiness timed out")
                data = os.read(helper.stdout.fileno(), 32 + 33 * 40 - len(prefix))
                if not data:
                    raise RuntimeError("Landlock helper exited before readiness: " + helper.stderr.read().decode(errors="replace"))
                prefix.extend(data)
            if prefix[32 + 21 * 40 + 34] != 1:
                raise RuntimeError("asynchronous signal hook was not attached")
            workload.stdin.write(b"x")
            workload.stdin.flush()
            assert workload.wait(timeout=30) == 0
            helper.send_signal(signal.SIGINT)
            output, error = helper.communicate(timeout=30)
            if helper.returncode:
                raise RuntimeError("Landlock helper failed: " + error.decode(errors="replace"))
            data = bytes(prefix) + output
            offset, events, final = 0, [], None
            while offset < len(data):
                magic, version, kind, length, stream, _sequence, stamp = struct.unpack_from("<IHHIIQQ", data, offset)
                assert magic == 0x41534c4c and version == 2 and stream == 0 and stamp and length >= 32
                body = data[offset + 32:offset + length]
                if kind == 2 and struct.unpack_from("<H", body)[0] == 22:
                    events.append((struct.unpack_from("<I", body, 4)[0], struct.unpack_from("<Q", body, 80)[0], struct.unpack_from("<Q", body, 48)[0]))
                if kind == 3:
                    final = struct.unpack("<6Q", body)
                offset += length
            assert events and all(pid == child and generation > 0 for pid, generation, _same in events), events
            assert Counter(same for _pid, _generation, same in events) == {0: 2, 1: 2}, events
            assert final and not any(final[:5]), final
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
