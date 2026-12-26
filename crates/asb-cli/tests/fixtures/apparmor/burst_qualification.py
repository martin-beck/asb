#!/usr/bin/env python3
"""Opt-in real AppArmor burst qualification on a disposable reviewed host."""
import argparse
import os
from pathlib import Path
import mmap
import signal
import select
import struct
import subprocess
import sys
import time
import threading
import json


def read_exact(stream, size, timeout=30):
    result = bytearray()
    deadline = time.monotonic() + timeout
    while len(result) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise RuntimeError("collector readiness timed out")
        part = os.read(stream.fileno(), size - len(result))
        if not part:
            raise RuntimeError("collector ended before its readiness receipts")
        result.extend(part)
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--object", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--operations", type=int, default=20000)
    args = parser.parse_args()
    if os.geteuid() != 0 or not 1 <= args.operations <= 200000:
        parser.error("run as root with 1..200000 operations")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    # The child is stopped before changing profile or touching files, so the
    # collector can attach before any measured activity and seed its lifetime.
    workload = subprocess.Popen([sys.executable,
        "-c", "import os,signal,sys; os.kill(os.getpid(),signal.SIGSTOP); "
              "os.execvp('aa-exec',['aa-exec','-p','asb-observe-complain','--',sys.executable,"
              "'-c',\"import os,sys; [(os.stat('/etc/passwd'),os.stat('/etc/group')) "
              "for _ in range(int(sys.argv[1]))]; p=os.fork(); "
              "(os.stat('/etc/passwd'),os._exit(0)) if p==0 else os.waitpid(p,0)\",sys.argv[1]])",
        str(args.operations)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    helper = None
    try:
        waited, status = os.waitpid(workload.pid, os.WUNTRACED)
        if waited != workload.pid or not os.WIFSTOPPED(status):
            raise RuntimeError("profiled workload did not enter its activation barrier")
        helper = subprocess.Popen([str(args.helper), str(args.object), str(workload.pid)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        capture = args.output / "apparmor.stdout"
        capture_fd = os.open(capture, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(capture_fd, "wb") as output:
            prefix = read_exact(helper.stdout, 56 + 82 * 40)
            output.write(prefix)
            for index in range(83):
                offset = 0 if index == 0 else 56 + (index - 1) * 40
                magic, version, kind, length, stream, sequence, stamp = struct.unpack_from("<IHHIIQQ", prefix, offset)
                if index == 0:
                    wire_version = version
                if (magic, stream, sequence) != (0x41534c4c, 0, index + 1) or version != 19 or version != wire_version or not stamp:
                    raise RuntimeError("invalid readiness frame")
                if index == 0:
                    if (kind, length) != (1, 56):
                        raise RuntimeError("invalid ready frame")
                elif (kind, length, prefix[offset + 34]) != (4, 40, 1):
                    raise RuntimeError("hook attachment did not succeed")
            os.kill(workload.pid, signal.SIGCONT)
            outsider = subprocess.Popen([sys.executable, "-c", "import os; os.stat('/etc/passwd')"],
                                       stdout=subprocess.DEVNULL)
            if outsider.wait(timeout=15) != 0:
                raise RuntimeError("outsider workload failed")
            transfer_error = []
            def transfer():
                try:
                    while True:
                        block = helper.stdout.read(1024 * 1024)
                        if not block:
                            break
                        output.write(block)
                except OSError as error:
                    transfer_error.append(error)
            reader = threading.Thread(target=transfer, daemon=True)
            reader.start()
            if workload.wait(timeout=120) != 0:
                raise RuntimeError("profiled burst workload failed")
            time.sleep(0.2)
            helper.send_signal(signal.SIGTERM)
            if helper.wait(timeout=30) != 0:
                raise RuntimeError("collector did not settle")
            reader.join(timeout=30)
            if reader.is_alive() or transfer_error:
                raise RuntimeError("collector output transfer failed")
        offset, expected, events, final = 0, 1, 0, None
        forks, exits, event_pids = [], [], set()
        with capture.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            while offset < len(data):
                if len(data) - offset < 32:
                    raise RuntimeError("truncated burst header")
                magic, version, kind, length, stream, sequence, stamp = struct.unpack_from("<IHHIIQQ", data, offset)
                lengths = ((1, 56), (2, 128), (2, 680), (3, 136), (4, 40), (5, 88), (6, 72))
                if ((magic, version, stream, sequence) != (0x41534c4c, wire_version, 0, expected)
                        or not stamp or (kind, length) not in lengths
                        or offset + length > len(data)):
                    raise RuntimeError("invalid burst framing")
                if kind == 2 and not all(struct.unpack_from("<2Q", data, offset + length - 16)):
                    raise RuntimeError("event lacks full task generation")
                if kind == 5 and not all(struct.unpack_from("<2Q", data, offset + length - 16)):
                    raise RuntimeError("fork lacks full task generations")
                if kind == 2:
                    events += 1
                    event_pids.add(struct.unpack_from("<I", data, offset + 36)[0])
                if kind == 5:
                    parent_tgid, parent_tid, child_tgid, child_tid, parent_ticks, child_ticks, stamp, parent_birth, child_birth = struct.unpack_from("<4I5Q", data, offset + 32)
                    forks.append({"sequence": sequence, "parent_tgid": parent_tgid, "parent_tid": parent_tid,
                                  "child_tgid": child_tgid, "child_tid": child_tid, "parent_ticks": parent_ticks,
                                  "child_ticks": child_ticks, "time_ns": stamp, "parent_birth": parent_birth, "child_birth": child_birth})
                if kind == 6:
                    tgid, tid, ticks, birth, leader_birth, stamp = struct.unpack_from("<2I4Q", data, offset + 32)
                    if not all((tgid, tid, ticks, birth, leader_birth, stamp)):
                        raise RuntimeError("exit lacks task identity")
                    exits.append({"sequence": sequence, "tgid": tgid, "tid": tid, "ticks": ticks,
                                  "birth": birth, "leader_birth": leader_birth, "time_ns": stamp})
                if kind == 3:
                    final = struct.unpack_from("<6Q", data, offset + 32)
                    if offset + length != len(data):
                        raise RuntimeError("data follows final receipt")
                expected += 1
                offset += length
        if events < args.operations or final is None or any(final[:5]) or final[5] != 1:
            raise RuntimeError(f"incomplete burst: events={events}, integrity={final}")
        children = [fork for fork in forks if fork["parent_tgid"] == workload.pid and fork["child_tgid"] != workload.pid]
        if not children:
            raise RuntimeError("missing measured child fork")
        for fork in children:
            if not any(item["tid"] == fork["child_tid"] and item["birth"] == fork["child_birth"]
                       and item["sequence"] > fork["sequence"] for item in exits):
                raise RuntimeError("missing matching measured child exit")
        if not any(item["tid"] == workload.pid for item in exits):
            raise RuntimeError("missing measured root exit")
        if outsider.pid in event_pids or any(item["tid"] == outsider.pid for item in exits) or any(item["child_tid"] == outsider.pid for item in forks):
            raise RuntimeError("unrelated outsider was admitted")
        evidence = {"kernel": os.uname().release, "wire_version": wire_version,
                    "root_pid": workload.pid, "outsider_pid": outsider.pid, "events": events, "event_pids": sorted(event_pids),
                    "forks": forks, "exits": exits, "integrity": final}
        (args.output / "decoded-lifecycle.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(json.dumps(evidence, indent=2))
    finally:
        if workload.poll() is None:
            workload.kill()
            workload.wait()
        if helper is not None and helper.poll() is None:
            helper.kill()
            helper.wait()


if __name__ == "__main__":
    main()
