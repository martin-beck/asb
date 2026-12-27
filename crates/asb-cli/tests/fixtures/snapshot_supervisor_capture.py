#!/usr/bin/env python3
"""Opt-in real-kernel qualification of controller-owned supervisor capture.

Run only in an isolated Linux guest with both collectors installed in PROJECT.
The target starts a child after the readiness frame; no agent, workload, or
causal attribution is qualified by this fixture.
"""
import argparse
import array
import json
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time


def line_until(stream, timeout):
    deadline = time.monotonic() + timeout
    result = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while len(result) < 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise RuntimeError("collector readiness timed out")
            byte = os.read(stream.fileno(), 1)
            if not byte:
                raise RuntimeError("collector exited before readiness")
            result += byte
            if byte == b"\n":
                return bytes(result)
    raise RuntimeError("collector readiness exceeded limit")


def drain_tail(stream, tail, errors, limit=8192):
    try:
        while True:
            data = stream.read(4096)
            if not data:
                return
            tail.extend(data)
            if len(tail) > limit:
                del tail[:-limit]
    except Exception as error:
        errors.append(error)


def receive_observation(control, timeout):
    control.settimeout(timeout)
    data, ancillary, flags, _ = control.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
    if data != b"M" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise RuntimeError("invalid supervisor observation descriptor frame")
    descriptors = array.array("i")
    for level, kind, value in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.frombytes(value[:len(value) - len(value) % descriptors.itemsize])
    if len(descriptors) != 1:
        for descriptor in descriptors:
            os.close(descriptor)
        raise RuntimeError("invalid supervisor observation descriptor count")
    with os.fdopen(descriptors[0], "rb") as source:
        payload = source.read(1024 * 1024 + 1)
    if len(payload) > 1024 * 1024:
        raise RuntimeError("supervisor observation exceeds fixture bound")
    return json.loads(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asb", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--marker", type=Path, help="marker shared object to test descriptor handoff")
    args = parser.parse_args()
    if not all(path.is_absolute() for path in (args.asb, args.project, args.output)):
        parser.error("all paths must be absolute")
    target = subprocess.Popen([sys.executable, "-u", "-c", """
import ctypes,os,sys
marker = None
if len(sys.argv) > 1:
    marker = ctypes.CDLL(sys.argv[1]).asb_replay_apply_marker
    marker.argtypes = [ctypes.c_uint64] * 5
print('WAITING', flush=True)
sys.stdin.readline()
if marker: marker(42,43,0,7,1)
fd=os.open('/etc/passwd',os.O_RDONLY); os.close(fd)
if marker: marker(42,43,0,7,2)
pid=os.fork()
if pid == 0:
    for _ in range(50):
        fd=os.open('/etc/passwd',os.O_RDONLY); os.close(fd)
    os._exit(0)
os.waitpid(pid,0)
print('DONE '+str(pid),flush=True)
sys.stdin.readline()
""", *([str(args.marker)] if args.marker else [])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    collector = None
    control = None
    outsider = None
    collector_errors = bytearray()
    drain_errors = []
    error_reader = None
    try:
        if line_until(target.stdout, 10) != b"WAITING\n":
            raise RuntimeError("target did not reach pre-handler barrier")
        stat = Path(f"/proc/{target.pid}/stat").read_text()
        ticks = int(stat.rsplit(")", 1)[1].split()[19])
        command = [str(args.asb), "__asb-supervisor-collect",
                   str(args.project), str(args.output), str(target.pid), str(ticks)]
        # Drain immediately so diagnostics cannot block readiness or
        # settlement; retain only a bounded tail for failure reporting.
        if args.marker:
            control, child_control = socket.socketpair()
            command.append("--marker-channel")
            collector = subprocess.Popen(command, stdin=child_control, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)
            child_control.close()
            descriptor = os.open(args.marker, os.O_RDONLY | os.O_CLOEXEC)
            try:
                control.sendmsg([b"M"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                          array.array("i", [descriptor]))])
            finally:
                os.close(descriptor)
        else:
            collector = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)
        error_reader = threading.Thread(target=drain_tail, args=(collector.stderr, collector_errors, drain_errors), daemon=True)
        error_reader.start()
        ready = json.loads(line_until(collector.stdout, 180))
        expected = {"schema_version": 1, "status": "ready", "pid": target.pid,
                    "start_time_ticks": ticks, "collectors": ["apparmor", "landlock"],
                    "scope": "live-attach-unqualified"}
        if args.marker:
            expected["marker_observer"] = "attached-unqualified"
        if ready != expected:
            raise RuntimeError(f"unexpected collector readiness: {ready}")
        outsider = subprocess.Popen([sys.executable, "-u", "-c", """
import os,sys
f=os.open('/etc/passwd',os.O_RDONLY); os.close(f)
print('WAITING',flush=True)
sys.stdin.readline()
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        outsider_pid = outsider.pid
        if line_until(outsider.stdout, 10) != b"WAITING\n":
            raise RuntimeError("unrelated process failed to reach its barrier")
        target.stdin.write(b"go\n"); target.stdin.flush()
        done = line_until(target.stdout, 30).decode("ascii").strip().split()
        if len(done) != 2 or done[0] != "DONE" or not done[1].isdigit():
            raise RuntimeError("post-readiness workload failed")
        child_pid = int(done[1])
        if child_pid == outsider_pid or outsider.poll() is not None:
            raise RuntimeError("unrelated process identity was not held live")
        observation = None
        if control is not None:
            control.sendall(b"X")
            observation = receive_observation(control, 300)
            control.sendall(b"N")  # Refuse the separate optional high-volume stream.
            control.close(); control = None
        else:
            collector.stdin.close()
        if collector.wait(timeout=360) != 0:
            error_reader.join(timeout=5)
            detail = (bytes(collector_errors).decode(errors='replace') if not error_reader.is_alive()
                      else 'diagnostic stream did not close')
            raise RuntimeError(f"collector did not settle successfully: {detail}")
        error_reader.join(timeout=5)
        if error_reader.is_alive() or drain_errors:
            raise RuntimeError("collector diagnostic drain did not complete successfully")
        root = args.output / f"pid-{target.pid}"
        if observation is None or observation.get("scope") != "live-attach-unqualified":
            raise RuntimeError("missing unqualified supervisor observation")
        if (root / "attach-session.json").exists() or (args.output / "attach-summary.json").exists():
            raise RuntimeError("internal supervisor capture published a standalone receipt")
        generations = []
        root_generations = []
        marker_pairs = []
        for name in ("apparmor", "landlock"):
            if (root / "measurements" / f"{name}.stdout").stat().st_size == 0:
                raise RuntimeError(f"{name} raw capture is empty")
            result = observation["collectors"][name]
            if result.get("status") != "observed" or result.get("hook_quality") != "unqualified-live-attach":
                raise RuntimeError(f"{name} observation unavailable or recorded loss: {result}")
            events = result.get("events", [])
            if any(event["pid"] == outsider_pid for event in events):
                raise RuntimeError(f"{name} observed the unrelated process")
            file_open = 20 if name == "apparmor" else 1
            observed = {event["leader_generation"] for event in events
                        if event["pid"] == child_pid and event["hook_id"] == file_open}
            if len(observed) != 1 or None in observed or 0 in observed:
                raise RuntimeError(f"{name} missing unique child generation: {observed}")
            generations.append(observed.pop())
            parent = {event["leader_generation"] for event in events if event["pid"] == target.pid}
            if len(parent) != 1 or None in parent or 0 in parent:
                raise RuntimeError(f"{name} missing unique parent generation: {parent}")
            root_generations.append(parent.pop())
            if args.marker:
                raw = (root / "measurements" / f"{name}.stdout").read_bytes()
                offset, markers = 0, []
                while offset < len(raw):
                    magic, version, kind, length, stream, sequence, timestamp = struct.unpack_from("<IHHIIQQ", raw, offset)
                    if magic != 0x41534c4c or stream != 0 or length < 32 or offset + length > len(raw):
                        raise RuntimeError(f"{name} invalid raw frame")
                    if kind == (7 if name == "apparmor" else 6):
                        if version not in ((24, 25, 26) if name == "apparmor" else (7,)) or length != 112:
                            raise RuntimeError(f"{name} invalid marker frame version or length")
                        fields = struct.unpack_from("<9Q2I", raw, offset + 32)
                        if fields[1:5] != (42, 43, 0, 7) or fields[9:] != (target.pid, target.pid) or not 0 < fields[8] <= timestamp:
                            raise RuntimeError(f"{name} invalid marker identity: {fields}")
                        markers.append(fields)
                    offset += length
                if len(markers) != 2 or [item[5] for item in markers] != [1, 2]:
                    raise RuntimeError(f"{name} missing marker pair: {markers}")
                if any(item[6:8] != (root_generations[-1], root_generations[-1]) for item in markers):
                    raise RuntimeError(f"{name} marker task generation differs from captured root")
                marker_pairs.append(markers)
        if generations[0] != generations[1]:
            raise RuntimeError("collectors observed different child generations")
        if root_generations[0] != root_generations[1]:
            raise RuntimeError("collectors observed different parent generations")
        raw = (root / "measurements" / "landlock.stdout").read_bytes()
        offset, forks = 0, []
        while offset < len(raw):
            if len(raw) - offset < 32:
                raise RuntimeError("truncated Landlock frame")
            magic, version, kind, length, stream, _, _ = struct.unpack_from("<IHHIIQQ", raw, offset)
            if magic != 0x41534c4c or version != (7 if args.marker else 6) or stream != 0 or length < 32 or offset + length > len(raw):
                raise RuntimeError("invalid Landlock frame")
            if kind == 5:
                if length != 112:
                    raise RuntimeError("invalid Landlock lifecycle frame")
                fields = struct.unpack_from("<6I7Q", raw, offset + 32)
                if fields[0] == 1:
                    forks.append(fields)
            offset += length
        if not any(frame[1] == target.pid and frame[2] == target.pid and
                   frame[3] == child_pid and frame[4] == child_pid and
                   frame[6] == ticks and frame[8] == root_generations[0] and
                   frame[10] == root_generations[0] and
                   frame[9] == generations[0] and frame[11] == generations[0]
                   for frame in forks):
            raise RuntimeError("Landlock did not observe the exact parent-child generation")
        print(json.dumps({"status": "passed", "output": str(args.output),
                          "qualification": "live attach; no causal or completeness claim"}))
    finally:
        if collector is not None and collector.poll() is None:
            if control is not None:
                control.close()
            elif collector.stdin is not None:
                collector.stdin.close()
            try: collector.wait(timeout=360)
            except subprocess.TimeoutExpired:
                collector.kill(); collector.wait()
        if outsider is not None and outsider.poll() is None:
            outsider.stdin.close()
            try: outsider.wait(timeout=10)
            except subprocess.TimeoutExpired:
                outsider.kill(); outsider.wait()
        if target.poll() is None:
            target.stdin.close()
            try: target.wait(timeout=10)
            except subprocess.TimeoutExpired:
                target.kill(); target.wait()
        if error_reader is not None:
            error_reader.join(timeout=5)
            if not error_reader.is_alive():collector.stderr.close()


if __name__ == "__main__":
    main()
