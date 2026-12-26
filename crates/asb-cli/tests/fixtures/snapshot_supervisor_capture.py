#!/usr/bin/env python3
"""Opt-in real-kernel qualification of controller-owned supervisor capture.

Run only in an isolated Linux guest with both collectors installed in PROJECT.
The target starts a child after the readiness frame; no agent, workload, or
causal attribution is qualified by this fixture.
"""
import argparse
import json
import os
from pathlib import Path
import selectors
import struct
import subprocess
import sys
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asb", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not all(path.is_absolute() for path in (args.asb, args.project, args.output)):
        parser.error("all paths must be absolute")
    target = subprocess.Popen([sys.executable, "-u", "-c", """
import os,sys
print('WAITING', flush=True)
sys.stdin.readline()
pid=os.fork()
if pid == 0:
    for _ in range(50):
        fd=os.open('/etc/passwd',os.O_RDONLY); os.close(fd)
    os._exit(0)
os.waitpid(pid,0)
print('DONE '+str(pid),flush=True)
sys.stdin.readline()
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    collector = None
    outsider = None
    try:
        if line_until(target.stdout, 10) != b"WAITING\n":
            raise RuntimeError("target did not reach pre-handler barrier")
        stat = Path(f"/proc/{target.pid}/stat").read_text()
        ticks = int(stat.rsplit(")", 1)[1].split()[19])
        collector = subprocess.Popen([str(args.asb), "__asb-supervisor-collect",
            str(args.project), str(args.output), str(target.pid), str(ticks)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        ready = json.loads(line_until(collector.stdout, 180))
        if ready != {"schema_version": 1, "status": "ready", "pid": target.pid,
                     "start_time_ticks": ticks, "collectors": ["apparmor", "landlock"],
                     "scope": "live-attach-unqualified"}:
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
        collector.stdin.close()
        if collector.wait(timeout=360) != 0:
            raise RuntimeError("collector did not settle successfully")
        root = args.output / f"pid-{target.pid}"
        receipt = json.loads((root / "attach-session.json").read_text())
        if receipt["stop_reason"] != "controller-stop" or receipt["settlement_status"] != "completed":
            raise RuntimeError(f"collector settlement failed: {receipt}")
        generations = []
        root_generations = []
        for name in ("apparmor", "landlock"):
            if (root / "measurements" / f"{name}.stdout").stat().st_size == 0:
                raise RuntimeError(f"{name} raw capture is empty")
            analysis = json.loads((root / "measurements" / f"{name}-analysis.json").read_text())
            if analysis["captured_hook_events"] <= 0:
                raise RuntimeError(f"{name} observed no hook events")
            page_dir = root / "measurements" / ("apparmor-event-details" if name == "apparmor" else "landlock-hook-details")
            events = [event for page in sorted(page_dir.glob("page-*.json"))
                      for event in json.loads(page.read_text())["events"]]
            if any(event["actor"]["pid"] == outsider_pid for event in events):
                raise RuntimeError(f"{name} observed the unrelated process")
            observed = {event["actor"]["process_start_boottime_ns"] for event in events
                        if event["actor"]["pid"] == child_pid and
                        event.get("hook", event.get("dispatcher")) == "file_open"}
            if len(observed) != 1 or None in observed or 0 in observed:
                raise RuntimeError(f"{name} missing unique child generation: {observed}")
            generations.append(observed.pop())
            parent = {event["actor"]["process_start_boottime_ns"] for event in events
                      if event["actor"]["pid"] == target.pid}
            if len(parent) != 1 or None in parent or 0 in parent:
                raise RuntimeError(f"{name} missing unique parent generation: {parent}")
            root_generations.append(parent.pop())
        if generations[0] != generations[1]:
            raise RuntimeError("collectors observed different child generations")
        if root_generations[0] != root_generations[1]:
            raise RuntimeError("collectors observed different parent generations")
        landlock = json.loads((root / "measurements" / "landlock-analysis.json").read_text())
        if landlock["coverage"]["lifecycle_records"]["forks"] < 1:
            raise RuntimeError("Landlock did not observe the post-readiness child")
        raw = (root / "measurements" / "landlock.stdout").read_bytes()
        offset, forks = 0, []
        while offset < len(raw):
            if len(raw) - offset < 32:
                raise RuntimeError("truncated Landlock frame")
            magic, version, kind, length, stream, _, _ = struct.unpack_from("<IHHIIQQ", raw, offset)
            if magic != 0x41534c4c or version != 6 or stream != 0 or length < 32 or offset + length > len(raw):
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


if __name__ == "__main__":
    main()
