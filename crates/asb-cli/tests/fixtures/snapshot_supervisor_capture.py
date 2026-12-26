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
    for _ in range(50): os.stat('/etc/passwd')
    os._exit(0)
os.waitpid(pid,0)
print('DONE',flush=True)
sys.stdin.readline()
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    collector = None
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
        target.stdin.write(b"go\n"); target.stdin.flush()
        if line_until(target.stdout, 30) != b"DONE\n":
            raise RuntimeError("post-readiness workload failed")
        collector.stdin.close()
        if collector.wait(timeout=360) != 0:
            raise RuntimeError("collector did not settle successfully")
        root = args.output / f"pid-{target.pid}"
        receipt = json.loads((root / "attach-session.json").read_text())
        if receipt["stop_reason"] != "controller-stop" or receipt["settlement_status"] != "completed":
            raise RuntimeError(f"collector settlement failed: {receipt}")
        for name in ("apparmor", "landlock"):
            if (root / "measurements" / f"{name}.stdout").stat().st_size == 0:
                raise RuntimeError(f"{name} raw capture is empty")
            analysis = json.loads((root / "measurements" / f"{name}-analysis.json").read_text())
            if analysis["captured_hook_events"] <= 0:
                raise RuntimeError(f"{name} observed no hook events")
        landlock = json.loads((root / "measurements" / "landlock-analysis.json").read_text())
        if landlock["coverage"]["lifecycle_records"]["forks"] < 1:
            raise RuntimeError("Landlock did not observe the post-readiness child")
        print(json.dumps({"status": "passed", "output": str(args.output),
                          "qualification": "live attach; no causal or completeness claim"}))
    finally:
        if collector is not None and collector.poll() is None:
            collector.stdin.close()
            try: collector.wait(timeout=360)
            except subprocess.TimeoutExpired:
                collector.kill(); collector.wait()
        if target.poll() is None:
            target.stdin.close()
            try: target.wait(timeout=10)
            except subprocess.TimeoutExpired:
                target.kill(); target.wait()


if __name__ == "__main__":
    main()
