#!/usr/bin/env python3
"""Synthetic task principal for the opt-in controller/collector guest test.

This does not run an agent or establish causal turn attribution.
"""
import array
import ctypes
import fcntl
import json
import os
from pathlib import Path
import socket
import sys


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


channel = socket.socket(fileno=int(os.environ.pop("ASB_CONTROLLER_MARKER_FD")))
channel.set_inheritable(False)
fd = os.memfd_create("asb-controller-marker-fixture", os.MFD_ALLOW_SEALING)
with open(sys.argv[1], "rb") as source:
    data = source.read(1024 * 1024 + 1)
if not 1 <= len(data) <= 1024 * 1024:
    raise SystemExit("invalid fixture marker library")
os.write(fd, data)
fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
readonly = os.open("/proc/self/fd/" + str(fd), os.O_RDONLY | os.O_CLOEXEC)
os.close(fd)
fd = readonly
marker = ctypes.CDLL("/proc/self/fd/" + str(fd)).asb_replay_apply_marker
marker.argtypes = [ctypes.c_uint64] * 5
ticks = int(Path(f"/proc/{os.getpid()}/stat").read_text().rsplit(")", 1)[1].split()[19])
info = os.fstat(fd)
channel.sendmsg([b"M"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
emit("snapshot_supervisor", token="1" * 32, pid=os.getpid(), start_time_ticks=ticks,
     timeout_ms=5000, device=info.st_dev, inode=info.st_ino)
answer = json.loads(sys.stdin.readline())
if answer == {"op": "supervisor_ack", "token": "1" * 32, "status": "unavailable"}:
    emit("completed", result={"status": "observer-unavailable"})
    request = json.loads(sys.stdin.readline())
    if request.get("op") != "close":
        raise SystemExit("fixture did not receive normal close")
    emit("closed", cleanup="removed")
    channel.close()
    os.close(fd)
    raise SystemExit(0)
if answer != {"op": "supervisor_ack", "token": "1" * 32, "status": "ready"}:
    raise SystemExit("fixture did not receive correlated readiness")
marker(42, 43, 0, 7, 1)
opened = os.open("/etc/passwd", os.O_RDONLY)
os.close(opened)
marker(42, 43, 0, 7, 2)
emit("completed", result={"status": "fixture-complete"})
request = json.loads(sys.stdin.readline())
if request.get("op") != "close":
    raise SystemExit("fixture did not receive normal close")
emit("closed", cleanup="removed")
channel.close()
os.close(fd)
