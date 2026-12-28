#!/usr/bin/env python3
"""Disposable Linux guest fixture for both replay-marker collector streams."""
import array
import ctypes
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import time
import tempfile

root = pathlib.Path(sys.argv[1]).resolve()
if os.geteuid() != 0:
    raise SystemExit("run this disposable guest fixture as root")
marker = root / "marker.so"
marker_fd = os.memfd_create('asb-marker-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
os.write(marker_fd, marker.read_bytes())
import fcntl
fcntl.fcntl(marker_fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
readonly_fd = os.open('/proc/self/fd/'+str(marker_fd), os.O_RDONLY | os.O_CLOEXEC)
os.close(marker_fd)
marker_fd = readonly_fd
library = ctypes.CDLL('/proc/self/fd/'+str(marker_fd))
invoke = library.asb_replay_apply_marker
invoke.argtypes = [ctypes.c_uint64] * 5
pid = os.getpid()
ticks = int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
collectors = []


def frames(data):
    result = []
    offset = 0
    while offset + 32 <= len(data):
        magic, version, kind, length, stream, sequence, timestamp = struct.unpack_from("<IHHIIQQ", data, offset)
        if magic != 0x41534c4c or length < 32 or stream != 0:
            raise RuntimeError("malformed frame header")
        if offset + length > len(data):
            break
        result.append((version, kind, sequence, timestamp, data[offset + 32:offset + length]))
        offset += length
    return result


try:
    for name in ("apparmor", "landlock"):
        parent, child = socket.socketpair()
        output = (root / f"{name}.raw").open("xb")
        error = (root / f"{name}.log").open("xb")
        args = [str(root / f"{name}-core"), str(root / f"{name}_core.bpf.o"), str(pid)]
        if name == "apparmor":
            args.append("--unchanged-profile")
        args += ["--attach-existing", str(ticks), "--replay-marker-fd", "--boundary-fd", str(child.fileno())]
        process = subprocess.Popen(args, pass_fds=(child.fileno(),), stdout=output, stderr=error)
        child.close()
        descriptor = os.dup(marker_fd)
        try:
            parent.sendmsg([b"M"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor]))])
        finally:
            os.close(descriptor)
        collectors.append((name, process, parent, output, error))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited during startup: {(root / (name + '.log')).read_text()}")
            received = frames((root / f"{name}.raw").read_bytes())
            expected_receipts = 82 if name == "apparmor" else 33
            ready = [item for item in received if item[1] == 1]
            receipts = [item for item in received if item[1] == 4]
            if len(ready) == 1 and len(receipts) == expected_receipts:
                target_pid, mode, start_ticks, frequency = struct.unpack("<IIQQ", ready[0][4])
                if (target_pid, mode, start_ticks) != (pid, 1, ticks) or frequency == 0:
                    raise RuntimeError(f"{name} mismatched target readiness")
                file_open = 20 if name == "apparmor" else 1
                if not any(struct.unpack_from("<HB", item[4]) == (file_open, 1) for item in receipts):
                    raise RuntimeError(f"{name} file-open hook was not attached")
                break
            time.sleep(.05)
        else:
            raise RuntimeError(f"{name} startup timed out")
    assets = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else pathlib.Path(__file__).resolve().parents[2] / 'assets' / 'benchmarks'
    sys.path.insert(0,str(assets))
    from asb_replay_kernel_marker import ReplayKernelMarker
    from asb_snapshot_service import SnapshotApplier, SnapshotReplay
    with tempfile.TemporaryDirectory(dir=root) as work:
        work=pathlib.Path(work);store=work/'store';workspace=work/'workspace';workspace.mkdir()
        (store/'snapshot-00000001').mkdir(parents=True);(store/'snapshot-00000002').mkdir()
        marker_object=ReplayKernelMarker(marker_fd,(42).to_bytes(8,'big')+(43).to_bytes(8,'big'))
        applier=SnapshotApplier(store,workspace,[sys.executable,'-c','pass'])
        replay=SnapshotReplay([('pi-0',2)],applier,kernel_marker=marker_object)
        replay.marker('end','pi-0');replay.finish();marker_object.close()
    invoke(42, 43, 0, 7, 1)
    with open("/etc/passwd", "rb") as source:
        source.read(1)
    invoke(42, 43, 0, 7, 2)
    time.sleep(.5)
    for _, process, _, _, _ in collectors:
        process.send_signal(signal.SIGINT)
    for name, process, _, output, error in collectors:
        process.wait(timeout=30)
        output.flush(); error.flush()
        if process.returncode != 0:
            raise RuntimeError(f"{name} exited with {process.returncode}: {(root / (name + '.log')).read_text()}")
        data = (root / f"{name}.raw").read_bytes()
        markers = []
        hooks = []
        final = None
        for version, kind, sequence, timestamp, body in frames(data):
            if kind == (7 if name == "apparmor" else 6):
                markers.append((struct.unpack("<9Q2I", body), timestamp))
            if kind == 2 and len(body) >= 96:
                hook_id, _, event_pid, event_tid = struct.unpack_from("<HhII", body)
                generation, leader_generation = struct.unpack_from("<QQ", body, len(body) - 16)
                hooks.append((hook_id, event_pid, event_tid, generation, leader_generation))
            if kind == 3:
                final = struct.unpack_from("<6Q" if name == "apparmor" else "<7Q", body)
        if len(markers) != 4 or [item[0][5] for item in markers] != [1, 2, 1, 2]:
            raise RuntimeError(f"{name} marker count or phase mismatch: {markers}")
        if version not in ((30, 31, 32) if name == "apparmor" else (9,)):
            raise RuntimeError(f"{name} unexpected marker protocol version {version}")
        child_markers = [item for item in frames(data) if item[1] == (9 if name == "apparmor" else 8)]
        if len(child_markers) != 1:
            raise RuntimeError(f"{name} child marker count mismatch: {len(child_markers)}")
        child_values = struct.unpack('<9Q2I', child_markers[0][4])
        if child_values[:6] != (0x41534243,1,42,43,0,2) or child_values[9] == pid or child_values[9] != child_values[10]:
            raise RuntimeError(f"{name} child marker identity mismatch: {child_values}")
        forks = []
        for item in frames(data):
            if name == 'apparmor' and item[1] == 5:
                parent_pid,parent_tid,child_pid,child_tid,parent_ticks,child_ticks,fork_ns,parent_gen,child_gen = struct.unpack('<4I5Q',item[4])
            elif name == 'landlock' and item[1] == 5 and struct.unpack_from('<I',item[4])[0] == 1:
                _,parent_pid,parent_tid,child_pid,child_tid,_,parent_ticks,child_ticks,parent_gen,child_gen,_,_,fork_ns = struct.unpack('<6I7Q',item[4])
            else:
                continue
            if (parent_pid,parent_tid,child_pid,child_tid,parent_gen,child_gen) == (pid,pid,child_values[9],child_values[10],markers[0][0][6],child_values[6]):
                forks.append((item[2],fork_ns))
        if len(forks) != 1 or forks[0][0] >= child_markers[0][2] or forks[0][1] > child_values[8]:
            raise RuntimeError(f'{name} child fork/generation join failed: {forks}')
        if any(item[1:4] != (42, 43, 0) or item[4] not in (2,7) or item[9:] != (pid, pid) or item[6] == 0 or item[6] != item[7] or not 0 < item[8] <= timestamp for item, timestamp in markers):
            raise RuntimeError(f"{name} marker identity mismatch: {markers}")
        if markers[0][0][6:8] != markers[1][0][6:8] or markers[0][0][8] > markers[1][0][8]:
            raise RuntimeError(f"{name} marker generation or clock mismatch")
        file_open = 20 if name == "apparmor" else 1
        if (file_open, pid, pid, markers[0][0][6], markers[0][0][7]) not in hooks:
            raise RuntimeError(f"{name} did not observe the marked task's file-open hook")
        drain = 5 if name == "apparmor" else 6
        if not final or any(final[:5]) or final[drain] != 1:
            raise RuntimeError(f"{name} marker integrity unavailable: {final}")
        print(json.dumps({"collector": name, "version": version, "markers": len(markers), "loss": final[:5]}))
finally:
    for _, process, parent, output, error in collectors:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        parent.close(); output.close(); error.close()
    os.close(marker_fd)
