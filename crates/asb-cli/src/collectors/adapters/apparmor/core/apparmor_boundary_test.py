"""Opt-in KVM test of AppArmor marker ordering and protocol failure handling.

Run with the required BPF privileges on a disposable supported KVM guest. The
helper and object must be built from matching sources and the guest's own BTF.
Passing does not establish quiescence or complete per-turn attribution.
"""
import atexit
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading

if len(sys.argv) != 3:
    raise SystemExit("usage: python3 apparmor_boundary_test.py HELPER BPF_OBJECT")
helper, obj = sys.argv[1:]
children = []


def cleanup():
    for child in children:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


atexit.register(cleanup)


def exact(stream, count):
    result = b""
    while len(result) < count:
        part = stream.read(count - len(result))
        if not part:
            raise RuntimeError("collector capture truncated")
        result += part
    return result


def recv_exact(sock, count):
    result = b""
    while len(result) < count:
        try:
            part = sock.recv(count - len(result))
        except ConnectionResetError:
            break
        if not part:
            break
        result += part
    return result


def frame(sequence, kind, nonce=bytes([7]) * 16):
    return b"ASBC" + bytes((1, 1, kind, 0)) + nonce + struct.pack(">QQ", sequence, 1)


def start(control=True):
    parent, child = socket.socketpair()
    parent.settimeout(15)
    args = [helper, obj, str(os.getpid())]
    if control:
        args += ["--boundary-fd", str(child.fileno())]
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                               pass_fds=(child.fileno(),) if control else ())
    children.append(process)
    child.close()
    for index in range(83):
        ready, _, _ = select.select([process.stdout], [], [], 30)
        if not ready:
            raise RuntimeError("collector did not produce startup receipts")
        header = exact(process.stdout, 32)
        magic, version, kind, size, _, _, _ = struct.unpack("=IHHIIQQ", header)
        assert magic == 0x41534C4C and version == 7 and size >= 32
        body = exact(process.stdout, size - 32)
        assert kind == (1 if index == 0 else 4)
        if index:
            assert body[2] == 1, (index, body)
    process.capture = bytearray()
    process.drain_errors = []
    def drain():
        try:
            while True:
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    break
                if len(process.capture) + len(data) > 8 * 1024 * 1024:
                    raise OSError("collector fixture exceeded its capture limit")
                process.capture.extend(data)
        except OSError as error:
            process.drain_errors.append(error)
    process.drain_thread = threading.Thread(target=drain, daemon=True)
    process.drain_thread.start()
    return parent, process


def stop(sock, process, expected_children=()):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
    process.wait(timeout=30)
    process.drain_thread.join(timeout=30)
    assert not process.drain_thread.is_alive() and not process.drain_errors
    stdout = bytes(process.capture)
    stderr = process.stderr.read()
    process.stdout.close()
    sock.close()
    frames = []
    while stdout:
        assert len(stdout) >= 32
        magic, version, kind, size, _, _, _ = struct.unpack("=IHHIIQQ", stdout[:32])
        assert magic == 0x41534C4C and version == 7 and 32 <= size <= len(stdout)
        frames.append((kind, stdout[32:size]))
        stdout = stdout[size:]
    if expected_children:
        expected = set(expected_children)
        fork_positions = {}
        event_positions = {}
        for position, (kind, body) in enumerate(frames):
            if kind == 5:
                parent_pid, _, child_pid, _ = struct.unpack_from("=4I", body)
                if parent_pid == os.getpid() and child_pid in expected:
                    assert child_pid not in fork_positions
                    fork_positions[child_pid] = position
            elif kind == 2:
                pid = struct.unpack_from("=I", body, 4)[0]
                if pid in expected:
                    event_positions.setdefault(pid, position)
        assert set(fork_positions) == expected, (expected, fork_positions)
        assert set(event_positions) == expected, (expected, event_positions)
        assert all(fork_positions[pid] < event_positions[pid] for pid in expected)
    assert frames and frames[-1][0] == 3, stderr.decode(errors="replace")
    receipt = struct.unpack("=6Q", frames[-1][1])
    assert receipt[5] == 1, receipt
    assert process.returncode == (1 if any(receipt[:5]) else 0), (process.returncode, receipt)
    return receipt


sock, process = start()
children_launched = []
for _ in range(32):
    child = subprocess.Popen(
        [sys.executable, "-c", "import os,sys; f=os.open(sys.argv[1],os.O_RDONLY); os.close(f)", "/dev/null"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    children.append(child)
    children_launched.append(child)
for child in children_launched:
    assert child.wait(timeout=30) == 0
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 1) == b""
receipt = stop(sock, process, [child.pid for child in children_launched])
assert receipt[:5] == (0, 0, 0, 0, 0), receipt

sock, process = start()
for seq, kind in ((1, 1), (2, 2)):
    request = frame(seq, kind)
    sock.sendall(request)
    assert recv_exact(sock, 40) == request[:5] + b"\x02" + request[6:]
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 1) == b""
receipt = stop(sock, process)
assert receipt[:5] == (0, 0, 0, 0, 0), receipt

for bad in (b"FAIL" + frame(1, 1)[4:], frame(2, 2), frame(1, 1, bytes(16))):
    sock, process = start()
    sock.sendall(bad)
    assert recv_exact(sock, 40) == b""
    assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1)[:17])
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1))
assert len(recv_exact(sock, 40)) == 40
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1))
assert len(recv_exact(sock, 40)) == 40
sock.sendall(frame(2, 2, bytes([8]) * 16))
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1) + frame(2, 2))
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start(control=False)
assert stop(sock, process)[4] == 0
print("production AppArmor opt-in boundary channel passed")
