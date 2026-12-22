"""Opt-in disposable-KVM qualification of the production Landlock helper."""
import atexit
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

if len(sys.argv) != 3:
    raise SystemExit("usage: python3 landlock_boundary_test.py HELPER BPF_OBJECT")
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
    # Header plus hook receipts are flushed before a request is sent.
    for index in range(34):
        ready, _, _ = select.select([process.stdout], [], [], 30)
        if not ready:
            raise RuntimeError("collector did not produce startup receipts")
        header = exact(process.stdout, 32)
        magic, version, kind, size, _, _, _ = struct.unpack("=IHHIIQQ", header)
        assert magic == 0x41534C4C and version == 4 and size >= 32
        exact(process.stdout, size - 32)
        assert kind == (1 if index == 0 else 4)
    return parent, process


def stop(sock, process):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
    # Closing the peer after the stop request permits an incomplete channel to
    # terminate; preserve all capture and inspect the terminal receipt.
    stdout, stderr = process.communicate(timeout=30)
    sock.close()
    frames = []
    while stdout:
        assert len(stdout) >= 32
        magic, version, kind, size, _, _, _ = struct.unpack("=IHHIIQQ", stdout[:32])
        assert magic == 0x41534C4C and version == 4 and 32 <= size <= len(stdout)
        frames.append((kind, stdout[32:size]))
        stdout = stdout[size:]
    assert frames and frames[-1][0] == 3, stderr.decode(errors="replace")
    receipt = struct.unpack("=7Q", frames[-1][1])
    assert receipt[6] == 1, receipt
    return receipt


def pause(process):
    process.send_signal(signal.SIGSTOP)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with open(f"/proc/{process.pid}/status", encoding="ascii") as status:
            state = next(line for line in status if line.startswith("State:"))
        if state.split()[1] == "T":
            return
        time.sleep(0.01)
    raise RuntimeError("collector did not stop")


for queued in (frame(1, 1), frame(1, 1)[:17]):
    sock, process = start()
    pause(process)
    sock.sendall(queued)
    process.send_signal(signal.SIGTERM)
    process.send_signal(signal.SIGCONT)
    assert recv_exact(sock, 40) == b""
    assert stop(sock, process)[4] > 0

sock, process = start()
for seq, kind in ((1, 1), (2, 2)):
    request = frame(seq, kind)
    sock.sendall(request)
    assert recv_exact(sock, 40) == request[:5] + b"\x02" + request[6:]
sock.shutdown(socket.SHUT_WR)
try:
    sock.sendall(frame(3, 1))
    raise AssertionError("half-closed write unexpectedly succeeded")
except BrokenPipeError:
    pass
# The helper closes its response side only after observing clean EOF.
assert recv_exact(sock, 1) == b""
receipt = stop(sock, process)
assert receipt[:5] == (0, 0, 0, 0, 0), receipt

for bad in (b"FAIL" + frame(1, 1)[4:], frame(2, 2), frame(1, 1, bytes(16))):
    sock, process = start()
    sock.sendall(bad)
    assert recv_exact(sock, 40) == b""
    receipt = stop(sock, process)
    assert receipt[4] > 0, receipt

sock, process = start()
sock.sendall(frame(1, 1)[:17])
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
sock.sendall(frame(1, 1))
assert len(recv_exact(sock, 40)) == 40
sock.sendall(frame(1, 1))
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1))
assert len(recv_exact(sock, 40)) == 40
assert stop(sock, process)[4] > 0

sock, process = start()
sock.sendall(frame(1, 1) + frame(2, 2))
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 1) == b""
assert stop(sock, process)[4] == 0

sock, process = start()
sock.sendall(frame(1, 1))
assert len(recv_exact(sock, 40)) == 40
sock.shutdown(socket.SHUT_WR)
assert recv_exact(sock, 40) == b""
assert stop(sock, process)[4] > 0

sock, process = start()
assert stop(sock, process)[4] > 0

sock, process = start(control=False)
assert stop(sock, process)[4] == 0
print("production Landlock opt-in boundary channel passed")
