"""Opt-in KVM test of the separate same-ring transport probe; no ASB run."""
import os
import atexit
import select
import socket
import struct
import subprocess
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: python3 epoch_transport_test.py HELPER BPF_OBJECT")
helper, obj = sys.argv[1:]
nonce = bytes([9]) * 16
children = []


def cleanup():
    for process in children:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


atexit.register(cleanup)


def frame(sequence, turn, kind, attempt=nonce):
    return b"ASBC" + bytes((1, 1, kind, 0)) + attempt + struct.pack(">QQ", sequence, turn)


def exact(sock, length):
    result = b""
    while len(result) < length:
        try:
            part = sock.recv(length - len(result))
        except ConnectionResetError:
            break
        if not part:
            break
        result += part
    return result


def start(stage=None):
    parent, child = socket.socketpair()
    parent.settimeout(10)
    env = dict(os.environ, ASB_EPOCH_TEST_FD=str(child.fileno()))
    pause, pause_child = socket.socketpair()
    pause.settimeout(10)
    if stage:
        env.update(ASB_EPOCH_TEST_PAUSE_STAGE=stage, ASB_EPOCH_TEST_PAUSE_FD=str(pause_child.fileno()))
    process = subprocess.Popen([helper, obj], env=env, pass_fds=(child.fileno(), pause_child.fileno()))
    children.append(process)
    child.close()
    pause_child.close()
    if stage == "before-ready":
        assert exact(pause, 6) == b"PAUSED"
        pause.sendall(b"\x01")
    try:
        assert exact(parent, 5) == b"READY", "probe did not start"
    except BaseException:
        parent.close()
        pause.close()
        process.kill()
        process.wait(timeout=10)
        raise
    return parent, process, pause


def finish(sock, process, pause, expected):
    sock.close()
    try:
        assert process.wait(timeout=10) == expected
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        pause.close()


def request(sock, data):
    sock.sendall(data)
    reply = exact(sock, 40)
    assert reply == data[:5] + b"\x02" + data[6:], "marker receipt mismatch"


sock, process, pause = start()
for seq in range(1, 5):
    request(sock, frame(seq, (seq + 1) // 2, 1 if seq % 2 else 2))
finish(sock, process, pause, 0)

for invalid in (
    lambda: b"BAD!" + frame(1, 1, 1)[4:],
    lambda: frame(2, 1, 2),
    lambda: frame(1, 1, 1, bytes(16)),
):
    sock, process, pause = start()
    sock.sendall(invalid())
    assert exact(sock, 40) == b""
    finish(sock, process, pause, 8)

sock, process, pause = start()
request(sock, frame(1, 1, 1))
sock.sendall(frame(1, 1, 1))
assert exact(sock, 40) == b""
finish(sock, process, pause, 8)

sock, process, pause = start()
request(sock, frame(1, 1, 1))
sock.sendall(frame(2, 1, 2, bytes([8]) * 16))
assert exact(sock, 40) == b""
finish(sock, process, pause, 9)

sock, process, pause = start()
sock.sendall(frame(1, 1, 1)[:17])
sock.shutdown(socket.SHUT_WR)
assert exact(sock, 40) == b""
finish(sock, process, pause, 17)

sock, process, pause = start()
request(sock, frame(1, 1, 1))
finish(sock, process, pause, 17)

# Deliberately pause after ring submission: no acknowledgement may precede the
# receive callback. A separate control channel makes this ordering observable.
sock, process, pause = start("before-consume")
data = frame(1, 1, 1)
sock.sendall(data)
assert exact(pause, 6) == b"PAUSED"
assert not select.select([sock], [], [], 0)[0], "acknowledgement preceded ring consumption"
pause.sendall(b"\x01")
assert exact(sock, 40) == data[:5] + b"\x02" + data[6:]
sock.sendall(frame(2, 1, 2))
assert exact(pause, 6) == b"PAUSED"
pause.sendall(b"\x01")
assert exact(sock, 40) == frame(2, 1, 2)[:5] + b"\x02" + frame(2, 1, 2)[6:]
finish(sock, process, pause, 0)

for stage in ("before-consume", "after-consume"):
    sock, process, pause = start(stage)
    sock.sendall(frame(1, 1, 1))
    assert exact(pause, 6) == b"PAUSED"
    finish(sock, process, pause, 13)

sock, process, pause = start("after-request")
sock.sendall(frame(1, 1, 1))
assert exact(pause, 6) == b"PAUSED"
sock.sendall(frame(1, 1, 1))
pause.sendall(b"\x01")
assert exact(sock, 40) == b""
finish(sock, process, pause, 18)
print("same-ring ASBC transport probe passed")
