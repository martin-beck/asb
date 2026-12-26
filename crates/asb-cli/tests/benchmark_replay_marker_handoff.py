"""Offline descriptor and optional marker-decision integration tests."""
import array
import fcntl
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'assets/benchmarks'))
import asb_replay_kernel_marker as marker

SCRATCH = ROOT / 'target' / 'replay-marker-handoff-tests'
SCRATCH.mkdir(parents=True, exist_ok=True)
ATTEMPT = bytes.fromhex('0123456789abcdef123456789abcdef0')


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux sealed memfds')
class MarkerHandoffTest(unittest.TestCase):
    def test_linux_seal_constants_work_when_python_omits_them(self):
        names=('F_ADD_SEALS','F_GET_SEALS','F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK','F_SEAL_SEAL')
        with ExitStack() as stack:
            for name in names:
                if hasattr(fcntl,name):stack.enter_context(patch.object(fcntl,name,create=True))
            # Deleting patched attributes simulates an interpreter built without them.
            for name in names:
                if hasattr(fcntl,name):delattr(fcntl,name)
            fd=marker.open_sealed_marker(b'payload')
            try:
                with self.assertRaises(OSError):os.write(fd,b'changed')
                left,right=socket.socketpair()
                try:
                    marker.send_marker_descriptor(right,fd,time.monotonic()+1)
                    received=marker.receive_marker_descriptor(left,time.monotonic()+1,fd)
                    os.close(received)
                finally:left.close();right.close()
            finally:os.close(fd)

    def test_descriptor_validation_and_cleanup(self):
        expected = marker.open_sealed_marker(b'correct')
        unrelated = marker.open_sealed_marker(b'correct')
        left, right = socket.socketpair()
        try:
            marker.send_marker_descriptor(right, expected, time.monotonic() + 1)
            received = marker.receive_marker_descriptor(left, time.monotonic() + 1, expected)
            os.close(received)
            with self.assertRaises(OSError):
                os.write(expected, b'changed')
            marker.send_marker_descriptor(right, unrelated, time.monotonic() + 1)
            with self.assertRaises(ValueError):
                marker.receive_marker_descriptor(left, time.monotonic() + 1, expected)
            with tempfile.TemporaryFile(dir=SCRATCH) as unsealed:
                unsealed.write(b'correct'); unsealed.flush()
                marker.send_marker_descriptor(right, unsealed.fileno(), time.monotonic() + 1)
                with self.assertRaises((ValueError, OSError)):
                    marker.receive_marker_descriptor(left, time.monotonic() + 1, expected)
            right.sendall(b'X')
            with self.assertRaises(ValueError):
                marker.receive_marker_descriptor(left, time.monotonic() + 1, expected)
            for count in (2, 20):
                right.sendmsg([b'M'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                       array.array('i', [expected] * count))])
                before = len(os.listdir('/proc/self/fd'))
                with self.assertRaises(ValueError):
                    marker.receive_marker_descriptor(left, time.monotonic() + 1, expected)
                self.assertEqual(len(os.listdir('/proc/self/fd')), before)
        finally:
            left.close(); right.close(); os.close(expected); os.close(unrelated)

    def test_enable_requires_matching_inode_ready_and_nonzero_attempt(self):
        fd = marker.open_sealed_marker(b'payload')
        try:
            info = os.fstat(fd)
            good = f'MARKER:{info.st_dev}:{info.st_ino}:{os.getpid()}\n'.encode()
            for frame, ready, attempt in ((good, False, ATTEMPT),
                                          (good, True, bytes(16)),
                                          (good, True, b'invalid'),
                                          (b'MARKER:1:2:3\n', True, ATTEMPT)):
                output, reader = socket.socketpair()
                self.addCleanup(output.close); self.addCleanup(reader.close)
                result = marker.controller_handshake(frame, fd, output, time.monotonic() + 1,
                                                     attempt=attempt, observer_ready=ready)
                self.assertEqual(reader.recv(100), b'DISABLE\n')
                self.assertEqual(result['kernel_observer'], 'unavailable')
                self.assertFalse(result['causal_attribution'])
            output, reader = socket.socketpair()
            self.addCleanup(output.close); self.addCleanup(reader.close)
            result = marker.controller_handshake(good, fd, output, time.monotonic() + 1, attempt=ATTEMPT,
                                                 observer_ready=True)
            self.assertEqual(reader.recv(100), b'ENABLE:' + ATTEMPT.hex().encode() + b'\n')
            self.assertEqual(result['kernel_observer'], 'attached-unqualified')
            self.assertFalse(result['causal_attribution'])
        finally:
            os.close(fd)

    def test_partial_decision_times_out_and_next_frame_is_not_consumed(self):
        left, right = socket.socketpair()
        try:
            right.sendall(b'ENABLE:partial')
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                marker.read_control_frame(left, started + .1)
            self.assertLess(time.monotonic() - started, 1)
            right.sendall(b'DISABLE\nSTOP\n')
            self.assertEqual(marker.read_control_frame(left, time.monotonic() + 1), b'DISABLE\n')
            self.assertEqual(left.recv(5), b'STOP\n')
        finally:
            left.close(); right.close()

    def test_silent_and_blocked_descriptor_peers_respect_deadline(self):
        left, right = socket.socketpair()
        fd = marker.open_sealed_marker(b'payload')
        try:
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                marker.receive_marker_descriptor(left, start + .1)
            self.assertLess(time.monotonic() - start, 1)
            left.setblocking(False)
            while True:
                try:
                    left.send(b'x' * 4096)
                except BlockingIOError:
                    break
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                marker.send_marker_descriptor(left, fd, start + .1)
            self.assertLess(time.monotonic() - start, 1)
            with self.assertRaises(TimeoutError):
                marker.send_marker_descriptor(right, fd, time.monotonic() - 1)
        finally:
            left.close(); right.close(); os.close(fd)

    def test_partial_supervisor_decision_closes_optional_channel(self):
        fd = marker.open_sealed_marker(b'payload')
        parent, child = socket.socketpair()
        result = []
        def invoke():
            result.append(marker.supervisor_handshake(child, time.monotonic() + .2))
        worker = threading.Thread(target=invoke)
        worker.start()
        try:
            marker.send_marker_descriptor(parent, fd, time.monotonic() + 1)
            returned = marker.receive_marker_descriptor(parent, time.monotonic() + 1, fd)
            os.close(returned)
            marker.read_control_frame(parent, time.monotonic() + 1)
            parent.sendall(b'ENABLE:partial')
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(result, [None])
            with self.assertRaises((BrokenPipeError, ConnectionResetError)):
                parent.sendall(b'remainder\nSTOP\n')
        finally:
            parent.close(); child.close(); os.close(fd)
            worker.join(timeout=2)

    def test_full_control_socket_cannot_block_either_decision(self):
        left, right = socket.socketpair()
        fd = marker.open_sealed_marker(b'payload')
        try:
            left.setblocking(False)
            while True:
                try: left.send(b'x' * 4096)
                except BlockingIOError: break
            left.settimeout(30)
            info = os.fstat(fd)
            frame = f'MARKER:{info.st_dev}:{info.st_ino}:{os.getpid()}\n'.encode()
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                marker.controller_handshake(frame, fd, left, started + .1,
                                            attempt=ATTEMPT, observer_ready=True)
            self.assertLess(time.monotonic() - started, 1)
            self.assertEqual(left.gettimeout(), 30)
        finally:
            left.close(); right.close(); os.close(fd)

    def test_supervisor_full_output_buffer_respects_deadline(self):
        parent, child = socket.socketpair()
        fd = marker.open_sealed_marker(b'payload')
        try:
            child.setblocking(False)
            while True:
                try: child.send(b'x' * 4096)
                except BlockingIOError: break
            marker.send_marker_descriptor(parent, fd, time.monotonic() + 1)
            started = time.monotonic()
            self.assertIsNone(marker.supervisor_handshake(child, started + .1))
            self.assertLess(time.monotonic() - started, 1)
        finally:
            parent.close(); child.close(); os.close(fd)

    def test_supervisor_announcement_blocked_after_descriptor_return(self):
        parent, child = socket.socketpair()
        fd = marker.open_sealed_marker(b'payload')
        original = marker.send_marker_descriptor
        def return_then_fill(channel, descriptor, deadline):
            original(channel, descriptor, deadline)
            channel.setblocking(False)
            while True:
                try: channel.send(b'x' * 4096)
                except BlockingIOError: break
        try:
            marker.send_marker_descriptor(parent, fd, time.monotonic() + 1)
            started = time.monotonic()
            from unittest.mock import patch
            with patch.object(marker, 'send_marker_descriptor', side_effect=return_then_fill):
                self.assertIsNone(marker.supervisor_handshake(child, started + .1))
            self.assertLess(time.monotonic() - started, 1)
            returned = marker.receive_marker_descriptor(parent, time.monotonic() + 1, fd)
            os.close(returned)
        finally:
            parent.close(); child.close(); os.close(fd)

    def test_descriptor_round_trip_and_enable_across_processes(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            library = Path(directory) / 'marker.so'
            subprocess.run(['cc', '-shared', '-fPIC', '-O2',
                            str(ROOT / 'assets/benchmarks/asb_replay_kernel_marker.c'),
                            '-o', str(library)], check=True, timeout=30)
            fd = marker.open_sealed_marker(library.read_bytes())
            parent, child = socket.socketpair()
            script = ("import os,socket,sys,time; import asb_replay_kernel_marker as m; "
                      "s=socket.socket(fileno=int(sys.argv[1])); "
                      "x=m.supervisor_handshake(s,time.monotonic()+5); "
                      "assert x is not None; x.observe('begin','pi-0',1); "
                      "x.observe('end','pi-0',1,'completed'); x.close()")
            env = dict(os.environ, PYTHONPATH=str(ROOT / 'assets/benchmarks'))
            process = subprocess.Popen([sys.executable, '-c', script, str(child.fileno())],
                                       pass_fds=(child.fileno(),), env=env)
            child.close()
            try:
                parent.settimeout(5)
                marker.send_marker_descriptor(parent, fd, time.monotonic() + 5)
                returned = marker.receive_marker_descriptor(parent, time.monotonic() + 5, fd)
                os.close(returned)
                frame = marker.read_control_frame(parent, time.monotonic() + 5)
                result = marker.controller_handshake(frame, fd, parent, time.monotonic() + 5,
                                                     attempt=ATTEMPT, observer_ready=True)
                self.assertEqual(result['kernel_observer'], 'attached-unqualified')
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                parent.close(); os.close(fd)
                if process.poll() is None:
                    process.kill(); process.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
