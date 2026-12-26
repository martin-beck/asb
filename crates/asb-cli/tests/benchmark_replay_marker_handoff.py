"""Offline descriptor and optional marker-decision integration tests."""
import array
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'assets/benchmarks'))
import asb_replay_kernel_marker as marker

SCRATCH = ROOT / 'target' / 'replay-marker-handoff-tests'
SCRATCH.mkdir(parents=True, exist_ok=True)
ATTEMPT = bytes.fromhex('0123456789abcdef123456789abcdef0')


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux sealed memfds')
class MarkerHandoffTest(unittest.TestCase):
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
                output = io.BytesIO()
                result = marker.controller_handshake(frame, fd, output, attempt=attempt,
                                                     observer_ready=ready)
                self.assertEqual(output.getvalue(), b'DISABLE\n')
                self.assertEqual(result['kernel_observer'], 'unavailable')
                self.assertFalse(result['causal_attribution'])
            output = io.BytesIO()
            result = marker.controller_handshake(good, fd, output, attempt=ATTEMPT,
                                                 observer_ready=True)
            self.assertEqual(output.getvalue(), b'ENABLE:' + ATTEMPT.hex().encode() + b'\n')
            self.assertEqual(result['kernel_observer'], 'attached-unqualified')
            self.assertFalse(result['causal_attribution'])
        finally:
            os.close(fd)

    def test_partial_decision_times_out_and_next_frame_is_not_consumed(self):
        left, right = socket.socketpair()
        try:
            right.sendall(b'ENABLE:partial')
            with left.makefile('r', encoding='ascii') as stream:
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    marker.supervisor_control(stream, .1)
                self.assertLess(time.monotonic() - started, 1)
            right.sendall(b'DISABLE\nSTOP\n')
            with left.makefile('r', encoding='ascii') as stream:
                self.assertEqual(marker.supervisor_control(stream, 1), 'DISABLE\n')
                self.assertEqual(os.read(left.fileno(), 5), b'STOP\n')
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
            with child.makefile('r', encoding='ascii') as control, \
                 child.makefile('w', encoding='ascii') as output:
                result.append(marker.supervisor_handshake('', output, control,
                                                         time.monotonic() + .2, child))
        worker = threading.Thread(target=invoke)
        worker.start()
        try:
            marker.send_marker_descriptor(parent, fd, time.monotonic() + 1)
            returned = marker.receive_marker_descriptor(parent, time.monotonic() + 1, fd)
            os.close(returned)
            with parent.makefile('rwb', buffering=0) as stream:
                marker.read_control_frame(stream, time.monotonic() + 1)
                stream.write(b'ENABLE:partial')
                worker.join(timeout=2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(result, [None])
                with self.assertRaises((BrokenPipeError, ConnectionResetError)):
                    stream.write(b'remainder\nSTOP\n')
        finally:
            parent.close(); child.close(); os.close(fd)
            worker.join(timeout=2)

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
                      "r=s.makefile('r',encoding='ascii'); w=s.makefile('w',encoding='ascii'); "
                      "x=m.supervisor_handshake('',w,r,time.monotonic()+5,s); "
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
                with parent.makefile('rwb', buffering=0) as stream:
                    frame = marker.read_control_frame(stream, time.monotonic() + 5)
                    result = marker.controller_handshake(frame, fd, stream, attempt=ATTEMPT,
                                                         observer_ready=True)
                    self.assertEqual(result['kernel_observer'], 'attached-unqualified')
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                parent.close(); os.close(fd)
                if process.poll() is None:
                    process.kill(); process.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
