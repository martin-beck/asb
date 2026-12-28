"""Offline tests for snapshot lifecycle and adapter marker protocol."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import io
import errno
import os
import select
from pathlib import Path, PurePosixPath
import socket
import shutil
import struct
import subprocess
import sys
import tempfile
import tarfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'assets/benchmarks'))
from asb_snapshot_service import (MarkerServer,SnapshotService,SnapshotReplay,SnapshotApplier,
                                  ReplayApplyWitness,snapshot_sync_command)
import asb_snapshot_service
import asb_replay_kernel_marker
import asb_snapshot_control
import asb_snapshot_send
import asb_snapshot_handoff
from asb_snapshot_workspace import replay_roots
from asb_snapshot_guest import unpack_streams
import asb_snapshot_guest
from asb_snapshot_control import (GuestSnapshot, settle_on_exit, required_tools,
                                  _parse_mutation_line, capture_mutation_baseline,
                                  require_captured_container_state, require_runtime_identity,
                                  runtime_identity, uncaptured_mutations)
from asb_execution import ExecutionError

SCRATCH=Path(os.environ.get('ASB_SNAPSHOT_TEST_SCRATCH', ROOT/'target'/'snapshot-service-tests'))
SCRATCH.mkdir(parents=True,exist_ok=True)


def peer_listener(directory):
    descriptor=os.open(directory,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    listener=socket.socket(socket.AF_UNIX)
    try:
        listener.bind(f'/proc/self/fd/{descriptor}/peer.sock')
        listener.listen(1)
        return listener
    except BaseException:
        listener.close()
        raise
    finally:os.close(descriptor)


class SnapshotServiceTest(unittest.TestCase):
    def test_apply_receipt_packet_transport_and_protocol_failures(self):
        marker=asb_replay_kernel_marker
        def result(frames):
            receiver,sender=marker.optional_receipt_pair()
            try:
                for frame in frames:sender.send(frame)
                sender.close()
                return marker.receive_apply_receipt(receiver)
            finally:sender.close();receiver.close()
        receipt=result([b'E 1 begin 2 4 -\n',b'E 2 end 2 4 completed\n',b'END 2 0\n'])
        self.assertEqual(receipt['status'],'observed-unverified')
        self.assertFalse(receipt['causal_attribution'])
        for frames in ([b'E 1 begin 2 4 -\n',b'END 1 0\n'],
                       [b'E 1 end 2 4 failed\n',b'END 1 0\n'],
                       [b'E 1 begin 2 4 -\n',b'E 1 begin 2 4 -\n',b'END 2 0\n'],
                       [b'E 2 begin 2 4 -\n',b'END 2 0\n'],
                       [b'E 1 begin 2 4 -\n',b'E 2 end 2 4 failed\n',b'END 2 1\n'],
                       [b'E 1 begin 2 4 -\n',b'E 2 end 2 4 completed\n'],
                       [b'END 0 0\n',b'END 0 0\n'],[b'private'*100]):
            with self.subTest(frames=frames):self.assertEqual(result(frames)['status'],'unavailable')
        failed=result([b'E 1 begin 2 4 -\n',b'E 2 end 2 4 failed\n',b'END 2 0\n'])
        self.assertEqual(failed['events'][-1]['outcome'],'failed')
        dropped=result([b'END 0 3\n'])
        self.assertEqual(dropped['status'],'unavailable');self.assertEqual(dropped['dropped'],3)

    def test_apply_receipt_separate_descriptor_and_nonblocking_loss(self):
        marker=asb_replay_kernel_marker
        control,peer=socket.socketpair();receiver,sender=marker.optional_receipt_pair()
        try:
            marker.send_receipt_descriptor(control,sender,time.monotonic()+1)
            transferred=marker.receive_receipt_descriptor(peer,time.monotonic()+1)
            sender.close()
            try:
                witness=marker.ApplyReceiptSender(transferred,limit=1)
                witness.observe('begin','pi-4',2)
                witness.observe('end','pi-4',2,'completed')
                witness.finish()
                self.assertEqual(marker.receive_apply_receipt(receiver)['status'],'unavailable')
                self.assertEqual(control.send(b'normal'),6)
                self.assertEqual(peer.recv(6),b'normal')
            finally:transferred.close()
        finally:control.close();peer.close();receiver.close();sender.close()

    def test_apply_receipt_does_not_change_success_or_failure(self):
        marker=asb_replay_kernel_marker
        for failing in (False,True):
            receiver,sender=marker.optional_receipt_pair()
            witness=marker.ApplyReceiptSender(sender)
            def apply(_):
                if failing:raise RuntimeError('original failure')
            service=SnapshotReplay([('pi-4',2)],apply,apply_receipt=witness)
            try:
                if failing:
                    with self.assertRaisesRegex(RuntimeError,'original failure'):service.marker('end','pi-4')
                else:self.assertEqual(service.marker('end','pi-4'),2)
                witness.finish();receipt=marker.receive_apply_receipt(receiver)
                self.assertEqual(receipt['status'],'observed-unverified')
                self.assertEqual(receipt['events'][-1]['outcome'],'failed' if failing else 'completed')
            finally:receiver.close();sender.close()

    def test_apply_receipt_handshake_transfers_separate_packet_channel(self):
        marker=asb_replay_kernel_marker
        controller,supervisor=socket.socketpair();receiver,sender=marker.optional_receipt_pair()
        fd=marker.open_sealed_marker(b'fixture');sink=[];result=[]
        class FakeMarker:
            def __init__(self,*_):pass
        def run():result.append(marker.supervisor_handshake(supervisor,time.monotonic()+2,sink))
        with patch.object(marker,'ReplayKernelMarker',FakeMarker):
            thread=threading.Thread(target=run);thread.start()
            try:
                deadline=time.monotonic()+2
                marker.send_marker_descriptor(controller,fd,deadline)
                returned=marker.receive_marker_descriptor(controller,deadline,expected_fd=fd);os.close(returned)
                frame=marker.read_control_frame(controller,deadline)
                status=marker.controller_handshake(frame,fd,controller,deadline,attempt=bytes([7])*16,
                                                   observer_ready=True,receipt_descriptor=sender)
                thread.join(timeout=2);self.assertFalse(thread.is_alive())
                self.assertEqual(status['kernel_observer'],'attached-unqualified')
                self.assertEqual(len(result),1);self.assertEqual(len(sink),1)
                sender.close();sink[0].observe('begin','pi-4',2);sink[0].observe('end','pi-4',2,'completed');sink[0].finish()
                self.assertEqual(marker.receive_apply_receipt(receiver)['status'],'observed-unverified')
            finally:
                controller.close();supervisor.close();receiver.close();sender.close();os.close(fd);thread.join(timeout=2)

    def test_apply_receipt_abort_and_closed_peer_are_non_gating(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();witness=marker.ApplyReceiptSender(sender)
        witness.observe('begin','pi-1',2);witness.abort()
        self.assertEqual(marker.receive_apply_receipt(receiver)['status'],'unavailable')
        receiver.close()
        receiver,sender=marker.optional_receipt_pair();receiver.close()
        witness=marker.ApplyReceiptSender(sender)
        service=SnapshotReplay([('pi-1',2)],lambda _:None,apply_receipt=witness)
        self.assertEqual(service.marker('end','pi-1'),2)
        witness.finish()

    def test_apply_receipt_requires_eof_and_bounds_packet_reads(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair()
        try:
            sender.send(b'END 0 0\n')
            self.assertEqual(marker.receive_apply_receipt(receiver)['status'],'unavailable')
        finally:receiver.close();sender.close()

    def test_apply_receipt_controller_retention_is_private_and_best_effort(self):
        marker=asb_replay_kernel_marker
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);receiver,sender=marker.optional_receipt_pair()
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.task=SimpleNamespace(artifacts=root);isolated.apply_receipt_collector=marker.ApplyReceiptCollector(receiver)
            witness=marker.ApplyReceiptSender(sender)
            witness.observe('begin','pi-4',2);witness.observe('end','pi-4',2,'completed');witness.finish()
            self.assertTrue(isolated.apply_receipt_collector.done.wait(1))
            isolated._retain_apply_receipt()
            path=root/'snapshot-controller-apply-receipt.json'
            deadline=time.monotonic()+1
            while time.monotonic()<deadline and (not path.exists() or not path.stat().st_size):time.sleep(.001)
            self.assertEqual(json.loads(path.read_text())['status'],'observed-unverified')
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            original=path.read_bytes()
            receiver,sender=marker.optional_receipt_pair();sender.close();isolated.apply_receipt_collector=marker.ApplyReceiptCollector(receiver)
            isolated._retain_apply_receipt()
            self.assertEqual(path.read_bytes(),original)
        receiver,sender=marker.optional_receipt_pair()
        try:
            for _ in range(5):sender.send(b'bad\n')
            sender.close()
            self.assertEqual(marker.receive_apply_receipt(receiver,limit=1)['status'],'unavailable')
            with self.assertRaises(ValueError):marker.receive_apply_receipt(receiver,limit=8193)
        finally:receiver.close();sender.close()

    def test_apply_receipt_is_retained_before_snapshot_close_returns(self):
        marker=asb_replay_kernel_marker
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);receiver,sender=marker.optional_receipt_pair()
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.task=SimpleNamespace(artifacts=root)
            isolated.apply_receipt_collector=marker.ApplyReceiptCollector(receiver)
            witness=marker.ApplyReceiptSender(sender)
            witness.observe('begin','pi-4',2);witness.observe('end','pi-4',2,'completed');witness.finish()
            isolated.process=SimpleNamespace(stdin=io.BytesIO(),stdout=io.BytesIO(b'SAVED\n'))
            isolated.defer_cleanup=True;isolated.replay=True;isolated.baseline_path=None
            isolated._write_scope=lambda *args,**kwargs:None
            isolated.task.defer_snapshot_cleanup=lambda snapshot:None
            class Selector:
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def register(self,*args):pass
                def select(self,*args):return [object()]
            with patch.object(asb_snapshot_control.selectors,'DefaultSelector',Selector), \
                 patch.object(asb_snapshot_control,'retain_replay_witness'):
                isolated.close()
            path=root/'snapshot-controller-apply-receipt.json'
            self.assertEqual(json.loads(path.read_text())['status'],'observed-unverified')
            self.assertTrue(isolated.awaiting_task_cleanup)

    def test_apply_receipt_concurrent_drain_at_limit(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        witness=marker.ApplyReceiptSender(sender)
        try:
            for sequence in range(1,4097):
                witness.observe('begin','pi-4',sequence);witness.observe('end','pi-4',sequence,'completed')
                if sequence % 20 == 0:time.sleep(.001)
            witness.finish();self.assertTrue(collector.done.wait(3));result=collector.finish()
            self.assertEqual(witness.dropped,0)
            self.assertEqual(result['status'],'observed-unverified')
            self.assertEqual(result['received'],8192)
            self.assertFalse(collector.thread.is_alive())
        finally:witness.abort();collector.finish()

    def test_apply_receipt_concurrent_drain_over_limit_is_unavailable(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        witness=marker.ApplyReceiptSender(sender)
        try:
            for sequence in range(1,4101):
                witness.observe('begin','pi-4',sequence);witness.observe('end','pi-4',sequence,'completed')
                if sequence % 20 == 0:time.sleep(.001)
            witness.finish();self.assertTrue(collector.done.wait(3));result=collector.finish()
            self.assertEqual(result['status'],'unavailable')
            self.assertGreaterEqual(witness.dropped,8)
            self.assertLessEqual(result['received'],8192)
            self.assertFalse(collector.thread.is_alive())
        finally:witness.abort();collector.finish()

    def test_apply_receipt_hung_writer_and_missing_terminal_finish_bounded(self):
        marker=asb_replay_kernel_marker
        for close_writer in (False,True):
            receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
            sender.send(b'E 1 begin 1 4 -\n')
            if close_writer:sender.close()
            if close_writer:self.assertTrue(collector.done.wait(1))
            started=time.monotonic();result=collector.finish(timeout=.05)
            self.assertTrue(collector.done.wait(1))
            self.assertLess(time.monotonic()-started,.5)
            self.assertEqual(result['status'],'unavailable')
            self.assertFalse(result['terminal_received']);self.assertFalse(collector.thread.is_alive())
            sender.close()

    def test_apply_receipt_terminal_without_eof_does_not_leak_thread(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        try:
            sender.send(b'END 0 0\n')
            self.assertTrue(collector.done.wait(1))
            self.assertEqual(collector.finish()['status'],'unavailable')
            self.assertFalse(collector.thread.is_alive())
        finally:sender.close()

    def test_apply_receipt_immediate_finish_after_terminal(self):
        marker=asb_replay_kernel_marker
        for _ in range(100):
            receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
            witness=marker.ApplyReceiptSender(sender)
            witness.observe('begin','pi-4',1);witness.observe('end','pi-4',1,'completed');witness.finish()
            result=collector.finish()
            self.assertEqual(result['status'],'observed-unverified')
            self.assertFalse(collector.thread.is_alive())

    def test_apply_receipt_stream_rejects_empty_lines_and_extra_frames(self):
        marker=asb_replay_kernel_marker
        for frames,close in (([b'\n',b'END 0 0\n'],True),
                             ([b'END 0 0\n',b'\n',b'E 1 begin 1 4 -\n'],True),
                             ([b'END 0 0\n',b'\n'],False)):
            receiver,sender=marker.optional_receipt_pair()
            try:
                for frame in frames:sender.send(frame)
                if close:sender.close()
                collector=marker.ApplyReceiptCollector(receiver)
                self.assertTrue(collector.done.wait(1))
                self.assertEqual(collector.finish()['status'],'unavailable')
            finally:sender.close()

    def test_apply_receipt_stream_fragmentation_and_partial_write_are_unavailable(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        try:
            for frame in (b'E 1 be',b'gin 1 4 -\nE 2 end ',b'1 4 completed\nEND 2 0\n'):
                sender.send(frame)
            sender.close();self.assertTrue(collector.done.wait(1))
            self.assertEqual(collector.finish()['status'],'observed-unverified')
        finally:sender.close()
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        try:
            sender.send(b'E 1 begin 1 4 -\nE 2 end 1');sender.close()
            self.assertTrue(collector.done.wait(1))
            self.assertEqual(collector.finish()['status'],'unavailable')
        finally:sender.close()

    def test_apply_receipt_short_send_closes_without_terminal(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver)
        class ShortSender:
            def send(self,data,flags):return sender.send(data[:3],flags)
            def close(self):sender.close()
        witness=marker.ApplyReceiptSender(ShortSender())
        witness.observe('begin','pi-4',1)
        self.assertTrue(witness.closed);self.assertEqual(witness.dropped,1)
        self.assertTrue(collector.done.wait(1));self.assertEqual(collector.finish()['status'],'unavailable')

    def test_apply_receipt_descriptor_failure_keeps_enabled_marker(self):
        marker=asb_replay_kernel_marker
        controller,supervisor=socket.socketpair();fd=marker.open_sealed_marker(b'fixture');sink=[];result=[]
        class FakeMarker:
            def __init__(self,*_):pass
        def run():result.append(marker.supervisor_handshake(supervisor,time.monotonic()+2,sink))
        with patch.object(marker,'ReplayKernelMarker',FakeMarker):
            thread=threading.Thread(target=run);thread.start()
            try:
                deadline=time.monotonic()+2
                marker.send_marker_descriptor(controller,fd,deadline)
                returned=marker.receive_marker_descriptor(controller,deadline,expected_fd=fd);os.close(returned)
                marker.read_control_frame(controller,deadline)
                controller.sendall(b'RECEIPT:'+b'07'*16+b'\n');controller.sendall(b'X')
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive());self.assertIsInstance(result[0],FakeMarker)
                self.assertEqual(sink,[])
            finally:controller.close();supervisor.close();os.close(fd);thread.join(timeout=2)

    def test_apply_receipt_descriptor_send_failure_marks_controller_unavailable(self):
        marker=asb_replay_kernel_marker
        controller,peer=socket.socketpair();receiver,sender=marker.optional_receipt_pair()
        fd=marker.open_sealed_marker(b'fixture')
        try:
            info=os.fstat(fd);frame=f'MARKER:{info.st_dev}:{info.st_ino}:123\n'.encode('ascii')
            with patch.object(marker,'send_receipt_descriptor',side_effect=OSError('unavailable')):
                result=marker.controller_handshake(frame,fd,controller,time.monotonic()+1,
                        attempt=bytes([7])*16,observer_ready=True,receipt_descriptor=sender)
            self.assertEqual(result['kernel_observer'],'unavailable')
            self.assertTrue(peer.recv(128).startswith(b'RECEIPT:'))
        finally:controller.close();peer.close();receiver.close();sender.close();os.close(fd)

    def test_apply_receipt_nack_confirms_marker_without_receipt(self):
        marker=asb_replay_kernel_marker
        controller,peer=socket.socketpair();receiver,sender=marker.optional_receipt_pair()
        fd=marker.open_sealed_marker(b'fixture')
        def respond():
            marker.read_control_frame(peer,time.monotonic()+2)
            passed=marker.receive_receipt_descriptor(peer,time.monotonic()+2);passed.close()
            peer.sendall(b'RECEIPT-NO\n')
        thread=threading.Thread(target=respond);thread.start()
        try:
            info=os.fstat(fd);frame=f'MARKER:{info.st_dev}:{info.st_ino}:123\n'.encode('ascii')
            result=marker.controller_handshake(frame,fd,controller,time.monotonic()+2,
                    attempt=bytes([7])*16,observer_ready=True,receipt_descriptor=sender)
            self.assertEqual(result['kernel_observer'],'attached-unqualified')
        finally:thread.join(timeout=2);controller.close();peer.close();receiver.close();sender.close();os.close(fd)
        self.assertFalse(thread.is_alive())

    def test_apply_receipt_slow_consumer_loss_and_cap_are_unavailable(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();witness=marker.ApplyReceiptSender(sender)
        try:
            for sequence in range(1,2001):
                witness.observe('begin','pi-4',sequence);witness.observe('end','pi-4',sequence,'completed')
            self.assertGreater(witness.dropped,0)
            witness.finish();collector=marker.ApplyReceiptCollector(receiver)
            self.assertTrue(collector.done.wait(1))
            self.assertEqual(collector.finish()['status'],'unavailable')
            self.assertFalse(collector.thread.is_alive())
        finally:witness.abort()
        receiver,sender=marker.optional_receipt_pair();collector=marker.ApplyReceiptCollector(receiver,limit=2)
        try:
            for frame in (b'E 1 begin 1 4 -\n',b'E 2 end 1 4 completed\n',b'E 3 begin 2 4 -\n'):
                try:sender.send(frame)
                except OSError:break
            sender.close();self.assertTrue(collector.done.wait(1));result=collector.finish()
            self.assertEqual(result['status'],'unavailable');self.assertTrue(result['invalid'])
            self.assertLessEqual(result['received'],2);self.assertFalse(collector.thread.is_alive())
        finally:sender.close()

    def test_apply_receipt_read_error_is_unavailable_and_thread_exits(self):
        marker=asb_replay_kernel_marker
        receiver,sender=marker.optional_receipt_pair();receiver.close()
        collector=marker.ApplyReceiptCollector(receiver)
        try:
            self.assertTrue(collector.done.wait(1));result=collector.finish()
            self.assertEqual(result['status'],'unavailable');self.assertTrue(result['invalid'])
            self.assertFalse(collector.thread.is_alive())
        finally:sender.close()

    def test_kernel_marker_encloses_apply_and_is_optional(self):
        calls=[]
        class Marker:
            def observe(self,phase,alias,sequence,outcome=None):
                calls.append((phase,alias,sequence,outcome))
        def apply(sequence):calls.append(('apply',sequence))
        service=SnapshotReplay([('pi-4',2)],apply,kernel_marker=Marker())
        self.assertEqual(service.marker('end','pi-4'),2)
        self.assertEqual(calls,[('begin','pi-4',2,None),('apply',2),('end','pi-4',2,'completed')])
        self.assertEqual(service.kernel_marker_failures,0)
        class Guard:
            def __enter__(self):calls.append(('freeze',));return self
            def check(self):calls.append(('check',))
            def __exit__(self,*_):calls.append(('thaw',))
        calls.clear()
        service=SnapshotReplay([('pi-4',2)],apply,kernel_marker=Marker(),boundary=Guard,
                               after_apply=lambda _guard:calls.append(('after',)))
        self.assertEqual(service.marker('end','pi-4'),2)
        self.assertEqual(calls,[('freeze',),('begin','pi-4',2,None),('apply',2),
                                ('end','pi-4',2,'completed'),('after',),('check',),('thaw',)])
        class Broken:
            def __init__(self):self.closed=False
            def observe(self,*_args):raise OSError('unavailable')
            def close(self):self.closed=True
        broken=Broken()
        service=SnapshotReplay([('pi-4',2)],apply,kernel_marker=broken)
        self.assertEqual(service.marker('end','pi-4'),2)
        self.assertEqual(service.kernel_marker_failures,1)
        self.assertIsNone(service.kernel_marker)
        self.assertTrue(broken.closed)
        class BrokenEnd:
            def observe(self,phase,*_args):
                if phase=='end':raise OSError('unavailable')
        service=SnapshotReplay([('pi-4',2)],apply,kernel_marker=BrokenEnd())
        self.assertEqual(service.marker('end','pi-4'),2)
        self.assertEqual(service.kernel_marker_failures,1)

    def test_kernel_marker_records_failure_without_replacing_apply_error(self):
        calls=[]
        class Marker:
            def observe(self,*args):calls.append(args)
        def apply(_sequence):raise RuntimeError('apply failed')
        service=SnapshotReplay([('opencode-3',2)],apply,kernel_marker=Marker())
        with self.assertRaisesRegex(RuntimeError,'apply failed'):service.marker('end','opencode-3')
        self.assertEqual(calls,[('begin','opencode-3',2,None),('end','opencode-3',2,'failed')])

    def test_kernel_marker_uses_pinned_descriptor_and_separate_ordinal(self):
        source=ROOT/'assets/benchmarks/asb_replay_kernel_marker.c'
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            library=Path(directory)/'marker.so'
            subprocess.run(['cc','-shared','-fPIC','-O2',str(source),'-o',str(library)],check=True)
            fd=os.open(library,os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            attempt=bytes.fromhex('0123456789abcdef123456789abcdef0')
            try:marker=asb_replay_kernel_marker.ReplayKernelMarker(fd,attempt)
            finally:os.close(fd)
            os.unlink(library)
            marker.observe('begin','pi-4',2)
            calls=[];marker._marker=lambda *args:calls.append(args)
            marker.observe('begin','pi-4',2)
            marker.observe('end','opencode-3',5,'completed')
            marker.observe('end','pi-0',6,'failed')
            self.assertEqual(calls,[(0x0123456789abcdef,0x123456789abcdef0,4,2,1),
                                    (0x0123456789abcdef,0x123456789abcdef0,3,5,2),
                                    (0x0123456789abcdef,0x123456789abcdef0,0,6,3)])
            launches=[];marker._launch_marker=lambda *args:launches.append(args)
            nonces=[];marker._parent_nonce=lambda *args:nonces.append(args)
            marker.observe_launch('opencode-3',5,42,123,456)
            self.assertEqual(launches,[(0x0123456789abcdef,0x123456789abcdef0,3,5,42,123)])
            self.assertEqual(nonces,[(0x0123456789abcdef,0x123456789abcdef0,3,5,456)])
            for args in [('pi-1',0,42,123,1),('pi-1',2,0,123,1),('pi-1',2,42,0,1),('bad',2,42,123,1),('pi-1',2,42,123,0)]:
                with self.assertRaises(ValueError):marker.observe_launch(*args)
            for args in [('begin','pi-01',2,None),('begin','other-1',2,None),
                         ('begin','pi-1',0,None),('end','pi-1',2,None),
                         ('begin','pi-9007199254740992',2,None)]:
                with self.assertRaises(ValueError):marker.observe(*args)
            marker.close();marker.close()
            with self.assertRaises(ValueError):marker.observe('begin','pi-1',2)
            with self.assertRaises(ValueError):asb_replay_kernel_marker.ReplayKernelMarker(0,attempt)
            with self.assertRaises(ValueError):asb_replay_kernel_marker.ReplayKernelMarker(3,bytes(16))
            with self.assertRaises(ValueError):asb_replay_kernel_marker.ReplayKernelMarker(3,b'invalid')
            directory_fd=os.open(directory,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                with self.assertRaises(ValueError):asb_replay_kernel_marker.ReplayKernelMarker(directory_fd,attempt)
            finally:os.close(directory_fd)

    def test_controller_builds_marker_with_bounded_regular_output(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            data=asb_snapshot_control._build_marker_library(directory)
            self.assertTrue(data.startswith(b'\x7fELF'))
            self.assertLessEqual(len(data),1024*1024)
            invalid=Path(directory)/'invalid';invalid.mkdir()
            with self.assertRaises(ValueError):asb_snapshot_control._read_marker_library(invalid)
            empty=Path(directory)/'empty';empty.touch()
            with self.assertRaises(ValueError):asb_snapshot_control._read_marker_library(empty)
            oversized=Path(directory)/'oversized'
            with oversized.open('wb') as stream:stream.truncate(1024*1024+1)
            with self.assertRaises(ValueError):asb_snapshot_control._read_marker_library(oversized)
            link=Path(directory)/'link';link.symlink_to(empty)
            with self.assertRaises(OSError):asb_snapshot_control._read_marker_library(link)
            with patch.object(asb_snapshot_control.shutil,'which',return_value=None):
                with self.assertRaisesRegex(ValueError,'compiler is unavailable'):
                    asb_snapshot_control._build_marker_library(directory)

    def test_optional_marker_compilation_reserves_preparation_time(self):
        now=time.monotonic()
        self.assertLessEqual(asb_snapshot_control._marker_budget(now+3),.5)
        with self.assertRaises(TimeoutError):asb_snapshot_control._marker_budget(now+.5)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory, \
             patch.object(asb_snapshot_control.shutil,'which',return_value='/usr/bin/cc'), \
             patch.object(asb_snapshot_control.subprocess,'run',side_effect=subprocess.TimeoutExpired('cc',.1)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                asb_snapshot_control._build_marker_library(directory,timeout=.1)
            self.assertEqual(run.call_args.kwargs['timeout'],.1)

    def test_partial_optional_frame_keeps_preparation_budget(self):
        left,right=socket.socketpair()
        try:
            deadline=time.monotonic()+1.4
            optional=asb_replay_kernel_marker.optional_deadline(deadline)
            right.sendall(b'MARKER:')
            with left.makefile('rb',buffering=0) as stream:
                with self.assertRaises(TimeoutError):
                    asb_replay_kernel_marker.read_control_frame(stream,optional)
            self.assertGreater(deadline-time.monotonic(),1)
        finally:left.close();right.close()

    def test_controller_timeout_rejects_late_real_connection(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=Path(directory)/'snapshot-replay-marker.so'
            path.write_bytes(asb_snapshot_control._build_marker_library(directory))
            listener=peer_listener(directory)
            read_fd,write_fd=os.pipe()
            with os.fdopen(read_fd,'rb',buffering=0) as stdout:
                started=threading.Event();finished=threading.Event();failures=[]
                def supervisor():
                    started.wait();time.sleep(.12)
                    client=socket.socket(socket.AF_UNIX)
                    descriptor=os.open(directory,os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        try:
                            client.connect(f'/proc/self/fd/{descriptor}/peer.sock')
                            asb_replay_kernel_marker.supervisor_handshake(client,time.monotonic()+.2)
                        except OSError:pass
                    except Exception as error:failures.append(error)
                    finally:
                        os.close(descriptor);client.close();finished.set()
                        os.write(write_fd,b'READY:{}\n')
                worker=threading.Thread(target=supervisor);worker.start();started.set()
                try:
                    self.assertIsNone(asb_replay_kernel_marker.accept_supervisor(listener,stdout,time.monotonic()+.05))
                    listener.close()
                    self.assertTrue(select.select([stdout],[],[],1)[0])
                    self.assertEqual(stdout.readline(),b'READY:{}\n')
                    self.assertTrue(finished.wait(1));self.assertEqual(failures,[])
                finally:listener.close();worker.join(timeout=1);os.close(write_fd)

    def test_controller_pins_sealed_supervisor_and_keeps_marker_disabled(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            listener=peer_listener(directory)
            fd=asb_replay_kernel_marker.open_sealed_marker(b'fixture')
            script=('import os,socket,sys,time;from asb_replay_kernel_marker import supervisor_handshake;'
                    's=socket.socket(socket.AF_UNIX);d=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY);'
                    's.connect("/proc/self/fd/"+str(d)+"/peer.sock");os.close(d);'
                    'm=supervisor_handshake(s,time.monotonic()+5);s.close();'
                    'print("ENABLED" if m else "DISABLED",flush=True)')
            process=subprocess.Popen([sys.executable,'-B','-c',script,directory],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={**os.environ,'PYTHONPATH':str(ROOT/'assets/benchmarks')})
            peer=None
            try:
                peer=asb_replay_kernel_marker.accept_supervisor(listener,process.stdout,time.monotonic()+5)
                self.assertIsNotNone(peer)
                authenticated,pid=asb_replay_kernel_marker.authenticate_supervisor_peer(peer,os.getpid())
                try:
                    self.assertEqual(pid,process.pid)
                    deadline=time.monotonic()+5
                    asb_replay_kernel_marker.send_marker_descriptor(peer,fd,deadline)
                    returned=asb_replay_kernel_marker.receive_marker_descriptor(peer,deadline,expected_fd=fd)
                    os.close(returned)
                    frame=asb_replay_kernel_marker.read_control_frame(peer,deadline)
                    with self.assertRaises(ValueError):
                        asb_replay_kernel_marker.pin_supervisor(b'MARKER:1:2:3\n',fd,os.getpid(),peer)
                    pinned,actual,ticks=asb_replay_kernel_marker.pin_supervisor(frame,fd,os.getpid(),peer)
                    try:
                        self.assertEqual(actual,process.pid);self.assertGreater(ticks,0)
                        receipt=asb_replay_kernel_marker.controller_handshake(frame,fd,peer,deadline)
                        self.assertEqual(receipt['status'],'claimed-inode-matches')
                        self.assertEqual(receipt['kernel_observer'],'unavailable')
                        self.assertFalse(receipt['causal_attribution'])
                        output,error=process.communicate(timeout=5)
                        self.assertEqual(process.returncode,0,error.decode(errors='replace'))
                        self.assertEqual(output,b'DISABLED\n')
                        poller=select.poll();poller.register(pinned,select.POLLIN)
                        self.assertTrue(poller.poll(1000))
                    finally:os.close(pinned)
                finally:os.close(authenticated)
            finally:
                if peer is not None:peer.close()
                listener.close();os.close(fd)
                if process.poll() is None:process.kill();process.wait(timeout=5)
                process.stdout.close();process.stderr.close()

    def test_optional_peer_wait_does_not_consume_ordinary_readiness(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            listener=peer_listener(directory)
            read_fd,write_fd=os.pipe()
            try:
                with os.fdopen(read_fd,'rb',buffering=0) as stdout:
                    os.write(write_fd,b'READY:{}\n')
                    self.assertIsNone(asb_replay_kernel_marker.accept_supervisor(listener,stdout,time.monotonic()+1))
                    self.assertEqual(stdout.readline(),b'READY:{}\n')
            finally:os.close(write_fd);listener.close()

    def test_silent_optional_peer_preserves_later_supervisor_readiness(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            listener=peer_listener(directory)
            read_fd,write_fd=os.pipe()
            timer=threading.Timer(.25,lambda:os.write(write_fd,b'READY:{}\n'))
            timer.start()
            try:
                with os.fdopen(read_fd,'rb',buffering=0) as stdout:
                    deadline=time.monotonic()+1.4
                    self.assertIsNone(asb_replay_kernel_marker.accept_supervisor(
                        listener,stdout,asb_replay_kernel_marker.optional_deadline(deadline)))
                    ready,_,_=select.select([stdout],[],[],max(0,deadline-time.monotonic()))
                    self.assertTrue(ready)
                    self.assertEqual(stdout.readline(),b'READY:{}\n')
            finally:timer.join();os.close(write_fd);listener.close()


    def test_namespace_cleanup_attempts_every_step_after_failures(self):
        calls=[]
        def action(name,fail=False):
            def run():
                calls.append(name)
                if fail:raise OSError(name)
            return run
        with self.assertRaisesRegex(RuntimeError,'2 step'):
            asb_snapshot_control._cleanup_actions([action('data',True),action('proc',True),action('scratch')])
        self.assertEqual(calls,['data','proc','scratch'])

    def test_namespace_cleanup_attempts_every_step_after_failures(self):
        calls=[]
        def action(name,fail=False):
            def run():
                calls.append(name)
                if fail:raise OSError(name)
            return run
        with self.assertRaisesRegex(RuntimeError,'2 step'):
            asb_snapshot_control._cleanup_actions([action('data',True),action('proc',True),action('scratch')])
        self.assertEqual(calls,['data','proc','scratch'])

    def test_isolated_scope_receipt_stays_pending_until_settlement(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.scope_path=Path(directory)/'snapshot-scope.json'
            isolated._write_scope(False)
            receipt=json.loads(isolated.scope_path.read_text())
            self.assertEqual(isolated.scope_path.stat().st_mode & 0o777,0o600)
            self.assertEqual(receipt['status'],'pending')
            self.assertEqual(receipt['checked'],[])
            isolated._write_scope(True)
            self.assertEqual(isolated.scope_path.stat().st_mode & 0o777,0o600)
            receipt=json.loads(isolated.scope_path.read_text())
            self.assertEqual(receipt['status'],'snapshot-settled-cleanup-pending')
            self.assertIn('task-cgroup-freeze-and-thaw',receipt['checked'])
            self.assertIn('no-in-flight-asynchronous-writes',receipt['assumed'])
            isolated._write_scope(True,cleanup=True)
            self.assertEqual(json.loads(isolated.scope_path.read_text())['status'],'settled')

    def test_isolated_scope_does_not_claim_cleanup_when_abort_fails(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.scope_path=Path(directory)/'snapshot-scope.json';isolated._write_scope(False)
            isolated.process=SimpleNamespace(stdin=io.BytesIO(),stdout=io.BytesIO(b'SAVED\n'),
                                             communicate=lambda *a,**k:(b'',None),returncode=0)
            isolated.roots=();isolated.replay=True;isolated.baseline_path=None
            isolated.task=SimpleNamespace(workspace=SimpleNamespace(snapshot_storage=Path(directory)),artifacts=Path(directory))
            class Selector:
                def __enter__(self):return self
                def __exit__(self,*_):pass
                def register(self,*_):pass
                def select(self,*_):return [True]
            with patch.object(isolated,'_unmount'), \
                 patch.object(isolated,'abort',side_effect=RuntimeError('cleanup failed')), \
                 patch.object(asb_snapshot_control.selectors,'DefaultSelector',Selector):
                with self.assertRaisesRegex(RuntimeError,'cleanup failed'):isolated.close()
            self.assertEqual(json.loads(isolated.scope_path.read_text())['status'],
                             'snapshot-settled-cleanup-pending')

    def test_retained_snapshot_preserves_mount_until_task_stops(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.scope_path=Path(directory)/'snapshot-scope.json';isolated._write_scope(False)
            isolated.process=SimpleNamespace(stdin=io.BytesIO(),stdout=io.BytesIO(b'SAVED\n'),
                                             communicate=lambda *a,**k:(b'',None),returncode=0)
            isolated.roots=();isolated.replay=True;isolated.baseline_path=None
            isolated.defer_cleanup=True;isolated.awaiting_task_cleanup=False
            container=SimpleNamespace(attrs={'State':{'Running':True}},reload=lambda:None)
            registered=[]
            isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=container),
                                          defer_snapshot_cleanup=registered.append)
            class Selector:
                def __enter__(self):return self
                def __exit__(self,*_):pass
                def register(self,*_):pass
                def select(self,*_):return [True]
            with patch.object(isolated,'_unmount') as unmount, \
                 patch.object(isolated,'abort') as abort, \
                 patch.object(asb_snapshot_control.selectors,'DefaultSelector',Selector):
                isolated.close()
                unmount.assert_not_called();abort.assert_not_called()
                self.assertEqual(registered,[isolated])
                self.assertEqual(json.loads(isolated.scope_path.read_text())['status'],
                                 'snapshot-settled-cleanup-pending')
                with self.assertRaisesRegex(ExecutionError,'still running'):
                    isolated.finish_retained()
                container.attrs['State']['Running']=False
                isolated.finish_retained()
                unmount.assert_called_once();abort.assert_called_once()
                self.assertEqual(json.loads(isolated.scope_path.read_text())['status'],'settled')

    def test_retained_snapshot_cleanup_failure_keeps_receipt_pending(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
            isolated.scope_path=Path(directory)/'snapshot-scope.json';isolated._write_scope(True)
            isolated.awaiting_task_cleanup=True
            isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=
                SimpleNamespace(attrs={'State':{'Running':False}},reload=lambda:None)))
            with patch.object(isolated,'_unmount',side_effect=RuntimeError('cleanup failed')):
                with self.assertRaisesRegex(RuntimeError,'cleanup failed'):isolated.finish_retained()
            self.assertEqual(json.loads(isolated.scope_path.read_text())['status'],
                             'snapshot-settled-cleanup-pending')

    def test_controller_freeze_protocol_reports_completion(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket');calls=[]
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):calls.append('freeze');return self
                def check(self):calls.append('check')
                def __exit__(self,*_):calls.append('thaw')
            with patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard), \
                 patch.object(asb_snapshot_control,'_validate_owned_writers'):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:calls.append('identity'))
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with asb_snapshot_handoff.BoundaryGuard(path) as boundary:boundary.check()
                finally:server.shutdown();server.server_close();worker.join()
            self.assertEqual(calls,['identity','freeze','identity','check','identity','thaw'])

    def test_controller_freeze_protocol_rejects_failed_thaw(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket')
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):return self
                def check(self):raise RuntimeError('expired')
                def __exit__(self,*_):pass
            with patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard), \
                 patch.object(asb_snapshot_control,'_validate_owned_writers'):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:None)
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with self.assertRaisesRegex(RuntimeError,'expired or thaw failed'):
                        with asb_snapshot_handoff.BoundaryGuard(path):pass
                finally:server.shutdown();server.server_close();worker.join()

    def test_freeze_failure_diagnostic_is_bounded_and_excludes_exception_text(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket')
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):return self
                def check(self):raise RuntimeError('private path and task data')
                def __exit__(self,*_):pass
            with tempfile.TemporaryFile() as diagnostic, \
                 patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:None,diagnostic=diagnostic)
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with self.assertRaises(RuntimeError):
                        with asb_snapshot_handoff.BoundaryGuard(path):pass
                    for _ in range(12):server.record_failure('thaw',OSError('private'))
                finally:server.shutdown();server.server_close();worker.join()
                diagnostic.seek(0);lines=diagnostic.read().decode('ascii').splitlines()
            self.assertEqual(len(lines),8)
            self.assertEqual(lines[0],
                'snapshot freeze failure: phase=release-watchdog-check category=runtime-error')
            self.assertTrue(all('private' not in line for line in lines))
            self.assertIn('phase=thaw category=os-error',lines[1])

    def test_freeze_failure_diagnostic_write_error_preserves_failure(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket')
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):return self
                def check(self):raise RuntimeError('watchdog failed')
                def __exit__(self,*_):pass
            with tempfile.TemporaryFile() as diagnostic, \
                 patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:None,diagnostic=diagnostic)
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with patch.object(asb_snapshot_control.os,'write',side_effect=OSError('write failed')):
                        with self.assertRaisesRegex(RuntimeError,'expired or thaw failed'):
                            with asb_snapshot_handoff.BoundaryGuard(path):pass
                finally:server.shutdown();server.server_close();worker.join()

    def test_controller_entry_transfer_occurs_inside_verified_freeze(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket');calls=[]
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):calls.append('freeze');return self
                def check(self):calls.append('check')
                def __exit__(self,*_):calls.append('thaw')
            with patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:calls.append('identity'),
                    entry_transfer=lambda restore:calls.append('restore' if restore else 'capture'))
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with asb_snapshot_handoff.BoundaryGuard(path) as boundary:
                        boundary.transfer_entry()
                        boundary.transfer_entry(restore=True)
                finally:server.shutdown();server.server_close();worker.join()
            self.assertLess(calls.index('freeze'),calls.index('capture'))
            self.assertLess(calls.index('capture'),calls.index('restore'))
            self.assertLess(calls.index('restore'),calls.index('thaw'))
            self.assertGreaterEqual(calls.count('identity'),6)
            self.assertGreaterEqual(calls.count('check'),5)

    def test_controller_entry_transfer_failure_rejects_boundary(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=str(Path(directory)/'socket');calls=[]
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):return self
                def check(self):pass
                def __exit__(self,*_):calls.append('thaw')
            def fail(_restore):raise RuntimeError('transfer failed')
            with patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:None,entry_transfer=fail)
                worker=threading.Thread(target=server.serve_forever);worker.start()
                try:
                    with self.assertRaisesRegex(RuntimeError,'transfer was not confirmed'):
                        with asb_snapshot_handoff.BoundaryGuard(path) as boundary:
                            boundary.transfer_entry()
                finally:server.shutdown();server.server_close();worker.join()
            self.assertEqual(calls,['thaw'])

    def test_record_boundary_guard_precedes_journal_and_ack(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir();calls=[]
            class Guard:
                def __enter__(self):calls.append('freeze');return self
                def check(self):calls.append('check')
                def __exit__(self,*_):calls.append('thaw')
            def capture(path):calls.append('capture');path.mkdir()
            service=SnapshotService(workspace,root/'store',['btrfs'],snapshot=capture,boundary=Guard)
            self.assertEqual(calls,['freeze','capture','check','thaw'])
            service.marker('begin','x');service.marker('end','x');service.finish()
            self.assertEqual(calls.count('freeze'),3)

    def test_typed_entry_hooks_run_inside_record_and_replay_boundaries(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir();calls=[]
            class Guard:
                def __enter__(self):calls.append('freeze');return self
                def check(self):calls.append('check')
                def __exit__(self,*_):calls.append('thaw')
            def capture(path):calls.append('snapshot');path.mkdir()
            service=SnapshotService(workspace,root/'store',['btrfs'],snapshot=capture,boundary=Guard,
                                    before_snapshot=lambda guard:calls.append('entry-capture'))
            service.marker('begin','x');service.marker('end','x');service.finish()
            self.assertEqual(calls,['freeze','entry-capture','snapshot','check','thaw']*3)
            calls.clear()
            replay=SnapshotReplay([('x',2)],lambda _:calls.append('apply'),boundary=Guard,
                                  finalize=lambda:calls.append('final'),
                                  after_apply=lambda guard:calls.append('entry-restore'))
            replay.marker('end','x');replay.finish()
            self.assertEqual(calls,['freeze','apply','entry-restore','check','thaw',
                                    'freeze','final','entry-restore','check','thaw'])

    def test_typed_entry_failure_does_not_publish_snapshot_boundary(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir();calls=[]
            def fail(_guard):raise RuntimeError('entry failed')
            with self.assertRaisesRegex(RuntimeError,'entry failed'):
                SnapshotService(workspace,root/'store',['btrfs'],snapshot=lambda path:calls.append(path),
                                before_snapshot=fail)
            self.assertEqual(calls,[])
            self.assertEqual((root/'store'/'boundaries.jsonl').read_text(),'')

    def test_record_boundary_guard_failure_cannot_create_complete_journal(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir();guards=[]
            class Guard:
                def __enter__(self):guards.append(self);return self
                def check(self):
                    if len(guards)>1:raise RuntimeError('freeze expired')
                def __exit__(self,*_):pass
            service=SnapshotService(workspace,root/'store',['btrfs'],snapshot=lambda path:path.mkdir(),boundary=Guard)
            service.marker('begin','x')
            with self.assertRaisesRegex(RuntimeError,'expired'):service.marker('end','x')
            with self.assertRaisesRegex(RuntimeError,'unfinished'):service.finish()
            with self.assertRaisesRegex(ValueError,'incomplete'):asb_snapshot_service.load_replay_boundaries(root/'store')

    def test_replay_progress_is_bounded_private_and_reports_failure(self):
        log=io.StringIO();events=[]
        class Guard:
            def __enter__(self):events.append('freeze');return self
            def check(self):events.append('check')
            def __exit__(self,kind,*_):events.append('thaw')
        def fail(_sequence):raise RuntimeError('private path or content')
        replay=SnapshotReplay([('private-alias',2)],fail,boundary=Guard)
        with patch.object(asb_snapshot_service.sys,'stderr',log):
            with self.assertRaisesRegex(RuntimeError,'private path'):
                replay.marker('end','private-alias')
        records=[json.loads(line) for line in log.getvalue().splitlines()]
        self.assertEqual([item['phase'] for item in records],['freeze-start','apply-start','failed'])
        self.assertTrue(all(item['boundary'] == 1 for item in records))
        self.assertNotIn('private',log.getvalue())
        self.assertEqual(events,['freeze','thaw'])
        self.assertEqual(replay.position,0)
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):replay.finish()
        log=io.StringIO()
        with patch.object(asb_snapshot_service.sys,'stderr',log):
            asb_snapshot_service._replay_progress(asb_snapshot_service.MAX_PROGRESS_BOUNDARIES,'failed',0)
        self.assertEqual(log.getvalue(),'')

    def test_replay_progress_does_not_change_success_when_logging_fails(self):
        class BrokenLog:
            def write(self,_text):raise OSError('fixture log full')
        replay=SnapshotReplay([('x',2)],lambda _sequence:None)
        with patch.object(asb_snapshot_service.sys,'stderr',BrokenLog()):
            self.assertEqual(replay.marker('end','x'),2)
            replay.finish()

    def test_freeze_controller_cancellation_exits_guard_and_never_acks_thaw(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path=Path(directory)/'freeze.sock';calls=[]
            class Guard:
                def __init__(self,*_):pass
                def __enter__(self):calls.append('freeze');return self
                def check(self):calls.append('check')
                def __exit__(self,kind,*_):calls.append(('thaw',kind))
            with patch.object(asb_snapshot_control,'PrivilegedFrozenTask',Guard):
                server=asb_snapshot_control.FreezeServer(path,directory,lambda:None)
                worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
                try:
                    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                        client.settimeout(2);client.connect(str(path));client.sendall(b'FREEZE\n')
                        self.assertEqual(client.recv(32),b'FROZEN\n')
                    deadline=time.monotonic()+2
                    while len(calls)<2 and time.monotonic()<deadline:time.sleep(.01)
                    self.assertEqual(calls,['freeze',('thaw',RuntimeError)])
                finally:
                    server.shutdown();server.server_close();worker.join(timeout=2)

    def test_watchdog_thaws_when_controller_disconnects(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'cgroup.freeze').write_text('0',encoding='ascii')
            ready_read,ready_write=os.pipe();control_read,control_write=os.pipe()
            failures=[];frozen=threading.Event()
            def wait(_directory,value,_deadline):
                if value == 1:frozen.set()
            def watchdog():
                try:asb_snapshot_control._freeze_watchdog(root,os.getpid(),2,ready_write,control_read)
                except BaseException as error:failures.append(error)
            with patch.object(asb_snapshot_control,'_wait_frozen',side_effect=wait), \
                 patch.object(asb_snapshot_control,'_cgroup_state',return_value={'frozen':0}):
                worker=threading.Thread(target=watchdog);worker.start()
                self.assertEqual(os.read(ready_read,1),b'A');os.write(control_write,b'G')
                self.assertTrue(frozen.wait(2));self.assertEqual(os.read(ready_read,1),b'F')
                os.close(control_write);worker.join(timeout=3);os.close(ready_read)
            self.assertFalse(worker.is_alive())
            self.assertEqual((root/'cgroup.freeze').read_text(encoding='ascii'),'0')
            self.assertEqual(len(failures),1)
            self.assertRegex(str(failures[0]),'controller disappeared')

    def test_replay_waits_for_order_before_entering_freezer(self):
        calls=[]
        class Guard:
            def __enter__(self):calls.append('freeze');return self
            def check(self):calls.append('check')
            def __exit__(self,*_):calls.append('thaw')
        service=SnapshotReplay([('first',2),('second',3)],lambda sequence:calls.append(sequence),boundary=Guard)
        with ThreadPoolExecutor(max_workers=1) as pool:
            later=pool.submit(service.marker,'end','second')
            deadline=time.monotonic()+2
            while not service.waiting and time.monotonic()<deadline:time.sleep(.01)
            self.assertEqual(calls,[])
            service.marker('end','first')
            self.assertEqual(later.result(timeout=2),3)
        service.finish()
        self.assertEqual(calls,['freeze',2,'check','thaw','freeze',3,'check','thaw'])

    def test_freezer_state_rejects_missing_or_ambiguous_values(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            state=Path(directory)/'cgroup.events'
            state.write_text('populated 1\nfrozen 0\n',encoding='ascii')
            self.assertEqual(asb_snapshot_control._cgroup_state(directory)['frozen'],0)
            for content in ('populated 1\n','frozen 1\nfrozen 0\n','frozen unknown\n'):
                state.write_text(content,encoding='ascii')
                with self.assertRaises(ValueError):
                    asb_snapshot_control._cgroup_state(directory)

    def test_freezer_wait_is_bounded(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            (Path(directory)/'cgroup.events').write_text('frozen 0\n',encoding='ascii')
            with self.assertRaises(TimeoutError):
                asb_snapshot_control._wait_frozen(directory,1,time.monotonic())

    def test_freezer_timeout_must_be_bounded(self):
        for timeout in (-1,0,601,float('nan')):
            with self.assertRaises(ValueError):
                asb_snapshot_control.FrozenTask('/unused',timeout)
        with self.assertRaisesRegex(ValueError,'host root'):
            asb_snapshot_control.FrozenTask('/sys/fs/cgroup').__enter__()

    def test_writer_scan_rejects_external_holder_and_inside_supervisor(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);group=root/'group';group.mkdir()
            proc=root/'proc';proc.mkdir();workspace=root/'workspace';workspace.mkdir()
            (group/'cgroup.procs').write_text('12\n',encoding='ascii')
            holder=proc/'13'/'fd';holder.mkdir(parents=True)
            (holder.parent/'maps').write_text('',encoding='ascii')
            (holder/'4').symlink_to(workspace)
            with self.assertRaisesRegex(ValueError,'external file holder'):
                asb_snapshot_control._validate_owned_writers(group,[workspace],14,proc=proc)
            with self.assertRaisesRegex(ValueError,'outside'):
                asb_snapshot_control._validate_owned_writers(group,[workspace],12,proc=proc)
            (holder/'4').unlink()
            asb_snapshot_control._validate_owned_writers(group,[workspace],14,proc=proc)

    def test_isolated_transport_selection_is_explicit(self):
        from asb_snapshot_backend import DockerSnapshotTransport, SnapshotRequest
        transport = DockerSnapshotTransport(['docker'])
        request = SnapshotRequest(task=object(), tools={}, owner=(0,0), transport=transport,
                                  deadline=1, isolated_custody=True, independent_custody=True)
        with patch('asb_snapshot_control.IsolatedSnapshot') as isolated:
            self.assertIs(transport.start_btrfs(request), isolated.return_value)
        isolated.assert_called_once()

    def test_isolated_transport_requires_explicit_opt_in_and_controller(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaisesRegex(ExecutionError,'explicit experimental opt-in'):
                asb_snapshot_control.IsolatedSnapshot(None,{},None,[],0)
        with self.assertRaisesRegex(RuntimeError,'freeze coordination'):
            asb_snapshot_handoff.isolated(SimpleNamespace(freeze_socket=None))

    def test_isolated_handoff_starts_with_clean_python_environment(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);container=Mock();sidecar=Mock()
            container.id='task-id';container.attrs={'Image':'sha256:'+'a'*64}
            sidecar.id='side-id';sidecar.exec_run.return_value=SimpleNamespace(exit_code=0)
            client=Mock();client.containers.create.return_value=sidecar
            task=SimpleNamespace(artifacts=root,attempt='attempt',client=client,journal=Mock(),
                workspace=SimpleNamespace(container=container,snapshot_storage=root))
            tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                   'python3':'/opt/asb-private/tools/python3/python3'}
            process=SimpleNamespace(stdout=io.BytesIO(b'invalid\n'))
            server=SimpleNamespace(serve_forever=lambda:None)
            with patch.dict(os.environ,{'ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED':'1'}), \
                 patch.object(asb_snapshot_control,'container_generation',return_value=(42,'start')), \
                 patch.object(asb_snapshot_control,'_process_start_ticks',return_value=1), \
                 patch.object(asb_snapshot_control,'_namespace_pid',return_value=(43,'start')), \
                 patch.object(asb_snapshot_control,'_owned_task_cgroup',side_effect=['task','side']), \
                 patch.object(asb_snapshot_control,'FreezeServer',return_value=server), \
                 patch.object(asb_snapshot_control.IsolatedSnapshot,'_copy_runtime'), \
                 patch.object(asb_snapshot_control.IsolatedSnapshot,'abort'), \
                 patch.object(asb_snapshot_control.selectors,'DefaultSelector') as selector, \
                 patch.object(asb_snapshot_control.subprocess,'Popen',return_value=process) as popen:
                selector.return_value.__enter__.return_value.select.return_value=[True]
                with self.assertRaisesRegex(ExecutionError,'custody preparation failed'):
                    asb_snapshot_control.IsolatedSnapshot(task,tools,None,['docker'],time.monotonic()+5,replay=True)
            args=popen.call_args.args[0];index=args.index('env')
            self.assertEqual(args[index:index+9],['env','-i','PATH=/usr/sbin:/usr/bin:/sbin:/bin',tools['python3'],'-B','-S',
                '/opt/asb-private/asb_snapshot_handoff.py','--role','isolated'])
            popen.call_args.kwargs['stderr'].close()

    def test_isolated_replay_builds_optional_marker_in_controller_only(self):
        from unittest.mock import Mock
        for enabled,build_error,replay in [(False,False,True),(True,False,True),
                                           (True,True,True),(True,False,False)]:
            with self.subTest(enabled=enabled,build_error=build_error,replay=replay), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                root=Path(directory);container=Mock();sidecar=Mock()
                container.id='task-id';container.attrs={'Image':'sha256:'+'a'*64}
                sidecar.id='side-id';sidecar.exec_run.return_value=SimpleNamespace(exit_code=0)
                client=Mock();client.containers.create.return_value=sidecar
                task=SimpleNamespace(artifacts=root,attempt='attempt',client=client,journal=Mock(),
                    workspace=SimpleNamespace(container=container,snapshot_storage=root))
                tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                       'python3':'/opt/asb-private/tools/python3/python3'}
                process=SimpleNamespace(stdout=io.BytesIO(b'invalid\n'),
                                        stdin=io.BytesIO())
                server=SimpleNamespace(serve_forever=lambda:None)
                env={'ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED':'1',
                     'ASB_EXPERIMENTAL_REPLAY_MARKER':'1' if enabled else '0'}
                with patch.dict(os.environ,env,clear=True), \
                     patch.object(asb_snapshot_control,'container_generation',return_value=(42,'start')), \
                     patch.object(asb_snapshot_control,'_process_start_ticks',return_value=1), \
                     patch.object(asb_snapshot_control,'_namespace_pid',return_value=(43,'start')), \
                     patch.object(asb_snapshot_control,'_owned_task_cgroup',side_effect=['task','side']), \
                     patch.object(asb_snapshot_control,'FreezeServer',return_value=server), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_copy_runtime'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_helper'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_check_generation'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'abort'), \
                     patch.object(asb_snapshot_control,'_build_marker_library',side_effect=OSError('unavailable') if build_error else None,
                                  return_value=b'marker') as build, \
                     patch.object(asb_snapshot_control.socket,'socket',side_effect=OSError('unavailable')), \
                     patch.object(asb_replay_kernel_marker,'read_control_frame',side_effect=lambda stream,_deadline:stream.readline()), \
                     patch.object(asb_snapshot_control,'upload') as upload, \
                     patch.object(asb_snapshot_control.selectors,'DefaultSelector') as selector, \
                     patch.object(asb_snapshot_control.subprocess,'Popen',return_value=process) as popen:
                    selector.return_value.__enter__.return_value.select.return_value=[True]
                    with self.assertRaisesRegex(ExecutionError,'custody preparation failed'):
                        asb_snapshot_control.IsolatedSnapshot(task,tools,None,['docker'],time.monotonic()+5,replay=replay)
                self.assertEqual(build.call_count,int(enabled and replay))
                upload.assert_not_called()
                marker_path=root/'snapshot-replay-marker.so'
                self.assertFalse(marker_path.exists())
                if enabled and replay:
                    entries=[json.loads(line) for line in (root/'snapshot-supervisor.log').read_text().splitlines()]
                    self.assertFalse(any(entry.get('event','').startswith('replay-marker-') for entry in entries))
                popen.call_args.kwargs['stderr'].close()

    def test_isolated_replay_marker_diagnostic_does_not_poison_log_or_teardown(self):
        from unittest.mock import Mock
        for failure in ('write','flush'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                root=Path(directory);container=Mock();sidecar=Mock()
                container.id='task-id';container.attrs={'Image':'sha256:'+'a'*64}
                container.exec_run.return_value=SimpleNamespace(exit_code=0,output=b'directory\n')
                sidecar.id='side-id';sidecar.exec_run.return_value=SimpleNamespace(exit_code=0)
                client=Mock();client.containers.create.return_value=sidecar
                task=SimpleNamespace(artifacts=root,attempt='attempt',client=client,journal=Mock(),
                    workspace=SimpleNamespace(container=container,snapshot_storage=root))
                tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                       'python3':'/opt/asb-private/tools/python3/python3'}
                process=SimpleNamespace(stdout=io.BytesIO(b'READY:{"roots":["/testbed"],"typed_entry":false}\n'),
                                        stdin=io.BytesIO(),poll=lambda:0)
                server=Mock();server.serve_forever.return_value=None
                class BrokenLog(io.BytesIO):
                    def fileno(self):return 2
                    def write(self,data):
                        if failure == 'write':self.poisoned=True;raise OSError('injected diagnostic failure')
                        return super().write(data)
                    def flush(self):
                        if failure == 'flush':self.poisoned=True;raise OSError('injected diagnostic failure')
                        return super().flush()
                    def close(self):
                        if getattr(self,'poisoned',False):raise OSError('injected pending diagnostic failure')
                        return super().close()
                log=BrokenLog()
                original_fdopen=os.fdopen
                def open_log(fd,mode,*args,**kwargs):
                    if mode == 'wb':
                        os.close(fd)
                        return log
                    return original_fdopen(fd,mode,*args,**kwargs)
                import asb_resources
                with patch.dict(os.environ,{'ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED':'1','ASB_EXPERIMENTAL_REPLAY_MARKER':'1'}), \
                     patch.object(asb_snapshot_control.os,'fdopen',side_effect=open_log), \
                     patch.object(asb_resources,'owned_resource',return_value=sidecar), \
                     patch.object(asb_snapshot_control,'container_generation',return_value=(42,'start')), \
                     patch.object(asb_snapshot_control,'_process_start_ticks',return_value=1), \
                     patch.object(asb_snapshot_control,'_namespace_pid',return_value=(43,'start')), \
                     patch.object(asb_snapshot_control,'_owned_task_cgroup',side_effect=['task','side']), \
                     patch.object(asb_snapshot_control,'FreezeServer',return_value=server), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_copy_runtime'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_helper'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'_check_generation'), \
                     patch.object(asb_snapshot_control.IsolatedSnapshot,'check'), \
                     patch.object(asb_snapshot_control,'_build_marker_library',side_effect=OSError('unavailable')), \
                     patch.object(asb_snapshot_control.selectors,'DefaultSelector') as selector, \
                     patch.object(asb_snapshot_control.subprocess,'Popen',return_value=process):
                    selector.return_value.__enter__.return_value.select.return_value=[True]
                    snapshot=asb_snapshot_control.IsolatedSnapshot(task,tools,None,['docker'],time.monotonic()+5,replay=True)
                    self.assertEqual(snapshot.marker_readiness['status'],'library-unavailable')
                    self.assertEqual(snapshot.roots,('/testbed',))
                    snapshot.abort()
                    self.assertTrue(log.closed)
                    server.shutdown.assert_called_once()
                    server.server_close.assert_called_once()
                    sidecar.remove.assert_called_once_with(force=True)
                    self.assertIsNone(snapshot.process)

    def test_typed_entry_rejects_task_visible_metadata_before_allocation(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)/'not-created'
            args=SimpleNamespace(freeze_socket='/tmp/freeze',target='/testbed',extra_root=[],
                                 typed_entry=True,root=str(root))
            with self.assertRaisesRegex(ValueError,'multiple isolated task roots'):
                asb_snapshot_handoff.isolated(args)
            self.assertFalse(root.exists())

    def test_isolated_replay_announces_recorded_roots_to_controller(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            base=Path(directory);source=base/'source';(source/'0').mkdir(parents=True)
            names=['/testbed','/opt/miniconda3','/tmp']
            args=SimpleNamespace(freeze_socket='/tmp/freeze',target='/testbed',extra_root=[],
                typed_entry=False,root=str(base/'owned'),source_root=str(source),size=1024,
                mkfs='mkfs',btrfs='btrfs',rsync='rsync',replay_archive='archive',
                socket=str(base/'socket'))
            def receive(_archive,store,_btrfs):
                baseline=store/'snapshot-00000001';baseline.mkdir(parents=True)
                (baseline/'.asb-snapshot-roots.json').write_text(json.dumps(names))
                for index in range(len(names)):(baseline/str(index)).mkdir()
                return []
            output=io.StringIO()
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace') as workspace, \
                 patch.object(asb_snapshot_handoff,'receive_archive',side_effect=receive), \
                 patch.object(asb_snapshot_handoff,'SnapshotApplier'), \
                 patch.object(asb_snapshot_handoff,'SnapshotReplay'), \
                 patch.object(asb_snapshot_handoff,'MarkerServer'), \
                 patch.object(asb_snapshot_handoff.subprocess,'run'), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle'), \
                 patch.object(asb_snapshot_handoff.Path,'unlink'), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('STOP\nCLEANUP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',output):
                workspace.return_value.prepare.return_value=base/'staging'
                workspace.return_value.restore_baseline.return_value=base/'staging'
                asb_snapshot_handoff.isolated(args)
            ready=output.getvalue().splitlines()[0]
            self.assertEqual(json.loads(ready.removeprefix('READY:')),
                             {'roots':names,'typed_entry':False})

    def test_isolated_replay_handshake_precedes_handler_creation(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            base=Path(directory);source=base/'source';(source/'0').mkdir(parents=True)
            args=SimpleNamespace(freeze_socket='/tmp/freeze',target='/testbed',extra_root=[],
                typed_entry=False,root=str(base/'owned'),source_root=str(source),size=1024,
                mkfs='mkfs',btrfs='btrfs',rsync='rsync',replay_archive='archive',
                socket=str(base/'socket'),kernel_marker=True,kernel_marker_socket='/tmp/marker',
                kernel_marker_deadline=time.monotonic()+5)
            steps=[];marker=Mock()
            def receive(_archive,store,_btrfs):
                (store/'snapshot-00000001').mkdir(parents=True)
                return []
            def create_replay(*_args,**kwargs):
                steps.append(('service',kwargs.get('kernel_marker')))
                return Mock()
            def create_server(*_args):steps.append(('server',));return Mock()
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace') as workspace, \
                 patch.object(asb_snapshot_handoff,'receive_archive',side_effect=receive), \
                 patch.object(asb_snapshot_handoff,'reconcile_isolated_replay_roots',return_value=(['/testbed'],False)), \
                 patch.object(asb_snapshot_handoff,'SnapshotApplier'), \
                 patch.object(asb_snapshot_handoff,'SnapshotReplay',side_effect=create_replay), \
                 patch.object(asb_snapshot_handoff,'MarkerServer',side_effect=create_server), \
                 patch.object(asb_snapshot_handoff.socket,'socket'), \
                 patch.object(asb_replay_kernel_marker,'supervisor_handshake',side_effect=lambda *_:steps.append(('handshake',)) or marker), \
                 patch.object(asb_snapshot_handoff.subprocess,'run'), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle'), \
                 patch.object(asb_snapshot_handoff.Path,'unlink'), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('STOP\nCLEANUP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                workspace.return_value.prepare.return_value=base/'staging'
                workspace.return_value.restore_baseline.return_value=base/'staging'
                asb_snapshot_handoff.isolated(args)
            self.assertEqual(steps[:3],[('handshake',),('service',marker),('server',)])
            marker.close.assert_called_once()

    def test_isolated_replay_continues_when_optional_handshake_fails(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            base=Path(directory);source=base/'source';(source/'0').mkdir(parents=True)
            args=SimpleNamespace(freeze_socket='/tmp/freeze',target='/testbed',extra_root=[],
                typed_entry=False,root=str(base/'owned'),source_root=str(source),size=1024,
                mkfs='mkfs',btrfs='btrfs',rsync='rsync',replay_archive='archive',
                socket=str(base/'socket'),kernel_marker=True,kernel_marker_socket='/missing',
                kernel_marker_deadline=time.monotonic()+5)
            def receive(_archive,store,_btrfs):
                (store/'snapshot-00000001').mkdir(parents=True);return []
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace') as workspace, \
                 patch.object(asb_snapshot_handoff,'receive_archive',side_effect=receive), \
                 patch.object(asb_snapshot_handoff,'reconcile_isolated_replay_roots',return_value=(['/testbed'],False)), \
                 patch.object(asb_snapshot_handoff,'SnapshotApplier'), \
                 patch.object(asb_snapshot_handoff,'SnapshotReplay') as replay, \
                 patch.object(asb_snapshot_handoff,'MarkerServer'), \
                 patch.object(asb_snapshot_handoff.socket,'socket',side_effect=OSError('unavailable')), \
                 patch.object(asb_snapshot_handoff.subprocess,'run'), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle'), \
                 patch.object(asb_snapshot_handoff.Path,'unlink'), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('STOP\nCLEANUP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()) as output:
                workspace.return_value.prepare.return_value=base/'staging'
                workspace.return_value.restore_baseline.return_value=base/'staging'
                asb_snapshot_handoff.isolated(args)
            self.assertIsNone(replay.call_args.kwargs['kernel_marker'])
            self.assertIn('READY:',output.getvalue())
            self.assertIn('SAVED\n',output.getvalue())

    def test_isolated_replay_continues_when_marker_import_fails(self):
        import builtins
        original=builtins.__import__
        def guarded(name,*args,**kwargs):
            if name == 'asb_replay_kernel_marker':raise ImportError('injected')
            return original(name,*args,**kwargs)
        with patch.object(builtins,'__import__',side_effect=guarded):
            self.test_isolated_replay_continues_when_optional_handshake_fails()

    def test_typed_entry_refuses_backends_without_external_freezer(self):
        from asb_snapshot_backend import DockerSnapshotTransport, SnapshotRequest
        transport=DockerSnapshotTransport(['docker'])
        request=SnapshotRequest(task=None,tools={},owner=None,transport=transport,deadline=0,typed_entry=True)
        with self.assertRaisesRegex(ExecutionError,'requires isolated snapshot custody'):
            transport.start_btrfs(request)

    def test_isolated_transfer_rejects_unexpected_grading_baseline(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        with self.assertRaisesRegex(ExecutionError,'unexpected grading baseline'):
            isolated._transfer_baseline(None,None,'/unowned/baseline','/tmp')

    def test_legacy_root_lifecycle_uses_owned_task_and_retains_failed_receipt(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.python='/private/python';isolated.legacy_root=None
        receipt={'kind':'preserved','inode':12,'backup_inode':13,'backup_device':14}
        outputs=[SimpleNamespace(exit_code=0,output=json.dumps(receipt).encode()),
                 SimpleNamespace(exit_code=1,output=b''),SimpleNamespace(exit_code=0,output=b'')]
        calls=[]
        container=SimpleNamespace(exec_run=lambda args,**kw:(calls.append((args,kw)) or outputs.pop(0)),
                                  reload=lambda:None,attrs={'State':{'Running':True}})
        isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=container))
        with patch.object(isolated,'_check_generation'),patch.object(isolated,'_check_task_generation'):
            isolated._prepare_legacy_root(container)
            backup,_=isolated.legacy_root
            self.assertRegex(backup,r'^\.asb-legacy-[0-9a-f]{32}$')
            with self.assertRaisesRegex(ExecutionError,'preserve the task container'):
                isolated._restore_legacy_root()
            self.assertEqual(isolated.legacy_root,(backup,receipt))
            isolated._restore_legacy_root()
        self.assertIsNone(isolated.legacy_root)
        self.assertIsNone(isolated.task._asb_legacy_root_ambiguous)
        self.assertEqual([call[0][6] for call in calls],['prepare','restore','restore'])
        self.assertTrue(all(call[0][:6] == ['env','-i','/private/python','-B','-S',
                                           '/opt/asb-private/asb_snapshot_entry.py'] for call in calls))
        self.assertTrue(all(call[1] == {'user':'0'} for call in calls))

    def test_legacy_prepare_ambiguity_pins_owner_before_mutating_command(self):
        for outcome in ('transport','nonzero','malformed'):
            with self.subTest(outcome=outcome):
                isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
                isolated.python='/private/python';isolated.legacy_root=None
                isolated.task=SimpleNamespace(_asb_legacy_root_ambiguous=None)
                def execute(args,**_kwargs):
                    self.assertEqual(isolated.task._asb_legacy_root_ambiguous,args[-2])
                    if outcome == 'transport':raise OSError('fixture transport lost')
                    return SimpleNamespace(exit_code=int(outcome == 'nonzero'),output=b'not-json')
                with patch.object(isolated,'_check_generation'):
                    with self.assertRaises((ExecutionError,OSError)):
                        isolated._prepare_legacy_root(SimpleNamespace(exec_run=execute))
                self.assertRegex(isolated.task._asb_legacy_root_ambiguous,r'^\.asb-legacy-[0-9a-f]{32}$')
                self.assertIsNone(isolated.legacy_root)

    def test_retained_legacy_cleanup_does_not_exec_into_stopped_task(self):
        for kind in ('missing','directory','preserved'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
                isolated.scope_path=Path(directory)/'snapshot-scope.json';isolated._write_scope(True)
                isolated.awaiting_task_cleanup=True
                isolated.legacy_root=('.asb-legacy-'+'a'*32,{'kind':kind})
                isolated.legacy_root_outcome=None
                isolated.mounted=[];isolated.process=SimpleNamespace(
                    communicate=lambda *a,**k:(b'',None),returncode=0)
                isolated.sidecar=None;isolated.freeze_server=None
                isolated.log=io.BytesIO()
                container=SimpleNamespace(attrs={'State':{'Running':False}},reload=lambda:None,
                                          exec_run=lambda *a,**k:self.fail('exec on stopped task'))
                isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=container))
                isolated.finish_retained()
                receipt=json.loads(isolated.scope_path.read_text())
                self.assertEqual(receipt['status'],'settled')
                self.assertEqual(receipt['legacy_root_cleanup'],
                                 ('task-stopped-original-entry-container-preservation-required'
                                  if kind == 'preserved' else
                                  'task-stopped-no-original-entry-to-preserve'))
                self.assertEqual(isolated.legacy_root_preservation_required,kind == 'preserved')
                self.assertIsNone(isolated.legacy_root)

    def test_isolated_namespace_copy_rejects_invalid_paths_before_privilege(self):
        for request in (['1','2','/ok','/ok'], ['2','3','/../../etc','/ok'],
                        ['2','3','relative','/ok'], ['2','x','/ok','/ok']):
            with self.subTest(request=request), self.assertRaisesRegex(ValueError,'invalid snapshot'):
                asb_snapshot_control._namespace_copy(request)
        with self.assertRaisesRegex(ValueError,'invalid snapshot namespace entry'):
            asb_snapshot_control._namespace_copy(['2','3','/run','/run'],entry='*')

    def test_namespace_copy_protects_only_its_mount_when_inside_target(self):
        scratch='/tmp/.asb-copy-0123456789abcdef0123456789abcdef'
        options=asb_snapshot_control._namespace_copy_options
        self.assertEqual(options('/tmp',scratch,True),
                         ['-aHAX','--delete','--inplace','--checksum','--exclude=/.asb-copy-0123456789abcdef0123456789abcdef'])
        self.assertEqual(options('/',scratch,True),
                         ['-aHAX','--delete','--inplace','--checksum','--exclude=/tmp/.asb-copy-0123456789abcdef0123456789abcdef'])
        self.assertEqual(options('/tmp',scratch,False),
                         ['-aHAX','--exclude=/.asb-copy-0123456789abcdef0123456789abcdef'])
        self.assertEqual(options('/testbed',scratch,True),['-aHAX','--delete','--inplace','--checksum'])
        self.assertEqual(options('/tmp/other',scratch,True),['-aHAX','--delete','--inplace','--checksum'])

    @unittest.skipUnless(shutil.which('rsync'), 'rsync is required for snapshot transfer')
    def test_namespace_final_copy_preserves_inode_and_detects_same_size_change(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';target=root/'target'
            source.mkdir();target.mkdir()
            before=target/'hostname';after=source/'hostname'
            before.write_text('first');after.write_text('other')
            timestamp=before.stat().st_mtime_ns
            os.utime(after,ns=(timestamp,timestamp))
            inode=before.stat().st_ino
            options=asb_snapshot_control._namespace_copy_options('/etc','/tmp/asb-copy',True)
            subprocess.run(['rsync',*options,str(source)+'/.',str(target)],check=True)
            self.assertEqual(before.stat().st_ino,inode)
            self.assertEqual(before.read_text(),'other')

    @unittest.skipUnless(shutil.which('rsync'), 'rsync is required for snapshot transfer')
    def test_namespace_copy_filter_preserves_mount_but_deletes_other_stale_files(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';target=root/'target'
            source.mkdir();target.mkdir()
            mount='.asb-copy-0123456789abcdef0123456789abcdef'
            (target/mount).mkdir();(target/mount/'mounted').write_text('preserve')
            (target/'.asb-copy-other').mkdir();(target/'.asb-copy-other'/'stale').touch()
            (target/'stale').touch();(source/'copied').write_text('new')
            options=asb_snapshot_control._namespace_copy_options('/tmp','/tmp/'+mount,True)
            subprocess.run(['rsync',*options,str(source)+'/.',str(target)],check=True)
            self.assertEqual((target/mount/'mounted').read_text(),'preserve')
            self.assertEqual((target/'copied').read_text(),'new')
            self.assertFalse((target/'stale').exists())
            self.assertFalse((target/'.asb-copy-other').exists())

    def test_isolated_mount_is_tracked_before_post_handoff_check(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.mounted=[]
        isolated.initial=(43,'first');isolated.initial_ticks=10;isolated.side_ticks=11;isolated.side_initial=(42,'first')
        isolated.log=io.BytesIO()
        with patch.object(isolated,'_check_generation',side_effect=[None,ExecutionError('custody died')]), \
             patch.object(isolated,'_path_identity',side_effect=[{'mount':1,'device':1,'inode':1},{'mount':2,'device':2,'inode':2}]), \
             patch('asb_snapshot_control.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout=b'MOUNTED\n')):
            with self.assertRaisesRegex(ExecutionError,'custody died'):
                isolated._helper('42','43','/source','/target',mounted_path='/target')
        self.assertEqual(isolated.mounted,['/target'])

    def test_interrupted_handoff_reconciles_matching_mount(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.mounted=[];isolated.initial=(42,'first');isolated.initial_ticks=10
        source={'mount':9,'device':4,'inode':8};before={'mount':2,'device':3,'inode':7}
        observed={'mount':3,'device':4,'inode':8}
        with patch.object(isolated,'_check_task_generation'),patch.object(isolated,'_path_identity',return_value=observed):
            isolated._reconcile_mount('/target',source,before)
        self.assertEqual(isolated.mounted,['/target'])

    def test_interrupted_handoff_rejects_unrelated_or_unchanged_mount(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.mounted=[];isolated.initial=(42,'first');isolated.initial_ticks=10
        source={'mount':9,'device':4,'inode':8};before={'mount':2,'device':3,'inode':7}
        with patch.object(isolated,'_check_task_generation'),patch.object(isolated,'_path_identity',return_value=before):
            isolated._reconcile_mount('/target',source,before)
        self.assertEqual(isolated.mounted,[])
        with patch.object(isolated,'_check_task_generation'), \
             patch.object(isolated,'_path_identity',return_value={'mount':3,'device':4,'inode':99}):
            with self.assertRaisesRegex(ExecutionError,'ambiguous'):
                isolated._reconcile_mount('/target',source,before)

    def test_interrupted_helper_records_successful_mount_without_ack(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.mounted=[];isolated.initial=(43,'first');isolated.initial_ticks=10
        isolated.side_initial=(42,'first');isolated.side_ticks=11;isolated.log=io.BytesIO()
        source={'mount':9,'device':4,'inode':8};before={'mount':2,'device':3,'inode':7}
        after={'mount':3,'device':4,'inode':8}
        with patch.object(isolated,'_check_generation'),patch.object(isolated,'_check_task_generation'), \
             patch.object(isolated,'_path_identity',side_effect=[source,before,after]), \
             patch('asb_snapshot_control.subprocess.run',return_value=SimpleNamespace(returncode=-9,stdout=b'')):
            with self.assertRaisesRegex(ExecutionError,'handoff failed'):
                isolated._helper('42','43','/source','/target',mounted_path='/target')
        self.assertEqual(isolated.mounted,['/target'])

    def test_isolated_unmount_does_not_depend_on_custodian_liveness(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        state={'Running':True,'Pid':42,'StartedAt':'first'}
        container=SimpleNamespace(attrs={'State':state},reload=lambda:None)
        isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=container))
        isolated.initial=(42,'first');isolated.initial_ticks=10;isolated.mounted=['/target'];isolated.log=io.BytesIO()
        with patch.object(isolated,'_check_generation',side_effect=AssertionError('dead custodian checked')), \
             patch('asb_snapshot_control._process_start_ticks',return_value=10), \
             patch('asb_snapshot_control.subprocess.run',return_value=SimpleNamespace(returncode=0)) as run:
            isolated._unmount()
        self.assertEqual(isolated.mounted,[])
        self.assertIn('--umount',run.call_args.args[0])

    def test_isolated_unmount_never_touches_replaced_container(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        state={'Running':True,'Pid':43,'StartedAt':'second'}
        isolated.task=SimpleNamespace(workspace=SimpleNamespace(container=SimpleNamespace(attrs={'State':state},reload=lambda:None)))
        isolated.initial=(42,'first');isolated.mounted=['/target']
        with patch('asb_snapshot_control.subprocess.run') as run:
            isolated._unmount()
        run.assert_not_called()
        self.assertEqual(isolated.mounted,[])

    def test_isolated_unmount_tracks_completion_before_post_check(self):
        isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
        isolated.mounted=['/target'];isolated.initial_ticks=10;isolated.log=io.BytesIO()
        with patch.object(isolated,'_check_task_generation',side_effect=[None,ExecutionError('task replaced')]), \
             patch('asb_snapshot_control.subprocess.run',return_value=SimpleNamespace(returncode=0)):
            with self.assertRaisesRegex(ExecutionError,'task replaced'):
                isolated._helper('--umount','42','/target',unmounting=True)
        self.assertEqual(isolated.mounted,[])

    def test_isolated_handoff_rejects_reused_pid_identity(self):
        with patch('asb_snapshot_control._process_start_ticks',return_value=9):
            with self.assertRaisesRegex(ValueError,'identity changed'):
                asb_snapshot_control._verify_process_ticks(42,8)

    def test_custody_check_rejects_dead_supervisors_and_container_reset(self):
        state={'Running':True,'Pid':42,'StartedAt':'first'}
        calls=[]
        container=SimpleNamespace(id='fixture',attrs={'State':state},reload=lambda:None,
                                  kill=lambda:calls.append('kill'),wait=lambda timeout:calls.append('wait'))
        live=SimpleNamespace(poll=lambda:None)
        dead=SimpleNamespace(poll=lambda:1)
        check=asb_snapshot_control.check_custody
        run=lambda *a, **k:(calls.append('probe') or SimpleNamespace(returncode=0))
        with patch('asb_snapshot_control.subprocess.run',side_effect=run) as spawn:
            check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        self.assertEqual(spawn.call_args.args[0][:10],
                         ['docker','exec','--user','0','fixture','env','-i','/fixture/python','-B','-S'])
        self.assertEqual(spawn.call_args.kwargs['timeout'],15)
        self.assertEqual(calls,['probe'])
        for processes in ((dead,), (live,dead)):
            with self.assertRaisesRegex(ExecutionError,'custody was interrupted'):
                check(container,(42,'first'),processes,'/fixture/python',['docker'])
        state['StartedAt']='restarted'
        with self.assertRaisesRegex(ExecutionError,'custody was interrupted'):
            check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        state['StartedAt']='first'
        with patch('asb_snapshot_control.subprocess.run',return_value=SimpleNamespace(returncode=1)):
            with self.assertRaisesRegex(ExecutionError,'marker service is unavailable'):
                check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        with patch('asb_snapshot_control.subprocess.run',side_effect=subprocess.TimeoutExpired('docker',15)):
            with self.assertRaisesRegex(ExecutionError,'could not be checked'):
                check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        self.assertEqual(calls[-2:],['kill','wait'])
        with patch('asb_snapshot_control.subprocess.run',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        self.assertEqual(calls[-2:],['kill','wait'])
        container.kill=lambda:(_ for _ in ()).throw(OSError('not stopped'))
        with patch('asb_snapshot_control.subprocess.run',side_effect=subprocess.TimeoutExpired('docker',15)):
            with self.assertRaisesRegex(ExecutionError,'cleanup is unconfirmed'):
                check(container,(42,'first'),(live,),'/fixture/python',['docker'])
        def reset_during_probe(*_args,**_kwargs):
            state['StartedAt']='restarted'
            return SimpleNamespace(returncode=0)
        with patch('asb_snapshot_control.subprocess.run',side_effect=reset_during_probe):
            with self.assertRaisesRegex(ExecutionError,'custody was interrupted'):
                check(container,(42,'first'),(live,),'/fixture/python',['docker'])

    def test_timed_out_health_probe_preserves_independent_forensic_settlement(self):
        from asb_snapshot_independent import IndependentSnapshot
        state={'Running':True,'Pid':42,'StartedAt':'first'}
        events=[]
        def kill():
            state['Running']=False
            events.append('kill')
        container=SimpleNamespace(id='fixture',attrs={'State':state},reload=lambda:None,
                                  kill=kill,wait=lambda timeout:events.append('wait'))
        preparer=SimpleNamespace(poll=lambda:None if state['Running'] else 0)
        custodian=SimpleNamespace(poll=lambda:None)
        supervisor=object.__new__(IndependentSnapshot)
        supervisor.task=SimpleNamespace(workspace=SimpleNamespace(container=container))
        supervisor.initial=(42,'first');supervisor.python='/fixture/python'
        supervisor.command=['docker'];supervisor.preparer=preparer;supervisor.process=custodian
        supervisor.log=io.BytesIO()
        supervisor._settle=lambda action:events.append(action)
        supervisor._remove_sidecar=lambda:events.append('sidecar-removed')
        supervisor.abort=lambda:self.fail('forensic custody was aborted prematurely')
        with patch('asb_snapshot_control.subprocess.run',side_effect=subprocess.TimeoutExpired('docker',15)):
            with self.assertRaisesRegex(ExecutionError,'could not be checked'):
                with ExitStack() as stack:
                    stack.push(lambda exc_type,exc,tb:settle_on_exit(supervisor,exc_type,exc,tb))
                    supervisor.check()
        self.assertEqual(events,['kill','wait',b'FORENSIC\n','sidecar-removed'])
        self.assertTrue(supervisor.log.closed)

    def test_guest_and_independent_custody_check_their_owned_processes(self):
        from asb_snapshot_independent import IndependentSnapshot
        container=object();preparer=object();custodian=object()
        for cls, expected in ((GuestSnapshot,(custodian,)),
                              (IndependentSnapshot,(preparer,custodian))):
            supervisor=object.__new__(cls)
            supervisor.task=SimpleNamespace(workspace=SimpleNamespace(container=container))
            supervisor.initial=(42,'started');supervisor.python='/fixture/python'
            supervisor.process=custodian
            if cls is IndependentSnapshot:
                supervisor.preparer=preparer;supervisor.command=['docker']
            else:supervisor.docker_command=['docker']
            with patch('asb_snapshot_control.check_custody') as guest_check, \
                 patch('asb_snapshot_independent.check_custody') as independent_check:
                supervisor.check()
            check=guest_check if cls is GuestSnapshot else independent_check
            check.assert_called_once_with(container,(42,'started'),expected,'/fixture/python',['docker'])

    def test_record_and_replay_health_is_read_only_and_rejects_failed_service(self):
        import socket
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            root_fd=os.open(root,os.O_RDONLY | os.O_DIRECTORY)
            socket_root=Path(f'/proc/self/fd/{root_fd}')
            record=SnapshotService(root/'workspace',root/'store',['unused'],
                                   snapshot=lambda target:target.mkdir())
            replay=SnapshotReplay([],lambda _:None)
            for index,service in enumerate((record,replay)):
                with self.subTest(service=type(service).__name__):
                    server=MarkerServer(socket_root/f'marker-{index}.sock',service)
                    thread=threading.Thread(target=server.serve_forever);thread.start()
                    def probe():
                        with socket.socket(socket.AF_UNIX) as client:
                            client.settimeout(2);client.connect(str(socket_root/f'marker-{index}.sock'))
                            client.sendall(b'health\n')
                            return client.recv(16)
                    try:
                        self.assertEqual(probe(),b'READY\n')
                        service.invalidate()
                        with patch.object(asb_snapshot_service.sys,'stderr',io.StringIO()):
                            self.assertEqual(probe(),b'')
                    finally:
                        server.shutdown();server.server_close();thread.join()
            record.journal.close();record.events.close()
            os.close(root_fd)

    def test_health_probe_ignores_python_environment_and_writes_no_bytecode(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);socket_path=root/'marker.sock'
            root_fd=os.open(root,os.O_RDONLY | os.O_DIRECTORY)
            socket_path=Path(f'/proc/self/fd/{root_fd}/marker.sock')
            fake=root/'fake';fake.mkdir()
            (fake/'socket.py').write_text('raise RuntimeError("environment was used")\n')
            (fake/'sitecustomize.py').write_text('raise RuntimeError("site was used")\n')
            service=SnapshotReplay([],lambda _:None)
            server=MarkerServer(socket_path,service)
            thread=threading.Thread(target=server.serve_forever);thread.start()
            state={'Running':True,'Pid':42,'StartedAt':'first'}
            container=SimpleNamespace(id='fixture',attrs={'State':state},reload=lambda:None)
            live=SimpleNamespace(poll=lambda:None)
            run_process=subprocess.run
            def execute_probe(arguments, **_kwargs):
                self.assertEqual(arguments[5:10],['env','-i','/fixture/python','-B','-S'])
                script=arguments[-1].replace('/opt/asb-private/snapshot.sock',str(socket_path))
                return run_process(['env','-i',sys.executable,'-B','-S','-c',script],
                    env={'PYTHONPATH':str(fake),'PYTHONPYCACHEPREFIX':str(root/'cache'),
                         'PYTHONHOME':str(fake),'PYTHONUSERBASE':str(fake)},
                    pass_fds=(root_fd,),capture_output=True,timeout=10)
            try:
                with patch('asb_snapshot_control.subprocess.run',side_effect=execute_probe):
                    asb_snapshot_control.check_custody(container,(42,'first'),(live,),'/fixture/python',['docker'])
                self.assertFalse((root/'cache').exists())
                self.assertFalse((fake/'__pycache__').exists())
            finally:
                server.shutdown();server.server_close();thread.join();os.close(root_fd)

    def test_snapshot_sync_uses_staged_loader_without_a_shell(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);program=root/'rsync';binary=root/'bin'/'rsync';loader=root/'lib'/'ld-linux-fixture.so'
            binary.parent.mkdir();loader.parent.mkdir();program.write_text('#!/bin/sh\n');binary.write_bytes(b'fixture');loader.write_bytes(b'fixture')
            self.assertEqual(snapshot_sync_command(program),[str(loader),'--library-path',str(loader.parent),str(binary)])
            loader.unlink();loader.symlink_to('missing')
            with self.assertRaisesRegex(ValueError,'staged snapshot sync tool'):
                snapshot_sync_command(program)

    def test_replay_infers_recorded_roots_and_rejects_changed_layout(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();baseline=root/'baseline';baseline.mkdir()
            target=root/'task';extra=root/'temporary';target.mkdir();extra.mkdir()
            self.assertEqual(replay_roots(baseline,str(target),[]),[str(target)])
            with self.assertRaisesRegex(ValueError,'does not describe'):
                replay_roots(baseline,str(target),[str(extra)])
            (baseline/'0').mkdir();(baseline/'1').mkdir()
            (baseline/'.asb-snapshot-roots.json').write_text(json.dumps([str(target),str(extra)]))
            self.assertEqual(replay_roots(baseline,str(target),[]),[str(target),str(extra)])
            self.assertEqual(replay_roots(baseline,str(target),[str(extra)]),[str(target),str(extra)])
            with self.assertRaisesRegex(ValueError,'does not match'):
                replay_roots(baseline,str(extra),[])
            with self.assertRaisesRegex(ValueError,'does not match'):
                replay_roots(baseline,str(target),[str(root)])
            (baseline/'1').rmdir()
            with self.assertRaisesRegex(ValueError,'does not match'):
                replay_roots(baseline,str(target),[])

    def test_handoff_replay_binds_inferred_roots(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();target=root/'task';extra=root/'temporary'
            target.mkdir();extra.mkdir();mounted=root/'mounted';mounted.mkdir()
            (mounted/'0').mkdir();(mounted/'1').mkdir();calls=[]
            workspace=SimpleNamespace(prepare=lambda *a,**k: mounted,
                restore_baseline=lambda _baseline:mounted, close=lambda:None)
            def receive(_archive,store,_command):
                baseline=store/'snapshot-00000001';baseline.mkdir(parents=True)
                (baseline/'0').mkdir();(baseline/'1').mkdir()
                (baseline/'.asb-snapshot-roots.json').write_text(json.dumps([str(target),str(extra)]))
            args=SimpleNamespace(root=str(root/'state'),size=None,mkfs='mkfs',btrfs='btrfs',rsync='rsync',
                target=str(target),extra_root=[],
                replay_archive=str(root/'archive'),apply_final=False)
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace',return_value=workspace), \
                 patch.object(asb_snapshot_handoff,'receive_archive',side_effect=receive), \
                 patch.object(asb_snapshot_handoff.subprocess,'run',side_effect=lambda args,**k:calls.append(args)), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle'), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('CLEANUP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                asb_snapshot_handoff.prepare(args)
            self.assertEqual(calls,[['mount','--bind',str(mounted/'0'),str(target)],
                                    ['mount','--bind',str(mounted/'1'),str(extra)]])

    def test_handoff_preparer_restores_only_after_explicit_cleanup(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);target=root/'target';target.mkdir();calls=[]
            workspace=SimpleNamespace(prepare=lambda *a,**k: root/'mounted', close=lambda:calls.append('closed'))
            args=SimpleNamespace(root=str(root/'state'),size=None,mkfs='mkfs',btrfs='btrfs',rsync='rsync',
                                 target=str(target),extra_root=[],
                                 replay_archive=None,apply_final=True)
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace',return_value=workspace), \
                 patch.object(asb_snapshot_handoff.subprocess,'run',side_effect=lambda args,**k:calls.append(args)), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle',side_effect=lambda target:calls.append('unmounted')), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('CLEANUP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                asb_snapshot_handoff.prepare(args)
            self.assertEqual(calls[0][:2],['mount','--bind'])
            self.assertEqual(calls[1],'unmounted')
            self.assertEqual(calls[2][0],'rsync')
            self.assertEqual(calls[3],'closed')

    def test_handoff_preparer_eof_never_applies_or_publishes_completion(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);target=root/'target';target.mkdir();calls=[]
            workspace=SimpleNamespace(prepare=lambda *a,**k: root/'mounted', close=lambda:calls.append('closed'))
            args=SimpleNamespace(root=str(root/'state'),size=None,mkfs='mkfs',btrfs='btrfs',rsync='rsync',
                                 target=str(target),extra_root=[],
                                 replay_archive=None,apply_final=True)
            with patch.object(asb_snapshot_handoff,'SnapshotWorkspace',return_value=workspace), \
                 patch.object(asb_snapshot_handoff.subprocess,'run',side_effect=lambda args,**k:calls.append(args)), \
                 patch.object(asb_snapshot_handoff,'unmount_when_idle',side_effect=lambda target:calls.append('unmounted')), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                with self.assertRaisesRegex(RuntimeError,'control ended unexpectedly'):
                    asb_snapshot_handoff.prepare(args)
            self.assertEqual(calls[0][:2],['mount','--bind'])
            self.assertEqual(calls[1:],['unmounted','closed'])

    def test_handoff_custody_eof_invalidates_without_export(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);calls=[]
            service=SimpleNamespace(invalidate=lambda:calls.append('invalidated'),finish=lambda:calls.append('finished'))
            server=SimpleNamespace(serve_forever=lambda:None,shutdown=lambda:calls.append('shutdown'),
                                   interrupt_clients=lambda:calls.append('interrupted'),server_close=lambda:calls.append('closed'))
            args=SimpleNamespace(root=str(root),replay_archive=None,rsync='rsync',btrfs='btrfs',verify_mount=False,
                                 socket=str(root/'socket'),output=str(root/'output'))
            with patch.object(asb_snapshot_handoff,'SnapshotService',return_value=service), \
                 patch.object(asb_snapshot_handoff,'MarkerServer',return_value=server), \
                 patch.object(asb_snapshot_handoff,'export_snapshot_streams') as exported, \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                with self.assertRaisesRegex(RuntimeError,'without complete settlement'):
                    asb_snapshot_handoff.custody(args)
            self.assertIn('invalidated',calls)
            self.assertNotIn('finished',calls)
            exported.assert_not_called()

    def test_handoff_identity_must_be_accepted_before_service_starts(self):
        args=SimpleNamespace(root='/unused',verify_mount=True)
        with patch.object(asb_snapshot_handoff.os,'stat',return_value=SimpleNamespace(st_ino=123)), \
             patch.object(asb_snapshot_handoff,'SnapshotService') as service, \
             patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('REJECT\n')), \
             patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()) as output:
            with self.assertRaisesRegex(RuntimeError,'identity was not accepted'):
                asb_snapshot_handoff.custody(args)
        self.assertEqual(output.getvalue(),'MOUNT:123\n')
        service.assert_not_called()

    def test_handoff_custody_replay_uses_resolved_sync_command(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);state=root/'snapshot';(state/'filesystem'/'workspace').mkdir(parents=True)
            (state/'filesystem'/'snapshots').mkdir();service=SimpleNamespace(
                finish=lambda:None,invalidate=lambda:None)
            server=SimpleNamespace(serve_forever=lambda:None,shutdown=lambda:None,
                                   interrupt_clients=lambda:None,server_close=lambda:None)
            args=SimpleNamespace(root=str(state),replay_archive='archive',rsync='/staged/rsync',
                                 btrfs='btrfs',verify_mount=False,socket=str(root/'socket'),output=str(root/'out'))
            with patch.object(asb_snapshot_handoff,'snapshot_sync_command',return_value=['loader','--library-path','lib','binary']) as command, \
                 patch.object(asb_snapshot_handoff,'load_replay_boundaries',return_value=[]), \
                 patch.object(asb_snapshot_handoff,'SnapshotApplier',return_value=SimpleNamespace(apply_final=lambda:None)) as applier, \
                 patch.object(asb_snapshot_handoff,'SnapshotReplay',return_value=service), \
                 patch.object(asb_snapshot_handoff,'MarkerServer',return_value=server), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('STOP\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()):
                asb_snapshot_handoff.custody(args)
            command.assert_called_once_with('/staged/rsync')
            applier.assert_called_once_with(state/'filesystem'/'snapshots',state/'filesystem'/'workspace',
                                            ['loader','--library-path','lib','binary'])

    def test_handoff_forensic_evidence_is_explicitly_incomplete(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);state=root/'snapshot';state.mkdir();calls=[]
            def finish():raise RuntimeError('invalidated')
            service=SimpleNamespace(invalidate=lambda:calls.append('invalidated'),finish=finish)
            server=SimpleNamespace(serve_forever=lambda:None,shutdown=lambda:None,
                                   interrupt_clients=lambda:None,server_close=lambda:None)
            args=SimpleNamespace(root=str(state),replay_archive=None,rsync='rsync',btrfs='btrfs',
                                 verify_mount=False,socket=str(root/'socket'),output=str(root/'output'))
            def run(argv,**kwargs):
                calls.append((argv,kwargs))
                if 'stdout' in kwargs and hasattr(kwargs['stdout'],'write'):kwargs['stdout'].write(b'fixture')
            with patch.object(asb_snapshot_handoff,'SnapshotService',return_value=service), \
                 patch.object(asb_snapshot_handoff,'MarkerServer',return_value=server), \
                 patch.object(asb_snapshot_handoff.subprocess,'run',side_effect=run), \
                 patch.object(asb_snapshot_handoff,'export_snapshot_streams') as exported, \
                 patch.dict(os.environ,{'PYTHONHOME':'/private/home','PYTHONPATH':'/hostile','OTHER':'value'},clear=True), \
                 patch.object(asb_snapshot_handoff.sys,'stdin',io.StringIO('FORENSIC\n')), \
                 patch.object(asb_snapshot_handoff.sys,'stdout',io.StringIO()) as output:
                asb_snapshot_handoff.custody(args)
            self.assertIn('invalidated',calls)
            self.assertEqual((root/'forensic-interrupted.btrfs').read_bytes(),b'fixture')
            self.assertIs(json.loads((root/'forensic-interrupted.json').read_text())['complete'],False)
            self.assertIn('FORENSIC_SAVED_INCOMPLETE',output.getvalue())
            exported.assert_not_called()
            argv,kwargs=calls[-1]
            self.assertEqual(argv[:3],[sys.executable,'-B','-S'])
            self.assertTrue(argv[3].endswith('asb_snapshot_send.py'))
            self.assertEqual(kwargs['env'],{})

    def test_direct_export_keeps_order_and_parent_and_retains_failed_stream(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';store.mkdir()
            for name in ('snapshot-00000001','snapshot-00000002'):(store/name).mkdir()
            (store/'boundaries.jsonl').write_text('\n'.join(json.dumps(x) for x in [
                {'sequence':1,'snapshot':'snapshot-00000001','kind':'baseline','alias':None},
                {'sequence':2,'snapshot':'snapshot-00000002','kind':'final','alias':None}])+'\n')
            (store/'markers.jsonl').write_text('')
            calls=[]
            def run(args, **kwargs):
                calls.append((args,kwargs['timeout'],kwargs['env']))
                kwargs['stdout'].write(b'partial')
                if len(calls)==2:raise subprocess.TimeoutExpired(args,kwargs['timeout'])
            with patch.dict(os.environ,{'PYTHONHOME':'/private/home','PYTHONPATH':'/hostile','OTHER':'value'},clear=True), \
                 patch.object(asb_snapshot_service.subprocess,'run',side_effect=run):
                with self.assertRaisesRegex(RuntimeError,'retained partial output'):
                    asb_snapshot_service.export_snapshot_streams(store,root/'out',['btrfs'],direct_send=True)
            self.assertEqual(len(calls),2)
            self.assertEqual(calls[0][0][:3],[sys.executable,'-B','-S'])
            self.assertTrue(calls[0][0][3].endswith('asb_snapshot_send.py'))
            self.assertEqual(calls[1][0][-3:],['--parent',str(store/'snapshot-00000001'),str(store/'snapshot-00000002')])
            self.assertEqual([call[1] for call in calls],[300,300])
            self.assertEqual([call[2] for call in calls],[{}]*2)
            self.assertEqual((root/'out/snapshot-00000002.btrfs').read_bytes(),b'partial')
            self.assertFalse((root/'out/boundaries.jsonl').exists())

    def test_direct_python_command_ignores_environment_and_recognizes_staged_interpreter(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);fake=root/'fake';fake.mkdir()
            (fake/'sitecustomize.py').write_text('raise RuntimeError("site was used")\n')
            (fake/'json.py').write_text('raise RuntimeError("PYTHONPATH was used")\n')
            hostile={'PYTHONHOME':str(fake),'PYTHONPATH':str(fake),
                     'PYTHONPYCACHEPREFIX':str(root/'cache'),'PYTHONUSERBASE':str(fake),
                     'UNRELATED':'discard'}
            with patch.dict(os.environ,hostile,clear=True):
                self.assertEqual(asb_snapshot_service.snapshot_python_command(),sys.executable)
                with patch.object(asb_snapshot_service.sys,'executable',
                                  '/opt/asb-private/tools/python3/bin/python3'):
                    self.assertEqual(asb_snapshot_service.snapshot_python_command(),
                                     '/opt/asb-private/tools/python3/python3')
            result=subprocess.run([sys.executable,'-B','-S','-c',
                'import json, os, sys; print(json.dumps([os.environ.get("PYTHONHOME"), sys.dont_write_bytecode, sys.flags.no_site]))'],
                env={},cwd=root,capture_output=True,text=True,check=True,timeout=10)
            self.assertEqual(json.loads(result.stdout),[None,True,1])
            self.assertFalse((root/'cache').exists())
            self.assertFalse((fake/'__pycache__').exists())

    def test_bundled_python_launcher_reenters_for_direct_child(self):
        from asb_runtime import bundle_tool
        interpreter=Path(sys.executable).resolve()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve()
            files,receipt=bundle_tool(interpreter,'python3',root=str(root))
            if receipt['kind'] != 'bundled-loader':
                self.skipTest('host Python does not use a dynamic loader')
            for name,content,mode in files:
                target=root/name;target.parent.mkdir(parents=True,exist_ok=True)
                if name == 'tools/python3/python3':
                    content=content.replace(b'#!/bin/sh\n',
                        b'#!/bin/sh\nexport PYTHONHOME='+os.fsencode(sys.base_prefix)+b'\n',1)
                target.write_bytes(content);target.chmod(mode)
            launcher=root/'tools/python3/python3'
            binary=root/'tools/python3/bin/python3'
            code=('import json,subprocess,sys; '
                  'sys.path.insert(0,sys.argv[1]); import asb_snapshot_service as s; '
                  's._PRIVATE_PYTHON=sys.argv[2]; '
                  'command=s.snapshot_python_command(); '
                  'assert command == sys.argv[2]+"/python3"; '
                  'child=subprocess.run([command,"-B","-S","-c",'
                  '"import json,sys; print(json.dumps([sys.executable,sys.flags.no_site,sys.dont_write_bytecode]))"],'
                  'env={},capture_output=True,text=True,check=True); print(child.stdout)')
            result=subprocess.run([str(launcher),'-B','-S','-c',code,
                                   str(ROOT/'assets/benchmarks'),str(launcher.parent)],
                                  env={},capture_output=True,text=True,check=True,timeout=30)
            self.assertEqual(json.loads(result.stdout),[str(binary),1,True])

    def test_direct_send_uses_parent_tree_identity_and_closes_descriptors(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory); parent=root/'parent'; child=root/'child'
            parent.mkdir(); child.mkdir(); calls=[]
            def ioctl(fd, request, value, *rest):
                calls.append((fd,request,value,rest))
                if request == asb_snapshot_send._GET_SUBVOL_INFO:
                    struct.pack_into('=Q',value,0,42)
                return 0
            with patch.object(asb_snapshot_send.platform,'machine',return_value='x86_64'), \
                 patch.object(asb_snapshot_send.fcntl,'ioctl',side_effect=ioctl):
                asb_snapshot_send.send(child,9,parent)
            self.assertEqual([item[1] for item in calls],
                             [asb_snapshot_send._GET_SUBVOL_INFO,asb_snapshot_send._SEND])
            self.assertEqual(struct.unpack(asb_snapshot_send._SEND_ARGS,calls[1][2])[:5],(9,0,0,42,0))
            for fd,_,_,_ in calls:
                with self.assertRaises(OSError):os.fstat(fd)

    def test_direct_send_rejects_unknown_abi_and_invalid_parent(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);parent=root/'parent';child=root/'child'
            parent.mkdir();child.mkdir()
            with patch.object(asb_snapshot_send.platform,'machine',return_value='unknown'):
                with self.assertRaisesRegex(RuntimeError,'requires 64-bit Linux'):
                    asb_snapshot_send.send(child,9,parent)
            with patch.object(asb_snapshot_send.platform,'machine',return_value='x86_64'), \
                 patch.object(asb_snapshot_send.fcntl,'ioctl',return_value=0):
                with self.assertRaisesRegex(RuntimeError,'no subvolume identity'):
                    asb_snapshot_send.send(child,9,parent)

    def test_archive_streams_directly_to_receive_and_preserves_input(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);archive=root/'input.tar';received=[]
            boundaries=b'{"sequence":1,"snapshot":"snapshot-00000001"}\n{"sequence":2,"snapshot":"snapshot-00000002"}\n'
            with tarfile.open(archive,'w') as output:
                for name,data in [('boundaries.jsonl',boundaries),('markers.jsonl',b'fixture\n'),
                                  ('snapshot-00000001.btrfs',b'first'),('snapshot-00000002.btrfs',b'second')]:
                    info=tarfile.TarInfo(name);info.size=len(data);output.addfile(info,io.BytesIO(data))
            class Sink(io.BytesIO):
                def close(self):received.append(self.getvalue());super().close()
            def spawn(*_args,**_kwargs):
                return SimpleNamespace(stdin=Sink(),wait=lambda **_:0)
            with patch.object(asb_snapshot_guest.subprocess,'Popen',side_effect=spawn), \
                 patch.object(asb_snapshot_guest,'load_replay_boundaries',return_value=[('fixture',2)]):
                result=asb_snapshot_guest.receive_archive(archive,root/'received',['btrfs'])
            self.assertEqual(result,[('fixture',2)]);self.assertEqual(received,[b'first',b'second'])
            self.assertEqual((root/'received'/'boundaries.jsonl').read_bytes(),boundaries)
            self.assertTrue(archive.is_file())

    def test_archive_rejects_unlisted_snapshot_before_receive(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);archive=root/'input.tar'
            boundaries=b'{"sequence":1,"snapshot":"snapshot-00000001"}\n{"sequence":2,"snapshot":"snapshot-00000002"}\n'
            with tarfile.open(archive,'w') as output:
                for name,data in [('boundaries.jsonl',boundaries),('markers.jsonl',b''),
                                  ('snapshot-00000001.btrfs',b'first'),('snapshot-00000003.btrfs',b'wrong')]:
                    info=tarfile.TarInfo(name);info.size=len(data);output.addfile(info,io.BytesIO(data))
            with patch.object(asb_snapshot_guest.subprocess,'Popen') as spawn:
                with self.assertRaisesRegex(ValueError,'does not match its journal'):
                    asb_snapshot_guest.receive_archive(archive,root/'received',['btrfs'])
            spawn.assert_not_called();self.assertFalse((root/'received').exists());self.assertTrue(archive.is_file())

    def test_archive_receive_failure_retains_input_and_partial_output(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);archive=root/'input.tar'
            boundaries=b'{"sequence":1,"snapshot":"snapshot-00000001"}\n{"sequence":2,"snapshot":"snapshot-00000002"}\n'
            with tarfile.open(archive,'w') as output:
                for name,data in [('boundaries.jsonl',boundaries),('markers.jsonl',b''),
                                  ('snapshot-00000001.btrfs',b'first'),('snapshot-00000002.btrfs',b'second')]:
                    info=tarfile.TarInfo(name);info.size=len(data);output.addfile(info,io.BytesIO(data))
            with patch.object(asb_snapshot_guest.subprocess,'Popen',return_value=SimpleNamespace(stdin=io.BytesIO(),wait=lambda **_:1)):
                with self.assertRaisesRegex(RuntimeError,'retained partial output'):
                    asb_snapshot_guest.receive_archive(archive,root/'received',['btrfs'])
            self.assertTrue(archive.is_file());self.assertTrue((root/'received').is_dir())

    def test_guest_binds_all_roots_and_unmounts_in_reverse_order(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);mounted=root/'mounted';mounted.mkdir()
            (mounted/'0').mkdir();(mounted/'1').mkdir()
            target=root/'task';extra=root/'temporary';target.mkdir();extra.mkdir()
            socket_path=root/'marker.sock';calls=[];closed=[]
            class Workspace:
                def __init__(self,*_args):self.mountpoint=root
                def prepare(self, source, extras):
                    self.assertions=(source,extras);return mounted
                def close(self):closed.append(True)
            def run(args,**_kwargs):calls.append(args)
            def unmount(target):calls.append(['umount',target])
            service=SimpleNamespace(finish=lambda:None,invalidate=lambda:None)
            args=['--target',str(target),'--extra-root',str(extra),'--root',str(root/'storage'),
                  '--socket',str(socket_path),'--output',str(root/'out'),'--btrfs','btrfs',
                  '--mkfs','mkfs','--rsync','rsync','--apply-final']
            with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                 patch.object(asb_snapshot_guest,'SnapshotService',return_value=service), \
                 patch.object(asb_snapshot_guest,'export_snapshot_streams'), \
                 patch.object(asb_snapshot_guest,'unmount_when_idle',side_effect=unmount), \
                 patch.object(asb_snapshot_guest.subprocess,'run',side_effect=run), \
                 patch.object(asb_snapshot_guest.sys,'stdin',io.StringIO('STOP\n')), \
                 patch.object(asb_snapshot_guest.sys,'stdout',io.StringIO()):
                asb_snapshot_guest.main(args)
            self.assertEqual(calls[0],['mount','--bind',str(mounted/'0'),str(target)])
            self.assertEqual(calls[1],['mount','--bind',str(mounted/'1'),str(extra)])
            self.assertEqual([x for x in calls if x[0]=='umount'],
                             [['umount',str(extra)],['umount',str(target)]])
            self.assertEqual([x[-1] for x in calls if x[0]=='rsync'],[str(extra)+'/',str(target)+'/'])
            self.assertEqual(closed,[True]);self.assertFalse(socket_path.exists())

    def test_guest_helper_final_copy_requires_successful_stop_and_settlement(self):
        for mode in ('eof', 'invalid-command', 'finish-failure', 'export-failure', 'stop'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                root=Path(directory);mounted=root/'mounted';mounted.mkdir()
                target=root/'task';target.mkdir();path=root/'marker.sock'
                calls=[];closed=[];invalidated=[]
                class Workspace:
                    def __init__(self,*_args):pass
                    def prepare(self,_source):return mounted
                    def close(self):closed.append(True)
                def finish():
                    if mode == 'finish-failure':raise RuntimeError('fixture settlement failed')
                service=SimpleNamespace(finish=finish,invalidate=lambda:invalidated.append(True))
                def export(*_args,**_kwargs):
                    if mode == 'export-failure':raise RuntimeError('fixture export failed')
                args=['--target',str(target),'--root',str(root/'storage'),'--socket',str(path),
                      '--output',str(root/'out'),'--btrfs','btrfs','--mkfs','mkfs',
                      '--rsync','rsync','--apply-final']
                command = '' if mode == 'eof' else 'ABORT\n' if mode == 'invalid-command' else 'STOP\n'
                with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                     patch.object(asb_snapshot_guest,'SnapshotService',return_value=service), \
                     patch.object(asb_snapshot_guest,'export_snapshot_streams',side_effect=export), \
                     patch.object(asb_snapshot_guest,'unmount_when_idle',side_effect=lambda target:calls.append(['umount',target])), \
                     patch.object(asb_snapshot_guest.subprocess,'run',side_effect=lambda argv,**_kwargs:calls.append(argv)), \
                     patch.object(asb_snapshot_guest.sys,'stdin',io.StringIO(command)), \
                     patch.object(asb_snapshot_guest.sys,'stdout',io.StringIO()):
                    if mode == 'stop':
                        asb_snapshot_guest.main(args)
                    else:
                        with self.assertRaises(RuntimeError):asb_snapshot_guest.main(args)
                self.assertEqual([call for call in calls if call[0]=='umount'],[['umount',str(target)]])
                self.assertEqual(len([call for call in calls if call[0]=='rsync']),int(mode == 'stop'))
                self.assertEqual(closed,[True]);self.assertFalse(path.exists())
                if mode != 'stop':self.assertTrue(invalidated or mode == 'export-failure')

    def test_guest_rejects_recording_without_matching_root_manifest(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();mounted=root/'mounted';mounted.mkdir()
            baseline=root/'storage/filesystem/snapshots/snapshot-00000001'
            baseline.mkdir(parents=True);(baseline/'0').mkdir();(baseline/'1').mkdir()
            (baseline/'.asb-snapshot-roots.json').write_text(json.dumps(['/wrong','/tmp']))
            closed=[]
            class Workspace:
                def __init__(self,*_args):self.mountpoint=root
                def prepare(self,*_args,**_kwargs):return mounted
                def close(self):closed.append(True)
            args=['--target',str(root/'task'),'--extra-root',str(root/'temporary'),
                  '--root',str(root/'storage'),'--socket',str(root/'marker'),
                  '--output',str(root/'out'),'--btrfs','btrfs','--mkfs','mkfs',
                  '--rsync','rsync','--replay-archive',str(root/'archive')]
            # The supervisor owns creation of its storage directory.
            (root/'storage').rename(root/'prepared')
            def receive(_source,destination,_command):
                import shutil
                shutil.copytree(root/'prepared/filesystem/snapshots',destination)
                return []
            with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                 patch.object(asb_snapshot_guest,'receive_archive',side_effect=receive), \
                 patch.object(asb_snapshot_guest.subprocess,'run') as run:
                with self.assertRaisesRegex(ValueError,'does not match the configured roots'):
                    asb_snapshot_guest.main(args)
            run.assert_not_called();self.assertEqual(closed,[True])

    def test_guest_unmounts_first_root_if_second_mount_fails(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();mounted=root/'mounted';mounted.mkdir()
            target=root/'task';extra=root/'temporary';target.mkdir();extra.mkdir()
            closed=[];unmounted=[]
            class Workspace:
                def __init__(self,*_args):pass
                def prepare(self,*_args):return mounted
                def close(self):closed.append(True)
            calls=[]
            def mount(args,**_kwargs):
                calls.append(args)
                if len(calls)==2:raise subprocess.CalledProcessError(1,args)
            args=['--target',str(target),'--extra-root',str(extra),'--root',str(root/'storage'),
                  '--socket',str(root/'marker'),'--output',str(root/'out'),'--btrfs','btrfs',
                  '--mkfs','mkfs','--rsync','rsync']
            with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                 patch.object(asb_snapshot_guest,'unmount_when_idle',side_effect=unmounted.append), \
                 patch.object(asb_snapshot_guest.subprocess,'run',side_effect=mount):
                with self.assertRaises(subprocess.CalledProcessError):
                    asb_snapshot_guest.main(args)
            self.assertEqual(unmounted,[str(target)]);self.assertEqual(closed,[True])

    def test_unmount_waits_for_transient_busy_without_forcing(self):
        busy=OSError(errno.EBUSY, 'Device or resource busy', '/task')
        with patch.object(asb_snapshot_guest, 'unmount', side_effect=[busy, None]) as unmount, \
             patch.object(asb_snapshot_guest.time, 'sleep') as sleep:
            asb_snapshot_guest.unmount_when_idle('/task')
        self.assertEqual(unmount.call_count, 2)
        self.assertEqual(unmount.call_args.args[0], '/task')
        sleep.assert_called_once()

    def test_unmount_uses_the_in_process_linux_syscall(self):
        class Library:
            def __init__(self):
                self.umount2=lambda target, flags: calls.append((target,flags)) or 0
        calls=[]
        library=Library()
        with patch.object(asb_snapshot_guest.ctypes, 'CDLL', return_value=library) as cdll:
            asb_snapshot_guest.unmount('/task')
        cdll.assert_called_once_with(None, use_errno=True)
        self.assertEqual(calls,[(b'/task',0)])

    def test_unmount_does_not_retry_other_errors_or_unbounded_busy(self):
        denied=OSError(errno.EPERM, 'Operation not permitted', '/task')
        busy=OSError(errno.EBUSY, 'Device or resource busy', '/task')
        for error, times in ((denied, [0, 1]), (busy, [0, 26])):
            with self.subTest(errno=error.errno), \
                 patch.object(asb_snapshot_guest, 'unmount', side_effect=error) as unmount, \
                 patch.object(asb_snapshot_guest.time, 'monotonic', side_effect=times), \
                 patch.object(asb_snapshot_guest.time, 'sleep') as sleep, \
                 patch.object(asb_snapshot_guest.sys, 'stderr', io.StringIO()):
                with self.assertRaises(OSError):
                    asb_snapshot_guest.unmount_when_idle('/task')
                self.assertEqual(unmount.call_count, 1)
                sleep.assert_not_called()

    def test_snapshot_cleanup_keeps_the_original_execution_failure(self):
        def fail():
            raise RuntimeError('snapshot replay did not settle')
        owner=SimpleNamespace(close=fail)
        with self.assertRaisesRegex(RuntimeError, 'agent launch failed; snapshot cleanup also failed: snapshot replay did not settle'):
            settle_on_exit(owner, RuntimeError, RuntimeError('agent launch failed'), None)
        with self.assertRaisesRegex(RuntimeError, 'snapshot replay did not settle'):
            settle_on_exit(owner, None, None, None)
        self.assertFalse(settle_on_exit(SimpleNamespace(close=lambda:None), RuntimeError, RuntimeError('original'), None))

    def test_guest_abort_then_exit_stack_preserves_original_failure(self):
        process=subprocess.Popen([sys.executable,'-c','import sys; sys.stdin.buffer.read()'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        supervisor=object.__new__(GuestSnapshot)
        supervisor.process=process;supervisor.log=io.BytesIO()
        try:
            with self.assertRaisesRegex(ExecutionError,'environment probe failed') as caught:
                with ExitStack() as stack:
                    stack.push(lambda exc_type,exc,tb:settle_on_exit(supervisor,exc_type,exc,tb))
                    try:
                        raise ExecutionError('environment probe failed')
                    except BaseException:
                        supervisor.abort()
                        raise
            self.assertNotIn('cleanup also failed',str(caught.exception))
            self.assertIsNone(supervisor.process)
            self.assertIsNotNone(process.poll())
        finally:
            if process.poll() is None:
                process.kill();process.wait()
            process.stdout.close()

    def test_guest_interruption_aborts_without_normal_snapshot_finalization(self):
        process=subprocess.Popen([sys.executable,'-c','import sys; sys.stdin.buffer.read()'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        supervisor=object.__new__(GuestSnapshot)
        supervisor.process=process;supervisor.log=io.BytesIO()
        try:
            with patch.object(supervisor, 'close', side_effect=AssertionError('normal finalization')):
                with self.assertRaisesRegex(ExecutionError,'agent completion was not confirmed'):
                    with ExitStack() as stack:
                        stack.push(lambda exc_type,exc,tb:settle_on_exit(supervisor,exc_type,exc,tb))
                        raise ExecutionError('agent completion was not confirmed')
            self.assertIsNone(supervisor.process)
            self.assertIsNotNone(process.poll())
            self.assertTrue(supervisor.log.closed)
        finally:
            if process.poll() is None:
                process.kill();process.wait()
            process.stdout.close()

    def test_guest_supervisor_uses_automatic_capacity_by_default(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);container=SimpleNamespace(id='fixture-container', reload=lambda:None,
                attrs={'State':{'Running':True,'Pid':42,'StartedAt':'fixture'}})
            task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=container))
            process=SimpleNamespace(stdout=io.BytesIO(b'READY\n'))
            tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                   'python3':'/opt/asb-private/tools/python3/python3'}
            with patch('asb_snapshot_control.upload'), \
                 patch('asb_snapshot_control.capture_mutation_baseline',return_value={}), \
                 patch('asb_snapshot_control.runtime_identity',return_value={'schema_version':1,'digest':'0'*64,'bytes':0,'nodes':0}), \
                 patch('asb_snapshot_control.selectors.DefaultSelector') as selectors, \
                 patch('asb_snapshot_control.subprocess.Popen',return_value=process) as popen:
                selectors.return_value.__enter__.return_value.select.return_value=[True]
                supervisor=GuestSnapshot(task,tools,(0,0),['docker'],time.monotonic()+5)
            self.assertNotIn('--size',popen.call_args.args[0])
            args=popen.call_args.args[0]
            index=args.index('env')
            self.assertEqual(args[index:index+7],['env','-i','PATH=/usr/sbin:/usr/bin:/sbin:/bin',tools['python3'],'-B','-S',
                                                  '/opt/asb-private/asb_snapshot_guest.py'])
            supervisor.log.close()

    def test_guest_supervisor_forwards_extra_roots(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);container=SimpleNamespace(id='fixture-container', reload=lambda:None,
                attrs={'State':{'Running':True,'Pid':42,'StartedAt':'fixture'}})
            task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=container))
            process=SimpleNamespace(stdout=io.BytesIO(b'READY\n'))
            tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                   'python3':'/opt/asb-private/tools/python3/python3'}
            with patch('asb_snapshot_control.upload'), \
                 patch('asb_snapshot_control.capture_mutation_baseline',return_value={}), \
                 patch('asb_snapshot_control.runtime_identity',return_value={'schema_version':1,'digest':'0'*64,'bytes':0,'nodes':0}), \
                 patch('asb_snapshot_control.selectors.DefaultSelector') as selectors, \
                 patch('asb_snapshot_control.subprocess.Popen',return_value=process) as popen:
                selectors.return_value.__enter__.return_value.select.return_value=[True]
                supervisor=GuestSnapshot(task,tools,(0,0),['docker'],time.monotonic()+5,extra_roots=['/tmp','/var/tmp'],target='/workspace/task')
            args=popen.call_args.args[0]
            self.assertEqual(args[args.index('--target')+1], '/workspace/task')
            self.assertEqual([args[i+1] for i,value in enumerate(args) if value=='--extra-root'],['/tmp','/var/tmp'])
            supervisor.log.close()

    def test_native_snapshot_mutation_audit_accepts_only_captured_or_private_paths(self):
        before={PurePosixPath('/opt/asb-private/bootstrap'): 'A'}
        after={**before, PurePosixPath('/app/solution.py'): 'A',
               PurePosixPath('/tmp/agent-state'): 'C',
               PurePosixPath('/asb-snapshot-storage/stream'): 'A'}
        self.assertEqual(uncaptured_mutations(before, after, ['/app', '/tmp']), [])

    def test_native_snapshot_mutation_audit_rejects_uncaptured_system_state(self):
        before={PurePosixPath('/opt/asb-private/bootstrap'): 'A'}
        after={**before, PurePosixPath('/usr/local/lib/task-package'): 'A'}
        self.assertEqual(uncaptured_mutations(before, after, ['/app']),
                         [PurePosixPath('/usr/local/lib/task-package')])

    def test_typed_entry_audit_scope_does_not_authorize_siblings(self):
        after={PurePosixPath('/run/adduser'): 'C',PurePosixPath('/run/other'): 'A'}
        self.assertEqual(uncaptured_mutations({},after,['/app','/run/adduser']),
                         [PurePosixPath('/run/other')])

    def test_swe_font_cache_roots_capture_changes_without_allowing_other_system_writes(self):
        roots=['/testbed','/tmp','/opt/miniconda3','/usr/share/texmf/fonts','/var/cache/fontconfig']
        records=[('C',PurePosixPath('/usr')),('C',PurePosixPath('/usr/share')),
                 ('C',PurePosixPath('/usr/share/texmf')),
                 ('A',PurePosixPath('/usr/share/texmf/fonts/opentype/public/lm/.uuid')),
                 ('C',PurePosixPath('/var')),('C',PurePosixPath('/var/cache')),
                 ('A',PurePosixPath('/var/cache/fontconfig/new.cache'))]
        with patch('asb_snapshot_control._container_mutations',return_value=iter(records)):
            require_captured_container_state(['docker'],'fixture',roots,'changed',{})
        records.append(('A',PurePosixPath('/usr/local/unrelated')))
        with patch('asb_snapshot_control._container_mutations',return_value=iter(records)), \
             self.assertRaisesRegex(ExecutionError,'outside its captured roots'):
            require_captured_container_state(['docker'],'fixture',roots,'changed',{})

    def test_native_snapshot_mutation_audit_rejects_malformed_docker_output(self):
        with self.assertRaisesRegex(ExecutionError,'invalid container state'):
            _parse_mutation_line(b'X relative-path')

    def test_native_snapshot_mutation_audit_streams_large_allowed_output_without_buffering_it(self):
        real_popen = subprocess.Popen
        def large_allowed(*_args, **kwargs):
            return real_popen([sys.executable, '-c',
                               'import sys;sys.stdout.buffer.write(b"A /opt/asb-project/.asb-cache/npm/package\\n"*75000)'],
                              stdin=kwargs['stdin'], stdout=kwargs['stdout'], stderr=kwargs['stderr'],
                              close_fds=kwargs['close_fds'], env=kwargs['env'])
        with patch('asb_snapshot_control.subprocess.Popen',side_effect=large_allowed):
            baseline=capture_mutation_baseline(['docker'],'fixture',['/app'])
            require_captured_container_state(['docker'],'fixture',['/app'],'changed',baseline)

    def test_native_snapshot_mutation_audit_rejects_an_oversized_record(self):
        with self.assertRaisesRegex(ExecutionError,'could not inspect'):
            _parse_mutation_line(b'A /app/'+b'x'*(16*1024+1))

    def test_native_snapshot_mutation_audit_accepts_asb_staging_and_gate_parent_markers(self):
        records=[
            ('C',PurePosixPath('/opt')),
            ('A',PurePosixPath('/opt/asb-project/.asb-cache/npm/package')),
            ('A',PurePosixPath('/opt/asb-runtime/asb')),
            ('C',PurePosixPath('/tmp')),
            ('A',PurePosixPath('/tmp/.asb-gate-release-0123456789abcdef0123456789abcdef')),
            ('C',PurePosixPath('/run')),
            ('A',PurePosixPath('/run/mount')),
        ]
        with patch('asb_snapshot_control._container_mutations',return_value=iter(records)):
            require_captured_container_state(['docker'],'fixture',['/app'],'changed',{})

    def test_native_snapshot_mutation_audit_rejects_unscoped_task_state_while_streaming(self):
        records=iter([('A',PurePosixPath('/usr/local/lib/task-package'))])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            with self.assertRaisesRegex(ExecutionError,'outside its captured roots'):
                require_captured_container_state(['docker'],'fixture',['/app'],'changed',{})

    def test_native_snapshot_mutation_audit_rejects_non_gate_tmp_state(self):
        records=iter([('A',PurePosixPath('/tmp/task-state'))])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            with self.assertRaisesRegex(ExecutionError,'outside its captured roots'):
                require_captured_container_state(['docker'],'fixture',['/app'],'changed',{})

    def test_native_snapshot_mutation_audit_rejects_tmp_parent_without_gate_child(self):
        records=iter([('C',PurePosixPath('/tmp'))])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            with self.assertRaisesRegex(ExecutionError,'outside its captured roots'):
                require_captured_container_state(['docker'],'fixture',['/app'],'changed',{})

    def test_native_snapshot_mutation_audit_defers_staged_runtime_state_to_identity_seal(self):
        baseline={PurePosixPath('/opt/asb-project/.asb-tools/pi/launcher'):'A'}
        records=iter([
            ('A',PurePosixPath('/opt/asb-project/.asb-tools/pi/launcher')),
            ('A',PurePosixPath('/opt/asb-project/.asb-tools/pi/agent-created-state')),
        ])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            require_captured_container_state(['docker'],'fixture',['/app'],'changed',baseline)

    def test_native_snapshot_mutation_audit_allows_only_declared_volatile_runtime_state(self):
        records=iter([
            ('A',PurePosixPath('/opt/asb-private/attempt/agent-result.json')),
            ('A',PurePosixPath('/opt/asb-private/agent-state/pi/config/session.json')),
        ])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            require_captured_container_state(['docker'],'fixture',['/app'],'changed',{})

    def test_native_snapshot_runtime_identity_rejects_a_changed_staged_file(self):
        baseline={'schema_version':1,'digest':'0'*64,'bytes':1,'nodes':1}
        changed={'schema_version':1,'digest':'1'*64,'bytes':1,'nodes':1}
        with patch('asb_snapshot_control.runtime_identity',return_value=changed):
            with self.assertRaisesRegex(ExecutionError,'changed ASB staged runtime'):
                require_runtime_identity(['docker'],'fixture',baseline,b'k'*32)

    def test_native_snapshot_runtime_identity_witness_is_private_and_bounded(self):
        baseline={'schema_version':1,'digest':'0'*64,'bytes':1,'nodes':1}
        witness={'members': {'/opt/asb-project/secret-state': b'old'},
                 'name_bytes': 29, 'complete': True}
        changed={'schema_version':1,'digest':'1'*64,'bytes':1,'nodes':1}
        def observed(_command, _container, _key, current):
            current.update({'members': {'/opt/asb-project/secret-state': b'new'},
                            'name_bytes': 29, 'complete': True})
            return changed
        private_log=io.StringIO()
        with patch('asb_snapshot_control.runtime_identity',side_effect=observed), \
             patch('asb_snapshot_control.sys.stderr',private_log):
            with self.assertRaisesRegex(ExecutionError,'changed ASB staged runtime') as caught:
                require_runtime_identity(['docker'],'fixture',baseline,b'k'*32,witness)
        self.assertNotIn('/opt/asb-project/secret-state',str(caught.exception))
        self.assertIn('ASB_SNAPSHOT_IDENTITY_WITNESS',private_log.getvalue())
        self.assertIn('/opt/asb-project/secret-state',private_log.getvalue())
        self.assertLessEqual(len(private_log.getvalue()),2048)

    def test_native_snapshot_runtime_identity_witness_refuses_to_list_over_bound_state(self):
        baseline={'schema_version':1,'digest':'0'*64,'bytes':1,'nodes':1}
        witness={'members': {}, 'name_bytes': 0, 'complete': False}
        changed={'schema_version':1,'digest':'1'*64,'bytes':1,'nodes':1}
        private_log=io.StringIO()
        with patch('asb_snapshot_control.runtime_identity',return_value=changed), \
             patch('asb_snapshot_control.sys.stderr',private_log):
            with self.assertRaisesRegex(ExecutionError,'changed ASB staged runtime'):
                require_runtime_identity(['docker'],'fixture',baseline,b'k'*32,witness)
        self.assertIn('"reason":"bounded"',private_log.getvalue())
        self.assertNotIn('secret-state',private_log.getvalue())

    def test_native_snapshot_runtime_identity_witness_line_has_a_fixed_small_bound(self):
        baseline={'schema_version':1,'digest':'0'*64,'bytes':1,'nodes':1}
        paths=[f'/opt/asb-project/{index}-'+'x'*500 for index in range(16)]
        witness={'members': {path: b'old' for path in paths}, 'name_bytes': 0, 'complete': True}
        changed={'schema_version':1,'digest':'1'*64,'bytes':1,'nodes':1}
        private_log=io.StringIO()
        def observed(_command, _container, _key, current):
            current.update({'members': {path: b'new' for path in paths},
                            'name_bytes': 0, 'complete': True})
            return changed
        with patch('asb_snapshot_control.runtime_identity',side_effect=observed), \
             patch('asb_snapshot_control.sys.stderr',private_log):
            with self.assertRaises(ExecutionError):
                require_runtime_identity(['docker'],'fixture',baseline,b'k'*32,witness)
        self.assertLessEqual(len(private_log.getvalue().encode()), 2048)

    def test_native_snapshot_runtime_identity_witness_ignores_outside_root_alias(self):
        witness=asb_snapshot_control._new_identity_witness()
        name, digest=asb_snapshot_control._witness_member(witness,b'k'*32,'/opt/asb-project',
                                                           SimpleNamespace(name='.'))
        self.assertIsNone(name)
        self.assertIsNone(digest)
        self.assertEqual(witness['members'],{})
        self.assertEqual(witness['name_bytes'],0)

    def test_native_snapshot_runtime_identity_uses_one_attempt_key_at_settlement(self):
        identity={'schema_version':1,'digest':'0'*64,'bytes':1,'nodes':1}
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            process=SimpleNamespace(communicate=lambda *_args,**_kwargs:(b'SAVED\n',b''),
                                    returncode=0,poll=lambda:0)
            supervisor=object.__new__(GuestSnapshot)
            supervisor.process=process;supervisor.replay=False;supervisor.mutation_baseline={}
            supervisor.runtime_identity=identity;supervisor.runtime_identity_key=b'k'*32
            supervisor.runtime_identity_witness={'members':{},'name_bytes':0,'complete':True}
            supervisor.roots=('/app',);supervisor.docker_command=['docker']
            storage=root/'storage';(storage/'snapshot-streams').mkdir(parents=True)
            supervisor.task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=SimpleNamespace(id='fixture-container'),snapshot_storage=storage))
            supervisor.log=(root/'snapshot-supervisor.log').open('wb')
            with patch('asb_snapshot_control.require_captured_container_state'), \
                 patch('asb_snapshot_control.require_runtime_identity') as verify:
                supervisor.close()
        verify.assert_called_once_with(['docker'],'fixture-container',identity,b'k'*32,
                                       supervisor.runtime_identity_witness)

    def test_native_snapshot_runtime_identity_is_stable_for_the_same_controller_key(self):
        with patch('asb_snapshot_control._archive_identity',return_value=(b'x'*32,1,1)) as archive:
            first=runtime_identity(['docker'],'fixture',b'k'*32)
            self.assertEqual(runtime_identity(['docker'],'fixture',b'k'*32), first)
            self.assertEqual((first['bytes'],first['nodes']),(3,3))
        self.assertEqual(archive.call_args.args[4], asb_snapshot_control._VOLATILE_RUNTIME_ROOTS)

    def test_native_snapshot_identity_excludes_volatile_nodes_but_still_bounds_them(self):
        def entry(name):
            return SimpleNamespace(name=name,mode=0o600,linkname='',isdir=lambda:False,
                                   isfile=lambda:True,issym=lambda:False,islnk=lambda:False)
        class Archive:
            def __init__(self, entries): self.entries=entries
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def __iter__(self): return iter(self.entries)
            def extractfile(self, _entry): return io.BytesIO(b'x')
        def identity(entries):
            process=SimpleNamespace(stdout=io.BytesIO(),wait=lambda timeout:0,poll=lambda:0)
            with patch('asb_snapshot_control.subprocess.Popen',return_value=process), \
                 patch('asb_snapshot_control.tarfile.open',return_value=Archive(entries)):
                return asb_snapshot_control._archive_identity(
                    ['docker'],'fixture','/opt/asb-private',b'k'*32,volatile)
        volatile=(PurePosixPath('/opt/asb-private/attempt'),)
        baseline=identity([entry('asb-private/attempt/session')])
        changed_volatile=identity([entry('asb-private/attempt/session'),
                                   entry('asb-private/attempt/result')])
        nonvolatile=identity([entry('asb-private/attempt/session'),
                              entry('asb-private/tools/state')])
        _digest, bytes_count, nodes=changed_volatile
        self.assertEqual((bytes_count,nodes),(0,0))
        self.assertEqual(baseline,changed_volatile)
        self.assertNotEqual(baseline,nonvolatile)
        process=SimpleNamespace(stdout=io.BytesIO(),wait=lambda timeout:0,poll=lambda:0)
        with patch('asb_snapshot_control._IDENTITY_NODE_LIMIT',1), \
             patch('asb_snapshot_control.subprocess.Popen',return_value=process), \
             patch('asb_snapshot_control.tarfile.open',return_value=Archive([
                 entry('asb-private/attempt/session'),entry('asb-private/attempt/result')])):
            with self.assertRaisesRegex(ExecutionError,'could not be inspected'):
                asb_snapshot_control._archive_identity(['docker'],'fixture','/opt/asb-private',b'k'*32,volatile)

    def test_native_snapshot_mutation_audit_rejects_foreign_readiness_state(self):
        records=iter([('A',PurePosixPath('/usr/local/lib/task-package'))])
        with patch('asb_snapshot_control._container_mutations',return_value=records):
            with self.assertRaisesRegex(ExecutionError,'begins with state outside its captured roots'):
                capture_mutation_baseline(['docker'],'fixture',['/app'])

    def test_native_snapshot_mutation_audit_bounds_the_readiness_baseline(self):
        records=iter([
            ('A',PurePosixPath('/opt/asb-project/.asb-tools/pi/one')),
            ('A',PurePosixPath('/opt/asb-project/.asb-tools/pi/two')),
        ])
        with patch('asb_snapshot_control._DIFF_RECORD_LIMIT',1), \
             patch('asb_snapshot_control._container_mutations',return_value=records):
            with self.assertRaisesRegex(ExecutionError,'record bound'):
                capture_mutation_baseline(['docker'],'fixture',['/app'])

    def test_guest_snapshot_settlement_rejects_uncaptured_mutations(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            process=SimpleNamespace(communicate=lambda *_args,**_kwargs:(b'SAVED\n',b''),
                                    returncode=0,poll=lambda:0)
            supervisor=object.__new__(GuestSnapshot)
            supervisor.process=process
            supervisor.replay=False
            supervisor.mutation_baseline={}
            supervisor.roots=('/app',)
            supervisor.docker_command=['docker']
            supervisor.task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=SimpleNamespace(id='fixture-container')))
            supervisor.log=(root/'snapshot-supervisor.log').open('wb')
            with patch('asb_snapshot_control.require_captured_container_state',side_effect=ExecutionError('outside its captured roots')):
                with self.assertRaisesRegex(ExecutionError,'outside its captured roots'):
                    supervisor.close()

    def test_guest_snapshot_rejects_uncaptured_state_at_recording_readiness(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);container=SimpleNamespace(id='fixture-container', reload=lambda:None,
                attrs={'State':{'Running':True,'Pid':42,'StartedAt':'fixture'}})
            task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=container))
            process=SimpleNamespace(stdout=io.BytesIO(b'READY\n'),poll=lambda:0)
            tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync',
                   'python3':'/opt/asb-private/tools/python3/python3'}
            with patch('asb_snapshot_control.upload'), \
                 patch('asb_snapshot_control.capture_mutation_baseline',side_effect=ExecutionError('begins with state outside its captured roots')) as audit, \
                 patch('asb_snapshot_control.selectors.DefaultSelector') as selectors, \
                 patch('asb_snapshot_control.subprocess.Popen',return_value=process):
                selectors.return_value.__enter__.return_value.select.return_value=[True]
                with self.assertRaisesRegex(ExecutionError,'begins with state outside its captured roots'):
                    GuestSnapshot(task,tools,(0,0),['docker'],time.monotonic()+5)
            audit.assert_called_once_with(['docker'],'fixture-container',('/testbed',))

    def test_guest_supervisor_requires_staged_project_python_before_start(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);container=SimpleNamespace(id='fixture-container')
            task=SimpleNamespace(artifacts=root,workspace=SimpleNamespace(container=container))
            tools={'btrfs':'/btrfs','mkfs.btrfs':'/mkfs','rsync':'/rsync','python3':'/usr/bin/python3'}
            with patch('asb_snapshot_control.subprocess.Popen') as popen:
                with self.assertRaisesRegex(ExecutionError, 'project Python'):
                    GuestSnapshot(task,tools,(0,0),['docker'],time.monotonic()+5)
            popen.assert_not_called()

    def test_replay_apply_witness_preserves_ordinal_and_sequence(self):
        witness=ReplayApplyWitness();applied=[]
        service=SnapshotReplay([('pi-7',2),('opencode-3',3),('legacy',4)],applied.append,witness=witness)
        for alias in ('pi-7','opencode-3','legacy'):
            service.marker('end',alias)
        service.finish();receipt=witness.snapshot()
        self.assertEqual(applied,[2,3,4])
        self.assertFalse(receipt['causal_attribution'])
        self.assertEqual(receipt['scope'],'snapshot-apply-only')
        self.assertEqual(receipt['dropped'],0)
        self.assertEqual([(event['phase'],event['snapshot_sequence'],event['native_ordinal_candidate'])
                          for event in receipt['events']],
                         [('begin',2,7),('end',2,7),('begin',3,3),('end',3,3),
                          ('begin',4,None),('end',4,None)])
        self.assertTrue(all(event['identity_source']=='userspace-unverified' for event in receipt['events']))
        self.assertTrue(all(event['clock_domain']=='supervisor-monotonic-unverified' for event in receipt['events']))
        self.assertNotIn('legacy',json.dumps(receipt))

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_preexec_rendezvous_identifies_live_child(self):
        observations=[]
        class Marker:
            def observe(self,*args):observations.append(('apply',args))
            def observe_launch(self,alias,sequence,pid,ticks,nonce):
                self.assert_nonce(nonce)
                self.assert_live(pid,ticks)
                observations.append(('launch',(alias,sequence,pid,ticks)))
            def assert_nonce(self,nonce):
                if not 0 < nonce <= 0xffffffffffffffff:raise AssertionError('missing nonce')
            def assert_live(self,pid,ticks):
                with open(f'/proc/{pid}/stat',encoding='ascii') as stream:
                    self_ticks=int(stream.read().rsplit(')',1)[1].split()[19])
                if self_ticks != ticks:raise AssertionError('generation changed')
            def close(self):pass
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c','pass'])
            service=SnapshotReplay([('pi-7',2)],applier,kernel_marker=Marker())
            service.marker('end','pi-7');service.finish()
            self.assertEqual([kind for kind,_ in observations],['apply','launch','apply'])
            self.assertEqual(observations[1][1][:2],('pi-7',2))
            self.assertEqual(service.kernel_marker_failures,0)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open') and shutil.which('cc'), 'Linux pidfds and C compiler required')
    def test_snapshot_sync_with_child_marker_context_runs_command(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            marker_bytes=asb_snapshot_control._build_marker_library(root)
            fd=asb_replay_kernel_marker.open_sealed_marker(marker_bytes)
            marker=asb_replay_kernel_marker.ReplayKernelMarker(fd,b'1'*16)
            try:
                applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                    'from pathlib import Path; Path('+repr(str(output))+').touch()'])
                service=SnapshotReplay([('pi-7',2)],applier,kernel_marker=marker)
                service.marker('end','pi-7');service.finish()
                self.assertTrue(output.exists())
                self.assertEqual(service.kernel_marker_failures,0)
            finally:
                marker.close();os.close(fd)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_preexec_missing_receipt_releases_child(self):
        class Marker:
            def observe(self,*_args):pass
            def observe_launch(self,*_args):raise AssertionError('unexpected launch')
            def close(self):pass
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c','pass'])
            service=SnapshotReplay([('opencode-1',2)],applier,kernel_marker=Marker())
            with patch('asb_snapshot_service._launch_rendezvous',return_value=None):
                self.assertEqual(service.marker('end','opencode-1'),2)
            service.finish()

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_preexec_rejects_wrong_child_and_closes_pidfd(self):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
        error_read,error_write=os.pipe2(os.O_CLOEXEC)
        process=subprocess.Popen([sys.executable,'-B','-S',str(ROOT/'assets/benchmarks/asb_snapshot_launch.py'),
                                  str(child.fileno()),str(error_write),'-1','0','0','0','0',sys.executable,'-c','pass'],
                                 pass_fds=(child.fileno(),error_write),
                                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close();os.close(error_write)
        try:
            self.assertIsNone(asb_snapshot_service._launch_rendezvous(parent,process.pid+1,os.urandom(16)))
        finally:
            parent.close();os.close(error_read)
        self.assertEqual(process.wait(timeout=5),0)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open') and shutil.which('cc'), 'Linux pidfds and C compiler required')
    def test_snapshot_sync_child_marker_requires_explicit_parent_ack(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory); output=root/'marker'; library=root/'marker.so'
            source=root/'marker.c'
            source.write_text('#include <stdlib.h>\n#include <stdio.h>\n'
                              'void asb_replay_child_marker(unsigned long a,unsigned long b,unsigned long c,unsigned long d,unsigned long nonce) '
                              '{FILE *f=fopen(getenv("ASB_TEST_MARKER"),"w");if(f){fprintf(f,"%lu",nonce);fclose(f);}}\n')
            subprocess.run(['cc','-shared','-fPIC',str(source),'-o',str(library)],check=True)
            marker_fd=os.open(library,os.O_RDONLY | os.O_CLOEXEC)
            try:
                for response,expected in [(b'OK',True),(b'NO',False),(b'',False)]:
                    if output.exists():output.unlink()
                    parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                    parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
                    error_read,error_write=os.pipe2(os.O_CLOEXEC)
                    process=subprocess.Popen([sys.executable,'-B','-S',str(ROOT/'assets/benchmarks/asb_snapshot_launch.py'),
                                              str(child.fileno()),str(error_write),str(marker_fd),'1','2','3','4',sys.executable,'-c','pass'],
                                             pass_fds=(child.fileno(),error_write,marker_fd),
                                             env={**os.environ,'ASB_TEST_MARKER':str(output)},
                                             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    child.close();os.close(error_write)
                    try:
                        challenge=bytes.fromhex('0123456789abcdef0123456789abcdef')
                        witness=asb_snapshot_service._launch_rendezvous(parent,process.pid,challenge)
                        self.assertIsNotNone(witness)
                        _,pidfd=witness
                        os.close(pidfd)
                        if response:parent.send(response)
                    finally:
                        parent.close();os.close(error_read)
                    self.assertEqual(process.wait(timeout=5),0)
                    self.assertEqual(output.exists(),expected)
                    if expected:
                        self.assertEqual(output.read_text(),str(int.from_bytes(challenge[:8],'big')))
            finally:os.close(marker_fd)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_preexec_preserves_command_failure(self):
        class Marker:
            def observe(self,*_args):pass
            def observe_launch(self,*_args):pass
            def close(self):pass
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c','exit(9)'])
            service=SnapshotReplay([('pi-1',2)],applier,kernel_marker=Marker())
            with self.assertRaisesRegex(RuntimeError,'exited with status 9'):
                service.marker('end','pi-1')
            self.assertEqual(applier.previous,1)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_observer_timeout_is_not_preexec_proof(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                'from pathlib import Path; Path('+repr(str(output))+').touch()'])
            seen=[]
            def slow_marker(_context,_sequence,pid,_ticks,_nonce):
                time.sleep(2.5)
                seen.append(output.exists())
                # The child may already have executed, but its pidfd stays open
                # throughout this callback.
                self.assertTrue(any('Pid:\t'+str(pid) in Path('/proc/self/fdinfo',fd).read_text()
                                    for fd in os.listdir('/proc/self/fd')
                                    if Path('/proc/self/fdinfo',fd).exists()))
            applier.launch_context='pi-1';applier.launch_marker=slow_marker
            applier(2)
            self.assertEqual(seen,[True])

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_observer_preserves_missing_executable_errno(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[str(root/'missing')])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            with self.assertRaisesRegex(RuntimeError,'could not start \\(errno 2\\)'):
                applier(2)
            self.assertEqual(applier.previous,1)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_late_exec_error_retains_errno(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[str(root/'missing')])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:time.sleep(2.5)
            with self.assertRaisesRegex(RuntimeError,'could not start \\(errno 2\\)'):
                applier(2)
            self.assertEqual(applier.previous,1)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_late_permission_error_retains_errno(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';program=root/'no-exec'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir();program.write_text('#!/bin/sh\nexit 0\n');program.chmod(0o600)
            applier=SnapshotApplier(store,workspace,[str(program)])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:time.sleep(2.5)
            with self.assertRaisesRegex(RuntimeError,'could not start \\(errno 13\\)'):
                applier(2)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_observer_setup_failure_falls_back(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                'from pathlib import Path; Path('+repr(str(output))+').touch()'])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            with patch('asb_snapshot_service.socket.socketpair',side_effect=OSError('unavailable')):
                applier(2)
            self.assertTrue(output.exists())

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_failed_observer_releases_child(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                'from pathlib import Path; Path('+repr(str(output))+').touch()'])
            def failing_marker(*_):raise RuntimeError('observer failed')
            applier.launch_context='pi-1';applier.launch_marker=failing_marker
            applier(2)
            self.assertTrue(output.exists())

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_wrapper_launch_failure_falls_back_once(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                'from pathlib import Path; Path('+repr(str(output))+').touch()'])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            popen=subprocess.Popen
            def unavailable_wrapper(args, *rest, **kwargs):
                if any(str(arg).startswith('/proc/self/fd/') for arg in args):raise FileNotFoundError(2,'missing helper')
                return popen(args,*rest,**kwargs)
            with patch('asb_snapshot_service.subprocess.Popen',side_effect=unavailable_wrapper):
                applier(2)
            self.assertTrue(output.exists())

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_unreadable_helper_falls_back(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';output=root/'executed'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c',
                'from pathlib import Path; Path('+repr(str(output))+').touch()'])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            original_open=os.open
            def unavailable(path,*args,**kwargs):
                if str(path).endswith('asb_snapshot_launch.py'):raise PermissionError(13,'unreadable')
                return original_open(path,*args,**kwargs)
            with patch('asb_snapshot_service.os.open',side_effect=unavailable):
                applier(2)
            self.assertTrue(output.exists())

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_observer_preserves_permission_errno(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace';program=root/'no-exec'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir();program.write_text('#!/bin/sh\nexit 0\n');program.chmod(0o600)
            applier=SnapshotApplier(store,workspace,[str(program)])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            with self.assertRaisesRegex(RuntimeError,'could not start \\(errno 13\\)'):
                applier(2)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_observer_error_pipe_timeout_is_bounded(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,[sys.executable,'-c','pass'])
            applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
            original=asb_snapshot_service.select.select
            with patch('asb_snapshot_service.select.select',side_effect=lambda r,w,x,t:([],[],[]) if t==2 else original(r,w,x,t)):
                applier(2)
            self.assertEqual(applier.previous,2)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os,'pidfd_open'), 'Linux pidfds required')
    def test_snapshot_sync_retained_pipe_writer_preserves_result_without_waiting(self):
        # A separate holder duplicates the same writer a faulty descendant
        # could retain, but stays under the test's explicit cleanup control.
        original_pipe=os.pipe2
        for missing in (True,False):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                root=Path(directory);store=root/'store';workspace=root/'workspace'
                workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
                (store/'snapshot-00000002').mkdir()
                command=[str(root/'missing')] if missing else [sys.executable,'-c','exit(9)']
                applier=SnapshotApplier(store,workspace,command)
                applier.launch_context='pi-1';applier.launch_marker=lambda *_:None
                holders=[]
                def retained_writer(flags):
                    read_fd,write_fd=original_pipe(flags)
                    holders.append(os.dup(write_fd))
                    return read_fd,write_fd
                try:
                    start=time.monotonic()
                    with patch('asb_snapshot_service.os.pipe2',side_effect=retained_writer):
                        expected='could not start \\(errno 2\\)' if missing else 'exited with status 9'
                        with self.assertRaisesRegex(RuntimeError,expected):applier(2)
                    self.assertLess(time.monotonic()-start,5)
                    self.assertEqual(applier.previous,1)
                    self.assertEqual(len(holders),1)
                finally:
                    for fd in holders:os.close(fd)

    def test_replay_apply_witness_orders_overlapping_markers(self):
        witness=ReplayApplyWitness();waiting=threading.Event()
        service=SnapshotReplay([('pi-4',2),('pi-1',3)],lambda _:None,witness=witness)
        wait=service.changed.wait
        def observed_wait(timeout=None):
            waiting.set();return wait(timeout)
        with patch.object(service.changed,'wait',side_effect=observed_wait):
            with ThreadPoolExecutor(max_workers=1) as pool:
                later=pool.submit(service.marker,'end','pi-1')
                self.assertTrue(waiting.wait(2))
                self.assertEqual(service.marker('end','pi-4'),2)
                self.assertEqual(later.result(timeout=2),3)
        service.finish()
        self.assertEqual([event['native_ordinal_candidate'] for event in witness.snapshot()['events']],
                         [4,4,1,1])

    def test_replay_apply_witness_is_bounded_and_fail_open(self):
        witness=ReplayApplyWitness(limit=1)
        service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=witness)
        self.assertEqual(service.marker('end','pi-1'),2);service.finish()
        self.assertEqual((len(witness.events),witness.dropped),(1,1))
        witness.dropped=asb_snapshot_service.MAX_REPLAY_WITNESS_DROPPED
        witness.observe('end','pi-1',2)
        self.assertTrue(witness.snapshot()['dropped_saturated'])
        class Broken:
            def observe(self,*_args):raise OSError('unavailable')
        service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=Broken())
        self.assertEqual(service.marker('end','pi-1'),2);service.finish()
        self.assertEqual(service.witness_failures,1)
        self.assertIsNone(service.witness)
        for limit in (-1,True,asb_snapshot_service.MAX_REPLAY_WITNESS_EVENTS+1):
            with self.assertRaises(ValueError):ReplayApplyWitness(limit)

    def test_replay_apply_witness_reports_apply_failure_without_changing_it(self):
        witness=ReplayApplyWitness()
        def fail(_):raise RuntimeError('apply failed')
        service=SnapshotReplay([('pi-0',2)],fail,witness=witness)
        with self.assertRaisesRegex(RuntimeError,'apply failed'):service.marker('end','pi-0')
        self.assertEqual([event['outcome'] for event in witness.events],[None,'failed'])
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):service.finish()

    def test_replay_witness_receipt_is_exclusive_and_retained(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);storage=root/'storage';storage.mkdir();artifacts=root/'artifacts';artifacts.mkdir()
            witness=ReplayApplyWitness();service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=witness)
            service.marker('end','pi-1');service.finish()
            source=storage/asb_snapshot_service.REPLAY_WITNESS_NAME
            asb_snapshot_service.publish_replay_witness(source,service)
            receipt=json.loads(source.read_text())
            self.assertFalse(receipt['causal_attribution']);self.assertEqual(receipt['observer_failures'],0)
            self.assertEqual(source.stat().st_mode & 0o777,0o600)
            asb_snapshot_service.publish_replay_witness(source,service)
            self.assertEqual(json.loads(source.read_text()),receipt)
            task=SimpleNamespace(workspace=SimpleNamespace(snapshot_storage=storage),artifacts=artifacts)
            asb_snapshot_control.retain_replay_witness(task)
            target=artifacts/asb_snapshot_service.REPLAY_WITNESS_NAME
            retained=json.loads(target.read_text())
            self.assertEqual(retained['custody'],'untrusted-task-writable-storage')
            self.assertFalse(retained['supervisor_origin_verified'])
            self.assertEqual(retained['events'],receipt['events'])
            source.write_text('{"changed":true}')
            asb_snapshot_control.retain_replay_witness(task)
            self.assertEqual(json.loads(target.read_text()),retained)

    def test_replay_witness_retention_refuses_bad_sources_without_failing(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);storage=root/'storage';storage.mkdir();artifacts=root/'artifacts';artifacts.mkdir()
            task=SimpleNamespace(workspace=SimpleNamespace(snapshot_storage=storage),artifacts=artifacts)
            source=storage/asb_snapshot_service.REPLAY_WITNESS_NAME
            asb_snapshot_control.retain_replay_witness(task)
            source.write_text('{invalid')
            asb_snapshot_control.retain_replay_witness(task)
            source.write_text(json.dumps({'schema_version':1,'causal_attribution':True}))
            asb_snapshot_control.retain_replay_witness(task)
            with patch.object(asb_snapshot_control,'REPLAY_WITNESS_LIMIT',2):
                asb_snapshot_control.retain_replay_witness(task)
            self.assertFalse((artifacts/source.name).exists())

    def test_replay_witness_publication_survives_observer_failure(self):
        class Broken(ReplayApplyWitness):
            def observe(self,*_args):raise OSError('unavailable')
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=Broken())
            self.assertEqual(service.marker('end','pi-1'),2);service.finish()
            path=Path(directory)/'receipt'
            asb_snapshot_service.publish_replay_witness(path,service)
            receipt=json.loads(path.read_text())
            self.assertEqual(receipt['observer_failures'],1)
            self.assertEqual(receipt['events'],[])

    def test_replay_witness_rejects_spoofed_extra_fields_and_invalid_types(self):
        witness=ReplayApplyWitness();service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=witness)
        service.marker('end','pi-1');service.finish()
        receipt=witness.snapshot();receipt['observer_failures']=0
        def encoded(value):return json.dumps(value).encode()
        malicious=json.loads(encoded(receipt));malicious['transcript']='private tool output'
        with self.assertRaises(ValueError):asb_snapshot_control._canonical_replay_witness(encoded(malicious))
        malicious=json.loads(encoded(receipt));malicious['schema_version']=True
        with self.assertRaises(ValueError):asb_snapshot_control._canonical_replay_witness(encoded(malicious))
        malicious=json.loads(encoded(receipt));malicious['events'][0]['tool_output']='private'
        with self.assertRaises(ValueError):asb_snapshot_control._canonical_replay_witness(encoded(malicious))
        malicious=json.loads(encoded(receipt));malicious['events'][0]['thread_id_candidate']=True
        with self.assertRaises(ValueError):asb_snapshot_control._canonical_replay_witness(encoded(malicious))
        with self.assertRaises(ValueError):
            asb_snapshot_control._canonical_replay_witness(b'{"schema_version":1,"schema_version":1}')

    def test_replay_witness_storage_collision_cannot_claim_verified_origin(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);storage=root/'storage';storage.mkdir();artifacts=root/'artifacts';artifacts.mkdir()
            witness=ReplayApplyWitness();service=SnapshotReplay([('pi-1',2)],lambda _:None,witness=witness)
            service.marker('end','pi-1');service.finish()
            source=storage/asb_snapshot_service.REPLAY_WITNESS_NAME
            spoof=witness.snapshot();spoof['observer_failures']=0
            source.write_text(json.dumps(spoof))
            asb_snapshot_service.publish_replay_witness(source,service)
            task=SimpleNamespace(workspace=SimpleNamespace(snapshot_storage=storage),artifacts=artifacts)
            asb_snapshot_control.retain_replay_witness(task)
            retained=json.loads((artifacts/source.name).read_text())
            self.assertFalse(retained['supervisor_origin_verified'])
            self.assertEqual(retained['custody'],'untrusted-task-writable-storage')

    def test_replay_waits_for_predecessor_within_bounded_order_window(self):
        applied=[];waiting=threading.Event()
        service=SnapshotReplay([('first',2),('second',3)],applied.append)
        wait=service.changed.wait
        def observed_wait(timeout=None):
            self.assertGreater(timeout,0)
            waiting.set()
            return wait(timeout)
        with patch.object(service.changed,'wait',side_effect=observed_wait):
            with ThreadPoolExecutor(max_workers=1) as pool:
                later=pool.submit(service.marker,'end','second')
                self.assertTrue(waiting.wait(2))
                self.assertEqual(service.marker('end','first'),2)
                self.assertEqual(later.result(timeout=2),3)
        service.finish()
        self.assertEqual(applied,[2,3])

    def test_replay_applies_the_final_snapshot_after_all_tool_boundaries(self):
        applied=[]
        service=SnapshotReplay([('tool',2)],applied.append,finalize=lambda:applied.append(3))
        self.assertEqual(service.marker('end','tool'),2)
        service.finish()
        self.assertEqual(applied,[2,3])

    def test_replay_never_applies_the_final_snapshot_after_a_boundary_failure(self):
        finalized=[]
        service=SnapshotReplay([('first',2)],lambda _:None,finalize=lambda:finalized.append(True))
        with self.assertRaisesRegex(ValueError,'differs'):
            service.marker('end','other')
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
            service.finish()
        self.assertEqual(finalized,[])

    def test_replay_fails_a_missing_predecessor_at_its_order_deadline(self):
        service=SnapshotReplay([('first',2),('second',3)],lambda _:None,order_wait_seconds=.01)
        with self.assertRaisesRegex(TimeoutError,'order did not converge'):
            service.marker('end','second')
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
            service.finish()

    def test_replay_invalidation_wakes_waiting_marker(self):
        waiting=threading.Event()
        service=SnapshotReplay([('first',2),('second',3)],lambda _:None)
        wait=service.changed.wait
        def observed_wait(timeout=None):
            waiting.set()
            return wait(timeout)
        with patch.object(service.changed,'wait',side_effect=observed_wait):
            with ThreadPoolExecutor(max_workers=1) as pool:
                later=pool.submit(service.marker,'end','second')
                self.assertTrue(waiting.wait(2))
                service.invalidate()
                with self.assertRaisesRegex(RuntimeError,'not active'):
                    later.result(timeout=2)
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
            service.finish()

    def test_replay_rejects_oversubscribed_later_boundary_without_waiting(self):
        waiting=threading.Event()
        service=SnapshotReplay([('first',2),('second',3)],lambda _:None)
        wait=service.changed.wait
        def observed_wait(timeout=None):
            waiting.set()
            return wait(timeout)
        with patch.object(service.changed,'wait',side_effect=observed_wait):
            with ThreadPoolExecutor(max_workers=1) as pool:
                later=pool.submit(service.marker,'end','second')
                self.assertTrue(waiting.wait(2))
                with self.assertRaisesRegex(ValueError,'differs from the recording'):
                    service.marker('end','second')
                with self.assertRaisesRegex(RuntimeError,'not active'):
                    later.result(timeout=2)
        with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
            service.finish()

    def test_replay_accepts_each_recorded_repeated_boundary(self):
        service=SnapshotReplay([('first',2),('second',3),('second',4)],lambda _:None)
        self.assertEqual(service.marker('end','first'),2)
        self.assertEqual(service.marker('end','second'),3)
        self.assertEqual(service.marker('end','second'),4)
        service.finish()

    def test_oversubscribed_socket_markers_release_both_clients(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            waiting=threading.Event()
            service=SnapshotReplay([('first',2),('second',3)],lambda _:None)
            wait=service.changed.wait
            def observed_wait(timeout=None):
                waiting.set()
                return wait(timeout)
            path=Path(directory)/'marker.sock';server=MarkerServer(path,service)
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            clients=[socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) for _ in range(2)]
            try:
                for client in clients:client.settimeout(2);client.connect(str(path))
                with patch.object(service.changed,'wait',side_effect=observed_wait):
                    clients[0].sendall(b'tool-end:second\n')
                    self.assertTrue(waiting.wait(2))
                    clients[1].sendall(b'tool-end:second\n')
                    self.assertEqual(clients[1].recv(32),b'')
                    self.assertEqual(clients[0].recv(32),b'')
                with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
                    service.finish()
            finally:
                service.invalidate()
                for client in clients:client.close()
                server.shutdown();server.server_close();worker.join(timeout=2)
                self.assertFalse(worker.is_alive())

    def test_finish_waits_for_active_boundary_application(self):
        applying=threading.Event();release=threading.Event();finished=threading.Event()
        def apply(_sequence):
            applying.set()
            if not release.wait(2):raise RuntimeError('fixture did not release')
        service=SnapshotReplay([('first',2)],apply)
        def finish():
            service.finish();finished.set()
        with ThreadPoolExecutor(max_workers=2) as pool:
            marker=pool.submit(service.marker,'end','first')
            self.assertTrue(applying.wait(2));closing=pool.submit(finish)
            self.assertFalse(finished.is_set());release.set()
            self.assertEqual(marker.result(timeout=2),2);closing.result(timeout=2)
        self.assertTrue(finished.is_set())

    def test_closing_replay_releases_waiting_socket_handler(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            waiting=threading.Event()
            service=SnapshotReplay([('first',2),('second',3)],lambda _:None)
            wait=service.changed.wait
            def observed_wait(timeout=None):
                waiting.set()
                return wait(timeout)
            path=Path(directory)/'marker.sock';server=MarkerServer(path,service)
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);client.settimeout(2)
            try:
                with patch.object(service.changed,'wait',side_effect=observed_wait):
                    client.connect(str(path));client.sendall(b'tool-end:second\n')
                    self.assertTrue(waiting.wait(2))
                    server.shutdown()
                    with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
                        service.finish()
                    server.server_close();worker.join(timeout=2)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(client.recv(32),b'')
            finally:
                service.invalidate();client.close();server.server_close();worker.join(timeout=2)

    def test_idle_marker_connection_is_interrupted_at_shutdown(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            accepted=threading.Event()
            service=SnapshotReplay([('first',2)],lambda _:None)
            path=Path(directory)/'marker.sock';server=MarkerServer(path,service)
            get_request=server.get_request
            def observed_request():
                client,address=get_request();accepted.set();return client,address
            with patch.object(server,'get_request',side_effect=observed_request):
                worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
                client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);client.settimeout(2)
                try:
                    client.connect(str(path));self.assertTrue(accepted.wait(2))
                    server.shutdown();service.invalidate();server.interrupt_clients()
                    server.server_close();worker.join(timeout=2)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(client.recv(32),b'')
                finally:
                    client.close();server.interrupt_clients();server.server_close();worker.join(timeout=2)

    def test_guest_shutdown_releases_a_missing_replay_predecessor(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            path=root/'marker.sock';waiting=threading.Event();closed=[];clients=[]
            class Workspace:
                def __init__(self,*args):self.mountpoint=workspace
                def prepare(self,_source,*_args,**_kwargs):return workspace
                def restore_baseline(self,_baseline):return workspace
                def close(self):closed.append(True)
            def replay(boundaries,apply,order_wait_seconds=None,finalize=None,**_kwargs):
                service=SnapshotReplay(boundaries,apply,finalize=finalize);wait=service.changed.wait
                def observed_wait(timeout=None):waiting.set();return wait(timeout)
                service.changed.wait=observed_wait
                return service
            class Input:
                def readline(self):
                    client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);client.settimeout(2)
                    client.connect(str(path));client.sendall(b'tool-end:second\n');clients.append(client)
                    if not waiting.wait(2):raise AssertionError('marker did not wait')
                    return 'STOP\n'
            args=['--target',str(workspace),'--root',str(root/'storage'),'--socket',str(path),
                  '--output',str(root/'out'),'--btrfs','btrfs','--mkfs','mkfs',
                  '--rsync','rsync','--size','1024','--replay-archive',str(root/'archive')]
            class Applier:
                def __call__(self,_sequence):pass
                def apply_final(self):pass
            try:
                with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                     patch.object(asb_snapshot_guest,'receive_archive',return_value=[('first',2),('second',3)]), \
                     patch.object(asb_snapshot_guest,'SnapshotApplier',return_value=Applier()), \
                     patch.object(asb_snapshot_guest,'SnapshotReplay',side_effect=replay), \
                     patch.object(asb_snapshot_guest.subprocess,'run'), \
                     patch.object(asb_snapshot_guest,'unmount'), \
                     patch.object(asb_snapshot_guest.sys,'stdin',Input()):
                    with self.assertRaisesRegex(RuntimeError,'unconsumed or failed'):
                        asb_snapshot_guest.main(args)
                self.assertEqual(closed,[True]);self.assertFalse(path.exists())
                self.assertEqual(clients[0].recv(32),b'')
            finally:
                for client in clients:client.close()

    def test_guest_shutdown_completes_consumed_replay(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            path=root/'marker.sock';closed=[];sizes=[]
            class Workspace:
                def __init__(self,*args):self.mountpoint=workspace;sizes.append(args[2])
                def prepare(self,_source,*_args,**_kwargs):return workspace
                def restore_baseline(self,_baseline):return workspace
                def close(self):closed.append(True)
            args=['--target',str(workspace),'--root',str(root/'storage'),'--socket',str(path),
                  '--output',str(root/'out'),'--btrfs','btrfs','--mkfs','mkfs',
                  '--rsync','rsync','--replay-archive',str(root/'archive')]
            output=io.StringIO()
            class Applier:
                def __call__(self,_sequence):pass
                def apply_final(self):pass
            with patch.object(asb_snapshot_guest,'SnapshotWorkspace',Workspace), \
                 patch.object(asb_snapshot_guest,'receive_archive',return_value=[]), \
                 patch.object(asb_snapshot_guest,'SnapshotApplier',return_value=Applier()), \
                 patch.object(asb_snapshot_guest.subprocess,'run'), \
                 patch.object(asb_snapshot_guest,'unmount'), \
                 patch.object(asb_snapshot_guest.sys,'stdin',io.StringIO('STOP\n')), \
                 patch.object(asb_snapshot_guest.sys,'stdout',output):
                asb_snapshot_guest.main(args)
            self.assertEqual(output.getvalue(),'READY\nSAVED\n')
            self.assertEqual(sizes,[None])
            self.assertEqual(closed,[True]);self.assertFalse(path.exists())

    def test_standalone_service_shutdown_interrupts_idle_client(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            path=root/'marker.sock';accepted=threading.Event();clients=[]
            class ObservedServer(MarkerServer):
                def get_request(self):
                    client,address=super().get_request();accepted.set();return client,address
            def create_service(workspace,store,command):
                return SnapshotService(workspace,store,command,snapshot=lambda path:path.mkdir())
            class Input:
                def readline(self):
                    client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);client.settimeout(2)
                    client.connect(str(path));clients.append(client)
                    if not accepted.wait(2):raise AssertionError('client was not accepted')
                    return 'STOP\n'
            try:
                with patch.object(asb_snapshot_service,'SnapshotService',side_effect=create_service), \
                     patch.object(asb_snapshot_service,'MarkerServer',ObservedServer), \
                     patch.object(asb_snapshot_service.sys,'stdin',Input()), \
                     patch.object(asb_snapshot_service.sys,'stdout',io.StringIO()):
                    asb_snapshot_service.main(['--workspace',str(workspace),'--store',str(root/'store'),
                                               '--socket',str(path),'--','btrfs'])
                self.assertFalse(path.exists());self.assertEqual(clients[0].recv(32),b'')
            finally:
                for client in clients:client.close()

    def test_snapshot_and_replay_sync_have_no_per_tool_subprocess_deadline(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            store=root/'store';store.mkdir()
            (store/'snapshot-00000001').mkdir();(store/'snapshot-00000002').mkdir()
            with patch('asb_snapshot_service.subprocess.run') as run:
                service=SnapshotService(workspace,root/'record',['btrfs'])
                service.marker('begin','tool');service.marker('end','tool');service.finish()
                SnapshotApplier(store,workspace,['rsync'])(2)
            self.assertGreaterEqual(run.call_count,3)
            self.assertTrue(all('timeout' not in call.kwargs for call in run.call_args_list))

    def test_snapshot_replay_applier_uses_the_next_snapshot_as_final_state(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            with patch('asb_snapshot_service.subprocess.run') as run:
                SnapshotApplier(store,workspace,['rsync']).apply_final()
            self.assertEqual(run.call_args.args[0][-2:],
                             [str(store/'snapshot-00000002')+'/',str(workspace)+'/'])

    def test_snapshot_replay_reuses_recorded_inventories_but_rescans_replica(self):
        from asb_snapshot_topology import tree_inventory
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();store.mkdir()
            for number in range(1,4):
                snapshot=store/f'snapshot-{number:08d}';snapshot.mkdir()
                (snapshot/'file').write_text('same')
            (workspace/'file').write_text('same')
            applier=SnapshotApplier(store,workspace,['rsync'])
            # The actual source snapshots share Btrfs inode identities.
            inventories={path:tree_inventory(path) for path in store.iterdir()}
            baseline_files,baseline_dirs=inventories[store/'snapshot-00000001']
            for number in (2,3):
                path=store/f'snapshot-{number:08d}'
                inventories[path]=(baseline_files,baseline_dirs)
            def inventory(path):
                return inventories[path] if path in inventories else tree_inventory(path)
            with patch('asb_snapshot_topology.tree_inventory',side_effect=inventory) as scan, \
                 patch('asb_snapshot_service.subprocess.run'):
                applier(2)
                applier(3)
            paths=[call.args[0] for call in scan.call_args_list]
            self.assertEqual(paths.count(store/'snapshot-00000001'),1)
            self.assertEqual(paths.count(store/'snapshot-00000002'),1)
            self.assertEqual(paths.count(store/'snapshot-00000003'),1)
            self.assertEqual(paths.count(workspace),2)

    def test_failed_snapshot_sync_does_not_cache_or_advance(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            applier=SnapshotApplier(store,workspace,['rsync'])
            with patch('asb_snapshot_service.subprocess.run',side_effect=subprocess.CalledProcessError(23,['rsync'])):
                with self.assertRaises(RuntimeError):applier(2)
            self.assertEqual(applier.previous,1)
            self.assertIsNone(applier.previous_inventory)

    def test_snapshot_replay_rescan_rejects_later_unexpected_file(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();store.mkdir()
            for number in range(1,4):(store/f'snapshot-{number:08d}').mkdir()
            applier=SnapshotApplier(store,workspace,['rsync'])
            with patch('asb_snapshot_service.subprocess.run'):
                applier(2)
                (workspace/'unexpected').write_text('unexpected')
                with self.assertRaisesRegex(ValueError,'unexpected files'):applier(3)

    def test_snapshot_replay_cache_keeps_checksum_sync_each_boundary(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();store.mkdir()
            for number in range(1,4):(store/f'snapshot-{number:08d}').mkdir()
            applier=SnapshotApplier(store,workspace,['rsync'])
            with patch('asb_snapshot_service.subprocess.run') as run:
                applier(2);applier(3)
            self.assertEqual(len(run.call_args_list),2)
            for call in run.call_args_list:
                self.assertIn('--checksum',call.args[0])

    def test_snapshot_combined_inventory_matches_separate_walks(self):
        from asb_snapshot_topology import directories, regular_files, tree_inventory
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'nested').mkdir()
            (root/'file').write_text('data');os.link(root/'file',root/'nested'/'link')
            (root/'nested'/'symlink').symlink_to(root/'file')
            (root/'directory-link').symlink_to(root/'nested',target_is_directory=True)
            (root/'dangling').symlink_to(root/'missing')
            self.assertEqual(tree_inventory(root),(regular_files(root),directories(root)))

    def test_snapshot_inventory_propagates_scan_errors(self):
        from asb_snapshot_topology import tree_inventory
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            with patch('asb_snapshot_topology.os.scandir',side_effect=PermissionError('injected')):
                with self.assertRaises(PermissionError):tree_inventory(directory)

    def test_snapshot_inventory_rejects_nested_device(self):
        from asb_snapshot_topology import tree_inventory
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'nested').mkdir()
            real_lstat=os.lstat
            def lstat(path):
                result=real_lstat(path)
                if Path(path)==root/'nested':
                    values=list(result);values[2]=root.stat().st_dev+1
                    return os.stat_result(values)
                return result
            with patch('asb_snapshot_topology.os.lstat',side_effect=lstat):
                with self.assertRaisesRegex(ValueError,'nested filesystem'):tree_inventory(root)

    def test_snapshot_inventory_rejects_nested_device_file(self):
        from asb_snapshot_topology import tree_inventory
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'file').write_text('data')
            real_lstat=os.lstat
            def lstat(path):
                result=real_lstat(path)
                if Path(path)==root/'file':
                    values=list(result);values[2]=root.stat().st_dev+1
                    return os.stat_result(values)
                return result
            with patch('asb_snapshot_topology.os.lstat',side_effect=lstat):
                with self.assertRaisesRegex(ValueError,'nested filesystem'):tree_inventory(root)

    def test_snapshot_replay_reports_only_bounded_sync_failure_status(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            error=subprocess.CalledProcessError(23,['rsync','private-input'])
            with patch('asb_snapshot_service.subprocess.run',side_effect=error):
                with self.assertRaisesRegex(RuntimeError,'sync command exited with status 23') as caught:
                    SnapshotApplier(store,workspace,['rsync'])(2)
            self.assertNotIn('private-input',str(caught.exception))

    def test_snapshot_replay_reports_only_bounded_sync_launch_errno(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';workspace=root/'workspace'
            workspace.mkdir();(store/'snapshot-00000001').mkdir(parents=True)
            (store/'snapshot-00000002').mkdir()
            with patch('asb_snapshot_service.subprocess.run',side_effect=OSError(errno.ETXTBSY,'private-input')):
                with self.assertRaisesRegex(RuntimeError,r'could not start \(errno 26\)') as caught:
                    SnapshotApplier(store,workspace,['rsync'])(2)
            self.assertNotIn('private-input',str(caught.exception))

    def test_snapshot_replay_accepts_only_matching_preapplied_file_additions(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';store.mkdir();workspace=root/'workspace';workspace.mkdir()
            before=store/'snapshot-00000001';after=store/'snapshot-00000002';before.mkdir();after.mkdir()
            (after/'created').write_text('recorded');(workspace/'created').write_text('recorded')
            with patch('asb_snapshot_service.subprocess.run') as run:
                SnapshotApplier(store,workspace,['rsync'])(2)
            run.assert_called_once()
            (workspace/'created').write_text('different')
            with self.assertRaisesRegex(ValueError,'differs from its recorded snapshot'):
                SnapshotApplier(store,workspace,['rsync'])(2)
            (workspace/'unrelated').write_text('extra')
            with self.assertRaisesRegex(ValueError,'unexpected files'):
                SnapshotApplier(store,workspace,['rsync'])(2)

    @unittest.skipUnless(shutil.which('rsync'), 'rsync is required for snapshot replay')
    def test_recorded_task_effects_replay_with_private_gate_control(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);recorded=root/'recorded';recorded.mkdir()
            for name in ('0','1','2'):(recorded/name).mkdir()
            (recorded/'0'/'source.txt').write_text('before')
            (recorded/'2'/'task-input').write_text('unchanged')
            store=root/'snapshots'
            service=SnapshotService(recorded,store,['unused'],snapshot=lambda target:shutil.copytree(recorded,target))
            service.marker('begin','pi-0')
            (recorded/'0'/'source.txt').write_text('after')
            (recorded/'2'/'task-output').write_text('tool effect')
            service.marker('end','pi-0')
            service.finish()
            boundaries=asb_snapshot_service.load_replay_boundaries(store)
            replay=root/'replay';shutil.copytree(store/'snapshot-00000001',replay)
            private_gate=root/'private-attempt';private_gate.mkdir()
            (private_gate/('.asb-gate-release-'+'a'*32)).touch()
            applier=SnapshotApplier(store,replay,['rsync'])
            playback=SnapshotReplay(boundaries,applier,finalize=applier.apply_final)
            self.assertEqual(playback.marker('end','pi-0'),2)
            playback.finish()
            self.assertEqual((replay/'0'/'source.txt').read_text(),'after')
            self.assertEqual((replay/'2'/'task-output').read_text(),'tool effect')
            self.assertTrue((private_gate/('.asb-gate-release-'+'a'*32)).exists())
            bad=root/'unexpected';shutil.copytree(store/'snapshot-00000001',bad)
            (bad/'2'/'unexpected-workload-file').write_text('extra')
            with self.assertRaisesRegex(ValueError,'unexpected files'):
                SnapshotApplier(store,bad,['rsync'])(2)

    @unittest.skipUnless(shutil.which('rsync'), 'rsync is required for snapshot replay')
    def test_metadata_gate_outside_captured_tmp_allows_final_settlement(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);recorded=root/'recorded';recorded.mkdir()
            for name in ('0','1'):(recorded/name).mkdir()
            (recorded/'1'/'recorded-tmp').write_text('task state')
            store=root/'snapshots'
            service=SnapshotService(recorded,store,['unused'],snapshot=lambda target:shutil.copytree(recorded,target))
            service.marker('begin','pi-0');service.marker('end','pi-0');service.finish()
            boundaries=asb_snapshot_service.load_replay_boundaries(store)
            replay=root/'replay';shutil.copytree(store/'snapshot-00000001',replay)
            private_gate=root/'private-attempt';private_gate.mkdir()
            applier=SnapshotApplier(store,replay,['rsync'])
            playback=SnapshotReplay(boundaries,applier,finalize=applier.apply_final)
            self.assertEqual(playback.marker('end','pi-0'),2)
            (private_gate/('.asb-gate-release-'+'a'*32)).touch()
            playback.finish()
            self.assertEqual(sorted(path.name for path in (replay/'1').iterdir()),['recorded-tmp'])
            bad=root/'unexpected';shutil.copytree(store/'snapshot-00000002',bad)
            (bad/'1'/('.asb-gate-release-'+'b'*32)).touch()
            with self.assertRaisesRegex(ValueError,'unexpected files'):
                SnapshotApplier(store,bad,['rsync'])(2)

    def test_snapshot_replay_rejects_preapplied_file_with_wrong_hardlinks(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);store=root/'store';store.mkdir();workspace=root/'workspace';workspace.mkdir()
            before=store/'snapshot-00000001';after=store/'snapshot-00000002';before.mkdir();after.mkdir()
            (before/'existing').write_text('recorded');(after/'existing').write_text('recorded')
            os.link(after/'existing',after/'created')
            (workspace/'existing').write_text('recorded');(workspace/'created').write_text('recorded')
            with self.assertRaisesRegex(ValueError,'different hard-link topology'):
                SnapshotApplier(store,workspace,['rsync'])(2)

    def test_snapshot_settlement_reports_recorded_agent_timeout(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'guest-error-stderr.log').write_text('failure')
            (root/'execution.json').write_text(json.dumps({'timed_out':True}))
            process=SimpleNamespace(returncode=1,communicate=lambda *_args,**_kwargs:(b'',None),poll=lambda:1)
            supervisor=GuestSnapshot.__new__(GuestSnapshot)
            supervisor.task=SimpleNamespace(artifacts=root);supervisor.process=process
            supervisor.log=io.BytesIO();supervisor.replay=False
            with self.assertRaisesRegex(RuntimeError,'after agent execution timeout'):
                supervisor.close()

    def test_snapshot_settlement_points_to_retained_guest_failure(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'guest-error-stderr.log').write_text('failure')
            process=SimpleNamespace(returncode=1,communicate=lambda *_args,**_kwargs:(b'',None),poll=lambda:1)
            supervisor=GuestSnapshot.__new__(GuestSnapshot)
            supervisor.task=SimpleNamespace(artifacts=root);supervisor.process=process
            supervisor.log=io.BytesIO();supervisor.replay=False
            with self.assertRaisesRegex(RuntimeError,'guest-error-stderr.log'):
                supervisor.close()

    def test_snapshot_settlement_points_to_stdout_only_failure(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);(root/'guest-error-stdout.log').write_text('failure')
            process=unittest.mock.MagicMock();process.communicate.return_value=(b'',b'');process.returncode=1
            supervisor=GuestSnapshot.__new__(GuestSnapshot)
            supervisor.task=SimpleNamespace(artifacts=root);supervisor.process=process
            supervisor.log=io.BytesIO();supervisor.replay=False
            with self.assertRaisesRegex(RuntimeError,'guest-error-stdout.log'):
                supervisor.close()

    def test_snapshot_archive_streams_flat_entries_and_rejects_invalid_entries(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root = Path(directory)
            def archive(name, entries):
                path = root/name
                with tarfile.open(path, 'w') as output:
                    for entry, content, kind in entries:
                        info = tarfile.TarInfo(entry)
                        info.type = kind
                        info.size = len(content) if kind == tarfile.REGTYPE else 0
                        output.addfile(info, io.BytesIO(content) if info.size else None)
                return path
            valid = [('boundaries.jsonl', b'boundary', tarfile.REGTYPE),
                     ('markers.jsonl', b'marker', tarfile.REGTYPE),
                     ('snapshot-00000001.btrfs', b'stream', tarfile.REGTYPE)]
            unpack_streams(archive('valid.tar', valid), root/'valid')
            self.assertEqual((root/'valid/snapshot-00000001.btrfs').read_bytes(), b'stream')
            for index, entries in enumerate((
                    valid + [('../outside', b'x', tarfile.REGTYPE)],
                    valid + [('snapshot-00000001.btrfs', b'x', tarfile.REGTYPE)],
                    valid + [('snapshot-00000002.btrfs', b'', tarfile.SYMTYPE)],
                    valid[1:])):
                with self.subTest(index=index), self.assertRaises(ValueError):
                    unpack_streams(archive(f'invalid-{index}.tar', entries), root/f'invalid-{index}')
            self.assertFalse((root/'outside').exists())

    def test_overlapping_tools_produce_ordered_snapshots_and_final(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory); workspace=root/'workspace';workspace.mkdir()
            def capture(path):path.mkdir();(path/'value').write_bytes((workspace/'value').read_bytes())
            (workspace/'value').write_bytes(b'base')
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=capture)
            self.assertEqual(service.marker('begin','parent'),1)
            self.assertEqual(service.marker('begin','child'),1)
            (workspace/'value').write_bytes(b'child')
            self.assertEqual(service.marker('end','child'),2)
            (workspace/'value').write_bytes(b'parent')
            self.assertEqual(service.marker('end','parent'),3)
            self.assertEqual(service.finish(),4)
            entries=[json.loads(line) for line in (root/'store/boundaries.jsonl').read_text().splitlines()]
            self.assertEqual([(item['kind'],item['alias']) for item in entries],
                             [('baseline',None),('tool-end','child'),('tool-end','parent'),('final',None)])
            self.assertEqual([(root/'store'/item['snapshot']/'value').read_bytes() for item in entries],
                             [b'base',b'child',b'parent',b'parent'])
            events=[json.loads(line) for line in (root/'store/markers.jsonl').read_text().splitlines()]
            self.assertEqual([(e['sequence'],e['kind'],e['alias'],e['snapshot_sequence']) for e in events],
                             [(1,'begin','parent',1),(2,'begin','child',1),
                              (3,'end','child',2),(4,'end','parent',3)])

    def test_incomplete_and_failed_capture_do_not_publish_final(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            def capture(path):
                if path.name=='snapshot-00000002':raise RuntimeError('injected')
                path.mkdir()
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=capture)
            service.marker('begin','tool')
            with self.assertRaisesRegex(RuntimeError,'injected'):service.marker('end','tool')
            with self.assertRaisesRegex(RuntimeError,'unfinished'):service.finish()
            self.assertEqual(len((root/'store/boundaries.jsonl').read_text().splitlines()),1)

    def test_marker_journal_failure_invalidates_recording(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=lambda path:path.mkdir())
            service.events.close()
            with self.assertRaises(ValueError):service.marker('begin','tool')
            with self.assertRaisesRegex(RuntimeError,'not active'):service.marker('begin','other')
            with self.assertRaisesRegex(RuntimeError,'unfinished'):service.finish()
            self.assertEqual(len((root/'store/boundaries.jsonl').read_text().splitlines()),1)

    def test_marker_server_accepts_adapter_protocol_and_rejects_bad_request(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=lambda path:path.mkdir())
            path=root/'marker.sock';server=MarkerServer(path,service)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            def send(data):
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(3);client.connect(str(path));client.sendall(data);return client.makefile('rb').readline()
            try:
                self.assertEqual(send(b'tool-begin:terminal-1:123:124\n'),b'1\n')
                self.assertEqual(send(b'tool-end:terminal-1:123:124\n'),b'2\n')
                with ThreadPoolExecutor(max_workers=4) as pool:
                    self.assertEqual(list(pool.map(lambda i:send(f'tool-begin:t{i}\n'.encode()),range(4))),[b'2\n']*4)
                    self.assertEqual(sorted(pool.map(lambda i:int(send(f'tool-end:t{i}\n'.encode())),range(4))),[3,4,5,6])
            finally:
                server.shutdown();server.server_close();thread.join();path.unlink(missing_ok=True)
            self.assertEqual(service.finish(),7)
            events=[json.loads(line) for line in (root/'store/markers.jsonl').read_text().splitlines()]
            self.assertEqual((events[0]['process'],events[0]['thread']),(123,124))
            self.assertEqual((events[1]['process'],events[1]['thread']),(123,124))
            self.assertEqual([event['sequence'] for event in events],list(range(1,11)))

    def test_guest_control_process_snapshots_and_settles(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir();(workspace/'value').write_bytes(b'base')
            fake=root/'fake_btrfs.py'
            fake.write_text('import shutil,sys\nshutil.copytree(sys.argv[-2],sys.argv[-1])\n')
            service=ROOT/'assets/benchmarks/asb_snapshot_service.py'
            path=root/'socket'
            process=subprocess.Popen([sys.executable,str(service),'--workspace',str(workspace),'--store',str(root/'store'),
                                      '--socket',str(path),'--',sys.executable,str(fake)],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertEqual(process.stdout.readline(),'READY\n')
                def send(data):
                    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                        client.settimeout(3);client.connect(str(path));client.sendall(data);return client.makefile('rb').readline()
                self.assertEqual(send(b'tool-begin:terminal-1:123:124\n'),b'1\n')
                (workspace/'value').write_bytes(b'changed')
                self.assertEqual(send(b'tool-end:terminal-1:123:124\n'),b'2\n')
                process.stdin.write('STOP\n');process.stdin.flush()
                _,stderr=process.communicate(timeout=10)
                self.assertEqual(process.returncode,0,stderr)
                self.assertFalse(path.exists())
                self.assertEqual((root/'store/snapshot-00000001/value').read_bytes(),b'base')
                self.assertEqual((root/'store/snapshot-00000002/value').read_bytes(),b'changed')
                self.assertEqual((root/'store/snapshot-00000003/value').read_bytes(),b'changed')
            finally:
                if process.poll() is None:
                    process.kill();process.communicate()

    def test_malformed_socket_marker_prevents_completion(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=lambda path:path.mkdir())
            path=root/'marker.sock';server=MarkerServer(path,service)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(3);client.connect(str(path));client.sendall(b'invalid\n')
                    self.assertEqual(client.makefile('rb').readline(),b'')
            finally:
                server.shutdown();server.server_close();thread.join();path.unlink(missing_ok=True)
            with self.assertRaisesRegex(RuntimeError,'unfinished'):service.finish()

    def test_duplicate_socket_marker_invalidates_incomplete_recording(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=root/'workspace';workspace.mkdir()
            service=SnapshotService(workspace,root/'store',['fixture'],snapshot=lambda path:path.mkdir())
            path=root/'marker.sock';server=MarkerServer(path,service)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            def send(data):
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(3);client.connect(str(path));client.sendall(data)
                    return client.makefile('rb').readline()
            try:
                self.assertEqual(send(b'tool-begin:one:10:11\n'),b'1\n')
                self.assertEqual(send(b'tool-begin:one:10:11\n'),b'')
                self.assertEqual(send(b'tool-end:one:10:11\n'),b'')
            finally:
                server.shutdown();server.server_close();thread.join();path.unlink(missing_ok=True)
            with self.assertRaisesRegex(RuntimeError,'unfinished'):service.finish()
            events=[json.loads(line) for line in (root/'store/markers.jsonl').read_text().splitlines()]
            self.assertEqual([(event['kind'],event['alias']) for event in events],[('begin','one')])


if __name__=='__main__':unittest.main()
