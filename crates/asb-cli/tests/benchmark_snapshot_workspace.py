"""Offline failure-path tests for experimental workspace provisioning."""
from pathlib import Path
import json
import errno
import os
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'assets/benchmarks'))
from asb_snapshot_workspace import (SnapshotWorkspace, configure_loop,
                                    has_typed_entry_layout, write_typed_entry_layout,
                                    reconcile_workload_entry_roots, reconcile_isolated_replay_roots)

SCRATCH=Path(os.environ.get('ASB_SNAPSHOT_TEST_SCRATCH', ROOT/'target/snapshot-workspace-tests'))
SCRATCH.mkdir(parents=True,exist_ok=True)


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        # A regular temporary descriptor stands in for the kernel loop handle.
        self.loop_patch = patch('asb_snapshot_workspace.configure_loop',
                                side_effect=lambda *args: os.open('/dev/null', os.O_RDONLY))
        self.loop = self.loop_patch.start()
        self.addCleanup(self.loop_patch.stop)
        self.node_patch = patch('asb_snapshot_workspace.Path.lstat', autospec=True,
                                side_effect=lambda node: SimpleNamespace(st_mode=stat.S_IFBLK,
                                                                         st_rdev=os.makedev(7,int(node.name[4:]))))
        self.node = self.node_patch.start()
        self.addCleanup(self.node_patch.stop)

    def test_typed_entry_layout_is_explicit_and_rejects_malformed_metadata(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            self.assertFalse(has_typed_entry_layout(root))
            (root/'.asb-entry').mkdir()
            write_typed_entry_layout(root)
            self.assertTrue(has_typed_entry_layout(root))
            marker=root/'.asb-snapshot-entry.json'
            marker.write_text('{"schema_version":1,"path":"/run","storage":".asb-entry"}')
            with self.assertRaisesRegex(ValueError,'unsupported'):
                has_typed_entry_layout(root)
            marker.write_text('{"schema_version":true,"path":"/run/adduser","storage":".asb-entry"}')
            with self.assertRaisesRegex(ValueError,'unsupported'):
                has_typed_entry_layout(root)
            marker.unlink()
            marker.symlink_to(root/'.asb-entry')
            with self.assertRaisesRegex(ValueError,'malformed'):
                has_typed_entry_layout(root)

    def test_workload_entry_layout_negotiation_preserves_legacy_order(self):
        requested=['/task','/etc','/usr','/var','/tmp']
        legacy=['/task','/etc','/usr','/var','/run/adduser','/tmp']
        self.assertEqual(reconcile_workload_entry_roots(legacy,requested,False),legacy)
        self.assertEqual(reconcile_workload_entry_roots(requested,requested,True),requested)
        for recorded,typed in ((legacy,True),(['/task','/etc','/tmp'],False),
                               (['/task','/etc','/usr','/var','/run','/tmp'],False)):
            with self.subTest(recorded=recorded,typed=typed),self.assertRaises(ValueError):
                reconcile_workload_entry_roots(recorded,requested,typed)

    def test_isolated_replay_restores_recorded_roots_unless_explicitly_configured(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            self.assertEqual(reconcile_isolated_replay_roots(root,'/testbed',[],False),(['/testbed'],False))
            names=['/testbed','/opt/miniconda3','/tmp']
            (root/'.asb-snapshot-roots.json').write_text(json.dumps(names))
            for index in range(len(names)):
                (root/str(index)).mkdir()
            self.assertEqual(reconcile_isolated_replay_roots(root,'/testbed',[],False),(names,False))
            self.assertEqual(reconcile_isolated_replay_roots(root,'/testbed',names[1:],False),(names,False))
            for extras in (['/tmp'],['/tmp','/opt/miniconda3'],['/elsewhere']):
                with self.subTest(extras=extras),self.assertRaisesRegex(ValueError,'roots differ'):
                    reconcile_isolated_replay_roots(root,'/testbed',extras,False)
            with self.assertRaisesRegex(ValueError,'does not match'):
                reconcile_isolated_replay_roots(root,'/other',[],False)
            (root/'.asb-entry').mkdir()
            write_typed_entry_layout(root)
            with self.assertRaisesRegex(ValueError,'requires typed entry'):
                reconcile_isolated_replay_roots(root,'/testbed',[],False)
            self.assertEqual(reconcile_isolated_replay_roots(root,'/testbed',names[1:],True),(names,True))

    def test_loop_configuration_atomically_enables_autoclear(self):
        self.loop_patch.stop()
        with patch('asb_snapshot_workspace.os.open',side_effect=[30,31]), \
             patch('asb_snapshot_workspace.os.close') as close, \
             patch('asb_snapshot_workspace.os.fstat',return_value=SimpleNamespace(st_mode=stat.S_IFBLK,st_rdev=os.makedev(7,42))), \
             patch('asb_snapshot_workspace.fcntl.ioctl') as ioctl:
            self.assertEqual(configure_loop('/dev/loop42','/owned/image',42),30)
        device,command,config = ioctl.call_args.args
        values=struct.unpack('=II5Q4I64s64s32s2Q8Q',config)
        self.assertEqual((device,command,values[0],values[10]),(30,0x4C0A,31,4))
        close.assert_called_once_with(31)

    def test_failed_loop_configuration_closes_both_descriptors(self):
        self.loop_patch.stop()
        with patch('asb_snapshot_workspace.os.open',side_effect=[30,31]), \
             patch('asb_snapshot_workspace.os.close') as close, \
             patch('asb_snapshot_workspace.os.fstat',return_value=SimpleNamespace(st_mode=stat.S_IFBLK,st_rdev=os.makedev(7,42))), \
             patch('asb_snapshot_workspace.fcntl.ioctl',side_effect=OSError(errno.EBUSY,'busy')):
            with self.assertRaises(OSError):
                configure_loop('/dev/loop42','/owned/image',42)
        self.assertEqual([call.args[0] for call in close.call_args_list],[31,30])

    def test_opened_loop_node_is_rechecked_before_backing_image_is_opened(self):
        self.loop_patch.stop()
        for mode,dev in ((stat.S_IFREG,os.makedev(7,42)),(stat.S_IFBLK,os.makedev(7,43)),
                         (stat.S_IFBLK,os.makedev(8,42))):
            with self.subTest(mode=mode,dev=dev), \
                 patch('asb_snapshot_workspace.os.open',return_value=30) as opened, \
                 patch('asb_snapshot_workspace.os.close') as close, \
                 patch('asb_snapshot_workspace.os.fstat',return_value=SimpleNamespace(st_mode=mode,st_rdev=dev)), \
                 patch('asb_snapshot_workspace.fcntl.ioctl') as ioctl:
                with self.assertRaisesRegex(RuntimeError,'expected block device'):
                    configure_loop('/dev/loop42','/owned/image',42)
                opened.assert_called_once_with('/dev/loop42',os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
                ioctl.assert_not_called()
                close.assert_called_once_with(30)

    def test_loop_open_refuses_symlink_replacement(self):
        self.loop_patch.stop()
        with patch('asb_snapshot_workspace.os.open',side_effect=OSError(errno.ELOOP,'symlink')) as opened, \
             patch('asb_snapshot_workspace.os.close') as close, \
             patch('asb_snapshot_workspace.fcntl.ioctl') as ioctl:
            with self.assertRaises(OSError):
                configure_loop('/dev/loop42','/owned/image',42)
        opened.assert_called_once_with('/dev/loop42',os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        close.assert_not_called()
        ioctl.assert_not_called()

    def test_replay_creates_workspace_from_received_snapshot_without_copying_source(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024**3,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run') as run, \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                mounted=workspace.prepare(source,seed=False)
                self.assertFalse(mounted.exists())
                baseline=root/'mount'/'snapshots'/'snapshot-00000001';baseline.mkdir(parents=True)
                self.assertEqual(workspace.restore_baseline(baseline),mounted)
                commands=[call.args[0] for call in run.call_args_list]
                self.assertIn(['btrfs','subvolume','snapshot',str(baseline),str(mounted)],commands)
                self.assertFalse(any(command[0]=='rsync' for command in commands))
                workspace.close()

    def test_replay_refuses_missing_or_already_restored_baseline(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            workspace.mounted=True;workspace.mountpoint.mkdir()
            with self.assertRaisesRegex(ValueError,'baseline or workspace is unavailable'):
                workspace.restore_baseline(root/'missing')
            baseline=root/'baseline';baseline.mkdir();(workspace.mountpoint/'workspace').mkdir()
            with self.assertRaisesRegex(ValueError,'baseline or workspace is unavailable'):
                workspace.restore_baseline(baseline)

    def test_multiple_roots_share_one_snapshot_and_preserve_contents(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();source=root/'source';extra=root/'extra'
            source.mkdir();extra.mkdir()
            (source/'task').write_text('workspace');(extra/'patch').write_text('temporary')
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024**3,['mkfs'],['btrfs'],['rsync'])
            real_run=subprocess.run
            def run(args,**kwargs):
                if args[:3] == ['btrfs','subvolume','create']:
                    Path(args[3]).mkdir()
                elif args[0] == 'rsync':
                    return real_run(args,**kwargs)
                return subprocess.CompletedProcess(args,0)
            with patch('asb_snapshot_workspace.subprocess.run',side_effect=run), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                mounted=workspace.prepare(source,[extra])
                self.assertEqual((mounted/'0'/'task').read_text(),'workspace')
                self.assertEqual((mounted/'1'/'patch').read_text(),'temporary')
                self.assertEqual(json.loads((mounted/'.asb-snapshot-roots.json').read_text()),
                                 [str(source),str(extra)])
                workspace.close()

    def test_multiple_roots_reject_overlap_before_allocating_storage(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory).resolve();source=root/'source';nested=source/'nested'
            nested.mkdir(parents=True)
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with self.assertRaisesRegex(ValueError,'must not overlap'):
                workspace.prepare(source,[nested])
            self.assertFalse((root/'image').exists())

    def test_automatic_image_capacity_tracks_available_project_storage(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',None,['mkfs'],['btrfs'],['rsync'])
            space=SimpleNamespace(f_bavail=6*1024*1024,f_frsize=1024)
            with patch('asb_snapshot_workspace.os.statvfs',return_value=space) as statvfs, \
                 patch('asb_snapshot_workspace.subprocess.run'), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                workspace.prepare(source);workspace.close()
            statvfs.assert_called_once_with(root)
            self.assertEqual((root/'image').stat().st_size,6*1024**3)

    def test_automatic_capacity_failure_does_not_create_an_image(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',None,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.os.statvfs',return_value=SimpleNamespace(f_bavail=0,f_frsize=4096)):
                with self.assertRaisesRegex(RuntimeError,'no available space'):workspace.prepare(source)
            self.assertFalse((root/'image').exists())

    def test_automatic_capacity_uses_block_size_when_fragment_size_is_zero(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',None,['mkfs'],['btrfs'],['rsync'])
            space=SimpleNamespace(f_bavail=1024,f_frsize=0,f_bsize=4096)
            with patch('asb_snapshot_workspace.os.statvfs',return_value=space), \
                 patch('asb_snapshot_workspace.subprocess.run'), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                workspace.prepare(source);workspace.close()
            self.assertEqual((root/'image').stat().st_size,4*1024**2)

    def test_capacity_probe_error_does_not_claim_an_image_was_retained(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',None,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.os.statvfs',side_effect=OSError('unavailable')):
                with self.assertRaisesRegex(RuntimeError,'cannot determine snapshot storage capacity'):
                    workspace.prepare(source)
            self.assertFalse((root/'image').exists())

    def test_non_sparse_storage_does_not_expand_the_image_to_all_free_space(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',None,['mkfs'],['btrfs'],['rsync'])
            space=SimpleNamespace(f_bavail=100*1024*1024,f_frsize=1024)
            with patch('asb_snapshot_workspace.os.statvfs',return_value=space), \
                 patch('asb_snapshot_workspace.os.fstat',return_value=SimpleNamespace(st_blocks=8*1024**2//512)), \
                 patch('asb_snapshot_workspace.subprocess.run') as run:
                with self.assertRaisesRegex(RuntimeError,'snapshot storage is not sparse'):
                    workspace.prepare(source)
            self.assertEqual((root/'image').stat().st_size,8*1024**2)
            run.assert_not_called()

    def test_creates_missing_loop_device_before_attaching(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root = Path(directory); source = root/'source'; source.mkdir()
            workspace = SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            real_exists = Path.exists
            def exists(path):
                return False if path == Path('/dev/loop42') else real_exists(path)
            with patch.object(Path,'exists',autospec=True,side_effect=exists), \
                 patch('asb_snapshot_workspace.subprocess.run') as run, \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod') as mknod:
                workspace.prepare(source)
                workspace.close()
            mknod.assert_called_once_with(Path('/dev/loop42'),stat.S_IFBLK | 0o600,os.makedev(7,42))
            commands = [call.args[0] for call in run.call_args_list]
            self.loop.assert_called_once_with(Path('/dev/loop42'),root/'image',42)
            self.assertNotIn(['losetup','-d','/dev/loop42'],commands)

    def test_loop_allocation_retries_busy_without_detaching_another_owner(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir();calls=[]
            def run(args,**kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args,0)
            self.loop.side_effect=[OSError(errno.EBUSY,'busy'),os.open('/dev/null',os.O_RDONLY)]
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run',side_effect=run), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',side_effect=[42,43]), \
                 patch('asb_snapshot_workspace.os.mknod'):
                workspace.prepare(source)
                workspace.close()
            self.assertEqual([call.args[0] for call in self.loop.call_args_list],
                             [Path('/dev/loop42'),Path('/dev/loop43')])
            self.assertNotIn(['losetup','-d','/dev/loop42'],calls)
            self.assertNotIn(['losetup','-d','/dev/loop43'],calls)

    def test_existing_or_raced_invalid_loop_nodes_are_rejected_before_open(self):
        invalid=((stat.S_IFLNK,os.makedev(7,42)),(stat.S_IFREG,os.makedev(7,42)),
                 (stat.S_IFCHR,os.makedev(7,42)),(stat.S_IFBLK,os.makedev(7,43)),
                 (stat.S_IFBLK,os.makedev(8,42)))
        for mode,dev in invalid:
            with self.subTest(mode=mode,dev=dev), tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                root=Path(directory);source=root/'source';source.mkdir()
                workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
                self.node.side_effect=lambda node:SimpleNamespace(st_mode=mode,st_rdev=dev)
                self.loop.reset_mock()
                with patch('asb_snapshot_workspace.subprocess.run') as run, \
                     patch('builtins.open',unittest.mock.mock_open()), \
                     patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                     patch('asb_snapshot_workspace.os.mknod'):
                    with self.assertRaisesRegex(RuntimeError,'expected block device'):
                        workspace.prepare(source)
                self.loop.assert_not_called()
                self.assertFalse(any(call.args[0][0] in ('losetup','mount') for call in run.call_args_list))

    def test_node_created_by_racing_allocator_is_validated(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            real_exists=Path.exists
            def exists(path):
                return False if path == Path('/dev/loop42') else real_exists(path)
            with patch.object(Path,'exists',autospec=True,side_effect=exists), \
                 patch('asb_snapshot_workspace.subprocess.run'), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod',side_effect=FileExistsError):
                workspace.prepare(source,seed=False)
                workspace.close()
            self.node.assert_called_once_with(Path('/dev/loop42'))
            self.loop.assert_called_once_with(Path('/dev/loop42'),root/'image',42)

    def test_autoclear_configuration_failure_does_not_detach_another_loop(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir();calls=[]
            def run(args,**kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args,0)
            self.loop.side_effect=OSError(errno.EPERM,'denied')
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run',side_effect=run), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                with self.assertRaisesRegex(RuntimeError,'preparation failed'):
                    workspace.prepare(source)
            self.assertNotIn(['losetup','-d','/dev/loop42'],calls)
            self.assertNotIn(['umount',str(root/'mount')],calls)
            self.assertIsNone(workspace.loop)
            self.assertFalse(workspace.mounted)

    def test_kernel_without_atomic_loop_configuration_fails_closed(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            self.loop.side_effect=OSError(errno.ENOTTY,'unsupported ioctl')
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run') as run, \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                with self.assertRaisesRegex(RuntimeError,'kernel with LOOP_CONFIGURE'):
                    workspace.prepare(source)
            self.assertFalse(any(call.args[0][0] in ('losetup','mount') for call in run.call_args_list))

    def test_failed_copy_can_detach_owned_resources(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir();calls=[]
            def run(args,**kwargs):
                calls.append(args)
                if args[0]=='rsync':raise subprocess.CalledProcessError(1,args)
                return subprocess.CompletedProcess(args,0)
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run',side_effect=run), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                with self.assertRaisesRegex(RuntimeError,'preparation failed'):workspace.prepare(source)
                self.assertIsNone(workspace.loop)
                self.assertFalse(workspace.mounted)
                workspace.close()
            self.assertIn(['umount',str(root/'mount')],calls)
            self.assertNotIn(['losetup','-d','/dev/loop42'],calls)
            self.assertTrue((root/'image').exists())

    def test_unavailable_source_does_not_create_image(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory)
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with self.assertRaisesRegex(ValueError,'source is unavailable'):workspace.prepare(root/'missing')
            workspace.close()
            self.assertFalse((root/'image').exists())

    def test_failed_unmount_keeps_mount_and_autoclearing_loop_for_recovery(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            root=Path(directory);source=root/'source';source.mkdir();calls=[]
            def run(args,**kwargs):
                calls.append(args)
                if args[0] in ('rsync','umount'):raise subprocess.CalledProcessError(1,args)
                return subprocess.CompletedProcess(args,0)
            workspace=SnapshotWorkspace(root/'image',root/'mount',1024,['mkfs'],['btrfs'],['rsync'])
            with patch('asb_snapshot_workspace.subprocess.run',side_effect=run), \
                 patch('builtins.open',unittest.mock.mock_open()), \
                 patch('asb_snapshot_workspace.fcntl.ioctl',return_value=42), \
                 patch('asb_snapshot_workspace.os.mknod'):
                with self.assertRaisesRegex(RuntimeError,'cleanup did not settle'):workspace.prepare(source)
            self.assertTrue(workspace.mounted)
            self.assertIsNone(workspace.loop)
            self.assertNotIn(['losetup','-d','/dev/loop42'],calls)


if __name__=='__main__':unittest.main()
