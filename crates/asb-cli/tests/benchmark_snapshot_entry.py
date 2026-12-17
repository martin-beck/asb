"""Offline typed-entry boundary transfer tests."""
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT/'crates/asb-cli/assets/benchmarks'))
from asb_snapshot_entry import transfer_entry, prepare_legacy_root, restore_legacy_root


@unittest.skipUnless(shutil.which('rsync'), 'rsync is required')
class SnapshotEntryTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ.get('ASB_SNAPSHOT_TEST_SCRATCH'))
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root/'source'
        self.destination = self.root/'destination'
        self.source.mkdir()
        self.destination.mkdir()
        (self.source/'unrelated-secret').write_text('must not be copied')

    def transfer(self):
        transfer_entry(self.source, self.destination, 'adduser', ['rsync'])
        self.assertFalse((self.destination/'unrelated-secret').exists())

    def test_file_symlink_directory_missing_transitions(self):
        selected = self.source/'adduser'
        copied = self.destination/'adduser'
        selected.write_text('file')
        self.transfer()
        self.assertEqual(copied.read_text(), 'file')
        selected.unlink()
        selected.symlink_to('../unrelated-secret')
        self.transfer()
        self.assertTrue(copied.is_symlink())
        self.assertEqual(os.readlink(copied), '../unrelated-secret')
        selected.unlink()
        selected.mkdir()
        (selected/'nested').write_text('directory')
        self.transfer()
        self.assertEqual((copied/'nested').read_text(), 'directory')
        (selected/'nested').unlink()
        (selected/'replacement').write_text('updated')
        self.transfer()
        self.assertFalse((copied/'nested').exists())
        self.assertEqual((copied/'replacement').read_text(), 'updated')
        (selected/'replacement').unlink()
        selected.rmdir()
        self.transfer()
        self.assertFalse(os.path.lexists(copied))

    def test_unrelated_destination_entry_is_preserved(self):
        (self.destination/'unrelated').write_text('keep')
        self.transfer()
        self.assertEqual((self.destination/'unrelated').read_text(), 'keep')

    def test_socket_and_nested_device_are_rejected(self):
        selected = self.source/'adduser'
        selected.mkdir()
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(selected/'socket'))
            with self.assertRaisesRegex(ValueError, 'unsupported filesystem object'):
                self.transfer()
        (selected/'socket').unlink()
        with patch('asb_snapshot_entry._validate_tree', side_effect=ValueError('nested filesystem')):
            with self.assertRaisesRegex(ValueError, 'nested filesystem'):
                self.transfer()

    def test_destination_socket_is_not_deleted(self):
        (self.source/'adduser').write_text('replacement')
        destination=self.destination/'adduser'
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(destination))
            with self.assertRaisesRegex(ValueError,'unsupported filesystem object'):
                self.transfer()
            self.assertTrue(destination.exists())

    def test_invalid_name_or_same_parent_fails(self):
        for name in ('', '.', '..', 'a/b', 'a\0b', '*', '?', '[abc]'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                transfer_entry(self.source, self.destination, name, ['rsync'])
        with self.assertRaises(ValueError):
            transfer_entry(self.source, self.source, 'adduser', ['rsync'])

    def test_same_device_bind_mount_and_concurrent_disappearance_are_rejected(self):
        selected = self.source/'adduser'
        selected.write_text('file')
        with patch('asb_snapshot_entry._mount_id', side_effect=[10, 11]):
            with self.assertRaisesRegex(ValueError, 'nested filesystem'):
                self.transfer()
        with patch('asb_snapshot_entry._validate_tree', side_effect=FileNotFoundError):
            with self.assertRaisesRegex(RuntimeError, 'changed while being inspected'):
                self.transfer()

    def test_round_trip_restores_only_selected_entry(self):
        (self.source/'adduser').write_text('before')
        self.transfer()
        (self.source/'adduser').write_text('after')
        (self.source/'untouched').write_text('other')
        transfer_entry(self.destination, self.source, 'adduser', ['rsync'])
        self.assertEqual((self.source/'adduser').read_text(), 'before')
        self.assertEqual((self.source/'untouched').read_text(), 'other')

    def test_transfer_does_not_replace_destination_parent_metadata(self):
        (self.source/'adduser').write_text('file')
        self.source.chmod(0o700)
        self.destination.chmod(0o755)
        self.transfer()
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o755)

    def test_equal_size_and_timestamp_do_not_hide_changed_content(self):
        selected=self.source/'adduser'
        selected.write_text('first')
        self.transfer()
        timestamp=selected.stat().st_mtime_ns
        selected.write_text('other')
        os.utime(selected,ns=(timestamp,timestamp))
        self.transfer()
        self.assertEqual((self.destination/'adduser').read_text(),'other')

    def test_legacy_root_restores_file_symlink_directory_and_missing(self):
        backup='.asb-legacy-'+'a'*32
        selected=self.source/'adduser'
        for kind in ('file','symlink','directory','missing'):
            with self.subTest(kind=kind):
                if kind == 'file':selected.write_text('original')
                if kind == 'symlink':selected.symlink_to('../unrelated-secret')
                if kind == 'directory':selected.mkdir()
                receipt=prepare_legacy_root(self.source,backup)
                self.assertTrue(selected.is_dir())
                restore_legacy_root(self.source,backup,receipt)
                if kind == 'file':
                    self.assertEqual(selected.read_text(),'original');selected.unlink()
                elif kind == 'symlink':
                    self.assertEqual(os.readlink(selected),'../unrelated-secret');selected.unlink()
                elif kind == 'directory':selected.rmdir()
                else:self.assertFalse(os.path.lexists(selected))
                self.assertFalse(os.path.lexists(self.source/backup))

    def test_legacy_root_preserves_original_if_target_is_modified(self):
        backup='.asb-legacy-'+'a'*32
        selected=self.source/'adduser';selected.write_text('original')
        receipt=prepare_legacy_root(self.source,backup)
        (selected/'unexpected').write_text('keep')
        with self.assertRaises(OSError):restore_legacy_root(self.source,backup,receipt)
        self.assertEqual((self.source/backup).read_text(),'original')
        self.assertEqual((selected/'unexpected').read_text(),'keep')

    def test_legacy_root_rejects_existing_backup_and_nested_mount(self):
        backup='.asb-legacy-'+'a'*32
        selected=self.source/'adduser';selected.write_text('original')
        (self.source/backup).write_text('do not replace')
        with self.assertRaisesRegex(ValueError,'backup already exists'):
            prepare_legacy_root(self.source,backup)
        self.assertEqual((self.source/backup).read_text(),'do not replace')
        (self.source/backup).unlink()
        with patch('asb_snapshot_entry._mount_id',side_effect=[10,11]):
            with self.assertRaisesRegex(ValueError,'nested filesystem'):
                prepare_legacy_root(self.source,backup)
        self.assertEqual(selected.read_text(),'original')

    def test_legacy_root_retains_original_when_backup_or_mount_changes(self):
        backup='.asb-legacy-'+'a'*32
        selected=self.source/'adduser';selected.write_text('original')
        receipt=prepare_legacy_root(self.source,backup)
        with patch('asb_snapshot_entry._mount_id',side_effect=[10,11]):
            with self.assertRaisesRegex(ValueError,'nested filesystem'):
                restore_legacy_root(self.source,backup,receipt)
        self.assertEqual((self.source/backup).read_text(),'original')
        moved=self.source/'moved';(self.source/backup).rename(moved)
        (self.source/backup).write_text('replacement')
        with self.assertRaisesRegex(RuntimeError,'backup changed'):
            restore_legacy_root(self.source,backup,receipt)
        self.assertEqual(moved.read_text(),'original')


if __name__ == '__main__':
    unittest.main()
