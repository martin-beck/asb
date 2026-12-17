"""Transfer one explicitly selected filesystem entry at a frozen boundary.

This building block does not freeze a task or publish a snapshot. Callers must
provide those guarantees and must not treat a failed transfer as a boundary.
"""
import os
from pathlib import Path
import stat
import subprocess
import re


def _descriptor_mount_id(descriptor):
    with open(f'/proc/self/fdinfo/{descriptor}', encoding='ascii') as info:
        matches = [line.split(':', 1)[1].strip() for line in info if line.startswith('mnt_id:')]
    if len(matches) != 1 or not matches[0].isdigit():
        raise RuntimeError('snapshot entry mount identity is unavailable')
    return int(matches[0])


def _mount_id(path):
    descriptor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return _descriptor_mount_id(descriptor)
    finally:
        os.close(descriptor)


def _validate_tree(path, parent_device, parent_mount):
    """Reject nonportable objects and nested mounts before copying."""
    info = path.lstat()
    if info.st_dev != parent_device or _mount_id(path) != parent_mount:
        raise ValueError('snapshot entry includes a nested filesystem')
    if stat.S_ISLNK(info.st_mode) or stat.S_ISREG(info.st_mode):
        return
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('snapshot entry contains an unsupported filesystem object')
    with os.scandir(path) as entries:
        for entry in entries:
            _validate_tree(Path(entry.path), parent_device, parent_mount)


def validate_selected(parent, name):
    """Reject unsafe source or destination state without following symlinks."""
    parent = Path(parent)
    selected = parent/name
    try:
        selected.lstat()
    except FileNotFoundError:
        return
    try:
        _validate_tree(selected, parent.stat().st_dev, _mount_id(parent))
    except FileNotFoundError:
        raise RuntimeError('snapshot entry changed while being inspected') from None


def prepare_legacy_root(parent, backup):
    """Preserve a file/symlink while temporarily exposing a directory root."""
    parent = Path(parent)
    if not re.fullmatch(r'\.asb-legacy-[0-9a-f]{32}', backup):
        raise ValueError('legacy snapshot backup name is invalid')
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError('legacy snapshot parent is unavailable')
    selected, saved = parent/'adduser', parent/backup
    if os.path.lexists(saved):
        raise ValueError('legacy snapshot backup already exists')
    validate_selected(parent, 'adduser')
    try:
        info = selected.lstat()
    except FileNotFoundError:
        selected.mkdir()
        return {'kind':'missing', 'inode':selected.stat().st_ino}
    if stat.S_ISDIR(info.st_mode):
        return {'kind':'directory'}
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        raise ValueError('legacy snapshot target is not a regular file or symlink')
    # This runs before the agent launches, in its owned container. The unique
    # backup is never followed and is retained if cleanup cannot be verified.
    os.rename(selected, saved)
    try:
        selected.mkdir()
    except BaseException:
        os.rename(saved, selected)
        raise
    return {'kind':'preserved','inode':selected.stat().st_ino,
            'backup_inode':info.st_ino,'backup_device':info.st_dev}


def restore_legacy_root(parent, backup, receipt):
    """Restore only the exact root created by prepare_legacy_root."""
    parent = Path(parent)
    if not re.fullmatch(r'\.asb-legacy-[0-9a-f]{32}', backup):
        raise ValueError('legacy snapshot backup name is invalid')
    if not isinstance(receipt,dict) or receipt.get('kind') not in ('missing','directory','preserved'):
        raise ValueError('legacy snapshot receipt is invalid')
    if receipt['kind'] == 'directory':
        return
    selected, saved = parent/'adduser', parent/backup
    validate_selected(parent, 'adduser')
    info=selected.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_ino != receipt.get('inode'):
        raise RuntimeError('legacy snapshot target changed; original entry retained')
    if receipt['kind'] == 'preserved':
        validate_selected(parent, backup)
        original=saved.lstat()
        if (original.st_ino != receipt.get('backup_inode') or
                original.st_dev != receipt.get('backup_device')):
            raise RuntimeError('legacy snapshot backup changed; original entry retained')
    # An unexpected nonempty directory is evidence of incomplete unmount or
    # copy-back and must never be recursively removed.
    selected.rmdir()
    if receipt['kind'] == 'preserved':
        try:os.rename(saved,selected)
        except BaseException:
            raise RuntimeError('legacy snapshot restore failed; original entry retained') from None


if __name__ == '__main__':
    import json
    import sys
    if len(sys.argv) != 4 or sys.argv[1] not in ('prepare','restore'):
        raise SystemExit('invalid legacy snapshot entry command')
    action, backup, receipt = sys.argv[1:]
    if action == 'prepare':
        if receipt != '-':raise SystemExit('invalid legacy snapshot entry request')
        print(json.dumps(prepare_legacy_root('/run',backup),separators=(',',':')))
    else:
        restore_legacy_root('/run',backup,json.loads(receipt))


def transfer_entry(source_parent, destination_parent, name, rsync):
    """Replace one destination entry with the selected source entry, if any.

    The private destination parent must exist and be accessible to rsync.
    Both parents must remain stable and all writers must be stopped throughout
    the operation. Failed transfers may leave partial destination state.
    """
    source_parent, destination_parent = Path(source_parent), Path(destination_parent)
    if (not isinstance(name, str) or not name or name in ('.', '..')
            or any(character in name for character in '/\0*?[') or not rsync):
        raise ValueError('snapshot entry selection is invalid')
    if (source_parent.is_symlink() or destination_parent.is_symlink()
            or not source_parent.is_dir() or not destination_parent.is_dir()):
        raise ValueError('snapshot entry parent is unavailable')
    if os.path.samefile(source_parent, destination_parent):
        raise ValueError('snapshot entry parents must be distinct')
    source = source_parent/name
    validate_selected(source_parent,name)
    validate_selected(destination_parent,name)
    command = list(rsync) + [
        '-aHAX', '--checksum', '--delete', '--delete-missing-args', '--force', '--one-file-system',
        str(source), str(destination_parent) + '/',
    ]
    try:
        subprocess.run(command, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError('snapshot entry transfer failed; destination may be partial') from error
