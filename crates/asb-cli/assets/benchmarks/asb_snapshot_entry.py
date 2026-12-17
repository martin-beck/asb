"""Transfer one explicitly selected filesystem entry at a frozen boundary.

This building block does not freeze a task or publish a snapshot. Callers must
provide those guarantees and must not treat a failed transfer as a boundary.
"""
import os
from pathlib import Path
import stat
import subprocess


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
