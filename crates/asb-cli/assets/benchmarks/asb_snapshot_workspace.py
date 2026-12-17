"""Experimental snapshot workspace provisioner for a disposable guest or VM."""
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import struct
import subprocess

TYPED_ENTRY_MARKER = '.asb-snapshot-entry.json'


def write_typed_entry_layout(workspace):
    """Record the one explicitly supported non-directory snapshot root."""
    marker = Path(workspace)/TYPED_ENTRY_MARKER
    with marker.open('x', encoding='utf-8') as output:
        json.dump({'schema_version': 1, 'path': '/run/adduser', 'storage': '.asb-entry'}, output,
                  sort_keys=True, separators=(',', ':'))


def has_typed_entry_layout(workspace):
    marker = Path(workspace)/TYPED_ENTRY_MARKER
    if not os.path.lexists(marker):
        return False
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_size > 4096:
        raise ValueError('snapshot entry layout is malformed')
    try:
        value = json.loads(marker.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError('snapshot entry layout is malformed') from error
    if (not isinstance(value,dict) or set(value) != {'schema_version','path','storage'}
            or type(value['schema_version']) is not int or value['schema_version'] != 1
            or value['path'] != '/run/adduser' or value['storage'] != '.asb-entry'):
        raise ValueError('snapshot entry layout is unsupported')
    storage = Path(workspace)/'.asb-entry'
    if storage.is_symlink() or not storage.is_dir():
        raise ValueError('snapshot entry storage is unavailable')
    return True


def reconcile_workload_entry_roots(recorded, requested, typed):
    """Allow only the documented legacy-to-typed adduser layout transition."""
    recorded, requested = list(recorded), list(requested)
    legacy = '/run/adduser'
    if typed:
        if recorded != requested or legacy in recorded:
            raise ValueError('snapshot archive roots differ from mounted task roots')
        return recorded
    if recorded == requested:
        return recorded
    if legacy in recorded and legacy not in requested:
        without = [root for root in recorded if root != legacy]
        if without == requested:
            return recorded
    raise ValueError('snapshot archive roots differ from mounted task roots')


def reconcile_isolated_replay_roots(baseline, target, extras, typed_entry):
    """Use recorded roots unless a caller explicitly requests a root layout."""
    recorded = recorded_root_names(baseline, target, ())
    recorded_typed = has_typed_entry_layout(baseline)
    requested = [target, *extras]
    if typed_entry:
        return reconcile_workload_entry_roots(recorded, requested, recorded_typed), recorded_typed
    if recorded_typed:
        raise ValueError('snapshot archive requires typed entry custody')
    if extras and recorded != requested:
        raise ValueError('snapshot archive roots differ from mounted task roots')
    return recorded, False


def require_loop_device(info, number):
    if not stat.S_ISBLK(info.st_mode) or info.st_rdev != os.makedev(7, number):
        raise RuntimeError('snapshot loop node is not the expected block device')


def configure_loop(node, image, number):
    """Atomically attach the owned image with kernel autoclear enabled."""
    device = os.open(node, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require_loop_device(os.fstat(device), number)
        backing = os.open(image, os.O_RDWR | os.O_CLOEXEC)
        try:
            # Linux loop_config: fd, block size, loop_info64, reserved[8].
            config = struct.pack('=II5Q4I64s64s32s2Q8Q', backing, 0,
                                 0, 0, 0, 0, 0, 0, 0, 0, 4,
                                 b'', b'', b'', 0, 0, *([0] * 8))
            fcntl.ioctl(device, 0x4C0A, config)
        finally:
            os.close(backing)
    except BaseException:
        os.close(device)
        raise
    return device


def replay_roots(baseline, target, extras, validate_paths=True):
    """Restore the recorded root layout, or validate an explicit override."""
    baseline = Path(baseline)
    marker = baseline / '.asb-snapshot-roots.json'
    configured = [str(Path(item).resolve()) if validate_paths else str(Path(item)) for item in [target, *extras]]
    if not marker.exists():
        if extras:
            raise ValueError('snapshot archive does not describe its captured roots')
        return [target]
    try:
        recorded = json.loads(marker.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError('snapshot archive does not describe its captured roots') from error
    if (not isinstance(recorded, list) or len(recorded) < 2
            or any(not isinstance(item, str) or not Path(item).is_absolute() for item in recorded)
            or recorded[0] != configured[0] or (extras and recorded != configured)
            or not all((baseline / str(i)).is_dir() for i in range(len(recorded)))):
        raise ValueError('snapshot archive does not match the configured roots')
    paths = [Path(item) for item in recorded]
    if ((validate_paths and any(path.is_symlink() or not path.is_dir() or str(path.resolve()) != str(path) for path in paths))
            or any('..' in path.parts or str(path) != value for path,value in zip(paths,recorded))
            or any(a == b or a in b.parents or b in a.parents for i, a in enumerate(paths) for b in paths[i+1:])):
        raise ValueError('snapshot archive roots are unavailable or overlap')
    return recorded


def recorded_root_names(baseline, target, extras=()):
    """Inspect an archive's root layout without resolving paths in custody."""
    return replay_roots(baseline, target, extras, validate_paths=False)


class SnapshotWorkspace:
    """Own a sparse filesystem image, dynamic loop device and task subvolume."""
    def __init__(self, image, mountpoint, size, mkfs, btrfs, rsync):
        self.image, self.mountpoint = Path(image), Path(mountpoint)
        self.size, self.mkfs, self.btrfs, self.rsync = size, list(mkfs), list(btrfs), list(rsync)
        if (size is not None and (type(size) is not int or size <= 0)) or not all((self.mkfs, self.btrfs, self.rsync)):
            raise ValueError('snapshot workspace configuration is invalid')
        self.loop = None
        self.mounted = False
    def prepare(self, source, extra_sources=(), seed=True, root_names=None, workspace_name='workspace'):
        source = Path(source)
        if workspace_name not in ('workspace','snapshot-staging'):
            raise ValueError('snapshot workspace name is invalid')
        if not source.is_dir():
            raise ValueError('snapshot workspace source is unavailable')
        extras = [Path(item) for item in extra_sources]
        roots = [source] + extras
        if root_names is not None and (len(root_names) != len(roots) or
                any(not isinstance(name,str) or not name.startswith('/') for name in root_names)):
            raise ValueError('snapshot root names are invalid')
        if extras:
            resolved = [item.resolve() for item in roots]
            if any(not item.is_absolute() or item.is_symlink() or not item.is_dir() for item in roots):
                raise ValueError('snapshot roots must be existing absolute directories')
            if any(a == b or a in b.parents or b in a.parents
                   for i, a in enumerate(resolved) for b in resolved[i+1:]):
                raise ValueError('snapshot roots must not overlap')
        try:
            size = self.size
            if size is None:
                try:
                    space = os.statvfs(self.image.parent)
                except OSError as error:
                    raise RuntimeError('cannot determine snapshot storage capacity') from error
                size = space.f_bavail * (space.f_frsize or space.f_bsize)
                if size <= 0:
                    raise RuntimeError('snapshot storage has no available space')
            with self.image.open('xb') as image:
                # Do not expand an image to all available space on a backing
                # filesystem that eagerly allocates truncated zeroes. The
                # small probe is not a workspace size limit.
                probe = min(size, 8 * 1024**2)
                image.truncate(probe)
                image.flush()
                sparse = os.fstat(image.fileno()).st_blocks * 512 < probe
                if sparse:
                    image.truncate(size)
            if not sparse:
                raise RuntimeError('snapshot storage is not sparse; use a filesystem that supports sparse files')
            subprocess.run(self.mkfs + ['-q', str(self.image)], check=True, stdout=subprocess.DEVNULL, timeout=60)
            # The container may expose loop-control without pre-created loop
            # nodes. Allocate a free number dynamically and create its node
            # inside the guest, rather than requiring a particular host device.
            # GET_FREE does not reserve the device. Another replica can take it
            # before losetup, so retry only that collision and never detach a
            # device unless this owner successfully attached it.
            for attempt in range(32):
                with open('/dev/loop-control', 'rb', buffering=0) as control:
                    number = fcntl.ioctl(control.fileno(), 0x4C82)
                node = Path('/dev') / f'loop{number}'
                if not node.exists():
                    try:
                        os.mknod(node, stat.S_IFBLK | 0o600, os.makedev(7, number))
                    except FileExistsError:
                        pass
                require_loop_device(node.lstat(), number)
                try:
                    device = configure_loop(node, self.image, number)
                except OSError as error:
                    if error.errno == errno.EBUSY and attempt < 31:
                        continue
                    if error.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
                        raise RuntimeError('snapshot workspace requires atomic loop autoclear support; use a Linux kernel with LOOP_CONFIGURE') from error
                    raise
                break
            try:
                self.mountpoint.mkdir(parents=True, exist_ok=False)
                subprocess.run(['mount', '-t', 'btrfs', str(node), str(self.mountpoint)], check=True, timeout=60)
                self.mounted = True
            finally:
                os.close(device)
            workspace = self.mountpoint/workspace_name
            if not seed:
                return workspace
            subprocess.run(self.btrfs + ['subvolume', 'create', str(workspace)], check=True,
                           stdout=subprocess.DEVNULL, timeout=60)
            if extras:
                # One Btrfs subvolume gives every tool boundary a single,
                # ordered snapshot of all configured guest roots.
                for index, root in enumerate(roots):
                    destination = workspace / str(index)
                    destination.mkdir()
                    subprocess.run(self.rsync + ['-aHAX', str(root)+'/', str(destination)+'/'],
                                   check=True, stdout=subprocess.DEVNULL, timeout=300)
            else:
                subprocess.run(self.rsync + ['-aHAX', str(source)+'/', str(workspace)+'/'], check=True,
                               stdout=subprocess.DEVNULL, timeout=300)
            if extras:
                (workspace/'.asb-snapshot-roots.json').write_text(
                    json.dumps(root_names or [str(item.resolve()) for item in roots]), encoding='utf-8')
            return workspace
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                raise RuntimeError('snapshot workspace preparation failed and cleanup did not settle; retained image') from cleanup
            if isinstance(error, (OSError, subprocess.SubprocessError)):
                raise RuntimeError('snapshot workspace preparation failed; retained image') from error
            raise

    def restore_baseline(self, baseline, workspace_name='workspace'):
        """Create a writable, shared-data workspace from a received snapshot."""
        if workspace_name not in ('workspace','snapshot-staging'):
            raise ValueError('snapshot workspace name is invalid')
        workspace = self.mountpoint/workspace_name
        if not self.mounted or not Path(baseline).is_dir() or workspace.exists():
            raise ValueError('snapshot replay baseline or workspace is unavailable')
        try:
            subprocess.run(self.btrfs + ['subvolume', 'snapshot', str(baseline), str(workspace)],
                           check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=300)
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError('snapshot replay baseline could not be restored') from error
        return workspace

    def close(self):
        if self.mounted:
            try:
                subprocess.run(['umount', str(self.mountpoint)], check=True, timeout=60)
            except (OSError, subprocess.SubprocessError) as error:
                raise RuntimeError('snapshot workspace is still mounted') from error
            self.mounted = False
        if self.loop:
            try:
                subprocess.run(['losetup', '-d', self.loop], check=True, timeout=60)
            except (OSError, subprocess.SubprocessError) as error:
                raise RuntimeError('snapshot workspace loop device remains attached') from error
            self.loop = None
