"""Experimental controller-owned lifetime for the guest snapshot supervisor."""
from pathlib import Path
from pathlib import PurePosixPath
import hashlib
import hmac
import ctypes
import json
import os
import re
import secrets
import selectors
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import threading

from asb_execution import ExecutionError
from asb_staging import upload

SNAPSHOT_PYTHON = '/opt/asb-private/tools/python3/python3'
SNAPSHOT_PATH = 'PATH=/usr/sbin:/usr/bin:/sbin:/bin'
REPLAY_WITNESS_NAME = 'snapshot-replay-apply-witness.json'
REPLAY_WITNESS_LIMIT = 4 * 1024 * 1024
_DIFF_LINE_LIMIT = 16 * 1024
_DIFF_RECORD_LIMIT = 100000
_IDENTITY_OUTPUT_LIMIT = 64 * 1024**3
_IDENTITY_NODE_LIMIT = 2000000
_IDENTITY_MEMBER_NAME_LIMIT = 16 * 1024
_IDENTITY_WITNESS_MEMBER_LIMIT = 65536
_IDENTITY_WITNESS_NAME_BYTES_LIMIT = 8 * 1024**2
_IDENTITY_WITNESS_CHANGED_LIMIT = 8
_IDENTITY_WITNESS_PATH_LIMIT = 96
_INTERNAL_ROOTS = (PurePosixPath('/opt/asb-private'), PurePosixPath('/opt/asb-project'),
                   PurePosixPath('/opt/asb-runtime'),
                   PurePosixPath('/asb-snapshot-storage'), PurePosixPath('/logs'),
                   PurePosixPath('/run/mount'))
_GATE_RELEASE = re.compile(r'/tmp/\.asb-gate-release-[0-9a-f]{32}')
_RUNTIME_ROOTS = ('/opt/asb-project', '/opt/asb-runtime', '/opt/asb-private')
_VOLATILE_RUNTIME_ROOTS = (PurePosixPath('/opt/asb-private/attempt'),
                           PurePosixPath('/opt/asb-private/agent-state'))


def _witness_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:raise ValueError('duplicate witness key')
        result[key] = value
    return result


def _canonical_replay_witness(data):
    receipt = json.loads(data, object_pairs_hook=_witness_pairs)
    keys = {'schema_version','events','dropped','dropped_saturated','scope',
            'causal_attribution','observer_failures'}
    if not isinstance(receipt,dict) or set(receipt) != keys:
        raise ValueError('invalid witness fields')
    integer = lambda value, low, high: type(value) is int and low <= value <= high
    if (type(receipt['schema_version']) is not int or receipt['schema_version'] != 1
            or receipt['scope'] != 'snapshot-apply-only' or receipt['causal_attribution'] is not False
            or type(receipt['dropped_saturated']) is not bool
            or not integer(receipt['dropped'],0,4294967295)
            or not integer(receipt['observer_failures'],0,1)
            or not isinstance(receipt['events'],list) or len(receipt['events']) > 8192):
        raise ValueError('invalid witness header')
    fields = {'schema_version','kind','phase','snapshot_sequence','native_ordinal_candidate',
              'ordinal_source','thread_id_candidate','identity_source','monotonic_ns','clock_domain','outcome'}
    events = []
    for event in receipt['events']:
        if not isinstance(event,dict) or set(event) != fields:
            raise ValueError('invalid witness event fields')
        ordinal = event['native_ordinal_candidate']
        if (type(event['schema_version']) is not int or event['schema_version'] != 1
                or event['kind'] != 'snapshot-replay-apply' or event['phase'] not in ('begin','end')
                or not integer(event['snapshot_sequence'],1,9007199254740991)
                or not (ordinal is None or integer(ordinal,0,9007199254740991))
                or event['ordinal_source'] != ('unknown' if ordinal is None else 'alias-unverified')
                or not integer(event['thread_id_candidate'],1,4294967295)
                or event['identity_source'] != 'userspace-unverified'
                or not integer(event['monotonic_ns'],0,18446744073709551615)
                or event['clock_domain'] != 'supervisor-monotonic-unverified'
                or (event['phase'] == 'begin' and event['outcome'] is not None)
                or (event['phase'] == 'end' and event['outcome'] not in ('completed','failed'))):
            raise ValueError('invalid witness event')
        events.append({key:event[key] for key in sorted(fields)})
    canonical = {key:receipt[key] for key in sorted(keys) if key != 'events'}
    canonical['events'] = events
    canonical['custody'] = 'untrusted-task-writable-storage'
    canonical['supervisor_origin_verified'] = False
    return json.dumps(canonical,separators=(',',':'),sort_keys=True).encode('ascii')


def retain_replay_witness(task):
    """Copy optional bounded evidence without overwriting an existing artifact."""
    try:
        source = task.workspace.snapshot_storage/REPLAY_WITNESS_NAME
        fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(REPLAY_WITNESS_LIMIT + 1)
        if len(data) > REPLAY_WITNESS_LIMIT:
            return
        data = _canonical_replay_witness(data)
        fd = os.open(task.artifacts/REPLAY_WITNESS_NAME,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    except Exception:
        # A missing, conflicting, or damaged optional receipt never fails replay.
        pass


def _process_start_ticks(pid):
    raw=Path(f'/proc/{pid}/stat').read_text(encoding='ascii')
    close=raw.rfind(')')
    if close < 0:raise ValueError('snapshot process identity is unavailable')
    fields=raw[close+2:].split()
    if len(fields) <= 19 or not fields[19].isdigit():
        raise ValueError('snapshot process identity is unavailable')
    return int(fields[19])


def _verify_process_ticks(pid, expected):
    if expected is not None and _process_start_ticks(pid) != expected:
        raise ValueError('snapshot process identity changed during namespace handoff')


def _read_marker_library(path):
    fd=os.open(path,os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 1024*1024:
            raise ValueError('snapshot replay marker build is invalid')
        chunks=[];remaining=info.st_size
        while remaining:
            chunk=os.read(fd,min(remaining,65536))
            if not chunk:raise ValueError('snapshot replay marker build is truncated')
            chunks.append(chunk);remaining-=len(chunk)
        if os.read(fd,1):raise ValueError('snapshot replay marker build changed')
        return b''.join(chunks)
    finally:os.close(fd)


def _marker_budget(deadline, maximum=5):
    # Optional observation must leave preparation its own time to complete.
    remaining=deadline-time.monotonic()
    budget=min(maximum,max(0,(remaining-1)/4))
    if budget < .05:raise TimeoutError('snapshot marker has no optional preparation budget')
    return budget


def _build_marker_library(directory,timeout=5):
    """Compile a bounded per-attempt marker; never load it in the controller."""
    compiler=shutil.which('cc')
    if not compiler:raise ValueError('snapshot replay marker C compiler is unavailable')
    with tempfile.TemporaryDirectory(prefix='asb-marker-',dir=directory) as build:
        source=Path(__file__).with_name('asb_replay_kernel_marker.c')
        output=Path(build)/'marker.so'
        subprocess.run([compiler,'-shared','-fPIC','-O2',str(source),'-o',str(output)],
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       check=True,timeout=timeout)
        return _read_marker_library(output)


def _cgroup_state(directory):
    values = {}
    for line in (Path(directory)/'cgroup.events').read_text(encoding='ascii').splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] in values or parts[1] not in ('0','1'):
            raise ValueError('snapshot freezer state is malformed')
        values[parts[0]] = int(parts[1])
    if 'frozen' not in values:
        raise ValueError('snapshot freezer state is unavailable')
    return values


def _wait_frozen(directory, expected, deadline):
    while True:
        if _cgroup_state(directory)['frozen'] == expected:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError('snapshot freezer did not reach its requested state')
        time.sleep(0.01)


def _validate_owned_writers(directory, live_roots, supervisor_pid, *, proc='/proc'):
    """Reject visible foreign holders of the live overlay's filesystem.

    This diagnostic scan is not an exclusive-writer proof: overlay backing
    files have different device IDs, and new openers or asynchronous writes
    may appear after the scan. Trusted host and custodian ownership is an
    additional explicit assumption, not a result of this scan.
    """
    directory,proc = Path(directory),Path(proc)
    cgroup_pids=set()
    for path in [directory,*directory.rglob('cgroup.procs')]:
        if path == directory:path = path/'cgroup.procs'
        for value in path.read_text(encoding='ascii').split():
            if not value.isdigit():raise ValueError('snapshot cgroup process list is malformed')
            cgroup_pids.add(int(value))
    if not cgroup_pids or supervisor_pid is None or supervisor_pid in cgroup_pids or os.getpid() in cgroup_pids:
        raise ValueError('snapshot custodian is not outside the owned task scope')
    cgroup_pids.update((supervisor_pid,os.getpid()))
    devices={os.stat(root).st_dev for root in live_roots}
    if not devices:raise ValueError('snapshot workspace roots are unavailable')
    for entry in proc.iterdir():
        if not entry.name.isdigit():continue
        pid=int(entry.name)
        if pid in cgroup_pids or pid == supervisor_pid:continue
        try:
            for descriptor in (entry/'fd').iterdir():
                try:
                    if descriptor.stat().st_dev in devices:
                        raise ValueError('snapshot workspace has an external file holder')
                except FileNotFoundError:pass
            for name in ('cwd','root'):
                try:
                    if (entry/name).stat().st_dev in devices:
                        raise ValueError('snapshot workspace has an external directory holder')
                except FileNotFoundError:pass
            for line in (entry/'maps').read_text(encoding='ascii').splitlines():
                parts=line.split(maxsplit=5)
                if len(parts) < 5 or ':' not in parts[3]:
                    raise ValueError('snapshot process mappings are malformed')
                major,minor=parts[3].split(':',1)
                if os.makedev(int(major,16),int(minor,16)) in devices:
                    raise ValueError('snapshot workspace has an external mapping')
        except FileNotFoundError:pass
        except PermissionError as error:
            raise ValueError('snapshot external file holders cannot be inspected') from error


def _freeze_watchdog(directory, owner, timeout, ready, control):
    """Freeze an owned cgroup; independently thaw on timeout or controller death."""
    os.set_blocking(ready,False)
    os.write(ready,b'A')
    owner_fd = os.pidfd_open(owner)
    try:group_fd = os.open(directory,os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    except BaseException:
        os.close(owner_fd);raise
    directory = Path(f'/proc/self/fd/{group_fd}')
    freezer = directory/'cgroup.freeze'
    with selectors.DefaultSelector() as selector:
        selector.register(control,selectors.EVENT_READ)
        if not selector.select(10) or os.read(control,1) != b'G':
            os.close(owner_fd);os.close(group_fd);os.close(control);os.close(ready)
            raise RuntimeError('snapshot freezer was not authorized to start')
    armed = False
    released = False
    try:
        if _cgroup_state(directory)['frozen']:
            raise ValueError('snapshot task cgroup is already frozen')
        armed = True
        freezer.write_text('1',encoding='ascii')
        _wait_frozen(directory,1,time.monotonic()+min(timeout,10))
        os.write(ready,b'F')
        os.close(ready)
        ready = None
        with selectors.DefaultSelector() as selector:
            selector.register(owner_fd,selectors.EVENT_READ,'owner')
            selector.register(control,selectors.EVENT_READ,'control')
            events=selector.select(timeout)
            released = (len(events) == 1 and events[0][0].data == 'control'
                        and os.read(control,1) == b'R')
    finally:
        try:
            if armed:
                freezer.write_text('0',encoding='ascii')
                _wait_frozen(directory,0,time.monotonic()+10)
        finally:
            if ready is not None:
                os.close(ready)
            os.close(owner_fd)
            os.close(group_fd)
            os.close(control)
    if not released:
        raise RuntimeError('snapshot freezer expired or its controller disappeared')


class FrozenTask:
    """Bounded cgroup freeze; the watchdog must run outside the frozen scope.

    This only stops processes in the cgroup. Callers must separately prove
    exclusive ownership of all backing stores and drain asynchronous I/O.
    """
    def __init__(self, directory, timeout=30):
        if not isinstance(timeout,(int,float)) or not 0 < timeout <= 600:
            raise ValueError('snapshot freeze timeout is invalid')
        self.directory = Path(directory)
        self.timeout = timeout
        self.pid = None
        self.control = None
        self.lock_fd = None

    def check(self):
        if self.pid is None:
            raise RuntimeError('snapshot freezer is not active')
        try:
            pid,status = os.waitpid(self.pid,os.WNOHANG)
        except ChildProcessError as error:
            raise RuntimeError('snapshot freezer watchdog disappeared') from error
        if pid:
            self.pid = None
            os.close(self.control);self.control=None
            os.close(self.lock_fd);self.lock_fd=None
            raise RuntimeError('snapshot freezer expired before the boundary completed')
        if _cgroup_state(self.directory)['frozen'] != 1:
            raise RuntimeError('snapshot task is not frozen')

    def __enter__(self):
        if self.pid is not None:
            raise RuntimeError('snapshot freezer is already active')
        if self.directory.resolve() == Path('/sys/fs/cgroup'):
            raise ValueError('snapshot freezer cannot freeze the host root cgroup')
        import fcntl
        self.lock_fd=os.open(self.directory,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:fcntl.flock(self.lock_fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            os.close(self.lock_fd);self.lock_fd=None
            raise RuntimeError('snapshot task freezer is already owned') from None
        read_fd,write_fd = os.pipe2(os.O_CLOEXEC)
        control_read,control_write = os.pipe2(os.O_CLOEXEC)
        owner = os.getpid()
        try:
            pid = os.fork()
        except BaseException:
            for descriptor in (read_fd,write_fd,control_read,control_write,self.lock_fd):os.close(descriptor)
            self.lock_fd=None
            raise
        if pid == 0:
            os.close(read_fd)
            os.close(control_write)
            try:
                _freeze_watchdog(self.directory,owner,self.timeout,write_fd,control_read)
            except BaseException:
                os._exit(1)
            os._exit(0)
        self.pid = pid
        os.close(write_fd)
        os.close(control_read)
        self.control = control_write
        armed = False
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(read_fd,selectors.EVENT_READ)
                for expected in (b'A',b'F'):
                    if not selector.select(min(self.timeout,10)+1) or os.read(read_fd,1) != expected:
                        raise RuntimeError('snapshot freezer did not confirm quiescence')
                    if expected == b'A':
                        armed=True
                        os.write(self.control,b'G')
            if _cgroup_state(self.directory)['frozen'] != 1:
                raise RuntimeError('snapshot freezer lost quiescence before acknowledgment')
            return self
        except BaseException:
            if armed:self.__exit__(None,None,None)
            else:
                # No child acknowledgment means it cannot yet have frozen.
                try:os.kill(self.pid,9)
                except ProcessLookupError:pass
                os.waitpid(self.pid,0);self.pid=None
                os.close(self.control);self.control=None
                os.close(self.lock_fd);self.lock_fd=None
            raise
        finally:
            os.close(read_fd)

    def __exit__(self,kind,value,traceback):
        if self.pid is None:
            return
        pid,self.pid = self.pid,None
        try:
            os.write(self.control,b'R')
        except BrokenPipeError:pass
        finally:
            os.close(self.control)
            self.control=None
        _,status = os.waitpid(pid,0)
        os.close(self.lock_fd);self.lock_fd=None
        if _cgroup_state(self.directory)['frozen']:
            raise RuntimeError('snapshot task remains frozen after watchdog exit')
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status):
            raise RuntimeError('snapshot freezer watchdog failed')


class PrivilegedFrozenTask:
    """Use a narrowly scoped sudo helper when the controller is unprivileged."""
    def __init__(self,directory,timeout=300):
        self.directory,self.timeout=directory,timeout
        self.process=None

    def __enter__(self):
        self.process=subprocess.Popen(['sudo','-n',sys.executable,str(Path(__file__)),
            '--freeze',str(self.directory),str(self.timeout)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,start_new_session=True)
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout,selectors.EVENT_READ)
            if not selector.select(15) or self.process.stdout.readline(32) != b'FROZEN\n':
                self.process.stdin.close()
                try:self.process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.process.kill();self.process.wait()
                raise RuntimeError('privileged snapshot freezer could not start')
        return self

    def check(self):
        if self.process is None or self.process.poll() is not None:
            raise RuntimeError('privileged snapshot freezer expired')

    def __exit__(self,kind,value,traceback):
        process,self.process=self.process,None
        if process is None:return
        try:
            if kind is None:
                process.stdin.write(b'RELEASE\n');process.stdin.flush()
            process.stdin.close()
            try:process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill();process.wait()
                raise RuntimeError('privileged snapshot freezer did not settle')
            if process.returncode:
                raise RuntimeError('privileged snapshot freezer failed or expired')
        except BrokenPipeError as error:
            process.wait(timeout=15)
            raise RuntimeError('privileged snapshot freezer expired') from error


def _privileged_freeze(argv):
    if len(argv) != 2 or not re.fullmatch(r'/sys/fs/cgroup/(?:[A-Za-z0-9_.:@-]+/)*[A-Za-z0-9_.:@-]+',argv[0]):
        raise ValueError('invalid privileged snapshot freezer request')
    with FrozenTask(argv[0],float(argv[1])) as guard:
        print('FROZEN',flush=True)
        if sys.stdin.readline() != 'RELEASE\n':
            raise RuntimeError('snapshot freezer control was interrupted')
        guard.check()


class _FreezeHandler(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline(32) != b'FREEZE\n':return
        service=self.server
        self.request.settimeout(service.timeout+10)
        phase='identity-before-freeze'
        try:
            with service.lock:
                service.check_identity()
                phase='freeze-start'
                with PrivilegedFrozenTask(service.directory,service.timeout) as guard:
                    phase='identity-after-freeze'
                    service.check_identity()
                    phase='freeze-ack'
                    self.wfile.write(b'FROZEN\n');self.wfile.flush()
                    while True:
                        phase='wait-for-release'
                        command=self.rfile.readline(32)
                        if command == b'RELEASE\n':break
                        if command not in (b'CAPTURE_ENTRY\n',b'RESTORE_ENTRY\n') or service.entry_transfer is None:
                            raise RuntimeError('snapshot boundary control was interrupted')
                        phase='entry-precheck'
                        guard.check()
                        service.check_identity()
                        phase='entry-transfer'
                        service.entry_transfer(command == b'RESTORE_ENTRY\n')
                        phase='entry-postcheck'
                        guard.check()
                        service.check_identity()
                        phase='entry-ack'
                        self.wfile.write(b'ENTRY_OK\n');self.wfile.flush()
                    phase='release-watchdog-check'
                    guard.check()
                    phase='release-identity-check'
                    service.check_identity()
                    phase='thaw'
                phase='thaw-ack'
                self.wfile.write(b'THAWED\n');self.wfile.flush()
        except (OSError,ValueError,RuntimeError,TimeoutError) as error:
            service.record_failure(phase,error)
            return


class FreezeServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    def __init__(self,path,directory,check_identity,timeout=300,entry_transfer=None,diagnostic=None):
        self.directory,self.check_identity,self.timeout=directory,check_identity,timeout
        self.entry_transfer=entry_transfer
        self.diagnostic=diagnostic
        self.diagnostic_count=0
        self.diagnostic_lock=threading.Lock()
        self.diagnostic_fd=diagnostic.fileno() if diagnostic is not None else None
        self.lock=threading.Lock()
        self.owner=os.stat(directory).st_ino
        super().__init__(str(path),_FreezeHandler)
        os.chmod(path,0o600)

    def record_failure(self,phase,error):
        if self.diagnostic_fd is None:return
        category=('timeout' if isinstance(error,TimeoutError) else
                  'os-error' if isinstance(error,OSError) else
                  'invalid-state' if isinstance(error,ValueError) else 'runtime-error')
        with self.diagnostic_lock:
            if self.diagnostic_count >= 8:return
            self.diagnostic_count += 1
            try:os.write(self.diagnostic_fd,
                         f'snapshot freeze failure: phase={phase} category={category}\n'.encode('ascii'))
            except OSError:pass


def _owned_task_cgroup(pid,ticks):
    _verify_process_ticks(pid,ticks)
    lines=Path(f'/proc/{pid}/cgroup').read_text(encoding='ascii').splitlines()
    paths=[line[3:] for line in lines if line.startswith('0::')]
    if len(paths) != 1 or not paths[0].startswith('/') or '..' in PurePosixPath(paths[0]).parts:
        raise ExecutionError('snapshot task cgroup identity is unavailable')
    directory=Path('/sys/fs/cgroup')/paths[0].lstrip('/')
    if not directory.is_dir() or directory == Path('/sys/fs/cgroup'):
        raise ExecutionError('snapshot task cgroup is unavailable or too broad')
    _verify_process_ticks(pid,ticks)
    return directory


def _namespace_mount(argv):
    """Move one pinned detached mount between two owned mount namespaces."""
    if len(argv) not in (4,6):
        raise ValueError('invalid snapshot namespace mount request')
    source_pid, target_pid, source, target = argv[:4]
    source_start,target_start=(map(int,argv[4:]) if len(argv)==6 else (None,None))
    if not (source_pid.isdigit() and target_pid.isdigit() and int(source_pid) > 1 and int(target_pid) > 1
            and source.startswith('/') and target.startswith('/') and '..' not in PurePosixPath(source).parts
            and '..' not in PurePosixPath(target).parts):
        raise ValueError('invalid snapshot namespace mount request')
    libc = ctypes.CDLL(None,use_errno=True)
    import platform
    if platform.machine() not in ('x86_64','aarch64'):
        raise ValueError('snapshot namespace handoff requires x86_64 or aarch64 Linux')
    libc.setns.argtypes = (ctypes.c_int,ctypes.c_int)
    libc.syscall.restype = ctypes.c_long
    descriptors=[]
    def opened(path, flags, **options):
        descriptor=os.open(path,flags | os.O_CLOEXEC,**options);descriptors.append(descriptor);return descriptor
    try:
        _verify_process_ticks(source_pid,source_start)
        _verify_process_ticks(target_pid,target_start)
        source_ns=opened(f'/proc/{source_pid}/ns/mnt',os.O_RDONLY)
        target_ns=opened(f'/proc/{target_pid}/ns/mnt',os.O_RDONLY)
        expected_source=os.fstat(source_ns).st_ino
        expected_target=os.fstat(target_ns).st_ino
        proc=opened('/proc',os.O_PATH | os.O_DIRECTORY)
        target_root=opened(f'/proc/{target_pid}/root',os.O_PATH | os.O_DIRECTORY)
        target_fd=opened(target.lstrip('/'),os.O_PATH | os.O_NOFOLLOW,dir_fd=target_root)
        _verify_process_ticks(source_pid,source_start)
        _verify_process_ticks(target_pid,target_start)
        import stat
        if stat.S_ISLNK(os.fstat(target_fd).st_mode):raise ValueError('snapshot target is a symlink')
        if libc.setns(source_ns,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        if os.stat('self/ns/mnt',dir_fd=proc).st_ino != expected_source:raise ValueError('snapshot source namespace changed')
        mount_fd=libc.syscall(428,-100,source.encode(),1 | os.O_CLOEXEC)
        if mount_fd < 0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        descriptors.append(mount_fd)
        if libc.setns(target_ns,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        if os.stat('self/ns/mnt',dir_fd=proc).st_ino != expected_target:raise ValueError('snapshot target namespace changed')
        if libc.syscall(429,mount_fd,ctypes.c_char_p(b''),target_fd,ctypes.c_char_p(b''),0x44):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        # Flush completion before any further operation: the caller records
        # the handoff even if this helper is interrupted immediately after it.
        os.write(1,b'MOUNTED\n')
    finally:
        for descriptor in reversed(descriptors):os.close(descriptor)


def _namespace_unmount(argv):
    if len(argv) not in (2,3) or not argv[0].isdigit() or int(argv[0]) <= 1:
        raise ValueError('invalid snapshot namespace unmount request')
    pid,target=argv[:2]
    expected=int(argv[2]) if len(argv)==3 else None
    if not target.startswith('/') or '..' in PurePosixPath(target).parts:
        raise ValueError('invalid snapshot namespace unmount request')
    libc=ctypes.CDLL(None,use_errno=True)
    libc.setns.argtypes=(ctypes.c_int,ctypes.c_int)
    _verify_process_ticks(pid,expected)
    namespace=os.open(f'/proc/{pid}/ns/mnt',os.O_RDONLY | os.O_CLOEXEC)
    root=os.open(f'/proc/{pid}/root',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    proc=os.open('/proc',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _verify_process_ticks(pid,expected)
        if libc.setns(namespace,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        os.fchdir(proc);os.chroot('.');os.chdir('/')
        if libc.umount2(('/self/fd/'+str(root)+target).encode(),0):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    finally:
        for descriptor in (proc,root,namespace):os.close(descriptor)


def _namespace_identity(argv):
    """Return the mount and inode identity of a pinned container path."""
    if len(argv) != 3:
        raise ValueError('invalid snapshot path identity request')
    pid,path,ticks = argv
    if (not pid.isdigit() or int(pid) <= 1 or not ticks.isdigit() or not path.startswith('/')
            or '..' in PurePosixPath(path).parts):
        raise ValueError('invalid snapshot path identity request')
    _verify_process_ticks(pid,int(ticks))
    root = os.open(f'/proc/{pid}/root',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(path.lstrip('/'),os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=root)
        try:
            _verify_process_ticks(pid,int(ticks))
            import stat
            data = os.fstat(fd)
            if stat.S_ISLNK(data.st_mode):
                raise ValueError('snapshot identity path is a symlink')
            lines = Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii').splitlines()
            ids = [line.split(':',1)[1].strip() for line in lines if line.startswith('mnt_id:')]
            if len(ids) != 1 or not ids[0].isdigit():
                raise ValueError('snapshot mount identity is unavailable')
            print(json.dumps({'mount':int(ids[0]),'device':data.st_dev,'inode':data.st_ino},
                             separators=(',',':')),flush=True)
        finally:os.close(fd)
    finally:os.close(root)


def _namespace_pid(container):
    container.reload()
    state=container.attrs.get('State',{})
    value=state.get('Pid')
    if state.get('Running') is not True or type(value) is not int or value <= 1:
        raise ExecutionError('snapshot namespace owner is not running')
    return value,state.get('StartedAt')


def _namespace_bind(argv):
    if len(argv) != 4:
        raise ValueError('invalid snapshot namespace bind request')
    source_pid,target_pid,source,target=argv
    if not (source_pid.isdigit() and target_pid.isdigit() and int(source_pid)>1 and int(target_pid)>1
            and source.startswith('/') and target.startswith('/') and '..' not in PurePosixPath(source).parts
            and '..' not in PurePosixPath(target).parts):
        raise ValueError('invalid snapshot namespace bind request')
    libc=ctypes.CDLL(None,use_errno=True)
    libc.setns.argtypes=(ctypes.c_int,ctypes.c_int)
    libc.mount.argtypes=(ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p)
    descriptors=[]
    def opened(path,flags,**options):
        value=os.open(path,flags | os.O_CLOEXEC,**options);descriptors.append(value);return value
    try:
        source_root=opened(f'/proc/{source_pid}/root',os.O_PATH | os.O_DIRECTORY)
        target_root=opened(f'/proc/{target_pid}/root',os.O_PATH | os.O_DIRECTORY)
        source_fd=opened(source.lstrip('/'),os.O_PATH | os.O_NOFOLLOW,dir_fd=source_root)
        target_fd=opened(target.lstrip('/'),os.O_PATH | os.O_NOFOLLOW,dir_fd=target_root)
        namespace=opened(f'/proc/{target_pid}/ns/mnt',os.O_RDONLY)
        proc=opened('/proc',os.O_PATH | os.O_DIRECTORY)
        import stat
        if stat.S_ISLNK(os.fstat(source_fd).st_mode) or stat.S_ISLNK(os.fstat(target_fd).st_mode):
            raise ValueError('snapshot bind endpoints cannot be symlinks')
        if libc.setns(namespace,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        os.fchdir(proc);os.chroot('.');os.chdir('/')
        if libc.mount(('/self/fd/'+str(source_fd)).encode(),('/self/fd/'+str(target_fd)).encode(),None,4096,None):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    finally:
        for descriptor in reversed(descriptors):os.close(descriptor)


def _cleanup_actions(actions):
    """Attempt every cleanup step and report failures without hiding a cause."""
    failures=[]
    for action in actions:
        try:action()
        except Exception as error:failures.append(error)
    if failures:
        raise RuntimeError(f'snapshot namespace cleanup failed in {len(failures)} step(s)') from failures[0]


def _namespace_copy_options(target, mount_target, delete):
    # Docker bind-mounts individual files under /etc; replacing those files by
    # rename fails with EBUSY. Final handoff must update their existing inodes.
    options=['-aHAX'] + (['--delete','--inplace','--checksum'] if delete else [])
    try:
        scratch=PurePosixPath(mount_target).relative_to(PurePosixPath(target))
    except ValueError:
        return options
    # Protect only this handoff's mount, including from rsync --delete. Both
    # path components are generated by ASB and contain no filter metacharacters.
    options.append('--exclude=/' + str(scratch))
    return options


def _namespace_copy(argv, delete=False, entry=None):
    if len(argv) not in (4,6):
        raise ValueError('invalid snapshot namespace copy request')
    source_pid,target_pid,source,target=argv[:4]
    if entry is not None and entry != 'adduser':
        raise ValueError('invalid snapshot namespace entry')
    source_start,target_start=(map(int,argv[4:]) if len(argv)==6 else (None,None))
    if not (source_pid.isdigit() and target_pid.isdigit() and int(source_pid)>1 and int(target_pid)>1
            and source.startswith('/') and target.startswith('/') and '..' not in PurePosixPath(source).parts
            and '..' not in PurePosixPath(target).parts):
        raise ValueError('invalid snapshot namespace copy request')
    import platform
    architecture=platform.machine()
    if architecture == 'x86_64':
        loader='lib64/ld-linux-x86-64.so.2'; libdir='x86_64-linux-gnu'
    elif architecture == 'aarch64':
        loader='lib/ld-linux-aarch64.so.1'; libdir='aarch64-linux-gnu'
    else:
        raise ValueError('snapshot transfer requires x86_64 or aarch64 Linux')
    descriptors=[]
    try:
        _verify_process_ticks(source_pid,source_start)
        _verify_process_ticks(target_pid,target_start)
        host_root=os.open('/',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        host_proc=os.open('/proc',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        host_ns=os.open('/proc/self/ns/mnt',os.O_RDONLY | os.O_CLOEXEC)
        null=os.open('/dev/null',os.O_RDWR | os.O_CLOEXEC)
        scratch=tempfile.mkdtemp(prefix='asb-copy-')
        for pid,path in ((source_pid,source),(target_pid,target)):
            root=os.open(f'/proc/{pid}/root',os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
            descriptors.append(root)
            fd=os.open(path.lstrip('/'),os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=root)
            descriptors.append(fd)
        source_fd,target_fd=descriptors[1],descriptors[3]
        if entry is not None:
            from asb_snapshot_entry import _descriptor_mount_id, _validate_tree
            for descriptor in (source_fd,target_fd):
                selected=Path(f'/proc/self/fd/{descriptor}')/entry
                try:selected.lstat()
                except FileNotFoundError:continue
                try:_validate_tree(selected,os.fstat(descriptor).st_dev,_descriptor_mount_id(descriptor))
                except FileNotFoundError:
                    raise ValueError('snapshot entry changed while being inspected') from None
        namespace=os.open(f'/proc/{target_pid}/ns/mnt',os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(namespace)
        root_fd=os.open(f'/proc/{target_pid}/root',os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(root_fd)
        _verify_process_ticks(source_pid,source_start)
        _verify_process_ticks(target_pid,target_start)
        scratch_source=os.open(f'{scratch}',os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(scratch_source)
        scratch_mount=ctypes.CDLL(None,use_errno=True).syscall(428,-100,scratch.encode(),1 | os.O_CLOEXEC)
        if scratch_mount < 0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        descriptors.append(scratch_mount)
        libc=ctypes.CDLL(None,use_errno=True)
        libc.setns.argtypes=(ctypes.c_int,ctypes.c_int)
        if libc.setns(namespace,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        target_namespace_entered=True
        libc.mount.argtypes=(ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p)
        os.fchdir(root_fd);os.chroot('.');os.chdir('/')
        target_root_entered=True
        target_mount=libc.syscall(428,-100,target.encode(),1 | os.O_CLOEXEC)
        if target_mount < 0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        descriptors.append(target_mount)
        if not os.path.isdir('/tmp'):
            raise ValueError('snapshot target has no temporary directory')
        mount_target=f'/tmp/.asb-copy-{secrets.token_hex(16)}'
        os.mkdir(mount_target,0o700)
        mount_created=True
        target_mount_fd=os.open(mount_target,os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(target_mount_fd)
        if libc.syscall(429,scratch_mount,ctypes.c_char_p(b''),target_mount_fd,ctypes.c_char_p(b''),0x44):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        scratch_attached=True
        proc_target=mount_target+'/.asb-copy-proc'
        os.mkdir(proc_target,0o700)
        proc_created=True
        if libc.mount(b'proc',proc_target.encode(),b'proc',0,None):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        proc_mounted=True
        data_target=mount_target+'/data'
        os.mkdir(data_target,0o700)
        data_created=True
        data_fd=os.open(data_target,os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(data_fd)
        if libc.syscall(429,target_mount,ctypes.c_char_p(b''),data_fd,ctypes.c_char_p(b''),0x44):
            raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        data_mounted=True
        os.chroot(mount_target);os.chdir('/')
        options=(_namespace_copy_options(target,mount_target,delete) if entry is None else
                 ['-aHAX','--checksum','--delete','--delete-missing-args','--force','--one-file-system'])
        parent=os.getpid()
        # Destination-side rsync must have a reachable cwd even when the
        # source and destination belong to unrelated container namespaces.
        result=subprocess.run([f'/.asb-copy-proc/{parent}/fd/{host_root}/{loader}',
                               f'/.asb-copy-proc/{parent}/fd/{host_root}/usr/bin/rsync',*options,
                               f'/.asb-copy-proc/{parent}/fd/{source_fd}/'+(entry or '.'),
                               '/data/' if entry is not None else '/data'],
                              pass_fds=(source_fd,target_fd),stdin=null,
                              stdout=null,timeout=600,check=False,
                              env={'LD_LIBRARY_PATH':f'/.asb-copy-proc/{parent}/fd/{host_root}/lib/{libdir}:/.asb-copy-proc/{parent}/fd/{host_root}/usr/lib/{libdir}'})
        if result.returncode:raise ValueError('snapshot input root could not be copied')
    finally:
        local=locals()
        primary=sys.exc_info()[1]
        def chroot_to(fd):os.fchdir(fd);os.chroot('.');os.chdir('/')
        def unmount(path):
            if libc.umount2(path.encode(),0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        def switch_host():
            if libc.setns(host_ns,0):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        safe={'target_root':False,'host_namespace':not local.get('target_namespace_entered',False),
              'host_root':not local.get('target_root_entered',False)}
        def restore_target_root():
            chroot_to(root_fd);safe['target_root']=True
        def in_target(action):
            if not safe['target_root']:
                raise RuntimeError('snapshot target cleanup root was not restored')
            action()
        def restore_host_namespace():
            switch_host();safe['host_namespace']=True
        def restore_host_root():
            chroot_to(host_root);safe['host_root']=True
        def remove_scratch():
            if not safe['host_namespace'] or not safe['host_root']:
                raise RuntimeError('snapshot host cleanup context was not restored')
            os.rmdir(scratch)
        actions=[]
        if local.get('target_root_entered'):actions.append(restore_target_root)
        actions.extend(lambda fd=fd:os.close(fd) for fd in reversed(descriptors))
        if 'data_mounted' in local:actions.append(lambda:in_target(lambda:unmount(data_target)))
        if 'data_created' in local:actions.append(lambda:in_target(lambda:os.rmdir(data_target)))
        if 'proc_mounted' in local:actions.append(lambda:in_target(lambda:unmount(proc_target)))
        if 'proc_created' in local:actions.append(lambda:in_target(lambda:os.rmdir(proc_target)))
        if 'scratch_attached' in local:actions.append(lambda:in_target(lambda:unmount(mount_target)))
        if 'mount_created' in local:actions.append(lambda:in_target(lambda:os.rmdir(mount_target)))
        if local.get('target_namespace_entered'):actions.append(restore_host_namespace)
        if local.get('target_root_entered'):actions.append(restore_host_root)
        if 'scratch' in local:actions.append(remove_scratch)
        actions.extend(lambda fd=local[name]:os.close(fd) for name in ('host_root','host_proc','host_ns','null') if name in local)
        try:_cleanup_actions(actions)
        except Exception as error:
            if primary is None:raise
            primary.add_note(str(error))


if __name__ == '__main__':
    if sys.argv[1:2] == ['--umount']:_namespace_unmount(sys.argv[2:])
    elif sys.argv[1:2] == ['--freeze']:_privileged_freeze(sys.argv[2:])
    elif sys.argv[1:2] == ['--identity']:_namespace_identity(sys.argv[2:])
    elif sys.argv[1:2] == ['--bind']:_namespace_bind(sys.argv[2:])
    elif sys.argv[1:2] == ['--copy']:_namespace_copy(sys.argv[2:])
    elif sys.argv[1:2] == ['--copy-final']:_namespace_copy(sys.argv[2:], delete=True)
    elif sys.argv[1:2] == ['--copy-entry']:_namespace_copy(sys.argv[2:], entry='adduser')
    else:_namespace_mount(sys.argv[1:])


def _inside(path, root):
    return path == root or root in path.parents


def _parse_mutation_line(line):
    if len(line) > _DIFF_LINE_LIMIT:
        raise ExecutionError('native snapshot mutation audit could not inspect the owned container')
    try:
        kind, separator, name = line.decode('utf-8').partition(' ')
    except UnicodeDecodeError as error:
        raise ExecutionError('native snapshot mutation audit received invalid container state') from error
    path = PurePosixPath(name)
    if (kind not in {'A', 'C', 'D'} or not separator or not path.is_absolute()
            or '..' in path.parts or str(path) == '/'):
        raise ExecutionError('native snapshot mutation audit received invalid container state')
    return kind, path


def _container_mutations(command, container):
    """Yield bounded Docker diff records without retaining command output."""
    try:
        process = subprocess.Popen(list(command) + ['diff', container], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, close_fds=True,
                                   env=dict(os.environ, LC_ALL='C'))
    except OSError as error:
        raise ExecutionError('native snapshot mutation audit could not inspect the owned container') from error
    try:
        if process.stdout is None:
            raise OSError('mutation audit stdout is unavailable')
        deadline = time.monotonic() + 60
        pending = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise subprocess.TimeoutExpired(command, 60)
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                pending.extend(chunk)
                while b'\n' in pending:
                    line, _, remainder = pending.partition(b'\n')
                    pending[:] = remainder
                    if len(line) > _DIFF_LINE_LIMIT:
                        raise OverflowError('mutation audit line exceeded its bound')
                    yield _parse_mutation_line(line)
                if len(pending) > _DIFF_LINE_LIMIT:
                    raise OverflowError('mutation audit line exceeded its bound')
        if pending:
            raise ExecutionError('native snapshot mutation audit received invalid container state')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, 60)
        if process.wait(timeout=remaining):
            raise OSError('mutation audit command failed')
    except (OSError, subprocess.SubprocessError, OverflowError) as error:
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=10)
        except subprocess.SubprocessError:
            pass
        raise ExecutionError('native snapshot mutation audit could not inspect the owned container') from error
    finally:
        if process.stdout is not None:
            process.stdout.close()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.SubprocessError:
                pass


def uncaptured_mutations(before, after, roots):
    """Return newly observed mutations outside guest snapshot and ASB roots."""
    allowed = [PurePosixPath(root) for root in roots] + list(_INTERNAL_ROOTS)
    return [path for path, kind in after.items()
            if before.get(path) != kind and not any(_inside(path, root) for root in allowed)]


def _startup_owned(kind, path, roots, records):
    allowed = [PurePosixPath(root) for root in roots] + list(_INTERNAL_ROOTS)
    if any(_inside(path, root) for root in allowed):
        return True
    if _GATE_RELEASE.fullmatch(str(path)):
        return True
    # Docker marks a parent as changed when it creates an allowed child. A
    # parent is allowed only when this bounded baseline contains such a child.
    return kind == 'C' and path != PurePosixPath('/') and any(
        root != path and _inside(root, path) for root in records)


def capture_mutation_baseline(command, container, roots):
    """Capture the bounded ASB setup state present before agent release."""
    records = {}
    for kind, path in _container_mutations(command, container):
        if len(records) >= _DIFF_RECORD_LIMIT and path not in records:
            raise ExecutionError('native snapshot mutation audit exceeded its record bound')
        previous = records.setdefault(path, kind)
        if previous != kind:
            raise ExecutionError('native snapshot mutation audit received conflicting container state')
    if any(not _startup_owned(kind, path, roots, records) for path, kind in records.items()):
        raise ExecutionError('native snapshot recording begins with state outside its captured roots; avoid system-mutating tools or add a workload-owned capture scope')
    return records


class _BoundedArchivePipe:
    """A deadline-bound stream for trusted Docker archive inspection."""
    def __init__(self, process, deadline):
        self.process, self.deadline, self.total = process, deadline, 0

    def readable(self):
        return True

    def read(self, size=-1):
        if size is None or size < 0:
            size = 65536
        if size == 0:
            return b''
        if self.process.stdout is None:
            raise OSError('archive stdout is unavailable')
        remaining = self.deadline - time.monotonic()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            if remaining <= 0 or not selector.select(remaining):
                raise subprocess.TimeoutExpired('docker cp', 130)
        chunk = os.read(self.process.stdout.fileno(), min(size, 65536))
        self.total += len(chunk)
        if self.total > _IDENTITY_OUTPUT_LIMIT:
            raise OverflowError('staging identity archive exceeded its bound')
        return chunk


def _new_identity_witness():
    """Return bounded, controller-private state for a mismatch explanation."""
    return {'members': {}, 'name_bytes': 0, 'complete': True}


def _witness_member(witness, key, root, entry):
    if witness is None or not witness['complete']:
        return None, None
    name = str(PurePosixPath(root).parent / PurePosixPath(entry.name))
    if not _inside(PurePosixPath(name), PurePosixPath(root)):
        return None, None
    encoded = name.encode('utf-8')
    if (len(witness['members']) >= _IDENTITY_WITNESS_MEMBER_LIMIT
            or witness['name_bytes'] + len(encoded) > _IDENTITY_WITNESS_NAME_BYTES_LIMIT):
        witness['complete'] = False
        witness['members'].clear()
        return None, None
    witness['name_bytes'] += len(encoded)
    return name, hmac.new(key, b'asb-runtime-member-v1\0' + root.encode() + b'\0', hashlib.sha256)


def _archive_identity(command, container, root, key, volatile=(), witness=None):
    """Seal one Docker-owned archive without executing task filesystem code."""
    process = None
    try:
        process = subprocess.Popen(list(command) + ['cp', container + ':' + root, '-'], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
                                   env=dict(os.environ, LC_ALL='C'))
        deadline = time.monotonic() + 130
        stream = _BoundedArchivePipe(process, deadline)
        digest = hmac.new(key, b'asb-runtime-root-v1\0' + root.encode() + b'\0', hashlib.sha256)
        inspected_nodes = nodes = bytes_count = 0
        seen = set()
        with tarfile.open(fileobj=stream, mode='r|*') as archive:
            for entry in archive:
                inspected_nodes += 1
                if inspected_nodes > _IDENTITY_NODE_LIMIT or len(entry.name.encode()) > _IDENTITY_MEMBER_NAME_LIMIT:
                    raise OverflowError('staging identity archive exceeded its bound')
                if (not entry.name or entry.name.startswith('/') or '..' in PurePosixPath(entry.name).parts
                        or entry.name in seen):
                    raise ValueError('invalid staging identity archive entry')
                seen.add(entry.name)
                full_path = PurePosixPath(root).parent / PurePosixPath(entry.name)
                if any(_inside(full_path, path) for path in volatile):
                    continue
                nodes += 1
                witness_name, witness_digest = _witness_member(witness, key, root, entry)
                if entry.isdir():
                    kind, body = b'd', None
                elif entry.isfile():
                    kind, body = b'f', archive.extractfile(entry)
                    if body is None:
                        raise ValueError('invalid staging identity archive entry')
                elif entry.issym() or entry.islnk():
                    kind, body = b'l', None
                else:
                    raise ValueError('invalid staging identity archive entry')
                digest.update(kind + b'\0' + entry.name.encode() + b'\0' + str(entry.mode).encode() + b'\0')
                if witness_digest is not None:
                    witness_digest.update(kind + b'\0' + entry.name.encode() + b'\0' + str(entry.mode).encode() + b'\0')
                if kind == b'l':
                    if len(entry.linkname.encode()) > _IDENTITY_MEMBER_NAME_LIMIT:
                        raise OverflowError('staging identity archive exceeded its bound')
                    digest.update(entry.linkname.encode() + b'\0')
                    if witness_digest is not None:
                        witness_digest.update(entry.linkname.encode() + b'\0')
                elif body is not None:
                    while chunk := body.read(65536):
                        bytes_count += len(chunk)
                        if bytes_count > _IDENTITY_OUTPUT_LIMIT:
                            raise OverflowError('staging identity archive exceeded its bound')
                        digest.update(chunk)
                        if witness_digest is not None:
                            witness_digest.update(chunk)
                if witness_digest is not None:
                    witness['members'][witness_name] = witness_digest.digest()
        remaining = deadline - time.monotonic()
        if remaining <= 0 or process.wait(timeout=remaining):
            raise OSError('staging identity archive command failed')
        return digest.digest(), bytes_count, nodes
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, OverflowError) as error:
        raise ExecutionError('native snapshot staging identity could not be inspected') from error
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.SubprocessError:
                    pass


def runtime_identity(command, container, key, witness=None):
    """Return a bounded controller-owned identity for agent-visible staging."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ExecutionError('native snapshot staging identity key is invalid')
    if witness is not None:
        witness.clear()
        witness.update(_new_identity_witness())
    digest = hmac.new(key, b'asb-runtime-identity-v1\0', hashlib.sha256)
    total_bytes = total_nodes = 0
    for root in _RUNTIME_ROOTS:
        root_digest, count, nodes = _archive_identity(command, container, root, key,
                                                       _VOLATILE_RUNTIME_ROOTS, witness)
        digest.update(root_digest)
        total_bytes += count
        total_nodes += nodes
        if total_bytes > _IDENTITY_OUTPUT_LIMIT or total_nodes > _IDENTITY_NODE_LIMIT:
            raise ExecutionError('native snapshot staging identity could not be inspected')
    return {'schema_version': 1, 'digest': digest.hexdigest(), 'bytes': total_bytes, 'nodes': total_nodes}


def _witness_path(path):
    value = ''.join(character if character.isascii() and (character.isalnum() or character in '._/-')
                    else '_' for character in path)
    return value[:_IDENTITY_WITNESS_PATH_LIMIT]


def _write_runtime_identity_witness(baseline, current):
    """Write a bounded private diagnostic; callers keep the public error fixed."""
    if baseline is None or not baseline.get('complete') or not current.get('complete'):
        payload = {'schema_version': 1, 'state': 'unavailable', 'reason': 'bounded'}
    else:
        previous, observed = baseline['members'], current['members']
        changed = sorted(path for path in previous.keys() | observed.keys()
                         if previous.get(path) != observed.get(path))
        payload = {'schema_version': 1, 'state': 'available',
                   'changed': [_witness_path(path) for path in changed[:_IDENTITY_WITNESS_CHANGED_LIMIT]],
                   'omitted': max(0, len(changed) - _IDENTITY_WITNESS_CHANGED_LIMIT)}
    sys.stderr.write('ASB_SNAPSHOT_IDENTITY_WITNESS '+json.dumps(payload, sort_keys=True,
                                                                  separators=(',', ':'))+'\n')
    sys.stderr.flush()


def require_runtime_identity(command, container, baseline, key, baseline_witness=None):
    current_witness = _new_identity_witness() if baseline_witness is not None else None
    if runtime_identity(command, container, key, current_witness) != baseline:
        if current_witness is not None:
            _write_runtime_identity_witness(baseline_witness, current_witness)
        raise ExecutionError('native snapshot recording changed ASB staged runtime; preserve the failed attempt')


def require_captured_container_state(command, container, roots, stage, baseline):
    """Reject native records whose Docker layer has uncaptured task mutations."""
    stream = _container_mutations(command, container)
    records = {}
    try:
        for kind, path in stream:
            if len(records) >= _DIFF_RECORD_LIMIT and path not in records:
                raise ExecutionError('native snapshot mutation audit exceeded its record bound')
            previous = records.setdefault(path, kind)
            if previous != kind:
                raise ExecutionError('native snapshot mutation audit received conflicting container state')
        for path, kind in records.items():
            allowed = [PurePosixPath(root) for root in roots] + list(_INTERNAL_ROOTS)
            if (not any(_inside(path, root) for root in allowed)
                    and not _startup_owned(kind, path, roots, records)
                    and baseline.get(path) != kind):
                raise ExecutionError('native snapshot recording '+stage+
                                     ' state outside its captured roots; avoid system-mutating tools or add a workload-owned capture scope')
    finally:
        close = getattr(stream, 'close', None)
        if close is not None:
            close()

def required_tools(tools):
    if not isinstance(tools,dict):
        raise ExecutionError('snapshot supervisor tools are invalid')
    names = ('btrfs','mkfs.btrfs','rsync')
    if any(not isinstance(tools.get(name),str) or not tools[name].startswith('/') for name in names):
        raise ExecutionError('snapshot supervisor needs staged filesystem tools')
    if tools.get('python3') != SNAPSHOT_PYTHON:
        raise ExecutionError('snapshot supervisor needs the staged project Python runtime')
    return tools


def settle_on_exit(supervisor, exc_type, exc, traceback):
    """Preserve the execution failure when snapshot cleanup also fails."""
    try:
        if exc is not None and hasattr(supervisor, 'interrupt'):
            supervisor.interrupt()
        else:
            supervisor.close()
    except BaseException as cleanup:
        if exc is None:
            raise
        raise ExecutionError(f'{exc}; snapshot cleanup also failed: {cleanup}') from exc
    return False


def container_generation(container):
    container.reload()
    state = container.attrs.get('State', {})
    pid, started = state.get('Pid'), state.get('StartedAt')
    if state.get('Running') is not True or type(pid) is not int or pid <= 1 or not started:
        raise ExecutionError('snapshot task container is not running')
    return pid, started


def check_custody(container, initial, processes, python, command):
    """Reject a reset, dead controller, or unresponsive marker service."""
    if container_generation(container) != initial or any(process is None or process.poll() is not None for process in processes):
        raise ExecutionError('snapshot custody was interrupted before agent launch; retry this attempt')
    probe = ('import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(5); '
             's.connect("/opt/asb-private/snapshot.sock"); s.sendall(b"health\\n"); '
             'response=s.makefile("rb").readline(16); s.close(); '
             'raise SystemExit(0 if response == b"READY\\n" else 1)')
    try:
        # Empty the container environment without putting inherited values on
        # argv. The staged launcher supplies PYTHONHOME and its own loader.
        result = subprocess.run(list(command) + ['exec', '--user', '0', container.id,
                                'env', '-i', python, '-B', '-S', '-c', probe],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=15, check=False)
    except BaseException as error:
        # A killed Docker CLI is not evidence that its in-container exec died.
        # Tear down the owned container before allowing snapshot settlement.
        try:
            container.kill()
            container.wait(timeout=125)
        except Exception as cleanup:
            raise ExecutionError('snapshot marker probe cleanup is unconfirmed; preserve this incomplete attempt') from cleanup
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        raise ExecutionError('snapshot marker service could not be checked before agent launch; retry this attempt') from error
    if result.returncode != 0:
        raise ExecutionError('snapshot marker service is unavailable before agent launch; retry this attempt')
    if container_generation(container) != initial or any(process.poll() is not None for process in processes):
        raise ExecutionError('snapshot custody was interrupted before agent launch; retry this attempt')


class IsolatedSnapshot:
    """Keep Btrfs history in an owned container, exposing live roots only."""
    def __init__(self,task,tools,owner,docker_command,deadline,replay=False,extra_roots=(),target='/testbed',typed_entry=False,supervisor_observer=None):
        if os.environ.get('ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED') != '1':
            raise ExecutionError('isolated snapshot custody requires explicit experimental opt-in')
        from asb_resources import owned_resource
        self.task,self.command,self.replay=task,list(docker_command),replay
        self.typed_entry=typed_entry
        self.roots=(target,*extra_roots)
        self.initial=container_generation(task.workspace.container)
        self.initial_ticks=_process_start_ticks(self.initial[0])
        self.process=self.sidecar=None
        self.defer_cleanup=False
        self.awaiting_task_cleanup=False
        self.freeze_server=self.freeze_thread=None
        self.mounted=[]
        self.legacy_root=None
        self.legacy_root_outcome=None
        self.log=os.fdopen(os.open(task.artifacts/'snapshot-supervisor.log',
                                  os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600),'wb')
        self.scope_path=task.artifacts/'snapshot-scope.json'
        self._write_scope(False)
        self.name=task.attempt+'-snapshot-isolated'
        self.owned_resource=owned_resource
        self.python=required_tools(tools)['python3']
        self.runtime_identity=self.runtime_identity_key=self.runtime_identity_witness=None
        self.marker_readiness={'status':'not-requested','kernel_observer':'unavailable',
                               'causal_attribution':False}
        self.marker_fd=None
        self.marker_supervisor_pidfd=None
        self.apply_receipt_collector=None
        self.marker_listener=None
        self.marker_socket_path=None
        self.marker_socket_identity=None
        self.mutation_baseline=None
        try:
            container=task.workspace.container
            image=container.attrs.get('Image')
            if not isinstance(image,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',image):
                raise ExecutionError('snapshot custody image identity is unavailable')
            labels=task.journal.declare('containers',self.name)
            storage=str(task.workspace.snapshot_storage)
            self.sidecar=task.client.containers.create(image,name=self.name,labels=labels,
                command=['/bin/sh','-c','exec tail -f /dev/null'],detach=True,network_mode='none',
                volumes={storage:{'bind':'/asb-snapshot-storage','mode':'rw'}},
                cap_add=['SYS_ADMIN','SYS_PTRACE'],devices=['/dev/loop-control:/dev/loop-control:rwm'],
                device_cgroup_rules=['b 7:* rwm','c 10:229 rwm'],security_opt=['apparmor=unconfined'])
            self.sidecar.start()
            self.side_initial=_namespace_pid(self.sidecar)
            self.side_ticks=_process_start_ticks(self.side_initial[0])
            task_group=_owned_task_cgroup(self.initial[0],self.initial_ticks)
            if _owned_task_cgroup(self.side_initial[0],self.side_ticks) == task_group:
                raise ExecutionError('snapshot custodian cannot share the task freezer')
            storage_fd=os.open(task.workspace.snapshot_storage,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                # AF_UNIX paths are limited to 107 bytes; the proc-fd alias
                # binds into the same owned directory without truncation.
                self.freeze_server=FreezeServer(f'/proc/self/fd/{storage_fd}/freeze-control.sock',
                                                task_group,self._check_generation,
                                                entry_transfer=self._transfer_entry if typed_entry else None,
                                                diagnostic=self.log)
            finally:os.close(storage_fd)
            self.freeze_thread=threading.Thread(target=self.freeze_server.serve_forever,daemon=True)
            self.freeze_thread.start()
            setup=self.sidecar.exec_run(['/bin/mkdir','-p','/opt/asb-private','/asb-snapshot-storage/source/0'],user='0')
            if setup.exit_code:raise ExecutionError('snapshot custody preparation failed')
            self._copy_runtime(container)
            if replay and os.environ.get('ASB_EXPERIMENTAL_REPLAY_MARKER') == '1':
                try:
                    from asb_replay_kernel_marker import open_sealed_marker
                    marker_bytes=_build_marker_library(task.artifacts,timeout=_marker_budget(deadline))
                    self.marker_fd=open_sealed_marker(marker_bytes)
                    self.marker_socket_path=task.workspace.snapshot_storage/'replay-observer.sock'
                    storage_fd=os.open(task.workspace.snapshot_storage,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    try:
                        self.marker_listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
                        self.marker_listener.bind(f'/proc/self/fd/{storage_fd}/replay-observer.sock')
                        socket_stat=os.stat('replay-observer.sock',dir_fd=storage_fd,follow_symlinks=False)
                        self.marker_socket_identity=(socket_stat.st_dev,socket_stat.st_ino)
                        self.marker_listener.listen(1)
                    finally:os.close(storage_fd)
                    self.marker_readiness={'status':'controller-built','kernel_observer':'unavailable',
                                           'causal_attribution':False}
                except Exception as error:
                    if self.marker_listener is not None:
                        self.marker_listener.close();self.marker_listener=None
                    self._remove_marker_socket()
                    if self.marker_fd is not None:
                        os.close(self.marker_fd);self.marker_fd=None
                    self.marker_readiness={'status':'library-unavailable','kernel_observer':'unavailable',
                                           'causal_attribution':False,'reason':type(error).__name__}
            if replay and typed_entry:
                upload(container,'/opt/asb-private',[
                    ('asb_snapshot_entry.py',(Path(__file__).parent/'asb_snapshot_entry.py').read_bytes(),0o600)],
                    temporary_dir=task.artifacts,owner=(0,0))
            self.baseline_path = task.submission_git_dir() if hasattr(task, 'submission_git_dir') else None
            if self.baseline_path:
                self._transfer_baseline(container, self.sidecar, self.baseline_path,
                                        '/asb-snapshot-storage')
                removed=container.exec_run(['/bin/rm','-rf','--',self.baseline_path],user='0')
                if removed.exit_code:
                    raise ExecutionError('cannot remove task access to the private grading baseline')
            if not replay:
                for index,path in enumerate(self.roots):
                    result=self.sidecar.exec_run(['/bin/mkdir','-p',f'/asb-snapshot-storage/source/{index}'],user='0')
                    if result.exit_code:raise ExecutionError('snapshot source allocation failed')
                    self._helper('--copy',str(self.initial[0]),str(self.side_initial[0]),path,
                                 f'/asb-snapshot-storage/source/{index}')
            args=self.command+['exec','--user','0','-i',self.sidecar.id,'env','-i',SNAPSHOT_PATH,
                self.python,'-B','-S','/opt/asb-private/asb_snapshot_handoff.py','--role','isolated','--target',target,
                '--root','/asb-snapshot-storage/snapshot','--source-root','/asb-snapshot-storage/source',
                '--socket','/asb-snapshot-storage/snapshot.sock','--output','/asb-snapshot-storage/snapshot-streams',
                '--freeze-socket','/asb-snapshot-storage/freeze-control.sock',
                '--btrfs',tools['btrfs'],'--mkfs',tools['mkfs.btrfs'],'--rsync',tools['rsync']]
            if replay:args += ['--replay-archive','/asb-snapshot-storage/workspace-snapshots.tar',
                               '--replay-witness','/asb-snapshot-storage/'+REPLAY_WITNESS_NAME]
            if self.marker_fd is not None:
                marker_accept_deadline=deadline-max(6,(deadline-time.monotonic())*.25)
                args += ['--kernel-marker','--kernel-marker-socket','/asb-snapshot-storage/replay-observer.sock',
                         '--kernel-marker-deadline',str(marker_accept_deadline)]
            if typed_entry:args += ['--typed-entry']
            for root in extra_roots:args += ['--extra-root',root]
            self.process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.log)
            if self.marker_fd is not None:
                peer=stream=None
                try:
                    from asb_replay_kernel_marker import (accept_supervisor,authenticate_supervisor_peer,
                        controller_handshake,optional_deadline,pin_supervisor,read_control_frame,
                        receive_marker_descriptor,send_marker_descriptor)
                    peer=accept_supervisor(self.marker_listener,self.process.stdout,marker_accept_deadline)
                    if peer is None:raise ValueError('snapshot marker peer unavailable before supervisor readiness')
                    marker_deadline=optional_deadline(deadline)
                    peer.settimeout(max(.01,marker_deadline-time.monotonic()))
                    self._check_generation()
                    peer_fd,_=authenticate_supervisor_peer(peer,self.side_initial[0])
                    try:
                        self._check_generation()
                        send_marker_descriptor(peer,self.marker_fd,marker_deadline)
                        returned=receive_marker_descriptor(peer,marker_deadline,expected_fd=self.marker_fd)
                        os.close(returned)
                        frame=read_control_frame(peer,marker_deadline)
                    finally:os.close(peer_fd)
                    # The supervisor remains blocked while its candidate host
                    # identity and the optional observer are checked. Even an
                    # attached observer does not establish causal ownership.
                    pinned=None
                    try:
                        self._check_generation()
                        pidfd,pid,ticks=pin_supervisor(frame,self.marker_fd,self.side_initial[0],peer)
                        try:
                            self._check_generation()
                            pinned=ticks
                            self.marker_supervisor_pidfd=pidfd
                        except BaseException:
                            os.close(pidfd);raise
                    except (OSError,ValueError,ExecutionError):
                        pass
                    observer_status='unavailable'
                    if pinned is not None and supervisor_observer is not None:
                        try:
                            observer_status=supervisor_observer(pid,pinned,marker_deadline,self.marker_fd)
                        except Exception:
                            observer_status='unavailable'
                    attempt=bytes.fromhex(self.task.attempt.removeprefix('asb-'))
                    receipt_sender=None
                    if observer_status == 'ready' and pinned is not None:
                        try:
                            from asb_replay_kernel_marker import ApplyReceiptCollector,optional_receipt_pair
                            receiver,receipt_sender=optional_receipt_pair()
                            try:self.apply_receipt_collector=ApplyReceiptCollector(receiver)
                            except Exception:
                                receiver.close();receipt_sender.close();receipt_sender=None
                        except OSError:pass
                    try:
                        self.marker_readiness=controller_handshake(frame,self.marker_fd,peer,marker_deadline,
                            attempt=attempt,observer_ready=observer_status == 'ready' and pinned is not None,
                            receipt_descriptor=receipt_sender)
                    finally:
                        if receipt_sender is not None:receipt_sender.close()
                    self.marker_readiness['supervisor_collector']=observer_status if observer_status in ('ready','unavailable') else 'unavailable'
                    self.marker_readiness['supervisor']='peer-pidfd-pinned-unverified' if pinned is not None else 'unavailable'
                    if pinned is not None:self.marker_readiness['start_ticks']=pinned
                except Exception as error:
                    self.marker_readiness={'status':'handshake-unavailable','kernel_observer':'unavailable',
                                           'causal_attribution':False,'reason':type(error).__name__}
                finally:
                    for resource in (stream,peer,self.marker_listener):
                        if resource is not None:
                            try:resource.close()
                            except OSError:pass
                    self.marker_listener=None
                    if self.marker_fd is not None:
                        try:os.close(self.marker_fd)
                        except OSError:pass
                        self.marker_fd=None
                    self._remove_marker_socket()
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout,selectors.EVENT_READ)
                if not selector.select(max(0,deadline-time.monotonic())):
                    raise ExecutionError('snapshot custody preparation timed out')
                ready=self.process.stdout.readline(65537)
            if len(ready)>65536 or not ready.startswith(b'READY:'):
                raise ExecutionError('snapshot custody preparation failed; inspect snapshot-supervisor.log')
            layout=json.loads(ready[6:])
            if (not isinstance(layout,dict) or set(layout) != {'roots','typed_entry'}
                    or type(layout['typed_entry']) is not bool):
                raise ExecutionError('snapshot custody returned invalid task roots')
            names=layout['roots']
            if not isinstance(names,list) or not names or names[0] != target or len(names)>64:
                raise ExecutionError('snapshot custody returned invalid task roots')
            self.typed_entry=layout['typed_entry']
            self.roots=tuple(names)
            self.audit_roots=(*self.roots, '/run/adduser') if self.typed_entry else self.roots
            self._check_generation()
            if not replay:
                self.mutation_baseline=capture_mutation_baseline(self.command,container.id,self.audit_roots)
                self.runtime_identity_key=secrets.token_bytes(32)
                self.runtime_identity_witness=_new_identity_witness()
                self.runtime_identity=runtime_identity(self.command,container.id,self.runtime_identity_key,self.runtime_identity_witness)
            for index,path in enumerate(self.roots):
                source='/asb-snapshot-storage/snapshot/live'
                if len(self.roots)>1:source += '/'+str(index)
                if replay and typed_entry and not self.typed_entry and path == '/run/adduser':
                    self._prepare_legacy_root(container)
                result=container.exec_run(['/usr/bin/stat','-Lc','%F',path],user='0')
                if result.exit_code or result.output.strip()!=b'directory':
                    raise ExecutionError('snapshot target root is not an existing directory')
                self._helper(str(self.side_initial[0]),str(self.initial[0]),source,path,
                             mounted_path=path)
            if replay and self.typed_entry:
                with PrivilegedFrozenTask(task_group) as guard:
                    self._transfer_entry(True)
                    guard.check()
            result=container.exec_run(['/bin/sh','-c','test ! -e /opt/asb-private/snapshot.sock && touch /opt/asb-private/snapshot.sock'],user='0')
            if result.exit_code:raise ExecutionError('snapshot marker mount point is unavailable')
            self._helper(str(self.side_initial[0]),str(self.initial[0]),
                         '/asb-snapshot-storage/snapshot.sock','/opt/asb-private/snapshot.sock',
                         mounted_path='/opt/asb-private/snapshot.sock')
            if not replay:
                self.runtime_identity=runtime_identity(self.command,container.id,self.runtime_identity_key,self.runtime_identity_witness)
            self.check()
        except BaseException as error:
            try:self.abort()
            except BaseException as cleanup:error.add_note(f'snapshot cleanup also failed: {cleanup}')
            raise

    def _copy_runtime(self,container):
        stream,_=container.get_archive('/opt/asb-private/tools')
        with tempfile.TemporaryFile(dir=self.task.artifacts) as archive:
            for chunk in stream:archive.write(chunk)
            archive.seek(0)
            if not self.sidecar.put_archive('/opt/asb-private',archive):
                raise ExecutionError('snapshot runtime transfer failed')
        files=[]
        for name in ('asb_snapshot_guest.py','asb_snapshot_service.py','asb_snapshot_launch.py','asb_replay_kernel_marker.py','asb_snapshot_send.py','asb_snapshot_handoff.py',
                     'asb_snapshot_workspace.py','asb_snapshot_topology.py'):
            files.append((name,(Path(__file__).parent/name).read_bytes(),0o600))
        upload(self.sidecar,'/opt/asb-private',files,temporary_dir=self.task.artifacts,owner=(0,0))

    def _prepare_legacy_root(self,container):
        backup='.asb-legacy-'+secrets.token_hex(16)
        self._check_generation()
        # A transport failure can hide a successful rename. Keep the known
        # backup identity on the owner until an exact restore is confirmed.
        self.task._asb_legacy_root_ambiguous=backup
        result=container.exec_run(['env','-i',self.python,'-B','-S','/opt/asb-private/asb_snapshot_entry.py',
                                   'prepare',backup,'-'],user='0')
        if result.exit_code:
            raise ExecutionError('legacy snapshot root could not be prepared; original entry retained')
        try:
            receipt=json.loads(result.output)
            if not isinstance(receipt,dict) or receipt.get('kind') not in ('missing','directory','preserved'):
                raise ValueError('invalid receipt')
        except (ValueError,TypeError):
            raise ExecutionError('legacy snapshot root preparation is ambiguous; preserve the task container') from None
        self.legacy_root=(backup,receipt)
        self._check_generation()

    def _restore_legacy_root(self):
        if self.legacy_root is None:return
        container=self.task.workspace.container
        container.reload()
        state=container.attrs.get('State',{})
        if state.get('Running') is False:
            kind=self.legacy_root[1]['kind']
            self.legacy_root_preservation_required=kind == 'preserved'
            self.legacy_root_outcome=('task-stopped-original-entry-container-preservation-required'
                                      if self.legacy_root_preservation_required else
                                      'task-stopped-no-original-entry-to-preserve')
            self.legacy_root=None
            return
        self._check_task_generation()
        backup,receipt=self.legacy_root
        result=container.exec_run([
            'env','-i',self.python,'-B','-S','/opt/asb-private/asb_snapshot_entry.py','restore',backup,
            json.dumps(receipt,separators=(',',':'))],user='0')
        if result.exit_code:
            raise ExecutionError('legacy snapshot root cleanup failed; preserve the task container and original entry')
        self.legacy_root=None
        self.legacy_root_outcome='restored'
        self.task._asb_legacy_root_ambiguous=None

    def _transfer_entry(self,restore):
        source_pid,target_pid=(self.side_initial[0],self.initial[0]) if restore else (self.initial[0],self.side_initial[0])
        source,target=(('/asb-snapshot-storage/snapshot/live/.asb-entry','/run') if restore else
                       ('/run','/asb-snapshot-storage/snapshot/live/.asb-entry'))
        self._helper('--copy-entry',str(source_pid),str(target_pid),source,target)

    def _write_scope(self,complete,cleanup=False):
        payload={'schema_version':1,'scope':'experimental-ordered-filesystem-state',
                 'status':('settled' if cleanup else 'snapshot-settled-cleanup-pending') if complete else 'pending',
                 'checked':['task-and-custodian-identity','task-cgroup-freeze-and-thaw',
                            'ordered-boundaries'] if complete else [],
                 'assumed':['trusted-host-and-custodian','no-uncontrolled-external-writers',
                            'no-in-flight-asynchronous-writes'],
                 'not_restored':['arbitrary-open-file-descriptors','memory-mappings'],
                       'equivalence':'requires-independent-per-trial-verification'}
        if getattr(self,'legacy_root_outcome',None) is not None:
            payload['legacy_root_cleanup']=self.legacy_root_outcome
        temporary=self.scope_path.with_name(self.scope_path.name+'.tmp')
        with os.fdopen(os.open(temporary,os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600),'w',encoding='utf-8') as evidence:
            json.dump(payload,evidence,sort_keys=True);evidence.write('\n')
            evidence.flush();os.fsync(evidence.fileno())
        os.replace(temporary,self.scope_path)

    def _transfer_baseline(self, source, target, path, directory):
        if path != '/opt/asb-swebench-baseline.git' and path != '/asb-snapshot-storage/asb-swebench-baseline.git':
            raise ExecutionError('unexpected grading baseline location')
        stream,_=source.get_archive(path)
        with tempfile.TemporaryFile(dir=self.task.artifacts) as archive:
            for chunk in stream:archive.write(chunk)
            archive.seek(0)
            if not target.put_archive(directory,archive):
                raise ExecutionError('snapshot grading baseline transfer failed')

    def _helper(self,*args,mounted_path=None,unmounting=False):
        if unmounting:self._check_task_generation()
        else:self._check_generation()
        pending = None
        if mounted_path is not None:
            source = self._path_identity(self.side_initial[0],args[2],self.side_ticks)
            before = self._path_identity(self.initial[0],mounted_path,self.initial_ticks)
            pending = (source,before)
        extra=(str(self.initial_ticks),) if unmounting else (
            (str(self.side_ticks),str(self.initial_ticks)) if args[0] == str(self.side_initial[0]) or args[0] == '--copy-final' or (args[0] == '--copy-entry' and args[1] == str(self.side_initial[0]))
            else (str(self.initial_ticks),str(self.side_ticks)))
        try:
            process=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__)),*args,*extra],stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE if mounted_path is not None else subprocess.DEVNULL,
                                   stderr=self.log,timeout=650,check=False)
        except BaseException:
            if pending is not None:
                try:self._reconcile_mount(mounted_path,*pending)
                except BaseException:
                    self._mount_ambiguous=True
                    raise
            raise
        if mounted_path is not None and process.stdout == b'MOUNTED\n':self.mounted.append(mounted_path)
        if process.returncode or (mounted_path is not None and process.stdout != b'MOUNTED\n'):
            if pending is not None and mounted_path not in self.mounted:
                try:self._reconcile_mount(mounted_path,*pending)
                except BaseException:
                    self._mount_ambiguous=True
                    raise
            raise ExecutionError('snapshot namespace handoff failed; inspect snapshot-supervisor.log')
        if unmounting:self.mounted.pop()
        if unmounting:self._check_task_generation()
        else:self._check_generation()

    def _path_identity(self,pid,path,ticks):
        result=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__)),'--identity',str(pid),path,str(ticks)],
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=self.log,timeout=30,check=False)
        try:
            value=json.loads(result.stdout)
            if (result.returncode or not isinstance(value,dict) or set(value) != {'mount','device','inode'}
                    or any(type(number) is not int or number < 0 for number in value.values())):
                raise ValueError()
            return value
        except (ValueError,TypeError):
            raise ExecutionError('snapshot handoff path identity is unavailable') from None

    def _reconcile_mount(self,path,source,before):
        # Valid only while the task is not running untrusted mount operations;
        # matching inode/device alone cannot authenticate a concurrent remount.
        self._check_task_generation()
        after=self._path_identity(self.initial[0],path,self.initial_ticks)
        if after == before:return
        if (after['mount'] != before['mount'] and after['device'] == source['device']
                and after['inode'] == source['inode']):
            self.mounted.append(path)
            return
        raise ExecutionError('snapshot handoff mount ownership is ambiguous; preserve the task container')

    def _check_task_generation(self):
        if (container_generation(self.task.workspace.container)!=self.initial
                or _process_start_ticks(self.initial[0]) != self.initial_ticks):
            raise ExecutionError('snapshot task container changed; preserve the incomplete attempt')

    def _check_generation(self):
        if (container_generation(self.task.workspace.container)!=self.initial
                or _namespace_pid(self.sidecar)!=self.side_initial
                or _process_start_ticks(self.initial[0]) != self.initial_ticks
                or _process_start_ticks(self.side_initial[0]) != self.side_ticks):
            raise ExecutionError('snapshot custody was interrupted before agent launch; retry this attempt')
        if getattr(self,'freeze_server',None) is not None:
            directory=_owned_task_cgroup(self.initial[0],self.initial_ticks)
            if directory != self.freeze_server.directory or os.stat(directory).st_ino != self.freeze_server.owner:
                raise ExecutionError('snapshot task cgroup identity changed')
            supervisor=_owned_task_cgroup(self.side_initial[0],self.side_ticks)
            if supervisor == directory or directory in supervisor.parents:
                raise ExecutionError('snapshot custodian entered the task freezer')

    def check(self):
        self._check_generation()
        check_custody(self.task.workspace.container,self.initial,(self.process,),self.python,self.command)
        self._check_generation()

    def _unmount(self):
        if self.mounted:
            self.task.workspace.container.reload()
            state=self.task.workspace.container.attrs.get('State',{})
            generation=(state.get('Pid'),state.get('StartedAt'))
            if state.get('Running') is not True or generation != self.initial:
                # The original mount namespace has been destroyed or detached;
                # never unmount paths belonging to a replacement container.
                self.mounted.clear()
                return
        while self.mounted:
            path=self.mounted[-1]
            self._helper('--umount',str(self.initial[0]),path,unmounting=True)

    def _remove(self):
        if self.sidecar is not None:
            resource=self.owned_resource(self.task.client,{'kind':'containers','name':self.name},self.task.journal.labels)
            if resource is not None:resource.remove(force=True)
            self.sidecar=None

    def _remove_marker_socket(self):
        path=getattr(self,'marker_socket_path',None)
        identity=getattr(self,'marker_socket_identity',None)
        if path is None or identity is None:return
        try:
            info=path.lstat()
            if stat.S_ISSOCK(info.st_mode) and (info.st_dev,info.st_ino)==identity:path.unlink()
        except OSError:pass
        self.marker_socket_identity=None

    def abort(self):
        try:
            try:
                self._unmount()
                self._restore_legacy_root()
            finally:
                if self.process is not None and self.process.poll() is None:
                    self.process.stdin.close()
                    try:self.process.wait(timeout=60)
                    except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
                self.process=None
                if not getattr(self,'_mount_ambiguous',False):self._remove()
        finally:
            self._retain_apply_receipt()
            if getattr(self,'marker_listener',None) is not None:
                self.marker_listener.close();self.marker_listener=None
            self._remove_marker_socket()
            if getattr(self,'marker_fd',None) is not None:
                os.close(self.marker_fd);self.marker_fd=None
            if getattr(self,'marker_supervisor_pidfd',None) is not None:
                try:os.close(self.marker_supervisor_pidfd)
                except OSError:pass
                self.marker_supervisor_pidfd=None
            if self.freeze_server is not None:
                self.freeze_server.shutdown();self.freeze_server.server_close();self.freeze_thread.join()
                (self.task.workspace.snapshot_storage/'freeze-control.sock').unlink(missing_ok=True)
                self.freeze_server=self.freeze_thread=None
            self.log.close()

    def _retain_apply_receipt(self):
        collector=getattr(self,'apply_receipt_collector',None)
        if collector is None:return
        self.apply_receipt_collector=None
        try:
            data=json.dumps(collector.finish(),separators=(',',':'),sort_keys=True).encode('ascii')
            fd=os.open(self.task.artifacts/'snapshot-controller-apply-receipt.json',
                       os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,0o600)
            with os.fdopen(fd,'wb') as output:output.write(data)
        except Exception:pass
        finally:collector.cancel()

    def interrupt(self):
        self.abort()

    def close(self):
        if self.process is None:return
        settled=False
        try:
            deferred=getattr(self,'defer_cleanup',False)
            if not deferred:self._unmount()
            self.process.stdin.write(b'STOP\n');self.process.stdin.flush()
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout,selectors.EVENT_READ)
                ready=selector.select(600)
            if not ready or self.process.stdout.readline()!=b'SAVED\n':
                raise ExecutionError('snapshot workspace did not settle; inspect snapshot-supervisor.log')
            self._retain_apply_receipt()
            if self.replay:retain_replay_witness(self.task)
            if not deferred:
                for index,path in enumerate(self.roots):
                    if (path == '/run/adduser' and self.legacy_root is not None
                            and self.legacy_root[1]['kind'] != 'directory'):
                        continue
                    source='/asb-snapshot-storage/snapshot/live'
                    if len(self.roots)>1:source += '/'+str(index)
                    self._helper('--copy-final',str(self.side_initial[0]),str(self.initial[0]),source,path)
                stdout,_=self.process.communicate(b'CLEANUP\n',timeout=600)
                if self.process.returncode or stdout:
                    raise ExecutionError('snapshot workspace cleanup did not settle')
                self.process=None
            if not self.replay:
                require_captured_container_state(self.command,self.task.workspace.container.id,self.audit_roots,'changed',self.mutation_baseline)
                require_runtime_identity(self.command,self.task.workspace.container.id,self.runtime_identity,self.runtime_identity_key,self.runtime_identity_witness)
                destination=self.task.workspace.snapshot_storage/'snapshot-streams'
                with tarfile.open(self.task.artifacts/'snapshot-streams.tar','x') as archive:
                    for path in sorted(destination.iterdir()):
                        if not path.is_file() or path.is_symlink():raise ExecutionError('snapshot export contains an unexpected entry')
                        archive.add(path,arcname=path.name,recursive=False)
            if self.baseline_path:
                if deferred:
                    raise ExecutionError('retained snapshot evaluation cannot transfer a private grading baseline')
                self._transfer_baseline(self.sidecar,self.task.workspace.container,
                                        '/asb-snapshot-storage/asb-swebench-baseline.git','/opt')
            self._write_scope(True)
            if deferred:
                self.awaiting_task_cleanup=True
                self.task.defer_snapshot_cleanup(self)
            settled=True
        finally:
            if not settled or not getattr(self,'defer_cleanup',False):self.abort()
        if settled and not getattr(self,'defer_cleanup',False):self._write_scope(True,cleanup=True)

    def finish_retained(self):
        """Clean custody only after the retained task namespace has stopped."""
        if not self.awaiting_task_cleanup:return
        container=self.task.workspace.container
        container.reload()
        state=container.attrs.get('State',{})
        if state.get('Running') is True:
            raise ExecutionError('retained snapshot task is still running; preserve custody for evaluation')
        try:
            self._unmount()
            stdout,_=self.process.communicate(b'CLEANUP\n',timeout=600)
            if self.process.returncode or stdout:
                raise ExecutionError('retained snapshot workspace cleanup did not settle')
            self.process=None
            self.abort()
            self._write_scope(True,cleanup=True)
            self.awaiting_task_cleanup=False
        except BaseException:
            # Keep the receipt pending and preserve the original error.
            raise


class GuestSnapshot:
    def __init__(self, task, tools, owner, docker_command, deadline, replay=False, extra_roots=(), direct_send=False, target='/testbed'):
        self.task=task;self.docker_command=list(docker_command);self.process=None
        tools = required_tools(tools)
        self.python = tools['python3']
        self.replay=replay
        self.roots=(target, *extra_roots)
        self.mutation_baseline=None
        self.runtime_identity=None
        self.runtime_identity_key=None
        self.runtime_identity_witness=None
        self.log=(task.artifacts/'snapshot-supervisor.log').open('wb')
        files=[]
        for name in ('asb_snapshot_guest.py','asb_snapshot_service.py','asb_snapshot_launch.py','asb_replay_kernel_marker.py','asb_snapshot_send.py','asb_snapshot_handoff.py',
                     'asb_snapshot_workspace.py','asb_snapshot_topology.py'):
            files.append((name,(Path(__file__).parent/name).read_bytes(),0o600))
        upload(task.workspace.container,'/opt/asb-private',files,temporary_dir=task.artifacts,owner=owner)
        container=task.workspace.container.id
        self.initial = container_generation(task.workspace.container)
        args=self.docker_command+['exec','--user','0','-i',container,
            'env','-i',SNAPSHOT_PATH,tools['python3'],'-B','-S',
            '/opt/asb-private/asb_snapshot_guest.py','--target',target,
            '--root','/asb-snapshot-storage/snapshot','--socket','/opt/asb-private/snapshot.sock',
            '--output','/asb-snapshot-storage/snapshot-streams','--btrfs',tools['btrfs'],
            '--mkfs',tools['mkfs.btrfs'],'--rsync',tools['rsync'],'--apply-final']
        if replay:
            args += ['--replay-archive','/asb-snapshot-storage/workspace-snapshots.tar',
                     '--replay-witness','/asb-snapshot-storage/'+REPLAY_WITNESS_NAME]
        if direct_send:
            args += ['--direct-send']
        for root in extra_roots:
            args += ['--extra-root',root]
        self.process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.log)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout,selectors.EVENT_READ)
                if not selector.select(max(0,deadline-time.monotonic())):
                    raise ExecutionError('snapshot workspace preparation timed out')
                if self.process.stdout.readline()!=b'READY\n':
                    raise ExecutionError('snapshot workspace preparation failed; inspect snapshot-supervisor.log')
            if not self.replay:
                self.mutation_baseline=capture_mutation_baseline(self.docker_command, container, self.roots)
                self.runtime_identity_key=secrets.token_bytes(32)
                self.runtime_identity_witness=_new_identity_witness()
                self.runtime_identity=runtime_identity(self.docker_command, container, self.runtime_identity_key,
                                                       self.runtime_identity_witness)
        except BaseException:
            self.abort()
            raise

    def check(self):
        check_custody(self.task.workspace.container, self.initial, (self.process,), self.python, self.docker_command)

    def abort(self):
        if self.process is not None and self.process.poll() is None:
            self.process.stdin.close()
            try:self.process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.process.kill();self.process.wait()
        self.process = None
        self.log.close()

    def interrupt(self):
        self.abort()

    def close(self):
        if self.process is None:return
        process=self.process;self.process=None
        try:
            stdout,_=process.communicate(b'STOP\n',timeout=600)
            if process.returncode or b'SAVED\n' not in stdout:
                logs = [name for name in ('guest-error-stdout.log','guest-error-stderr.log')
                        if (self.task.artifacts/name).is_file()]
                if logs:
                    reason = 'guest failure'
                    try:
                        execution = self.task.artifacts/'execution.json'
                        with execution.open('rb') as source:
                            data = source.read(65537)
                        if len(data) <= 65536 and json.loads(data).get('timed_out') is True:
                            reason = 'agent execution timeout'
                    except (OSError, ValueError, AttributeError):
                        pass
                    raise ExecutionError('snapshot workspace did not settle after '+reason+'; inspect '+', '.join(logs)+' and snapshot-supervisor.log')
                raise ExecutionError('snapshot workspace did not settle; inspect snapshot-supervisor.log')
            if self.replay:
                retain_replay_witness(self.task)
                return
            require_captured_container_state(self.docker_command, self.task.workspace.container.id,
                                             self.roots, 'changed', self.mutation_baseline)
            require_runtime_identity(self.docker_command, self.task.workspace.container.id,
                                     self.runtime_identity, self.runtime_identity_key,
                                     self.runtime_identity_witness)
            destination=self.task.workspace.snapshot_storage/'snapshot-streams'
            archive=self.task.artifacts/'snapshot-streams.tar'
            with tarfile.open(archive,'x') as output:
                for path in sorted(destination.iterdir()):
                    if not path.is_file() or path.is_symlink():
                        raise ExecutionError('snapshot export contains an unexpected entry')
                    output.add(path,arcname=path.name,recursive=False)
        except (OSError,subprocess.SubprocessError) as error:
            raise ExecutionError('snapshot streams could not be exported from the guest') from error
        finally:
            if process.poll() is None:
                process.kill();process.wait()
            self.log.close()
