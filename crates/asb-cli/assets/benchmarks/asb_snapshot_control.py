"""Experimental controller-owned lifetime for the guest snapshot supervisor."""
from pathlib import Path
from pathlib import PurePosixPath
import hashlib
import hmac
import json
import os
import re
import secrets
import selectors
import subprocess
import sys
import tarfile
import time

from asb_execution import ExecutionError
from asb_staging import upload

SNAPSHOT_PYTHON = '/opt/asb-private/tools/python3/python3'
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
        for name in ('asb_snapshot_guest.py','asb_snapshot_service.py','asb_snapshot_send.py','asb_snapshot_handoff.py',
                     'asb_snapshot_workspace.py','asb_snapshot_topology.py'):
            files.append((name,(Path(__file__).parent/name).read_bytes(),0o600))
        upload(task.workspace.container,'/opt/asb-private',files,temporary_dir=task.artifacts,owner=owner)
        container=task.workspace.container.id
        self.initial = container_generation(task.workspace.container)
        args=self.docker_command+['exec','--user','0','-i',container,
            'env','PYTHONDONTWRITEBYTECODE=1',tools['python3'],
            '/opt/asb-private/asb_snapshot_guest.py','--target',target,
            '--root','/asb-snapshot-storage/snapshot','--socket','/opt/asb-private/snapshot.sock',
            '--output','/asb-snapshot-storage/snapshot-streams','--btrfs',tools['btrfs'],
            '--mkfs',tools['mkfs.btrfs'],'--rsync',tools['rsync'],'--apply-final']
        if replay:
            args += ['--replay-archive','/asb-snapshot-storage/workspace-snapshots.tar']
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
