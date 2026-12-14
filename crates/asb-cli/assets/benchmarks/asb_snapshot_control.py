"""Experimental controller-owned lifetime for the guest snapshot supervisor."""
from pathlib import Path
from pathlib import PurePosixPath
import json
import os
import selectors
import subprocess
import tarfile
import time

from asb_execution import ExecutionError
from asb_staging import upload

SNAPSHOT_PYTHON = '/opt/asb-private/tools/python3/python3'
_DIFF_LIMIT = 512 * 1024
_INTERNAL_ROOTS = (PurePosixPath('/opt/asb-private'), PurePosixPath('/asb-snapshot-storage'))


def _inside(path, root):
    return path == root or root in path.parents


def _bounded_stdout(command):
    """Read bounded command stdout without retaining diagnostics as evidence."""
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, close_fds=True,
                                   env=dict(os.environ, LC_ALL='C'))
    except OSError as error:
        raise ExecutionError('native snapshot mutation audit could not inspect the owned container') from error
    output = bytearray()
    try:
        if process.stdout is None:
            raise OSError('mutation audit stdout is unavailable')
        deadline = time.monotonic() + 60
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise subprocess.TimeoutExpired(command, 60)
                chunk = os.read(process.stdout.fileno(), min(65536, _DIFF_LIMIT + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > _DIFF_LIMIT:
                    raise OverflowError('mutation audit output exceeded its bound')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, 60)
        if process.wait(timeout=remaining):
            raise OSError('mutation audit command failed')
        return bytes(output)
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


def container_mutations(command, container):
    """Read one bounded, path-only Docker layer mutation set."""
    try:
        output = _bounded_stdout(list(command) + ['diff', container]).decode('utf-8')
    except UnicodeDecodeError as error:
        raise ExecutionError('native snapshot mutation audit received invalid container state') from error
    observed = {}
    for line in output.splitlines():
        kind, separator, name = line.partition(' ')
        path = PurePosixPath(name)
        if (kind not in {'A', 'C', 'D'} or not separator or not path.is_absolute()
                or '..' in path.parts or str(path) == '/'):
            raise ExecutionError('native snapshot mutation audit received invalid container state')
        observed[path] = kind
    return observed


def uncaptured_mutations(before, after, roots):
    """Return newly observed mutations outside guest snapshot and ASB roots."""
    allowed = [PurePosixPath(root) for root in roots] + list(_INTERNAL_ROOTS)
    return [path for path, kind in after.items()
            if before.get(path) != kind and not any(_inside(path, root) for root in allowed)]


def require_captured_container_state(command, container, roots, stage):
    """Reject native records whose Docker layer has uncaptured task mutations."""
    observed = container_mutations(command, container)
    if uncaptured_mutations({}, observed, roots):
        raise ExecutionError('native snapshot recording '+stage+
                             ' state outside its captured roots; avoid system-mutating tools or add a workload-owned capture scope')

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


class GuestSnapshot:
    def __init__(self, task, tools, owner, docker_command, deadline, replay=False, extra_roots=(), direct_send=False, target='/testbed'):
        self.task=task;self.docker_command=list(docker_command);self.process=None
        tools = required_tools(tools)
        self.replay=replay
        self.roots=(target, *extra_roots)
        self.log=(task.artifacts/'snapshot-supervisor.log').open('wb')
        files=[]
        for name in ('asb_snapshot_guest.py','asb_snapshot_service.py','asb_snapshot_send.py','asb_snapshot_handoff.py',
                     'asb_snapshot_workspace.py','asb_snapshot_topology.py'):
            files.append((name,(Path(__file__).parent/name).read_bytes(),0o600))
        upload(task.workspace.container,'/opt/asb-private',files,temporary_dir=task.artifacts,owner=owner)
        container=task.workspace.container.id
        args=self.docker_command+['exec','--user','0','-i',container,tools['python3'],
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
                require_captured_container_state(self.docker_command, container, self.roots, 'begins with')
        except BaseException:
            self.abort()
            raise

    def abort(self):
        if self.process is not None and self.process.poll() is None:
            self.process.stdin.close()
            try:self.process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.process.kill();self.process.wait()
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
                                             self.roots, 'changed')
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
