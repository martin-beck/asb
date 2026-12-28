"""Experimental Btrfs snapshots at adapter-provided tool boundaries.

This service does not capture paths outside the supplied workspace and does
not itself replay tools, transport the snapshot image, or control child lifetime.
"""
import json
import array
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import select
import stat
import struct
import subprocess
import sys
import threading
import time
from contextlib import nullcontext

_MARKER = re.compile(rb'tool-(begin|end):([A-Za-z0-9_-]{1,80})(?::([0-9]+):([0-9]+))?\n')
# A native replay callback that arrives ahead of its recorded predecessor must
# never hold an agent execution open until the outer benchmark budget expires.
# Tool callbacks from one response normally arrive within milliseconds; a
# bounded wait turns a genuine ordering divergence into a repairable replay
# failure rather than an hours-long silent timeout.
REPLAY_ORDER_WAIT_SECONDS = 30
MAX_PROGRESS_BOUNDARIES = 4096
_PRIVATE_PYTHON = '/opt/asb-private/tools/python3'
MAX_REPLAY_WITNESS_EVENTS = 8192
MAX_REPLAY_WITNESS_DROPPED = 4294967295
REPLAY_WITNESS_NAME = 'snapshot-replay-apply-witness.json'
_NATIVE_OPERATION = re.compile(r'([a-z][a-z0-9-]{0,31})-(0|[1-9][0-9]{0,15})')


def _launch_rendezvous(channel, pid, challenge):
    """Pin the child which sent its pidfd before releasing its executable."""
    fds = []
    try:
        channel.settimeout(2)
        channel.sendall(challenge)
        data, ancillary, flags, _ = channel.recvmsg(
            20, socket.CMSG_SPACE(8 * array.array('i').itemsize) + socket.CMSG_SPACE(struct.calcsize('3i')),
            socket.MSG_CMSG_CLOEXEC)
        credentials = []
        malformed = bool(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                received = array.array('i')
                malformed |= len(value) % received.itemsize != 0
                received.frombytes(value[:len(value)-len(value)%received.itemsize])
                fds.extend(received)
            elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(value) == struct.calcsize('3i'):
                credentials.append(struct.unpack('3i', value))
            else:malformed = True
        if malformed or data != b'ASL1'+challenge or len(fds) != 1 or len(credentials) != 1:
            return None
        if credentials[0][0] != pid:return None
        with open(f'/proc/self/fdinfo/{fds[0]}', encoding='ascii') as info:
            fields = dict(line.rstrip('\n').split(':',1) for line in info if ':' in line)
        if int(fields['Pid'].strip()) != pid:return None
        poll = select.poll();poll.register(fds[0], select.POLLIN | select.POLLHUP | select.POLLERR)
        if poll.poll(0):return None
        with open(f'/proc/{pid}/stat', encoding='ascii') as stat:
            raw = stat.read(8193)
        end = raw.rfind(')');fields = raw[end+2:].split() if end >= 0 and len(raw) <= 8192 else []
        if len(fields) <= 19 or not fields[19].isdigit() or int(fields[19]) == 0:return None
        if poll.poll(0):return None
        return int(fields[19]), fds.pop()
    except (OSError, ValueError, KeyError, OverflowError):
        return None
    finally:
        for fd in fds:os.close(fd)


def _replay_progress(position, phase, elapsed_ns=None):
    """Best-effort bounded diagnostics; never emit marker identities or data."""
    if position >= MAX_PROGRESS_BOUNDARIES:
        return
    event = {'event':'snapshot-replay-progress','boundary':position + 1,'phase':phase}
    if elapsed_ns is not None:
        event['elapsed_ms'] = max(0,elapsed_ns // 1_000_000)
    try:
        print(json.dumps(event,separators=(',',':')),file=sys.stderr,flush=True)
    except (OSError,ValueError):
        pass


def snapshot_sync_command(program):
    """Use a staged rsync's bundled loader without requiring guest `/bin/sh`."""
    executable = Path(program)
    if not executable.is_absolute():
        return [str(executable)]
    root = executable.parent
    binary, library = root/'bin'/executable.name, root/'lib'
    staged = binary.exists() or library.exists()
    if not staged:
        return [str(executable)]
    loaders = sorted(path for path in library.glob('ld-*.so*')
                     if path.is_file() and not path.is_symlink())
    if (not binary.is_file() or binary.is_symlink() or not library.is_dir()
            or len(loaders) != 1):
        raise ValueError('staged snapshot sync tool is invalid')
    return [str(loaders[0]), '--library-path', str(library), str(binary)]


class SnapshotService:
    def __init__(self, workspace, store, command, snapshot=None, boundary=None, before_snapshot=None):
        self.workspace = Path(workspace)
        self.store = Path(store)
        self.command = list(command)
        if not self.command:
            raise ValueError('snapshot command is unavailable')
        self.lock = threading.RLock()
        self.active = set()
        self.sequence = 0
        self.event_sequence = 0
        self.closed = False
        self.failed = False
        self.store.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.journal = (self.store / 'boundaries.jsonl').open('x', encoding='utf-8', buffering=1)
        self.events = (self.store / 'markers.jsonl').open('x', encoding='utf-8', buffering=1)
        self.snapshot = snapshot or self._snapshot
        self.boundary = boundary or nullcontext
        self.before_snapshot = before_snapshot
        try:
            self._capture('baseline', None)
        except BaseException:
            self.journal.close()
            self.events.close()
            raise

    def _snapshot(self, destination):
        try:
            subprocess.run(self.command + ['subvolume', 'snapshot', '-r', str(self.workspace), str(destination)],
                           check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError('workspace snapshot failed; retained snapshot directory') from error

    def _capture(self, kind, alias):
        sequence = self.sequence + 1
        target = self.store / f'snapshot-{sequence:08d}'
        with self.boundary() as guard:
            if self.before_snapshot is not None:self.before_snapshot(guard)
            self.snapshot(target)
            if guard is not None:guard.check()
        entry = {'sequence': sequence, 'kind': kind, 'alias': alias, 'snapshot': target.name}
        self.journal.write(json.dumps(entry, separators=(',', ':')) + '\n')
        self.journal.flush()
        os.fsync(self.journal.fileno())
        self.sequence = sequence
        return sequence

    def _event(self, action, alias, process, thread, snapshot):
        entry = {'sequence': self.event_sequence + 1, 'kind': action, 'alias': alias,
                 'process': process, 'thread': thread, 'snapshot_sequence': snapshot}
        self.events.write(json.dumps(entry, separators=(',', ':')) + '\n')
        self.events.flush()
        os.fsync(self.events.fileno())
        self.event_sequence += 1

    def marker(self, action, alias, process=None, thread=None):
        if not isinstance(alias, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', alias):
            raise ValueError('snapshot marker alias is invalid')
        with self.lock:
            if self.closed or self.failed:
                raise RuntimeError('snapshot service is not active')
            if action == 'begin':
                if alias in self.active:
                    raise ValueError('snapshot marker is already active')
                try:
                    self._event(action, alias, process, thread, self.sequence)
                except BaseException:
                    self.failed = True
                    raise
                self.active.add(alias)
                return self.sequence
            if action != 'end' or alias not in self.active:
                raise ValueError('snapshot marker has no active invocation')
            try:
                sequence = self._capture('tool-end', alias)
                self._event(action, alias, process, thread, sequence)
            except BaseException:
                self.failed = True
                raise
            self.active.remove(alias)
            return sequence

    def invalidate(self):
        with self.lock:
            self.failed = True

    def finish(self):
        with self.lock:
            if self.closed:
                raise RuntimeError('snapshot service is already closed')
            self.closed = True
            try:
                if self.failed or self.active:
                    raise RuntimeError('snapshot service has unfinished tool invocations')
                return self._capture('final', None)
            finally:
                self.journal.close()
                self.events.close()


def load_replay_boundaries(store):
    """Read a completed snapshot journal and return ordered tool boundaries."""
    store = Path(store)
    try:
        boundaries = [json.loads(line) for line in (store/'boundaries.jsonl').read_text().splitlines()]
        events = [json.loads(line) for line in (store/'markers.jsonl').read_text().splitlines()]
    except (OSError, ValueError) as error:
        raise ValueError('snapshot recording journals are unreadable') from error
    if len(boundaries) < 2:
        raise ValueError('snapshot recording is incomplete')
    for index, item in enumerate(boundaries, 1):
        if (not isinstance(item, dict) or item.get('sequence') != index or
                item.get('snapshot') != f'snapshot-{index:08d}' or
                not (store/item['snapshot']).is_dir()):
            raise ValueError('snapshot recording boundaries are malformed')
        expected = 'baseline' if index == 1 else 'final' if index == len(boundaries) else 'tool-end'
        if item.get('kind') != expected or (expected != 'tool-end' and item.get('alias') is not None):
            raise ValueError('snapshot recording boundaries are incomplete')
    active = set()
    ends = []
    for index, event in enumerate(events, 1):
        if not isinstance(event, dict) or event.get('sequence') != index:
            raise ValueError('snapshot marker journal is malformed')
        action, alias = event.get('kind'), event.get('alias')
        if not isinstance(alias, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', alias):
            raise ValueError('snapshot marker journal is malformed')
        if action == 'begin' and alias not in active:
            if event.get('snapshot_sequence') != len(ends) + 1:
                raise ValueError('snapshot marker journal has an invalid begin state')
            active.add(alias)
        elif action == 'end' and alias in active:
            active.remove(alias)
            ends.append((alias, event.get('snapshot_sequence')))
        else:
            raise ValueError('snapshot marker journal has unmatched boundaries')
    expected = [(item.get('alias'), item['sequence']) for item in boundaries[1:-1]]
    if active or ends != expected:
        raise ValueError('snapshot marker and boundary journals differ')
    return expected


def snapshot_python_command():
    """Re-enter the private interpreter through its bundled loader when staged."""
    executable = str(Path(sys.executable).absolute())
    if executable == _PRIVATE_PYTHON + '/bin/python3':
        return _PRIVATE_PYTHON + '/python3'
    return sys.executable


def export_snapshot_streams(store, destination, command, direct_send=False):
    """Export one baseline and incremental Btrfs streams to files."""
    store, destination = Path(store), Path(destination)
    load_replay_boundaries(store)
    entries = [json.loads(line) for line in (store/'boundaries.jsonl').read_text().splitlines()]
    destination.mkdir(parents=True, exist_ok=False)
    previous = None
    try:
        for entry in entries:
            snapshot = store / entry['snapshot']
            stream = destination / (entry['snapshot'] + '.btrfs')
            args = ([snapshot_python_command(), '-B', '-S', str(Path(__file__).with_name('asb_snapshot_send.py'))]
                    if direct_send else list(command) + ['send'])
            if previous is not None:
                args += ['--parent' if direct_send else '-p', str(previous)]
            with stream.open('xb') as output:
                options = {'env': {}} if direct_send else {}
                subprocess.run(args + [str(snapshot)], check=True, stdin=subprocess.DEVNULL,
                               stdout=output, stderr=subprocess.DEVNULL, timeout=300, **options)
            previous = snapshot
        for name in ('boundaries.jsonl', 'markers.jsonl'):
            shutil.copyfile(store/name, destination/name)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError('snapshot stream export failed; retained partial output') from error


def receive_snapshot_streams(source, destination, command):
    """Receive a complete ordered stream set onto a Btrfs filesystem."""
    source, destination = Path(source), Path(destination)
    try:
        entries = [json.loads(line) for line in (source/'boundaries.jsonl').read_text().splitlines()]
        if len(entries) < 2:
            raise ValueError('snapshot stream set is incomplete')
        destination.mkdir(parents=True, exist_ok=False)
        for index, entry in enumerate(entries, 1):
            name = f'snapshot-{index:08d}'
            if not isinstance(entry, dict) or entry.get('sequence') != index or entry.get('snapshot') != name:
                raise ValueError('snapshot stream set is malformed')
            with (source/(name+'.btrfs')).open('rb') as stream:
                subprocess.run(list(command) + ['receive', str(destination)], check=True, stdin=stream,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
        for name in ('boundaries.jsonl', 'markers.jsonl'):
            shutil.copyfile(source/name, destination/name)
        return load_replay_boundaries(destination)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError('snapshot stream receive failed; retained partial output') from error


class SnapshotApplier:
    """Apply successive received snapshots to one already-restored workspace."""
    def __init__(self, store, workspace, rsync_command):
        self.store = Path(store)
        self.workspace = Path(workspace)
        self.command = list(rsync_command)
        self.previous = 1
        self.previous_inventory = None
        self.launch_marker = None
        self.launch_context = None
        self.child_marker = None
        if not self.command or not self.workspace.is_dir():
            raise ValueError('snapshot replay workspace or sync command is unavailable')

    def __call__(self, sequence):
        from asb_snapshot_topology import (tree_inventory,
                                           plan_tree_transitions, apply_tree_transitions)
        if sequence != self.previous + 1:
            raise ValueError('snapshot replay sequence is out of order')
        before = self.store / f'snapshot-{self.previous:08d}'
        after = self.store / f'snapshot-{sequence:08d}'
        if not before.is_dir() or not after.is_dir():
            raise ValueError('snapshot replay image is unavailable')
        before_files, before_dirs = self.previous_inventory or tree_inventory(before)
        after_files, after_dirs = tree_inventory(after)
        replica_files, replica_dirs = tree_inventory(self.workspace)
        # A native file-writing tool may have already created the exact file
        # represented by this boundary. Account for those additions while
        # retaining the ordinary before-state and topology checks for every
        # other path. Never silently accept a different or unrelated file.
        extra_dirs = replica_dirs.keys() - before_dirs.keys()
        extra_files = replica_files.keys() - before_files.keys()
        if not extra_dirs <= (after_dirs.keys() - before_dirs.keys()):
            raise ValueError('replica contains unexpected directories before snapshot replay')
        if not extra_files <= (after_files.keys() - before_files.keys()):
            raise ValueError('replica contains unexpected files before snapshot replay')
        for path in extra_files:
            with (after/path).open('rb') as recorded, (self.workspace/path).open('rb') as actual:
                while True:
                    left, right = recorded.read(1024*1024), actual.read(1024*1024)
                    if left != right:
                        raise ValueError('replica created file differs from its recorded snapshot')
                    if not left:
                        break
        # Preserve hard-link relationships for additions and existing files;
        # equal bytes alone are insufficient when a link was created or split.
        for path in extra_files:
            for other in replica_files:
                if other == path or other not in after_files:
                    continue
                if ((replica_files[path] == replica_files[other]) !=
                        (after_files[path] == after_files[other])):
                    raise ValueError('replica created file has different hard-link topology')
        plan = plan_tree_transitions(before_files, after_files,
                                     {key:value for key,value in replica_files.items() if key not in extra_files},
                                     before_dirs, after_dirs,
                                     {key:value for key,value in replica_dirs.items() if key not in extra_dirs})
        apply_tree_transitions(self.workspace, plan)
        try:
            command = self.command + ['-aHAX', '--inplace', '--checksum', '--delete',
                                      str(after)+'/', str(self.workspace)+'/']
            if self.launch_marker is None or self.launch_context is None:
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                self._run_observed(command, sequence)
        except OSError as error:
            code = error.errno if isinstance(error.errno, int) and error.errno >= 0 else 0
            raise RuntimeError('snapshot replay sync command could not start (errno '+str(code)+
                               '); workspace may be partially updated') from error
        except subprocess.CalledProcessError as error:
            raise RuntimeError('snapshot replay sync command exited with status '+str(error.returncode)+
                               '; workspace may be partially updated') from error
        except subprocess.SubprocessError as error:
            raise RuntimeError('snapshot replay sync command did not complete; workspace may be partially updated') from error
        self.previous = sequence
        self.previous_inventory = (after_files, after_dirs)

    def _run_observed(self, command, sequence):
        try:
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        except OSError:
            subprocess.run(command, check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        error_read = error_write = helper_fd = None
        try:
            try:
                parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                challenge = os.urandom(16)
                launch_nonce = int.from_bytes(challenge[:8], 'big') or 1
                error_read, error_write = os.pipe2(os.O_CLOEXEC)
                helper = Path(__file__).with_name('asb_snapshot_launch.py')
                helper_fd = os.open(helper, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
                if not stat.S_ISREG(os.fstat(helper_fd).st_mode):
                    raise OSError('snapshot launch helper is not a regular file')
            except OSError:
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
            parent.settimeout(2)
            wrapper = [snapshot_python_command(), '-B', '-S', '/proc/self/fd/'+str(helper_fd),
                       str(child.fileno()), str(error_write), *command]
            inherited = [child.fileno(), error_write, helper_fd]
            if self.child_marker is not None:
                try:
                    marker_fd, context = self.child_marker(self.launch_context, sequence)
                    inherited.append(marker_fd)
                    wrapper[6:6] = [str(marker_fd), *(str(value) for value in context)]
                except Exception:
                    wrapper[6:6] = ['-1','0','0','0','0']
            else:
                wrapper[6:6] = ['-1','0','0','0','0']
            try:
                process = subprocess.Popen(wrapper, pass_fds=tuple(inherited), stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
            with process:
                child.close();os.close(error_write);error_write = None
                try:
                    witness = _launch_rendezvous(parent, process.pid, challenge)
                    if witness is not None:
                        ticks, pidfd = witness
                        try:
                            try:
                                marked = self.launch_marker(self.launch_context, sequence, process.pid, ticks, launch_nonce)
                                if marked is not False:
                                    parent.send(b'OK')
                            except Exception:pass
                        finally:os.close(pidfd)
                finally:
                    parent.close()
                # The wrapper should close this descriptor on exec. A broken or
                # replaced wrapper must not make the observer wait indefinitely.
                ready, _, _ = select.select([error_read], [], [], 2)
                error = os.read(error_read, 32) if ready else b''
                # If exec or the marker was delayed beyond the observation
                # deadline, retain the pipe until the owned child has exited.
                # A descendant retaining a writer must not block this read.
                status = process.wait()
                if not ready:
                    ready, _, _ = select.select([error_read], [], [], 0)
                    if ready:error = os.read(error_read, 32)
                if error:
                    try:code = int(error)
                    except ValueError:code = 0
                    raise OSError(code, 'snapshot sync executable could not start')
                if status:raise subprocess.CalledProcessError(status, command)
        finally:
            if error_read is not None:os.close(error_read)
            if error_write is not None:os.close(error_write)
            if helper_fd is not None:os.close(helper_fd)
            child.close();parent.close()

    def apply_final(self):
        """Apply the recorded post-agent snapshot after all tool boundaries."""
        self(self.previous + 1)


class ReplayApplyWitness:
    """Bounded, opt-in observation of replay application, not task ownership.

    Thread IDs are userspace candidates without generation or namespace proof.
    A future kernel witness must independently establish task identity. No alias,
    arguments, paths or tool output are retained.
    """
    def __init__(self, limit=MAX_REPLAY_WITNESS_EVENTS):
        if (not isinstance(limit, int) or isinstance(limit, bool)
                or not 0 <= limit <= MAX_REPLAY_WITNESS_EVENTS):
            raise ValueError('replay witness event limit is invalid')
        self.limit = limit
        self.events = []
        self.dropped = 0
        self.dropped_saturated = False

    def observe(self, phase, alias, sequence, outcome=None):
        if len(self.events) >= self.limit:
            if self.dropped < MAX_REPLAY_WITNESS_DROPPED:
                self.dropped += 1
            else:
                self.dropped_saturated = True
            return
        match = _NATIVE_OPERATION.fullmatch(alias)
        ordinal = int(match.group(2)) if match else None
        # JavaScript's native broker ordinals are safe integers.
        if ordinal is not None and ordinal > 9007199254740991:
            ordinal = None
        self.events.append({
            'schema_version': 1,
            'kind': 'snapshot-replay-apply',
            'phase': phase,
            'snapshot_sequence': sequence,
            'native_ordinal_candidate': ordinal,
            'ordinal_source': 'alias-unverified' if ordinal is not None else 'unknown',
            'thread_id_candidate': threading.get_native_id(),
            'identity_source': 'userspace-unverified',
            'monotonic_ns': time.monotonic_ns(),
            'clock_domain': 'supervisor-monotonic-unverified',
            'outcome': outcome,
        })

    def snapshot(self):
        return {'schema_version': 1, 'events': [dict(event) for event in self.events],
                'dropped': self.dropped, 'dropped_saturated': self.dropped_saturated,
                'scope': 'snapshot-apply-only', 'causal_attribution': False}


def publish_replay_witness(path, service):
    """Best-effort exclusive receipt; incomplete publication is never replay failure."""
    if path is None or service.witness_receipt is None:
        return
    try:
        receipt = service.witness_receipt.snapshot()
        receipt['observer_failures'] = service.witness_failures
        data = json.dumps(receipt, separators=(',', ':')).encode('ascii')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
    except Exception:
        # Preserve any existing or partial receipt; this is optional evidence.
        pass


class SnapshotReplay:
    """Apply recorded tool-end boundaries and the final replay workspace state.

    The caller owns snapshot verification, initial workspace restoration and
    the actual application mechanism. This protocol is an offline prototype.
    """
    def __init__(self, boundaries, apply, order_wait_seconds=REPLAY_ORDER_WAIT_SECONDS, finalize=None, boundary=None,
                 after_apply=None, witness=None, kernel_marker=None, apply_receipt=None):
        self.boundaries = list(boundaries)
        if any(not isinstance(item, tuple) or len(item) != 2 or
               not isinstance(item[0], str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', item[0]) or
               not isinstance(item[1], int) or isinstance(item[1], bool) or item[1] < 1
               for item in self.boundaries):
            raise ValueError('snapshot replay boundaries are malformed')
        if (not isinstance(order_wait_seconds, (int, float)) or isinstance(order_wait_seconds, bool)
                or order_wait_seconds <= 0):
            raise ValueError('snapshot replay ordering wait is invalid')
        self.apply = apply
        self.finalize = finalize
        self.boundary = boundary or nullcontext
        self.after_apply = after_apply
        self.witness = witness
        self.witness_receipt = witness
        self.witness_failures = 0
        self.kernel_marker = kernel_marker
        self.kernel_marker_failures = 0
        self.apply_receipt = apply_receipt
        self.order_wait_seconds = order_wait_seconds
        self.position = 0
        self.waiting = {}
        self.failed = False
        self.closed = False
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)

    def _witness(self, phase, alias, sequence, outcome=None):
        if self.witness is None:
            return
        try:
            self.witness.observe(phase, alias, sequence, outcome)
        except Exception:
            # Observation is never a replay prerequisite. A broken observer is
            # disabled for the remainder of this attempt and reported as loss.
            self.witness_failures += 1
            self.witness = None

    def _kernel_marker(self, phase, alias, sequence, outcome=None):
        if self.kernel_marker is None:
            return
        try:
            self.kernel_marker.observe(phase, alias, sequence, outcome)
        except Exception:
            self.kernel_marker_failures += 1
            try:self.kernel_marker.close()
            except Exception:pass
            self.kernel_marker = None

    def _kernel_launch(self, alias, sequence, pid, ticks, nonce):
        if self.kernel_marker is None:return False
        try:
            self.kernel_marker.observe_launch(alias, sequence, pid, ticks, nonce)
            return True
        except Exception:
            self.kernel_marker_failures += 1
            try:self.kernel_marker.close()
            except Exception:pass
            self.kernel_marker = None
            return False

    def _apply_receipt(self, phase, alias, sequence, outcome=None):
        if self.apply_receipt is not None:
            try:self.apply_receipt.observe(phase,alias,sequence,outcome)
            except Exception:
                try:self.apply_receipt.abort()
                except Exception:pass
                self.apply_receipt=None

    def marker(self, action, alias, process=None, thread=None):
        with self.changed:
            if self.closed or self.failed:
                raise RuntimeError('snapshot replay is not active')
            remaining = sum(item[0] == alias for item in self.boundaries[self.position:])
            if action != 'end' or self.waiting.get(alias, 0) >= remaining:
                self.failed = True
                self.changed.notify_all()
                raise ValueError('snapshot replay boundary differs from the recording')
            self.waiting[alias] = self.waiting.get(alias, 0) + 1
            try:
                deadline = time.monotonic() + self.order_wait_seconds
                while True:
                    if self.closed or self.failed:
                        raise RuntimeError('snapshot replay is not active')
                    if self.boundaries[self.position][0] == alias:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self.failed = True
                        self.changed.notify_all()
                        raise TimeoutError('snapshot replay boundary order did not converge before its deadline')
                    self.changed.wait(remaining)
                sequence = self.boundaries[self.position][1]
                started = time.monotonic_ns()
                _replay_progress(self.position,'freeze-start')
                try:
                    with self.boundary() as guard:
                        frozen = time.monotonic_ns()
                        _replay_progress(self.position,'apply-start',frozen-started)
                        self._witness('begin', alias, sequence)
                        self._kernel_marker('begin', alias, sequence)
                        self._apply_receipt('begin', alias, sequence)
                        try:
                            if self.kernel_marker is not None and isinstance(self.apply, SnapshotApplier):
                                self.apply.launch_context = alias
                                self.apply.launch_marker = self._kernel_launch
                                self.apply.child_marker = getattr(self.kernel_marker, 'child_marker_context', None)
                            self.apply(sequence)
                        except BaseException:
                            self._apply_receipt('end', alias, sequence, 'failed')
                            self._kernel_marker('end', alias, sequence, 'failed')
                            self._witness('end', alias, sequence, 'failed')
                            raise
                        finally:
                            if isinstance(self.apply, SnapshotApplier):
                                self.apply.launch_marker = self.apply.launch_context = self.apply.child_marker = None
                        self._kernel_marker('end', alias, sequence, 'completed')
                        self._witness('end', alias, sequence, 'completed')
                        self._apply_receipt('end', alias, sequence, 'completed')
                        if self.after_apply is not None:self.after_apply(guard)
                        if guard is not None:guard.check()
                        applied = time.monotonic_ns()
                        _replay_progress(self.position,'thaw-start',applied-frozen)
                except BaseException:
                    _replay_progress(self.position,'failed',time.monotonic_ns()-started)
                    self.failed = True
                    self.changed.notify_all()
                    raise
                _replay_progress(self.position,'completed',time.monotonic_ns()-started)
                self.position += 1
                self.changed.notify_all()
                return sequence
            finally:
                self.waiting[alias] -= 1
                if not self.waiting[alias]:
                    del self.waiting[alias]

    def invalidate(self):
        with self.changed:
            self.failed = True
            self.changed.notify_all()

    def finish(self):
        with self.changed:
            if self.closed:
                raise RuntimeError('snapshot replay is already closed')
            self.closed = True
            self.changed.notify_all()
            if self.failed or self.position != len(self.boundaries):
                raise RuntimeError('snapshot replay has unconsumed or failed boundaries')
            if self.finalize is not None:
                try:
                    with self.boundary() as guard:
                        self.finalize()
                        if self.after_apply is not None:self.after_apply(guard)
                        if guard is not None:guard.check()
                except BaseException:
                    self.failed = True
                    raise


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            line = self.rfile.readline(256)
            if line == b'health\n':
                with self.server.snapshots.lock:
                    if self.server.snapshots.closed or self.server.snapshots.failed:
                        raise RuntimeError('snapshot service is not active')
                    self.wfile.write(b'READY\n')
                return
            match = _MARKER.fullmatch(line)
            if match is None:
                self.server.snapshots.invalidate()
                return
            process, thread = (int(value) if value is not None else None for value in match.group(3, 4))
            sequence = self.server.snapshots.marker(match.group(1).decode(), match.group(2).decode(), process, thread)
            self.wfile.write(f'{sequence}\n'.encode('ascii'))
        except (OSError, ValueError, RuntimeError) as error:
            print(f"snapshot boundary failed: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
            self.server.snapshots.invalidate()


class MarkerServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = False
    block_on_close = True
    def __init__(self, path, snapshots):
        self.snapshots = snapshots
        self.clients = set()
        self.clients_lock = threading.Lock()
        super().__init__(str(path), _Handler)
        os.chmod(path, 0o666)

    def get_request(self):
        client, address = super().get_request()
        with self.clients_lock:
            self.clients.add(client)
        return client, address

    def close_request(self, client):
        with self.clients_lock:
            self.clients.discard(client)
        super().close_request(client)

    def interrupt_clients(self):
        with self.clients_lock:
            clients = list(self.clients)
        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def main(argv=None):
    """Run the marker service until its owning guest sends STOP."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', required=True)
    parser.add_argument('--store', required=True)
    parser.add_argument('--socket', required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    snapshots = SnapshotService(args.workspace, args.store, command)
    try:
        server = MarkerServer(args.socket, snapshots)
    except BaseException:
        snapshots.journal.close()
        snapshots.events.close()
        raise
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        print('READY', flush=True)
        if sys.stdin.readline() != 'STOP\n':
            snapshots.invalidate()
            raise RuntimeError('snapshot service control ended unexpectedly')
    finally:
        server.shutdown()
        try:
            snapshots.finish()
        finally:
            server.interrupt_clients()
            server.server_close()
            worker.join()
            Path(args.socket).unlink(missing_ok=True)


if __name__ == '__main__':
    main()
