"""Optional synchronous marker for a separately attached kernel observer.

This does not attach a probe, verify controller custody, or authorize a join.
Only a caller holding a trusted controller-supplied descriptor may construct it:
loading the descriptor executes library initialization. Descriptor exchange
checks immutability, but peer provenance and observer readiness belong to the
controller and are not established by this module alone.
"""
import ctypes
import os
import re
import socket
import stat

_ALIAS = re.compile(r'(pi|opencode)-(0|[1-9][0-9]{0,15})')
_MAX_SAFE_INTEGER = 9007199254740991
_MAX_LIBRARY_BYTES = 1024 * 1024
_CONTROL_LIMIT = 256


def authenticate_supervisor_peer(peer, sidecar_pid):
    import select
    import socket
    import struct
    from pathlib import Path
    if type(sidecar_pid) is not int or sidecar_pid <= 1:
        raise ValueError('snapshot supervisor sidecar identity is unavailable')
    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    pid, _, _ = struct.unpack('3i', credentials)
    if pid <= 1:
        raise ValueError('snapshot supervisor peer PID is unavailable')
    descriptor = os.pidfd_open(pid)
    try:
        poller = select.poll(); poller.register(descriptor, select.POLLIN)
        if poller.poll(0) or _read_proc(Path(f'/proc/{pid}/cgroup'),4096) != _read_proc(Path(f'/proc/{sidecar_pid}/cgroup'),4096):
            raise ValueError('snapshot supervisor peer is not live in the sidecar')
        try:
            if os.stat(f'/proc/{pid}/ns/pid').st_ino != os.stat(f'/proc/{sidecar_pid}/ns/pid').st_ino:
                raise ValueError('snapshot supervisor peer namespace changed')
        except PermissionError:
            pass
        return descriptor, pid
    except BaseException:
        os.close(descriptor)
        raise


def pin_supervisor(frame, fd, sidecar_pid, peer):
    """Pin the kernel-identified socket peer while checking sidecar membership.

    Caller must independently recheck the container generation. This does not
    prove that a privileged observer has attached or received any events.
    """
    import select
    import socket
    import struct
    from pathlib import Path
    match = re.fullmatch(rb'MARKER:([0-9]{1,20}):([0-9]{1,20}):([0-9]{1,10})\n', frame)
    info = os.fstat(fd)
    if (match is None or int(match.group(1)) != info.st_dev or int(match.group(2)) != info.st_ino
            or type(sidecar_pid) is not int or sidecar_pid <= 1):
        raise ValueError('snapshot marker inode or sidecar identity is unavailable')
    inner = int(match.group(3))
    if inner <= 1:
        raise ValueError('snapshot supervisor PID is unavailable')
    sidecar_group = _read_proc(Path(f'/proc/{sidecar_pid}/cgroup'),4096)
    credentials=peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i'))
    pid,_,_=struct.unpack('3i',credentials)
    if pid <= 1:
        raise ValueError('snapshot supervisor peer PID is unavailable')
    descriptor = os.pidfd_open(pid)
    try:
        poller=select.poll();poller.register(descriptor,select.POLLIN)
        if poller.poll(0):raise ValueError('snapshot supervisor process exited')
        if _read_proc(Path(f'/proc/{pid}/cgroup'),4096) != sidecar_group:
            raise ValueError('snapshot supervisor cgroup changed')
        status=_read_proc(Path(f'/proc/{pid}/status'),65536).decode('ascii').splitlines()
        namespace_ids=[line.split()[1:] for line in status if line.startswith('NSpid:')]
        if len(namespace_ids) != 1 or not namespace_ids[0] or namespace_ids[0][-1] != str(inner):
            raise ValueError('snapshot supervisor PID changed')
        # Namespace inode access may be restricted for a root-owned container.
        # The peer PID is nevertheless kernel-supplied, not read from the frame.
        try:
            if os.stat(f'/proc/{pid}/ns/pid').st_ino != os.stat(f'/proc/{sidecar_pid}/ns/pid').st_ino:
                raise ValueError('snapshot supervisor PID namespace changed')
        except PermissionError:
            pass
        raw = _read_proc(Path(f'/proc/{pid}/stat'),8192).decode('ascii')
        end = raw.rfind(')')
        fields = raw[end+2:].split() if end >= 0 else []
        if len(fields) <= 19 or not fields[19].isdigit() or int(fields[19]) == 0:
            raise ValueError('snapshot supervisor start generation is unavailable')
        if poller.poll(0):
            raise ValueError('snapshot supervisor process exited')
        return descriptor,pid,int(fields[19])
    except BaseException:
        os.close(descriptor)
        raise


def accept_supervisor(listener, process_stdout, deadline):
    """Wait for optional marker readiness without delaying ordinary readiness."""
    import selectors
    import time
    with selectors.DefaultSelector() as selector:
        selector.register(listener,selectors.EVENT_READ,'listener')
        selector.register(process_stdout,selectors.EVENT_READ,'stdout')
        events=selector.select(max(0,deadline-time.monotonic()))
        if not events or any(key.data == 'stdout' for key,_ in events):
            return None
        return listener.accept()[0]


def optional_deadline(deadline, maximum=5):
    """Preserve most of the caller's remaining preparation budget."""
    import time
    now=time.monotonic()
    budget=min(maximum,max(0,(deadline-now-1)/4))
    if budget < .05:raise TimeoutError('snapshot marker has no optional preparation budget')
    return now+budget


def _read_proc(path, limit):
    with path.open('rb') as stream:data=stream.read(limit+1)
    if len(data)>limit:raise ValueError('snapshot supervisor proc record exceeds its bound')
    return data


def open_pinned(path):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= _MAX_LIBRARY_BYTES:
            raise ValueError('replay kernel marker must be a bounded regular file')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _wait_channel(channel, deadline, *, write=False):
    import select
    import time
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('snapshot marker descriptor handoff timed out')
    ready = select.select([] if write else [channel], [channel] if write else [], [], remaining)
    if not (ready[1] if write else ready[0]):
        raise TimeoutError('snapshot marker descriptor handoff timed out')


def send_marker_descriptor(channel, fd, deadline):
    import array
    import socket
    _wait_channel(channel, deadline, write=True)
    sent = channel.sendmsg([b'M'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                    array.array('i', [fd]))], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    if sent != 1:
        raise OSError('snapshot marker descriptor send was incomplete')


def open_sealed_marker(data):
    import fcntl
    if not isinstance(data, bytes) or not 1 <= len(data) <= _MAX_LIBRARY_BYTES:
        raise ValueError('snapshot marker build is invalid')
    fd = os.memfd_create('asb-replay-marker', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            if count <= 0:
                raise OSError('snapshot marker build write was incomplete')
            remaining = remaining[count:]
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
            raise ValueError('snapshot marker build is not immutable')
        readonly = os.open('/proc/self/fd/'+str(fd), os.O_RDONLY | os.O_CLOEXEC)
        if os.fstat(readonly).st_ino != os.fstat(fd).st_ino:
            os.close(readonly)
            raise ValueError('snapshot marker descriptor changed')
        os.close(fd)
        return readonly
    except BaseException:
        os.close(fd)
        raise


def receive_marker_descriptor(channel, deadline, expected_fd=None):
    import array
    import fcntl
    import socket
    descriptors = array.array('i')
    received = []
    try:
        _wait_channel(channel, deadline)
        frame, ancillary, flags, _ = channel.recvmsg(1, socket.CMSG_SPACE(descriptors.itemsize * 8),
                                                       socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT)
        valid = True
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                if len(data) % descriptors.itemsize:
                    valid = False
                descriptors.frombytes(data[:len(data) - len(data) % descriptors.itemsize])
                received.extend(descriptors.tolist())
                descriptors = array.array('i')
            else:
                valid = False
        if not valid or frame != b'M' or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC) or len(received) != 1:
            raise ValueError('invalid snapshot marker descriptor frame')
        actual = os.fstat(received[0])
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        if (not stat.S_ISREG(actual.st_mode) or not 1 <= actual.st_size <= _MAX_LIBRARY_BYTES
                or fcntl.fcntl(received[0], fcntl.F_GET_SEALS) & seals != seals):
            raise ValueError('snapshot marker descriptor is not sealed')
        if expected_fd is not None:
            expected = os.fstat(expected_fd)
            if ((actual.st_dev, actual.st_ino, actual.st_size)
                    != (expected.st_dev, expected.st_ino, expected.st_size)):
                raise ValueError('snapshot marker descriptor does not match held inode')
        return received.pop()
    finally:
        for fd in received:
            os.close(fd)


def supervisor_handshake(directory, output, control, deadline=None, descriptor_channel=None):
    """Pause before handler creation; only ENABLE installs the marker.

    Device/inode values are candidates until the controller independently
    checks the held inode and pins the host supervisor task. A disabled or
    failed observer must not affect snapshot replay.
    """
    fd = None
    announced = False
    def remaining():
        import time
        return 5 if deadline is None else max(0,min(5,deadline-time.monotonic()))
    try:
        if remaining() <= 0:return None
        if deadline is None:
            import time
            deadline=time.monotonic()+5
        if descriptor_channel is None:
            raise ValueError('snapshot marker descriptor channel is unavailable')
        fd = receive_marker_descriptor(descriptor_channel,deadline)
        info = os.fstat(fd)
        if descriptor_channel is not None:
            send_marker_descriptor(descriptor_channel, fd, deadline)
        output.write('MARKER:'+str(info.st_dev)+':'+str(info.st_ino)+':'+str(os.getpid())+'\n')
        output.flush()
        announced = True
        request = supervisor_control(control, remaining())
        if request == 'DISABLE\n':return None
        if re.fullmatch(r'ENABLE:[0-9a-f]{32}\n', request):
            attempt = bytes.fromhex(request[7:39])
            if any(attempt):
                return ReplayKernelMarker(fd,attempt)
        return None
    except Exception:
        if not announced:
            try:
                output.write('MARKER:UNAVAILABLE\n')
                output.flush()
                supervisor_control(control,remaining())
                return None
            except Exception:
                return None
        return None
    finally:
        if fd is not None:os.close(fd)
        if descriptor_channel is not None:
            try:descriptor_channel.shutdown(socket.SHUT_RDWR)
            except OSError:pass
    return None


def supervisor_control(stream, timeout):
    """Consume only a marker decision, leaving later STOP/CLEANUP untouched."""
    import io
    import select
    import time
    if isinstance(stream,io.StringIO):
        position=stream.tell();line=stream.readline(_CONTROL_LIMIT)
        if line.startswith(('DISABLE','ENABLE:')):return line
        stream.seek(position);return ''
    fd=stream.fileno()
    deadline=time.monotonic()+timeout
    frame=bytearray()
    while len(frame)<_CONTROL_LIMIT:
        remaining=deadline-time.monotonic()
        if remaining <= 0 or not select.select([fd],[],[],remaining)[0]:raise TimeoutError('snapshot marker decision timed out')
        byte=os.read(fd,1)
        if not byte:raise EOFError('snapshot marker decision ended early')
        frame.extend(byte)
        if byte == b'\n':
            try:return frame.decode('ascii')
            except UnicodeDecodeError:raise ValueError('snapshot marker decision is not ASCII')
    raise ValueError('snapshot marker decision exceeds its bound')


def controller_handshake(frame, fd, control, *, attempt=None, observer_ready=False):
    """Send a decision after caller verifies peer, inode, and observer readiness.

    A ready observer provides only unqualified live-attach evidence. The
    caller owns authentication, deadline, and retention of the observer.
    """
    info = os.fstat(fd)
    match = re.fullmatch(rb'MARKER:([0-9]{1,20}):([0-9]{1,20}):([0-9]{1,10})\n', frame)
    status = ('claimed-inode-matches' if match is not None and int(match.group(1)) == info.st_dev
              and int(match.group(2)) == info.st_ino and int(match.group(3)) > 1
              else 'identity-unavailable')
    enabled = (status == 'claimed-inode-matches' and observer_ready is True
               and type(attempt) is bytes and len(attempt) == 16 and any(attempt))
    control.write(b'ENABLE:' + attempt.hex().encode('ascii') + b'\n' if enabled else b'DISABLE\n')
    control.flush()
    return {'status':status,'kernel_observer':'attached-unqualified' if enabled else 'unavailable',
            'causal_attribution':False}


def read_control_frame(stream, deadline):
    """Read one bounded line without buffering beyond its terminating newline."""
    import selectors
    import time
    value = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while len(value) < _CONTROL_LIMIT:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise TimeoutError('snapshot marker handshake timed out')
            byte = os.read(stream.fileno(),1)
            if not byte:
                raise EOFError('snapshot marker handshake ended before readiness')
            value.extend(byte)
            if byte == b'\n':
                return bytes(value)
    raise ValueError('snapshot marker handshake exceeds its bound')


def open_library(fd):
    """Retain a regular marker inode and load its symbol from that descriptor."""
    owned = os.dup(fd)
    try:
        info = os.fstat(owned)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= _MAX_LIBRARY_BYTES:
            raise ValueError('replay kernel marker must be a bounded regular file')
        library = ctypes.CDLL('/proc/self/fd/'+str(owned))
        marker = library.asb_replay_apply_marker
        marker.argtypes = (ctypes.c_uint64,)*5
        marker.restype = None
        return owned, library, marker
    except BaseException:
        os.close(owned)
        raise


class ReplayKernelMarker:
    def __init__(self, fd, attempt):
        if (type(fd) is not int or fd < 3 or type(attempt) is not bytes
                or len(attempt) != 16 or not any(attempt)):
            raise ValueError('invalid replay kernel marker descriptor or attempt')
        owned, library, marker = open_library(fd)
        self._fd, self._library, self._marker = owned, library, marker
        self._attempt = (int.from_bytes(attempt[:8], 'big'), int.from_bytes(attempt[8:], 'big'))

    def observe(self, phase, alias, sequence, outcome=None):
        if self._fd is None:
            raise ValueError('replay kernel marker is closed')
        match = _ALIAS.fullmatch(alias) if isinstance(alias, str) else None
        if (match is None or type(sequence) is not int or not 1 <= sequence <= _MAX_SAFE_INTEGER
                or phase not in ('begin', 'end')
                or (phase == 'begin' and outcome is not None)
                or (phase == 'end' and outcome not in ('completed', 'failed'))):
            raise ValueError('invalid replay kernel marker event')
        ordinal = int(match.group(2))
        if ordinal > _MAX_SAFE_INTEGER:
            raise ValueError('invalid replay kernel marker ordinal')
        # A failed apply is explicit, never indistinguishable from completion.
        marker_phase = 1 if phase == 'begin' else 2 if outcome == 'completed' else 3
        self._marker(*self._attempt, ordinal, sequence, marker_phase)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
