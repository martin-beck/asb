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
import threading
import select

_ALIAS = re.compile(r'(pi|opencode)-(0|[1-9][0-9]{0,15})')
_MAX_SAFE_INTEGER = 9007199254740991
_MAX_LIBRARY_BYTES = 1024 * 1024
_CONTROL_LIMIT = 256
_RECEIPT_LIMIT = 8192


def optional_receipt_pair():
    """Independent framed stream; caller retains ownership of both ends."""
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    left.setblocking(False)
    right.setblocking(False)
    return left, right


def send_receipt_descriptor(channel, descriptor, deadline):
    import array
    _wait_channel(channel, deadline, write=True)
    sent=channel.sendmsg([b'R'], [(socket.SOL_SOCKET,socket.SCM_RIGHTS,
                                 array.array('i',[descriptor.fileno()]))],
                         socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    if sent != 1:raise OSError('receipt descriptor send incomplete')


def receive_receipt_descriptor(channel, deadline):
    import array
    descriptors=array.array('i');received=[]
    try:
        _wait_channel(channel, deadline)
        frame,ancillary,flags,_=channel.recvmsg(1,socket.CMSG_SPACE(descriptors.itemsize*8),
                                                 socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT)
        valid=True
        for level,kind,data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                if len(data)%descriptors.itemsize:valid=False
                descriptors.frombytes(data[:len(data)-len(data)%descriptors.itemsize])
                received.extend(descriptors.tolist());descriptors=array.array('i')
            else:valid=False
        if not valid or frame != b'R' or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC) or len(received) != 1:
            raise ValueError('invalid receipt descriptor frame')
        descriptor=received.pop()
        try:candidate=socket.socket(fileno=descriptor)
        except BaseException:
            os.close(descriptor);raise
        try:
            if candidate.family != socket.AF_UNIX or candidate.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE) != socket.SOCK_STREAM:
                raise ValueError('receipt descriptor is not a Unix stream socket')
            candidate.setblocking(False)
            return candidate
        except BaseException:
            candidate.close();raise
    finally:
        for descriptor in received:os.close(descriptor)


class ApplyReceiptSender:
    """Best-effort frames. No frame or terminal proves completeness."""
    def __init__(self, channel, limit=_RECEIPT_LIMIT):
        if type(limit) is not int or not 0 <= limit <= _RECEIPT_LIMIT:raise ValueError('invalid receipt limit')
        self.channel=channel;self.limit=limit;self.sequence=0;self.dropped=0;self.closed=False

    def observe(self, phase, alias, sequence, outcome=None):
        if self.closed:return
        match=_ALIAS.fullmatch(alias) if isinstance(alias,str) else None
        ordinal=int(match.group(2)) if match else None
        if ordinal is not None and ordinal > _MAX_SAFE_INTEGER:ordinal=None
        if (phase not in ('begin','end') or type(sequence) is not int or not 1 <= sequence <= _MAX_SAFE_INTEGER
                or (phase == 'begin' and outcome is not None)
                or (phase == 'end' and outcome not in ('completed','failed'))):
            raise ValueError('invalid apply receipt event')
        self.sequence+=1
        if self.sequence > self.limit:self.dropped+=1;return
        frame=f'E {self.sequence} {phase} {sequence} {ordinal if ordinal is not None else "-"} {outcome or "-"}\n'.encode('ascii')
        try:
            if self.channel.send(frame,socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(frame):
                self.dropped+=1;self.abort()
        except OSError:self.dropped+=1;self.abort()

    def finish(self):
        if self.closed:return
        self.closed=True
        frame=f'END {self.sequence} {self.dropped}\n'.encode('ascii')
        try:self.channel.send(frame,socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except OSError:pass
        self.channel.close()

    def abort(self):
        if not self.closed:
            self.closed=True
            self.channel.close()


class _ApplyReceiptParser:
    def __init__(self, limit):
        if type(limit) is not int or not 0 <= limit <= _RECEIPT_LIMIT:raise ValueError('invalid receipt limit')
        self.limit=limit;self.events=[];self.active={};self.seen=set()
        self.invalid=False;self.terminal=None;self.previous=0;self.eof=False;self.packets=0

    def packet(self, frame, flags):
        if not frame:self.eof=True;return
        self.packets+=1
        if self.packets > self.limit+1 or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or self.terminal is not None:
            self.invalid=True;return
        match=re.fullmatch(rb'E ([1-9][0-9]{0,15}) (begin|end) ([1-9][0-9]{0,15}) (-|0|[1-9][0-9]{0,15}) (-|completed|failed)\n',frame)
        if match:
            index=int(match.group(1));phase=match.group(2).decode('ascii');sequence=int(match.group(3))
            ordinal=None if match.group(4)==b'-' else int(match.group(4));outcome=None if match.group(5)==b'-' else match.group(5).decode('ascii')
            if (index != self.previous+1 or index > self.limit or sequence > _MAX_SAFE_INTEGER
                    or ordinal is not None and ordinal > _MAX_SAFE_INTEGER
                    or phase == 'begin' and (outcome is not None or sequence in self.seen)
                    or phase == 'end' and (outcome is None or sequence not in self.active or self.active[sequence] != ordinal)):
                self.invalid=True;return
            self.previous=index
            if phase == 'begin':self.seen.add(sequence);self.active[sequence]=ordinal
            else:del self.active[sequence]
            self.events.append({'phase':phase,'snapshot_sequence':sequence,'ordinal_candidate':ordinal,'outcome':outcome})
            return
        end=re.fullmatch(rb'END (0|[1-9][0-9]{0,15}) (0|[1-9][0-9]{0,15})\n',frame)
        if end:self.terminal=(int(end.group(1)),int(end.group(2)))
        else:self.invalid=True

    def feed(self, buffer, data):
        buffer.extend(data)
        while b'\n' in buffer and not self.invalid:
            end=buffer.index(b'\n')+1
            if end > 256:self.invalid=True;buffer.clear();return
            self.packet(bytes(buffer[:end]),0);del buffer[:end]
        if len(buffer) > 256:self.invalid=True
        if self.invalid:buffer.clear()

    def result(self):
        complete=not self.invalid and self.eof and self.terminal == (self.previous,0) and not self.active
        return {'schema_version':1,'status':'observed-unverified' if complete else 'unavailable',
            'origin':'unverified','completeness':'unverified','causal_attribution':False,
            'events':self.events if complete else [],'received':len(self.events),
            'terminal_received':self.terminal is not None,'eof':self.eof,
            'dropped':self.terminal[1] if self.terminal is not None else None,
            'invalid':self.invalid,'unmatched_begins':len(self.active)}


def receive_apply_receipt(channel, *, limit=_RECEIPT_LIMIT):
    """Read available frames without waiting; absent end, loss or errors are unavailable."""
    parser=_ApplyReceiptParser(limit);buffer=bytearray()
    while not parser.eof and not parser.invalid:
        try:frame=channel.recv(4096,socket.MSG_DONTWAIT)
        except BlockingIOError:break
        except OSError:parser.invalid=True;break
        if not frame:
            if buffer:parser.invalid=True
            parser.packet(frame,0)
        else:parser.feed(buffer,frame)
    return parser.result()


class ApplyReceiptCollector:
    """Drain independently of replay; bounded memory and nonblocking shutdown."""
    def __init__(self, channel, limit=_RECEIPT_LIMIT):
        self.channel=channel;self.parser=_ApplyReceiptParser(limit);self.stop=threading.Event()
        self.done=threading.Event()
        self.thread=threading.Thread(target=self._run,name='asb-apply-receipt',daemon=True)
        self.thread.start()

    def _run(self):
        terminal_deadline=None;buffer=bytearray()
        try:
            while not self.stop.is_set() and not self.parser.invalid and not self.parser.eof:
                if terminal_deadline is not None:
                    import time
                    if time.monotonic() >= terminal_deadline:self.parser.invalid=True;break
                ready,_,_=select.select([self.channel],[],[],.05)
                if not ready:continue
                try:frame=self.channel.recv(4096,socket.MSG_DONTWAIT)
                except BlockingIOError:continue
                if self.stop.is_set():break
                if not frame:
                    if buffer:self.parser.invalid=True
                    self.parser.packet(frame,0)
                else:self.parser.feed(buffer,frame)
                if self.parser.terminal is not None and not self.parser.invalid:
                    # The sender has finished producing packets; bound the EOF
                    # wait even if a duplicate writer descriptor is held open.
                    import time
                    terminal_deadline=time.monotonic()+.25
        except Exception:self.parser.invalid=True
        finally:
            if self.stop.is_set():self.parser.invalid=True
            try:self.channel.close()
            except OSError:pass
            self.done.set()

    def cancel(self):
        if self.thread.is_alive():
            self.stop.set()
            try:self.channel.shutdown(socket.SHUT_RDWR)
            except OSError:pass

    def finish(self, timeout=1):
        # Settlement has a finite diagnostic-only grace period for queued data.
        self.thread.join(timeout)
        self.cancel()
        self.thread.join(.1)
        if self.thread.is_alive():
            return {'schema_version':1,'status':'unavailable','origin':'unverified',
                    'completeness':'unverified','causal_attribution':False,'events':[],
                    'received':0,'terminal_received':False,'eof':False,'dropped':None,
                    'invalid':True,'unmatched_begins':0}
        return self.parser.result()


def _seal_constants():
    # Linux UAPI values are stable even when Python was built without the
    # corresponding fcntl constants; unsupported kernels still reject them.
    import fcntl
    return (getattr(fcntl,'F_ADD_SEALS',1033),getattr(fcntl,'F_GET_SEALS',1034),
            getattr(fcntl,'F_SEAL_WRITE',8) | getattr(fcntl,'F_SEAL_GROW',4)
            | getattr(fcntl,'F_SEAL_SHRINK',2) | getattr(fcntl,'F_SEAL_SEAL',1))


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
    raw = socket.socket(fileno=os.dup(channel.fileno()))
    try:
        sent = raw.sendmsg([b'M'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                    array.array('i', [fd]))], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    finally:raw.close()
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
        add_seals,get_seals,seals = _seal_constants()
        fcntl.fcntl(fd, add_seals, seals)
        if fcntl.fcntl(fd, get_seals) & seals != seals:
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
        raw = socket.socket(fileno=os.dup(channel.fileno()))
        try:
            frame, ancillary, flags, _ = raw.recvmsg(1, socket.CMSG_SPACE(descriptors.itemsize * 8),
                                                       socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT)
        finally:raw.close()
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
        _,get_seals,seals = _seal_constants()
        if (not stat.S_ISREG(actual.st_mode) or not 1 <= actual.st_size <= _MAX_LIBRARY_BYTES
                or fcntl.fcntl(received[0], get_seals) & seals != seals):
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


def _send_frame(channel, frame, deadline):
    raw = socket.socket(fileno=os.dup(channel.fileno()))
    try:
        view = memoryview(frame)
        while view:
            _wait_channel(raw, deadline, write=True)
            try:count = raw.send(view, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
            except BlockingIOError:continue
            if count <= 0:
                raise EOFError('snapshot marker channel closed while sending')
            view = view[count:]
    finally:raw.close()


def supervisor_handshake(channel, deadline, receipt_sink=None):
    """Pause before handler creation; only ENABLE installs the marker.

    Device/inode values are candidates until the controller independently
    checks the held inode and pins the host supervisor task. A disabled or
    failed observer must not affect snapshot replay.
    """
    fd = None
    try:
        fd = receive_marker_descriptor(channel, deadline)
        info = os.fstat(fd)
        send_marker_descriptor(channel, fd, deadline)
        _send_frame(channel, f'MARKER:{info.st_dev}:{info.st_ino}:{os.getpid()}\n'.encode('ascii'), deadline)
        request = read_control_frame(channel, deadline).decode('ascii')
        if re.fullmatch(r'RECEIPT:[0-9a-f]{32}\n', request):
            attempt=bytes.fromhex(request[8:40])
            marker=ReplayKernelMarker(fd,attempt) if any(attempt) else None
            receipt=None
            try:
                try:receipt=receive_receipt_descriptor(channel,deadline)
                except Exception:
                    try:_send_frame(channel,b'RECEIPT-NO\n',deadline)
                    except Exception:pass
                    return marker
                accepted=False
                if marker is not None and receipt_sink is not None:
                    try:receipt_sink.append(ApplyReceiptSender(receipt));receipt=None;accepted=True
                    except Exception:pass
                try:_send_frame(channel,b'RECEIPT-OK\n' if accepted else b'RECEIPT-NO\n',deadline)
                except Exception:pass
                return marker
            finally:
                if receipt is not None:receipt.close()
        if request == 'DISABLE\n':return None
        if re.fullmatch(r'ENABLE:[0-9a-f]{32}\n', request):
            attempt = bytes.fromhex(request[7:39])
            if any(attempt):
                return ReplayKernelMarker(fd,attempt)
        return None
    except Exception:
        return None
    finally:
        if fd is not None:os.close(fd)
        try:channel.shutdown(socket.SHUT_RDWR)
        except OSError:pass
    return None


def controller_handshake(frame, fd, channel, deadline, *, attempt=None, observer_ready=False, receipt_descriptor=None):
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
    try:
        if enabled and receipt_descriptor is not None:
            _send_frame(channel,b'RECEIPT:'+attempt.hex().encode('ascii')+b'\n',deadline)
            try:
                send_receipt_descriptor(channel,receipt_descriptor,deadline)
                marker_acknowledged=read_control_frame(channel,deadline) in (b'RECEIPT-OK\n',b'RECEIPT-NO\n')
            except Exception:marker_acknowledged=False
        else:
            _send_frame(channel, b'ENABLE:' + attempt.hex().encode('ascii') + b'\n' if enabled else b'DISABLE\n', deadline)
    except Exception:
        try:channel.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        raise
    if enabled and receipt_descriptor is not None and not marker_acknowledged:enabled=False
    return {'status':status,'kernel_observer':'attached-unqualified' if enabled else 'unavailable',
            'causal_attribution':False}


def read_control_frame(channel, deadline):
    """Read one bounded line without buffering beyond its terminating newline."""
    raw = socket.socket(fileno=os.dup(channel.fileno()))
    try:
        value = bytearray()
        while len(value) < _CONTROL_LIMIT:
            _wait_channel(raw, deadline)
            try:byte = raw.recv(1, socket.MSG_DONTWAIT)
            except BlockingIOError:continue
            if not byte:
                raise EOFError('snapshot marker handshake ended before readiness')
            value.extend(byte)
            if byte == b'\n':
                return bytes(value)
        raise ValueError('snapshot marker handshake exceeds its bound')
    finally:raw.close()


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
        try:
            launch_marker = library.asb_replay_launch_marker
            launch_marker.argtypes = (ctypes.c_uint64,)*6
            parent_nonce = library.asb_replay_parent_nonce
            parent_nonce.argtypes = (ctypes.c_uint64,)*5
            parent_nonce.restype = None
            launch_marker.restype = None
        except BaseException:
            os.close(owned)
            raise
        self._fd, self._library, self._marker = owned, library, marker
        self._launch_marker = launch_marker
        self._parent_nonce = parent_nonce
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

    def observe_launch(self, alias, sequence, pid, ticks, nonce):
        match = _ALIAS.fullmatch(alias) if isinstance(alias,str) else None
        if (self._fd is None or match is None or int(match.group(2)) > _MAX_SAFE_INTEGER
                or type(sequence) is not int or not 1 <= sequence <= _MAX_SAFE_INTEGER
                or type(pid) is not int or not 1 <= pid <= 0xffffffff
                or type(ticks) is not int or not 1 <= ticks <= 0xffffffffffffffff
                or type(nonce) is not int or not 1 <= nonce <= 0xffffffffffffffff):
            raise ValueError('invalid replay launch marker')
        self._launch_marker(*self._attempt, int(match.group(2)), sequence, pid, ticks)
        self._parent_nonce(*self._attempt, int(match.group(2)), sequence, nonce)

    def child_marker_context(self, alias, sequence):
        match = _ALIAS.fullmatch(alias) if isinstance(alias,str) else None
        if (self._fd is None or match is None or int(match.group(2)) > _MAX_SAFE_INTEGER
                or type(sequence) is not int or not 1 <= sequence <= _MAX_SAFE_INTEGER):
            raise ValueError('invalid replay child marker context')
        return self._fd, (*self._attempt, int(match.group(2)), sequence)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
