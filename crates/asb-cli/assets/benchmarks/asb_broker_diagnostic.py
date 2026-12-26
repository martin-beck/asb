"""Bounded host-owned receipt for unauthenticated guest broker observations."""
import json
import os
import re
import socket
import threading
import time
import hashlib

MAX_EXCHANGES = (8192 - 4) // 3
MAX_BYTES = 192 * 1024
MAX_SAFE_INTEGER = 9007199254740991


def _close_relay(relay):
    try:
        relay.close()
    except Exception:
        pass


def validate(data, attempt, agent):
    if len(data) > MAX_BYTES or not data.endswith(b'\n') or data.count(b'\n') != 1:
        return None
    try:
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError('duplicate field')
                value[key] = item
            return value
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if (not isinstance(value, dict) or set(value) != {'schema_version', 'attempt', 'agent', 'exchanges'}
            or type(value['schema_version']) is not int or value['schema_version'] != 1
            or value['attempt'] != attempt or value['agent'] != agent
            or not isinstance(value['exchanges'], list) or len(value['exchanges']) > MAX_EXCHANGES):
        return None
    sequences = set()
    for ordinal, exchange in enumerate(value['exchanges']):
        if (not isinstance(exchange, dict) or set(exchange) != {'ordinal', 'snapshot_sequence'}
                or type(exchange['ordinal']) is not int or exchange['ordinal'] != ordinal
                or type(exchange['snapshot_sequence']) is not int
                or not 2 <= exchange['snapshot_sequence'] <= MAX_SAFE_INTEGER
                or exchange['snapshot_sequence'] in sequences):
            return None
        sequences.add(exchange['snapshot_sequence'])
    return value


class BrokerDiagnostic:
    """One host listener; all guest input is a non-authoritative assertion."""
    def __init__(self, path, attempt, agent):
        if not re.fullmatch(r'asb-[a-f0-9]{32}', attempt or '') or agent not in ('pi', 'opencode'):
            raise ValueError('invalid broker diagnostic scope')
        self.path, self.attempt, self.agent = path, attempt, agent
        self.stop = threading.Event()
        self.shutdown_lock = threading.Lock()
        self.shutdown_started = False
        self.close_lock = threading.Lock()
        self.closed = False
        self.abort_publication = threading.Event()
        self.abort_publication.set()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lock = threading.Lock()
        self.receipt = None
        self.truncated = False
        self.started_event = threading.Event()
        self.observed_event = threading.Event()
        self.status = 'unavailable-no-complete-frame'
        self.thread = threading.Thread(target=self._receive, daemon=True)
        try:
            self.listener.bind(('127.0.0.1', 0))
            self.listener.listen(2)
            self.listener.settimeout(.1)
            self.port = self.listener.getsockname()[1]
            self.thread.start()
        except Exception:
            self.listener.close()
            raise

    def _receive(self):
        invalid = False
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.started_event.set()
            with self.lock:
                if self.stop.is_set():
                    connection.close()
                    return
                duplicate = self.receipt is not None or invalid
                if duplicate:
                    self.status, self.receipt = 'unavailable-duplicate-connection', None
                    self.observed_event.set()
            if duplicate:
                connection.close()
                return
            data = bytearray()
            deadline = time.monotonic() + 2
            with connection:
                try:
                    connection.settimeout(.1)
                except OSError:
                    self.status = 'unavailable-disconnected'
                    self.observed_event.set()
                    return
                while not self.stop.is_set() and time.monotonic() < deadline:
                    try:
                        chunk = connection.recv(min(16384, MAX_BYTES + 1 - len(data)))
                    except socket.timeout:
                        continue
                    except OSError:
                        self.status = 'unavailable-disconnected'
                        invalid = True
                        break
                    if not chunk:
                        candidate = validate(data, self.attempt, self.agent)
                        with self.lock:
                            if self.stop.is_set() or self.truncated:
                                self.status = 'unavailable-incomplete-frame'
                                invalid = True
                            else:
                                self.receipt = candidate
                                self.status = 'unverified-guest-assertion' if candidate is not None else 'unavailable-invalid-frame'
                                self.observed_event.set()
                                invalid = candidate is None
                        break
                    data.extend(chunk)
                    # Parse only after EOF: a complete-looking prefix is not a
                    # complete stream if the sender continues or disconnects.
                    if len(data) > MAX_BYTES:
                        self.status = 'unavailable-overflow'
                        invalid = True
                        break
                else:
                    self.status = 'unavailable-incomplete-frame'
                    invalid = True
                if invalid:
                    self.observed_event.set()
                    return

    def close(self):
        try:
            with self.close_lock:
                if self.closed:
                    return
                self.closed = True
                self._close()
        except Exception:
            # Optional diagnostics never change workload settlement.
            pass

    def close_relay(self, relay):
        try:
            self._close_relay(relay)
        except Exception:
            self.abort_publication.set()
            try:
                threading.Thread(target=lambda: _close_relay(relay), daemon=True).start()
            except Exception:
                pass

    def finish_relay(self, relay, exc_type, _exc, _traceback):
        if exc_type is not None:
            self.cancel()
        self.close_relay(relay)

    def admit(self):
        self.abort_publication.clear()

    def abandon_relay(self, relay):
        self.abort_publication.set()
        try:
            threading.Thread(target=lambda: self.close_relay(relay), daemon=True).start()
        except Exception:
            pass

    def abandon(self):
        self.abort_publication.set()
        try:
            threading.Thread(target=self.close, daemon=True).start()
        except Exception:
            pass

    def cancel(self):
        self.abort_publication.set()
        self.stop.set()
        try:
            self.listener.close()
        except OSError:
            pass

    def _close_relay(self, relay):
        with self.shutdown_lock:
            if self.shutdown_started:
                return
            self.shutdown_started = True
        # Closing the listener first may drop an in-flight frame. Publication
        # remains synchronous so no writer outlives the controller session.
        self.started_event.wait(.2)
        if self.started_event.is_set():
            self.observed_event.wait(.5)
        with self.lock:
            if not self.observed_event.is_set():
                self.truncated = True
        self.stop.wait(.2)
        self.close()
        # Relay teardown can involve an unresponsive Docker daemon; it must
        # not delay or change the benchmark outcome.
        threading.Thread(target=lambda: _close_relay(relay), daemon=True).start()

    def _close(self):
        # Give an already-connected broker a short bounded drain window.
        self.started_event.wait(.2)
        deadline = time.monotonic() + .5
        if self.started_event.is_set():
            self.observed_event.wait(max(0, deadline - time.monotonic()))
        with self.lock:
            self.stop.set()
        self.listener.close()
        self.thread.join(timeout=3)
        if self.thread.is_alive():
            return
        if self.status == 'unavailable-no-complete-frame' and self.started_event.is_set():
            self.status = 'unavailable-incomplete-frame'
        value = {'schema_version': 1, 'attempt': self.attempt, 'agent': self.agent,
                 'status': self.status, 'source_identity': 'unverified',
                 'semantic_turn_binding': 'unavailable', 'causal_attribution': False}
        if self.receipt is not None:
            value['exchanges'] = self.receipt['exchanges']
        if self.abort_publication.is_set():
            return
        temporary = self.path.with_name('.' + self.path.name + '.' + hashlib.sha256(os.urandom(32)).hexdigest())
        fd = None
        identity = None
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            state = os.fstat(fd)
            identity = (state.st_dev, state.st_ino)
            with os.fdopen(fd, 'w') as output:
                fd = None
                json.dump(value, output, separators=(',', ':'))
                output.write('\n')
            with self.lock:
                if not self.abort_publication.is_set():
                    os.link(temporary, self.path, follow_symlinks=False)
        except Exception:
            pass
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if identity is not None:
                try:
                    current = os.stat(temporary, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) == identity:
                        os.unlink(temporary)
                except OSError:
                    pass
