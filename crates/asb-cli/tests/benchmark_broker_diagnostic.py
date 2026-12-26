import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'assets' / 'benchmarks'))
from asb_broker_diagnostic import BrokerDiagnostic, MAX_BYTES, MAX_EXCHANGES, validate

ATTEMPT = 'asb-' + 'a' * 32


def frame(agent='pi', exchanges=None):
    return (json.dumps({'schema_version': 1, 'attempt': ATTEMPT, 'agent': agent,
                        'exchanges': exchanges if exchanges is not None else [
                            {'ordinal': 0, 'snapshot_sequence': 2}]}) + '\n').encode()


class BrokerDiagnosticTests(unittest.TestCase):
    def test_validate_rejects_bad_identity_duplicates_overflow_and_private_data(self):
        for agent in ('pi', 'opencode'):
            self.assertIsNotNone(validate(frame(agent), ATTEMPT, agent))
            self.assertIsNone(validate(frame(agent), 'asb-' + 'b' * 32, agent))
            self.assertIsNone(validate(frame(agent), ATTEMPT, 'opencode' if agent == 'pi' else 'pi'))
        invalid = [
            frame(exchanges=[{'ordinal': 0, 'snapshot_sequence': 2}, {'ordinal': 0, 'snapshot_sequence': 3}]),
            frame(exchanges=[{'ordinal': 0, 'snapshot_sequence': 2}, {'ordinal': 1, 'snapshot_sequence': 2}]),
            frame(exchanges=[{'ordinal': 0, 'snapshot_sequence': True}]),
            frame(exchanges=[{'ordinal': i, 'snapshot_sequence': i + 2} for i in range(MAX_EXCHANGES + 1)]),
            frame(exchanges=[{'ordinal': 0, 'snapshot_sequence': 2, 'path': '/secret'}]),
            frame()[:-1],
            frame() + frame(),
            b'{"schema_version":1,"schema_version":1}\n',
            b'[' * 5000 + b']' * 5000 + b'\n',
            b'x' * (MAX_BYTES + 1),
        ]
        for data in invalid:
            self.assertIsNone(validate(data, ATTEMPT, 'pi'))

    def test_host_owned_receipt_and_disconnect(self):
        for agent in ('pi', 'opencode'):
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / 'receipt.json'
                receiver = BrokerDiagnostic(path, ATTEMPT, agent)
                receiver.admit()
                with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                    client.sendall(frame(agent))
                deadline = time.monotonic() + 2
                while receiver.receipt is None and time.monotonic() < deadline:
                    time.sleep(.01)
                receiver.close()
                receipt = json.loads(path.read_text())
                self.assertEqual(receipt['status'], 'unverified-guest-assertion')
                self.assertEqual(receipt['source_identity'], 'unverified')
                self.assertEqual(receipt['semantic_turn_binding'], 'unavailable')
                self.assertFalse(receipt['causal_attribution'])
                self.assertEqual(receipt['exchanges'], [{'ordinal': 0, 'snapshot_sequence': 2}])
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                client.sendall(frame()[:-1])
            receiver.close()
            self.assertNotIn('exchanges', json.loads(path.read_text()))

    def test_duplicate_connections_revoke_receipt_and_existing_file_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            for _ in range(2):
                with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                    client.sendall(frame())
                time.sleep(.05)
            receiver.close()
            receipt = json.loads(path.read_text())
            self.assertEqual(receipt['status'], 'unavailable-duplicate-connection')
            self.assertNotIn('exchanges', receipt)
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            receiver.close()
            self.assertEqual(json.loads(path.read_text()), receipt)

    def test_partial_publication_is_removed_and_slow_writer_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            with patch('asb_broker_diagnostic.json.dump', side_effect=OSError('write failed')):
                receiver.close()
            self.assertFalse(path.exists())
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            client = socket.create_connection(('127.0.0.1', receiver.port))
            client.sendall(frame()[:-1])
            self.assertTrue(receiver.started_event.wait(1))
            receiver.close()
            client.close()
            receipt = json.loads(path.read_text())
            self.assertNotIn('exchanges', receipt)
            self.assertNotEqual(receipt['status'], 'unverified-guest-assertion')

    def test_completion_after_shutdown_is_not_accepted(self):
        import threading
        import asb_broker_diagnostic
        original = asb_broker_diagnostic.validate
        entered, release = threading.Event(), threading.Event()
        def delayed(*args):
            entered.set()
            release.wait(2)
            return original(*args)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            with patch('asb_broker_diagnostic.validate', side_effect=delayed):
                with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                    client.sendall(frame())
                self.assertTrue(entered.wait(1))
                closer = threading.Thread(target=receiver.close)
                closer.start()
                self.assertTrue(receiver.stop.wait(2))
                release.set()
                closer.join(2)
                self.assertFalse(closer.is_alive())
            self.assertNotIn('exchanges', json.loads(path.read_text()))

    def test_relay_close_cannot_turn_partial_frame_into_complete_evidence(self):
        class Relay:
            def __init__(self, client): self.client = client
            def close(self): self.client.close()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            client = socket.create_connection(('127.0.0.1', receiver.port))
            client.sendall(frame())
            self.assertTrue(receiver.started_event.wait(1))
            receiver.close_relay(Relay(client))
            self.assertNotIn('exchanges', json.loads(path.read_text()))

    def test_partial_first_sender_followed_by_second_is_not_published(self):
        class Relay:
            def __init__(self, client): self.client = client
            def close(self): self.client.close()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            first = socket.create_connection(('127.0.0.1', receiver.port))
            first.sendall(frame()[:-1])
            self.assertTrue(receiver.started_event.wait(1))
            second = socket.create_connection(('127.0.0.1', receiver.port))
            second.sendall(frame())
            second.close()
            receiver.close_relay(Relay(first))
            self.assertNotIn('exchanges', json.loads(path.read_text()))

    def test_unadmitted_receiver_never_publishes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                client.sendall(frame())
            self.assertTrue(receiver.observed_event.wait(1))
            receiver.close()
            self.assertFalse(path.exists())

    def test_cancelled_startup_never_publishes_late_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.cancel()
            receiver.close()
            self.assertFalse(path.exists())

    def test_failed_execution_discards_complete_observation(self):
        class Relay:
            @staticmethod
            def close(): pass
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            with socket.create_connection(('127.0.0.1', receiver.port)) as client:
                client.sendall(frame())
            self.assertTrue(receiver.observed_event.wait(1))
            receiver.finish_relay(Relay(), RuntimeError, RuntimeError(), None)
            self.assertFalse(path.exists())

    def test_receipt_crosses_the_existing_docker_exec_relay_protocol(self):
        from asb_relay import HostRelay
        binary = os.environ.get('ASB_TEST_HOST_ASB')
        if not binary or not pathlib.Path(binary).is_file():
            self.skipTest('requires a built ASB relay binary')
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'receipt.json'
            receiver = BrokerDiagnostic(path, ATTEMPT, 'pi')
            receiver.admit()
            relay = HostRelay([('127.0.0.1', receiver.port)], [binary, '__asb-relay'])
            try:
                with socket.create_connection(('127.0.0.1', relay.ports[0])) as client:
                    client.sendall(frame())
                self.assertTrue(receiver.observed_event.wait(3))
            finally:
                receiver.close_relay(relay)
            self.assertEqual(json.loads(path.read_text())['status'], 'unverified-guest-assertion')

    def test_javascript_broker_frame_reaches_host_receiver(self):
        import shutil
        import subprocess
        node = shutil.which('node')
        if not node:
            self.skipTest('requires Node.js')
        script = pathlib.Path(__file__).resolve().parents[1] / 'assets/scripts/native-replay-observation.mjs'
        source = """
import {connect} from 'node:net';
const {createReplayObserver, brokerDiagnosticFrame} = await import(process.argv[1]);
const agent=process.argv[2], port=Number(process.argv[3]), attempt=process.argv[4];
const observer=createReplayObserver(agent, '2a'.repeat(32), 'exact');
const message=agent==='pi'?{request:{call_id:'private'}}:{observation:{call_id:'private'}};
const assignment=observer.capture(message); assignment(0); assignment.applied(0,2);
const socket=connect({host:'127.0.0.1',port});
socket.once('connect',()=>socket.end(brokerDiagnosticFrame(observer.finish(1),attempt)));
"""
        for agent in ('pi', 'opencode'):
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / 'receipt.json'
                receiver = BrokerDiagnostic(path, ATTEMPT, agent)
                receiver.admit()
                subprocess.run([node, '--input-type=module', '-e', source, script.as_uri(), agent,
                                str(receiver.port), ATTEMPT], check=True, timeout=5)
                self.assertTrue(receiver.observed_event.wait(2))
                receiver.close()
                text = path.read_text()
                self.assertNotIn('private', text)
                self.assertEqual(json.loads(text)['exchanges'], [{'ordinal':0, 'snapshot_sequence':2}])

    def test_native_service_frame_crosses_real_relay_for_both_agents(self):
        import shutil
        import subprocess
        from asb_relay import HostRelay
        binary = os.environ.get('ASB_TEST_HOST_ASB')
        node = shutil.which('node')
        if not node or not binary or not pathlib.Path(binary).is_file():
            self.skipTest('requires Node.js and a built ASB relay binary')
        script = pathlib.Path(__file__).with_name('native_replay_receipt_service.mjs')
        for agent in ('pi', 'opencode'):
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / 'receipt.json'
                receiver = BrokerDiagnostic(path, ATTEMPT, agent)
                receiver.admit()
                relay = HostRelay([('127.0.0.1', receiver.port)], [binary, '__asb-relay'])
                reader, writer = socket.socketpair()
                identity = os.fstat(writer.fileno())
                # Exercise socket paths longer than Linux's sockaddr_un limit.
                long_tmp = pathlib.Path(directory) / ('ci-fixture-path-' * 8)
                long_tmp.mkdir()
                env = dict(os.environ, ASB_NATIVE_TOOL_AGENT=agent,
                           TMPDIR=str(long_tmp),
                           ASB_NATIVE_REPLAY_OBSERVATION_FD=str(writer.fileno()),
                           ASB_NATIVE_REPLAY_OBSERVATION_DEV=str(identity.st_dev),
                           ASB_NATIVE_REPLAY_OBSERVATION_INO=str(identity.st_ino),
                           ASB_NATIVE_REPLAY_OBSERVATION_KEY='2a' * 32,
                           ASB_NATIVE_REPLAY_OBSERVATION_FORMAT='exact',
                           ASB_BROKER_DIAGNOSTIC_PORT=str(relay.ports[0]),
                           ASB_BROKER_DIAGNOSTIC_ATTEMPT=ATTEMPT)
                try:
                    subprocess.run([node, str(script)], input=b'\n', env=env,
                                   pass_fds=(writer.fileno(),), check=True, timeout=10,
                                   stdout=subprocess.DEVNULL)
                    self.assertTrue(receiver.observed_event.wait(3))
                finally:
                    reader.close()
                    writer.close()
                    receiver.close_relay(relay)
                receipt = json.loads(path.read_text())
                self.assertEqual(receipt['status'], 'unverified-guest-assertion')
                self.assertEqual(receipt['exchanges'], [{'ordinal': 0, 'snapshot_sequence': 2}])

    def test_optional_startup_failure_and_late_relay_do_not_block_or_publish(self):
        import asb_guest
        done = threading.Event()
        class Relay:
            ports = [12345]
            def close(self): done.set()
        def delayed(*_args, **_kwargs):
            time.sleep(1)
            return Relay()
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(artifacts=pathlib.Path(directory), attempt=ATTEMPT,
                snapshot=True, tool_mode='replay',
                workspace=SimpleNamespace(container=SimpleNamespace(id='test')))
            guest = {'config': {'agent': 'pi'}}
            with patch.dict(os.environ, {'ASB_EXPERIMENTAL_BROKER_DIAGNOSTIC': '1'}), \
                 patch('asb_guest.HostRelay', side_effect=delayed), \
                 patch('asb_docker.docker_command', return_value=['docker']):
                with ExitStack() as stack:
                    started = time.monotonic()
                    result = asb_guest._prepare_broker_diagnostic(task, guest, lambda: False, stack, None)
                    self.assertLess(time.monotonic() - started, .95)
                    self.assertEqual(result, guest)
                self.assertTrue(done.wait(4))
                self.assertFalse((pathlib.Path(directory) / 'broker-observation.json').exists())


if __name__ == '__main__':
    unittest.main()
