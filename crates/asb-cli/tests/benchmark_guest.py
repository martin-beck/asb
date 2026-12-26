"""Offline bootstrap contracts; no Docker daemon, installed client or provider."""
import io
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
from contextlib import contextmanager, ExitStack
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parents[1] / "assets/benchmarks"))
from asb_execution import ExecutionError
from asb_guest import (execute_agent, export_agent_artifacts, preparation_failure_code, preparation_failure_origin, preparation_failure_phase, stage_npm_package_tree, stage_python_package_tree, stage_private_inputs, stage_auxiliary_tools, prepare_agent, propagate_guest_timeout, run_guest_install,
                       stage_public_cache, stage_bootstrap, stage_snapshot_python, PreparationBudget)
from asb_runtime import elf as inspect_elf
from asb_guest import experimental_snapshot_roots, isolate_snapshot_replay_network, snapshot_capture_roots


def copy_stdlib_fixture(source, destination, *, max_bytes=128*1024**2, max_members=20000):
    """Copy a bounded selection without following links or opening special files."""
    source=Path(os.path.abspath(source))
    members=[];total=0;visited=0
    skipped={'site-packages','dist-packages','__pycache__','test','tests'}
    dir_flags=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags=os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if max_bytes<0 or max_members<0:
        raise ValueError('stdlib fixture exceeds its bounds')

    def identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    # Open every source path component separately so no ancestor can be a symlink.
    with ExitStack() as stack:
        root_fd=os.open(source.anchor,dir_flags)
        stack.callback(os.close,root_fd)
        for component in source.parts[1:]:
            root_fd=os.open(component,dir_flags,dir_fd=root_fd)
            stack.callback(os.close,root_fd)

        def open_directory(parts, expected):
            fd=os.dup(root_fd)
            try:
                for name,info in zip(parts,expected):
                    child=os.open(name,dir_flags,dir_fd=fd)
                    os.close(fd);fd=child
                    if identity(os.fstat(fd)) != identity(info):
                        raise ValueError('stdlib fixture changed during copying')
                return fd
            except BaseException:
                os.close(fd)
                raise

        def link_points_to_directory(fd, name, parent_parts):
            target=os.readlink(name,dir_fd=fd)
            path=os.path.abspath(os.path.join(source,*parent_parts,target))
            for _ in range(40):
                parts=Path(path).parts
                current=os.open(parts[0],dir_flags)
                try:
                    for component in parts[1:-1]:
                        child=os.open(component,dir_flags,dir_fd=current)
                        os.close(current);current=child
                    info=os.fstat(current) if len(parts)==1 else os.stat(parts[-1],dir_fd=current,follow_symlinks=False)
                    if not stat.S_ISLNK(info.st_mode):
                        return stat.S_ISDIR(info.st_mode)
                    target=os.readlink(parts[-1],dir_fd=current)
                    path=os.path.abspath(os.path.join(os.path.dirname(path),target))
                except (FileNotFoundError,NotADirectoryError):
                    return False
                finally:
                    os.close(current)
            raise ValueError('stdlib fixture contains an unsafe symlink')

        pending=[((),())]
        while pending:
            parts,parents=pending.pop()
            fd=open_directory(parts,parents)
            try:
                before=os.fstat(fd)
                entries=[]
                with os.scandir(fd) as scan:
                    for entry in scan:
                        visited+=1
                        if visited>max_members:
                            raise ValueError('stdlib fixture exceeds its bounds')
                        entries.append(entry.name)
                for name in sorted(entries):
                    info=os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        if link_points_to_directory(fd,name,parts):
                            raise ValueError('stdlib fixture contains a directory symlink')
                        continue
                    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                        raise ValueError('stdlib fixture contains a special file')
                    if name in skipped or name.endswith(('.pyc','.pyo')):
                        continue
                    relative=parts+(name,)
                    total+=info.st_size if stat.S_ISREG(info.st_mode) else 0
                    if total>max_bytes:
                        raise ValueError('stdlib fixture exceeds its bounds')
                    members.append((relative,parents,info))
                    if stat.S_ISDIR(info.st_mode):
                        pending.append((relative,parents+(info,)))
                if identity(os.fstat(fd)) != identity(before):
                    raise ValueError('stdlib fixture changed during copying')
            finally:
                os.close(fd)

        destination.mkdir()
        for relative,parents,expected in members:
            fd=open_directory(relative[:-1],parents)
            try:
                if stat.S_ISDIR(expected.st_mode):
                    child=os.open(relative[-1],dir_flags,dir_fd=fd)
                    try:
                        if identity(os.fstat(child)) != identity(expected):
                            raise ValueError('stdlib fixture changed during copying')
                    finally:
                        os.close(child)
                    (destination.joinpath(*relative)).mkdir()
                else:
                    with os.fdopen(os.open(relative[-1],file_flags,dir_fd=fd),'rb') as input:
                        if identity(os.fstat(input.fileno())) != identity(expected):
                            raise ValueError('stdlib fixture changed during copying')
                        with destination.joinpath(*relative).open('xb') as output:
                            remaining=expected.st_size
                            while remaining:
                                chunk=input.read(min(remaining,1024*1024))
                                if not chunk:
                                    raise ValueError('stdlib fixture changed during copying')
                                output.write(chunk);remaining-=len(chunk)
                            if input.read(1) or identity(os.fstat(input.fileno())) != identity(expected):
                                raise ValueError('stdlib fixture changed during copying')
            finally:
                os.close(fd)


def elf(interpreter=False):
    data = bytearray(120)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H",data,16,2)
    struct.pack_into("<H",data,18,62)
    struct.pack_into("<I",data,20,1)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HHH", data, 52, 64, 56, 1)
    struct.pack_into("<I", data, 64, 3 if interpreter else 1)
    return data


class SnapshotBackendTests(unittest.TestCase):
    def test_backend_passes_guest_transport_and_selects_custody(self):
        from asb_snapshot_backend import BTRFS, DockerSnapshotTransport, SnapshotRequest
        task, transport = object(), ['docker']
        request = SnapshotRequest(task, {'btrfs': 'tool'}, (1, 2), DockerSnapshotTransport(transport), 123,
                                  target='/workspace/task', replay=True, extra_roots=('/tmp',))
        with patch('asb_snapshot_control.GuestSnapshot') as ordinary, \
             patch('asb_snapshot_independent.IndependentSnapshot') as separate:
            self.assertIs(BTRFS.start(request), ordinary.return_value)
            ordinary.assert_called_once_with(task, request.tools, (1, 2), transport, 123,
                                             target='/workspace/task', replay=True, extra_roots=['/tmp'])
            separate.assert_not_called()
            from dataclasses import replace
            self.assertIs(BTRFS.start(replace(request, independent_custody=True)), separate.return_value)
            separate.assert_called_once_with(task, request.tools, (1, 2), transport, 123,
                                             target='/workspace/task', replay=True, extra_roots=['/tmp'])
            with patch('asb_snapshot_control.IsolatedSnapshot') as isolated:
                typed=replace(request,isolated_custody=True,typed_entry=True)
                self.assertIs(BTRFS.start(typed),isolated.return_value)
                isolated.assert_called_once_with(task,request.tools,(1,2),transport,123,
                    target='/workspace/task',replay=True,extra_roots=['/tmp'],typed_entry=True)

    def test_alternate_transport_receives_backend_request_without_docker(self):
        from asb_snapshot_backend import BTRFS, SnapshotRequest
        class OtherTransport:
            def start_btrfs(self, request):
                self.request = request
                return 'other-session'
        transport = OtherTransport()
        request = SnapshotRequest(object(), {}, None, transport, 1, target='/guest/work')
        self.assertEqual(BTRFS.start(request), 'other-session')
        self.assertIs(transport.request, request)

    def test_backend_propagates_startup_failure(self):
        from asb_snapshot_backend import BTRFS, DockerSnapshotTransport, SnapshotRequest
        request = SnapshotRequest(object(), {}, None, DockerSnapshotTransport(['docker']), 0)
        with patch('asb_snapshot_control.GuestSnapshot', side_effect=ExecutionError('failed')):
            with self.assertRaisesRegex(ExecutionError, 'failed'):
                BTRFS.start(request)


class Container:
    def __init__(self):
        self.files = []
        self.id = "guest-bootstrap-fixture"
        self.attrs = {"Config":{"User":""}}

    def put_archive(self, destination, source):
        if isinstance(source, bytes):
            source = io.BytesIO(source)
        with tarfile.open(fileobj=source, mode="r") as archive:
            self.files.extend((destination, item.name, archive.extractfile(item).read() if item.isfile() else None)
                              for item in archive.getmembers())
        return True


class ArchiveContainer:
    def __init__(self, name, payload):
        self.name, self.payload = name, payload

    def get_archive(self, source, chunk_size=65536, encode_stream=False):
        if source.rsplit("/",1)[-1] != self.name:
            raise AssertionError("unexpected guest artifact source")
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive,mode="w") as outgoing:
            member = tarfile.TarInfo(self.name)
            member.size = len(self.payload)
            outgoing.addfile(member,io.BytesIO(self.payload))
        class Chunks:
            def __init__(self, bytes):self.stream=io.BytesIO(bytes)
            def __iter__(self):
                while data := self.stream.read(65536):yield data
            def close(self):self.stream.close()
        return Chunks(archive.getvalue()), {"name":self.name,"linkTarget":""}


class GuestBootstrapTests(unittest.TestCase):
    def test_guest_install_holds_shared_bootstrap_gate_for_nested_cli(self):
        calls, lock_events = [], []

        class Gate:
            def acquire(self, timeout):
                lock_events.append(("acquire", timeout))
                return True

            def release(self):
                lock_events.append(("release",))

        def execute(arguments, **options):
            calls.append((arguments, options))
            return {"stdout": b"", "stderr": b"", "exit_code": 0,
                    "timed_out": False, "cancelled": False}

        task = SimpleNamespace(workspace=SimpleNamespace(execute=execute))
        with patch("asb_guest._GUEST_INSTALL_LOCK", Gate()):
            result = run_guest_install(task, "node", {"ASB_TEST": "1"}, None, None, [])

        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(lock_events, [("acquire", 0.1), ("release",)])
        self.assertEqual(calls, [(
            ["/bin/sh", "-c", 'cd /opt/asb-project && exec /opt/asb-runtime/asb tool install "$1"',
             "asb", "node"],
            {"environment": {"ASB_TEST": "1"}, "timeout": 900, "output_limit": 256 * 1024,
             "preparation_timeout": None, "cancelled": unittest.mock.ANY,
             "on_preparation_failure": None},
        )])

    def test_guest_install_stops_while_waiting_for_shared_bootstrap_gate(self):
        class BusyGate:
            def acquire(self, timeout):
                if timeout != 0.1:
                    raise AssertionError("unexpected bootstrap gate wait interval")
                return False

        cancelled = SimpleNamespace(is_set=lambda: True)
        task = SimpleNamespace(workspace=SimpleNamespace(execute=lambda *_args, **_kwargs: None))
        with patch("asb_guest._GUEST_INSTALL_LOCK", BusyGate()):
            with self.assertRaisesRegex(ExecutionError, "bootstrap turn"):
                run_guest_install(task, "node", {}, cancelled, None, [])

    def test_preparation_failure_code_classifies_pre_target_gate_errors(self):
        cases = {
            "cannot safely coordinate concurrent Docker gate resumes": "gate-lock",
            "cannot open Docker gate-resume coordination lock": "gate-lock",
            "Docker gate-resume coordination lock is not a private regular file": "gate-lock",
            "cannot coordinate container execution gate resume": "gate-lock",
            "workspace is not running": "workspace-not-running",
            "one command is already running in this task workspace": "workspace-busy",
            "container execution gate stderr exceeded its output limit before readiness": "gate-stderr-limit",
            "container execution gate transport could not start after bounded retry": "gate-transport-start",
            "container execution gate transport recovery could not reset its owned container": "gate-transport-recovery",
            "execution transport returned no valid child exit status": "gate-transport-status",
            "Docker did not identify the running execution target": "target-unavailable",
            "execution transport returned a contradictory target identity": "target-identity",
            "container application gate could not be resumed": "gate-release",
            "Docker did not create application gate resume control": "gate-release",
            "execution was cancelled before collector attachment completed": "collector-attachment",
            "execution release was accepted without a valid target identity": "release-identity",
            "guest runtime installation was cancelled before its bootstrap turn": "guest-install-gate",
            "ASB controller disconnected": "controller-disconnected",
            "ASB controller did not respond before the protocol deadline": "controller-timeout",
        }
        for message, expected in cases.items():
            with self.subTest(message=message):
                self.assertEqual(preparation_failure_code(ExecutionError(message)), expected)
        self.assertEqual(preparation_failure_code(ExecutionError("unrecognized failure")), "execution-error-other")

    def test_preparation_failure_origin_is_allowlisted(self):
        def untrusted():
            raise ExecutionError("unrecognized failure")
        try:
            untrusted()
        except ExecutionError as error:
            self.assertEqual(preparation_failure_origin(error), "other")
        try:
            from asb_execution import execution_target
            execution_target(None, None, 2)
        except AttributeError as error:
            self.assertEqual(preparation_failure_origin(error), "asb_execution:execution_target")

    def test_preparation_failure_phase_is_allowlisted(self):
        error = ExecutionError("fixture")
        error.asb_preparation_phase = "gate-target"
        self.assertEqual(preparation_failure_phase(error), "gate-target")
        error.asb_preparation_phase = "untrusted"
        self.assertEqual(preparation_failure_phase(error), "other")

    def test_shared_launch_preparation_budget_accepts_long_setup_but_is_bounded(self):
        with patch("asb_guest.time.monotonic", return_value=100):
            self.assertEqual(PreparationBudget(7200).deadline, 7300)
        with self.assertRaises(ExecutionError):
            PreparationBudget(7201)

    def test_shared_preparation_budget_is_scoped_to_agent_setup(self):
        budget = PreparationBudget(1800)
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(artifacts=Path(directory))
            observed = []
            def capture(*args):
                observed.append(getattr(task, "_asb_preparation_budget"))
                return {}
            with patch("asb_guest._execute_agent", side_effect=capture):
                execute_agent(task, {}, None, None, None, preparation_budget=budget)
            self.assertEqual(observed, [budget])
            self.assertFalse(hasattr(task, "_asb_preparation_budget"))
            self.assertEqual(json.loads((task.artifacts / "agent-preparation-budget.json").read_text()), {
                "requested_seconds": None, "schema_version": 1, "scope": "agent-preparation-budget-v1"})
            with patch("asb_guest._execute_agent", side_effect=ExecutionError("fixture failure")):
                with self.assertRaisesRegex(ExecutionError, "fixture failure"):
                    execute_agent(task, {}, None, None, None, preparation_budget=budget)
            self.assertFalse(hasattr(task, "_asb_preparation_budget"))
            failure = json.loads((task.artifacts / "agent-preparation-failure.json").read_text())
            self.assertEqual(failure["scope"], "agent-preparation-budget-failure-v1")
            self.assertFalse(failure["expired"])
            self.assertFalse(failure["upstream_cancelled"])
            self.assertEqual(failure["failure_kind"], "execution-error")
            self.assertEqual(failure["stage"], "agent-setup")
            self.assertEqual(failure["failure_code"], "execution-error-other")

    def test_shared_cohort_window_is_forwarded_only_when_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".asb").mkdir()
            (root / ".asb/project.toml").write_text("tools_dir='tools'\n")
            binary = root / "asb"
            binary.write_bytes(elf())
            captured = []
            def execute(argv, **options):
                if argv[-1] == "__asb-agent":
                    captured.append(json.loads(options["environment"]["ASB_GUEST_AGENT_REQUEST"]))
                    options["before_resume"]({"namespace_pid": 42})
                return {"stdout": b"", "stderr": b"", "exit_code": 0,
                        "timed_out": False, "cancelled": False}
            task = SimpleNamespace(
                artifacts=root, agent_timeout=12,
                workspace=SimpleNamespace(container=Container(), execute=execute),
                checked=lambda argv, **_: json.dumps({"schema_version": 1, "tree_quiesced": True,
                                                       "token_usage": {}}).encode()
                if argv[0] == "cat" else b"",
            )
            request = {"binary": str(binary), "project_root": str(root),
                       "tools_root": str(root / "tools"), "measure_target": False,
                       "bootstrap": {"runtime_tools": [], "assets": []},
                       "request": {"config": {"agent": "pi"}, "observation_key": "2a" * 32}, "preparation_seconds": 1800}
            execute_agent(task, request, None, None, None)
            self.assertEqual(captured[-1]["shared_launch_seconds"], 1800)
            self.assertEqual(captured[-1]["observation_key"], "2a" * 32)
            for path in root.rglob("*"):
                if path.is_file() and path != binary:
                    self.assertNotIn(("2a" * 32).encode(), path.read_bytes())
            request["preparation_seconds"] = 7201
            with self.assertRaisesRegex(ExecutionError, "shared launch preparation budget"):
                execute_agent(task, request, None, None, None)

    def test_replay_rejects_external_network_before_agent_preparation(self):
        task = SimpleNamespace(tool_mode='replay')
        with patch('asb_guest.prepare_agent') as prepare:
            with self.assertRaisesRegex(ExecutionError, 'replay cannot attach an external task network'):
                execute_agent(task, {'network':'external'}, None, None, None)
            prepare.assert_not_called()

    def test_snapshot_replay_disconnects_only_owned_routed_networks(self):
        class Network:
            def __init__(self, name): self.name = name
            def disconnect(self, container):
                calls.append(self.name)
                del container.attrs['NetworkSettings']['Networks'][self.name]
        calls = []
        container = SimpleNamespace(attrs={
            'Config':{'Labels':{'asb.owner':'asb','asb.attempt':'attempt'}},
            'HostConfig':{'NetworkMode':'bridge'},
            'NetworkSettings':{'Networks':{'bridge':{'IPAddress':'172.17.0.2'},'extra':{}}},
        }, reload=lambda:None, client=SimpleNamespace(networks=SimpleNamespace(get=Network)))
        task = SimpleNamespace(workspace=SimpleNamespace(container=container,attempt='attempt'))
        isolate_snapshot_replay_network(task)
        self.assertEqual(calls,['bridge','extra'])
        self.assertEqual(container.attrs['NetworkSettings']['Networks'],{})

        for mode in ('host','container:other',None):
            container.attrs['HostConfig']['NetworkMode'] = mode
            with self.subTest(mode=mode), self.assertRaises(ExecutionError):
                isolate_snapshot_replay_network(task)
        container.attrs['HostConfig']['NetworkMode'] = 'bridge'
        container.attrs['Config']['Labels']['asb.attempt'] = 'different'
        with self.assertRaises(ExecutionError): isolate_snapshot_replay_network(task)

    def test_snapshot_replay_rejects_incomplete_network_disconnection(self):
        container = SimpleNamespace(attrs={
            'Config':{'Labels':{'asb.owner':'asb','asb.attempt':'attempt'}},
            'HostConfig':{'NetworkMode':'bridge'},
            'NetworkSettings':{'Networks':{'bridge':{'IPAddress':'172.17.0.2'}}},
        }, reload=lambda:None, client=SimpleNamespace(networks=SimpleNamespace(
            get=lambda _:SimpleNamespace(disconnect=lambda _:None))))
        task = SimpleNamespace(workspace=SimpleNamespace(container=container,attempt='attempt'))
        with self.assertRaises(ExecutionError): isolate_snapshot_replay_network(task)

    def test_snapshot_replay_network_failure_stops_before_agent_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            def forbidden(*_args, **_kwargs):
                raise AssertionError('agent started without network isolation')
            task = SimpleNamespace(snapshot=True, tool_mode='replay', artifacts=Path(directory),
                workspace=SimpleNamespace(container=Container(),execute=forbidden))
            with patch('asb_guest.prepare_agent',return_value=({},{})), \
                 patch('asb_guest.isolate_snapshot_replay_network',side_effect=ExecutionError('network unavailable')):
                with self.assertRaisesRegex(ExecutionError,'network unavailable'):
                    execute_agent(task,{},None,None,None)

    def test_experimental_snapshot_roots_reject_invalid_configuration(self):
        self.assertEqual(experimental_snapshot_roots(None),[])
        self.assertEqual(experimental_snapshot_roots('["/tmp"]'),['/tmp'])
        for value in ('invalid','{}','["relative"]','[null]','["/a\\u0000b"]'):
            with self.subTest(value=value), self.assertRaises(ExecutionError):
                experimental_snapshot_roots(value)

    def test_snapshot_capture_roots_accept_only_workload_owned_roots(self):
        task = SimpleNamespace(snapshot_capture_roots=lambda: ['/home/benchmark'])
        self.assertEqual(
            snapshot_capture_roots('["/opt/state"]', task),
            ['/opt/state', '/home/benchmark'],
        )
        duplicate = SimpleNamespace(snapshot_capture_roots=lambda: ['/opt/state'])
        self.assertEqual(
            snapshot_capture_roots('["/opt/state"]', duplicate),
            ['/opt/state'],
        )
        invalid = SimpleNamespace(snapshot_capture_roots=lambda: ['relative'])
        with self.assertRaises(ExecutionError):
            snapshot_capture_roots(None, invalid)
        malformed = SimpleNamespace(snapshot_capture_roots=lambda: 'not-a-list')
        with self.assertRaisesRegex(ExecutionError, 'workload snapshot capture roots'):
            snapshot_capture_roots(None, malformed)

    def test_preinstalled_native_agent_does_not_run_guest_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            calls=[]
            def execute(*args,**kwargs):
                calls.append(args)
                return {'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},execute=execute),
                                 artifacts=root,checked=lambda _:b'')
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{}}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={}):
                prepare_agent(task,request,None)
            self.assertEqual(calls,[])

    def test_guest_preparation_forwards_staged_auxiliary_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            execute=lambda *args,**kwargs:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},execute=execute),
                                 artifacts=root,checked=lambda _:b'')
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},
                     'auxiliary_tools':{'btrfs':'/some/tool'}}
            with patch('asb_guest.bundle',return_value=([],{})), \
                 patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],[])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'/opt/asb-private/tools/btrfs/btrfs'}) as stage:
                guest, environment=prepare_agent(task,request,None)
            stage.assert_called_once_with(task,{'btrfs':'/some/tool'},(0,0))
            self.assertNotIn('snapshot_private_mount', guest)
            self.assertEqual(json.loads(environment['ASB_AUXILIARY_TOOLS']),
                             {'btrfs':'/opt/asb-private/tools/btrfs/btrfs'})

    def test_requested_snapshot_reports_missing_workload_provisioning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'.asb').mkdir(); (root/'.asb/project.toml').write_text('')
            task = SimpleNamespace(workspace=SimpleNamespace(container=Container(), image_identity={}, execute=lambda *a, **k: {}),
                                   artifacts=root, checked=lambda _: b'', tool_mode='replay')
            request = {'project_root':str(root), 'tools_root':str(root), 'binary':'fixture',
                       'request':{'config':{'agent':'fixture'}}, 'bootstrap':{}, 'auxiliary_tools':{}}
            with patch.dict(os.environ, {'ASB_EXPERIMENTAL_SNAPSHOT':'1'}), \
                 patch('asb_guest.bundle', return_value=([],{})), patch('asb_guest.stage_runtime', return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap', return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools', return_value={}):
                with self.assertRaisesRegex(ExecutionError, 'did not provision snapshot storage'):
                    prepare_agent(task, request, None)

    def test_snapshot_guest_requests_private_mount_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            execute=lambda *args,**kwargs:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}
            calls=[]
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},execute=execute),
                                 artifacts=root,checked=lambda _:b'',snapshot=True,tool_mode='record',
                                 agent_environment=lambda values, budget:(calls.append('environment') or values))
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},
                     'auxiliary_tools':{'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}}
            resources=SimpleNamespace(push=lambda _:None)
            with patch('asb_guest.bundle',return_value=([],{})), \
                 patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],[])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot',side_effect=lambda *a, **k:(calls.append('custody') or SimpleNamespace())):
                guest, environment=prepare_agent(task,request,None,resources=resources)
            self.assertEqual(calls, ['environment', 'custody'])
            self.assertTrue(guest['snapshot_private_mount'])
            self.assertEqual(environment['ASB_FS_MARKER_SOCKET'],'/opt/asb-private/snapshot.sock')

    def test_snapshot_starts_after_environment_probe_resets_and_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            order=[]; generation=[1]
            def environment(values, budget):
                order.append('probe-timeout-and-reset');generation[0] += 1
                order.append('probe-retry-success')
                return dict(values, PATH='/task/bin')
            def custody(*_args, **_kwargs):
                order.append(('snapshot', generation[0]))
                return SimpleNamespace()
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(), image_identity={},
                execute=lambda *a, **k:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}),
                artifacts=root, checked=lambda _:b'', snapshot=True, tool_mode='record', agent_environment=environment)
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{}}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot',side_effect=custody):
                guest,values=prepare_agent(task,request,None,resources=SimpleNamespace(push=lambda _:None))
            self.assertEqual(order,['probe-timeout-and-reset','probe-retry-success',('snapshot',2)])
            self.assertEqual(values['PATH'],'/task/bin')
            self.assertTrue(guest['snapshot_private_mount'])

    def test_snapshot_attempt_directory_exists_before_custody_for_record_and_replay(self):
        for mode in ('record', 'replay'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
                events=[];attempt_exists=[False];captured_tmp=set()
                # This one-argument shape is shared by Harbor and Terminal-Bench;
                # SWE-bench accepts it as well. Model the shell gate's /tmp marker.
                def checked(argv):
                    captured_tmp.add('gate-'+str(len(captured_tmp)))
                    if argv == ['mkdir', '-p', '/opt/asb-private/attempt']:
                        self.assertNotIn('restore',events)
                        attempt_exists[0]=True
                        events.append('mkdir')
                    return b''
                def custody(*_args,**_kwargs):
                    self.assertTrue(attempt_exists[0])
                    events.append('restore')
                    if mode == 'replay':
                        captured_tmp.clear()
                        captured_tmp.add('recorded-state')
                    return SimpleNamespace(check=lambda:None)
                task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},
                    execute=lambda *a, **k:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}),
                    artifacts=root,checked=checked,snapshot=True,tool_mode=mode)
                request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                         'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{},
                         'private_inputs':[{'target':'workspace-snapshots.tar','sha256':'a'*64}] if mode == 'replay' else []}
                with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                     patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                     patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                     patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                     patch('asb_docker.docker_command',return_value=['docker']), \
                     patch('asb_snapshot_control.GuestSnapshot',side_effect=custody):
                    prepare_agent(task,request,None,resources=SimpleNamespace(push=lambda _:None))
                self.assertEqual(events,['mkdir','restore'])
                if mode == 'replay':
                    self.assertEqual(captured_tmp,{'recorded-state'})

    def test_snapshot_replay_probes_only_after_restoring_cassette(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            events=[];restored=[False]
            def environment(values,budget):
                self.assertTrue(restored[0])
                events.append('environment')
                return dict(values,PATH='/recorded/environment/bin')
            def custody(*_args,**_kwargs):
                events.append('restore');restored[0]=True
                return SimpleNamespace(check=lambda:events.append('check'))
            def checked(argv):
                if argv == ['mkdir', '-p', '/opt/asb-private/attempt']:
                    self.assertFalse(restored[0], 'restored /tmp must not receive a setup gate')
                    events.append('mkdir')
                return b''
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},
                execute=lambda *a, **k:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}),
                artifacts=root,checked=checked,snapshot=True,tool_mode='replay',agent_environment=environment)
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{},
                     'private_inputs':[{'target':'workspace-snapshots.tar','sha256':'a'*64}]}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot',side_effect=custody):
                _,values=prepare_agent(task,request,None,resources=SimpleNamespace(push=lambda _:None))
            self.assertEqual(events,['mkdir','restore','check','environment','check'])
            self.assertEqual(values['PATH'],'/recorded/environment/bin')

    def test_snapshot_replay_aborts_if_environment_probe_resets_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            alive=[True];checks=[]
            def environment(values,budget):
                alive[0]=False
                return values
            def check():
                checks.append('check')
                if not alive[0]:raise ExecutionError('snapshot custody was interrupted')
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},
                execute=lambda *a, **k:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}),
                artifacts=root,checked=lambda _:b'',snapshot=True,tool_mode='replay',agent_environment=environment)
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{},
                     'private_inputs':[{'target':'workspace-snapshots.tar','sha256':'a'*64}]}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot',return_value=SimpleNamespace(check=check)):
                with self.assertRaisesRegex(ExecutionError,'custody was interrupted'):
                    prepare_agent(task,request,None,resources=SimpleNamespace(push=lambda _:None))
            self.assertEqual(len(checks),2)

    def test_snapshot_replay_probe_failure_settles_owned_custody(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            events=[]
            def environment(_values,_budget):raise ExecutionError('environment failed')
            supervisor=SimpleNamespace(check=lambda:events.append('check'),
                                       interrupt=lambda:events.append('interrupt'),
                                       abort=lambda:self.fail('custody must settle through the exit handler'))
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},
                execute=lambda *a, **k:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}),
                artifacts=root,checked=lambda _:b'',snapshot=True,tool_mode='replay',agent_environment=environment)
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':{},
                     'private_inputs':[{'target':'workspace-snapshots.tar','sha256':'a'*64}]}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],['fixture'])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot',return_value=supervisor):
                with self.assertRaisesRegex(ExecutionError,'environment failed'):
                    with ExitStack() as resources:
                        prepare_agent(task,request,None,resources=resources)
            self.assertEqual(events,['check','interrupt'])

    def test_snapshot_guest_accepts_optional_qcow_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            execute=lambda *args,**kwargs:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},execute=execute),
                                 artifacts=root,checked=lambda _:b'',snapshot=True,tool_mode='record')
            tools={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},'auxiliary_tools':tools}
            resources=SimpleNamespace(push=lambda _:None)
            with patch('asb_guest.bundle',return_value=([],{})), \
                 patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), \
                 patch('asb_guest.stage_bootstrap',return_value=([],[])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value=tools), \
                 patch('asb_docker.docker_command',return_value=['docker']), \
                 patch('asb_snapshot_control.GuestSnapshot') as supervisor, \
                 patch.dict(os.environ,{'ASB_EXPERIMENTAL_SNAPSHOT_ROOTS':'["/tmp"]'}):
                guest,_=prepare_agent(task,request,None,resources=resources)
            self.assertTrue(guest['snapshot_private_mount'])
            self.assertEqual(supervisor.call_args.args[1],tools)
            self.assertEqual(supervisor.call_args.kwargs['extra_roots'],['/tmp'])

    def test_snapshot_replay_forwards_the_verified_archive_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.asb').mkdir();(root/'.asb/project.toml').write_text('')
            execute=lambda *args,**kwargs:{'stdout':b'','stderr':b'','exit_code':0,'timed_out':False,'cancelled':False}
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={},execute=execute),
                                 artifacts=root,checked=lambda _:b'',snapshot=True,tool_mode='replay')
            request={'project_root':str(root),'tools_root':str(root),'binary':'fixture',
                     'request':{'config':{'agent':'fixture'}},'bootstrap':{},
                     'private_inputs':[{'target':'workspace-snapshots.tar','sha256':'a'*64}],
                     'auxiliary_tools':{'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}}
            with patch('asb_guest.bundle',return_value=([],{})), patch('asb_guest.stage_runtime',return_value=(0,0)), \
                 patch('asb_guest.upload'), patch('asb_guest.stage_private_inputs'), patch('asb_guest.stage_bootstrap',return_value=([],[])), \
                 patch('asb_guest.stage_auxiliary_tools',return_value={'btrfs':'a','mkfs.btrfs':'b','rsync':'c','python3':'d'}), \
                 patch('asb_docker.docker_command',return_value=['docker']), patch('asb_snapshot_control.GuestSnapshot'):
                guest,environment=prepare_agent(task,request,None,resources=SimpleNamespace(push=lambda _:None))
            self.assertEqual(guest['snapshot_archive_sha256'],'a'*64)
            self.assertEqual(environment['ASB_FS_REPLAY_SOCKET'],'/opt/asb-private/snapshot.sock')

    @unittest.skipUnless(os.environ.get('ASB_TEST_HOST_ASB'), 'needs just-built ASB')
    def test_auxiliary_tool_staging_uses_private_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);container=Container();commands=[]
            task=SimpleNamespace(workspace=SimpleNamespace(container=container,image_identity={}),artifacts=root,
                                 checked=lambda command:commands.append(command))
            paths=stage_auxiliary_tools(task,{'fixture':os.environ['ASB_TEST_HOST_ASB']},(1,2))
            self.assertEqual(paths,{'fixture':'/opt/asb-private/tools/fixture/fixture'})
            self.assertTrue(any(item[1]=='tools/fixture/fixture' for item in container.files))
            self.assertTrue(commands and commands[0][:2]==['mkdir','-p'])
            with self.assertRaises(ExecutionError):stage_auxiliary_tools(task,{'../invalid':'unused'},(1,2))

    @unittest.skipUnless(sys.version_info[:2] in ((3,12),(3,13)), 'needs supported host Python')
    def test_snapshot_python_staging_runs_from_private_stdlib(self):
        class SnapshotContainer:
            def __init__(self, root): self.root=root
            def put_archive(self, destination, source):
                base=self.root/Path(destination).relative_to('/opt/asb-private')
                with tarfile.open(fileobj=source,mode='r') as archive:
                    for member in archive.getmembers():
                        target=base/member.name
                        if member.isdir():
                            target.mkdir(parents=True,exist_ok=True)
                        elif member.isfile():
                            target.parent.mkdir(parents=True,exist_ok=True)
                            with archive.extractfile(member) as input, target.open('wb') as output:
                                output.write(input.read())
                            target.chmod(member.mode)
                        else:
                            raise AssertionError('unexpected staged Python archive entry')
                return True
            def assertEqual(self, actual, expected):
                if actual != expected: raise AssertionError((actual,expected))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);private=root/'private';container=SnapshotContainer(private)
            task=SimpleNamespace(workspace=SimpleNamespace(container=container,image_identity={}),artifacts=root,
                                 checked=lambda _command:b'')
            runtime=Path(sys.executable).resolve()
            probe=subprocess.run([str(runtime),'-I','-S','-c',
                'import sys,sysconfig; print(f"{sys.version_info.major}.{sys.version_info.minor}\\n{sysconfig.get_path(\"stdlib\")}")'],
                capture_output=True,text=True,timeout=30,env={'PATH':os.defpath,'LC_ALL':'C'},check=True)
            version,host_stdlib=probe.stdout.splitlines()
            fixture=root/'stdlib'
            copy_stdlib_fixture(host_stdlib,fixture)
            sentinel=root/'sitecustomize-ran'
            (fixture/'sitecustomize.py').write_text(
                f'from pathlib import Path\nPath({str(sentinel)!r}).write_text("ran")\n')
            real_run=subprocess.run
            def probe_fixture(*args,**kwargs):
                result=real_run(*args,**kwargs)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout,probe.stdout)
                result.stdout=version+'\n'+str(fixture)+'\n'
                return result
            with patch('asb_guest.subprocess.run',side_effect=probe_fixture):
                launcher=stage_snapshot_python(task,runtime,(1,2))
            self.assertEqual(launcher,'/opt/asb-private/tools/python3/python3')
            staged=private/'tools/python3/python3'
            stdlib=private/f'tools/python3/lib/python{sys.version_info.major}.{sys.version_info.minor}'
            self.assertTrue((stdlib/'os.py').is_file())
            self.assertTrue(any(stdlib.glob('_sysconfigdata*.py')))
            self.assertTrue((stdlib/'sitecustomize.py').is_file())
            staged.write_bytes(staged.read_bytes().replace(
                b'/opt/asb-private/tools/python3',str(private/'tools/python3').encode()))
            staged.chmod(0o755)
            result=subprocess.run([str(staged),'-B','-S','-c',
                'import argparse,ctypes,fcntl,json,os,pathlib,socket,socketserver,subprocess,tarfile,threading; print(os.__file__)'],
                                  capture_output=True,text=True,timeout=30,env={'PATH':os.defpath,'LC_ALL':'C'})
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(Path(result.stdout.strip()),stdlib/'os.py')
            self.assertFalse(sentinel.exists())
            scripts=private/'scripts';scripts.mkdir()
            assets=Path(__file__).parents[1]/'assets/benchmarks'
            for name in ('asb_snapshot_guest.py','asb_snapshot_service.py','asb_snapshot_send.py',
                         'asb_snapshot_handoff.py','asb_snapshot_workspace.py','asb_snapshot_topology.py'):
                shutil.copyfile(assets/name,scripts/name)
            for name in ('asb_snapshot_guest.py','asb_snapshot_handoff.py'):
                result=subprocess.run([str(staged),'-B','-S',str(scripts/name),'--help'],
                    capture_output=True,text=True,timeout=30,env={})
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('usage:',result.stdout)
                self.assertFalse(sentinel.exists())
            hostile=root/'hostile';hostile.mkdir()
            (hostile/'json.py').write_text('raise RuntimeError("hostile PYTHONPATH")\n')
            code=('import json,os,subprocess,sys; '
                  'sys.path.insert(0,sys.argv[1]); import asb_snapshot_service as service; '
                  'service._PRIVATE_PYTHON=sys.argv[2]; '
                  'command=service.snapshot_python_command(); '
                  'assert command == sys.argv[2]+"/python3"; '
                  'child=subprocess.run([command,"-B","-S","-c",'
                  '"import json,os,sys; print(json.dumps([os.__file__,sys.executable,sys.flags.no_site,sys.dont_write_bytecode,os.environ.get(\\\"UNRELATED\\\")]))"],'
                  'env={},capture_output=True,text=True,check=True,timeout=30); print(child.stdout)')
            result=subprocess.run(['env','-i','PATH=/usr/sbin:/usr/bin:/sbin:/bin',str(staged),'-B','-S','-c',
                                   code,str(scripts),str(staged.parent)],capture_output=True,text=True,timeout=30,
                                  env={'PATH':os.defpath,'PYTHONHOME':str(hostile),'PYTHONPATH':str(hostile),
                                       'PYTHONPYCACHEPREFIX':str(root/'cache'),'UNRELATED':'discard'})
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(result.stdout),
                             [str(stdlib/'os.py'),str(staged.parent/'bin/python3'),1,True,None])
            self.assertFalse(sentinel.exists())
            self.assertFalse((root/'cache').exists())
            result=subprocess.run([str(staged),'-B','-c','pass'],capture_output=True,text=True,timeout=30,
                                  env={'PATH':os.defpath,'LC_ALL':'C'})
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(sentinel.read_text(),'ran')

    def test_stdlib_fixture_rejects_unsafe_or_oversized_entries_before_copying(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            (source/'file').write_bytes(b'ab')
            for kwargs in ({'max_bytes':1},{'max_members':0}):
                with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError,'bounds'):
                    copy_stdlib_fixture(source,root/'copy',**kwargs)
                self.assertFalse((root/'copy').exists())
            (source/'directory').mkdir()
            (source/'link').symlink_to('directory',target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'symlink'):
                copy_stdlib_fixture(source,root/'copy')
            (source/'link').unlink()
            (source/'link').symlink_to('file')
            copy_stdlib_fixture(source,root/'copy')
            self.assertFalse((root/'copy'/'link').exists())
            shutil.rmtree(root/'copy')
            (source/'link').unlink()
            os.mkfifo(source/'fifo')
            with self.assertRaisesRegex(ValueError,'special file'):
                copy_stdlib_fixture(source,root/'copy')
            self.assertFalse((root/'copy').exists())

    def test_stdlib_fixture_counts_skipped_entries_before_copying(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            for name in ('one.pyc','two.pyo','test','tests'):
                (source/name).mkdir() if name in ('test','tests') else (source/name).touch()
            with self.assertRaisesRegex(ValueError,'bounds'):
                copy_stdlib_fixture(source,root/'copy',max_members=3)
            self.assertFalse((root/'copy').exists())
            copy_stdlib_fixture(source,root/'copy',max_members=4)
            self.assertEqual(list((root/'copy').iterdir()),[])
            shutil.rmtree(root/'copy')
            nested=source/'nested';nested.mkdir()
            for name in ('one.pyc','two.pyc'):
                (nested/name).touch()
            with self.assertRaisesRegex(ValueError,'bounds'):
                copy_stdlib_fixture(source,root/'copy',max_members=6)
            self.assertFalse((root/'copy').exists())

    def test_stdlib_fixture_rejects_chained_directory_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            (root/'directory').mkdir()
            (root/'alias').symlink_to('directory',target_is_directory=True)
            (source/'link').symlink_to('../alias',target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'symlink'):
                copy_stdlib_fixture(source,root/'copy')
            self.assertFalse((root/'copy').exists())

    def test_stdlib_fixture_rejects_source_ancestor_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);parent=root/'parent';parent.mkdir()
            (parent/'source').mkdir()
            (root/'link').symlink_to(parent,target_is_directory=True)
            with self.assertRaises(OSError):
                copy_stdlib_fixture(root/'link'/'source',root/'copy')
            self.assertFalse((root/'copy').exists())

    def test_stdlib_fixture_rejects_parent_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            parent=source/'parent';parent.mkdir();(parent/'file').write_bytes(b'inside')
            outside=root/'outside';outside.mkdir();(outside/'file').write_bytes(b'secret')
            real_mkdir=Path.mkdir
            def replace_parent(path,*args,**kwargs):
                if path == root/'copy':
                    parent.rename(source/'old-parent')
                    parent.symlink_to(outside,target_is_directory=True)
                return real_mkdir(path,*args,**kwargs)
            with patch.object(Path,'mkdir',replace_parent):
                with self.assertRaises((OSError,ValueError)):
                    copy_stdlib_fixture(source,root/'copy')
            self.assertFalse((root/'copy'/'parent'/'file').exists())

    def test_stdlib_fixture_rejects_same_size_file_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            payload=source/'file';payload.write_bytes(b'old')
            real_mkdir=Path.mkdir
            def replace_file(path,*args,**kwargs):
                if path == root/'copy':
                    payload.unlink();payload.write_bytes(b'new')
                return real_mkdir(path,*args,**kwargs)
            with patch.object(Path,'mkdir',replace_file):
                with self.assertRaisesRegex(ValueError,'changed'):
                    copy_stdlib_fixture(source,root/'copy')
            self.assertFalse((root/'copy'/'file').exists())

    def test_snapshot_python_staging_reports_probe_launch_and_timeout_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=Path(sys.executable).resolve()
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={}),artifacts=root,
                                 checked=lambda _command:b'')
            for failure in (OSError('missing'),subprocess.TimeoutExpired('python3',30)):
                with self.subTest(failure=type(failure).__name__), \
                     patch('asb_guest.subprocess.run',side_effect=failure):
                    with self.assertRaisesRegex(ExecutionError,'could not be inspected'):
                        stage_snapshot_python(task,source,(1,2))

    def test_snapshot_python_staging_bounds_aliases_and_rejects_directory_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=Path(sys.executable).resolve();stdlib=root/'stdlib';stdlib.mkdir()
            (stdlib/'payload.py').write_bytes(b'xx')
            (stdlib/'payload-link.py').symlink_to('payload.py')
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),image_identity={}),artifacts=root,
                                 checked=lambda _command:b'')
            probe=SimpleNamespace(returncode=0,stdout='3.12\n'+str(stdlib)+'\n')
            with patch('asb_guest.subprocess.run',return_value=probe), \
                 patch('asb_guest.SNAPSHOT_PYTHON_STDLIB_BYTES',3):
                with self.assertRaisesRegex(ExecutionError,'exceeds 256 MiB'):
                    stage_snapshot_python(task,source,(1,2))
            (stdlib/'directory').mkdir();(stdlib/'directory-link').symlink_to('directory',target_is_directory=True)
            with patch('asb_guest.subprocess.run',return_value=probe):
                with self.assertRaisesRegex(ExecutionError,'directory link'):
                    stage_snapshot_python(task,source,(1,2))

    def test_private_inputs_stream_and_reject_changed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';payload=b'abc123'*20000;source.write_bytes(payload)
            container=Container();task=SimpleNamespace(workspace=SimpleNamespace(container=container),artifacts=root)
            item={'source':str(source),'target':'replay.jsonl','bytes':len(payload),
                  'sha256':hashlib.sha256(payload).hexdigest()}
            with patch.object(Path,'read_bytes',side_effect=AssertionError('whole file read')):
                stage_private_inputs(task,[item],owner=(123,456))
            self.assertEqual(container.files,[('/opt/asb-private','replay.jsonl',payload)])
            container.files.clear();source.write_bytes(payload+b'changed')
            with self.assertRaises(ExecutionError):stage_private_inputs(task,[item])
            self.assertEqual(container.files,[])

    def test_large_snapshot_archive_uses_streaming_stager(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[3]/'target') as directory:
            root=Path(directory);source=root/'snapshot.tar';storage=root/'storage';storage.mkdir()
            with source.open('wb') as file:file.truncate(64*1024**2+1)
            task=SimpleNamespace(workspace=SimpleNamespace(container=Container(),snapshot_storage=storage),artifacts=root)
            digest=hashlib.sha256()
            with source.open('rb') as file:
                for chunk in iter(lambda:file.read(1024*1024),b''):digest.update(chunk)
            item={'source':str(source),'target':'workspace-snapshots.tar','bytes':source.stat().st_size,
                  'sha256':digest.hexdigest()}
            with patch('asb_guest.upload_files') as upload:
                stage_private_inputs(task,[item],owner=(123,456))
            upload.assert_not_called()
            self.assertEqual((storage/'workspace-snapshots.tar').stat().st_size,item['bytes'])
            with self.assertRaises(FileExistsError):stage_private_inputs(task,[item])
            self.assertTrue((storage/'workspace-snapshots.tar').exists())
            item['target']='ordinary.jsonl'
            with self.assertRaises(ExecutionError):stage_private_inputs(task,[item])
    def test_guest_timeout_propagates_without_inventing_it_from_other_values(self):
        for value, expected in [(True, True), (False, False), ("true", False), (None, False)]:
            result = {"metadata": {"timed_out": value}, "timed_out": False}
            observation = {"timed_out": False}
            propagate_guest_timeout(result, observation)
            self.assertEqual(result["timed_out"], expected)
            self.assertEqual(observation["timed_out"], expected)
            if expected:
                self.assertEqual(result["metadata"]["execution_failure"], "agent execution exceeded its time budget")
        result = {"metadata": {"exit_code": 127, "execution_failure": None}, "timed_out": True}
        observation = {"timed_out": True}
        propagate_guest_timeout(result, observation)
        self.assertTrue(result["metadata"]["timed_out"])
        self.assertEqual(result["metadata"]["exit_code"], 127)
        self.assertEqual(result["metadata"]["execution_failure"], "agent execution exceeded its time budget")
        result = {"metadata": {"execution_failure": "specific failure"}, "timed_out": True}
        propagate_guest_timeout(result, {})
        self.assertEqual(result["metadata"]["execution_failure"], "specific failure")

    def setUp(self):
        # These fixtures exercise bootstrap selection, not the separately
        # tested ownership transport or actual Docker filesystem staging.
        for name, options in [
            ("asb_staging.configured_owner",dict(return_value=(0,0))),
            ("asb_staging.verify_runtime",dict(return_value=(0,0))),
            ("asb_guest.root_execute",dict(return_value=b"")),
            ("asb_guest.prepare_guest_roots",dict(return_value=({},None))),
        ]:
            mock = patch(name,**options)
            mock.start()
            self.addCleanup(mock.stop)

    def test_guest_artifact_export_copies_only_receipt_bound_archive_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = b"sealed MCP relay transcript"
            digest = hashlib.sha256(payload).hexdigest()
            task = SimpleNamespace(workspace=SimpleNamespace(container=ArchiveContainer("artifact-0",payload)))
            export_agent_artifacts(task,directory,[{"kind":"mcp-relay-filesystem","filename":"artifact-0",
                "bytes":len(payload),"sha256":digest}])
            exported = Path(directory) / "artifact-0"
            self.assertEqual(exported.read_bytes(),payload)
            self.assertEqual(exported.stat().st_mode & 0o777,0o600)

    def test_optional_identity_export_failure_does_not_fail_required_export(self):
        from asb_guest import export_agent_artifacts_optional_identity
        required={"kind":"required","filename":"artifact-0","bytes":1,"sha256":"a"*64}
        optional={"kind":"asb-replay-identity-pages","filename":"artifact-1","bytes":1,"sha256":"b"*64}
        metadata={"exported_artifacts":[required,optional]}
        with patch("asb_guest.export_agent_artifacts", side_effect=[None,RuntimeError("unavailable")]) as export:
            export_agent_artifacts_optional_identity(object(),"/unused",metadata)
        self.assertEqual(export.call_count,2)
        self.assertEqual(metadata["exported_artifacts"],[required])
        metadata={"exported_artifacts":[required,optional]}
        with patch("asb_guest.export_agent_artifacts", side_effect=RuntimeError("required failure")):
            with self.assertRaises(RuntimeError):
                export_agent_artifacts_optional_identity(object(),"/unused",metadata)

        for receipts, inline in [
            ([required,optional], True),
            ([required,optional,optional], True),
            ([required,dict(optional,filename="artifact-0")], True),
            ([required,dict(optional,bytes=1024*1024+1)], True),
            ([dict(required,bytes=16*1024*1024),optional], True),
            ([required]*8+[optional], True),
        ]:
            metadata={"exported_artifacts":receipts,"replay_observation":{"valid":inline}}
            with patch("asb_guest.export_agent_artifacts") as export:
                export_agent_artifacts_optional_identity(object(),"/unused",metadata)
            self.assertEqual(export.call_count,1)
            self.assertNotIn("replay_observation",metadata)
            self.assertTrue(all(item.get("kind") != "asb-replay-identity-pages" for item in metadata["exported_artifacts"]))

    def test_optional_identity_stream_close_failure_precedes_publication(self):
        from asb_guest import export_agent_artifacts_optional_identity

        payload = b"private identity"
        class CloseFailureContainer:
            def get_archive(self, source, chunk_size=65536, encode_stream=False):
                chunks, metadata = ArchiveContainer("artifact-1", payload).get_archive(source)
                class FailingClose:
                    def __iter__(self):
                        return iter(chunks)
                    def close(self):
                        raise OSError("injected archive close failure")
                return FailingClose(), metadata

        receipt = {"kind":"asb-replay-identity-pages", "filename":"artifact-1",
                   "bytes":len(payload), "sha256":hashlib.sha256(payload).hexdigest()}
        task = SimpleNamespace(workspace=SimpleNamespace(container=CloseFailureContainer()))
        with tempfile.TemporaryDirectory() as directory:
            working_task = SimpleNamespace(workspace=SimpleNamespace(
                container=ArchiveContainer("artifact-1", payload)))
            metadata = {"exported_artifacts":[receipt]}
            export_agent_artifacts_optional_identity(working_task, directory, metadata)
            self.assertEqual(metadata["exported_artifacts"], [receipt])
            self.assertEqual((Path(directory) / "artifact-1").read_bytes(), payload)
            (Path(directory) / "artifact-1").unlink()

            metadata = {"exported_artifacts":[receipt]}
            export_agent_artifacts_optional_identity(task, directory, metadata)
            self.assertEqual(metadata["exported_artifacts"], [])
            self.assertFalse((Path(directory) / "artifact-1").exists())
            self.assertFalse((Path(directory) / ".artifact-1.part").exists())

            existing = Path(directory) / "artifact-1"
            existing.write_bytes(b"pre-existing evidence")
            metadata = {"exported_artifacts":[receipt]}
            export_agent_artifacts_optional_identity(task, directory, metadata)
            self.assertEqual(metadata["exported_artifacts"], [])
            self.assertEqual(existing.read_bytes(), b"pre-existing evidence")

            existing.unlink()
            temporary = Path(directory) / ".artifact-1.part"
            temporary.write_bytes(b"pre-existing staging")
            metadata = {"exported_artifacts":[receipt]}
            export_agent_artifacts_optional_identity(task, directory, metadata)
            self.assertEqual(metadata["exported_artifacts"], [])
            self.assertEqual(temporary.read_bytes(), b"pre-existing staging")

    def test_guest_artifact_export_streams_fragmented_archive_without_spooling(self):
        payload = b'\x00\xffpayload' * 10000
        class FragmentedContainer:
            def get_archive(self, source, chunk_size=65536, encode_stream=False):
                chunks, metadata = ArchiveContainer('artifact-0', payload).get_archive(source)
                def fragments():
                    for chunk in chunks:
                        for offset in range(0, len(chunk), 97):
                            yield chunk[offset:offset + 97]
                return fragments(), metadata
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(workspace=SimpleNamespace(container=FragmentedContainer()))
            receipt = {'kind':'fixture','filename':'artifact-0','bytes':len(payload),
                       'sha256':hashlib.sha256(payload).hexdigest()}
            with patch('asb_guest.tempfile.TemporaryFile', side_effect=AssertionError('archive was spooled')):
                export_agent_artifacts(task, directory, [receipt])
            self.assertEqual((Path(directory) / 'artifact-0').read_bytes(), payload)

    def test_guest_artifact_export_rejects_extra_tar_entry_without_publishing(self):
        payload = b'fixture'
        class ExtraContainer:
            def get_archive(self, source, chunk_size=65536, encode_stream=False):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode='w') as archive:
                    for name in ('artifact-0', 'extra'):
                        member = tarfile.TarInfo(name)
                        member.size = len(payload)
                        archive.addfile(member, io.BytesIO(payload))
                return iter([data.getvalue()]), {'name':'artifact-0','linkTarget':''}
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(workspace=SimpleNamespace(container=ExtraContainer()))
            receipt = {'kind':'fixture','filename':'artifact-0','bytes':len(payload),
                       'sha256':hashlib.sha256(payload).hexdigest()}
            with self.assertRaises(ExecutionError):
                export_agent_artifacts(task, directory, [receipt])
            self.assertFalse((Path(directory) / 'artifact-0').exists())
            self.assertFalse((Path(directory) / '.artifact-0.part').exists())

    def test_guest_artifact_export_checks_trailing_wire_bytes(self):
        payload = b'x'
        class ExcessContainer:
            def get_archive(self, source, chunk_size=65536, encode_stream=False):
                chunks, metadata = ArchiveContainer('artifact-0', payload).get_archive(source)
                def extended():
                    yield from chunks
                    for _ in range(18):
                        yield b'\0' * 65536
                return extended(), metadata
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(workspace=SimpleNamespace(container=ExcessContainer()))
            receipt = {'kind':'fixture','filename':'artifact-0','bytes':1,
                       'sha256':hashlib.sha256(payload).hexdigest()}
            with patch('asb_guest.MAX_EXPORTED_ARTIFACT_BYTES', 1024):
                with self.assertRaisesRegex(ExecutionError, 'archive exceeds'):
                    export_agent_artifacts(task, directory, [receipt])
            self.assertFalse((Path(directory) / 'artifact-0').exists())

    def test_guest_artifact_export_rejects_changed_or_oversized_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = b"x"
            task = SimpleNamespace(workspace=SimpleNamespace(container=ArchiveContainer("artifact-0",payload)))
            for receipt in [
                {"kind":"mcp-relay-filesystem","filename":"artifact-0","bytes":1,"sha256":"a"*64},
                {"kind":"mcp-relay-filesystem","filename":"../artifact-0","bytes":1,"sha256":"a"*64},
                {"kind":"mcp-relay-filesystem","filename":"artifact-0","bytes":16*1024*1024+1,"sha256":"a"*64},
            ]:
                with self.subTest(receipt=receipt), self.assertRaises(ExecutionError):
                    export_agent_artifacts(task,directory,[receipt])
                self.assertFalse(any(path.name.endswith(".part") for path in Path(directory).iterdir()))

    def test_guest_artifact_export_accepts_all_eight_driver_slots(self):
        class MultiContainer:
            def get_archive(self, source, chunk_size=65536, encode_stream=False):
                name = source.rsplit('/', 1)[-1]
                return ArchiveContainer(name, name.encode()).get_archive(source, chunk_size, encode_stream)
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(workspace=SimpleNamespace(container=MultiContainer()))
            receipts = []
            for index in range(8):
                name = f'artifact-{index}'
                data = name.encode()
                receipts.append({'kind':f'fixture-{index}', 'filename':name, 'bytes':len(data),
                                 'sha256':hashlib.sha256(data).hexdigest()})
            export_agent_artifacts(task, directory, receipts)
            for receipt in receipts:
                self.assertEqual((Path(directory) / receipt['filename']).read_bytes(), receipt['filename'].encode())

    def test_guest_artifact_export_rejects_ninth_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            task = SimpleNamespace(workspace=SimpleNamespace(container=ArchiveContainer('artifact-8',b'x')))
            receipt = {'kind':'fixture', 'filename':'artifact-8', 'bytes':1, 'sha256':hashlib.sha256(b'x').hexdigest()}
            with self.assertRaises(ExecutionError):
                export_agent_artifacts(task, directory, [receipt])
            with self.assertRaises(ExecutionError):
                export_agent_artifacts(task, directory, [receipt] * 9)
    def test_preparation_budget_is_bounded_anchored_and_not_restarted(self):
        for invalid in [True, False, 0, -1, 7201, float("nan"), float("inf"), "900"]:
            with self.subTest(invalid=invalid), self.assertRaises(ExecutionError):
                PreparationBudget(invalid)
        now = [100.0]
        with patch("asb_guest.time.monotonic", side_effect=lambda:now[0]):
            budget = PreparationBudget(1800)
            now[0] += 1000
            self.assertEqual(budget.remaining(),800)
            now[0] += 801
            with self.assertRaisesRegex(ExecutionError,"deadline exceeded"):budget.remaining()
            self.assertTrue(budget.expired())

    def test_slow_bootstrap_and_original_session_share_budget_without_extending_agent_runtime(self):
        now, calls, deadlines = [100.0], [], []
        with tempfile.TemporaryDirectory() as directory, patch("asb_guest.time.monotonic", side_effect=lambda:now[0]):
            root = Path(directory)
            (root/".asb").mkdir()
            (root/".asb/project.toml").write_text("tools_dir='tools'\n")
            binary = root/"asb"
            binary.write_bytes(elf())
            def execute(argv, **options):
                calls.append((argv,options))
                if argv[-1] == "__asb-agent":
                    self.assertEqual(options["preparation_timeout"],1000)
                    self.assertEqual(options["timeout"],12)
                    now[0] += 200  # Beyond both former 60/90-second waits.
                    options["before_resume"]({"namespace_pid":42})
                    now[0] += 2000
                    self.assertFalse(options["cancelled"].is_set(), "preparation budget must not become an agent runtime limit")
                else:
                    now[0] += 400
                return dict(stdout=b"",stderr=b"",exit_code=0,timed_out=False,cancelled=False)
            def transport(request):
                deadlines.append(request["preparation_deadline"])
                return SimpleNamespace(inherit_working_directory=True)
            task = SimpleNamespace(artifacts=root,agent_timeout=12,prepare_agent_transport=transport,
                workspace=SimpleNamespace(container=Container(),execute=execute),
                checked=lambda argv,**_:json.dumps(dict(schema_version=1,tree_quiesced=True,token_usage={})).encode() if argv[0] == "cat" else b"")
            request = dict(binary=str(binary),project_root=str(root),tools_root=str(root/"tools"),preparation_seconds=1800,
                bootstrap=dict(runtime_tools=["node"],assets=[]),request=dict(config=dict(agent="pi")))
            execute_agent(task,request,None,None,None)
            self.assertEqual([call[0][-1] for call in calls],["node","pi","__asb-agent"])
            self.assertEqual([call[1]["preparation_timeout"] for call in calls], [1800, 1400, 1000])
            self.assertEqual([call[1]["timeout"] for call in calls], [900, 900, 12])
            self.assertEqual(deadlines,[1900])

    def test_expired_bootstrap_notifies_before_relay_teardown_and_never_launches_client(self):
        now, order = [0.0], []
        def expired(_task,_request,_cancelled,resources,_relays,budget,_stage):
            resources.callback(lambda:order.append("relay-close"))
            now[0] = 1900
            return {},{}
        task = SimpleNamespace(prepare_agent_transport=lambda _:self.fail("expired bootstrap reached client preparation"))
        with patch("asb_guest.time.monotonic",side_effect=lambda:now[0]), patch("asb_guest.prepare_agent",side_effect=expired):
            with self.assertRaisesRegex(ExecutionError,"deadline exceeded"):
                execute_agent(task,dict(preparation_seconds=1800),None,None,None,
                    on_preparation_failure=lambda:order.append("notify-peers"))
        self.assertEqual(order,["notify-peers","relay-close"])

    def test_workload_environment_hook_runs_after_bootstrap_before_client(self):
        with tempfile.TemporaryDirectory() as directory:
            order=[]
            def prepare(*_args):
                order.append('bootstrap')
                return {}, {'PATH':'/base', 'HOME':'/private', 'API_KEY':'fixture'}
            def environment(values, budget):
                order.append('workload-environment')
                self.assertIsNone(budget)
                self.assertEqual(values['API_KEY'], 'fixture')
                return dict(values, PATH='/task/bin:/base')
            def execute(_argv, **options):
                order.append('client')
                self.assertEqual(options['environment']['PATH'], '/task/bin:/base')
                self.assertEqual(options['environment']['HOME'], '/private')
                return {'stdout':b'', 'stderr':b'', 'exit_code':1}
            def unavailable(*_args, **_kwargs):
                raise ExecutionError('result unavailable')
            task=SimpleNamespace(artifacts=Path(directory), agent_timeout=15,
                checked=unavailable, agent_environment=environment,
                workspace=SimpleNamespace(container=Container(), execute=execute,
                    quiesce_unconfirmed_agent=lambda:None))
            with patch('asb_guest.prepare_agent',side_effect=prepare):
                execute_agent(task,{},None,None,None)
            self.assertEqual(order, ['bootstrap','workload-environment','client'])

    def test_refreshed_relay_keeps_snapshot_and_workload_environment(self):
        for marker in ('ASB_FS_MARKER_SOCKET', 'ASB_FS_REPLAY_SOCKET'):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                prepared = {marker:'/private/snapshot.sock', 'PATH':'/task/bin',
                            'HTTP_PROXY':'http://old-relay'}
                def execute(_argv, **options):
                    environment = options['environment']
                    self.assertEqual(environment[marker], '/private/snapshot.sock')
                    self.assertEqual(environment['PATH'], '/task/bin')
                    self.assertEqual(environment['HTTP_PROXY'], 'http://new-relay')
                    self.assertEqual(json.loads(environment['ASB_GUEST_AGENT_REQUEST'])['snapshot_private_mount'], True)
                    return {'stdout':b'', 'stderr':b'', 'exit_code':0}
                metadata = {'schema_version':1, 'exit_code':0, 'tree_quiesced':True,
                            'final_response':'done', 'token_usage':{}, 'steps':None}
                task = SimpleNamespace(artifacts=root, agent_timeout=15,
                    checked=lambda *_args, **_kwargs:json.dumps(metadata).encode(),
                    _asb_refresh_endpoint_relays_before_launch=lambda:({}, {'HTTP_PROXY':'http://new-relay', 'PATH':'/base'}),
                    workspace=SimpleNamespace(container=Container(), execute=execute))
                def prepare(*_args):
                    task._asb_prepared_environment={'PATH':'/task/bin'}
                    return {'snapshot_private_mount':True}, prepared
                with patch('asb_guest.prepare_agent', side_effect=prepare):
                    execute_agent(task, {}, None, None, None)

    def test_metadata_read_uses_private_gate_only_during_snapshot_custody(self):
        for snapshot in (False, True):
            with self.subTest(snapshot=snapshot), tempfile.TemporaryDirectory() as directory:
                calls=[]
                metadata={'schema_version':1,'exit_code':0,'tree_quiesced':True,
                          'final_response':'done','token_usage':{},'steps':None}
                def checked(argv, **kwargs):
                    calls.append((argv,kwargs))
                    return json.dumps(metadata).encode()
                task=SimpleNamespace(snapshot=snapshot,tool_mode='replay',artifacts=Path(directory),agent_timeout=15,
                    checked=checked,workspace=SimpleNamespace(container=Container(),
                    execute=lambda *_args,**_kwargs:{'stdout':b'','stderr':b'','exit_code':0}))
                with patch('asb_guest.prepare_agent',return_value=({},{})), \
                     patch('asb_guest.isolate_snapshot_replay_network'):
                    result=execute_agent(task,{},None,None,None)
                self.assertEqual(result['metadata']['exit_code'],0)
                self.assertEqual(len(calls),1)
                self.assertEqual(calls[0][0],['cat','/opt/asb-private/attempt/agent-result.json'])
                self.assertEqual(calls[0][1].get('private_gate',False),snapshot)

    def test_snapshot_relay_failure_after_sealing_does_not_refresh(self):
        with tempfile.TemporaryDirectory() as directory:
            calls=[]
            relay=SimpleNamespace(check=lambda:(_ for _ in ()).throw(ExecutionError('relay stopped')))
            def prepare(_task,_request,_cancelled,_resources,relays,_budget,_stage):
                relays.append(relay)
                return {},{}
            task=SimpleNamespace(snapshot=True,tool_mode='record',artifacts=Path(directory),agent_timeout=15,
                _asb_refresh_endpoint_relays_before_launch=lambda:calls.append('refresh'),
                workspace=SimpleNamespace(container=Container(),execute=lambda *_a,**_k:self.fail('launched')))
            with patch('asb_guest.prepare_agent',side_effect=prepare):
                with self.assertRaisesRegex(ExecutionError,'relay stopped'):
                    execute_agent(task,{},None,None,None)
            self.assertEqual(calls,[])

    def test_snapshot_replay_network_diagnostics_do_not_change_execution(self):
        for failing in (False, True):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as directory:
                calls = []
                supervisor = SimpleNamespace(check=lambda: None, command=['docker'])
                def execute(_argv, **options):
                    options['before_resume']({'namespace_pid': 5})
                    return {'stdout': b'', 'stderr': b'', 'exit_code': 0}
                def finish():
                    calls.append('finish')
                    if failing:
                        raise RuntimeError('diagnostics unavailable')
                def prepare(*_args):
                    task._asb_snapshot_supervisor = supervisor
                    return {}, {}
                task = SimpleNamespace(snapshot=True, tool_mode='replay', artifacts=Path(directory),
                    agent_timeout=15, checked=lambda *_a, **_k: b'{"exit_code":0,"tree_quiesced":true}',
                    workspace=SimpleNamespace(container=Container(), execute=execute))
                with patch('asb_guest.prepare_agent', side_effect=prepare), \
                     patch('asb_guest.isolate_snapshot_replay_network'), \
                     patch('asb_guest.ReplayNetworkEvidence', return_value=SimpleNamespace(finish=finish)) as observer:
                    result = execute_agent(task, {}, None, None, None)
                self.assertEqual(result['exit_code'], 0)
                self.assertEqual(calls, ['finish'])
                self.assertEqual(observer.call_args.args[2], ['docker'])

    def test_dead_snapshot_custody_stops_before_agent_launch(self):
        for failing_check in (1, 2):
            with self.subTest(failing_check=failing_check), tempfile.TemporaryDirectory() as directory:
                checks = []
                def check():
                    checks.append('check')
                    if len(checks) == failing_check:
                        raise ExecutionError('snapshot custody was interrupted')
                def execute(_argv, **options):
                    options['before_resume']({'namespace_pid': 5})
                    self.fail('an interrupted snapshot must not resume the agent')
                task = SimpleNamespace(artifacts=Path(directory), agent_timeout=15,
                    workspace=SimpleNamespace(container=Container(), execute=execute))
                def prepare(*_args):
                    task._asb_snapshot_supervisor=SimpleNamespace(check=check)
                    return {}, {}
                with patch('asb_guest.prepare_agent', side_effect=prepare):
                    with self.assertRaisesRegex(ExecutionError, 'custody was interrupted'):
                        execute_agent(task, {}, None, None, None)
                self.assertEqual(len(checks), failing_check)

    def test_owned_service_handoff_uses_guest_metadata_without_reset_or_duplicate_end(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            controller = os.stat("/proc/self/ns/pid").st_ino
            container = SimpleNamespace(
                attrs={"Config":{"Labels":{"asb.owner":"asb", "asb.attempt":"owned"}}, "HostConfig":{"PidMode":"private"}},
                reload=lambda:None,
                exec_run=lambda argv:SimpleNamespace(exit_code=0, output=str(controller+1).encode()))
            calls, ends = [], []
            def execute(_argv, **options):
                request = json.loads(options["environment"]["ASB_GUEST_AGENT_REQUEST"])
                self.assertEqual(request["workload_owner"], options["workload_owner"])
                self.assertNotEqual(request["workload_owner"]["guest_namespace"], controller)
                result = {"stdout":b"", "stderr":b"", "exit_code":0, "elapsed_seconds":.123,
                    "workload_processes_retained":True, "metadata":{
                        "workload_owner":request["workload_owner"], "tree_quiesced":False}}
                options["on_execution_end"](dict(result))
                calls.append(options)
                return result
            def forbidden(*_args, **_kwargs):
                raise AssertionError("confirmed service handoff must not reset the container or reread unbound metadata")
            task = SimpleNamespace(artifacts=Path(directory), agent_timeout=5, checked=forbidden,
                workspace=SimpleNamespace(attempt="owned", container=container, execute=execute, quiesce_unconfirmed_agent=forbidden))
            with patch("asb_guest.prepare_agent", return_value=({"process_lifetime":"through-evaluation"}, {})):
                result = execute_agent(task, {}, None, None, None, on_ended=ends.append)
            self.assertTrue(result["workload_processes_retained"])
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(ends), 1)
            self.assertEqual(json.loads((task.artifacts / "execution.json").read_text())["agent_tree_cleanup"],
                             "delegated-owned-workload")

    def test_shared_or_unowned_namespace_cannot_retain_services(self):
        import os
        for mode, owner, namespace in [("host", "asb", 99), ("private", "foreign", 99),
                                        ("private", "asb", os.stat("/proc/self/ns/pid").st_ino)]:
            with self.subTest(mode=mode, owner=owner), tempfile.TemporaryDirectory() as directory:
                container = SimpleNamespace(
                    attrs={"Config":{"Labels":{"asb.owner":owner,"asb.attempt":"owned"}}, "HostConfig":{"PidMode":mode}},
                    reload=lambda:None,
                    exec_run=lambda argv:SimpleNamespace(exit_code=0, output=str(namespace).encode()))
                def forbidden(*_args, **_kwargs):
                    raise AssertionError("invalid lifetime launched a client")
                task = SimpleNamespace(artifacts=Path(directory), workspace=SimpleNamespace(
                    attempt="owned", container=container, execute=forbidden))
                with patch("asb_guest.prepare_agent", return_value=({"process_lifetime":"through-evaluation"}, {})):
                    with self.assertRaises(ExecutionError):
                        execute_agent(task, {}, None, None, None)
                self.assertFalse((task.artifacts / "execution.json").exists())

    def test_unconfirmed_tree_cannot_publish_a_result_when_container_reset_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def unavailable(_argv, **_kwargs):
                raise ExecutionError("guest result is missing")
            def failed_reset():
                raise ExecutionError("could not confirm stopped agent tree")
            task = SimpleNamespace(artifacts=root, agent_timeout=15, checked=unavailable,
                workspace=SimpleNamespace(container=Container(), quiesce_unconfirmed_agent=failed_reset,
                    execute=lambda *_args, **_kwargs: {"stdout":b"", "stderr":b"", "exit_code":2}))
            with patch("asb_guest.prepare_agent", return_value=({}, {})):
                with self.assertRaisesRegex(ExecutionError, "confirm stopped"):
                    execute_agent(task, {}, None, None, None)
            self.assertFalse((root / "execution.json").exists())

    def test_missing_first_result_keeps_nonretained_workspace_eligible_after_confirmed_reset(self):
        # Production guest fallback with a fake task's consuming grader seam;
        # no Docker daemon, original SDK verifier or live provider.
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            def unavailable(_argv, **_kwargs):
                raise ExecutionError("first result publication unavailable")
            def execute(*_args, **_kwargs):
                calls.append("client")
                return {"stdout":b"", "stderr":b"", "exit_code":1}
            task = SimpleNamespace(artifacts=Path(directory), agent_timeout=15,
                checked=unavailable, workspace=SimpleNamespace(container=Container(),
                    execute=execute, quiesce_unconfirmed_agent=lambda:calls.append("confirmed-reset")),
                evaluate=lambda:calls.append("grade"))
            with patch("asb_guest.prepare_agent", return_value=({}, {})):
                result = execute_agent(task, {}, None, None, None)
            self.assertTrue(result["metadata"]["tree_quiesced"])
            self.assertIsNone(result["metadata"]["final_response"])
            self.assertEqual(result["metadata"]["token_usage"], {})
            task.evaluate()
            self.assertEqual(calls, ["client", "confirmed-reset", "grade"])

    def test_snapshot_reset_interrupts_custody_and_preserves_agent_outcome(self):
        from asb_snapshot_control import settle_on_exit
        for exit_code, timed_out, cancelled, cleanup_fails in ((1, False, False, False),
                                                                (0, False, False, False),
                                                                (1, True, False, False),
                                                                (1, False, True, False),
                                                                (1, False, False, True)):
            with self.subTest(exit_code=exit_code, timeout=timed_out, cancelled=cancelled, cleanup_fails=cleanup_fails), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                calls = []
                def interrupt():
                    calls.append('interrupt')
                    if cleanup_fails:
                        raise RuntimeError('custodian cleanup failed')
                supervisor = SimpleNamespace(check=lambda:None, interrupt=interrupt,
                    close=lambda:calls.append('normal-close'))
                def prepare(task, _request, _cancelled, resources, *_args):
                    task._asb_snapshot_supervisor = supervisor
                    resources.push(lambda kind, error, trace: settle_on_exit(supervisor, kind, error, trace))
                    return {}, {}
                def execute(_argv, **options):
                    options['on_output']('stderr', b'provider rejected the request')
                    return {'stdout':b'', 'stderr':b'', 'exit_code':exit_code,
                            'timed_out':timed_out, 'cancelled':cancelled}
                def unavailable(*_args, **_kwargs):
                    raise ExecutionError('guest result unavailable')
                task = SimpleNamespace(snapshot=True, tool_mode='record', artifacts=root, agent_timeout=15,
                    checked=unavailable, workspace=SimpleNamespace(container=Container(), execute=execute,
                        quiesce_unconfirmed_agent=lambda:calls.append('reset')))
                with patch('asb_guest.prepare_agent', side_effect=prepare):
                    with self.assertRaises(ExecutionError) as caught:
                        execute_agent(task, {}, None, None, None)
                message = str(caught.exception)
                self.assertIn('attempt remains incomplete', message)
                self.assertIn('timed out' if timed_out else 'was cancelled' if cancelled else f'reported exit code {exit_code}; agent completion was not confirmed', message)
                self.assertIn('guest-error-stderr.log', message)
                self.assertEqual('cleanup also failed' in message, cleanup_fails)
                self.assertEqual(calls, ['reset', 'interrupt'])
                self.assertEqual((root/'guest-error-stderr.log').read_bytes(), b'provider rejected the request')
                observation = json.loads((root/'execution.json').read_text())
                self.assertEqual(observation['agent_tree_cleanup'], 'owned-container-reset')
                self.assertEqual(observation['timed_out'], timed_out)
                self.assertEqual(observation['cancelled'], cancelled)
                self.assertFalse((root/'snapshot-streams.tar').exists())

    def test_snapshot_confirmed_tree_still_closes_normally(self):
        from asb_snapshot_control import settle_on_exit
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            supervisor = SimpleNamespace(check=lambda:None, interrupt=lambda:calls.append('interrupt'),
                                         close=lambda:calls.append('close'))
            def prepare(task, _request, _cancelled, resources, *_args):
                task._asb_snapshot_supervisor = supervisor
                resources.push(lambda kind, error, trace: settle_on_exit(supervisor, kind, error, trace))
                return {}, {}
            task = SimpleNamespace(snapshot=True, tool_mode='record', artifacts=Path(directory), agent_timeout=15,
                checked=lambda *_args, **_kwargs: b'{"exit_code":0,"tree_quiesced":true}',
                workspace=SimpleNamespace(container=Container(),
                    execute=lambda *_args, **_kwargs:{'stdout':b'', 'stderr':b'', 'exit_code':0},
                    quiesce_unconfirmed_agent=lambda:calls.append('reset')))
            with patch('asb_guest.prepare_agent', side_effect=prepare):
                result = execute_agent(task, {}, None, None, None)
            self.assertEqual(result['exit_code'], 0)
            self.assertEqual(calls, ['close'])

    def test_missing_guest_result_preserves_bounded_stderr_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); forwarded=[]
            def unavailable(_argv, **_kwargs):
                raise ExecutionError('result unavailable')
            def execute(_argv, **options):
                options['on_output']('stderr', b'x'*(256*1024))
                options['on_output']('stderr', b'actual guest error')
                return {'stdout':b'', 'stderr':b'x', 'exit_code':1}
            task=SimpleNamespace(artifacts=root,agent_timeout=15,checked=unavailable,
                workspace=SimpleNamespace(container=Container(),execute=execute,
                    quiesce_unconfirmed_agent=lambda:None))
            with patch('asb_guest.prepare_agent',return_value=({},{})):
                execute_agent(task,{},None,lambda stream,chunk:forwarded.append((stream,len(chunk))),None)
            path=root/'guest-error-stderr.log'
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(path.stat().st_size,256*1024)
            self.assertTrue(path.read_bytes().endswith(b'actual guest error'))
            self.assertEqual(len(forwarded),2)
            self.assertEqual(json.loads((root/'execution.json').read_text())['guest_error_log'],path.name)

    def test_failed_guest_with_valid_metadata_preserves_bounded_output_tails(self):
        for code in (0,1):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                def execute(_argv, **options):
                    options['on_output']('stdout',b'x'*(256*1024)+b'important stdout')
                    options['on_output']('stderr',b'important stderr')
                    return {'stdout':b'', 'stderr':b'', 'exit_code':code}
                metadata={'schema_version':1,'exit_code':code,'tree_quiesced':True,
                          'final_response':None,'token_usage':{},'steps':None}
                task=SimpleNamespace(artifacts=root,agent_timeout=15,
                    checked=lambda *_args,**_kwargs:json.dumps(metadata).encode(),
                    workspace=SimpleNamespace(container=Container(),execute=execute))
                with patch('asb_guest.prepare_agent',return_value=({},{})):
                    execute_agent(task,{},None,None,None)
                for stream in ('stdout','stderr'):
                    path=root/f'guest-error-{stream}.log'
                    self.assertEqual(path.exists(),code != 0)
                    if code:
                        self.assertEqual(path.stat().st_mode & 0o777,0o600)
                        self.assertLessEqual(path.stat().st_size,256*1024)
                        self.assertTrue(path.read_bytes().endswith(f'important {stream}'.encode()))

    def test_local_forwarding_precedes_install_and_is_closed_on_install_failure_or_success(self):
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / ".asb").mkdir()
                (root / ".asb/project.toml").write_text("tools_dir='tools'\n")
                binary = root / "asb"
                binary.write_bytes(elf())
                container = Container()
                container.id = "owned-container-fixture"
                container.exec_run = lambda _: SimpleNamespace(exit_code=1)
                calls, resources = [], []
                class Relay:
                    ports = (10001, 10002)
                    closed = False
                    def __init__(self, targets, command, cancellation, diagnostic_path, process_start):
                        self.targets = targets
                        self.cancellation = cancellation
                        self.diagnostic_path = diagnostic_path
                        self.process_start = process_start
                        self.process = process_start(["relay-fixture"])
                        self.ready_outside_serialized_start = not active[0]
                        self.stop = threading.Event()
                        if not resources:
                            self.stop.set()
                        resources.append(self)
                    def close(self):
                        self.closed = True
                    def check(self):
                        if self.closed:
                            raise ExecutionError("relay closed")
                def execute(argv, **options):
                    self.assertFalse(resources[-1].closed)
                    self.assertEqual(options["environment"]["HTTP_PROXY"], "http://localhost:10002")
                    calls.append((argv, options))
                    return {"stdout":b"", "stderr":b"", "exit_code":1 if failure else 0,
                            "timed_out":False, "cancelled":False}
                def checked(argv, **_options):
                    return json.dumps({"schema_version":1,"exit_code":0,"final_response":"done",
                                       "token_usage":{},"steps":None,"tree_quiesced":True}).encode() if argv[0] == "cat" else b""
                task = SimpleNamespace(workspace=SimpleNamespace(container=container, execute=execute),
                                       artifacts=root, checked=checked)
                request = {"binary":str(binary),"project_root":str(root),"tools_root":str(root/"tools"),
                    "project_configuration":"tools_dir='tools'\n[proxy]\nhttp='http://localhost:3128'\n",
                    "environment":{"HTTP_PROXY":"http://localhost:3128"},
                    "bootstrap":{"runtime_tools":[],"assets":[]},
                    "request":{"config":{"agent":"pi"},"connection":{"base_url":"http://localhost:8000/v1"}}}
                sections = []
                active = [False]
                @contextmanager
                def serialized(aborted):
                    sections.append(aborted)
                    self.assertFalse(aborted())
                    active[0] = True
                    try:
                        yield
                    finally:
                        active[0] = False
                with patch("asb_guest.HostRelay", Relay), \
                     patch("asb_guest._gate_resume_section", side_effect=serialized), \
                     patch("asb_guest.subprocess.Popen", return_value=object()), \
                     patch("asb_docker.docker_command", return_value=["docker-fixture"]):
                    if failure:
                        with self.assertRaises(ExecutionError):
                            execute_agent(task,request,None,None,None)
                    else:
                        execute_agent(task,request,None,None,None)
                self.assertTrue(all(relay.closed for relay in resources))
                self.assertEqual(len(resources), 1 if failure else 2)
                self.assertEqual(len(sections), 1 if failure else 2)
                self.assertTrue(resources[-1].ready_outside_serialized_start)
                self.assertEqual(resources[-1].targets, [("localhost",8000),("localhost",3128)])
                self.assertIsNone(resources[-1].cancellation)
                self.assertEqual(resources[-1].diagnostic_path, root / "endpoint-relay-0.json")
                project = next(data for destination,name,data in container.files
                               if destination == "/opt/asb-project/.asb" and name == "project.toml")
                self.assertIn(b"http://localhost:10002",project)
                if not failure:
                    guest = json.loads(calls[-1][1]["environment"]["ASB_GUEST_AGENT_REQUEST"])
                    self.assertEqual(guest["connection"]["base_url"],"http://localhost:10001/v1")

    def test_declared_assets_and_runtime_order_do_not_depend_on_agent_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root/"tools"
            source = tools/"example/cache/package.tar.gz"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"public pinned distribution fixture")
            container = Container()
            calls = []
            task = SimpleNamespace(workspace=SimpleNamespace(container=container),artifacts=root,
                                   checked=lambda argv:calls.append(argv))
            plan = {"runtime_tools":["example-runtime"],"assets":[{"source":str(source),"target":"example/cache/package.tar.gz"}]}
            self.assertEqual(stage_bootstrap(task,plan,tools),(["example-runtime"],[]))
            self.assertEqual(container.files,[("/opt/asb-project/.asb-tools","example/cache/package.tar.gz",source.read_bytes())])
            receipt = json.loads((root/"bootstrap.json").read_text())
            self.assertNotIn(str(root),json.dumps(receipt))
            self.assertEqual(receipt["assets"][0]["bytes"],len(source.read_bytes()))

    def test_native_executable_is_staged_with_loader_and_skips_guest_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); tools = root/'tools'; source=tools/'example/bin/example'
            source.parent.mkdir(parents=True); source.write_bytes(b'native fixture')
            container=Container(); calls=[]
            task=SimpleNamespace(workspace=SimpleNamespace(container=container),artifacts=root,
                                 checked=lambda argv:calls.append(argv))
            files=[('tools/example/example',b'loader wrapper',0o755),('tools/example/bin/example',b'native fixture',0o755)]
            receipt={'files':[{'name':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data,_ in files]}
            asset={'source':str(source),'target':'example/bin/example','native_executable':True}
            with patch('asb_guest.bundle_tool',return_value=(files,receipt)):
                runtimes,native=stage_bootstrap(task,{'runtime_tools':[],'assets':[asset]},tools)
            self.assertEqual((runtimes,native),([],['example']))
            launcher=next(data for destination,name,data in container.files if name=='example/bin/example')
            self.assertIn(b'/example/native-runtime/tools/example/example',launcher)
            evidence=json.loads((root/'bootstrap.json').read_text())
            self.assertEqual(evidence['native_executables'][0]['files'],receipt['files'])
            self.assertNotIn(str(root),json.dumps(evidence))

            untouched=Container()
            task.workspace.container=untouched
            with patch('asb_guest.bundle_tool',return_value=(files,receipt)), self.assertRaises(ExecutionError):
                stage_bootstrap(task,{'runtime_tools':[],'assets':[asset,{'source':str(source),'target':'../escape'}]},tools)
            self.assertEqual(untouched.files,[])

    def test_bootstrap_rejects_escape_symlinks_duplicate_targets_and_invalid_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root/"tools"
            tools.mkdir()
            source = tools/"package"
            source.write_bytes(b"fixture")
            link = tools/"link"
            link.symlink_to(source)
            external = root/"private"
            external.write_bytes(b"must-not-be-staged")
            assets = [{"source":str(source),"target":"../escape"},{"source":str(source),"target":"/escape"},
                      {"source":str(external),"target":"package"},{"source":str(link),"target":"package"},
                      {"source":str(source),"target":"package","native_executable":True},
                      {"source":str(source),"target":"package","native_executable":"yes"}]
            for asset in assets:
                container = Container()
                task = SimpleNamespace(workspace=SimpleNamespace(container=container),artifacts=root,checked=lambda _:None)
                with self.subTest(asset=asset),self.assertRaises(ExecutionError):
                    stage_bootstrap(task,{"runtime_tools":[],"assets":[asset]},tools)
                self.assertEqual(container.files,[])
            valid = {"source":str(source),"target":"package"}
            for plan in [{"runtime_tools":[],"assets":[valid,valid]},
                         {"runtime_tools":["runtime","runtime"],"assets":[]},
                         {"runtime_tools":["../bad"],"assets":[]},
                         {"runtime_tools":[],"assets":[],"public_package_cache":"not-a-boolean"}, {}]:
                with self.assertRaises(ExecutionError):
                    stage_bootstrap(task,plan,tools)

    def test_runtime_parser_accepts_static_elf_and_rejects_malformed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "asb"
            binary.write_bytes(elf())
            self.assertEqual(inspect_elf(binary),(elf(),62,None))
            for invalid in [elf(True), b"#!/bin/sh\n", elf()[:100]]:
                binary.write_bytes(invalid)
                with self.assertRaises(ExecutionError):
                    inspect_elf(binary)

    def test_registry_cache_with_credentials_is_never_staged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = root / ".asb-cache/npm/_cacache/index-v5"
            cache.mkdir(parents=True)
            (cache / "entry").write_text('hash\t' + json.dumps({"metadata":{"reqHeaders":{"Authorization":"private-fixture"}}}))
            container = Container()
            stage_public_cache(container, root)
            self.assertEqual(container.files, [])
            (cache / "entry").write_text('hash\t' + json.dumps({"metadata":{"reqHeaders":{}}}))
            stage_public_cache(container, root)
            self.assertTrue(any(name == "npm/_cacache/index-v5/entry" for _, name, _ in container.files))

    def test_npm_package_tree_is_bounded_selected_and_never_a_host_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "tools"
            archive = tools / "cline/cache/guest-node-modules.tar"
            archive.parent.mkdir(parents=True)
            with tarfile.open(archive, "w") as output:
                directory_member = tarfile.TarInfo("node_modules/.bin")
                directory_member.type = tarfile.DIRTYPE
                output.addfile(directory_member)
                payload = b"#!/bin/sh\nexit 0\n"
                target = tarfile.TarInfo("node_modules/@cline/cli-linux-x64/bin/cline")
                target.mode = 0o755
                target.size = len(payload)
                output.addfile(target, io.BytesIO(payload))
                launcher = tarfile.TarInfo("node_modules/.bin/cline")
                launcher.type = tarfile.SYMTYPE
                launcher.linkname = "../@cline/cli-linux-x64/bin/cline"
                output.addfile(launcher)
                postinstall = tarfile.TarInfo("node_modules/cline/bin/.cline")
                postinstall.type = tarfile.LNKTYPE
                postinstall.linkname = "node_modules/@cline/cli-linux-x64/bin/cline"
                output.addfile(postinstall)
            container = Container()
            checked = []
            task = SimpleNamespace(workspace=SimpleNamespace(container=container), artifacts=root,
                                   checked=lambda argv: checked.append(argv))
            tree = {"source":str(archive), "target":"cline", "executable":"cline"}
            stage_npm_package_tree(task, tree, tools, "cline")
            self.assertEqual(checked, [
                ["mkdir", "-p", "/opt/asb-project/.asb-tools/cline"],
                ["test", "-x", "/opt/asb-project/.asb-tools/cline/node_modules/.bin/cline"],
            ])
            self.assertTrue(any(destination == "/opt/asb-project/.asb-tools/cline"
                                and name == "node_modules/.bin/cline"
                                for destination,name,_ in container.files))
            receipt = json.loads((root / "npm-package-tree.json").read_text())
            self.assertEqual(receipt["target"], "cline")
            self.assertNotIn(str(tools), json.dumps(receipt))
            with self.assertRaises(ExecutionError):
                stage_npm_package_tree(task, tree, tools, "other-agent")

    def test_npm_package_tree_accepts_larger_payload_and_enforces_unpacked_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "tools"
            archive = tools / "opencode/cache/guest-node-modules.tar"
            archive.parent.mkdir(parents=True)
            with tarfile.open(archive, "w") as output:
                payload = b"x" * 600
                member = tarfile.TarInfo("node_modules/example/payload")
                member.size = len(payload)
                output.addfile(member, io.BytesIO(payload))
            task = SimpleNamespace(workspace=SimpleNamespace(container=Container()),
                                   checked=lambda argv: None, artifacts=root)
            tree = {"source": str(archive), "target": "opencode", "executable": "opencode"}
            with patch("asb_guest.NPM_TREE_UNPACKED_LIMIT", 1024):
                stage_npm_package_tree(task, tree, tools, "opencode")
            with patch("asb_guest.NPM_TREE_UNPACKED_LIMIT", 512):
                with self.assertRaisesRegex(ExecutionError, "unpacked bound"):
                    stage_npm_package_tree(task, tree, tools, "opencode")

    def test_python_package_tree_stages_only_selected_bounded_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "tools"
            cache = tools / "openjiuwen/cache"
            cache.mkdir(parents=True)
            runtime, packages = cache / "runtime.tar.gz", cache / "packages.tar.gz"
            for path, name in [(runtime, "cpython/bin/python3.12"), (packages, "bin/openjiuwen")]:
                with tarfile.open(path, "w:gz") as archive:
                    payload = b"fixture"
                    entry = tarfile.TarInfo(name)
                    entry.size, entry.mode = len(payload), 0o755
                    archive.addfile(entry, io.BytesIO(payload))
            container, calls = Container(), []
            task = SimpleNamespace(workspace=SimpleNamespace(container=container, image_identity={"architecture":"amd64"}), checked=lambda argv: calls.append(argv))
            tree = {"runtime":str(runtime), "packages":str(packages), "runtime_name":"cpython",
                    "version":"3.12", "architecture":"amd64", "target":"openjiuwen", "executable":"openjiuwen"}
            stage_python_package_tree(task, tree, tools, "openjiuwen")
            self.assertEqual(len(container.files), 2)
            self.assertTrue(any("--without-pip" in call for call in calls))
            with self.assertRaises(ExecutionError):
                stage_python_package_tree(task, tree, tools, "other")
            with self.assertRaises(ExecutionError):
                stage_python_package_tree(task, dict(tree, architecture="arm64"), tools, "openjiuwen")
            with tarfile.open(packages, "w:gz") as archive:
                entry = tarfile.TarInfo("bin/escape")
                entry.type, entry.linkname = tarfile.SYMTYPE, "../../outside"
                archive.addfile(entry)
            with self.assertRaisesRegex(ExecutionError, "escaping link"):
                stage_python_package_tree(task, tree, tools, "openjiuwen")

    def test_bootstrap_uses_exact_selected_tool_and_private_request_not_argv(self):
        for timed_out, measured, confirmed in [(False, False, True), (True, False, False), (False, True, True), (False, False, False)]:
            with self.subTest(timed_out=timed_out, measured=measured), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / ".asb").mkdir()
                (root / ".asb/project.toml").write_text("tools_dir='tools'\n")
                binary = root / "asb"
                binary.write_bytes(elf())
                container = Container()
                calls = []
                probes, attached = [], []
                def probe(argv):
                    probes.append(argv)
                    return SimpleNamespace(exit_code=0, output=b'{"namespace_pid":42,"start_time_ticks":123,"boot_id":"fixture"}')
                container.exec_run = probe

                def execute(argv, **options):
                    calls.append((argv, options))
                    if argv[-1] == "__asb-agent":
                        options["before_resume"]({"namespace_pid":42})
                    return {"stdout":b"out", "stderr":b"err", "exit_code":124 if timed_out and argv[-1] == "__asb-agent" else 0,
                            "timed_out":timed_out and argv[-1] == "__asb-agent", "cancelled":False}

                def checked(argv, **_options):
                    if argv[0] == "cat":
                        if timed_out:
                            raise ExecutionError("no completed metadata")
                        return json.dumps({"schema_version":1,"exit_code":0,"final_response":"done", "token_usage":{},"steps":None,
                                           "tree_quiesced":confirmed}).encode()
                    return b""

                resets = []
                task = SimpleNamespace(workspace=SimpleNamespace(container=container, execute=execute,
                                       quiesce_unconfirmed_agent=lambda:resets.append("stopped")),
                                       artifacts=root, checked=checked, agent_timeout=1234)
                request = {"binary":str(binary), "project_root":str(root), "tools_root":str(root / "tools"),
                           "measure_target":measured,
                           "bootstrap":{"runtime_tools":["node"],"assets":[]},
                           "request":{"config":{"agent":"pi"},"connection":{"credential":"private-fixture"}}}
                ended = []
                result = execute_agent(task, request, attached.append, lambda *_: None, None,
                                       on_ended=lambda result: ended.append(result["exit_code"]))
                self.assertEqual(resets, [] if confirmed else ["stopped"])
                self.assertTrue(result["metadata"]["tree_quiesced"])
                journal = json.loads((root / "execution.json").read_text())
                self.assertEqual(journal["agent_tree_cleanup"], "supervisor-confirmed" if confirmed else "owned-container-reset")
                self.assertEqual([call[0][-1] for call in calls], ["node", "pi", "__asb-agent"])
                self.assertNotIn("private-fixture", repr([call[0] for call in calls]))
                private = calls[-1][1]["environment"]["ASB_GUEST_AGENT_REQUEST"]
                self.assertEqual(json.loads(private)["connection"]["credential"], "private-fixture")
                self.assertEqual(json.loads(private)["timeout_seconds"], 1234)
                self.assertEqual(calls[-1][1]["timeout"], 1234)
                self.assertEqual(calls[-1][1]["gate"], "application")
                self.assertEqual(calls[-1][1]["preparation_timeout"], 90)
                self.assertEqual(ended, [124 if timed_out else 0])
                self.assertEqual(len(probes), int(measured))
                self.assertEqual(len(attached), 1)
                if measured:
                    self.assertEqual(probes[0], ["/opt/asb-runtime/asb", "__asb-target", "42"])
                    self.assertEqual(attached[0]["process_identity"]["start_time_ticks"], 123)
                self.assertIsNone(result["metadata"]["token_usage"].get("total_tokens"))
                self.assertEqual(result["metadata"]["exit_code"], 124 if timed_out else 0)
                self.assertEqual(result["metadata"].get("execution_failure"),
                                 "agent execution exceeded its time budget" if timed_out else None)


if __name__ == "__main__":
    unittest.main()
