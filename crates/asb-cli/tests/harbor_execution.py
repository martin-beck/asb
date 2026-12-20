"""Offline Harbor adapter contracts; no installed SDK, daemon or provider."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parents[1] / "assets/benchmarks"))
import asb_harbor as subject
from asb_execution import ExecutionError


class HarborTests(unittest.TestCase):
    def test_retained_snapshot_cleanup_follows_stopping_before_removing_task(self):
        with tempfile.TemporaryDirectory() as directory:
            task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
            task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
            calls = []
            class Environment:
                async def prepare_logs_for_host(self):calls.append("logs")
                async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
            task.environment = Environment()
            task._retained_snapshot = SimpleNamespace(finish_retained=lambda:calls.append("snapshot"))
            task.client.containers.list.return_value = []
            task.__exit__(None,None,None)
            self.assertEqual(calls,["logs","stop","snapshot","down"])

    def test_retained_snapshot_cleanup_failure_does_not_remove_task(self):
        with tempfile.TemporaryDirectory() as directory:
            task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
            task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
            calls = []
            class Environment:
                async def prepare_logs_for_host(self):pass
                async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
            task.environment = Environment()
            task._retained_snapshot = SimpleNamespace(finish_retained=Mock(side_effect=ExecutionError("custody failed")))
            with self.assertRaisesRegex(ExecutionError,"custody failed"):task.__exit__(None,None,None)
            self.assertEqual(calls,["stop"])
            self.assertEqual(task.workspace.cleanup_status,"cleanup_failed")

    def test_retained_legacy_entry_keeps_stopped_owned_container(self):
        for with_journal in (True,False):
            with self.subTest(with_journal=with_journal), tempfile.TemporaryDirectory() as directory:
                task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
                container=object()
                task.workspace = SimpleNamespace(container=container,cleanup_status="pending",join_held_executions=Mock())
                calls = []
                class Environment:
                    async def prepare_logs_for_host(self):calls.append("logs")
                    async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
                task.environment = Environment()
                task._retained_snapshot = SimpleNamespace(
                    finish_retained=lambda:calls.append("snapshot"),legacy_root_preservation_required=True)
                task.journal = (SimpleNamespace(preserve=lambda _client:calls.append("preserve"),close=lambda:None)
                                if with_journal else None)
                if with_journal:
                    task.__exit__(None,None,None)
                    self.assertEqual(calls,["logs","stop","snapshot","preserve"])
                    self.assertEqual(task.workspace.cleanup_status,"stopped-preserved")
                else:
                    with self.assertRaisesRegex(ExecutionError,"container to be preserved"):
                        task.__exit__(None,None,None)
                    self.assertEqual(calls,["logs","stop","snapshot"])
                    self.assertEqual(task.workspace.cleanup_status,"cleanup_failed")
                self.assertIs(task.workspace.container,container)

    def test_retained_legacy_preservation_failure_does_not_remove_container(self):
        with tempfile.TemporaryDirectory() as directory:
            task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
            task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
            calls = []
            class Environment:
                async def prepare_logs_for_host(self):pass
                async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
            task.environment = Environment()
            task._retained_snapshot = SimpleNamespace(finish_retained=lambda:None,
                legacy_root_preservation_required=True)
            task.journal = SimpleNamespace(preserve=Mock(side_effect=ExecutionError("preservation failed")),close=lambda:None)
            with self.assertRaisesRegex(ExecutionError,"preservation failed"):
                task.__exit__(None,None,None)
            self.assertEqual(calls,["stop"])
            self.assertEqual(task.workspace.cleanup_status,"cleanup_failed")

    def test_ambiguous_legacy_prepare_blocks_explicit_close_removal(self):
        for with_journal in (True,False):
            with self.subTest(with_journal=with_journal), tempfile.TemporaryDirectory() as directory:
                task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
                task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
                task._asb_legacy_root_ambiguous='.asb-legacy-'+'a'*32
                calls=[]
                class Environment:
                    async def prepare_logs_for_host(self):calls.append('logs')
                    async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
                task.environment=Environment()
                task.journal=(SimpleNamespace(preserve=lambda _client:calls.append('preserve'),close=lambda:None)
                              if with_journal else None)
                if with_journal:
                    task.__exit__(None,None,None)
                    self.assertEqual(calls,['logs','preserve'])
                    self.assertEqual(task.workspace.cleanup_status,'stopped-preserved')
                else:
                    with self.assertRaisesRegex(ExecutionError,'container to be preserved'):
                        task.__exit__(None,None,None)
                    self.assertEqual(calls,['logs'])
                    self.assertEqual(task.workspace.cleanup_status,'cleanup_failed')

    def test_prepare_receipt_failures_preserve_on_production_close(self):
        import asb_snapshot_control
        for outcome in ('transport','nonzero','malformed'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                task=subject.HarborTask(Mock(),"catalog","instance",Path(directory))
                calls=[]
                class Environment:
                    async def prepare_logs_for_host(self):calls.append('logs')
                    async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
                task.environment=Environment()
                task.workspace=SimpleNamespace(container=object(),cleanup_status='pending',join_held_executions=Mock())
                task.journal=SimpleNamespace(preserve=lambda _client:calls.append('preserve'),close=lambda:None)
                isolated=object.__new__(asb_snapshot_control.IsolatedSnapshot)
                isolated.python='/private/python';isolated.legacy_root=None;isolated.task=task
                def execute(_args,**_kwargs):
                    if outcome == 'transport':raise OSError('fixture transport lost')
                    return SimpleNamespace(exit_code=int(outcome == 'nonzero'),output=b'not-json')
                with patch.object(isolated,'_check_generation'):
                    with self.assertRaises((ExecutionError,OSError)):
                        isolated._prepare_legacy_root(SimpleNamespace(exec_run=execute))
                task.__exit__(None,None,None)
                self.assertEqual(calls,['logs','preserve'])
                self.assertEqual(task.workspace.cleanup_status,'stopped-preserved')

    def test_interrupted_retained_snapshot_settles_before_general_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            task = subject.HarborTask(Mock(),"catalog","instance",Path(directory))
            task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
            calls = []
            class Environment:
                async def _run_docker_compose_command(self,arguments):calls.append(arguments[0])
            task.environment = Environment()
            task._retained_snapshot = SimpleNamespace(finish_retained=lambda:calls.append("snapshot"))
            task.journal = SimpleNamespace(preserve=lambda _client:calls.append("preserve"),close=lambda:None)
            task.__exit__(RuntimeError,RuntimeError("interrupted"),None)
            self.assertEqual(calls,["stop","snapshot","preserve"])

    def test_signal_interruption_drains_sdk_operation_before_cleanup(self):
        task = subject.HarborTask(None,"catalog","instance",Path("unused"))
        self.addCleanup(task.loop.close)
        events = []
        async def operation():
            events.append("started")
            try:
                await asyncio.sleep(3600)
            finally:
                events.append("cancelled")
        real_run = task.loop.run_until_complete
        first = True
        def interrupt_once(pending):
            nonlocal first
            if first:
                first = False
                real_run(asyncio.sleep(0))
                raise InterruptedError("fixture termination signal")
            return real_run(pending)
        with patch.object(task.loop,"run_until_complete",side_effect=interrupt_once):
            with self.assertRaisesRegex(InterruptedError,"fixture termination signal"):
                task.wait(operation(),60)
        self.assertEqual(events,["started","cancelled"])
        self.assertFalse(asyncio.all_tasks(task.loop))

    def test_cleanup_is_project_scoped_and_reports_failure_truthfully(self):
        for fail in [False,True]:
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                task = subject.HarborTask(Mock(),"catalog","instance",root)
                task.workspace = SimpleNamespace(container=object(),cleanup_status="pending",join_held_executions=Mock())
                calls = []
                class Environment:
                    async def prepare_logs_for_host(self):
                        calls.append("logs")
                    async def _run_docker_compose_command(self,arguments):
                        calls.append(arguments)
                        if fail:
                            raise ExecutionError("owned project down failed")
                task.environment = Environment()
                task.client.containers.list.return_value = []
                if fail:
                    with self.assertRaisesRegex(ExecutionError,"owned project down failed"):
                        task.__exit__(None,None,None)
                else:
                    task.__exit__(None,None,None)
                    self.assertIsNone(task.workspace.container)
                expected = "cleanup_failed" if fail else "removed"
                self.assertEqual(task.workspace.cleanup_status,expected)
                self.assertEqual(json.loads((root / "task-cleanup.json").read_text())["status"],expected)
                self.assertEqual(calls,["logs",["down","--timeout","2","--volumes","--remove-orphans"]])
                self.assertTrue(task.loop.is_closed())

    def test_failed_start_removes_empty_owned_compose_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            task = subject.HarborTask(Mock(), "catalog", "instance", root)
            task.interrupted = True
            calls = []
            class Environment:
                async def _run_docker_compose_command(self, arguments):
                    calls.append(arguments)
            task.environment = Environment()
            task.journal = Mock()
            task.journal.record = {"resources":[{"kind":"networks","name":"owned"}]}
            task.client.containers.list.return_value = []

            task.__exit__(RuntimeError, RuntimeError("startup failed"), None)

            self.assertEqual(calls, [["down", "--timeout", "2", "--volumes", "--remove-orphans"]])
            task.journal.cleanup_images.assert_called_once_with(task.client)
            task.journal.preserve.assert_not_called()
            self.assertEqual(json.loads((root / "task-cleanup.json").read_text())["status"], "removed-before-agent")
            self.assertTrue(task.loop.is_closed())

    def test_predeclaration_rejection_does_not_repeat_failed_compose_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            task = subject.HarborTask(Mock(), "catalog", "instance", root)
            task.interrupted = True
            task.environment = SimpleNamespace(_run_docker_compose_command=Mock(side_effect=AssertionError("must not retry")))
            task.journal = Mock()
            task.journal.record = {"resources":[]}
            task.client.containers.list.return_value = []
            task.__exit__(RuntimeError, RuntimeError("rejected"), None)
            task.environment._run_docker_compose_command.assert_not_called()
            self.assertEqual(json.loads((root / "task-cleanup.json").read_text())["status"], "removed-before-agent")

    def test_predeclaration_rejection_never_claims_cleanup_with_existing_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            task = subject.HarborTask(Mock(), "catalog", "instance", root)
            task.interrupted = True
            task.environment = SimpleNamespace(_run_docker_compose_command=Mock())
            task.journal = Mock()
            task.journal.record = {"resources":[]}
            task.client.containers.list.return_value = [object()]
            with self.assertRaisesRegex(ExecutionError, "could not be completely removed"):
                task.__exit__(RuntimeError, RuntimeError("rejected"), None)
            self.assertEqual(json.loads((root / "task-cleanup.json").read_text())["status"], "cleanup_failed")

    def test_unavailable_prebuilt_image_uses_original_source_with_one_shared_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory)
            (public / "Dockerfile").write_text("FROM official")
            calls = []
            class Environment:
                _use_prebuilt = True
                async def start(self, force_build):
                    calls.append(("start",force_build))
                    if not force_build:
                        raise subject.ImageUnavailable("fixture unavailable image")
                async def _run_docker_compose_command(self, arguments):
                    calls.append(("compose",arguments))
            loop = asyncio.new_event_loop()
            self.addCleanup(loop.close)
            budgets = []
            def wait(operation,budget):
                budgets.append(budget)
                return loop.run_until_complete(operation)
            # Do not replace asyncio's shared monotonic clock in this test.
            with patch.object(subject,"time",SimpleNamespace(monotonic=Mock(side_effect=[10,12]))):
                result = subject.start_environment(Environment(),public,wait,600)
            self.assertEqual(result,"original-source-build-fallback")
            self.assertEqual(budgets,[600,120,598])
            self.assertEqual(calls,[("start",False),("compose",["down","--timeout","2","--volumes","--remove-orphans"]),("start",True)])
            (public / "Dockerfile").unlink()
            with self.assertRaises(subject.ImageUnavailable):
                subject.start_environment(Environment(),public,wait,600)

    def test_native_platform_unavailable_is_limited_to_image_start_or_pull(self):
        config = {"services": {"main": {"image": "example:tag"}}}
        output = ("Error response from daemon: image with reference example:tag was found "
                  "but does not provide the specified platform (linux/arm64)")
        for command in ["up", "pull"]:
            self.assertTrue(subject.unavailable_prebuilt_image(command, output, config))
        for command in ["build", "down", "config"]:
            self.assertFalse(subject.unavailable_prebuilt_image(command, output))
        self.assertFalse(subject.unavailable_prebuilt_image("up", "network unavailable"))
        self.assertFalse(subject.unavailable_prebuilt_image("up", "container crashed"))
        self.assertTrue(subject.unavailable_prebuilt_image("up", "image is missing locally and pull policy is never", config))
        self.assertFalse(subject.unavailable_prebuilt_image("build", "image is missing locally and pull policy is never"))
        compose_missing_image = (
            "Container asb-offline-review-noimage-main-1 Creating\n"
            "Error response from daemon: No such image: asb-offline-review-nonexistent:latest\n"
        )
        config = {"services": {"main": {"image": "asb-offline-review-nonexistent:latest"}}}
        self.assertTrue(subject.unavailable_prebuilt_image("up", compose_missing_image, config))
        self.assertFalse(subject.unavailable_prebuilt_image("build", compose_missing_image))
        self.assertFalse(subject.unavailable_prebuilt_image("up", "no such container: image"))
        self.assertFalse(subject.unavailable_prebuilt_image("up", output, None))

    def test_prebuilt_failure_identifies_main_without_misclassifying_sidecars(self):
        config = {"services": {"main": {"image": "official:latest", "container_name": "attempt"},
                               "sidecar": {"image": "sidecar:latest", "container_name": "attempt-sidecar"}}}
        classify = lambda output: subject.unavailable_prebuilt_image("up", output, config, "attempt")
        self.assertFalse(classify("Error response from daemon: No such image: official:latest"))
        self.assertFalse(classify("Error: container attempt-main-1: pull policy is never"))
        self.assertFalse(classify("Error response from daemon: No such image: sidecar:latest"))
        self.assertFalse(classify("Error: container attempt-sidecar-1: pull policy is never"))
        self.assertFalse(classify("Error response from daemon: No such image: unrelated:latest"))
        self.assertFalse(classify("Error: image is missing locally and pull policy is never"))
        self.assertFalse(classify("Error: attempt-sidecar-1 pull access denied for sidecar:latest"))
        self.assertFalse(classify("Error: No such image: sidecar:latest; official:latest unavailable"))
        self.assertFalse(classify("Error: container attempt: No such image: unrelated:latest"))
        self.assertFalse(classify("Error: container attempt: pull access denied for sidecar:latest"))
        self.assertFalse(classify("Error: no matching manifest for sidecar:latest (official:latest)"))
        self.assertFalse(classify("Error: no matching manifest for sidecar:latest"))
        self.assertFalse(classify("Error: no matching manifest for official:latest"))
        self.assertFalse(classify("Error: no matching manifest for unrelated:latest; official:latest unavailable"))
        shared = {"services": {"main": {"image": "shared:latest"}, "sidecar": {"image": "shared:latest"}}}
        self.assertFalse(subject.unavailable_prebuilt_image("up", "Error: No such image: shared:latest", shared))

    def test_mixed_image_failure_types_do_not_hide_sidecar_or_unknown_failure(self):
        config = {"services": {"main": {"image": "main:latest"},
                               "sidecar": {"image": "sidecar:latest"}}}
        main_missing = "Error: No such image: main:latest"
        sidecar_errors = [
            "Error: pull access denied for sidecar:latest, repository does not exist",
            "Error: image with reference sidecar:latest was found but does not provide the specified platform (linux/arm64)",
            "Error: no matching manifest for sidecar:latest",
            "Error: No such image: unrelated:latest",
        ]
        for sidecar in sidecar_errors:
            for output in (main_missing + "\n" + sidecar, sidecar + "\n" + main_missing):
                with self.subTest(output=output):
                    self.assertFalse(subject.unavailable_prebuilt_image("up", output, config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: pull access denied for main:latest", config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: attempt-sidecar-1: pull policy is never", config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: attempt-sidecar-1: no matching manifest for linux/arm64/v8",
            config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: no matching manifest for linux/arm64/v8", config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: attempt-main-1: no matching manifest for linux/arm64/v8",
            config, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image(
            "up", main_missing + "\nError: failed to resolve reference other:latest, main:latest",
            config, "attempt"))
        for diagnostic in ("pull policy is never", "failed to authorize", "manifest unknown",
                           "failed to resolve reference", "toomanyrequests"):
            with self.subTest(diagnostic=diagnostic):
                self.assertFalse(subject.unavailable_prebuilt_image(
                    "up", main_missing + "\nError: " + diagnostic, config, "attempt"))
                self.assertFalse(subject.unavailable_prebuilt_image(
                    "up", main_missing + "; " + diagnostic, config, "attempt"))
                self.assertFalse(subject.unavailable_prebuilt_image(
                    "up", main_missing + "\n" + diagnostic, config, "attempt"))
                self.assertFalse(subject.unavailable_prebuilt_image(
                    "up", main_missing + "\nError: attempt-main-1: " + diagnostic, config, "attempt"))
                self.assertFalse(subject.unavailable_prebuilt_image(
                    "up", main_missing + "\nError: attempt-sidecar-1: " + diagnostic, config, "attempt"))

    def test_platform_manifest_errors_are_not_mistaken_for_image_names(self):
        single = {"services": {"main": {"image": "myapp:latest"}}}
        multi = {"services": {"main": {"image": "myapp:latest"}, "sidecar": {"image": "other:latest"}}}
        diagnostic = "Error response from daemon: no matching manifest for linux/arm64/v8 in the manifest list entries"
        self.assertTrue(subject.unavailable_prebuilt_image("up", diagnostic, single))
        self.assertFalse(subject.unavailable_prebuilt_image("up", diagnostic, multi))
        self.assertFalse(subject.unavailable_prebuilt_image("up", diagnostic + "; other:latest failed", multi))
        self.assertFalse(subject.unavailable_prebuilt_image("up", "Error: attempt-main-1: " + diagnostic,
                                                         multi, "attempt"))
        self.assertFalse(subject.unavailable_prebuilt_image("up", "Error: attempt-sidecar-1: " + diagnostic,
                                                          multi, "attempt"))

    def test_pull_denied_tagless_default_only_matches_latest(self):
        diagnostic = "Error response from daemon: pull access denied for myapp, repository does not exist"
        classify = lambda services: subject.unavailable_prebuilt_image("up", diagnostic, {"services": services})
        self.assertTrue(classify({"main": {"image": "myapp:latest"}}))
        self.assertTrue(classify({"main": {"image": "myapp"}}))
        self.assertFalse(classify({"main": {"image": "myapp:v2"}}))
        self.assertFalse(classify({"main": {"image": "other:latest"}, "sidecar": {"image": "myapp:latest"}}))
        self.assertFalse(classify({"main": {"image": "myapp:latest"}, "sidecar": {"image": "myapp"}}))
        self.assertFalse(classify({"main": {"image": "myapp:latest"}, "sidecar": {"image": "other:latest"}}))

    def test_prebuilt_success_and_native_source_build_failure_are_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory)
            (public / "Dockerfile").write_text("FROM official")
            loop = asyncio.new_event_loop()
            self.addCleanup(loop.close)
            def wait(operation, budget):
                return loop.run_until_complete(operation)
            class Environment:
                _use_prebuilt = True
                def __init__(self, fail):
                    self.fail = fail
                    self.calls = []
                async def start(self, force_build):
                    self.calls.append(force_build)
                    if self.fail and not force_build:
                        raise subject.ImageUnavailable("native platform unavailable")
                    if self.fail:
                        raise ExecutionError("native source build failed")
                async def _run_docker_compose_command(self, arguments):
                    self.calls.append(arguments)
            successful = Environment(False)
            self.assertEqual(subject.start_environment(successful, public, wait, 600), "prebuilt")
            self.assertEqual(successful.calls, [False])
            failed = Environment(True)
            with self.assertRaisesRegex(ExecutionError, "native source build failed"):
                subject.start_environment(failed, public, wait, 600)
            self.assertEqual(failed.calls, [False, ["down", "--timeout", "2", "--volumes", "--remove-orphans"], True])

    def test_compose_platform_failure_enters_source_fallback(self):
        modules = {name: ModuleType(name) for name in [
            "harbor", "harbor.environments", "harbor.environments.base",
            "harbor.environments.docker", "harbor.environments.docker.docker",
            "harbor.environments.docker.runtime",
        ]}
        modules["harbor.environments.base"].ExecResult = object
        modules["harbor.environments.docker.docker"].DockerEnvironment = object
        modules["harbor.environments.docker.runtime"].ContainerRuntime = object
        failure = (b"Error response from daemon: image with reference example:tag was found "
                   b"but does not provide the specified platform (linux/arm64)")
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules, modules):
            root = Path(directory)
            (root / "Dockerfile").write_text("FROM official")
            with patch.object(subject, "scoped_configuration", side_effect=lambda config, *args: config):
                with patch.object(subject.subprocess, "run", side_effect=[
                    SimpleNamespace(returncode=0, stdout=b'{"services":{"main":{"image":"example:tag"}}}', stderr=b""),
                    SimpleNamespace(returncode=1, stdout=b"", stderr=failure),
                ]):
                    owned = subject.environment_class(["docker"], "attempt", root)()
                    owned.environment_dir = root
                    owned._docker_compose_paths = []
                    owned._compose_env_vars = lambda **kwargs: {}
                    owned.task_env_config = SimpleNamespace(build_timeout_sec=60)
                    owned._use_prebuilt = True
                    async def start(force_build):
                        if not force_build:
                            await owned._run_docker_compose_command(["up"])
                    owned.start = start
                    owned._run_docker_compose_command_original = owned._run_docker_compose_command
                    async def compose(arguments):
                        if arguments[0] == "down":
                            return None
                        return await owned._run_docker_compose_command_original(arguments)
                    owned._run_docker_compose_command = compose
                    loop = asyncio.new_event_loop()
                    self.addCleanup(loop.close)
                    self.assertEqual(subject.start_environment(owned, root,
                        lambda operation, budget: loop.run_until_complete(operation), 600),
                        "original-source-build-fallback")

    def test_compose_missing_sidecar_never_builds_main_fallback(self):
        modules = {name: ModuleType(name) for name in [
            "harbor", "harbor.environments", "harbor.environments.base",
            "harbor.environments.docker", "harbor.environments.docker.docker",
            "harbor.environments.docker.runtime",
        ]}
        modules["harbor.environments.base"].ExecResult = object
        modules["harbor.environments.docker.docker"].DockerEnvironment = object
        modules["harbor.environments.docker.runtime"].ContainerRuntime = object
        config = b'{"services":{"main":{"image":"official:latest"},"sidecar":{"image":"sidecar:latest"}}}'
        failure = b"Error response from daemon: No such image: sidecar:latest"
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules, modules):
            root = Path(directory)
            (root / "Dockerfile").write_text("FROM official")
            with patch.object(subject, "scoped_configuration", side_effect=lambda config, *args: config):
                with patch.object(subject.subprocess, "run", side_effect=[
                    SimpleNamespace(returncode=0, stdout=config, stderr=b""),
                    SimpleNamespace(returncode=1, stdout=b"", stderr=failure),
                ]):
                    owned = subject.environment_class(["docker"], "attempt", root)()
                    owned.environment_dir = root
                    owned._docker_compose_paths = []
                    owned._compose_env_vars = lambda **kwargs: {}
                    owned.task_env_config = SimpleNamespace(build_timeout_sec=60)
                    owned._use_prebuilt = True
                    calls = []
                    async def start(force_build):
                        calls.append(force_build)
                        await owned._run_docker_compose_command(["up"])
                    owned.start = start
                    loop = asyncio.new_event_loop()
                    self.addCleanup(loop.close)
                    with self.assertRaisesRegex(ExecutionError, "official Harbor Compose up failed"):
                        subject.start_environment(owned, root,
                            lambda operation, budget: loop.run_until_complete(operation), 600)
                    self.assertEqual(calls, [False])

    def test_scoped_compose_preserves_task_resources_services_and_internal_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = root / "environment"
            environment.mkdir()
            config = {"services":{"main":{"image":"official", "mem_limit":"2g", "cpus":1,
                "ports":["1234:1234"],"expose":["1234"],"volumes":[{"type":"bind","source":str(root / "logs"),"target":"/logs"}]},
                "service":{"image":"other","depends_on":["main"]}},"networks":{"default":{}},"volumes":{"data":{}}}
            result = subject.scoped_configuration(config,"asb-fixture",root,environment)
            self.assertEqual(result["services"]["main"]["ports"], [])
            self.assertEqual(result["services"]["main"]["expose"], ["1234"])
            self.assertEqual(result["services"]["main"]["mem_limit"], "2g")
            self.assertEqual(result["services"]["main"]["cpus"], 1)
            self.assertEqual(result["services"]["service"]["depends_on"], ["main"])
            self.assertEqual(result["services"]["service"]["labels"]["asb.attempt"], "asb-fixture")
            self.assertEqual(result["networks"]["default"]["name"], "asb-fixture-default")
            self.assertEqual(result["volumes"]["data"]["name"], "asb-fixture-data")

    def test_tool_replay_preparation_uses_cached_images_and_networkless_builds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"services": {
                "main": {"image": "official", "pull_policy": "always",
                         "build": {"context": str(root), "network": "default", "pull": True}},
                "sidecar": {"image": "sidecar", "pull_policy": "always"},
            }}
            result = subject.scoped_configuration(config, "asb-fixture", root, root, tool_mode="replay")
            self.assertEqual([service["pull_policy"] for service in result["services"].values()],
                             ["never", "never"])
            self.assertEqual(result["services"]["main"]["build"]["network"], "none")
            self.assertIs(result["services"]["main"]["build"]["pull"], False)
            self.assertEqual(result["services"]["main"]["image"], "official")

    def test_online_and_record_preparation_preserve_build_network_and_pull_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for mode in ["none", "record"]:
                config = {"services": {"main": {"image": "official", "pull_policy": "always",
                    "build": {"context": str(root), "network": "default", "pull": True}}}}
                result = subject.scoped_configuration(config, "asb-fixture", root, root, tool_mode=mode)
                service = result["services"]["main"]
                self.assertEqual(service["pull_policy"], "always")
                self.assertEqual(service["build"]["network"], "default")
                self.assertIs(service["build"]["pull"], True)

    def test_tool_replay_rejects_unscoped_or_remote_build_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for build in [".", {"context": str(root), "additional_contexts": {"remote": "https://example.test"}},
                          {"context": str(root), "cache_from": ["type=registry,ref=example"]},
                          {"context": str(root), "cache_to": ["type=registry,ref=example"]}]:
                with self.subTest(build=build), self.assertRaisesRegex(ExecutionError, "offline Harbor replay"):
                    subject.scoped_configuration({"services": {"main": {"build": build}}},
                                                 "asb-fixture", root, root, tool_mode="replay")

    def test_explicit_compose_pull_is_rejected_only_during_tool_replay(self):
        modules = {name: ModuleType(name) for name in [
            "harbor", "harbor.environments", "harbor.environments.base",
            "harbor.environments.docker", "harbor.environments.docker.docker",
            "harbor.environments.docker.runtime",
        ]}
        modules["harbor.environments.base"].ExecResult = lambda **kwargs: SimpleNamespace(**kwargs)
        modules["harbor.environments.docker.docker"].DockerEnvironment = object
        modules["harbor.environments.docker.runtime"].ContainerRuntime = object
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules, modules):
            root = Path(directory)
            loop = asyncio.new_event_loop()
            self.addCleanup(loop.close)
            for mode in ["none", "record", "replay"]:
                owned = subject.environment_class(["docker"], "attempt", root, tool_mode=mode)()
                owned.environment_dir = root
                owned._docker_compose_paths = []
                owned._compose_env_vars = lambda **kwargs: {}
                owned.task_env_config = SimpleNamespace(build_timeout_sec=60)
                with patch.object(subject.subprocess, "run", side_effect=[
                    SimpleNamespace(returncode=0, stdout=b'{"services":{"main":{"image":"official"}}}', stderr=b""),
                    SimpleNamespace(returncode=0, stdout=b"", stderr=b""),
                ]) as invoke:
                    if mode == "replay":
                        with self.assertRaisesRegex(ExecutionError, "cannot pull"):
                            loop.run_until_complete(owned._run_docker_compose_command(["pull"]))
                        self.assertEqual(invoke.call_count, 1)
                    else:
                        loop.run_until_complete(owned._run_docker_compose_command(["pull"]))
                        self.assertEqual(invoke.call_count, 2)

    def test_scoped_compose_applies_cpu_pool_to_each_service(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"services": {"main": {}, "database": {}}}
            result = subject.scoped_configuration(config, "asb-fixture", root, root, [1, 3])
            self.assertEqual([service["cpuset"] for service in result["services"].values()], ["1,3", "1,3"])
            with self.assertRaisesRegex(ExecutionError, "conflicts"):
                subject.scoped_configuration({"services": {"main": {"cpuset": "1"}}}, "asb-fixture", root, root, [1, 3])

    def test_compose_profile_is_applied_only_to_main_service(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"services": {"main": {}, "database": {}}}
            with patch.dict("os.environ", {"ASB_APPARMOR_COMPLAIN_CONTAINER":"1", "ASB_APPARMOR_DISPOSABLE":"1"}, clear=True):
                result = subject.scoped_configuration(config, "asb-fixture", root, root)
            self.assertEqual(result["services"]["main"]["security_opt"], ["apparmor=asb-observe-complain"])
            self.assertNotIn("security_opt", result["services"]["database"])

    def test_snapshot_compose_configuration_is_owned_and_conflict_free(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            storage = root / "snapshot-storage"
            storage.mkdir(mode=0o700)
            config = {"services": {"main": {"image": "official"}, "database": {"image": "other"}}}
            result = subject.scoped_configuration(config, "asb-fixture", root, root,
                                                  snapshot_storage=storage)
            main = result["services"]["main"]
            self.assertEqual(main["volumes"], [{"type": "bind", "source": str(storage.resolve()),
                                                 "target": "/asb-snapshot-storage", "read_only": False}])
            self.assertEqual(main["cap_add"], ["SYS_ADMIN", "SYS_PTRACE"])
            self.assertEqual(main["devices"], ["/dev/loop-control:/dev/loop-control:rwm"])
            self.assertEqual(main["device_cgroup_rules"], ["b 7:* rwm", "c 10:229 rwm"])
            self.assertEqual(main["security_opt"], ["apparmor=unconfined"])
            self.assertNotIn("cap_add", result["services"]["database"])
            with self.assertRaisesRegex(ExecutionError, "reserved snapshot mount"):
                subject.scoped_configuration({"services": {"main": {"volumes": [
                    {"type": "bind", "source": str(root), "target": "/asb-snapshot-storage"}]}}},
                                             "asb-fixture", root, root, snapshot_storage=storage)

    def test_isolated_snapshot_never_grants_task_loop_access_or_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            storage = root / 'snapshot-storage'
            storage.mkdir(mode=0o700)
            with patch.dict('os.environ', {'ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED':'1'}):
                result = subject.scoped_configuration({'services':{'main':{'image':'official'}}},
                                                      'asb-fixture',root,root,snapshot_storage=storage)
            main=result['services']['main']
            self.assertEqual(main['cap_add'],['SYS_ADMIN','SYS_PTRACE'])
            self.assertNotIn('devices',main)
            self.assertNotIn('device_cgroup_rules',main)
            self.assertNotIn('volumes',main)

    def test_isolated_snapshot_with_apparmor_keeps_container_unconfined_for_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            storage = root / 'snapshot-storage'
            storage.mkdir(mode=0o700)
            env = {'ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED':'1',
                   'ASB_APPARMOR_COMPLAIN_CONTAINER':'1', 'ASB_APPARMOR_DISPOSABLE':'1'}
            with patch.dict('os.environ', env, clear=True):
                result = subject.scoped_configuration({'services':{'main':{'image':'official'}}},
                                                      'asb-fixture',root,root,snapshot_storage=storage)
            self.assertEqual(result['services']['main']['security_opt'], ['apparmor=unconfined'])

    def test_snapshot_storage_is_attempt_scoped_and_replay_root_is_explicit(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            root = Path(directory).resolve()
            artifacts = root / "artifacts"
            artifacts.mkdir(mode=0o700)
            attempt = "asb-" + "a" * 32
            dot_root = root / "scratch"
            dot_root.mkdir(mode=0o700)
            with patch.dict(subject.os.environ, {"ASB_EXPERIMENTAL_SNAPSHOT_STORAGE_ROOT": str(dot_root / ".")}):
                storage = subject.snapshot_storage_path(artifacts, attempt, "replay")
            self.assertEqual(storage, dot_root / attempt)
            receipt = json.loads((artifacts / "snapshot-storage-location.json").read_text())
            self.assertEqual(receipt["path"], str(storage))
            self.assertEqual(receipt["attempt"], attempt)
            self.assertEqual(receipt["scope"], "experimental-retained-replay-scratch")

    def test_snapshot_storage_rejects_shared_or_symlinked_roots(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            root = Path(directory).resolve()
            artifacts = root / "artifacts"
            artifacts.mkdir(mode=0o700)
            shared = root / "shared"
            shared.mkdir(mode=0o700)
            shared.chmod(0o777)
            with patch.dict(subject.os.environ, {"ASB_EXPERIMENTAL_SNAPSHOT_STORAGE_ROOT": str(shared)}):
                with self.assertRaisesRegex(ExecutionError, "group- or world-writable"):
                    subject.snapshot_storage_path(artifacts, "asb-" + "b" * 32, "replay")
            target = root / "target"
            target.mkdir(mode=0o700)
            linked = root / "linked"
            linked.symlink_to(target, target_is_directory=True)
            with patch.dict(subject.os.environ, {"ASB_EXPERIMENTAL_SNAPSHOT_STORAGE_ROOT": str(linked)}):
                with self.assertRaisesRegex(ExecutionError, "symbolic link"):
                    subject.snapshot_storage_path(artifacts, "asb-" + "c" * 32, "replay")

    def test_host_exposure_and_private_build_contexts_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = root / "environment"
            environment.mkdir()
            variants = [{"privileged":True}, {"network_mode":"host"}, {"pid":"host"}, {"ipc":"host"},
                {"devices":["/dev/example"]}, {"build":{"context":"/private"}},
                {"build":{"context":str(environment),"network":"host"}},
                {"volumes":[{"type":"bind","source":"/home","target":"/host"}]}]
            for service in variants:
                with self.subTest(service=service), self.assertRaises(ExecutionError):
                    subject.scoped_configuration({"services":{"main":service}},"asb-fixture",root,environment)
            for category in ["networks","volumes"]:
                with self.assertRaises(ExecutionError):
                    subject.scoped_configuration({"services":{"main":{}},category:{"shared":{"external":True}}},
                                                 "asb-fixture",root,environment)

    def test_original_verifier_rewards_are_task_bound_and_stale_rewards_are_removed(self):
        modules = {name:ModuleType(name) for name in ["harbor","harbor.verifier","harbor.verifier.verifier"]}
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules,modules):
            root = Path(directory)
            task = subject.HarborTask(Mock(),"catalog","instance",root)
            self.addCleanup(task.loop.close)
            task.workspace = SimpleNamespace(container=Mock())
            task.original_networks = ["original"]
            task.capture_submission = Mock()
            task.catalog = {"workload":"terminal-bench-2.1","dataset":{"revision":"pinned"},"sdk":{"version":"pinned"}}
            # Synthetic identity injection checks metadata plumbing, not support
            # or qualification for an additional Harbor dataset.
            identity = {"workload":"fixture-profile", "task_id":task.task_id,
                        "attempt_id":task.attempt, "dataset":task.catalog["dataset"]}
            task.invocation = {"identity":identity}
            task.task = SimpleNamespace(config=SimpleNamespace(verifier=SimpleNamespace(timeout_sec=60,user="verifier")))
            task.environment = SimpleNamespace(default_user=None)
            verifier_dir = root/"official/verifier"
            verifier_dir.mkdir(parents=True)
            task.paths = SimpleNamespace(reward_text_path=verifier_dir/"reward.txt",reward_json_path=verifier_dir/"reward.json")
            for rewards, expected in [({"reward":1},"resolved"), ({"reward":0},"unresolved"), ({},"evaluation_error"),
                ({"reward":float("nan")},"evaluation_error"), ({"reward":0.5},"evaluation_error"),
                ({"reward":True},"evaluation_error"), ({"other":1},"evaluation_error")]:
                # These SDK seams represent separate first-verifier attempts,
                # not permission to repeat tests against one mutated task.
                (root/"evaluation-started.json").unlink(missing_ok=True)
                (root/"verifier-return.json").unlink(missing_ok=True)
                with self.subTest(rewards=rewards), patch.object(subject,"restore_task_networks") as restore:
                    task.paths.reward_text_path.write_text("stale reward")
                    task.paths.reward_json_path.write_text('{"reward":1}')
                    async def verify():
                        self.assertFalse(task.paths.reward_text_path.exists())
                        self.assertFalse(task.paths.reward_json_path.exists())
                        self.assertEqual(task.environment.default_user,"verifier")
                        task.paths.reward_json_path.write_text(json.dumps(rewards))
                        return SimpleNamespace(rewards=rewards)
                    verifier = Mock(return_value=SimpleNamespace(verify=verify))
                    modules["harbor.verifier.verifier"].Verifier = verifier
                    result = task.evaluate()
                    self.assertEqual(result["outcome"],expected)
                    self.assertEqual(result["task_id"],"instance")
                    self.assertEqual(result["dataset"],task.catalog["dataset"])
                    self.assertEqual(result["workload"],identity["workload"])
                    self.assertEqual(json.loads((root/"evaluation-started.json").read_bytes())["task"],identity)
                    verifier.assert_called_once_with(task.task,task.paths,task.environment)
                    restore.assert_called_once_with(task.client,task.workspace.container,["original"])


if __name__ == "__main__":
    unittest.main()
