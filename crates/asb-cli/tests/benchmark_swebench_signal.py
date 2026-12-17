"""Session cancellation must not interrupt its own cleanup on a second signal."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import unittest
from types import SimpleNamespace

SOURCE = Path(__file__).parents[1] / 'assets' / 'benchmarks'


class SweBenchSignalTests(unittest.TestCase):
    def test_swebench_declares_task_environment_and_scratch_for_native_snapshots(self):
        sys.path.insert(0, str(SOURCE))
        from asb_guest import snapshot_capture_roots
        from asb_swebench_task import SweBenchTask
        task = SweBenchTask(None, 'catalog.json', 'fixture', 'artifacts', tool_mode='record', snapshot=True)
        task.workspace = SimpleNamespace(container=SimpleNamespace(
            exec_run=lambda *_args, **_kwargs: SimpleNamespace(exit_code=1)))
        self.assertEqual(snapshot_capture_roots(None, task), ['/opt/miniconda3', '/tmp'])
        self.assertEqual(snapshot_capture_roots('["/tmp"]', task), ['/tmp', '/opt/miniconda3'])
        task.workspace.container.exec_run = lambda *_args, **_kwargs: SimpleNamespace(exit_code=0)
        self.assertEqual(snapshot_capture_roots(None, task),
                         ['/opt/miniconda3', '/tmp', '/usr/share/texmf/fonts', '/var/cache/fontconfig'])
        task.workspace.container.exec_run = lambda *_args, **_kwargs: SimpleNamespace(exit_code=2)
        with self.assertRaisesRegex(Exception, 'cannot inspect SWE-bench font cache'):
            snapshot_capture_roots(None, task)
        replay = SweBenchTask(None, 'catalog.json', 'fixture', 'artifacts', tool_mode='replay', snapshot=True)
        self.assertEqual(snapshot_capture_roots(None, replay), [])
        self.assertEqual(snapshot_capture_roots('["/tmp"]', replay), ['/tmp'])
        self.assertEqual(snapshot_capture_roots(None, SimpleNamespace()), [])

    def test_interrupt_and_termination_are_idempotent_during_cleanup(self):
        program = r'''
import sys, time
sys.path.insert(0, sys.argv[1])
from asb_swebench import install_session_cancel_handlers
install_session_cancel_handlers()
try:
    print('READY', flush=True)
    while True: time.sleep(.05)
except InterruptedError:
    print('CLEANING', flush=True)
    time.sleep(.3)
    print('CLEANED', flush=True)
'''
        for first, second in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
            with self.subTest(first=first, second=second):
                child = subprocess.Popen([sys.executable, '-c', program, str(SOURCE)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.assertEqual(child.stdout.readline().strip(), 'READY')
                    os.kill(child.pid, first)
                    self.assertEqual(child.stdout.readline().strip(), 'CLEANING')
                    os.kill(child.pid, second)
                    stdout, stderr = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, stderr)
                    self.assertEqual(stdout.strip(), 'CLEANED')
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()


if __name__ == '__main__':
    unittest.main()
