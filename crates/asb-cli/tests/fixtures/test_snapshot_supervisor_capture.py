"""Offline checks for the real-kernel supervisor fixture's bounded drain."""
import io
import subprocess
import sys
import threading
import unittest

from snapshot_supervisor_capture import drain_tail


class DiagnosticDrainTest(unittest.TestCase):
    def test_large_diagnostic_burst_does_not_block_and_retains_only_tail(self):
        process = subprocess.Popen(
            [sys.executable, "-c", "import os;os.write(2,b'x'*262144+b'END')"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        tail, errors = bytearray(), []
        reader = threading.Thread(target=drain_tail, args=(process.stderr, tail, errors))
        reader.start()
        try:
            self.assertEqual(process.wait(timeout=10), 0)
            reader.join(timeout=5)
            self.assertFalse(reader.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(len(tail), 8192)
            self.assertTrue(tail.endswith(b"END"))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            reader.join(timeout=5)
            process.stderr.close()

    def test_drain_reports_read_error(self):
        class Broken(io.BytesIO):
            def read(self, _size=-1):
                raise OSError("injected read failure")

        tail, errors = bytearray(), []
        drain_tail(Broken(), tail, errors)
        self.assertEqual(tail, b"")
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], OSError)


if __name__ == "__main__":
    unittest.main()
