"""Bounded replay diagnostics; no Docker daemon or network required."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parents[1] / "assets/benchmarks"))
import asb_replay_network_evidence as evidence_module


class ReplayNetworkEvidenceTests(unittest.TestCase):
    def run_observer(self, query_result):
        with tempfile.TemporaryDirectory() as directory:
            container = SimpleNamespace(id="owned-container", attrs={"NetworkSettings": {"Networks": {}}})
            evidence = evidence_module.ReplayNetworkEvidence(container, Path(directory), ["docker"])
            with patch.object(evidence_module, "_query", return_value=query_result):
                evidence.finish()
            return json.loads((Path(directory) / "replay-network-evidence.json").read_text())

    def test_completed_history_remains_partial_and_does_not_claim_offline(self):
        record = self.run_observer(("completed", []))
        self.assertEqual(record["status"], "partial")
        self.assertEqual(record["topology_before"], "no-routed-docker-network")
        self.assertFalse(record["coverage"]["offline_proof"])
        self.assertEqual(record["coverage"]["continuous_monitoring"], "unavailable")
        self.assertEqual(record["coverage"]["relay_egress"], "unobserved")

    def test_only_owned_container_events_count(self):
        events = [{"Action": "connect", "Actor": {"Attributes": {"container": "owned-container"}}},
                  {"Action": "disconnect", "Actor": {"Attributes": {"container": "other"}}}]
        record = self.run_observer(("completed", events))
        self.assertEqual(record["container_network_connect_events"], 1)
        self.assertEqual(record["container_network_disconnect_events"], 0)
        self.assertNotIn("owned-container", json.dumps(record))

    def test_query_failure_overflow_and_invalid_events_are_unavailable(self):
        for result in (("timeout", []), ("limit-exceeded", []), ("completed", [{"Actor": None}])):
            with self.subTest(result=result):
                record = self.run_observer(result)
                self.assertEqual(record["status"], "unavailable")
                self.assertIsNone(record["docker_events_examined"])
                self.assertIsNone(record["container_network_connect_events"])
                self.assertIsNone(record["container_network_disconnect_events"])

    def test_publication_failure_does_not_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            container = SimpleNamespace(id="owned", attrs={})
            evidence = evidence_module.ReplayNetworkEvidence(container, Path(directory), [])
            with patch("asb_replay_network_evidence.os.open", side_effect=OSError("unavailable")):
                evidence.finish()

    def test_real_query_is_bounded_and_parses_owned_process_output(self):
        result = evidence_module._query([sys.executable, "-c", "print('{\"Actor\":{\"Attributes\":{}}}')"], 1, 2)
        self.assertEqual(result, ("completed", [{"Actor": {"Attributes": {}}}]))
        with patch.object(evidence_module, "QUERY_SECONDS", .1):
            result = evidence_module._query([sys.executable, "-c", "import time; time.sleep(20)"], 1, 2)
        self.assertEqual(result, ("timeout", []))

    def test_real_query_rejects_oversized_and_malformed_output(self):
        with patch.object(evidence_module, "MAX_BYTES", 8):
            result = evidence_module._query([sys.executable, "-c", "print('x'*20)"], 1, 2)
        self.assertEqual(result, ("limit-exceeded", []))
        result = evidence_module._query([sys.executable, "-c", "print('not json')"], 1, 2)
        self.assertEqual(result, ("invalid-event", []))


if __name__ == "__main__":
    unittest.main()
