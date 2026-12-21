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
            container = SimpleNamespace(id="private-container-id-93", attrs={"NetworkSettings": {"Networks": {}}})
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
        self.assertEqual(record["docker_network_attachment_observation"]["state"], "none-in-returned-history")
        self.assertIsNone(record["docker_network_attachment_observation"]["positive_event_count_lower_bound"])

    def test_only_owned_container_events_count(self):
        events = [{"Action": "connect", "Actor": {"Attributes": {"container": "private-container-id-93"}}},
                  {"Action": "disconnect", "Actor": {"Attributes": {"container": "other"}}}]
        record = self.run_observer(("completed", events))
        self.assertEqual(record["container_network_connect_events"], 1)
        self.assertEqual(record["container_network_disconnect_events"], 0)
        self.assertEqual(record["docker_network_attachment_observation"]["state"], "observed")
        self.assertEqual(record["docker_network_attachment_observation"]["positive_event_count_lower_bound"], 1)
        self.assertNotIn("private-container-id-93", json.dumps(record))

    def test_partial_history_preserves_positive_evidence_but_never_proves_absence(self):
        event = {"Action": "connect", "Actor": {"Attributes": {"container": "private-container-id-93"}}}
        for result in (("timeout", [event]), ("invalid-event", [event]),
                       ("completed", [event, {"Actor": None}])):
            with self.subTest(result=result):
                record = self.run_observer(result)
                self.assertEqual(record["docker_network_attachment_observation"]["state"], "observed")
                self.assertEqual(record["docker_network_attachment_observation"]["positive_event_count_lower_bound"], 1)
                self.assertEqual(record["status"], "unavailable")
                self.assertIsNone(record["container_network_connect_events"])
                self.assertFalse(record["coverage"]["offline_proof"])
        for result in (("timeout", []), ("invalid-event", []),
                       ("completed", [{"Action": "unknown", "Actor": {"Attributes": {"container": "private-container-id-93"}}}])):
            with self.subTest(result=result):
                record = self.run_observer(result)
                self.assertEqual(record["docker_network_attachment_observation"]["state"], "unknown")
                self.assertIsNone(record["docker_network_attachment_observation"]["positive_event_count_lower_bound"])

    def test_non_owned_or_incomplete_events_do_not_claim_attachment(self):
        events = [{"Action": "connect", "Actor": {"Attributes": {"container": "other"}}},
                  {"Action": "connect", "Actor": {"Attributes": {}}}]
        record = self.run_observer(("completed", events))
        self.assertEqual(record["docker_network_attachment_observation"]["state"], "unknown")
        self.assertEqual(record["docker_event_query"], "invalid-event")

    def test_clock_discontinuity_never_claims_an_empty_history(self):
        with tempfile.TemporaryDirectory() as directory:
            container = SimpleNamespace(id="owned", attrs={})
            with patch.object(evidence_module.time, "time_ns", side_effect=[10, 2_000_000_020]), \
                 patch.object(evidence_module.time, "monotonic_ns", side_effect=[10, 20]):
                evidence = evidence_module.ReplayNetworkEvidence(container, Path(directory), ["docker"])
                with patch.object(evidence_module, "_query") as query:
                    evidence.finish()
            query.assert_not_called()
            record = json.loads((Path(directory) / "replay-network-evidence.json").read_text())
            self.assertTrue(record["clock_discontinuity"])
            self.assertEqual(record["docker_network_attachment_observation"]["state"], "unknown")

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

    def test_real_query_keeps_complete_prefix_and_discards_partial_tail(self):
        script = "import sys,time; print('\\\"first\\\"', flush=True); sys.stdout.write('\\\"tail'); sys.stdout.flush(); time.sleep(20)"
        with patch.object(evidence_module, "QUERY_SECONDS", .2):
            result = evidence_module._query([sys.executable, "-c", script], 1, 2)
        self.assertEqual(result, ("timeout", ["first"]))
        script = "print('\\\"first\\\"'); print('not json')"
        result = evidence_module._query([sys.executable, "-c", script], 1, 2)
        self.assertEqual(result, ("invalid-event", ["first"]))

    def test_limit_exceeded_keeps_only_bounded_complete_prefix(self):
        script = "print('\\\"first\\\"'); print('\\\"second\\\"')"
        with patch.object(evidence_module, "MAX_EVENTS", 1):
            result = evidence_module._query([sys.executable, "-c", script], 1, 2)
        self.assertEqual(result, ("limit-exceeded", ["first"]))

    def test_partial_query_requires_lf_even_when_carriage_return_appears(self):
        scripts = [
            ("import sys,time; sys.stdout.write('\\\"first\\\"\\rX'); sys.stdout.flush(); time.sleep(20)", []),
            ("import sys,time; sys.stdout.write('\\\"first\\\"\\r\\n\\\"tail'); sys.stdout.flush(); time.sleep(20)", ["first"]),
            ("import sys,time; sys.stdout.write('\\\"first\\\"\\n\\\"tail\\r'); sys.stdout.flush(); time.sleep(20)", ["first"]),
        ]
        for script, expected in scripts:
            with self.subTest(script=script), patch.object(evidence_module, "QUERY_SECONDS", .2):
                result = evidence_module._query([sys.executable, "-c", script], 1, 2)
            self.assertEqual(result, ("timeout", expected))

    def test_completed_query_rejects_unterminated_tail_and_preserves_prefix(self):
        event = {"Action": "connect", "Actor": {"Attributes": {"container": "private-container-id-93"}}}
        encoded = json.dumps(event)
        cases = (
            (encoded, "invalid-event", [], "unknown"),
            (encoded + "\n" + encoded, "invalid-event", [event], "observed"),
            (encoded + "\n", "completed", [event], "observed"),
        )
        for output, expected_query, expected_events, expected_state in cases:
            with self.subTest(output=output):
                script = "import sys; sys.stdout.write(" + repr(output) + ")"
                query, events = evidence_module._query([sys.executable, "-c", script], 1, 2)
                self.assertEqual((query, events), (expected_query, expected_events))
                record = self.run_observer((query, events))
                self.assertEqual(record["docker_network_attachment_observation"]["state"], expected_state)


if __name__ == "__main__":
    unittest.main()
