#!/usr/bin/env python3
"""Unit tests for the path-to-test ownership table."""

import unittest
from pathlib import Path

from ci_pr_tests import component_targets


class ComponentTargetTests(unittest.TestCase):
    def test_ci_concurrency_keeps_active_and_separates_pr_ref_and_event(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text()
        self.assertIn("  cancel-in-progress: false\n", workflow)
        self.assertIn("github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number)", workflow)
        self.assertIn("format('{0}-{1}', github.event_name, github.ref)", workflow)
        self.assertIn("group: ${{ github.workflow }}-", workflow)

    def test_adapter_source_uses_owning_component(self):
        self.assertEqual(
            component_targets(["crates/asb-cli/src/agents/adapters/pi.rs"]),
            ("lib:adapter_layout_tests::", "lib:agents::"),
        )

    def test_named_integration_test_is_selected_directly(self):
        self.assertEqual(
            component_targets(["crates/asb-cli/tests/offline_cli.rs"]),
            ("test:offline_cli",),
        )

    def test_runner_facade_uses_bounded_direct_unit_tests(self):
        self.assertEqual(
            component_targets(["crates/asb-cli/src/runner.rs"]),
            ("lib:runner::tests::",),
        )

    def test_shared_source_keeps_cross_command_smoke_coverage(self):
        self.assertEqual(
            component_targets(["crates/asb-cli/src/lib.rs"]),
            ("lib:adapter_layout_tests::", "lib:config::", "lib:parser::", "lib:project::"),
        )

    def test_each_adapter_category_checks_shared_layout(self):
        for category in ("agents", "collectors", "providers", "workloads", "proxy"):
            with self.subTest(category=category):
                self.assertIn(
                    "lib:adapter_layout_tests::",
                    component_targets([f"crates/asb-cli/src/{category}/shared.rs"]),
                )

    def test_documentation_needs_no_rust_test_target(self):
        self.assertEqual(component_targets(["docs/DEVELOPMENT.md"]), ())

    def test_pi_boundary_scripts_and_fixtures_select_node_runner(self):
        for path in (
            "crates/asb-cli/tests/pi_sdk_boundary_entry.mjs",
            "crates/asb-cli/tests/pi_sdk_boundary_prototype.mjs",
            "crates/asb-cli/tests/pi_sdk_turn_prototype.mjs",
            "crates/asb-cli/assets/scripts/pi-sdk-boundary-entry.mjs",
            "crates/asb-cli/assets/scripts/pi-sdk-boundary-prototype.mjs",
            "crates/asb-cli/assets/scripts/pi-sdk-turn-prototype.mjs",
        ):
            with self.subTest(path=path):
                self.assertIn("test:continue_native_dispatch", component_targets([path]))


if __name__ == "__main__":
    unittest.main()
