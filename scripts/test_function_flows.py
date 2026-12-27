#!/usr/bin/env python3
"""Provider-free checks for the build-time function diagrams."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch

from generate_function_flows import Function, render
from collections import defaultdict
from render_function_flow import place_label, render_svg


class FlowLayoutTests(unittest.TestCase):
    def test_clustered_cycles_keep_every_explicit_relation(self):
        functions = [Function(f"F{index}", f"function_{index}", f"module_{index % 3}",
                              "fixture.rs", index + 1, "{}", True) for index in range(12)]
        relations = {(f"F{index}", f"F{(index + offset) % 12}", "call")
                     for index in range(12) for offset in (1, 4)}
        for kind in ("dataflow", "control"):
            diagram = render(functions, relations, kind)
            self.assertIn("concentrate=false", diagram)
            self.assertNotIn("concentrate=true", diagram)
            self.assertIn("compound=false", diagram)
            self.assertIn("layout=osage", diagram)
            self.assertIn("newrank=false", diagram)
            self.assertNotIn("nslimit", diagram)
            self.assertNotIn("constraint=false", diagram)
            self.assertEqual(diagram.count("[tooltip="), len(relations))
            for source, target, _ in relations:
                self.assertEqual(diagram.count(f"    {source} -> {target} ["), 1)
            if shutil.which("dot"):
                result = subprocess.run(["python3", str(Path(__file__).with_name("render_function_flow.py")),
                                         "/dev/stdin", "/dev/stdout"], input=diagram, text=True,
                                        capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                root = ET.fromstring(result.stdout)
                groups = root.findall(".//{http://www.w3.org/2000/svg}g")
                self.assertEqual(sum(group.get("class") == "edge" for group in groups), len(relations))
                for group in (group for group in groups if group.get("class") == "edge"):
                    text = group.find("{http://www.w3.org/2000/svg}text")
                    link = group.find(".//{http://www.w3.org/2000/svg}a")
                    self.assertIsNotNone(text)
                    self.assertEqual(text.text, link.get("{http://www.w3.org/1999/xlink}title"))

    def test_real_project_layout_renders_with_bounded_runtime(self):
        if not shutil.which("dot"):
            self.skipTest("Graphviz is an optional build dependency")
        # This larger clustered graph reproduced Graphviz 2.43's crash. Keep
        # the actual project regression in CI, not merely a tiny similar graph.
        from generate_function_flows import collect, edges
        functions = collect(Path(__file__).resolve().parents[1] / "crates")
        relative = Path(os.path.relpath(Path(__file__).resolve().parents[1] / "crates", Path.cwd()))
        self.assertEqual(functions, collect(relative),
                         "the regression must render the same paths as the relative-path build command")
        self.assertTrue(all(function.file.startswith("crates/") for function in functions))
        relations = edges(functions)
        for kind in ("dataflow", "control"):
            result = subprocess.run(["python3", str(Path(__file__).with_name("render_function_flow.py")),
                                     "/dev/stdin", "/dev/stdout"], input=render(functions, relations, kind),
                                    text=True, capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)
            root = ET.fromstring(result.stdout)
            groups = root.findall(".//{http://www.w3.org/2000/svg}g")
            self.assertEqual(sum(group.get("class") == "edge" for group in groups), len(relations))
            self.assertEqual(sum(group.get("class") == "node" for group in groups), len(functions))
            self.assertTrue(all(group.find("{http://www.w3.org/2000/svg}text") is not None
                                for group in groups if group.get("class") == "edge"))

    def test_control_endpoints_annotate_real_functions_without_fake_calls(self):
        functions = [Function("A", "start", "first", "fixture.rs", 1, "{}", True),
                     Function("B", "finish", "last", "fixture.rs", 2, "{}", True)]
        diagram = render(functions, {("A", "B", "finish")}, "control")
        self.assertIn('A [color="#16a34a", penwidth=2]', diagram)
        self.assertIn('B [color="#dc2626", penwidth=2]', diagram)
        self.assertNotIn("entry ->", diagram)
        self.assertNotIn("-> exit", diagram)

    def test_local_and_cross_module_calls_keep_visible_directed_relations(self):
        functions = [Function("A", "start", "first", "fixture.rs", 1, "{}", True),
                     Function("B", "local", "first", "fixture.rs", 2, "{}", True),
                     Function("C", "remote", "second", "fixture.rs", 3, "{}", True)]
        diagram = render(functions, {("A", "B", "local"), ("B", "C", "remote")}, "control")
        self.assertIn('A -> B [tooltip="calls local()", style="dashed"]', diagram)
        self.assertIn('B -> C [tooltip="calls remote()", style="dashed"]', diagram)

    def test_renderer_rejects_missing_edge_label_or_path(self):
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
               '<g transform="translate(0 0)"><g class="edge"/></g></svg>')
        with patch("render_function_flow.subprocess.run") as run:
            run.return_value.stdout = svg
            with self.assertRaisesRegex(ValueError, "missing its label or path"):
                render_svg("digraph {}")

    def test_nearby_labels_are_separated_and_far_labels_stay_on_edge(self):
        occupied = defaultdict(list)
        self.assertEqual(place_label(20, 20, "calls alpha()", occupied), (20, 20))
        self.assertEqual(place_label(20, 20, "calls beta()", occupied), (20, 29))
        self.assertEqual(place_label(200, 20, "calls gamma()", occupied), (200, 20))

    def test_render_expands_viewbox_when_labels_move_outside_graph(self):
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" '
               'xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 5 5">'
               '<g transform="translate(0 0)"><g class="edge">'
               '<a xlink:title="calls a_long_name()"><path d="M0,0 L1,1"/></a>'
               '</g></g></svg>')
        with patch("render_function_flow.subprocess.run") as run:
            run.return_value.stdout = svg
            root = ET.fromstring(render_svg("digraph {}"))
        left, top, width, height = map(float, root.attrib["viewBox"].split())
        self.assertLess(left, 0)
        self.assertLess(top, 0)
        self.assertGreater(width, 5)
        self.assertGreater(height, 5)

    def test_edge_label_does_not_cover_either_node(self):
        if not shutil.which("dot"):
            self.skipTest("Graphviz is an optional build dependency")
        functions = [Function("A", "start", "first", "fixture.rs", 1, "{}", True),
                     Function("B", "finish", "last", "fixture.rs", 2, "{}", True)]
        root = ET.fromstring(render_svg(render(functions, {("A", "B", "finish")}, "control")))
        ns = "{http://www.w3.org/2000/svg}"
        groups = list(root.iter(ns + "g"))
        text = next(group.find(ns + "text") for group in groups if group.get("class") == "edge")
        x, y = float(text.get("x")), float(text.get("y"))
        half_width = max(8, len(text.text) * 4.5) / 2
        for node in (group for group in groups if group.get("class") == "node"):
            shape = node.find(ns + "path")
            coords = re.findall(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)", shape.get("d"))
            xs, ys = list(map(float, coords[::2])), list(map(float, coords[1::2]))
            self.assertTrue(x + half_width < min(xs) or x - half_width > max(xs)
                            or y + 2 < min(ys) or y - 8 > max(ys))


if __name__ == "__main__":
    unittest.main()
