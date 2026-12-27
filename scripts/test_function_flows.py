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
from render_function_flow import cells, intersects, label_width, place_label, point_on_path, render_svg, reserve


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
            occupied = defaultdict(list)
            ns = "{http://www.w3.org/2000/svg}"
            for group in (group for group in groups if group.get("class") == "node"):
                path = group.find(ns + "path")
                polygon = group.find(ns + "polygon")
                shape = polygon if polygon is not None else path
                coords = re.findall(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?",
                                    shape.get("points" if polygon is not None else "d"))
                xs, ys = list(map(float, coords[::2])), list(map(float, coords[1::2]))
                reserve((min(xs), min(ys), max(xs), max(ys)), occupied)
            for group in (group for group in groups if group.get("class") == "edge"):
                text = group.find(ns + "text")
                x, y = float(text.get("x")), float(text.get("y"))
                path = group.find(".//" + ns + "path")
                anchor_x, anchor_y = point_on_path(path.get("d"))
                leader = group.find(ns + "line")
                if text.get("class") == "edge-label":
                    self.assertIsNone(leader)
                    self.assertEqual(group.get("aria-label"), text.text)
                    self.assertEqual(group.get("tabindex"), "0")
                    continue
                if (x, y) != (anchor_x, anchor_y):
                    self.assertIsNotNone(leader)
                    self.assertEqual((float(leader.get("x1")), float(leader.get("y1"))),
                                     (anchor_x, anchor_y))
                    self.assertEqual((float(leader.get("x2")), float(leader.get("y2"))),
                                     (x, y - 3))
                half = label_width(text.text) / 2
                bounds = (x - half, y - 8, x + half, y + 2)
                self.assertFalse(any(intersects(bounds, other)
                                     for cell in cells(bounds) for other in occupied[cell]),
                                 f"overlapping edge label {text.text!r}")
                reserve(bounds, occupied)

    def test_dense_graph_keeps_each_edge_accessible_without_long_leaders(self):
        if not shutil.which("dot"):
            self.skipTest("Graphviz is an optional build dependency")
        functions = [Function(f"F{i}", f"function_{i}", "fixture", "fixture.rs", i + 1, "{}", True)
                     for i in range(36)]
        relations = {(f"F{i}", f"F{j}", "call") for i in range(36) for j in range(36) if i != j}
        root = ET.fromstring(render_svg(render(functions, relations, "control")))
        ns = "{http://www.w3.org/2000/svg}"
        groups = [group for group in root.iter(ns + "g") if group.get("class") == "edge"]
        self.assertEqual(len(groups), len(relations))
        hidden = 0
        for group in groups:
            text = group.find(ns + "text")
            self.assertEqual(group.get("aria-label"), text.text)
            self.assertEqual(group.get("tabindex"), "0")
            link = group.find(".//" + ns + "a")
            self.assertEqual(link.get("{http://www.w3.org/1999/xlink}title"), text.text)
            leader = group.find(ns + "line")
            if text.get("class") == "edge-label":
                hidden += 1
                self.assertIsNone(leader)
            elif leader is not None:
                self.assertLessEqual(abs(float(leader.get("y2")) - float(leader.get("y1"))), 63)
        self.assertGreater(hidden, 0)
        self.assertIn(".edge:focus .edge-label", root.find(ns + "style").text)
        self.assertIn(".edge.is-hovered .edge-label", root.find(ns + "style").text)
        self.assertIn(".edge.is-pinned .edge-label", root.find(ns + "style").text)

    def test_interactive_edge_hitboxes_include_graphviz_link_paths(self):
        script = Path(__file__).with_name("interactive_graph.js").read_text(encoding="utf-8")
        self.assertIn(":scope > path, :scope > g > a > path", script)
        self.assertIn("element.getAttribute('aria-label')", script)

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
        self.assertIsNone(place_label(20, 20, "calls beta()", occupied))
        self.assertEqual(place_label(200, 20, "calls gamma()", occupied), (200, 20))

    def test_node_boundary_row_uses_exact_rectangle(self):
        occupied = defaultdict(list)
        reserve((0, 0, 100, 37), occupied)
        self.assertEqual(place_label(50, 43, "label", occupied), (50, 53))

    def test_wide_glyphs_use_full_em_for_collision_and_viewbox(self):
        occupied = defaultdict(list)
        self.assertEqual(label_width("WWWWWWWW"), 56)
        reserve((25, -5, 40, 5), occupied)
        self.assertNotEqual(place_label(0, 0, "WWWWWWWW", occupied), (0, 0))

    def test_connector_anchor_is_a_bezier_endpoint(self):
        self.assertEqual(point_on_path("M0,0C1,2 3,4 5,6 7,8 9,10 11,12"), (5, 6))
        with self.assertRaisesRegex(ValueError, "unsupported path"):
            point_on_path("M0,0 L1,1")

    def test_rejects_nontrivial_graphviz_transform(self):
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 5 5">'
               '<g transform="scale(2 2) rotate(0) translate(0 0)"/></svg>')
        with patch("render_function_flow.subprocess.run") as run:
            run.return_value.stdout = svg
            with self.assertRaisesRegex(ValueError, "unsupported graph transform"):
                render_svg("digraph {}")

    def test_real_graphviz_labels_fit_viewbox_after_up_and_down_moves(self):
        if not shutil.which("dot"):
            self.skipTest("Graphviz is an optional build dependency")
        functions = [Function(f"F{i}", f"function_{i}", "fixture", "fixture.rs", i + 1, "{}", True)
                     for i in range(12)]
        relations = {("F0", f"F{i}", "call") for i in range(1, 12)}
        diagram = render(functions, relations, "control")
        raw = ET.fromstring(subprocess.run(["dot", "-Tsvg"], input=diagram, text=True,
                                          capture_output=True, check=True).stdout)
        raw_bounds = list(map(float, raw.attrib["viewBox"].split()))
        root = ET.fromstring(render_svg(diagram))
        left, top, width, height = map(float, root.attrib["viewBox"].split())
        transform = root.find("{http://www.w3.org/2000/svg}g").attrib["transform"]
        match = re.fullmatch(r"scale\(1 1\) rotate\(0\) translate\(([-+\d.eE]+)[ ,]+([-+\d.eE]+)\)", transform)
        self.assertIsNotNone(match, transform)
        dx, dy = map(float, match.groups())
        self.assertGreater(dy, 0)
        self.assertGreater(width * height, raw_bounds[2] * raw_bounds[3])
        local_ys = []
        for group in root.iter("{http://www.w3.org/2000/svg}g"):
            if group.get("class") != "edge":
                continue
            text = group.find("{http://www.w3.org/2000/svg}text")
            x, y = float(text.get("x")) + dx, float(text.get("y")) + dy
            local_ys.append(float(text.get("y")))
            half_width = label_width(text.text) / 2
            self.assertGreaterEqual(x - half_width, left)
            self.assertLessEqual(x + half_width, left + width)
            self.assertGreaterEqual(y - 8, top)
            self.assertLessEqual(y + 2, top + height)
        self.assertLess(min(local_ys), 0)
        self.assertGreater(max(local_ys), 0)

    def test_render_expands_viewbox_when_labels_move_outside_graph(self):
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" '
               'xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 5 5">'
               '<g transform="translate(0 0)"><g class="edge">'
               '<a xlink:title="calls a_long_name()"><path d="M0,0 C0,0 1,1 1,1"/></a>'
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
        half_width = label_width(text.text) / 2
        for node in (group for group in groups if group.get("class") == "node"):
            shape = node.find(ns + "path")
            coords = re.findall(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)", shape.get("d"))
            xs, ys = list(map(float, coords[::2])), list(map(float, coords[1::2]))
            self.assertFalse(intersects((x - half_width, y - 8, x + half_width, y + 2),
                                        (min(xs), min(ys), max(xs), max(ys))))


if __name__ == "__main__":
    unittest.main()
