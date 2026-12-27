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
                    self.assertTrue(group.get("aria-label").startswith(text.text + ": "))
                    self.assertEqual(group.get("tabindex"), "-1")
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
        index = root.find(ns + "desc").text
        self.assertEqual(len(index.splitlines()) - 1, len(relations))
        for group in groups:
            text = group.find(ns + "text")
            self.assertTrue(group.get("aria-label").startswith(text.text + ": "))
            self.assertIn(" -> ", group.get("aria-label"))
            self.assertIn(group.get("aria-label"), index)
            self.assertEqual(group.get("tabindex"), "-1")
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
        css = Path(__file__).with_name("interactive_graph.css").read_text(encoding="utf-8")
        self.assertIn(":scope > path, :scope > g > a > path", script)
        self.assertIn("element.dataset.relation", script)
        self.assertIn("edge:is(.is-hovered, .is-pinned, :focus) path:not(.edge-hitbox)", css)
        self.assertIn("edge:is(.is-hovered, .is-pinned, :focus) polygon", css)
        self.assertIn("edges.forEach((edge, index) => edge.setAttribute('tabindex', index === 0 ? '0' : '-1'))", script)
        self.assertIn("nodes.forEach((node, index) => node.setAttribute('tabindex', index === 0 ? '0' : '-1'))", script)
        self.assertIn("clusters.forEach((cluster, index) => cluster.setAttribute('tabindex', index === 0 ? '0' : '-1'))", script)
        self.assertIn("titleOf(item).toLowerCase().includes(query)", script)
        self.assertIn("next.focus(); centerElements([next], false)", script)
        self.assertIn("link.setAttribute('tabindex', '-1')", script)

    def test_standalone_svg_has_complete_companion_relation_index(self):
        import tempfile
        functions = [Function("A", "caller", "fixture", "fixture.rs", 1, "{}", True),
                     Function("B", "callee", "fixture", "fixture.rs", 2, "{}", True)]
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "flow.dot"
            output = Path(temporary) / "flow.svg"
            source.write_text(render(functions, {("A", "B", "call")}, "control"))
            subprocess.run(["python3", str(Path(__file__).with_name("render_function_flow.py")),
                            str(source), str(output)], check=True, timeout=15)
            root = ET.fromstring(output.read_text())
            description = root.find("{http://www.w3.org/2000/svg}desc").text
            self.assertEqual(output.with_suffix(".relations.txt").read_text(), description + "\n")
            self.assertIn("caller", description)
            self.assertIn("callee", description)

    def test_interactive_edges_in_chromium_when_requested(self):
        browser = os.environ.get("ASB_TEST_CHROMIUM")
        if not browser:
            self.skipTest("set ASB_TEST_CHROMIUM to qualify interactive graph in a browser")
        import tempfile
        functions = [Function(f"F{i}", f"function_{i}", f"module_{i % 2}", "fixture.rs", i + 1, "{}", True)
                     for i in range(4)]
        svg = render_svg(render(functions, {(f"F{i}", f"F{(i + 1) % 4}", "call")
                                            for i in range(4)}, "control"))
        script_dir = Path(__file__).parent
        page = (script_dir / "interactive_graph_template.html").read_text(encoding="utf-8")
        for token, value in (("__TITLE__", "Fixture"), ("__SVG__", svg),
                             ("__CSS__", (script_dir / "interactive_graph.css").read_text()),
                             ("__JS__", (script_dir / "interactive_graph.js").read_text())):
            page = page.replace(token, value)
        probe = """<script>
        function probe(attempt = 0) {
          if ((document.querySelectorAll('.edge-hitbox').length < 4 ||
               !document.querySelector('.edge[aria-label]') ||
               !document.querySelector('.node[tabindex="0"]') ||
               !document.querySelector('.cluster[tabindex="0"]')) && attempt < 100) {
            setTimeout(() => probe(attempt + 1), 20); return;
          }
          try {
            const edges = [...document.querySelectorAll('.edge')];
            const nodes = [...document.querySelectorAll('.node')];
            const clusters = [...document.querySelectorAll('.cluster')];
            const edge = edges[0], path = edge.querySelector('g > a > path');
            const arrow = edge.querySelector('g > a > polygon');
            if (!path || !arrow || edges.filter(e => e.tabIndex === 0).length !== 1) throw Error('edge setup');
            if (!edge.getAttribute('aria-label').includes(' → ')) throw Error('missing accessible endpoints');
            if (nodes.filter(e => e.tabIndex === 0).length !== 1 || clusters.filter(e => e.tabIndex === 0).length !== 1) throw Error('node/module tab stops');
            for (const [items, name] of [[nodes, 'node'], [clusters, 'module']]) {
              items[0].focus();
              if (document.activeElement !== items[0] || !items[0].getAttribute('aria-label')) throw Error(name + ' focus/name');
              items[0].dispatchEvent(new KeyboardEvent('keydown', {key:'ArrowRight', bubbles:true}));
              if (document.activeElement !== items[1] || items.filter(e => e.tabIndex === 0).length !== 1) throw Error(name + ' keyboard');
              items[1].dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', bubbles:true}));
              if (!items[1].classList.contains('is-pinned') || document.activeElement !== items[1]) throw Error(name + ' selection/focus');
            }
            edge.classList.add('is-hovered');
            if (getComputedStyle(path).stroke !== 'rgb(37, 99, 235)' ||
                getComputedStyle(arrow).fill !== 'rgb(37, 99, 235)') throw Error('hover highlight');
            edge.classList.remove('is-hovered'); edge.focus();
            if (getComputedStyle(path).stroke !== 'rgb(37, 99, 235)' ||
                !document.getElementById('selection').textContent.includes(edge.getAttribute('aria-label'))) throw Error('focus');
            edge.dispatchEvent(new KeyboardEvent('keydown', {key:'ArrowRight', bubbles:true}));
            if (document.activeElement !== edges[1] || edges.filter(e => e.tabIndex === 0).length !== 1) throw Error('keyboard');
            const search = document.getElementById('search');
            search.value = document.getElementById('selection').textContent.split(' → ')[1];
            search.dispatchEvent(new Event('input', {bubbles:true}));
            if (edges[1].classList.contains('is-dimmed')) throw Error('search mismatch:' + search.value);
            const matchingNodes = nodes.filter(item => !item.classList.contains('is-dimmed'));
            if (!matchingNodes.length) throw Error('no matching node');
            nodes.find(item => !matchingNodes.includes(item)).focus();
            document.activeElement.dispatchEvent(new KeyboardEvent('keydown', {key:'ArrowRight', bubbles:true}));
            if (!matchingNodes.includes(document.activeElement)) throw Error('filtered node keyboard');
            search.focus(); search.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', bubbles:true}));
            if (!document.activeElement.classList.contains('edge') || document.activeElement.classList.contains('is-dimmed')) throw Error('search jump');
            document.getElementById('next-relation').click();
            if (!document.activeElement.classList.contains('edge') || document.activeElement.classList.contains('is-dimmed')) throw Error('next relation');
            edges[1].dispatchEvent(new KeyboardEvent('keydown', {key:'ArrowRight', bubbles:true}));
            if (document.activeElement.classList.contains('is-dimmed')) throw Error('filtered keyboard');
            document.body.dataset.probe = 'passed';
          } catch (error) { document.body.dataset.probe = 'failed:' + error.message; }
        }
        setTimeout(probe, 20);
        </script>"""
        page = page.replace("</body>", probe + "</body>")
        with tempfile.TemporaryDirectory(prefix="asb-graph-browser-") as temporary:
            fixture = Path(temporary) / "fixture.html"
            fixture.write_text(page, encoding="utf-8")
            result = subprocess.run([browser, "--headless", "--no-sandbox", "--disable-gpu",
                                     "--virtual-time-budget=3000", "--dump-dom", fixture.as_uri()],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('data-probe="passed"', result.stdout,
                          re.search(r'data-probe="[^"]*"', result.stdout).group(0)
                          if 'data-probe="' in result.stdout else result.stderr)

    def test_interactive_unlabeled_uml_edge_in_chromium_when_requested(self):
        browser = os.environ.get("ASB_TEST_CHROMIUM")
        if not browser:
            self.skipTest("set ASB_TEST_CHROMIUM to qualify interactive graph in a browser")
        import tempfile
        svg = subprocess.run(["dot", "-Tsvg"],
                             input='digraph G { A [label="Caller"]; B [label="Callee"]; A -> B; }',
                             text=True, capture_output=True, check=True).stdout
        script_dir = Path(__file__).parent
        page = (script_dir / "interactive_graph_template.html").read_text(encoding="utf-8")
        for token, value in (("__TITLE__", "UML Fixture"), ("__SVG__", svg),
                             ("__CSS__", (script_dir / "interactive_graph.css").read_text()),
                             ("__JS__", (script_dir / "interactive_graph.js").read_text())):
            page = page.replace(token, value)
        probe = """<script>
        function probe(attempt = 0) {
          const edge = document.querySelector('.edge[role]');
          if (!edge && attempt < 100) { setTimeout(() => probe(attempt + 1), 20); return; }
          try {
            edge.focus();
            const expected = 'Caller → Callee';
            const selection = document.getElementById('selection');
            if (edge.getAttribute('aria-label') !== expected || selection.textContent !== expected)
              throw Error('unlabeled edge focus duplicates endpoints');
            edge.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', bubbles:true}));
            if (selection.textContent !== expected) throw Error('unlabeled edge selection duplicates endpoints');
            document.body.dataset.probe = 'passed';
          } catch (error) { document.body.dataset.probe = 'failed:' + error.message; }
        }
        setTimeout(probe, 20);
        </script>"""
        page = page.replace("</body>", probe + "</body>")
        with tempfile.TemporaryDirectory(prefix="asb-uml-browser-") as temporary:
            fixture = Path(temporary) / "fixture.html"
            fixture.write_text(page, encoding="utf-8")
            result = subprocess.run([browser, "--headless", "--no-sandbox", "--disable-gpu",
                                     "--virtual-time-budget=3000", "--dump-dom", fixture.as_uri()],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('data-probe="passed"', result.stdout,
                          re.search(r'data-probe="[^"]*"', result.stdout).group(0)
                          if 'data-probe="' in result.stdout else result.stderr)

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
