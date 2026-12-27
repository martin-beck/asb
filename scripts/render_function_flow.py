#!/usr/bin/env python3
"""Render function flow SVGs with linear-time edge-label placement."""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from math import floor
from pathlib import Path

SVG = "http://www.w3.org/2000/svg"
XLINK = "http://www.w3.org/1999/xlink"
ET.register_namespace("", SVG)
ET.register_namespace("xlink", XLINK)
COORDINATE = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?")
CELL_WIDTH = 256
CELL_HEIGHT = 10
GLYPH_WIDTH = 7
MAX_PLACEMENT_STEPS = 12


def label_width(label: str) -> float:
    # Graphviz's Helvetica substitute can make W almost a full em wide.
    # Reserve one em per character for the 7pt labels.
    return max(8, len(label) * GLYPH_WIDTH)


def cells(bounds: tuple[float, float, float, float]):
    left, top, right, bottom = bounds
    for col in range(floor(left / CELL_WIDTH), floor(right / CELL_WIDTH) + 1):
        for row in range(floor(top / CELL_HEIGHT), floor(bottom / CELL_HEIGHT) + 1):
            yield col, row


def intersects(a, b):
    return a[0] < b[2] and a[2] > b[0] and a[1] < b[3] and a[3] > b[1]


def reserve(bounds, occupied):
    for cell in cells(bounds):
        occupied[cell].append(bounds)


def place_label(x: float, y: float, label: str, occupied: dict) -> tuple[float, float] | None:
    width = label_width(label)
    for offset in range(MAX_PLACEMENT_STEPS + 1):
        candidate_y = y + (0 if offset == 0 else ((offset + 1) // 2) * 10 * (1 if offset % 2 else -1))
        bounds = (x - width / 2 - 1, candidate_y - 8,
                  x + width / 2 + 1, candidate_y + 2)
        leader = (x - 0.5, min(y, candidate_y - 3), x + 0.5, max(y, candidate_y - 3))
        if all(not intersects(bounds, other) and not intersects(leader, other)
               for cell in set(cells(bounds)) | set(cells(leader)) for other in occupied[cell]):
            reserve(bounds, occupied)
            return x, candidate_y
    return None


def reserve_nodes(root: ET.Element, occupied: dict) -> None:
    for group in root.iter(f"{{{SVG}}}g"):
        if group.get("class") != "node":
            continue
        polygon = group.find(f"{{{SVG}}}polygon")
        path = group.find(f"{{{SVG}}}path")
        shape = polygon if polygon is not None else path
        coords = COORDINATE.findall(shape.get("points" if polygon is not None else "d", "")) if shape is not None else []
        if len(coords) < 4 or len(coords) % 2:
            raise ValueError("flow node is missing its outline coordinates")
        xs, ys = list(map(float, coords[::2])), list(map(float, coords[1::2]))
        left, right, top, bottom = min(xs), max(xs), min(ys), max(ys)
        reserve((left, top, right, bottom), occupied)


def point_on_path(path: str) -> tuple[float, float]:
    # Graphviz emits an SVG move followed by cubic Bezier segments. A curve
    # endpoint is on the rendered edge; a control point need not be.
    tokens = re.findall(r"[A-Za-z]|[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?", path)
    if len(tokens) < 3 or tokens[0] != "M":
        raise ValueError("flow edge has an unsupported path")
    try:
        start = (float(tokens[1]), float(tokens[2]))
        if len(tokens) == 3:
            return start
        if tokens[3] != "C" or (len(tokens) - 4) % 6:
            raise ValueError("flow edge has an unsupported path")
        values = list(map(float, tokens[4:]))
        if not values:
            raise ValueError("flow edge has an unsupported path")
        segment = (len(values) // 6 - 1) // 2
        return values[segment * 6 + 4], values[segment * 6 + 5]
    except (ValueError, IndexError) as error:
        raise ValueError("flow edge has an unsupported path") from error


def render_svg(diagram: str) -> str:
    result = subprocess.run(["dot", "-Tsvg"], input=diagram, text=True,
                            capture_output=True, check=True)
    root = ET.fromstring(result.stdout)
    occupied = defaultdict(list)
    reserve_nodes(root, occupied)
    original_viewbox = list(map(float, root.attrib["viewBox"].split()))
    left, top, width, height = original_viewbox
    right, bottom = left + width, top + height
    graph = root.find(f"{{{SVG}}}g")
    transform = graph.get("transform", "") if graph is not None else ""
    supported = re.fullmatch(
        r"(?:scale\(1(?:\.0+)?[ ,]+1(?:\.0+)?\)\s+rotate\(0(?:\.0+)?\)\s+)?"
        r"translate\(([-+\d.eE]+)[ ,]+([-+\d.eE]+)\)", transform)
    if supported is None:
        raise ValueError("flow SVG has an unsupported graph transform")
    translate_x, translate_y = map(float, supported.groups())
    style = ET.Element(f"{{{SVG}}}style")
    style.text = (".edge .edge-label { display:none; paint-order:stroke; "
                  "stroke:white; stroke-width:2px; stroke-linejoin:round; } "
                  ".edge:hover .edge-label, .edge:focus .edge-label, "
                  ".edge:focus-within .edge-label, .edge.is-hovered .edge-label, "
                  ".edge.is-pinned .edge-label { display:inline; } "
                  ".edge:focus path { stroke:#2563eb; stroke-width:2px; }")
    root.insert(0, style)
    node_names = {}
    for group in root.iter(f"{{{SVG}}}g"):
        if group.get("class") == "node":
            title = group.find(f"{{{SVG}}}title")
            if title is not None and title.text:
                node_names[title.text] = " ".join(
                    text.text or "" for text in group.iter(f"{{{SVG}}}text")).strip() or title.text
    relations = []
    for group in root.iter(f"{{{SVG}}}g"):
        if group.get("class") != "edge":
            continue
        link = group.find(f".//{{{SVG}}}a")
        path = group.find(f".//{{{SVG}}}path")
        label = link.get(f"{{{XLINK}}}title") if link is not None else None
        if label is None or path is None:
            raise ValueError("flow edge is missing its label or path coordinates")
        anchor_x, anchor_y = point_on_path(path.get("d", ""))
        placement = place_label(anchor_x, anchor_y, label, occupied)
        x, y = placement or (anchor_x, anchor_y)
        half_width = label_width(label) / 2
        left, right = min(left, x + translate_x - half_width), max(right, x + translate_x + half_width)
        top, bottom = min(top, y + translate_y - 8), max(bottom, y + translate_y + 2)
        if placement is not None and (x, y) != (anchor_x, anchor_y):
            ET.SubElement(group, f"{{{SVG}}}line", {
                "class": "edge-label-leader", "x1": str(anchor_x), "y1": str(anchor_y),
                "x2": str(x), "y2": str(y - 3), "stroke": "#475569",
                "stroke-width": "0.5", "stroke-dasharray": "2,2", "pointer-events": "none",
            })
        text = ET.SubElement(group, f"{{{SVG}}}text", {
            "class": "edge-label" if placement is None else "edge-label-visible",
            "text-anchor": "middle", "x": str(x), "y": str(y),
            "font-family": "Helvetica", "font-size": "7.00",
        })
        title = group.find(f"{{{SVG}}}title")
        endpoints = title.text.split("->") if title is not None and title.text else []
        endpoints = [node_names.get(name.strip(), name.strip()) for name in endpoints]
        relation = f"{label}: {' -> '.join(endpoints)}" if len(endpoints) == 2 else label
        relations.append(relation)
        group.set("tabindex", "-1")
        group.set("aria-label", relation)
        if link is not None:
            link.set("tabindex", "-1")
        text.text = label
    # Keep every relation in accessible SVG metadata without per-edge tab stops.
    description = ET.Element(f"{{{SVG}}}desc", {"id": "relation-index"})
    description.text = "Relations (source -> destination):\n" + "\n".join(relations)
    root.insert(1, description)
    root.set("aria-describedby", "relation-index")
    if [left, top, right - left, bottom - top] != original_viewbox:
        root.set("viewBox", f"{left} {top} {right - left} {bottom - top}")
        root.set("width", f"{right - left}pt")
        root.set("height", f"{bottom - top}pt")
    return ET.tostring(root, encoding="unicode")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: render_function_flow.py INPUT.dot OUTPUT.svg")
    source, destination = map(Path, sys.argv[1:])
    rendered = render_svg(source.read_text(encoding="utf-8"))
    destination.write_text(rendered, encoding="utf-8")
    if destination.suffix == ".svg":
        root = ET.fromstring(rendered)
        description = root.find(f"{{{SVG}}}desc[@id='relation-index']")
        destination.with_suffix(".relations.txt").write_text(description.text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
