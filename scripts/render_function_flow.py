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


def place_label(x: float, y: float, label: str, occupied: dict) -> tuple[float, float]:
    # Estimate Helvetica 7pt width conservatively; long labels span cells.
    width = max(8, len(label) * 4.5)
    for offset in range(0, 1000):
        candidate_y = y + (0 if offset == 0 else ((offset + 1) // 2) * 9 * (1 if offset % 2 else -1))
        first = floor((x - width / 2) / CELL_WIDTH)
        last = floor((x + width / 2) / CELL_WIDTH)
        row = floor(candidate_y / CELL_HEIGHT)
        if all(not (abs(candidate_y - other_y) < 8 and
                    abs(x - other_x) < (width + other_width) / 2 + 2)
               for col in range(first, last + 1)
               for adjacent in range(row - 1, row + 2)
               for other_x, other_y, other_width in occupied[col, adjacent]):
            for col in range(first, last + 1):
                occupied[col, row].append((x, candidate_y, width))
            return x, candidate_y
    raise ValueError(f"cannot place flow edge label without overlap: {label!r}")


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
        centre, width = (left + right) / 2, right - left
        for col in range(floor(left / CELL_WIDTH), floor(right / CELL_WIDTH) + 1):
            for row in range(floor(top / CELL_HEIGHT), floor(bottom / CELL_HEIGHT) + 1):
                occupied[col, row].append((centre, (row + 0.5) * CELL_HEIGHT, width))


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
    translate = re.search(r"translate\(([-+\d.eE]+)[ ,]+([-+\d.eE]+)\)", transform)
    if translate is None:
        raise ValueError("flow SVG has an unsupported graph transform")
    translate_x, translate_y = map(float, translate.groups())
    for group in root.iter(f"{{{SVG}}}g"):
        if group.get("class") != "edge":
            continue
        link = group.find(f".//{{{SVG}}}a")
        path = group.find(f".//{{{SVG}}}path")
        label = link.get(f"{{{XLINK}}}title") if link is not None else None
        coords = COORDINATE.findall(path.get("d", "")) if path is not None else []
        if label is None or len(coords) < 4 or len(coords) % 2:
            raise ValueError("flow edge is missing its label or path coordinates")
        # A point on the edge, without Graphviz's quadratic label solver.
        point = (len(coords) // 4) * 2
        x, y = place_label(float(coords[point]), float(coords[point + 1]), label, occupied)
        half_width = max(8, len(label) * 4.5) / 2
        left, right = min(left, x + translate_x - half_width), max(right, x + translate_x + half_width)
        top, bottom = min(top, y + translate_y - 8), max(bottom, y + translate_y + 2)
        text = ET.SubElement(group, f"{{{SVG}}}text", {
            "text-anchor": "middle", "x": str(x), "y": str(y),
            "font-family": "Helvetica", "font-size": "7.00",
        })
        text.text = label
    if [left, top, right - left, bottom - top] != original_viewbox:
        root.set("viewBox", f"{left} {top} {right - left} {bottom - top}")
        root.set("width", f"{right - left}pt")
        root.set("height", f"{bottom - top}pt")
    return ET.tostring(root, encoding="unicode")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: render_function_flow.py INPUT.dot OUTPUT.svg")
    source, destination = map(Path, sys.argv[1:])
    destination.write_text(render_svg(source.read_text(encoding="utf-8")), encoding="utf-8")


if __name__ == "__main__":
    main()
