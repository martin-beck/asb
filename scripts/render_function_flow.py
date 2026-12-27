#!/usr/bin/env python3
"""Render function flow SVGs with linear-time edge-label placement."""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SVG = "http://www.w3.org/2000/svg"
XLINK = "http://www.w3.org/1999/xlink"
ET.register_namespace("", SVG)
ET.register_namespace("xlink", XLINK)
COORDINATE = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?")


def render_svg(diagram: str) -> str:
    result = subprocess.run(["dot", "-Tsvg"], input=diagram, text=True,
                            capture_output=True, check=True)
    root = ET.fromstring(result.stdout)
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
        text = ET.SubElement(group, f"{{{SVG}}}text", {
            "text-anchor": "middle", "x": coords[point], "y": coords[point + 1],
            "font-family": "Helvetica", "font-size": "7.00",
        })
        text.text = label
    return ET.tostring(root, encoding="unicode")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: render_function_flow.py INPUT.dot OUTPUT.svg")
    source, destination = map(Path, sys.argv[1:])
    destination.write_text(render_svg(source.read_text(encoding="utf-8")), encoding="utf-8")


if __name__ == "__main__":
    main()
