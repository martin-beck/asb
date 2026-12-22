#!/usr/bin/env python3
"""Opt-in privileged-host Clog integration test; retains all output evidence."""

import argparse
import html.parser
import json
from pathlib import Path
import subprocess
import sys


class Report(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tag = None
        self.groups = []
        self.times = []
        self.cells = []
        self.column = 0

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.column = 0
        if tag in ("h2", "td"):
            self.tag = tag
            self.cells = []

    def handle_data(self, data):
        if self.tag:
            self.cells.append(data)

    def handle_endtag(self, tag):
        if tag == self.tag:
            value = "".join(self.cells)
            if tag == "h2" and value.startswith("Process "):
                self.groups.append(value)
                self.times.append([])
            elif tag == "td":
                if self.column == 0 and self.times and value.isdigit():
                    self.times[-1].append(int(value))
                self.column += 1
            self.tag = None


def run(clog, project, root, name, command, minimum_processes):
    output = root / name
    result = subprocess.run(
        [clog, "run", "--project-dir", str(project), "--output", str(output), "--", *command],
        check=False,
        timeout=120,
    )
    if result.returncode:
        raise RuntimeError(f"{name} exited {result.returncode}; evidence: {output}")
    if output.stat().st_mode & 0o077:
        raise RuntimeError(f"{output} is not private")
    for collector in ("apparmor", "landlock"):
        measurement = output / "measurements"
        for suffix in ("stdout", "json", "stderr"):
            if not (measurement / f"{collector}.{suffix}").is_file():
                raise RuntimeError(f"missing {collector}.{suffix}")
        analysis = json.loads((measurement / f"{collector}-analysis.json").read_text())
        if analysis["collector"] != collector or analysis["status"] in ("failed", "unavailable"):
            raise RuntimeError(f"{collector} analysis unavailable")
        report = Report()
        report.feed((output / f"{collector}.html").read_text())
        if len(report.groups) < minimum_processes:
            raise RuntimeError(f"{name}: expected at least {minimum_processes} {collector} processes")
        if any(times != sorted(times) for times in report.times):
            raise RuntimeError(f"{name}: {collector} events are not chronological")
        print(f"{name}: {collector}: {len(report.groups)} process groups")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clog", required=True, help="absolute path to clog binary")
    parser.add_argument("--project-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new output directory")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    subprocess.run([args.clog, "check", "--project-dir", str(args.project_dir)], check=True)
    tests = [
        ("grep", ["/usr/bin/grep", "root", "/etc/passwd"], 1),
        ("find", ["/usr/bin/find", "/etc", "-maxdepth", "1", "-name", "passwd"], 1),
        ("sort", ["/usr/bin/sort", "/etc/passwd"], 1),
        ("pipeline", ["/bin/sh", "-c", "grep root /etc/passwd | cut -d: -f1 | sort"], 4),
        ("background", ["/bin/sh", "-c", "sleep 1 & exit 0"], 2),
        ("threads", [sys.executable, "-c", "import threading; t=threading.Thread(target=lambda: open('/etc/hostname').read()); t.start(); t.join(); open('/etc/passwd').read()"], 1),
    ]
    for name, command, minimum in tests:
        run(args.clog, args.project_dir, args.output, name, command, minimum)
    print(f"Evidence retained in {args.output}")


if __name__ == "__main__":
    main()
