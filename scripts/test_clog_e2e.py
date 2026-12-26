#!/usr/bin/env python3
"""Opt-in privileged-host Clog integration test; retains all output evidence."""

import argparse
import html.parser
import json
from pathlib import Path
import signal
import subprocess
import sys
import time


class Report(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tag = None
        self.groups = []
        self.times = []
        self.unscoped_times = []
        self.cells = []
        self.column = 0
        self.page_links = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.column = 0
        if tag == "a":
            href = dict(attrs).get("href", "")
            if href.startswith("page-") and href.endswith(".html"):
                self.page_links.append((len(self.groups) - 1, href))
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
                if self.column == 0 and value.isdigit():
                    (self.times[-1] if self.times else self.unscoped_times).append(int(value))
                self.column += 1
            self.tag = None


def run(clog, project, root, name, command, expected_processes, collectors, mode, automatic):
    output = root / name
    result = subprocess.run(
        [clog, "run", "--project-dir", str(project), "--output", str(output), *mode,
         *([] if automatic else sum((["--collector", collector] for collector in collectors), [])), "--", *command],
        check=False,
        timeout=120,
    )
    if result.returncode:
        raise RuntimeError(f"{name} exited {result.returncode}; evidence: {output}")
    if output.stat().st_mode & 0o077:
        raise RuntimeError(f"{output} is not private")
    selection = json.loads((output / "collector-selection.json").read_text())
    if selection["mode"] != "run" or selection["automatic"] != automatic or set(selection["selected"]) != set(collectors):
        raise RuntimeError(f"{name}: incorrect collector selection receipt")
    for collector in collectors:
        measurement = output / "measurements"
        for suffix in ("stdout", "json", "stderr"):
            if not (measurement / f"{collector}.{suffix}").is_file():
                raise RuntimeError(f"missing {collector}.{suffix}")
        analysis = json.loads((measurement / f"{collector}-analysis.json").read_text())
        if analysis["collector"] != collector or analysis["status"] in ("failed", "unavailable"):
            raise RuntimeError(f"{collector} analysis unavailable")
        report = Report()
        inline = output / f"{collector}.html"
        index = report_index(output, collector)
        report.feed(index.read_text())
        if index != inline:
            for group, link in report.page_links:
                page = Report()
                page.feed((index.parent / link).read_text())
                if group < 0 or len(page.groups) != 0:
                    raise RuntimeError(f"{name}: invalid {collector} page association")
                report.times[group].extend(page.unscoped_times)
        if (len(report.groups) < expected_processes if name == "background"
                else len(report.groups) != expected_processes):
            qualifier = "at least " if name == "background" else ""
            raise RuntimeError(f"{name}: expected {qualifier}{expected_processes} {collector} processes, got {len(report.groups)}")
        if any(times != sorted(times) for times in report.times):
            raise RuntimeError(f"{name}: {collector} events are not chronological")
        if name == "threads":
            manifest_name = "complete_event_details" if collector == "apparmor" else "captured_hook_event_pages"
            manifest = analysis[manifest_name]
            tids = set()
            for page in manifest["pages"]:
                document = json.loads((measurement / manifest["directory"] / page["file"]).read_text())
                tids.update(event["actor"]["tid"] for event in document["events"])
            if len(tids) < 2:
                raise RuntimeError(f"{name}: {collector} did not retain both thread identities")
        print(f"{name}: {collector}: {len(report.groups)} process groups")


def report_index(output, collector):
    inline = output / f"{collector}.html"
    return inline if inline.is_file() else output / f"{collector}-report" / "index.html"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clog", required=True, help="absolute path to clog binary")
    parser.add_argument("--project-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new output directory")
    parser.add_argument("--collector", action="append", choices=("apparmor", "landlock"),
                        help="collector expected to be available (repeatable; default: both)")
    parser.add_argument("--automatic", action="store_true",
                        help="use automatic selection and require both collectors")
    parser.add_argument("--apparmor-complain", action="store_true",
                        help="explicitly transition the workload to the installed complain profile")
    args = parser.parse_args()
    if args.automatic and args.collector:
        parser.error("--automatic cannot be combined with --collector")
    collectors = args.collector or ["apparmor", "landlock"]
    mode = ["--apparmor-complain"] if args.apparmor_complain else []
    args.output.mkdir(mode=0o700)
    subprocess.run([args.clog, "check", "--project-dir", str(args.project_dir), *mode], check=True)
    tests = [
        ("grep", ["/usr/bin/grep", "root", "/etc/passwd"], 1),
        ("find", ["/usr/bin/find", "/etc", "-maxdepth", "1", "-name", "passwd"], 1),
        ("sort", ["/usr/bin/sort", "/etc/passwd"], 1),
        ("pipeline", ["/bin/sh", "-c", "grep root /etc/passwd | cut -d: -f1 | sort"], 4),
        ("background", ["/bin/sh", "-c", f"(sleep 1; printf completed > '{args.output / 'child-completed'}') & exit 0"], 2),
        ("threads", [sys.executable, "-c", "import threading; t=threading.Thread(target=lambda: open('/etc/hostname').read()); t.start(); t.join(); open('/etc/passwd').read()"], 1),
    ]
    for name, command, expected in tests:
        run(args.clog, args.project_dir, args.output, name, command, expected, collectors, mode, args.automatic)
    if (args.output / "child-completed").read_text() != "completed":
        raise RuntimeError("background descendant did not complete naturally")
    nonzero = args.output / "nonzero"
    result = subprocess.run([args.clog, "run", "--project-dir", str(args.project_dir),
                             "--output", str(nonzero), *mode,
                             *([] if args.automatic else sum((["--collector", collector] for collector in collectors), [])),
                             "--", "/bin/sh", "-c", "exit 7"], timeout=120, check=False)
    if result.returncode != 7 or (nonzero / "execution-incomplete.json").exists():
        raise RuntimeError("naturally completed nonzero workload was misclassified")
    for collector in collectors:
        if "INCOMPLETE EXECUTION" in report_index(nonzero, collector).read_text():
            raise RuntimeError(f"nonzero workload incorrectly marked {collector} report incomplete")
    interrupted = args.output / "interrupted"
    ready = args.output / "interrupted-workload-ready"
    process = subprocess.Popen([args.clog, "run", "--project-dir", str(args.project_dir),
                                "--output", str(interrupted), *mode,
                                *([] if args.automatic else sum((["--collector", collector] for collector in collectors), [])),
                                "--", sys.executable, "-c",
                                "import pathlib,sys,time; pathlib.Path(sys.argv[1]).touch(); time.sleep(120)",
                                str(ready)])
    try:
        deadline = time.monotonic() + 60
        while not ready.exists():
            if process.poll() is not None:
                raise RuntimeError("interrupted workload exited before becoming ready")
            if time.monotonic() >= deadline:
                raise RuntimeError("interrupted workload did not become ready")
            time.sleep(.05)
        process.send_signal(signal.SIGINT)
        if process.wait(timeout=30) != 130:
            raise RuntimeError("interrupted run did not return 130")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    marker = json.loads((interrupted / "execution-incomplete.json").read_text())
    if marker.get("complete") is not False or "interrupt" not in marker.get("reason", ""):
        raise RuntimeError("interrupted run did not record its incomplete execution")
    for collector in collectors:
        report = report_index(interrupted, collector)
        if not report.is_file():
            raise RuntimeError(f"interrupted run did not finish {collector} report")
        if "INCOMPLETE EXECUTION" not in report.read_text():
            raise RuntimeError(f"interrupted run did not mark {collector} report incomplete")
    print(f"Evidence retained in {args.output}")


if __name__ == "__main__":
    main()
