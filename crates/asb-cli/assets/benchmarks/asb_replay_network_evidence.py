"""Best-effort Docker network diagnostics, not proof of offline execution."""
import datetime
import json
import os
import selectors
import subprocess
import time

MAX_EVENTS = 4096
MAX_BYTES = 2 * 1024 * 1024
QUERY_SECONDS = 3


def _topology(container):
    # The isolation step already refreshed these attributes. Do not add a
    # network operation to the stopped launch gate.
    networks = container.attrs.get("NetworkSettings", {}).get("Networks")
    if not isinstance(networks, dict):
        return "unavailable"
    if any(name != "none" for name in networks):
        return "routed"
    if any(not isinstance(value, dict) or value.get("IPAddress") or value.get("GlobalIPv6Address")
           for value in networks.values()):
        return "routed"
    return "no-routed-docker-network"


def _timestamp(ns):
    seconds, nanos = divmod(ns, 1_000_000_000)
    stamp = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def _query(command, start_ns, end_ns):
    """Read a bounded completed Docker event interval without holding SDK slots."""
    if not command:
        return "unavailable", []
    process = None
    chunks = bytearray()
    status = "unavailable"
    try:
        process = subprocess.Popen(
            [*command, "events", "--since", _timestamp(start_ns), "--until", _timestamp(end_ns),
             "--filter", "type=network", "--format", "{{json .}}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + QUERY_SECONDS
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = "timeout"
                    break
                if not selector.select(remaining):
                    status = "timeout"
                    break
                part = os.read(process.stdout.fileno(), min(65536, MAX_BYTES + 1 - len(chunks)))
                if not part:
                    status = "completed" if process.wait(timeout=remaining) == 0 else "unavailable"
                    break
                chunks.extend(part)
                if len(chunks) > MAX_BYTES:
                    status = "limit-exceeded"
                    break
    except (OSError, ValueError, subprocess.SubprocessError):
        status = "unavailable"
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=1)
            except subprocess.SubprocessError:
                status = "unavailable"
            if process.stdout is not None:
                process.stdout.close()
    # Docker's JSON-lines protocol is LF-delimited. A bare CR in an
    # unfinished record is not proof that the record was fully delivered.
    lines = chunks.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    else:
        lines.pop()
        if status == "completed":
            status = "invalid-event"
    if len(lines) > MAX_EVENTS:
        status = "limit-exceeded"
        lines = lines[:MAX_EVENTS]
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except (ValueError, UnicodeDecodeError):
            return "invalid-event", events
    return status, events


def _attachment_observation(query, events, container_id):
    """Classify only owned-container attachment events in returned history."""
    attached = detached = 0
    valid = query == "completed"
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("Actor"), dict):
            valid = False
            continue
        attrs = event["Actor"].get("Attributes")
        action = event.get("Action")
        if not isinstance(attrs, dict) or not isinstance(attrs.get("container"), str):
            valid = False
            continue
        if action not in ("connect", "disconnect"):
            valid = False
            continue
        if attrs["container"] == container_id:
            attached += action == "connect"
            detached += action == "disconnect"
    state = "observed" if attached else "none-in-returned-history" if valid else "unknown"
    return state, valid, attached, detached


class ReplayNetworkEvidence:
    def __init__(self, container, artifacts, command):
        self.artifacts = artifacts
        self.start_ns = time.time_ns()
        self.start_monotonic_ns = time.monotonic_ns()
        self.container_id = getattr(container, "id", None)
        self.before = _topology(container)
        self.command = list(command) if command else []

    def finish(self):
        end_ns = time.time_ns()
        elapsed = max(0, time.monotonic_ns() - self.start_monotonic_ns)
        clock_discontinuity = abs((end_ns - self.start_ns) - elapsed) > 1_000_000_000
        query, events = "unavailable", []
        if isinstance(self.container_id, str) and self.container_id and not clock_discontinuity:
            query, events = _query(self.command, self.start_ns, end_ns)
        state, valid, attached, detached = _attachment_observation(query, events, self.container_id)
        if query == "completed" and not valid:
            query = "invalid-event"
        record = {
            "schema_version": 1,
            "scope": "snapshot-replay-docker-network-diagnostic-v1",
            "status": "partial" if query == "completed" else "unavailable",
            "wall_start_unix_ns": self.start_ns,
            "wall_end_unix_ns": end_ns,
            "elapsed_monotonic_ns": elapsed,
            "clock_discontinuity": clock_discontinuity,
            "topology_before": self.before,
            "docker_event_query": query,
            "docker_events_examined": len(events) if query == "completed" else None,
            "container_network_connect_events": attached if query == "completed" else None,
            "container_network_disconnect_events": detached if query == "completed" else None,
            "docker_network_attachment_observation": {
                "state": state,
                "scope": "owned-container-connect-events-in-returned-docker-history",
                "positive_event_count_lower_bound": attached if attached else None,
                "limitations": "Docker network attachments are not socket activity or evidence of external traffic; history may be incomplete even after a successful query",
            },
            "coverage": {
                "docker_history": "best-effort; daemon retention, restarts and event loss are not detectable",
                "continuous_monitoring": "unavailable",
                "socket_activity": "unobserved",
                "alternate_namespaces": "unobserved",
                "relay_egress": "unobserved",
                "offline_proof": False,
            },
        }
        try:
            path = self.artifacts / "replay-network-evidence.json"
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                json.dump(record, output, sort_keys=True, separators=(",", ":"))
                output.write("\n")
        except OSError:
            pass
