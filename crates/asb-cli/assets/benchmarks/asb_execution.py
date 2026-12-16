"""Agent/provider/benchmark-neutral execution inside an owned Docker workspace.

No host mounts, host networking or privileged container mode. A stopped shell
gate reports both namespace and daemon-host PIDs before the caller attaches
collectors and resumes execution. Docker-daemon PIDs are deliberately not
claimed to be local-host PIDs: the caller must establish that separately.
"""
from contextlib import contextmanager
import io
import json
import math
import os
import platform
from pathlib import Path
import re
import secrets
import stat
import tarfile
import threading
import time
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - Docker Desktop does not expose POSIX locks.
    fcntl = None


class ExecutionError(RuntimeError):
    pass


# Docker can briefly refuse an exec request while several independently
# prepared guest gates are resumed together. A resume request is idempotent
# for a stopped gate, but issuing every request to the daemon at precisely the
# same instant is not required for a concurrent benchmark. The local mutex
# handles a multi-threaded caller; POSIX advisory locking extends the same
# tiny control-plane critical section across the independently launched host
# Python processes used by a sweep. Agent and evaluator execution remain fully
# concurrent.
_GATE_RESUME_LOCK = threading.Lock()
_WORKSPACE_CONTROL_LOCK = threading.Lock()


def _gate_resume_lock_path():
    """Return a user-private, host-wide advisory-lock path for Docker resumes."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return Path(tempfile.gettempdir()) / f"asb-docker-gate-resume-{uid}.lock"


def _workspace_control_lock_path():
    """Match the Docker session control lock without importing its asset."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return Path(tempfile.gettempdir()) / f"asb-docker-control-{uid}.lock"


@contextmanager
def _workspace_control_section(wait_seconds=600):
    """Serialize bounded workspace create/start calls across local workers."""
    if (isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float))
            or wait_seconds <= 0):
        raise ExecutionError("workspace Docker control requires a positive wait allowance")
    with _WORKSPACE_CONTROL_LOCK:
        if fcntl is None:
            yield
            return
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if not hasattr(os, "O_NOFOLLOW"):
            raise ExecutionError("cannot safely coordinate workspace Docker control")
        flags |= os.O_NOFOLLOW
        try:
            fd = os.open(_workspace_control_lock_path(), flags, 0o600)
        except OSError as error:
            raise ExecutionError("cannot open workspace Docker-control coordination lock") from error
        try:
            metadata = os.fstat(fd)
            expected_uid = os.geteuid() if hasattr(os, "geteuid") else metadata.st_uid
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid:
                raise ExecutionError("workspace Docker-control lock is not a private regular file")
            os.fchmod(fd, 0o600)
            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise ExecutionError("workspace Docker control did not obtain its bounded coordination lock")
                    time.sleep(0.02)
                except OSError as error:
                    raise ExecutionError("cannot acquire workspace Docker-control coordination lock") from error
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextmanager
def _gate_resume_section(aborted):
    """Serialize a bounded Docker control-plane operation across sweep workers."""
    with _GATE_RESUME_LOCK:
        # Windows Docker hosts have no fcntl module. Preserve the existing
        # in-process protection there; the concurrent-daemon refusal repaired
        # here was observed on a native Linux Docker daemon.
        if fcntl is None:
            yield
            return
        path = _gate_resume_lock_path()
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if not hasattr(os, "O_NOFOLLOW"):
            raise ExecutionError("cannot safely coordinate concurrent Docker gate resumes")
        flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as error:
            raise ExecutionError("cannot open Docker gate-resume coordination lock") from error
        try:
            metadata = os.fstat(fd)
            expected_uid = os.geteuid() if hasattr(os, "geteuid") else metadata.st_uid
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != expected_uid:
                raise ExecutionError("Docker gate-resume coordination lock is not a private regular file")
            os.fchmod(fd, 0o600)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if aborted():
                        raise ExecutionError("container execution preparation was cancelled or exceeded its deadline")
                    # The caller's preparation budget is the authoritative
                    # bound.  A fixed short lock-acquisition deadline makes a
                    # legitimate high-concurrency cohort fail simply because
                    # earlier replicas are performing their bounded recovery.
                    # Keep this wait cancellable and let that budget decide.
                    time.sleep(0.02)
                except OSError as error:
                    raise ExecutionError("cannot coordinate container execution gate resume") from error
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _parse_cpu_list(value):
    """Decode a bounded Linux cpulist without inventing or reordering IDs."""
    if not isinstance(value, str) or not value or len(value) > 65536:
        raise ExecutionError("invalid container CPU allocation")
    seen = set()
    for item in value.split(","):
        if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", item):
            raise ExecutionError("invalid container CPU allocation")
        bounds = item.split("-")
        first, last = int(bounds[0]), int(bounds[-1])
        if first > last or last > 1048575 or last - first + 1 > 65536 - len(seen):
            raise ExecutionError("container CPU allocation exceeds its bounds")
        for cpu in range(first, last + 1):
            if cpu in seen:
                raise ExecutionError("container CPU allocation contains a duplicate")
            seen.add(cpu)
    return seen


def requested_cpu_set():
    """Read a validated allocation passed by the ASB workload controller."""
    value = os.environ.get("ASB_CPU_ALLOCATION")
    return None if value is None else sorted(_parse_cpu_list(value))


def apply_compose_cpu_set(service, cpus):
    """Place an ASB-controlled Compose service without discarding its constraints."""
    if cpus is None:
        return
    requested = ",".join(map(str, cpus))
    expected = _parse_cpu_list(requested)
    previous = service.get("cpuset")
    if previous is not None and _parse_cpu_list(previous) != expected:
        raise ExecutionError("task Compose CPU set conflicts with the selected allocation")
    service["cpuset"] = requested


def verify_compose_cpu_set(client, attempt, cpus, services=None):
    """Verify every running owned service; an empty result is not evidence."""
    if cpus is None:
        return
    containers = client.containers.list(filters={"label": ["asb.attempt=" + attempt]})
    if not containers:
        raise ExecutionError("no running owned Compose containers available for CPU verification")
    expected = ",".join(map(str, cpus))
    observed_services = set()
    for container in containers:
        labels = container.attrs.get("Config", {}).get("Labels", {}) or {}
        if labels.get("asb.owner") != "asb" or labels.get("asb.attempt") != attempt:
            raise ExecutionError("Compose CPU verification found a container outside this attempt")
        service = labels.get("com.docker.compose.service")
        if services is not None:
            if service not in services:
                raise ExecutionError("Compose CPU verification found an undeclared service")
            observed_services.add(service)
        verify_container_cpu_set(container, expected)
    if services is not None and observed_services != set(services):
        raise ExecutionError("not every declared Compose service has a running verified container")


def require_native_compose_service(service):
    """Pin delegated Compose services to the native host platform."""
    host = {"x86_64":"amd64", "amd64":"amd64", "aarch64":"arm64", "arm64":"arm64"}.get(platform.machine().lower())
    if host is None:
        raise ExecutionError("cannot verify native platform for this Compose workload")
    expected = "linux/" + host
    requested = service.get("platform")
    if requested is not None and requested != expected:
        raise ExecutionError("workload service requests a non-native platform; emulation is not supported")
    build = service.get("build")
    if isinstance(build, dict) and any(item != expected for item in build.get("platforms", [])):
        raise ExecutionError("workload build requests a non-native platform; emulation is not supported")
    service["platform"] = expected


def require_native_docker_host(client):
    aliases = {"x86_64":"amd64", "amd64":"amd64", "aarch64":"arm64", "arm64":"arm64"}
    host = aliases.get(platform.machine().lower())
    try:
        info = client.info()
    except Exception as error:
        raise ExecutionError("cannot verify Docker host architecture for native workload execution") from error
    daemon = aliases.get(str(info.get("Architecture", "")).lower())
    if host is None or daemon != host or info.get("OSType") != "linux":
        raise ExecutionError("Docker host must match the native Linux host architecture; emulation is not supported")
    return host


def require_native_image(client, image):
    """Reject mismatched images before creating any workload container."""
    host = require_native_docker_host(client)
    aliases = {"x86_64":"amd64", "amd64":"amd64", "aarch64":"arm64", "arm64":"arm64"}
    actual = aliases.get(str(image.attrs.get("Architecture", "")).lower())
    if actual != host or image.attrs.get("Os") != "linux":
        raise ExecutionError("workload image and Docker host must match the native Linux host architecture; emulation is not supported")


def principal_observation(metadata):
    """Optional owner-authored evidence, never a Docker/carrier exit inference."""
    exact = metadata.get("process_termination")
    diagnostic = metadata.get("process_termination_diagnostic")
    valid = exact is None or (isinstance(exact, dict) and (
        (set(exact) == {"kind", "code"} and exact.get("kind") == "code"
         and type(exact.get("code")) is int and -(2**31) <= exact["code"] < 2**31)
        or (set(exact) == {"kind", "signal"} and exact.get("kind") == "signal"
            and type(exact.get("signal")) is int and 1 <= exact["signal"] <= 127)))
    if (not valid or diagnostic not in [None, "malformed", "unavailable"]
            or diagnostic is not None and exact is not None):
        return {"process_termination": None, "process_termination_diagnostic": "malformed"}
    result = {"process_termination": exact}
    if diagnostic is not None:
        result["process_termination_diagnostic"] = diagnostic
    return result


# The archive-created marker admits only this outer shell.  It remains as
# container teardown evidence, but descendants receive no stale capability.
GATE = 'printf "__ASB_GATE__:%s\\n" "$$"; while [ ! -f "$ASB_GATE_RELEASE" ]; do sleep 0.05; done; unset ASB_GATE_RELEASE; exec "$@"'
MAX_ARGUMENT_BYTES = 1024 * 1024
_GATE_TRANSPORT_START_ATTEMPTS = 5


def release_gate(api, container, release_path):
    """Release one private gate through the existing Docker API, without exec."""
    if not isinstance(release_path, str) or re.fullmatch(
            r"(?:/tmp|/opt/asb-private/attempt)/\.asb-gate-release-[0-9a-f]{32}", release_path) is None:
        raise ExecutionError("invalid container execution gate release path")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as contents:
        member = tarfile.TarInfo(release_path.rsplit("/", 1)[1])
        member.mode, member.mtime, member.size = 0o600, 0, 0
        contents.addfile(member)
    try:
        accepted = api.put_archive(container.id, path=str(Path(release_path).parent), data=archive.getvalue())
    except Exception as error:
        raise ExecutionError("cannot release container execution gate") from error
    if accepted is not True:
        raise ExecutionError("Docker rejected container execution gate release")


def resume_application_gate(api, container, namespace_pid, aborted):
    """Boundedly resume the exact stopped application principal inside its owned namespace."""
    if type(namespace_pid) is not int or namespace_pid <= 1:
        raise ExecutionError("invalid application gate namespace PID")
    if not callable(aborted):
        raise ExecutionError("invalid application gate cancellation probe")
    result, settled = [], threading.Event()
    def control():
        stream = None
        try:
            created = api.exec_create(container.id,
                cmd=["/opt/asb-runtime/asb", "__asb-resume", str(namespace_pid)],
                stdout=True,stderr=True)
            exec_id = created.get("Id") if isinstance(created,dict) else None
            if not isinstance(exec_id,str) or not exec_id:
                raise ExecutionError("Docker did not create application gate resume control")
            stream = api.exec_start(exec_id,stream=True,demux=True)
            for out, err in stream:
                # The private helper never emits content. Do not retain even a
                # bounded prefix from an unexpected runtime or daemon response.
                if out or err:
                    raise ExecutionError("application gate resume control emitted output")
            inspection = api.exec_inspect(exec_id)
            if inspection.get("Running") is not False or inspection.get("ExitCode") != 0:
                raise ExecutionError("application gate resume control did not exit cleanly")
            result.append(None)
        except BaseException as error:
            result.append(error)
        finally:
            try:
                if stream is not None:
                    stream.close()
                    response = getattr(stream,"_response",None)
                    if response is not None:
                        response.close()
            except BaseException as error:
                if not result:
                    result.append(error)
            settled.set()
    threading.Thread(target=control,daemon=True).start()
    while not settled.wait(0.05):
        if aborted():
            raise ExecutionError("application gate resume control was cancelled or exceeded its deadline")
    if len(result) != 1 or result[0] is not None:
        raise ExecutionError("container application gate could not be resumed")


class WorkloadFrames:
    """Bounded framing for a namespace-owned supervisor, never agent stdout metadata.

    Ordinary bytes remain ordinary output; control frames require the current
    controller token and gate PID. The principal exit boundary precedes private
    result parsing and is distinct from the lifetime of workload services.
    """
    def __init__(self, pid, owner, ended):
        self.pid, self.owner, self.ended = pid, owner, ended
        self.pending = bytearray()
        self.result = None
        self.ready = False

    def feed(self, chunk):
        self.pending.extend(chunk)
        output = bytearray()
        while b"\n" in self.pending:
            line, _, remaining = self.pending.partition(b"\n")
            self.pending = bytearray(remaining)
            if line.startswith((b"__ASB_AGENT_ENDED__:", b"__ASB_WORKLOAD_READY__:")):
                if len(line) > 256:
                    raise ExecutionError("workload supervisor frame exceeds its bound")
                parts = line.split(b":")
                if (len(parts) < 3 or parts[1] != str(self.pid).encode()
                        or parts[2] != self.owner["token"].encode()):
                    raise ExecutionError("workload supervisor frame does not match its owner")
                if parts[0] == b"__ASB_AGENT_ENDED__":
                    if (self.result is not None or len(parts) != 6
                            or not all(part.isdigit() for part in parts[3:])
                            or not 0 <= int(parts[3]) <= 255 or not 0 <= int(parts[4]) <= 86410000
                            or parts[5] not in [b"0", b"1"]):
                        raise ExecutionError("invalid or repeated workload execution boundary")
                    self.result = {"exit_code":int(parts[3]), "elapsed_seconds":int(parts[4]) / 1000,
                                   "timed_out":parts[5] == b"1"}
                    if self.ended is not None:
                        self.ended(dict(self.result))
                else:
                    if (self.result is None or self.ready or len(parts) != 4
                            or parts[3] != str(self.result["exit_code"]).encode()):
                        raise ExecutionError("workload readiness preceded or contradicted execution completion")
                    self.ready = True
                    # Output after readiness belongs to retained services, not
                    # the now-frozen client observation.
                    self.pending.clear()
                    break
            else:
                output.extend(line + b"\n")
        if len(self.pending) > 512:
            if self.pending.startswith(b"__ASB_"):
                raise ExecutionError("workload supervisor frame exceeds its bound")
            output.extend(self.pending[:-512])
            del self.pending[:-512]
        return bytes(output)


class DockerExecTransport:
    """Owned demux transport, distinct from the execution's measured target.

    Alternative workload launchers implement this iterable/target/exit_status/
    close contract. They must settle partial allocations if construction fails;
    closing a transport alone never proves its client process tree quiescent.
    """
    def __init__(self, api, container, command, environment, workdir):
        self.api, self.container = api,container
        self.exec_id = api.exec_create(container.id,cmd=command,environment=environment,
            workdir=workdir,stdout=True,stderr=True)["Id"]
        self.stream = api.exec_start(self.exec_id,stream=True,demux=True)
        self.closed, self.close_error = False,None

    def __iter__(self):
        return self

    def __next__(self):
        return next(self.stream)

    def target(self, namespace_pid):
        inspection = self.api.exec_inspect(self.exec_id)
        daemon_pid = inspection.get("Pid")
        if inspection.get("Running") is not True or type(daemon_pid) is not int or daemon_pid <= 1:
            raise ExecutionError("Docker did not identify the running execution target")
        return {"container_id":self.container.id,"exec_id":self.exec_id,
            "daemon_pid":daemon_pid,"namespace_pid":namespace_pid,"pid_scope":"docker-daemon-host"}

    def exit_status(self):
        inspection = self.api.exec_inspect(self.exec_id)
        status = inspection.get("ExitCode")
        if type(status) is not int or not 0 <= status <= 255 or inspection.get("Running") is not False:
            raise ExecutionError("Docker returned no final execution status")
        return status

    def close(self):
        if self.close_error is not None:
            raise ExecutionError("execution transport closure remains unconfirmed") from self.close_error
        if self.closed:
            return
        self.closed = True
        try:
            try:
                self.stream.close()
            finally:
                response = getattr(self.stream,"_response",None)
                if response is not None:
                    response.close()
        except BaseException as error:
            self.close_error = error
            raise


def execution_target(transport, container, namespace_pid):
    """Validate routing identity without guessing a custom launcher's agent PID."""
    target = transport.target(namespace_pid)
    if (not isinstance(target,dict) or target.get("container_id") != container.id
            or target.get("exec_id") != transport.exec_id or target.get("namespace_pid") != namespace_pid
            or target.get("pid_scope") not in ["docker-daemon-host","container-namespace"]
            or (target["pid_scope"] == "docker-daemon-host" and
                (type(target.get("daemon_pid")) is not int or target["daemon_pid"] <= 1))
            or (target["pid_scope"] == "container-namespace" and target.get("daemon_pid") is not None)):
        raise ExecutionError("execution transport returned a contradictory target identity")
    return target


def verify_container_cpu_set(container, cpu_set):
    """Check the effective affinity of a running container before its work starts."""
    if cpu_set is None:
        return
    result = container.exec_run(["/bin/sh", "-c", 'while IFS= read -r line; do case "$line" in Cpus_allowed_list:*) printf "%s\\n" "$line"; exit 0;; esac; done </proc/self/status; exit 1'])
    output = result.output
    if result.exit_code != 0 or not isinstance(output, bytes) or len(output) > 65536:
        raise ExecutionError("cannot verify effective CPU allocation inside the managed container")
    try:
        line = output.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise ExecutionError("container CPU allocation is not ASCII") from error
    prefix = "Cpus_allowed_list:"
    if not line.startswith(prefix) or _parse_cpu_list(line[len(prefix):].strip()) != _parse_cpu_list(cpu_set):
        raise ExecutionError("managed container effective CPU allocation differs from the requested set")


def apparmor_measurement_requested(snapshot=False):
    requested = os.environ.get("ASB_APPARMOR_COMPLAIN_CONTAINER", "0")
    if requested not in ("0", "1"):
        raise ExecutionError("invalid AppArmor measurement profile request")
    if requested == "1":
        if os.environ.get("ASB_APPARMOR_DISPOSABLE") != "1":
            raise ExecutionError("AppArmor collection replaces Docker's default profile with complain mode. Only use an isolated disposable environment; set ASB_APPARMOR_DISPOSABLE=1 to acknowledge this and retry")
    return requested == "1"


def apply_compose_apparmor_profile(service, snapshot=False):
    if not apparmor_measurement_requested(snapshot):
        return
    if snapshot:
        # Snapshot setup needs an unconfined container; the stopped agent
        # transitions to the profile separately before collector attachment.
        return
    options = service.setdefault("security_opt", [])
    if not isinstance(options, list) or any(not isinstance(option, str) or option.startswith("apparmor=") for option in options):
        raise ExecutionError("task declares conflicting AppArmor security options; use a disposable task without an existing AppArmor override")
    options.append("apparmor=asb-observe-complain")


class ManagedDockerWorkspace:
    @classmethod
    def attach(cls, client, container, attempt, workdir, cpu_set=None, snapshot=False, snapshot_storage=None):
        """Use an official harness-created container with verified ASB ownership.

        Its owning workload session remains responsible for Compose/sidecar
        teardown; generic command execution never enumerates host resources.
        """
        labels = container.attrs.get("Config", {}).get("Labels", {}) or {}
        if labels.get("asb.owner") != "asb" or labels.get("asb.attempt") != attempt:
            raise ExecutionError("cannot attach to a task environment outside this attempt")
        workspace = cls(client, container.image, attempt, workdir, cpu_set=cpu_set,
                        snapshot=snapshot, snapshot_storage=snapshot_storage)
        host = container.attrs.get("HostConfig", {})
        if apparmor_measurement_requested(snapshot):
            expected_profile = "unconfined" if snapshot else "asb-observe-complain"
            if container.attrs.get("AppArmorProfile") != expected_profile:
                raise ExecutionError("official task container is not running under the requested asb-observe-complain profile")
        if host.get("PidMode") not in [None, "", "private"]:
            raise ExecutionError("task execution requires a private container PID namespace")
        workspace.limits = {"memory_bytes": host.get("Memory") or None,
                            "cpus": (host.get("NanoCpus") or 0) / 10**9 or None,
                            "pids": host.get("PidsLimit") if (host.get("PidsLimit") or 0) > 0 else None}
        if snapshot:
            storage = str(workspace.snapshot_storage)
            binds = host.get("Binds") or []
            expected_bind = storage + ":/asb-snapshot-storage:rw"
            if not workspace.isolated_snapshot and expected_bind not in binds:
                raise ExecutionError("attached snapshot workspace is missing its private storage mount")
            devices = host.get("Devices") or []
            has_loop = any(isinstance(device, dict) and device.get("PathOnHost") == "/dev/loop-control"
                           and device.get("PathInContainer") == "/dev/loop-control"
                           and device.get("CgroupPermissions") == "rwm" for device in devices)
            capabilities = {str(value).removeprefix("CAP_") for value in (host.get("CapAdd") or [])}
            rules = set(host.get("DeviceCgroupRules") or [])
            invalid_device = (has_loop or any(rule.startswith(('b 7:', 'c 10:229')) for rule in rules)
                              or any(':/asb-snapshot-storage:' in bind for bind in binds)) if workspace.isolated_snapshot else (
                                  not has_loop or not {"b 7:* rwm", "c 10:229 rwm"}.issubset(rules))
            if (invalid_device or not {"SYS_ADMIN", "SYS_PTRACE"}.issubset(capabilities)
                    or "apparmor=unconfined" not in (host.get("SecurityOpt") or [])):
                raise ExecutionError("attached snapshot workspace is missing required private snapshot capabilities")
        workspace.container, workspace.cleanup_status = container, "pending"
        workspace.verify_cpu_set()
        return workspace

    def __init__(self, client, image, attempt, workdir, memory_bytes=4 * 1024**3,
                 cpus=2, pids=512, journal=None, snapshot=False, snapshot_storage=None, offline=False,
                 cpu_set=None):
        if not re.fullmatch(r"asb-[0-9a-f]{32}", attempt):
            raise ExecutionError("workspace requires a unique ASB attempt identity")
        if not isinstance(workdir, str) or not workdir.startswith("/") or "\x00" in workdir:
            raise ExecutionError("workspace working directory must be absolute")
        if not 128 * 1024**2 <= memory_bytes <= 1024**4 or not 0 < cpus <= 1024 or not 16 <= pids <= 65536:
            raise ExecutionError("invalid container resource limits")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image.id):
            raise ExecutionError("workspace image must resolve to a content identity")
        self.client, self.image, self.attempt, self.workdir = client, image, attempt, workdir
        self.snapshot = snapshot
        self.isolated_snapshot = snapshot and os.environ.get('ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED') == '1'
        if cpu_set is not None:
            if (not isinstance(cpu_set, (list, tuple)) or not cpu_set or len(cpu_set) > 65536
                    or any(type(cpu) is not int or not 0 <= cpu <= 1048575 for cpu in cpu_set)):
                raise ExecutionError("container CPU allocation must be a nonempty list of logical CPU IDs")
            normalized = ",".join(map(str, cpu_set))
            if len(_parse_cpu_list(normalized)) != len(cpu_set):
                raise ExecutionError("invalid container CPU allocation")
            self.cpu_set = normalized
        else:
            self.cpu_set = None
        self.offline = offline
        self.snapshot_storage = Path(snapshot_storage).resolve() if snapshot_storage is not None else None
        self.limits = {"memory_bytes": memory_bytes, "cpus": cpus, "pids": pids}
        self.container = None
        self.journal = journal
        self.active = threading.Lock()
        self.cleanup_status = "not_created"
        self.held_executions = []
        self.image_identity = {"image_id": image.id, "repository_digests": image.attrs.get("RepoDigests", []),
                               "architecture": image.attrs.get("Architecture"), "os": image.attrs.get("Os")}

    def __enter__(self):
        if self.container is not None:
            raise ExecutionError("workspace has already been created")
        require_native_image(self.client, self.image)
        labels = {"asb.owner": "asb", "asb.attempt": self.attempt}
        if self.journal is not None:
            labels.update(self.journal.declare("containers", self.attempt))
        creation = dict(
            image=self.image.id, name=self.attempt, command=["/bin/sh", "-c", "exec tail -f /dev/null"],
            detach=True, working_dir=self.workdir,
            labels=labels,
            mem_limit=self.limits["memory_bytes"], nano_cpus=int(self.limits["cpus"] * 10**9),
            pids_limit=self.limits["pids"],
        )
        if self.cpu_set is not None:
            creation["cpuset_cpus"] = self.cpu_set
        if self.offline:
            creation["network_mode"] = "none"
        if apparmor_measurement_requested(self.snapshot):
            creation["security_opt"] = ["apparmor=asb-observe-complain"]
        if self.snapshot:
            # Experimental isolated container backend; ordinary workloads
            # retain their existing container configuration.
            if self.snapshot_storage is None or not self.snapshot_storage.is_dir():
                raise ExecutionError('snapshot workspace requires an owned project storage directory')
            creation.update(cap_add=['SYS_ADMIN', 'SYS_PTRACE'], security_opt=['apparmor=unconfined'])
            if not self.isolated_snapshot:
                creation.update(volumes={str(self.snapshot_storage): {'bind':'/asb-snapshot-storage','mode':'rw'}},
                                devices=['/dev/loop-control:/dev/loop-control:rwm'],
                                device_cgroup_rules=['b 7:* rwm','c 10:229 rwm'])
        if self.journal is not None:
            self.journal.direct_container(creation)
        try:
            # Docker create/start are short daemon control-plane operations.
            # A dense cohort may still execute concurrently after each owned
            # workspace has crossed this daemon-sensitive boundary.
            with _workspace_control_section():
                self.container = self.client.containers.create(**creation)
                self.cleanup_status = "pending"
                self.container.start()
        except Exception as error:
            if self.cpu_set is not None:
                raise ExecutionError(f"cannot create managed container with CPU allocation {self.cpu_set}: {error}") from error
            raise
        try:
            self.verify_cpu_set()
            return self
        except BaseException as error:
            self.close()
            if self.cpu_set is not None and isinstance(error, Exception) and not isinstance(error, ExecutionError):
                raise ExecutionError(f"cannot start or verify managed container CPU allocation {self.cpu_set}: {error}") from error
            raise

    def verify_cpu_set(self):
        """Verify effective task affinity inside the owned running container."""
        verify_container_cpu_set(self.container, self.cpu_set)

    def execute(self, argv, environment=None, timeout=900, output_limit=256 * 1024, before_resume=None,
                on_output=None, cancelled=None, gate="shell", preparation_timeout=None,
                workload_owner=None, on_execution_end=None, transport_factory=None, on_preparation_failure=None,
                on_release_accepted=None, on_activation_accepted=None, private_gate=False):
        if self.container is None:
            raise ExecutionError("workspace is not running")
        if not self.active.acquire(blocking=False):
            raise ExecutionError("one command is already running in this task workspace")
        try:
            return self._execute(argv, environment or {}, timeout, output_limit, before_resume, on_output, cancelled, gate, preparation_timeout,
                                 workload_owner, on_execution_end, transport_factory, on_preparation_failure, on_release_accepted, on_activation_accepted, private_gate)
        finally:
            self.active.release()

    def _execute(self, argv, environment, timeout, output_limit, before_resume, on_output, cancelled, gate, preparation_timeout,
                 workload_owner, on_execution_end, transport_factory, on_preparation_failure, on_release_accepted, on_activation_accepted, private_gate):
        if (not isinstance(argv, list) or not argv or len(argv) > 10000
                or any(not isinstance(value, str) or "\x00" in value for value in argv)
                or not isinstance(environment, dict)
                or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                       or not isinstance(value, str) or "\x00" in value for key, value in environment.items())):
            raise ExecutionError("invalid execution arguments or environment")
        if sum(len(value.encode()) for value in argv) + sum(len(key) + len(value.encode()) for key, value in environment.items()) > MAX_ARGUMENT_BYTES:
            raise ExecutionError("execution arguments and environment exceed 1 MiB")
        if not 0 < timeout <= 86400 or not 1 <= output_limit <= 64 * 1024**2:
            raise ExecutionError("invalid execution timeout or output limit")
        # Starting an owned Docker exec can be slow on emulated guests. Its
        # setup budget is independent of the command's execution timeout.
        preparation_timeout = 600 if preparation_timeout is None else preparation_timeout
        if type(preparation_timeout) not in [int,float] or not math.isfinite(preparation_timeout) or not 0 < preparation_timeout <= 7200:
            raise ExecutionError("invalid execution preparation timeout")
        if cancelled is not None and cancelled.is_set():
            raise ExecutionError("execution was cancelled before starting")
        if gate not in ["shell", "application"]:
            raise ExecutionError("unknown execution gate protocol")
        if type(private_gate) is not bool:
            raise ExecutionError("invalid execution gate location")
        if transport_factory is not None and not callable(transport_factory):
            raise ExecutionError("execution transport factory is not callable")
        if workload_owner is not None:
            if (gate != "application" or self.held_executions or not isinstance(workload_owner, dict)
                    or set(workload_owner) != {"controller_namespace", "guest_namespace", "token"}
                    or any(type(workload_owner[key]) is not int or workload_owner[key] <= 1
                           for key in ["controller_namespace", "guest_namespace"])
                    or workload_owner["guest_namespace"] == workload_owner["controller_namespace"]
                    or not isinstance(workload_owner["token"], str)
                    or re.fullmatch(r"[0-9a-f]{32}", workload_owner["token"]) is None):
                raise ExecutionError("invalid owned workload execution lifetime")
        container, api = self.container, self.client.api
        done, expired, interrupted = threading.Event(), threading.Event(), threading.Event()
        reset_needed = threading.Event()
        watchdog_error = []
        started = time.monotonic()
        execution_started = None
        def preparation_failed():
            if execution_started is None and on_preparation_failure is not None:
                try:on_preparation_failure()
                except BaseException:pass
        phase_deadline, phase_lock = [started + preparation_timeout], threading.Lock()

        def deadline():
            while not done.wait(min(0.05, timeout)):
                with phase_lock:
                    if cancelled is not None and cancelled.is_set():
                        interrupted.set()
                        break
                    if time.monotonic() >= phase_deadline[0]:
                        expired.set()
                        break
            else:
                return
            reset_needed.set()
            preparation_failed()
            try:
                # Killing this owned container terminates the entire tree,
                # including daemonized helpers, without host-wide signals.
                container.kill()
            except Exception as error:
                watchdog_error.append(type(error).__name__)

        watchdog = threading.Thread(target=deadline, daemon=True)
        watchdog.start()
        stream = None
        result = None
        primary_error = None
        execution_observed = False
        preparation_phase = "gate-transport"
        try:
            release_path = None
            gate_environment = environment
            command = argv
            # Agent gates and workload environment probes can run after a
            # snapshot has restored /tmp. Keep their volatile control files
            # in the private attempt directory, outside captured task roots.
            release_root = "/opt/asb-private/attempt" if private_gate else "/tmp"
            release_path = release_root + "/.asb-gate-release-" + secrets.token_hex(16)
            gate_environment = environment
            if gate != "application":
                gate_environment = dict(environment, ASB_GATE_RELEASE=release_path)
                command = ["/bin/sh", "-c", GATE, "asb-gate", *argv]
            # An application driver publishes its own stopped native agent
            # after preparation.  It must not inherit this outer marker: the
            # controller creates it only after that inner readiness frame.
            # A sweep creates independent Python workers.  Their agents still
            # run concurrently, but concurrently creating the paused Docker
            # gate streams overwhelms some native Docker daemons before the
            # actual benchmark begins.  Serialize this short control-plane
            # phase with the same bounded interprocess gate lock used for
            # resume; release it before collector attachment and execution.
            def gate_setup_aborted():
                with phase_lock:
                    return (expired.is_set() or interrupted.is_set()
                            or time.monotonic() >= phase_deadline[0]
                            or (cancelled is not None and cancelled.is_set()))

            with _gate_resume_section(gate_setup_aborted):
                factory = transport_factory or DockerExecTransport
                # Docker may reject or drop a newly-created exec stream while
                # a dense cohort is bringing up its private controllers.  A
                # failed construction has no trustworthy target identity, so
                # reset only this owned PID namespace before retrying.  That
                # makes a possible partially-created exec unable to survive
                # into the retry, without touching another attempt.  Custom
                # launchers own their own lifecycle and are deliberately not
                # retried by this generic Docker path.
                transport_error = None
                for transport_attempt in range(_GATE_TRANSPORT_START_ATTEMPTS):
                    try:
                        stream = factory(api,container,command,gate_environment,self.workdir)
                        transport_error = None
                        break
                    except Exception as error:
                        transport_error = error
                    if transport_factory is not None:
                        raise transport_error
                    if gate_setup_aborted():
                        raise ExecutionError("container execution preparation was cancelled or exceeded its deadline") from None
                    try:
                        container.kill()
                        container.wait(timeout=125)
                        container.start()
                    except Exception as error:
                        raise ExecutionError("container execution gate transport recovery could not reset its owned container") from error
                    if transport_attempt + 1 < _GATE_TRANSPORT_START_ATTEMPTS:
                        time.sleep(min(2.0, 0.05 * (2 ** transport_attempt)))
                if transport_error is not None:
                    raise ExecutionError("container execution gate transport could not start after bounded retry") from transport_error
                preparation_phase = "gate-readiness"
                ready = bytearray()
                # Docker's multiplexed stream may deliver stderr before the gate's
                # already-written stdout readiness frame. Installer diagnostics are
                # ordinary agent output, not proof that the gate itself failed.
                # Retain them with the eventual stderr result after the gate is
                # authenticated and waiting for its private release file.
                gate_stderr = bytearray()
                for out, err in stream:
                    if err:
                        room = output_limit - len(gate_stderr)
                        if len(err) > room:
                            raise ExecutionError("container execution gate stderr exceeded its output limit before readiness")
                        gate_stderr.extend(err)
                    ready.extend(out or b"")
                    if len(ready) > 64:
                        raise ExecutionError("container execution gate returned an invalid readiness frame")
                    if ready.endswith(b"\n"):
                        break
                match = re.fullmatch(rb"__ASB_GATE__:(\d+)\n", ready)
                if match is None or expired.is_set() or interrupted.is_set():
                    # Before readiness this is the only diagnostic emitted by the
                    # private guest driver. Preserve a bounded, single-line tail
                    # so a failed pre-gate preparation can be repaired rather than
                    # being reported as an indistinguishable timeout.
                    detail = " ".join(gate_stderr.decode("utf-8", "replace").split())[-4096:]
                    message = "container execution gate did not become ready before its deadline"
                    if detail:
                        message += f": {detail}"
                    raise ExecutionError(message)
                namespace_pid = int(match.group(1))
                if namespace_pid <= 1:
                    raise ExecutionError("container gate did not identify a distinct agent process")
            try:
                preparation_phase = "gate-target"
                target = execution_target(stream,container,namespace_pid)
            except ExecutionError:
                # The watchdog may stop the container while Docker is returning
                # the target inspection. Report the actual preparation expiry
                # without accepting an absent or contradictory identity.
                with phase_lock:
                    if (expired.is_set() or interrupted.is_set() or time.monotonic() >= phase_deadline[0]
                            or (cancelled is not None and cancelled.is_set())):
                        raise ExecutionError("container execution preparation was cancelled or exceeded its deadline") from None
                raise
            if before_resume is not None:
                preparation_phase = "collector-attachment"
                before_resume(target)
            with phase_lock:
                if (expired.is_set() or interrupted.is_set() or time.monotonic() >= phase_deadline[0]
                        or (cancelled is not None and cancelled.is_set())):
                    raise ExecutionError("container execution preparation was cancelled or exceeded its deadline")
                execution_started = time.monotonic()
                # The application guest enforces the principal's own budget.
                # Its bounded post-exit cleanup and transport settlement must
                # not be charged to that budget by this outer watchdog.
                phase_deadline[0] = execution_started + timeout + (30 if gate == "application" else 0)
            def resume_aborted():
                with phase_lock:
                    return (expired.is_set() or interrupted.is_set()
                            or time.monotonic() >= phase_deadline[0]
                            or (cancelled is not None and cancelled.is_set()))

            resume_error = None
            preparation_phase = "gate-release"
            # Hold the interprocess lock through the bounded retry sequence.
            # Releasing it between attempts recreates the same Docker-daemon
            # burst that this section is intended to prevent.
            with _gate_resume_section(resume_aborted):
                # A native Docker daemon can need several seconds to accept a
                # control archive for just-created task containers under cohort pressure.
                # This sequence is process-serialized above, so exponential
                # backoff recovers the daemon without a control-plane storm.
                for resume_attempt in range(9):
                    try:
                        release_gate(api, container, release_path)
                        resume_error = None
                        break
                    except Exception:
                        resume_error = "unavailable"
                    if resume_aborted():
                        raise ExecutionError("container execution preparation was cancelled or exceeded its deadline")
                    if resume_attempt < 8:
                        time.sleep(min(2.0, 0.05 * (2 ** resume_attempt)))
            if resume_error is not None:
                raise ExecutionError("container execution gate could not be resumed after bounded retry")
            # Docker accepting the archive proves only that the daemon took
            # the release request. The Rust controller separately proves the
            # stopped host PID has resumed before admitting execution output.
            if on_release_accepted is not None:
                try:
                    on_release_accepted(target)
                except BaseException as error:
                    # The controller notification is still part of the gate
                    # release: no agent output can be admitted until it has
                    # accepted this target identity.
                    if isinstance(error, ExecutionError):
                        error.asb_preparation_phase = "gate-release"
                    raise
            if gate == "application":
                resume_application_gate(api, container, namespace_pid, resume_aborted)
            if on_activation_accepted is not None:
                try:
                    on_activation_accepted(target)
                except BaseException as error:
                    if isinstance(error, ExecutionError):
                        error.asb_preparation_phase = "gate-release"
                    raise
            stdout, stderr = bytearray(), gate_stderr
            truncated = False
            frames = WorkloadFrames(namespace_pid, workload_owner, on_execution_end) if workload_owner else None
            for out, err in stream:
                execution_observed |= bool(out or err)
                if frames is not None and out:
                    out = frames.feed(out)
                for name, destination, chunk in [("stdout", stdout, out), ("stderr", stderr, err)]:
                    if chunk:
                        if on_output is not None:
                            for start in range(0, len(chunk), 32 * 1024):
                                on_output(name, chunk[start:start + 32 * 1024])
                        room = max(0, output_limit - len(destination))
                        truncated |= len(chunk) > room
                        destination.extend(chunk[:room])
                if frames is not None and frames.ready:
                    if expired.is_set() or interrupted.is_set() or (cancelled is not None and cancelled.is_set()):
                        raise ExecutionError("retained workload handoff was cancelled")
                    metadata = container.exec_run(["cat", "/opt/asb-private/attempt/agent-result.json"])
                    if metadata.exit_code != 0 or len(metadata.output) > 1024 * 1024:
                        raise ExecutionError("retained workload has no bounded private result")
                    try:
                        metadata = json.loads(metadata.output)
                    except (ValueError, TypeError):
                        raise ExecutionError("retained workload returned malformed result metadata") from None
                    if (not isinstance(metadata, dict) or metadata.get("workload_owner") != workload_owner
                            or metadata.get("tree_quiesced") is not False
                            or (metadata.get("exit_code") if type(metadata.get("exit_code")) is int
                                else 1 if metadata.get("exit_code") is None else -1) != frames.result["exit_code"]
                            or type(metadata.get("elapsed_ms")) is not int
                            or metadata["elapsed_ms"] != round(frames.result["elapsed_seconds"] * 1000)
                            or metadata.get("timed_out") is not frames.result["timed_out"]):
                        raise ExecutionError("retained workload metadata contradicts its supervisor")
                    release_parent = getattr(stream,"release_workload_parent",None)
                    if release_parent is not None:
                        release_parent()
                    result = dict(frames.result, stdout=bytes(stdout), stderr=bytes(stderr), cancelled=False,
                                  output_truncated=truncated, preparation_seconds=execution_started-started,
                                  target=target, workload_processes_retained=True, metadata=metadata)
                    done.set()
                    watchdog.join(timeout=125)
                    if watchdog.is_alive() or watchdog_error or expired.is_set() or interrupted.is_set():
                        raise ExecutionError("retained workload handoff exceeded its execution lifetime")
                    self._hold_execution(stream)
                    stream = None
                    break
            if result is not None:
                return result
            if frames is not None and frames.pending:
                chunk = bytes(frames.pending)
                room = max(0, output_limit - len(stdout))
                truncated |= len(chunk) > room
                stdout.extend(chunk[:room])
                if on_output is not None:
                    on_output("stdout", chunk)
            status = stream.exit_status()
            if type(status) is not int or not 0 <= status <= 255:
                raise ExecutionError("execution transport returned no valid child exit status")
            result = {"exit_code": status, "stdout": bytes(stdout), "stderr": bytes(stderr),
                      "timed_out": expired.is_set(), "cancelled": interrupted.is_set(), "output_truncated": truncated,
                      "elapsed_seconds": time.monotonic() - execution_started,
                      "preparation_seconds": execution_started - started, "target": target}
        except BaseException as error:
            primary_error = error
            # A failed collector callback, malformed gate or protocol failure
            # must not leave a paused/live agent behind. Preserve its filesystem
            # by restarting only PID 1 after the complete old tree is gone.
            preparation_failed()
            reset_needed.set()
            try:
                container.kill()
            except Exception:
                pass
            if execution_started is None or not execution_observed:
                try:
                    if isinstance(error, ExecutionError):
                        error.asb_preparation_phase = preparation_phase
                except BaseException:
                    pass
            raise
        finally:
            done.set()
            watchdog.join(timeout=125)
            try:
                if stream is not None:
                    self._close_stream(stream)
            except BaseException as error:
                # Closing bridge IO is not proof that its actual client (or
                # launcher worker) settled. Quiesce the owned namespace too.
                reset_needed.set()
                try:
                    container.kill()
                except Exception:
                    pass
                if isinstance(error, ExecutionError):
                    error.asb_preparation_phase = preparation_phase
                # Preserve the failure which triggered teardown. A killed
                # container normally closes its relay/exec stream, and that
                # secondary cleanup error must not hide the actionable cause.
                if primary_error is None:
                    raise
            finally:
                if reset_needed.is_set() and not watchdog.is_alive() and not watchdog_error:
                    container.wait(timeout=125)
                    container.start()
        if watchdog.is_alive() or watchdog_error:
            error = ExecutionError("Docker could not stop the timed-out execution tree")
            if not execution_observed:
                error.asb_preparation_phase = preparation_phase
            raise error
        return result

    @staticmethod
    def _close_stream(stream):
        try:
            stream.close()
        finally:
            response = getattr(stream, "_response", None)
            if response is not None:
                response.close()

    def _hold_execution(self, stream):
        errors = []
        def drain():
            try:
                for _chunk in stream:
                    pass
            except Exception:
                # Namespace teardown closes Docker's attached stream. Grading
                # and cleanup status come from the owning SDK, not this drain.
                pass
            finally:
                try:
                    self._close_stream(stream)
                except BaseException as error:
                    errors.append(type(error).__name__)
        worker = threading.Thread(target=drain, daemon=True)
        self.held_executions.append((stream, worker, errors))
        worker.start()

    def join_held_executions(self):
        """Call after the owning SDK stops/removes its namespace, never before grading."""
        for stream, worker, errors in self.held_executions:
            worker.join(timeout=2)
            if worker.is_alive():
                self._close_stream(stream)
                worker.join(timeout=2)
            if worker.is_alive():
                raise ExecutionError("owned workload output transport did not stop after namespace teardown")
            if errors:
                raise ExecutionError("owned workload transport closure remains unconfirmed after namespace teardown")
        self.held_executions.clear()

    def quiesce_unconfirmed_agent(self):
        """Stop every process in this owned PID namespace, retaining its files.

        A failed/old guest supervisor cannot publish a trustworthy completion
        acknowledgement. Container exit must be observed before restarting its
        original entry point and considering any partial submission for grading.
        """
        if not self.active.acquire(blocking=False):
            raise ExecutionError("cannot stop an unconfirmed agent during another task operation")
        try:
            container = self.container
            if container is None:
                raise ExecutionError("unconfirmed agent workspace is no longer available")
            container.reload()
            labels = container.attrs.get("Config", {}).get("Labels", {}) or {}
            if (labels.get("asb.owner") != "asb" or labels.get("asb.attempt") != self.attempt
                    or container.attrs.get("HostConfig", {}).get("PidMode") not in [None, "", "private"]):
                raise ExecutionError("refused process-tree reset outside this owned PID namespace")
            if container.attrs.get("State", {}).get("Running", True):
                container.kill()
            container.wait(timeout=125)
            container.start()
        except ExecutionError:
            raise
        except Exception as error:
            raise ExecutionError("could not confirm stopped agent tree before submission capture") from error
        finally:
            self.active.release()

    def close(self):
        if self.container is None:
            return
        labels = self.container.attrs.get("Config", {}).get("Labels", {}) or {}
        if labels.get("asb.owner") != "asb" or labels.get("asb.attempt") != self.attempt:
            self.cleanup_status = "ownership_mismatch"
            raise ExecutionError("refused cleanup of a container outside this attempt")
        try:
            self.container.remove(force=True)
            self.join_held_executions()
            self.cleanup_status = "removed"
            self.container = None
        except Exception:
            self.cleanup_status = "error"
            raise

    def __exit__(self, *_exception):
        self.close()
