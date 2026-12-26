"""Bounded, private JSON-lines bridge between ASB and a workload-owned task.

Agent/provider choices stay in ASB. The bridge executes the exact command and
environment supplied over stdin; credentials are never process arguments.
EOF cancels active execution, so a departed worker does not leave its agent
running until the normal benchmark deadline.
"""
import base64
import json
import os
import queue
import secrets
import sys
import threading
import time
import traceback
from enum import Enum

from asb_execution import ExecutionError

MAX_REQUEST = 1024 * 1024


def optional_completed_frame(message):
    """Keep optional replay observations inside the existing controller bound."""
    encoded = json.dumps(message)
    if len(encoded.encode()) < MAX_REQUEST:
        return encoded
    result = message.get("result")
    metadata = result.get("metadata") if isinstance(result, dict) else None
    if isinstance(metadata, dict) and "replay_observation" in metadata:
        result = dict(result, metadata=dict(metadata))
        result["metadata"].pop("replay_observation", None)
        return json.dumps(dict(message, result=result))
    return encoded
DEFAULT_IDLE_TIMEOUT = 900
# Includes the maximum configurable preparation and execution windows, both
# bounded cohort settlement barriers, collector shutdown, and protocol slack.
# Also covers 512 replicas in bounded eight-wide preparation waves and the
# subsequent deferred boundaries. It does not extend agent execution time.
MAX_IDLE_TIMEOUT = 7 * 24 * 60 * 60
ATTACHMENT_TIMEOUT = 60
REQUEST_POLL_INTERVAL = 0.05
REQUEST_QUEUE_TIMEOUT = 1
DEFAULT_EXECUTION_TIMEOUT = 900
DEFAULT_EVALUATION_TIMEOUT = 1800
INITIAL_IDLE_TIMEOUT_ENV = "ASB_TASK_SERVER_INITIAL_IDLE_TIMEOUT_SECONDS"


class Operation(str, Enum):
    EXECUTE = "execute"
    AGENT = "agent"
    RESUME = "resume"
    ACTIVATE = "activate"
    CAPTURE = "capture"
    EVALUATE = "evaluate"
    CLOSE = "close"
    CANCEL = "cancel"
    INITIAL_MATERIAL = "initial-material"
    SUPERVISOR_ACK = "supervisor_ack"


class Event(str, Enum):
    READY = "ready"
    PAUSED = "paused"
    RELEASE_ACCEPTED = "release_accepted"
    ACTIVATION_ACCEPTED = "activation_accepted"
    OUTPUT = "output"
    EXECUTION_ENDED = "execution_ended"
    COMPLETED = "completed"
    SUBMISSION = "submission"
    EVALUATED = "evaluated"
    ERROR = "error"
    CLOSED = "closed"
    INITIAL_MATERIAL = "initial-material"
    PREPARATION_FAILED = "preparation_failed"
    SNAPSHOT_SUPERVISOR = "snapshot_supervisor"


class SupervisorAcks:
    """Route bounded optional replies separately from normal task requests."""
    def __init__(self):
        self.lock = threading.Lock()
        self.waiters = {}

    def begin(self):
        token = secrets.token_hex(16)
        waiter = queue.Queue(maxsize=1)
        with self.lock:
            self.waiters[token] = waiter
        return token, waiter

    def deliver(self, request):
        token = request.get("token")
        with self.lock:
            waiter = self.waiters.get(token) if isinstance(token, str) else None
            if waiter is not None:
                try:
                    waiter.put_nowait(request)
                except queue.Full:
                    pass

    def end(self, token):
        with self.lock:
            self.waiters.pop(token, None)


def idle_timeout_seconds(request, fallback):
    """Validate the controller's bounded post-agent cohort wait window."""
    if "idle_timeout_seconds" not in request:
        return fallback
    value = request["idle_timeout_seconds"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ExecutionError("workload controller supplied an invalid idle timeout")
    if value < DEFAULT_IDLE_TIMEOUT or value > MAX_IDLE_TIMEOUT:
        raise ExecutionError("workload controller supplied an out-of-range idle timeout")
    return value


def initial_idle_timeout_seconds():
    """Read the bounded pre-request wait supplied by the workload controller."""
    value = os.environ.get(INITIAL_IDLE_TIMEOUT_ENV)
    if value is None:
        return DEFAULT_IDLE_TIMEOUT
    if not value.isdecimal():
        raise ExecutionError("workload controller supplied an invalid initial idle timeout")
    seconds = int(value)
    if seconds < DEFAULT_IDLE_TIMEOUT or seconds > MAX_IDLE_TIMEOUT:
        raise ExecutionError("workload controller supplied an out-of-range initial idle timeout")
    return seconds


def serve(task, source, destination, idle_timeout=None):
    marker_fd_text = os.environ.pop('ASB_CONTROLLER_MARKER_FD', None)
    marker_transport = None
    if marker_fd_text is not None:
        import socket
        try:
            marker_transport = socket.socket(fileno=int(marker_fd_text))
            marker_transport.set_inheritable(False)
        except (OSError, ValueError):
            marker_transport = None
    if idle_timeout is None:
        idle_timeout = initial_idle_timeout_seconds()
    requests = queue.Queue(maxsize=64)
    supervisor_acks = SupervisorAcks()
    peer_closed, stop_reader = threading.Event(), threading.Event()
    task.cancelled = peer_closed
    # Only an explicit close reaching the task loop authorizes destructive
    # normal teardown. EOF, failed publication, malformed input and signals
    # retain the attempt for adapter-owned submission/evaluation recovery.
    task.interrupted = True

    emission_lock = threading.Lock()
    def emit(event, **fields):
        with emission_lock:
            message = {"event": event.value, **fields}
            encoded = optional_completed_frame(message) if event == Event.COMPLETED else json.dumps(message)
            destination.write(encoded + "\n")
            destination.flush()

    def reader():
        try:
            while not stop_reader.is_set():
                line = source.readline(MAX_REQUEST + 1)
                if not line:
                    peer_closed.set()
                    return
                if len(line.encode()) > MAX_REQUEST or not line.endswith("\n"):
                    peer_closed.set()
                    return
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise ValueError("request must be an object")
                if request.get("op") == Operation.CANCEL:
                    peer_closed.set()
                    return
                if request.get("op") == Operation.SUPERVISOR_ACK:
                    supervisor_acks.deliver(request)
                    continue
                requests.put(request, timeout=REQUEST_QUEUE_TIMEOUT)
        except (OSError, ValueError, queue.Full):
            peer_closed.set()

    def receive(timeout=None, cap_idle=True):
        # Polling this event also handles EOF while idle or paused. No global
        # filesystem leases or stale process-name assumptions are involved.
        timeout = idle_timeout if timeout is None else min(timeout, idle_timeout) if cap_idle else timeout
        deadline = time.monotonic() + timeout
        while True:
            if peer_closed.is_set():
                raise ExecutionError("ASB controller disconnected")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ExecutionError("ASB controller did not respond before the protocol deadline")
            try:
                request = requests.get(timeout=min(REQUEST_POLL_INTERVAL, remaining))
                if time.monotonic() >= deadline:
                    raise ExecutionError("ASB controller did not respond before the protocol deadline")
                return request
            except queue.Empty:
                pass

    def attach(target, preparation_budget=None):
        emit(Event.PAUSED, target=target)
        response = receive(timeout=preparation_budget.remaining() if preparation_budget else ATTACHMENT_TIMEOUT,
                           cap_idle=preparation_budget is None)
        if response.get("op") != Operation.RESUME or response.get("exec_id") != target["exec_id"]:
            raise ExecutionError("execution was cancelled before collector attachment completed")

    def release_accepted(target, preparation_budget=None):
        exec_id = target.get("exec_id") if isinstance(target, dict) else None
        if not isinstance(exec_id, str) or not exec_id:
            raise ExecutionError("execution release was accepted without a valid target identity")
        emit(Event.RELEASE_ACCEPTED, exec_id=exec_id)
        response = receive(timeout=preparation_budget.remaining() if preparation_budget else ATTACHMENT_TIMEOUT,
                           cap_idle=preparation_budget is None)
        if response.get("op") != Operation.ACTIVATE or response.get("exec_id") != exec_id:
            raise ExecutionError("execution was cancelled before collector activation completed")

    def activation_accepted(target):
        exec_id = target.get("exec_id") if isinstance(target, dict) else None
        if not isinstance(exec_id, str) or not exec_id:
            raise ExecutionError("execution activation was accepted without a valid target identity")
        emit(Event.ACTIVATION_ACCEPTED, exec_id=exec_id)

    def output(name, chunk):
        emit(Event.OUTPUT, stream=name, data=base64.b64encode(chunk).decode("ascii"))

    def observe_supervisor(pid, ticks, deadline, marker_fd):
        token, waiter = supervisor_acks.begin()
        try:
            remaining = max(0, deadline - time.monotonic())
            if remaining <= 0 or peer_closed.is_set():
                return "unavailable"
            from asb_replay_kernel_marker import send_marker_descriptor
            if marker_transport is None:
                return "unavailable"
            send_marker_descriptor(marker_transport, marker_fd, deadline)
            emit(Event.SNAPSHOT_SUPERVISOR, token=token, pid=pid,
                 start_time_ticks=ticks, timeout_ms=int(remaining * 1000))
            while not peer_closed.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    answer = waiter.get(timeout=min(REQUEST_POLL_INTERVAL, remaining))
                    return answer.get("status") if answer.get("status") in ("ready", "unavailable") else "unavailable"
                except queue.Empty:
                    pass
            return "unavailable"
        finally:
            supervisor_acks.end(token)

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()
    status = 0
    try:
        with task:
            emit(Event.READY, invocation=task.invocation)
            while True:
                request = receive()
                operation = request.get("op")
                if operation == Operation.CLOSE:
                    task.interrupted = False
                    break
                try:
                    try:
                        operation = Operation(operation)
                    except (ValueError, TypeError):
                        raise ExecutionError("unknown task protocol operation") from None
                    if operation in [Operation.EXECUTE, Operation.AGENT]:
                        if operation == Operation.AGENT:
                            # Once an agent has completed, the owning ASB
                            # cohort may deliberately defer capture/grading
                            # until every selected peer has settled execution.
                            # Retain this task only for the explicitly bounded
                            # settlement window it supplied.
                            idle_timeout = idle_timeout_seconds(request, idle_timeout)
                            from asb_guest import execute_agent, PreparationBudget
                            seconds = request.get("preparation_seconds")
                            budget = PreparationBudget(seconds) if seconds is not None else None
                            result = execute_agent(task, request, lambda target: attach(target,budget), output, peer_closed,
                                on_ended=lambda result: emit(Event.EXECUTION_ENDED, elapsed_seconds=result["elapsed_seconds"], exit_code=result["exit_code"]),
                                preparation_budget=budget, on_preparation_failure=lambda: emit(Event.PREPARATION_FAILED),
                                on_release_accepted=lambda target: release_accepted(target,budget),
                                on_activation_accepted=activation_accepted,
                                supervisor_observer=observe_supervisor if request.get("observe_snapshot_supervisor") is True else None)
                        else:
                            result = task.workspace.execute(
                                request.get("argv"), request.get("environment"),
                                timeout=request.get("timeout", DEFAULT_EXECUTION_TIMEOUT), output_limit=request.get("output_limit", 256 * 1024),
                                before_resume=attach, on_output=output, cancelled=peer_closed,
                                gate=request.get("gate", "shell"), on_release_accepted=release_accepted,
                                on_activation_accepted=activation_accepted,
                            )
                        result = dict(result)
                        for stream in ["stdout", "stderr"]:
                            result[stream] = base64.b64encode(result[stream]).decode("ascii")
                        emit(Event.COMPLETED, result=result)
                    elif operation == Operation.CAPTURE:
                        emit(Event.SUBMISSION, submission=task.capture_submission())
                    elif operation == Operation.EVALUATE:
                        emit(Event.EVALUATED, result=task.evaluate(timeout=request.get("timeout", DEFAULT_EVALUATION_TIMEOUT)))
                    elif operation == Operation.INITIAL_MATERIAL:
                        capture = getattr(task, "initial_material", None)
                        if capture is None:
                            raise ExecutionError("workload adapter has not declared prepared material coverage")
                        emit(Event.INITIAL_MATERIAL, material=capture(binary=request["binary"]) if "binary" in request else capture())
                    else:
                        raise ExecutionError("unknown task protocol operation")
                except ExecutionError as error:
                    emit(Event.ERROR, error_class=type(error).__name__, reason=str(error))
                    if peer_closed.is_set():
                        break
    except Exception as error:
        status = 1
        # Do not serialize exception text, locals, or paths: SDK failures can
        # contain credentials. The private controller log still needs enough
        # information to identify where an unexpected failure originated.
        frames = traceback.extract_tb(error.__traceback__, limit=16)
        try:
            print(json.dumps({"error_class": type(error).__name__, "frames": [
                {"file": frame.filename.rsplit("/", 1)[-1], "line": frame.lineno,
                 "function": frame.name} for frame in frames
            ]}), file=sys.stderr, flush=True)
        except OSError:
            pass  # Logging failure must not hide the protocol error or cleanup.
        try:
            # SDK exceptions may contain HTTP bodies or environment values.
            # Known local errors are deliberately bounded and input-free.
            fields = {"error_class": type(error).__name__}
            if isinstance(error, ExecutionError):
                fields["reason"] = str(error)
            emit(Event.ERROR, **fields)
        except (BrokenPipeError, OSError):
            pass
    finally:
        stop_reader.set()
        if marker_transport is not None:
            marker_transport.close()
        try:
            workspace = getattr(task, "workspace", None)
            emit(Event.CLOSED, cleanup=getattr(task, "cleanup_status", getattr(workspace, "cleanup_status", "not_created")))
        except (BrokenPipeError, OSError):
            pass
    return status
