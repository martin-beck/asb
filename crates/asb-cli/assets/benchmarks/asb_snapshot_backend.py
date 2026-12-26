"""Workspace snapshot backend selection, independent of execution backend.

The caller supplies a guest transport. A snapshot backend owns only workspace
capture and settlement; it does not choose or start the task's execution VM or
container. New backends can implement the same start contract.
"""
from dataclasses import dataclass
from typing import Protocol


class SnapshotSession(Protocol):
    def check(self): ...
    def close(self): ...
    def abort(self): ...


class SnapshotTransport(Protocol):
    """Execution adapter supplies snapshot lifecycle without selecting a VM."""
    def start_btrfs(self, request: 'SnapshotRequest') -> SnapshotSession: ...


@dataclass(frozen=True)
class SnapshotRequest:
    task: object
    tools: dict
    owner: object
    transport: SnapshotTransport
    deadline: float
    target: str = '/testbed'
    replay: bool = False
    extra_roots: tuple = ()
    independent_custody: bool = False
    isolated_custody: bool = False
    typed_entry: bool = False
    supervisor_observer: object = None


class SnapshotBackend(Protocol):
    def start(self, request: SnapshotRequest) -> SnapshotSession: ...


class BtrfsSnapshotBackend:
    """Delegate Btrfs operations to the already selected guest transport."""
    def start(self, request):
        return request.transport.start_btrfs(request)


class DockerSnapshotTransport:
    """Btrfs custody inside an existing Docker-owned task environment."""
    def __init__(self, docker_command):
        self.command = list(docker_command)

    def start_btrfs(self, request):
        if request.typed_entry and not request.isolated_custody:
            from asb_execution import ExecutionError
            raise ExecutionError('typed runtime snapshot state requires isolated snapshot custody')
        if request.isolated_custody:
            from asb_snapshot_control import IsolatedSnapshot
            supervisor = IsolatedSnapshot
        elif request.independent_custody:
            from asb_snapshot_independent import IndependentSnapshot
            supervisor = IndependentSnapshot
        else:
            from asb_snapshot_control import GuestSnapshot
            supervisor = GuestSnapshot
        options = dict(target=request.target, replay=request.replay, extra_roots=list(request.extra_roots))
        if request.typed_entry:options['typed_entry'] = True
        if request.isolated_custody and request.supervisor_observer is not None:
            options['supervisor_observer'] = request.supervisor_observer
        return supervisor(request.task, request.tools, request.owner,
                          self.command, request.deadline, **options)


BTRFS = BtrfsSnapshotBackend()
