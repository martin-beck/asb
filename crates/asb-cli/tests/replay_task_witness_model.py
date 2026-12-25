"""Offline reference model, not a kernel producer or production attribution.

Inputs represent records from a future single ordered, loss-accounted kernel
stream. The caller must establish root custody and capture completeness; this
model never promotes userspace replay receipts to qualified boundaries.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Task:
    tid: int
    start_boottime_ns: int

    def __post_init__(self):
        if (type(self.tid) is not int or self.tid < 1 or
                type(self.start_boottime_ns) is not int or self.start_boottime_ns < 1):
            raise ValueError('task generation is unavailable')


class TaskWitness:
    """Track observed lineage only; fork ancestry does not prove causation."""
    def __init__(self, root):
        if not isinstance(root,Task):raise ValueError('root generation is unavailable')
        self.root = root
        self.tasks = {root: None}
        self.active = {}
        self.ended = set()
        self.loss = False

    def lost(self):
        self.loss = True

    def begin(self, task, operation):
        if (self.loss or type(operation) is not int or operation < 0 or
                task not in self.tasks or task in self.active or
                self.tasks[task] is not None or operation in self.ended or
                operation in self.active.values()):
            self.lost();return
        self.active[task] = operation

    def end(self, task, operation):
        if (self.loss or type(operation) is not int or operation < 0 or
                task not in self.active or self.active[task] != operation):
            self.lost();return
        del self.active[task]
        self.ended.add(operation)

    def fork(self, parent, child):
        if self.loss:return
        if (not isinstance(child,Task) or parent not in self.tasks or child in self.tasks
                or any(known.tid == child.tid for known in self.tasks)):
            self.lost();return
        self.tasks[child] = self.active.get(parent, self.tasks[parent])

    def exit(self, task):
        if self.loss:return
        if task == self.root or task not in self.tasks or task in self.active:
            self.lost();return
        del self.tasks[task]

    def observed_lineage(self, task):
        if self.loss or task not in self.tasks:
            return None
        operation = self.active.get(task, self.tasks[task])
        if operation is None:return None
        return {'operation':operation, 'after_apply_end':operation in self.ended,
                'basis':'observed-fork-lineage-only', 'causal_ownership':False}

    def outstanding_after_end(self):
        if self.loss:return None
        return sum(operation in self.ended for operation in self.tasks.values() if operation is not None)
