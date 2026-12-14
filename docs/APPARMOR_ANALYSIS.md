# AppArmor mediation analysis

## Claim and scope

The AppArmor collector observes calls into AppArmor hook functions and bounded
audit attempts on a kernel with the AppArmor LSM active. It does not install a
policy, grant access, or currently generate literal rules. A hook call is not
necessarily a permission check; a return is not the whole syscall result.
Observed work cannot establish requirements for future unobserved agent actions.

The supported kernel is pinned to Linux 7.3.8. The source-derived inventory
enumerates every AppArmor LSM registration in that release, including hooks
which are administrative or do not make a permission decision. The collector
requires every listed function probe to receipt as attached, or marks the capture
incomplete. Runtime checks require release 7.3.8 and an active AppArmor LSM;
this does not cryptographically attest the running kernel's source/build. A
generic security dispatcher cannot substitute for an
AppArmor-specific result: other LSMs can deny the same request.

## Capture and attribution

Attach before releasing the stopped agent root. Admit the root by PID and
start time, then track fork and exit for its task tree (exec preserves task
identity). A bounded eBPF stream records entry/exit of calls executed in
admitted task context, hook identity, task lifetime, monotonic timestamps and
the hook return. The audit probe records numeric masks and bounded hashes of
operation/name, not literal names, profile, or rule syntax. No claim is made
about asynchronous cleanup of admitted objects in a different task context.

Pi publishes its current execution's completed turn intervals. Normalize the
kernel timestamps using the existing boot and time-namespace proof. Attribute
an operation only when its whole check interval is contained in exactly one
completed turn. Retain checks in gaps or crossing boundaries as unassigned
evidence. If every captured check must belong to exactly one turn, any
unassigned event makes that stronger claim unavailable. Receipt time and
audit-log realtime timestamps are not attribution clocks. Background
descendants may execute during a later turn; temporal attribution does not
claim that the later turn caused their work.

## Completeness receipt

The attached-symbol stream is accepted only when the active LSM, release,
expected hook inventory, every attachment, root task and descendants, clock
proof, and final drain are verified. A stronger claim of complete hook coverage
would additionally require proof of actual LSM registration and object-context
provenance; this implementation does not supply that proof. Nonzero ring drops, missing entry/exit pairs,
correlation overflow, task-lifecycle gaps, truncation or an unsupported hook
invalidate a zero-use or exhaustive-event claim. Retain these failures instead
of reporting a partial prefix as complete. Audit records may supplement paths
and suggested syntax, but audit suppression, backlog loss and coarse realtime
prevent them from supplying completeness or turn attribution.

## Qualification

Use a separate AppArmor-enabled Linux 7.3.8 KVM guest on node26. Exercise
every registered hook family, root and child tasks, concurrent replicas,
time namespaces, check intervals crossing a turn boundary, forced loss and
malformed transport. Independently review the hook inventory, probe source,
receipt validation and actual replay artifacts. Publish observed calls and
per-turn events in the existing Landlock analysis table and HTML without
changing the meaning of Landlock's own observations.
