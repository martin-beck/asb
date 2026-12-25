# Replay task witness model

This offline fixture models a future single ordered, kernel-observed stream.
It is not a producer, a BPF-verifier test, or a production attribution path.
The model tracks only observed fork lineage, never causal ownership. A child
retains its initiating operation label after handler end, and is reported as
late until its own observed exit. A lifecycle loss invalidates all joins.

A production producer still needs all of the following:

- An ASB-owned synchronous marker at the handler's actual apply boundary,
  observed by a kernel probe in that handler's context. A userspace thread ID,
  PR #1792 receipt, test-run syscall from a collector, or timestamp overlap is
  not this witness. The marker must carry an attempt-bound opaque operation
  identity that is separately joined to the replay broker and agent turn.
- A supervised root admitted before handler threads exist, with kernel-observed
  task and leader start generations, boot and PID namespace identity, and a
  verified root lifetime. Current AppArmor and Landlock admission uses coarse
  start ticks; current collectors target the agent, not the supervisor.
- Ordered generation-qualified fork and exit records, admission failures,
  map capacity and ring loss accounting. AppArmor has some generation-bearing
  fork frames; Landlock does not currently expose an equivalent fork stream.
  Nonleader exec, unobserved kernel workers, async dispatch and PID namespace
  changes remain unqualified unless separately observed.
- Explicit collector readiness before marker invocation and a defensible
  settlement/quiescence protocol. A terminal empty ring poll is not proof
  that in-flight callbacks have completed. Late descendants must be retained
  until verified exit or explicitly reported as unresolved at cutoff.
- Separate result types for direct handler events and observed descendant
  lineage. An inherited label does not prove all later work by a reusable child
  belongs to the same operation. Any ambiguity, loss, source mismatch or
  cross-stream ordering uncertainty must suppress the corresponding join.

Run the model with `python3 -B crates/asb-cli/tests/replay_task_witness_model_test.py`.
The model is deliberately not wired into ASB reports or CI.
