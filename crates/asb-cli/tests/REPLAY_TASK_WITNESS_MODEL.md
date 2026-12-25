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

## Handler marker prototype

`replay_task_uprobe_marker.c`, `replay_task_uprobe.bpf.c` and
`replay_task_uprobe_test.c` are an isolated same-process experiment. The
shared library exports a synchronous no-op function; a uprobe captures the
actual caller's host PID/TID, kernel task and leader start generations, a
monotonic timestamp and numeric marker arguments. The reader verifies that
the observed TID is the calling worker thread and checks the ring drop map.
It does not authenticate the numeric arguments, establish task custody, or
join any collector events. PID-scoped attach and the library inode are test
fixture properties, not a production lifecycle solution.

On the local x86_64 Linux 7.0.0-44 host, the small fixture was compiled and
run with passwordless sudo and a 15-second timeout. The kernel-observed event
matched the invoking worker TID and nonzero task/leader generations; a forked
child was excluded by PID-scoped attachment, and an invalid phase was retained
as untrusted input. The program loaded successfully without a verifier error;
no verbose verifier log was requested. The test process exited and `bpftool
link show` showed no retained links. This is a local feasibility result only,
not an arm64, supervisor-custody, collector or turn-attribution qualification.
The expanded fixture keeps the worker alive while comparing probed task and
leader generations to `/proc` start ticks, pins and compares the loaded
library inode, checks bounded child waiting and ring overflow, and has explicit
normal/error cleanup. A deliberate SIGTERM left no BPF links or fixture
processes. Tick comparison cannot exclude same-tick PID reuse; the experiment
does not validate path substitution before opening the library, a real snapshot
handler in production, interruption during every setup stage, or supervisor custody.

A separate local fixture drives the actual `MarkerServer` and `SnapshotReplay`
with a test-only ctypes observer and synthetic apply callback. Two concurrent
requests arrive out of order and produce four kernel marker events on their
respective handler threads; the live `/proc` start ticks match the kernel task
and leader generations. A subprocess outlives the first apply boundary. The
fixture observes its existence, not kernel descendant lineage or ownership.
The probe remains PID-scoped and the synthetic fixture excludes another
process. This does not qualify the production launch or collector join.
The fixture now waits for the later request to enter the replay condition
instead of assuming a scheduling delay. Control EOF or cancellation releases
the observer before replay invalidation; the test controller ignores SIGPIPE,
owns a dedicated process group, and reports unconfirmed bounded cleanup. A
deliberate cancellation at a blocked boundary exited with the expected test
status and left no fixture process or BPF link. This is not a proof against a
descendant escaping the test process group or every possible interruption race.

An extended local fixture seeds the observed first handler task generation in
a test BPF map and tracks its fork and exit events. The child spawned during
apply remained alive after apply end; its fork and exit generations matched,
and the fork retained the operation candidate. The fork's parent TID and full
generation match the seeded handler, and the child exit occurs after the first
apply-end marker. An unrelated controller child is absent from the task map and
the retained lifecycle records; it remains alive behind a pipe while the map is
checked, then is released and reaped. Unexpected kinds, operations, identities or
extra lifecycle events fail this controlled fixture; its own handler exit with
cleared operation is checked separately. The test checks ring/admission loss
counters, but final detachment and a zero poll do not prove callback quiescence. The seed is
supplied after observing the marker, not established by production custody;
fork tracepoints are globally attached but filter to the tiny admitted map.
Unobserved lifecycle paths, late descendant work, map races, kernel-generated
workers and complete capture remain unqualified. This is lineage evidence,
not proof that all child work belongs to the operation.

Production should stage a pinned marker library privately in the supervisor,
open and retain its exact inode, attach before allowing handler work, and
verify the expected process lifetime with a pidfd and a kernel-observed root
generation. The controller must pass an opaque attempt/operation identifier
through the existing broker and verify its correspondence separately; the
probe observing a call is not proof of that mapping. A marker missing at
either edge, ring loss, root mismatch or failure to attach leaves joins
unavailable, without changing replay. Never load a library from agent paths.

Use a distinct supervisor collector instance/root, armed before the supervisor
creates its request threads. Preserve agent and supervisor scope labels and
avoid double counting. Root identity must include boot/PID namespace context;
existing tick-based root admission alone is insufficient. A fork ring record
must be reserved before child admission, include parent/child kernel start
generations, and count reservation/admission failure. Landlock needs a new
versioned frame and decoder for this record as well as generation-qualified
exit evidence; neither its current fork admission nor AppArmor's existing
fork-only stream establishes complete settlement. Test nonleader exec,
io-wq/SQPOLL, missed events, same-tick reuse, exit races, and late children.
Until these gaps are qualified, results remain observed lineage candidates.
