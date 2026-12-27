# Landlock interface usage analysis

## Inventory baseline

This inventory describes upstream Linux **7.4-rc6**, commit
[`07aa4b02beee4a457f4d96b3a26d1a51faa2538f`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f),
checked on **2026-12-10**. The kernel reports Landlock ABI **12**.
The latest published stable release on that date is 7.3.8; mainline development
and stable release versions are distinct. Features below are tied to the
pinned source, rather than assuming a distribution kernel has every feature.

Primary sources:

- [Landlock userspace documentation](https://docs.kernel.org/userspace-api/landlock.html)
  and its [pinned source](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/userspace-api/landlock.rst?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f).
- [Public API definitions](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/landlock.h?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f).
- [Enforcement implementations](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/security/landlock?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f)
  in `fs.c`, `net.c`, `task.c`, `cap.c` and `ns.c`.
- [Capability enumeration](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/capability.h?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f)
  and [namespace enumeration](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/ns/ns_common_types.h?id=07aa4b02beee4a457f4d96b3a26d1a51faa2538f).

The bundled machine-readable [inventory](../crates/asb-cli/src/collectors/adapters/landlock_filesystem_diagnostic/inventory.json)
contains 79 concrete elements: 17 filesystem rights, four network rights, two
IPC scopes, 41 capability members, eight namespace types, five implicit
filesystem-topology restrictions, and two implicit ptrace checks. The two
permission-category bits select the capability and namespace member sets;
they do not introduce additional independent resource operations.

`scripts/update_landlock_inventory.py PATH_TO_PINNED_LINUX --check` checks the
bundled inventory against a local source tree. Normal ASB commands need
neither this script nor kernel sources or network access for the inventory.

## Meaning of a usage observation

This analysis is intended for ordinary benchmark agents, including agents
which do **not** install a Landlock policy. It records interfaces whose use
Landlock can govern. It does not sandbox an agent, synthesize a policy, or
interpret a successful Linux operation as a Landlock allow decision.

Observations must distinguish the kernel operation and the relevant Landlock
element from a policy verdict. An LSM-dispatch result describes that check;
it is neither a complete syscall result nor proof that Landlock denied it.
Existing Landlock denial tracepoints alone cannot enumerate successful or
unsandboxed interface use, and may omit speculative NOAUDIT checks.

Filesystem rights generally authorize acquisition of an open file descriptor.
They do not recheck every later `read` or `write`. Existing or received file
descriptors can carry earlier authorization. Truncation and device ioctls
have their own later checks. O_PATH, kernel-internal files and explicitly
exempt device ioctls must not be presented as ordinary guarded file opens.
Link/rename need source and destination context; whiteouts use MAKE_REG.

Network rights concern TCP/UDP ports, not a general IP firewall. TCP Fast Open
can request connect permission from sendmsg. UDP connect/send can require
both destination permission and an implicit bind-to-zero permission. AF_UNSPEC
disconnect and already-established transport I/O must retain their documented
exceptions. Pathname UNIX socket resolution is a filesystem right; abstract
UNIX communication is an IPC scope. Connected datagram exceptions matter.

Signal scope includes direct checks and asynchronous SIGIO ownership. Same
thread-group exceptions must be distinguished. The bundled source model is
not proof that the running kernel implements identical SIGIO semantics: all
SIGIO classification is unavailable until an implementation witness exists.
Raw checks are retained, and historical SIGIO candidate counts or turn
assignments are not presented as qualified measurements. New turn and operation
receipts identify the classified candidate subset and whether classification of
the retained hooks is complete; that field does not prove complete capture,
turn attribution, or causal ownership. When classification is incomplete the
ordinary candidate total is omitted, and historical files are left unchanged.
Report graphs of Landlock turn counts are temporarily suppressed when raw
classification is incomplete or cannot be verified. Ptrace restrictions are
implicit and also affect kernel users of ptrace access checks, including
sensitive procfs and process-memory operations. Namespace use includes
creation, entry and new mount-namespace fd references; it is not every use of
a namespace in which a task already resides. Capability use is an actual
kernel capability check, not a `capget` inventory of possessed capabilities.
The capset, low-address mmap and admin-memory-reserve paths have additional
checks; withholding the memory reserve does not itself prove allocation failed.

## Restriction controls versus restrictable interfaces

`landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self`
configure policy. Rule types are path-beneath, network-port, capability and
namespace. Handled masks and scoped bits select restrictions; rules allow
members or objects within those selections. CREATE_RULESET_VERSION/ERRATA
query support. Logging/quiet flags control diagnostics, TSYNC controls
thread synchronization, and NO_NEW_PRIVS controls privilege transitions.
These are supported control-plane interfaces, not additional filesystem,
network or IPC access rights. Quiet logging never authorizes a denied use.

## Delivery and qualification plan

1. Independently review the complete source-derived inventory, including
   semantic exceptions and implicit restrictions. Keep a machine-readable
   mapping and public source references.
2. Implement separate filesystem, network, IPC, capability and namespace
   collectors grouped as **Landlock analysis**. Share capture and parsing;
   retain interface identities and object context, not only scalar totals.
3. Attach before the stopped agent is released. Track verified task lifetimes
   through forks, threads, exec and exit; exclude ASB and unrelated tasks.
   Publish missing hooks, unsupported features, loss and capacity limits.
4. Attribute timestamped events to current-execution agent turns using proven
   monotonic clocks, including time-namespace offsets. Keep unmatched events
   explicit and preserve the turn-end/count invariant. Never split aggregate
   totals into invented turns.
5. Test inventory completeness, every interface mapping, namespace/identity
   races, malformed/lost capture and per-turn event lists. Qualify new kernel
   interfaces in an isolated latest-kernel VM, with no host kernel changes.
   Review collector coverage and actual turn attribution independently.
6. Publish and review a PR, wait for required exact-head CI, merge, verify main
   and retain the runtime artifacts and supporting report.

The selectable `landlock` collector is the completed bounded CO-RE path. It
requires all 33 reviewed ABI-12 implementation hooks and the auxiliary SIGIO
owner-provenance hooks to attach before ASB releases the stopped agent root.
The legacy `landlock-filesystem-diagnostic` selector remains intentionally
incomplete and is retained only for diagnostic comparison.

## Turn custody and capture status

Probes detach sequentially at shutdown. A common end boundary and callback
quiescence have not been proven, so shutdown observations may be missing and
the available surface is not certified complete. A verified live task does not
itself indicate a lifecycle gap, but its later activity is outside the capture.
An unverifiable task remains an integrity gap. A failed final drain invalidates
the capture. These restrictions also apply to AppArmor observation.

A collector records an interval in the root agent's normalized
`CLOCK_MONOTONIC` domain. Raw lifecycle turns remain the primary definition:
an interval wholly contained by one completed raw turn is exclusive evidence
for that turn. New Landlock captures retain events outside raw turns separately,
including startup and teardown events. The separately published controller and
adapter envelopes provide temporal phase context, not proof of turn ownership.
Older schema-1 captures can declare phase-enriched Landlock attribution; readers
continue to validate them using their recorded scope and label that distinction.
An interval that
overlaps a boundary or an interior gap is retained with every overlapping turn
ID, but is never apportioned or charged to one turn by convention. This
preserves the evidence without inventing causality.

The current `landlock-filesystem-diagnostic` selection is deliberately not
the completed Landlock analysis collector. It provides a numeric-only,
process-tree-scoped bpftrace diagnostic for a subset of filesystem candidate
interfaces. Its report is always `observed-incomplete`: bpftrace text/map
transport has no authoritative lost-record counter, the generated program has
not qualified every declared hook, and network, IPC, capability, and namespace
surfaces are not implemented. A missing diagnostic event is therefore never a
zero-use result.

The completed collector uses a bounded CO-RE eBPF program and a
machine-readable ring-buffer reader. It publishes, per hook, one of
`attached`, `unsupported`, `attach-failed`, `verifier-rejected`, or
`unqualified`; it must also publish lifecycle custody, ring-buffer loss,
per-CPU/drop counters, and root-clock proof. Only a zero-loss capture with
every declared interface qualified can publish an observed-complete zero for a
turn. Documented `landlock_deny_*` tracepoints remain a separate, useful
policy-denial source; they cannot establish successful or unsandboxed
interface use.

The completed result plane is not the generic `security_*` dispatcher. A
generic dispatcher sees a request passing through the LSM stack, but cannot
tell whether Landlock was applicable or whether a zero result was Landlock's
decision. The CO-RE program must instead pair fentry/fexit on the pinned
kernel revision's Landlock `hook_*` implementation functions. Those are not a
stable UAPI: the loader must verify each exact BTF target and object layout
before attaching, then report an unavailable or incomplete result on any
mismatch. The stable Landlock tracepoints supplement that result plane with
denial and policy-lifecycle evidence; they do not replace it.

Capture begins before the stopped agent root is released and continues across
the admitted root lifetime and every observed descendant. The reader retains
every decoded event. An operation wholly inside one completed raw turn is
exclusive evidence for that turn. For this collector only, a complete event in
the validated phase envelope before the first raw turn or after the final raw
turn can be assigned to that adjacent turn; the report identifies this as
phase-edge attribution and records the controller, adapter and effective
envelopes. An operation crossing a boundary or falling in an interior gap is
preserved as non-exclusive execution evidence with its overlapping turn IDs;
it is never silently discarded, proportionally split, or counted as a zero.
Any ring-buffer drop, correlation overflow, unmatched entry/exit, lifecycle
gap, clock-proof failure, or reader truncation makes the affected collector
window incomplete rather than allowing an absence claim.

## CO-RE helper contract

The completed `landlock` selection is backed by a project-local helper linked
to libbpf. It must not delegate record decoding to `bpftool`, whose event-pipe
mode is terminal formatting rather than a stable ASB transport. The helper has
one job: load the version-qualified object, seed the stopped root lifetime,
attach all selected programs, drain the ring buffer, and write bounded binary
frames to its stdout. ASB decodes those frames with a fixed schema; stderr is
diagnostic only and is never evidence.

When unmatched hook state is observed, helper stderr additionally reports
bounded per-hook counts for missing depth, missing pending entries, and
task-exit cleanup, plus the residual in-flight count. These are diagnostic
snapshots, not an independent loss proof: unavailable or mismatched detail is
reported explicitly, and existing aggregate integrity failures are unchanged.
Individual counters can wrap, and matching sums do not prove snapshot
consistency or callback quiescence. Live attach still ignores returns whose
entry may predate attachment.

Each frame starts with a schema version, frame kind, fixed byte length,
monotonic timestamp, a single-reader stream sequence, and bounded task
lifetime identity.
Usage frames additionally contain the hook identifier, outcome, numeric
Landlock element identifiers, and a tagged fixed-size object union. No frame
may contain a pathname, command line, prompt, transcript, arbitrary user
memory, or an unbounded string. The final frame contains every per-CPU drop,
ring-reservation, correlation, nesting, lifecycle, and reader-drain counter.
Version 2 usage frames additionally retain the kernel task `start_boottime`
in nanoseconds. Version 1 frames remain readable without that field. For an
asynchronous signal the timestamp identifies the task that set the file owner.
The selected owner can be a different task or process group, and the delivery
task can also differ; neither identity is established by this record. The
same-thread-group flag compares the delivery target to the setter, not to the
selected owner, and the target task object is reported as unknown. This
timestamp strengthens the recorded task identity, but is neither a turn
identifier nor proof of root admission or
causal ownership. Task admission still uses the tick-granularity lifetime
described below.
Observed non-null owner-setting hooks invalidate an earlier admitted owner even
when the new setter is outside the measured tree. Owner updates and signal
delivery use an in-kernel sequence protected by a spin lock; a detected
overlapping update or delivery invalidates the capture instead of guessing its
provenance.
Each tracked delivery also advances a timestamp high-water mark, so a setter
that entered earlier but acquired the owner lock later invalidates the capture.
For the inspected Linux 7.3.8 source, `fs/fcntl.c::__f_setown` holds the
file-owner write lock across `security_file_set_fowner`, and `send_sigio`
holds the corresponding read lock during `security_file_send_sigiotask`.
The Landlock implementation also asserts that registration lock. This is a
reviewed kernel-specific assumption, not a guarantee for other kernels.
Clearing an owner with `F_SETOWN 0` (a null PID) skips the registration hook
in that kernel, so the collector does not observe the clear and retains the
prior entry until a later non-null registration or file release. No signal is
emitted while the owner is null, but the retained entry is not proof of the
current owner.
The paired hook interval does not observe owner changes made without this
Landlock hook or registrations before attachment: signals to those initial
owners are absent until an observed registration. The admitted root is still
identified only at tick granularity. Entry and exit also compare the delivery
task generation; this is identity evidence, not proof of turn ownership.
An invalidated owner remains in the bounded 8,192-entry map until file release
to prevent deletion racing another registration. Many long-lived shared files
can therefore exhaust this map; insertion failure invalidates the capture.
Free racing an in-flight delivery removes the entry and invalidates that
delivery. Signals for untracked owners remain outside this evidence.
On an isolated supported guest, `sudo python3
crates/asb-cli/tests/fixtures/landlock/owner_handoff.py --helper <helper>
--object <object>` checks pre-attachment and observed SIGIO registrations,
cross-process `F_SETOWN`, process-group `F_SETOWN_EX`, `F_SETOWN 0`, and a
shared-file owner reset outside the admitted tree. It is not a proof of all
race schedules or other kernel versions. Coverage remains incomplete even
when this fixture observes no unexpected events.
ASB rejects a stream without exactly one final frame, a duplicate or gap in a
reader-stream sequence, an unknown frame/schema, an over-sized frame, or a nonzero
integrity counter.

The helper needs three planes loaded before release of the root gate:

1. Task custody programs observe fork, exec, and exit and admit only the
   stopped root lifetime and descendants that are observed from it.
2. Paired fentry/fexit programs bind to the exact qualified Landlock
   `hook_*` implementation targets. Their in-flight key is task lifetime,
   hook ID, and bounded nesting depth; failure to allocate or retire that key
   increments a final integrity counter.
3. Stable Landlock tracepoints and the three Landlock syscall pairs are
   supplementary denial and policy-lifecycle provenance. They do not
   substitute for the result plane and do not determine whether an interface
   usage capture is complete.

The repository contains the completed transport under
`crates/asb-cli/src/collectors/adapters/landlock_filesystem_diagnostic/core/`.
Its object declares paired fentry/fexit programs for every reviewed ABI-12
implementation hook, records a bounded nesting-aware correlation key, and
admits the stopped root and observed descendants by `(TGID, start ticks)`.
It has been smoke-tested with passwordless sudo against host BTF. The loader
checks the running kernel's BTF before enabling the reviewed hook pairs.

The helper preflights every target in kernel BTF before loading, disables
unsupported pairs, and receipts each hook as `attached`, `unsupported`,
`attach-failed`, or `verifier-rejected` in the fixed stream. Typed element
classification covers filesystem, network, IPC, capability, and namespace
operations; each published event carries numeric object, actor, and source
provenance data. Missing SIGIO owner lifecycle hooks make the corresponding
interface hook unavailable, so no incomplete stream can publish a zero-use
claim.

Captured CO-RE hook events are also available as integrity-checked paged
details, including events classified as exempt or without a decodable typed
operation. The report associates an event with a turn only when independent
clock witnesses validate its full interval; boundary-crossing and outside
events remain visible and unassigned. These pages describe observed dispatcher
activity, not an exhaustive kernel trace, a Landlock policy decision, or
causal ownership. Unsupported hooks and an unproven shutdown boundary remain
coverage limitations, even when the captured pages are complete.

The loader is required to report a matrix for every declared implementation
hook: `attached`, `unsupported`, `attach-failed`, `verifier-rejected`, or
`unqualified`. It may publish `observed-complete` only when every matrix entry
is `attached`, all completion counters are zero, root-clock proof matches the
agent turn clock, and an independently qualified common shutdown boundary and
callback-quiescence witness precede the final drain. Sequential detach and an
empty reader do not supply that witness. The current implementation does not
publish `observed-complete`.

Qualification runs in the owned latest-kernel VM, not on a developer host.
The VM receipt must exercise each interface family, a child-only operation,
threaded operations, exec/de-thread handling, a time-namespace child,
boundary-crossing operations, forced ring/correlation pressure, and malformed
frame rejection. Independent review must inspect both the object/helper source
and that receipt before the collector is called complete.

## Proposed shutdown qualification

The present stream format has no qualified common cutoff or callback barrier.
The native process gate can provide a descendant-quiescence receipt, but only
for a successful gated execution; a direct child exit, an error path, or a
missing receipt is not equivalent. In addition, `file_send_sigiotask` can run
in a delivery task outside the owned agent tree. A gate receipt by itself does
not settle such asynchronous callbacks. The current helper destroys links one
at a time, drains the ring, and reads maps and counters; this ordering can miss
events near shutdown and is deliberately reported as partial.

A future implementation needs a versioned, independently verifiable witness
with the following properties. These are requirements to qualify a design, not
claims about the existing helper or about Linux APIs on every kernel version.

1. Establish the measured execution envelope and its clock. Carry the gate's
   verified tree-quiescence receipt into collector finalization when available;
   otherwise mark the witness unavailable. Keep its scope separate from
   callback completion and from unsupported hook coverage.
2. Establish one kernel-observed cutoff shared by all hook entry paths,
   including async owner lookup and lifecycle callbacks. Define whether an
   operation belongs to the interval by entry, exit, or a retained crossing
   class. Do not silently drop a paired exit whose entry predates the cutoff.
   Record the cutoff and its clock domain in a versioned receipt.
3. Demonstrate a synchronization mechanism that accounts for callbacks
   already executing or admitted concurrently with cutoff publication,
   including callbacks on other CPUs and async delivery tasks. A counter read
   of zero, an empty ring, a sleep, or ordinary userspace memory barrier alone
   does not establish that no earlier callback can subsequently enter or
   publish. For every supported attachment type and kernel, identify the
   documented kernel guarantee or source-backed, version-qualified barrier;
   if it cannot be proven or fails, retain partial status.
4. After the barrier, settle or explicitly retain pre-cutoff in-flight pairs,
   detach all links, drain the ring, and snapshot integrity and lifecycle maps.
   Enforce bounded waits and report timeout, unsupported barrier, counter
   overflow, ring loss, malformed ordering, and callback-after-barrier as
   failures of qualification. Never convert unknown evidence to zero.
5. Bind the receipt to the capture, root lifetime, attachment inventory and
   execution clock. Decoders must reject malformed, reordered, duplicate,
   inconsistent, or unsupported-version receipts, while legacy captures
   continue to report the shutdown boundary as unproven.

Before enabling any completeness claim, qualify the exact implementation in
the isolated KVM guest. Exercise simultaneous callbacks on multiple CPUs,
nested entry/exit pairs, signals delivered by an external task, fork/exec/exit,
pre-cutoff entries returning after cutoff, process termination and cleanup
failure, asynchronous teardown, delayed ring delivery, buffer loss, and forced
barrier timeout. Compare retained counts and intervals with independent kernel
and userspace witnesses, and test that every missing or contradictory witness
remains partial. Independent review must cover the selected kernel source and
attachment semantics as well as the loader, protocol decoder and actual run.

The opt-in `core/epoch_probe.bpf.c` and `core/epoch_probe_test.c` are a
feasibility harness, not a production boundary. On an isolated Ubuntu aarch64
guest with clang, libbpf and libelf development headers and BPF privileges,
run from the collector's `core` directory:

```sh
clang -O2 -g -target bpf -I/usr/include/aarch64-linux-gnu -c epoch_probe.bpf.c -o epoch_probe.bpf.o
cc -O2 -Wall -Wextra -Werror -pthread epoch_probe_test.c -lbpf -lelf -lz -o epoch_probe_test
sudo ./epoch_probe_test epoch_probe.bpf.o
```

The opt-in `epoch_transport_probe.c` and `epoch_transport_test.py` connect the
same isolated probe to the test-only coordinator's 40-byte ASBC framing. The
helper emits an observed response only after its ring callback receives the
matching marker and the current loss counters are zero. From the same guest
and directory as the commands above, run:

```sh
cc -O2 -Wall -Wextra -Werror epoch_transport_probe.c -lbpf -lelf -lz -o epoch_transport_probe
sudo python3 epoch_transport_test.py ./epoch_transport_probe ./epoch_probe.bpf.o
```

The test uses socketpairs and explicit test-only pauses to check ordering and
disconnects. It does not launch Pi, attach the production Landlock or AppArmor
collectors, or establish that a normal agent turn owns all observed activity.
The synthetic probe does not cover entry/exit hook pairs or asynchronous
descendants. Its result is not production attribution evidence.

For native replay, Pi and OpenCode can also retain an optional
`broker_observed_snapshot_sequence` beside a uniquely matched semantic
operation. This value is the snapshot socket response observed by the broker;
it is not authenticated supervisor evidence and does not establish process
ownership, event ordering, or turn causality. Missing, invalid, or ambiguous
observations provide no association. A future join must independently verify
the supervisor witness, task generation, capture completeness, and operation
boundaries before attributing any collector event.

The opt-in `crates/asb-cli/tests/fixtures/landlock/fallback_cleanup_kvm.c`
fixture requires a disposable Linux tracing guest and a production Landlock
CO-RE object built from that guest kernel BTF. It seeds task-exit cleanup with
selected hook IDs, including namespace-copy ID 38 at depths 1 and 8, and
expects all seeded entries to be removed and counted as unmatched. From the
repository root, pass the guest-built object as `BPF_OBJECT`:

```sh
cc -O2 -Wall -Wextra -Werror crates/asb-cli/tests/fixtures/landlock/fallback_cleanup_kvm.c -lbpf -lelf -lz -o /tmp/asb-landlock-cleanup-test
sudo /tmp/asb-landlock-cleanup-test "$BPF_OBJECT"
```

The fixture attaches the exit tracepoint only; it does not qualify the other
probes or establish that a normal namespace-copy callback remains in flight at
task exit. An unpatched object is expected to leave ID 38 pending and fail.

The separate opt-in `epoch_pair_probe.bpf.c` and `epoch_pair_test.c` fixture
attaches one real Landlock `hook_file_open` entry/exit pair in a disposable
guest. It observes same-generation and unknown-generation real calls, uses a
deliberately injected in-flight entry to exercise crossing classification and
map-loss accounting, and fills the ring to check loss accounting. The crossing
is synthetic, not a naturally delayed kernel callback. It tracks only the test
thread, does not implement fork or async custody, and is not included in ASB
execution or reports. Equal generations do not establish causal ownership,
callback quiescence, or complete capture. Build its `vmlinux.h` from the exact
guest BTF, not the host BTF:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -I. -I/usr/include/aarch64-linux-gnu -c epoch_pair_probe.bpf.c -o epoch_pair_probe.bpf.o
cc -O2 -Wall -Wextra -Werror epoch_pair_test.c -lbpf -lelf -lz -o epoch_pair_test
sudo ./epoch_pair_test epoch_pair_probe.bpf.o
```

For a guest where fexit is unavailable, the same test can exercise ordinary
entry and return probes. Set the target architecture for the guest; for ARM64:

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -DEPOCH_PAIR_KPROBE -I. -c epoch_pair_probe.bpf.c -o epoch_pair_kprobe.bpf.o
sudo ./epoch_pair_test epoch_pair_kprobe.bpf.o --kprobe
```

On one Ubuntu 5.15.0-208 ARM64 guest the ordinary pair observed the test
thread's successful file-open hook and the fixture's injected map and ring
losses, while fexit attachment failed with error -524. On a 7.3.8 ARM64 guest
the fentry/fexit variant passed but the ordinary return-probe attach failed.
These are individual observations, not a kernel-version support matrix. This
fixture neither counts missed kretprobe instances nor qualifies the function
identity or signatures on arbitrary kernels. It does not enable a production
fallback or establish coverage, return-value correctness in all cases, or
absence of loss. No profile is installed or changed by the fixture.

The separate guest-only `epoch_natural_probe.bpf.c` and
`epoch_natural_test.c` exercise an actual invocation of the network
`hook_socket_connect`, without a Landlock policy on the test process or any
agent. An isolated child connects a UDP socket to loopback; a nested
`current_check_access_socket` fentry program notifies the controller and
spins for at most eight million BPF-loop iterations. The controller advances
the epoch only after that notification and releases the gate. The fixture
requires an entry of 1, exit of 2, and no gate exhaustion. This is a real
hook call crossing an epoch, but the overlap is intentionally induced by the
test probe, not evidence that an uninstrumented call naturally crossed a
boundary. Its `--exhaust` mode withholds release and requires the bounded
gate to return, report exhaustion and preserve epoch 1. Do not run this
deliberate kernel spin on production systems. It tracks only its child and is
not connected to the collectors, benchmark execution or Pi. Neither result
establishes turn ownership, hook completeness or quiescence. It requires a
disposable multicore guest with matching BTF, traceable Landlock network
functions and BPF tracing privileges. With the guest-specific `vmlinux.h` as
above, run:

```sh
clang -O2 -g -target bpf -I. -I/usr/include/aarch64-linux-gnu -c epoch_natural_probe.bpf.c -o epoch_natural_probe.bpf.o
cc -O2 -Wall -Wextra -Werror epoch_natural_test.c -lbpf -lelf -lz -o epoch_natural_test
sudo ./epoch_natural_test epoch_natural_probe.bpf.o
sudo ./epoch_natural_test epoch_natural_probe.bpf.o --exhaust
```

The harness also has unprivileged lifecycle regressions. They deliberately
terminate or stall only a child owned by the test and require it to be reaped.
Readiness and exit drive progress; elapsed time is solely a failure bound.

```sh
cc -O2 -Wall -Wextra -Werror -DNATURAL_LIFECYCLE_SELF_TEST epoch_natural_test.c -o epoch_natural_lifecycle_test
./epoch_natural_lifecycle_test --self-test-child-failure
./epoch_natural_lifecycle_test --self-test-child-stall
./epoch_natural_lifecycle_test --self-test-child-wait
./epoch_natural_lifecycle_test --self-test-unconfirmed-reap
```

The final regression injects a wait operation that never reports reaping;
cleanup must time out and report the child as unconfirmed, not block forever
or claim that it was reaped.

The Landlock CO-RE helper also has an experimental, disabled-by-default
`--boundary-fd FD` interface. `FD` must be a connected Unix stream inherited
at spawn; the parent must wait for all startup hook receipts before sending
40-byte ASBC requests, wait for each complete reply before sending the next
request, and retain ownership until collector shutdown. This is a cooperative
owner obligation: stream reads cannot prove when bytes were written relative to
startup receipts or replies. Buffered early or pipelined input may be rejected,
but can also be accepted depending on scheduling. The channel must not be used
to certify that the owner respected those ordering requirements. This is
not wired into normal ASB launches. The helper loads an optional marker BPF
program only for this mode, validates ordered attempt/turn frames, and replies
only after its own ring callback observes the matching marker and current
integrity counters remain zero. After the last acknowledged complete turn, the
owner must half-close its write side and wait for EOF on the response side,
which confirms the helper observed clean EOF, then wait for the final capture
receipt on the separate output stream. The helper must observe clean EOF before termination; partial frames,
open turns, missing EOF, malformed or duplicate input, and delivery failure
invalidate that receipt. The ASB owner does not yet implement this handshake,
so this interface is not ready for integration. A reply is
only a same-ring observation: it neither closes admission nor proves hook
quiescence, final loss-free capture, attribution, or descendant completion.
Markers are not retained in the capture; acknowledgements do not contain a
capture offset and do not independently bind events to a boundary. The owner
must drain the capture output concurrently while awaiting replies to prevent
backpressure from stalling the helper.
The `landlock_boundary_test.py` guest fixture runs this path against the actual
helper and object; it requires BPF privileges and a disposable guest.
The separate `landlock_boundary_callback_test.c` fixture compiles with the
helper's libbpf dependencies and checks that a delayed ring callback cannot
produce an acknowledgement and that duplicate markers are rejected. It does
not exercise a kernel ring or establish hook quiescence.
The unprivileged boundary fixture runs in normal CI against the helper's actual
parser, callback and socket protocol with stubbed marker and integrity calls; it
does not validate BPF attachment, kernel ring behavior, or agent integration.

The ignored `managed_real_landlock_boundary_channel` producer test exercises
the proposed managed launcher and real helper in a disposable KVM guest. Set
`ASB_TEST_LANDLOCK_HELPER`, `ASB_TEST_LANDLOCK_OBJECT`, and
`ASB_TEST_COLLECTOR_FIXTURE_ROOT` to guest-local paths and run the test with
`--ignored`. It uses passwordless sudo by default; `ASB_TEST_LANDLOCK_DIRECT`
selects direct execution and requires equivalent BPF privileges. The current
fixture requires ordered matching acknowledgements, a complete framed capture
with all hook receipts and zero loss counters, successful producer exit, and
guardian cleanup. Markers are consumed by the helper and are not retained in
the capture: matching acknowledgements demonstrate the helper observed them,
not an independently verifiable marker trace. This fixture is not production
integration or attribution evidence.

#### Proposed acknowledged admission epochs

The probe does not establish exact hook-start timing. A callback can be paused
before it first observes the admission state, including before its first BPF
instruction. Equal admission generations therefore mean only that both
collector observations joined the same logical generation; they do not prove
that the operation started inside that turn or was caused by it. A zero
generation remains unknown, and different nonzero generations indicate a
crossing observation. Neither is silently assigned to an adjacent turn.

One proposed transport is a private, per-attempt local socket from a synchronous
agent lifecycle observer to the collector helper. The runner would prepare its
address for native execution and provide a guest-local address for isolated
workloads. The observer would send a bounded, ordered begin or end request and
wait for its matching acknowledgement. The collector would serialize requests,
close admission, wait for admitted callbacks, write the boundary marker to its
own ring, observe the marker there, and only then acknowledge it. An
acknowledgement would prove this ordered observation, not global callback
quiescence. Socket failure, malformed or duplicate requests, missing ring
markers, bounded-queue loss, incomplete adapter lifecycles, and incomplete
collector shutdown must remain explicit unavailable evidence.

Pi 0.73.1's normal extension `turn_start` and `turn_end` handlers are queued
by the agent session and do not gate the agent loop, even when an extension
handler awaits a response. They cannot implement this synchronization point.
The SDK's direct `Agent.subscribe` listeners are awaited, but a normal
extension does not receive that `Agent` instance. A custom SDK host or an
upstream change would be needed to gate logical agent-loop boundaries; neither
is currently implemented. Even such a gate would not stop independent child
processes or prove which turn caused their work. Tool and context extension
hooks have narrower semantics and cannot substitute for a complete turn gate.

The initial epoch and wire prototypes are not enabled in the collector. Before
enabling them, the helper, fixed-width capture decoder, guest evidence export,
turn report and verification paths must accept the same versioned frames and
preserve unknown and crossing events. AppArmor requires its own compatible
transport and independent coverage. A clean marker prefix or loss-counter
snapshot alone is not a terminal producer-completion receipt. The experimental
receipt binds the last observed boundary sequence and requires both epoch and
ordinary capture integrity counters to be zero; a matching turn count is still
not proof that individual adapter callbacks were bound to those boundaries.

The probe targets `__arm64_sys_getpgid` and requires at least four available
guest CPUs. `EPOCH_PROBE_RING_BYTES` selects a power-of-two ring size;
the default deliberately forces reservation loss. The harness verifies
successive epochs, a synthetic outstanding admission held across close,
stale-state CAS rejection, strictly increasing nonzero generations, rejection
of markers while admission is open or busy, pinned workers, explicit loss
accounting, and delivery of a same-ring marker. It does not test actual
paused callbacks, Landlock hook pairs, asynchronous SIGIO, adapter acknowledgements, epoch
crossings, a callback-quiescence barrier, or complete capture. In particular,
a marker orders only earlier successful reservations, not callbacks that have
not reserved. Exhausted atomic retries and ring reservation failures are
losses, and a successful test does not establish a general no-loss guarantee.

## Enumerated interface elements

The following tables are generated from the bundled inventory. Hook names
identify the corresponding LSM operation; they are not a claim that a hook
is present on every kernel build or that observing it alone proves a policy
verdict. Capability values are numbers; filesystem/network/scope and
namespace values are bit flags.

### Filesystem

| Element | Kind | ABI | Value | Enforcement operations |
| --- | --- | ---: | --- | --- |
| `LANDLOCK_ACCESS_FS_EXECUTE` | access-right | 1 | 1 | `file_open` |
| `LANDLOCK_ACCESS_FS_WRITE_FILE` | access-right | 1 | 2 | `file_open` |
| `LANDLOCK_ACCESS_FS_READ_FILE` | access-right | 1 | 4 | `file_open` |
| `LANDLOCK_ACCESS_FS_READ_DIR` | access-right | 1 | 8 | `file_open` |
| `LANDLOCK_ACCESS_FS_REMOVE_DIR` | access-right | 1 | 16 | `path_rmdir`, `path_rename` |
| `LANDLOCK_ACCESS_FS_REMOVE_FILE` | access-right | 1 | 32 | `path_unlink`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_CHAR` | access-right | 1 | 64 | `path_mknod`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_DIR` | access-right | 1 | 128 | `path_mkdir`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_REG` | access-right | 1 | 256 | `path_mknod`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_SOCK` | access-right | 1 | 512 | `path_mknod`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_FIFO` | access-right | 1 | 1024 | `path_mknod`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_BLOCK` | access-right | 1 | 2048 | `path_mknod`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_MAKE_SYM` | access-right | 1 | 4096 | `path_symlink`, `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_REFER` | access-right | 2 | 8192 | `path_link`, `path_rename` |
| `LANDLOCK_ACCESS_FS_TRUNCATE` | access-right | 3 | 16384 | `path_truncate`, `file_truncate` |
| `LANDLOCK_ACCESS_FS_IOCTL_DEV` | access-right | 5 | 32768 | `file_ioctl`, `file_ioctl_compat` |
| `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` | access-right | 9 | 65536 | `unix_find` |
| `IMPLICIT_FS_SB_MOUNT` | implicit-restriction | 1 | implicit | `sb_mount` |
| `IMPLICIT_FS_MOVE_MOUNT` | implicit-restriction | 1 | implicit | `move_mount` |
| `IMPLICIT_FS_SB_UMOUNT` | implicit-restriction | 1 | implicit | `sb_umount` |
| `IMPLICIT_FS_SB_REMOUNT` | implicit-restriction | 1 | implicit | `sb_remount` |
| `IMPLICIT_FS_SB_PIVOTROOT` | implicit-restriction | 1 | implicit | `sb_pivotroot` |

### Network

| Element | Kind | ABI | Value | Enforcement operations |
| --- | --- | ---: | --- | --- |
| `LANDLOCK_ACCESS_NET_BIND_TCP` | access-right | 4 | 1 | `socket_bind` |
| `LANDLOCK_ACCESS_NET_CONNECT_TCP` | access-right | 4 | 2 | `socket_connect`, `socket_sendmsg` |
| `LANDLOCK_ACCESS_NET_BIND_UDP` | access-right | 10 | 4 | `socket_bind`, `socket_connect`, `socket_sendmsg` |
| `LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP` | access-right | 10 | 8 | `socket_connect`, `socket_sendmsg` |

### Ipc

| Element | Kind | ABI | Value | Enforcement operations |
| --- | --- | ---: | --- | --- |
| `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` | scope | 6 | 1 | `unix_stream_connect`, `unix_may_send` |
| `LANDLOCK_SCOPE_SIGNAL` | scope | 6 | 2 | `task_kill`, `file_send_sigiotask` |
| `IMPLICIT_PTRACE_ACCESS_CHECK` | implicit-restriction | 1 | implicit | `ptrace_access_check` |
| `IMPLICIT_PTRACE_TRACEME` | implicit-restriction | 1 | implicit | `ptrace_traceme` |

### Capabilities

| Element | Kind | ABI | Value | Enforcement operations |
| --- | --- | ---: | --- | --- |
| `CAP_CHOWN` | capability-member | 12 | 0 | `capable` |
| `CAP_DAC_OVERRIDE` | capability-member | 12 | 1 | `capable` |
| `CAP_DAC_READ_SEARCH` | capability-member | 12 | 2 | `capable` |
| `CAP_FOWNER` | capability-member | 12 | 3 | `capable` |
| `CAP_FSETID` | capability-member | 12 | 4 | `capable` |
| `CAP_KILL` | capability-member | 12 | 5 | `capable` |
| `CAP_SETGID` | capability-member | 12 | 6 | `capable` |
| `CAP_SETUID` | capability-member | 12 | 7 | `capable` |
| `CAP_SETPCAP` | capability-member | 12 | 8 | `capable`, `capset` |
| `CAP_LINUX_IMMUTABLE` | capability-member | 12 | 9 | `capable` |
| `CAP_NET_BIND_SERVICE` | capability-member | 12 | 10 | `capable` |
| `CAP_NET_BROADCAST` | capability-member | 12 | 11 | `capable` |
| `CAP_NET_ADMIN` | capability-member | 12 | 12 | `capable` |
| `CAP_NET_RAW` | capability-member | 12 | 13 | `capable` |
| `CAP_IPC_LOCK` | capability-member | 12 | 14 | `capable` |
| `CAP_IPC_OWNER` | capability-member | 12 | 15 | `capable` |
| `CAP_SYS_MODULE` | capability-member | 12 | 16 | `capable` |
| `CAP_SYS_RAWIO` | capability-member | 12 | 17 | `capable`, `mmap_addr` |
| `CAP_SYS_CHROOT` | capability-member | 12 | 18 | `capable` |
| `CAP_SYS_PTRACE` | capability-member | 12 | 19 | `capable` |
| `CAP_SYS_PACCT` | capability-member | 12 | 20 | `capable` |
| `CAP_SYS_ADMIN` | capability-member | 12 | 21 | `capable`, `vm_enough_memory` |
| `CAP_SYS_BOOT` | capability-member | 12 | 22 | `capable` |
| `CAP_SYS_NICE` | capability-member | 12 | 23 | `capable` |
| `CAP_SYS_RESOURCE` | capability-member | 12 | 24 | `capable` |
| `CAP_SYS_TIME` | capability-member | 12 | 25 | `capable` |
| `CAP_SYS_TTY_CONFIG` | capability-member | 12 | 26 | `capable` |
| `CAP_MKNOD` | capability-member | 12 | 27 | `capable` |
| `CAP_LEASE` | capability-member | 12 | 28 | `capable` |
| `CAP_AUDIT_WRITE` | capability-member | 12 | 29 | `capable` |
| `CAP_AUDIT_CONTROL` | capability-member | 12 | 30 | `capable` |
| `CAP_SETFCAP` | capability-member | 12 | 31 | `capable` |
| `CAP_MAC_OVERRIDE` | capability-member | 12 | 32 | `capable` |
| `CAP_MAC_ADMIN` | capability-member | 12 | 33 | `capable` |
| `CAP_SYSLOG` | capability-member | 12 | 34 | `capable` |
| `CAP_WAKE_ALARM` | capability-member | 12 | 35 | `capable` |
| `CAP_BLOCK_SUSPEND` | capability-member | 12 | 36 | `capable` |
| `CAP_AUDIT_READ` | capability-member | 12 | 37 | `capable` |
| `CAP_PERFMON` | capability-member | 12 | 38 | `capable` |
| `CAP_BPF` | capability-member | 12 | 39 | `capable` |
| `CAP_CHECKPOINT_RESTORE` | capability-member | 12 | 40 | `capable` |

### Namespaces

| Element | Kind | ABI | Value | Enforcement operations |
| --- | --- | ---: | --- | --- |
| `CLONE_NEWCGROUP` | namespace-member | 12 | 33554432 | `namespace_init`, `namespace_install` |
| `CLONE_NEWIPC` | namespace-member | 12 | 134217728 | `namespace_init`, `namespace_install` |
| `CLONE_NEWNS` | namespace-member | 12 | 131072 | `namespace_init`, `namespace_install` |
| `CLONE_NEWNET` | namespace-member | 12 | 1073741824 | `namespace_init`, `namespace_install` |
| `CLONE_NEWPID` | namespace-member | 12 | 536870912 | `namespace_init`, `namespace_install` |
| `CLONE_NEWTIME` | namespace-member | 12 | 128 | `namespace_init`, `namespace_install` |
| `CLONE_NEWUSER` | namespace-member | 12 | 268435456 | `namespace_init`, `namespace_install` |
| `CLONE_NEWUTS` | namespace-member | 12 | 67108864 | `namespace_init`, `namespace_install` |
