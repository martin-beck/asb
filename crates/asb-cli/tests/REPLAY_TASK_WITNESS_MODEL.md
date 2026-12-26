# Replay task witness model

This offline fixture models a future single ordered, kernel-observed stream.
It is not a producer, a BPF-verifier test, or a production attribution path.
The model tracks only observed fork lineage, never causal ownership. A child
retains its initiating operation label after handler end, and is reported as
late until its own observed exit. A lifecycle loss invalidates all joins.
Root exit is treated as loss of custody, including when descendants remain;
all current and future joins become unavailable. This conservative model does
not implement a clean root-completion protocol or re-admission. Operation IDs
are nonnegative integers, not booleans; malformed or unmatched end records
invalidate the model rather than raising or yielding partial attribution.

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

## Opt-in Linux fixture recipe

These commands are for an isolated, trusted Linux development host with kernel
BTF at `/sys/kernel/btf/vmlinux`, BPF and uprobe support, and permission to
load and attach BPF programs. They do not run in normal CI and do not invoke
Perfetto. `sudo` is used only for the two bounded test executions, not to
install packages or change persistent kernel settings. Inspect the sources
before running privileged fixtures. On Debian/Ubuntu, the build dependencies
are available as `clang`, `llvm`, `gcc`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`,
`pkg-config`, `bpftool`, `python3` and `coreutils`; use equivalent distribution
packages elsewhere. A Clang installation must support `-target bpf`.

From the checkout root, make a unique project-local scratch directory. The
fixture socket path must be short enough for a Unix-domain socket:

```bash
set -euo pipefail
fixture_dir=$(mktemp -d "$PWD/replay-witness.XXXXXXXX")
test_dir="$PWD/crates/asb-cli/tests"
test -r /sys/kernel/btf/vmlinux
case "$(uname -m)" in
  x86_64) bpf_arch=x86 ;;
  aarch64) bpf_arch=arm64 ;;
  *) printf 'Unsupported fixture architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$fixture_dir/vmlinux.h"
clang -target bpf -O2 -g -D"__TARGET_ARCH_$bpf_arch" -I"$fixture_dir" -I/usr/include/$(gcc -dumpmachine) \
  -c "$test_dir/replay_task_uprobe.bpf.c" -o "$fixture_dir/replay_task_uprobe.bpf.o"
cc -shared -fPIC -O2 "$PWD/crates/asb-cli/assets/benchmarks/asb_replay_kernel_marker.c" -o "$fixture_dir/marker.so"
cc -std=c11 -O2 -Wall -Wextra -Werror "$test_dir/replay_task_uprobe_test.c" \
  -o "$fixture_dir/uprobe-test" $(pkg-config --cflags --libs libbpf) -ldl -lpthread
cc -std=c11 -O2 -Wall -Wextra -Werror "$test_dir/replay_task_handler_test.c" \
  -o "$fixture_dir/handler-test" $(pkg-config --cflags --libs libbpf)
sudo timeout --signal=TERM --kill-after=5s 30s "$fixture_dir/uprobe-test" \
  "$fixture_dir/replay_task_uprobe.bpf.o" "$fixture_dir/marker.so"
sudo timeout --signal=TERM --kill-after=5s 30s "$fixture_dir/handler-test" \
  "$fixture_dir/replay_task_uprobe.bpf.o" "$fixture_dir/marker.so" \
  "$test_dir/replay_task_handler_fixture.py" "$fixture_dir/control.sock"
```

Both tests must exit zero; a timeout, missing BTF, unsupported compiler or
kernel, denied privilege, attachment error, verifier rejection, loss, or
unconfirmed cleanup is a failed or unavailable qualification, not a pass.
The scratch directory and any diagnostics are retained for inspection. Check
fixture-owned processes and BPF links after an interrupted run. These global
fork/exit tracepoints are filtered by the fixture's small admitted task map;
run only where such temporary privileged instrumentation is acceptable.

## Handler marker prototype

`asb_replay_kernel_marker.c`, `replay_task_uprobe.bpf.c` and
`replay_task_uprobe_test.c` are an isolated same-process experiment. The
shared library exports a synchronous no-op function; a uprobe captures the
actual caller's host PID/TID, kernel task and leader start generations, a
monotonic timestamp and numeric marker arguments. The reader verifies that
the observed TID is the calling worker thread and checks the ring drop map.
It does not authenticate the numeric arguments, establish task custody, or
join any collector events. PID-scoped attach and the library inode are test
fixture properties, not a production lifecycle solution.

The marker and handler fixture use the same five-argument interface as the
snapshot apply observer: two 64-bit attempt halves, broker ordinal, snapshot
sequence and phase. On the node26 arm64 Linux 7.3.8 test guest, both fixtures
passed with this interface: kernel events matched both attempt halves and the
distinct ordinal and sequence, the actual handler threads and generations, and
the controlled late-child fork and exit. Ring loss was checked. This fixture
still constructs its own observer and manually seeds a handler task; it does
not exercise production controller custody or prove causal attribution.
An intentional blocked-handler cancellation was also checked for removal of
the fixture's exact socket inode, owned process group and BPF links. A stale
socket from the first cancellation check was removed after confirming it had
no listener; ambiguous or replaced paths are preserved instead of removed.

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
