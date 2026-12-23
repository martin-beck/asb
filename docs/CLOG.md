# Clog

Clog records the available ASB process-tree collectors for an arbitrary Linux
command. Build it with `cargo build -p asb-cli --bin clog`, then inspect the
host and the chosen ASB project:

```sh
clog check --project-dir /path/to/project
clog run --project-dir /path/to/project --output ./clog-results -- command arg
clog attach --project-dir /path/to/project --output ./attached-results PID [PID...]
```

The output directory must not already exist. By default, every collector whose
prerequisites are available is selected. Repeat `--collector apparmor` or
`--collector landlock` to require specific collectors instead. A missing
explicitly selected collector is an error. Hook attachment is verified during
the run, not by `clog check`; a prerequisite check is not a coverage proof.

`clog attach` observes already-running process roots and their descendants until
the last explicitly listed root exits, even if other descendants remain alive.
It leaves target processes and their AppArmor profiles unchanged. Each root has
its own `pid-PID` directory containing per-collector reports and raw evidence;
roots that are already ancestors and descendants at startup are rejected.
Lineage can change during collection, so separate root reports may overlap.
Existing threads and descendants are sampled from `/proc`, and forks from
already-admitted tasks are followed by the collectors. Forks from tasks not
yet admitted during the initial snapshot can be missed permanently. This live snapshot races process creation,
exit, and reparenting, and activity before attachment is unavailable. Reports
therefore mark capture as incomplete. In live-attach mode unmatched hook
returns are not counted, so a zero unmatched count does not establish
correlation integrity. Each root's `attach-session.json` records its identity,
stop reason, and these limitations. Process leaders and Linux pidfds are
required. Processes may keep running after an interrupted capture or after the
last requested root exits. Collector failure stops capture early and is reported
as an error with the retained evidence path. Recorded integrity losses produce
a nonzero exit status, even when incomplete reports can be retained.
Clog requests all root sessions to stop before processing reports; individual
collectors stop asynchronously, so this is not an exact shared capture cutoff.
The common stop-request time is recorded in each `attach-session.json`;
later lifecycle end timestamps include preceding session settlement overhead.
AppArmor separately records hook entries still outstanding when live collection
stops. These residuals may include boundary-crossing calls or earlier lost
returns; until they can be distinguished, they count as integrity failures.

Install the project-local helpers with `asb tool install apparmor-core` and
`asb tool install landlock-core`. By default, AppArmor hook observation does
not load, replace, or request a transition to a profile. Normal host policy may
still transition the command on exec. Clog checks that its launcher has the same
label as the caller and refuses to proceed if it does not. The label at target
exec and later transitions are not continuously verified. Pass
`--apparmor-complain` to both `clog check` and `clog run` to explicitly request
the separately installed and loaded `asb-observe-complain` profile. That can
weaken confinement; use an isolated disposable environment and follow
`APPARMOR_ANALYSIS.md`.

Linux 7.3.8 has a reviewed hook inventory and audit decoder. On other kernels,
the helper attempts the available symbols from that inventory and reports the
attachment status of each one. Such captures are partial: the inventory and
hook signatures are not qualified, and hook return values and audit details
are unavailable. Kernels missing required BPF, BTF, or tracing facilities may
not support the helper at all. Both collectors need kernel BTF and noninteractive
privilege for their helpers. `clog check` reports the first missing prerequisite
in its collector summary as well as independent host prerequisite rows and
enablement advice supplied by each collector. The current ASB privilege route
requires `sudo -n true`; it does not support helper-only sudo policies or a
sudo-free root/capability route. Check results do not prove that the helper's
actual argument-bearing invocation is authorized.

Clog waits for the principal and its descendants to finish. It writes one HTML
report per collector, grouping events by PID and kernel process-leader start
time, with per-process chronological events and type/classification counts.
Raw collector streams, analysis JSON, and bounded event-detail JSON pages are
retained under `measurements/`. Treat all output as sensitive. The output root
is created with owner-only permissions.

The reports describe captured observations, not complete policy decisions,
syscall outcomes, or proof that no other events occurred. In particular,
collector shutdown does not prove a callback-quiescence boundary. Each report
includes its collector's coverage and qualification details. Collector streams
are bounded; quota, integrity, or processing failures retain raw evidence and
cause a nonzero exit. If natural completion fails or the workload is interrupted,
the run also writes `execution-incomplete.json` and marks any generated HTML as
incomplete. If workload quiescence cannot be confirmed, descendants may still be
running. `ASB_APPARMOR_CAPTURE_MIB` controls the AppArmor capture quota; its
preflight also requires space for bounded detail and report work.

On a disposable host where both collectors are available, the opt-in end-to-end
suite exercises ordinary Linux tools, a process pipeline, a surviving child,
and multiple threads. It retains all evidence in a new directory:

```sh
ASB_APPARMOR_CAPTURE_MIB=1 python3 scripts/test_clog_e2e.py \
  --clog /absolute/path/to/clog --project-dir /path/to/project \
  --output /path/to/new/test-results
```

Use `--collector apparmor` or `--collector landlock` to require only those
collectors. On an isolated guest with the complain profile installed, repeat
with `--apparmor-complain` and a different output directory to compare modes.
Hook calls are eBPF observations, but exact counts can differ across executions;
profile-dependent decisions, audit records, and workload behavior can also
differ. Matching counts do not establish equivalent policy or full coverage.

Standalone collectors opt in through `CollectorAdapter`; each adapter owns its
readiness checks, launch preparation, event page traversal, and report labels.
Shared orchestration uses the existing ASB collector lifecycle and HTML styling.
