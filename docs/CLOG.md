# Clog

Clog records the available ASB process-tree collectors for an arbitrary Linux
command. Build it with `cargo build -p asb-cli --bin clog`, then inspect the
host and the chosen ASB project:

```sh
clog check --project-dir /path/to/project
clog check --project-dir /path/to/project --collector landlock --json
clog check --project-dir /path/to/project --collector landlock --probe-output ./clog-probe --json
clog setup --project-dir /path/to/project --collector landlock
clog setup --project-dir /path/to/project --collector landlock --apply --yes
clog run --project-dir /path/to/project --output ./clog-results -- command arg
clog attach --project-dir /path/to/project --output ./attached-results PID [PID...]
```

The output directory must not already exist. By default, every collector whose
prerequisites are available is selected. Repeat `--collector apparmor` or
`--collector landlock` to require specific collectors instead. A missing
explicitly selected collector is an error. Hook attachment is verified during
the run and by an explicitly requested check probe; a prerequisite check is
not a coverage proof.
Automatic `run` and `attach` selection prints why each unavailable collector was
skipped. A successful selection writes `collector-selection.json` in the output
root, with the selected collectors and prerequisite observations for all
standalone collectors. The receipt is written before collector startup and does
not prove attachment, complete coverage, or absence of event loss; startup may
still fail. Automatically selected and explicitly selected collectors are
required at startup; authorization failures are not silently skipped.
If writing the receipt fails, the new output directory and a partial receipt
may remain and collection does not start.

`clog check` and `clog setup` accept repeated `--collector` options to inspect
only selected standalone collectors and `--json` for a versioned structured
result. The check returns successfully when diagnostics were produced, even
when a collector is unavailable; inspect its `ready` field. Human-readable
checks show the collector-supplied helper installation command for the selected
project when needed; displaying it does not install anything. `clog setup` alone
is a preview: it does not install tools, change host settings, or execute its
suggested commands. It shows collector-owned actions for unavailable features,
including whether each may require privilege or persistent changes in JSON.
After reviewing the plan, `clog setup --apply --yes` builds and installs only
the selected collectors' missing or stale helpers using ASB's existing tool
installer. This writes persistent files to the configured tools directory,
which may be outside the project root. It does not install system packages,
change kernel or boot settings, configure sudo, or modify AppArmor profiles.
In structured setup previews, a remediation's `command` is an argument array
that must be run with its `working_directory` as the current directory. A null
`working_directory` means no initialized project was selected, so initialize
the intended project before using the command. Do not execute advisory
commands automatically; their individual privilege and persistence flags
describe their effects.
When a helper is missing or stale, its check also reports missing build tools
and headers it can detect without compiling. If `apt-get` or `dnf` is on PATH,
it shows distribution-qualified package commands for review (including
openEuler's dnf family); their presence
does not identify the distribution or prove that package names are available.
These commands require privilege, change system state, and are never run by
`clog setup --apply`. The preliminary check does not prove compiler BPF target
support or successful linking; installation performs those checks.
Installer process logs also remain under the project root in
`.asb-install-step-*` directories; installation lock files remain beside
destinations. Symlinks may redirect helper files and lock files outside the
configured tools directory; do not let untrusted users modify the project or
tools tree during setup.
Installation stops on the first failure; earlier successful actions and partial
build or replacement files may remain. Clog checks for interruption between
installer actions; a terminal signal may also cancel an active installer
process. Filesystem stalls may delay settlement indefinitely.
Re-run `clog check` afterwards: successful installation does not mean all
prerequisites are satisfied. JSON is supported for preview, not apply.
Kernel configuration, LSM boot selection, sysfs and sudo advice must be checked
against the host; changing a kernel or boot configuration may require a reboot.
For unavailable LSM and BTF prerequisites, `check` and `setup` also show
read-only inspection commands, including the running kernel's configuration
file when it is present. These commands are advisory and are never run by
`setup --apply`; boot settings and security-module activation require an
administrator to assess the existing policy and reboot when necessary.
For an inactive LSM, `/proc/config.gz` or, when unavailable or unreadable,
`/boot/config-<running-release>` is also inspected for its exact kernel option.
When both are present, inspection commands are shown for both sources.
The file is not independently verified against the running kernel; missing,
unreadable, unsupported or conflicting values remain
unknown. A disabled option points to a different kernel, while a built-in
option may need boot selection changes. Neither observation proves a working
collector or justifies automatically changing the host's security policy.
In JSON, remediation-level privilege and persistence flags describe the host
change; each advisory command has its own effect flags.
An explicit `--project-dir` must name the project root; without it, Clog finds
an initialized parent project. The same selection applies to checks and
capture. JSON output requires a UTF-8 project path and otherwise fails with a
diagnostic. Default checks do not attempt eBPF attachment and do not provide a
least-privilege authorization probe. Optional complain-profile checks read
the visible AppArmor profile list without starting a helper; an unreadable list
leaves the status unknown. To explicitly test attachment, add
`--probe-output NEWDIR`: Clog creates a private directory, starts each selected
supported collector against its own stopped, ASB-owned process, verifies its
startup receipt, then resumes a verified probe-only launcher while observing its
exit before stopping the collector. It retains the evidence. Older runtimes
that cannot prove this probe-only behavior are rejected before resume. The probe does
require the new directory's parent to be owned by the current user and
inaccessible to group and others. Ancestors must be owned by root or the
current user and not writable by others unless sticky with a current-user-owned
direct child. Path components must not be symlinks or `..`; protect the path
against concurrent modification by other processes using the same account. It
does not transition AppArmor profiles and cannot be combined with
`--apparmor-complain`. Per-collector results distinguish an attached probe from
unavailable prerequisites, unsupported probes and failures. Probe success is
not proof of complete coverage or absence of event loss. The retained
`probe-result.json` records the per-collector outcome, but retained files alone
cannot prove that their publication succeeded. Confirm success using both the
live check report and a successful command exit; `lifecycle.json` alone is not
an outcome. An absent or unconfirmed result must not be interpreted as a
successful probe. Like ordinary checks,
the command reports diagnostics successfully even when a collector is not ready;
inspect the result fields. The probe tests the helper's configured sudo route
directly. With automatic or explicit collector selection, privilege is unknown until collector
startup; `run` and `attach` can fail even when basic prerequisites are present.
JSON schema version 3 reports `readiness` as `ready`, `unavailable`, or
`unknown`, and each feature has a corresponding `status`. The `ready` and
`available` fields are null when unknown. Probe results apply only to the
specific probe invocation and do not establish authorization for other modes.
The application-level `Live attach pidfd` row is unknown on Linux because
`check` does not test target process descriptors. `attach` checks the actual
requested roots. A failure may require inspecting kernel support and seccomp
or host security policy; changing a kernel may require a reboot. In the
application feature list, `available` is null when this result is unknown;
this nullable application feature is the schema change from version 2.
After any probe failure, later probes are not attempted because cleanup may be
unconfirmed; inspect or retry them individually.
When helper authorization is unknown, collector-owned advice shows a
selected-collector probe command for the
resolved project. It creates a private temporary directory and retains the
diagnostic captures there. If `/tmp` is unsuitable as a trusted probe
ancestor, set `CLOG_PROBE_PARENT` to another suitable absolute directory before
running the command. Inspect the reported probe status: the command
tests only the probe invocation, not every possible run or attach argument or
AppArmor complain mode.

For administrator-managed, read-only helper installations, the installer lock
files beside the collector directories must already exist and be readable by
the Clog user. An administrator can create them by installing the helpers and
granting read access to `.asb-install-apparmor-core.lock` and
`.asb-install-landlock-core.lock` in the tools directory. Keep the lock files,
their parent directories, the helpers, and BPF objects protected from user
modification. If a collector directory resolves through a symlink, the lock
beside its resolved destination must also exist, be readable and be protected
against replacement. Clog holds shared locks while starting collectors, and the ASB
installer takes exclusive locks. A readable lock does not authorize a helper:
sudo policy and helper arguments need separate security review. Broad sudoers
wildcards may grant more privilege than intended.

`clog attach` observes already-running process roots and their descendants until
the last explicitly listed root exits, even if other descendants remain alive.
It leaves target processes and their AppArmor profiles unchanged. Each root has
its own `pid-PID` directory containing per-collector reports and raw evidence;
roots that are already ancestors and descendants at startup are rejected.
Lineage can change during collection, so separate root reports may overlap.
Existing threads and descendants are sampled from `/proc`, and forks from
already-admitted tasks are followed by the collectors. An unseeded thread can
also be admitted on a hook or fork when its live thread-group leader is already
admitted and its identity matches. This does not recover activity before the
thread is admitted, or an unseeded process whose leader has not been admitted or
has exited. Forks from tasks not yet admitted during the initial snapshot can
be missed permanently. The identity checks use start ticks, which do not rule
out same-tick PID reuse. Snapshot admission watches for exits and rejects
ambiguous insertions, but relies on kernel exit flags and lifecycle probes;
missed probes and PID reuse remain possible. The snapshot also races process
creation and reparenting, and activity before attachment is unavailable.
Reports therefore mark capture as incomplete. In live-attach mode unmatched hook
returns are not counted, so a zero unmatched count does not establish
correlation integrity. Each root's `attach-session.json` records its identity,
stop reason, and generic snapshot and unmatched-return qualifications. The
startup outcome for the entire requested PID list is recorded in
`overall_startup_status`; `settlement_status` records the separate cleanup and
report settlement outcome for that root. A completed settlement does not mean
that attachment startup succeeded. The startup status can be `completed`,
`failed`, or `interrupted`. When startup fails or is interrupted, the
output-level `attach-startup-failed.json` identifies all requested roots and the
reason, if the receipt can be written. A root whose startup did not reach the
execution phase has `reports_status: "not-started"` if no report was produced,
or `partial` if available analyses were rendered. The output-level
`attach-summary.json` records settlement and report outcomes for every requested
root, including constructor failures and roots not attempted, and the startup
error, if any, after all constructed sessions settle. An absent summary
means that this aggregate outcome was not published. Receipt publication errors
are reported as `metadata_status: "unconfirmed"`:
the receipt may or may not have reached its final path. Collector health is checked
between startup steps, but a blocking startup step can delay detection of a
failure in another root. The recorded stop-request time is a lower bound on
the first known stop request, and can precede it when attachment fails; it is not
a capture cutoff. Process leaders and Linux pidfds are required.
Processes may keep running after an interrupted capture or after the
last requested root exits. Collector failure stops capture early and is reported
as an error with the retained evidence path. Recorded integrity losses produce
a nonzero exit status, even when incomplete reports can be retained.
For an AppArmor lifecycle-gap failure, preserve the affected root's
`measurements/apparmor.stdout`, `apparmor.stderr`, and
any `apparmor-analysis.json`. When analysis and the final receipt were processed
successfully, the fourth value of `coverage.transport_losses` counts lifecycle
gaps. In stderr, `bpf_lifecycle_gaps` reports gaps observed by the BPF program;
individual `residual_task` records identify task slots that could not be confirmed live at
shutdown, though a failed map lookup may leave identity fields unavailable.
These best-effort diagnostics can be incomplete, suppressed, or missing; an
absent line does not establish a zero count. A task absent from `/proc` at
shutdown does not distinguish a missed exit observation from a shutdown race,
and a zero BPF count does not prove complete tracking.
Inspect the retained capture and retry with a fresh output directory if useful;
do not treat a later successful capture as repairing the earlier one.
For a Landlock lifecycle-gap failure, preserve the affected root's
`measurements/landlock.stdout`, `landlock.stderr`, and any
`landlock-analysis.json`. When analysis and the final receipt were processed
successfully, `coverage.integrity.lifecycle_gaps` is the aggregate gap count.
The helper's stderr can include bounded `residual_task` diagnostics for
admitted task slots that could not be confirmed live at shutdown, followed by
an observation summary; map lookup failures can leave identity fields
unavailable. When `exit_link_destroy_call` reports `attempted=1`, its
timestamps bracket the userspace detach call; `result` reports whether that
call succeeded. Neither timestamp proves callback quiescence. Following a
successful detach, a task absent from `/proc` can reflect either an exit after
tracing stopped or an earlier missed exit; these diagnostics cannot distinguish
them. They are best effort and may be incomplete or absent, so a
missing line or a later successful retry does not establish that the earlier
capture was complete. The raw binary receipt remains authoritative for its
reported integrity counters.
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

`clog check` and `clog setup` include an AppArmor kernel-inventory
qualification without changing collector readiness. The reported release is a
compatibility hint, not proof of kernel build identity or probe coverage.
Linux 7.3.8 has a reviewed hook inventory and audit decoder. On other kernels,
the helper attempts the available symbols from that inventory and reports the
attachment status of each one. Such captures are partial: the inventory and
hook signatures are not qualified, and hook return values and audit details
are unavailable. If the pre-exec tracepoint or multi-probe support is absent,
the helper may use an ordinary `begin_new_exec` probe and ordinary hook probes.
Their availability and exec ordering are kernel-dependent. Probe misses are
not independently counted, and can omit events or make process ancestry
incorrect even when transport-loss counters are zero. Process groupings are
observations, not verified ancestry. Unreviewed kernels use ordinary hook
probes and report attachment per hook; pre-exec tracepoint selection uses BTF as a compatibility hint and does not
prove that it can load or attach. Kernels missing required BPF, BTF, attach-cookie, or tracing facilities
may not support the helper at all. Both collectors need kernel BTF and noninteractive
privilege for their helpers. `clog check` reports the first missing prerequisite
in its collector summary as well as independent host prerequisite rows and
enablement advice supplied by each collector. Standalone Clog invokes each
selected helper through noninteractive sudo and checks the actual invocation at
startup; helper-scoped sudo policies can work without authorizing `sudo -n true`.
Automatic selection considers basic prerequisites, not authorization. If a
selected helper cannot start, capture fails; for `run`, the workload remains
gated. Select collectors explicitly when only some helpers are authorized. Such
authorization for tracing does not imply authorization for AppArmor's separate
`--check-profile` invocation, which is also required for `--apparmor-complain`.
Helpers have significant tracing privileges and their arguments and executable
ownership must be assessed by the host administrator. A sudo-free
root/capability route is not yet supported. Check results do not prove that the
helper's actual argument-bearing invocation is authorized.

For example, on one Ubuntu 5.15.0-208 ARM64 guest, the Landlock helper
loaded but its fexit hook attachments failed, and the AppArmor helper hit a
verifier complexity limit. These observations do not determine support on
other 5.15 builds or architectures. Use `clog check --collector landlock
--probe-output NEWDIR --json` (or select `apparmor`) to attempt an actual
attachment and retain its diagnostic output. A successful preliminary check
alone does not establish that the helper will load or attach.

The optional replay-marker observer invokes each helper directly using the same
helper-scoped sudo policy, and transfers its private control socket through
standard input. Sudo policies that proxy standard input for I/O logging may
prevent Unix descriptor transfer; in that case marker observation is unavailable
and reports the startup error. The observer remains unqualified and does not
establish complete or causal attribution.

Landlock observations describe uses of interfaces that may be restricted by
Landlock; they do not establish that the process is enrolled in a Landlock
policy or that Landlock allowed or denied an operation. The collector attempts
the available implementation hooks and records their individual attachment
states in `landlock-analysis.json`. When certain direct hooks are unavailable,
it can use generic security-dispatcher probes for capability, capability-set,
mmap-address and memory-accounting observations. These fallbacks are identified
in the coverage receipt and do not make an unavailable direct hook complete;
their results can combine effects from multiple security modules. The memory
fallback also includes kernel allocation accounting. A limited namespace-copy
fallback can record requests when its direct hook is unavailable, but does not
cover all namespace operations or establish a Landlock decision. A zero
transport-loss count does not establish coverage of unavailable hooks. Current
Landlock captures are `observed-incomplete` because callback quiescence at
shutdown is unproven; they cannot support a claim that no other relevant events
occurred.

Clog waits for the principal and its descendants to finish. It writes one HTML
report per collector, grouping events by PID and kernel process-leader start
time, with per-process chronological events and type/classification counts.
Captures with at most 10,000 events use `<collector>.html`; larger captures use
`<collector>-report/index.html` with linked chronological pages. Open the index
locally; no web server or JavaScript is needed. Pagination limits event rows to
512 and 2 MiB of escaped row data per page, but does not reduce the capture's
total output size or guarantee faster processing. An oversized individual row
fails report generation and preserves the raw evidence. A failed large report
may leave a `.<collector>-report.pending` directory; a failed inline report may
leave a `.<collector>.html.pending` file. A failed incomplete-marker write may
leave `.execution-incomplete.json.pending`. Pending output is incomplete and
should not be treated as a completed report. Collector reports are published
individually, so a report can be present even when a later report fails. Check
the command's exit status and retained error evidence for the entire capture.
Protect output directories
against concurrent modification, including by other processes of the same user;
pathname checks cannot prevent replacement races. Publication does not sync
files to durable storage, so a crash or power loss can leave incomplete output
even after the report directory appears.
Raw collector streams, analysis JSON, and bounded event-detail JSON pages are
retained under `measurements/`. Treat all output as sensitive. The output root
is created with owner-only permissions.

The reports describe captured observations, not complete policy decisions,
syscall outcomes, or proof that no other events occurred. In particular,
collector shutdown does not prove a callback-quiescence boundary. Each report
includes its collector's coverage and qualification details. AppArmor and
Landlock detach the fork observer before the exit observer, narrowing one
shutdown race without proving that callbacks have settled. Collector streams
are bounded; quota, integrity, or processing failures retain raw evidence and
cause a nonzero exit. If natural completion fails or the workload is interrupted,
the run also writes `execution-incomplete.json` and marks any generated HTML as
incomplete. If workload quiescence cannot be confirmed, descendants may still be
running. `ASB_APPARMOR_CAPTURE_MIB` controls the AppArmor capture quota; its
preflight also requires space for bounded detail and report work.

During startup, interruptions reported directly by Clog return 130 only when
cleanup and evidence publication are confirmed. The current gate receipt does
not distinguish cancellation from every guardian failure, and collector hooks
can return untyped errors, so some startup interruptions conservatively return
an error instead. Inspect the retained incomplete marker and diagnostics.

On a disposable host where both collectors are available, the opt-in end-to-end
suite exercises ordinary Linux tools, a process pipeline, a surviving child,
and multiple threads. It retains all evidence in a new directory:

```sh
ASB_APPARMOR_CAPTURE_MIB=1 python3 scripts/test_clog_e2e.py \
  --clog /absolute/path/to/clog --project-dir /path/to/project \
  --output /path/to/new/test-results
```

Use `--collector apparmor` or `--collector landlock` to require only those
collectors. Use `--automatic` to test automatic selection while requiring both
collectors in the resulting receipt. On an isolated guest with the complain
profile installed, repeat with `--apparmor-complain` and a different output
directory to compare modes.
Hook calls are eBPF observations, but exact counts can differ across executions;
profile-dependent decisions, audit records, and workload behavior can also
differ. Matching counts do not establish equivalent policy or full coverage.

For a privileged kernel-backed check of live-thread promotion using freshly
installed project helpers, compile `live_thread_test.c` with
`-D_GNU_SOURCE -DASB_LIVE_THREAD_KERNEL_TEST -lbpf -lelf -lz -pthread` and run
the resulting executable with the installed BPF object path followed by
`apparmor` or `landlock`. The fixture seeds only its own process leader, then
checks hook-triggered thread admission and fork-triggered child admission. Run
each invocation in a new private directory; it retains length-prefixed raw BPF
ring records in `live-thread-events.bin`. The fixture does not exercise a hook
after the exit tracepoint. It does not establish complete initial-tree coverage
or qualify other kernels.

Standalone collectors opt in through `CollectorAdapter`; each adapter owns its
readiness checks, launch preparation, event page traversal, and report labels.
Shared orchestration uses the existing ASB collector lifecycle and HTML styling.
