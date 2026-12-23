# AppArmor mediation analysis

## Claim and scope

The AppArmor collector observes calls into AppArmor hook functions and, on a
qualified kernel, bounded audit attempts with the AppArmor LSM active. Standalone
Clog requests no profile change by default and checks that its launcher label
matches its caller; ordinary host policy may still change the label at target
exec. The Clog option
`--apparmor-complain` explicitly requests the profile transition described
below. ASB benchmark collection uses this profile transition by default.
The agent runs under
the separately loaded `asb-observe-complain` profile, which inherits across
executable launches. The collector does not load or replace a system profile;
an administrator must inspect and load the profile installed with
`asb tool install apparmor-core`. Retained file-audit details can generate
conservative literal rule candidates for a limited permission subset; they
are suggestions for review, not a complete or automatically installed profile.
The transition refuses to replace an existing confined agent profile. For a
Docker workload, choosing this collector replaces Docker's default profile with
the complain-mode profile and therefore may weaken confinement. Only perform
such runs inside an isolated disposable environment, and explicitly acknowledge
that choice with `ASB_APPARMOR_DISPOSABLE=1`. This collector is measurement,
not a sandbox or security boundary.
For snapshot workloads the container remains unconfined for snapshot setup;
the stopped agent principal transitions to the complain profile separately,
and collection fails if the running principal's profile cannot be verified.
The root profile is checked once at launch. Later task transitions, replacement
of loaded policy, and global mode changes are not continuously verified. The
loaded profile's rules are not attested by its name; an administrator must not
reuse that name for a different policy. Complain mode can still enforce explicit
deny rules, so an unrelated profile with this name can alter the benchmark.
A hook call is not
necessarily a permission check; a return is not the whole syscall result.
Observed work cannot establish requirements for future unobserved agent actions.

The reviewed kernel is Linux 7.3.8. The source-derived inventory
enumerates every AppArmor LSM registration in that release, including hooks
which are administrative or do not make a permission decision. The collector
requires every listed function probe to receipt as attached, or marks the capture
incomplete on that release. Runtime checks require an active AppArmor LSM;
this does not cryptographically attest the running kernel's source/build. A
generic security dispatcher cannot substitute for an
AppArmor-specific result: other LSMs can deny the same request.

For standalone Clog on other kernels, the helper attempts only symbols present from the 7.3.8
inventory and emits individual attachment receipts. The inventory and hook
signatures are not qualified for those kernels: reports identify partial
coverage and do not publish return values, audit details, or rule candidates.
The helper still requires suitable BTF, BPF and tracing facilities; some older
kernels cannot run it. An attached symbol is not proof of an active LSM hook.
Benchmark collection remains restricted to the reviewed kernel.

## Capture and attribution

Attach before releasing the stopped agent root. Admit the root by PID and
start time, then track fork and exit for its task tree (exec preserves task
identity). A bounded eBPF stream records entry/exit of calls executed in
admitted task context, hook identity, task lifetime, monotonic timestamps and
the hook return. The audit probe records numeric masks and bounded literal
operation and object strings when available, alongside hashes. Strings that
cannot be read, represented as UTF-8, or fit in their fields are unavailable;
they are never presented as complete literal values. The probe records
the simple audit subject profile and namespace when readable, and
records its configured profile mode. Stacked, stale, revoked, unreadable, or
truncated labels are unknown. The global mode can override the configured mode,
so this is not proof of effective mode or continuous scope. The probe identifies
AppArmor callbacks at `common_lsm_audit`, including kernels that inline
`aa_audit_msg`. No claim is made
about asynchronous cleanup of admitted objects in a different task context.

Pi publishes its current execution's completed turn intervals. Normalize the
kernel timestamps using the existing boot and time-namespace proof. Attribute
each captured hook and audit interval wholly contained in a completed turn to
that time window, including all admitted descendants. Full-stream per-hook
counts are separate from bounded detail samples and do not imply causal
ownership of background activity. Intervals crossing a turn edge or outside
completed turns remain separately counted. Fork events include parent and child task
lifetimes and the observed spawn time. Descendant events carry their ancestral
spawn turn when known, but process ancestry alone cannot prove which turn caused
later work. Checks in gaps and checks crossing boundaries remain unassigned
evidence. If every captured check must belong to exactly one turn, any
unassigned event makes that stronger claim unavailable. Receipt time and
audit-log realtime timestamps are not attribution clocks. Background
work, including threads in the root process, may execute during a later turn;
temporal attribution does not
claim that the later turn caused their work.

## Completeness receipt

On the reviewed release, the attached-symbol stream requires the expected
inventory and every attachment. On other releases it records a partial set of
successfully attached symbols. Neither mode proves a final callback-quiescence
boundary. A stronger claim of complete hook coverage
would additionally require proof of actual LSM registration and object-context
provenance; this implementation does not supply that proof. Nonzero ring drops, missing entry/exit pairs,
correlation overflow, task-lifecycle gaps, truncation or an unsupported hook
invalidate a zero-use or exhaustive-event claim. Retain these failures instead
of reporting a partial prefix as complete. Audit suppression may prevent some
checks from producing an audit callback. The BPF capture uses its own monotonic
timestamps for observed callbacks; separate audit-log records are not a
complete source or a substitute for that clock evidence.

Raw capture defaults to a 768 MiB quota. Set `ASB_APPARMOR_CAPTURE_MIB` to an
integer from 1 through 4096 to select a different quota for a run. Both stdout
and stderr have this independent quota. Before collector startup ASB reserves
space for both on their owned capture files using Linux preallocation without
changing the files' logical lengths. A filesystem that cannot honor the
reservation causes startup to fail. The preliminary capacity check is not a
reservation; the later preallocation is. Once the producer is confirmed stopped,
unused preallocated blocks are released without changing the captured length.
If startup fails without proving producer quiescence, the owned files and
their reserved space remain in place for inspection.
Other collectors, workspace writes,
and filesystem failures can still prevent collection. Choose a lower quota
only when it can contain the complete capture.

Detail pages and HTML reports are separate, potentially much larger stages;
their space is not reserved by capture preflight. They can fail for lack of
space after the run, retaining the raw capture and any partial evidence; ASB
does not currently promise an automatic retry of failed detail publication.
Automatic comparison and later report regeneration therefore need additional
space on their respective filesystems. ASB does not claim that successful
capture reservation guarantees complete collection or report publication.
Preallocation is subject to filesystem, quota, copy-on-write, and underlying
storage semantics; it cannot protect against later I/O errors or storage
reconfiguration.
During isolated execution, a failed producer cancels the workload promptly and
publishes `collector-failure.json` with the cause while preserving raw data.
The 4 GiB ceiling is not a completeness guarantee: fork, report-document,
detail-page and disk bounds may be reached first and also fail closed. Decoding streams
the capture and retains at most 4,096 detailed audit events for typed per-turn
output. Global and per-turn-window hook totals still include every decoded event.
The JSON and HTML explicitly flag omitted details. The validated complete binary
stream remains in `measurements/apparmor.stdout`, with its wire layout described
in the collector source, so details beyond that sample are not discarded. Hitting the
raw capture limit fails the collector rather than claiming completeness.

Every validated captured hook and audit frame is additionally decoded into
`measurements/apparmor-event-details/page-NNNNN.json`, with an inventory and
partition receipt in `apparmor-analysis.json`. Pages contain at most 512 events
and at most 2 MiB each;
the complete detail set and page count are bounded from the 4 GiB wire ceiling. Exceeding either
limit fails finalization while retaining the raw stream and any partial pages,
and does not publish a complete-detail receipt. Each event preserves the
available actor, hook, interval, return and audit fields, with unavailable
fields left null. A matching clock permits whole-turn assignment; crossing,
outside and unqualified-clock events remain explicitly unassigned. Comparison
uses separately written `apparmor-attributed-event-details` pages when turn
boundaries become available, preserving the original pages until their receipt
is replaced. Comparison validates one page at a time and generates linked HTML
pages containing at most 512 events each; it does not assemble every event into
one report or DOM. The report generation transaction includes every page,
and page navigation and per-page turn filtering work without a server.
Page checksums detect accidental changes but are not an
independent trust authority. The linked report explicitly labels recorded turn
assignments as unverified page claims: comparison does not reconstruct the
original clock proof or validate each claim against retained boundaries. Neither
these details nor the audit sample prove causality,
complete kernel activity or policy requirements.

## Qualification

Use a separate AppArmor-enabled Linux 7.3.8 KVM guest on node26. Exercise
every registered hook family, root and child tasks, concurrent replicas,
time namespaces, check intervals crossing a turn boundary, forced loss and
malformed transport. Independently review the hook inventory, probe source,
receipt validation and actual replay artifacts. Publish observed calls and
per-turn events in the existing Landlock analysis table and HTML without
changing the meaning of Landlock's own observations.
