# Agent turn measurements

## Boundaries and attribution

Agent adapters own turn lifecycle semantics. Pi's extension registers the real
`turn_start` and `turn_end` events and atomically writes a durable boundary mark
at each event. The final document travels inside the existing Pi summary
artifact, separately for every execution and replica. Replay measures the
current execution; it never reuses the recording's measurement timestamps.
Provider requests and individual tool calls are not inferred to be turns.

OpenCode 1.19.0 also supplies root-session step boundaries through an
adapter-owned plugin. Its synchronous observer marks `step-start` and
`step-finish` part publication and completed root-session tool results. These
are OpenCode-observed steps, not timestamps of the full provider request:
upstream may execute work before `step-start`, which remains unattributed.
Child-session steps are not merged into the flat root-session sequence.
The optional OpenCode semantic marker stream records root step starts/finishes
and actual observed tool `running`/terminal updates with attempt-local aliases.
Pending is not a start; missing running updates, regressions, overflow, or
delegated sessions leave this flat stream incomplete. Repeated identical state
updates are idempotent. Tool names, raw IDs, arguments, and results are not
published. These callbacks are observations, not executor or kernel witnesses;
they do not establish causal attribution or exact tool-execution intervals.
The observer records only callbacks delivered to it and writes their evidence
synchronously; OpenCode dispatch does not await the returned hook promise.
Queued callbacks may not be delivered before the process exits or evidence is
frozen. In `agent-semantic-markers.json`, `completed: true` means the observed
callback prefix is internally consistent and meets the lifecycle checks; it
does not prove that every callback was delivered or that the stream is complete.
A missing, incomplete, overlapping or inconsistent stream cannot authorize
attribution.
When available, `agent-sessions.json` separately records a bounded OpenCode
session tree and its observed child-session step intervals. Generated numeric
IDs replace upstream session IDs. Sibling and parent/child intervals may
overlap; intervals within one session must not. A child marked incomplete can
be failed, busy, or have an unknown outcome. An invalid session tree is
omitted without changing the root turn stream. Session ancestry does not
identify a triggering tool call or
establish that a collector event belongs to a session or turn. This evidence
does not provide causal attribution or establish complete session coverage.
On 64-bit little-endian glibc Linux, the Bun plugin reads the kernel monotonic
clock directly because Bun's process-relative `hrtime` is not comparable to
the collectors' clock. Other Bun runtime layouts are not yet qualified.

## Shared temporal accounting

New AppArmor and Landlock captures record whether the reader's final
nonblocking ring poll consumed no records after link-detach was attempted. The
analysis field `terminal_ring_poll_zero` is `true` for that observed outcome
and `null` for older captures without the receipt. An unsuccessful terminal
poll or loss still invalidates the capture. A zero poll does not prove that the
ring was empty: uncommitted records or absent wakeups can hide pending work.
This narrow reader observation does not establish callback quiescence, exclude later submissions, or qualify
`reader_drained` or complete coverage.

Pi and OpenCode use the same validated, half-open raw turn timeline for
AppArmor and Landlock report comparisons. A retained interval wholly inside
a raw turn has a temporal turn association. An interval crossing even one
turn edge is explicitly crossing and is not assigned to a raw turn. Missing
or mismatched clock witnesses leave the context unavailable; they never
produce a zero count. Collector loss and unsupported hooks remain separately
reported and cannot be inferred away.

The report also classifies verified intervals as startup, inter-turn,
teardown, outside execution, boundary crossing, or unknown. The optional
accounting allocation assigns startup to the first turn, inter-turn activity
to the preceding turn, and teardown to the last turn. This policy allows
overhead-inclusive comparisons while preserving the original raw-turn counts.
Startup and teardown are allocated only with an independently witnessed
execution envelope; otherwise allocation is partial and
before-first/after-last events remain unallocated. This is not evidence that
an agent turn or tool call caused an event. In
particular, startup and concurrent background work are not necessarily part
of the adjacent turn. Explicit, validated operation-context evidence would be
required to establish causality. OpenCode child-session activity is not yet
assigned its own semantic turns.

New native execution receipts retain the controller-observed execution phase
separately from the sampled native principal lifetime. This is an accounting
interval around ASB's execution lifecycle, not proof that all descendants have
exited or that an event was caused by the adjacent turn. Historical native
receipts without the separate interval retain partial edge allocation.

New isolated-execution receipts label their controller observation as
`controller-post-resume-observation-v1`. Its start follows remote resume
acknowledgement and can omit startup; it is not an execution-release bound and
does not qualify full-execution turn edges or cohort timing. Historical receipts
retain their original interpretation for evidence verification.

Historical controller-only execution receipts can begin after an isolated
agent was resumed, so regenerated shared context does not use them to qualify
execution edges. The Pi adapter's active-phase interval is narrower than the
execution lifecycle and likewise does not establish those edges.
Previously recorded phase-enriched assignments and their original bounds are
preserved for historical verification and identified as recorded evidence;
they do not establish complete startup or process-tree coverage.

The detailed collector reports link versioned JSON accounting files containing
the event denominator, phase counts, raw turn counts, allocated turn counts,
and the allocation policy. These are derived report artifacts, not changes to
the retained collector capture or original turn evidence. AppArmor counts all
retained events; each corresponding attribution page also records the event ID,
collector, partition, and classified context for machine processing. Page
identity is scoped to the individual report and benchmark replica. AppArmor counts all
retained hook and audit records; Landlock candidate and turn partitions are
distinct streams and must not be added together.

The comparison reports retained eligible, raw-turn, allocated and unallocated
counts, plus percentages of eligible retained events. The excluded-unqualified
count covers only records excluded from the retained candidate stream; it is
not a count of all unqualified raw SIGIO observations. Current classifiers
omit unqualified SIGIO before publishing the candidate stream.
Landlock report verification reconciles the accepted event count, the number
of turns with assigned events, and the decoded, retained and crossing event
counts against the verified raw event partition. Historical reports may omit
the latter counts; legacy one-edge crossing labels retain their recorded
crossing count without changing the reconstructed event classification.
Those percentages are not capture completeness or causal attribution. Empty
denominators have no percentage; missing clock evidence is unavailable, not
zero. Landlock capture binding, independent clock reconciliation, and SIGIO
classification are separate qualifications. Unbound legacy records are shown
as provisional rather than eligible; a reconciled mixed stream excludes the
unqualified SIGIO records but can still show its other candidate events.
Undecodable operation payloads also make classification incomplete; historical
receipts that recorded complete classification remain readable but cannot
qualify their candidate or turn partition as fully classified.
Inline and paged Landlock candidate records use the same accounting.
AppArmor event pages offer a separate temporal-allocation filter; their raw
lifecycle and execution-edge filters keep their original meanings. The
diagnostic Landlock collector is not combined with the core collector.

## Semantic and observed operations

`operation-events.json` is a separate, bounded operation stream. It keeps two
different kinds of evidence separate:

* `semantic_operations` are emitted by the owning adapter at an explicit turn
  lifecycle boundary. Each record has a stable operation id, exactly one raw
  turn, an optional parent in that same turn, a registered kind and a source.
  The current Pi adapter emits an `agent.turn` root, a `model.response` child,
  and one child for every completed tool result. OpenCode emits the same
  hierarchy for its observed steps. It records neither arguments,
  paths, prompts, responses nor command output.
* `observed_operations` are collector events wholly contained by one proven
  turn clock interval. `unassigned_proxy_observations` retain provider-proxy
  tool observations separately because their wall clock cannot establish a
  causal turn link. They are not promoted to semantic operations by timing.

Pi and OpenCode can also join a tool result to a provider observation by a
unique keyed digest of the adapter's call ID. The per-attempt key and raw IDs
are not retained in published operation evidence. Missing or duplicate IDs
remain unassigned; identity correspondence does not prove that a replay-time
provider response caused the tool execution or identify collector events.

For native snapshot replay, the optional private broker observation can also
link a replay ordinal to a semantic tool result by unique keyed call identity.
It uses a separate keyed digest of the complete adapter call ID, without
provider-specific normalization; absent exact IDs remain unassigned.
It is available in both isolated controller custody and in-guest custody, when
the native broker settles and its bounded receipt is complete. This is only an
identity correspondence, not a process-generation witness: it does not join the
snapshot supervisor or a collector event to an agent turn. Missing or invalid
receipts remain unavailable; controller-custody support does not establish full
replay, callback, descendant, or collector coverage.

The registered semantic hierarchy is deliberately small and extensible only
by an explicit schema change: `agent.turn`, `model.response`, `tool.call`,
filesystem read/write, process execution, network request, source-control,
package install, build, test, delegation and `other`. Validation rejects an
unknown kind, duplicate id, missing parent, cross-turn parent or cycle. The
Pi profile validation additionally requires exactly one `agent.turn` root and
one `model.response` child for every raw turn; every tool operation must be a
direct child with a stable ordinal and must exactly match the raw tool-result
count. More than 64 completed tool results in one turn, or more than 65,536
semantic operations in a run, invalidates the turn stream rather than silently
publishing a partial graph. The tree records adapter-reported lifecycle
semantics, not agent intent, complete system behaviour, isolation or task
correctness.

The same `AgentArtifacts` path carries adapter operation events from a native
child or isolated guest back through the runner to measurement finalization.
Workers and descendants may contribute collector observations through the
already verified process tree, but ASB does not invent a semantic operation
for an uninstrumented child, proxy or guest boundary. Adapters that can expose
an explicit correlation may add it through this stream; adapters that cannot
leave semantic operations unavailable while preserving their raw observations.
The operation document has a 65,536-record and 8 MiB serialized limit. It
publishes an explicit unavailable status when the combined record or encoded
byte limit is exceeded; it does not truncate operations or discard other turn
measurements. Paged collector evidence remains independently reconciled. It
uses generated identifiers only: it does not copy collector event names,
provider tool names, paths, arguments, prompts, responses or command output.

The completed boundary stream must satisfy:

```
turn_end events == total turns == completed intervals == adapter step count
```

Intervals must be positive, sequential and nonoverlapping. Incomplete streams,
duplicate/missing ends and inconsistent totals fail validation. Unsupported
adapters explicitly report unavailable turn boundaries. Boundary evidence is
bounded to 4,096 turns and contains no prompts, responses or tool arguments.

The Linux clock identity binds the boot UUID and the numerical monotonic
time-namespace offset. A different namespace inode alone does not imply a
different clock; equal boot and offsets are required. The producer computes
its own identity. Unavailable clock evidence cannot authorize attribution.

Collectors expose source scope, clock identity, units and either delta or
gauge semantics through `CollectorAdapter`. Raw lifecycle turns are immutable:
a complete observation interval normally must fit inside exactly one raw turn
on the same clock. Counter deltas use a conservative envelope from before the
preceding read to after the current read. Gauges use their own read envelope.

Some collectors can opt into phase-edge attribution. This is a narrowly scoped
extension for evidence that occurs while ASB has already admitted the agent
process tree, but before its first or after its final raw lifecycle mark. ASB
publishes a separate controller execution envelope only when begin and end
clock witnesses agree and its boot identity plus numerical time-namespace
offset can be converted into the adapter's clock domain. The converted envelope
must enclose the adapter-declared edge envelope. It can extend attribution only
at the first and final edges; interior gaps and all crossing intervals remain
retained. The raw stream is never rewritten, and only the collector names in
`phase_enrichment_applies_to` may use the extra envelope. Sampling and
boundary-write overhead remain possible; marking a boundary does not claim an
atomic kernel snapshot.

## Collector coverage

| Collector | Attributable evidence | Scope and limitations |
| --- | --- | --- |
| `mpstat`, `cpu-accounting` | User/system CPU, scheduler wait and available block-I/O wait deltas | Verified sampled process tree; isolated execution imports guest intervals and excludes host launch-relay samples. Short-lived processes can be missed. |
| `agent-memory` | Sampled RSS bytes | Verified agent process tree, including tools. Shared pages can be counted in multiple processes. |
| `agent-workers` | Sampled additional matching OS entry points | Lower bound excluding tools; fork-without-exec workers, different wrappers and in-process subagents are not inferred. |
| `iostat` | Block-I/O byte deltas | Verified cgroup, or a complete same-clock direct `/proc` process-tree sample when no cgroup capture exists. Exclusive-agent, owned-container, and process-tree scopes are labelled separately. Container helpers can contribute in container scope; isolated execution excludes host direct samples. |
| `kernel-pressure` | CPU/PSI/I/O/cgroup event deltas and sampled charged-memory bytes | Same verified cgroup distinction; PSI resource stalls overlap and are not additive wall-time loss. |
| `tool-calls` | Completed tool-result count from each turn-end event | Empty observed arrays mean zero; absent event data remains unavailable. |

`system` and `arm-platform` describe static host context, not turn activity.
The offline resource-analysis collector remains derived from whole-execution
evidence. `perf`/`arm-pmu` elapsed intervals need a validated monotonic origin;
`arm-spe` and `perfetto` need trace-clock correlation; collapsed `flamegraph`
stacks lack per-sample timing. `bpftrace` map printing is asynchronous, so an
interval callback timestamp alone cannot bound the map read. These collectors
remain explicitly unavailable for turn attribution rather than fabricating
values from whole-run totals. Their normal execution-level artifacts remain
available.

## Artifacts and report

Each measured attempt publishes `agent-turns.json`, the immutable raw adapter
lifecycle stream. Supported completed streams also publish
`turn-measurements.json`, including the raw `turns`, optional
`phase_enriched_turns`, adapter/controller/effective edge envelopes, the
collector opt-in list, observations, source/clock/scope evidence and
accepted/unattributed interval counts. Coverage is partial: missing turns are
unavailable, never zero. A 100 ms sampler can capture more short turns than
the default one-second sampler; set
`ASB_MEASURE_INTERVAL_MS=100` before execution when that overhead is acceptable.
Bounds and observations are validated before publication.

For AppArmor's complete captured-event pages, comparison re-decodes the
retained bounded `apparmor.stdout` stream and checks every page event and
assignment against the recorded raw lifecycle windows and clock offset.
It also requires the recorded collector and turn clock domains to agree, and
the turn boot identity and monotonic offset to match both independently
recorded controller execution-clock witnesses. Different time namespaces or
missing witnesses leave this report validation unavailable.
Missing or inconsistent evidence stops report generation; neither matching
records nor a time-window assignment proves causality or capture completeness.

The AppArmor event-page report also shows a separate execution-phase context
when the independent controller clock and bounds validate. Startup and
teardown observations remain unassigned to logical turns in this view; the
separate temporal-allocation view is explicitly an accounting convention, not
causal evidence. Counts for all events and audit events reconcile into raw
windows, additional execution-edge context, outside/crossing, and unavailable
categories. Provider-proxy observations remain unassigned without explicit
causal correlation.

Successful Landlock CO-RE runs retain their bounded `landlock.stdout` stream.
Comparison re-decodes it, checks hook receipts and every normalized candidate
event, and recomputes the assigned and unassigned partition from recorded turn
boundaries and independent execution-clock witnesses. Unsupported hooks remain
unavailable; matching a turn window does not prove causal ownership. Older runs
that did not retain the raw stream remain readable but are explicitly marked
unverified. Their missing raw evidence cannot be reconstructed.

New Landlock capture records may include the kernel task generation at
nanosecond precision; old records need not have it. This is task identity
evidence only and does not assign an event to a turn or establish causality.

Ordinary comparison creates `agent-turn-report.html`, linked from
`report.html`. It contains collector-specific turn tables and shared SVG plus
interactive charts comparing every turn and execution with the same scope,
metric, unit and semantics. Deltas are summed; gauges show the sampled maximum.
Charts retain unavailable entries and use the standard hover, legend, zoom
and enlarge interactions. Existing whole-run reports and continuation
identities are preserved.

The Landlock interface report also lists each retained candidate event with its
recorded turn window or an explicit unassigned reason and adjacent turns. It
checks the stored clock-domain, interval, and event-ID consistency before
displaying that table and identifies raw versus phase-enriched windows. It does
not independently re-decode the Landlock raw stream or prove causation; missing
events and unsupported hooks remain unavailable.

## Validation and extension

Offline tests cover actual Pi extension callbacks and durable marks before
completion, event/count disagreement, unavailable tool data, clock mismatch,
crossing read envelopes, namespace imports, scope separation, gauge maxima,
delta sums and report publication. A retained installed-Pi SWE-bench recording
is also replayed at concurrency one; qualification checks the upstream grade,
the count invariant, actual nonempty collector observations and generated HTML.
This qualification does not establish support for agents without lifecycle
hooks or for collectors lacking a proven timestamp mapping.

To extend support, implement lifecycle evidence in the owning agent adapter
and `turn_source`/`turn_observations` in the owning collector. Keep process
scope and clock proof independent, preserve units and missing values, and add
both accepting and rejecting tests. Do not assign arbitrary host samples or
divide final totals by turn duration.

## Landlock lifecycle evidence

Landlock CO-RE wire version 6 adds generation-qualified fork and exit records.
They carry kernel boot-time task and process generations and kernel monotonic
timestamps, and share the hook stream's sequence and loss receipt. Lifecycle
callbacks remain provisional until the final receipt validates. Ring-buffer
loss is reported even when the ordinary child admission can proceed.

Reconciliation retains at most 100,000 task identities. If that bound is
reached, retained events remain available but lifecycle reconciliation is
explicitly marked unavailable; no kernel loss is invented. Recorded ring or
lifecycle losses likewise make reconciliation unavailable, including when no
contradiction appears in the retained events. A no-contradiction result is not
proof of complete ancestry or complete observation. Live-attach lifecycle
reconciliation is always unqualified because snapshot admission can overlap
fork and exit events.

These records do not by themselves establish per-turn ownership or complete
ancestry. Live attachment can admit existing tasks without fork records,
admission still compares tick-resolution identities, and the final ring poll is
not proof that all kernel callbacks are quiescent. Async work may execute
outside the admitted task tree. Consumers must not infer causal turn joins or
claim complete lifecycle coverage from a zero loss count alone.
