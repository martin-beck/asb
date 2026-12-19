# Pi native tool replay: external requests and workspace effects

The Pi SymPy qualification on 2026-11-05 recorded a successful GitHub API
request with `--llm-record`; two of four `--llm-replay` replicas later received
rate-limit errors from the real API. The mismatch is correct. LLM-only replay
records provider traffic, while native shell tools continue to execute. An
official passing grade from an incomplete conversation is not replay success.

Pi's existing sealed local-tool mode replaces its built-in tools, including
the shell, with an allowlisted argv service. It does not preserve the native
shell's interface or arbitrary behavior. Main also contains experimental Pi
native dispatch and Btrfs snapshot machinery with bounded sidecars; it needs
the complete coverage and qualification below before it can be presented as
a general native replay solution. Do not describe either mode, a proxy, or a
filesystem snapshot alone as transparent replay of this workload.

## Target and boundaries

Offer an explicit Pi native-tool recording and replay mode which retains Pi's
native tool schemas and behavior while recording each tool boundary, result,
and supported workspace effects. A complete replay must serve those results
and apply effects without launching the recorded commands or reaching the
original network. LLM-only flags retain their current meaning. Existing
cassettes without the required complete native sidecar remain usable for their
original mode and are not promoted into a native replay claim.

This does not claim deterministic execution of arbitrary agent-owned direct
processes, sockets, background services, all filesystem roots or kernel APIs.
Concurrent tool calls, descendant processes, open descriptors, non-workspace
paths, symlinks, special files and size limits require explicit coverage. If
an observed effect cannot be recorded and reconstructed faithfully, mark the
sidecar incomplete and refuse the corresponding replay; never fall back to
live execution. Do not change the provider tape, task tests or grades to hide
a real difference. Cassettes can contain private tool output and must inherit
the existing private artifact and retention contract.

For experimental snapshot replay, ASB disconnects the owned task container
from routed Docker networks before starting the agent. The private provider
relay continues over Docker exec and container loopback. This blocks direct
connections through those Docker networks, but does not by itself prove that
all tools were captured, that all filesystem effects are covered, or that a
configured loopback service cannot itself reach another network.

Only when `ASB_EXPERIMENTAL_REPLAY_OBSERVER=1` is explicitly set, a replay
with a measurement session and a verified stopped agent root attempts a
separate best-effort, bounded Landlock CO-RE observation
asynchronously before release. It never waits for the observer to attach; if
the observer is not ready at the release boundary, evidence is unavailable.
It uses the project-local helper with ambient capabilities or an
already-approved noninteractive Landlock collector sudo route; it does not
request additional elevation. It never makes replay success depend on observer
startup or settlement. At agent execution end or run failure, ASB requests
observer shutdown without waiting; helper detach is asynchronous and its exact
boundary remains unproven, so later activity may still appear in the capture.
An early or unsuccessful helper exit makes its observation unavailable.
Final observer teardown uses a bounded producer cleanup budget (60 seconds for graceful
flush plus up to 30 seconds for guardian settlement); a slow kernel BPF
detach can delay finalization while retaining output custody. The observer adds a helper process and a bounded raw
capture (up to 64 MiB per stream), even when Landlock is already configured,
so its overhead can affect measurements. Normal replays leave it disabled. The
private `replay-agent-network-observation.json` is unavailable if the helper,
permissions, attachment, or valid final capture are missing. Even a partial
receipt covers only Landlock-relevant hooks in the admitted agent tree; proxy
roots, unrelated processes and other network paths are unobserved, and the
helper shutdown boundary is not independently proven. A sampled stopped state
and readiness before ASB's release marker do not prove an owned stopped gate
or exclude another actor resuming the target. It is not offline proof.

For successful built-in provider replays, the private replay-success receipt
also carries bounded counts of requests received by the tape proxy and calls
to its upstream-fetch path. Counts are best-effort snapshots with a timestamp;
the interval after the snapshot remains unknown. Missing or malformed counters
are unavailable, not zero. These application-path counters do not observe proxy
descendants,
kernel network activity or any external proxy, and cannot prove that replay
was offline. Failed or incomplete replays do not publish a success receipt.

Each private host relay records bounded counters for channel opens, connection
attempts and bytes presented to forwarding writes in its private diagnostic
artifact. Byte counts include writes that may fail and do not establish
delivery. This covers only activity through that relay while it is running;
it does not observe the agent process tree, guest relay, the target proxy's network activity or kernel
events. Counter saturation is reported, and a missing artifact means the
observation is unavailable. These counters do not establish offline execution.

When the optional Landlock CO-RE collector is enabled and completes, its
`landlock-analysis.json` includes a bounded `network_observation` summary for
the verified agent tree. Its per-hook counts describe security-dispatcher
observations, not completed syscalls, and carry the collector's lifecycle and
loss receipt. Unsupported hooks have unknown counts. The summary does not
cover all socket activity, the host relay, or an external proxy or provider,
and cannot prove that replay was offline. If the collector is disabled or its
capture fails, this summary is unavailable rather than an observed zero.

Snapshot replay also attempts to write `replay-network-evidence.json` to the
private attempt artifacts. It records the initial Docker topology and a
bounded, best-effort query for Docker network attachment events during the
agent execution window. Missing evidence, query errors, timeouts, clock changes
and event limits are not evidence of isolation. Docker may discard events, and
the query does not observe socket activity, other network namespaces, or relay
egress; even a completed query is only partial diagnostic evidence, not a
continuous monitor or proof that replay was offline. The diagnostic does not
change the agent's network capabilities or make replay depend on its success.

For a selected track with both a verified native-tool sidecar and workspace
snapshots, tool replay selects experimental snapshot mode automatically for
the supported SWE-bench workload family. Provider-only replay does not select
it. Opt in to recording when creating a configuration with
`asb setup --native-snapshot-record` or press Ctrl-N in the setup TUI, then
run or sweep that configuration with `--record`. The choice is
stored in each benchmark configuration and applies when tool recording is
selected; an ordinary live run does not create a snapshot cassette. The
experimental mode has been qualified for the Pi/SWE-bench route and requires a snapshot-capable Linux guest and available
`btrfs`, `mkfs.btrfs`, and `rsync` tools. Replay restores the
recorded extra-root layout when present; an explicit override must match it.
Automatic mode selection is not evidence of complete filesystem coverage.
For newly completed Pi snapshot replays, comparison evidence reports
`native_replay_consumed` only after the guest broker settles successfully. It
indicates that the captured native tool stream was consumed, not that every
agent process or effect was captured. Historical or missing observations remain
unknown; a task grade is not a substitute for this receipt.
New Pi native recordings bind requests to Pi tool-call IDs, so overlapping
calls with identical arguments can retain distinct outcomes. Older sidecars
lack these IDs: sequential replay remains compatible, while the saved snapshot
markers are checked before tool replay to reject overlapping identical calls
whose outcomes cannot be associated safely. Provider-only replay does not use
this tool-sidecar validation. This does not establish complete coverage of
other effects or agent-owned processes.
New run and comparison records also disclose the selected provider, tool and
MCP replay modes. Provider-only selection warns that native tools can still
execute and contact external services. Selection is not evidence that tools or
filesystem effects were captured completely; older records remain unknown.

## Implementation sequence

1. Define a Pi-owned, versioned native tool event contract with stable call
   identities, ordered start/end and result bytes, bounded resources and
   declared effects. Bind it to the cassette track, initial material and
   tool protocol; interrupted, ambiguous and unconsumed recordings are
   incomplete. Preserve the native Pi interface and keep Pi-specific parsing
   in its adapter. The common runner handles opaque sidecar custody only.
2. Capture and restore supported workspace mutations at each tool boundary,
   including failures and metadata where semantically relevant. Handle
   overlapping calls explicitly rather than imposing an invented order.
   Establish cleanup and crash-recovery receipts without using a positive
   workload cleanup as proof of host-process quiescence. Evaluate existing
   experimental snapshot branches against these requirements before reuse.
3. Implement replay in a loopback-only isolated guest with an independent
   cursor per replica. Validate each tool name and arguments, reproduce the
   recorded result and effects, and reject missing, extra, reordered or
   incompatible boundaries. The original shell and external services must
   not execute. Unsupported behavior produces an actionable incomplete result.
4. Expose the mode and its coverage clearly in CLI/TUI and comparison
   evidence. Distinguish provider-only, adapter-local and native modes; do
   not promise offline execution for a provider-only cassette. Show whether
   tool and filesystem coverage is complete and whether each replay consumed
   its entire track. Keep measurements of record and replay separate.
5. Qualify offline fixtures before a real run: use a private loopback HTTP
   server and a counter to prove a recorded shell request is not repeated;
   test matching and changed requests, failed commands, writes/deletes,
   concurrency, incomplete capture, cancellation and C1-to-C4 isolated
   replay. Then qualify one installed Pi client on the original SymPy task
   with a fresh recording, four replay conversations, official grades and
   both workload and process cleanup evidence. Preserve negative grades.

Transparent generic HTTPS interception is not assumed: certificate pinning,
credentials, non-HTTP traffic and indirect network access make a proxy alone
insufficient. Recording the complete native tool boundary and supported
effects avoids rerunning the reported `curl` command on replay; full coverage
must be evidenced, not inferred from a successful isolated test.
