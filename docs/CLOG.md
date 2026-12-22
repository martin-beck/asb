# Clog

Clog records the available ASB process-tree collectors for an arbitrary Linux
command. Build it with `cargo build -p asb-cli --bin clog`, then inspect the
host and the chosen ASB project:

```sh
clog check --project-dir /path/to/project
clog run --project-dir /path/to/project --output ./clog-results -- command arg
```

The output directory must not already exist. By default, every collector whose
prerequisites are available is selected. Repeat `--collector apparmor` or
`--collector landlock` to require specific collectors instead. A missing
explicitly selected collector is an error. Hook attachment is verified during
the run, not by `clog check`; a prerequisite check is not a coverage proof.

Install the project-local helpers with `asb tool install apparmor-core` and
`asb tool install landlock-core`. The AppArmor collector is qualified only for
Linux 7.3.8 and requires the installed `asb-observe-complain` profile to be
loaded in complain mode. Clog changes the command's AppArmor security context
to that profile; explicit denies may still apply. Use an appropriately
isolated host and follow the profile ownership and installation guidance in
`APPARMOR_ANALYSIS.md`. Both collectors need kernel BTF and noninteractive
privilege for their helpers. `clog check` reports the first missing prerequisite
and an actionable next step for each collector. The current ASB privilege route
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

Standalone collectors opt in through `CollectorAdapter`; each adapter owns its
readiness checks, launch preparation, event page traversal, and report labels.
Shared orchestration uses the existing ASB collector lifecycle and HTML styling.
