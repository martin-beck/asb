#!/usr/bin/env bash
set -euo pipefail

clog=${1:?clog binary required}
project=${2:?ASB project required}
output=${3:?new output directory required}
if [[ ${CLOG_ATTACH_FIXTURE_SESSION:-} != 1 ]]; then
    exec env CLOG_ATTACH_FIXTURE_SESSION=1 setsid --wait bash "$0" "$@"
fi
scratch=$(mktemp -d)
first= second= child= collector= first_group= second_group=
cleanup() {
    trap - EXIT
    for group in "$first_group" "$second_group"; do
        if [[ -n "$group" ]]; then kill -- "-$group" 2>/dev/null || true; fi
    done
    if [[ -n "$collector" ]]; then
        kill -- "-$collector" 2>/dev/null || true
        for _ in {1..100}; do
            kill -0 "$collector" 2>/dev/null || break
            sleep .05
        done
        kill -KILL -- "-$collector" 2>/dev/null || true
        wait "$collector" 2>/dev/null || true
    fi
    for group in "$first_group" "$second_group"; do
        if [[ -n "$group" ]]; then kill -KILL -- "-$group" 2>/dev/null || true; fi
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

set -m
bash -c 'while :; do grep -q root /etc/passwd; sleep .5; done' & first=$!
first_group=$first
bash -c '
    bash -c '\''echo "$BASHPID" > "$1/child"; while :; do grep -q root /etc/passwd; sleep .5; done'\'' _ "$1" &
    while [[ ! -e "$1/spawn" ]]; do find /etc -maxdepth 1 -name passwd >/dev/null; sleep .5; done
    bash -c '\''
        echo "$BASHPID" > "$1/dynamic-child"
        bash -c "echo \$BASHPID > \"\$1/dynamic-grandchild\"; while :; do grep -q root /etc/passwd; sleep .5; done" _ "$1" &
        while :; do grep -q root /etc/passwd; sleep .5; done
    '\'' _ "$1" &
    while :; do find /etc -maxdepth 1 -name passwd >/dev/null; sleep .5; done
' _ "$scratch" & second=$!
second_group=$second
for _ in {1..100}; do [[ -s "$scratch/child" ]] && break; sleep .05; done
child=$(<"$scratch/child")
second_root=$second
ASB_APPARMOR_CAPTURE_MIB=32 "$clog" attach --project-dir "$project" --output "$output" "$first" "$second" >"$scratch/stdout" 2>"$scratch/stderr" & collector=$!
for _ in {1..600}; do
    if grep -q 'attached to 2 process roots' "$scratch/stderr"; then break; fi
    kill -0 "$collector" || { cat "$scratch/stderr"; exit 1; }
    sleep .05
done
grep -q 'attached to 2 process roots' "$scratch/stderr"
touch "$scratch/spawn"
for _ in {1..100}; do [[ -s "$scratch/dynamic-grandchild" ]] && break; sleep .05; done
test -s "$scratch/dynamic-child"
test -s "$scratch/dynamic-grandchild"
sleep 1
kill "$first"
wait "$first" || true
first=
kill -- "-$first_group" 2>/dev/null || true
first_group=
sleep 1
kill -0 "$collector"
kill -0 "$second"
kill "$second"
wait "$second" || true
second=
for _ in {1..1200}; do
    kill -0 "$collector" 2>/dev/null || break
    sleep .05
done
if kill -0 "$collector" 2>/dev/null; then
    printf 'collector did not stop within 60 seconds\n' >&2
    exit 1
fi
wait "$collector" || { cat "$scratch/stderr"; exit 1; }
collector=
kill -0 "$child"
for session in "$output"/pid-*; do
    test -s "$session/attach-session.json"
    for name in apparmor landlock; do
        test -s "$session/$name.html" || test -s "$session/$name-report/index.html"
    done
    test -s "$session/measurements/apparmor.stdout"
    test -s "$session/measurements/landlock.stdout"
    grep -q 'last-requested-root-exited' "$session/attach-session.json"
    grep -q 'stop_request_unix_ms' "$session/attach-session.json"
done
python3 - "$output" <<'PY'
import json
from pathlib import Path
import sys

receipts = [json.loads(path.read_text()) for path in Path(sys.argv[1]).glob("pid-*/attach-session.json")]
selection = json.loads((Path(sys.argv[1]) / "collector-selection.json").read_text())
assert selection["mode"] == "attach" and selection["automatic"] is True
assert set(selection["selected"]) == {"apparmor", "landlock"}
assert len(receipts) == 2
assert isinstance(receipts[0]["stop_request_unix_ms"], int)
assert receipts[0]["stop_request_unix_ms"] == receipts[1]["stop_request_unix_ms"]
assert "not a capture cutoff" in receipts[0]["stop_request_semantics"]
PY
for pidfile in child dynamic-child dynamic-grandchild; do
    pid=$(<"$scratch/$pidfile")
    for name in apparmor landlock; do
        report="$output/pid-$second_root/$name.html"
        if [[ ! -f "$report" ]]; then report="$output/pid-$second_root/$name-report/index.html"; fi
        grep -q "Process $pid," "$report" || {
            printf 'missing %s PID %s in %s\n' "$pidfile" "$pid" "$report" >&2
            exit 1
        }
    done
done
printf 'attach end-to-end passed; evidence: %s\n' "$output"
