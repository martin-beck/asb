#!/usr/bin/env bash
set -euo pipefail

clog=${1:?clog binary required}
project=${2:?ASB project required}
output=${3:?new output directory required}
scratch=$(mktemp -d)
first= second= child= collector=
cleanup() {
    for pid in "$collector" "$first" "$second" "$child"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
    done
    for pidfile in "$scratch"/dynamic-child "$scratch"/dynamic-grandchild; do
        if [[ -s "$pidfile" ]]; then kill "$(<"$pidfile")" 2>/dev/null || true; fi
    done
}
trap cleanup EXIT

bash -c 'while :; do grep -q root /etc/passwd; sleep .5; done' & first=$!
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
sleep 1
kill -0 "$collector"
kill -0 "$second"
kill "$second"
wait "$second" || true
second=
wait "$collector" || { cat "$scratch/stderr"; exit 1; }
collector=
kill -0 "$child"
for session in "$output"/pid-*; do
    test -s "$session/attach-session.json"
    test -s "$session/apparmor.html"
    test -s "$session/landlock.html"
    test -s "$session/measurements/apparmor.stdout"
    test -s "$session/measurements/landlock.stdout"
    grep -q 'last-requested-root-exited' "$session/attach-session.json"
done
for pidfile in child dynamic-child dynamic-grandchild; do
    pid=$(<"$scratch/$pidfile")
    for report in "$output/pid-$second_root/apparmor.html" "$output/pid-$second_root/landlock.html"; do
        grep -q "Process $pid," "$report" || {
            printf 'missing %s PID %s in %s\n' "$pidfile" "$pid" "$report" >&2
            exit 1
        }
    done
done
printf 'attach end-to-end passed; evidence: %s\n' "$output"
