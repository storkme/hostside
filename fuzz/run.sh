#!/usr/bin/env bash
# Runs every fuzz target for a number of hours on a set of CPUs, one process to a CPU.
#
#   fuzz/run.sh HOURS CPUS [TARGET...]      e.g. fuzz/run.sh 8 10-15
#   fuzz/run.sh --status                    the summary so far
#   fuzz/run.sh --stop                      ends the run (its own processes alone)
#
# Build first: cargo +nightly fuzz build   (with the CARGO_TARGET_DIR given here as FUZZ_TARGET_DIR)
#
# The targets take turns: each CPU's worker runs the target that has had the least time, for
# FUZZ_SLICE seconds, until the hours are over. A target that crashes leaves its input in a
# file of its own under artifacts/ and goes back in the queue. The run goes on after the shell
# that started it has gone.
#
# Under FUZZ_DIR (/tmp/s257/fuzz): corpus/TARGET, artifacts/TARGET, logs/, summary.txt.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=${FUZZ_DIR:-/tmp/s257/fuzz}
bins=${FUZZ_TARGET_DIR:-/tmp/s257/tgt-hx-fuzz-asan}/x86_64-unknown-linux-gnu/release
slice=${FUZZ_SLICE:-600}
rss=${FUZZ_RSS_MB:-2048}
# Where targets unpack: in memory, or each run would sync a disk that others use.
shm=${FUZZ_SCRATCH:-/dev/shm/hostside-fuzz}
# Crashes kept of one target, and the most a corpus may take, in MiB.
crashes_max=${FUZZ_CRASHES_MAX:-50}
corpus_max=${FUZZ_CORPUS_MB:-150}

mapfile -t all < <(sed -n 's/^name = "\(.*\)"$/\1/p' "$here/Cargo.toml" | grep -v '^hostside-fuzz$')

max_len() {
    case $1 in
        proxy_hello | proxy_tunnel) echo 20000 ;;
        proxy_name | proxy_socks) echo 1024 ;;
        proxy_record | gateway_body | text_shown) echo 2048 ;;
        *) echo 8192 ;;
    esac
}

# A count of a target's logs: the sum over its slices, or the most of them.
summary() {
    local t log
    printf '%-18s %14s %8s %9s %8s %9s %9s %8s\n' target executions edges features crashes slowest_s peak_mb minutes
    for t in "${all[@]}"; do
        log=$dir/logs/$t
        [ -d "$log" ] || continue
        cat "$log"/*.log 2>/dev/null | awk -v t="$t" -v crashes="$(find "$dir/artifacts/$t" -type f 2>/dev/null | wc -l)" '
            /^stat::number_of_executed_units:/ { n += $2; done_ = 1 }
            /^stat::slowest_unit_time_sec:/ { if ($2 > slow) slow = $2 }
            /^stat::peak_rss_mb:/ { if ($2 > rss) rss = $2 }
            /^#[0-9]+/ {
                split($1, a, "#"); last = a[2]
                for (i = 2; i < NF; i++) {
                    if ($i == "cov:" && $(i + 1) > cov) cov = $(i + 1)
                    if ($i == "ft:" && $(i + 1) > ft) ft = $(i + 1)
                }
            }
            /^== slice / { if (!done_) n += last; last = 0; done_ = 0 }
            /^== took / { secs += $3 }
            END {
                if (!done_) n += last
                printf "%-18s %14d %8d %9d %8d %9d %9d %8d\n", t, n, cov, ft, crashes, slow, rss, secs / 60
            }'
    done
}

# Removes the targets' scratch directories it is given. A target may have left a directory in one
# shut to its owner, which rm does not open; chmod -R changes nothing that a link leads to.
unscratch() {
    local d
    for d in "$@"; do
        [ -d "$d" ] && [ ! -L "$d" ] || continue
        chmod -R u+rwx "$d"
        rm -rf "$d"
    done
}

# One target for one slice on one CPU.
one() {
    local t=$1 cpu=$2 secs=$3 corpus=$dir/corpus/$1 art=$dir/artifacts/$1 began left new
    local log=$dir/logs/$t/$(date +%s)-$cpu.log
    local seeds=()
    [ -d "$here/seeds/$t" ] && seeds=("$here/seeds/$t")
    mkdir -p "$corpus" "$art" "$shm/$cpu"
    # Runs of one target share its corpus; the merge that replaces it wants it alone.
    exec 8>"$dir/corpus/.$t.lock"
    if [ "$(du -sm "$corpus" 2>/dev/null | cut -f1)" -gt "$corpus_max" ] && flock -n 8; then
        new=$dir/corpus/.$t.$cpu
        mkdir -p "$new"
        # Only what adds coverage is kept; if the merge does not end, the corpus stays as it is.
        if taskset -c "$cpu" nice -n 19 ionice -c3 timeout 900 "$bins/$t" -merge=1 -rss_limit_mb="$rss" -timeout=20 "$new" "$corpus" >"$log" 2>&1; then
            rm -rf "${corpus:?}" && mv "$new" "$corpus"
        else
            rm -rf "${new:?}"
        fi
    fi
    flock -s 8
    began=$(date +%s)
    left=$secs
    while [ "$left" -gt 5 ] && [ "$(find "$art" -type f | wc -l)" -lt "$crashes_max" ]; do
        echo "== slice $t on $cpu, $left s" >>"$log"
        HOSTSIDE_FUZZ_SCRATCH=$shm/$cpu ASAN_OPTIONS=detect_odr_violation=0:allocator_may_return_null=1:symbolize=1 RUST_BACKTRACE=1 \
            taskset -c "$cpu" nice -n 19 ionice -c3 "$bins/$t" \
            -max_total_time="$left" -rss_limit_mb="$rss" -timeout=20 -max_len="$(max_len "$t")" \
            -print_final_stats=1 -artifact_prefix="$art/" "$corpus" "${seeds[@]}" >>"$log" 2>&1 || true
        unscratch "${shm:?}/$cpu"/hsfuzz-*
        left=$((secs - ($(date +%s) - began)))
    done
    exec 8>&-
    echo "== took $(($(date +%s) - began)) s" >>"$log"
    # A log of new units is long; its last lines and any fault's are what is read.
    if [ "$(stat -c %s "$log")" -gt 2000000 ]; then
        { head -c 200000 "$log"; echo; echo "== cut =="; grep -E '^(== |stat::|SUMMARY|thread |#[0-9]+.*DONE)' "$log"; tail -c 1000000 "$log"; } >"$log.cut" && mv "$log.cut" "$log"
    fi
}

# The next target in turn: the least run so far, under a lock the workers share.
next() {
    exec 9>"$dir/turn.lock"
    flock 9
    local t best='' least='' n
    for t in "${targets[@]}"; do
        n=$(cat "$dir/turns/$t" 2>/dev/null || echo 0)
        if [ -z "$least" ] || [ "$n" -lt "$least" ]; then best=$t least=$n; fi
    done
    echo $((least + 1)) >"$dir/turns/$best"
    exec 9>&-
    echo "$best"
}

worker() {
    local cpu=$1 left
    while left=$((until - $(date +%s))) && [ "$left" -gt 10 ]; do
        one "$(next)" "$cpu" $((left < slice ? left : slice))
        summary >"$dir/summary.$cpu" && mv "$dir/summary.$cpu" "$dir/summary.txt"
    done
}

# When a process started, in ticks since the boot: with its id, it is no other's.
started() {
    awk '{ sub(/.*\) /, ""); print $20 }' "/proc/$1/stat" 2>/dev/null
}

# Whether the run that run.pid names is going.
going() {
    local pid ticks
    read -r pid ticks 2>/dev/null <"$dir/run.pid" && [ -n "$ticks" ] && [ "$(started "$pid")" = "$ticks" ]
}

# Removes the targets' own scratch directories, and theirs alone.
tidy() {
    unscratch "${shm:?}"/*/hsfuzz-*
    rmdir "$shm"/* "$shm" 2>/dev/null
    true
}

cpus_of() {
    local part
    for part in ${1//,/ }; do
        if [[ $part == *-* ]]; then seq "${part%-*}" "${part#*-}"; else echo "$part"; fi
    done
}

case ${1:-} in
    --status)
        summary
        exit
        ;;
    --stop)
        read -r pid _ 2>/dev/null <"$dir/run.pid" || { echo "no run"; exit 1; }
        # Its own session, so its own group: the workers and the targets they started.
        going || { echo "no run ($pid is gone)"; exit 1; }
        kill -TERM -- "-$pid" && echo "stopped $pid"
        rm -f "$dir/run.pid"
        tidy
        exit
        ;;
    --worker)
        until=$2
        cpu_list=$3
        shift 3
        targets=("$@")
        for cpu in $(cpus_of "$cpu_list"); do worker "$cpu" & done
        wait
        tidy
        summary >"$dir/summary.txt"
        echo "ended $(date -Is)" >>"$dir/run.log"
        rm -f "$dir/run.pid"
        exit
        ;;
esac

[ $# -ge 2 ] || { sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
hours=$1
cpu_list=$2
shift 2
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=("${all[@]}")
for t in "${targets[@]}"; do
    [ -x "$bins/$t" ] || { echo "not built: $bins/$t" >&2; exit 1; }
done
if going; then
    echo "a run is going (pid $(cut -d' ' -f1 "$dir/run.pid")); --stop ends it" >&2
    exit 1
fi
mkdir -p "$dir/logs" "$dir/corpus" "$dir/artifacts" "$dir/turns"
for t in "${targets[@]}"; do mkdir -p "$dir/logs/$t"; done
until=$(awk -v h="$hours" -v now="$(date +%s)" 'BEGIN { printf "%d", now + h * 3600 }')
setsid nohup "${BASH_SOURCE[0]}" --worker "$until" "$cpu_list" "${targets[@]}" </dev/null >>"$dir/run.log" 2>&1 &
echo "$! $(started $!)" >"$dir/run.pid"
echo "started (pid $!), until $(date -d "@$until" '+%F %T'); $dir/summary.txt, or --status"
