#!/usr/bin/env bash
#
# Builds image/out/sandbox-base.ext4, the root disk of a sandbox guest
# (docs/proposals/0003, sections 4 and 11; docs/engine.md is the spec):
#
#   a. the agent and its two helpers, static (musl), stripped: image/sb-agent,
#      image/git-remote-cap, image/sb-cap-relay
#   b. docker build -t sandbox-base:local image/
#   c. docker export of a created container, untarred as root
#   d. mke2fs -d: a sparse 4 GiB ext4 file, then e2fsck -fn
#   e. the sizes, the counts and the wall time of each step
#
# Idempotent: a second run takes what cargo and docker have cached. Cargo
# keeps to four cores. Docker stays at its defaults.
#
# From the environment, each optional:
#   SB_IMAGE_TAG       the docker tag (default sandbox-base:local)
#   CARGO_TARGET_DIR   cargo's own variable: where the two binaries are built
#                      and taken from (default target/)
#   SB_CARGO_LOCK      a file to hold an exclusive flock on while cargo runs
#                      and its two binaries are copied out, and no longer: for
#                      a machine where several checkouts share one target
#                      directory, and so run one cargo at a time
#
# c and d run as root in a container of the image itself, which has tar and
# e2fsprogs, with the export stream as its stdin. The files must keep their
# owners (root's setuid sudo, shadow), which only root can untar, and
# mke2fs -d has to read root's 0700 directories. The container goes with its
# copy of the root filesystem; only the ext4 file stays, chowned back to the
# invoking user.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

tag=${SB_IMAGE_TAG:-sandbox-base:local}   # a worker in its own worktree sets its own
agent_dir=image
agent=$agent_dir/sb-agent
git_remote_cap=$agent_dir/git-remote-cap
cap_relay=$agent_dir/sb-cap-relay
out=$agent_dir/out/sandbox-base.ext4
target_dir=${CARGO_TARGET_DIR:-target}
agent_target=$target_dir/x86_64-unknown-linux-musl/release/sb-agent
git_remote_cap_target=$target_dir/x86_64-unknown-linux-musl/release/git-remote-cap
cap_relay_target=$target_dir/x86_64-unknown-linux-musl/release/sb-cap-relay

# Runs a step and prints its wall time, in seconds.
step() {
    local name=$1
    shift
    local start=$SECONDS
    "$@"
    printf '%-16s %4d s\n' "$name" "$((SECONDS - start))"
}

mkdir -p "$agent_dir/out"

# a. The agent, from the workspace root, stamped with the source's commit. The
#    stamp is the agent's `ready.build`, which the runner logs at each guest's
#    ready: so the journal says which image a guest is of, and an image older
#    than its host is seen at the create. Cargo rebuilds the agent when the
#    variable changes. The copy is the one stripped, so cargo's own output
#    keeps its symbols.
#
#    The stamp is a word (the runner keeps it only as one: a letter or a digit,
#    then at most 63 of [A-Za-z0-9._+-]), and `+dirty` marks any tree that is
#    not the commit: staged, unstaged or untracked (ignored files aside).
if [ -z "${SB_AGENT_BUILD:-}" ]; then
    SB_AGENT_BUILD=$(git rev-parse --short HEAD)
    [ -z "$(git status --porcelain)" ] || SB_AGENT_BUILD="$SB_AGENT_BUILD+dirty"
fi
export SB_AGENT_BUILD
if ! printf '%s' "$SB_AGENT_BUILD" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$'; then
    echo "SB_AGENT_BUILD is not a word of at most 64 of [A-Za-z0-9._+-]: '$SB_AGENT_BUILD'" >&2
    exit 1
fi
# The two binaries are copied out under the same lock as the build, where a
# lock is asked for: in a shared target directory another checkout's build
# would otherwise be free to replace them in between.
build_agent() {
    taskset -c 0-3 cargo build --release -p sb-agent --target x86_64-unknown-linux-musl -j 4
    cp "$agent_target" "$agent"
    cp "$git_remote_cap_target" "$git_remote_cap"
    cp "$cap_relay_target" "$cap_relay"
}
locked_build_agent() {
    ( flock 9; build_agent ) 9>>"$SB_CARGO_LOCK"
}
if [ -n "${SB_CARGO_LOCK:-}" ]; then
    step agent locked_build_agent
else
    step agent build_agent
fi
strip "$agent"
strip "$git_remote_cap"
strip "$cap_relay"
echo "   agent build $SB_AGENT_BUILD"

# b. The image.
step docker-build docker build -t "$tag" "$agent_dir"

# c and d. The container's script: untar, make the filesystem, check it, and
# give the file to the invoking user.
cid=$(docker create "$tag")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
rm -f "$out"
inner=$(cat <<'EOF'
set -eu
t0=$(date +%s)
mkdir /rootfs
tar -x --numeric-owner -C /rootfs
t1=$(date +%s)
mke2fs -d /rootfs -t ext4 -F -b 4096 "$OUT" 4G
t2=$(date +%s)
e2fsck -fn "$OUT"
t3=$(date +%s)
chown "$HOST_UID:$HOST_GID" "$OUT"
echo "root filesystem: $(find /rootfs | wc -l) entries, $(find /rootfs -type f | wc -l) files; untar $((t1 - t0)) s, mke2fs $((t2 - t1)) s, e2fsck $((t3 - t2)) s"
EOF
)
export_ext4() {
    docker export "$cid" | docker run --rm -i --network none \
        -e OUT=/out/sandbox-base.ext4 -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
        -v "$PWD/$agent_dir/out:/out" --entrypoint sh "$tag" -c "$inner"
}
step export-ext4 export_ext4
docker rm "$cid" >/dev/null
trap - EXIT

# e. What was built, and a check of the image's promises, as the sandbox
#    user, with the environment the agent gives a command: the toolchain is
#    theirs to use, sudo asks nothing and keeps what reaches the network and
#    the toolchain, pip installs into the system, /work is there, and the
#    agent runs and says it is PID 1's to (exit 2 outside a guest).
docker run --rm --user sandbox \
    -e RUSTUP_HOME=/usr/local/rustup -e CARGO_HOME=/work/.cargo \
    -e https_proxy=http://127.0.0.1:1080 -e HTTPS_PROXY=http://127.0.0.1:1080 \
    -e SB_AGENT_BUILD \
    "$tag" sh -c '
    set -eu
    test "$(id -u)" = 1000; test "$(id -g)" = 1000; test "$HOME" = /home/sandbox
    sudo -n true
    sudo env | grep -q "^https_proxy=http://127.0.0.1:1080$"
    sudo env | grep -q "^RUSTUP_HOME=/usr/local/rustup$"
    sudo env | grep -q "^HOME=/root$"
    sudo which rustup | grep -q "^/usr/local/cargo/bin/rustup$"
    test -d /work; test -x /usr/local/bin/sb-agent; test -x /usr/local/bin/git-remote-cap
    test -x /usr/local/bin/sb-cap-relay; sb-cap-relay --help | grep -q "^usage: sb-cap-relay"
    pip config list | grep -q "break-system-packages=.true."
    rustc --version; cargo --version; rustup --version 2>/dev/null | head -1
    node --version; npm --version
    python3 --version; pip --version
    git --version; mke2fs -V 2>&1 | head -1; e2fsck -V 2>&1 | head -1; sudo --version | head -1
    sb-agent && exit 1; test "$?" -eq 2
    # The stamp is in the binary the image holds, as the agent says it itself.
    sb-agent 2>&1 | grep -qF "($SB_AGENT_BUILD) is PID 1"
'
printf 'sb-agent:       %s bytes, build %s\n' "$(stat -c %s "$agent")" "$SB_AGENT_BUILD"
printf 'git-remote-cap: %s bytes\n' "$(stat -c %s "$git_remote_cap")"
printf 'sb-cap-relay:   %s bytes\n' "$(stat -c %s "$cap_relay")"
printf 'ext4 apparent:  %s\n' "$(du -h --apparent-size "$out" | cut -f1)"
printf 'ext4 on disk:   %s\n' "$(du -h "$out" | cut -f1)"
printf '%-16s %4d s\n' total "$SECONDS"
