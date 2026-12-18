#!/bin/sh
# The setup of this repository's build environment (recipe.toml, beside this
# file). It runs once, as root in /work. What it leaves on the disk:
#
#   /work/.cargo              Cargo's home, where the guest's agent points
#                             every command: every crate Cargo.lock names
#   /work/.cargo/config.toml  what every cargo command in a sandbox made from
#                             this then does without being told: build into
#                             /work/target, with no network, no debug
#                             information and no incremental caches
#   /work/target              the workspace's dependencies, built as
#                             `cargo test --workspace` and
#                             `cargo build --workspace` build them
#   /work/.env                one KEY=VALUE line, CARGO_HOME, for a runner
#                             that gives its commands an environment of its
#                             own in place of the agent's
#
# So in a sandbox made from it, with the code at /work/sandbox, the
# Cargo.lock it was built from, the image's toolchain and Cargo's settings
# as that config has them, `cargo build --workspace --locked` and
# `cargo test --workspace --locked` compile the workspace's own crates and
# nothing else, and need no network. Any other build (`--release`, `cargo
# check`, clippy, one package's features alone, another setting) has its
# crates too, and compiles what it needs of them at its first run.
#
# It runs on a fresh disk, which is what a build gets, and stops if it finds
# an earlier build's target directory. A run that fails leaves its files
# where they are: a failed build's sandbox is kept to be looked at and no
# environment is made from it.
#
# The script has the repository's manifests (deps/) and none of its sources,
# so it builds a skeleton of the workspace: each manifest with an empty source
# file for every target it declares (skeleton.py). Cargo names a dependency's
# build by the crate, its features, the profile and the compiler, not by the
# workspace it was built for, so the real workspace finds the same builds.
#
# It needs its network for the fetch alone, which is the first thing it does:
# a build's network closes at its profile's limit (docs/recipes.md, *The
# setup script*), and everything after the fetch runs offline.
set -eu

recipe=/work/.recipe
skeleton=/work/.skeleton

# The home the guest's agent gives every command, said here so that the
# script fills that one whatever it was started with.
export CARGO_HOME=/work/.cargo
target=/work/target

if [ ! -f "$recipe/deps/Cargo.lock" ]; then
    echo "setup: $recipe/deps/Cargo.lock is not there: the recipe's include puts the repository's manifests under deps/ (recipe.toml says how)" >&2
    exit 1
fi
if [ -e "$target" ]; then
    echo "setup: $target is already there: this script builds on a fresh disk" >&2
    exit 1
fi

mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<'CONFIG'
# Written by this repository's build environment (.hostside/env/setup.sh).
# The dependencies in /work/target were built under these settings: a build
# under others (a CARGO_PROFILE_* or CARGO_TARGET_DIR variable, a profile in
# a manifest) compiles them again.

[build]
target-dir = "/work/target"
# No incremental caches: they were 2.5 GiB of the 4.6 GiB a build and a test
# build of the workspace wrote with them. Without them a changed crate is
# compiled whole again, which suits a build made once at one commit.
incremental = false

# Every crate Cargo.lock names is in this home's registry.
[net]
offline = true

# No debug information: with it, the same builds passed 7 GiB and filled an
# 8 GiB disk before the test binaries were all built. A panic still names its
# file and line; a backtrace names functions and no lines.
[profile.dev]
debug = 0
CONFIG

rm -rf "$skeleton"
python3 "$recipe/skeleton.py" "$recipe/deps" "$skeleton"
cd "$skeleton"

CARGO_NET_OFFLINE=false cargo fetch --locked

# The two builds a person runs on the whole workspace. A build of named
# packages (-p) can turn a shared crate's features on differently; it still
# works offline, and compiles that variant when it is first asked for.
echo "setup: the skeleton's sources are empty, so Cargo warns below that every dependency is unused"
cargo test --workspace --locked --no-run
cargo build --workspace --locked

# The skeleton's own crates were built too, from empty files, and Cargo
# takes them for the real ones wherever the real sources are older than this
# build (it compares times, and names a workspace's crates by their place in
# the workspace, not by where the workspace is). Remove them, so the real
# workspace builds its own crates. `cargo clean --workspace` cleans one
# profile's directory, the dev profile's, and that is the only one written
# here: the two builds above are the dev and the test profile, which share it.
cargo clean --workspace

cd /work
rm -rf "$skeleton"

printf 'CARGO_HOME=%s\n' "$CARGO_HOME" > /work/.env
# Commands in a sandbox run as the sandbox user; this script ran as root.
chown -R sandbox:sandbox "$CARGO_HOME" "$target" /work/.env
echo "setup: done: $(du -sh "$CARGO_HOME" | cut -f1) of crates, $(du -sh "$target" | cut -f1) built"
