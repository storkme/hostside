# The sandbox image of sandbox-broker: the root disk a Firecracker guest
# boots read-only (docs/proposals/0003, sections 4 and 11; docs/engine.md is
# the spec). Docker builds it; image/build.sh turns the result into an ext4
# file (docker export, then mke2fs -d). Ubuntu 24.04 with what the agents'
# tasks need: apt, git, a Rust toolchain, node and npm, python3 and pip, and
# the guest agent, PID 1 of the guest. Nothing here is a credential, and no
# proxy is set: the agent gives each command its own environment.
#
# Pinned: Rust 1.94.0 through rustup 1.29.0; Node 24.22.3. Each is bumped in
# one place below, and nothing else.

FROM ubuntu:24.04

# The only environment. PATH is the one the agent gives a command
# (crates/agent/src/exec.rs), so `docker run` of this image sees what a guest
# command sees. In the guest a command's CARGO_HOME is /work/.cargo, set by
# the agent, so the registry cache lasts with the workspace; here it is where
# rustup keeps its shims.
ENV LANG=C.UTF-8 \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# apt: the tools, nothing big. --no-install-recommends keeps
# build-essential out (python3-pip would bring it in): the Rust toolchain
# comes from rustup. gcc and libc6-dev (which gcc only recommends) are here
# because rustc links through cc, even with its own rust-lld, so without them
# nothing compiles: not a build script, not a program. What they leave out
# (g++, make) a guest installs itself, by apt, on its overlay. xz-utils
# unpacks Node's tarball. The lists are dropped in the same layer.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl e2fsprogs gcc git libc6-dev python3 python3-pip sudo xz-utils; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

# apt in a guest reaches the network only through the agent's loopback
# bridge, which speaks HTTP CONNECT and SOCKS5 and answers anything else
# (a plain `GET http://…`, which is how apt proxies a plain-http source)
# with 405. The archives serve https (verified live), so the sources move
# there; and the bridge is set in apt's own config, so apt uses it even
# where the proxy variables are not passed (a root login shell, `sudo -i`,
# `su`; plain sudo keeps them for the sandbox user). A guest-added http source
# would still be refused (apt sends GET-absolute for http), but at the
# bridge, fast, instead of hanging on a route that is not there.
RUN set -eu; \
    sed -i 's|^URIs: http://|URIs: https://|' /etc/apt/sources.list.d/ubuntu.sources; \
    grep 'URIs: https://archive.ubuntu.com/ubuntu/' /etc/apt/sources.list.d/ubuntu.sources; \
    grep 'URIs: https://security.ubuntu.com/ubuntu/' /etc/apt/sources.list.d/ubuntu.sources; \
    printf '%s\n' \
        'Acquire::https::Proxy "http://127.0.0.1:1080";' \
        'Acquire::http::Proxy "http://127.0.0.1:1080";' \
        > /etc/apt/apt.conf.d/90sandbox-proxy; \
    apt-config dump | grep -i proxy

# Rust, by rustup, in the layout of the official rust image, world-readable
# so every user shares one toolchain. Pinned twice: rustup 1.29.0 and
# toolchain 1.94.0, the minimal profile (rustc, rust-std, cargo). The
# installer is the release's own binary from rustup's archive (a path that
# does not move; dist/ does), checked against the SHA-256 pinned here BEFORE
# it runs (the review of 2026-11-29: sh.rustup.rs verifies nothing) and
# against the one published beside it, and again after, as the `rustup` it
# installs itself as: bump the two together. rustup checks
# every component against the SHA-256 published beside it. --no-modify-path:
# PATH is set above, once, for every user.
ARG RUST_VERSION=1.94.0
ARG RUSTUP_VERSION=1.29.0
ARG RUSTUP_SHA256=4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10
RUN set -eu; \
    base="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu"; \
    curl -sSfLo /tmp/rustup-init "$base/rustup-init"; \
    curl -sSfLo /tmp/rustup-init.sha256 "$base/rustup-init.sha256"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    sed 's/ [*].*/  \/tmp\/rustup-init/' /tmp/rustup-init.sha256 | sha256sum -c -; \
    chmod 755 /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION"; \
    rm /tmp/rustup-init /tmp/rustup-init.sha256; \
    echo "$RUSTUP_SHA256  /usr/local/cargo/bin/rustup" | sha256sum -c -; \
    test "$(rustc --version | cut -d' ' -f2)" = "$RUST_VERSION"; \
    rustup --version; rustc --version; cargo --version; \
    chmod -R a+rX /usr/local/rustup /usr/local/cargo

# Node: the official binary tarball, pinned to 24.22.3 and checked twice,
# against the SHA-256 pinned here and against the SHASUMS256.txt published
# beside the tarball. Unpacked under /usr/local/node as root's (the tarball
# has files owned by uid 1000, which is `sandbox` here: --no-same-owner);
# node, npm and npx linked into /usr/local/bin. npm's prefix is /usr/local,
# so what a guest installs with `npm install -g` puts its bins where PATH
# looks.
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
RUN set -eu; \
    dist="https://nodejs.org/dist/v${NODE_VERSION}"; \
    tarball="node-v${NODE_VERSION}-linux-x64.tar.xz"; \
    curl -sSfLo "$tarball" "${dist}/${tarball}"; \
    curl -sSfLo SHASUMS256.txt "${dist}/SHASUMS256.txt"; \
    echo "$NODE_SHA256  $tarball" | sha256sum -c -; \
    grep " ${tarball}\$" SHASUMS256.txt | sha256sum -c -; \
    mkdir -p /usr/local/node; \
    tar -xJf "$tarball" --strip-components=1 --no-same-owner -C /usr/local/node; \
    ln -s ../node/bin/node ../node/bin/npm ../node/bin/npx /usr/local/bin/; \
    mkdir -p /usr/local/node/etc; printf 'prefix=/usr/local\n' > /usr/local/node/etc/npmrc; \
    rm "$tarball" SHASUMS256.txt; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    node --version; npm --version; npm config get prefix

# The sandbox user: uid and gid 1000, the uid the agent runs a command under
# by default and the owner of a fresh workspace. ubuntu:24.04 (562111b8, of
# 2026-11-10) ships an `ubuntu` user on 1000 with a home; it goes first, so
# 1000:1000 is the sandbox's alone. Passwordless sudo: inside the guest it
# is the guest's own business, and the wall is the hypervisor. A root
# command keeps what reaches the network and the toolchain as the agent set
# them for the sandbox user, the proxy variables and RUSTUP_HOME, which
# env_reset would drop (nothing in the guest reaches the network but through
# the bridge), and PATH with rustup's shims, which Ubuntu's secure_path
# lacks. HOME and the caches stay root's own. visudo refuses a file sudo
# would not read.
RUN set -eu; \
    if getent passwd ubuntu >/dev/null; then userdel --remove ubuntu; fi; \
    if getent group ubuntu >/dev/null; then groupdel ubuntu; fi; \
    groupadd --gid 1000 sandbox; \
    useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox; \
    printf '%s\n' \
        'Defaults:sandbox secure_path = "/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' \
        'Defaults:sandbox env_keep += "RUSTUP_HOME http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY"' \
        'sandbox ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/sandbox; \
    chmod 0440 /etc/sudoers.d/sandbox; \
    visudo --check --file /etc/sudoers.d/sandbox; \
    id sandbox

# pip into the system Python: PEP 668 marks it externally managed, and pip
# would refuse without this. git: an identity for a commit the model makes
# (without one `git commit` fails with "tell me who you are"), main as the
# first branch, and no credential helper: nothing in the guest holds one
# (proposal 0003, P-1). /work: where the agent mounts the
# workspace disk, empty and root's until then.
RUN set -eu; \
    printf '[global]\nbreak-system-packages = true\n' > /etc/pip.conf; \
    pip config list; \
    printf '[user]\n\tname = sandbox\n\temail = sandbox@localhost\n[init]\n\tdefaultBranch = main\n[credential]\n\thelper =\n' > /etc/gitconfig; \
    git config --system --list; \
    install -d -m 0755 -o root -g root /work /opt/bundle

# The agent, PID 1 of the guest: the kernel starts it as
# init=/usr/local/bin/sb-agent. build.sh builds it static (musl) and puts it
# into the context. Last, so that a new agent is one layer.
COPY --chmod=0755 sb-agent /usr/local/bin/sb-agent
COPY --chmod=0755 git-remote-cap /usr/local/bin/git-remote-cap
COPY --chmod=0755 sb-cap-relay /usr/local/bin/sb-cap-relay
