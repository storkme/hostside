# The sandbox image of hostside: the root disk a Firecracker guest
# boots read-only (docs/proposals/0003, sections 4 and 11; docs/engine.md is
# the spec). Docker builds it; image/build.sh turns the result into an ext4
# file (docker export, then mke2fs -d). Ubuntu 24.04 with what the agents'
# tasks need: apt, git, a Rust toolchain, node, npm and pnpm, python3 and
# pip, and the guest agent, PID 1 of the guest. Nothing here is a credential,
# and no proxy is set: the agent gives each command its own environment.
#
# Pinned: Rust 1.100.1 through rustup 1.29.0; Node 24.22.3; pnpm 12.25.1 (published 2026-11-29). Each
# is bumped in one place below. Not pinned: the base image (a tag, not a
# digest) and the apt packages, which are whatever the archive serves on the
# day of the build.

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
# nothing compiles: not a build script, not a program. make, g++, pkg-config
# and cmake are what a build with a native part asks for next (node-gyp, a
# Python package built from source, a Rust -sys crate), and a guest usually
# has no network to add them by apt. For the same reason python3-dev
# (Python.h, which a Python C extension includes) and two -dev libraries:
# libssl-dev, the one such builds most often link (openssl-sys; Python
# packages over OpenSSL), and libpq-dev (pg_config and libpq-fe.h, so
# psycopg2 builds from source). python3-dev brings libexpat1-dev and
# zlib1g-dev with it, and libpq-dev brings its own dependencies (Kerberos,
# LDAP, SASL). Any other -dev library a guest installs itself, by apt, on its
# overlay, with a profile that reaches the
# archive. xz-utils unpacks Node's tarball. less is the pager git and others
# reach for; bc and time (/usr/bin/time, not the shell's word) are what
# scripts expect to find; jq and ripgrep (`rg`) are what an agent reaches
# for. The lists are dropped in the same layer. Then the build tools are
# used, not only named: each says its version, make builds a C++ program
# with g++ and it runs, cmake configures and builds a C project of one file
# and it runs, jq reads a JSON value and rg finds a line in a file; Python.h
# is where python3-config says the headers are, pkg-config answers for
# openssl, and pg_config answers.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        bc ca-certificates cmake curl e2fsprogs g++ gcc git jq less libc6-dev libpq-dev libssl-dev make pkg-config python3 \
        python3-dev python3-pip python3-venv ripgrep sudo time xz-utils; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*; \
    : 'sed, not head: head ends early, and under pipefail the SIGPIPE it gives a writer fails the build (141)'; \
    make --version | sed -n 1p; g++ --version | sed -n 1p; cmake --version | sed -n 1p; \
    echo "pkg-config $(pkg-config --version)"; jq --version; rg --version | sed -n 1p; \
    d=$(mktemp -d); \
    printf '#include <iostream>\nint main() { std::cout << "built by make" << std::endl; }\n' > "$d/hello.cpp"; \
    printf 'hello: hello.cpp\n\t$(CXX) -o $@ $<\n' > "$d/Makefile"; \
    make -C "$d" hello; test "$("$d/hello")" = "built by make"; \
    test "$(echo '{"a":{"b":7}}' | jq .a.b)" = 7; \
    test "$(rg -c '^hello:' "$d/Makefile")" = 1; \
    mkdir "$d/cm"; \
    printf 'cmake_minimum_required(VERSION 3.16)\nproject(hello C)\nadd_executable(hello main.c)\n' > "$d/cm/CMakeLists.txt"; \
    printf '#include <stdio.h>\nint main(void) { puts("built by cmake"); return 0; }\n' > "$d/cm/main.c"; \
    cmake -S "$d/cm" -B "$d/cm/b" > /dev/null; cmake --build "$d/cm/b" > /dev/null; \
    test "$("$d/cm/b/hello")" = "built by cmake"; \
    rm -rf "$d"; \
    inc=$(python3-config --includes); echo "python3-config: $inc"; inc=${inc%% *}; test -f "${inc#-I}/Python.h"; \
    echo "openssl $(pkg-config --modversion openssl): $(pkg-config --cflags --libs openssl)"; \
    pkg-config --libs openssl | grep -q -- '-lssl.*-lcrypto'; \
    echo "$(pg_config --version)"; test -f "$(pg_config --includedir)/libpq-fe.h"

# apt in a guest reaches the network only through the agent's loopback
# bridge, which speaks HTTP CONNECT and SOCKS5 and answers anything else
# (a plain `GET http://…`, which is how apt proxies a plain-http source)
# with 405. The archives serve https (verified live), so the sources move
# there; and the bridge is set in apt's own config, so apt uses it even
# where the proxy variables are not passed (a root login shell, `sudo -i`,
# `su`; plain sudo keeps them for the sandbox user). A guest-added http source
# would still be refused (apt sends GET-absolute for http), but at the
# bridge, fast, instead of hanging on a route that is not there.
# On arm64 Ubuntu serves every suite, security included, from one host,
# ports.ubuntu.com.
RUN set -eu; \
    sed -i 's|^URIs: http://|URIs: https://|' /etc/apt/sources.list.d/ubuntu.sources; \
    case "$(uname -m)" in \
        aarch64) grep 'URIs: https://ports.ubuntu.com/ubuntu-ports/' /etc/apt/sources.list.d/ubuntu.sources ;; \
        *) grep 'URIs: https://archive.ubuntu.com/ubuntu/' /etc/apt/sources.list.d/ubuntu.sources; \
           grep 'URIs: https://security.ubuntu.com/ubuntu/' /etc/apt/sources.list.d/ubuntu.sources ;; \
    esac; \
    printf '%s\n' \
        'Acquire::https::Proxy "http://127.0.0.1:1080";' \
        'Acquire::http::Proxy "http://127.0.0.1:1080";' \
        > /etc/apt/apt.conf.d/90sandbox-proxy; \
    apt-config dump | grep -i proxy

# Rust, by rustup, in the layout of the official rust image, world-readable
# so every user shares one toolchain. Pinned twice: rustup 1.29.0 and
# toolchain 1.100.1 (released 2026-11-27, nine days before the pin), the minimal profile (rustc, rust-std, cargo) with two
# components more, rustfmt and clippy: a guest usually has no network, so it
# cannot add them itself, and `cargo fmt` and `cargo clippy` are what a
# project's own checks run. The installer is the release's own binary from
# rustup's archive (a path that does not move; dist/ does), checked against
# the SHA-256 pinned here BEFORE it runs (the review of 2026-11-29:
# sh.rustup.rs verifies nothing) and against the one published beside it,
# and again after, as the `rustup` it installs itself as: bump the two
# together. rustup checks every component against the SHA-256 published
# beside it, these two as the rest. The build then checks that
# `cargo fmt --version` and `cargo clippy --version` answer, and that each
# is of rustc's own build: the commit and the date in its version are
# rustc's, so there is no second number to bump. --no-modify-path: PATH is
# set above, once, for every user.
#
# WITHOUT=rust (`image/build.sh --without rust`) leaves all of it out: about
# 640 MB, for a host whose sandboxes never build Rust. PATH, RUSTUP_HOME and
# sudo's rule stay as they are, so a rustup installed later into those places
# (image/README.md, *Without Rust*) is found.
ARG WITHOUT=
ARG RUST_VERSION=1.100.1
ARG RUSTUP_VERSION=1.29.0
ARG RUSTUP_SHA256=4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10
ARG RUSTUP_SHA256_AARCH64=9732d6c5e2a098d3521fca8145d826ae0aaa067ef2385ead08e6feac88fa5792
RUN set -eu; \
    if [ "$WITHOUT" = rust ]; then echo "without Rust"; exit 0; fi; \
    test -z "$WITHOUT"; \
    case "$(uname -m)" in \
        x86_64) triple=x86_64-unknown-linux-gnu ;; \
        aarch64) triple=aarch64-unknown-linux-gnu; RUSTUP_SHA256=$RUSTUP_SHA256_AARCH64 ;; \
        *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;; \
    esac; \
    base="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/$triple"; \
    curl -sSfLo /tmp/rustup-init "$base/rustup-init"; \
    curl -sSfLo /tmp/rustup-init.sha256 "$base/rustup-init.sha256"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    sed 's/ [*].*/  \/tmp\/rustup-init/' /tmp/rustup-init.sha256 | sha256sum -c -; \
    chmod 755 /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal --component rustfmt --component clippy --default-toolchain "$RUST_VERSION"; \
    rm /tmp/rustup-init /tmp/rustup-init.sha256; \
    echo "$RUSTUP_SHA256  /usr/local/cargo/bin/rustup" | sha256sum -c -; \
    test "$(rustc --version | cut -d' ' -f2)" = "$RUST_VERSION"; \
    rustup --version; rustc --version; cargo --version; \
    commit=$(rustc -vV | sed -n 's/^commit-hash: //p'); \
    date=$(rustc -vV | sed -n 's/^commit-date: //p'); \
    echo "$commit" | grep -qE '^[0-9a-f]{40}$'; test -n "$date"; \
    for tool in fmt clippy; do \
        v=$(cargo "$tool" --version); echo "$v"; \
        short=${v#* (}; short=${short%% *}; \
        echo "$short" | grep -qE '^[0-9a-f]{7,40}$'; \
        case "$commit" in "$short"*) ;; *) echo "cargo $tool is not of rustc's commit $commit" >&2; exit 1;; esac; \
        case "$v" in *" $date)") ;; *) echo "cargo $tool is not of rustc's date $date" >&2; exit 1;; esac; \
    done; \
    chmod -R a+rX /usr/local/rustup /usr/local/cargo

# Node: the official binary tarball, pinned to 24.22.3 and checked twice,
# against the SHA-256 pinned here and against the SHASUMS256.txt published
# beside the tarball. Unpacked under /usr/local/node as root's (the tarball
# has files owned by uid 1000, which is `sandbox` here: --no-same-owner);
# node, npm, npx and corepack (the tarball's own) linked into
# /usr/local/bin. npm's prefix is /usr/local, so what a guest installs with
# `npm install -g` puts its bins where PATH looks. corepack holds no package
# manager itself: it fetches the one a project names from the npm registry,
# so it works only where the guest's profile reaches that host.
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
ARG NODE_SHA256_ARM64=6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c
RUN set -eu; \
    case "$(uname -m)" in \
        x86_64) node_arch=x64 ;; \
        aarch64) node_arch=arm64; NODE_SHA256=$NODE_SHA256_ARM64 ;; \
        *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;; \
    esac; \
    dist="https://nodejs.org/dist/v${NODE_VERSION}"; \
    tarball="node-v${NODE_VERSION}-linux-${node_arch}.tar.xz"; \
    curl -sSfLo "$tarball" "${dist}/${tarball}"; \
    curl -sSfLo SHASUMS256.txt "${dist}/SHASUMS256.txt"; \
    echo "$NODE_SHA256  $tarball" | sha256sum -c -; \
    grep " ${tarball}\$" SHASUMS256.txt | sha256sum -c -; \
    mkdir -p /usr/local/node; \
    tar -xJf "$tarball" --strip-components=1 --no-same-owner -C /usr/local/node; \
    ln -s ../node/bin/node ../node/bin/npm ../node/bin/npx ../node/bin/corepack /usr/local/bin/; \
    mkdir -p /usr/local/node/etc; printf 'prefix=/usr/local\n' > /usr/local/node/etc/npmrc; \
    rm "$tarball" SHASUMS256.txt; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    node --version; npm --version; npm config get prefix; corepack --version

# pnpm, in the image so that it runs in a guest with no network. At this
# version it is a native executable: the `pnpm` package is a wrapper (an install script
# and the node-gyp pnpm hands to a build), and the executable is its optional
# dependency `@pnpm/exe.linux-x64` (glibc; `linux-arm64` on aarch64), a package of the same version.
# npm is not asked to resolve anything: the two tarballs come from the
# registry by their names, each is checked against the SHA-256 pinned here
# before it is unpacked, and they are laid out as `npm install -g pnpm` lays
# them out, the executable's package inside the wrapper's node_modules. The
# wrapper's install.js, which is what npm would run, links the executable
# over the wrapper's four bins (pnpm, pn, pnpx, pnx: one file, four names),
# and they are linked into /usr/local/bin. cmp, for each of the four: what
# PATH finds is the checked executable, not the wrapper's placeholder, which
# would look for one to download. Bump the version and the two sums together.
ARG PNPM_VERSION=12.25.1
ARG PNPM_SHA256=afbe1c8fc39c80df66d6ae92fb7454ef4849b51396dbdc0d21fd9c09680d6369
ARG PNPM_EXE_SHA256=d87a4f26827e8fb8e7f3f32ce67817980b0881ae716ccc94820e65ed7c46669b
ARG PNPM_EXE_SHA256_ARM64=5af93b74d5cfbb4c8ce24de398f3bff6b24471322a547a9c2ad8380108c6e914
RUN set -eu; \
    case "$(uname -m)" in \
        x86_64) pnpm_arch=x64 ;; \
        aarch64) pnpm_arch=arm64; PNPM_EXE_SHA256=$PNPM_EXE_SHA256_ARM64 ;; \
        *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;; \
    esac; \
    registry="https://registry.npmjs.org"; \
    dir=/usr/local/lib/node_modules/pnpm; \
    exe="$dir/node_modules/@pnpm/exe.linux-${pnpm_arch}"; \
    curl -sSfLo pnpm.tgz "${registry}/pnpm/-/pnpm-${PNPM_VERSION}.tgz"; \
    curl -sSfLo pnpm-exe.tgz "${registry}/@pnpm/exe.linux-${pnpm_arch}/-/exe.linux-${pnpm_arch}-${PNPM_VERSION}.tgz"; \
    echo "$PNPM_SHA256  pnpm.tgz" | sha256sum -c -; \
    echo "$PNPM_EXE_SHA256  pnpm-exe.tgz" | sha256sum -c -; \
    mkdir -p "$exe"; \
    tar -xzf pnpm.tgz --strip-components=1 --no-same-owner -C "$dir"; \
    tar -xzf pnpm-exe.tgz --strip-components=1 --no-same-owner -C "$exe"; \
    (cd "$dir" && node install.js); \
    rm pnpm.tgz pnpm-exe.tgz; \
    for bin in pnpm pn pnpx pnx; do \
        ln -s "../lib/node_modules/pnpm/$bin" /usr/local/bin/; \
        cmp "$exe/pnpm" "$(readlink -f "/usr/local/bin/$bin")"; \
    done; \
    test "$(pnpm --version)" = "$PNPM_VERSION"; \
    pnpm --version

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

# pnpm and a project that names a pnpm (`packageManager` in its
# package.json). pnpm's own way is to fetch the version named from the
# registry and run that; where it cannot reach the registry it tries for
# about a minute, saying nothing, at every command, and it does so even
# where the version named is the one installed (measured: docs/engine.md).
# A guest reaches no registry unless its profile says so, so in this image
# the pnpm installed is the pnpm that runs: `pmOnFail: ignore` in pnpm's own
# global config file, for the two users the image has, each its own file
# (here and not in the pnpm block: the sandbox user is made above). A
# command's environment overrides the file (pnpm_config_pm_on_fail=download
# is pnpm's own way back). Two checks, for each user: pnpm itself says the
# setting is `ignore` (without the file it says `undefined`); and in a
# project that names pnpm 9.15.0 it answers as the image's version, where
# pnpm's own way, with the network a build has, would answer 9.15.0 (alone,
# that check would also pass in a build that cannot reach the registry).
RUN set -eu; \
    for home in /root /home/sandbox; do \
        user=$(stat -c %U "$home"); group=$(stat -c %G "$home"); \
        install -d -m 0755 -o "$user" -g "$group" "$home/.config" "$home/.config/pnpm"; \
        printf 'pmOnFail: ignore\n' > "$home/.config/pnpm/config.yaml"; \
        chown "$user:$group" "$home/.config/pnpm/config.yaml"; \
        chmod 0644 "$home/.config/pnpm/config.yaml"; \
    done; \
    test "$(cd / && pnpm config get pmOnFail)" = ignore; \
    test "$(su sandbox -c 'cd / && pnpm config get pmOnFail')" = ignore; \
    mkdir /tmp/pinned; printf '{"packageManager":"pnpm@9.15.0"}\n' > /tmp/pinned/package.json; \
    test "$(cd /tmp/pinned && pnpm --version)" = "$PNPM_VERSION"; \
    test "$(su sandbox -c 'cd /tmp/pinned && pnpm --version')" = "$PNPM_VERSION"; \
    rm -r /tmp/pinned; \
    ls -la /root/.config/pnpm /home/sandbox/.config/pnpm; ls -A /root /home/sandbox

# node-gyp, which builds a package's native addon, wants Node's headers. Its
# own way is to fetch them from nodejs.org, which a guest's profile seldom
# reaches, and then keep them under ~/.cache/node-gyp/<Node's version>. The
# headers are already in the image, in Node's tarball, so that directory is
# made here for the two users the image has: `include` is a link to
# /usr/local/node/include, and `installVersion` holds the number node-gyp
# asks of a directory before it trusts it. With it npm's node-gyp and pnpm's
# (each bundles its own) build with no flag and no network. Not `nodedir` in
# an npmrc: npm 11 warns of an unknown config at every command, for every
# user, and pnpm 12 does not hand it on (tried: its config.yaml, a
# pnpm-workspace.yaml, an npmrc, --nodedir; only the environment variable
# npm_config_nodedir reaches its node-gyp). A command with another HOME (a
# uid the image does not have) has no such directory: `--nodedir=/usr/local/node`
# or npm_config_nodedir is its way. The check, for each user and each of the
# two node-gyps: an addon of one file is built and loaded, with the proxy
# variables pointing at a port nothing listens on, so a node-gyp that went
# for the headers after all would fail here (it does, without the
# directory), and the directory is afterwards what was put there. The
# number is the larger of the two node-gyps' own: bumping Node, npm or pnpm
# needs nothing here.
RUN set -eu; \
    npm_gyp=/usr/local/node/lib/node_modules/npm/node_modules/node-gyp; \
    pnpm_gyp=/usr/local/lib/node_modules/pnpm/dist/node_modules/node-gyp; \
    need=$(node -p "Math.max(require('$npm_gyp/package.json').installVersion, require('$pnpm_gyp/package.json').installVersion)"); \
    echo "$need" | grep -qE '^[0-9]+$'; \
    test -f /usr/local/node/include/node/node.h; test -f /usr/local/node/include/node/common.gypi; \
    mkdir /tmp/addon; \
    printf '{"targets":[{"target_name":"hello","sources":["addon.cpp"]}]}\n' > /tmp/addon/binding.gyp; \
    printf '%s\n' \
        '#include <node.h>' \
        'void Hi(const v8::FunctionCallbackInfo<v8::Value>& a) { a.GetReturnValue().Set(v8::String::NewFromUtf8Literal(a.GetIsolate(), "native")); }' \
        'void Init(v8::Local<v8::Object> exports, v8::Local<v8::Value>, void*) { NODE_SET_METHOD(exports, "hi", Hi); }' \
        'NODE_MODULE(NODE_GYP_MODULE_NAME, Init)' > /tmp/addon/addon.cpp; \
    for home in /root /home/sandbox; do \
        user=$(stat -c %U "$home"); group=$(stat -c %G "$home"); \
        dir="$home/.cache/node-gyp/${NODE_VERSION}"; \
        install -d -m 0755 -o "$user" -g "$group" "$home/.cache" "$home/.cache/node-gyp" "$dir"; \
        ln -s /usr/local/node/include "$dir/include"; \
        printf '%s\n' "$need" > "$dir/installVersion"; \
        chown -h "$user:$group" "$dir/include" "$dir/installVersion"; \
        for gyp in "$npm_gyp" "$pnpm_gyp"; do \
            cp -r /tmp/addon /tmp/build; chown -R "$user:$group" /tmp/build; \
            su "$user" -c "cd /tmp/build && https_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 node $gyp/bin/node-gyp.js rebuild" > /tmp/gyp.log 2>&1 || { cat /tmp/gyp.log; exit 1; }; \
            test "$(su "$user" -c "node -p 'require(\"/tmp/build/build/Release/hello.node\").hi()'")" = native; \
            echo "node-gyp $(node -p "require('$gyp/package.json').version") built an addon as $user"; \
            rm -r /tmp/build /tmp/gyp.log; \
        done; \
        test "$(readlink "$dir/include")" = /usr/local/node/include; \
        test "$(ls -A "$dir" | tr '\n' ' ')" = "include installVersion "; \
    done; \
    rm -r /tmp/addon; \
    ls -la "/root/.cache/node-gyp/${NODE_VERSION}" "/home/sandbox/.cache/node-gyp/${NODE_VERSION}"; ls -A /root /home/sandbox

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
# init=/usr/local/bin/hostside-agent. build.sh builds it static (musl) and puts it
# into the context. Last, so that a new agent is one layer.
COPY --chmod=0755 hostside-agent /usr/local/bin/hostside-agent
COPY --chmod=0755 git-remote-cap /usr/local/bin/git-remote-cap
COPY --chmod=0755 hostside-bundle /usr/local/bin/hostside-bundle
COPY --chmod=0755 hostside-gateway-relay /usr/local/bin/hostside-gateway-relay
COPY --chmod=0755 hostside-cap-mcp /usr/local/bin/hostside-cap-mcp
COPY --chmod=0755 hostside-pty /usr/local/bin/hostside-pty
