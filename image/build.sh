#!/usr/bin/env bash
#
# Builds image/out/sandbox-base.ext4, the root disk of a sandbox guest
# (docs/proposals/0003, sections 4 and 11; docs/engine.md is the spec):
#
#   a. the agent and the guest helpers, static (musl), stripped: image/hostside-agent,
#      image/git-remote-cap, image/hostside-bundle, image/hostside-gateway-relay, image/hostside-cap-mcp, image/hostside-pty
#   b. docker build -t sandbox-base:local image/
#   c. docker export of a created container, untarred as root
#   d. mke2fs -d: a sparse 4 GiB ext4 file, then e2fsck -fn
#   e. the sizes, the counts and the wall time of each step
#
#   image/build.sh [--without rust]
#
# --without rust leaves the Rust toolchain out (about 640 MB). The file says so itself, in its
# ext4 label (`without-rust`; a full image has none), which scripts/install.sh reads.
#
# Idempotent: a second run takes what cargo and docker have cached. Cargo
# keeps to four cores. Docker stays at its defaults.
#
# From the environment, each optional:
#   HOSTSIDE_IMAGE_TAG       the docker tag (default sandbox-base:local)
#   CARGO_TARGET_DIR   cargo's own variable: where the six binaries are built
#                      and taken from (default target/)
#   HOSTSIDE_CARGO_LOCK      a file to hold an exclusive flock on while cargo runs
#                      and its six binaries are copied out, and no longer: for
#                      a machine where several checkouts share one target
#                      directory, and so run one cargo at a time
#   HOSTSIDE_AGENT_BUILD     the stamp the agent is built with, its `ready.build`
#                      (default: the short commit, with +dirty if the tree is
#                      not that commit): a letter or a digit, then at most 63
#                      of A-Z a-z 0-9 . _ + -; anything else is refused
#
# In a release download (a VERSION file, "<version> <commit>", at the top) step a is done:
# the five binaries are beside this script, stripped, built with that commit as their stamp.
# Nothing then needs cargo, strip or git.
#
# c and d run as root in a container of the image itself, which has tar and
# e2fsprogs, with the export stream as its stdin. The files must keep their
# owners (root's setuid sudo, shadow), which only root can untar, and
# mke2fs -d has to read root's 0700 directories. The container goes with its
# copy of the root filesystem; only the ext4 file stays, chowned back to the
# invoking user.

set -euo pipefail

usage="usage: image/build.sh [--without rust]"
without=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --without)
            if [ "${2:-}" != rust ]; then
                echo "image/build.sh: --without takes one word, rust" >&2
                echo "$usage" >&2
                exit 2
            fi
            without=rust
            shift 2
            ;;
        -h | --help) echo "$usage"; exit 0 ;;
        *) echo "image/build.sh: unknown argument: $1" >&2; echo "$usage" >&2; exit 2 ;;
    esac
done

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The Dockerfile needs BuildKit, which Ubuntu's `docker.io` lacks without `docker-buildx`: asked
# first, not found out minutes in, at the first `COPY --chmod`.
if ! docker buildx version >/dev/null 2>&1; then
    echo "image/build.sh: docker with buildx is needed, and \`docker buildx version\` fails." >&2
    echo "  Ubuntu's packages: sudo apt-get install docker.io docker-buildx" >&2
    echo "  Docker's own packages: docker-ce with docker-buildx-plugin" >&2
    exit 1
fi

tag=${HOSTSIDE_IMAGE_TAG:-sandbox-base:local}   # a worker in its own worktree sets its own
agent_dir=image
agent=$agent_dir/hostside-agent
git_remote_cap=$agent_dir/git-remote-cap
hostside_bundle=$agent_dir/hostside-bundle
cap_relay=$agent_dir/hostside-gateway-relay
cap_mcp=$agent_dir/hostside-cap-mcp
hostside_pty=$agent_dir/hostside-pty
out=$agent_dir/out/sandbox-base.ext4
target_dir=${CARGO_TARGET_DIR:-target}
# The guest is of the host's architecture: docker builds the image natively
# and Firecracker runs it on the same one (an aarch64 host needs an aarch64
# image, as `image/fetch-kernel.sh` fetches an aarch64 kernel for it).
case "$(uname -m)" in
    x86_64) musl_target=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) musl_target=aarch64-unknown-linux-musl ;;
    *) echo "build.sh: unsupported architecture $(uname -m) (x86_64 or aarch64)" >&2; exit 2 ;;
esac
agent_target=$target_dir/$musl_target/release/hostside-agent
git_remote_cap_target=$target_dir/$musl_target/release/git-remote-cap
hostside_bundle_target=$target_dir/$musl_target/release/hostside-bundle
cap_relay_target=$target_dir/$musl_target/release/hostside-gateway-relay
cap_mcp_target=$target_dir/$musl_target/release/hostside-cap-mcp
hostside_pty_target=$target_dir/$musl_target/release/hostside-pty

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
release=0
if [ -f VERSION ]; then
    release=1
    read -r _ HOSTSIDE_AGENT_BUILD < VERSION || true
fi
if [ -z "${HOSTSIDE_AGENT_BUILD:-}" ]; then
    HOSTSIDE_AGENT_BUILD=$(git rev-parse --short HEAD)
    [ -z "$(git status --porcelain)" ] || HOSTSIDE_AGENT_BUILD="$HOSTSIDE_AGENT_BUILD+dirty"
fi
export HOSTSIDE_AGENT_BUILD
if ! printf '%s' "$HOSTSIDE_AGENT_BUILD" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$'; then
    echo "HOSTSIDE_AGENT_BUILD is not a word of at most 64 of [A-Za-z0-9._+-]: '$HOSTSIDE_AGENT_BUILD'" >&2
    exit 1
fi
# The six binaries are copied out under the same lock as the build, where a
# lock is asked for: in a shared target directory another checkout's build
# would otherwise be free to replace them in between.
build_agent() {
    # --locked: the crates Cargo.lock names and no others, as CI builds them.
    taskset -c 0-3 cargo build --release --locked -p hostside-agent --target "$musl_target" -j 4
    # hostside-cap-mcp is a crate of its own (standard library and serde_json): an agent CLI starts it as a stdio MCP server.
    taskset -c 0-3 cargo build --release --locked -p hostside-cap-mcp --target "$musl_target" -j 4
    # hostside-pty stays in the hostside package (it shares frame.rs and the
    # tests run the real binary): the musl build compiles the package's
    # dependencies once, and the binary itself links only libc.
    taskset -c 0-3 cargo build --release --locked -p hostside --bin hostside-pty --target "$musl_target" -j 4
    cp "$agent_target" "$agent"
    cp "$git_remote_cap_target" "$git_remote_cap"
    cp "$hostside_bundle_target" "$hostside_bundle"
    cp "$cap_relay_target" "$cap_relay"
    cp "$cap_mcp_target" "$cap_mcp"
    cp "$hostside_pty_target" "$hostside_pty"
}
locked_build_agent() {
    ( flock 9; build_agent ) 9>>"$HOSTSIDE_CARGO_LOCK"
}
if [ "$release" -eq 1 ]; then
    for f in "$agent" "$git_remote_cap" "$hostside_bundle" "$cap_relay" "$cap_mcp" "$hostside_pty"; do
        if [ ! -f "$f" ]; then
            echo "image/build.sh: the download is incomplete: $f is not there; unpack it again" >&2
            exit 1
        fi
    done
else
    if [ -n "${HOSTSIDE_CARGO_LOCK:-}" ]; then
        step agent locked_build_agent
    else
        step agent build_agent
    fi
    strip "$agent"
    strip "$git_remote_cap"
    strip "$hostside_bundle"
    strip "$cap_relay"
    strip "$cap_mcp"
    strip "$hostside_pty"
fi
echo "   agent build $HOSTSIDE_AGENT_BUILD"

# b. The image.
step docker-build docker build --build-arg "WITHOUT=$without" -t "$tag" "$agent_dir"

# c and d. The container's script: untar, make the filesystem, check it, and
# give the file to the invoking user.
cid=$(docker create "$tag")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
# Made beside its name and moved there when whole: install.sh takes a file there as the image.
rm -f "$out" "$out.part"
inner=$(cat <<'EOF'
set -eu
t0=$(date +%s)
mkdir /rootfs
tar -x --numeric-owner -C /rootfs
# docker mounts its own /etc/hosts into a container, so the exported tree carries an empty one.
# A guest needs `localhost` and its own name, `sandbox`, which the agent sets at boot (sudo looks
# its host up at every use), and nothing else: no resolver is added. The agent's NO_PROXY for a
# command names all of these (crates/agent/src/exec.rs).
printf '127.0.0.1 localhost\n127.0.1.1 sandbox\n::1 localhost ip6-localhost ip6-loopback\n' > /rootfs/etc/hosts
chmod 0644 /rootfs/etc/hosts
t1=$(date +%s)
mke2fs -L "$LABEL" -d /rootfs -t ext4 -F -b 4096 "$OUT" 4G
t2=$(date +%s)
e2fsck -fn "$OUT"
# The built filesystem itself (not a `docker run` of the image, which docker gives its own
# /etc/hosts): the three lines are in the file the guest will read, and hosts are looked up in it.
debugfs -R "cat /etc/hosts" "$OUT" 2>/dev/null | grep -qx "127.0.0.1 localhost"
debugfs -R "cat /etc/hosts" "$OUT" 2>/dev/null | grep -qx "127.0.1.1 sandbox"
debugfs -R "cat /etc/hosts" "$OUT" 2>/dev/null | grep -qx "::1 localhost ip6-localhost ip6-loopback"
debugfs -R "cat /etc/nsswitch.conf" "$OUT" 2>/dev/null | grep -q "^hosts:.*files"
t3=$(date +%s)
chown "$HOST_UID:$HOST_GID" "$OUT"
echo "root filesystem: $(find /rootfs | wc -l) entries, $(find /rootfs -type f | wc -l) files; untar $((t1 - t0)) s, mke2fs $((t2 - t1)) s, e2fsck $((t3 - t2)) s"
EOF
)
export_ext4() {
    docker export "$cid" | docker run --rm -i --network none \
        -e OUT=/out/sandbox-base.ext4.part -e LABEL="${without:+without-$without}" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
        -v "$PWD/$agent_dir/out:/out" --entrypoint sh "$tag" -c "$inner"
}
step export-ext4 export_ext4
mv -f "$out.part" "$out"
docker rm "$cid" >/dev/null
trap - EXIT

# e. What was built, and a check of the image's promises, as the sandbox
#    user, with the environment the agent gives a command: the toolchain is
#    theirs to use, sudo asks nothing and keeps what reaches the network and
#    the toolchain, pip installs into the system, /work is there, and the
#    agent runs and says it is PID 1's to (exit 2 outside a guest). With no
#    network, as a guest usually has none: nothing here may fetch anything.
#    The script has no pipefail, so a `x --version | head -1` line shows a
#    version in the log and checks nothing: each tool's check is its use.
docker run --rm --user sandbox --network none \
    -e RUSTUP_HOME=/usr/local/rustup -e CARGO_HOME=/work/.cargo \
    -e https_proxy=http://127.0.0.1:1080 -e HTTPS_PROXY=http://127.0.0.1:1080 \
    -e HOSTSIDE_AGENT_BUILD -e WITHOUT="$without" \
    "$tag" sh -c '
    set -eu
    test "$(id -u)" = 1000; test "$(id -g)" = 1000; test "$HOME" = /home/sandbox
    sudo -n true
    sudo env | grep -q "^https_proxy=http://127.0.0.1:1080$"
    sudo env | grep -q "^RUSTUP_HOME=/usr/local/rustup$"
    sudo env | grep -q "^HOME=/root$"
    test -d /work; test -x /usr/local/bin/hostside-agent; test -x /usr/local/bin/git-remote-cap
    test -x /usr/local/bin/hostside-gateway-relay; hostside-gateway-relay --help | grep -q "^usage: hostside-gateway-relay"
    test -x /usr/local/bin/hostside-cap-mcp; hostside-cap-mcp --help | grep -q "^usage: hostside-cap-mcp"
    hostside-bundle --help | grep -q "^usage: hostside-bundle"; test -x /usr/local/bin/hostside-pty; hostside-pty --help | grep -q "^usage: hostside-pty"
    pip config list | grep -q "break-system-packages=.true."
    if [ "$WITHOUT" = rust ]; then
        for gone in rustc cargo rustup; do ! command -v "$gone" || exit 1; done
        test ! -e /usr/local/rustup; test ! -e /usr/local/cargo
        echo "without Rust"
    else
        sudo which rustup | grep -q "^/usr/local/cargo/bin/rustup$"
        rustc --version; cargo --version; rustup --version 2>/dev/null | head -1
        # rustfmt and clippy run for this user too (rustup has their shims on PATH either way).
        cargo fmt --version; cargo clippy --version
    fi
    node --version; npm --version
    # The native-build tools and the two small ones, for this user: make builds a C++ program
    # with g++ and it runs; cmake configures and builds a C project of one file and it runs;
    # jq reads a value and rg finds a line. pkg-config is used further down, for OpenSSL.
    make --version | head -1; g++ --version | head -1; cmake --version | head -1
    echo "pkg-config $(pkg-config --version)"; jq --version; rg --version | head -1
    b=$(mktemp -d)
    printf "#include <iostream>\nint main() { std::cout << \"built by make\" << std::endl; }\n" > "$b/hello.cpp"
    printf "hello: hello.cpp\n\t\$(CXX) -o \$@ \$<\n" > "$b/Makefile"
    make -s -C "$b" hello; test "$("$b/hello")" = "built by make"
    test "$(echo "{\"a\":{\"b\":7}}" | jq .a.b)" = 7
    test "$(rg -c "^hello:" "$b/Makefile")" = 1
    mkdir "$b/cm"
    printf "cmake_minimum_required(VERSION 3.16)\nproject(hello C)\nadd_executable(hello main.c)\n" > "$b/cm/CMakeLists.txt"
    printf "#include <stdio.h>\nint main(void) { puts(\"built by cmake\"); return 0; }\n" > "$b/cm/main.c"
    cmake -S "$b/cm" -B "$b/cm/b" >/dev/null; cmake --build "$b/cm/b" >/dev/null
    test "$("$b/cm/b/hello")" = "built by cmake"
    rm -rf "$b"
    python3 --version; pip --version
    # What those tools are for, each as small as it gets. There is no network, so a node-gyp
    # that went to fetch the headers of Node would fail. A Node addon by `npm install` and
    # then by `pnpm install` (the node-gyp each bundles, no --nodedir), loaded and called each
    # time: so a pnpm or npm bump that changes how it finds node-gyp or the headers fails
    # here, at the image build. A Python C extension against Python.h, imported and called. A
    # C program with an OpenSSL header, compiled and linked by what pkg-config answers, and run;
    # a C program on libpq-fe.h, built with the paths pg_config gives, calling PQlibVersion().
    n=$(mktemp -d); cd "$n"
    echo "{\"targets\":[{\"target_name\":\"hello\",\"sources\":[\"addon.cpp\"]}]}" > binding.gyp
    printf "%s\n" "#include <node.h>" \
        "void Hi(const v8::FunctionCallbackInfo<v8::Value>& a) { a.GetReturnValue().Set(v8::String::NewFromUtf8Literal(a.GetIsolate(), \"native\")); }" \
        "void Init(v8::Local<v8::Object> exports, v8::Local<v8::Value>, void*) { NODE_SET_METHOD(exports, \"hi\", Hi); }" \
        "NODE_MODULE(NODE_GYP_MODULE_NAME, Init)" > addon.cpp
    echo "{\"name\":\"hello\",\"version\":\"1.0.0\"}" > package.json
    npm install >npm.log 2>&1 || { cat npm.log; exit 1; }
    test "$(node -p "require(\"./build/Release/hello.node\").hi()")" = native
    rm -rf build node_modules package-lock.json
    pnpm install >pnpm.log 2>&1 || { cat pnpm.log; exit 1; }
    test "$(node -p "require(\"./build/Release/hello.node\").hi()")" = native
    printf "%s\n" "#include <Python.h>" \
        "static PyObject *hi(PyObject *self, PyObject *args) { return PyUnicode_FromString(\"native\"); }" \
        "static PyMethodDef methods[] = {{\"hi\", hi, METH_NOARGS, NULL}, {NULL, NULL, 0, NULL}};" \
        "static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, \"hello_py\", NULL, -1, methods};" \
        "PyMODINIT_FUNC PyInit_hello_py(void) { return PyModule_Create(&module); }" > hello_py.c
    gcc -shared -fPIC $(python3-config --includes) hello_py.c -o "hello_py$(python3-config --extension-suffix)"
    test "$(python3 -c "import hello_py; print(hello_py.hi())")" = native
    printf "#include <openssl/crypto.h>\nint main(void) { return OpenSSL_version_num() == 0; }\n" > ssl.c
    gcc ssl.c $(pkg-config --cflags --libs openssl) -o ssl; ./ssl
    printf "#include <libpq-fe.h>\nint main(void) { return PQlibVersion() < 100000; }\n" > pq.c
    cc pq.c -I"$(pg_config --includedir)" -L"$(pg_config --libdir)" -lpq -o pq; ./pq
    echo "native builds: a Node addon (npm, then pnpm), a Python C extension, a C program on OpenSSL $(pkg-config --modversion openssl), a C program on libpq $(pg_config --version | cut -d" " -f2)"
    cd /; rm -rf "$n"
    # `python3 -m venv` needs ensurepip, which python3-venv brings: a venv with its own pip.
    v=$(mktemp -d); python3 -m venv "$v/env" && "$v/env/bin/pip" --version >/dev/null; rm -rf "$v"
    git --version; mke2fs -V 2>&1 | head -1; e2fsck -V 2>&1 | head -1; sudo --version | head -1
    hostside-agent && exit 1; test "$?" -eq 2
    # The stamp is in the binary the image holds, as the agent says it itself.
    hostside-agent 2>&1 | grep -qF "($HOSTSIDE_AGENT_BUILD) is PID 1"
'
printf 'hostside-agent:       %s bytes, build %s\n' "$(stat -c %s "$agent")" "$HOSTSIDE_AGENT_BUILD"
printf 'git-remote-cap: %s bytes\n' "$(stat -c %s "$git_remote_cap")"
printf 'hostside-bundle: %s bytes\n' "$(stat -c %s "$hostside_bundle")"
printf 'hostside-gateway-relay:   %s bytes\n' "$(stat -c %s "$cap_relay")"
printf 'hostside-cap-mcp:       %s bytes\n' "$(stat -c %s "$cap_mcp")"
printf 'hostside-pty:   %s bytes\n' "$(stat -c %s "$hostside_pty")"
printf 'ext4 apparent:  %s\n' "$(du -h --apparent-size "$out" | cut -f1)"
printf 'ext4 on disk:   %s\n' "$(du -h "$out" | cut -f1)"
printf '%-16s %4d s\n' total "$SECONDS"
