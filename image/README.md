# The sandbox image

`image/out/sandbox-base.ext4` is the root disk of a sandbox guest: a sparse
ext4 file, 4 GiB as the guest sees it, that Firecracker boots read-only. The
guest agent, `sb-agent` from `crates/agent`, is PID 1; it mounts the
workspace disk over `/work` and puts an overlay over the root, so nothing is
ever written to this file. `docs/engine.md` is the spec;
`docs/proposals/0003-off-vercel-the-engine-and-the-guest-half.md` (sections 4
and 11) is where it was decided.

## What it holds

Ubuntu 24.04 (the `ubuntu:24.04` image) and, each pinned in `Dockerfile`:

| | |
|---|---|
| apt | git 2.43.0, python3 3.12.3, pip 24.0, sudo 1.9.15p5, curl, ca-certificates, e2fsprogs 1.47.0 (`e2fsck`, `mke2fs`), xz-utils, gcc 13.3.0 with libc6-dev |
| Rust | 1.94.0: rustc 1.94.0 (4a4ef493e 2026-03-02), cargo 1.94.0 (85eff7c80 2026-01-15), the minimal profile, by rustup 1.29.0; under `/usr/local/rustup` and `/usr/local/cargo`, world-readable, first on `PATH` |
| Node | 24.22.3 with npm 11.19.1, under `/usr/local/node`, linked into `/usr/local/bin`; npm's prefix is `/usr/local` |
| the agent | `sb-agent`, static (musl), stripped, `/usr/local/bin/sb-agent`, root's |
| the user | `sandbox`, uid and gid 1000, home `/home/sandbox`, bash, passwordless sudo |

gcc is there because rustc links through `cc`, even with its own `rust-lld`:
without it and `libc6-dev` nothing compiles, not a build script. It is not
build-essential; `g++` and `make` are a guest's own `apt install`, on its
overlay. The same goes for `python3-dev` (a pip install that has to compile)
and for what `node-gyp` needs. The minimal Rust profile has no clippy or
rustfmt: `sudo rustup component add clippy rustfmt` adds them to a guest.

No proxy is set: the agent gives each command its proxy variables, pointing
at its loopback bridge. sudo keeps those and `RUSTUP_HOME` for the sandbox
user, so a root command reaches the network and the toolchain the same way;
HOME and the caches stay root's. apt is wired for the bridge directly: its
sources are on `https://` and `/etc/apt/apt.conf.d/90sandbox-proxy` points
apt at `127.0.0.1:1080` even where the proxy variables are not passed (a
root login shell); but once a guest has run apt, its dpkg database and any
upgraded package live in that guest's overlay upper layer, so a patched
base image does not fully reach it. `pip` may install into the system Python
(`/etc/pip.conf`, PEP 668). `/work` is empty and root's until the agent
mounts the workspace there. No environment but `LANG`, `RUSTUP_HOME`,
`CARGO_HOME` and `PATH`.

## Building it

```
image/build.sh
```

It needs docker, cargo with the `x86_64-unknown-linux-musl` target installed,
and `strip`. Steps, each timed: the agent (four cores), `docker build`, then
`docker export` untarred and `mke2fs -d` as root inside a container of the
image itself (the files must keep their owners, which only root can give
back), `e2fsck -fn`, and a check of the image's promises as the `sandbox`
user. It is idempotent: a second run takes what cargo and docker cached
(35 s here, the untar and `mke2fs` nearly all of it). Cold, with a fast
network, one to two minutes: apt and rustup about half, docker's own export
of the layers and the untar into ext4 the rest.

The agent is stamped before it is built: `SB_AGENT_BUILD` is the source's
short commit (`git rev-parse --short HEAD`) with `+dirty` unless the tree
is exactly that commit (staged, unstaged and untracked files all count;
ignored ones do not), unless the environment set it, and then it must be a
word the runner logs (a letter or a digit, then at most 63 of
`[A-Za-z0-9._+-]`). The agent says it in `ready.build`, the
runner logs it at each guest's `ready` (`build=a1b2c3d`), and the check step
runs the agent once more to see the stamp is in the binary the image holds.
An image installed on a host is therefore named in that host's journal at
every create, and an image older than the host's binaries is refused at the
boot by the protocol's version (docs/engine.md, *The version*).

## How big it is

With the numbers of the last build (`build.sh` prints them):

- the agent, stripped: 828 096 bytes, a static-pie x86-64 ELF;
- the root filesystem: 18 654 entries, 15 094 files, 341 973 of its 1 048 576
  blocks used, so 1.3 GiB on disk and 4.0 GiB apparent;
- of that: Rust 590 MiB (`/usr/local/rustup` and `/usr/local/cargo`), Node
  208 MiB, gcc with libc6-dev about 185 MiB (the blocks they added), the
  rest Ubuntu 24.04, the other apt packages and ext4's own metadata.

## The kernel

Not part of the image, and not fetched here: the guest kernel is
Firecracker's CI kernel, 6.18.62, downloaded separately. `docs/engine.md`
says which, and how the runner boots it with this disk.
