# The sandbox image

`image/out/sandbox-base.ext4` is the root disk of a sandbox guest: a sparse
ext4 file, 4 GiB as the guest sees it, that Firecracker boots read-only. The
guest agent, `hostside-agent` from `crates/agent`, is PID 1; it mounts the
workspace disk over `/work` and puts an overlay over the root, so nothing is
ever written to this file. `docs/engine.md` is the spec;
`docs/proposals/0003-off-vercel-the-engine-and-the-guest-half.md` (sections 4
and 11) is where it was decided.

## What it holds

Ubuntu 24.04 (the `ubuntu:24.04` image) and, with Rust, Node and pnpm each
pinned in `Dockerfile` (the apt packages are the archive's of the day):

| | |
|---|---|
| apt | git 2.43.0, python3 3.12.3 with python3-venv, pip 24.0, sudo 1.9.15p5, curl, ca-certificates, e2fsprogs 1.47.0 (`e2fsck`, `mke2fs`), xz-utils, gcc 13.3.0 with libc6-dev, make 4.3, g++ 13.3.0, cmake 3.28.3, pkg-config (pkgconf 1.8.1), python3-dev (`Python.h`, `python3-config`), libssl-dev 3.0.13, libpq-dev 16.15 (`pg_config`), less, bc, time (`/usr/bin/time`), jq 1.7, ripgrep 14.1.0 (`rg`) |
| Rust | 1.100.1 (released 2026-11-27): rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0c 2026-11-05), the minimal profile with the `rustfmt` and `clippy` components of the same toolchain (rustfmt 1.11.0-stable, clippy 0.1.100, both of rustc's commit: the two tools are in the image, and a project's dependencies, which `cargo clippy` has to build, still come from a registry, by the profile), by rustup 1.29.0; under `/usr/local/rustup` and `/usr/local/cargo`, world-readable, first on `PATH` |
| Node | 24.22.3 with npm 11.19.1 and the tarball's own corepack, under `/usr/local/node`; `node`, `npm`, `npx` and `corepack` linked into `/usr/local/bin`; npm's prefix is `/usr/local`. corepack fetches the package manager a project names from the npm registry, so it needs a profile that reaches it. Node's headers, which `node-gyp` builds a native addon against, are the tarball's own (`/usr/local/node/include`), and `sandbox` and `root` each have node-gyp's directory for them ready, `~/.cache/node-gyp/24.22.3` (a link to the headers and node-gyp's `installVersion`), so npm's node-gyp and pnpm's build an addon with no flag and without fetching them from `nodejs.org` |
| pnpm | 12.25.1, a native executable, preinstalled so it runs with no network: the registry's `pnpm` and `@pnpm/exe.linux-x64` (`linux-arm64` on arm64) tarballs, each checked against a SHA-256 in `Dockerfile`, under `/usr/local/lib/node_modules/pnpm`; `pnpm`, `pn`, `pnpx` and `pnx` linked into `/usr/local/bin`. It is the pnpm that runs whatever a project's `packageManager` names (`pmOnFail: ignore` in `~/.config/pnpm/config.yaml` of `sandbox` and of `root`): `docs/engine.md` says why, and the way back |
| the agent and helpers | `hostside-agent`, `git-remote-cap`, `hostside-bundle`, `hostside-gateway-relay`, `hostside-cap-mcp` and `hostside-pty`, static (musl), stripped, under `/usr/local/bin/`, root's |
| the user | `sandbox`, uid and gid 1000, home `/home/sandbox`, bash, passwordless sudo |
| `/etc/hosts` | `localhost`, and `sandbox` on `127.0.1.1`: the guest's hostname, which the agent sets at boot. Written by `build.sh` or `guest/init.sh`, not `Dockerfile` (docker mounts its own at run time) |

gcc is there because rustc links through `cc`, even with its own `rust-lld`:
without it and `libc6-dev` nothing compiles, not a build script. `make`,
`g++`, `cmake` and `pkg-config` are what a build with a native part asks for
next, and jq and `rg` are what an agent reaches for; they are in the image
because a guest with no network cannot add them. Four such builds are meant
to work in a guest at `deny-all`, and the proof runs the smallest of each
there (`scripts/cap_smoke.py`, `NATIVE_BUILDS`):

- **a Node addon** (`node-gyp`). node-gyp's own way is to fetch Node's
  headers from `nodejs.org`; here it finds them in `~/.cache/node-gyp/24.22.3`,
  made by `Dockerfile` for `sandbox` and for `root`, so `npm install` and
  `pnpm install` need no flag, nor does the node-gyp either bundles, run by
  itself. It is not done with `nodedir` in an npmrc: npm 11 then warns of an
  unknown config at every command, and pnpm 12 does not hand the setting to
  its node-gyp from any file or flag (tried: its `config.yaml`, a
  `pnpm-workspace.yaml`, an npmrc, `--nodedir`, `pnpm_config_nodedir`). A
  command whose `HOME` is neither of the two has no such directory: there
  `npm_config_nodedir=/usr/local/node` in the command's `env` does the same
  for both (the one way pnpm passes on; npm warns of it and obeys), as does
  `--nodedir=/usr/local/node` for npm and for node-gyp itself;
- **a Python C extension**: `python3-dev` brings `Python.h` and
  `python3-config`;
- **something that links OpenSSL** (a Rust `openssl-sys`, a Python package
  over OpenSSL): `libssl-dev`, which `pkg-config` answers for;
- **something that links libpq** (`psycopg2` built from source): `libpq-dev`,
  with `pg_config` and `libpq-fe.h`.

It is still not build-essential, and `libssl-dev` and `libpq-dev` are the two
`-dev` libraries chosen (`libpq-dev` brings its own dependencies, Kerberos,
LDAP and SASL among them): `pkg-config --list-all` names OpenSSL's three,
expat and zlib (the two that `python3-dev` brings), Python's own and libcrypt,
and now libpq's. Any other `-dev`
package is a guest's own `apt install`, on its overlay, with a profile that
reaches the archive. What was not tried is a real project: a package from a
registry with a native part, a `-sys` crate. rustfmt and clippy are in the
image for the same reason as the rest. Any other rustup component
(`rust-src`, `rust-analyzer`) is a guest's own `sudo rustup component add`,
with a network profile that lets rustup fetch it.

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

It needs docker with buildx (Ubuntu: `docker.io docker-buildx`), cargo with the host's musl target (`x86_64-` or `aarch64-unknown-linux-musl`) installed,
and `strip`. Steps, each timed: the agent (four cores), `docker build`, then
`docker export` untarred and `mke2fs -d` as root inside a container of the
image itself (the files must keep their owners, which only root can give
back), `e2fsck -fn`, and a check of the image's promises as the `sandbox`
user in a container with no network, the native builds above among them
(the addon by `npm install` and by `pnpm install`, and a C project by
cmake). It is idempotent: a second run takes what cargo and docker cached
(35 s here, the untar and `mke2fs` nearly all of it). Cold, with a fast
network, one to two minutes: apt and rustup about half, docker's own export
of the layers and the untar into ext4 the rest.

The agent is stamped before it is built: `HOSTSIDE_AGENT_BUILD` is the source's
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

## Building it without Docker

A release download (from 0.5.0 on) has no `build.sh`. Its `scripts/install.sh` runs
`image/build-in-vm.sh`, which starts one Firecracker VM from Ubuntu's minimal
image. In it `guest/init.sh` unpacks Ubuntu's base, the files of
`ubuntu:24.04`, onto a new disk, and `guest/recipe.py` carries out this same
`Dockerfile` there; a word of a Dockerfile that it does not know stops it, and a
test, before any release. The Mac's build uses the same two files.
What it needs of the host is in [docs/install.md](../docs/install.md), *From a release
download*. The built image is of the same size as `build.sh`'s: Firecracker's
disk takes no discard, so the VM clears the blocks that were freed and the
host makes holes of them. `build.sh`'s last check, as the `sandbox` user with no
network, is not run; the checks in the `Dockerfile` itself are.

## Without Rust

```
image/build.sh --without rust
```

(from a release download, `scripts/install.sh --without rust`) leaves the Rust toolchain out, about 640 MB of the 1.6 GB, for a host whose
sandboxes never build Rust. Everything else is as above. The file says so itself: its
ext4 label is `without-rust` (`e2label image/out/sandbox-base.ext4`; a full
image has none), and `scripts/install.sh` reads it, so an upgrade from a
release download builds the same kind again
([docs/install.md](../docs/install.md), *Without Rust*).

A sandbox that needs Rust after all can install it into the places a full
image has it, under a profile that reaches `static.rust-lang.org`; it then
lasts with that workspace, or with the environment made from it. With
`rustup-init` for the guest's architecture downloaded and checked:

```sh
sudo CARGO_HOME=/usr/local/cargo ./rustup-init -y --no-modify-path --profile minimal
```

`PATH` and `RUSTUP_HOME` already name those places in every command.

## How big it is

With the numbers of the last x86-64 build (`build.sh` prints them):

- the agent, stripped: 1 086 144 bytes, a static-pie x86-64 ELF;
- the root filesystem: 24 362 entries, 20 449 files, 426 163 of its 1 048 576
  blocks used; 1.6 GiB on disk (1 630 788 KiB by `du`, which `build.sh`'s
  `du -h` rounds up to 1.6G) and 4.0 GiB apparent; the docker image it is
  exported from is 2.19 GB by `docker images`;
- of that: Rust 644 MiB (`/usr/local/rustup` and `/usr/local/cargo`;
  rustfmt and clippy are in it), Node 208 MiB, gcc with libc6-dev
  about 185 MiB (the blocks they added), make, g++, cmake, pkg-config, jq
  and ripgrep 155 MiB (the blocks they added, 39 574: 22 packages with
  what the six depend on; g++ with libstdc++'s headers and cmake are most
  of it), python3-dev and libssl-dev 51 MiB (13 110 blocks: 11 packages; libpq-dev and its dependencies, added since, are in the rest),
  pnpm
  65 MiB (its one executable is 61 MB), the rest Ubuntu 24.04, the other apt
  packages and ext4's own metadata.

## The kernel

Not part of the image, and not fetched here: the guest kernel is
Firecracker's CI kernel, 6.18.62, downloaded separately. `docs/engine.md`
says which, and how the runner boots it with this disk.
