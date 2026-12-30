# The engine: the sandbox image and the guest agent

*This page is the design spec of what a guest is: the sandbox image, the
agent that is PID 1 of every guest, and the protocol and the bridge it
serves. It is for engineers who build the image or work on the agent;
paths, fields, limits and refusal words are here as the code has them
(`crates/agent`, `image/`). **This file is the authority for the guest**
(the image, the boot, the agent's protocol and the bridge); `SPEC.md` is
for the broker and [docs/runner.md](runner.md) for the host. What is inside
a sandbox, as a client sees it, is the
[Ways out](../site/docs/src/channels.md) page's *Inside the sandbox*. Why
it is so: `docs/decisions/`, ADR-0002 (a workspace is a disk), ADR-0003
(our own agent and its framed protocol), ADR-0004 (sudo and apt in the
image) and ADR-0006 (detached commands).*

## What it is

| | |
|---|---|
| engine | Firecracker v1.18.0, in a jail (the runner's) |
| kernel | Firecracker's CI kernel **6.18.62** (`firecracker-ci/20261125-454a9e84e707-0/x86_64/vmlinux-6.18.62`, SHA-256 `a05918a0…066ddc`; on an arm64 host the same path with `aarch64`, `26e902ea…ad0398`), with `overlayfs`, `tmpfs`, `ext4`, `vsock` and `devtmpfs` built in; fetched by `image/fetch-kernel.sh` into `~/.cache/hostside/kernel/` |
| base image | `image/out/sandbox-base.ext4`: a 4 GiB ext4 file (sparse; 1.6 GiB on disk), built by `image/build.sh`, mounted by the guest **read-only** as `/dev/vda` |
| agent | `hostside-agent` (`crates/agent`), static musl, about 1.1 MB stripped, at `/usr/local/bin/hostside-agent`, started by the kernel as `init` |
| workspace | a disk of the sandbox's own (`/dev/vdb`), ext4, made by the runner (blank) and formatted, checked and mounted by the agent at `/work` |
| network | none: no device. The only way out is the bridge on the guest's loopback, over the vsock to the host's proxy |
| machine | by default 1 vCPU and 512 MiB (the create's, or its client's defaults; the runner's choice per sandbox) |

Walls this half keeps, from proposal 0003: **H-6** (no network device;
every connection is by name to the host's proxy), **H-8** (the host never
parses a disk or a frame: the check of the workspace is the guest's
`e2fsck`, and the runner relays bytes), **G-9** (nothing of a sandbox's
content is logged: not on the console, which is the host's). Two more,
raised by the bot's side: **the guest knows no
name of the broker's** (no sandbox name, no task, no client: the kernel's
command line carries `hostside.*` keys and device names alone, and no frame
carries one), and **no address of the host's is in the guest**: not in its
environment (the proxy variables name `127.0.0.1` alone), its command
line, the agent's messages or replies, or the proxy's reply (the bridge
forwards the reply *code*, never the bound address; the proxy's own error
text is the host's to keep address-free). Two rules, kept
throughout: nothing is ever typed into the guest, and **an end of a stream
is a frame, never a socket's half-close**.

## The image

`image/Dockerfile`, context `image/`, built by `image/build.sh`:

```sh
image/build.sh          # agent (musl) → docker build → docker export → mke2fs -d → e2fsck -fn
```

| in the image | |
|---|---|
| base | `ubuntu:24.04` |
| `/etc/hosts` | `127.0.0.1 localhost`, `127.0.1.1 sandbox` (the guest's own name, which the agent sets at boot) and `::1 localhost ip6-localhost ip6-loopback`, written into the exported tree by `image/build.sh` (docker mounts its own, empty, at run time, so the Dockerfile cannot make it) and checked in the built ext4 with `debugfs`; no resolver for any other name |
| apt | `bc`, `ca-certificates`, `cmake`, `curl`, `e2fsprogs`, `g++`, `gcc`, `git`, `jq`, `less`, `libc6-dev`, `libpq-dev`, `libssl-dev`, `make`, `pkg-config`, `python3`, `python3-dev`, `python3-pip`, `python3-venv` (so `python3 -m venv` has its `ensurepip`), `ripgrep` (`rg`), `sudo`, `time` (`/usr/bin/time`), `xz-utils` (`gcc` and `libc6-dev` are there because `rustc` links through `cc`; `make`, `g++`, `cmake` and `pkg-config` because a build with a native part asks for them and a guest with no network cannot add them, `python3-dev` for `Python.h`, `libssl-dev` as the `-dev` library such builds most often link and `libpq-dev` for `pg_config`, so `psycopg2` builds from source; no `build-essential`, and any other `-dev` library is a guest's own install) |
| apt's network | `ubuntu.sources` rewritten to `https://archive.ubuntu.com/ubuntu/` and `https://security.ubuntu.com/ubuntu/` (the same hosts), or on arm64 to `https://ports.ubuntu.com/ubuntu-ports/`; `/etc/apt/apt.conf.d/90sandbox-proxy`: `Acquire::https::Proxy` and `Acquire::http::Proxy` = `http://127.0.0.1:1080`, so apt goes through the bridge even where the proxy variables are not passed (a root login shell, `sudo -i`, `su`; plain `sudo` keeps them for the sandbox user) |
| git | `/etc/gitconfig`: `user.name = sandbox`, `user.email = sandbox@localhost`, `init.defaultBranch = main`, no credential helper |
| Rust | absent from an image built with `image/build.sh --without rust` ([image/README.md](../image/README.md), *Without Rust*); else rustup 1.29.0 (its installer binary from rustup's archive, SHA-256 checked before it runs and after), toolchain **1.100.1** (released 2026-11-27) (the minimal profile and, of the same toolchain, the `rustfmt` and `clippy` components, so the two tools are in a guest with no network; the crates a project depends on, which `cargo clippy` has to build, still come from a registry, by the profile), `RUSTUP_HOME=/usr/local/rustup`, `CARGO_HOME=/usr/local/cargo`, both world-readable |
| Node | **24.22.3** LTS, the official tarball, SHA-256 checked twice, under `/usr/local/node`; `node`, `npm`, `npx` and `corepack` (the tarball's own) linked into `/usr/local/bin`; npm's prefix `/usr/local`. `corepack` holds no package manager itself: it fetches the version a project names from the npm registry, so it works only under a profile that allows `registry.npmjs.org`. For `node-gyp` (npm's and pnpm's each bundle one): `~/.cache/node-gyp/24.22.3` of `sandbox` and of `root` holds `include`, a link to `/usr/local/node/include` (the tarball's headers), and `installVersion`, the number node-gyp asks of such a directory, so a native addon builds with no `--nodedir` and without the fetch from `nodejs.org` that is node-gyp's own way. A command with another `HOME` sets `npm_config_nodedir=/usr/local/node` in its `env` ([image/README.md](../image/README.md) says why it is not an npmrc setting) |
| pnpm | **12.25.1**, preinstalled, so `pnpm` runs in a guest with no network (what it installs still comes from a registry, by the profile). A native executable: the registry's `pnpm` tarball (the wrapper) and `@pnpm/exe.linux-x64` (`linux-arm64` on arm64) tarball (the executable, glibc), each checked against a SHA-256 pinned in the Dockerfile before it is unpacked, under `/usr/local/lib/node_modules/pnpm` as `npm install -g` lays them out; `pnpm`, `pn`, `pnpx` and `pnx` linked into `/usr/local/bin`. **The image's pnpm is the pnpm that runs**, whatever version a project's `package.json` names in `packageManager`, and it says nothing of a difference: `pmOnFail: ignore` in pnpm's global config file, `~/.config/pnpm/config.yaml`, for `sandbox` and for `root`, each its own (a uid the image does not have, whose `HOME` is `/work`, has none). The reason: pnpm's own handling fetches the version named from the npm registry before it does anything, and where the profile does not reach the registry it tries for about a minute at every command, saying nothing meanwhile, even where the version named is the one installed (measured in a guest at deny-all, without the file: `pnpm --version` in a project naming exactly the installed version took 70 s, then warned and answered; offline in a docker container a `pnpm install` there failed after 65 s; with the file each answers at once). `pnpm_config_manage_package_manager_versions=false` does not help there: it stops the try for another version only, not for the version installed. To run the version the project names: `pnpm_config_pm_on_fail=download` in the command's `env` (it overrides the file; pnpm then fetches and runs that version: checked with a network; `download` is the name pnpm's documentation gives its own behaviour, and this pnpm does not check the word: any value other than `ignore`, `warn` or `error` gives that behaviour), or `corepack pnpm …`; either needs a profile that allows `registry.npmjs.org`. With the file as it is, `pnpm --version` opens no socket |
| user | `sandbox`, uid 1000, gid 1000, home `/home/sandbox`; `/etc/sudoers.d/sandbox`: `NOPASSWD: ALL`, `secure_path` with rustup's shims, `env_keep` of the proxy variables and `RUSTUP_HOME` |
| pip | `/etc/pip.conf`: `break-system-packages = true` (PEP 668) |
| capability Git helper | `git-remote-cap`: a Git remote helper for `cap::github/<owner>/<repo>` and `cap::<stem>/<owner>/<repo>` (also accepts `github/<owner>/<repo>`, and one trailing `.git`), using `HOSTSIDE_CAP_SOCK`. It supports `list`, `fetch` and `push`, so `git clone`, `git clone --depth <n>`, `git fetch`, `git pull` and `git push` work; of Git's options it honours `depth` alone. For the `github` form, a fetch goes through `git.fetch` and a push through `git.push`; the stem form uses `<stem>.fetch` and `<stem>.push`, whoever supplies them (`<stem>` any capability name but `github` for which `<stem>.push` fits a name's 64 bytes). A fetched pack is read as a stream, whatever its size; a push body over **16 MiB** is refused. Protocol v0 and SHA-1 repositories only ([cap.md](cap.md), *Git*) |
| capability URL | the agent itself listens on `127.0.0.1:18787` when the guest has capabilities (`hostside.cap` set), running the relay's own code (`hostside-gateway-relay`'s, in a thread) towards `HOSTSIDE_CAP_SOCK` with the relay's defaults (32 connections, 330 s idle), and gives every command `HOSTSIDE_CAP_URL=http://127.0.0.1:18787`; nothing to start ([cap.md](cap.md), *The URL*) |
| capability relay | `hostside-gateway-relay`, for a port of one's own: listens on `127.0.0.1:<port>` (`--port`, loopback only) and relays each connection byte for byte, streaming, to `HOSTSIDE_CAP_SOCK`, for a client that wants an HTTP base URL on TCP (a coding-agent CLI's). At most 32 connections (`--max-conns`, to 64), a connection idle 330 s closed (`--idle-secs`); on a longer call this bounds silence, while the gateway's `max_secs` bounds total call time. The consumer starts it as any detached command ([cap.md](cap.md), *A model API behind the gateway*) |
| capability MCP server | `hostside-cap-mcp` (`crates/cap-mcp`, standard library and `serde_json`): an agent CLI starts it as a stdio MCP server; it reads `GET /_grants` on `HOSTSIDE_CAP_SOCK` at every `tools/list` and `tools/call` and offers each `http_route` as a tool, each `backend` and `http_api` as one generic tool, and no `git_*` or `model.*` capability; a call is one request to `/call/<capability>/…`, judged by the gateway as any call. It adds no authority and takes no argument ([cap.md](cap.md), *Capabilities as MCP tools*) |
| shell helper | `hostside-pty`: started by `hostside shell` as a detached command, as the command's user. It makes a private directory `/work/.hostside-XXXXXX` (0700; `/work` must be root's and sticky, or the user's own), listens there once on a 0600 socket that hostside reaches through the broker's `/stream`, and runs the shell on a pseudo-terminal. Static (musl), std and `libc` only; source `crates/cli/src/bin/hostside_pty.rs`, protocol in `crates/cli/src/frame.rs`, docs in [cli.md](cli.md). |
| `/work` | empty, root's 0755: the agent mounts the workspace over it |
| environment | `LANG=C.UTF-8`, `RUSTUP_HOME`, `CARGO_HOME`, `PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`; no proxy variables (the agent sets them per command) |
| agent | `/usr/local/bin/hostside-agent`, 0755, the last layer |

Ubuntu 24.04 ships an `ubuntu` user on uid 1000; the Dockerfile removes it
first. The export and `mke2fs -d` run as root inside a container of the
image itself (`build.sh`): the files must keep their owners (setuid
`sudo`, `shadow`), which only root can untar.

## The boot

The kernel's command line, as the runner writes it:

```
console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd
ro root=/dev/vda init=/usr/local/bin/hostside-agent
hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2
hostside.cap=1081 hostside.bundle=/dev/vdc hostside.daemon=/opt/bundle/agent-daemon
```

That is the line the runner writes. The guest's `/proc/cmdline` is longer:
Firecracker adds words of its own when it starts the guest (`pci=off`, the
root device again, and one `virtio_mmio.device=` word for each of the guest's
devices), and the runner adds `hostside.new_workspace` for a workspace that is new.

A guest whose client has `share_base_image` on boots its root from a
read-only virtio-pmem device, mounted with DAX (docs/runner.md, *A shared
root*). Its line has `rootflags=dax` instead of `root=/dev/vda`, and its
workspace and bundle are the first and second disks:
`hostside.work=/dev/vda`, `hostside.bundle=/dev/vdb`. The agent reads them
from the line, so it needs no change for it.

A guest whose client has `guest_cache_keep_mib` set has two more words at
the end of its line: `page_reporting.page_reporting_order=0` (the kernel's:
free memory is reported to the host in 4 KiB blocks) and
`hostside.cache_keep_mib=N` (the agent's: *A kept file cache*, below). An
agent from before that word refuses it, as it refuses every `hostside.*`
word it does not know, and the guest does not boot.

| key | default | meaning |
|---|---|---|
| `hostside.work` | `/dev/vdb` | the workspace disk |
| `hostside.port` | `2500` | the vsock port the agent listens on |
| `hostside.proxy` | `1080` | the vsock port of the host's proxy, at CID `hostside.cid` |
| `hostside.cid` | `2` | the host's CID: the only peer the agent obeys |
| `hostside.bridge` | `127.0.0.1:1080` | where the bridge listens; loopback alone |
| `hostside.no_bridge` | | no bridge |
| `hostside.new_workspace` | | bare word: the runner made this disk zero-filled for this create |
| `hostside.cap` | | the host capability front's vsock port; the guest listener is `/run/hostside/cap.sock` |
| `hostside.bundle` | | an absolute block device mounted read-only at `/opt/bundle` |
| `hostside.daemon` | | an absolute entrypoint launched once at boot as uid 1000 |
| `hostside.cache_keep_mib` | | keep the guest's file cache near this many MiB, at least 64 (*A kept file cache*) |

The three `i8042.*` words are the kernel's own, and those of Firecracker's default command line. Without them a boot
measured on a nested machine spends 0.4 to 0.5 s between finding the keyboard controller's keyboard port
and registering the keyboard; `i8042.dumbkbd` alone (the kernel only reads from the keyboard) takes that away, and
`i8042.noaux` and `i8042.nomux` skip a mouse port and a multiplexer the controller does not have. `reboot=k` does not
depend on them: the reset is a write to the controller's port.

`loglevel=5` has the kernel write only its warnings and worse to the console. Every byte written there leaves the VM
(the serial port is emulated), and the boot's information lines, some 290 of them, were about half a second of a boot
on a nested machine. They are in the guest's own `dmesg` while it runs, for its ordinary user too. A panic is written
whatever the level.

A boot that goes well still writes about ten kernel lines, and none of them means a fault. On the machine this was
measured on they were two `PCI:` lines (a guest has no PCI bus), `check access for rdinit=/init failed: -2, ignoring`
(the kernel looks for an initramfs's `/init` before it mounts the root, and there is none), and the host CPU's
firmware and mitigation warnings. What the level costs is the trace of a kernel that hangs before it runs init: the
console then holds the warnings and no line saying how far the boot got, and there is no guest to read `dmesg` in. In
a guest that runs, its root can raise the level (`dmesg -n 7`).

A value that does not parse ends the guest (the agent says why, waits 10 s,
reboots): a sandbox with a half-read configuration is not a sandbox.

As PID 1, with no systemd, in order (each step timed on the console):

1. `/proc`, `/sys` mounted (read-only root or not: mounting writes nothing).
2. The command line read.
3. **The workspace** (the check is the guest's, on the
   guest's kernel; the runner treats the disk as bytes):
   - a disk with no ext magic at byte 1080 is **blank**: `mke2fs -t ext4`
     formats it; only when `hostside.new_workspace` is present does it pass
     `-E lazy_journal_init=1` to leave journal blocks unzeroed. The runner sends
     that bare word only on a new disk's create, never on a copy, grown copy
     or resume. Older agents ignore the bare word; older runners omit it,
     so a newer agent initializes the journal normally;
   - otherwise `e2fsck -p`; exit ≥ 4 → `e2fsck -f -y`; exit ≥ 4 still → the
     disk is mounted **read-only** if it mounts at all; a damaged disk is
     **never reformatted**;
   - then, a filesystem the device is larger than (the runner grew the disk
     while the guest was stopped) is grown to the device by `resize2fs`,
     **before the mount**: a boot step, logged with the old and new sizes in
     blocks (`workspace: the device holds N blocks and the filesystem M (of
     4096 bytes); resize2fs`, then its exit and the size after); a failure is
     logged and the boot goes on with the filesystem as it was. The sizes
     are read from the device itself (`BLKGETSIZE64`, the superblock at
     byte 1024): the host parses nothing;
   - mounted `ext4` with `noatime` at `/mnt/ws` (on a tmpfs over `/mnt`,
     since the base root is read-only), moved to `/work` after the pivot.
   - **`/work` is root's, mode `1777`, like `/tmp`**, at every boot: the
     sandbox user makes its entries there and renames none but its own,
     so `/work/.sb`, the agent's directory (root's `0700`: the staging of
     uploads and the overlay's upper), can never be moved aside for a
     symlink. A `.sb` that is not a directory of root's in mode `0700` is
     removed and made again, and the console says so (`workspace: .sb is
     not the agent's; removed and made again`). (A user who owns `/work`
     could put a symlink where an upload is staged.) A command of root's
     that walks `/work` does not reach it: step 7 covers it.
   The outcome is `work: rw | ro | none` and is in every `ready` and `pong`.
4. **An import** (`crates/agent/src/bundle_apply.rs`), when a workspace is
   mounted, before the root overlay mounts (changing an overlay's upper
   directory while mounted is undefined). With no `/work/.sb/import` it is
   one failed `openat` and nothing else (so a read-only workspace with no
   import boots as before). Otherwise every path is reached through directory
   descriptors with `O_NOFOLLOW`, crossing no mount, and a cut at any point
   resumes on the next boot:
   - `import/` with no `.applied` marker is removed;
   - with `.applied`: first `root/work` is emptied; if `import/root` is
     present, `root/upper` is moved to `import/old-upper` (or removed when
     that already exists) and `import/root` becomes `root/upper`; then each
     entry in `import/work` replaces whatever sits at that name in `/work`
     (`.sb` among them is an error);
   - once neither remains: the filesystem is synced, the receipt
     `.sb/imported` (holding what `.applied` holds) is written under
     `imported.tmp`, synced and renamed into place, `.sb` is synced, and
     `.applied` then the rest of `import/` are removed.
   Any error — or an import present on a read-only workspace — ends the
   guest, so it never runs on a half-applied root.
5. **A writable root by overlayfs**: lowerdir `/` (the
   read-only base), upperdir and workdir on the workspace under
   `/work/.sb/root/{upper,work}` when it is `rw`, or on a 64 MiB tmpfs when
   it is `ro` or `none` (then what a command installs lasts the guest, not
   the workspace). The upper directory is **0755**, because the overlay's
   root takes its mode from it. Then `pivot_root`, and the old root is
   detached.
6. In the new root: `/proc`, `/sys`, `/dev` (devtmpfs, with the links a
   shell expects made in it: `/dev/fd`, `/dev/stdin`, `/dev/stdout`,
   `/dev/stderr`), `/dev/pts`,
   `/dev/shm`, `/dev/mqueue`, `/run` (tmpfs, 64 MiB); `/tmp` stays on the
   overlay, so it lasts with the workspace and is bounded by its size. `lo`
   is brought up by ioctl. The hostname is set to `sandbox`, the same in
   every guest (`sethostname`; the image's `/etc/hosts` has the name, so
   `sudo` resolves its host; a failure is logged and the boot goes on with
   the kernel's `(none)`). No cgroupfs is mounted, unless
   `hostside.cache_keep_mib` is there (*A kept file cache*). When `hostside.bundle` is set,
   its device is mounted read-only at `/opt/bundle`, first as ext4 and then
   as squashfs if ext4 fails.
7. The bridge, the capability listener, **the cover of `.sb`**, the reaper,
   the optional boot daemon, then the listener; the accept loop for the life
   of the guest. The cover is made on a workspace mounted `rw` alone, before
   any command runs (`crates/agent/src/init.rs`, `cover_sb`):
   - `.sb` is opened beneath `/work`'s own mount, and the agent keeps that
     descriptor: its uploads' staging, its command records and the daemon's
     log go through it, never through the name (where a path is needed, by
     `/proc/self/fd/N`, which is checked first to lead to that very
     directory). A path through it is on `/work`'s mount, so the staged
     upload's rename into `/work` is on one mount (a rename from another
     mount of the same disk is `EXDEV`);
   - `/work/.sb` is covered with an empty tmpfs of its own, root's `0700`,
     64 KiB and 64 inodes, writable: `chmod -R` or `chown -R` over `/work`
     (or `/`) changes the cover and succeeds; `rm -rf /work/.sb` empties it
     and fails on the mount (`EBUSY`, exit 1), destroying nothing; `find`,
     `tar` or `rsync` of `/work` find an empty `.sb`. The cover is not on
     the disk, and an export never enters `.sb`. The sandbox user cannot
     unmount it, in a namespace of its own either (a mount it inherits there
     is locked);
   - `imported`, the record of an import, is copied into the cover when the
     real `.sb` has one of at most 16 KiB, root's `0600`, so that the CLI's
     check after an import (`cat /work/.sb/imported`, *Import* in
     [cli.md](cli.md)) reads it by its name. A larger one is not copied
     (the console says so), and that check then fails: the import is undone.

   No `/proc`, a `/proc/self/fd` path that does not lead to `.sb`, or a
   cover that cannot be mounted: the console says so, nothing is covered,
   and the agent uses `/work/.sb` by its name, as before the cover. A root
   command can still unmount the cover, and then reach the real `.sb` by
   its name.

   What root runs that needs the real `.sb` takes the cover off for itself
   alone. `hostside-bundle` (the helper of an export and an import), when a
   path it is given is under `/work/.sb`, first enters a mount namespace of
   its own (`unshare(CLONE_NEWNS)`), makes every mount in it private, and
   unmounts `/work/.sb` there: a `/work/.sb` that is no mount point (an
   older guest, or one the boot did not cover) is left as it is, and any
   other failure ends the helper with the reason. The rest of the guest
   keeps the cover. A root command of one's own does the same with
   `unshare -m sh -c 'umount /work/.sb && ...'`.

   The capability listener is `/run/hostside/cap.sock`, mode 0600, owned by uid 1000,
   and relays framed tunnels to host CID `hostside.cid`, vsock port 1081. The mode
   is not a wall: every process in the guest can use the guest's grants
   (proposal 0004, P-15). The boot daemon is launched once as uid 1000, with
   its stdin on `/dev/null` and its stdout and stderr kept in a log on the
   workspace (*The boot daemon*, below); it is not restarted if it exits.

A fault in 1 to 7 ends the guest (as above), which the runner sees as the
VM's exit. The agent's exit is the kernel's panic (`panic=1`): a guest
cannot outlive its agent.

**Measured** (a development machine, nested, 1 vCPU, 1 GiB; the proofs of
2026-11-28 and 29): kernel to init 0.92 to 0.96 s; init to `ready` 21 to
170 ms (a blank disk: `mkfs` 126 ms; a used one: `e2fsck -p` 26 ms);
Firecracker process to `ready` **0.95 to 1.39 s** (cold caches are the
slow end); Firecracker RSS at `ready` 74 MB; `halt` to the process's exit
64 to 118 ms, exit code 0.

The kernel's command line has since gained the three `i8042.*` words and `loglevel=5`. On the same kind of machine
on 2026-12-13 (1 vCPU, 512 MiB): kernel to init 0.18 s (one boot, from the guest's `dmesg`; the console no longer
holds that line). A resume through the broker, request to answer, took 1.32 s before the two, about 0.9 s with the
`i8042.*` words and 0.36 s with both (medians of ten, each step timed in turns against the one before it).

### The clock

The guest's kernel takes the time at the boot and then counts by itself. The
host goes on correcting its own clock (NTP), and those corrections do not
reach the guest: on one machine a guest gained 1.7 s a day on its host. So
the agent (`crates/agent/src/clock.rs`) keeps the guest's clock to the
host's, which it reads from KVM's PTP clock (`/dev/ptp0`, a hypercall): no
network, no word from the runner.

- At the boot, before any command runs, a clock 1 ms off or more is set.
- Then a thread looks every 60 s. Less than 500 ms off is slewed, by at most
  0.5 ms a second, so no program sees the time jump or go back. From 500 ms
  on (the host slept, or its clock was set) the clock is set at once, which
  can be backwards.
- **A clock set inside is left alone.** The guest's root may set it (`date
  -s`); a move of 100 ms or more that the agent did not make is seen at the
  next look, and the agent does not touch the clock again until the next
  boot.
- Without that PTP clock (a guest on a Mac, whose runner sets the clock after
  the Mac slept; a host whose KVM does not offer it) the console says so
  once, and the clock is as the kernel keeps it. Nothing here can stop the
  agent.

The host's clock is taken as right: a guest follows a host that is wrong.

### A kept file cache

With `hostside.cache_keep_mib=N`, a thread of the agent's own
(`crates/agent/src/cache.rs`) keeps the guest's file cache near N MiB. The
runner adds the word with the balloon device's free page reporting
(docs/runner.md, *A kept file cache*): what the guest's kernel frees goes
back to the host. Without the thread a build fills the guest with cached
files, and nothing is freed.

- Every 5 s (`LOOK_EVERY`) it reads `/proc/meminfo`: `Active(file)` plus
  `Inactive(file)`, less `Dirty` and `Writeback`. Files on tmpfs and shared
  memory are not in it (they cannot be dropped: there is no swap), and
  dirty pages would have to be written first.
- When that is more than 128 MiB (`MARGIN`) over N, it asks the kernel to
  reclaim the excess down to N: it writes a number of bytes to
  `memory.reclaim` of the guest's root cgroup, 64 MiB (`STEP`) at most a
  write, so no write stalls for long. It reads the cache again after each
  write, and asks at most the excess it first saw. The kernel drops the
  files used least lately; with no swap, only cached files and the kernel's
  own caches can go.
- cgroup2 is mounted at `/run/hostside/cgroup` for it, at its first try.
  Nothing else mounts it at boot (the agent is init). Every process stays
  in the root cgroup, which has no limit.
- The kernel giving back less than asked (`EAGAIN`) ends the pass, and the
  next look is in 30 s (`AFTER_SHORT`). Any other failure (no cgroup2, no
  `memory.reclaim`) is said once on the console and tried again every 60 s
  (`AFTER_FAILURE`). The console says when the thread starts and when the
  first reclaim is done. Nothing in it can stop the agent.

It is **no limit**. Nothing writes `memory.high` or `memory.max`, and
nothing is killed or slowed: the guest's programs can use all of its memory,
and the cache grows again between two looks. The guest's root can stop the
thread or undo what it does. A file read again after it was dropped is read
from the disk again.

**How the period and the margin were chosen.** The kernel drops the files
used least lately, so files a job reads again and again are dropped only
when they do not fit in N; no period or margin helps then, a larger N does.
The margin keeps a cache that stays just over N from being trimmed at each
look: each pass frees at least 128 MiB, two writes. It is a fixed number and
not a share of N, so a small N does not mean a pass at every look. A build
writes tens of MiB a second, so with a look every 5 s the cache passes N by
a few hundred MiB at most. The spike of 2026-12-26 dropped the whole cache
every 10 s, and that may have slowed a small build, while every 30 s did not
seem to; a pass here drops only the excess, the oldest files first, so it
can look more often. Both are guesses, named so that they can be measured
and changed.

## The protocol

One vsock port (`hostside.port`), one connection per operation. The agent
**obeys the host alone**: a connection from any CID but `hostside.cid` is closed
unread, and the peer's CID is read from the socket (`getpeername`), never
from a frame. At most 256 connections at once.

**The frame**, both ways:

```
frame = u32_be length | u8 type | payload[length - 1]
```

`length` counts the type byte and the payload; at most **1 MiB**; a longer
or empty one is `bad_frame` and the connection is dropped. Data is sent in
frames of at most **64 KiB** of payload; a receiver takes any frame up to
the maximum. A connection that returns nothing is **gone**: no operation
reads an end of stream as a message.

Every connection the agent accepts begins with a `ready` frame from it
(which is how the runner knows the guest is up: connect, read `ready`,
close). The host's first frame says what the connection is for.

| type | frame | way | body | then |
|---|---|---|---|---|
| `0x01` | `ready` | agent → host | `{"v":3,"agent":"hostside-agent","build":"a1b2c3d","work":"rw","boot_ms":n}` | the first frame of every connection; `build` is the agent's build as `image/build.sh` stamped it (the source's short commit, `+dirty` on an unclean tree), absent when cargo built the agent without it |
| `0x02` | `pong` | agent → host | `{"v":3,"uptime_ms":n,"work":"rw","work_size_bytes":n,"work_free_bytes":n,"orphans":n,"mem_total_bytes":n,"mem_available_bytes":n,"mem_peak_bytes":n,"daemon_alive":bool}` | answers `ping`; the two byte counts are the workspace's (`statvfs`), absent without one; `orphans` is the count of processes the reaper has buried since the boot; the two memory counts are the guest's (`MemTotal` and `MemAvailable` of `/proc/meminfo`, in bytes), absent if it cannot be read; `mem_peak_bytes` is `halting`'s, so far; `daemon_alive` is present when `hostside.daemon` was configured |
| `0x10` | `exec` | host → agent | `{"argv":["…"],"env":{},"cwd":"/work","uid":1000}`, and for a detached one `"id":"…"`, `"detach":true` | `started`, the streams, `exit` |
| `0x11` | `started` | agent → host | `{"pid":n}` | |
| `0x12` | `stdout` | agent → host | bytes | |
| `0x13` | `stderr` | agent → host | bytes | |
| `0x14` | `stdin` | host → agent | bytes | written to the command's stdin |
| `0x15` | `stdin_eof` | host → agent | `{}` | the command's stdin is closed: the end of input as a frame |
| `0x16` | `exit` | agent → host | `{"code":0}` or `{"signal":"SIGKILL"}` or `{"error":"spawn","message":"…"}` | **the last frame**; the agent then closes |
| `0x17` | `kill` | host → agent | `{"signal":"SIGTERM"}` | the process group is signalled (`SIGKILL` by default); `exit` follows |
| `0x18` | `attach` | host → agent | `{"id":"…","offset":n}` or `{"id":"…","tail":n}`; neither: from the first byte | `attached`, then `stdout`/`stderr` from that point (live while it runs), then `exit`; the id `daemon` reads the boot daemon's log (*The boot daemon*) |
| `0x19` | `attached` | agent → host | `{"offset":n,"size":n,"running":bool}` | `offset` is where it starts (for `tail`, the size less `tail`, at least 0) |
| `0x1a` | `cmds` | host → agent | `{}` | `cmd_list` |
| `0x1b` | `cmd_list` | agent → host | `{"cmds":[{"id","running","pid","started_ms","bytes","exit":{…}|null}]}` | newest first |
| `0x1c` | `cmd_kill` | host → agent | `{"id":"…","signal":"SIGTERM"}` | `ok {"running":bool}`; a running command's process group is signalled (`SIGKILL` by default); a finished one is left as it is (`running: false`) |
| `0x1d` | `cmd_forget` | host → agent | `{"id":"…"}` | `ok {}`; a finished command's directory removed (a running one: `bad_request`) |
| `0x1e` | `wait` | host → agent | `{"id":"…"}` | `exit` (a detached command's, with the exit file's fields) when the command ends, at once if it has; no output; the host's to close |
| `0x20` | `ping` | host → agent | `{}` | `pong` |
| `0x22` | `files_put` | host → agent | `{"path":"/work/x","format":"tar","size":n}` | `data` frames, `end` → `ok` or `error` |
| `0x23` | `files_get` | host → agent | `{"path":"/work/f"}` | `file`, `data` frames, `end`; or `error` |
| `0x24` | `file` | agent → host | `{"size":n}` | before a file's `data` |
| `0x25` | `halt` | host → agent | `{}` | `halting`, then the guest ends |
| `0x26` | `halting` | agent → host | `{"mem_peak_bytes":n}` | the most memory the guest needed at once since the boot: `MemTotal` less `MemAvailable`, so without the page cache it could have dropped, looked at once a second (a need shorter than that can be missed), and all of `MemTotal` once the kernel has killed a process for want of memory; absent if it was never read, and from an older agent |
| `0x27` | `ok` | agent → host | `{"files":n,"bytes":n}` | an upload's, `connect`'s, or cmd control's answer |
| `0x28` | `connect` | host → agent | `{"unix":"/run/..."}` or `{"tcp_port":n}` | `ok {}`, then the connection switches one-way to the framed tunnel (`0x00`/`0x01`/`0x02`); or `error` (`refused` for disallowed targets, `io_error` on dial failure). Unix targets must be absolute printable paths under `/run/` or `/work/`, with no empty or `.` components, no `..`, and not under `/run/hostside` (the agent's, holding its capability socket) or `/work/.sb`; they are opened with `openat2` beneath the root without symlinks, must be sockets, and the peer PID must not be the agent. TCP targets are loopback only; port 0, the bridge port and 18787 (the capability relay) are refused; connect timeout is 5 s. |
| `0x30` | `data` | both | bytes | a tar or a file, in frames of ≤ 64 KiB |
| `0x31` | `end` | both | `{}` | the last `data` of a stream |
| `0x40` | `error` | agent → host | `{"code":"…","message":"…"}` | **the last frame** of a failed operation |

Unknown types are `0x00`…`0xff` reserved: one the agent does not know is
`unknown_frame` (its message names the type and its number), and the
connection closes. Most often it is an image older than its host (a frame
the agent has never heard of, which the version below would have named had
it been bumped); it can also be a frame of this version sent out of turn.
The broker's answer says the first and what to rebuild, with the agent's
message. `0x00`, `0x01` and `0x02` are the framed tunnel (`TUNNEL_DATA`,
`TUNNEL_FIN`, `TUNNEL_RST`) used on the bridge (`hostside.bridge`), the outbound
capability pipe (`hostside.cap`, `/run/hostside/cap.sock`), and on this port only after
a `connect` has answered `ok`.

**The version** (`v`, `VERSION` of `hostside-frame`, the same in `ready` and
`pong`) is bumped whenever a frame type is added or a body changes what it
means (1: the first protocol; 2: `attach`, `cmds`, `cmd_kill`, `cmd_forget`,
`wait` and `ready.build`; 3: `connect`, `refused`, `hostside.cap`, `hostside.bundle`,
`hostside.daemon`, and `pong.daemon_alive`), and the agent and the host must be of one: the
runner's readiness probe ends a guest whose `ready` is of another version
at its boot, both versions named, and the broker refuses every connection
to one the same way before a frame is sent (`halt`, which reads `ready`
first, is no exception: such a guest is ended by the grace and SIGKILL).
So an image and a host of different builds fail at the create, never at
the first frame one does not know; the runner logs the agent's `build` at
the guest's `ready`, so the journal says which image a guest is of. The
guest object says it by content: `image`, the SHA-256 of the image file
its jail linked (docs/runner.md, *The image*), which an environment keeps
as its `base`, from the runner's answer to its seal (SPEC.md,
*Environments*).

### exec

- `argv` is required (no NUL in any string); `cwd` is absolute, `/work` by
  default; `uid` is 1000 by default, with the user's primary group from
  `/etc/passwd` and no others; a uid the image does not have runs with gid
  = uid and `HOME=/work`.
- **The environment**: the image's defaults, under the request's `env`
  (which overrides key by key; keys may not be empty or hold `=`):
  `PATH` as the image's, `HOME` the user's, `LANG=C.UTF-8`,
  `RUSTUP_HOME=/usr/local/rustup`, **`CARGO_HOME=/work/.cargo`,
  `NPM_CONFIG_CACHE=/work/.npm`, `PIP_CACHE_DIR=/work/.cache/pip`** (the
  caches live on the workspace, so what a build downloads lasts),
  `HOSTSIDE_WORK=/work`, and, when `hostside.cap` is set, `HOSTSIDE_CAP_SOCK=/run/hostside/cap.sock` and `HOSTSIDE_CAP_URL=http://127.0.0.1:18787`;
  with a bridge, `HTTP_PROXY`/`http_proxy`/`HTTPS_PROXY`/`https_proxy`
  = `http://127.0.0.1:1080`, `ALL_PROXY`/`all_proxy` = `socks5h://127.0.0.1:1080`,
  `NO_PROXY`/`no_proxy` = `localhost,127.0.0.1,::1,sandbox,127.0.1.1` (loopback's
  names and the guest's own, bridge or none: a guest has no network device, so
  what skips the proxy reaches loopback only; curl, Go and Python match an
  entry as a suffix too, so a name ending `.sandbox` is treated as the guest's
  own and never reaches the proxy), `GIT_TERMINAL_PROMPT=0`,
  `GIT_LFS_SKIP_SMUDGE=1`. The image's `/etc/gitconfig` gives a commit its
  identity (`sandbox <sandbox@localhost>`), `main` as the first branch and
  no credential helper (a clone never waits on a terminal,
  never smudges LFS, never holds a credential; depth and submodules are
  the host's argv).
- The command is its own process group. A failure before `exec` (the cwd,
  the program) is one line on stderr as a shell would write it, and the
  exit is 1 or 127; a failure to fork or pipe is `error spawn`.
- stdout and stderr are read to their ends and sent as frames; `exit`
  follows both. **A background child that keeps a stream open holds the
  connection** until it closes it. `exit` carries
  `code`, or `signal` when the command was killed.
- With `"detach": true` and an `id` the command is a **detached** one, the
  agent's to keep (*Detached commands*): the connection then follows its
  output and the host's going ends nothing. Its stdin is `/dev/null`.
- **The host's going ends the command** (a plain exec; a detached one is
  the exception, below): when the connection closes
  before `exit` (or a frame is broken), the command's **process group is
  killed** (`SIGKILL`). A process that left the group (`setsid`) lives on
  in the guest, as in any machine, until the next `halt`, which ends
  everything; for a detached command killed with `SIGKILL`, the agent stops
  waiting on any pipe such a process still holds after a 1 s grace
  (*Detached commands*, below). A command that outlives its connection is a
  detached one (below, step 2).
- **PID 1 reaps.** One thread of the agent waits for every child and hands
  each status to the exec that asked for it; a process whose parent ended
  before it did is buried there, counted in `pong.orphans`: no zombie
  outlives a command.
- `stdin` frames are written to the command's stdin as the command reads
  them; up to **4 MiB** are held for a command that does not read (the
  host's going past that ends the command, since nothing is read
  meanwhile); after `stdin_eof` (or the command's closing its stdin)
  further `stdin` frames are dropped. `/v1` does not send them yet (slice
  2); the framing is here.
- Between `fork` and `exec` the child allocates nothing and takes no lock
  (a lock another thread held at the fork would never come free): what it
  uses is built before, and every syscall's answer is checked.

### files_put

`path` is `/work` or under it, except `/work/.sb` and its descendants
(`not_under_work`); `format` is `tar` (default) or `tar.gz`,
`size` (optional) is the tar's size and is judged before a byte is read.
The whole tar is at most **1 GiB** (`PUT_MAX`), compressed and expanded
alike (a gzip stream is capped as it expands: a bomb is `too_large`, not
spent); over it is `too_large` and nothing is kept. The tar is staged on
the workspace (`.sb/stage/`, root's alone, through the descriptor of `.sb` the
agent holds from boot), created exclusively through
the opened staging directory without following links and read through its open
file descriptor, never in memory, and
**judged whole before a byte is written**:

| an entry | taken when |
|---|---|
| directory | its path is relative, with no `..` and no root |
| regular file | the same, and with a name of its own |
| symlink | the same, and its target, followed lexically from the entry's directory, never climbs above the destination (absolute targets are refused) |
| a pax global header (`g`) | always, as metadata and not an entry: passed over, its keywords not applied (`git archive` writes one first, with the commit id; HS-55). A GNU long name and a pax `x` header are folded into the entry they describe |
| anything else | **never**: hard links, devices, fifos, sparse files → `unsupported_entry` |

A path may appear twice only when both entries are directories (the later
mode wins); any other repeat (a file, a link, or a change of kind) is `escape`.
Unpacked at `/work`, no entry may be `.sb` or under it (`escape`). A GNU long
name, long link or pax header over 64 KiB is `bad_request`.

One bad entry refuses the whole upload (`escape`), and nothing is written.
A tar that passes is unpacked into a fresh staging directory under `.sb`
(no symlink of the sandbox's own can be walked there; `tar`'s own checks
are a second wall), every path written is the sandbox user's (`1000:1000`)
with the entry's mode and nothing above `0777` (a directory's mode after
its contents), and the tree is then **moved into the destination**: each
top-level entry renamed into place and descending where both are
directories, so a tree already there is merged with, not replaced.

**The destination is reached only through directory descriptors.** Its
path is judged before a byte is read (under `/work`, relative, no `..`),
and the directory itself is made after the judgement, one component at a
time, each opened through its parent's descriptor with `openat2`
(`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`): a component that exists must be
a real directory (`not_under_work` otherwise), and every `mkdir`, `rename`
and `chown` of the move is relative to a descriptor, so a symlink the
sandbox's own code puts in the way between one step and the next is
refused, never walked. A file or a symlink in a directory's place is
replaced (the link itself: `rename` and `unlinkat` follow nothing); a
directory where the upload has a file is `not_under_work` (the move's `EISDIR` or
`ENOTEMPTY`).

The `message` of an `error` names the cause in closed words (an I/O kind,
never a path of the tar's or the workspace's) and is cut at **256 bytes**.
Refused with `work_unavailable` when the workspace is `none` or `ro`.

### files_get

`path` is a file under `/work` (not `/work` itself, no `..`), never
`/work/.sb` or anything beneath it (`not_under_work`, as an upload's
destination is). It is opened
relative to `/work` with `openat2` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`,
so a symlink of the sandbox's own leads nowhere (`symlink`). A regular
file only, and the kind is judged before a read is attempted: the path is
opened `O_PATH | O_NOFOLLOW` first and anything but a regular file — a
directory, a device, a fifo, a Unix socket — is refused `not_a_file` from that
look alone, so a fifo blocks nothing and a socket never reads as an
`io_error`; then the file is opened for reading. At most **64 MiB**
(`GET_MAX`): over it is
`too_large`, as a refusal **before a byte**, never a short file that looks
whole. (The broker has a limit of its own, its `stream_byte_cap` (16 MiB
by default; it may be set below or above 64 MiB), and refuses a read announced over it before sending file bytes; so a client holds what it asks for to the smaller of the two,
and `hostside git fetch` reads that cap from the status and refuses a bundle
over it before the bundle is read.) Then `file {"size":n}`, `data` frames, `end`: **exactly
the announced size is sent**, no more; a file that shrinks under the read
ends the connection without `end` (a broken transfer, which the broker
sees as such).

### halt

`halting` is answered; every process but PID 1 is killed; `sync()`; the
kernel's restart (`reboot(RB_AUTOBOOT)`, `RB_POWER_OFF` if that fails),
which Firecracker reports as the guest's exit (code 0). The workspace is
not unmounted whole (the overlay holds it): its journal is left clean of
writes for `e2fsck -p` at the next boot. The runner asks for a halt and
**waits for the process to exit** (the proof: 64 to 118 ms); a SIGKILL of
Firecracker is the fallback after a grace (the runner's `halt_grace_secs`,
10 s), never first.

### Refusals

`error {"code","message"}`, the last frame of the operation; `message`
may say the cause, never content. The log on the console says the code.

| code | when |
|---|---|
| `bad_frame` | a frame of a length the protocol does not have, or one cut in two |
| `unknown_frame` | a type the agent does not know (its number is in the message), or a frame where another was looked for |
| `bad_request` | a body that does not read; `argv` empty or with a NUL; a cwd that is not absolute; an env key that is empty or holds `=`; not a tar (or not a gzip stream); a detached exec without an id or with one not `^[a-z0-9][a-z0-9-]{0,63}$`, or with an id a command has already; an `attach` with `offset` and `tail` together, or a negative one; a `cmd_forget` of a running command |
| `not_under_work` | a path not under `/work`, that does not stay under it, or a read of, or an upload destination under, `/work/.sb`; a component that is not a directory |
| `escape` | an entry or a symlink target that would leave the destination |
| `unsupported_entry` | an entry of a kind not taken |
| `too_large` | a tar over 1 GiB (by `size` or as read); a file over 64 MiB |
| `no_such_file` | nothing at the path (or a path through a file) |
| `not_a_file` | a directory, a device, a fifo, a Unix socket: not a regular file |
| `symlink` | a symlink on the way to a file |
| `bad_request` also | an entry whose name the filesystem cannot hold (`ENAMETOOLONG`): the upload's own doing, so not a fault |
| `not_under_work` also | an entry's path with something in its way (`ELOOP`, `ENOTDIR`, `EISDIR`, `ENOTEMPTY`, `EEXIST`) |
| `io_error` | a write, a mount of the staging tree, a move that is the workspace's fault, not the upload's: the message says which |
| `disk_full` | the workspace had no room for the tar (`ENOSPC`, `EDQUOT`); a command that fills the disk prints the guest's own error |
| `spawn` | fork or a pipe failed |
| `work_unavailable` | files asked of a guest with no workspace, or a read-only one; a detached exec, or a `cmd_forget`, without a `rw` workspace |
| `no_such_command` | `attach`, `wait`, `cmd_kill` or `cmd_forget` of an id the agent does not have |
| `too_many` | a detached exec while 8 detached commands run |

### Limits

| | |
|---|---|
| a frame | 1 MiB whole; data frames ≤ 64 KiB of payload |
| an upload | 1 GiB of tar (the broker's own caps are lower: 32 MiB gz, 512 MiB unpacked) |
| a file out | 64 MiB, the agent's own (the broker's caps are lower: a read announced over `stream_byte_cap`, 16 MiB by default, is refused before file bytes) |
| connections from the host | 256 at once; past it, closed unread |
| a request's strings | no NUL; a path ≤ 4096 bytes |
| the bridge | 64 connections at once (past it, closed as accepted); a handshake ≤ 10 s; an HTTP head ≤ 16 KiB; a name ≤ 253 bytes |
| a command's stdin | 4 MiB held unread; past it the connection ends |
| a detached command | 8 running at once; its log 16 MiB of output (at it logging stops and the command runs on); 64 commands' directories kept, and 256 MiB of finished logs |
| a command's start and end | `started_ms` and `ended_ms` are the guest's wall clock; `oom` is read of `/proc/vmstat` between them |
| an `error` message | 256 bytes |

## Detached commands

*Built 2026-11-29, step 2 of proposal 0003 (`crates/agent/src/cmd.rs`,
`cmdlog.rs`); proven in a guest the same day (*The proof*). The same day,
step 3's asks were added: `wait`, `oom`, the logs pruned by size, and the
filesystem grown at boot. The owner,
2026-11-29: "i think we should be able to detach, seems necessary".
`/v1`'s `detach`, its `cmd_finished` notice and `…/commands/{id}/logs` are in
`contract/broker/`, and the bot's tool calls are bounded at 25 to 60 s, so a build or a test run must outlive the connection that
started it. The agent holds it, so a broker that restarts loses nothing.*

A plain `exec` is unchanged: the connection is the command's life. A
**detached** one is the agent's to keep.

**Starting one.** `exec` takes two more fields: `"id"` (the host's,
`^[a-z0-9][a-z0-9-]{0,63}$`, so a name of one component and never a path)
and `"detach": true`. A detached exec needs the workspace `rw`
(`work_unavailable` otherwise) and an id not already used (`bad_request`:
one in the agent's table, or one whose directory is under `.sb/cmd`). At
most **8** detached commands **run** at once in a guest (run: no exit yet);
one more is `too_many`, judged with the id in one step, so two execs at the
same moment cannot both pass the count. Its stdin is `/dev/null`: nothing is
looked for on its connection, and a frame the host sends there is dropped.
Everything that can fail is done before the fork (the directory, the pipes,
the three threads of the command), and a fault there is `io_error` or
`spawn` and leaves nothing: the id stays free, no directory is kept.

**What is kept** is under `.sb/cmd/<id>/`, all root's, reached only
through directory descriptors: the one of `.sb` the agent holds from boot
(step 7 of the boot), then `cmd` by `openat2`
(`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, as an upload's destination is),
then the command's directory and its files by name under it. A symlink is
never walked, and the sandbox user cannot enter `.sb` (root's `0700`) to
plant one.

| file | |
|---|---|
| `start` | `{"started_ms":n,"seq":n}`, written before the command runs: when, and its number (below) |
| `log` | the output, as records (below), `0600` |
| `exit` | the end, by a rename (below) |

**The log** holds the output of both streams, as records of
`u8 stream (1 stdout, 2 stderr) | u32_be length | bytes`, written by **one
writer** per command: the two pipes' readers hand it their bytes, so records
never interleave. A stream's own order is exact; two writes to different
streams a hair apart may stand the other way in the log, as their readers
woke. A record is what one read of a pipe returned, at most one data frame
(64 KiB); a command that writes a byte at a time costs six.

**The exit file** is written when both streams have ended *and* the reaper
has spoken, **after the log is `fsync`ed**, atomically: `exit.tmp` is
written and `fsync`ed, renamed over `exit`, and the directory `fsync`ed. So
an exit is never seen before its output, whole or not at all: a log the
`fsync` cannot put on the disk whole gets no exit file (the console says so;
the command is finished in this boot's table, and `lost` at the next boot).
A command whose output outlives it (a background child holding its pipe) is finished
only when the pipe closes: `running` means no exit yet (the broker's `timeout_ms` ends such
a command, and the broker's record of it then says `timed_out`, with the main process's own
exit code: `SPEC.md`, *A command object*). Once `SIGKILL` has been sent to the command's
process group *and* the reaper has given the main process's status (in either order), the
agent goes on taking output for at most a **1 s** grace (`KILL_GRACE`, a fixed deadline) and
then ends the command with that status even if a process that left its group (`setsid`)
still holds a pipe; the escaped process is not killed, but the pipe has no reader any more, so
its next write to it fails (`SIGPIPE`, which ends most programs); nothing more is written to the log, and
if both streams close within the grace the command ends at once. Any other signal, or the
main process exiting without a `SIGKILL`, still waits for the pipes to close. Its body:
`{"exit_code":n,"code":n}`, `{"exit_code":128+signo,"signal":"…"}`,
`{"exit_code":null,"error":"spawn","message":"…"}` or (below)
`{"exit_code":null,"lost":true}`, each with `"ended_ms"` (the guest's wall
clock, in ms); and `"capped":true` when the log reached its cap,
`"log_full":true` when the disk had no room for more, `"oom":true` when the
guest's `oom_kill` count (`/proc/vmstat`) rose between the command's start
and its end: the OOM killer killed *something* while it ran, which in a
guest is nearly always the command (PID 1 is never the OOM killer's). The
`spawn` form is
the same fallback a plain exec's `error spawn` is (a status that is neither
an exit nor a signal); a fork, a pipe or a thread that fails is refused
before anything is kept and writes no exit file.

**The log is capped at 16 MiB** of output (`LOG_MAX`, the broker's
`stream_byte_cap`): the record that reaches the cap is cut to fit, so a
capped log holds exactly 16 MiB; logging stops, the command runs on, and its
exit says `capped`. A disk that fills stops the logging,
not the command (`log_full`); with the disk still full its exit file may
find no room either (the console says so), and the next boot then finds the
command `lost`.

**The offset** of a command's output is a count of output bytes, stdout and
stderr together, in the order the log holds them; record headers are not
counted. An offset that falls inside a record starts with the rest of that
record, in its own stream. `size` in `attached` and `bytes` in `cmd_list`
are output bytes too, never the log file's length. A reader takes a record
only whole, within the length the writer has committed (the file's after its
last whole record).

**The exec connection** answers `started {"pid":n}` and then behaves as an
`attach` from offset 0, without an `attached` frame: the output as it comes,
then `exit`. **The host's closing it ends nothing.**

**An `attach`** answers `attached` and follows the log from `offset` (an
offset beyond the output is its end) or from the last `tail` bytes; `offset`
and `tail` together, or a negative one, is `bad_request`. While the command
runs the follower is woken by the writer at every record, never by looking
at the file again and again; records of one stream go together into a frame,
up to 64 KiB. It ends with `exit` when the command ends. Its connection's
closing ends nothing, and nothing is looked for on it: a frame is dropped.

**A `wait`** is answered the command's `exit` (the same body as an attach's
last frame) when the command ends, at once if it has ended; it carries no
output, so a watcher of commands never reads what a client is not streaming.
An id the agent does not have is `no_such_command`; the connection's closing
ends nothing.

**`cmd_kill`** signals the process group of a running command (`SIGKILL` by
default; a signal asked for before the pid is known is kept for it; the
command's exit then says the signal, or its own code if it had already ended
and only its output lived on); a finished one is left as it is and answered
`ok {"running":false}`. **`cmd_forget`** removes a finished
command's directory and its entry; a running one is `bad_request` (end it by
`cmd_kill` first); the workspace must be `rw`.

**The process group, the reaper and the halt** are as for any command: a
detached command still dies at `halt`, and a guest's stop ends it. No exit
file is written at a halt (the guest is ending), so the next boot lists the
command `lost`, whatever the timing.

**At boot**, every command's directory is read into the agent's table. A
directory without a `start` never ran (the guest ended between the two): it
is removed. A command with no `exit` file (the guest ended under it) gets
`{"exit_code":null,"lost":true,"ended_ms":…}` there, the boot's clock, and
its log is cut back to its last whole record; on a `ro` workspace it is
`lost` in the table alone, nothing written. The agent keeps the **64** most
recent commands' directories and **256 MiB** (`LOGS_MAX`) of finished
commands' logs, and removes the oldest finished ones past either, at boot,
when one starts and when one ends (so the finished logs stay within the
bounds at every moment but while a command runs). What is kept is the
newest: walking from the most recent, the finished logs are kept while they
are fewer than 64 and their bytes within 256 MiB, and every finished one
older than the first not kept goes, be it ever so small. A running one is
never removed or counted, whatever its age or size. The size is the log
files' on the workspace (headers included: a capped log is 16 778 496 bytes
at the least, so fifteen fit whole and the sixteenth goes). *Most recent*
is by the command's **number** (`start.seq`: one more than the highest the
workspace had at the boot), the clock ordering only the commands of one boot:
the proof found the guest's clock at a second boot seconds behind the first
boot's, and what is old must not depend on it.

New frames, each the first frame of its own connection (the table under
*The protocol* has them with the rest):

| type | frame | way | body | then |
|---|---|---|---|---|
| `0x18` | `attach` | host → agent | `{"id","offset":n}` or `{"id","tail":n}` (neither: from the first byte) | `attached`, then `stdout`/`stderr` from that point (live while it runs), then `exit` |
| `0x19` | `attached` | agent → host | `{"offset":n,"size":n,"running":bool}` | `offset` is where it starts (for `tail`, the size less `tail`, at least 0) |
| `0x1a` | `cmds` | host → agent | `{}` | `cmd_list` |
| `0x1b` | `cmd_list` | agent → host | `{"cmds":[{"id","running","pid","started_ms","bytes","exit":{…}|null}]}` | newest first; `pid` is `null` for a command of an earlier boot |
| `0x1c` | `cmd_kill` | host → agent | `{"id","signal":"SIGTERM"}` | `ok {"running":bool}`; a running command's process group is signalled (`SIGKILL` by default); a finished one is left as it is (`running: false`) |
| `0x1d` | `cmd_forget` | host → agent | `{"id"}` | `ok {}`; a finished command's directory removed (a running one: `bad_request`) |
| `0x1e` | `wait` | host → agent | `{"id"}` | `exit` when the command ends, at once if it has; no output; the host's to close |

`attach`, `wait`, `cmd_kill` and `cmd_forget` of an id the agent does not have are
`no_such_command`, a new refusal word, as is `too_many` (above). An `attach` or a `wait` whose connection closes
ends nothing. The host's `exit` after an `attach` (and after a detached
exec) is the same frame as a plain exec's, with the exit file's fields.

`pong` gains the guest's memory: `"mem_total_bytes"` and
`"mem_available_bytes"`, from `/proc/meminfo`.

**One id, one alphabet.** The ids the broker's own contract shows
(`contract/broker/`: `cmd_fake0002`) hold an underscore, which the id's
alphabet here does not take: the broker maps its ids onto this alphabet when
it speaks to the agent (step 3), or the alphabet grows. *Settled by step 3
(2026-11-29): the broker's command ids are `c-<n>` now, within the alphabet,
and the same id on both sides; the goldens were re-recorded.*

## The boot daemon

*HS-58, 2026-12-10. Before it, the daemon's stdout and stderr went to
`/dev/null` and the host saw only `pong.daemon_alive`.*

The daemon (`hostside.daemon`, a client's `daemon_entrypoint`) is launched once
at boot as uid 1000, in the sandbox user's home, with the image's default
environment. It is no detached command: it has no id of the host's, it is
not in the table, `cmds` does not list it, and nothing signals, waits for or
forgets it. What it prints is kept:

| | |
|---|---|
| where | `/work/.sb/daemon/log` (under the cover: step 7 of *The boot*), root's, `0600`, under `.sb` which the sandbox user cannot enter |
| framing | a detached command's log, record for record (`cmdlog.rs`): `u8 stream \| u32_be length \| bytes`, one writer for the two pipes, so records never interleave |
| cap | **16 MiB** of output, stdout and stderr together, as a command's (`LOG_MAX`); the record that reaches it is cut to fit |
| fresh | the log is **truncated each time the daemon starts**, which is each boot: it holds this boot's output, never an earlier one's |
| needs | a workspace mounted `rw`; with none (`ro`, `none`), or a log that cannot be made, the output goes nowhere, as before, and the console says so |

**The log ends the logging, never the daemon.** At the cap, and when the
workspace has no room (`ENOSPC`, `EDQUOT`) or a write fails, nothing more is
written and the console says so once; the agent goes on taking the daemon's
output from its pipes and drops it, so a daemon that writes more than the log
holds is not blocked on a full pipe. Commands follow the same rule. The log's length is what a reader may read to, as a command's.

**The daemon's end is the reaper's status, not its pipes' ends.** A process
the daemon started may keep its stdout or stderr open after it has exited
(`helper &`, then exit). When the reaper gives the status, the log is given
half a second to take what the daemon had written, then closed: the read gets
its `exit` frame and ends. The agent goes on taking both pipes to their ends
and drops the bytes, so a process left behind is never blocked or sent SIGPIPE:
**output written after the daemon exits, by processes it left behind, is not
kept**; and while such a process holds the pipes, the last of the daemon's own
output may be cut if it is not logged within that half second. A command keeps its rule (its log ends when its pipes do).

**Reading it** is the command log's read: `attach {"id": "daemon"}`, with
`offset` or `tail` as for a command, answered `attached`, then `stdout` and
`stderr` frames from there, live while the daemon runs, then `exit` when it
ends (with its `exit_code` and, for a signal, `signal`; the daemon does not
report `capped`). No new frame type: an agent from before the daemon's log
answers `no_such_command`, as does one with no daemon (none configured, or
the log not made). **`daemon` is reserved**: a detached `exec` with that id is
`bad_request` ("the id is reserved for the daemon's log"), and the broker's
own ids are `c-<n>`. The broker serves it at
`GET /v1/sandboxes/{name}/commands/daemon/logs` (SPEC.md, *Commands*).

**The console** has one line when the daemon ends, from the reaper's status:
`hostside-agent: [+n ms] daemon exited: status 3`, or
`daemon exited: killed by signal 9`. It is kept across boots and for a day
after the sandbox's end (HS-57). It carries the status or the signal and
nothing else: **never a byte of the daemon's output, and no path**. The log's
cap reached and a log with no room are each one line of words too.

The log does not outlive the sandbox's disk: there is no copy out and no
retention beyond what the workspace gives. A deleted sandbox's daemon log is
gone with it, and a stopped one's is read again once it is resumed and the
daemon has started (a new boot makes it fresh).

## The bridge

Listens on `hostside.bridge` (`127.0.0.1:1080`), loopback alone, and speaks what
a tool takes from `HTTPS_PROXY` or `ALL_PROXY`:

- **SOCKS5** (RFC 1928): method 0 alone, `CONNECT` alone; an address may be
  a name (`ATYP 3`), an IPv4 or an IPv6 literal (both forwarded as the
  literal written as a name); anything else gets RFC 1928's reply (`07`
  for a command, `08` for an address type, `02` for a port 0 or a name
  that does not forward).
- **HTTP `CONNECT`** (RFC 9110): the request head is read to its end and
  **dropped** (the host's proxy never sees an HTTP byte); `host:port` or
  `[v6]:port`; success is `200 Connection Established`; a connection the
  host's proxy did not make is a status by the proxy's reply code (the
  table below); any other method is **`405`** and the connection
  ends (plain HTTP is not served: Q-23 stands, and `apt`'s `http://`
  sources are refused here, as the proof shows).

What an HTTP client is told when the host's proxy did not make the
connection, so that a tool can tell "not allowed now" from "the proxy
fails" (curl says `CONNECT tunnel failed, response 403`). `Content-Type:
text/plain`, the body's `Content-Length`, `Connection: close`; the body is
the one line, and says no more than the status: no name, no address, no
list, no profile's name. The `403` line names every cause of reply `02`
(the host or port is not on the list, the name or address is one no profile
reaches, the profile is deny-all or its window has closed) and ends with a
remedy, since the reply does not say which it was: whoever runs the sandbox
can change the profile (though no profile changes a refused port, a bad
name or the address rule). A SOCKS5 client gets the reply code itself, as before.

| the proxy's reply | its refusal words ([runner.md](runner.md), *Refusal words*) | status | body |
|---|---|---|---|
| `02` | `not_allowed`, `bad_name`, `port`, `address_rule`, `policy_changed` | `403 Forbidden` | `sandbox: the sandbox's network profile does not allow this connection: the host or port is not on its list, the name or address is one no profile reaches, or the profile is deny-all or its window has closed; whoever runs the sandbox can change the profile` |
| `04` | `no_answer`, `lookup_timeout`, `unreachable`, `handshake_timeout` | `504 Gateway Timeout` | `sandbox: the host could not be reached` |
| `05` | `refused` | `502 Bad Gateway` | `sandbox: the host refused the connection` |
| any other (`01`: the proxy itself not reached, or its answer not SOCKS5's) | | `502 Bad Gateway` | `sandbox: the proxy could not make the connection` |

Every connection is then forwarded **by name**: a new vsock connection to
(`hostside.cid`, `hostside.proxy`), a SOCKS5 `CONNECT` with the name as the tool gave
it (`ATYP 3`), and the proxy's reply code passed through in the tool's own
dialect (the reply's bound address is never forwarded: it is the host's).
Whether a name is allowed is the host's judgement alone.

**The tunnel is framed in both directions** after the proxy's grant, with
the agent's own frame (`u32_be length | type | payload`):

| type | |
|---|---|
| `0x00` | data: `payload` is the stream's bytes (≤ 64 KiB) |
| `0x01` | fin: the sender will send no more; from the host, the tool's read side is ended (`shutdown(SHUT_WR)` on its socket: it reads its end, and may still write) |
| `0x02` | rst: the receiver resets the tool's connection |

So an end of a stream travels, which a vsock's half-close does not
(proposal 0003, section 5). The tool's end of writing is a fin from the
bridge; after the host's fin the bridge goes on carrying the tool's way
until the tool ends it; the host's close of the connection whole ends
both of the tool's ways. The host's socket has one writer (a lock), so
two frames never interleave. A tool's handshake has **10 s**; one that
does not finish is dropped, so an unfinished one cannot hold a connection
of the cap.

The bridge logs counts and the proxy's reply codes, never a name.

## What the host does with this (the runner's and the broker's side)

- The vsock's Unix socket (`uds_path`): the host connects to it and sends
  `CONNECT <hostside.port>\n`, reads `OK <port>\n`, and the same socket carries
  the frames — **one connection per operation**, a fresh one each time.
  A guest-initiated connection (the bridge's) appears on the host as a
  connection to a listener at `<uds_path>_<hostside.proxy>`: the proxy listens
  there, one per sandbox.
- Readiness is a `ready` frame: the runner connects once the guest's
  process has started (with `--no-api` it boots at once; docs/runner.md),
  reads it (and `work`), and closes. "Running" means the
  vsock answers (Firecracker's exit code says nothing of the guest).
- After `exit`, `ok`, `error`, `pong` or `halting`, the host closes.
  The host never waits for an end of stream; a close before `exit` kills
  the command, unless it is a detached one (*Detached commands*).
- `files_put` from `/v1`'s upload: the broker sends the tar **as it
  checked it** (`tar.gz` as uploaded, or unpacked); the agent's caps are
  above the broker's.
- **The agent's frames are a guest's word.** Root in a guest can stop the agent or speak as it
  (it can `ptrace` it), so the broker reads what it sends as it reads a client's. A frame is at
  most `FRAME_MAX` (1 MiB) and nothing is kept that grows with how many are sent. An `error`'s
  `code` and `message` are cut to 64 and 256 bytes where they are read, control, bidirectional,
  zero-width and line-separating characters blanked; an answer repeats a `code` only if it is
  shaped like a protocol word (lower-case letters, digits, `_`, at most 48 bytes), else
  `other`. An `exit`'s `signal` is kept only if it is a signal's name the broker has
  (`SIGKILL`, ...) or the agent's own `SIGUNKNOWN` (what it says of every signal it has no
  name for: `SIGBUS`, `SIGUSR1`, `SIGXCPU`, ...; a client sees `signal: "SIGUNKNOWN"` and
  `exit_code: null`, the broker having no number for it); its code, flags and a `lost` are the guest's own account of its own command
  and are believed (a forged exit code is the guest saying what its command did). What is
  answered at once (the `ready` after an open, a `started`, an `attached`, a `file`, a kill's
  `ok`) must come within 15 s (`ready`) or 30 s (`ANSWER_TIMEOUT`), and an upload as a
  whole (transfer and unpack together: its data frames sent and its `ok`, which follows the unpacking of up to 1 GiB) within
  10 minutes (`UPLOAD_TIMEOUT`: a guest that stops reading is held no longer than one that stops
  answering), else the call is `broker_upstream` (502). A `started` that does not come after an `exec` was sent
  is not "nothing ran": the guest may have started it. A command the agent keeps (every
  one while the workspace is `rw`) is then not forgotten: its row stays, it is watched and
  its timeout armed as any other, the audit outcome is `unknown`, and the broker asks the
  agent, best effort, to SIGKILL it; `GET commands` shows it `running` until the watcher
  hears its end (`finished` by `SIGKILL`) or the guest's end (`lost`). Once a SIGKILL for a
  command has gone to the agent (its timeout's or its owner's own, answered or not), the broker
  asks for the command's end itself (`wait`, on a connection of its own, so it does not depend
  on where the watcher is between its askings): an end said within 10 s of the asking is
  recorded as it is, and an agent that does not say it, or cannot be asked, has the row
  written `lost`; a kill that could not be sent leaves the row alone. The watcher's wait (a task and a connection) is held only while the
  command's row says `running`: it ends when any hand writes the command's end, when a frame
  that is not the wait's `exit` arrives, or with the sandbox; one that breaks is asked again
  after 2 s, then twice as long each time, up to a minute. A sandbox has at most eight
  watchers (the agent's `DETACHED_MAX`, counted by the broker itself, which at eight answers
  as the agent's `too_many` does without asking it), so what a guest can hold open this way is
  eight tasks and connections, however many commands its owner starts. Every frame the broker
  sends has 30 s to be taken (`ANSWER_TIMEOUT`): a guest that
  stops reading holds a call no longer than one that stops answering. A tunnel's frames are the
  one exception, because a reader in the guest may honestly pause: while the stream's client is
  there, a frame waits for the guest, and the broker reads the client on, holding up to 1 MiB
  of its bytes in all (that frame included), so as to see the client go. Once the client has closed or hung up, or has more
  than that waiting (it is then read no more), a frame has the stream's linger (30 s). A plain exec has no
  id to keep and ends with the dropped connection; what streams has the bound of its kind (a command's own timeout or the client hanging up). No frame names a sandbox or a command other than the connection's own:
  the broker holds both, and a frame's content never addresses another.
- The staging tree an upload is unpacked into is the guest's own filesystem, which a guest's
  root can change under the agent: a refusal of an upload that the agent calls the upload's
  own doing (`bad_request`, `not_under_work` for a name too long or something in the way) is
  not proof about the upload's bytes, only that the unpacking met that errno.
- The console (`serial`) is the host's to keep: it holds the agent's
  lines and the kernel's, and nothing of a sandbox's content that the agent
  writes. Since HS-57 it is also served, on request, to the sandbox's own
  client (SPEC.md, *The console*), while the sandbox lives and for the
  broker's `[logs] retention_secs` (a day) after it ends, so a crash's cause
  can be read. It runs across a persistent sandbox's boots, each begun by
  the runner's line `hostside-runner: boot at <time>`, so a crash's last
  words are still there after a resume. A guest's root can write
  anything to it, so the host holds it as guest content all the same:
  served to that client alone, never logged, never shipped to the shared
  logs, never in a notice.

## What is logged, and what is never

The console (`/dev/console`, opened with `O_NOCTTY`), one line at a time,
`hostside-agent: [+n ms] …`: the boot's steps with their times and its own
device and mount points (`/dev/vdb`, `/proc`: the agent's, not a
sandbox's); the workspace's outcome and `e2fsck`'s exit code; `ready`;
each refusal's code; the bridge's connections (numbered, dialect, the
proxy's reply); the reaper's orphans; a detached command's start (with how
many run), end, the cap reached, a disk without room, a signal from the
host, a forget, an attach to a running or a finished command, a wait on a
running command, an end with the guest out of memory; the boot daemon's end
(`daemon exited: status n` or `killed by signal n`), its log's cap reached,
its log's disk without room or a failed write; at boot,
`commands at boot: n kept, n lost, n pruned` and the resize's sizes; `halt`
with a count. **Never**:
an argument, a path of the sandbox's, a name asked for, a command's id, a
byte of a command's output or of the daemon's, or of a file, a frame's body, an I/O error's text
where it might hold a path.

## Capability relay

When `hostside.cap` is set, `/run/hostside/cap.sock` accepts at most **64** connections.
Each accepted connection is relayed as the same `data`/`fin`/`rst` framed
tunnel to host CID `hostside.cid`, vsock port **1081**. There is no SOCKS greeting.
The host side is the guest's capability front ([runner.md](runner.md), *The
capability front*), and behind it the gateway ([cap.md](cap.md)): what a guest
may ask over this socket, and how, is that document's.

## Not in this slice

- `/v1`'s `stdin` (slice 2): the agent takes `stdin` frames and `stdin_eof`
  today, and the broker does not send them. `/stream` is built: on the
  agent's side it is `connect`, and the framed tunnel after it.
- *2026-11-29: attaching to a detached command again is in step 2, see Detached commands.*
- Memory snapshots and the clock at a restore (the owner: "snapshots optional"):
  a fresh boot has the hypervisor's clock, within 0.3 s.
- The cgroup filesystem, a root command's caches (`sudo cargo` would write to
  the image's read-only `CARGO_HOME`: the sandbox user's caches are right).
- `GET_MAX` and `PUT_MAX` are the agent's own; the broker's caps govern.
- Overlay drift: once a sandbox has run apt, its dpkg database
  (`/var/lib/dpkg/status`) and any package it upgraded live in the
  workspace's overlay upper layer, so a patched base image does not fully
  reach that sandbox. The same goes for any file of the image a guest wrote:
  a workspace whose guest edited `/etc/hosts` under an image from before the
  hostname keeps its copy, without the `sandbox` line, and on this image
  `sudo` there says "unable to resolve host sandbox" (and still works) until
  the line is added.

## The proof

The framed protocol and the agent were first proved against a real
Firecracker guest, with a stand-in for the host's proxy that grants by name
and echoes the tunnel, run under docker with `/dev/kvm` and
`/dev/vhost-vsock` (a node Firecracker never opened: its vsock is a
userspace device over Unix sockets, and the proof no longer passes it). The detached commands were proved the same way.

## History

*Spec of what is built, 2026-11-28. The design record behind it is proposal
0003 (`docs/proposals/0003-…`; the numbered proposals are this repository's
design records), and this file is the exact shape of its first slice's guest
half. The agent's detached commands were added on 2026-11-29 (*Detached
commands*). The runner and the proxy, the host side of what this file names,
were built, and deployed on the broker's host with the rest, on 2026-11-29;
their spec is `docs/runner.md`. This file has been the authority for the
guest since 2026-11-29.*
