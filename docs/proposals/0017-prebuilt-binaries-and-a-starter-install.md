# 0017: Prebuilt binaries and a starter install

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/install.md](../install.md), [docs/quickstart.md](../quickstart.md)) say what is built.*

| | |
|---|---|
| **Status** | **Accepted by the owner**, 2026-12-22. Stages 1 to 3 of §9 are built and are in main once their pull requests (#320, #324, #325) are merged. Nothing is released yet. The target is 0.4.0 (2026-12-22) |
| **Owner** | the repository owner |
| **Author** | Claude (a Claude Code session), 2026-12-22, at the owner's ask |
| **Builds on** | [docs/install.md](../install.md), [docs/quickstart.md](../quickstart.md), [docs/config-cookbook.md](../config-cookbook.md) (setup 8, a trusted client), `scripts/install.sh`, `image/build.sh`, `image/fetch-kernel.sh` |

## 1. What a newcomer would see

Today the first sandbox needs a clone, a Rust toolchain with a second target, Docker, a build (about 9 GB of disk in all: install.md §1), an install that writes no config and starts nothing, three hand-written files, a client user and a tmpfiles line.

Proposed, on a fresh x86-64 Ubuntu machine with KVM and Docker with buildx:

```sh
# from the GitHub release page: the tarball and its checksum file
curl -fLO https://github.com/storkme/hostside/releases/download/v0.4.0/hostside-0.4.0-x86_64.tar.gz
curl -fLO https://github.com/storkme/hostside/releases/download/v0.4.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf hostside-0.4.0-x86_64.tar.gz && cd hostside-0.4.0-x86_64
sudo ./scripts/install.sh --starter
```

then, as the same user, with no new login and no option:

```console
$ box=$(hostside new)
<one line on stderr: when the session ends, and how long the workspace is kept>
$ hostside run "$box" -- uname -a
Linux sandbox 6.18.62 ... x86_64 GNU/Linux
$ hostside rm "$box"
```

(Outputs are illustrative; the version number is a placeholder.) The sandbox has no network. Nothing is piped from the web into a shell, and there is no package repository.

This needs two things that are independent, and either is useful alone: **the download** (§2 to §4) and **`--starter`** (§5).

## 2. The download

One tarball per architecture on the public repository's GitHub release. v0.2.0 is published there with no files attached.

### 2.1 What goes in it

The measured sizes (x86-64, main, 2026-12-22): the programs about 40 MB; the guest image 1.6 GB on disk (4 GiB sparse), 292 MB gzipped; the kernel 28 MB.

The obvious tarball holds everything. It is also the one that makes the project a distributor of Ubuntu, a Linux kernel and some hundreds of other packages (§6). So the first release does **not redistribute third-party binaries** (Q-188):

| | **A (chosen): our code only** | **B: everything** |
|---|---|---|
| Tarball holds | our programs, the six static guest helpers, `deploy/`, `examples/`, scripts, `image/Dockerfile`, licences | A, plus the guest image, the kernel, Firecracker |
| The installer | downloads the kernel and Firecracker from upstream (as `image/fetch-kernel.sh` does, SHA-256 pinned for all three as of PR #309; before it, for the kernel alone), builds the image with Docker | copies files |
| Host needs | Docker with buildx (Ubuntu: `docker.io` and `docker-buildx`); network to Ubuntu, Rust, Node, npm registry, GitHub, S3 | nothing more than hostside needs to run |
| Download | tens of MB, then the image's packages | about 350 to 400 MB (estimate) |
| Time to first sandbox | dominated by the image build (below) | dominated by the download |
| Guest packages | as fresh as the day of install | as old as the release |
| Obligations | our crates' notices | §6 in full |

One `image/build.sh` run on a busy desktop (2026-12-22) took 500 s in all, of which `docker build` was 252 s. The rest includes the compile that A removes. A slower machine or line was not measured.

A removes the Rust toolchain, the musl target and the compile, which is most of what a newcomer lacks. It keeps Docker. B could follow once there is an answer on §6.

### 2.2 Layout

The tarball mirrors the checkout's paths, so `install.sh` runs from it nearly unchanged (it reads `target/release/`, `image/out/`, `deploy/` under its own parent directory, `scripts/install.sh:1582-1586`):

```text
hostside-0.4.0-x86_64/
  VERSION                 version and commit
  scripts/install.sh      and image/fetch-kernel.sh, image/build.sh beside it
  target/release/         the seven host programs
  image/                  Dockerfile, the six static helpers, build.sh
  deploy/  examples/
  LICENSE-APACHE  LICENSE-MIT  THIRD-PARTY-LICENSES
```

Changes this needs:

- `install.sh` fetches and builds when `image/out/sandbox-base.ext4` or the kernel cache is missing and it is running from a release (a `VERSION` file). In a checkout it refuses as today. Under `sudo` the cache is the invoking user's, as now (`resolve_default_cache`, `install.sh:248`).
- `image/build.sh` gets a way to skip cargo and use the shipped helpers, already stripped: it runs `strip` outside the compile step, and a fresh machine may not have it. Its stamp comes from git unless `HOSTSIDE_AGENT_BUILD` is set, so it must take the stamp from `VERSION`, the same seven characters CI built into the agent (the script checks the two agree). The tarball carries `image/.dockerignore`.
- `image/fetch-kernel.sh` puts its cache under `$HOME`, which under `sudo` is root's. The installer runs it as `SUDO_USER`, and gives it `--cache`'s directory. The image file the build leaves in the unpacked tarball is that user's too, not root's.
- Every host check and every refusal of §5.2 runs first, then the fetch and the build, then the first change to the host. A refused run downloads nothing, a failed download leaves no half install, and `--dry-run` fetches and builds nothing.
- Under B instead: `--cache` points into the tarball, the archive is made with sparse support, and `install.sh` needs no fetch.

The release must be built so the host programs load on Ubuntu 22.04 and Debian 12. Checked on a desktop build of 0.2.0: all need `GLIBC_2.34`; `hostside` and `hostside-runner` also reference 2.39 symbols, but **weakly** (`readelf -V`: `Flags: WEAK`), so they load on 2.34. That was not tried on an older host. Building on an `ubuntu-22.04` runner and running the smoke test there settles it.

## 3. Trust, and who builds it

- **Built on GitHub's hosted runners from the public repository's tag**, never uploaded from a developer's machine. A new workflow, on `v*` tags, guarded to the public repository as `pages.yml` already is.
- **`SHA256SUMS`** beside the tarball. It catches a broken download, not a replaced release.
- **A build attestation** ([GitHub's artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations), which sign with Sigstore's public instance for public repositories). `gh attestation verify <tarball> -R storkme/hostside` says which workflow and commit made the file. Optional for the user; the docs show it.
- **A smoke test in the same workflow** before anything is published: unpack on a clean runner, `install.sh --starter`, boot a guest, run `uname -a`. The attestation is made only after it passes.
- **The tag must match** `v` and the version in `Cargo.toml`, or the workflow stops.
- **The tagged commit must be on `main`**, or, for a patch release, on the branch `release-X.Y.Z` of the tag's own version. A manual trial runs from `main` only.

What the runners offer, from GitHub's pages, none of it tried for this project:

- A standard public-repository Linux runner has 4 CPUs, 16 GB and a 14 GB SSD, free of charge ([reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)). A source build needs about 9 GB (install.md §1), so it fits without much room; building and then smoke-testing may need two jobs.
- KVM is available on Linux runners after a udev rule ([changelog, 2024](https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/)). Whether the jailer, cgroups v2 and a Firecracker guest work there is **assumed**. Stage 0 tries it first.
- A release file must be under 2 GiB, with no limit on a release's total size ([about releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)).

The private repository's CI, its runner and its minutes are not used.

## 4. arm64

The same layout in a second tarball, `...-aarch64.tar.gz`. It is **not promised** until a guest has booted on arm64 hardware and the smoke test passes on an arm64 runner. Making the scripts choose by architecture is separate work in progress. Whether arm64 runners offer KVM was not established.

## 5. `install.sh --starter`

`--starter` is an install followed by the smallest config that works, for one person. Without the flag `install.sh` behaves as today.

### 5.1 Who it is for

`SUDO_USER`: the person who typed `sudo`. Their user name becomes the client's name, their uid the socket's, so `hostside` finds `/run/hostside/$USER/api.sock` by itself (`crates/cli/src/main.rs:66-72`). The socket takes their primary group, written by its number, which they are already in, so no new login is needed.

### 5.2 When it refuses

It checks all of this before it changes anything, and says which one:

- no `SUDO_USER`, or it is `root` (a root shell, a provisioning script): there is no person to give the socket to;
- any of `/etc/hostside/config.toml`, `/etc/hostside/runner.toml`, `/etc/hostside-gateway/config.toml` exists, or `hostside-clients.conf` has a line that is not a comment: it never edits a config. The message says to run without `--starter`;
- a user name that is not a client name (`^[A-Za-z0-9_-]+$`, `crates/broker/src/config.rs:1729`), a dot for one;
- under 4 GiB for `disks_max_bytes` as §5.4 computes it;
- under 2 GiB of memory;
- a user or group of the host, or a range in `/etc/subuid` or `/etc/subgid`, on the ids the guests will run as: 900000, 910000 and the gateway's later 920000, each up to the number of slots. `hostside-check` only warns of a subordinate range and does not look at other users, and whoever holds such an id could signal a guest's processes;
- `/etc/hostside`, `/etc/tmpfiles.d` or `hostside-clients.conf` not owned by root, or writable by its group or others;
- everything `install.sh` refuses today (no `/dev/kvm`, no cgroups v2, no systemd), and under A no running Docker with buildx (`docker buildx version`): Ubuntu's `docker.io` lacks it without the package `docker-buildx`, and the image build fails minutes in (seen on a clean 24.04 machine, 2026-12-22);
- `--root`, `--uninstall`, `--check` or `--migrate` beside it (a migration moves configs into the places `--starter` writes).

A second run of `--starter` therefore refuses. A re-run or an upgrade is plain `install.sh`.

### 5.3 What it writes

For a user `dev`, on a machine with 4 CPUs, 7987 MiB of memory and 30 GiB free.

`/etc/hostside/config.toml`, root:hostside 0640:

```toml
# Written by install.sh --starter. Yours now: no later run changes it.
db_path = "/var/lib/hostside/broker.db"

[runners.main]
socket = "/run/hostside-runner/api.sock"

[clients.dev]
listen = { uid = "dev" }
trusted = true
```

`/etc/hostside/runner.toml`, root:root 0644:

```toml
# Written by install.sh --starter, sized to this machine. Yours now.
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.18.62"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 5

[limits]
vcpus_max = 2
mem_budget_mib = 3968
mem_mib_max = 2048
disks_max_bytes = 26843545600      # 25 GiB
state_reserve_bytes = 3221225472   # 3 GiB
```

One line appended to `/etc/tmpfiles.d/hostside-clients.conf`:

```text
d /run/hostside/dev  2750 hostside 1000 -
```

The two TOML files pass `hostside-check --off-host` of 0.2.0 with no error and no warning; the host's own run, and a real start, were not tried.

The two TOML files are first written aside and given to `hostside-check`; an error stops there, with none of the three written. Then they are moved into place, `systemd-tmpfiles --create` is run on the one file, `hostside-check` and the broker's own `--check-config` (as `hostside`) run on the installed files, `systemctl enable --now hostside-runner hostsided` starts them, and it waits, for a limited time, for both the runner's socket and the user's. It then waits, up to 120 s, for the runner to answer, which it does only after hashing the guest image; a runner still silent is said, not an error. No config is ever replaced. If writing or placing a file, or `systemd-tmpfiles`, fails, what the run made is removed and `--starter` can be run again. An error after that leaves the files and says how to go on or remove them.

It prints:

```text
Installed hostside 0.4.0 and started it for user dev.
  sandboxes at once: 5 of 512 MiB     guest disks: 25 GiB in all
  network in a sandbox: none, unless you name a host: hostside new --allow api.example.com
  dev may open any host and change a running sandbox: do not hand this
  socket to an agent that takes instructions from strangers.
Written (yours; never replaced):
  /etc/hostside/config.toml  /etc/hostside/runner.toml  /etc/tmpfiles.d/hostside-clients.conf
Try:    box=$(hostside new) && hostside run "$box" -- uname -a
Remove: sudo ./scripts/install.sh --uninstall --purge   (deletes these files and every workspace)
```

### 5.4 Sizing

| value | rule |
|---|---|
| `mem_budget_mib` | half of the machine's memory, rounded down to 128, at most 5632 (inside the unit's `MemoryMax=6G`); under 1024 refuses (§5.2) |
| `mem_mib_max` | 2048, or `mem_budget_mib - 224` if less, which leaves room for a capability front if the gateway is added later |
| `slots` | `mem_budget_mib / 704` (a default guest and its overhead), 1 to 12 |
| `vcpus_max` | 2, or the CPU count if less |
| `state_reserve_bytes` | an eighth of the free space, 2 to 10 GiB, whole GiB |
| `disks_max_bytes` | free space in whole GiB, less the reserve and 2 GiB for the installed images, at most 100 GiB |
| `disk_mib_max` | written only when `disks_max_bytes` is under the 16 GiB default: the same size, in MiB |

Free space is measured on the filesystem of `/var/lib/hostside-runner`, or of its nearest directory that exists. From a release the image is built first, which takes several GiB more in Docker's layers and the unpacked tarball, so free space is measured after the build (stage 2).

The disks matter: `deploy/runner.toml` assumes 110 GiB, and on a smaller filesystem the runner warns and a full reserve refuses creates (install.md §1).

### 5.5 No gateway

*Reversed by the owner, 2026-12-24 (HS-287): the starter sets up a gateway with an empty menu, which serves what the user's own capabilities file lists. [install.md](../install.md) says what is written.*

The gateway holds credentials, and every one of its upstreams needs a key the installer does not have. A starter without it runs commands, clones public repositories (`--git`) and reaches named hosts. Adding it later is quickstart setup 3, by hand.

### 5.6 Undo

`install.sh --uninstall` removes programs and units and keeps configs and state. `--uninstall --purge` removes those too, asking for `yes` first (install.md §4). There is no "undo the starter only": on a machine it configured, the two commands are enough. Under A, the Docker image `sandbox-base:local` and the fetch cache stay; the docs say how to remove them.

## 6. Licences

This is a reading by an assistant, not legal advice. Items marked **judgement** want the owner or a lawyer before anything under B is published. B is not being done (Q-188).

**Both A and B** ship our programs, which link third-party crates statically. `Cargo.lock`'s Linux dependencies are all permissive (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, CDLA-Permissive-2.0 by `cargo metadata`), and each asks for its notice to travel with the binary. So: a generated `THIRD-PARTY-LICENSES`, including the Rust standard library and, for the static guest helpers, musl. This is needed for any binary release.

**B adds:**

| what | what it asks | |
|---|---|---|
| Linux kernel, GPL-2.0 | with the binary, the complete corresponding source **including the config and build scripts**, or a written offer valid three years ([GPL-2.0 §3](https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt)). We would have to identify the exact source and config of a kernel we did not build | **judgement** |
| Firecracker and jailer, Apache-2.0 | the licence, its [NOTICE](https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.18.0/NOTICE) and `THIRD-PARTY`; the notice names libseccomp (LGPL-2.1) as used in the build | low |
| Ubuntu packages in the image (GPL-2, GPL-3, LGPL and others) | the same source duty for every copyleft package, at the exact versions shipped: hosting source packages beside each release is the sure way. Pointing at Ubuntu's archive is not clearly enough for GPL-2 | **judgement** |
| The name "Ubuntu" | Canonical's [IP policy](https://ubuntu.com/legal/intellectual-property-policy): redistributing a **modified** Ubuntu under its trademarks needs their approval; otherwise the marks must be removed and the binaries recompiled. Our image is Ubuntu modified | **judgement**, the sharpest one |
| Node, pnpm, Rust toolchain | their licence files, which are in the tarballs they come from ([Node's](https://raw.githubusercontent.com/nodejs/node/v24.22.3/LICENSE) includes its bundled parts'); check that the image keeps them | low |

Under A the user's own machine gets each of these from its publisher.

One thing applies today and to both: the kernel is a Firecracker **CI artifact**. Firecracker's [getting-started page](https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/docs/getting-started.md) says the resources it downloads from that bucket are for demonstration and not for production, and no promise was found that a given object stays there. A fetch that depends on it can stop working for every old release at once.

## 7. Updates, upgrades and rollback

- **Cadence.** Releases follow the changelog's rule (0.MINOR.PATCH). Under A a release is needed only for our code and the pins (Node, Rust, pnpm, kernel, Firecracker); a user gets newer Ubuntu packages by rebuilding the image with `docker build --pull --no-cache`, which `build.sh` does not pass today (a flag to add, stage 2). Under B the image ages: it would want a patch release monthly, and sooner for a serious fix, which is a standing duty on one maintainer. Either way apt versions are not pinned (`image/Dockerfile`'s header), so two builds of one release can differ.
- **Upgrade, tarball to tarball:** unpack the new one, `sudo ./scripts/install.sh`, restart the units it names. It replaces programs, image, kernel and units, never configs or state, and restarts nothing. Restarting the runner ends every guest (install.md §3).
- **A new kernel version** changes the file's name, and `runner.toml`, never edited, still names the old one. `install.sh` has to warn when the two differ (stage 2).
- **From a source install:** the same command; the paths are the same.
- **Rollback:** run the older release's `install.sh`. A config key the older program does not know stops it (config-cookbook.md setup 8 shows one). Whether an older broker opens a newer database was **not checked**; a release that changes the schema has to say so in its changelog row.
- `install.sh` should print the version it installs and the one it replaces.

## 8. Not doing

*2026-12-26: the owner reopened the first line's `curl | sh`. `site/install.sh` is that script ([install.md](../install.md), *One line*).*

- No `curl | sh`, apt repository, `.deb`, `.rpm` or Homebrew.
- No self-update and no check for updates.
- No gateway, profiles, budgets, second client or control socket in the starter.
- No editing of an existing config.
- No non-systemd hosts, no macOS host, no Windows host. WSL2 is not tested.
- No redistribution of third-party binaries unless Q-188 is revisited.
- No reproducible image.

## 9. Stages and acceptance

| stage | what | rough size |
|---|---|---|
| 0 | Spike: a hosted runner builds from a tag-like ref and boots one guest under the jailer. Measure the image build's time and disk there | half a day |
| 1 | `--starter`, usable from a checkout at once: sizing, refusals, tests in `test_install.sh`, quickstart's new first section | 1 to 2 days |
| 2 | The tarball: `build.sh` without cargo, `install.sh` fetching and building from a release, `THIRD-PARTY-LICENSES` | 2 days |
| 3 | The release workflow: build, checksums, smoke test, attestation, publish as a draft the owner releases | 1 to 2 days |
| 4 | arm64, when it has booted | not sized |
| 5 | B, if wanted: source hosting, trademark answer, rebuild cadence | legal time first |

**Acceptance.** A new Ubuntu 24.04 VM with nested KVM, 4 CPUs, 8 GB, 40 GB of disk, one non-root sudo user, nothing installed but Docker with buildx (and again on 22.04 and Debian 12). Follow only the release page: download, verify, `--starter`, `new`, `run uname -a`. Pass when:

- every command is copied from the page and none is added;
- the first sandbox runs within **15 minutes** of the first download at 100 Mbit/s (under B: **5 minutes**). Both are targets, not results. The 15 minutes rest on one measurement, the 500 s build of §2.1 on a desktop; stage 0 measures on a smaller machine;
- after a reboot, `hostside new` works with nothing done by hand;
- a second `--starter` refuses and changes nothing;
- `--uninstall --purge` leaves no hostside user, unit or file outside the fetch cache and Docker.

## 10. The owner's decisions

All on 2026-12-22.

1. **Q-188: no third-party binaries are redistributed** (A of §2.1): our code, and the installer fetches and builds the rest. B would spare the user Docker and minutes, at the cost of §6's source and trademark work and a rebuild duty.
2. **Q-189: a release is built only on GitHub's hosted runners from the public tag, with an attestation.**
3. **Q-190: the starter's client is `trusted`.** It is the person themselves (config-cookbook.md setup 8).
4. **Q-191: the starter has no gateway.**
5. **Q-192: `--starter` enables and starts the services.**
6. **Q-193: the limits are computed from the machine** (§5.4).
7. **Q-194: the kernel stays Firecracker's CI artifact, pinned.** The risk of §6's last paragraph is accepted for now.
8. **Q-195: the latest release only is supported**, with no fixed cadence.

## 11. Since then

- **2026-12-26: a release download needs no Docker** (the owner's decision; HS-325). Where §1, §2, §5, §7 and §9 have the installer build the image with Docker, it now builds it in a temporary Firecracker VM, from the same `image/Dockerfile`; there is no fallback to Docker and no setting. Still A of §2.1: Ubuntu's two files are fetched by the installer, by a pinned SHA-256, and not redistributed. The tarball holds `image-build`, `guest_net`, `image/build-in-vm.sh` and `image/guest/` in place of `image/build.sh`. A checkout keeps `image/build.sh` and Docker. [install.md](../install.md), *From a release download*, says what the build needs.
