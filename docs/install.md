# Install

*One command installs a release, and upgrades it. `scripts/install.sh`, which it runs,
also installs from a checkout and removes what it installed.*

**Status:** the script is new. Report problems as issues.

## Install a release

You need Linux on x86-64 or arm64 with KVM (`/dev/kvm`), cgroups v2 and systemd,
1280 MiB of memory free, and 4.5 GiB of disk. No Docker and no Rust.
To build from the source instead, see [§1](#1-from-a-checkout).

### One line

```sh
curl -fsSL https://hostside.dev/install.sh | sh
curl -fsSL https://hostside.dev/install.sh | sh -s -- --without rust   # arguments go to install.sh
```

[The script](../site/install.sh) is short; read it first if you like. Run it as
yourself, without `sudo`. It:

- stops, before any download, where the machine is not Linux on x86-64 or
  arm64, or lacks `/dev/kvm`, a running systemd, `sudo`, `curl`, `tar`, `gzip`,
  `sha256sum` or an absolute `HOME`;
- takes the latest release, or the one `HOSTSIDE_VERSION` names
  (`curl ... | HOSTSIDE_VERSION=X.Y.Z sh`);
- downloads the tarball and `SHA256SUMS` over https, checks the one against the
  other and unpacks to `~/.local/share/hostside/hostside-VERSION-ARCH` (under
  `$XDG_DATA_HOME` when that is an absolute path). A download already there is
  used again;
- says what it will run, then runs `sudo scripts/install.sh --starter`, or
  plain `install.sh` (an upgrade, which leaves restarting the services to you)
  where the host is set up: a `config.toml` or `runner.toml` in
  `/etc/hostside`, a gateway's `config.toml`, or lines of your own in
  `hostside-clients.conf`. Where `/etc/hostside` or `/etc/hostside-gateway` is
  there, it asks with `sudo` whether a config is in it before it downloads.
  `--check`, `--uninstall` and `--root` go to plain `install.sh`, with no such
  question;
- installs no package and edits no shell profile.

Keep the unpacked directory: it is what uninstalls. As root (a root shell, or
`sudo sh`) it upgrades, but refuses a first install, which needs a user to set
up for.

The checksum file comes from the same release as the tarball, so it finds a
damaged download, not a replaced release. To check who built a release, use
`gh attestation verify`, below.

### From a release download

A release download is a tarball per architecture that holds hostside's own
programs, scripts and deploy files, and none of the kernel, Firecracker or the
guest image. It needs what is named above, `curl`, `tar` and `flock`, and
the network. The installer builds the guest image in a temporary VM, below. (0.4.0, the first
release with a download, needs Docker with buildx for that.)
Fetch it, check it, unpack it, and run the installer:

```sh
v=0.5.0; arch=$(uname -m)   # x86_64 or aarch64
u=https://github.com/storkme/hostside/releases/download/v$v
curl -fLO $u/hostside-$v-$arch.tar.gz -fLO $u/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
# optional: which workflow and commit built it
gh attestation verify hostside-*-"$arch".tar.gz -R storkme/hostside
tar -xzf hostside-*-"$arch".tar.gz && cd hostside-*-"$arch"/
sudo ./scripts/install.sh --starter      # or without --starter
```

The script sees the `VERSION` file at the top. After every check, and before it
changes anything of the host's install, it fetches the pinned kernel and
Firecracker into your cache (`~/.cache/hostside`, or `--cache`), checked
against SHA-256s pinned in `image/fetch-kernel.sh`, and builds the guest image,
which takes from one to several minutes. A failure there installs
nothing; run it again. What the cache already holds is checked and not fetched
again, a built image is not built again, and `--dry-run` does neither. With `--starter` the free disk is
measured again after the build. The cache is yours to delete; the Docker of 0.4.0
also keeps the image `sandbox-base:local` and its layers (`docker image rm
sandbox-base:local` removes the image). The unpacked directory is what uninstalls:
`sudo ./scripts/install.sh --uninstall`.

The fetch and the build print one line each, with dots while they run; their output goes to
a log under `/var/log`, as with `--starter` ([below](#--starter)), and `--verbose` shows it instead.

**The image.** `image/build-in-vm.sh` starts one Firecracker VM, through the jailer as
the runner does, from Ubuntu's own minimal image. It carries out `image/Dockerfile` on a new disk, which
becomes the guest image, and is gone when the build ends, by a failure, Ctrl-C or a TERM too.

| | |
|---|---|
| memory | 1280 MiB free, or it refuses: 1024 for the VM and 256 beside it. It takes up to 4 CPUs and 4096 MiB where the machine has them free |
| disk | 4.5 GiB free on the filesystem of `/var/lib` (3 GiB with `--without rust`), the installed copy included. Where the download is on another filesystem, 2.5 GiB there and 2 GiB on the download's (1.75 and 1.25) |
| where | `/var/lib/hostside-image-build`, root's, removed at the end; one build at a time. As for `/var/lib/hostside-runner`, that filesystem may not be mounted `nodev` or `noexec` |
| uids | the VM runs as 909999 and its proxy as 919999, or as 1900009999 and 1910009999 where one of the first two is a user's, a group's, in `/etc/subuid` or `/etc/subgid`, in the installed runner's ranges or a running process's. Where neither pair is free it refuses and says who has them. Sandboxes may run meanwhile |
| network | this host's own DNS and routes, over https. **Not through an HTTP proxy**: a host whose only way out is one cannot build the image. The two Ubuntu files come from `cloud-images.ubuntu.com` and `cdimage.ubuntu.com`, into the cache, checked against SHA-256s pinned in `image/guest/pins.sh`. The VM reaches `archive.ubuntu.com` and `security.ubuntu.com` (on arm64 `ports.ubuntu.com`), `nodejs.org`, `registry.npmjs.org` and `static.rust-lang.org`, and nothing else. One that does not answer is named |

## 1. From a checkout

Each summary of `scripts/install.sh` names only what the run found, kept or
made. `scripts/test_install.sh` exercises it in a throwaway Debian
container, against a staging root (`--root`) and against a live `/` with a
stub `systemctl` and fake built files: its calls to systemctl are checked
for their order and count, not against systemd, and each `--dry-run` is
checked against the real run right after it. It has also been run step by step through this page on a fresh
Ubuntu 24.04 VM: install, `--check`, enable, a sandbox, an upgrade,
`--uninstall`, `--purge` and a fresh install.

**What you need.** To build, README's *Requirements*: Docker with buildx
(Ubuntu: `docker.io` and `docker-buildx`, both; or Docker's own packages); rustup (the
checkout pins its Rust in `rust-toolchain.toml`)
with the musl target, added inside the checkout (below); a C compiler and
`strip` (Ubuntu: `build-essential` brings both);
`curl`, `sha256sum`, `sed`, `grep`, `tar`, `taskset`, `git`; network
to `s3.amazonaws.com`, `github.com` and the image's docker build; about
9 GB in all. To run: Linux on x86-64 or arm64 with KVM (`/dev/kvm`) and cgroups v2,
booted with systemd, `setpriv` for `--check`, and root. A guest's vsock
needs nothing on the host: it is Firecracker's own device over a Unix
socket in the guest's jail, and guests boot and run with `vhost_vsock`,
`vsock` and `vhost` all unloaded. The script and `--check` both look for
`/dev/kvm` and for cgroups v2, and refuse, before they change anything,
when either is missing: a real install stops with the cause and the fix,
and a `--dry-run` prints the same line as a warning and goes on, so it
previews on any host. `--skip-host-preflight` relaxes both looks, for an
install you know will not run here (a guest will not start without KVM,
and the runner refuses to start without cgroups v2). Under `--root` the
host is not the target, so the look is not made. To look for yourself,
the two commands are (a `c` first in `ls`'s mode is a character device;
`stat` prints `cgroup2fs` for v2 alone, `tmpfs` for v1's layout or a
hybrid one):

```sh
ls -l /dev/kvm               # a character device: kvm is loaded (the jailer makes the jail's own node)
stat -fc %T /sys/fs/cgroup   # cgroup2fs: the runner refuses to start on anything else
```

What the script does check, and names, is what it needs to run: KVM and
cgroups v2 (above); root;
systemd (`systemd-sysusers`, `systemd-tmpfiles`, and on a live `/`
`systemctl` and `/run/systemd/system`); the built binaries in
`target/release/`, the kernel and Firecracker in the cache,
`image/out/sandbox-base.ext4` and the `deploy/` files; with `--check`,
`setpriv`; with `--purge`, `userdel` and `groupdel`. A `--dry-run` needs
neither root nor systemd: under it alone the script skips its checks of
both (the rest hold), so a build host or a container without systemd can
preview an install, an `--uninstall` or a `--purge`. It installs from the
checkout's `target/release/`, `image/out/` and the kernel and Firecracker
cache, so they are on the host: built there, or copied over from a machine
that built them.

**Get the code, and build:**

```sh
git clone --branch v0.5.0 https://github.com/storkme/hostside.git   # the release; without --branch, main as it is today
cd hostside
rustup target add "$(uname -m)-unknown-linux-musl"   # in the checkout: it adds to the Rust the checkout pins
image/fetch-kernel.sh            # the kernel and Firecracker into ~/.cache/hostside/ ($XDG_CACHE_HOME/hostside/ when set)
image/build.sh                   # image/out/sandbox-base.ext4 (builds the guest's agent too; needs git)
cargo build --release --locked   # the whole workspace, never with -p
```

A build with `HOSTSIDE_BUILD_COMMIT` set in its environment carries that commit: each
program's `--version` and `hostside status` then say it (`hostside 0.6.0 (7d36640)`).
In a git checkout, `HOSTSIDE_BUILD_COMMIT=$(git rev-parse HEAD | cut -c1-7) cargo build --release --locked`
sets it (the `cut` gives exactly seven characters on every clone, where `--short=7` lengthens the
abbreviation in a clone with an ambiguous prefix, so two clones could stamp different values); a build without it has no commit to show and works the same. The value is 7 to 40
lowercase hex digits; any other value is ignored.

**Install:** `sudo scripts/install.sh` (`--dry-run` prints each action and
changes nothing): no config is written, nothing is enabled or started.

**Write the configs** ([quickstart.md](quickstart.md), the small files in
[examples/](../examples/); `deploy/` has fuller ones), with the owners and
modes the checks insist on:

```text
/etc/hostside/config.toml   root:hostside 0640   the broker's
/etc/hostside/runner.toml   root:root           0644   the runner's
/etc/hostside-gateway/config.toml           root:hostside-gateway         0640   the gateway's, with it only
/etc/hostside-gateway/keys/*                hostside-gateway:hostside-gateway       0400   its credentials, made by hand
```

For broker profiles, define each `[profiles.<name>]` table once at the top of
`config.toml`; a `[clients.<name>]` selects names with `profiles = ["<name>",
...]`. No key or an empty list gives that client built-in `deny-all` alone.
An unknown or duplicate name, or `deny-all` in the list, is a load error; an
unused top-level profile is allowed silently. The former per-client profile
table and map forms are refused with `client x: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file` (x is the client's name).

With capabilities, `cap_service_uid` in runner.toml is `id -u hostside-gateway`: the
user is given its uid at the first install, by `systemd-sysusers`. The
runner's check also judges the jail's files, the kernel and the image, at
the modes the script gives them; a bundle (`bundles` in runner.toml) is
yours, exactly 0444 (docs/runner.md, *Config*).

**A warning on a small disk.** `deploy/runner.toml` sizes the guest disks
as a whole for a state directory on a filesystem of its own, 110 GiB or
larger: `limits.disks_max_bytes` (100 GiB) and `limits.state_reserve_bytes`
(10 GiB). Where `/var/lib/hostside-runner` sits on a smaller one, as on a 40 GB
system disk, `hostside-runner`'s check (the first of `--check`'s) ends with
a `warning:`, and the runner's log says the same at every start:
`limits.disks_max_bytes (107374182400) and limits.state_reserve_bytes
(10737418240) are 118111600640 bytes together, more than the state
filesystem holds (N bytes): guests writing the disks they were admitted
with can fill it; lower disks_max_bytes or give the state directory a
larger filesystem`. It is a warning, not a refusal: the runner starts. It
means the two limits cannot do their whole work there, since the disks are
sparse and a guest may fill the one it was admitted with. The way out it
names first is to lower `limits.disks_max_bytes` in runner.toml, to fit
the filesystem; the detail is [config-map.md](config-map.md)'s
`disks_max_bytes` row.

**The client users are yours**: the script makes `hostside` and
`hostside-gateway`, never a client. One per client that calls the broker, in this
form:

```sh
sudo useradd --system --home-dir /var/lib/<client> --shell /usr/sbin/nologin <client>
```

A client's uid must be in the group named on its socket directory's line
(below): the directory is setgid, the socket takes that group, and only a
member connects ([config-map.md](config-map.md)). A client's group can
carry its own name; its line names it. The broker's
`--check-config` refuses a uid that is not a user, so the users come first.

**Add your clients' socket directories** to
`/etc/tmpfiles.d/hostside-clients.conf`, which the script wrote once
as a commented template it never replaces: one `d` line per client,
with a group that client's uid is in.

```text
d /run/hostside/<client>   2750 hostside <group>  -
```

`hostside-check --tmpfiles` prints those lines for your `config.toml` (a
client with no `listen.path` is in `/run/hostside/<client>`; the group is its
`listen.uid`'s primary group), ready to append:
`sudo hostside-check --tmpfiles >> /etc/tmpfiles.d/hostside-clients.conf`.
Appending again is safe only while the config is unchanged. After you add,
remove or rename a client, or change a uid, replace the file's old lines with
the new output instead of appending to them.

`/etc/tmpfiles.d/hostside-gateway-callers.conf`, written once the same way, is for a
host caller that calls the gateway itself (`[host_callers.<name>]` in its config).
It takes two lines per host caller: the parent directory, which nothing else
makes (`deploy/hostside-gateway.tmpfiles.conf` makes `/run/hostside-gateway` alone), then the
host caller's, in the template's form:

```text
d /run/hostside-gateway/agents          0755 root   root      -
d /run/hostside-gateway/agents/<client>  2750 hostside-gateway <group>   -
```

A client whose jails must not see the broker's other sockets masks
`/run/hostside` and binds back its own directory: a drop-in on the
client's unit.

**Check, then start** the units you use:

```sh
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf   # once the lines are in
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-gateway-callers.conf           # the same, with host callers of the gateway
sudo scripts/install.sh --check
sudo hostside-check                                      # the three configs against each other (--check runs it too)
sudo systemctl enable --now hostside-runner hostsided     # with the gateway: hostside-gateway hostside-runner hostsided
```

A unit that cannot start, with a missing or broken config say, is not retried forever: after 10
starts in 120 seconds it stops in the `failed` state, the reason in `journalctl -u <unit>`. Fix
that, then `sudo systemctl reset-failed <unit> && sudo systemctl start <unit>`. A crash now and
then still restarts. Starts and restarts by hand count too: ten in two minutes stop a unit the same way.

`--check` (never with `--root`: the binaries judge paths and users against
the live `/`) runs each program's `--check-config` as its own user: the
runner's as root, the gateway's as `hostside-gateway` (skipped while
`/etc/hostside-gateway/config.toml` is absent), the broker's as `hostside`.
Each judges its own file, starts nothing and says one problem per line; a
pass prints `hostside-runner: … is valid`, `ok: N capabilities, N upstreams, N
host callers` and `config OK: …: N client(s), N runner(s)`. Last comes
`hostside-check`, as root: each file's own rules once more (the gateway's
file judged by its user's uid, `--gateway-user`, and without its credential
files, which are that user's to read), and then the three against each other,
which none of the three does. Each reads its own file alone, so a grant that
is not on the gateway's menu or over its ceiling, a client with grants on a
runner without capabilities, a runner socket the broker does not name, a
bundle, a memory, a disk, a vCPU count or a session length the runner refuses
passes all three and fails at the first create. `hostside-check` reports each
as `error: <file>: <key>: <sentence>` ([config-map.md](config-map.md) marks
the rows it sees), takes the three installed paths by default (`--broker`,
`--runner` and `--gateway` name others, and `--gateway-user` a user other than
`hostside-gateway`), says in a note which checks were skipped when the
runner's or the gateway's file is not there, and ends with one line,
`hostside-check: N errors, N warnings`: exit 0 with no error, 1 with one, 2
for a file that cannot be read or is not TOML (`--json` prints the same as one
object, [config-cookbook.md](config-cookbook.md)). An install on the live `/`
ends with it when the broker's config is there: its output, then a line to
fix what it found before the units start, for the install itself does not
fail on it. All pass before anything starts. A first call, as the client
user, is [quickstart.md](quickstart.md) §1's.

### `--starter`

`sudo scripts/install.sh --starter` is that install, then a small config for
the user who ran `sudo`, and the units started. It takes `--cache`,
`--dry-run` (which prints the files it would write and changes nothing) and
`--skip-host-preflight`.

**It refuses, before it changes anything,** when:

- `SUDO_USER` is unset or root, names no user, or is a name that cannot be a
  client's (letters, digits, `_` and `-` only);
- `/etc/hostside/config.toml`, `/etc/hostside/runner.toml` or
  `/etc/hostside-gateway/config.toml` is there, or `hostside-clients.conf`
  has a line that is not a comment or is not a regular file;
- the guests' disks would have under 4 GiB, or the machine has under 2 GiB of
  memory;
- a user or group of the host, or a range in `/etc/subuid` or `/etc/subgid`,
  is on an id a sandbox would run as, in both of the places below;
- `/etc/hostside`, `/etc/tmpfiles.d` or `hostside-clients.conf` is there and
  is not root's, or is writable by its group or others;
- `setpriv` is missing, or anything a plain install refuses;
- `--check`, `--uninstall` or `--root` is given too.

So a second run refuses; a re-run or an upgrade is plain `install.sh`.

**The ids sandboxes run as.** Guests, proxies and capability fronts run as
uids and gids counted from 900000, 910000 and 920000. Where a user, a group or
a subordinate range holds one of those, all three start at 1900000000,
1910000000 and 1920000000 instead. `runner.toml` then has `cap_uid_base` too,
and the summary says in one line why. A Lima VM is such a machine: its user's
range is `524288:1073741824`. If both places are taken, free one, or write the
config by hand with bases nobody has ([quickstart.md](quickstart.md)).

**What it writes.** The gateway's part, here and below, is new in 0.5.0: the
`--starter` of 0.4.0 sets up no gateway. `config.toml` (root:hostside 0640): the broker's database,
the runner's socket, and one client with your user's name, `trusted`
([config-cookbook.md](config-cookbook.md), setup 8). `runner.toml` (root:root
0644): the installed paths, the gateway's user and the limits below.
`/etc/hostside-gateway/config.toml` (root:hostside-gateway 0640): a gateway that
offers nothing of its own, only what your user lists in
[a capabilities file](capabilities-file.md), over `https` and at public addresses
alone. For a service on this machine or its network, add `[own] allow_private` or
`[own] sockets` ([cap.md](cap.md), *A trusted client's own capabilities*). One line in
`/etc/tmpfiles.d/hostside-clients.conf` for your socket's directory, in your
primary group (by its number). They are yours afterwards: no run changes them.

| value | rule |
|---|---|
| `mem_budget_mib` | half of the memory, rounded down to 128, at most 5632 |
| `mem_mib_max` | 2048, or `mem_budget_mib - 224` if less |
| `slots` | `mem_budget_mib / 704`, 1 to 12 |
| `vcpus_max` | 2, or 1 on a one-CPU machine |
| `state_reserve_bytes` | an eighth of the free space on the state filesystem, 2 to 10 GiB, whole GiB |
| `disks_max_bytes` | the free space less the reserve and 2 GiB, whole GiB, at most 100 GiB |
| `disk_mib_max` | only when `disks_max_bytes` is under 16 GiB: the same size |

The three configs are checked aside with `hostside-check` before they are written.
Then `hostside-check` and the broker's and the gateway's `--check-config` run on the installed
files, `hostside-gateway`, `hostside-runner` and `hostsided` are enabled and started, and the
script waits up to 30 s for their sockets, then up to 120 s for the runner to
answer: it reads the whole guest image before it does, at every start. The four files are written beside
their places first and no config is ever replaced. If writing or placing one,
or `systemd-tmpfiles`, fails, what this run made is removed and `--starter`
can be run again; a failure after that leaves the files, and says how to go on. To remove everything, `--uninstall
--purge` (§4): it deletes the configs and every workspace.

It prints a line for each step, with dots while the step runs, the warnings and errors, and
the summary. Everything else goes to a log, `/var/log/hostside-install.` and ten random
characters, which only root reads; the run prints its name, and shows its last lines if it
stops early. `--verbose` shows everything on the terminal and writes no log. The logs stay on
the host, `--uninstall --purge` included; delete them when you like.

**Adding a second person.** `--starter` sets up one user. To give another user of the
machine, here `sam`, sandboxes of their own, add a client named after them, and make their
socket's directory:

```sh
sudo tee -a /etc/hostside/config.toml > /dev/null <<'TOML'

[clients.sam]
listen = { uid = "sam" }
trusted = true
TOML
echo "d /run/hostside/sam  2750 hostside $(id -g sam) -" | sudo tee -a /etc/tmpfiles.d/hostside-clients.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hostside-clients.conf
sudo hostside-check
sudo systemctl restart hostsided
```

Restart only when `hostside-check` ends with no errors. Running sandboxes go on through a
restart of `hostsided`. `sam` then runs `hostside new` as themselves, with no option. Neither
user sees the other's sandboxes, but they share the machine's room: the runner's `slots`,
memory and disk are for both. `trusted` is for a person who may open any host from a sandbox;
for a bot, or to give each person a budget, see *Two people on one server* in
[config-cookbook.md](config-cookbook.md). To let one person work from another machine, see
[remote.md](remote.md).

**A starter from 0.4.0 or before has no gateway,** and an upgrade adds none: the configs are
yours. To add it, run these in the new version's directory. The last one restarts the runner,
which stops every running sandbox (a kept one can be resumed):

```sh
bash -c '. scripts/starter.sh; starter_gateway_config' |
    sudo install -o root -g hostside-gateway -m 0640 /dev/stdin /etc/hostside-gateway/config.toml
sudo sed -i '/^slots = /a cap_service_uid = "hostside-gateway"' /etc/hostside/runner.toml
sudo scripts/install.sh --check
sudo systemctl enable --now hostside-gateway && sudo systemctl restart hostside-runner
```

### Without Rust

The guest image holds a Rust toolchain, about 640 MB of its 1.6 GB. If your
sandboxes never build Rust, leave it out:

```sh
sudo ./scripts/install.sh --without rust      # from a release download; --starter takes it too
image/build.sh --without rust                 # in a checkout, before the install
```

An upgrade from a later download keeps the choice without being told, and
`--with rust` undoes it. In a checkout the script installs the image that is
in `image/out/`; with `--without rust` or `--with rust` it refuses one of the
other kind. When the new image and the installed one differ in this, the
script says so: a kept sandbox starts on the new image next time, so one that
used the image's Rust no longer finds it. How a single sandbox gets Rust back:
[image/README.md](../image/README.md), *Without Rust*.

## 2. What the script does

As root, from the checkout. Every file is root's. The project's own files
(the binaries, the kernel, the image, the units, the sysusers snippet, the
two project tmpfiles snippets and the checksum record for hostside) are
replaced on every run, through a sibling temporary file and a rename (the
record's write uses the same `install_upgrade` helper), so a running
service keeps its old file until it is restarted. The two operator tmpfiles
files,
`hostside-clients.conf` and `hostside-gateway-callers.conf`, are written once,
if absent, as commented templates, and never replaced. A directory is made
if it is absent, with the owner and the mode below; one that exists keeps
its own.

| path | owner:group | mode | from |
|---|---|---|---|
| `/etc/sysusers.d/hostside.conf` | root:root | 0644 | `deploy/hostside.sysusers.conf`, applied with `systemd-sysusers`: the users and groups `hostside` and `hostside-gateway`, uids allocated at the first run |
| `/opt/hostside/`, `/opt/hostside-runner/`, `/opt/hostside-gateway/` | root:root | 0755 | directories |
| `/opt/hostside/hostsided` | root:root | 0755 | `target/release/hostsided` |
| `/opt/hostside/hostside-check` | root:root | 0755 | `target/release/hostside-check`; the three configs against each other, as root at the end of an install and in `--check` |
| `/opt/hostside-runner/hostside-runner`, `/opt/hostside-runner/hostside-proxy`, `/opt/hostside-runner/hostside-gateway-front` | root:root | 0755 | `target/release/` |
| `/opt/hostside-runner/jailer`, `/opt/hostside-runner/firecracker` | root:root | 0755 | the cache's `jailer-v1.18.0-x86_64`, `firecracker-v1.18.0-x86_64` (`-aarch64` on arm64) |
| `/opt/hostside-gateway/hostside-gateway` | root:root | 0755 | `target/release/hostside-gateway` |
| `/usr/local/bin/hostside` | root:root | 0755 | `target/release/hostside`; the client CLI, see [docs/cli.md](cli.md) |
| `/usr/local/bin/hostside-check` | root:root | 0755 | `target/release/hostside-check` again, so that it is on `PATH`; `scripts/install.sh --check` and the end of an install still run the copy in `/opt/hostside`. Installed, upgraded and removed by the same rules as `/usr/local/bin/hostside` |
| `/usr/local/lib/hostside/` | root:root | 0755 | directory holding the checksum records |
| `/usr/local/lib/hostside/hostside.sha256`, `/usr/local/lib/hostside/hostside-check.sha256` | root:root | 0644 | the checksum records that mark which `/usr/local/bin/hostside` and `/usr/local/bin/hostside-check` this script installed; written via sibling temp + rename; `--uninstall`/`--purge` leave a file that does not match its record alone |
| `/var/lib/hostside-runner/` | root:root | 0700 | directory |
| `/var/lib/hostside-runner/images/` | root:root | 0755 | directory |
| `/var/lib/hostside-runner/images/vmlinux-6.18.62`, `/var/lib/hostside-runner/images/sandbox-base.ext4` | root:root | 0444 | the cache's kernel, `image/out/`; copied sparse |
| `/etc/systemd/system/hostsided.service`, `hostside-runner.service`, `hostside-gateway.service` | root:root | 0644 | `deploy/`, as they are |
| `/etc/tmpfiles.d/hostside.conf` | root:root | 0644 | `deploy/hostside.tmpfiles.conf`: `/run/hostside` alone |
| `/etc/tmpfiles.d/hostside-gateway.conf` | root:root | 0644 | `deploy/hostside-gateway.tmpfiles.conf`: `/run/hostside-gateway` alone |
| `/run/hostside` | root:root | 0755 | `systemd-tmpfiles --create` on the two above |
| `/run/hostside-gateway` | hostside-gateway:hostside-gateway | 0755 | the same |
| `/etc/hostside/` | root:hostside | 0750 | directory, for config.toml and runner.toml |
| `/etc/hostside-gateway/`, `/etc/hostside-gateway/conf.d/` | root:hostside-gateway | 0750 | directories |
| `/etc/hostside-gateway/keys/` | hostside-gateway:hostside-gateway | 0700 | directory |
| `/etc/tmpfiles.d/hostside-clients.conf` | root:root | 0644 | written once, if absent, as a commented template; never replaced |
| `/etc/tmpfiles.d/hostside-gateway-callers.conf` | root:root | 0644 | the same, for host callers of the gateway |

A directory it has to make (`/etc/sysusers.d`, `/etc/systemd/system`,
`/etc/tmpfiles.d`, `/opt`, `/var/lib`, …) is 0755 root:root whatever the
umask; then `systemctl daemon-reload`.

It never touches: a config file, a key or a fragment (`--check` and the
`hostside-check` at the end of an install only read them); an existing directory's owner or mode,
except `/var/lib/hostside-runner`, which the installer sets to root:root 0700 even when it
already exists, to protect guest disks and satisfy the runner's state directory check;
`/var/lib/hostside` and `/var/lib/hostside-gateway`, which the units'
`StateDirectory=` makes, 0700, at the first start; everything in
`/var/lib/hostside-runner` but the two files it replaces there,
`images/vmlinux-6.18.62` and `images/sandbox-base.ext4`: `vms/`, `jail/`,
and any other file in `images/`, a bundle's (`bundles` in runner.toml);
`/run/hostside-runner` (the runner unit's `RuntimeDirectory=`); the two operator
tmpfiles files once they exist; a unit's drop-in directory; a client's user
or group. It enables, starts, stops and restarts nothing.

`--root DIR` stages all of it under `DIR` as if `/`: paths are prefixed,
users and groups are read from `DIR/etc/passwd` and `DIR/etc/group`,
`systemd-sysusers` and `systemd-tmpfiles` get `--root`, and
`--uninstall --purge` gives `userdel` and `groupdel` `--prefix` (the same
`DIR`, made absolute); `systemctl` is not run, and neither is
`hostside-check`, which judges the configs against the live host (a line
says so when the broker's config is staged; `--check` on the host, once
`DIR` is its `/`, runs it). Every path its summaries name
is the staged one, under `DIR`; the commands in them are the host's, to be
run once `DIR` is its `/` (`sudo systemd-tmpfiles --create
/etc/tmpfiles.d/hostside-clients.conf`, never a path under `DIR`),
and one line says so. `--cache DIR` names another
kernel and Firecracker cache. Without it the script takes
`$XDG_CACHE_HOME/hostside/` when `XDG_CACHE_HOME` is set in its own
environment, else the `.cache/hostside/` of `SUDO_USER`'s home (the
user under whose `sudo` it runs), else of `$HOME` (`/root/` in a root
shell). `sudo`'s `env_reset` drops `XDG_CACHE_HOME` as a rule, so a fetch
made with `XDG_CACHE_HOME` set is found only through `--cache`; the
script's error names the directory it looked in.

## 3. Upgrading

**From a release:** run the one line again. It installs the latest release over
the one you have, keeps your configs and your kept sandboxes, and restarts nothing.
Then restart the services, which ends every running sandbox: the installer's last
lines name the command. By hand, it is the new download's `sudo ./scripts/install.sh`.

**From a checkout:** build again (§1's three commands) and run `sudo scripts/install.sh` once
more. `image/fetch-kernel.sh` fetches nothing while the cache holds the
kernel and Firecracker: it downloads only what is missing or fails its
check. `image/build.sh` can be skipped only while `image/` and the guest
agent's and its helpers' sources (`crates/agent`: `hostside-agent`,
`git-remote-cap`, `hostside-gateway-relay`; and `crates/cap-mcp`:
`hostside-cap-mcp`) are as they were when
`image/out/sandbox-base.ext4` was built, for it compiles them into
the image: an image kept across a change to them is installed as it is,
and every new guest runs the old agent, or, if the agent now speaks
another protocol version, is ended at its boot (docs/engine.md, *The
version*). The runner logs the image's stamp (`build=…`) at each guest's
ready, so the journal says which image ran. Replaced: the binaries, the kernel,
the image, the units, the sysusers snippet and the two project tmpfiles
snippets; `daemon-reload` is done, and all of it is on the disk when the
script says it is done (HS-281). Kept: every config, key and fragment,
the two operator tmpfiles files, the state directories and their
contents, the users and the uids they were given. Nothing is restarted:
a running service keeps its old binary until `sudo systemctl restart`
names it, a stopped one starts at the same command, and a restart of
`hostside-runner` ends every guest: it halts each first, so that a kept
workspace holds what was written, but a runner of 0.3.0 or earlier does not, so
before upgrading from one, `hostside stop` the sandboxes you keep. Run `--check`
first, and start no sandbox between the install and the restart: the image is
already the new one and the runner still the old one. A unit is replaced as `deploy/` has it, so an edit
made in `/etc/systemd/system/<unit>.service` is lost at the next install:
change one by a drop-in, `sudo systemctl edit <unit>`, which the script
never touches. Rolling back is the earlier build, installed the same way, its guest image
included: a runner of 0.3 does not boot the image of 0.4.0. Before going back
to 0.3.0 or earlier, `hostside stop` the sandboxes you keep too, and start none
until the restart is done: the install puts the old unit back first, and under
it the restart cuts the guests off as before.

**The summary of such a run.** The script knows it by what is there before
it starts: a unit, a binary, the kernel or the image, a snippet, or a
config file. It then ends with this summary instead of the first
install's, under one of three headings. `Upgraded an existing install (found:
<the first of those>)` when a unit was there. `Installed over a kept
configuration (found: …)` when none was but a config file was: after an
`--uninstall`, which leaves the kernel, the image, the configs and the
operator tmpfiles files, or over configs written by hand before a first
install. `Installed over files left from an earlier install (found: …)`
when neither was but a project file was: the kernel and the image that an
`--uninstall` kept before any config was written, or a binary or a snippet
left over. No configuration is kept then, so the first install's *Write
your configs* step follows. Under the last two headings it is no upgrade:
the units are new to systemd and none is enabled. The lines under the
three headings are the same:

- `Replaced:` the groups of files that were there (the ten binaries, the
  kernel file, the guest image, the three units, the sysusers snippet and
  the two program tmpfiles files), each for itself; after an `--uninstall`,
  `Replaced: the kernel file and the guest image.` and `Installed anew
  (absent before):` the rest. Over configs alone, `Replaced: nothing, as
  none of the project's files was there; all of them are installed anew.`
  When `/usr/local/bin/hostside` or `/usr/local/bin/hostside-check` is a
  foreign binary (one the script does not own and whose content does not
  match) the `Installed anew` line does not count it: the binary is listed in
  `Kept, untouched:` as `(not this script's install)`, and a one-line notice
  says the path was left during the run.
- `Kept, untouched:`, a list of what was there: everything under the config
directories that exist (`configs, fragments, keys`), the operator tmpfiles
files that exist (`yours, never replaced`), and everything under each state
directory that exists, but the kernel file and the guest image under
  `/var/lib/hostside-runner`. A foreign `/usr/local/bin/hostside` or
  `/usr/local/bin/hostside-check` is listed here as `(not this script's install)`.
- `Created now:`, a list of what the run made that is not the project's
  own: an operator tmpfiles file that was absent (`a commented template,
  never to be replaced`), a config directory that was absent (empty: no
  config file is written). Both lists name a path only as it is: nothing
  under `Kept` was absent, nothing under `Created now` was there.
- `The script enables, starts and restarts nothing.`, then `systemctl
daemon-reload was run (N of the 3 units changed)`; with `--root DIR` the
  line says `daemon-reload` is left to the host.
- `Next:` `--check` (`Validate the configs against the new binaries`),
  preceded by the first install's *Write your configs* step when no config
  file exists (a re-run before they are written, which the third heading
  always is). Then the step that fits
  the units, which nothing has enabled or restarted yet. The script asks
  `systemctl is-enabled` for the three units on a live `/`, and reads their
  links in `DIR/etc/systemd/system/multi-user.target.wants/` under
  `--root DIR` (each unit is `WantedBy=multi-user.target`). For the enabled
  ones, `sudo systemctl restart <units>`: a stopped one starts, and a
  restart of `hostside-runner` ends every guest. For the others, `sudo systemctl
  enable --now <units>`, in the first install's two forms when the gateway
  is among them: `Not enabled: hostside-gateway. …` when some are enabled, `None of
  the three units is enabled. …` after an `--uninstall`, which disabled
  them. (Without `systemctl` to ask, as on the live `/` of a host without
  systemd, where only a `--dry-run` runs, it prints both forms of each.)

### The names of before 0.3

The project was called sandbox-broker, with `sb-runner` and `sb-cap` for
the runner and the gateway. This release reads none of those names.

**Coming from before 0.3.** A host that never moved to the hostside names
is refused before anything changes. What says so is an old unit, program or
snippet that is a file and not a link (even beside its new one), an old user
without its new one, an old `/etc` or `/var/lib` directory without its new
one, or `/var/lib/hostside-migrate.state` from a move that did not finish.
Install the last 0.3.x release, run its `scripts/install.sh --migrate`
(its `docs/install.md` says what that does; it ends every guest), and then
install this one.

**What to change first.** An upgrade looks for your files that still use an
old name, and refuses, listing each file and line, before it changes
anything:

- in `/etc/hostside*/`, every `*.toml`: an old path, an old user or group
  name as the value of a `uid`, `gid`, `user` or `group` key, and, in the
  broker's `config.toml`, `[agents.<name>]` (now `[clients.<name>]`) and
  `share_agent_uid` (now `share_client_uid`);
- in `/etc/tmpfiles.d/*.conf`: an old path, or an old name as a line's user
  or group;
- in the units and drop-ins of `/etc/systemd/system`: an old path, an old
  name in `User=`, `Group=`, `SupplementaryGroups=`, `SocketUser=` or
  `SocketGroup=`, an old unit name in a dependency such as `Requires=` or
  `After=`, and a drop-in directory of an old unit name
  (`sandbox-broker.service.d`).

| old | new |
|---|---|
| `/etc/sandbox-broker`, `/etc/sb-cap` | `/etc/hostside`, `/etc/hostside-gateway` |
| `/var/lib/sandbox-broker`, `/var/lib/sb-runner`, `/var/lib/sb-cap` | `/var/lib/hostside`, `/var/lib/hostside-runner`, `/var/lib/hostside-gateway` |
| `/run/sandbox-broker`, `/run/sb-runner`, `/run/sb-cap` | `/run/hostside`, `/run/hostside-runner`, `/run/hostside-gateway` |
| `/opt/sandbox-broker`, `/opt/sb-runner`, `/opt/sb-cap` | `/opt/hostside`, `/opt/hostside-runner`, `/opt/hostside-gateway` |
| the programs `sandbox-broker`, `sb-runner`, `sb-proxy`, `sb-cap-front`, `sb-cap` | `hostsided`, `hostside-runner`, `hostside-proxy`, `hostside-gateway-front`, `hostside-gateway` |
| the users and groups `sandbox-broker`, `sb-cap` | `hostside`, `hostside-gateway` |
| `sandbox-broker.service`, `sb-runner.service`, `sb-cap.service` | `hostsided.service`, `hostside-runner.service`, `hostside-gateway.service` |

Comments do not count. Two kinds of use do no harm and are only noted: a
path a systemd path setting marks optional with a leading `-` (such as
`InaccessiblePaths=-/run/sandbox-broker`), and anything in a unit that is
disabled and not running. `--dry-run` and `--check` print the same lists
and change nothing. The script reads only the places above: a script, a
cron job or a dashboard of yours that uses an old name is yours to find.

**What an upgrade removes** from a host that `--migrate` moved, once the
new files are in, saying each thing:

- the links at the old paths, program names and unit names, each only while
  it points where `--migrate` pointed it;
- `/etc/tmpfiles.d/hostside-compat.conf`, only while its lines are the ones
  hostside shipped (comments aside);
- the second names `sandbox-broker` and `sb-cap` of the users and groups,
  each only while its uid or gid is that of `hostside` or
  `hostside-gateway`. The name alone goes: the users, their groups, their
  home directories and every file stay. The services may be running.

**What it leaves alone**, and names: anything else at an old path (another
link, a directory or a file of yours), an edited
`hostside-compat.conf`, a user or group with an old name and another id,
and an old group that has members, who reach the new group's files through
it (add them to the new group, take them out of the old one, and run the
install again). Nothing is removed recursively. A run that stopped part way
is finished by running it again.

## 4. Uninstalling

```sh
sudo scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]
```

`--uninstall` stops and disables `hostsided`, `hostside-gateway`, then
`hostside-runner`: stopping `hostside-runner` ends every guest. It halts them, and
the unit leaves nothing of its control group running (`KillMode=mixed`), the
guests' proxies among it. It then removes the ten binaries,
the `/opt` directories once empty, the three units,
`/etc/tmpfiles.d/hostside.conf`,
`/etc/tmpfiles.d/hostside-gateway.conf`, the sysusers snippet and the empty
`/usr/local/lib/hostside` directory, and reloads systemd.
`/usr/local/bin/hostside` and `/usr/local/bin/hostside-check` are each removed
only when its checksum matches its record, `/usr/local/lib/hostside/hostside.sha256`
and `/usr/local/lib/hostside/hostside-check.sha256`: a foreign binary
(one the script did not install, or that differs from the record) is left
alone, and the path is listed under `Kept (re-run with --uninstall --purge
to remove):` as `(foreign binary)`; with `--purge`, under `Kept (foreign
binary, left alone):`. With `--verbose` a bare line `(foreign binary,
left alone)` is also printed before the lists. The same check is applied
by `--purge` and in `--dry-run`, so the three agree.
It keeps `/etc/hostside` and `/etc/hostside-gateway` (configs,
fragments, keys), the two operator tmpfiles files, `/var/lib/hostside-runner`
(the kernel, the image, every guest's disk and record),
`/var/lib/hostside`, `/var/lib/hostside-gateway`, the two `/run` directories
the tmpfiles snippets make (`hostside`, `hostside-gateway`), and the users and
groups `hostside` and `hostside-gateway`; it lists them under `Kept (re-run
with --uninstall --purge to remove)`. `/etc/sysusers.d`, which the install
made if the host had none (a fresh Ubuntu cloud image has none), stays.
`/run/hostside-runner` is in no list: it is the runner unit's `RuntimeDirectory=`,
which systemd removes when the unit stops, so the script neither keeps
nor deletes it, and says so in one line, the same in `--dry-run`,
`--uninstall` and `--purge` while `hostside-runner.service` is there to stop
(after an `--uninstall` it is gone, so a `--purge` after that does not say
it again). What was already absent is one line, `N paths
were already absent (--verbose lists them).`, with `N units`, `N users` and
`N groups` added when there were any; `--verbose` prints the list instead,
under `Not found (already absent):`. `--verbose` is `--uninstall`'s alone:
with an install or `--check` the script exits 2. `--dry-run` prints the
lists the real run prints right after it on the same state (`Kept (…)`
with its `(not empty)` entries, the `--purge` plan, `Kept (not empty):`):
it removes nothing, so it judges each directory by what would be left in
it once the managed files are gone.

Neither touches what is in your home: the downloads in `~/.local/share/hostside` (the one
line's) and the kernel, Firecracker and Ubuntu files in `~/.cache/hostside` (about 200 MB).
Delete those yourself, after the uninstall, which runs from the first.

`--purge` also deletes everything in that list and the two users with
their groups (`userdel`, `groupdel`), and the `/opt` directories and
`/etc/sysusers.d` themselves once nothing but what it deletes is in them:
a directory with anything else in it (another package's snippet, an
operator's file) stays, listed under `Kept (not empty):`. It prints the
whole list first (`The following will be permanently deleted:`): what
will be deleted, so such a directory is not in it, as `(if empty)`, and
when nothing is left to delete the list is not printed and nothing is
asked (an empty stdin is no refusal then). It stops or deletes
nothing until `yes` is typed, exactly. The prompt is written to a
`/dev/tty` the script can open, and the answer read from it; without one
(no controlling terminal: `cron`, a unit, `ssh` without a tty, a container
without `-t`) the prompt goes to stderr and the answer is read from stdin,
so `echo yes | sudo scripts/install.sh --uninstall --purge` answers it
there (from a terminal the answer is typed at the prompt, whatever stdin
holds) and an empty stdin aborts (`Aborted; nothing was deleted.`, exit
1), on a line of its own: the prompt's line is ended once the answer is
read, also at a terminal (Ctrl-D there echoes nothing, so the script ends
that line itself). Nothing is asked when
the list is empty or with `--dry-run`; `--yes` skips the prompt. A symlink
is removed as a link only, its target kept; a deletion that fails is
reported (`Failed to remove:`, on stderr), the rest still done and the
exit nonzero, so a re-run finishes. A client's user and group are never
touched.

## 5. What this page does not cover

- TLS: none of the three listens on TCP; the gateway's own TLS to its upstreams, and `ca_file`, are docs/cap.md's.
- The gateway's credentials: how a key or a token is made (docs/cap.md); here only the files' modes.
- Sizing: `MemoryMax=` and `mem_budget_mib` (docs/config-map.md, *Capacity*); the guest disks and the state filesystem's size (§1's warning; config-map.md's `disks_max_bytes` row). Values on a live host can differ from `deploy/`'s. Backups: no source says what to keep.
- The control socket, bundles, tools, `conf.d` fragments, metrics scraping, a host firewall; a client's own unit and the drop-in that hides the other clients' sockets.
- Enabling cgroups v2; who may open `/dev/kvm`; which glibc the host needs for the dynamic broker (not stated).
- `SystemCallFilter=` and `MemoryDenyWriteExecute=` on the runner's unit: left for a live trial (deploy/hostside-runner.service; docs/runner.md).
