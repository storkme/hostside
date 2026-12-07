# Install: from a checkout to a running host

*`scripts/install.sh` replaces the hand steps for installing the broker from
a checkout. Each of its summaries names only what the run found, kept or
made. `scripts/test_install.sh` exercises it in a throwaway Debian
container, against a staging root (`--root`) and against a live `/` with a
stub `systemctl` and fake built files: its calls to systemctl are checked
for their order and count, not against systemd, and each `--dry-run` is
checked against the real run right after it. It has also been run step by step through this page on a fresh
Ubuntu 24.04 VM: install, `--check`, enable, a sandbox, an upgrade,
`--uninstall`, `--purge` and a fresh install.*

**Status:** the script is new. Report problems as issues.

## 1. The short path

**What you need.** To build, README's *Requirements*: Docker; Rust stable
with the musl target (`rustup target add x86_64-unknown-linux-musl`);
`curl`, `sha256sum`, `sed`, `grep`, `tar`, `strip`, `taskset`, `git`; network
to `s3.amazonaws.com`, `github.com` and the image's docker build; about
9 GB in all. To run: Linux x86-64 with KVM (`/dev/kvm`) and cgroups v2,
booted with systemd, `setpriv` for `--check`, and root. A guest's vsock
needs nothing on the host: it is Firecracker's own device over a Unix
socket in the guest's jail, and guests boot and run with `vhost_vsock`,
`vsock` and `vhost` all unloaded. The script checks for neither of the
first two, and neither does `--check`: the operator confirms them, one
command each (a `c` first in `ls`'s mode is a character device; `stat`
prints `cgroup2fs` for v2 alone, `tmpfs` for v1's layout or a hybrid one):

```sh
ls -l /dev/kvm               # a character device: kvm is loaded (the jailer makes the jail's own node)
stat -fc %T /sys/fs/cgroup   # cgroup2fs: the runner refuses to start on anything else
```

What the script does check, and names, is what it needs to run: root;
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
git clone https://github.com/storkme/hostside.git
cd hostside
image/fetch-kernel.sh            # the kernel and Firecracker into ~/.cache/sandbox-broker/ ($XDG_CACHE_HOME/sandbox-broker/ when set)
image/build.sh                   # image/out/sandbox-base.ext4 (builds the guest's agent too; needs git)
cargo build --release --locked   # the whole workspace, never with -p
```

**Install:** `sudo scripts/install.sh` (`--dry-run` prints each action and
changes nothing): no config is written, nothing is enabled or started.

**Write the configs** ([quickstart.md](quickstart.md), the small files in
[examples/](../examples/); `deploy/` has fuller ones), with the owners and
modes the checks insist on:

```text
/etc/sandbox-broker/config.toml   root:sandbox-broker 0640   the broker's
/etc/sandbox-broker/runner.toml   root:root           0644   the runner's
/etc/sb-cap/config.toml           root:sb-cap         0640   the gateway's, with it only
/etc/sb-cap/keys/*                sb-cap:sb-cap       0400   its credentials, made by hand
```

With capabilities, `cap_service_uid` in runner.toml is `id -u sb-cap`: the
user is given its uid at the first install, by `systemd-sysusers`. The
runner's check also judges the jail's files, the kernel and the image, at
the modes the script gives them; a bundle (`bundles` in runner.toml) is
yours, exactly 0444 (docs/runner.md, *Config*).

**A warning on a small disk.** `deploy/runner.toml` sizes the guest disks
as a whole for a state directory on a filesystem of its own, 110 GiB or
larger: `limits.disks_max_bytes` (100 GiB) and `limits.state_reserve_bytes`
(10 GiB). Where `/var/lib/sb-runner` sits on a smaller one, as on a 40 GB
system disk, `sb-runner`'s check (the first of `--check`'s three) ends with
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

**The client users are yours**: the script makes `sandbox-broker` and
`sb-cap`, never a client. One per client that calls the broker, in this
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
`/etc/tmpfiles.d/sandbox-broker-clients.conf`, which the script wrote once
as a commented template it never replaces: one `d` line per client agent,
with a group that client's uid is in.

```text
d /run/sandbox-broker/<agent>   2750 sandbox-broker <group>  -
```

`/etc/tmpfiles.d/sb-cap-callers.conf`, written once the same way, is for a
host agent that calls the gateway itself (`[host_callers.<name>]` in its config).
It takes two lines per agent: the parent directory, which nothing else
makes (`deploy/sb-cap.tmpfiles.conf` makes `/run/sb-cap` alone), then the
agent's, in the template's form:

```text
d /run/sb-cap/agents          0755 root   root      -
d /run/sb-cap/agents/<agent>  2750 sb-cap <group>   -
```

A client whose jails must not see the broker's other sockets masks
`/run/sandbox-broker` and binds back its own directory: a drop-in on the
client's unit.

**Check, then start** the units you use:

```sh
sudo systemd-tmpfiles --create /etc/tmpfiles.d/sandbox-broker-clients.conf   # once the lines are in
sudo systemd-tmpfiles --create /etc/tmpfiles.d/sb-cap-callers.conf           # the same, with host callers of the gateway
sudo scripts/install.sh --check
sudo systemctl enable --now sb-runner sandbox-broker     # with the gateway: sb-cap sb-runner sandbox-broker
```

`--check` (never with `--root`: the binaries judge paths and users against
the live `/`) runs each program's `--check-config` as its own user: the
runner's as root, the gateway's as `sb-cap` (skipped while
`/etc/sb-cap/config.toml` is absent), the broker's as `sandbox-broker`.
Each judges its own file, starts nothing and says one problem per line; a
pass prints `sb-runner: … is valid`, `ok: N capabilities, N upstreams, N
host agents` and `config OK: …: N agent(s), N runner(s)`. All three pass
before anything starts. A first call, as the client user, is
[quickstart.md](quickstart.md) §1's.

## 2. What the script does

As root, from the checkout. Every file is root's. The project's own files
(the binaries, the kernel, the image, the units, the sysusers snippet, the
two project tmpfiles snippets and the checksum record for hostside) are
replaced on every run, through a sibling temporary file and a rename (the
record's write uses the same `install_upgrade` helper), so a running
service keeps its old file until it is restarted. The two operator tmpfiles
files,
`sandbox-broker-clients.conf` and `sb-cap-callers.conf`, are written once,
if absent, as commented templates, and never replaced. A directory is made
if it is absent, with the owner and the mode below; one that exists keeps
its own.

| path | owner:group | mode | from |
|---|---|---|---|
| `/etc/sysusers.d/sandbox-broker.conf` | root:root | 0644 | `deploy/sandbox-broker.sysusers.conf`, applied with `systemd-sysusers`: the users and groups `sandbox-broker` and `sb-cap`, uids allocated at the first run |
| `/opt/sandbox-broker/`, `/opt/sb-runner/`, `/opt/sb-cap/` | root:root | 0755 | directories |
| `/opt/sandbox-broker/sandbox-broker` | root:root | 0755 | `target/release/sandbox-broker` |
| `/opt/sb-runner/sb-runner`, `/opt/sb-runner/sb-proxy`, `/opt/sb-runner/sb-cap-front` | root:root | 0755 | `target/release/` |
| `/opt/sb-runner/jailer`, `/opt/sb-runner/firecracker` | root:root | 0755 | the cache's `jailer-v1.18.0-x86_64`, `firecracker-v1.18.0-x86_64` |
| `/opt/sb-cap/sb-cap` | root:root | 0755 | `target/release/sb-cap` |
| `/usr/local/bin/hostside` | root:root | 0755 | `target/release/hostside`; the client CLI, see [docs/cli.md](cli.md) |
| `/usr/local/lib/hostside/` | root:root | 0755 | directory holding the checksum record |
| `/usr/local/lib/hostside/hostside.sha256` | root:root | 0644 | the checksum record that marks what this script installed; written via sibling temp + rename; `--uninstall`/`--purge` leave a non-matching hostside alone |
| `/var/lib/sb-runner/` | root:root | 0700 | directory |
| `/var/lib/sb-runner/images/` | root:root | 0755 | directory |
| `/var/lib/sb-runner/images/vmlinux-6.18.62`, `/var/lib/sb-runner/images/sandbox-base.ext4` | root:root | 0444 | the cache's kernel, `image/out/`; copied sparse |
| `/etc/systemd/system/sandbox-broker.service`, `sb-runner.service`, `sb-cap.service` | root:root | 0644 | `deploy/`, as they are |
| `/etc/tmpfiles.d/sandbox-broker.conf` | root:root | 0644 | `deploy/sandbox-broker.tmpfiles.conf`: `/run/sandbox-broker` alone |
| `/etc/tmpfiles.d/sb-cap.conf` | root:root | 0644 | `deploy/sb-cap.tmpfiles.conf`: `/run/sb-cap` alone |
| `/run/sandbox-broker` | root:root | 0755 | `systemd-tmpfiles --create` on the two above |
| `/run/sb-cap` | sb-cap:sb-cap | 0755 | the same |
| `/etc/sandbox-broker/` | root:sandbox-broker | 0750 | directory, for config.toml and runner.toml |
| `/etc/sb-cap/`, `/etc/sb-cap/conf.d/` | root:sb-cap | 0750 | directories |
| `/etc/sb-cap/keys/` | sb-cap:sb-cap | 0700 | directory |
| `/etc/tmpfiles.d/sandbox-broker-clients.conf` | root:root | 0644 | written once, if absent, as a commented template; never replaced |
| `/etc/tmpfiles.d/sb-cap-callers.conf` | root:root | 0644 | the same, for host callers of the gateway |

A directory it has to make (`/etc/sysusers.d`, `/etc/systemd/system`,
`/etc/tmpfiles.d`, `/opt`, `/var/lib`, …) is 0755 root:root whatever the
umask; then `systemctl daemon-reload`.

It never touches: a config file, a key or a fragment (`--check` is the
only thing it runs on them); an existing directory's owner or mode;
`/var/lib/sandbox-broker` and `/var/lib/sb-cap`, which the units'
`StateDirectory=` makes, 0700, at the first start; everything in
`/var/lib/sb-runner` but the two files it replaces there,
`images/vmlinux-6.18.62` and `images/sandbox-base.ext4`: `vms/`, `jail/`,
and any other file in `images/`, a bundle's (`bundles` in runner.toml);
`/run/sb-runner` (the runner unit's `RuntimeDirectory=`); the two operator
tmpfiles files once they exist; a unit's drop-in directory; a client's user
or group. It enables, starts, stops and restarts nothing.

`--root DIR` stages all of it under `DIR` as if `/`: paths are prefixed,
users and groups are read from `DIR/etc/passwd` and `DIR/etc/group`,
`systemd-sysusers` and `systemd-tmpfiles` get `--root`, and
`--uninstall --purge` gives `userdel` and `groupdel` `--prefix` (the same
`DIR`, made absolute); `systemctl` is not run. Every path its summaries name
is the staged one, under `DIR`; the commands in them are the host's, to be
run once `DIR` is its `/` (`sudo systemd-tmpfiles --create
/etc/tmpfiles.d/sandbox-broker-clients.conf`, never a path under `DIR`),
and one line says so. `--cache DIR` names another
kernel and Firecracker cache. Without it the script takes
`$XDG_CACHE_HOME/sandbox-broker/` when `XDG_CACHE_HOME` is set in its own
environment, else the `.cache/sandbox-broker/` of `SUDO_USER`'s home (the
user under whose `sudo` it runs), else of `$HOME` (`/root/` in a root
shell). `sudo`'s `env_reset` drops `XDG_CACHE_HOME` as a rule, so a fetch
made with `XDG_CACHE_HOME` set is found only through `--cache`; the
script's error names the directory it looked in.

## 3. Upgrading

Build again (§1's three commands) and run `sudo scripts/install.sh` once
more. `image/fetch-kernel.sh` fetches nothing while the cache holds the
kernel and Firecracker: it downloads only what is missing or fails its
check. `image/build.sh` can be skipped only while `image/` and the guest
agent's and its two helpers' sources (`crates/agent`: `sb-agent`,
`git-remote-cap`, `sb-cap-relay`) are as they were when
`image/out/sandbox-base.ext4` was built, for it compiles the three into
the image: an image kept across a change to them is installed as it is,
and every new guest runs the old agent, or, if the agent now speaks
another protocol version, is ended at its boot (docs/engine.md, *The
version*). The runner logs the image's stamp (`build=…`) at each guest's
ready, so the journal says which image ran. Replaced: the binaries, the kernel,
the image, the units, the sysusers snippet and the two project tmpfiles
snippets; `daemon-reload` is done. Kept: every config, key and fragment,
the two operator tmpfiles files, the state directories and their
contents, the users and the uids they were given. Nothing is restarted:
a running service keeps its old binary until `sudo systemctl restart`
names it, a stopped one starts at the same command, and a restart of
`sb-runner` ends every guest (`KillMode=control-group`); run `--check`
first. A unit is replaced as `deploy/` has it, so an edit
made in `/etc/systemd/system/<unit>.service` is lost at the next install:
change one by a drop-in, `sudo systemctl edit <unit>`, which the script
never touches. Rolling back is the earlier build, installed the same way.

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

- `Replaced:` the groups of files that were there (the eight binaries, the
  kernel file, the guest image, the three units, the sysusers snippet and
  the two program tmpfiles files), each for itself; after an `--uninstall`,
  `Replaced: the kernel file and the guest image.` and `Installed anew
  (absent before):` the rest. Over configs alone, `Replaced: nothing, as
  none of the project's files was there; all of them are installed anew.`
  When `/usr/local/bin/hostside` is a foreign binary (one the script does
  not own and whose content does not match) the `Installed anew` line does
  not count it: the binary is listed in `Kept, untouched:` as `(not this
  script's install)`, and a one-line notice says the path was left during
  the run.
- `Kept, untouched:`, a list of what was there: everything under the config
directories that exist (`configs, fragments, keys`), the operator tmpfiles
files that exist (`yours, never replaced`), and everything under each state
directory that exists, but the kernel file and the guest image under
  `/var/lib/sb-runner`. A foreign `/usr/local/bin/hostside` is listed
  here as `(not this script's install)`.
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
  restart of `sb-runner` ends every guest. For the others, `sudo systemctl
  enable --now <units>`, in the first install's two forms when the gateway
  is among them: `Not enabled: sb-cap. …` when some are enabled, `None of
  the three units is enabled. …` after an `--uninstall`, which disabled
  them. (Without `systemctl` to ask, as on the live `/` of a host without
  systemd, where only a `--dry-run` runs, it prints both forms of each.)

## 4. Uninstalling

```sh
sudo scripts/install.sh --uninstall [--purge [--yes]] [--verbose] [--root DIR] [--dry-run]
```

`--uninstall` stops and disables `sandbox-broker`, `sb-cap`, then
`sb-runner`: stopping `sb-runner` ends every guest, since its unit kills
the whole control group (`KillMode=control-group`), the guests' proxies
with it. It then removes the eight binaries,
the `/opt` directories once empty, the three units,
`/etc/tmpfiles.d/sandbox-broker.conf`,
`/etc/tmpfiles.d/sb-cap.conf`, the sysusers snippet and the empty
`/usr/local/lib/hostside` directory, and reloads systemd.
`/usr/local/bin/hostside` is removed only when its checksum matches the
record at `/usr/local/lib/hostside/hostside.sha256`: a foreign binary
(one the script did not install, or that differs from the record) is left
alone, and the path is listed under `Kept (re-run with --uninstall --purge
to remove):` as `(foreign binary)`; with `--purge`, under `Kept (foreign
binary, left alone):`. With `--verbose` a bare line `(foreign binary,
left alone)` is also printed before the lists. The same check is applied
by `--purge` and in `--dry-run`, so the three agree.
It keeps `/etc/sandbox-broker` and `/etc/sb-cap` (configs,
fragments, keys), the two operator tmpfiles files, `/var/lib/sb-runner`
(the kernel, the image, every guest's disk and record),
`/var/lib/sandbox-broker`, `/var/lib/sb-cap`, the two `/run` directories
the tmpfiles snippets make (`sandbox-broker`, `sb-cap`), and the users and
groups `sandbox-broker` and `sb-cap`; it lists them under `Kept (re-run
with --uninstall --purge to remove)`. `/etc/sysusers.d`, which the install
made if the host had none (a fresh Ubuntu cloud image has none), stays.
`/run/sb-runner` is in no list: it is the runner unit's `RuntimeDirectory=`,
which systemd removes when the unit stops, so the script neither keeps
nor deletes it, and says so in one line, the same in `--dry-run`,
`--uninstall` and `--purge` while `sb-runner.service` is there to stop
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
- The control socket, bundles, tools, `conf.d` fragments, metrics scraping, a host firewall; a client's own unit and the drop-in that hides the other agents' sockets.
- Enabling cgroups v2; who may open `/dev/kvm`; which glibc the host needs for the dynamic broker (not stated).
- `SystemCallFilter=` and `MemoryDenyWriteExecute=` on the runner's unit: left for a live trial (deploy/sb-runner.service; docs/runner.md).
