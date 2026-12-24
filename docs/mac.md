# From a Mac

*Sandboxes run on a Linux host. `hostside`, the command-line client, also
builds on macOS, so a Mac can be where the work starts: `up`, `run`,
`shell`, `cp` and `git fetch` there, the sandbox on the host.*

You need a host with hostside installed ([install.md](install.md)) and an SSH
login on it as the client's user. The host may be x86-64 or arm64, whatever
the Mac is.

## Install the client

From source, for now: there is no Mac download. It takes Rust
([rustup.rs](https://rustup.rs)) and Apple's command line tools
(`xcode-select --install`), which bring `git` too.

```sh
cargo install --locked --git https://github.com/storkme/hostside --tag vX.Y.Z hostside --bin hostside
hostside --version
```

`vX.Y.Z` is a [release](https://github.com/storkme/hostside/releases) **later
than 0.4.0**. The client of 0.4.0 and before refuses every key file and approval
on a Mac. Through a forwarded
socket the host may be older: 0.3.0 has been used.

## Connect

**`ssh://` is in the release after 0.4.0**, and both machines need it. With 0.4.0 on
the host, use a [forward](remote.md#with-a-forward-instead).

```sh
export HOSTSIDE_SOCK=ssh://proj@box.example.com
hostside status
```

`proj` is the client's user on the host, whatever your name on the Mac. This uses
your own ssh config, keys and `known_hosts`, and the host needs `hostside` on its
`PATH`. [remote.md](remote.md) says how it works, and what to do for a host
whose `hostside` is too old for it.

With neither `--sock` nor `$HOSTSIDE_SOCK`, `hostside` on a Mac looks at
`~/.hostside/api.sock`: the place for a socket forwarded from a host or from a
virtual machine on the Mac. The entry may be a link to a socket elsewhere. It is refused
when it, its directory or what the link leads to belongs to another user,
when the directory's mode lets others write in it, and when the program listening on it
runs as another user (root apart).

## Work, close the lid, fetch

```sh
box=$(hostside up)
id=$(hostside run "$box" --detach -- claude -p "Fix the failing test and commit it." --dangerously-skip-permissions)
```

The agent needs its recipe first: [agents.md](agents.md). It now runs on the
host, and the Mac may sleep or change network. When you are back:

```sh
hostside logs "$box" "$id"
hostside git fetch "$box"
```

What a dropped link ends and what it does not is in
[remote.md](remote.md), *When the link drops, or the laptop sleeps*. The
sandbox stops at the end of its session, so ask for one as long as the work.

## What differs on a Mac

- **A socket's path is short.** macOS takes at most 103 bytes, so a socket
  deep in a directory tree cannot be connected to. `~/.hostside/api.sock` fits.
- **`.DS_Store`.** A recipe's directory is read whole, hidden files included.
  Finder leaves a `.DS_Store` in a directory it has shown, which changes the
  environment's digest, so a build is run again. Delete it from
  `.hostside/env`; ignoring it in git does not keep it out.
- **A workspace does not move between architectures.** `hostside export` from
  an arm64 host does not import on an x86-64 one. Bring the work with git, and
  let `hostside up` build the environment again there ([moving.md](moving.md), *What goes*).

## What was run, and what was not

- **On Linux, through an SSH server on the machine's own loopback:** every
  step above but the install, through a forwarded socket and with a
  script that commits as the agent.
- **On a Mac** (macOS 27.3, Apple silicon), the client built from source: its own
  tests; and against a Linux virtual machine on that Mac, by `ssh://` address and
  through a socket forwarded to `~/.hostside/api.sock`: `new`, `run`, `shell`, `cp`, `git
  push` and `git fetch`, `up`, `stop`, `resume`, `export`, `import`, `forward` and `rm`.
- **Not run:** from a Mac to a host on another machine.

## Sandboxes on the Mac itself

*Not released: there is no Mac download, and what is here may still change. It has run on one Mac, an M4
with macOS 27.3.*

The broker, the runner and the sandboxes can also run on a Mac with Apple silicon, with no Linux host
([runner.md](runner.md#on-a-mac) says how a guest is held there). `scripts/mac/install.sh` installs them
from a package, which you make yourself.

**Make the package.** The host programs are built on the Mac, the guest's six and `guest_net` on any machine
with the pinned Rust and its `aarch64-unknown-linux-musl` target. Build all of them from one
commit. `package.sh` checks that of the host programs and the agent; `image_build`, `guest_net` and the
guest's other programs do not say what they were built from, so nothing notices an old one.

```sh
c=$(git rev-parse --short=7 HEAD)
# the guest's programs
export RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" T=aarch64-unknown-linux-musl
HOSTSIDE_AGENT_BUILD=$c cargo build --release --locked -p hostside-agent -p hostside-cap-mcp --target $T
cargo build --release --locked -p hostside --bin hostside-pty --target $T
cargo build --release --locked -p hostside-image-build --bin guest_net --target $T
unset RUSTFLAGS
# on the Mac
HOSTSIDE_BUILD_COMMIT=$c cargo build --release --locked -p hostsided -p hostside -p hostside-runner -p hostside-proxy -p hostside-gateway -p hostside-gateway-front -p hostside-vm
cargo build --release --locked -p hostside-image-build --bin image_build
```

`scripts/mac/package.sh OUTDIR` then packs them; its first lines name what it takes from the environment.

**Install.** Unpack the package in a directory of your own, under no directory that another user can write in
(they could swap it while it is read, and what it holds runs as root), and in it:

| | |
|---|---|
| `sudo ./scripts/install.sh --starter` | installs, writes a small config for the user who ran `sudo`, and starts it. It fetches about 500 MB and took about 100 s |
| `sudo ./scripts/install.sh` | from a newer package: updates the programs, and the guest image when its recipe changed. It refuses while sandboxes run, unless `--yes`. If the new version does not start, the one before is put back; if the new one cannot be stopped either, the one before stays in `/opt/hostside.stage` and the installer says so |
| `sudo ./scripts/install.sh --uninstall` | removes the programs, the services and the image; config and workspaces stay |
| `sudo ./scripts/install.sh --uninstall --purge` | those too, after a typed `yes` |

`--without rust` leaves the Rust toolchain out of the guest image (about 570 MB), and `--verbose` shows all
the output. `/opt/hostside/install.sh` is a copy, for `--uninstall` without the package.

**What it puts on the Mac**

| | |
|---|---|
| `/opt/hostside`, and the link `/usr/local/bin/hostside` | the programs. Something else at `/opt/hostside` is refused; something else at the link's place is left alone, and the installer says so |
| `/etc/hostside` | `config.toml` and `runner.toml`, yours once written |
| `/private/var/db/hostside` | the broker's database, the guest image, the sandboxes' disks. Kept out of Time Machine, so **a kept workspace is in no backup** |
| `/etc/hostside-gateway` | the capability gateway's `config.toml`, yours once written, and `keys/`, for a key that every sandbox may use through it. It is the gateway's account's alone: the installer makes it empty and reads nothing in it, `--uninstall` keeps it, and `--purge` lists it and deletes it |
| `/private/var/log/hostside`, `/private/var/log/hostside-install.*` | the services' logs; and one log for each run of the installer, root's alone, which `--purge` leaves |
| `/Library/LaunchDaemons/dev.hostside.runner.plist`, `dev.hostside.broker.plist`, `dev.hostside.gateway.plist` | the three services: the runner is root, the broker `_hostside`, the gateway `_hostside-gateway` ([cap.md](cap.md#on-a-mac) says what holds it). They start with the Mac |
| the users and groups `_hostside` and `_hostside-gateway` | hidden, with no login. An account of either name which the installer did not make is refused, and never deleted |
| `~/.hostside/api.sock` | a link to your socket, which is yours alone (0600). If something else is there, it is left alone and the installer prints the `HOSTSIDE_SOCK` to set |

Guests, their proxies and their capability fronts run under uids from 900000, 910000 and 920000, which are no
accounts.

**A key a sandbox may use and never sees.** As on Linux, list the service in
`~/.config/hostside/capabilities.toml` ([capabilities-file.md](capabilities-file.md)). It is reached through the
gateway, over https and at public addresses alone.

**An install from before the gateway** has none, and an update adds none by itself, for it never edits a config.
To have one, make the directory (`sudo mkdir -m 755 /etc/hostside-gateway`) and write `config.toml` in it, as root:

```toml
db_path = "/private/var/db/hostside/gateway/audit.db"
conf_dir = "/etc/hostside-gateway/conf.d"

[listen]
front_sock = "/private/var/db/hostside/run/gateway/front.sock"
register_sock = "/private/var/db/hostside/run/gateway/register.sock"
runner_uid = "root"
```

put these lines in `/etc/hostside/runner.toml`, above its `[limits]`:

```toml
cap_service_uid = "_hostside-gateway"
cap_uid_base = 920000
cap_front_sock = "/private/var/db/hostside/run/gateway/front.sock"
cap_register_sock = "/private/var/db/hostside/run/gateway/register.sock"
```

and run the update. It makes the account, the directories and the service.

**What it does not do**

- The capability gateway as a service has run on a hosted Mac alone, without a guest. By hand, a guest's call through it has.
- It installs for one person. An update refuses a config with more than one client.
- A package that a browser fetched is refused: macOS runs no program so marked unless a paid Apple account signed it. Fetch it with `curl`.
- It installs and updates on macOS 27 only, and refuses any other major version: what confines a sandbox lists the
  system calls that macOS makes, as seen on 27.3. On another 27 it says that this one was not tried. After a macOS
  update, sandboxes may not start until hostside is changed for it; `--uninstall` works on any version.
- Not tried: a start with FileVault on, sleep, a logout, two people on one Mac.
