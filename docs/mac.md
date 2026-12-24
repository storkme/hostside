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
