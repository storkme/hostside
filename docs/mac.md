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
on a Mac. The host's version may be older than the client's: 0.3.0 has been used.

## Connect

The host's socket, forwarded to `~/.hostside/api.sock`:

```sh
mkdir -p -m 700 ~/.hostside
ssh -N \
    -o ServerAliveInterval=10 -o ServerAliveCountMax=3 \
    -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes \
    -L ~/.hostside/api.sock:/run/hostside/proj/api.sock proj@box.example.com
```

It stays in the foreground. In another terminal:

```sh
hostside status
```

`hostside` on a Mac looks at `~/.hostside/api.sock` when neither `--sock` nor
`$HOSTSIDE_SOCK` names a socket. The entry may be a link to a socket elsewhere. It is refused
when it, its directory or what the link leads to belongs to another user,
when the directory's mode lets others write in it, and when the program listening on it
runs as another user (root apart).
[remote.md](remote.md) says what each ssh option is for, and who you are on
the host: the client is the user you log in as there, whatever your name on
the Mac.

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

If a command says that nothing is listening on the socket, the forward has
ended: start it again. What a dropped link ends and what it does not is in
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
  an arm64 host does not import on an x86-64 one. Bring commits with git, and
  let `hostside up` build the environment again there.

## What was run, and what was not

- **On Linux, through an SSH server on the machine's own loopback:** every
  step above but the install, with the socket named by `$HOSTSIDE_SOCK` and a
  script that commits as the agent.
- **On a Mac** (macOS 27.3, Apple silicon): the client builds from source, and its
  own tests pass, against a broker started by the tests. No command has been run
  from a Mac against a real host.
