# Using a host from another machine

*The broker listens on Unix sockets and nowhere else, and a client's socket
is its identity ([README.md](../README.md), *Identity is the listener*). To
use a host from another machine, forward the client's socket over SSH. No
port of hostside's is opened, the host's config does not change, and the
only way in is an SSH login as the client's user.*

## The forward

On the other machine, with `hostside` installed there ([cli.md](cli.md),
*Install*):

```sh
ssh -N \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes \
    -L "$XDG_RUNTIME_DIR/hostside.sock:/run/hostside/proj/api.sock" proj@box.example.com
```

It stays in the foreground. In another terminal:

```sh
export HOSTSIDE_SOCK=$XDG_RUNTIME_DIR/hostside.sock
hostside status
```

`proj` is the Linux user the client's socket is for, and
`/run/hostside/proj/api.sock` is that client's `listen` path in the broker's
config. What each option is for:

| option | why |
|---|---|
| `ServerAliveInterval=30`, `ServerAliveCountMax=3` | ssh asks the host every 30 s whether it is there, and exits after three unanswered asks. Without them a link that has gone silent keeps a forward that carries nothing. |
| `ExitOnForwardFailure=yes` | ssh exits if it cannot make the local socket, where it would otherwise stay up without one. |
| `StreamLocalBindUnlink=yes` | ssh removes a socket file an earlier ssh left at that path before it makes its own. |

ssh makes the local socket with mode 0600. Leave it so, and keep it in a
directory of your own: whoever can connect to that file is the client.

The host needs nothing new: an SSH login for the client's user, and an sshd
that allows socket forwarding (`AllowStreamLocalForwarding`, which is on
unless it was turned off). Whatever that sshd accepts as a login for the
client's user is a way in as the client: a key, and a password too where the
host allows them. If keys are meant to be the only way, turn password logins
off there (`PasswordAuthentication no`).

## Who you are on the host

The broker lets only the client's configured uid connect, and it reads that
uid from the connection. Through a forward, the connection is made on the
host by sshd, as the user you logged in as. So log in as the client's user:
a login as anyone else is refused at the socket.

Everyone who can log in as that user is the same client. hostside does not
tell them apart: they see the same sandboxes and environments, spend the
same budget and hold the same grants, and its records name the client, not
the person. Two people on one project are two lines in that user's
`authorized_keys`, and taking a line out takes that person's way in away.
A sandbox one of them left running is there for the other, files and warm
build included.

## What works through it

Everything `hostside` does is a request on that one socket, the shell's and
the forward's byte streams among them. These have been run through a forward:
`status`, `new`, `ls`, `run`, `shell`, `cp` in both directions, `forward`,
`stop`, `resume`, `grants`, `network`, `git push`, `git fetch` and
`environment build`.

- `hostside forward` listens on the machine `hostside` runs on. A service in
  a sandbox on the host appears on your own loopback.
- A program of your own that speaks the API ([SPEC.md](../SPEC.md)) takes
  the same socket path.
- A call costs the SSH connection's round trip on top of its own time. From
  a desktop to a cloud box in the same country, `hostside status` took
  0.15 s.

## Keeping it up

A forward that has ended leaves its socket file behind. The path is still
there, nothing listens on it, and every command fails. `hostside` says which
case it found:

```
hostside: cannot connect to the broker at /run/user/1000/hostside.sock: Connection refused (os error 111) (pass --sock PATH or set HOSTSIDE_SOCK)
  nothing is listening on this socket: if it is forwarded over SSH, the tunnel may have ended (start it again); on the host itself, check that hostsided is running
```

A forward started by hand is restarted by nothing, and ours have ended
unnoticed: three in one day of use, the cause not found. Run it under
something that starts it again. A systemd user unit does:

```ini
# ~/.config/systemd/user/hostside-tunnel.service
[Unit]
Description=SSH forward of a hostside client's socket

[Service]
ExecStart=/usr/bin/ssh -N \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes \
    -L %t/hostside.sock:/run/hostside/proj/api.sock proj@box.example.com
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now hostside-tunnel
export HOSTSIDE_SOCK=$XDG_RUNTIME_DIR/hostside.sock
```

`%t` is the user's runtime directory, `$XDG_RUNTIME_DIR`. The unit has no
terminal to ask on, so the key must work without a passphrase prompt and the
host's key must already be in `known_hosts`: log in once by hand first.

With the unit, both ways a forward ends are covered. When the ssh process
dies, systemd starts another after `RestartSec`, and that one replaces the
socket file. When the link goes silent, ssh exits after its three unanswered
asks (90 s with the options above) and is started again the same way.

## A TLS front

We have not run this; it is here for what it would have to do. The broker
speaks HTTP/1.1 on the socket, so a reverse proxy that terminates TLS could
stand in front of it for programs that speak the API. `hostside` itself
takes a socket path and nothing else.

- **It must run as the client's uid.** The broker sees the proxy as the
  caller, and refuses any other uid.
- **It must demand a client certificate, and accept only the callers you
  mean.** There is no token: without a certificate anyone who reaches the
  port is the client, and with one, so is anyone whose certificate it
  accepts.
- It must pass HTTP upgrades through: `POST /v1/sandboxes/{name}/stream`
  answers 101 and carries raw bytes both ways ([SPEC.md](../SPEC.md),
  *Stream*).

## What was run, and what was not

- **A cloud box** (nested virtualization), used from a desktop for a day
  through hand-started forwards, by two keys into one user: `status`, `new`,
  `ls`, `run`, `resume`, `grants`, `network`, `git push`, `git fetch` and
  `environment build`.
- **One machine through an SSH server on its loopback**, the forward under a
  transient systemd user unit with the options above: `status`, `new`,
  `run`, `cp` both ways, `shell`, `forward` and `stop`. With the ssh process
  killed, the socket file stayed, `hostside` printed `Connection refused`,
  and the unit had the forward working again after `RestartSec`. With the
  server's side of the session frozen and `ServerAliveInterval=5`, ssh gave
  up after 15 s and was started again.
- **Not run:** the unit file above from disk (`systemd-analyze verify`
  passes it, and the same options ran as a transient unit); a Mac as the
  other machine (`hostside` compiles for macOS and has not been run there);
  the TLS front.
