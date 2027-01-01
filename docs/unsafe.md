# unsafe: where it is, and where to aim

*This is a working map, not a specification: the code and [docs/](README.md)
are the authority for behaviour. [CONTRIBUTING.md](../CONTRIBUTING.md)'s *The
lints* says what CI enforces; this says where the tree's `unsafe` sits, what of
it can be safe, and the order to take it. It is the reference behind
`scripts/unsafe_ratchet.py` and its budget (`scripts/unsafe-budget`).*

*Counted 2026-12-16 by the ratchet's own rule (`scripts/unsafe_ratchet.py
--count`): **446** `unsafe` sites under `crates/**`, tests included, of which
**233** are outside a test module. The tables below are that count. The same
day the agent's socket setup moved to `std` (14 sites gone, 9 of them outside
tests), so the tree held **432** and that was the budget that day. The budget
is whatever `scripts/unsafe-budget` holds, which is lowered as work lands: it was
375 on 2026-12-17, and raised to 378 on 2026-12-20 for one test helper: three
tests of the build's status (HS-221) need a real pseudo-terminal for stderr, and
`crates/cli/tests/build.rs`'s `pty()` opens one (`openpty`, then each descriptor
wrapped once); 364 on 2026-12-23, when a workspace's export and import came in
with one site of their own; 361 the same day, when four tests that make a FIFO
came to share one helper; and 366 on 2026-12-24, five more for what the proxy and
the gateway front ask of a socket on macOS, where Linux's options for it are not there;
381 the same day, for the proxy's lookup of names over mDNSResponder's socket on a Mac;
386 with the Seatbelt profile and the limits that the proxy and the gateway front put round themselves there;
414 with a Mac's VM helper (`crates/vm`): the system calls it answers itself, the token it gives up and the
ends it makes of itself;
454 with the runner on a Mac (`runner/src/macos.rs`, `helper.rs`): its system calls there, as `linux.rs` has Linux's;
456 with `launchd_socket` in the broker, on a Mac: the call that hands over launchd's socket, and the ownership of
what it returns; 460 with `crates/image-build`, which builds the guest image on a Mac: `geteuid`, the uids and the
descriptor given to the two programs it starts, and the `kill` of a build that hangs;
462 with the gateway's profile test on a Mac (`sysctl`), and the runner's look for an account on its pools' uids (`getpwuid_r`);
465 with the image build on Linux, which ends its VM on HUP, INT and TERM (`signal`)
and, killed outright itself, through a guard that holds the VM's pidfd;
469 with the runner's reload: it ignores SIGHUP from its first line (`signal`), and
`hostside-runner --reload` sends it (`kill`);
470 with the guest's clock, which its agent slews to the host's (`adjtimex`);
474 with the broker's reload: it ignores SIGHUP from its first line (`signal`), and
`hostsided --reload` sends it through a pidfd (`pidfd_open`, the fd's ownership, `pidfd_send_signal`).*

`unsafe` is not a bug to be counted away here: this is a program that forks,
execs, drops capabilities, pivots root, mounts and speaks vsock, and some of it
has no safe Rust surface. The aim is the smallest, best-justified floor that
works — not zero.

## Where it is

The shipped half, by area:

| area | sites | what the unsafe is |
|---|--:|---|
| `runner/src/os.rs`, `runner/src/linux.rs` | ~60 | the system calls: `open`, `stat`, uid/gid (`os.rs`); cgroups, `capset`, pidfds, one thread's credentials (`linux.rs`) |
| `cli/bin/hostside_pty/linux.rs` | ~38 | a pty: `termios`, `ioctl`, `fork` |
| `cli/src/recipe.rs` | ~19 | walking a tree: `open`, `lstat`, `readlink`, `errno` |
| `agent/` (connect, exec, init, files, tarput, vsock, …) | ~56 | the guest's sockets, `openat2`, `fork`/`exec`, `mount`, vsock, ioctls |
| `cli/` (term, main, forward, git) | ~15 | termios, fds, signals, `stat` |
| `proxy`, `cap-front`, `cap-gateway`, `check`, `addr`, `broker` | ~26 | fd ownership, `getpwnam_r`, `getifaddrs` |

By what the `unsafe` is for (shipped code, approximate):

| call | sites | call | sites |
|---|--:|---|--:|
| fd ownership (`from_raw_fd`, `dup`) | 27 | uid/gid (`getuid`, `getpwnam_r`, `set*`) | 18 |
| fs ops (`chown`, `chmod`, `mkdir`, `unlink`, `umask`, `fcntl`) | 27 | fork / wait / kill / exec | 16 |
| sockets (`socket`, `bind`, `connect`, `setsockopt`, `poll`) | 20 | read / write / close / lseek | 13 |
| `open` / `openat` | 18 | raw `syscall` | 8 |
| `stat` / `statfs` / `S_IFMT` | 18 | `ioctl` / termios | 8 |
| `mem::zeroed` / `from_ptr` | 18 | | |

## What can be safe

Plain `std`, no new dependency:

- **`mem::zeroed()` → a struct literal**, where the C struct's fields are
  public (`sockaddr_un`, `sockaddr_in`). A literal allocates nothing, so it is
  safe even in a `fork` child. ~10–18 sites.
- **`open`, `stat` and the path `fs` calls → `OpenOptions` + `custom_flags`,
  `fs::metadata` + `MetadataExt`, `fs::set_permissions`,
  `std::os::unix::fs::chown`, `fs::create_dir*`, `fs::remove_file`,
  `fs::rename`.** Each allocates a `CString`, so it is for code *outside* a
  `fork` child, and never `openat2` (its `RESOLVE_*` is the point). ~40–50
  sites.
- **A socket with no timeout → `UnixStream`/`TcpStream`/`UnixListener`.** What
  has a timeout, or `SOCK_NONBLOCK`, or is a vsock, stays raw. ~5–10.

By refactor:

- **fd ownership, held instead of passed.** `OwnedFd`/`BorrowedFd` from
  creation, `AsFd` to lend, `try_clone_to_owned` to duplicate, `from_raw_fd`
  only where the OS hands one back. ~27 sites, but it is a shape, not a
  substitution, so it goes crate by crate.
- **`read`/`write`/`close` → `File`, `Read`, `Write`, `Drop`.** ~13 sites,
  and the same refactor as above.

## What cannot

There is no safe `std` surface for these, and they are the floor:

- **Raw syscalls**: `openat2`, `capset`, `pivot_root`, `mount`, `close_range`,
  `pidfd_open`/`pidfd_send_signal`, `setfsuid`, `prlimit64`.
- **The process and identity**: `fork`/`exec` (even `std`'s `pre_exec` is
  `unsafe`), `waitpid`, `kill`, `umask`, `getuid`/`geteuid`/`getgid`,
  `getpwnam_r`/`getpwuid_r`, `setresuid`/`setresgid`.
- **The terminal and the guest's devices**: `tcsetattr`, `ioctl` (`TIOCGPTN`,
  `BLKGETSIZE64`, `SIOCGIFFLAGS`), `setsockopt`/`poll`, the vsock `SockAddrVm`.

## The order

| # | tranche | ~sites | risk / effort |
|--:|---|--:|---|
| **P0** | struct literals; `std::fs` for `open`/`stat`/path ops outside `fork` children | ~25–35 | low / low |
| **P1** | safe sockets where no timeout or `NONBLOCK` is needed | ~5–10 | low / low |
| **P2** | fd ownership, `runner` first, then `agent`, then `proxy`/`front` | ~27 | med / med |
| **P3** | `read`/`write`/`close` via `File` | ~13 | med / med |
| **P4** | the floor above | ~120+ | — |

P2 goes `runner` first and `agent` second on purpose: the runner is root and the
agent is the guest's own code — a fault there is the one that matters. The `cli`
holds the most sites, but it is a developer's tool.

`rustix` would wrap most of the floor (`openat2`, `statfs`, pidfd, `ioctl`) in
safe calls and drop far more than P0–P3 together, at the cost of a dependency in
the musl-static agent and the root runner. A spike, not a default.

## The budget

`scripts/unsafe-budget` holds the most `unsafe` the tree may hold, and
`scripts/unsafe_ratchet.py` fails CI when the count is over it. The count may
fall, never rise: a fall is free and the number is lowered when work lands; a
rise needs a reason and the number raised in the same change. The floor is not
zero.
