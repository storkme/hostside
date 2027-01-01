# The runner and the proxy: step 2 of proposal 0003

*This page is the design spec of the host half of a sandbox: the service
that starts and ends Firecracker guests on the broker's host (the
**runner**, `crates/runner`), and the checking proxy that is a guest's only
way out (`crates/proxy`). It is the host half of what
[docs/engine.md](engine.md) describes from inside the guest. It is written
for engineers who operate or change that host side; the broker's side (its
runner client) is `SPEC.md`, and **this file is the authority for the
host**. Why it is so: `docs/decisions/`, ADR-0001 (Firecracker and the
jailer), ADR-0005 (the first runner), ADR-0007 (a proxy
process per guest) and ADR-0008 (HTTP over Unix sockets). What a guest may
reach over the network, as a client sees it, is the
[Ways out](../site/docs/src/channels.md) page's *Network by hostname*;
[docs/quickstart.md](quickstart.md) walks through the calls.*

Walls kept, from proposal 0003: **H-5** the runner holds no credential and
admits the broker alone; **H-6** a guest has no network device, every
connection it makes is judged by name, and every answer of its lookup by the
address rule; **H-7** the runner enforces the deadline whatever the broker
does; **H-8** the runner never parses what it carries: it **links no parser
of a guest's bytes** (the proxy is a process of its own, below), and it
speaks to the agent only on connections of its own (the `ready` probe and
`halt`); **G-9** nothing of a sandbox's content is logged (no name a guest
asked for, no argument, no byte of a tunnel or of `open`, no console line).
*Amended 2026-11-29 by [ADR-0009](decisions/0009-a-private-audit.md): still
so for every log here; the names a guest asked for are counted by its proxy
and carried, in the guest's `last_end.usage.names`, to the broker's private
audit, and never logged on the way. Amended 2026-12-09 by
[ADR-0010](decisions/0010-a-sandboxs-own-console-and-network-counts.md):
the runner also serves the broker a guest's console and its session's
counts (`GET /v1/vms/{id}/network`), for that sandbox's own client; still
never logged.*

## Pieces

| crate | kind | runs as | what |
|---|---|---|---|
| `crates/proxy` (`hostside-proxy`) | library **and** binary, tokio | a proxy uid of the guest's slot, no capabilities, one process per guest | the checking SOCKS5 proxy and the address rule |
| `crates/runner` (`hostside-runner`) | binary, tokio + axum | root, bounded by its unit | the API, the jail, disks, deadlines, usage; spawns the jailer and each guest's proxy |

The runner does not depend on `hostside-proxy` or on `hostside-gateway-front`: it starts each
binary and speaks a few JSON lines to it (*The proxy's process*, *The
capability front*). The agent's protocol
is `hostside-proto` (`crates/proto`), its one definition, built on `hostside-frame`
(`crates/frame`: the frame header codec, the type numbers and names, `VERSION`;
std only). The runner needs only `CONNECT`, `ready`, `halt` and the frame
header, and depends on `hostside-frame` alone, not on `hostside-proto`: the request
deserializers and the reader of whole frames are not in its build, so H-8 is
held by the dependency list (`cargo tree -p hostside-runner` shows none of
`hostside-proto`, `hostside-proxy`, `hostside-gateway-front` and `hostside-gateway`), not by nobody calling them. It reads no other frame.

## The proxy (`hostside-proxy`)

*Built (2026-11-29, `crates/proxy`): what this section says is what the
code does, and `cargo test -p hostside-proxy` tries it against a local echo
server.* *2026-11-29:* run against guests since: the runner's proof with the real
proxy (*Security review of 2026-11-29*, below), and the deploy on the first
host (*Proving it*).

### Why a process of its own

The proxy parses bytes from a guest whose root is hostile (ADV-6). Inside the
root runner, a fault in that parsing would be the host's root, and a flood
of lookups could starve the deadline timers (H-7). So each guest gets its
own proxy **process**, under a uid of its own (not the guest's: a guest that
escaped its VMM as its slot's uid must not be able to signal or trace its
own proxy), with no capabilities, `no_new_privs`, `PR_SET_PDEATHSIG`
`SIGKILL`, and a cgroup of its own (`memory.max` `limits.proxy_mem_mib`, 64 MiB by
default; `pids.max` 32), so
a guest that floods its proxy ends only its own proxy.

### The library

```rust
/// What a guest may reach.
pub struct Policy {
    pub names: Vec<String>,   // exact, lower-case, each with at least one dot;
                              // or `*.suffix`, matching every name under the
                              // suffix (a label at least before it), never the
                              // suffix itself; the entry kept as written
    pub ports: Vec<u16>,      // [443] in this slice
    pub any_name: bool,       // `allow-all`: any name passes; the address rule still judges every answer
}

/// The address rule's inputs beyond its fixed ranges, and what is done with a tunnel's first
/// TLS record (`tls_name_check`, *One connection* step 8; `Off` is the library's default).
pub struct Rules { pub own: Vec<Prefix>, pub tls_name_check: TlsNameCheck }

pub struct Proxy { /* … */ }

impl Proxy {
    /// Listens on `path` (made by this call, mode 0600, owned by `owner` when given). For tests.
    pub async fn bind(path: &Path, owner: Option<(u32, u32)>, policy: Policy, rules: Rules) -> io::Result<Proxy>;
    /// Serves a listener made by someone else (the runner, which hands it over as fd 3).
    pub fn from_listener(listener: std::os::unix::net::UnixListener, policy: Policy, rules: Rules) -> io::Result<Proxy>;
    /// Swaps the policy. Every open tunnel whose name or port no longer passes is
    /// closed (an `rst` to the guest, the outside dropped). A restricted policy
    /// also closes tunnels granted under `any_name`. Every connection still in
    /// its handshake is judged again before its reply (a generation count).
    pub fn set_policy(&self, policy: Policy);
    pub fn counters(&self) -> Counters;
    /// Stops listening, closes every tunnel; removes the socket file if `bind` made it.
    pub async fn shutdown(self);
}

pub struct Counters {
    pub tunnels_open: u64,
    pub granted: u64,
    pub refused: BTreeMap<&'static str, u64>,   // by closed word, below; only those seen
    pub warned: BTreeMap<&'static str, u64>,    // the name check's words under `log`; left out of the JSON when empty
    pub egress_bytes: u64,                      // guest → outside, data frames' payloads
    pub ingress_bytes: u64,                     // outside → guest
    pub names: BTreeMap<String, NameCounters>,  // by hostname asked for (ADR-0009): at most
                                                // NAMES_MAX (256), then OTHERS ("(others)")
}

pub struct NameCounters {
    pub granted: u64,
    pub refused: BTreeMap<&'static str, u64>,   // by closed word; only those seen
    pub warned: BTreeMap<&'static str, u64>,    // by closed word, under `log`; left out of the JSON when empty
}

/// The host's own addresses and their on-link prefixes, from `getifaddrs` (address and netmask).
pub fn interface_prefixes() -> io::Result<Vec<Prefix>>;

// Also exported, as the runner may want them:
//   `judge(ip, &own)`, `judge_lookup(&answers, &own)` and `AddressReason` (the address rule),
//   `Prefix { pub addr: IpAddr, pub len: u8 }` with `Prefix::parse(&str) -> Result<Prefix, String>`,
//   `Refusal` (the nineteen words below, each with the reply it sends), `REFUSAL_WORDS` and
//   `TlsNameCheck` (`Off | Log | Enforce`, the mode `Rules::tls_name_check` carries),
//   `CAP` (64), `NAMES_MAX` (256) and `OTHERS` ("(others)").
```

`Prefix::parse` takes an address or `address/length` as the standard library
writes them, with no bits set past the length (`10.1.2.3/8` is refused, not
read as `10.0.0.0/8`). `Counters::tunnels_open` counts every connection the
proxy served, which is every one that got a place under the cap: it is
`granted`, plus every refusal but one, plus the connections the guest closed
before their reply; `granted` counts the grants. A connection refused at the
cap is closed unread and counted under `refused.cap` alone, not in
`tunnels_open`. The counts are read atomically and the totals never move
backwards (a single name's own row can be folded into `"(others)"`, as
below).

`Counters::names` (2026-11-29, [ADR-0009](decisions/0009-a-private-audit.md))
counts by the hostname a request asked for, as normalised (step 2), once it
got that far: a `bad_name`, a literal, a greeting or a command refused, or a
connection past the cap has no name and counts under none. A name's
`granted` counts its grants; its `refused`, its refusals by word, a
`handshake_timeout` after its name was read included, and a live tunnel's
`policy_changed` or `bad_frame` too (so one connection can be a grant and a
refusal, as in the totals). At most `NAMES_MAX` (256) names are counted on
their own; every name past them counts under `"(others)"`, which no
hostname can be. **A granted name comes before a refused one**: a guest
chooses what it asks for and a refusal costs it nothing, so with all 256
places taken a name that is granted takes the place of one that was only
ever refused, whose refusals move to `"(others)"`. A guest that asks for
256 junk names first does not thereby send its later grants to
`"(others)"`. A grant is counted under `"(others)"` only once 256 names
that were each granted are counted. The names go to the control channel's `counters` answer
alone: never to the log. A whole answer stays under 256 KiB (257 entries of
253-byte names, every word at its largest, is about 203 KiB).

**`warned`** (HS-71) is a map of the same shape as `refused`, in the totals and
in each name's counts, and its words are the same closed ones: the name
check's four, counted there when the check runs in `log` mode and a
tunnel would have been refused (step 8). A connection counted in it is
still a grant, and its bytes went through. It is left out of the answer
while it is empty, so the answer of a proxy that has warned of nothing,
or runs in `off` or `enforce`, is as it was before. A proxy runs in one
mode, so it has the four under `refused` or under `warned`, not both.

**The address rule** (`crates/addr/src/address.rs`, the `hostside-addr` crate, shared with the capability gateway), ported from another
project's address module (`judge`, `judge_lookup`,
`Prefix`; MIT OR Apache-2.0, the same owner; the file says where it came
from, and its table of cases is the crate's `tests/addresses.txt`), allows
**global unicast alone**. At least these are refused: `0.0.0.0/8`,
`10.0.0.0/8`, `100.64.0.0/10` (the shared space),
`127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
`192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
`198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`; in IPv6
everything outside `2000::/3`, and inside it `2001::/32` (Teredo),
`2001:db8::/32`, `2002::/16` (6to4), and the deprecated IPv4-compatible
`::/96` refused whole; an address that carries an IPv4 address
(`::ffff:0:0/96`, `64:ff9b::/96`) is judged as that IPv4 address.
And every prefix in `Rules::own`: the config's, plus **every interface
address and its whole on-link prefix** (so the router, a NAS on the same
network, and a hosting provider's neighbours on the same subnet are out of
reach), read when the proxy process starts, so at each guest's start (an
address with no netmask, one of another family, or one of all zeros is a
prefix of its own length: a `/0` would refuse every address of the family).
A lookup is refused if **any one** of its answers fails the rule (the name is
not trimmed to the answers that pass): the answer dropped, the far end would
be reached by the next lookup of the same name.

One deliberate difference from the other project's copy, as this section
asks: 6to4 (`2002::/16`) is refused whole rather than unwrapped to the IPv4
address it carries. (`::/96`, the other candidate once, is refused whole
here as there: the deprecated IPv4-compatible form is never a legitimate
global answer.) Either copy's fix is carried to the other.

There is **no switch** for the rule in any build. Tests that need a local
server are the crate's own (`src/tests.rs`), through `Proxy::bind_for_test`,
which exists under `cfg(test)` alone and takes the test's resolver, judge
and limits; no cargo feature, so nothing another crate builds can turn it
on. The judge a test gives is the real rule with loopback (and what the test
names) exempted.

### One connection

Firecracker turns a guest's vsock connection to host port 1080 into a
connection to `<uds_path>_1080` on the host, so the proxy serves that
socket. Per connection, in order:

1. **Greeting**, within the handshake's **10 s** (steps 1 to 6 together):
   SOCKS5 (`05`), method 0 offered → `05 00`; otherwise `05 ff` and close
   (no version 5, no method, no method 0). A request whose version or
   reserved byte is not SOCKS5's is answered `01` (counted `greeting`).
2. **Request**: `CONNECT` alone (else reply `07`, `command`), address type 3,
   a name (else `08`, `address_type`; the bridge sends every address as a
   name, literals included). A request refused by its command or its address
   type is read to its end before its reply, so the close is clean (a Unix
   socket closed with data unread resets its peer, and the reply would be
   lost). The name is lower-cased and one trailing dot dropped; it must be
   a hostname of 1 to 253 bytes in labels of 1 to 63 ASCII letters, digits
   and hyphens (none at a label's ends), **with at least one dot**, and not
   an address literal: its last label must not begin with a digit — a
   decimal or a `0x`; no real top-level domain does, and the system's
   resolver would read such a whole name as an address (`1.2.3.4`, and
   `0x7f.0x0.0x0.0x1`, which glibc takes as 127.0.0.1; punycode's `xn--`
   begins with a letter and stays). Else `02`, `bad_name`.
3. **The policy**: the name must be on `Policy::names` — one of its
   entries exactly, or under one of its `*.suffix` entries (the entry
   matches any name that ends in `.suffix` with at least one more label
   before it, so `a.example.org` and `a.b.example.org` for
   `*.example.org`, never `example.org`, never `evilexample.org`) — or
   `any_name` set (else `02`, `not_allowed`); and the port one of
   `Policy::ports` (else `02`, `port`). The name is judged first, after its
   normalisation, label-aligned. A name refused here never reaches the
   resolver.
4. **The lookup**: the host's resolver (`getaddrinfo`, on tokio's blocking
   pool) for the name **with a trailing dot**, so no search domain is ever
   appended; **5 s**, waiting for a place included; at most **8 lookups at
   once** per proxy, and a place is held until the system's call returns,
   so a resolver that hangs leaves at most eight threads behind. Every
   answer is judged. None at all → `04` (`no_answer`); any answer failing →
   `02` (`address_rule`); the lookup's limit → `04` (`lookup_timeout`).
5. **Connect** to the judged addresses **themselves** (the name is never
   looked up again), in order, 10 s each and no more than the handshake has
   left; `TCP_NODELAY` is set. A refusal by the far end is tried past; when
   none opens, `05` if any refused (`refused`), else `04` (`unreachable`).
6. **Judged again**: if the policy changed since step 3 and the name or the
   port no longer passes, close (`02`, `policy_changed`). This is done
   before step 5 too, so a name revoked while the lookup ran is never
   connected to, and after it, under the same lock as the tunnel's
   registration, so a swap that follows finds the tunnel.
7. **Reply** `05 00 00 01 00 00 00 00 00 00`: the bound address is always
   zero, never the host's. A connection whose reply cannot
   be written (the guest is gone) is counted nowhere but `tunnels_open`.
8. **The tunnel, framed on the guest's side** (engine.md, *The bridge*):
   frames `u32_be length | u8 type | payload`, where **length counts the type
   byte and the payload**. The header is judged before a byte of payload is
   read: data at most **64 KiB** of payload (an empty data frame is taken),
   `fin` and `rst` with none; a length of zero, a longer data frame, a
   payload on a `fin` or an `rst`, or a type unknown is `bad_frame`: an
   `rst` to the guest, the outside dropped at once. After the guest's `fin`
   nothing is carried from the guest, and only its `rst` or its close is
   expected: any other frame is `bad_frame` too.

   | type | from the guest | to the guest |
   |---|---|---|
   | `0x00` data | written to the outside connection | what the outside sent, ≤ 64 KiB a frame |
   | `0x01` fin | `shutdown(Write)` on the outside connection | the outside's end of stream |
   | `0x02` rst | the outside connection dropped at once (a reset, not a quiet close), and the guest's connection closed with no frame back | the outside failed or reset |

   **Backpressure** is structural: each direction holds one frame at a time,
   read whole and written whole before the next is read, so neither side is
   read faster than the other drains and at most 64 KiB and a header are
   held per direction (the bound is 256 KiB). A guest that stops reading
   stalls the outside's sender in the kernel's socket buffers, not in the
   proxy. The tunnel ends when both ways have had their fin (a clean close),
   at an rst, when the guest's connection closes (then the outside is
   dropped, as a reset), or when the proxy is told to (below). Both
   directions run on one task and the end is decided in one place, so a
   guest's `rst` never interleaves with a data frame.

   **The tunnel's first bytes: the name check** (`tls_name_check`, HS-71).
   The name the proxy judged in step 3 and the addresses of step 4 say where
   the connection goes, not whom the guest then asks for: the server name
   (SNI) in its TLS hello is the guest's own. For a name on its own
   addresses that is the same thing. For a name served from an edge it
   shares with other sites (a CDN) it is not: the connection goes to the
   allowed name's address, and the edge picks the site by the server name
   the guest sends. Tested (2026-12-11): the address of `registry.npmjs.org`
   is a Cloudflare edge, and a TLS connection to it with the server name of an
   unrelated site on that edge was answered by that site with a valid
   certificate;
   so an allowlist that has one name on such an edge has every site on
   it. (That edge does refuse a request whose `Host` is another site's
   when the server name is the allowed one, so the server name is what
   needs checking.) So the proxy reads the guest's **first data**, as the
   data frames of the tunnel carry it, and it must be **one TLS record of
   type handshake (`0x16`, major version 3) holding a whole ClientHello**
   (the record's own length at most 2^14 and at least a handshake header,
   the hello within the record, no fragment of it in a second record). The
   hello's `server_name` extension (type 0) must have a `host_name` equal
   to the name the connection was granted for, as step 2 normalised it
   (lower-case, one trailing dot dropped), compared ASCII
   case-insensitively and **exactly**: a name that is on the policy is not
   enough, and with a `*.example.org` entry and a `CONNECT` to
   `a.example.org` the server name must be `a.example.org`. The
   record may arrive in several data frames. The check, and its words
   (below), by what it finds, the first that applies:

   - the first bytes are not one handshake record holding a whole
     ClientHello, or it is malformed (a length that overruns, two
     `server_name` extensions or two host names, bytes after the
     extensions), or the hello does not fit in the first record, or the
     record is not whole in 10 s: `not_tls`;
   - an `encrypted_client_hello` extension (`0xfe0d`) is there, whatever
     the outer server name: `tls_ech` (the edge routes by the inner hello,
     which the proxy cannot read);
   - there is no `server_name` with a `host_name`: `tls_no_name`;
   - it is another name: `tls_name`.

   What is done with a failure is the mode's, `tls_name_check` in the
   runner's config (*Config*), passed to the proxy as `--tls-name-check`:

   - **`enforce`**: nothing is written to the outside until the first record
     is whole and passes: the guest's data is held (the record is at most
     16 389 bytes, so what is held is under 80 KiB) and written, in
     order, once it passes, with whatever followed the record in the same
     data frames. The record has **10 s** from the grant to arrive. A
     failure is an `rst` to the guest, the outside dropped at once without
     a byte written (a reset, as for `bad_frame`), and the word counted as
     a refusal, in the totals and under the name (`Counters::refused`). The
     connection was granted, so it is also a grant, as `bad_frame` is. A
     `fin` before the record is whole, or the guest's connection ending
     with part of it held (between frames or inside one), is `not_tls`
     unless nothing at all came first, which is a close and no refusal.
     The check holds at most the record's own 5 + 2^14 bytes: what follows
     it in the frame that completes it waits unwritten and goes after it.
   - **`log`**: the guest's bytes go to the outside
     as they come, unchanged and without delay, never held. The check reads
     a copy of the first record as it passes. A failure is counted in
     `warned` (above), in the totals and under the name, never refused,
     and the log has the word alone (`warned word=…`). A first record that
     never became whole is counted `not_tls` when the tunnel ends, if
     some bytes of it had come. Nothing is checked after the first record.
   - **`off`**: no check and no count.

   No mode is applied under a policy with `any_name` set: any name passes
   there, so the server name is not the guest's to be held to. `enforce`
   is the shipped default (the owner's decision of 2026-12-20); `log` is
   the operator's opt-out, to see what would be refused before enforcing:
   what it would refuse is the `warned` above. Only the first record is
   read: what follows it is not looked at. What the guest sent is never
   logged (G-9): the log has a word, and the counts are the control
   channel's alone.

At most **64 tunnels** per proxy at once (and handshakes count); past that a
connection is closed before its greeting is read (`cap`).

**`set_policy`** swaps the policy under one lock and bumps its generation.
Every live tunnel whose name or port no longer passes is closed: an `rst` to
the guest, the outside dropped (counted `policy_changed`). When the new policy
does not have `any_name`, it also closes tunnels granted under `any_name`, even
if their name and port still pass: their first bytes may have gone unchecked.
Other tunnels that still pass are left alone. Every connection in its handshake carries the
generation it passed and is judged again before anything is connected to it
and before its grant (step 6); its TLS check uses the policy at registration.
A connection the guest closes before its
reply is counted nowhere but `tunnels_open`. **`shutdown`** stops the
accept loop, ends every handshake (nothing is sent), closes every tunnel
(no `rst`: the guest is being ended), waits for every task, and removes a
socket file `bind` made (never the runner's).

Refusal words, closed, for `Counters::refused` and the log, with the reply
each one sends before the close:

| word | reply | |
|---|---|---|
| `greeting` | `05 ff`, or `01` for a request that is not SOCKS5's | the greeting was refused |
| `command` | `07` | not `CONNECT` |
| `address_type` | `08` | not a name |
| `bad_name` | `02` | not a hostname as above |
| `not_allowed` | `02` | the name is not on the list |
| `port` | `02` | the port is not |
| `no_answer` | `04` | nothing answered, or the resolver failed |
| `lookup_timeout` | `04` | the lookup's 5 s passed |
| `address_rule` | `02` | an answer fails the rule |
| `refused` | `05` | the far end refused |
| `unreachable` | `04` | none could be reached in time |
| `handshake_timeout` | `04` | steps 1 to 6 took more than 10 s |
| `policy_changed` | `02` before a grant; an `rst` to a live tunnel | the policy moved under it |
| `bad_frame` | an `rst` | a frame that is not the tunnel's |
| `cap` | none: closed unread | past the 64 |
| `tls_name` | an `rst` | the first hello's server name is not the granted name (`enforce`; `warned` under `log`) |
| `tls_no_name` | an `rst` | the first hello has no server name |
| `tls_ech` | an `rst` | the first hello carries `encrypted_client_hello` |
| `not_tls` | an `rst` | the first bytes are not one record holding a whole ClientHello, or not whole in 10 s |

**What it logs** (stderr, which the runner keeps as counts and words, not
lines): one line an event, a word alone or a word and `field=count` fields,
nothing else. `ready`, `shutdown`; `granted`; `left` (closed before its
reply); `refused word=<one of the nineteen>`; `warned word=<one of the
four of the name check>`; `ended how=<both_fin |
guest_rst | outside_rst | guest_closed | outside_failed | bad_frame |
policy_changed | shutdown | fault | tls_name | tls_no_name | tls_ech |
not_tls> egress=<n> ingress=<n>`; `policy
generation=<n> names=<n> any_name=<bool> closed=<n>`; `own config=<n>
interfaces=<n> tls_name_check=<off|log|enforce>`; and one word for a start that failed (`uid0`, `bad_arg`,
`bad_own`, `bad_tls_name_check`, `interfaces`, `fd3`) or `bad_line`. Never the name asked for, an
address it resolved to, or any byte of a tunnel (G-9): the names counted
are in the `counters` answer on stdout, the runner's alone.

### The proxy's process

`hostside-proxy` (the binary) is started by the runner, with:

- **fd 3**: the listening socket, already bound at the jail's `v.sock_1080`
  by the runner (as root), chowned to the guest's slot uid, mode 0600, so
  Firecracker can connect to it and nobody else can. It must be a Unix
  stream socket that is listening, and it must reach the binary without
  the close-on-exec flag (a `dup2` onto its own number leaves the flag set:
  the runner clears it, or dups it from another number);
- **stdin and stdout**: the control channel, JSON lines (a line at most
  256 KiB). Its writes go through the runtime (tokio's stdout): a runner
  that stops reading holds the control channel, never the proxy's one
  thread, and the tunnels go on being served;
- the proxy uid and gid already set, supplementary groups dropped, no
  capabilities, `no_new_privs`, its cgroup joined, `PR_SET_PDEATHSIG`.
- arguments: `--own <prefix>`, as many as the runner's config has; the
  interfaces' own prefixes (`interface_prefixes()`) are added by the binary;
  and `--tls-name-check <off|log|enforce>` once (the runner always passes
  the config's `tls_name_check`; the binary takes `enforce` when it is
  absent, and refuses another value or a second one, `bad_tls_name_check`).

| runner → proxy (stdin) | proxy → runner (stdout) |
|---|---|
| | `{"ready":true,"connections":true}` once it serves fd 3 (`connections`, HS-111: the proxy keeps the session's connection records when asked, below) |
| `{"op":"policy","names":[…],"ports":[443],"any_name":false}` (the first line, before `ready`, is the start policy; its `op` may be left out of that one line) | `{"ok":true}` once the swap is done |
| `{"op":"policy","names":[…],"ports":[443],"any_name":false,"connections":true}`, the line after `ready` when the session's setting is on (HS-111) | `{"ok":true}`: the recording is on, once, for the proxy's life (a later line without the field leaves it on) |
| `{"op":"counters"}` | `{"counters":{"tunnels_open":n,"granted":n,"refused":{…},"egress_bytes":n,"ingress_bytes":n,"names":{"github.com":{"granted":n,"refused":{…}},…}}}` (and `"warned":{…}` beside each `refused` that has one) |
| `{"op":"connections"}` (HS-111; only once the recording is on) | `{"connections":[…],"more":false}`, a page (*Connection records*, below) |
| `{"op":"shutdown"}` | the last `{"counters":…}`; then, with the recording on (HS-111), the proxy serves the control channel, `connections` pages above all, until stdin's end, and exits 0 at it; never turned on, it exits 0 after that answer, as it did before HS-111 (a runner from before waits for that exit) |

The three fields of a policy line are all needed, and no other is taken but
`connections` (in the first line it is a bad line: the runner sends it only
after `ready`); the
names are entries as the proxy takes them (step 2 and step 3: a hostname, or
`*.` with a hostname of at least one dot; case and one trailing dot are
forgiven; anything else holding a `*` is a bad line). Stdin's end (the
runner gone) is a shutdown: exit 0, with
nothing more printed. A line that does not parse ends the proxy (exit 2):
the runner is its only peer. A start that cannot happen (uid 0, an argument
that is not `--own`, a prefix that does not parse, the interfaces'
prefixes unreadable, fd 3 not a listening Unix socket) is exit 1, a word on
stderr. The binary drops nothing itself (the runner starts it already
unprivileged) but refuses to run as uid 0. It runs on a current-thread
tokio runtime (its `pids.max` is 32: one thread, one for stdin, at most
eight for lookups).

**Connection records** (HS-111; SPEC.md, *The audit*; ADR-0011). With the
recording on, every connection the proxy takes has one record, from its
acceptance: the refusals and failures among them (a connection past the cap
too, as `cap`), and a guest that left before its reply (`closed`). Each is
`{"seq":n,"at_ms":n,"host":<hostname or null>,"port":<n or
null>,"outcome":<word or null>,"egress_bytes":n,"ingress_bytes":n,"duration_ms":n}`:
`at_ms` the acceptance, in Unix milliseconds; `duration_ms` monotonic from
it; `host` the normalised name once a valid one was obtained (never an
address, never a raw invalid name) and `port` once the request was read
that far (a `command` or `address_type` refusal has none); `outcome` one of
the refusal words (*Refusal words*), the tunnel's ends (`both_fin`,
`guest_rst`, `outside_rst`, `guest_closed`, `outside_failed`,
`bad_frame`, `policy_changed`, the name check's four), `shutdown`, `fault`,
`closed` or `cap`, or `null` while the attempt is open, with its bytes and
time so far. At most 4096 records are kept, at most 512 of them refused-only
(never a granted tunnel). An attempt takes a place at its acceptance while
one is free; with every place taken, a place goes to an attempt only once it
is *granted*, a retained refused-only record giving way to it then (an
attempt that arrives at a full store and is refused evicts nothing), and a
refused-only attempt that ends while 512 are retained is the total's. At
the bound granted tunnels thus take precedence over refused attempts; which
attempts of a class are kept is not promised (SPEC.md, *Connection audit*):
not the first accepted, nor the first ended. An attempt with no place, and
one a granted tunnel displaces, counts once in the session's total (its
`count`, the sums of its bytes and durations, and the earliest `at_ms`
among them). A
tunnel counts its bytes into its record as it forwards them, so an open
tunnel's are known when the shutdown finalizes it, with `shutdown`. Only
what a page answered is marked answered: a final version left for a later
page (the page was full) is owed there, never lost between two.

The pages drain: each answer holds the records not yet answered and the
final versions of those answered while open, each line under the runner's
256 KiB; `"dropped":[seq,…]` when records an earlier page answered were
displaced since (the runner's copy drops them before it admits the page's
rows, so a replacement has its place); `more` says another page
has more. `shutdown` ends every attempt, and from then on every page
carries `"total":{"count":n,"at_ms":n,"egress_bytes":n,"ingress_bytes":n,"duration_ms":n}`,
final (a count of 0, and `at_ms` null, when nothing was omitted: the runner
reads that as a whole total of nothing, and its route answers `null` for
it). Until the recording is on,
a `connections` question is answered `{"connections":[],"more":false}` and
nothing is kept or allocated. A page is stdout's alone: never stderr, never
`counters` (G-9). The runner turns the recording on before it spawns the
guest, so no attempt precedes it.

## The capability front (`hostside-gateway-front`)

For a capability-enabled guest, the runner binds `v.sock_1081` in the jail,
chowns it to the guest's slot uid, and starts one `hostside-gateway-front` as
`cap_uid_base + slot`. Its `memory.max` is `limits.cap_front_mem_mib` and its
`pids.max` is 16. The listener is fd 3. The binary gets `--front
<cap_front_sock>`, an empty environment, and JSON-lines control on stdin/stdout: `ready`, `revoke`,
`counters`, and `shutdown`. A dead front ends its guest. A guest without
capabilities gets no front.

The front accepts at most 64 framed guest tunnels and forwards HTTP/1.1 to
`front.sock`, a fresh connection for each request; the gateway listening
there is `hostside-gateway` ([cap.md](cap.md)).
It accepts at most 64 headers and a 16 KiB header buffer, reads
the request head for 30 s, limits bodies to 16 MiB and each request to 3630 s
(the gateway's capability-specific `max_secs` is the bound that counts),
allows 16 requests in flight, and gives the upstream 5 s to connect. It
strips every guest `Capability-*` header, case-insensitively and treating
underscores as hyphens, plus hop-by-hop headers. It refuses HTTP/1.0 and
close-delimited upstream responses. Writes and guest close linger are timed
at 30 s. `revoke` resets active tunnels and cancels upstream requests.

The runner's persistent registration client uses `register.sock`. The runner, gateway and broker are one release, installed together (docs/cap.md, *The version mismatch*). It checks
the peer uid, and on connect and on reconnect claims its active slots and
sets each again ([cap.md](cap.md), *`register.sock`*: a `claim` naming the
runner process by its `instance` and each slot by its generation, which
keeps a slot the gateway still holds as this process set it, calls and
counters included, never one another runner process set, then one `set` a
slot in slot order, each a round trip; the connection counts as made only
when every one is answered, and the sequence has no bound of its own: it is
`1 + slots` round trips, each under the reply timeout, 5 s, and a `clear`
more for each set the gateway refuses). It sends
`set` before the front starts. Each update carries a generation. It sends
`clear` before halt and again before the slot is freed. A failed `set` is a failed start
(`grant_refused` when the gateway's answer names a grant of the call's own
`grants` and ends in one of its closed words, `boot_failed` otherwise;
`own_refused`, with the place and the word, when the call sent a part and the
answer is the gateway's refusal of it in one of its closed forms,
`own: <where>: <word>`, `boot_failed` otherwise; a
change of grants is `internal` as before, an own refusal included). An answer that speaks of a part
(`own: …`) and is not one of those forms is one fixed refusal, `the gateway
refused the registration: refused`: nothing of it goes on, not its place,
not a last word that is merely plain (which went on as the word until
2026-12-18), to the caller or the log. A failed `clear` drops the
registration connection and retries the clear before freeing the slot (a
reply that only came late retires the connection instead of dropping it,
as below). A
line of a `set` over 256 KiB (the gateway's limit) is not sent, and the
call fails as a refused one (`boot_failed`, no word). An ordinary `set`
whose connection drops before its answer goes again on a connection of its
own (claimed first, the other slots set again before it), and the answer
to the line that went again is the call's. What the first line did is not
known (the gateway may have taken it before its answer was lost), so the
runner drops the slot from what it holds before it reconnects, and the
claim that follows clears it at the gateway; the line that went again then
decides: taken, the slot is registered; refused, nothing of it is (the
gateway judges a line whole). A keys-only renewal instead keeps its slot, and retries the new keys once after a dropped connection. A renewal's part (proposal 0016, `R-112`) whose upstreams or capabilities are not the ones the slot holds is refused `changed` before anything is sent, so the part the slot holds keeps its definitions whatever follows. Which part the slot holds after a failed renewal depends on what is known (HS-206): one the gateway refused, or one never sent (no connection could be made), keeps the old keys; one whose answer was lost (no answer in time, or the connection dropped after the line went and the reconnect failed) holds the new keys, so every later line, a reconnect's and a change's, sends the keys the client sent last and a rotation is never undone. The call fails either way. A
part's own refusal in its closed form is `own_refused` for a create, start or keys renewal, where and
word; a retried change of grants fails closed; a grant's refusal after a drop is the fail-closed `boot_failed` (the
word in the log alone), and so is any refusal of a line that sent no part
(`internal` for a change of grants). A `set` of a
reconnect's sequence the gateway refuses (or that is over the limit) is
that slot's alone: logged by slot and word, cleared at the gateway, kept by
the runner, and asked for again at the next reconnect; the other slots'
sets go on. A network read (`GET /v1/vms/{id}/network`) sends `counts`,
which reads the slot's counters and changes nothing; a failed one drops the
connection (the next call reconnects, claims and sets again) and the read
fails — a reply that only came late retires the connection instead of
dropping it, as below — and a refused one fails the read alone.
A reply that does not come in time on a standing connection — a `set`'s, a
`clear`'s or a `counts`' — fails
the call, and the runner holds that connection open, unused, until the
immediate reconnect's `claim` is answered or fails, so that the other
running sandboxes' calls go on (HS-207; [cap.md](cap.md), *A reply lost to
the timeout*).
An unacknowledged `clear` does not hold the slot: a slot's uid is of use only
to a front the runner started, and it starts one only after a `set` the
gateway acknowledged, which replaces whatever the slot's record was. What the
runner expects of the gateway is that a registration connection's end wipes
the slots that connection wrote, and those alone (proposal 0005, H-16).
The gateway holds one runner process at a time ([cap.md](cap.md), *One
runner at a time*): a `claim` under another `instance`, while the
connection that holds the registration has not ended, is refused, and the
runner takes that as any refused `claim`: one line at `WARN` with the
gateway's words alone (`capability register.sock: the claim was refused;
registering nothing error=the gateway refused the claim: claim: another
runner holds the registration`), nothing registered, the connection
dropped and the claim asked again a tenth of a second later. After a
restart of the runner this is what its first claim or two meets, the old
process's connection not yet ended at the gateway; then the claim is taken
and every slot set, as after any reconnect. A create in that moment fails
`boot_failed`, as above. Two live runner processes on one host is a fault
already (the second cannot bind the API socket while the first answers
there). The gateway's rule narrows what that fault can do and does not
close it: a claim keeps no record another process set, and a second
process's claim is refused while the first one's connection is open, but
two runners over one range of uids are not kept apart by anything at the
gateway once that connection has ended ([cap.md](cap.md),
*`register.sock`*, *One runner at a time*). What keeps them apart is the
runner's own lock, held from before it registers anything, cleans up what
a dead runner left or starts a guest, to its exit: an exclusive lock on
one byte per uid of its range (`[cap_uid_base, cap_uid_base + slots)`)
in `runner-uids.lock` in the gateway's socket directory (the directory of
`cap_register_sock`, which the shipped unit lists in `ReadWritePaths` —
the runner must be able to create and lock a file there), and a second
runner over a range that overlaps refuses to start with one line naming
the range, the file and that another runner holds it (it asks again for two
seconds first, so that a restart waits out the last of the runner before it);
the file cannot be made or locked (a missing or read-only directory, a link
there), the start refuses the same way, saying the directory must be
writable. A second lock, on every range and in one place for the host, is
under *Where it runs, and as whom*, *One runner for its uids*.

## The runner (`hostside-runner`)

*Built 2026-11-29 (`crates/runner`, 4 100 lines and 700 of tests), proven
under docker as *Proving it* says. Paths, fields and limits are as the code
has them.*

### Where it runs, and as whom

A systemd service on each host, and in docker for the proofs. It runs as **root**, because the jailer needs root to
build each guest's jail, and drops every guest to a uid of its own. The unit
(`deploy/hostside-runner.service`) bounds it:

- `CapabilityBoundingSet=` **`CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_MKNOD
  CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_KILL CAP_SYS_ADMIN`**, and no more.
  `CHOWN` for every disk, socket, jail and link; `DAC_OVERRIDE` for root's way
  into a jail that is the guest's `0700`; `FOWNER` for the jailer's `chmod` of
  the jail's root, which the runner made the guest's; `MKNOD` for the jailer's
  device nodes in the jail (`/dev/kvm`, `/dev/net/tun`, `/dev/urandom`,
  `/dev/userfaultfd`); `SETUID` and `SETGID` for
  the proxy's uid, the jailer's drop, and the guest's filesystem uid on the
  thread that connects to its `v.sock` (step 5); `SETPCAP` to empty the proxy's
  bounding set before its exec; `KILL` for the SIGKILL after the grace (through
  a pidfd);
  `SYS_ADMIN` for the jailer's mount namespace and `pivot_root` (v1.18 pivots:
  `CAP_SYS_CHROOT` is not needed). Verified against the jailer under docker,
  capability by capability.
- `ProtectSystem=strict` with `ReadWritePaths=` the state directory,
  `/run/hostside-runner`, and `/run/hostside-gateway` when present (the API and capability
  service sockets, and the runner's `runner-uids.lock` in the gateway's directory and
  `host-uids.lock` in `/var/lib/hostside-runner`, held on its uids from its start to its exit:
  *The capability front*, and *One runner for its uids* below); `ProtectHome`, `PrivateTmp`, the kernel's knobs, clock, hostname
  and other users' processes protected (`ProtectProc=invisible`: the runner reads
  no other uid's `/proc`, it holds pidfds and the records' slots; see *A runner
  that starts*); `RestrictNamespaces=mnt` (the jailer's
  alone); `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (the
  proxies' lookups and tunnels, and the proxy's `getifaddrs`, which asks the
  kernel over netlink: found missing deploying on the first host). The devices stay as the host has them: a device filter
  would have to allow the `mknod` of four nodes the jailer makes, and is left
  for a trial on the host with the syscall filter.
- `Delegate=yes` for its cgroup subtree, `KillMode=mixed` and
  `TimeoutStopSec=45` (a stop signals the runner alone, which halts its guests:
  *A runner that stops*; whatever is left of the subtree is SIGKILLed once it has
  exited, so guests and proxies do not outlive their runner), `CPUWeight=40`
  and `MemoryMax=6G` in the example (below the bot's and the other services'
  units). `MemoryMax` bounds the whole subtree:
  every guest's Firecracker (`mem_mib + vmm_overhead_mib`), every proxy
  (`proxy_mem_mib`) and the runner itself. The runner admits guests against
  `limits.mem_budget_mib`, the sum of those per guest (*Admission*, below), so
  the operator sets the budget with the unit: the example's 5632 MiB leave
  512 MiB of the 6 GiB for the runner (and a `copy_of`'s `cp`).
- Left for a trial on the host, with `SystemCallLog=` before
  `SystemCallFilter=`: the jailer mounts and pivots and Firecracker drives KVM
  and io_uring, and a filter that cuts one of them is a runner that boots
  nothing (`MemoryDenyWriteExecute` with Firecracker is untried likewise).

It is the only process that opens `/dev/kvm`; the broker never does.

**One runner for its uids.** Before it sweeps anything or starts a guest, a
runner locks every uid its slots can have, to its exit:
`[vm_uid_base, +slots)`, `[proxy_uid_base, +slots)` and, with capabilities on,
`[cap_uid_base, +slots)`. The file is the same for every runner on the host,
whatever its config says: on Linux `/var/lib/hostside-runner/host-uids.lock`,
on macOS `/private/var/run/host-uids.lock`, in a directory that is emptied at
each start of the Mac. A second runner over any of those uids refuses
to start, and its line names the range, the key and the file. It asks again for
two seconds first. The Linux place is the unit's `StateDirectory=`: only root
can write there, and it stays when the unit stops. A runner started by hand makes
the directory if it is missing. If the file cannot be made or locked, the start
is refused: without it nothing keeps two runners apart. A runner in a container
with its own `/var` does not see the host's file, so the rule stays yours
there.

**Its cgroup**: at start the runner reads its own cgroup (`/proc/self/cgroup`,
e.g. `/system.slice/hostside-runner.service`), moves itself into a leaf
`…/supervisor` (cgroup v2 allows no processes in a cgroup whose controllers
are enabled for children), enables `cpu memory pids` in the subtree, and makes
`…/guests` (the jailer's `--parent-cgroup`, given **relative** to the cgroup
root, as the jailer requires) and `…/proxies`; the controllers are enabled
once more in each of those, since a guest's or a proxy's cgroup has
`memory.max` and `pids.max` only when its parent enables them for it.

**Children are forked from one thread that never exits.** `PR_SET_PDEATHSIG`
watches the *thread* that forked the child, not the process: a worker of
tokio's blocking pool, which exits after ten idle seconds, would take every
proxy and guest it forked with it. So one thread forks every jailer and every
proxy. The signal is armed *after* the uid changes (the kernel clears it when
the credentials change), so it holds for the proxies and ends them with the
runner (shown in the proof: 50 ms after the runner's SIGKILL). For the guests
it cannot hold: the jailer's own `setuid` clears it on the way to Firecracker.
What ends a guest whose runner died is its cgroup: systemd's SIGKILL of the
unit's subtree, and where that is not there (a runner killed
outright, the proof's docker), the next runner's start kills whatever still
runs in the stale cgroups (`cgroup.kill`) before it removes them.

### On a Mac

*Not released.* [mac.md](mac.md#sandboxes-on-the-mac-itself) says how it is installed from a package you make yourself. The same runner, API and state, with another way to run a guest. macOS has no
Firecracker, no jailer and no cgroups, so each guest is one process of `hostside-vm` (`crates/vm`, libkrun on
Hypervisor.framework), and [its contract](../crates/vm/CONTRACT.md) says what the two hold each other to. There is one
way on each system and so no setting for it: a Mac's `runner.toml` has `vm_helper`, the path of `hostside-vm`, where
Linux's has `jailer` and `firecracker`, and each refuses the other's.

| what holds it | on Linux | on a Mac |
|---|---|---|
| who a guest's VMM is | a uid of its own, in the jailer's chroot | a uid of its own, in a Seatbelt profile that names its disks and its three sockets |
| the proxy and the front | a uid of its own, no capabilities, `no_new_privs` | a uid of its own, in a Seatbelt profile |
| memory | `memory.high`, `memory.max` | `taskpolicy -m`: the kernel kills what passes it. A page that the guest and a device both touched counts twice, so the VMM's limit there is twice the guest's memory and overhead; the runner's look (below) counts each page once, and holds it to the guest's memory and overhead |
| CPU, tasks | `cpu.max`, `pids.max` | the runner looks four times a second and kills what over ten seconds used more than its guest's CPUs and two for the devices (two in all for the proxy and the front), or, for a VMM, has more threads than its guest's CPUs and 32 (64 in all for the proxy and the front): it bounds how long, not how much at once. |
| the disk's size | Firecracker, in its jail | `RLIMIT_FSIZE`, set before the VMM starts, and the same look |
| the runner's end | the parent-death signal, the unit's cgroup | the VMM holds a pipe of the runner's, and ends with it |
| what a dead runner left | its cgroups are killed | every process of the slots' uids is |

The guests' directories are in `<state_dir>.vm`, beside the state directory and on its volume, and each guest's uid must be
able to walk there and to `vm_helper`; `--check-config` says which directory is shut. The state directory stays `0700`.

**One runner for its uids.** A starting runner ends whatever runs under its slots' uids, so it first takes a lock on all of
them (the guests', the proxies', the fronts') in `/private/var/run/host-uids.lock`; a second runner over any of them is refused.

**Mach messages.** One that a process queues to itself is the kernel's memory, which no limit counts: gigabytes in under a second.
The proxy and the front may send none. The VMM needs them to start its VM, and gives them up for good before the guest's first read of a disk, when
our kernel alone has run. No command is sent before it has said so, and a boot without that word fails.

**The guest's clock.** It stands still while the Mac sleeps. The runner compares the Mac's clock with one that also stops in sleep, once
a second, and where they have moved half a second apart it sets the guest's, by the image's `date` as root.

**The clients' sockets.** A broker that launchd starts makes none: launchd, as root, makes each client's from the job's plist, where the entry
under `Sockets` has the client's name, and hands it over. With the client's uid as that entry's `SockPathOwner` and 0600 (384) as its `SockPathMode`
the socket is the client's own file whatever account the broker runs as; the broker does not check that they are there. A call
made while the broker restarts waits for it. A job without an entry for a client does not start, and says which is missing. A broker started
by hand makes its own, as on Linux. Two clients whose socket paths in `config.toml` differ only in capital letters (`Dev` and `dev`, say, by
default) are refused, at the start and by `--check-config`, however the broker was started: to a Mac's disk as it comes they are one file, and
only one client would be served. That goes by the letters alone, so it refuses the two on a volume that tells capitals apart as well; and
outside ASCII it is not the disk's own rule: it does not normalise Unicode (an `é` of one character and one of two are not seen as the same), and `ß` counts as `ss`. The broker reads no plist: two
`SockPathName`s that differ from `config.toml` are not compared.

**The log.** launchd gives a service one file for its stderr and never cuts it. The runner and the broker, when launchd started them, keep
the last 16 MiB of theirs once it is over 64.

**Not held on a Mac.** A VMM that has been taken over can hold up to twice its guest's memory and `vmm_overhead_mib` until the runner's next
look, a quarter of a second at most on a Mac that is not overloaded. The runner's count leaves out what the kernel holds for a process's pipes,
sockets and event queues: about 150 MiB was seen left out, in a trial outside the profile, and the system's own limits are what bounds it. The
buffers of sockets come from one pool for the whole Mac, so a VMM that takes many can slow the network of the Mac and of the other guests
until it ends. A runner that is killed outright: a VMM, a proxy or a front ends with the runner's pipe, but one that has been taken over can stay,
with no look at what it uses. While it stays in the runner's process
group it was gone 0.01 s after the kill, in 8 runs of 8. No runner did that, so it is taken to be launchd, ending the group of a dead job. The
VMM's profile keeps it there: inside it `setsid`, `setpgid`, `posix_spawn` and `fork` were each refused (one try of each, by a small program, on
macOS 27.3). One that had left the group, which takes a way out of the profile too, ran until the next runner's start, which ends whatever runs under
its uids once it has hashed the image: 6.9 s after the kill in 5 runs, and 9.9 s in 3 where launchd held the new runner back, for the killed one had
run for under 10 s. Those are with an image of 4 GiB on an M4; a larger image takes longer. The local network: a taken-over proxy can reach its port 443, which the
runner's own address rules refuse only while the proxy is honest. The profiles list system calls by number, as they were seen on
macOS 27.3, the one version they were tried on: on another the runner says so when it starts, and in the error of a boot that fails.
There the VMM's refuses 334 of the 423 calls tried, and lets 36 through.

### Config (`/etc/hostside/runner.toml`)

```toml
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }  # the broker's uid, alone: a number or a user's name
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"   # the file must be named `firecracker`: the jailer names the jail after it
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.18.62"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000          # slot n's guest runs as uid and gid vm_uid_base + n
proxy_uid_base = 910000       # slot n's proxy runs as uid and gid proxy_uid_base + n
slots = 12                    # the pool of uids and CIDs, one per running guest: rarely what binds (*Admission*, below)
own_addresses = []            # beyond the interfaces' own prefixes, which are always refused: passed to the proxy as `--own`; a block like 10.0.0.0/8 or a bare address, never with host bits
tls_name_check = "enforce"    # `off`, `log` or `enforce`: what the proxy does with a tunnel's first TLS record, whose server name must be the granted name (*One connection*, step 8). `enforce` (the default) refuses a record that is not a hello naming the granted name; `log` lets every byte through and counts such a record as `warned`, to see what would be refused before enforcing; passed to the proxy as `--tls-name-check`
bundles = { agent = "/var/lib/hostside-runner/images/agent.ext4" } # named read-only images, mounted at /opt/bundle
cap_service_uid = "hostside-gateway"    # the gateway's user (or its uid as a number): register.sock's expected peer uid. Alone, it turns capabilities on
cap_uid_base = 920000         # the default: where every example puts the fronts, past the guests' and the proxies' ranges
cap_front = "/opt/hostside-runner/hostside-gateway-front"        # the default: hostside-gateway-front in the directory of the running hostside-runner
cap_front_sock = "/run/hostside-gateway/front.sock"        # the default: the gateway's front.sock
cap_register_sock = "/run/hostside-gateway/register.sock"  # the default: the gateway's register.sock

[limits]
vcpus_max = 2
mem_budget_mib = 5632               # guests are admitted while the sum of their mem_mib + overheads stays within this; inside the unit's 6 GiB
mem_mib_max = 1536                  # the most one guest may ask; the default is 2048
vmm_overhead_mib = 128              # added to a guest's memory for its Firecracker; its memory.max is 128 MiB above the two
proxy_mem_mib = 64                  # the proxy's memory.max
cap_front_mem_mib = 32              # each capability front's memory.max
disk_mib_max = 16384
disks_max_bytes = 107374182400      # the sum of every guest's disk size, running or stopped
state_reserve_bytes = 10737418240   # a create is refused while the state filesystem has less free
max_lifetime_secs = 691200          # a backstop on one session: no deadline further than this after the session's start (above the broker's largest timeout_max_ms, by a minute or more); "none": no maximum, and a session may have no deadline
halt_grace_secs = 10
halt_ack_secs = 2
ready_timeout_secs = 30
console_keep_bytes = 1048576        # of a guest's serial console, the most recent this many bytes (at least 4096)
consoles_kept_max_bytes = 268435456 # the consoles of deleted guests kept for the broker, all together, 4096 more each (0: none)
```

**`state_dir` must be root's alone.** `--check-config` and every start resolve
it (following symlinks, and walking every symlink target as written) and
refuse it unless the resolved directory is owned by root with no group or
other access (`0700`), and every directory traversed along the configured
path and its symlink targets is owned by root and not writable by group or
others; the refusal names the directory and the `chown` or `chmod` to fix it
(`chmod 0700 <path>`). The guest disks live there (`work.ext4`, root's 0600
while a guest is stopped), and a broader mode lets another local user read
one, or hold a place in the tree a symlink of the runner's own would then
walk through. `scripts/install.sh` sets `/var/lib/hostside-runner` to
`root:root` `0700` even when it already exists (docs/install.md).

`consoles_kept_max_bytes` bounds the pool of consoles a delete keeps (*What a
delete keeps*) or a failed boot does (*What a failed boot keeps*), each entry
counted its console and 4096 bytes: past it failed boots' go first, then the
oldest kept. 0 keeps none. `--check-config` warns when it is over 0
and under one full entry (`console_keep_bytes` and 4096), as a console the
guest filled would then be dropped as soon as it is kept, and
hostside-check refuses a broker that serves deleted consoles (`[logs]
retention_secs` over 0) beside a runner that keeps none.

**Capabilities** are on when `cap_service_uid` is set, alone: the gateway's uid as a number
or as its user's name, resolved when the file is loaded (a name that is no user stops the
start: `cap_service_uid: hostside-gateway: no user named hostside-gateway`). The other four keys then default:
`cap_uid_base` to 920000, `cap_front_sock` and `cap_register_sock` to `/run/hostside-gateway/front.sock`
and `/run/hostside-gateway/register.sock` (the gateway's `[listen]`, deploy/hostside-gateway.toml), and
`cap_front` to `hostside-gateway-front` in the directory of the running `hostside-runner` (for
`hostside-check`, which loads the same file, the installed runner's, `/opt/hostside-runner`), checked as an
explicit path is (root's, not writable by group or others, executable). The 920000 is a fixed
number, not one counted from the other two bases or from `slots`: every example lays the
ranges out as guests 900000, proxies 910000, fronts 920000, and a fixed number keeps the
fronts' uids where they are when `slots` changes. The default gets the checks a given one
does (not 0, no overlap with the guests' or the proxies' range, not past u32); when it fails
one, the line says so and names the way out: `cap_uid_base and vm_uid_base: the two ranges of
slots overlap (920000 is the default: set cap_uid_base to `slots` uids that overlap neither
the guests' nor the proxies', and not 0)`. Any of the four given without `cap_service_uid`
is refused. The five given as before (a number for the uid) work unchanged and warn of
nothing. `--check-config` ends with what is in force, each marked: `capabilities: on`;
`cap_service_uid: hostside-gateway is uid 950 (given)`; `cap_front: /opt/hostside-runner/hostside-gateway-front
(default)`; `cap_uid_base: 920000 (default)`; `cap_front_sock: /run/hostside-gateway/front.sock
(default)`; `cap_register_sock: /run/hostside-gateway/register.sock (default)`; or `capabilities: off`.

**Admission.** A guest holding a slot (running, starting, or kept for a process
that survived SIGKILL) takes `mem_mib + vmm_overhead_mib + proxy_mem_mib`, and
`cap_front_mem_mib` when capabilities are enabled, MiB of
the budget: what its two cgroups may use. A create or start is admitted while
the guest's own cost is no more than `mem_budget_mib` and the sum over every
such guest, itself included, is within that budget. A guest whose own cost is
over the whole budget is `too_big` (400); one that could fit on an empty host
but does not fit with the guests now holding slots is `limit` (429), with a
message saying what it needs and what is free (the broker's `capacity`). A
slot is taken and given back with its share,
at the create, the start, the undo of a failed boot, the end, and the restart's
reconciliation: a slot kept for a process that survived SIGKILL keeps its share
too, at the memory its record says (the most a guest may ask where it says
nothing). `slots` only bounds the uid/CID pool and is a second, rarely binding,
limit. With the example's 5632 MiB and the defaults (192 MiB a guest): 8 guests
of 512 MiB (5632 exactly), or 3 of 1536 (5184), or 3 of 1536 + 1 of 256
(5632 exactly). The proxy's default 64 MiB is its worst case with a margin:
64 tunnels at two 64 KiB relay buffers each are 8 MiB, its runtime and rules
a few MiB more, and what the kernel charges its sockets.

A value that does not parse, an unknown key, a path that is not there, a file
of the five that is not root's or is writable by group or others, a
`firecracker` not named so, the image or the kernel on another filesystem
than the state directory, a state directory whose jail paths would pass the
107 bytes of a socket's name, a user that is not there, an overhead of 0, or
a `mem_budget_mib` smaller than one guest of `mem_mib_max` (with its two
overheads) stops the start. So does a `disks_max_bytes` under 1 MiB, the
smallest disk; a `max_lifetime_secs` over 9223372036854775 (or a word but
`"none"`); a `listen.path`
with a `.`, `..` or empty part, or longer than a socket's address holds; and a
pool of uids that holds a service's uid or an account's of this host
([config-map.md](config-map.md), *Values a config may not have*).
`[limits]` may be left out but not half-written wrongly. The values above
are the defaults, but three that the example sets for its host:
`mem_budget_mib` (default 3584), `mem_mib_max` (default 2048) and
`max_lifetime_secs` (default 86400). `hostside-runner --check-config [PATH]`
validates, prints what it found, and starts nothing.

**The disks and the state filesystem.** Disks are sparse and admitted by
their sizes: `disks_max_bytes` bounds the sum of the sizes, and
`state_reserve_bytes` is asked of the filesystem's free space at a create and
at a growth alone. At a session's end, under the guest's turn at a start, and
when an unfinished start is cleared, the runner records the disk file's actual
length, warning if it grew; a start
refuses a disk over `disk_mib_max` with `disk_too_big`. If the end cannot read the
length it logs an error and keeps the recorded size; a start that cannot read
it fails with `internal`. The jailer sets the VMM's file size limit to the
admitted disk size. This limit applies to every file the VMM writes, not only
the workspace disk. A new blank disk's first format leaves the journal blocks
unallocated until written, so its `disk_used_bytes` and the filesystem space
used can initially be lower; environments copied from it can reflect that too.
The free-space check sees the actual filesystem free space. Nothing stops a guest from filling the disk it was
admitted with, so the two limits protect the host only when the state
filesystem holds at least `disks_max_bytes + state_reserve_bytes`: give the
state directory a filesystem of its own of that size, or lower
`disks_max_bytes` to fit the one it has. Where the filesystem is smaller the
runner still starts, and says so: a `warning:` line of `--check-config`, and
a warning in the log at every start. On such a host guests writing their own
disks can bring the filesystem to zero free; creates and growths are then
refused (`limit`), and a record that cannot be written is an error in the
log (a seal's is the seal's failure, *Sealed guests*).

### Changing the limits without a restart

Every `[limits]` key and `slots` can change while guests run. Edit the file,
then reload:

```
sudo systemctl reload hostside-runner          # Linux: the unit's ExecReload= runs the line below
sudo /opt/hostside-runner/hostside-runner --reload   # a Mac, or by hand: the same, at the terminal
```

`hostside-runner --reload [--config PATH] [--pid PID]` checks the whole file
as `--check-config` does. A file with a problem is refused there, with the
same lines, and the runner is not asked. A good file is sent on: SIGHUP to
the runner. The runner reads the file again, checks it again, and compares it
with what is in force. Then it answers, and `--reload` prints the answer and
exits 0 when the file is in force, 1 when it is not:

```
hostside-runner: /etc/hostside/runner.toml is in force (generation 3, sha256 9f2c…)
  slots: 8 -> 12
  limits.mem_budget_mib: 20480 -> 40960
  8 guests running, none touched
```

**Whole or nothing.** Every other key needs a restart, which ends every
guest. A file that changes one of them is refused whole: no limit is
applied either, and each such key is named (`own_addresses: changed, needs
a restart (each guest's proxy was given it at its boot); a restart ends every
guest`). So a reload that succeeds means the whole file is in force, byte for
byte: the answer carries the sha256 of the bytes applied. To apply the
limits now, put the restart key back and reload again.

**No running guest is ended or slowed by a reload,** and its memory and size
stay as they were at its boot. A lower number refuses new boots. Two kinds
reach a running guest at its own next step: an extend is judged by the new
`max_lifetime_secs`, and its end uses the new halt timings.

| key | from when |
|---|---|
| `mem_budget_mib`, `slots`, `vcpus_max`, `mem_mib_max`, `disk_mib_max`, `disks_max_bytes`, `state_reserve_bytes`, `max_lifetime_secs` | the next create, start, growth or extend. A budget below what the guests hold now refuses until enough of them end (`mem_budget_free_mib` is 0 meanwhile). A kept guest bigger than a new maximum is `too_big` at its next start, as after a restart. A session keeps its deadline; an extend past a new `max_lifetime_secs` is `too_long`. A `"none"` taken away leaves a session with no deadline running, with none, until it ends some other way; the next create or start with none is `too_long` (`limits.max_lifetime_secs: none -> 691200`) |
| `vmm_overhead_mib`, `proxy_mem_mib`, `cap_front_mem_mib`, `ready_timeout_secs`, `console_keep_bytes` | the next boot. Each boot is admitted and capped with one snapshot of the numbers: its memory limits follow from the cost it was admitted at, whatever a reload does during the boot. Running guests keep theirs. A console read is capped at the new `console_keep_bytes` at once |
| `halt_grace_secs`, `halt_ack_secs` | the next end. An end already under way keeps its timings |
| `consoles_kept_max_bytes` | the next trim, within a minute. Lowered, it deletes the oldest kept consoles of deleted guests: no guest ends, but those logs are gone |

**Fewer slots** close the slots past the new count. A guest in a closed slot
keeps it, and its share of the budget, until it ends. Then the slot is not
handed out again, and `slots_free` never counts it. **More slots** first
lock the added uids against other runners (*One runner at a time* in
docs/cap.md): if another runner holds one, the reload is refused and nothing
changes. Uids once locked stay locked until the runner exits, so slots
closed and opened again take no lock. On a Mac, whatever runs under an added
slot's uids is ended first, as at a start. A record that names a slot past
`slots` (written before a shrink, by a runner that then restarted) has that
slot's uids locked at the start too, before the reconcile, and on a Mac swept
with the rest.

**`MemoryMax`.** The unit's `MemoryMax` bounds the runner and every guest.
A budget over the runner's own cgroup `memory.max` is a warning, not a
refusal: a budget may promise more than there is, on purpose. Raise both
together. `sudo systemctl set-property hostside-runner MemoryMax=41G` takes
effect at once and ends nothing.

**The broker.** Nothing is cached there that a reload makes wrong. It learns
"no room" from the runner's own refusal. A create that waits for room retries
within 30 s after a raise. The `hostside_runner_*` gauges come from its sweep
(every 2 minutes by default), so they can be one sweep old.
`hostside-check` reads runner.toml from disk, which after a successful reload
is what is in force.

**What is in force** is in `in-force.json`, beside the runner's socket
(`/run/hostside-runner/in-force.json` for the shipped config), 0644. The
runner writes it, whole by a rename, once it serves and after each reload:
`pid`, `boot` (the host's boot id, empty on a Mac) and `started` (when that process started, so a pid reused since is
not taken for it), `generation` (1 at the start, one more for each reload applied),
`path`, `sha256` and `since_ms` of what is in force, `slots`, every
`limits` key, `attempts`, and `last`: the last reload's `n`, `at_ms`,
`sha256`, `outcome` (`applied` or `refused`), `problems`, `changes`,
`warnings` and `running`. Beside it is `in-force.lock`: the runner holds
an exclusive lock on it for its whole life, taken before it writes the
record, and never removes it. Runners whose sockets are in one directory share
the record and the lock, so only the first can reload: give each runner its
own directory. A second runner there does not get the lock: it logs an
error, writes no record, and leaves the first one's alone. A runner that ends removes only its own
record.

`--reload` takes the record and the lock file only when each is a regular
file, not a link, owned by root or by the user running it, and writable by
nobody else; otherwise it names the file and signals nothing. It signals
only the pid named in the record, only when that runner reads the same file,
and (with `--pid`, as the unit gives `$MAINPID`) only when it is that pid. It
opens the process first, then checks that it started when the record says,
that somebody holds the lock, and that the record still names that pid, then signals through what it opened: a
pidfd on Linux; on a Mac, the pid with its start time, looked at again just
before the `kill`. (A Mac has no pidfd, so an instant is left there in which
the runner could end and another process get its pid.) With no record, or nobody holding the lock, it refuses and
signals nothing: the runner is still starting, is gone, or is older than
`--reload`. That matters: a runner older than this ends at SIGHUP, and every
guest with it. An older binary does not know `--reload`, and refuses it.

**SIGHUP** is ignored from the runner's first line, and a reload once it
serves. A bare HUP in the first moments of a start, while the runner reads its
file and hashes the image, is lost, and the runner starts with the file it
read: `--reload` says it is still starting, so use that. A HUP after that and
before it serves waits, and a HUP while it stops is refused.
`systemctl kill -s HUP hostside-runner` is a reload, never an end. Reloads
run one at a time; HUPs that come during one are one more reload after it.
`--reload` waits for the answer about the bytes it checked. If the file was
written again since, it says so, with the runner's answer about the newer
file, and exits 1. It waits 30 s at most.

### State, and the jail

```
<state_dir>/vms/<id>/meta.json     the guest's record: sizes, times, the last end and its usage, the last CPU reading, the image its last boot ran on, whether it is sealed
<state_dir>/vms/<id>/work.ext4     its workspace disk (sparse); root's 0600 while it is stopped
<state_dir>/vms/<id>/console.log   the guest's serial console, its last console_keep_bytes: guest content, root's 0600
<state_dir>/vms/<id>/console.cut   there when the console was cut to its tail, at any boot since the guest's create: empty, root's 0600
<state_dir>/vms/<id>/connections.json   the last session's connection records (HS-111), when it kept them: hostnames, so root's 0600, never logged; gone at the next boot and with the guest
<state_dir>/kept/<id>/             a deleted guest's, or a failed create's, console.log and console.cut, and kept.json ({"at_ms","until_ms"}): root's 0700
<state_dir>/jail/firecracker/<id>/root/   the jail while it runs (the jailer's own layout: <base>/<exec file's name>/<id>/root)
<state_dir>/shared-images/<key>/base.ext4   a client's own copy of the image, for share_base_image (*A shared root*): root's 0444, its directories root's 0700; every one removed at the runner's start
```

`console.log` is **guest content**: a guest's root can write any bytes to
its serial port. The runner reads the console's pipe into the file and keeps
it from growing past twice `console_keep_bytes` (cut to its last
`console_keep_bytes` when it would, and once more at the end); it is root's
0600, never logged or shipped, and read with `cat -v`. It runs across the
guest's boots: a create's boot begins it empty and removes `console.cut`; a
start's goes on from its end, `console.cut` kept (what was dropped stays
dropped), so a crash's last words are still there after the guest is started
again. (A start finds no file to go on from in one case: a delete that moved
the console into the pool, *What a delete keeps*, then failed to remove the
directory. That start begins a new file, which the guest's reads are served
from; the kept one is replaced at the next delete that keeps.) Each boot
first writes one line of the runner's own, `hostside-runner: boot at
<RFC 3339 UTC>` (to the second; after a newline if the file did not end with
one, a `\r` at its end included), before anything of the guest's: nothing in
it is the guest's, though a guest can write the same bytes. The first cut that
drops bytes makes `console.cut`, so a read knows the start is gone. The writer and
every read take the guest's console lock, so a read never sees a cut half
done. The runner serves it to the broker alone (`GET /v1/vms/{id}/console`),
and the broker to the sandbox's own client alone (SPEC.md, *The console*).

**A guest's network counts** (HS-59) are served to the broker alone too
(`GET /v1/vms/{id}/network`): `{"live", "names", "caps"}`. A running
guest's are `live: true`, read now: its proxy's counters' `names` and, for a
capability-enabled guest, its slot's counts from the gateway (`counts` on
`register.sock`); the proxy's client is held only while the question is
written (5 s at most, for a proxy that stops reading), never across its
answer, so a read holds up a policy swap or an end no longer than that; a
read behind a policy swap waits for the client, 35 s at most (*The proxy's
process*). A guest whose end is under way is waited for, for a fixed time,
the end's worst case as the runner counts it (`runtime.rs`,
`end_beyond_the_halt`): its halt's ack and grace, and every step past them
at its limit (the slot's `clear` before the halt and again after, each a
reconnect and the clear when there is no connection, counted as three
registry replies, 5 s each; the front's `revoke`; the halt's connection and
a SIGKILL's wait; `finish`'s shutdowns of the proxy and the front, their
cgroups, the console's task and the guest's cgroup), and 10 s more: 123 s
at the defaults. The count takes a reconnect as having no slot to set; a
reconnect is `1 + slots` round trips, each under the reply timeout (5 s),
and a `clear` more for each set the gateway refuses, so an end that
reconnects with other slots running, to a slow gateway, can take 5 s more
a slot than the read waits. The read's wait does
not stretch with it: an
end that is over within the wait has its end's counts answered; one that
outlasts it is `internal` (the broker's `broker_upstream`), and the end
goes on to its end. No swap is ever under way in an end (both hold
the guest's turn), so the swap's 35 s is not in that wait but before it: a
read behind a swap at its bound, its own steps each at their limit (its
line and its answer, 10 s; the gateway's counts, a reconnect (its claim
and a `set` a slot) and the count: 15 s, and 5 s more a slot), then an end
that begins just as they finish and is waited for through its whole 123 s,
is 183 s, and 5 s more a slot for the counts' reconnect. A read past the
broker's own 180 s is `internal` too.
Otherwise they are its record's `last_end.usage` (`live: false`; empty
before its first end). An end that a runner's start recorded (`runner_restart`
of a runner that was killed) read nothing, one whose proxy never gave its counters (or that took up an end
which had taken them, *An end that stops half-way*) read no names, and the
end of a capability-enabled guest whose slot's `clear` was never
acknowledged read no caps (with no grants too: the gateway counts a guest's
refused calls): its usage says `counts_lost: true`, and the read carries it,
so the broker keeps and serves none of it (never an empty answer for counts
that were lost). A read changes nothing and logs nothing of them. A gateway that cannot give
a running session's counts (one from before `counts`, a dropped connection,
a refusal) makes the read `internal`: a session's caps are never answered as
none when they were not read. `not_found` for an id with no guest (the
broker answers a deleted sandbox's from its own row).

**A guest's connection records** (HS-111; SPEC.md, *The audit*; ADR-0011)
are served to the broker alone too (`GET /v1/vms/{id}/connections`):
`{"session","connections":[…],"total","lost"}`. They are the last session's,
as its end wrote them to `vms/<id>/connections.json` (root's 0600, made
anew at every end of a session that kept records, however it ended: a stop,
a delete, the deadline, a crash; never for one that ran off; removed at the
next boot, and gone with the guest at a delete): the
proxy's `connections` pages at its shutdown, merged into one copy of at most
4096 records, each judged again as it is read (a hostname as the proxy
normalises one, never an address or a raw invalid name; a port; one of the
closed outcome words; whole nonnegative counts), a record answered open
replaced by its final version, the displaced ones dropped. A row that is
not the proxy's is dropped and the set marked `lost: true`; so is a page
that does not come, a record still open at the end, a proxy that said it
kept records and gave none, and an end taken up before the first attempt had
written the file: a session that ran with the recording on is never answered
a complete empty record unless its proxy said it made no connection. A
session that ran off (`audit_connections` false or absent at its boot, or a
proxy from before the records) answers `{"session":n,"connections":[],"total":null,"lost":false}`, and writes
no file: `connections.json` is made only at the end of a session that kept
records, however it ended.
A running guest's are not read while it runs, as no other stopped-guest-only
call is (`conflict`); a read changes nothing and logs nothing of them. The
file's content is the record's and the route's alone: never the log, never
a guest object, never `counters`. A runner killed under a session: the next
start ends it as `runner_restart` with its proxy gone, its file says `lost`, if
the session kept records. `not_found` for an id with no guest.

**What a delete keeps.** A delete with `?keep_until_ms=<unix ms>` in the
future moves the guest's `console.log` and `console.cut` into
`<state_dir>/kept/<id>/` with `kept.json`, before the guest's directory
goes; without it, or with a time past, nothing is kept, as before. The entry
is built as `kept/.<id>.new` and renamed into place, and its console moves
last (`kept.json`, then `console.cut`, then `console.log`). A runner that dies
in a keep leaves a `.new` that has the console with its record, which the next
trim (the start's) finishes as the keep would have, or one without it, which
goes: the console is then still in the guest's directory, which the delete,
failed with the runner, left, and a delete asked again keeps it. A
`console.cut` that had moved goes back beside it first, so its start stays
marked as dropped; a keep that fails puts back what it moved the same way. The broker
sends `keep_until_ms` at every delete its client could still ask after
(SPEC.md, *The console*). An entry goes at its `until_ms` (a read past it
finds none, and removes it), and the pool is held to
`consoles_kept_max_bytes`, failed boots' going first and then the oldest
kept, at every keep, the
runner's start, and once a minute: each entry counts its console's bytes and
4096 more (`kept::ENTRY_BYTES`, for its directory, record and mark), so
entries of empty consoles are bounded in number too (65536 in the default
256 MiB). The log says how many bytes were kept and what a trim did, never a
byte of them. A create of an id removes an entry of it, and a `.new` of it
a keep left, before the id is claimed: under the pool's lock, which every
create takes, but no lock on the guests held across it. It fails
(`internal`, having taken nothing) if they will not go, so a read of the id
never finds an earlier guest's console as the new one's, and no trim later
finishes an earlier guest's keep into the id's entry. The pool is the runner's own record: a restart
keeps it, each entry with its time. It holds consoles alone: a deleted
guest's last session's counters, which its client may still read for the
broker's retention (HS-59), the broker keeps on its own row from the end's
`last_end.usage` (SPEC.md, *The network counts*), so the pool's trim never
takes them and a sandbox without a console still has them. The proxy's stderr,
too, is drained and counted (lines and bytes: what the log says of it), never
kept.

**What a failed boot keeps** (HS-268). A create whose boot fails removes the
guest's directory, and with it what the jailer, Firecracker and the guest had
printed: often the only word of why. So the runner first moves the console
into the same pool, as a delete that keeps does:

- **How long:** 24 hours, a constant (`kept::FAILED_BOOT_KEPT_MS`). It does
  not follow the broker's `[logs] retention_secs`, 0 included.
- **Where:** `<state_dir>/kept/<id>/console.log`, readable by root only. No
  client is served it: the broker's row of such a create is `failed`.
- **Off:** `consoles_kept_max_bytes = 0` keeps none, of deleted guests either.
- **Room:** the pool's cap. Past it failed boots' consoles go first, the
  oldest of them first, and only then deleted guests': those were promised to
  their clients (`logs_until`), so failing creates never push one out. A pool
  full of deleted guests' consoles keeps no failed boot's.

The log's line says where, and nothing of what is in it, since a guest may have
written it (G-9, ADR-0009):

```
WARN the boot failed: the disk and the record are removed, the console is kept id=v-… error=exited: the process ended before ready, exit code 1 console=/var/lib/hostside-runner/kept/v-…/console.log
```

Read it with `cat -v`. Where none is kept the line says so. A boot
that failed before there was a process (the disk, the proxy, the jail) has no
console. One whose process survived SIGKILL keeps its directory, console
included; the next start of the runner that finds the process gone keeps the
console before that directory goes, as it does for a create the last runner
died in. A start's failed boot keeps nothing here: its guest stays, and its
console with it. On a Mac the console holds the guest's words alone (the VM
helper's own are in the runner's log), and a failed boot does not wait for the
console's writer, so its last words can be missing.

**The image** (HS-88). The runner hashes its `image` file (SHA-256, 64
lowercase hex) when it starts, and keeps the hash with the file's identity
then: its device, inode, size and mtime, read by `stat`. It reads the
identity again each time it answers `GET /v1/health` and at each boot, and
hashes the file again when the identity differs, so an image replaced under
a running runner shows in the health's `image` at its next read, with no
boot needed. A boot links the file into its jail anew (step 2, below); after
linking, the runner compares the linked file's identity with the one it
hashed and hashes again if they differ, so a guest's hash is of the file its
jail links. That hash is the guest's `image` (*The API*), kept in
`meta.json` from that boot until the next. One hash is made at a time,
under a lock of its own, and a caller that finds the identity unchanged
takes the hash kept. A file the runner cannot hash leaves `image` `null`, in
the health and in a guest booted then, and the runner logs why; the boot
goes on. A boot's deadline is enforced before the boot waits for a hash, and
it waits no longer than that deadline: a guest whose hash is not known by
then has `image` `null` for that session, and the hash, which goes on, is
kept for the next boot. A guest's `image` is `null` too when the launcher
cannot say which file its jail linked, and when the file that was read is
not the one linked: a guest is never given the hash of another file.

The health also says what the image was built without, `image_without`, read
from the file's ext4 label each time: `without-rust` (which
`image/build.sh --without rust` writes) is `["rust"]`, and any other label, or
none, is `[]`, since an image from before the label holds everything. It is
`null` for a file that is not ext4 or cannot be read, and for a label
`without-` something this runner does not know.

**Sealed guests** (HS-88). `POST /v1/vms/{id}/seal` makes a stopped guest's
disk a starting point that never boots again (SPEC.md, *Environments*). The
call takes the guest's turn, so it waits behind a start, a copy or a delete
already queued for it, and seals only a guest that is stopped and whose
process is gone: one running, starting or stopping is `conflict`, and one
whose slot is kept for a process that survived its kill is `slot_kept`
(nothing else lifts that hold, so the seal cannot be asked again to any
effect until the runner restarts). Sealing a sealed
guest succeeds and changes nothing. The answer is the guest object, which
carries the disk's size (`disk_size_bytes`), what it holds
(`disk_used_bytes`) and the `image` of its last boot: the broker takes an
environment's size and `base` from it, not from its own record. The size is
the disk file's length, read under the turn: a growth whose record could not
be written leaves a record smaller than its file, and the record written
with the seal carries the file's length. The mark is
`meta.json`'s `sealed`, and a seal is durable or did not happen: the runner
writes the guest's record with the mark first, by the whole-file write and
rename every record is written by (*State, and the jail*), and only once
that write has succeeded does it hold the guest sealed and answer. A write
that fails is `internal`, with nothing marked, so the guest is as it was and
a seal sent again tries again. A guest already marked answers the same
success and writes nothing. A runner that starts reads the mark with the
record: a guest whose record on disk is sealed is sealed. From then
the guest's `start` is `conflict` for good, and so is a growth of its disk
(`POST /v1/vms/{id}/disk`); its `GET`, its listing, a copy of it (`copy_of`)
and its delete work as for any stopped guest. Nothing takes the mark away: a
sealed guest is deleted, never unsealed.

At `start` and at `disk`, the order is: a body of the wrong shape is
`bad_request` first; then what is judged of the body alone, before the
guest's turn and for a sealed guest as for any (at `disk`, a `new_mib` of 0
is `bad_request` and one over `disk_mib_max` `too_big`; at `start`, the names,
a `vcpus` or `mem_mib` of 0, the boot and capability options, and a deadline
already past when the call came, `bad_request`, and `vcpus` over `vcpus_max`
or `mem_mib` over `mem_mib_max` `too_big`); then, under the guest's turn, a guest
that is not stopped is `conflict`, and a sealed one is `conflict`, before
anything judged against the guest: at `disk`, a slot kept for a survivor
(`slot_kept`), a size below the disk's (`bad_request`), the same size (no
change) and the room for the growth (`too_big` if the resulting disk exceeds
`disks_max_bytes`, else `limit`); at `start`, a deadline that
passed while the call waited for the turn (`bad_request`), the lifetime
(`too_long`), a slot kept for a survivor (`slot_kept`), the disk's actual
length (`disk_too_big`, with the disk's MiB and the maximum),
and a free slot and
memory budget (`too_big` if the guest's own cost exceeds `mem_budget_mib`,
else `limit`). So a sealed guest
asked to shrink, or to keep its size, is `conflict`, and so is a sealed
guest's start whose deadline passed during its wait; one whose deadline had
passed when it was asked is `bad_request`. The seal's own body is judged
first too, before the turn: no body or `{}` is taken, and anything else is
`bad_request`, whitespace alone and a body over the API's 64 KiB included.

**Starting a guest**, in this order (with `--no-api` the guest boots the
moment Firecracker starts, so everything is in place first; the jailer takes
a chroot that already exists):

1. A free slot `n`: the guest's uid and gid `vm_uid_base + n`, its proxy's
   `proxy_uid_base + n`, its vsock CID `3 + n` (each guest's CID differs). A
   slot is held from the start of the boot until the guest has ended; a
   stopped guest holds none, so a started guest may have another slot than
   the time before (its disk and record are what stay). The record keeps the
   slot it holds (`meta.json`'s `slot`, never in the API's guest object), and
   a session's end frees that slot alone, by its index.
2. The jail, made **new**: if a process of an earlier session of the id is
   still in its cgroup the boot is refused and nothing is touched; otherwise
   whatever an earlier session left (jail, cgroups) is removed first, without
   following anything in it. `<id>` is root's `0700`, and every directory is
   made with `mkdirat` and entered with `openat(O_NOFOLLOW | O_DIRECTORY)`,
   every entry made through its directory's descriptor (`O_EXCL`, or
   `EEXIST`), so nothing a guest once put in a jail is ever built into. The
   jail's root, `0700`, the slot's uid's (`/dev` root's `0755`). In it: **hard links** of the
   kernel (`/vmlinux`) and the image (`/rootfs.ext4`; for a shared root, the
   client's own copy of it, *A shared root*), root's 0444, the
   image's identity checked against its hash once it is linked (*The
   image*, above); a hard
   link of the workspace disk (`/work.ext4`), the slot's uid's, 0600 (a hard
   link is the same inode, so the runner chowns it back to root 0600 when the
   guest ends); `/vm.json`, root's 0644. The
   state directory and the images must be on one filesystem, for the links.
   What the jailer v1.18 then does by itself: it copies the exec file into
   the jail (`/firecracker`, the slot's uid's), makes `/dev/kvm`,
   `/dev/net/tun`, `/dev/urandom`, `/dev/userfaultfd` and `/run`, mounts a
   tmpfs there in a new mount namespace, `pivot_root`s, chmods `/` `0700`
   and drops to the uid.
3. The proxy: the runner binds `v.sock_1080` in the jail's root, chmods it
   0600 and chowns it to the slot's uid, makes `proxies/<id>` (`memory.max`
   `proxy_mem_mib`, `pids.max` 32), and starts `hostside-proxy` from the forking thread
   with the socket as fd 3, stdin and stdout the control channel, `--own
   <prefix>` for each of `own_addresses`, `--tls-name-check` with the config's
   `tls_name_check`, and in the child before the exec:
   the bounding set emptied (`PR_CAPBSET_DROP`, every capability), the groups
   joined to its cgroup (while still root: the cgroup's files are root's),
   `RLIMIT_NOFILE` raised to 65536 within the unit's hard limit (a tunnel
   holds six descriptors, 64 tunnels at most), the groups dropped, the gid
   and the uid set to the proxy's, what is left cleared (`capset`),
   `no_new_privs`, `PR_SET_PDEATHSIG` `SIGKILL` (after the uid changed: the
   kernel clears it on a change of credentials), and a check that the parent
   is still there; nothing in the child allocates. Its environment is
   `RES_OPTIONS=timeout:2 attempts:2` and nothing else, the runner's own
   variables cleared (glibc's resolver: a lookup that never
   answers releases its place, of the eight). The listener must reach the
   binary without close-on-exec (a `dup2` onto its own number leaves the
   flag: the runner clears it). It sends
   the policy and waits for `ready` (10 s); every line to the proxy and every
   answer of its is waited for 5 s (a policy swap's `ok` in its turn, below),
   and a line of its over 256 KiB (16 KiB
   before 2026-11-29: its counters carry `names` now) is dropped,
   so a proxy that stops reading or floods its stdout holds no turn. The
   proxy answers each line with one, in order, so each answer goes to the
   oldest question still waiting for one, and is never queued: a question
   that gave up keeps its place, and its late answer is dropped, never taken
   for a later question's. A network read's `counters` holds the proxy's
   client only while its line is written (5 s at most, for a proxy that
   stops reading), and waits for its answer holding nothing (since HS-59, so
   a read holds up a policy swap or an end no longer than that); a policy
   swap holds the client for its whole round trip, its line's write (5 s at
   most) and its `ok`'s wait in its turn (30 s at most, below), so a read or
   a shutdown behind it waits up to 35 s; a swap's caller holds the guest's
   turn throughout, so a stop, a delete or the deadline waits that long too,
   and no end begins under a swap. The **5th**
   answer that comes with no question waiting, or the 8th line that is none
   of its answers, is a compromised proxy, killed through its pidfd; so is one
that has gone silent: a question that finds an earlier one given up (its
time ran out, or its caller went) still unanswered, and nothing answered for
**30 s** since that one was asked or since the last answer, whichever came
later, is not asked. **Connection records** (HS-111): once `ready` has said
the proxy keeps them (`"connections":true`; a proxy from before says
nothing of it), a create or a start that asks `audit_connections` sends the
policy once more with `"connections":true`, its `ok` awaited as a swap's is,
before the jailer is spawned, so no attempt precedes the recording; a proxy
that does not confirm that line is killed and the boot fails as one whose
proxy's start failed (`boot_failed`). One that did not say it is never asked
the field, and the session runs with no records (its guest object says so).
At a shutdown (*Ending a guest*) the runner asks `connections` until a page
says `more: false` (each within 5 s, 64 pages at most), then ends the
proxy's stdin: the proxy exits at it, and the 5 s for its exit start after
the last page. A proxy that answers, however slowly, is never killed
for its silence; past **64** questions given up and unanswered, a network read's is
refused instead (`internal`), the proxy left as it is, while a policy swap
and a shutdown are always asked. An exited proxy is gone to every question.
A question still waiting when the proxy is killed is answered at once that
it is gone, as at its stdout's end. **A policy swap the proxy does not
confirm ends the sandbox** (since HS-59). A swap's `ok` is waited for in its
turn, behind the answers owed to the questions asked before it: **5 s** from
the later of its asking and the last answer the proxy gave to any question
(so each answer ahead of it starts the 5 s again, and a slow proxy's swap is
waited for), and never past **30 s** from its asking. A swap whose line is
not written whole, whose `ok` does not come in that time, that is answered
otherwise, or that finds the proxy gone has the proxy killed through its
pidfd, so the guest never runs on names it may no longer hold; the caller's
error is the swap's own, as before. The 30 s is the one bound a proxy that
answers can pass: more than 30 s of answers owed ahead of a swap, each in
under 5 s (64 reads given up, each answered 0.5 s late, would be 32 s), ends
the sandbox too. **A guest
does not outlive its proxy**: a proxy that ends while its
   guest runs (killed so, or failed) has the guest killed with it, which
   normally ends as `crash` (a stop, a deadline or a delete that takes the
   guest's turn first records its own reason: `halt`, `deadline` or
   `killed`).
4. The jailer, with Firecracker's own arguments after `--`:

   ```
   jailer --id <id> --exec-file <firecracker> --uid <vm uid> --gid <vm uid>
          --chroot-base-dir <state_dir>/jail --cgroup-version 2
          --parent-cgroup <own cgroup, relative>/guests
          --cgroup memory.high=<mem_mib + seven eighths of vmm_overhead_mib; see below>
          --cgroup memory.max=<mem_mib + vmm_overhead_mib + 128 MiB> --cgroup pids.max=64
          --resource-limit fsize=<admitted disk size in bytes>
          -- --config-file /vm.json --no-api
   ```

   The guest's cgroup also holds the host's page cache for its disk. A guest
   that has touched all of its memory leaves only `vmm_overhead_mib` for that,
   and a burst of writes fills it with pages that must reach the disk before
   they can be dropped. At `memory.high` the writer waits for the disk. Without
   it, a host kernel with the multi-gen LRU (`/sys/kernel/mm/lru_gen/enabled`)
   and a busy disk killed such a guest, however much memory the host had free.
   The kernel holds a writer only once its write is charged, so writes run past
   `memory.high`, by 44 MiB at the most measured. `memory.max` is therefore 128
   MiB above what the guest was admitted at. `mem_budget_mib` does not count
   those 128 MiB: only a guest held at `memory.high` uses them, for as long as
   its writes take. In the worst case every guest does at once, or a Firecracker
   that has been taken over keeps them.
   `vmm_overhead_mib` must also hold what cannot be dropped: the host's page
   tables, 4 MiB for each GiB of the guest, and up to 16 MiB for Firecracker
   and the kernel. `memory.high` is never below that, since it would slow the
   guest for good. With the default of 128 the room above it shrinks from 24
   GiB of guest memory and is gone at 60: raise the overhead for such guests.

   Not `--daemonize` (it would send the console to `/dev/null`). Stdin is a
   pipe the runner holds open and never writes to (Firecracker v1.18 takes a
   tty or a FIFO alone as serial input and simply ignores a pipe: nothing is
   ever typed into the guest); stdout and stderr are one pipe, the console.
5. Readiness: the runner connects to `v.sock` in the jail's root, sends
   `CONNECT 2500\n`, reads `OK …\n` a byte at a time (so nothing of the
   agent's first frame is consumed), reads the agent's `ready` frame (at most
   4 KiB; its `v` must be the protocol's (`VERSION`, 3): another version ends
   the boot at once, both versions in the `boot_failed` words, since the image
   is then not of this build; its `work` kept only as one of `rw`, `ro`,
   `none`, and its `build` only as a word of at most 64 of `[A-Za-z0-9._+-]`,
   the stamp `image/build.sh` bakes in, which the `ready` line logs:
   nothing else of a guest's is ever logged), and closes; retried
   every 50 ms until `ready_timeout_secs`, and given up at once if the process
   ends (then SIGKILL through its pidfd, and everything removed).
   The guest is then `running`; `boot_ms` is from the jailer's start to that
   frame.

   **The vsock is the guest's, so every connection to it** (this probe,
   `halt`, `open`) is made in two layers. The jail's root is opened as root
   (`O_PATH | O_DIRECTORY | O_NOFOLLOW`: the path to it is root's), then, on a
   thread started for the one connect, `setgroups(0)`, `setfsgid` and
   `setfsuid` to the slot's (raw calls: that thread's alone; an fsuid not 0
   drops the filesystem capabilities too), `connect` to
   `/proc/self/fd/<root>/v.sock`, and the credentials back: a symlink the
   guest put at `v.sock` leads only where its uid could go anyway. Then,
   before a byte is written, the listener's `SO_PEERCRED`: its pid must be
   the guest's Firecracker's (the jailer's pid: the jailer execs it in place,
   with no `--new-pid-ns`), its uid and gid the slot's, and the pidfd must
   still say that process is not reaped (so the pid is not another's).
   Anything else is closed unwritten: at readiness the boot fails at once
   (`boot_failed`), at `halt` the end goes on to the grace and SIGKILL, and at
   `open` the call fails (`internal`) and the guest is ended.

`vm.json`:

```json
{"boot-source": {"kernel_image_path": "/vmlinux",
                 "boot_args": "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.cap=1081 hostside.bundle=/dev/vdc hostside.daemon=/opt/bundle/agent-daemon"},
 "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true,  "is_read_only": true},
            {"drive_id": "work",   "path_on_host": "/work.ext4",   "is_root_device": false, "is_read_only": false},
            {"drive_id": "bundle", "path_on_host": "/bundle.img",  "is_root_device": false, "is_read_only": true}],
 "machine-config": {"vcpu_count": 1, "mem_size_mib": 1024, "smt": false},
 "vsock": {"guest_cid": 3, "uds_path": "/v.sock"}}
```

(`vcpu_count`, `mem_size_mib` and `guest_cid` are the guest's; no logger
and no metrics file: Firecracker's warnings go to its stderr, the console.)

**A shared root** (`share_base_image`, a client's setting in the broker's
config). A create or a start that carries `"share_base_image": "<key>"` boots
the guest with its root as a read-only virtio-pmem device instead of the
`rootfs` drive. The kernel mounts it with DAX (`rootflags=dax`): it maps the
host's page cache of the file instead of copying the image into the guest's
memory, so every guest of the client shares one cached copy. The key is the
broker's for one client, the SHA-256 of its name in 64 lower-case hex; the
runner never sees the name, and takes nothing else as a key (`bad_request`).

Guests that map one file can time each other's use of it (Flush+Reload). So
the file is the client's own: `<state_dir>/shared-images/<key>/base.ext4`, a
copy of the image, never a hard link of it. The runner reads the image and
writes the copy byte by byte: never `copy_file_range` (which may make a
reflink on XFS or btrfs) and never a clone. A reflink shares blocks on the
drive; on those filesystems each file keeps its own page cache, but whether a
filesystem shares cached pages between files with the same blocks is its own
choice, and a plain copy is a separate file on all of them. Runs of zeros
stay holes, so the copy takes the space of the image's data (about 1.6 GB).
The bytes are hashed as they are written; the copy is renamed into place
only if that hash is the image's hash now (*The image*) and the image did not
change during the copy. It is root's 0444. It is made in a blocking task, at
the first boot of the client that needs it, after the slot is taken and
before the capability registration. A second boot of the client waits for
it, until its own deadline and 10 minutes at most, as it does for the image's hash and
for its own copy (`deadline_passed`). The copy goes on after that,
on purpose: the next boot uses it. On a KVM host the first create of a client
after a runner's start took 16 to 27 s on a busy machine (the copy), and the
next 2.4 s. Zeros are skipped 4 KiB at a time: the copy writes each run of
4 KiB blocks that hold a byte that is not zero. Room is asked as for a disk:
the state filesystem must keep `state_reserve_bytes` free over the most the
copy may write (the image's allocated bytes, rounded up to 4 KiB; a copy
that would write more stops) and over what other copies under way have
reserved and not yet written, else `limit`. A copy's reservation is lowered
after each write (1 MiB at most, for which the bytes count twice, on the
side of refusing), and the rest is given back when it ends, however it
ends. No lock is held over a call to the filesystem but the client's own: a copy
that hangs holds up only its own client's. The stat of the image, the
directories and the free space are all read in the blocking task. A boot
that cannot have its copy is refused (`limit`, `deadline_passed`, or
`internal`). It is never booted from
the ordinary drive instead. A copy whose image has since changed (another
hash) is replaced by a new one; running guests keep their jail's link of the
old file until they end. The guest's `image` is the copy's checked hash.
At its start the runner removes `shared-images` whole, before any boot: its
guests were all ended by then, and nothing a runner killed mid-copy left
(a temporary `.base.ext4.*.tmp`) is trusted. If that removal fails, it is
logged, and every boot from a shared image is refused (`internal`, "the
copies of the image an earlier runner left could not be removed …") until a
later try succeeds; each such boot tries again first. No old file is used.
An image replaced between the copy's check and the jail's link leaves the
guest on the file that was checked, with its `image` null.

**What it costs a guest.** The guest's kernel needs about 64 MiB of the
guest's own memory to describe the 4 GiB pmem device. An idle guest with the
setting holds about 55 MiB more of the host's memory than one without, and
has 64 MiB less of its `mem_mib` for its work. It pays for guests that read a
lot of the image: in a build with a compiler's toolchain, about 217 MiB less
host memory (measured on a KVM host). A guest whose process survived
its kill keeps its jail, so its link holds the old file by no name a boot
reads.

```json
{"boot-source": {"kernel_image_path": "/vmlinux",
                 "boot_args": "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro rootflags=dax init=/usr/local/bin/hostside-agent hostside.work=/dev/vda hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.bundle=/dev/vdb"},
 "drives": [{"drive_id": "work",   "path_on_host": "/work.ext4",   "is_root_device": false, "is_read_only": false},
            {"drive_id": "bundle", "path_on_host": "/bundle.img",  "is_root_device": false, "is_read_only": true}],
 "pmem": [{"id": "rootfs", "path_on_host": "/rootfs.ext4", "root_device": true, "read_only": true}],
 "machine-config": {"vcpu_count": 1, "mem_size_mib": 1024, "smt": false},
 "vsock": {"guest_cid": 3, "uds_path": "/v.sock"}}
```

There is no `root=` word of the runner's: Firecracker adds its own for a pmem
root device. With the `rootfs` drive gone, the workspace is the first
virtio-blk drive (`hostside.work=/dev/vda`) and the bundle the second
(`hostside.bundle=/dev/vdb`). The agent reads both from the command line, so
an image's agent from 0.5.0 boots this way unchanged. A guest without the
setting gets the `vm.json` above it, byte for byte (`vmconfig.rs` pins it).
`read_only` maps the file read-only; the jailer's `fsize` limit (the disk's
size) bounds writes alone, not the mapping. A Mac's launcher has no pmem
device: its health says `share_base_image: false`, and it refuses such a boot
(`bad_request`).

**A kept file cache** (`guest_cache_keep_mib`, a client's setting in the
broker's config). A create or a start that carries
`"guest_cache_keep_mib": N` (at least 64) boots the guest with two more
things:

- Firecracker's balloon device, for free page reporting alone. The guest's
  kernel tells Firecracker which pages it freed, and Firecracker drops them
  from its memory, so the host has them back. Nothing else of the balloon is
  on: `amount_mib` is 0 and the runner opens no API socket, so it is never
  inflated; `deflate_on_oom` is false, as there is never anything to
  deflate; `stats_polling_interval_s` is 0, no statistics; no free page
  hinting (Firecracker marks it a preview).
- Two words at the end of the kernel's command line:
  `page_reporting.page_reporting_order=0`, so free memory is reported in
  4 KiB blocks (by default only free blocks of 2 MiB are, and a guest's
  free memory is mostly in smaller pieces), and `hostside.cache_keep_mib=N`
  for the agent (docs/engine.md, *A kept file cache*).

Free page reporting alone gives back nothing during a build: the guest's
kernel keeps the files it read and wrote in memory, and that cache fills
the guest. So the agent keeps it near N: it asks the guest's kernel to drop
the cached files used least lately when the cache is well over N. It is
no limit: the guest can use all of its memory, and a guest's root can stop
the agent's thread or ignore the word. The runner's own limit, the
cgroup's `memory.max`, is what bounds a guest, as before. A file read again
after it was dropped is read from the disk again.

```json
{"boot-source": {"kernel_image_path": "/vmlinux",
                 "boot_args": "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 page_reporting.page_reporting_order=0 hostside.cache_keep_mib=1536"},
 "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true,  "is_read_only": true},
            {"drive_id": "work",   "path_on_host": "/work.ext4",   "is_root_device": false, "is_read_only": false}],
 "machine-config": {"vcpu_count": 2, "mem_size_mib": 4096, "smt": false},
 "vsock": {"guest_cid": 3, "uds_path": "/v.sock"},
 "balloon": {"amount_mib": 0, "deflate_on_oom": false, "stats_polling_interval_s": 0, "free_page_reporting": true}}
```

The balloon is no block device: it takes no `/dev/vd*` letter and no pmem
number. With `share_base_image` too, the root stays the pmem device and the
workspace and the bundle stay `/dev/vda` and `/dev/vdb` (`vmconfig.rs` pins
both). A guest without the setting has no balloon and neither word, byte for
byte as before. A Mac's launcher says `guest_cache_keep: false` in its
health, and refuses such a boot (`bad_request`). A value below 64 is
`bad_request` too: the agent would refuse it and the guest would not boot.

**An image's agent from before the setting does not boot with it.** The
agent refuses a `hostside.*` word it does not know, and ends the guest
(its console: "boot failed: the kernel's command line:
hostside.cache_keep_mib: not a key of this agent"). The create or start is
then a failed boot (`boot_failed`). The runner cannot know beforehand: the
agent's `ready` says its protocol version and its build, and no list of
what it can do, and an older agent never comes to `ready` with the word.
`scripts/install.sh` builds the image with the runner, so this is a runner
upgraded without its image.

**What it costs.** The balloon is one more virtio device whose queues a
hostile guest can write. Firecracker checks every page number it reports to
be in the guest's own memory, and drops those pages with `MADV_DONTNEED`: no
memory passes between guests, and its seccomp filter already allows those
calls. A past Firecracker fix, a guest that stalled the VMM through the
balloon's statistics, applies only with statistics on, and they are off. In
the guest: a thread of the agent's that reads `/proc/meminfo` every 5 s, and
CPU for the reclaim and for reporting in 4 KiB blocks (not measured yet).

**Ending a guest** (stop, deadline, a crash, delete): first clear the
capability registration and revoke the capability front; clear again before
freeing the slot if the first clear was not acknowledged (the session's caps
are then lost, `counts_lost`: a clear that was not acknowledged ended the
registration connection, or found it ended, and the gateway drops a
connection's slots with their counters). Then send `halt` to
the agent (a
fresh connection; its `ready` frame read first; `halting` awaited for
`halt_ack_secs`; a failure is logged in the host's words and the end goes
on), then the process is awaited for `halt_grace_secs`; then SIGKILL (every
signal the runner sends a guest or a proxy goes through the pidfd it opened
at the fork, before anything could reap the child: never to a pid that was
reaped and reused), awaited 5 s. Then, always: the proxy's last counters and `shutdown`, then (a
session that kept connection records, HS-111) its `connections` pages until one says
`more: false`, each within 5 s, written into `vms/<id>/connections.json`
(*A guest's connection records*), then the proxy's stdin's end (SIGKILL if it
has not exited 5 s after the last page), and the front's the same; `cgroup.kill` written to
`proxies/<id>` and to `cap_fronts/<id>`, so that a child either side left
behind dies with it, each waited 2 s for `populated 0`, and to `guests/<id>`
if it still holds a process once the guest's own is gone (whatever the
guest's process left behind under the slot's uid), waited 5 s, as the
guest's own process is after its SIGKILL; the console's pipe drained to
its end; `cpu.stat` and `cpu.pressure`
read once more if the cgroup is still there (the last 5 s reading stands if
the jailer removed it first, so a session's CPU is exact to within 5 s at
worst, or `null` if there was none); the disk chowned back to root 0600; the jail and the guest's and the
proxy's cgroups removed; the disk put on the drive, unless this end is a
`delete`'s (*What a power cut leaves*); the record `stopped`; the slot freed. One exception, fail closed: a
process that survives SIGKILL for 5 s (uninterruptible, in the kernel) still
holds its slot's uid and CID, so it is left everything (the jail, the
cgroups, the disk as the guest's), the record says `killed` and `stopped`,
and **the slot stays taken** until a `delete` or a restart finds the process
gone (its record keeps the slot; the guest's `start` and disk growth, a
`copy_of` of its disk, and a create of its id, are `slot_kept` until then: the
process may still hold the disk open, and so are a `delete` of the guest and a
`seal` of it, which nothing else lifts). A kept slot is asked about again only
there: a `delete` of the guest writes `cgroup.kill` to its three cgroups once
more and waits as above, and if all three are empty the jail and the cgroups
go, the slot is freed and the guest is deleted; if not, it is `slot_kept` and
everything stays. A restart asks the same of every stale cgroup, and it too
leaves a slot taken when one will not empty. **CPU time** is read from the guest's
cgroup's `cpu.stat` (`usage_usec`) **every 5 s while it runs** (and written
to the record each time) **and once more when it ends**. **The wait for a core** is
read beside it each time, from the same cgroup's `cpu.pressure` (the `total` of its
`some` line); where that cannot be read the CPU time is kept all the same. If `guests/<id>`,
`proxies/<id>` or `cap_fronts/<id>` still holds a process after its
`cgroup.kill`, the jail and the cgroups stay and **the slot is not freed**:
its uids are not given to another guest while a process of theirs lives. The
same holds for a boot that fails: a proxy whose start failed and that is
still in its cgroup after the kill keeps the slot taken.

**What a power cut leaves.** A stopped guest's disk is whole: whatever ended
its session, and at a start that failed in its boot, the disk is synced to the drive
(`fsync`; on a Mac `F_FULLFSYNC`, which empties the drive's own cache too) once the guest's process is gone, with its
entry in the guest's directory and that directory's in `vms`; then the record says
`stopped`, and is synced; and only then does a `stop` answer. The slot is held until then. A create syncs
no disk: while its guest runs nothing is promised, and its first end syncs all of it.
A running guest can lose its last writes, normally some 30 s of them, **even what
its own programs synced**: Firecracker is not asked to offer the guest a flush
(`cache_type` is `Unsafe`, its default), so an `fsync` in the guest ends in the
host's memory, and on a Mac in the drive's cache. Its filesystem is then as a machine's whose power was cut, and
its next boot replays the journal. Every record is synced before it is renamed into place, so
a power cut leaves the old one or the new one and never an empty file, whose
guest would not be loaded.

The sync takes what the drive takes for what is not yet written: on one
desktop (plain files on ext4), a few milliseconds with nothing new, 0.6 s with 2 GiB, 2 s for four
files of 2 GiB at once. It is waited for however long it is, by that guest's
calls alone. A sync the drive refuses is an error in the log
(`the disk could not be written to the drive`), and the end goes on, for the
guest is gone: the record says `stopped` and the slot is freed. A `stop` then answers `internal`, and says so
once: a second stop finds a stopped guest, which the broker answers as a success, and only the log still has the error. A guest whose process survived SIGKILL is synced too, but that
process may write after it, so the next start of the runner syncs that disk again.

**An end that stops half-way** (its task gone without an answer, as after a
panic; a caller that hangs up does not do this, see *The API*) leaves the
record `stopping` and the session parked with its slot, its jail and its
cgroups. Whoever next has the guest's turn for an end takes it up from the
start, each step safe to repeat: the session's own task at the deadline (H-7)
or when the process ends, a `stop`, and `delete`. What the first attempt had
already read of the proxy's last counters (at its shutdown) is lost with it:
the end has no bytes, and says `counts_lost`, its names never read (HS-59).
Its connection records are the other way round (HS-111): written to their
file as the proxy's shutdown gave them, before the end is whole, so a first
attempt that got that far leaves them whole for the second; one that did not
leaves the session on with no file, which the second writes as lost.
A first attempt that had written the session's end into the record and
stopped after it (before the end was whole) leaves that end, which the
second keeps. That end is the session's by its number (`meta.json`'s
`session`, one more at each boot, which an end's record carries; neither is
in the API's guest object), never by the clock, so an earlier session's end
is never taken for it whatever the clock did. Its reason is the one the first attempt had
come to (`halt` for a stop whose guest then ended by that halt, not `crash`;
`killed` once either attempt's grace ran out); what asks for the second
attempt decides it only when the first stopped before it had one.

**What nothing takes up.** A record left `starting` or `stopping` by a task
that ended without an answer has no timer of its own in the runner, and the
runner does not look for such records while it runs. A `stopping` one is
finished at its deadline or its process's end if its session's task still
lives (the task that panicked was the call's), and by a `stop` or a `delete`.
If the session's own task was the one that panicked, nothing in the runner
ends that session until a `stop`, a `delete` or a restart, **its deadline
included**. A `starting` one keeps its slot and its memory budget until a
`delete` or a restart: a `start` and a `stop` of it are `conflict`. The
broker's sweep sends that `delete` for a guest its table has given up on (a
create that failed there), and a `stop` for a running session that has been
idle past its limit; a `starting` record left by a start of a guest the broker
still keeps stopped is asked for by nobody, and stays until that guest is
deleted or the runner restarts. No panic that leaves such a record is known;
this is what one would leave.

The reason in `last_end` says what ended the process: `halt` (stop or
delete), `deadline`, `crash` (the guest ended on its own, whatever was asked
at the same moment), `out_of_memory`, `killed` (the grace ran out, whatever
asked for the end), `runner_restart`. A task per running guest watches the
process, the clock and the deadline, so a guest that ends on its own is
`crash` even if nobody asks.

`out_of_memory` is a `crash` the host's OOM killer made. At the end, before
the guest's cgroup is removed, the runner reads `oom_kill` from the cgroup's
`memory.events`. Only the guest's Firecracker runs there. A count of 1 or
more makes the `crash` an `out_of_memory`. The file is hierarchical, so a
kill for the guest's own `memory.max` counts, even with memory free on the
host, and so does a kill for the unit's `MemoryMax`. No other reason changes: a stop whose halt the guest
answered stays `halt`, and a grace run out stays `killed`. A count that
cannot be read (no file, no line, a number that does not parse) leaves
`crash`: never a guess. The guest's own OOM killer, inside the VM, is not this:
it ends a command (`oom`), not the guest. A Mac has no cgroups and never says
`out_of_memory`. A broker from before this word counts it as `other`, keeps it
as the session's `runner_reason`, and sends no `stopped` notice for the end
the sweep finds; a control stop that finds it sends `control`.

The unit sets the runner's `oom_score_adj` below 0 (`OOMScoreAdjust=-500`).
Every child the runner starts (each guest's jailer, and so its Firecracker;
the proxy; `hostside-gateway-front`; `cp`) writes 0 to its own
`/proc/self/oom_score_adj` before its exec, so that the OOM killer takes a
guest before the runner. Raising it needs no privilege. A child could lower
itself again, but not below the floor systemd set with the value
(`oom_score_adj_min`, -500): never below the runner.

**First to go** (`killed_first`, from the client's setting or a create's own
ask: SPEC.md, *First to go when memory runs out*). A create or a start with
`"killed_first": true` boots a guest whose Firecracker runs at an
`oom_score_adj` of 1000, the most, instead of 0. The runner's forked child
writes it before its exec of the jailer (`JailerDrop::apply`, raw syscalls
only: it allocates and locks nothing between the fork and the exec), and it
holds through the jailer's exec of Firecracker. Nothing else changes: the
proxy, `hostside-gateway-front` and `cp` stay at 0. For an OOM kill the kernel scores each process by what it holds plus
`oom_score_adj` thousandths of the memory in play, so a guest at 1000 is
ended before every process at 0, and of two such guests the one that holds
more. The field is read at each boot: a resume reads it again, and a
running guest never changes level. If the write fails, the guest boots at
0 and the runner logs a warning with the guest's id ("…oom_score_adj of
1000 was not written: it runs at 0…"); the boot does not fail for it.
Health says `killed_first: true`. A Mac's runner says `killed_first:
false` and refuses such a boot, `bad_request` ("killed_first: this runner
cannot boot a guest with it"); a runner from before the field refuses it as
an unknown key, `bad_request`. It orders guests against each
other when the host, or the unit's `MemoryMax`, runs out. It does not spare
anything from a guest's own `memory.max`: a guest past it is ended
whatever its level.
It says who goes first, not that only one goes. The kernel can end a second
guest some milliseconds after the first, at 0 too: a worker of its own (KVM's
async page faults) is still bringing in memory for the guest it has just ended,
and finds the limit still reached. Seen on kernel 6.6 under a shared limit in 4
of 17 kills with the bigger guest marked, and in 2 of 13 with none marked.

**A runner that stops** (SIGTERM or SIGINT: a restart of the service, an
upgrade, a host's shutdown) halts its guests before it exits, so that what each
has written is on its disk; a guest that is killed instead loses what it had not
yet written out, some 30 s of writes. It closes its listening socket, so that a
new call finds no runner, and a create or a start on a connection already open
is refused (`internal`, `the runner is stopping`) unless its boot has begun. Then every running guest is ended as any other end (*Ending a
guest*), all at once and each under its turn, so that a call under way on a
guest finishes first (a boot among them, without its wait for the image's
hash). `last_end.reason` is `runner_restart`, with the session's counts and CPU
read as at any end; `killed` where the grace ran out. If the gateway does not
answer the clear in time, the front is revoked all the same before the halt, the
session's counts are lost, and the clear is sent again; a front that will not
revoke is killed, and if it will not go either, the guest is killed with no halt. A call to the capability
gateway that would hold a halt up (the slot's clear before it, and a change of
grants or keys under way on the guest), and a change of names waiting on the
guest's proxy, is waited for 5 s of the stop at most; a
change given up on, or still waiting for its guest's turn, is `internal`, `the
runner is stopping`.

The runner waits 30 s at most for all of them, then exits, and a guest not
ended by then ends with it: the next start records it as `runner_restart`, as
below. Where the 30 s comes from, at the defaults, for a guest that ignores its
halt: 2 s to reach its agent, `halt_ack_secs` (2 s) for the answer,
`halt_grace_secs` (10 s), and 5 s for the SIGKILL, 19 s; before that, up to 5 s
for a gateway that does not answer the clear; after it, the end's last steps
(the proxy's and the front's shutdown, the console, the guest's cgroup), which
take under a second when those processes answer. The 30 s is not the sum of
every step's own limit: a proxy or a front that hangs at its shutdown can take
an end past it, after the guest has halted or been killed. The unit's
`TimeoutStopSec`, 45 s, is over the 30 s and the runner's own exit (2 s), and
SIGKILLs everything only if the runner itself hangs.

The disks' syncs are inside the 30 s. One that does not fit in what is left leaves its record
`stopping`; the bytes are the kernel's by then and are lost only if the power goes
before it has written them. The next start syncs the disk of every guest whose record does not say `stopped`
(or says it with a slot, a survivor's),
before it says so and before the runner answers a call. A process with a sync under way ends only when the drive is done,
a SIGKILL included, so on a very slow drive the unit's stop can outlast its `TimeoutStopSec`.

A longer `halt_grace_secs` changes neither number: it holds for every other end,
and in the runner's stop a guest has, of it, what is left of the 30 s (about
20 s when nothing else is slow). One that needs more is cut off, as at a kill.
Raising it past that for the stop too would need both numbers raised.

A runner that is still starting (hashing the image, reconciling) exits at once
on either signal. A second SIGTERM or SIGINT during a stop exits at once. A
runner that is SIGKILLed, or a host that loses power, halts nothing (*What a
power cut leaves*).

Under a unit from before this (`KillMode=control-group`), guests and proxies
get the signal when the runner does, so nothing is saved. A runner from before
this exits without halting under either unit. `scripts/install.sh` puts the new
unit in place and reloads systemd before the restart, but the runner that the
restart stops is still the old one: before an upgrade from 0.3.0 or earlier,
`hostside stop` the sandboxes whose workspaces you keep. Do the same before going
back to 0.3.0 or earlier: the install puts the old unit back first.

**A runner that starts**, with capabilities on, takes its range of
capability uids before any of this (above: a second runner over an
overlapping range never gets here). It finds what the last one left: a record whose disk
file is longer than it says takes the file's length (a growth whose record
was not written; one line in the log); every guest that was
`running` or `stopping` is marked stopped (`last_end.reason =
"runner_restart"`, its usage the last CPU reading (`null` if none was taken
yet) and the time since the session's start, no bytes, and `counts_lost: true`: its names and caps were
never read, HS-59), its disk chowned back, and stale jails, sockets
and cgroups removed (a stale cgroup that still holds a process is killed
through `cgroup.kill` first, and waited for, 5 s at most). A guest that was
still `starting` never answered its create: its record and disk go (its
console is kept, *What a failed boot keeps*), unless
its process is still in its cgroup (a failed create whose process survived
SIGKILL keeps its record for this): then the record stays, for its slot and
the next restart, and no guest is loaded from it (a `starting` record with a
`started_ms` is a start that never finished: the guest stays stopped, its
disk kept). A stale cgroup that will not empty holds
a process that survived SIGKILL: its jail and record stay, and its slot is
kept taken, read from the process's uid where `/proc` shows it and from the
guest's record where it does not (under the unit's `ProtectProc=invisible`
it does not); where neither says, **every** slot is kept taken (fail
closed), with an error in the log. Guests
and proxies do not outlive their runner in a systemd start
(`KillMode=mixed`); after a runner killed outright the proxies end
with it and the guests with the next runner's start; disks do.

### The API

HTTP/1.1 over the Unix socket (its file is the broker's, 0600), JSON bodies
of at most **64 KiB** (over it is `bad_request`). A peer whose uid
(`SO_PEERCRED`) is not the configured one is closed before a byte is read.

**`Broker-Request-Id`.** A request may carry the id of the `/v1` call the
broker makes it for: 1 to 64 lower-case hex (the broker's are 16). The
runner does nothing with it but log it: such a request is served inside a
span that holds the id, so every line its handler logs is marked with it
(`call{request_id=…}: created id=…`), and its answer is one line more,
`answered`, with the method, the route as the router has it (never the
path; `none` for a path that is no route), the guest's id where the path
names one of an id's shape, the status and the time in ms. A call whose
caller hung up has the same line, written when its work ends, with the
status the answer would have had (its `ms` is the work's, past the caller's
wait). A request
without the header (the broker's own sweep and watchers) is served as
before and has no line of its own; a header that is not that shape is read
as none, so nothing but hex reaches the log. A guest's own later lines (its
deadline, its end on its own) belong to no request and carry no id.
**A call that changes something runs to its end, whoever waits.** Every
call but `GET` and `open` is run in a task of its own, and the connection
only waits for its answer: a caller that hangs up mid-call (the broker's
180 s limit on one call, a broker that restarts) ends the wait, never the
work. The create still boots its guest or undoes itself, the stop still
frees the slot and writes `last_end`, and a later call on that guest waits
for the turn as ever. What the caller gave up on is the broker's to settle
(its sweep stops and deletes the guest of a row it gave up on). A copy may take
longer than the broker waits (600 s against 180 s): its create then answers
nobody, and the guest it makes is one the broker deletes. A task that ends
without an answer (a panic) is `internal`, and what it left between two
states is cleared by `delete` (below) or, for a session, by a `stop` or at
its deadline (*Ending a guest*, *What nothing takes up*). A boot that ends
so sends the process it spawned SIGKILL through its pidfd on the way out,
before the guest's turn is free: until the jailer has joined `guests/<id>`
(it starts as root in the runner's own cgroup) that descriptor is all that
ties the process to the guest, and the `delete` that clears the guest by its
cgroups would not see it. A runner that stops ends such a jailer with
itself (the parent-death signal holds until the jailer's `setuid`, and the
unit kills what is left of its subtree).

Errors are `{"error":{"code","message"}}`, with a closed `code`:
`bad_request` (400; a deadline already past adds `"reason": "deadline_in_the_past"`: on a boot, including a start that waited for the guest's turn, and on `POST /v1/vms/:id/deadline`; also a `deadline_ms` that is neither a number nor `"none"`, and an extend of a session with no deadline), `not_found` (404), `exists` (409), `conflict` (409: the
guest is in the wrong state; its `"reason"` says which, below), `slot_kept` (409: a slot is kept for a process
of a last session that survived SIGKILL, so a start, a growth of the disk, a
copy of it, a create of the id, a delete of the guest and a seal of it are
refused until the runner restarts),
`disk_too_big` (409: the guest's disk as it lies on the runner is over
`disk_mib_max`, so it cannot boot on this host), `deadline_passed` (400: the deadline passed while the
call's work was under way — today, a create's, while its disk was made — so
the call failed and made nothing), `too_long` (400: a deadline further than
`max_lifetime_secs` after the session's start, or `"none"` where `max_lifetime_secs` is a number:
"no session without a deadline: this host's max_lifetime_secs is 691200 s, not \"none\"", with the same `limit` and `max`), `too_big` (400: the guest
would not fit on this host even if it ran nothing else), `limit` (429: room
that can clear: no slot, no memory budget, the state filesystem below its
reserve, or aggregate disk room, whose body alone of the four adds
`"reason": "disks_full"`, HS-232),
`boot_failed` (502), `internal` (500),
two about grants, since HS-9: `no_capabilities` (400: `cap_enabled` was
asked of a runner with no capability setup, its `cap_*` keys missing) and
`grant_refused` (400: the gateway refused one grant of the call's own
`grants`), whose body adds `"grant"` (that grant's name, as the call sent
it) and `"word"` (the gateway's closed reason: `unknown_capability`,
`bad_grant`, `bad_scope`, `scope_too_large`, `bad_limits`, `over_ceiling`),
and one about a part, since proposal 0013: `own_refused` (400: the gateway
refused the call's `own`), whose body adds `"where"` and `"word"`
(*A client's own capabilities*, below), and `no_own` (409: a running guest
has no own part to renew). The runner passes a name on only
when it is one of the `grants` it sent and the word one of these; any
other refusal of a registration is `boot_failed`,
its cause in the log alone, and the gateway's own sentence is never passed
on. The runner's log keeps the word alone; the gateway also logs the requested and host numbers for an over-limit own definition;
a path that is not the API's, or a method it does not take there, is
`not_found`.

Every `conflict` carries a `reason`, one word of a closed list (HS-272): the
guest's state, `starting`, `running`, `stopping` or `stopped`; `sealed` (a
start or a growth of a sealed guest); `unfinished_start` (a delete, while a
process of a start that never finished is still there); `source_not_stopped`
(a create's `copy_of`); and `no_capabilities` (a change of grants on a
session booted without them; the *code* `no_capabilities` is another thing, a
runner without a capability setup). A broker reads the word, never the
message, and a word it does not know as none (a runner from before the
reasons gives none). It acts on `stopped` and `sealed` alone, which are final;
at any other word, or none, it asks for the guest, which may have ended since.

A `too_big`, a `too_long` and a `disk_too_big` each say the limit that the call
is over (HS-272): `limit`, its key in `[limits]` (`vcpus_max`, `mem_mib_max`,
`disk_mib_max`, `mem_budget_mib`, `disks_max_bytes` or `max_lifetime_secs`),
and `max`, the number it is set to, in the key's own unit. A `disk_too_big`
adds `actual`, the disk's MiB as it lies. A broker reads these fields, never the
message; without them, or with a `limit` it does not know, the client's
sentence names no number (a runner from before the fields gives none, until it
is restarted as this one).

`too_big` is used for vCPUs over `vcpus_max`, memory over `mem_mib_max`, a
new, copied-grown or grown disk over `disk_mib_max`, a guest whose own memory
cost is over the whole memory budget, and a disk over `disks_max_bytes`.
`limit` means the same request
could fit if this host ran nothing else. The state filesystem below its
reserve stays `limit`. A `limit` whose room was the sum of the disks held
(stopped and kept guests and environments included) carries
`"reason": "disks_full"`: its message keeps the sum for the operator, and a
broker paired with this runner reads only the word, to tell the client the
disks are what is full — a sandbox ending frees no disk, deleting one does.
A broker maps `too_big` to `broker_bad_request`,
naming the host maximum; a broker paired with an older runner still receives
`limit` for these cases and maps it to `broker_quota`, `cap: "capacity"`.

An `id` is the broker's, opaque to the runner: `^[a-z0-9][a-z0-9-]{0,39}$`
(in a body or a path, elsewhere `bad_request`). An entry of `names` is what
the proxy's binary takes (*The proxy's process*, its `Policy::check`): a
hostname, or **`*.` with a hostname** (step 3's `*.suffix`); a hostname is at
most 253 bytes, in labels of ASCII letters, digits and hyphens (a label 1 to
63 bytes, a hyphen at neither end), with **at least one dot** and a **last
label that does not begin with a digit** (`1.2.3.4` and `0x7f.0.0.1` are
addresses to the resolver); nothing else may hold a `*`. Beyond the proxy,
which forgives case and a trailing dot, the runner insists on lower-case and
no trailing dot (a policy is exact). A line the proxy would refuse ends it,
so nothing the runner refuses reaches it; the message names the fault in a
word (`wildcard`, `no_dot`, `address_literal`, `label`, …), never the entry.
The entries are passed to the proxy as they are. `"any_name": true` stands for
`allow-all`. The policy the proxy is given carries `ports: [443]`.

| call | body | does | answers |
|---|---|---|---|
| `GET /v1/health` | | | `{"version","running","slots_free","mem_budget_mib","mem_budget_free_mib","state_free_bytes","disks_bytes","mem_available_bytes","host_cpu_wait_percent","kvm","image","image_without","arch","connection_audit","killed_first"}`: `killed_first` is true when this runner can boot a guest first to go (*First to go*; on Linux), false on a Mac; `running` counts the guests not stopped; `image` is the hash of the image file as it is now (*The image*), `null` when it cannot be hashed; `image_without` is what that file was built without, `["rust"]` or `[]`, `null` when it cannot be told (*The image*); `arch` is the runner's own architecture, its guests' too, `x86_64` or `aarch64` (HS-257); `mem_budget_free_mib` is `mem_budget_mib` less what the guests holding a slot take; `mem_available_bytes` is the lesser of the host's `MemAvailable` and the service cgroup's `memory.max` less `memory.current`; `host_cpu_wait_percent` is how much of the last minute the whole host's threads waited for a core, in percent, whatever they belong to (`some avg60` of `/proc/pressure/cpu`, averaged by the kernel over the cores in use), `null` on a kernel without PSI and on a Mac, and absent from a runner from before it; `kvm` is true when `/dev/kvm` is a character device (no sandbox starts without it); `connection_audit` is `true` (HS-111: this runner takes `audit_connections` and answers `GET /v1/vms/{id}/connections`; whether a boot's proxy keeps records is its guest object's alone; a runner from before has no such field); `share_base_image` is `true` when this runner can boot a guest from a client's own copy of the image as a shared pmem root (*A shared root*), `false` on a Mac, and absent from a runner from before it; `guest_cache_keep` is `true` when this runner can boot a guest with `guest_cache_keep_mib` (*A kept file cache*), `false` on a Mac, and absent from a runner from before it |
| `POST /v1/vms` | `{"id","vcpus","mem_mib","disk":{"new_mib":n} or {"copy_of":"<id>"} or {"copy_of":"<id>","new_mib":n},"names":[…],"any_name":false,"deadline_ms"}` (`deadline_ms` a number, or `"none"`: *No deadline*, below), and optionally `"principal":{"client","sandbox","session"}` (with `"trusted":true` for a trusted client's guest, passed on to the gateway as is: docs/cap.md, *`register.sock`*; a runner before HS-159 refuses the key, `bad_request`), `"grants":{…}`, `"own_grants":[…]`, `"cap_enabled":false`, `"own":{…}` (a trusted client's own capabilities, with `cap_enabled`; *A client's own capabilities*, below), `"daemon_entrypoint":"/opt/bundle/…"`, `"bundle":"<name>", `"audit_connections":false` (HS-111)`, `"share_base_image":"<key>"` (*A shared root*; a runner from before it refuses the key, `bad_request`), `"guest_cache_keep_mib":N` (*A kept file cache*; the same), `"killed_first":true` (*First to go*; false when absent; the same) | claims the id under the map's lock (of two creates of one id, one is `exists` and takes nothing), reserves the disk's bytes (so two creates at once cannot both pass `disks_max_bytes`; released on every failure) and takes a slot; makes the disk (sparse and blank, or a copy of a **stopped** guest's, sealed or not, with `cp --reflink=auto --sparse=always`, **holding the source's turn** for the copy, 600 s at most, `cp` killed at the limit); a copy with `new_mib` (HS-88, the **grown copy**) is admitted at that size (within `disk_mib_max`, else `too_big`; its bytes reserved against `disks_max_bytes`, with a single disk over that maximum `too_big` and aggregate disk bytes over it `limit`), checked against the source's size under the source's turn (smaller is `bad_request`, the same size no growth; the size is the source's disk file's length, not its record's, and a plain copy is recorded and admitted at that length), grown by a sparse truncate once copied, before its first boot, and recorded at that size (`disk_size_bytes`); the agent grows the filesystem at that boot; with `cap_enabled`, registers the slot's principal and grants (`set`, the part beside them when there is one) and starts the capability front before the boot (a grant the service refuses is `grant_refused`; a part it refuses in one of its closed forms is `own_refused`; any other refused registration is `boot_failed`); boots, waits for `ready` | a `disk` that is not exactly one of its three shapes (another shape, or a key beyond them) is `bad_request`, with nothing made; a deadline further than `max_lifetime_secs` from now is `too_long`, with nothing made; a `copy_of` of an id with no guest is `not_found`, with nothing made (the broker reads it as an environment's disk gone: SPEC.md, *Environments*); 201, the guest; on any failure everything made is removed, jail and cgroups too (`boot_failed`, 502), unless its process survives SIGKILL: then nothing of it is removed, its record (`starting`, its slot) kept for a restart, its slot taken, and a create of its id is `slot_kept` until a restart finds the process gone; a copy whose source holds a kept slot is `slot_kept` too (its disk is not copied until the runner restarts); a deadline that passes while the disk is made is `deadline_passed`, with nothing made; with `share_base_image`, a key that is not 64 lower-case hex, or a runner that cannot, is `bad_request`, no room for the client's copy of the image is `limit`, a deadline that passes while it is made is `deadline_passed`, and a copy that fails (the image cannot be hashed, its bytes are not the image's) is `internal`, each with nothing made; a `guest_cache_keep_mib` below 64, or on a runner that cannot, is `bad_request`, with nothing made |
| `GET /v1/vms` | | | `{"vms":[guest…]}` |
| `GET /v1/vms/{id}` | | | the guest |
| `POST /v1/vms/{id}/start` | `{"vcpus","mem_mib","names","any_name","deadline_ms" (as a create's),"principal","grants","own_grants","cap_enabled","own","daemon_entrypoint","bundle","audit_connections","share_base_image","guest_cache_keep_mib","killed_first"}` | boots a stopped guest on its disk, a session of its own (the record's `session_start_ms` is now, however old the create), and registers capability fields when enabled (a grant the service refuses is `grant_refused`; a part, `own_refused`; what a start sends for `own` is what this session holds, nothing is restored from the session before) | the guest; a failed boot is `boot_failed` and the guest stays stopped, its disk kept; a deadline further than `max_lifetime_secs` from now is `too_long`; a sealed guest is `conflict` (*Sealed guests*, for where it sits among the checks) |
| `POST /v1/vms/{id}/stop` | | ends it (*Ending a guest*); keeps the disk. A guest left `stopping` by an end that stopped half-way is taken up and ended | the guest, with `last_end`, once its disk is on the drive; `conflict` for a guest that is stopped or `starting`; `internal`, with the guest `stopped`, when the disk could not be written to the drive (*What a power cut leaves*) |
| `POST /v1/vms/{id}/disk` | `{"new_mib"}` | step 3: grows a **stopped** guest's disk (a sparse truncate of `work.ext4`, the record's `disk_size_bytes` with it); within `disk_mib_max`, the growth within `disks_max_bytes`; the agent grows the filesystem at its next boot | the guest; a shrink is `bad_request`, a running guest `conflict`, a sealed one `conflict` (*Sealed guests*: before the size is compared, so a sealed guest's shrink is `conflict` too), the same size no change; a requested disk over `disk_mib_max` or a resulting disk over `disks_max_bytes` is `too_big`; aggregate disk bytes over `disks_max_bytes` is `limit` |
| `POST /v1/vms/{id}/seal` | empty, or `{}` (any field is `bad_request`) | HS-88: under the guest's turn, marks a stopped guest whose process is gone `sealed` in its record, for good (*Sealed guests*) | the guest, with `"sealed": true` and its `disk_size_bytes`, `disk_used_bytes` and `image`, once the record with the mark is written; a record that cannot be written is `internal`, with nothing marked; sealing a sealed guest is the same answer and writes nothing; a guest running, `starting` or `stopping`, is `conflict`, and one whose slot is kept for a survivor of SIGKILL is `slot_kept`; `not_found` for an id with no guest (a runner from before HS-88 answers `not_found` for the path, whatever guest it holds) |
| `POST /v1/vms/{id}/deadline` | `{"deadline_ms"}` (a number: never `"none"`) | moves the deadline of a running guest (its task re-arms), decided under the guest's turn, which every end holds; a deadline that came while this held the turn is looked at again once the task has the turn, so the answer holds; a guest that is not running (`starting`, `stopping` or `stopped`) is `conflict` and nothing is kept, since a `start` sends its own; a session with no deadline is `bad_request` ("the session has no deadline: there is none to move") and keeps none; further than `max_lifetime_secs` after the session's start is `too_long` | the guest |
| `PUT /v1/vms/{id}/names` | `{"names":[…],"any_name":false}` | the proxy's policy swapped (`{"op":"policy"}`, `ok` awaited); a guest that is not running is `conflict`; a swap the proxy does not confirm (no `ok` in its turn: 5 s from the later of its asking and the proxy's last answer, 30 s from its asking at most; another answer; the proxy gone) is `internal`, and the proxy is killed and the guest with it, normally an end as `crash` (*The proxy's process*) | the guest |
| `PUT /v1/vms/{id}/grants` | `{"grants":{…},"own_grants":[…]}`, or `{"grants":{},"own_grants":[],"revoke":true}` | replaces live capability grants and bumps the registration generation; the gateway ends the calls of a grant removed or changed and no other's, and the front is left alone, so a tunnel carrying another capability's call goes on (proposal 0016 stage 4); `revoke` revokes the front too (every tunnel ends, whatever it carried) and takes the sandbox's own capabilities back with them (*A client's own capabilities*, below) | the guest; a stopped or capability-disabled guest is `conflict`; a `revoke` with grants or `own_grants` is `bad_request` (`a revoke takes empty grants`), and so is a name in both fields; a refused grant is `grant_refused`, any other failed registration `internal`, an own refusal included (the broker fails closed) |
| `PUT /v1/vms/{id}/own/keys` | `{"own":{"upstreams":{…},"capabilities":{…},"keys":{…}}}` (proposal 0016, `R-112`; a body without `own` as an object, HS-197's `{"keys":…}` among them, is `bad_request`; the runner does not judge the three tables' forms, which the broker and the gateway do; it compares the part's `upstreams` and `capabilities` with the slot's, and a part whose definitions are not the slot's is `changed` below) | refuses, sending nothing, a part whose upstreams and capabilities are not the ones the slot holds (`own_refused`, word `changed`, `where` the first that differs); else sends it on the registration line with `"renew": true` and the slot's `own_grants` as they are, and the gateway judges it the same way. A refused renewal keeps the old part; one whose answer was lost keeps the new one, whose definitions are the old ones (HS-206) | the guest; a stopped guest is `conflict`, a guest without an own part `no_own`, and a gateway refusal `own_refused` |
| `GET /v1/vms/{id}/console` | `?tail_bytes=N` | the guest's console: a running or stopped guest's, else a deleted guest's or a failed create's that the pool still keeps; its most recent `console_keep_bytes` at most, and at most the last N | 200, the bytes as they are (`application/octet-stream`), and the header `console-cut: true` or `false`: whether its start is left out (the file was cut to its tail, or N left it out). A guest with no console yet is 200 and empty; `not_found` for an id with neither a guest nor a kept console |
| `GET /v1/vms/{id}/network` | | the guest's session's counts: a running guest's now (the proxy's `names`; the gateway's `counts` of its slot when it has capabilities), one whose end is under way once the end is done, else its `last_end.usage`'s (*The proxy's process*, *A guest's network counts*) | `{"live", "names", "caps"}`, and `"counts_lost": true` when the last session's were lost (a restart, a proxy that never gave its counters, an end taken up after the first had taken them, a `clear` never acknowledged, or a capability registration connection lost or replaced during the session, reconnected or not); `internal` when a running guest's capability counts could not be read, or its end outlasted the wait; `not_found` for an id with no guest |
| `GET /v1/vms/{id}/connections` | | HS-111: a **stopped** guest's last session's connection records, from `vms/<id>/connections.json` (*A guest's connection records*): taken under the guest's turn, so never during an end | `{"session","connections":[…],"total","lost"}`: `session` the runner's number of the session they are of; each record `{"at_ms","host","port","outcome","egress_bytes","ingress_bytes","duration_ms"}` as the proxy keeps it (*The proxy's process*, *Connection records*), at most 4096; `total` the sums over the attempts without a record (`{"count","at_ms","egress_bytes","ingress_bytes","duration_ms"}`), `null` when there are none or the session ran off; `lost: true` when the session kept records and they are not whole (never a complete empty record for one that made connections); a guest that runs, starts or stops is `conflict`; `not_found` for an id with no guest. One answer, under the broker's 16 MiB bound on a runner answer: at most about 1.8 MiB, with 4096 records of a 253-byte host and the largest counts (a runner test builds it) |
| `DELETE /v1/vms/{id}` | `?keep_until_ms=<unix ms>` (optional) | ends it if it runs; removes its disk and record, and keeps its console until then (*What a delete keeps*). Also the way out of a record a call left between two states (its task gone without an answer): `stopping` with its session parked, the end is taken up again; `starting` with no session, whatever still runs in the guest's three cgroups is killed through them (`cgroup.kill`, 5 s for the guest's and 2 s for each side's), the jail and the cgroups go, the slot's registration is cleared and the slot freed. A slot kept from an earlier end (*Ending a guest*) is asked about once more the same way | 204; a directory that will not go is `internal`, and the record stays; `slot_kept` while a slot is kept for a process that survived its end and is still there after one more asking (a later delete, or a restart of the runner, finds it gone); `conflict` while what an unfinished start left will not clear |
| `POST /v1/vms/{id}/open` | `Connection: upgrade`, `Upgrade: hostside-agent` (else `bad_request`) | connects to the agent's port (`CONNECT 2500\n` on `v.sock`, `OK …\n`, a byte at a time), answers 101, then relays bytes both ways until either side closes, reading none | 101, then the agent's protocol (its `ready` frame is the broker's to read) |

**Deadlines**: `deadline_ms` is milliseconds since the Unix epoch on the wire.
A deadline in the past is `bad_request`. One more than `max_lifetime_secs`
after the session's start is `too_long` (400). The runner turns the deadline
into a time on the **monotonic** clock when it takes the call, so a step of
the wall clock moves nothing; a deadline that passes while a disk is copied
is `deadline_passed` too, with nothing kept. At the deadline the guest is ended
(*Ending a guest*, `reason = "deadline"`), whatever the broker does (H-7),
including a broker that never connects again. The broker clamps to its caps;
the runner checks only its own `limits`.

**No deadline.** A create's or a start's `"deadline_ms": "none"` asks for a
session with no end; the broker sends it for a client whose `timeout_max_ms =
"none"` alone (SPEC.md, *Trusted clients*, *A session with no end*), and
answers this runner's `too_long` of it in words of its own. Only a runner whose `max_lifetime_secs = "none"` takes
it; any other refuses it, `too_long` with its `max`. It is the word, required
as a number is: a field left out, `null` or another word is `bad_request`, and
a runner from before it (whose `deadline_ms` was a required number) refuses
the word the same way (`bad_request`, the body's type), so it never boots such
a session with some other deadline. No timer is armed: the guest's task wakes
for its CPU readings and its process alone, and the session ends as any other
does, by a stop, a delete, the guest's own end or a restart. It has no
deadline to move (`POST …/deadline` is `bad_request`). The guest object and the
record say `"deadline_ms": "none"` while it runs, and its end (a restart's
too) writes `null` there, where a finished session with a deadline keeps its
number. With `"none"` a far deadline has no maximum either: one further than
the monotonic clock can count (only a Mac's ends, some 584 years from its
boot) is `bad_request`, never wrapped or read as none. No boot waits on the image without
end for it: its hash and a client's copy of it are waited for 10 minutes at most each,
whatever the deadline, since the boot holds the guest's turn, which a stop needs.

**Going back to a runner from before** reads every stopped guest's record as
ever. A runner killed (not stopped) under such a session leaves its `running`
record with `"none"` in it, which the runner before cannot read: it logs
`meta.json unreadable: the guest is not loaded`, and the guest's directory and
disk stay as they are, unseen (the broker finds no guest for that sandbox).
Start this runner once (its start ends the session, `runner_restart`, and
writes `null`), or stop it normally, before going back.

`max_lifetime_secs` is a backstop on one session. A session starts at the
create or at a `start`, and every start that succeeds sets the record's
`session_start_ms` anew, with its `running` record (a start that fails
leaves the session's before). Before 2026-12-08 it was the create's time,
kept across stops and restarts; a record from before holds that until the
guest's next start, and needs no migration. From its start to its deadline,
every extend included, a session runs at most that long; a stop and a resume spend none of it, so a
kept workspace is resumed however old its create is. How long it is kept is
the broker's (`persistent_unused_secs`, `snapshot_expiration_max_ms`), which
`max_lifetime_secs` no longer has to cover. (Only a running guest's deadline
moves, by `POST …/deadline`; a `start` sends its own.) Set `max_lifetime_secs` no smaller
than the longest session any client may have, the broker's largest
`timeout_max_ms`. With the two equal, no session the broker starts meets
`too_long`: the broker takes a session's start before it calls the runner,
which counts from its own start request, later, and the broker bounds
every extend by its own count. A minute or more to spare covers the rest:
a backward step of the host's wall clock between the broker's reading and
the runner's, and a sandbox from before the broker kept a session's start,
whose extends it counts from the boot's end (the guest's `started_ms`).
The broker then sees such a session as younger than it is, by the boot time, so
an extend may take it up to the boot time past `timeout_max_ms`; the runner's own
`max_lifetime_secs` still bounds it. That is accepted: the broker cannot tell a
runner that sends `session_start_ms` per session from an older one.
The broker clamps a session to
`timeout_max_ms` and refuses an extend past it itself; it answers the
`too_long` `broker_bad_request` (400), naming the host's most.

**The guest object**:

```json
{"id":"v-12","state":"running","vcpus":1,"mem_mib":1024,
 "disk_size_bytes":4294967296,"disk_used_bytes":183500800,
 "session_start_ms":1764417600000,"started_ms":1764417600000,"deadline_ms":1764419400000,"boot_ms":1060,"work":"rw",
 "image":"<64 hex>","last_cpu_usec":2140000,
 "last_end":{"reason":"halt","at_ms":1764417000000,
             "usage":{"cpu_usec":3260000,"cpu_wait_usec":140000,"mem_peak_bytes":641728512,"duration_ms":600000,"egress_bytes":1200,"ingress_bytes":88000,
                      "names":{"github.com":{"granted":3,"refused":{}},"pastebin.com":{"granted":0,"refused":{"not_allowed":1}}},
                      "caps":{"web.fetch":{"granted":2,"refused":{"rate_limit":1}}}}}}
```

`deadline_ms` is the running session's deadline, or `"none"` for one with
no end (*No deadline*, above); `null` before a first boot.
`state` is `starting`, `running`, `stopping` or `stopped`. `disk_used_bytes`
is what the sparse file holds (`st_blocks × 512`). `session_start_ms` is
when the current session was started, at the create or at a start:
`max_lifetime_secs` is counted from it. `started_ms` is when its boot was
done; `boot_ms`, `work` and `image` are its boot's: `image` the hash of the
image file its jail linked (*The image*), `null` for a guest whose last boot
came before the runner recorded images, or whose image could not be hashed.
A sealed guest also has `"sealed": true` (left out when false, as
`counts_lost` is). A guest whose current (or last) session keeps connection
records also has `"audit_connections": true` (HS-111; left out otherwise: a
session that ran off, or one whose proxy from before kept none). The records
themselves are never in the object (*A guest's connection records*).
`last_end` is `null` until a first session ends, and stays from the session
before while a new one runs. `last_cpu_usec` is a `running` or `stopping`
guest's CPU so far in its session, in µs, as the runner last read its cgroup
(every 5 s; the same reading a `runner_restart` end names): the broker's
sweep charges it to the ledger while the session runs (SPEC.md, *Budgets and
caps*). It only grows within a session. It is left out until the session's
first reading, and in every other state: a `starting` guest's record still
holds the session before's, and a `stopped` one's figure is its end's,
`last_end.usage.cpu_usec`. So it is never an earlier session's. A runner from
before 2026-12-30 sent the record's figure in every state, `null` included;
the broker reads it only of a guest that runs. **Usage of a session**: `cpu_usec` as above,
`null` when the cgroup was never read in the session (not known, never a 0);
`cpu_wait_usec`, how long the guest waited for a core of the host: the kernel's
`some` total for the guest's cgroup, all of Firecracker's threads with the vCPUs.
It is wall time in which a thread was ready to run and had no core, averaged by
the kernel over the cores the cgroup was busy on, each by its busy time. Tried
on Linux 6.6 with threads that only spin, each fixed to a core, for 6 s: one alone waited 0.00 s; each
of two groups that shared a core used 3.0 s of CPU and waited 3.0 s; a group with one
thread on a shared core and one on a core of its own used 9.0 s and waited 1.5 s, though
the one thread waited 3.0; and a group whose own two threads shared a core waited
6.0 s, so a guest's own threads count against each other. It is `null` when it was
never read (a kernel without PSI, where the file is missing or reading it is
`EOPNOTSUPP`; a Mac; a record from before it), and nothing is judged, charged
or called lost by it, a `null` least of all;
`mem_peak_bytes`, the most memory the guest needed at once, page cache left
out, as its agent said when it was halted (docs/engine.md, `halting`): the
guest's own word, for choosing a size, and nothing is enforced by it. It is
`null` when the agent did not say (a crash, a guest killed without a halt, a
runner's restart that did not halt it, an image from before it) and when it
says more than the guest has;
`duration_ms` from the runner's monotonic clock, the jailer's start to the
process's end; the bytes from the proxy's last counters (its answer to
`shutdown`, or from a proxy that gives none the last it gave: real counts,
which may miss its last moments; from one that never gave any, none, and
`counts_lost`), and `names`, the
hostnames those counters give (*The library*, `Counters::names`), as they
are where they are what a proxy counts (a hostname as a policy's exact entry
is judged, or `(others)`; 257 at most; a refusal's word of at most 32
lower-case letters and underscores) and dropped where they are not, so a
proxy that was taken over writes nothing else into the record; `caps`, the per-capability counters returned by `clear(slot)`, are
likewise for the broker's private audit (ADR-0009), in the answer and the
record (root's `meta.json`, until the guest's next end or its delete) and
nowhere else. An end the runner did not see the proxy's last counters of
(the `runner_restart` of a runner that was killed) has no bytes and no names, and says `counts_lost: true`
(left out when false), so its empty names are never read as a session that
asked for none; so does an end whose proxy never gave its counters (killed,
ended or deaf before its first counters answer: a read's or the
shutdown's), or that took up an end which had taken them (*An end that
stops half-way*), whose names were never read, and the end of a capability-enabled guest whose slot's `clear`
was never acknowledged, whose caps were never read, or whose slot's
registration connection was lost or
replaced at any point in the session (an EOF, a read failure, a failed
`set`, `clear` or `counts`, a refused `clear`, the reconnect's claim itself: a claim cannot establish whether
a prior connection's counters survived) — even one the runner reconnected on
and registered its slots again before the end: the gateway drops a
connection's slots with their counters, so a count across one may not be
whole, and the slot's mark stays on through later `set`s of the same session.

**What it logs**: ids, states, reasons, counts and times (slots, attempts,
bytes, lines), and the broker's request id for a call that carries one
(above). Never a name a guest asked for (a policy is logged as its
count of names, and a session's end with its counts, never its `names`), a
hostname, an outcome or a byte count of a connection record (HS-111), a
byte relayed by `open`, a line of a body, or a line of the console or of the
proxy's stderr, and nothing of a client's `own` part: neither a key, nor a
token, nor an upstream's host, nor a field's name (H-56).

### A client's own capabilities (`own`)

*Proposal 0013, stage 1: the runner carries a trusted client's own
capabilities to the gateway and reads nowhere else. The gateway judges them
([cap.md](cap.md), *A trusted client's own capabilities*); the runner's
part is to take them in, keep them in memory alone, send them where the
session's registration goes, and answer their refusal without quoting them.*

**Three fields.** `POST /v1/vms` and `POST /v1/vms/{id}/start` take
`"own": {…}`, an object, beside `grants`, with `"cap_enabled": true` (and
so with `principal`; `own` without `cap_enabled` is `bad_request`, `own
requires cap_enabled`). `PUT /v1/vms/{id}/grants` takes
`"revoke": true`, with empty grants: the sandbox's own capabilities go with
its grants. All three take `own_grants` (HS-206), an array of names: the
capabilities of the part a call grants (proposal 0016, `R-90`; one not
named is held and not granted). `grants` is the menu's alone: every key
of it is the host's capability, whatever the part has. A name is the
client's only by being in `own_grants`, and the menu's only by being a key
of `grants`; neither is inferred from the other, or from the part. The
runner sorts the names and keeps each once, and refuses, `bad_request`,
before anything is made or sent: a create or a start with `cap_enabled`
and no `own_grants`, and a change of grants without it (`own_grants is
required: …`); a create or a start with
`own_grants` and without `cap_enabled`, `[]` included; a name in both
fields; a name in `own_grants` on a create or a start that sends no part.
(A change of grants on a guest without capabilities is `conflict`, as
before.) The runner holds the names
beside the part, and every line it sends for the slot carries both. The
gateway judges them (docs/cap.md, *`register.sock`*). The runner does not read the part: it carries the same JSON
value on the line (read and written again, so spacing and the order of
keys may differ from the request's bytes; nothing in it is interpreted),
and the gateway's rules are the only judge of its content. The one exception is a key
renewal (`PUT /v1/vms/{id}/own/keys`, below): there the runner compares the part's
`upstreams` and `capabilities` with the ones the slot holds, and refuses a part that
differs (`changed`) before sending anything; it judges nothing else of it. The broker checks and passes the client's part to the runner.

**Absent and `null` are apart.** Each field is absent or given: `own` is an
object or absent, `revoke` is `true` or absent. A JSON `null` given for
either is a value the rule does not take, `bad_request` in the fixed
sentence, as a string, an array, a number or `false` is. (Serde's own
`Option` would read `null` as absent; the runner reads the two by hand
because the API's rule makes a difference: a client that sends `null` said
something, and is told, where one that left the field out said nothing.)
The same for a `start`: `"own": null` is `bad_request`, the guest stays
stopped.

**What each kind of `set` carries.** The registration line of a create or
a start is the call's: `"own"` as the call gave it, or `null` when it gave
none. A start sends what this session holds; nothing is restored from the
session before (a part was that session's, as its grants were). A change of
grants (`PUT …/grants` without `revoke`) sends the part the runner holds, or `null` when it holds none. The gateway judges that part again and keeps calls, counters and windows when it is unchanged. Where the runner
holds no registration for the slot (an earlier change dropped it half-way,
and the guest was not stopped), the change is refused, `internal`, and
nothing is sent: the gateway may hold no part for the slot, and a client's
name must never reach a slot without its part (proposal 0016,
`R-88`). So is a change whose `own_grants` names anything while the runner
holds no part for the slot (a revoke took it, or the session had none):
refused, `internal`, nothing sent, the slot as it was. A change retried after a dropped connection also goes with the slot's part and its names. A re-registration refused at reconnect leaves the part in the runner; a later change sends it again and a refusal is `SetError::Own` inside the runner; the grants API answers it as a failed change (`internal`). A revoke (`revoke:
true`) sends `"own": null` beside the empty grants, after the runner has
dropped the part, and the grants with it, from its own memory first:
whatever then happens to the line, the runner never sends that part again,
and a reconnect sets the slot with neither. It does NOT follow that the
gateway has dropped it. A revoke is done only when the gateway has
answered it: if the gateway refuses the line, its registration stands as
it was, part included; if the line is dropped it goes again once, and that
try may be answered, refused, or time out. In every case that is not a
confirmed answer the call fails `internal`, and the caller (the broker)
must take its fail-closed path, which stops the guest, as for any change
of grants the runner could not confirm.
A reconnect's sequence sends each slot's line again as the runner holds it,
the part with it (the same JSON value, written again); a `clear` ends the slot and the part with
it. The end of a session (a stop, a deadline, a crash) clears the slot, and
the part is gone: it was that session's.

**Kept in memory, never written.** The part lives in the registry's slot
entry alone, for the session's length: in the runner's memory, never in a
record under the state directory (no `meta.json`, no log line, no `{:?}`
of a request, which says `OwnPart(..)` and no more), never in an answer to
a caller: the one line that carries it is the one to the gateway. A test
binary of its own (`tests/own_part_log.rs`) captures the runner's log
across a create, a
change, a stop and a start that carry a part, and holds that neither the
key nor the token nor the upstream host of the part is in it.

**The refusal's answer.** When the gateway refuses the line for the part,
its `error` is `own: <where>: <word>`, in one of its closed forms: `own:
part: <word>`, `own: <kind> <name>: <word>` and `own: <kind> (name):
<word>`, where `<kind>` is `upstream`, `key` or `capability`, `<name>` a
name the runner's copy of the menu's rule takes (at most 64 bytes of
lower-case letters and digits, then `_` and `-` too, a `.` for a
capability; the literal `(name)` where the name is off it) and `<word>`
one of the gateway's nineteen: `address`, `bad_definition`, `changed`, `key`, `kind`,
`no_key`, `no_upstream`, `not_a_part`, `not_allowed`, `per_day`,
`over_per_minute`, `over_concurrent`, `over_body_max_bytes`, `over_response_max_bytes`, `over_max_secs`, `socket`, `too_many`, `untrusted`, `upstream`. The runner answers a create or a start
that sent a part with `own_refused` (400), `{"code","message","where",
"word"}`: the place as the gateway named it (`capability search.query`,
`upstream search`, `key (name)`, `part`) and the word, nothing of the part
itself. The list is the gateway's: a test parses `hostside-gateway`'s
`own.rs` and fails when the two differ, so the one is never edited alone.

**Malformed answers, and what is not passed on.** A reply that speaks of a
part (`own: …`) and is in none of those forms (a place that is not a
kind's, a word that is not one of the nineteen, a form that is not the
line's) is one fixed refusal, `the gateway refused the registration:
refused`, and nothing of the reply goes on: not the place, not a last word
that is merely plain (a definition's own text could be there), not any
other text, not in the answer (`boot_failed`, as any refused registration),
not in the log, not in a `{:?}`. The same for a reply to a `claim` or a
`clear`. A grant's refusal is as before HS-9: the name and the word are
passed on only when the name is one of the call's `grants` and the word
one of its six; a plain last word that is none of them is the word in the
log alone, `boot_failed` to the caller.

**Malformed requests.** `own` that is not an object (a string, an array, a
number, a boolean, `null`) is `bad_request`, `own must be a JSON object`;
`revoke` other than `true` (`false`, `null`, a string, a number) is
`bad_request`, `revoke must be true, or left out`; `revoke` with grants is
`bad_request`, `a revoke takes empty grants`. Each is judged before a
guest is made, a slot taken or a line sent, and the sentence quotes
nothing of the body (the runner reads a `Value` and not a typed struct, so
serde's own refusal, which echoes the body, is never the answer).

### Calls that change one guest take turns

`create` (and a `copy_of`'s source), `start`, `stop`, `delete`, `deadline`,
`names`, `disk`, `seal` and the deadline's own end are serialised per guest (a create's turn
is taken before its id is visible); `open`, `GET`
and other guests' calls are not held by them. The task that watches a session
(may still be there after a stop) cannot end the next one: it ends only the
session it watches. `open` on a guest that is not
`running` is `conflict`; so are `stop` of a stopped guest and `start` of one
that is not, or of one that is sealed. Every wait inside a turn has its own limit (`halt_ack_secs`,
`halt_grace_secs`, 5 s for a SIGKILL to take, 5 s for the proxy's answers and
each of its `connections` pages at a shutdown, 64 of them, `ready_timeout_secs`, 600 s for a copy), so a wedged agent cannot hold a
guest's turn past its deadline: the deadline's own end takes the turn as soon
as the other call's wait has run out.

### A guest the broker left

The broker deletes a guest only when it or its client decided to end it. A kept sandbox's that its
runner had lost and lists again, after a wrong `socket` in the broker's config was put right, say, comes
back by itself: the sandbox is `stopped` again, with its files, on `deny-all` and with no grants
(SPEC.md, *A sandbox that comes back*). Any other is kept on the runner, and the broker's log says so
once per start, with the guest's id, the runner's name and, for a sandbox's, why it did not come back
(SPEC.md, *A guest the broker left*). Look at what it is before you delete it: its files may be the only copy.

- The log names a sandbox: where `why` is something you can put right (its client is at its limit, or not
  in the config), it comes back in the pass after you did. To delete it instead, its client runs
  `hostside rm <sandbox>`, which deletes the guest and its disk. A protected sandbox is unprotected first (`hostsided control unprotect <sandbox>`), a held one
  released (`hostsided control release <sandbox>`).
- The log names an environment, or nothing: delete the guest at the runner, as the user the runner
  listens for (`listen.uid`, `hostside` as installed), on that runner's socket:

```sh
sudo -u hostside curl -i -X DELETE --unix-socket /run/hostside-runner/api.sock http://runner/v1/vms/<guest>
```

  It answers 204. There is no way back from it.

No command makes an environment of such a disk again yet.

### Security review of 2026-11-29

An independent review of the runner at the commit then current (guests hostile, one
assumed out of its VMM as its slot's uid) found eight faults; all are taken,
each with a test where one can be written:

1. **Root connected through a guest-writable path** (`root/v.sock`): now
   walked with the guest's filesystem credentials on a thread of its own, and
   the listener checked by `SO_PEERCRED` (and the pidfd) before a byte is
   written (step 5). Tests: a planted socket and a symlink refused unwritten
   (`agent`), and `open` on a planted socket ending its guest (API).
2. **Two creates of one id could share a slot**: the id is claimed in the
   map under its write lock, the create's turn already taken, before a slot.
3. **`free_slot` freed every slot of an id**, a kept one too: a session frees
   its own slot by index, and a guest whose slot is kept neither starts nor
   goes until a restart (since then: or until a `delete` that finds the
   process gone). A failed boot whose process survives its SIGKILL
   keeps its slot too, and nothing is removed under it.
4. **The stale-slot guard was dead under `ProtectProc=invisible`**: it fails
   closed, through the record's slot, or every slot (*A runner that starts*);
   the unit says why `invisible` stays.
5. **The proxy's stdout queue was unbounded**: 4 answers at most; past that,
   or 8 lines it does not speak, the proxy is killed, and its guest with it.
6. **A create refused for want of a slot leaked its reservation**: released on
   every path (and a deadline that passed between two checks no longer leaves
   a guest in the map).
7. **A stale jail was built into, and a live guest's could be removed**: the
   jail is made new through descriptors that follow no symlink, after what an
   earlier session left is removed, refused while its cgroup holds a process;
   a restart leaves the jail of a process that still runs; a failed create
   removes no jail it did not make.
8. **Kills by pid raced with the reaping**: every signal to a guest or a
   proxy goes through a pidfd opened at the fork.

Also: a `start` interrupted by a runner's death no longer loses its guest's
disk at the restart (it was taken for a create that never finished).
`cargo test -p hostside-runner`: 26 unit tests and 22 over the API. The proof with
the real proxy, under docker: on the branch alone **14/15** both
times, the one step that failed, *a live swap closes a tunnel* (the tunnel
still open 11 s after the swap's `ok`), failing the same way before these
changes; after the merge, **PROOF ok 15/15** both times,
the live swap's step too. Every guest `ready` through the checked connect
(so the jailer's pid is Firecracker's, as assumed), `halt` and `open` through
it too, the restart's stale guests killed through their cgroups.

### The review of the whole branch (2026-11-29)

The review of the whole branch found these in the
runner; all are taken, each with a test where one can be written:

1. **Two writes of a record at once** (the 5 s CPU reading, without the
   turn, and a call with it) shared one temporary file: a record half
   written, or an older one, could be renamed over `meta.json`. One write at
   a time per guest, the record read under the same lock, a temporary file
   of each write's own; a start removes the ones a dead runner left.
2. **A call that waited for a guest's turn acted on the guest it had
   resolved**, which might have been deleted and its id made again
   meanwhile: it re-checks the map once it has the turn (`not_found`
   otherwise). The task's and the deadline's own end keep their own check,
   the session.
3. **A proxy whose start failed after its fork was left running** (a Drop
   closes stdin only): killed through its pidfd and reaped, 5 s at most.
4. **A process that ended without a status** (`Some(None)` from its waiter)
   read as one still running: the guest's task looped, and the end took it
   for one that survived SIGKILL. A wait now says `Running` or `Exited`.
5. **A boot's failures after the jailer's fork** (the console's reader, a
   waiter thread that would not start) left the jailer running: the reader
   is made before the fork, and the waiter is handed its child only once it
   runs.
6. **A failed create whose process survives SIGKILL removed its record**, so
   a restart that could not read the process's uid kept every slot: the
   record stays, and the restart keeps that slot alone.
7. **A copy's size** was read before the source's turn: the size copied is
   the record's, checked against `disks_max_bytes`.
8. **The API socket's file** was another mode than 0600 between its bind and
   its chmod: it is 0600 from the bind (as the proxy's own).

`cargo test -p hostside-runner`: 30 unit tests and 25 over the API.

## The broker's side (step 3, sketched)

*Built 2026-11-29: SPEC.md has the broker's side as it is. Two differences from this sketch:
every `/v1` command is a detached agent command (an attached one too), and
the watcher is the agent's `wait`, not an `attach`. The sketch is kept as
step 2 wrote it.*

How `/v1` maps onto the runner and the agent, so steps 2 and 3 meet:

| `/v1` | runner | agent (over `open`) |
|---|---|---|
| create | `POST /v1/vms` (`mem_mib` from the create's `mem_mib` (`mem_mb`, the old name); `new_mib` from `disk_mib` (`disk_mb`), or `copy_of` for `source.from`) | for `source.git`, an `exec` of `git clone` under the create profile |
| commands | `open` | `exec`; with `detach`, `exec {id, detach}` and a watcher `attach` (engine.md, *Detached commands*); `timeout_ms` is the broker's: a `kill` frame on a plain exec, a `cmd_kill` on a detached one |
| `GET …/commands` (new) | `open` | `cmds` |
| `…/commands/{id}`, `?wait` | `open` | `attach` until `exit`, or `cmds`; the broker keeps every exit it has seen, so a stopped sandbox's finished commands still answer |
| `…/commands/{id}/logs` (`?tail_bytes=` new) | `open` | `attach {offset}` or `attach {tail}`; a stopped sandbox's logs are `broker_not_running` |
| `…/commands/{id}/kill` | `open` | `cmd_kill` |
| files | `open` | `files_put`, `files_get` |
| profile | `PUT …/names` (`allow-all` is `any_name`) | |
| extend | `POST …/deadline` | |
| stop, resume | `stop`; `start` | |
| delete | `DELETE` | |
| the sweep | `GET /v1/vms` | |
| `status` | `GET /v1/health`, `GET /v1/vms` | `ping` (the workspace's bytes, memory) |

A broker that restarts finds its detached commands again in its own table
and re-attaches to each from the offset it had; the commands never noticed.

**Left for step 3** (from the feasibility review; none blocks step 2): the
goldens' `"cwd": "/vercel"` against the guest's `/work` (translate in the
broker, or re-record on purpose); notice reasons for `crash`, `killed` and
`runner_restart`; a resume's "verified" profile, which needs no readback now
that the proxy's list is the policy (0003, section 3), so
`broker_resume_policy` may have no cause left; where create's `env` and
`snapshot_expiry_ms` go; and how long the broker keeps a finished command's
exit once the agent has pruned its directory.

## Proving it

This section describes the proof harness of 2026-11-29, with its fake proxy. The
proof today is `scripts/kvm_proof.sh`, which runs the real runner with the real
proxy (`hostside-proxy`) and the rest of the stack in a container with `/dev/kvm`
(*Try it* in [README.md](../README.md) says how).

On a development machine, under docker with `/dev/kvm`, under
`timeout` (the jailer needs root, which the container gives; the machine's
user has none). On the first host (2026-11-29) the deploy's smoke, as the bot's uid
through the broker: create 1.8 s, `git ls-remote` through the proxy 1.25 s,
stop, resume 1.75 s with the file kept, delete. Under systemd the unit needed
`AF_NETLINK` for the proxy's `getifaddrs`, which docker had not shown.

**The runner's proof**: the container has exactly the unit's nine
capabilities (`--cap-drop ALL --cap-add …`), a private cgroup namespace
mounted writable whose tree the entry point lays out as `Delegate=yes` would
(`/init` for PID 1, `/runner` for the service), and docker's seccomp profile
off (it blocks the jailer's `pivot_root`; systemd has none). The runner is
started into `/runner` and the proof drives the API alone, through the
**fake proxy** (`hostside-fake-proxy`, the crate's second binary: the control
protocol on stdin and stdout, fd 3 held, every connection counted and closed).
Result of 2026-11-29 (and four more runs):
**PROOF ok 11/11 in 9.5 s, a guest `ready` 1.10 to 1.24 s after its slot
was taken**, with two guests at once. The steps: health; the refusals (a
body over 64 KiB, a bad id, an address literal as a name, an unknown id);
two guests at once (slots 0 and 1: disk owners 900000 and 900001 in their
jails, CIDs 3 and 4, Firecracker as those uids in `runner/guests/<id>` with
`memory.max` 1280 MiB and `pids.max` 64; the proxies as 910000 and 910001,
`CapBnd` empty, `NoNewPrivs` 1, in `runner/proxies/<id>` with 128 MiB and
32; the jail's layout and modes: the kernel and the image root's 0444, the
disk the guest's 0600, `/dev/vhost-vsock` char 10 241 (no longer made:
Firecracker's vsock is userspace), `vm.json` root's
0644, the jail's root 0700 the guest's, `v.sock_1080` 0600 the guest's; the
runner alone in `runner/supervisor`, the root and the service cgroups
empty); `open` (101, then `ready` and an `exec` relayed: `id -u` is 1000; a
file written under `/work`; the second guest answers too); the console file
(root's 0600, 21 KB, not read); another uid (`nobody`) refused by `v.sock`,
`v.sock_1080` and the API socket; a deadline ending its guest (reason
`deadline`, 0.67 s of CPU from its cgroup over 4.05 s); stop (reason `halt`,
usage), the disk root's 0600 again, the jail and both cgroups gone, and a
start on that disk finding the file; the policy swapped (`ok` awaited); the
runner killed with two guests running: the proxies ended 50 ms later, a new
runner found both guests `runner_restart` with the last CPU reading, killed
the two still-running guests through their cgroups, removed the stale jails
and cgroups, and booted one of them again on its disk; delete. One run in
seven hung an `exec` over `open` right after a stop and start (no answer in
120 s); four reruns did not reproduce it, and it is noted here for step 3 to
watch. `cargo test -p hostside-runner`: 22 unit tests (config, ids and names, the
jail's layout, `vm.json`, the frame probe, the console's tail, the record,
the bounded lines of a proxy) and 15 over the API with a fake launcher (the
refusals, the state machine, deadlines, limits, `copy_of`, the end's reasons
(and a session's task not ending the next one, a process that survives
SIGKILL keeping its slot), a disk that grows and never shrinks, wildcard
entries, `open`'s relay, the peer-uid wall, the reconciliation, and the
proxy's process against `hostside-fake-proxy`).

**Left for the real proxy** (`crates/proxy`, which was being built then): reaches a real name through the real
proxy (`git ls-remote https://github.com/…` under a list of `github.com`);
is refused a name off the list, and a listed name that resolves to a private
address (a test name in the container's `/etc/hosts`); swaps the list live
and sees an open tunnel closed; and `last_end.usage`'s bytes, which are the
proxy's counters, are zero with the fake. *2026-11-29:* the real proxy is
merged, and the proof with it passed 15/15, the live swap's step included
(*Security review of 2026-11-29*, above); on the host the deploy's smoke reached
github through it (above).

## Known gaps (2026-11-29)

- **A rare hang of `open`.** In the proof's hunts (thousands of `open`
  cycles through the proof's own Python client), about 1 in 500 opens hung:
  the runner's 101 was flushed, but the hung connection's request head was
  never read by its hyper server, and nothing reached the client. It was not
  found; the instrumentation and a "nudge" experiment are kept, unmerged, on
  a separate branch. It may be the test client's own. The broker
  bounds every upgrade (`the upgrade never came` → `broker_upstream`), so a
  hang costs one call, not a stuck sandbox. Not seen in the broker's own
  end-to-end runs, on a development machine or on the first host.
- **A shared root lets one client's guests see each other's use of the
  image** (`share_base_image`). They map one file, so one guest can time
  which parts of the image another of them reads and runs (Flush+Reload):
  which tools, and when. Not its workspace, uploads or memory: those are its
  own. A guest under memory pressure can also push shared pages out of the
  cache, so the others read them again from the drive. Guests of different
  clients never share a file. Off unless the operator sets it for a client.
- **A kept file cache adds a device a hostile guest can talk to**
  (`guest_cache_keep_mib`): the balloon, with free page reporting alone.
  Firecracker checks what it reports, and no memory passes between guests
  (*A kept file cache*). It is no limit on the guest: the guest can ignore
  it. Off unless the operator sets it for a client.
- **A kept file cache is not tried on a guest yet** (2026-12-27): CI tests
  its `vm.json`, its refusals and the agent's arithmetic without a guest.
  The balloon's key names, the reclaim in a real guest, and the period and
  margin are to be measured on a KVM host.
- **A shared root is tried by hand alone** (2026-12-27): booted on a KVM
  host, where it works; CI tests its `vm.json`, the copy and its refusals
  without a guest.
- **Untried on the first host**: a guest's out-of-memory kill under the unit's
  `MemoryMax`, two guests building at once, and a runner restart with
  guests running (all proven under docker).

## History

*Built (2026-11-29), and deployed on the broker's host with the rest of
proposal 0003's first slice (the first build; the numbered proposals under
`docs/proposals/` are this repository's design records). Both were built
together; their sections say what the code does, and *Proving it* what was
shown. Two reviews of this spec on 2026-11-29 (a security read and a
feasibility read, both verified against the v1.18 binaries where they could
be) are folded in.*
