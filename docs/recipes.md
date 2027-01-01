# Recipes

*Since HS-89 (proposal 0011, `R-52` and `R-53`).* A recipe is a directory
that says how to build an environment: a file `recipe.toml`, a setup script,
and whatever else the script needs. `hostside environment build NAME DIR`
builds it in a sandbox of your own and saves the result as the environment
`NAME` ([cli.md](cli.md), *environment build*; SPEC.md, *Environments*).
This page is the recipe's format, the rules it is held to and the digest
that names it.

A recipe is the command-line client's format. The broker reads none: the
directory reaches the guest as any upload does, and the broker stores the
digest the client gives and never checks it. A client that does not use
`hostside` makes the same calls itself and may frame its own digest.

A recipe names the capabilities it needs and holds no definition of one: `grants` (the build's, at the top level, and the sandboxes', in `[sandbox]`) and `[sandbox] wants`, each name supplied at a start by your own capabilities file or the host's menu ([your own capabilities](capabilities-file.md)). No start reads a capabilities file from a checkout.

## The directory

```
rust-web/
  recipe.toml
  setup.sh
  files/nginx.conf
```

Everything under the directory goes up as one upload to `/work/.recipe` in
the build's sandbox: hidden files included (there is no ignore file, so a `.DS_Store` that Finder
left on a Mac counts, in the digest too), the
nine permission bits kept (the upload drops setuid, setgid and sticky),
owned by the sandbox user, as [cli.md](cli.md)'s `cp` sends a directory.
The script reads it there. After a successful script it is removed, so none
of it is on the environment's disk unless the script copied it elsewhere.

The directory you name is opened without following a symbolic link
anywhere in its path as you wrote it: each component, from `/` for an
absolute path and from the working directory's real path otherwise, must be
a real directory (`..` is taken from the real directory, and `.` skipped).
A component that is a link is refused, naming it and giving its real path:
a recipe directory is not reached through a symbolic link, since a tracked
`.hostside/env -> ..` would otherwise make a checkout's top, with its
untracked and ignored files, the recipe directory. Name the real path
instead. A `.git` in the directory, a directory or a file, its name in any
ASCII case, is never read or sent. A directory on the way needs only search
permission (mode `0711` will do): only the recipe directory itself is listed.

hostside walks the directory without following a symlink inside it, so its
**entries** are the regular files, directories and symlinks the walk
meets, each by its path. A symlink is an entry as a link, whether its
target exists or not; a hard link is an entry by its path, as a file of its
own, and nothing records that two paths share a file. After the walk, each
file is read once, in the order of the paths' bytes, opened without
following a link at any part of its path: the digest and the upload are
made from that read, together.

What hostside refuses before anything is made (exit 2, one line for each
problem):

Each line is one physical line, whatever the names in it: a name is shown
with its printable ASCII as itself, spaces included, a backslash doubled, a
control character as `\n`, `\r`, `\t` or `\xNN`, every other character as
`\u{hex}`, and a byte that is not UTF-8 as `\xNN`, so the text says exactly
what the name was and nothing in it moves the cursor. A word of `recipe.toml`
shown in double quotes is shown the same way, with `\"` for a double quote in
it. The bytes hashed and
packed are the name's own.

- `DIR` is not a directory, is reached through a symbolic link
  (`rust-web: rust-web is a symbolic link; a recipe directory is not reached
  through a symbolic link (its real path is …)`), or cannot be opened or
  listed: the one line, and nothing more is looked at (`rust-web: not a
  directory`).
- `recipe.toml` is not a regular-file entry of it (missing, a symlink, or
  a directory): `rust-web/recipe.toml: not a regular file of the
  directory`; or it is not UTF-8 text: `recipe.toml: not UTF-8 text`.
- `recipe.toml` over 1 MiB: `rust-web/recipe.toml: too big for a
  recipe.toml (over 1 MiB)`. It is the one file hostside holds whole, to
  parse it, and this bounds what a recipe directory can make it hold.
- An entry that is not a regular file, a directory or a symlink (a fifo, a
  socket, a device): `rust-web/x: not a file, a directory or a symlink`.
- A symlink whose target is absolute, or which, followed lexically from its
  own directory, climbs above the recipe directory at any point (as an
  upload's own check is made, docs/engine.md, *files_put*, but bounded by
  the recipe directory rather than the upload's destination):
  `rust-web/lib/run: a symlink that leads out of the recipe directory`.
  Lexically means by the target's text alone, `..` by `..`, never by where
  the host's filesystem would take it: `a/b` with the target
  `../../rust-web/setup.sh` climbs out, though on the host it lands inside.
- A file that changed between the walk and its read: its length as read
  differs from its length when it was opened, it is no longer a regular
  file, or a part of its path is no longer a directory (a link now):
  `rust-web/setup.sh: changed while it was read; build again`.
- A directory in `DIR` that cannot be opened or listed (its permissions,
  gone or no longer a directory since the walk met it, or a listing that
  failed part-way: none of its entries is then taken), a name the walk
  cannot look at, or a file that cannot be opened or read (its
  permissions, or gone): the path, then the system's error
  (`rust-web/files: Permission denied (os error 13)`).

The lines are `hostside: ` and the problem; the order they come in, and
which of their words are the contract, are in [cli.md](cli.md),
*environment build*, step 1.

The directory has no size rule of its own (`recipe.toml` has the one
above): the packed directory must fit your client's upload cap, below.

What hostside refuses once it has read your client's status (exit 1, before
a guest boots): the packed directory over your client's upload cap
(`upload_max_bytes`, `hostside status`): `the recipe directory packs to 40
MiB, over your upload cap (32 MiB)`.

What the broker may refuse once the guest has booted: the upload is scanned
for secret shapes as every upload is. By default it is taken as it is, and
its audit row names the kind of a shape found in it and, when it can be
shown, the file. For a
client whose `uploads_secret_check` is on (SPEC.md, *The check on
uploads*), a file with one is
`broker_secret`, whose message names the file under `.recipe/` (`upload
contains a known secret shape (a GitHub token) in .recipe/files/config.json`).
The build's sandbox is kept, and the build exits 1 ([cli.md](cli.md),
*environment build*). Take the secret out of the directory and build again.

## `recipe.toml`

```toml
name        = "rust-web"      # optional: the environment's name when a command is not given one
include     = ["Cargo.toml", "crates/*/Cargo.toml"]  # optional: files of the source directory, put under deps/
from        = "rust-base"     # optional: an environment of yours to build on
setup       = "setup.sh"      # required: run as root in /work
profile     = "deps-rust"     # the build's network (or profiles = [...]), or allow, or both
# allow     = ["index.crates.io", "static.crates.io"]  # a trusted client's own hosts
# grant_set = "read"          # optional: the build's grants; none when absent
# grants    = ["repo.fetch"]  # or the build's grants by name, from your own file or the host's menu
vcpus       = 2
mem         = "1536M"
disk        = "8G"
timeout     = "20m"
keep_failed = "24h"           # how long a failed build's sandbox is kept

[sandbox]                     # the defaults of the sandboxes made from it
profile     = "deps-rust"     # or profiles = ["deps-rust", "github"]
# allow     = ["api.example.com"]  # a trusted client's own hosts, beside or in place of a profile
grants      = []              # needed names, or grant_set = "..."; absent: your default grant set
# wants     = ["tracker.write"]  # granted where someone supplies them, left out where nobody does
mem         = "1536M"
keep        = "7d"

[describe]                    # optional: a line for a name the recipe asks for
# "tracker.write" = "files the issues it finds"
```

### The build's keys

Each is sent in the create of the build's sandbox ([cli.md](cli.md),
*environment build*, step 4) under the name in the last column. A key that
is absent is not sent, so its value is your client's (its config) or, with
`from`, the default of the environment beneath (SPEC.md, *A create from an
environment*).

| key | type | absent | sent as |
|---|---|---|---|
| `setup` | string: a path inside the directory | **required** | the command `/work/.recipe/<setup>`, with no arguments |
| `profile` | string: one of your profiles | **one of the three is required** | `profile` |
| `profiles` | array of one to eight strings: your profiles | **one of the three is required** | `profiles`, in the order given |
| `allow` | array of one or more strings: host names | **one of the three is required** | `allow`, as written (*since HS-158*) |
| `grant_set` | string: one of your grant sets | no grants | `grant_set`; absent, `"grants": []` |
| `grants` | array of strings: capability names, `[]` for none | no grants | `grants`, each name looked up at the build's create; with `own` for those of your own file (*since proposal 0016*) |
| `describe` | table: a capability's name, and one line | none | not sent for the build; the lines of `[sandbox]`'s names go in `sandbox.describe` |
| `from` | string: one of your environments | a fresh image | `source.environment` |
| `name` | string: an environment's name | none | not sent: `hostside up` builds under it |
| `include` | array of one or more strings: path patterns | none | not sent: the files go into the upload, under `deps/` |
| `vcpus` | integer, 1 or more | your client's, or `from`'s default | `vcpus` (clamped to your cap) |
| `mem` | string: a size | your client's, or `from`'s default | `mem_mib` |
| `disk` | string: a size | your client's, or `from`'s disk size | `disk_mib` |
| `timeout` | string: a duration | your client's, or `from`'s default | `timeout_ms` (the session's) |
| `keep_failed` | string: a duration | `"24h"` | `snapshot_expiry_ms`, with `"persistent": true` |
| `killed_first` | `true` or `false` | `false`: your client's setting decides | `"killed_first": true` when true (the build's sandbox is the first to go when the host runs out of memory: SPEC.md, *First to go when memory runs out*); nothing when false. Not a key of `[sandbox]`: an environment holds no such default (*since HS-360*) |

- **`setup`** is relative, its parts joined by `/`, none of them empty, `.`
  or `..`. It names a regular-file entry of the walk (not a symlink, and not
  reached through one: `link/setup.sh` where `link` is a symlink is no
  entry) with its owner's execute bit set, run directly, so it starts with a
  `#!` line.
- **`profile`**, `profiles` or `allow` is always stated: a build takes no
  network from the environment beneath it (`R-53`). `profile` may not be one of the profiles that
  allow every host (`allow_all_profiles` in your client's status), since an
  upload is refused under one (SPEC.md, *Network*); hostside checks it
  before a guest boots.
- **`profiles`** is the same key for a build on several profiles, whose
  network is the union of their allow lists (SPEC.md, *Profiles that
  compose*). Give `profile` or `profiles`, not both. A list names one to
  eight profiles, none twice, and is sent as written, in the order given,
  even a list of one. hostside checks that every name is one of yours, and
  that a list of one is not an allow-all profile, before a guest boots. The
  rest is the broker's, at the create: a profile that stands alone
  (`deny-all`, `allow-all`, or one configured with a `mode`) named with
  another, and a union of more than 100 names. That is a refusal,
  `hostside: broker_bad_request: ...`, exit 1, and nothing is made.
- **`allow`** lists hosts the build's sandbox may reach beside its
  profiles, or alone (SPEC.md, *A client's own hosts*): the project's own
  word for what it fetches from, where a profile's hosts are in the
  operator's config. Only a client that may name its own hosts can use it:
  a trusted client whose config does not write `profiles`. `hostside
  status` prints `own hosts  yes` for such a client, and `own hosts  no
  (profiles written)` for a trusted client whose config writes `profiles`; for
  a client that is not trusted it prints no `own hosts` line at all. For any other client hostside refuses
  the recipe before a guest boots, naming the hosts (*What is checked
  before a guest boots*). Each is a host name, or `*.` and one, lowercased,
  by the broker's rule, which hostside also holds them to when it reads the
  recipe (*Anything else is refused*).
  `allow` alone is the hosts alone (with `deny-all` as the profiles);
  beside `profile` or `profiles` the build reaches what both allow
  together. The hosts get the host's window for an open network,
  `[sweep] network_open_secs` (15 minutes in the example config), and a
  profile's own longer `open_secs` beside them is held to it: a build that
  needs its hosts for longer names a profile from the operator alone
  (proposal 0014, `K-134`).
- **`grant_set`** absent means the build runs with no grants, whatever your
  client's default grant set and whatever the defaults of the environment
  beneath say. **`grants`** names them instead, one by one; the two are one
  choice. At the build's create each name is looked up in your own
  capabilities file, then the host's menu, the list is printed, and where
  it draws on your file it is approved first ([your own
  capabilities](capabilities-file.md)); a name nobody supplies refuses the
  build, with nothing made.
- **`[describe]`** gives a name the recipe asks for (in `grants`,
  `sandbox.grants` or `sandbox.wants`) one line saying what the environment
  uses it for: 1 to 120 characters, none a control character, an
  invisible one (a bidirectional mark or override, a zero-width character,
  the soft hyphen, the byte-order mark and the others the broker lists in
  SPEC.md, *Environments*), or U+2028 or U+2029. It is shown
  when a list is printed and when a name is missing; a key for a name the
  recipe does not ask for is refused.
- **`from`** is an environment's name (1 to 40 of `a-z`, `0-9` and `-`,
  starting with a letter or a digit), and not the name being built: an
  environment is not built on itself. *Built on another*, below.
- **`name`** is the environment's name for a command that is not given
  one: `hostside up` builds and starts from it. It follows the same rule as
  the `NAME` of `hostside environment build NAME DIR` (1 to 40 of `a-z`,
  `0-9` and `-`, starting with a letter or a digit), and is refused
  otherwise. That command still takes its `NAME`, and where the two differ
  `NAME` is the one used: the recipe's `name` is not read.
  Two projects that `hostside up` builds under one name are in each other's way:
  the second is refused, where hostside knows of the first ([cli.md](cli.md),
  *up*, step 3). A `name` of its own in one of them ends that.
- **`include`** puts files of the repository into the build directory
  ([Files of the repository](#files-of-the-repository-include), below).
- **Sizes** are as `--mem` and `--disk` take them ([cli.md](cli.md),
  *Output and exit status*): `512M`, `2G`, `1.5GiB`, and a bare number is
  MiB; a whole number of MiB, more than zero. Over your client's cap
  (`mem_mib_max`, `disk_mib_max`) is refused before a guest boots.
- **Durations** are as `--timeout` takes them: `90` (seconds), `30s`,
  `10m`, `2h`, `1h30m`, `2d`; more than zero. The broker clamps them to your
  client's caps, as at any create, so a `timeout` past `timeout_max_ms` would
  give the build less time than it says: hostside refuses it before a guest
  boots instead.
- **`keep_failed`**: a build's sandbox is always kept (the environment is
  made from a kept sandbox), and this is how long, after its stop, a failed
  one lasts before the broker deletes it. The broker clamps it to its
  `snapshot_expiration_max_ms` where that is set (SPEC.md, *Limits*).

### `[sandbox]`: the defaults

The defaults of the sandboxes made from the environment, sent as the
`sandbox` object of the environment `PUT` (SPEC.md, *Making one*). Each key
is sent only when given; with none, `"sandbox": {}`. A create from the
environment that states a field gets its own (SPEC.md, *A create from an
environment*).

| key | type | sent as |
|---|---|---|
| `profile` | string: one of your profiles | `profile` |
| `profiles` | array of one to eight strings: your profiles | `profiles`, in the order given |
| `allow` | array of one or more strings: host names | `allow` |
| `grants` | array of strings: capability names, `[]` for none | `grants` |
| `wants` | array of strings: capability names | `wants` (*since proposal 0016*) |
| `grant_set` | string: one of your grant sets | `grant_set` |
| `vcpus` | integer, 1 or more | `vcpus` |
| `mem` | string: a size | `mem_mib` |
| `timeout` | string: a duration | `timeout_ms` |
| `keep` | `false`, `true` or a duration | *`keep`*, below |

- `grants` are needed: a create from the environment where nobody supplies
  one is refused by name. `wants` are granted where someone supplies them
  (your own file or the host's menu), and left out where nobody does or where
  the host does not allow it on this sandbox, with a line saying so. A name in both is refused, and so is `wants` with
  `grant_set`. The lines of `[describe]` for these names go up as
  `sandbox.describe`. A client that may send its own capabilities may name
  ones the host's menu lacks: the broker judges them at each create from
  the environment, not at the `PUT` (SPEC.md, *Environments*). These lists
  are all the environment has: nothing the build's sandbox was granted
  becomes one of them (proposal 0016, `R-106`). `environment save`, which
  finishes a build by hand, takes no list at all: its printed line says so
  when the recipe has one, and an environment finished so has none.
- `grants` and `grant_set` together are refused. With neither (and no
  `wants`), the environment has no list, and a sandbox made from it that
  names none gets your client's `default_grant_set`, as any create does.
  Under a `widen` rule that create is judged against the menu's grants the
  build's sandbox held, the limit the environment keeps: under
  `tighten-only`, from a build with no grants, a create that names none is
  refused for a default set that is not empty, and one that names its
  grants (`--grant`, `--no-grants`) is judged by those.
- No `disk`: a sandbox made from the environment has the environment's disk
  size unless its create asks for more. No `env`: an environment's record is
  kept, and a variable every sandbox needs is written to the disk by the
  script (SPEC.md, *Making one*). Both are refused as unknown keys.
- `mem` over your client's `mem_mib_max` is refused before a guest boots.
  `vcpus`, `timeout` and `keep`'s duration are clamped by the `PUT` to your
  client's caps and stored clamped, as a create's are.
- `profile` (or `profiles`, not both) is judged against the build's profiles
  under your client's `widen` rule by the broker at the `PUT`, **after the script ran**, not
  before a guest boots: under `tighten-only` its hosts must be within the
  build's (compared as the config writes them, so `*.example.org` covers
  itself and not `api.example.org`), and under `own-profiles` it may not
  allow every host (SPEC.md, *Network*). A refusal there (`broker_widen`)
  keeps the build's sandbox, and the printed `save` line, with another
  `--profile` (one for each name of a list), finishes it ([cli.md](cli.md),
  *A refused `PUT`*). The environment keeps the key the recipe named:
  `profiles` stays a list, stored sorted, also when it names one profile,
  and `hostside environment show` prints either as its one `default
  profile` line (SPEC.md, *Environments*).
- `allow` gives the sandboxes made from the environment hosts of their
  own, as the top-level key gives the build's (above), and is refused before
  a guest boots for a client that may not name its own. `profile`,
  `profiles` and `allow` are one group (SPEC.md, *A create from an
  environment*): a create that states any of them states its whole network
  and takes none of these, so `hostside new --environment NAME --profile
  deny-all` reaches nothing whatever `allow` lists. Under a `widen` rule the
  `PUT` judges the hosts with the profiles, against the build's network, as
  above. `hostside environment show` prints them as a `default allow` line.

### `keep`

| `keep` | sent in `sandbox` | a sandbox made from the environment |
|---|---|---|
| absent | nothing | no default of the environment's: `hostside new --environment NAME` (and `up`) keep for 1d when the client may keep and `--env` is absent |
| `false` | `"persistent": false` | not kept, unless the create says `--keep`: the environment's default is not to keep, so neither `new` nor `up` adds its 1d |
| `true` | `"persistent": true` | kept, with the longest expiry the broker allows when no duration is named (SPEC.md, *Limits*) |
| a duration, `"7d"` | `"persistent": true, "snapshot_expiry_ms": 604800000` | kept, and deleted seven days after a stop (the `PUT` clamps it to the broker's most) |

A create from the environment can still say otherwise: `hostside new
--environment NAME --no-keep` is not kept, whatever `keep` says, and `--keep
[DURATION]` keeps whatever `keep = false` says. *Before 2026-12-17's change, `keep =
false` was the same as absent.* An environment built before then
from a recipe with `keep = false` has no default, and the same recipe is
`unchanged` for `--if-changed` (the digest is of the directory, which did not
change): change the recipe, or build without `--if-changed`, to store the
default.

### Anything else is refused

hostside reads `recipe.toml` whole before it makes anything, and every
problem is one line on stderr, `hostside: recipe.toml: <key>: <what is
wrong>`, and exit 2. Nothing is accepted and ignored:

- a file that is not TOML (the parser's line and message);
- a key the tables above do not name, at the top or in `[sandbox]`, and a
  table other than `[sandbox]` and `[describe]`: `recipe.toml: sandbox.disk: not a key of a
  recipe`;
- a value of another type than its row says: `recipe.toml: mem: a size is a
  string, such as "1536M"`;
- a size or a duration that does not parse, or is zero; `vcpus` below 1;
- `from` off the name rule, or the name being built; `name` off the name rule;
- `include` that is not an array of one or more strings, or has a pattern
  that is refused (*Files of the repository*, below);
- `setup` off its rule, not a regular-file entry of the walk, or not
  executable by its owner;
- `grants` and `grant_set` together, at either level; `wants` with
  `grant_set`, or a name in both `grants` and `wants`;
- a name in `grants` or `wants`, or a `[describe]` key, off the
  capability rule (1 to 64 of `a-z`, `0-9`, `.`, `_` and `-`, the first a
  letter or a digit): `recipe.toml: grants: NAME is not a capability's
  name: …`;
- a `[describe]` key that names none of `grants`, `sandbox.grants` and
  `sandbox.wants`, or a line that is empty, over 120 characters or has a
  control, invisible or line-separator character;
- `profile` and `profiles` together in one table; `profiles` that is not an
  array of strings, is empty, names more than eight or names one twice, in
  the broker's words: `recipe.toml: profiles: names "github"
  twice`;
- `allow` that is not an array of strings, or is empty: `recipe.toml:
  allow: must be an array of one or more host names`; an entry that is not
  a host name or a `*.` entry by the broker's rule (SPEC.md, *A client's
  own hosts*; hostside holds it to the same rule, from the same code):
  `recipe.toml: allow: "localhost" is not a host name or a *. entry (no_dot)`, in the
  broker's words. `sandbox.allow` likewise. Whether your client may name
  hosts at all is checked before a guest boots, below.

## What is checked before a guest boots

[cli.md](cli.md), *environment build*, step 3, lists them with what each
prints: the names against your client's (`hostside status`, each profile of a
list too), the build's profile, or a build list of one, against those that
allow every host, the sizes and the build's
`timeout` against its caps, `from` and its disk, whether your client may
keep sandboxes and the room under `environments_max`, the grants of
`[sandbox]` against the build's under your client's `widen` rule, and the
upload's size, and, when the recipe lists `allow` at either level, that
your client may name its own hosts. `[sandbox]`'s profiles are not judged against the build's: the `PUT`
does, after the script (*`[sandbox]`*, above), and a list that cannot be
joined is the broker's at the create. A recipe that passes them can
still fail in its script, and the broker judges the environment `PUT` again
at the end.

## The setup script

`setup` runs once, as root (uid 0), with `/work` as its working directory,
as a detached command of the build's sandbox: `hostside cmds BOX` lists it,
and its output is followed on your terminal. Its environment is a command's
(docs/engine.md, *exec*): the proxy variables point at the guest's
bridge, so `curl`, `git` and `apt` reach what the build's profile allows.

- **Success** is an exit of 0, and not ended by the build's timeout, the
  agent's log cap or the guest's end ([cli.md](cli.md), step 6). Anything
  else fails the build, and the sandbox is kept for you to look at.
- **What it writes is the environment.** The workspace, `/work`, becomes the
  environment's disk, and so does what a package manager writes to the
  image's own directories: a guest's changes to its root are kept on the
  workspace (docs/engine.md, *Overlay drift*). `/work/sandbox` is where a
  sandbox made from it starts.
- **Do not log in from it** (`K-90`). A login made during a build is on the
  disk of every sandbox made from it, and so is anything a command of the
  build printed, the script's whole output among it: the agent keeps
  commands' logs on the workspace (SPEC.md, *Log retention*), and an
  environment's disk carries them into every sandbox made from it, where
  root can read them (SPEC.md, *Environments*).
- **A daemon it starts must not hold its output.** A command ends when its
  output closes, so a daemon that keeps the script's stdout or stderr open
  holds the build until its timeout. Send a daemon's output to a file, and
  stop it before the script exits; the sandbox's stop ends what is left.
- **The network closes at the profile's limit** (`K-93`): the sweep cuts a
  sandbox to `deny-all` once it has been off it for the profile's
  `open_secs`, or `[sweep].network_open_secs` (15 minutes by default;
  SPEC.md, *Sweep*). A build on several profiles is held to the smallest of
  their limits (SPEC.md, *Profiles that compose*). A build that fetches for longer loses its network, and
  under `tighten-only` its environment's sandboxes may then have no network.
  Ask your operator for a build profile whose limit covers the build.
- **A recipe can be changed by whoever can change its directory** (`K-88`):
  building a branch's recipe gives that branch the build's profile and
  grants.
- **An upload taints** where your client's `uploads_taint` is on, the
  default: the build's sandbox, its environment and every sandbox made from
  it (`K-91`).

## Files of the repository: `include`

A build often needs a few files that live outside the recipe directory: the
manifests and the lock file of the project it builds for. `include` lists them
as path patterns, and they go into the build directory under `deps/`, as if
you had copied them there before the build:

```toml
name    = "rust-web"
setup   = "setup.sh"
profile = "deps-rust"
include = ["Cargo.toml", "Cargo.lock", "crates/*/Cargo.toml"]
```

`setup.sh` then finds `/work/.recipe/deps/Cargo.toml`,
`/work/.recipe/deps/crates/a/Cargo.toml` and the rest, each at its path from
the source directory. The environment's digest is the one a recipe directory
with those files copied into `deps/` has, so it changes when one of them does
and not at any other commit.

**The source directory** is where the patterns start. `hostside environment
build NAME DIR --source SOURCE` names it. Without `--source` it is the top of
the git checkout that holds `DIR`, and `hostside up` always uses the
checkout's top. **The top** is the nearest directory, from `DIR`'s real path
upward (for `up`, from the current directory's), in which the file system finds
the name `.git`: a directory or a file (a linked worktree's or a submodule's),
looked up by name, so a directory that may be passed through but not listed is
examined too, and one that cannot be examined is refused. As for git, a file
system that ignores case finds `.GIT` this way, and on one that does not, `.GIT`
is not a repository and its directory is not a top. Anything inside a checkout can only add a nearer
one, which makes the top smaller, never larger. Git is asked too, with none of
the caller's `GIT_*` variables, and its top of the work tree must be that same
directory; when git says anything else (a `.git` file naming an enclosing
repository, a `core.worktree`, a bare repository) it is refused (`… is not in a
git checkout of its own: the nearest directory with a .git is …`): git's answer
never moves the top. A recipe with an `include`,
no `--source` and no checkout is refused, naming the flag (`recipe.toml:
include: env is not in a git checkout; give --source DIR`). `--source` with a
recipe that has no `include` is refused too, since nothing would be read from
it (`--source /src: recipe.toml has no include, so no file is read from
there`). That refusal is for a `--source` a person wrote: the checkout that
`hostside up` passes is implicit, and a recipe with no `include` says nothing of it.

**A pattern** is a path relative to the source directory, its parts joined by
`/`. In a part, `*` matches any run of characters (none included); a part that
is exactly `**` matches any number of directories, none included
(`**/Cargo.toml` is the top's `Cargo.toml` and every other). As in a shell,
neither `*` nor `**` matches a name that starts with `.`: a part that itself
starts with `.` does (`.cargo/config.toml`, `.*/x`). Nothing else is special: `?` and `[` are themselves. A pattern
is refused, naming it, when it is empty, starts with `/`, has an empty part (a
`//` or a `/` at its end), a `.` part or a `..` part, or ends in `**`.

**What is matched.** When the source is in a git checkout, only paths in
that checkout's index are matched, including newly staged files. Each tracked
file is read as it is on disk, including uncommitted edits; ignore files do not
change whether a tracked path is included. A wildcard takes no untracked regular file, whether ignored or not. A literal path that exists but is untracked is refused: add it
with `git add`, or copy it yourself with `hostside cp`. Files inside a submodule
are not tracked by the outer checkout and are not matched from it. The index
judges regular files only: a directory, a symlink or any other kind of entry
that a pattern matches is refused by its kind, tracked or not (*What is
walked*, below). A source outside a checkout is read as it is on disk, tracked
or not. A caller that wants exactly a commit's files gives `--source` a
directory holding that commit's tree, outside any checkout (inside one, the
enclosing checkout's index judges it). The recipe directory itself is read as it is on disk. A recipe
directory inside the source is never matched: its files are entries of the
build directory at their own paths already.

**Resolving without building.** `hostside environment build NAME DIR [--source
SOURCE] --dry-run` reads the recipe, resolves `include` and makes the digest,
prints the digest and then one line for each included file (`deps/<path>`), and
exits 0 without asking the broker anything, so it works with no broker running.
`--json` prints `{"recipe": "<64 hex>", "included": ["deps/...", ...]}`
(`included` is `[]` with no include). It makes every refusal a build makes
before it talks to the broker, with the same message and exit status, and is
refused with `--if-changed` or `--wait`, which it would ignore.

**What is walked.** The source's own path is resolved once, to its real path
(a checkout is often reached through a link), and opened from `/` one
component at a time, through no link; no link inside it is followed.
In a checkout, git lists the index once per build; paths are compared relative
to the checkout top. The source directory is walked only as far as the patterns ask: a pattern with
no `**` never goes where it cannot match. Never into a `.git` (a directory or a
file, the name in any ASCII case: `.GIT` is the same directory on a
case-insensitive file system), and never through a symlink. When the recipe directory is the source itself,
everything is under it, so every pattern matches no file and is refused. Each pattern must match a
regular file: one that matches nothing is refused (`recipe.toml: include:
"vendor/*/Cargo.toml" matches no file in /src`), and so is a match that is a
directory, a symlink or any other kind of entry (`recipe.toml: include:
"crates/*" matches /src/crates/a, which is a directory, not a regular file`).
A file two patterns match is taken once.

**What is made.** Each file is an entry of the build directory at `deps/<its
path from the source>`, with its bytes read once, the digest and the upload
made from that read, as any file of the directory is ([The
directory](#the-directory)). Modes are git's two, whatever the source has, so
that the digest is the same from a checkout, from a `git archive` extract and
under any umask: every file is `0644`, or `0755` when its owner's execute bit
is set, and `deps` itself and each directory on the way to a file is `0755`.
The recipe directory is not written to, and one that has an entry `deps` of
its own is refused with `include` (`rust-web/deps: the recipe directory has its
own deps; with include, deps/ is where the included files go`). A file that
changed while it was read is refused as any is (`changed while it was read;
build again`), and so is a `recipe.toml` that changed between the two times
hostside reads it (it reads it once for its `include`, and once for its
digest).

A build says `4 files of the source directory under deps/ (include)` on stderr;
the files themselves are listed by `--dry-run`, above. A build's `--json` is the
broker's environment as before and has no key of this feature's.

## Built on another

With `from`, the build's sandbox is a copy of that environment's disk (a
create with `source.environment`), so the script finds what the one beneath
installed. It takes from the one beneath its disk and the sizes the recipe
leaves out (`vcpus`, `mem`, `timeout`), and never its network or its grants:
the recipe states both. `disk` is at least the size of the one beneath (a
smaller one is refused before a guest boots). The new environment's `from`
is `{"name", "build"}` of the one it copied, the broker's own record.

When the one beneath is built again or deleted, every environment on it
reads `"stale": true` (SPEC.md, *Stale*), and `hostside environment build
--if-changed` builds it again. A build on a stale environment is stale from
the start; hostside says so before it boots, and builds it.

## The digest

The environment's `recipe` is the SHA-256 of the directory, as 64 lowercase
hex. Two directories that differ in a path, a type, a mode, a file's bytes
or a symlink's target never give the same input.

**The entries** are the directory's entries (*The directory*, above), with
the files of an `include` as the entries `deps` and `deps/...` they would be
if copied there (*Files of the repository*), not the directory itself: each regular file, directory and symlink, hidden ones
included, a symlink as a link (never followed, dangling or not), and each
path of a hard link as a file of its own. A path is relative to the
directory, its parts joined by `/`, with no `./` before it and no `/` after
it, as the bytes the filesystem holds (no case or Unicode folding, and no
decoding: a name need not be UTF-8). The entries are taken **in the
unsigned order of their paths' bytes** (`0x00` lowest, `0xFF` highest,
compared as whole paths, a shorter path first where one is the start of the
other: `a`, `a-b`, `a/b`, since `-` is 0x2D and `/` is 0x2F), which is not
the order of a walk that finishes one directory before the next.

**Each entry** is, in this order:

| field | bytes |
|---|---|
| type | 1: `f` (0x66) a regular file, `d` (0x64) a directory, `l` (0x6C) a symlink |
| mode | 2, big-endian: the nine permission bits (`st_mode & 0o777`, the bits an upload keeps: setuid, setgid and sticky are not in it); 0 for a symlink |
| path's length | 8, big-endian |
| path | its bytes |
| content's length | 8, big-endian |
| content | a file's bytes, from the one read (*The directory*); a symlink's target as `readlink` gives it; nothing for a directory |

There is no header and nothing between entries, and no limit of the
digest's own on a file's size: the upload cap bounds the directory. The
entry for a directory
`lib` with mode `0755`:

```
64 01 ed 00 00 00 00 00 00 00 03 6c 69 62 00 00 00 00 00 00 00 00
```

and for `lib/run`, a symlink to `../setup.sh`:

```
6c 00 00 00 00 00 00 00 00 00 07 6c 69 62 2f 72 75 6e 00 00 00 00 00 00 00 0b 2e 2e 2f 73 65 74 75 70 2e 73 68
```

**Test vectors.** V1 is a directory of four entries: `recipe.toml`, mode
`0644`, holding `setup = "setup.sh"` and `profile = "deps-apt"`, each line
ended by a newline; `setup.sh`, mode `0755`, holding the three lines
`#!/bin/sh`, `set -e` and `apt-get install -y sqlite3`, each ended by a
newline; `lib`, a directory, mode `0755`; and `lib/run`, a symlink to
`../setup.sh`.

| | the directory | digest |
|---|---|---|
| V0 | empty | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| V1 | as above | `369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899` |
| V2 | V1 with `recipe.toml` at `0640` (a read bit off) | `32873de2fd4fbc4e7b1e00bef01fa6fd9e31006916db79b9239afd7047169cf1` |
| V3 | V1 with `setup.sh` at `0644` (the execute bits off) | `78177090d5d538e92519da42dafed25545314e0b0b343213a4034c39e6ae2a97` |
| V4 | V1 with `lib/run` a symlink to `../recipe.toml` | `41ed729fafbd77ea638f1d1919c9125b299a6ca99acea5bb7ee1d5c87d977462` |
| V5 | one file `ab`, mode `0644`, holding `c` | `b89861fc0c7ff205ee110f7db90dffda64ff8e5ed220e47cfe6519035774e6de` |
| V6 | one file `a`, mode `0644`, holding `bc` | `b627a7c6c43bfafe360d6c6ff5fb7ebbe8401840a6fe4009c3e9734fc39a788f` |
| V7 | a directory `a` (`0755`) holding a file `b` (`0644`, `1` and a newline), and a file `a-b` (`0644`, `2` and a newline) | `286bd8e30dedfc5dc05a21d273365e72e7cfd5872bfe1b2298973450ee2eabb2` |

V5 and V6 move a byte between a path and a file's content, and V7 holds the
order. They were computed by a short script that frames each entry from a
list written out by hand, and again by walking a real directory made with
those modes, contents and links, and checked that the two agree; V5 and V6
also by hand:

```sh
printf 'f\001\244\000\000\000\000\000\000\000\002ab\000\000\000\000\000\000\000\001c' | sha256sum
printf 'f\001\244\000\000\000\000\000\000\000\001a\000\000\000\000\000\000\000\002bc' | sha256sum
```

## Examples

[examples/02-install-dependencies/recipes/](../examples/02-install-dependencies/recipes/)
holds two:

- `sqlite3/`: installs one package from the Ubuntu archive, so a sandbox
  made from it has `sqlite3` with its network closed. It needs a profile
  that allows the archive and a client that may keep sandboxes, which the
  example's `config.toml` does not have: its `recipe.toml` says what to
  add. It has not been run by hostside's own proof yet.
- `docker/`: installs the distribution's Docker and Compose, and a script
  that starts the daemon in a sandbox made from it. It has not been run by
  hostside's own proof yet; its comments say what it relies on.

[.hostside/env/](../.hostside/env/) is this repository's own: a sandbox made
from it builds and tests this workspace with no network.

- Its `include = ["Cargo.toml", "Cargo.lock", "crates/*/Cargo.toml"]` puts
  the repository's manifests under `deps/` in the build, at the paths they
  have in the repository, and none of its sources. So its digest, and with
  `--if-changed` its build, changes when a dependency does and not at every
  commit. `hostside up` in a checkout builds it, makes a sandbox from it and
  pushes the commit in. (Until 2026-12-17 the build was run on a copy of the
  directory with the manifests copied in by hand.)
- `setup.sh` fetches every crate the lock file names, builds them through a
  skeleton of the workspace, and leaves Cargo's settings in Cargo's own
  config. `cargo test --workspace --locked` in a sandbox made from it then
  compiles the workspace's own crates and nothing else.
- It was built by `hostside environment build` on 2026-12-13, in 68 s on
  2 vCPUs, to 0.9 GiB of its 8 GiB disk. In a sandbox made from that
  environment the workspace built in about 25 s, compiling its own 11 crates
  (the workspace's count that day; it has 12 now) and nothing else, and `cargo test --workspace --locked` passed all 1569
  tests with nothing downloaded, in 2.4 GiB of the disk. The same steps made
  by hand on the `deny-all` profile gave the same result, with about 1 GiB of
  the guest's memory in use at the most. It is not part of hostside's own
  proof.
