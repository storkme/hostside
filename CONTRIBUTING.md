# Contributing

hostside is alpha and maintained by one person, so a review or a reply
may be slow. Open an issue before a large change, so that the work is not
wasted on a design that does not fit.

## Simple, honest contracts

hostside is something to build on, and that is much easier when what it
promises is simple and easy to reason about. This holds for every contract it
offers: the HTTP API, the config, the CLI and what a guest sees, and the
routes between its own parts, such as the runner's API.

- A request that will not be acted on is refused, with a reason. It is not
  accepted and then ignored, stored where nothing uses it, or done in part.
- One situation gets one answer, whichever way it is reached.
- The documents say what the code does. Where they differ, one of them is a
  bug.

When a fix can be made at the caller or as a cleaner contract at the source,
prefer the contract. If that is not worth doing now, open an issue for it
rather than leaving it as it is.

## Tests

```sh
cargo test --workspace --locked
```

Run it as an unprivileged user: the gateway, the proxy and the capability
front each refuse to run as root. The tests boot no guest and never touch the
network. [README.md](README.md), *Build and test*, says how they work and how
to update the recorded contract files in `contract/broker/` after an intended
change. The live proof under Firecracker, `scripts/kvm_proof.sh`, needs KVM
and docker; see *Try it* in the README. You need not run it for a change that
does not touch the runner, the proxy, the gateway or the guest.

## Before a merge

```sh
scripts/ci_local.sh
```

It runs what CI runs (the scrub check, the changelog check, the site build,
the lints, the tests, the guest agent's static build and the aarch64 check)
and checks first that its list of steps is still the workflow's. Its
last line names the commit and gives each step's result; paste it into the
pull request. A run on a tree with uncommitted changes says so and does not
count. Hosted CI runs on pull requests and on `main` only. When it cannot run,
that line is what the pull request is merged on. CI itself does less where it
safely can: a push to `main` whose files are exactly its merged pull request's
last head, which passed, reuses that result (its log says `ci_reuse: reused`),
and a change to docs alone skips the Rust steps. The top of
`.github/workflows/test.yml` says how.

In a hostside sandbox the script refuses to start (exit 2): the image's Rust
toolchain is on the guest's read-only root and has no
musl target, so the guest agent's static build cannot
run there. The other four steps can. Size the sandbox and fetch the
dependencies first as [docs/cli.md](docs/cli.md), *A build in a sandbox*,
says, then:

```sh
scripts/scrub.sh
python3 scripts/site/build.py --check
python3 -m unittest scripts/site/test_build.py
TMPDIR=/tmp cargo test --workspace --locked
```

Such a run is a check, not the record a pull request is merged on: it has no
last line, and it skips the static build.

## The lints

CI and `scripts/ci_local.sh` run two checks over the Rust tree:

```sh
cargo clippy --workspace --locked --all-targets -- -D warnings
python3 scripts/unsafe_ratchet.py
```

`clippy ... -D warnings` fails on any warning clippy or rustc gives, in the
shipped code and its tests. The tree says a pattern is deliberate with
`#[allow(clippy::lint)]` and a word on why, as `too_many_arguments` already
does in places. `rust-toolchain.toml` pins the toolchain, so the clippy you
run in the checkout is the one CI runs: a newer clippy's lints arrive when
that file moves, and with a pull request that clears them.

`unsafe_ratchet.py` is the unsafe ratchet: every `unsafe` the branch *adds* —
a block, `unsafe fn`/`impl`/`extern`/`trait` — must carry a `// SAFETY:` (or
`# Safety` on the item) within eight lines of it, saying why the preconditions
hold. It reads the diff against the branch the pull request targets, and
treats a line already in the base (moved, or re-wrapped) as not added. It is a
ratchet, not an audit: the justifications the tree does not yet have are not a
failure; it stops the next `unsafe` from arriving without one.

The tree's whole count is held to a budget too (`scripts/unsafe-budget`),
checked by the same script: it may fall, never rise. [docs/unsafe.md](docs/unsafe.md)
is the inventory behind it — where the `unsafe` is, what can be safe, and the
order to take it.

**rustfmt is not enforced, for now.** A pass over the tree (2026-12-16)
changed 170 files and about 20,000 lines even tuned down (`max_width = 400`,
`use_small_heuristics = "Max"`, `reorder_imports = false`): rustfmt reflows
structure, not only width, so no `max_width` avoids it, and the one commit
would bury `git blame`. If it is adopted later, the path is that one commit
plus a `.git-blame-ignore-revs` naming it, with
`git config blame.ignoreRevsFile .git-blame-ignore-revs` so blame skips it —
not an incremental pass that reflows every file a change touches.

## The changelog

[CHANGELOG.md](CHANGELOG.md) lists the changes to what people build on:
the HTTP API, the config files, the CLI and tools, what the guest sees, and
the metrics. A pull request that changes one of them adds its row in the same
pull request, dated, at the top of its table. Mark a change
that makes an existing client, config or script stop working, or behave
differently, as **Breaking:** and say what to do instead.

Versions are `0.MINOR.PATCH` while hostside is alpha: a minor release may
break things, and each break is a **Breaking:** row; a patch release only
fixes. A release is a tag `vX.Y.Z`, on a commit of `main` or of a branch
`release-X.Y.Z` of that very version; the changelog's *Releases* table names
each one with its date and commit, and a row belongs to the first release
whose tag holds it. Cutting a release adds its table row; no
change adds a row for the release it will be in.

Before a release, `scripts/deps_check.sh` checks `Cargo.lock` for security
advisories, yanked crates, licences and sources (`deny.toml`; it needs
cargo-deny and the network). The public repository also runs it weekly.

hostside.dev's Changes page shows the changelog and, below it, every merge.
The Pages workflow fills that list in from the public repository's history
when it publishes, and gives each changelog row the merge that last changed
it (`git blame --first-parent`): a row reworded later names the rewording, not
the change it records. Rows from the changelog's first commit say
"backfilled" until they are changed. Locally the page shows a placeholder and
no commit column.

`scripts/changelog_check.sh`, part of CI (`.github/workflows/test.yml`) and of
`ci_local.sh`, holds you to it. It fails a branch that changes a file that
defines an interface (its list is at the top of the script) without changing
CHANGELOG.md. When the change is invisible to anyone building on hostside (a
refactor, a comment, a test helper), end a commit message with the trailer
`Changelog: none (why)` instead. The branch merges as one commit, so one
trailer covers it all. The check compares the branch with `origin/main`; for
a branch stacked on another, run it and `ci_local.sh` with
`GITHUB_BASE_REF=<that branch>`. It needs a git checkout, so it is not one of
the steps a sandbox runs above.

The rows name no pull request, ticket or commit: the public repository is a
copy whose history and numbers differ.

## The scrub check

```sh
scripts/scrub.sh            # the whole tree, as CI does
scripts/scrub.sh --staged   # what is staged
```

It refuses host names, IPv4 addresses and email addresses outside reserved
or allowlisted ones, and values shaped like a key or a token. A maintainer may
also keep a private word list outside the repository (`HOSTSIDE_SCRUB_NAMES`); words on
it are refused too, and without it that step does not run. Use reserved
names (`example.com`, `*.test`) and documentation addresses in examples. If a
finding is a false positive, add an allowlist entry in `scrub/` with a
reason; [scrub/README.md](scrub/README.md) explains each list.

## Documents

Read [docs/README.md](docs/README.md) before changing a specification: it
says which document is the authority for what and how records are kept.
By submitting a contribution you license it under the project's terms, as
the README's *Licence* section says.
