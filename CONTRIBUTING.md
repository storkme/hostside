# Contributing

hostside is alpha and maintained by one person, so a review or a reply
may be slow. Open an issue before a large change, so that the work is not
wasted on a design that does not fit.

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

It runs what CI runs (the scrub check, the tests, the guest agent's static
build) and checks first that its list of steps is still the workflows'. Its
last line names the commit and gives each step's result; paste it into the
pull request. A run on a tree with uncommitted changes says so and does not
count. Hosted CI runs on pull requests and on `main` only, and its minutes
are limited: when it cannot run, that line is what the pull request is
merged on.

## The scrub check

```sh
scripts/scrub.sh            # the whole tree, as CI does
scripts/scrub.sh --staged   # what is staged
```

It refuses host names, IPv4 addresses and email addresses outside reserved
or allowlisted ones, and values shaped like a key or a token. A maintainer may
also keep a private word list outside the repository (`SB_SCRUB_NAMES`); words on
it are refused too, and without it that step does not run. Use reserved
names (`example.com`, `*.test`) and documentation addresses in examples. If a
finding is a false positive, add an allowlist entry in `scrub/` with a
reason; [scrub/README.md](scrub/README.md) explains each list.

## Documents

Read [docs/README.md](docs/README.md) before changing a specification: it
says which document is the authority for what and how records are kept.
By submitting a contribution you license it under the project's terms, as
the README's *Licence* section says.
