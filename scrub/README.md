# The scrub check

No real host, address, email or secret, and no word from a maintainer's private list, is committed here.
`scripts/scrub.sh` checks every tracked file (and, from the pre-commit hook,
everything staged); CI runs it on every push and pull request
([.github/workflows/test.yml](../.github/workflows/test.yml), the scrub steps). It is a bash script of five checks.

| check | refuses | allows |
|---|---|---|
| **hosts** | a host-shaped name — it must end in a known tld, so dotted field paths and file names die here — that is neither reserved nor in [hosts.txt](hosts.txt) | reserved names (example.com and friends and everything under them, *.test, *.invalid, *.example, localhost), [hosts.txt](hosts.txt) — a name or `.suffix`, each with its why; files in [host-files.txt](host-files.txt) are exempt |
| **addresses** | an IPv4 that is not loopback, all-zero or RFC 5737 documentation | [address-files.txt](address-files.txt): the files where address literals are the subject (the proxy's rules and tests, the runner's placeholder defaults, the docs' examples) |
| **emails** | an address not at a reserved domain and not in [emails.txt](emails.txt) | reserved domains, [emails.txt](emails.txt) |
| **names** | optional: a word from a private list, as a whole word, case-insensitive | the file named by `HOSTSIDE_SCRUB_NAMES`, default `~/.config/hostside/scrub-names.txt` (until the next release also the old `~/.config/sandbox-broker/scrub-names.txt`, and `HOSTSIDE_SCRUB_NAMES`), a list a maintainer may keep outside the repository, of words they do not want committed (hostnames, people, project names). No file, no check: the run says so |
| **keys** | a value with a key's or token's shape (`sbk_…`, `ghp_…`, `AKIA…`, a private key's header, …) | [values.txt](values.txt): the file's path beside the SHA-256 fingerprint of the value (first 16 hex) — the value itself is never recorded anywhere |

## Running it

```sh
scripts/scrub.sh           # the whole tree, as CI does
scripts/scrub.sh --staged  # what is staged, as the hook does
git config core.hooksPath hooks   # once per clone; runs the check on every commit
```

Exit 1 on any finding. A finding is a work item: scrub it, allowlist it
with a why, or exempt its file — never ignore it. The allowlists are part
of the review: an entry without a justification does not belong here.

## What the check cannot do

It reads the tree as text; it cannot see a secret in an image, a name in a
rebuilt binary, or a host whose tld is not in the list. Because
[host-files.txt](host-files.txt) exempts `crates/` (code identifiers collide
with short TLDs like `.io` and `.to`), CI — which has no names file — runs
no hostname check on Rust sources or tests. The names check also uses
whole-word matching (`-w`), so a listed word embedded inside an
underscore-joined identifier (`foo_name`) will not match; run a manual
substring pass if that matters to you. A green CI run does not include the
names check; a local run with the word list does.
