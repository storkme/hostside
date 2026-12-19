# Security policy

hostside is alpha software, maintained by one person, and it has had no
outside security review. There are no promises on response time.

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting: on the
repository's **Security** tab, choose **Report a vulnerability**
(<https://github.com/storkme/hostside/security/advisories/new>), or by
email to <security@hostside.dev>. The maintainer reads that mail; nothing
answers it automatically. Please do not open a public issue or pull request
for a vulnerability.

A useful report says which part (broker, runner, guest agent, proxy or
gateway), what an attacker needs to start with, what they get, and how to
reproduce it. A sandbox that can reach something the documents say it cannot
is a vulnerability. A place the documents already list as a known gap is
not, though a better way to close one is welcome as an issue.

## What it defends, and what it does not

- It defends the host's credentials from a sandbox's code: by default a
  sandbox holds none and has no network device, and upstream credentials
  live in one process on the host. An operator can deliberately let named
  environment variables of a command carry a credential into a guest
  (`secret_env_allow`, SPEC.md), and then owns that key's risk ([site/security.html](site/security.html), *What a sandbox cannot do*).
  It does not stop a client uploading one: an upload is taken as sent, and
  its audit row names a credential's shape found in it. An operator can have
  a client's uploads that hold a credential's shape refused instead
  (`uploads_secret_check`, SPEC.md). A credential a client uploads is in
  that sandbox's workspace.
- It defends one client's sandboxes from another client: identity is the Unix
  socket a caller connects to, as the kernel reports it, so there is no key
  to leak ([site/security.html](site/security.html), *The boundary*).
- It defends the network: a sandbox reaches only the hostnames its profile
  lists, over port 443, at public addresses ([docs/runner.md](docs/runner.md)).
- It does not close every way out for data. An allowed hostname, and any
  capability that carries free text, is one, and bytes through the proxy are
  counted, not throttled ([site/security.html](site/security.html), *Known gaps*; [docs/runner.md](docs/runner.md), *Known gaps*).
- It does not judge what a pushed commit contains, does not tell the
  processes of one sandbox apart, and puts every upstream credential in one
  gateway process ([docs/cap.md](docs/cap.md), *Known weaknesses*).
- On your machine, `hostside up` and `hostside environment build` hold a
  cloned repository to their rules: what a clone brings (its tracked files,
  its links and their names) cannot get a file of yours uploaded that the
  clone did not bring (a recipe reads its own directory and, through
  `include`, only files git tracks: a file git ignores, such as your `.env`,
  is not sent: named outright it refuses the build, and a wildcard does not
  take it), or your capabilities or keys sent without your
  approval of that project on that host. A start shows a summary row per
  capability; inspect `hostside capabilities` for every field covered by the
  approval digest before approving. They do not defend against a `.git`
  directory someone else wrote (an unpacked archive, a copied working tree):
  git itself runs what such a directory configures, so do not run
  `hostside up`, or any git tool, in one. Your environment, your `PATH` and
  the other processes on your machine are yours, and are trusted
  ([docs/cli.md](docs/cli.md), `up`).
