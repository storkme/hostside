#!/usr/bin/env bash
# Repeatable local live Firecracker KVM proof for Proposal 0004 (Stages 1-4),
# Proposal 0005 (the capability gateway, hostside-gateway: R-21), Proposal 0006 (pull
# requests of one's own: R-22 and R-23, Stage 2) and a model API behind the
# gateway (scripts/mock_model_api.py, hostside-gateway-relay: docs/cap.md).
#
# Runs real Firecracker v1.18.0 + jailer + cgroups v2 + hostside-runner + hostside-proxy +
# hostside-gateway-front + hostside + hostside-gateway (as a uid of its own, never root) +
# hostside-check (the three configs against each other, before the stack starts) with
# scripts/cap_tool.py behind it (as another uid) and scripts/mock_github.py as
# its code host (as a third: a GitHub App's token mint, Git over smart HTTP by
# `git http-backend`, the API's routes for pull requests), inside Docker with the runner unit's exact
# nine capabilities and /dev/kvm, then executes
# scripts/cap_smoke.py across its phases (Phase 15 checks own capabilities and searches for their secrets; the seventh only with HOSTSIDE_CLAUDE_BIN, below; Phase 13, HS-159, is a trusted client's day and a sandbox's own limits; Phase 1g, the connection audit (HS-111), runs on the client `auditbot`; Phase 1h checks the jailer's file-size limit and a grown stopped disk (HS-210); Phase 1i checks a guest's peak memory (HS-334); Phase 1j checks that root's chmod -R and chown -R over /work, and chmod -R over /run, keep what root installed outside /work, across a stop and a resume; Phase 1k checks that a guest's clock is the host's; Phase 1l, killed_first (HS-360), puts two guests over a shared limit of its own (the runner's guests cgroup's memory.max, at most 3 GiB and put back after; each guest's own memory.max holds too) and sees the marked one end out_of_memory, then the marks swapped; the last four include
# environments (HS-90), the command-line client's build and waiting for room (HS-129): the last of all replaces the image file under the running runner, in the container's copy).
#
# No credential outlives the run: the App's key is made by `openssl genrsa`
# inside the container and goes with it.
#
# Which files were proved (HS-79): before the container starts, the script prints two blocks
# of sha256sum lines (LC_ALL=C sorted, the release's SHA256SUMS format). The first, "files under
# proof", is every regular file directly in the release directory as release/<name>, and
# image/sandbox-base.ext4. The second, "also used", is the firecracker, jailer and kernel
# named by their absolute paths. Inside the container each file the proof runs is a copy:
# its sha256 must equal the printed one (the copy's name is given on failure). After the last
# check, every file of both blocks is hashed again and a change fails the proof, naming the
# file; with success it prints `kvm_proof: files unchanged after the proof`, after the smoke
# test's Summary line and before the stack's logs. In HOSTSIDE_HOLD mode the re-hash runs when the stack stops (the stop file or
# HOSTSIDE_HOLD_MAX_SECS), not on SIGTERM.
#
# Prerequisites:
#   image/fetch-kernel.sh
#   image/build.sh       (the guest's image: it holds git-remote-cap, hostside-gateway-relay and
#                         hostside-cap-mcp, so it is built again whenever a helper changes)
#   cargo build --release --locked
#                        (the whole workspace, as in the README: a build of named packages,
#                         -p, turns one shared crate's features on differently, so the
#                         broker and the gateway come out as other binaries. hostside-check
#                         is built with them: the three configs the proof writes are checked
#                         against each other before anything starts, and an error of its
#                         fails the proof)
#
# This script runs no cargo and builds no image. From the environment, each
# optional:
#   CARGO_TARGET_DIR   cargo's own variable: the binaries are taken from its
#                      release/ (default: target/ of this checkout)
#   HOSTSIDE_BIN_DIR         or from exactly this directory
#   HOSTSIDE_IMAGE_DIR       where sandbox-base.ext4 is (default: image/out)
#   HOSTSIDE_IMAGE_TAG       the docker image the proof runs in (default
#                      sandbox-base:local); it needs python3, git, openssl,
#                      curl and e2fsprogs, and need not be the guest's own
#   HOSTSIDE_CLAUDE_BIN      a file: Anthropic's own CLI (a native executable). It goes
#                      into a bundle (a read-only disk) of a client of its own, and
#                      is run in a guest there against the stand-in model API (phase
#                      7 of the smoke test). Off by default; nothing reaches the
#                      internet. (A bundle, and not an upload by PUT /files: the file
#                      is the operator's, and it holds text that looks like a secret,
#                      which a client with uploads_secret_check on is refused.)
#   HOSTSIDE_LIVE_CHECK      set to 1: after the smoke test, the dry run of
#                      scripts/cap_live_check.py (the live check)
#                      against this same stack, the stand-in in GitHub's
#                      place. Off by default, and the smoke test is the same
#                      either way. HOSTSIDE_LIVE_CHECK_ARGS: more arguments for it
#                      (--delete-branches also starts the gateway again on a menu
#                      whose git.push allows deletes)
#   HOSTSIDE_PROOF_REAL_NET  set to 1: Phase 1e (profiles that compose) also requires that the guest reaches github.com and
#                      index.crates.io through its proxy (CONNECT 200, counted granted), and Phase 1g (the connection audit, HS-111)
#                      that the granted tunnel's audit row carries bytes each way. Needs a route out of the container to the
#                      real internet. Without it the guest still asks for the two names (and does reach them where the container has a
#                      route); only the checks that they were reached are left out, and the phase says so (Phase 1g then checks the
#                      row of a connection refused after the policy instead).
#   HOSTSIDE_PROOF_GIT_URL    an https URL of a public repository on github.com whose default branch has three commits or more: Phase 1f
#                      (HS-125) creates a sandbox from the commit behind its tip, two deep, and reads HEAD in the guest. The stand-in
#                      code host cannot serve it (a create's clone goes through the proxy to a public host; the stand-in is reached
#                      only through the gateway), so this names a real one, and needs HOSTSIDE_PROOF_REAL_NET=1's route. Unset, the
#                      phase says so and makes no check.
#   HOSTSIDE_PROOF_LONG_CALL set to 1: Phase 6 also sends a 345 s streamed answer (one line every 5 s)
#                      from a guest through the relay, front and gateway under max_secs = 400; adds about 6 minutes.
#   HOSTSIDE_PROOF_STATE_DIR  an absolute path to a directory on the host: the runner's state (its images, jails and every
#                      guest disk: /var/lib/hostside-runner in the container) is kept on that directory's filesystem and
#                      not in the container's own. For running the proof, or a held stack, on a filesystem to be tried
#                      (one that clones a copy, for example). The run gets a new directory of its own there,
#                      proof-<UTC time>-<pid>, which docker makes as root; its name is printed at the start. It is
#                      LEFT THERE afterwards with what the run wrote, root's files: this script removes nothing from the
#                      directory given. The path holds only the characters A-Z a-z 0-9 . _ / + - (no spaces) and no
#                      . or .. or empty (//) component. The inner script prints the filesystem type it found, set or
#                      not.
#   HOSTSIDE_HOLD            set to 1: the held-open mode, a local stack to develop a consumer
#                      against (docs/cap.md, *A local stack to develop a consumer
#                      against*). The stack is set up as usual (the same stand-in code
#                      host, gateway menu and guest image), but the smoke test is not run:
#                      one more client, `dev`, is defined for the host's caller, and the
#                      script stays up until it is stopped.
#                        - its API socket is $HOSTSIDE_HOLD_DIR/dev/api.sock on the host, and the
#                          caller is the host uid that ran the script (`id -u`): the broker
#                          admits that uid by SO_PEERCRED, and the socket is given to it
#                          (docker here has no user-namespace remap, so the uid is the same
#                          number inside the container as outside);
#                        - persistent allowed (2 of them), 4 sandboxes (2 running), the
#                          profile rule of `captest`, and, on test-org/test-repo with
#                          branch prefix bot/, the grants git.fetch, git.push, github.pr and
#                          the six github.pr.* of Proposal 0006 and github.pr.update, in two
#                          grant sets: read = fetch + the four reads, work = read + push,
#                          github.pr, github.pr.comment, github.pr.close, github.pr.update;
#                          no default_grant_set;
#                        - it prints a block saying so, and stops when $HOSTSIDE_HOLD_DIR/stop
#                          exists or on SIGTERM, tearing down as a run does (the container
#                          goes; $HOSTSIDE_HOLD_DIR is left with what the run's stdout was
#                          redirected to, and nothing else of the run's).
#   HOSTSIDE_HOLD_MEM_MB_MAX, HOSTSIDE_HOLD_DISK_MB_MAX  with HOSTSIDE_HOLD: bigger sandboxes for the client `dev`: its
#                      mem_mib_max (whole MB, 1024 to 8192; the broker's default ceiling is 1024) and disk_mib_max
#                      (4096 to 32768; default 4096). Each optional; set but empty is refused; unset leaves the
#                      generated configs exactly as they were. A create still asks for the size it wants (its
#                      default stays 512 / 1024). vCPUs stay at the group's 2. What has to follow is written too,
#                      only when set: the runner's mem_mib_max (if over 2048) and disk_mib_max (if over 16384),
#                      mem_budget_mib = 2 x (mem + 224) when that is over 3072 (two guests run at once, each
#                      costing its memory + 128 + 64 + 32), and disks_max_bytes (if over its 100 GiB default) to
#                      admit four disks of the ceiling. A disk is a sparse file that grows in the container's
#                      filesystem as the guest writes: the real limit is the disk under it, not what df says here.
#   HOSTSIDE_HOLD_RUNNING_MAX, HOSTSIDE_HOLD_KEPT_MAX  with HOSTSIDE_HOLD: more sandboxes for the client `dev`: how many run at once
#                      (2 to 4; the runner here has 4 slots) and how many it keeps as persistent workspaces, stopped
#                      or running (2 to 16). Each optional; set but empty is refused; unset leaves the generated
#                      configs exactly as they were (2 and 2). `dev`'s workspaces_max is the two summed. The runner
#                      follows only when one is set: mem_budget_mib = running x (mem ceiling + 224), never under
#                      3072, and disks_max_bytes to admit that many disks of the disk ceiling, if over 100 GiB.
#                      Memory is real: four running guests of 4096 MB are 17 GB of the machine. Disks are sparse.
#   HOSTSIDE_HOLD_ENVIRONMENTS_MAX  with HOSTSIDE_HOLD: how many environments the client `dev` may keep (its environments_max;
#                      a whole number, 1 to 16, the range of HOSTSIDE_HOLD_KEPT_MAX). Optional; set but empty is refused, and so
#                      is 0 (leave it unset for none); unset leaves the generated configs exactly as they were (no
#                      environments_max, so none). `dev` is persistent_allowed already, which an environment needs. What has to
#                      follow is written only when it is set: `dev`'s workspaces_max is kept + running + environments (an
#                      environment's disk counts in it), and the runner's disks_max_bytes admits that many disks of the disk
#                      ceiling (or 4096 MB), if over 100 GiB. Environments are the broker's: this makes them possible, nothing
#                      more; there is no live check of them in the held stack.
#   HOSTSIDE_HOLD_PROFILES   with HOSTSIDE_HOLD: network profiles for the client `dev`, which has only `deny-all` without
#                      this (the guest has no network device; every connection goes by name through a proxy
#                      that holds the profile's list). A comma list, each at most once, from a CLOSED set,
#                      (and, with HOSTSIDE_HOLD_PROFILES_FILE below, the profiles of that file),
#                      with the host lists of deploy/config.toml's example and SPEC.md's table:
#                        github     github.com
#                        deps-npm   registry.npmjs.org
#                        deps-rust  index.crates.io, static.crates.io
#                        deps-py    pypi.org, files.pythonhosted.org
#                      Unset: none, as ever; set but empty is refused. No host name comes from the
#                      environment: a host list comes only from the set above or from the file named by
#                      HOSTSIDE_HOLD_PROFILES_FILE (the operator's own decision, a file they keep). They are written into
#                      [clients.dev] only (it already has widen = "own-profiles": a client moves a sandbox
#                      between them and deny-all with PUT /v1/sandboxes/<name>/profile, or names one in a
#                      create, which a create's git source needs for its host). An allowlist with the
#                      workspace present is MITIGATED, NOT CLOSED: anything that can reach an allowed host
#                      could carry the tree out to it. The sweep cuts a sandbox off deny-all back to
#                      deny-all after [sweep] network_open_secs (900 s), counted from when the network last
#                      left deny-all (a switch between open profiles does not restart it, so a client cannot
#                      renew a window without cutting it), at the sweep's next pass (every 120 s). The pattern: fetch under the
#                      allowlist, tighten to deny-all, then run. Real network: a guest on a profile
#                      reaches the real host, with no credential of yours.
#   HOSTSIDE_HOLD_PROFILES_FILE  with HOSTSIDE_HOLD: an absolute path (A-Z a-z 0-9 . _ / + -) of a TOML file of the host with
#                      [profiles.<name>] tables, each `allow = ["host", ...]` and optionally `open_secs = N`, and nothing else.
#                      Its names may be used in HOSTSIDE_HOLD_PROFILES beside the set above (a name is the broker's rule,
#                      A-Z a-z 0-9 _ -, and not deny-all or one of the four; at most 16 are defined, so the list is at most 20).
#                      A host is a lowercase DNS name of 2+ labels (a-z 0-9 -, a label at most 63, the name at most 253), none
#                      twice; open_secs is 301 to 86400. HOSTSIDE_HOLD_PROFILES must name at least one of the file's profiles
#                      (a file that does nothing is refused), and a name in neither the set nor the file is refused.
#                      Checked on the host by scripts/hold_inputs_check.py, which hands the container the listed profiles
#                      as JSON (HOSTSIDE_HOLD_FILE_PROFILES): the file is read once, on the host, and not mounted.
#                      HOSTSIDE_HOLD_PROFILE_OPEN_SECS still applies to the deps-* profiles of the set alone.
#   HOSTSIDE_HOLD_SECRET_ENV_ALLOW  with HOSTSIDE_HOLD: NAME,NAME... become `secret_env_allow = [...]` on [clients.dev]: the broker's
#                      rules (1 to 16 names, each ^[A-Za-z_][A-Za-z0-9_]{0,63}$, case-sensitive, none twice). Unset: no line
#                      (and the start checks there is none); set but empty is refused.
#   HOSTSIDE_HOLD_BUNDLE_DIR  with HOSTSIDE_HOLD and HOSTSIDE_CLAUDE_BIN (refused without it): an absolute path (same characters
#                      as above) of a directory of the host whose contents are copied onto the claude bundle disk beside
#                      `claude`, at the same relative paths (/opt/bundle/<path> in a guest), read-only at /host/bundle-extra.
#                      Symlinks are copied as symlinks, never followed: each must resolve, step by step, without leaving the
#                      directory (an absolute one, one that climbs out or points to nothing is an error naming it); an unreadable entry is an
#                      error; a top-level `claude` is refused (and the CLI is copied last, over anything of that name). The disk is (CLI + contents, in 4 KiB blocks,
#                      + 16 KiB an entry for its inode) x 1.25 + 64 MiB, never under 640 (so without the directory it is 640M as ever), at most 16384.
#   HOSTSIDE_HOLD_PROFILE_OPEN_SECS  with HOSTSIDE_HOLD and a deps-* name in HOSTSIDE_HOLD_PROFILES: the `open_secs` of the
#                      deps-* profiles only (not `github`): how long a sandbox may stay off deny-all
#                      before the sweep's cut, in place of 900. Whole seconds, 301 to 86400 (the
#                      broker's config refuses an open_secs that is not more than the 300 s warning).
#                      Unset: 900; set but empty is refused. For a long agent run under a deps profile.
#   HOSTSIDE_HOLD_SESSION_MAX_SECS  with HOSTSIDE_HOLD: the broker's ceiling on one session of the client `dev`
#                      (its timeout_max_ms), whole seconds, 60 to 86400, default 1800 (30 min); set but
#                      empty is refused, not read as the default. A session is the time from a create or a
#                      resume of a stopped sandbox to a stop or to its deadline; the ceiling is measured from the latest start,
#                      and a persistent sandbox keeps its workspace across a stop. A create that names no
#                      timeout_ms gets 5 minutes, whatever this is: ask for the time wanted. This sets
#                      nothing else: extend_max_ms stays 300000, so a client keeps a long session alive
#                      by extends of at most 5 minutes, the heartbeat that ends a sandbox whose owner
#                      died. Separately, the runner refuses any deadline later than its max_lifetime_secs
#                      after a session's start, a resume's as much as a create's (a backstop on one
#                      session; how late a kept workspace is resumed is not the runner's). It must be
#                      at least the longest session the knob allows (86400 s), which the runner's
#                      default is exactly; this stack pins it to 691200 (8 days), well over that, as
#                      it was when it also bounded how late a kept workspace could be resumed. A plain
#                      proof's runner keeps the default.
#   HOSTSIDE_HOLD_MAX_SECS   with HOSTSIDE_HOLD: the stack stops by itself after this many seconds, 1 to
#                      604800 (default 43200, 12 h; read as base 10, so 08 is 8), as if the stop file had appeared; the block says when.
#                      If the client that started the script (the docker client, which has
#                      the script's pid) is killed with -9, the container goes on and the
#                      stop file, and HOSTSIDE_HOLD_MAX_SECS, still stop it; if all else fails the
#                      block prints one command that finds it by its label and removes it.
#   HOSTSIDE_HOLD_DIR        required with HOSTSIDE_HOLD: an absolute path to an existing directory of
#                      yours, of the characters A-Z a-z 0-9 . _ / + - only (the block prints
#                      commands that name it); it is bind-mounted into the container. To run it detached:
#                      `HOSTSIDE_HOLD=1 HOSTSIDE_HOLD_DIR=$d setsid nohup scripts/kvm_proof.sh >$d/stack.log 2>&1 &`
#                      The held stack holds no lock. Its container is unnamed, so a proof
#                      run alongside is another container; docs/cap.md, the same section,
#                      says what was seen of two stacks at once (each runner counts its
#                      guests' vsock CIDs from 3, so they have the same ones: no harm seen).
#
#   With HOSTSIDE_HOLD, MCP (streamable HTTP) is carried two ways (docs/cap.md, the same section;
#   the capability names are this stack's own, not a recommended interface):
#     - the HOST LEG: the host's caller calls the gateway directly, holding no upstream token.
#       The gateway has a host caller `dev` (same uid as the broker's) on $HOSTSIDE_HOLD_DIR/dev/cap.sock,
#       granted `jira.mcp`: POST and DELETE, to an `http` upstream that adds the bearer token.
#       By default that upstream is scripts/mock_mcp.py on loopback in the container, with a
#       token made at run time. HOSTSIDE_HOLD_MCP_BASE, HOSTSIDE_HOLD_MCP_PATH and HOSTSIDE_HOLD_MCP_TOKEN_FILE
#       point it at a service instead, with no edit to this script (below).
#     - the GUEST LEG: a guest calls a server the caller runs on the host. The gateway has a
#       `backend` `tools.mcp` (GET, POST, DELETE, paths under /mcp) to $HOSTSIDE_HOLD_DIR/dev/tool.sock,
#       and the broker's client `dev` has it in the grant set `tools` (`read` and `work` are as
#       they were; a create that needs both names the grants out: {"grants": [...]}). Nothing
#       need listen on tool.sock when the stack starts; a call is then `upstream_error`.
#       The listener runs on the host as the invoking uid, and the gateway connects from the
#       container as uid 930000 (printed in the block): the socket must be mode 0666 for that
#       (a host user cannot chgrp it to the gateway's group, and the directory is the wall:
#       $HOSTSIDE_HOLD_DIR/dev is the invoking user's, group 930000, mode 0770), and the listener
#       should admit peer uid 930000 alone, by SO_PEERCRED, which also is what makes the
#       Capability-* headers it is sent worth believing.
#   HOSTSIDE_HOLD_TOOLS_IN_SETS   1 (or unset; nothing else is accepted): the grant sets `read` and `work`
#                           also hold tools.mcp, so that a consumer that names its usual set gets
#                           git and the host's MCP server in one sandbox. Unset, they are exactly
#                           what they were, and `tools` (tools.mcp alone) is the way to it.
#   HOSTSIDE_HOLD_HOST_PR         1 (or unset; nothing else is accepted): the gateway's host caller `dev` (the
#                           caller on the host, on $HOSTSIDE_HOLD_DIR/dev/cap.sock) also holds `github.pr`, so
#                           that it can open a pull request itself: POST /call/github.pr/repos/<owner>/<repo>/pulls
#                           over cap.sock. Its scope is the one the broker's `dev` gives a sandbox for
#                           github.pr: the same repositories and the same branch prefix for the head
#                           (test-org/test-repo and bot/ on the stand-in; with HOSTSIDE_HOLD_GH_*, GitHub's, and
#                           the pull request is then a REAL one). Nothing else of the code host: no
#                           git.push, no comment, close or read. The push stays a sandbox's. Unset, the
#                           host agent holds jira.mcp alone, as it always did.
#   With HOSTSIDE_CLAUDE_BIN (a file, as above) and HOSTSIDE_HOLD, client `dev` also has the bundle that holds the
#   CLI (/opt/bundle/claude in a guest), the grants model.messages and model.count_tokens, and two
#   more grant sets: `agent` = work + tools.mcp + the two model grants, and `think` = read + tools.mcp + the two
#   model grants (no git.push, no github.pr write: a workspace while the agent works; `agent` is for the push) (chosen so that one name gives a
#   guest everything the CLI needs: the CLI's way to the model, the host's MCP server, git). The
#   model stand-in then also scripts a tool_use (scripts/mock_model_api.py --script-tool-use). The CLI
#   is passed read-only; resolve a symlink first (HOSTSIDE_CLAUDE_BIN=$(readlink -f ...)), as docker would.
#   HOSTSIDE_HOLD_GH_APP_ID, HOSTSIDE_HOLD_GH_INSTALLATION, HOSTSIDE_HOLD_GH_KEY_FILE, HOSTSIDE_HOLD_GH_REPO (all four, or none),
#   and optionally HOSTSIDE_HOLD_GH_BRANCH_PREFIX: GitHub itself as the code host in place of the stand-in.
#     HOSTSIDE_HOLD_GH_APP_ID        digits, the App's id (for example 4242)
#     HOSTSIDE_HOLD_GH_INSTALLATION  <owner>=<digits>, the owner in lowercase and the installation's id
#                              (for example example-org=11)
#     HOSTSIDE_HOLD_GH_REPO          <owner>/<name>, the repository `dev` is granted, the owner being the
#                              installation's (for example example-org/example-repo): ONE, or up to FOUR
#                              separated by commas (no spaces, no duplicates in any case, no empty element: no leading, doubled or trailing comma), all of
#                              that owner, each by the rule of the one. They all go into `repos` of every grant
#                              of `dev` that names a repository, with the same prefix: any sandbox holding
#                              git.push can push to each of them (a scope is one per capability and client,
#                              and a guest's git helper addresses git.fetch and git.push by name alone)
#     HOSTSIDE_HOLD_GH_KEY_FILE      an absolute path of the App's private key, PEM, on the host (its path of
#                              A-Z a-z 0-9 . _ / + - only, no . or .. component; a regular file, not a
#                              link, its first line a PEM private key's). Mounted READ-ONLY INTO THE
#                              CONTAINER (its root can read it; a mode open to group or other is warned
#                              of) and installed 0400 for the gateway's uid; never printed, never copied
#                              into $HOSTSIDE_HOLD_DIR
#     HOSTSIDE_HOLD_GH_BRANCH_PREFIX what a push and a pull request's head may begin with after refs/heads/,
#                              default bot/ (the gateway's own rule for a prefix)
#   The menu's `gh` upstream is then rewritten in place (the one the proof's other clients share too, not
#   run in a held stack): this App, this installation and this key, and GitHub's own api_base and git_base
#   (the defaults), with no allow_private and no ca_file. `dev`'s git.fetch, git.push and github.pr* grants
#   name HOSTSIDE_HOLD_GH_REPO and the prefix. A PUSH BY THE CONSUMER IS THEN A REAL PUSH, a pull request a real
#   one, and the repository's CI runs. The menu's git.fetch and github.pr descriptions say which code host
#   it is ("Code host: the stack's stand-in." or "Code host: GitHub (HOSTSIDE_HOLD_GH_*)."), and
#   scripts/dev_stack_check.py, which pushes and opens, comments on and closes pull requests, refuses to
#   run on the second. mock_github.py still starts in the container, unused.
#   HOSTSIDE_HOLD_PROTECTED_REFS  optional, on the stand-in and with HOSTSIDE_HOLD_GH_* alike (it is about the code
#                           host's refs, whichever the code host is): full ref names that NO sandbox may
#                           write, whatever the prefix allows, separated by commas (for example
#                           refs/heads/bot/shared, or refs/heads/bot/shared,refs/tags/bot/v1). It is for a
#                           repository whose default or shared branch lies under the pushable prefix. Each
#                           name begins refs/heads/ or refs/tags/ and is A-Z a-z 0-9 . _ - / only (narrower
#                           than Git's rule, so that it needs no escaping), with no // or .., no component
#                           beginning . or ending .lock, not ending / or .; at most 8 names of at most 200
#                           bytes, no spaces, no empty element, no duplicates in any case. MAIN AND MASTER
#                           STAY PROTECTED; THESE ARE ADDED: the menu's git.push then carries protected_refs
#                           = [refs/heads/main, refs/heads/master, then the names given, in that order]
#                           (a list in the menu takes the place of the gateway's default, which is those
#                           two, so the stack writes them first itself; naming either of them here, in any
#                           case, is refused as a duplicate). The gateway compares without regard to case,
#                           and a push that names one is refused whole ("the ref is protected"). Unset,
#                           the menu has no such key, as before, and the gateway's default applies.
#   HOSTSIDE_HOLD_MODEL_BASE and HOSTSIDE_HOLD_MODEL_KEY_FILE (both, or neither), and optionally HOSTSIDE_HOLD_MODEL_PER_DAY:
#   a real model API in place of the stand-in, for the model.messages and model.count_tokens that `dev` is
#   granted (with HOSTSIDE_CLAUDE_BIN; without it `dev` has no model grant and the upstream is only rewritten).
#     HOSTSIDE_HOLD_MODEL_BASE       an https base URL, https://host[:port][/prefix] (in docs: https://api.anthropic.com)
#     HOSTSIDE_HOLD_MODEL_KEY_FILE   an absolute path of a file on the host holding an API KEY, one line, checked
#                              as the MCP token file is (the gateway's rule for a secret; mounted READ-ONLY
#                              into the container, a 0400 copy for the gateway's uid, never printed, never
#                              copied into $HOSTSIDE_HOLD_DIR, a mode open to group or other warned of)
#     HOSTSIDE_HOLD_MODEL_PER_DAY    digits, 1 to 10000, default 300: the day's ceiling of calls for each model
#                              capability (the minute's is 20, at once 2: what a mistake cannot run away with)
#   THIS TAKES AN API KEY, sent as x-api-key: never a subscription login or an OAuth token. THE GATEWAY COUNTS
#   CALLS, NOT TOKENS OR MONEY: the spend limit belongs on the key, at the provider. The menu's `model`
#   upstream is rewritten in place (that base, no allow_private); the stand-in model is then not used by
#   `dev`. The two descriptions say "Model: the stack's stand-in." or "Model: a service (HOSTSIDE_HOLD_MODEL_BASE).",
#   and scripts/dev_stack_mcp_check.py skips its CLI leg on the second (it would spend money).
#   HOSTSIDE_HOLD_MCP_BASE        an https base URL, https://host[:port][/prefix], of a service to use
#                           in place of the stand-in as the host leg's upstream (no plain http,
#                           no address in place of a name, no credentials, query or fragment).
#                           Needs the token file; with neither it, nor the path, the stand-in is used.
#   HOSTSIDE_HOLD_MCP_PATH        the route's path template, the path the service is called at
#                           (default /v2/mcp, which the stand-in uses): the caller then calls
#                           /call/jira.mcp<path>. Plain segments; {name} for one that varies.
#   HOSTSIDE_HOLD_MCP_TOKEN_FILE  an absolute path of a file on the host holding the bearer token, one
#                           line: mounted READ-ONLY INTO THE CONTAINER (so the container's root can
#                           read it, and a mode that is open to group or other on the host is
#                           warned of, not refused), and a 0400 copy made for the gateway's uid
#                           (its owner); never printed, never copied into $HOSTSIDE_HOLD_DIR. A regular
#                           file, not a link; its path has no . or .. component and only the
#                           characters A-Z a-z 0-9 . _ / + - (no spaces); its content is the
#                           gateway's rule for a secret: printable ASCII, one line, at most one line
#                           ending at its end.
#
# Usage:
#   scripts/kvm_proof.sh
set -euo pipefail

# HOSTSIDE_HOLD: the checks that the held stack's variables share, made on the host before Docker.
# An https base URL (an upstream's `base`): a name, no credentials, query or fragment, plain segments.
hold_check_base() {
    local var=$1 value=$2 LC_ALL=C
    case "$value" in
        https://?*) ;;
        *) echo "kvm_proof.sh: $var must be an https base URL, https://host[:port][/prefix]" >&2; exit 1 ;;
    esac
    case "$value" in
        *[!A-Za-z0-9._:/+-]*|*/|https://*//*|https:///*)
            echo "kvm_proof.sh: $var may hold only the characters A-Z a-z 0-9 . _ : / + - , in plain segments, no trailing slash, no credentials, query or fragment" >&2; exit 1 ;;
    esac
}

# A file on the host that holds one secret, one line (a token, an API key): its path, then its content as the
# gateway's own reader takes it (crates/cap-gateway/src/secret.rs, `read`), said with ok or bad alone so
# that the content is never shown, then a warning if group or other can read it.
hold_check_secret_file() {
    local var=$1 file=$2 what=$3 LC_ALL=C
    case "$file" in
        /*) ;;
        *) echo "kvm_proof.sh: $var must be an absolute path to a file holding $what (one line)" >&2; exit 1 ;;
    esac
    case "$file" in
        *[!A-Za-z0-9._/+-]*) echo "kvm_proof.sh: $var may hold only the characters A-Z a-z 0-9 . _ / + - (no spaces)" >&2; exit 1 ;;
    esac
    case "$file" in
        */../*|*/..|*/./*|*/.|*//*) echo "kvm_proof.sh: $var may not have a . or .. component, or an empty one" >&2; exit 1 ;;
    esac
    if [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ] || [ ! -s "$file" ]; then
        echo "kvm_proof.sh: $var $file is not a readable regular file with something in it (a link is refused)" >&2
        exit 1
    fi
    # What crates/cap-gateway/src/secret.rs says (MAX_BYTES, `load`, `read`): the whole file at most 64 KiB (65536
    # bytes, its line ending included); then one optional "\n" or "\r\n" at the end is not part of the secret; what is
    # left is not empty and every byte of it printable ASCII (0x20 to 0x7e). 65537 bytes are read, so that a file
    # that is longer is seen to be and not cut short.
    if [ "$(python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read(65537)
if len(b) <= 65536:
    if b.endswith(b"\n"):
        b = b[:-1]
        if b.endswith(b"\r"):
            b = b[:-1]
    print("ok" if b and all(0x20 <= c <= 0x7e for c in b) else "bad")
else:
    print("bad")' "$file" 2>/dev/null)" != ok ]; then
        echo "kvm_proof.sh: $var must hold one line, printable ASCII and nothing else, with at most one line ending at its end, the whole file at most 64 KiB (the gateway's own rule for a secret)" >&2
        exit 1
    fi
    # The container's root reads this file (it is mounted read-only and a 0400 copy is made for the gateway's uid);
    # a file others can read is the operator's own choice, and said.
    local mode
    mode=$(stat -c %04a "$file")
    case "$mode" in
        ??[1-7]?|???[1-7]) echo "kvm_proof.sh: WARNING: $var is mode $mode, readable by group or other on this host" >&2 ;;
    esac
}

# An operator's secret file, installed for the gateway's uid (0400): then the installed copy must BE that file
# (cmp), and must not be the stand-in's generated one (STANDIN_SUM, the sha256 of that, or empty for none). The
# message names the variable and never a content.
hold_install_key() {
    local var=$1 src=$2 dst=$3 standin_sum=${4:-} now
    install -m 0400 -o "$HOSTSIDE_CAP_UID" -g "$HOSTSIDE_CAP_UID" "$src" "$dst"
    cmp -s "$src" "$dst" || { echo "kvm_proof.sh: $var: the copy installed for the gateway is not the file given" >&2; exit 1; }
    if [ -n "$standin_sum" ]; then
        now=$(sha256sum < "$dst")
        [ "$now" != "$standin_sum" ] || { echo "kvm_proof.sh: $var: the gateway still holds the stand-in's generated secret" >&2; exit 1; }
    fi
}

# HS-79: the hashes the host printed (HOSTSIDE_PROOF_FILES_UNDER and _USED, made before docker run below),
# by a file's basename. The files are read here through their mounts (/host/bin, /host/image, /host/fc,
# /host/kernel, all read-only), so what is hashed is what the host hashed.
proof_printed() {
    printf '%s\n%s\n' "$HOSTSIDE_PROOF_FILES_UNDER" "$HOSTSIDE_PROOF_FILES_USED" |
        awk -v k="$1" '{ i = index($0, "  "); if (!i) next; n = split(substr($0, i + 2), p, "/"); if (p[n] == k) print substr($0, 1, i - 1) }'
}

# The copy the proof runs must be the file the host named: $1 the copy, $2 the file's basename.
check_copy() {
    local want got
    want=$(proof_printed "$2")
    got=$(sha256sum "$1" | cut -d' ' -f1)
    if [ -z "$want" ] || [ "$got" != "$want" ]; then
        echo "kvm_proof.sh: $1, the copy the proof runs of $2, is not the file the log names (sha256 $got, printed ${want:-nothing})" >&2
        exit 1
    fi
}

# After the last check: every file of both blocks against its printed hash. Lists each that changed.
proof_files_unchanged() {
    local hash name path base now bad=0
    while read -r hash name; do
        case "$name" in
            release/*) path=/host/bin/${name#release/} ;;
            image/*) path=/host/image/${name#image/} ;;
            *) base=${name##*/}; path=/host/fc/$base; [ -e "$path" ] || path=/host/kernel/$base ;;
        esac
        now=$(sha256sum "$path" 2>/dev/null | cut -d' ' -f1) || true
        if [ "$now" != "$hash" ]; then
            echo "kvm_proof.sh: CHANGED during the proof: $name (sha256 now ${now:-unreadable}, printed $hash)" >&2
            bad=1
        fi
    done <<< "$(printf '%s\n%s\n' "$HOSTSIDE_PROOF_FILES_UNDER" "$HOSTSIDE_PROOF_FILES_USED")"
    return "$bad"
}

proof_files_checked() {
    if ! proof_files_unchanged; then
        echo "kvm_proof.sh: FAILED: a file the proof names changed during the run (named above)" >&2
        exit 1
    fi
    echo "kvm_proof: files unchanged after the proof"
}

run_inner() {
    # HOSTSIDE_HOLD: a failure of the setup, before cleanup's own trap is there, leaves nothing in the
    # caller's directory (/hold/dev is made only after that trap, but a stop file may be there).
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        trap 'rm -rf /hold/dev /hold/stop' EXIT
    fi
    mount -o remount,rw /sys/fs/cgroup || true
    mkdir -p /sys/fs/cgroup/init /sys/fs/cgroup/runner
    echo $$ > /sys/fs/cgroup/init/cgroup.procs
    echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control

    # HS-157 (cap_smoke.py's Phase 14): a public-looking name that resolves to loopback, the host's own, so a guest's request for a
    # trusted client's own name is refused by the proxy's address rule (no switch) and not by its policy. The proxy resolves
    # through the system's resolver, which reads this file first. Not for a held stack: its container is the host's tool.
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        # Both spellings: the proxy looks up the name with a trailing dot (docs/runner.md, step 4), and glibc's files
        # module matches a dotted query only against a dotted entry on some versions (2.39: checked 2026-12-16).
        printf '127.0.0.1 private.proof.example.com private.proof.example.com.\n' >> /etc/hosts
    fi

    install -d -o 0 -g 0 -m 0700 /var/lib/hostside-runner
    mkdir -p /opt/hostside-runner /opt/hostside /etc/hostside \
             /var/lib/hostside-runner/images /var/lib/hostside \
             /run/hostside-runner /run/hostside-gateway /run/hostside-tool /opt/hostside-gateway /etc/hostside-gateway/keys /var/lib/hostside-gateway \
             /var/lib/mock-github/repos \
             /run/hostside/nocap /run/hostside/captest \
             /run/hostside/bundlebot /run/hostside/daemonbot /run/hostside/envbot /run/hostside/recipebot /run/hostside/waitbot /run/hostside/auditbot /run/hostside/trustbot /run/hostside/trustcap /run/hostside/ownclient /run/hostside/control
    # Also fixes the root of a bind-mounted state directory, before --check-config.
    chown root:root /var/lib/hostside-runner
    chmod 0700 /var/lib/hostside-runner
    state_fs=$(stat -f -c %T /var/lib/hostside-runner 2>/dev/null) || state_fs="unknown (stat -f failed)"
    echo "proof: the runner's state is on a filesystem of type $state_fs"

    install -m 0755 -o 0 -g 0 /host/fc/firecracker-v1.18.0-$FC_ARCH /opt/hostside-runner/firecracker
    install -m 0755 -o 0 -g 0 /host/fc/jailer-v1.18.0-$FC_ARCH /opt/hostside-runner/jailer
    install -m 0755 -o 0 -g 0 /host/bin/hostside-runner /opt/hostside-runner/hostside-runner
    install -m 0755 -o 0 -g 0 /host/bin/hostside-proxy /opt/hostside-runner/hostside-proxy
    install -m 0755 -o 0 -g 0 /host/bin/hostside-gateway-front /opt/hostside-runner/hostside-gateway-front
    install -m 0755 -o 0 -g 0 /host/bin/hostsided /opt/hostside/hostsided
    install -m 0755 -o 0 -g 0 /host/bin/hostside-check /opt/hostside/hostside-check
    install -m 0755 -o 0 -g 0 /host/bin/hostside /opt/hostside/hostside
    install -m 0755 -o 0 -g 0 /host/bin/hostside-gateway /opt/hostside-gateway/hostside-gateway

    # The gateway, its tool and its code host run as uids of their own: the gateway refuses
    # root, the runner checks the gateway's uid on register.sock, the tool admits the gateway's
    # alone, and the code host's repositories and the tokens it issues are nobody else's.
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        install -d -o 0 -g 0 -m 0755 /run/hostside-own
        install -d -o 930005 -g 930000 -m 2750 /run/hostside-own/ownclient /run/hostside-own/outside
        install -d -o 930004 -g 930000 -m 2750 /run/hostside-own/mismatch
    fi
    HOSTSIDE_CAP_UID=930000
    HOSTSIDE_TOOL_UID=930001
    HOSTSIDE_MOCK_UID=930002
    MOCK_PORT=19475
    MODEL_PORT=19476
    OWN_MOCK_PORT=19478
    MOCK_HOME=/var/lib/mock-github
    chown "$HOSTSIDE_CAP_UID:$HOSTSIDE_CAP_UID" /run/hostside-gateway /var/lib/hostside-gateway /etc/hostside-gateway/keys
    chmod 0755 /run/hostside-gateway
    chmod 0700 /var/lib/hostside-gateway /etc/hostside-gateway/keys
    chown "$HOSTSIDE_TOOL_UID:$HOSTSIDE_TOOL_UID" /run/hostside-tool
    chown -R "$HOSTSIDE_MOCK_UID:$HOSTSIDE_MOCK_UID" "$MOCK_HOME"
    chmod 0700 "$MOCK_HOME"
    cat > /usr/local/bin/as-uid <<'PYEOF'
#!/usr/bin/python3 -I
import os, sys
uid = int(sys.argv[1])
os.setgroups([])
os.setgid(uid)
os.setuid(uid)
os.execv(sys.argv[2], sys.argv[2:])
PYEOF
    chmod 0755 /usr/local/bin/as-uid

    cp /host/kernel/vmlinux-6.18.62 /var/lib/hostside-runner/images/vmlinux-6.18.62
    cp /host/image/sandbox-base.ext4 /var/lib/hostside-runner/images/sandbox-base.ext4
    chown 0:0 /var/lib/hostside-runner/images/vmlinux-6.18.62 /var/lib/hostside-runner/images/sandbox-base.ext4
    chmod 0444 /var/lib/hostside-runner/images/vmlinux-6.18.62 /var/lib/hostside-runner/images/sandbox-base.ext4

    # HS-79: what runs is these copies; each must be the file the host named.
    check_copy /opt/hostside-runner/firecracker "firecracker-v1.18.0-$FC_ARCH"
    check_copy /opt/hostside-runner/jailer "jailer-v1.18.0-$FC_ARCH"
    check_copy /opt/hostside-runner/hostside-runner hostside-runner
    check_copy /opt/hostside-runner/hostside-proxy hostside-proxy
    check_copy /opt/hostside-runner/hostside-gateway-front hostside-gateway-front
    check_copy /opt/hostside/hostsided hostsided
    check_copy /opt/hostside/hostside-check hostside-check
    check_copy /opt/hostside/hostside hostside
    check_copy /opt/hostside-gateway/hostside-gateway hostside-gateway
    check_copy /var/lib/hostside-runner/images/vmlinux-6.18.62 vmlinux-6.18.62
    check_copy /var/lib/hostside-runner/images/sandbox-base.ext4 sandbox-base.ext4

    # The App's key: made here, the gateway's alone (0400), gone with the container. The code
    # host is given the public half, to verify what the gateway signs.
    openssl genrsa -out /etc/hostside-gateway/keys/app.pem 2048 2>/dev/null
    openssl rsa -in /etc/hostside-gateway/keys/app.pem -pubout -out "$MOCK_HOME/app.pub.pem" 2>/dev/null
    chown "$HOSTSIDE_CAP_UID:$HOSTSIDE_CAP_UID" /etc/hostside-gateway/keys/app.pem
    chmod 0400 /etc/hostside-gateway/keys/app.pem
    [ -z "${HOSTSIDE_HOLD:-}" ] || gh_standin_sum=$(sha256sum < /etc/hostside-gateway/keys/app.pem)
    chown "$HOSTSIDE_MOCK_UID:$HOSTSIDE_MOCK_UID" "$MOCK_HOME/app.pub.pem"
    # A separate App and stand-in verify the project's own signing key and issuer.
    openssl genrsa -out /tmp/own-app.pem 2048 2>/dev/null
    chmod 0600 /tmp/own-app.pem
    openssl rsa -in /tmp/own-app.pem -pubout -out "$MOCK_HOME/own-app.pub.pem" 2>/dev/null
    chown "$HOSTSIDE_MOCK_UID:$HOSTSIDE_MOCK_UID" "$MOCK_HOME/own-app.pub.pem"

    # The stand-in model API's key: the gateway's alone (0400, its x-api-key) and the stand-in's
    # copy to check it against. Made here, gone with the container. Its `sk-mock-` is what the
    # smoke test searches the guest for.
    model_key="sk-mock-$(openssl rand -hex 24)"
    printf '%s\n' "$model_key" > /etc/hostside-gateway/keys/model.key
    printf '%s\n' "$model_key" > "$MOCK_HOME/model.key"
    unset model_key
    chown "$HOSTSIDE_CAP_UID:$HOSTSIDE_CAP_UID" /etc/hostside-gateway/keys/model.key
    chown "$HOSTSIDE_MOCK_UID:$HOSTSIDE_MOCK_UID" "$MOCK_HOME/model.key"
    chmod 0400 /etc/hostside-gateway/keys/model.key "$MOCK_HOME/model.key"

    # HOSTSIDE_HOLD: the bearer token of the `mcp` upstream (the host leg's `jira.mcp`). By default the
    # stand-in's: made here, the gateway's alone (0400) and the stand-in's copy to check it against,
    # gone with the container, and no literal of it anywhere. With HOSTSIDE_HOLD_MCP_BASE it is the
    # operator's own file, mounted read-only at /host/mcp-token: installed for the gateway
    # alone (the owner and the mode it demands) and never printed or copied anywhere else.
    MCP_PORT=19477
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        if [ -n "${HOSTSIDE_HOLD_MCP_BASE:-}" ]; then
            hold_install_key HOSTSIDE_HOLD_MCP_TOKEN_FILE /host/mcp-token /etc/hostside-gateway/keys/mcp.token
        else
            mcp_token="mcp-mock-$(openssl rand -hex 24)"
            printf '%s\n' "$mcp_token" > /etc/hostside-gateway/keys/mcp.token
            printf '%s\n' "$mcp_token" > "$MOCK_HOME/mcp.token"
            unset mcp_token
            chown "$HOSTSIDE_CAP_UID:$HOSTSIDE_CAP_UID" /etc/hostside-gateway/keys/mcp.token
            chown "$HOSTSIDE_MOCK_UID:$HOSTSIDE_MOCK_UID" "$MOCK_HOME/mcp.token"
            chmod 0400 /etc/hostside-gateway/keys/mcp.token "$MOCK_HOME/mcp.token"
        fi
    fi

    # The code host's repositories, made as its own uid:
    #   test-org/test-repo   what the proof's client is granted. Its default branch is `trunk`
    #                        (three commits); `main` is another line, and there is a tag.
    #   test-org/big-repo    granted for fetch alone: 32 MiB that do not compress, a pack
    #                        larger than any body the gateway or a front holds whole.
    #   test-org/slow-repo   the same commit, served at 1 MiB/s (--throttle, below), so that
    #                        a clone of it lasts long enough to be cut.
    #   test-org/empty-repo  granted, and with no commit in it yet.
    #   test-org/other-repo  there, and in nobody's grant.
    cat > /tmp/mock-seed.sh <<'SHEOF'
#!/usr/bin/env bash
set -euo pipefail
root=$1
export HOME=$2 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@example.org
export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@example.org
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$root/test-org"
for repo in test-repo big-repo slow-repo other-repo; do
    git init -q --bare -b trunk "$root/test-org/$repo.git"
    git init -q -b trunk "$work/$repo"
done

git init -q --bare -b trunk "$root/test-org/empty-repo.git"

cd "$work/test-repo"
echo "a repository of the proof's" > README
git add README && git commit -q -m "the first commit"
git tag -a -m "a tag" v0.1
git branch main
echo trunk > BRANCH && mkdir src && echo one > src/a.txt
git add . && git commit -q -m "the default branch is trunk"
echo two > src/a.txt
git commit -q -a -m "a third commit on trunk"
git checkout -q main
echo main > BRANCH
git add . && git commit -q -m "main is another line"
git push -q "$root/test-org/test-repo.git" trunk main v0.1

cd "$work/big-repo"
python3 -I -c 'import random, sys; sys.stdout.buffer.write(random.Random(5).randbytes(32 << 20))' > noise.bin
git add noise.bin && git commit -q -m "32 MiB of seeded noise"
git push -q "$root/test-org/big-repo.git" trunk
git push -q "$root/test-org/slow-repo.git" trunk

cd "$work/other-repo"
echo "in nobody's grant" > README
git add README && git commit -q -m "the first commit"
git push -q "$root/test-org/other-repo.git" trunk
SHEOF
    as-uid "$HOSTSIDE_MOCK_UID" /bin/bash /tmp/mock-seed.sh "$MOCK_HOME/repos" "$MOCK_HOME"

    mkdir -p /tmp/bundle-root
    cat > /tmp/bundle-root/daemon.py <<'PYEOF'
#!/usr/bin/env python3
import os, socket
p = "/work/boot-daemon.sock"
if os.path.exists(p):
    os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chmod(p, 0o666)
s.listen(8)
while True:
    c, _ = s.accept()
    data = b""
    while True:
        b = c.recv(4096)
        if not b:
            break
        data += b
    c.sendall(b"BOOT_DAEMON_OK:" + data)
    c.close()
PYEOF
    chmod 0755 /tmp/bundle-root/daemon.py
    # HS-58: a daemon that prints a few lines on each stream and ends with status 3, for Phase 3b.
    cat > /tmp/bundle-root/daemon-exit.py <<'PYEOF'
#!/usr/bin/env python3
import sys
print("daemon-line-1")
print("daemon-line-2")
print("daemon-err-1", file=sys.stderr)
sys.exit(3)
PYEOF
    chmod 0755 /tmp/bundle-root/daemon-exit.py
    mke2fs -q -d /tmp/bundle-root -t ext4 -F -b 4096 /var/lib/hostside-runner/images/test-bundle.ext4 4M
    chown 0:0 /var/lib/hostside-runner/images/test-bundle.ext4
    chmod 0444 /var/lib/hostside-runner/images/test-bundle.ext4

    # HOSTSIDE_CLAUDE_BIN: the CLI is the one file of a bundle, a read-only disk of its own.
    if [ -e /host/claude ]; then
        mkdir -p /tmp/claude-root
        # HOSTSIDE_HOLD_BUNDLE_DIR (the host has checked the tree: relative symlinks that stay inside it, none dangling, no
        # top-level `claude`): its contents beside the CLI at the same relative paths, owned by root as the CLI is, modes
        # kept. Symlinks are copied as symlinks and never followed here, so nothing outside the directory is read. The CLI
        # goes in last, over anything of that name. The disk is the size the host worked out, else 640M as ever (a tree
        # that grows past the disk after the check makes mke2fs fail, and the stack does not start).
        if [ -d /host/bundle-extra ]; then
            cp -R --no-dereference --preserve=mode,links /host/bundle-extra/. /tmp/claude-root/
            rm -rf /tmp/claude-root/claude
            chmod 0755 /tmp/claude-root   # the copy gives it the host directory's mode (a mktemp -d is 0700): /opt/bundle stays open
        fi
        cp /host/claude /tmp/claude-root/claude
        mke2fs -q -d /tmp/claude-root -t ext4 -F -b 4096 /var/lib/hostside-runner/images/claude-bundle.ext4 "${HOSTSIDE_HOLD_BUNDLE_MB:-640}M"
        rm -rf /tmp/claude-root
        chown 0:0 /var/lib/hostside-runner/images/claude-bundle.ext4
        chmod 0444 /var/lib/hostside-runner/images/claude-bundle.ext4
    fi

    cat > /etc/hostside/runner.toml <<'EOF'

state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.18.62"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 4

cap_front = "/opt/hostside-runner/hostside-gateway-front"
cap_uid_base = 920000
cap_front_sock = "/run/hostside-gateway/front.sock"
cap_register_sock = "/run/hostside-gateway/register.sock"
cap_service_uid = 930000

[listen]
path = "/run/hostside-runner/api.sock"
uid = "0"

[bundles]
test-bundle = "/var/lib/hostside-runner/images/test-bundle.ext4"

[limits]
mem_budget_mib = 3072
state_reserve_bytes = 536870912
EOF

    # The ordinary proof reads this ceiling for its disk growth check; preserve the runner's default.
    [ -n "${HOSTSIDE_HOLD:-}" ] || sed -i '/^mem_budget_mib = /a disk_mib_max = 16384' /etc/hostside/runner.toml

    # HOSTSIDE_HOLD only: the runner's max_lifetime_secs is a backstop on one session, from its start (a create's or a
    # resume's), so it must be at least the longest session the knob allows (HOSTSIDE_HOLD_SESSION_MAX_SECS, 86400 s at
    # most), which the default (86400) is exactly. It is pinned to 691200 s (8 days) here, well over it, as it was
    # when it also bounded how late a kept workspace could be resumed (it no longer does: a kept workspace is never
    # expired here, the broker's snapshot_expiration_max_ms and [sweep] persistent_unused_secs being their default, 0,
    # and is resumed as long as the stack lives, at most HOSTSIDE_HOLD_MAX_SECS). The plain proof's runner.toml is as it was.
    HOLD_RUNNER_LIFETIME_SECS=691200
    [ -z "${HOSTSIDE_HOLD:-}" ] || sed -i "/^state_reserve_bytes = /a max_lifetime_secs = $HOLD_RUNNER_LIFETIME_SECS" /etc/hostside/runner.toml
    # HOSTSIDE_HOLD_MEM_MB_MAX / HOSTSIDE_HOLD_DISK_MB_MAX: bigger sandboxes for `dev`. The broker's ceilings are `dev`'s mem_mib_max and
    # disk_mib_max (below); the runner has limits of its own that must follow or it refuses what the broker admits:
    # mem_mib_max (default 2048) and disk_mib_max (default 16384) per guest; mem_budget_mib (3072 here) for the guests
    # running at once, each costing its memory + 128 (vmm) + 64 (proxy) + 32 (cap front), and `dev` runs 2; and
    # disks_max_bytes (default 100 GiB) for every disk summed, `dev` keeping 4 sandboxes. Without the variables none of
    # these lines is written, and runner.toml is what it always was.
    # HOSTSIDE_HOLD_RUNNING_MAX / HOSTSIDE_HOLD_KEPT_MAX: more of them. The budget is for as many guests as run at once (2 without the
    # variable) and the disks for as many as `dev` may hold (kept + running, 2 + 2 without them), each at the ceiling
    # asked or, without a size variable, at the broker's default (1024 MB, 4096 MB).
    if [ -n "${HOSTSIDE_HOLD_MEM_MB_MAX:-}${HOSTSIDE_HOLD_DISK_MB_MAX:-}${HOSTSIDE_HOLD_RUNNING_MAX:-}${HOSTSIDE_HOLD_KEPT_MAX:-}${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-}" ]; then
        : > /tmp/runner-sizes.toml
        hold_run=${HOSTSIDE_HOLD_RUNNING_MAX:-2}
        # HOSTSIDE_HOLD_ENVIRONMENTS_MAX: an environment's disk counts in disks_max_bytes as every guest's does.
        hold_held=$(( ${HOSTSIDE_HOLD_KEPT_MAX:-2} + hold_run + ${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-0} ))
        if [ -n "${HOSTSIDE_HOLD_MEM_MB_MAX:-}${HOSTSIDE_HOLD_RUNNING_MAX:-}" ]; then
            hold_budget=$((hold_run * (${HOSTSIDE_HOLD_MEM_MB_MAX:-1024} + 128 + 64 + 32)))
            [ "$hold_budget" -ge 3072 ] || hold_budget=3072
            [ "${HOSTSIDE_HOLD_MEM_MB_MAX:-1024}" -le 2048 ] || echo "mem_mib_max = $HOSTSIDE_HOLD_MEM_MB_MAX" >> /tmp/runner-sizes.toml
            echo "mem_budget_mib = $hold_budget" >> /tmp/runner-sizes.toml
            sed -i '/^mem_budget_mib = /d' /etc/hostside/runner.toml
        fi
        if [ -n "${HOSTSIDE_HOLD_DISK_MB_MAX:-}${HOSTSIDE_HOLD_RUNNING_MAX:-}${HOSTSIDE_HOLD_KEPT_MAX:-}${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-}" ]; then
            [ "${HOSTSIDE_HOLD_DISK_MB_MAX:-4096}" -le 16384 ] || echo "disk_mib_max = $HOSTSIDE_HOLD_DISK_MB_MAX" >> /tmp/runner-sizes.toml
            hold_disks=$(( (hold_held * ${HOSTSIDE_HOLD_DISK_MB_MAX:-4096} + 10240) * 1048576 ))
            [ "$hold_disks" -le 107374182400 ] || echo "disks_max_bytes = $hold_disks" >> /tmp/runner-sizes.toml
        fi
        sed -i '/^state_reserve_bytes = /r /tmp/runner-sizes.toml' /etc/hostside/runner.toml
        rm -f /tmp/runner-sizes.toml
    fi

    [ ! -e /host/claude ] || sed -i '/^test-bundle = /a claude-bundle = "/var/lib/hostside-runner/images/claude-bundle.ext4"' /etc/hostside/runner.toml

    cat > /etc/hostside/config.toml <<'EOF'

db_path = "/var/lib/hostside/broker.db"
metrics_listen = "127.0.0.1:19473"

[runners.main]
socket = "/run/hostside-runner/api.sock"

[control]
listen = { kind = "unix", path = "/run/hostside/control/api.sock", uid = "root" }
# Every listener here is root's (the container has one uid), so the control socket shares
# the clients' uid: refused without this key (HS-38).
share_client_uid = true

[budgets.smoke]
max_running = 4
max_vcpus = 2

[budgets.waiting]
max_running = 1

[clients.nocap]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/nocap/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024
# One persistent sandbox: cap_smoke.py's Phase 1c crashes it and resumes it.
persistent_allowed = true
max_persistent = 1

[clients.captest]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/captest/api.sock", uid = "root" }
widen = "own-profiles"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024

[clients.captest.grants.echo]
scope = { note = "from the broker's config" }
limits = { per_day = 50 }
[clients.captest.grants.slow]
# HS-159 (Phase 13): no limits of its own, on a capability whose ceiling writes no per_day.
[clients.captest.grants.daycount]
[clients.captest.grants."git.fetch"]
scope = { repos = ["test-org/test-repo", "test-org/big-repo", "test-org/slow-repo", "test-org/empty-repo"] }
[clients.captest.grants."git.push"]
scope = { repos = ["test-org/test-repo", "test-org/empty-repo"] }
[clients.captest.grants."github.pr"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.read"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.reviews"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.review-comments"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.comments"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.comment"]
scope = { repos = ["test-org/test-repo"] }
[clients.captest.grants."github.pr.close"]
scope = { repos = ["test-org/test-repo"] }
# A model API behind the gateway (docs/cap.md): two capabilities, no scope (an http upstream's
# calls name no repository). The count_tokens grant holds
# the per-minute limit to 3, under its ceiling's 60, for the proof of the ceiling.
[clients.captest.grants."model.messages"]
[clients.captest.grants."model.count_tokens"]
limits = { per_minute = 3 }
# One grant narrowed, as a push's may be: this capability's own pull requests are those made
# from bot/quiet/, though the menu's prefix is bot/.
[clients.captest.grants."github.pr.comment.quiet"]
scope = { repos = ["test-org/test-repo"], branch_prefix = "bot/quiet/" }

[clients.bundlebot]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/bundlebot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024
bundle = "test-bundle"
daemon_entrypoint = "/opt/bundle/daemon.py"

# HS-58: its daemon prints and ends with status 3 (cap_smoke.py's Phase 3b); one persistent
# sandbox, stopped and resumed, shows the daemon's log fresh at the second boot.
[clients.daemonbot]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/daemonbot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024
persistent_allowed = true
max_persistent = 1
bundle = "test-bundle"
daemon_entrypoint = "/opt/bundle/daemon-exit.py"

# HS-90: environments (cap_smoke.py's Phases 8 and 9). It keeps sandboxes and saves their disks as environments, and a
# create from one may grow the disk (disk_mib_max is above the 2048 the proof asks for). Its caps are what the two
# phases need and no more (two kept, two environments, three workspaces), and its default disk (512) is not the
# size the proof builds at (1024), so a copy falling back to the default would show.
[clients.envbot]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/envbot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 512
disk_mib_max = 3072
persistent_allowed = true
max_persistent = 2
environments_max = 2
workspaces_max = 3

# HS-111 (cap_smoke.py's Phase 1g): the connection audit. Its sessions keep a row per egress connection attempt, written to the
# broker's audit at the session's end. Its profile (`github`, which the block below gives [clients.nocap] too, so the
# guest can reach github.com) is added there in the same step: a profile is defined only where that block runs.
[clients.auditbot]
audit_connections = true
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/auditbot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024

# HS-129 (cap_smoke.py's Phase 11): one running place makes the broker's
# running queue observable.
[clients.waitbot]
budget = "waiting"
listen = { kind = "unix", path = "/run/hostside/waitbot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 512
# A stopped guest still holds its workspace for delete_delay_ms (2 s) after its stop, and the waiter it frees
# makes a new one at once: room for both.
workspaces_max = 2

# HS-90 part 2 (cap_smoke.py's Phase 10): the command-line client's `environment build` runs as this client. One kept place, so a
# failed build's sandbox holds it and a second build is refused by the cap; two environments and three workspaces are what a build on
# another peaks at (the two environments and the build's sandbox). Its uploads are refused for a secret shape (off by default), so
# Phase 10's case 4b has a refused recipe upload to show.
[clients.recipebot]
uploads_secret_check = true
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/recipebot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 600000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 512
disk_mib_max = 3072
persistent_allowed = true
max_persistent = 1
environments_max = 2
workspaces_max = 3
EOF
    # Phase 6's call-time capabilities (max_secs 5 and 400). Only without HOSTSIDE_HOLD:
    # scripts/hold_menu_check.py requires every capability on the model upstream to be one it knows.
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        cat >> /etc/hostside/config.toml <<'EOF'
[clients.captest.grants."model.messages.short"]
[clients.captest.grants."model.messages.long"]
# HS-164: an http_api on the model upstream (Phase 6's last calls).
[clients.captest.grants."model.api"]
EOF
    fi

    # HS-87: two profiles with no name in common on [clients.nocap], for cap_smoke.py's Phase 1e (a sandbox on both, then on one).
    # Only without HOSTSIDE_HOLD: scripts/hold_menu_check.py refuses a client other than `dev` that has profiles, and a held stack's
    # config must be what it always was. Their definitions are shared at the
    # top level and nocap lists their names; so does [clients.auditbot] (HS-111, Phase 1g), whose guest reaches github.com.
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        cat >> /etc/hostside/config.toml <<'EOF'

# HS-87: two profiles with no name in common on [clients.nocap], for cap_smoke.py's Phase 1e (a sandbox on both, then on one).
[profiles.github]
allow = ["github.com"]
[profiles.deps-rust]
allow = ["index.crates.io", "static.crates.io"]
EOF
        awk 'BEGIN { inside = 0 }
             /^\[/ { inside = ($0 == "[clients.nocap]" || $0 == "[clients.auditbot]") }
             { print }
             inside && $0 == "widen = \"tighten-only\"" { print "profiles = [\"github\", \"deps-rust\"]" }' \
            /etc/hostside/config.toml > /tmp/config.toml.new
        cat /tmp/config.toml.new > /etc/hostside/config.toml
        rm -f /tmp/config.toml.new
        # Only here, without HOSTSIDE_HOLD: a trusted client has every profile this config defines, and a held stack's
        # config must be what it always was.
        cat >> /etc/hostside/config.toml <<'EOF'

# HS-153 (cap_smoke.py's Phase 12): a trusted client, written as an operator would: the key and a socket, no limit, no
# budget, no `widen`. Its limits are the runner's, and this proof's runner.toml states mem_budget_mib (3072) and the
# default disk_mib_max; the rest are the runner's defaults (crates/runner/src/config.rs:22-31): vcpus_max 2, mem_mib_max 2048, disk_mib_max
# 16384, max_lifetime_secs 86400 (the plain proof; a held stack pins 691200). Phase 12 asks for those numbers.
# Its listen.path is left out on purpose (proposal 0014, R-70): the broker derives /run/hostside/trustbot/api.sock, the
# path the mkdir above, the wait and --trusted-client-sock below all use, so the proof shows a derived path bound.
[clients.trustbot]
listen = { kind = "unix", uid = "root" }
trusted = true

# HS-159 (Phase 13): a trusted client with grants. daycount writes no limit (and the gateway's ceiling writes no
# per_day); echo writes a per_minute of 100 under the gateway's 600. Derived socket path, as trustbot's.
[clients.trustcap]
listen = { kind = "unix", uid = "root" }
trusted = true
[clients.ownclient]
listen = { kind = "unix", uid = "root" }
trusted = true

[clients.trustcap.grants.daycount]
[clients.trustcap.grants.echo]
scope = { note = "from the broker's config" }
limits = { per_minute = 100 }
EOF
    fi

    # HOSTSIDE_HOLD: the client `dev` for the host's caller. Its socket is in $HOSTSIDE_HOLD_DIR (/hold
    # here); the caller is the host uid that ran the script, HOSTSIDE_HOLD_UID, admitted by SO_PEERCRED
    # like any client's. Its grants are the proof's menu's, on test-org/test-repo.
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        # The grant sets of `dev`. read and work are as documented; with HOSTSIDE_HOLD_TOOLS_IN_SETS=1 each also
        # holds tools.mcp. With HOSTSIDE_CLAUDE_BIN there is one more, `agent`: work + tools.mcp + the two model
        # grants, and the client has the bundle that holds the CLI.
        # The code host `dev` is on: the stand-in's test-org/test-repo, or, with HOSTSIDE_HOLD_GH_*, GitHub's.
        GH_REPO=${HOSTSIDE_HOLD_GH_REPO:-test-org/test-repo}
        # One repository, or a comma-separated list (the host has checked it): `repos = ["a/b", "c/d"]`.
        GH_REPOS_TOML="\"${GH_REPO//,/\", \"}\""
        GH_PREFIX=${HOSTSIDE_HOLD_GH_BRANCH_PREFIX:-bot/}
        dev_read='"git.fetch", "github.pr.read", "github.pr.reviews", "github.pr.review-comments", "github.pr.comments"'
        dev_work="$dev_read"', "git.push", "github.pr", "github.pr.comment", "github.pr.close", "github.pr.update"'
        dev_agent_set=""
        dev_bundle=""
        # HOSTSIDE_HOLD_SECRET_ENV_ALLOW: the host has checked every name (A-Za-z0-9_ only, so nothing here can expand or end a string).
        dev_secret_env=""
        if [ -n "${HOSTSIDE_HOLD_SECRET_ENV_ALLOW:-}" ]; then
            dev_secret_env="secret_env_allow = [\"${HOSTSIDE_HOLD_SECRET_ENV_ALLOW//,/\", \"}\"]"
        fi
        if [ "${HOSTSIDE_HOLD_TOOLS_IN_SETS:-}" = 1 ]; then
            dev_read="$dev_read"', "tools.mcp"'
            dev_work="$dev_work"', "tools.mcp"'
        fi
        if [ -e /host/claude ]; then
            # think: what `read` is, plus tools.mcp and the two model grants, and no git.push and no github.pr*
            # that writes (a workspace on this set while the agent works; widen to agent for the push).
            dev_agent_set=', think = ["git.fetch", "github.pr.read", "github.pr.reviews", "github.pr.review-comments", "github.pr.comments", "tools.mcp", "model.messages", "model.count_tokens"]'
            dev_agent_set="$dev_agent_set"', agent = ["git.fetch", "github.pr.read", "github.pr.reviews", "github.pr.review-comments", "github.pr.comments", "git.push", "github.pr", "github.pr.comment", "github.pr.close", "github.pr.update", "tools.mcp", "model.messages", "model.count_tokens"]'
            dev_bundle='bundle = "claude-bundle"'
        fi
        # HOSTSIDE_HOLD_ENVIRONMENTS_MAX (the host has checked it: a whole number, 1 to 16): one line after workspaces_max, only when it
        # is set (it carries its own newline, so that unset leaves the generated file byte for byte as it was).
        dev_environments=""
        [ -z "${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-}" ] || dev_environments=$'\nenvironments_max = '"$HOSTSIDE_HOLD_ENVIRONMENTS_MAX"
        cat >> /etc/hostside/config.toml <<EOF

[budgets.dev]
max_running = ${HOSTSIDE_HOLD_RUNNING_MAX:-2}
max_vcpus = 2

[clients.dev]
budget = "dev"
listen = { kind = "unix", path = "/hold/dev/api.sock", uid = $HOSTSIDE_HOLD_UID }
widen = "own-profiles"
timeout_max_ms = ${HOSTSIDE_HOLD_SESSION_MS:-1800000}
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024
persistent_allowed = true
max_persistent = ${HOSTSIDE_HOLD_KEPT_MAX:-2}
workspaces_max = $(( ${HOSTSIDE_HOLD_KEPT_MAX:-2} + ${HOSTSIDE_HOLD_RUNNING_MAX:-2} + ${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-0} ))$dev_environments
$dev_bundle
$dev_secret_env
grant_sets = { read = [$dev_read], work = [$dev_work], tools = ["tools.mcp"]$dev_agent_set }

[clients.dev.grants."git.fetch"]
scope = "repo-read"
[clients.dev.grants."git.push"]
scope = "repo-write"
[clients.dev.grants."github.pr"]
scope = "repo-write"
[clients.dev.grants."github.pr.read"]
scope = "repo-write"
[clients.dev.grants."github.pr.reviews"]
scope = "repo-write"
[clients.dev.grants."github.pr.review-comments"]
scope = "repo-write"
[clients.dev.grants."github.pr.comments"]
scope = "repo-write"
[clients.dev.grants."github.pr.comment"]
scope = "repo-write"
[clients.dev.grants."github.pr.close"]
scope = "repo-write"
[clients.dev.grants."github.pr.update"]
scope = "repo-write"
# The host's own MCP server behind the gateway's tools.mcp (below): a set of its own, so that
# read and work mean what they always did. A create names one set or an explicit list, so a
# guest that needs both says {"grants": ["git.fetch", ..., "tools.mcp"]}.
[clients.dev.grants."tools.mcp"]
# The named scopes the grants above name (the broker's scope = "<name>"): each value written once. repo-read is
# git.fetch's (it holds repos only: git.fetch refuses a branch_prefix); repo-write is the other repository grants'
# (repos and the prefix). This block is an unquoted heredoc: no backtick in it.
[clients.dev.scopes.repo-read]
repos = [$GH_REPOS_TOML]
[clients.dev.scopes.repo-write]
repos = [$GH_REPOS_TOML]
branch_prefix = "$GH_PREFIX"
EOF
        # HOSTSIDE_HOLD_MEM_MB_MAX / HOSTSIDE_HOLD_DISK_MB_MAX: `dev`'s mem_mib_max and disk_mib_max (the broker's defaults, 1024 and 4096, when
        # not set: the file is then what it always was), written after its `widen` line. The defaults a create gets are not
        # touched: a caller asks for more.
        if [ -n "${HOSTSIDE_HOLD_MEM_MB_MAX:-}${HOSTSIDE_HOLD_DISK_MB_MAX:-}" ]; then
            : > /tmp/dev-sizes.toml
            [ -z "${HOSTSIDE_HOLD_MEM_MB_MAX:-}" ] || echo "mem_mib_max = $HOSTSIDE_HOLD_MEM_MB_MAX" >> /tmp/dev-sizes.toml
            [ -z "${HOSTSIDE_HOLD_DISK_MB_MAX:-}" ] || echo "disk_mib_max = $HOSTSIDE_HOLD_DISK_MB_MAX" >> /tmp/dev-sizes.toml
            awk 'BEGIN { inside = 0 }
                 /^\[/ { inside = ($0 == "[clients.dev]") }
                 { print }
                 inside && $0 == "widen = \"own-profiles\"" { while ((getline l < "/tmp/dev-sizes.toml") > 0) print l }' \
                /etc/hostside/config.toml > /tmp/config.toml.new
            cat /tmp/config.toml.new > /etc/hostside/config.toml
            rm -f /tmp/config.toml.new /tmp/dev-sizes.toml
        fi
        # HOSTSIDE_HOLD_PROFILES: network profiles for `dev`, from a CLOSED set (the host lists are the ones of deploy/config.toml's
        # example and SPEC.md's table; no host name comes from the environment). The client gets a name list and each
        # profile is defined once at the top level. Without the variable nothing is written: the file is what it always was.
        if [ -n "${HOSTSIDE_HOLD_PROFILES:-}" ]; then
            : > /tmp/dev-profiles.toml
            : > /tmp/dev-profile-defs.toml
            printf 'profiles = [' >> /tmp/dev-profiles.toml
            first_profile=1
            for hold_p in $(printf %s "$HOSTSIDE_HOLD_PROFILES" | tr , ' '); do
                [ "$first_profile" = 1 ] || printf ', ' >> /tmp/dev-profiles.toml
                printf '"%s"' "$hold_p" >> /tmp/dev-profiles.toml
                first_profile=0
            done
            printf ']\n' >> /tmp/dev-profiles.toml
            for hold_p in $(printf %s "$HOSTSIDE_HOLD_PROFILES" | tr , ' '); do
                case "$hold_p" in
                    github)    hold_hosts='"github.com"' ;;
                    deps-npm)  hold_hosts='"registry.npmjs.org"' ;;
                    deps-rust) hold_hosts='"index.crates.io", "static.crates.io"' ;;
                    deps-py)   hold_hosts='"pypi.org", "files.pythonhosted.org"' ;;
                    *) hold_hosts= ;;
                esac
                hold_open=
                case "$hold_p" in deps-npm|deps-rust|deps-py) [ -z "${HOSTSIDE_HOLD_PROFILE_OPEN_SECS:-}" ] || hold_open=", open_secs = $HOSTSIDE_HOLD_PROFILE_OPEN_SECS" ;; esac
                if [ -n "$hold_hosts" ]; then
                    printf '[profiles.%s]\nallow = [%s]\n%s\n' "$hold_p" "$hold_hosts" "${hold_open#, }" >> /tmp/dev-profile-defs.toml
                elif [ -n "${HOSTSIDE_HOLD_FILE_PROFILES:-}" ]; then
                    # A profile of HOSTSIDE_HOLD_PROFILES_FILE, as the host checked it (strict host names, open_secs 301..86400)
                    # and passed it, as JSON in HOSTSIDE_HOLD_FILE_PROFILES: the file itself is not read here.
                    python3 -I -c '
import json, os, sys
t = json.loads(os.environ["HOSTSIDE_HOLD_FILE_PROFILES"])[sys.argv[1]]
line = "[profiles." + sys.argv[1] + "]\nallow = [" + ", ".join(json.dumps(h) for h in t["allow"]) + "]"
if "open_secs" in t:
    line += "\nopen_secs = " + str(int(t["open_secs"]))
print(line)
' "$hold_p" >> /tmp/dev-profile-defs.toml || { echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILES: no profile $hold_p" >&2; exit 1; }
                else
                    echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILES: no profile $hold_p" >&2; exit 1
                fi
            done
            awk 'BEGIN { inside = 0 }
                 /^\[/ { inside = ($0 == "[clients.dev]") }
                 { print }
                 inside && $0 == "widen = \"own-profiles\"" { while ((getline l < "/tmp/dev-profiles.toml") > 0) print l }' \
                /etc/hostside/config.toml > /tmp/config.toml.new
            cat /tmp/config.toml.new > /etc/hostside/config.toml
            awk 'BEGIN { inside = 0 }
                 $0 == "[clients.dev]" { while ((getline l < "/tmp/dev-profile-defs.toml") > 0) print l }
                 { print }' /etc/hostside/config.toml > /tmp/config.toml.new
            cat /tmp/config.toml.new > /etc/hostside/config.toml
            rm -f /tmp/config.toml.new /tmp/dev-profiles.toml /tmp/dev-profile-defs.toml
        fi
        # HOSTSIDE_CLAUDE_BIN: the CLI as a guest's client of the model route (the stand-in) and of tools.mcp.
        if [ -e /host/claude ]; then
            cat >> /etc/hostside/config.toml <<'EOF'
[clients.dev.grants."model.messages"]
[clients.dev.grants."model.count_tokens"]
EOF
        fi
        unset dev_read dev_work dev_agent_set dev_bundle dev_secret_env
    fi

    # HOSTSIDE_CLAUDE_BIN: the client that runs the CLI, with the bundle that holds it and the two model grants.
    if [ -e /host/claude ]; then
        mkdir -p /run/hostside/claudebot
        cat >> /etc/hostside/config.toml <<'EOF'

[clients.claudebot]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/claudebot/api.sock", uid = "root" }
widen = "tighten-only"
timeout_max_ms = 1800000
extend_max_ms = 300000
mem_mib_default = 1024
disk_mib_default = 2048
bundle = "claude-bundle"

[clients.claudebot.grants."model.messages"]
[clients.claudebot.grants."model.count_tokens"]
EOF
    fi

    # HOSTSIDE_LIVE_CHECK: the client scripts/cap_live_check.py makes its sandbox as. Its socket admits
    # a uid that is not root's, as a deployed client's does, so that the script's --as-user is
    # run for real; its grants are what the live check asks of the test client (and a fetch of the
    # slow repository, for a clone that lasts long enough to be cut). The socket's directory
    # is the client's group's, as a client line of hostside-clients.conf makes one; the socket
    # (0660) is given that group in run_live_check, since this container has no CAP_FSETID
    # to make the directory setgid with.
    HOSTSIDE_LIVE_UID=930003
    if [ -n "${HOSTSIDE_LIVE_CHECK:-}" ]; then
        mkdir -p /run/hostside/livecheck
        chown "0:$HOSTSIDE_LIVE_UID" /run/hostside/livecheck
        chmod 0750 /run/hostside/livecheck
        cat >> /etc/hostside/config.toml <<'EOF'

[clients.livecheck]
budget = "smoke"
listen = { kind = "unix", path = "/run/hostside/livecheck/api.sock", uid = 930003 }
widen = "tighten-only"
timeout_max_ms = 1800000
extend_max_ms = 300000
mem_mib_default = 512
disk_mib_default = 1024

[clients.livecheck.grants."git.fetch"]
scope = { repos = ["test-org/test-repo", "test-org/slow-repo"] }
[clients.livecheck.grants."git.push"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.read"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.reviews"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.review-comments"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.comments"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.comment"]
scope = { repos = ["test-org/test-repo"] }
[clients.livecheck.grants."github.pr.close"]
scope = { repos = ["test-org/test-repo"] }
EOF
    fi

    cat > /etc/hostside-gateway/config.toml <<'EOF'
db_path = "/var/lib/hostside-gateway/audit.db"
metrics_listen = "127.0.0.1:19474"

[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
runner_uid = 0

[upstreams.tool]
kind = "unix"
socket = "/run/hostside-tool/cap.sock"
timeout_secs = 10

# The code host of the proof: scripts/mock_github.py on loopback, plain HTTP, which is what
# allow_private is for. The key is the one made above.
[upstreams.gh]
kind = "github_app"
app_id = 4242
installations = { "test-org" = 7 }
private_key_file = "/etc/hostside-gateway/keys/app.pem"
api_base = "http://127.0.0.1:19475"
git_base = "http://127.0.0.1:19475"
allow_private = true
timeout_secs = 30

[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "gh"
description = "Clone and fetch: git clone cap::github/<owner>/<repo>"
permissions = { contents = "read" }
ceiling = { per_day = 500, concurrent = 4, body_max_bytes = 2097152, response_max_bytes = 268435456 }

[capabilities."git.push"]
kind = "git_push"
upstream = "gh"
description = "Push a branch under bot/"
permissions = { contents = "write" }
branch_prefix = "bot/"
allow_update_existing = true
ceiling = { per_day = 200, concurrent = 2, pack_max_bytes = 16777216, response_max_bytes = 1048576 }

[capabilities."github.pr"]
kind = "http_route"
upstream = "gh"
description = "Open a pull request: POST /call/github.pr/repos/<owner>/<repo>/pulls"
permissions = { pull_requests = "write", contents = "read" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
allow_headers = ["content-type", "accept"]
body_keys = ["title", "body", "head", "base", "draft"]
github_pull_head_prefix = "bot/"
github_pull_head_key = "head"
ceiling = { per_day = 100, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }

# Proposal 0006's menu: a pull request made from a branch under bot/, and no other. Mentions
# are allowed, as the example menu has it, on every capability but the one that says not.
[capabilities."github.pr.read"]
kind = "http_route"
upstream = "gh"
description = "Read a pull request of your own: GET /call/github.pr.read/repos/<owner>/<repo>/pulls/<number>"
permissions = { pull_requests = "read" }
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["accept"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 1, response_max_bytes = 65536 }

[capabilities."github.pr.reviews"]
kind = "http_route"
upstream = "gh"
description = "List its reviews"
permissions = { pull_requests = "read" }
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}/reviews"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["accept"]
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 1, response_max_bytes = 65536 }

[capabilities."github.pr.review-comments"]
kind = "http_route"
upstream = "gh"
description = "List its review comments"
permissions = { pull_requests = "read" }
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["accept"]
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 1, response_max_bytes = 65536 }

[capabilities."github.pr.comments"]
kind = "http_route"
upstream = "gh"
description = "List its conversation's comments"
permissions = { pull_requests = "read" }
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["accept"]
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 1, response_max_bytes = 65536 }

[capabilities."github.pr.comment"]
kind = "http_route"
upstream = "gh"
description = "Comment on it"
permissions = { pull_requests = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["content-type", "accept"]
body_keys = ["body"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }

# The same operation for an agent that writes what strangers ask it to: no @ at all.
[capabilities."github.pr.comment.quiet"]
kind = "http_route"
upstream = "gh"
description = "Comment on it, mentioning nobody"
permissions = { pull_requests = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["content-type", "accept"]
body_keys = ["body"]
no_mentions = ["body"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }

[capabilities."github.pr.close"]
kind = "http_route"
upstream = "gh"
description = "Close it"
permissions = { pull_requests = "write" }
methods = ["PATCH"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["content-type", "accept"]
body_keys = ["state"]
body_values = { state = ["closed"] }
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 4096, response_max_bytes = 65536 }

# A follow-up push's new title and description on a pull request of its own (the owner,
# 2026-12-07, UBP-46): the title and the body alone, never its state, base or head.
[capabilities."github.pr.update"]
kind = "http_route"
upstream = "gh"
description = "Change its title or description: PATCH /call/github.pr.update/repos/<owner>/<repo>/pulls/<number>"
permissions = { pull_requests = "write" }
methods = ["PATCH"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
allow_headers = ["content-type", "accept"]
body_keys = ["title", "body"]
ceiling = { per_day = 100, per_minute = 60, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }

# A model API, as deploy/hostside-gateway.toml has one: scripts/mock_model_api.py on loopback, plain HTTP
# (allow_private), and the gateway's key in x-api-key. The main capabilities use the example's
# ceilings, but for the day's and the response's (smaller here), and for count_tokens' body (64 KiB).
[upstreams.model]
kind = "http"
base = "http://127.0.0.1:19476"
auth = { kind = "header_file", header = "x-api-key", file = "/etc/hostside-gateway/keys/model.key" }
allow_private = true
timeout_secs = 30

[capabilities."model.messages"]
kind = "http_route"
upstream = "model"
description = "A model call: POST /call/model.messages/v1/messages"
methods = ["POST"]
path_template = "/v1/messages"
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
allow_query_keys = ["beta"]
ceiling = { per_day = 200, per_minute = 30, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 4194304 }

[capabilities."model.count_tokens"]
kind = "http_route"
upstream = "model"
description = "Count a prompt's tokens: POST /call/model.count_tokens/v1/messages/count_tokens"
methods = ["POST"]
path_template = "/v1/messages/count_tokens"
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
allow_query_keys = ["beta"]
ceiling = { per_day = 200, per_minute = 60, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }

[capabilities.echo]
kind = "backend"
upstream = "tool"
description = "Says back who the gateway said was calling."
methods = ["GET", "POST"]
allow_prefixes = ["/hello", "/after"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 4, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities.slow]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/live"]
ceiling = { per_day = 100, concurrent = 2, body_max_bytes = 1, response_max_bytes = 1048576 }

# HS-159 (cap_smoke.py's Phase 13): a ceiling that does NOT write per_day, so the backend default (200 a day) is the one
# in force for a client without the key, and none for a trusted one. per_minute is written only so that 201 calls do not
# take 21 minutes under the default of 10 a minute.
[capabilities.daycount]
kind = "backend"
upstream = "tool"
description = "Counts what a day allows."
methods = ["GET"]
allow_prefixes = ["/hello"]
ceiling = { per_minute = 600, concurrent = 4 }
EOF
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        # Phase 15 uses a loopback HTTP stand-in for its own upstream. Keep this
        # proof-only gateway setting out of a held stack.
        cat >> /etc/hostside-gateway/config.toml <<'EOF'

[own]
allow_private = true
sockets = "/run/hostside-own"
EOF
    fi
    if [ -z "${HOSTSIDE_HOLD:-}" ]; then
        cat >> /etc/hostside-gateway/config.toml <<'EOF'

[capabilities."model.messages.short"]
kind = "http_route"
upstream = "model"
methods = ["POST"]
path_template = "/v1/messages"
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
ceiling = { max_secs = 5 }

[capabilities."model.messages.long"]
kind = "http_route"
upstream = "model"
methods = ["POST"]
path_template = "/v1/messages"
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
ceiling = { max_secs = 400 }

# HS-164: every path under /v1/messages of the model API, POST alone (an http_api: a prefix, not a template), no query.
# Phase 6 calls it for the credential, the prefix's whole segments and the refusals.
[capabilities."model.api"]
kind = "http_api"
upstream = "model"
description = "Everything under /v1/messages of the model API: POST only."
methods = ["POST"]
allow_prefixes = ["/v1/messages"]
allow_headers = ["content-type", "accept", "anthropic-version", "anthropic-beta"]
ceiling = { per_day = 200, per_minute = 30, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }
EOF
    fi

    # HOSTSIDE_HOLD: the gateway's side of the two MCP paths (docs/cap.md, *A local stack to develop a
    # consumer against*). The names are this stack's own, not a recommended interface.
    #   host leg   caller `dev` here, the caller on the host: its socket /hold/dev/cap.sock, and
    #              `jira.mcp`, one route (POST, and DELETE: a DELETE may carry a body, and
    #              this one carries none) to the `mcp` upstream, which holds the bearer token.
    #   guest leg  `tools.mcp`, a `backend` to /hold/dev/tool.sock, a server the host's caller
    #              runs there; the broker's client `dev` may grant it to a sandbox (set `tools`).
    # Nothing need listen on tool.sock for the gateway to start: a call is then `upstream_error`.
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        if [ -n "${HOSTSIDE_HOLD_MCP_BASE:-}" ]; then
            mcp_base=$HOSTSIDE_HOLD_MCP_BASE
            mcp_private=""
            mcp_desc="Upstream: a service (HOSTSIDE_HOLD_MCP_BASE)."
        else
            mcp_base="http://127.0.0.1:$MCP_PORT"
            mcp_private="allow_private = true"
            mcp_desc="Upstream: the stack's stand-in."
        fi
        # The description says which, and GET /_grants gives it to the caller: the check
        # (scripts/dev_stack_mcp_check.py) runs its stand-in steps only where the gateway says so.
        cat >> /etc/hostside-gateway/config.toml <<EOF

[upstreams.mcp]
kind = "http"
base = "$mcp_base"
auth = { kind = "bearer_file", file = "/etc/hostside-gateway/keys/mcp.token" }
$mcp_private
timeout_secs = 120

[upstreams.devtool]
kind = "unix"
socket = "/hold/dev/tool.sock"
timeout_secs = 120

[capabilities."jira.mcp"]
kind = "http_route"
upstream = "mcp"
description = "An MCP server (streamable HTTP): POST /call/jira.mcp$HOSTSIDE_HOLD_MCP_PATH, DELETE to end a session. $mcp_desc"
methods = ["POST", "DELETE"]
path_template = "$HOSTSIDE_HOLD_MCP_PATH"
allow_headers = ["content-type", "accept", "mcp-session-id", "mcp-protocol-version"]
ceiling = { per_day = 10000, per_minute = 600, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 8388608 }

[capabilities."tools.mcp"]
kind = "backend"
upstream = "devtool"
description = "The host's own MCP server: POST /call/tools.mcp/mcp, DELETE to end a session; GET is the server's to answer"
methods = ["GET", "POST", "DELETE"]
allow_prefixes = ["/mcp"]
ceiling = { per_day = 10000, per_minute = 600, concurrent = 4, body_max_bytes = 4194304, response_max_bytes = 8388608 }

# The host's caller, admitted by SO_PEERCRED as the broker's dev is: the same uid. [host_callers.<name>]
# is the name since 2026-12-06 (the old one, [clients.<name>], is still read, with a warning).
[host_callers.dev]
listen = { path = "/hold/dev/cap.sock", uid = $HOSTSIDE_HOLD_UID }

[host_callers.dev.grants."jira.mcp"]
EOF
        # HOSTSIDE_HOLD_HOST_PR=1: the host's caller may also open a pull request itself, under the scope the
        # broker's `dev` gives a sandbox for github.pr (the same repositories, the same prefix for the
        # head). That one capability and no other of the code host: the push stays a sandbox's.
        if [ "${HOSTSIDE_HOLD_HOST_PR:-}" = 1 ]; then
            cat >> /etc/hostside-gateway/config.toml <<EOF
[host_callers.dev.grants."github.pr"]
scope = { repos = [$GH_REPOS_TOML], branch_prefix = "$GH_PREFIX" }
EOF
        fi
        unset mcp_base mcp_private
        # The code host, in the menu's words (so that a check can ask the gateway), and, with HOSTSIDE_HOLD_GH_*,
        # GitHub itself in place of the stand-in: the one `gh` upstream the menu has, which the proof's other
        # clients (not run in a held stack) share, is rewritten in place, so that the menu is as it was
        # in every other word. No api_base or git_base is left: the defaults are GitHub's own, and with no
        # allow_private nor ca_file the address rule, TLS and the public roots apply as for any real upstream.
        if [ -n "${HOSTSIDE_HOLD_GH_APP_ID:-}" ]; then
            gh_word="Code host: GitHub (HOSTSIDE_HOLD_GH_*)."
            gh_say="Repositories: ${GH_REPO//,/, }. "
            sed -i "/^\[upstreams\.gh\]\$/,/^\$/ {
                s/^app_id = .*/app_id = $HOSTSIDE_HOLD_GH_APP_ID/
                s/^installations = .*/installations = { \"${HOSTSIDE_HOLD_GH_INSTALLATION%%=*}\" = ${HOSTSIDE_HOLD_GH_INSTALLATION#*=} }/
                /^api_base = /d
                /^git_base = /d
                /^allow_private = /d
            }" /etc/hostside-gateway/config.toml
            # The App's key: the operator's file, in place of the throwaway one made above, for the gateway alone.
            hold_install_key HOSTSIDE_HOLD_GH_KEY_FILE /host/gh-key /etc/hostside-gateway/keys/app.pem "$gh_standin_sum"
        else
            gh_word="Code host: the stack's stand-in."
            gh_say=""
        fi
        # The model API, in the menu's words, and with HOSTSIDE_HOLD_MODEL_*, a service in place of the stand-in: the
        # model upstream is rewritten in place (its base, timeout_secs 120 for a real model's first byte, no allow_private; the header and the file's path
        # are as they were, the file the operator's own, 0400 for the gateway), and the two model capabilities'
        # ceilings are lowered to what a mistake cannot run away with: HOSTSIDE_HOLD_MODEL_PER_DAY (default 300) a day,
        # 20 a minute, 2 at once. The gateway counts calls, not tokens or money.
        if [ -n "${HOSTSIDE_HOLD_MODEL_BASE:-}" ]; then
            model_word="Model: a service (HOSTSIDE_HOLD_MODEL_BASE)."
            sed -i "/^\[upstreams\.model\]\$/,/^\$/ {
                s|^base = .*|base = \"$HOSTSIDE_HOLD_MODEL_BASE\"|
                s|^timeout_secs = .*|timeout_secs = 120|
                /^allow_private = /d
            }
            /^\[capabilities\.\"model\.messages\"\]\$/,/^\$/ s/^ceiling = .*/ceiling = { per_day = $HOSTSIDE_HOLD_MODEL_PER_DAY, per_minute = 20, concurrent = 2, body_max_bytes = 4194304, response_max_bytes = 4194304 }/
            /^\[capabilities\.\"model\.count_tokens\"\]\$/,/^\$/ s/^ceiling = .*/ceiling = { per_day = $HOSTSIDE_HOLD_MODEL_PER_DAY, per_minute = 20, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 65536 }/" /etc/hostside-gateway/config.toml
            hold_install_key HOSTSIDE_HOLD_MODEL_KEY_FILE /host/model-key /etc/hostside-gateway/keys/model.key "$(sha256sum < "$MOCK_HOME/model.key")"
        else
            model_word="Model: the stack's stand-in."
        fi
        sed -i "s|^description = \"A model call: POST /call/model.messages/v1/messages\"\$|description = \"A model call: POST /call/model.messages/v1/messages. $model_word\"|; s|^description = \"Count a prompt's tokens: POST /call/model.count_tokens/v1/messages/count_tokens\"\$|description = \"Count a prompt's tokens: POST /call/model.count_tokens/v1/messages/count_tokens. $model_word\"|" /etc/hostside-gateway/config.toml
        sed -i "s|^description = \"Clone and fetch: git clone cap::github/<owner>/<repo>\"\$|description = \"Clone and fetch: git clone cap::github/<owner>/<repo>. $gh_say$gh_word\"|; s|^description = \"Open a pull request: POST /call/github.pr/repos/<owner>/<repo>/pulls\"\$|description = \"Open a pull request: POST /call/github.pr/repos/<owner>/<repo>/pulls. $gh_say$gh_word\"|; s|^branch_prefix = \"bot/\"\$|branch_prefix = \"$GH_PREFIX\"|; s|^github_pull_head_prefix = \"bot/\"\$|github_pull_head_prefix = \"$GH_PREFIX\"|" /etc/hostside-gateway/config.toml
        # git.push's description names the prefix that is in force.
        sed -i "s|^description = \"Push a branch under bot/\"\$|description = \"Push a branch under $GH_PREFIX\"|" /etc/hostside-gateway/config.toml
        # HOSTSIDE_HOLD_PROTECTED_REFS: full ref names that no sandbox may write, whatever the prefix allows (a
        # repository whose default or shared branch lies under the pushable prefix), on the stand-in and on
        # GitHub alike. A protected_refs in the menu takes the place of the gateway's default
        # (refs/heads/main, refs/heads/master), and setting the switch must never drop a protection: the
        # list written is those two and then the names given, in that order. The host has checked the value
        # (A-Z a-z 0-9 . _ - / and commas, neither of the two among them), so it needs no escaping in sed
        # or in TOML. Unset, no line is added and the menu is what it was.
        if [ -n "${HOSTSIDE_HOLD_PROTECTED_REFS:-}" ]; then
            protected_toml="\"refs/heads/main\", \"refs/heads/master\", \"${HOSTSIDE_HOLD_PROTECTED_REFS//,/\", \"}\""
            sed -i "/^\[capabilities\.\"git\.push\"\]\$/,/^\$/ s|^allow_update_existing = true\$|&\nprotected_refs = [$protected_toml]|" /etc/hostside-gateway/config.toml
        fi
        # What the seds above did, held: the generated files read as TOML, field by field (scripts/hold_menu_check.py).
        # A sed that matched nothing exits 0; this is what says so, and the stack does not start on it.
        menu_check=(/host/scripts/hold_menu_check.py /etc/hostside-gateway/config.toml /etc/hostside/config.toml "$gh_word" "$model_word" "$GH_PREFIX" "$GH_REPO")
        menu_check+=(--sizes "${HOSTSIDE_HOLD_MEM_MB_MAX:-}" "${HOSTSIDE_HOLD_DISK_MB_MAX:-}" --counts "${HOSTSIDE_HOLD_RUNNING_MAX:-}" "${HOSTSIDE_HOLD_KEPT_MAX:-}" --environments "${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:-}")
        menu_check+=(--profiles "${HOSTSIDE_HOLD_PROFILES:-}" --open-secs "${HOSTSIDE_HOLD_PROFILE_OPEN_SECS:-}")
        [ -z "${HOSTSIDE_HOLD_FILE_PROFILES:-}" ] || menu_check+=(--file-profiles "$HOSTSIDE_HOLD_FILE_PROFILES")
        [ -z "${HOSTSIDE_HOLD_SECRET_ENV_ALLOW:-}" ] || menu_check+=(--secret-env-allow "$HOSTSIDE_HOLD_SECRET_ENV_ALLOW")
        menu_check+=(--session-max-ms "${HOSTSIDE_HOLD_SESSION_MS:-1800000}" --runner-toml /etc/hostside/runner.toml "$HOLD_RUNNER_LIFETIME_SECS")
        [ -z "${HOSTSIDE_HOLD_GH_APP_ID:-}" ] || menu_check+=(--gh "$HOSTSIDE_HOLD_GH_APP_ID" "${HOSTSIDE_HOLD_GH_INSTALLATION%%=*}" "${HOSTSIDE_HOLD_GH_INSTALLATION#*=}")
        [ -z "${HOSTSIDE_HOLD_MODEL_BASE:-}" ] || menu_check+=(--model "$HOSTSIDE_HOLD_MODEL_BASE" "$HOSTSIDE_HOLD_MODEL_PER_DAY")
        [ -z "${HOSTSIDE_HOLD_MCP_BASE:-}" ] || menu_check+=(--mcp-real "$HOSTSIDE_HOLD_MCP_BASE")
        [ "${HOSTSIDE_HOLD_HOST_PR:-}" != 1 ] || menu_check+=(--host-pr)
        [ -z "${HOSTSIDE_HOLD_PROTECTED_REFS:-}" ] || menu_check+=(--protected-refs "$HOSTSIDE_HOLD_PROTECTED_REFS")
        menu_said=$(python3 -I "${menu_check[@]}" 2>&1) || { echo "kvm_proof.sh: the generated menu or grants are not what the variables say: $menu_said" >&2; exit 1; }
    fi

    as-uid "$HOSTSIDE_CAP_UID" /opt/hostside-gateway/hostside-gateway --check-config /etc/hostside-gateway/config.toml
    /opt/hostside-runner/hostside-runner --check-config /etc/hostside/runner.toml
    /opt/hostside/hostsided --check-config /etc/hostside/config.toml
    # The three against each other (HS-8), as root: what passes each check above and would fail at
    # the first create (a grant off the menu, a socket the broker does not name, a size the runner
    # refuses). The proof's files are written by this script, so an error here is the proof's own.
    /opt/hostside/hostside-check --broker /etc/hostside/config.toml --runner /etc/hostside/runner.toml --gateway /etc/hostside-gateway/config.toml

    TOOL_PID=""
    MOCK_PID=""
    OWN_MOCK_PID=""
    MODEL_PID=""
    MCP_PID=""
    RUNNER_PID=""
    BROKER_PID=""
    cleanup() {
        local rc=$?
        echo "=== SB-CAP LOG ==="
        cat /tmp/cap.log 2>/dev/null || true
        echo "=== SB-CAP AUDIT ==="
        as-uid "$HOSTSIDE_CAP_UID" /opt/hostside-gateway/hostside-gateway audit --config /etc/hostside-gateway/config.toml 2>/dev/null || true
        echo "=== TOOL LOG ==="
        cat /tmp/tool.log 2>/dev/null || true
        echo "=== MOCK CODE HOST LOG ==="
        cat /tmp/mock.log 2>/dev/null || true
        echo "=== MOCK MODEL API LOG ==="
        cat /tmp/model.log 2>/dev/null || true
        if [ -n "${HOSTSIDE_HOLD:-}" ]; then
            echo "=== MOCK MCP LOG ==="
            cat /tmp/mcp.log 2>/dev/null || true
        fi
        echo "=== RUNNER LOG ==="
        cat /tmp/runner.log 2>/dev/null || true
        echo "=== BROKER LOG ==="
        cat /tmp/broker.log 2>/dev/null || true
        for p in "$BROKER_PID" "$(cat /tmp/broker.pid 2>/dev/null)" "$RUNNER_PID" "$(cat /tmp/hostside-gateway.pid 2>/dev/null)" "$TOOL_PID" "$MOCK_PID" "$OWN_MOCK_PID" "$MODEL_PID" "$MCP_PID"; do
            [ -n "$p" ] && kill "$p" 2>/dev/null || true
        done
        wait 2>/dev/null || true
        if [ -n "${HOSTSIDE_HOLD:-}" ]; then
            rm -rf /hold/dev /hold/stop
        fi
        exit "$rc"
    }
    trap cleanup EXIT INT TERM
    # HOSTSIDE_HOLD: what is made in the caller's directory is made here, after the trap that removes it.
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        mkdir -p /hold/dev
        # The host's caller owns it; the gateway's group has the rest, for the two sockets the
        # gateway makes and reaches in it (cap.sock: it binds it here; tool.sock: it connects to
        # it). Nobody else has any of it, so the socket tool.sock, mode 0666, is open to the
        # gateway alone: the directory is the wall and the peer's uid the check.
        chown "$HOSTSIDE_HOLD_UID:$HOSTSIDE_CAP_UID" /hold/dev
        chmod 0770 /hold/dev
    fi

    wait_ready() {
        local name=$1 pid=$2 tries=$3
        shift 3
        for _ in $(seq 1 "$tries"); do
            if ! kill -0 "$pid" 2>/dev/null; then
                echo "kvm_proof.sh: $name (pid $pid) exited during startup" >&2
                return 1
            fi
            local all=1
            for s in "$@"; do
                if [ ! -S "$s" ]; then all=0; break; fi
            done
            [ "$all" = 1 ] && return 0
            sleep 0.1
        done
        echo "kvm_proof.sh: timed out waiting for $name sockets: $*" >&2
        return 1
    }

    as-uid "$HOSTSIDE_TOOL_UID" /usr/bin/python3 -I /host/scripts/cap_tool.py --socket /run/hostside-tool/cap.sock --allow-uid "$HOSTSIDE_CAP_UID" > /tmp/tool.log 2>&1 &
    TOOL_PID=$!
    wait_ready cap_tool "$TOOL_PID" 50 /run/hostside-tool/cap.sock

    as-uid "$HOSTSIDE_MOCK_UID" /usr/bin/python3 -I /host/scripts/mock_github.py \
        --listen "127.0.0.1:$MOCK_PORT" --root "$MOCK_HOME/repos" \
        --app-id 4242 --installation test-org=7 --app-public-key "$MOCK_HOME/app.pub.pem" \
        --token-file "$MOCK_HOME/tokens.json" \
        --throttle test-org/slow-repo=1048576 > /tmp/mock.log 2>&1 &
    MOCK_PID=$!
    for _ in $(seq 1 50); do
        curl -sf -o /dev/null "http://127.0.0.1:$MOCK_PORT/_mock/log" && break
        if ! kill -0 "$MOCK_PID" 2>/dev/null; then
            echo "kvm_proof.sh: mock_github (pid $MOCK_PID) exited during startup" >&2
            exit 1
        fi
        sleep 0.1
    done
    curl -sf -o /dev/null "http://127.0.0.1:$MOCK_PORT/_mock/log"

    as-uid "$HOSTSIDE_MOCK_UID" /usr/bin/python3 -I /host/scripts/mock_github.py \
        --listen "127.0.0.1:$OWN_MOCK_PORT" --root "$MOCK_HOME/repos" \
        --app-id 5252 --installation test-org=7 --app-public-key "$MOCK_HOME/own-app.pub.pem" \
        --token-file "$MOCK_HOME/own-tokens.json" > /tmp/own-mock.log 2>&1 &
    OWN_MOCK_PID=$!
    for _ in $(seq 1 50); do
        curl -sf -o /dev/null "http://127.0.0.1:$OWN_MOCK_PORT/_mock/log" && break
        kill -0 "$OWN_MOCK_PID" 2>/dev/null || exit 1
        sleep 0.1
    done
    curl -sf -o /dev/null "http://127.0.0.1:$OWN_MOCK_PORT/_mock/log"

    # HOSTSIDE_HOLD with the CLI: the stand-in's second behaviour, a tool_use for a tool named *whoami and then
    # an echo of the tool_result (the plain proof's run does not have it: it is off unless asked for).
    model_flags=()
    if [ -n "${HOSTSIDE_HOLD:-}" ] && [ -e /host/claude ]; then
        model_flags=(--script-tool-use)
    fi
    as-uid "$HOSTSIDE_MOCK_UID" /usr/bin/python3 -I /host/scripts/mock_model_api.py \
        --listen "127.0.0.1:$MODEL_PORT" --key-file "$MOCK_HOME/model.key" ${model_flags[@]+"${model_flags[@]}"} > /tmp/model.log 2>&1 &
    MODEL_PID=$!
    for _ in $(seq 1 50); do
        curl -sf -o /dev/null "http://127.0.0.1:$MODEL_PORT/_mock/log" && break
        if ! kill -0 "$MODEL_PID" 2>/dev/null; then
            echo "kvm_proof.sh: mock_model_api (pid $MODEL_PID) exited during startup" >&2
            exit 1
        fi
        sleep 0.1
    done
    curl -sf -o /dev/null "http://127.0.0.1:$MODEL_PORT/_mock/log"

    # HOSTSIDE_HOLD: the stand-in MCP server behind `jira.mcp`, unless HOSTSIDE_HOLD_MCP_BASE names a service.
    if [ -n "${HOSTSIDE_HOLD:-}" ] && [ -z "${HOSTSIDE_HOLD_MCP_BASE:-}" ]; then
        as-uid "$HOSTSIDE_MOCK_UID" /usr/bin/python3 -I /host/scripts/mock_mcp.py \
            --tcp "127.0.0.1:$MCP_PORT" --token-file "$MOCK_HOME/mcp.token" --test-hooks > /tmp/mcp.log 2>&1 &
        MCP_PID=$!
        for _ in $(seq 1 50); do
            curl -sf -o /dev/null "http://127.0.0.1:$MCP_PORT/_mock/log" && break
            if ! kill -0 "$MCP_PID" 2>/dev/null; then
                echo "kvm_proof.sh: mock_mcp (pid $MCP_PID) exited during startup" >&2
                exit 1
            fi
            sleep 0.1
        done
        curl -sf -o /dev/null "http://127.0.0.1:$MCP_PORT/_mock/log"
    fi

    # The gateway's audit, read as the gateway's own uid: the database is 0600.
    cat > /tmp/hostside-gateway-audit.sh <<'SHEOF'
#!/usr/bin/env bash
exec as-uid 930000 /opt/hostside-gateway/hostside-gateway audit --config /etc/hostside-gateway/config.toml "$@"
SHEOF
    cat > /tmp/broker-audit.sh <<'SHEOF'
#!/usr/bin/env bash
exec /opt/hostside/hostsided audit --config /etc/hostside/config.toml "$@"
SHEOF
    chmod 0755 /tmp/hostside-gateway-audit.sh /tmp/broker-audit.sh

    # Starts the gateway, ending one that runs: the smoke test runs it again to prove a
    # restart under a running guest.
    cat > /tmp/hostside-gateway-start.sh <<'SHEOF'
#!/usr/bin/env bash
set -euo pipefail
if [ -s /tmp/hostside-gateway.pid ]; then
    old=$(cat /tmp/hostside-gateway.pid)
    kill "$old" 2>/dev/null || true
    while kill -0 "$old" 2>/dev/null; do sleep 0.05; done
fi
as-uid 930000 /opt/hostside-gateway/hostside-gateway --config /etc/hostside-gateway/config.toml >> /tmp/cap.log 2>&1 &
echo $! > /tmp/hostside-gateway.pid
SHEOF
    chmod 0755 /tmp/hostside-gateway-start.sh
    /tmp/hostside-gateway-start.sh
    wait_ready hostside-gateway "$(cat /tmp/hostside-gateway.pid)" 50 /run/hostside-gateway/front.sock /run/hostside-gateway/register.sock

    # Before the runner claims registration, use one registration path for both
    # checks. A claim precedes each set, as in the gateway's own tests.
    python3 - "${HOSTSIDE_HOLD:-}" <<'PYOWN'
import json
import os
import select
import socket
import sys

held = bool(sys.argv[1])
path = "/run/hostside-own/rootcheck"
listener = None
try:
    if not held:
        os.mkdir(path, 0o755)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path + "/notes.sock")
        listener.listen()
    with socket.socket(socket.AF_UNIX) as conn:
        conn.connect("/run/hostside-gateway/register.sock")
        stream = conn.makefile("rwb")
        messages = [
            {"op": "claim", "instance": 1, "slots": []},
            {"op": "set", "slot": 1, "uid": 123456, "generation": 1,
             "principal": {"client": "dev" if held else "rootcheck", "sandbox": "socket-check", "session": "socket-check", "trusted": True},
             "grants": {}, "own_grants": [], "own": {"upstreams": {"tool": {"kind": "unix", "socket": "notes.sock"}},
                                      "capabilities": {"notes": {"kind": "backend", "upstream": "tool", "methods": ["GET"], "allow_prefixes": ["/"]}}}},
        ]
        answers = []
        for message in messages:
            stream.write(json.dumps(message).encode() + b"\n")
            stream.flush()
            answers.append(json.loads(stream.readline()))
        assert answers == [{"ok": True}, {"ok": False, "error": "own: upstream tool: socket"}], answers
        if listener:
            assert not select.select([listener], [], [], 0.2)[0], "root-owned tool received a connection"
            print("root-owned client directory: set refused with socket; tool saw no bytes", flush=True)
        else:
            print("held stack: own socket refused with socket", flush=True)
finally:
    if listener:
        listener.close()
        os.unlink(path + "/notes.sock")
        os.rmdir(path)
PYOWN

    (echo $BASHPID > /sys/fs/cgroup/runner/cgroup.procs; exec env RUST_LOG=info /opt/hostside-runner/hostside-runner --config /etc/hostside/runner.toml) > /tmp/runner.log 2>&1 &
    RUNNER_PID=$!
    wait_ready hostside-runner "$RUNNER_PID" 50 /run/hostside-runner/api.sock

    # HS-194: a second runner over the same capability uids refuses to start, on its lock, before it
    # touches anything of the first one's (its own API socket's check comes later and says otherwise).
    set +e
    second=$(timeout 10 /opt/hostside-runner/hostside-runner --config /etc/hostside/runner.toml 2>&1)
    second_rc=$?
    set -e
    if [ "$second_rc" -ne 1 ] || [[ "$second" != *"are held by another runner (/run/hostside-gateway/runner-uids.lock)"* ]]; then
        echo "FAIL a second runner was not refused on the uids lock (exit $second_rc): $second"
        exit 1
    fi
    echo "a second runner over the same uids is refused: exit 1, held by another runner"

    # HS-283: and one with everything of its own but one proxy uid, capabilities off, so that no gateway
    # directory is shared: its own guests' range, state directory (on the images' filesystem, as the
    # check wants) and API socket. The host's lock alone refuses it, and the first runner goes on.
    install -d -o 0 -g 0 -m 0700 /var/lib/hostside-runner/two /run/second-runner
    sed -e '/^cap_/d' \
        -e 's|^state_dir = .*|state_dir = "/var/lib/hostside-runner/two"|' \
        -e 's|^vm_uid_base = .*|vm_uid_base = 940000|' \
        -e 's|^proxy_uid_base = .*|proxy_uid_base = 910003|' \
        -e 's|^path = "/run/hostside-runner/api.sock"|path = "/run/second-runner/api.sock"|' \
        /etc/hostside/runner.toml > /tmp/second-runner.toml
    set +e
    second=$(timeout 10 /opt/hostside-runner/hostside-runner --config /tmp/second-runner.toml 2>&1)
    second_rc=$?
    set -e
    if [ "$second_rc" -ne 1 ] || [[ "$second" != *"another runner holds uids of 910003-910006 (proxy_uid_base, /var/lib/hostside-runner/host-uids.lock)"* ]]; then
        echo "FAIL a second runner sharing one proxy uid was not refused on the host's lock (exit $second_rc): $second"
        exit 1
    fi
    if [ -e /run/second-runner/api.sock ] || ! kill -0 "$RUNNER_PID" 2>/dev/null \
        || ! curl -sf --max-time 5 --unix-socket /run/hostside-runner/api.sock http://runner/v1/health >/dev/null; then
        echo "FAIL after the refusal of a second runner: it bound its socket, or the first runner no longer answers"
        exit 1
    fi
    rmdir /var/lib/hostside-runner/two /run/second-runner
    echo "a second runner sharing one proxy uid is refused on the host's lock: exit 1, the first runner answers"

    RUST_LOG=info /opt/hostside/hostsided --config /etc/hostside/config.toml > /tmp/broker.log 2>&1 &
    BROKER_PID=$!
    echo "$BROKER_PID" > /tmp/broker.pid
    # Phase 17 (proposal 0016 stage 4): `stop` ends the broker, `start` starts another on the same
    # database and waits until its client socket takes a connection, sending no request, so the
    # proof's own first request is the first the new broker serves; to prove a time limit that
    # passes while no broker runs is applied before that.
    cat > /tmp/broker-restart.sh <<'SHEOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
stop)
    old=$(cat /tmp/broker.pid)
    kill "$old" 2>/dev/null || true
    # Gone, or a zombie: the first broker is the proof shell's child, reaped only when it waits.
    while kill -0 "$old" 2>/dev/null && [ "$(sed 's/.*) //' "/proc/$old/stat" 2>/dev/null | cut -d' ' -f1)" != Z ]; do sleep 0.05; done
    ;;
start)
    RUST_LOG=info /opt/hostside/hostsided --config /etc/hostside/config.toml >> /tmp/broker.log 2>&1 &
    echo $! > /tmp/broker.pid
    for _ in $(seq 1 300); do
        if python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])' /run/hostside/captest/api.sock 2>/dev/null; then
            exit 0
        fi
        sleep 0.1
    done
    exit 1
    ;;
*)
    echo "usage: $0 stop|start" >&2
    exit 2
    ;;
esac
SHEOF
    chmod 0755 /tmp/broker-restart.sh
    wait_ready hostsided "$BROKER_PID" 50 \
        /run/hostside/nocap/api.sock \
        /run/hostside/captest/api.sock \
        /run/hostside/bundlebot/api.sock \
        /run/hostside/daemonbot/api.sock \
        /run/hostside/envbot/api.sock \
        /run/hostside/recipebot/api.sock \
        /run/hostside/waitbot/api.sock \
        /run/hostside/auditbot/api.sock \
        /run/hostside/control/api.sock
    if [ -n "${HOSTSIDE_HOLD:-}" ]; then
        run_hold
        return 0
    fi
    wait_ready hostsided "$BROKER_PID" 50 /run/hostside/trustbot/api.sock
    wait_ready hostsided "$BROKER_PID" 50 /run/hostside/trustcap/api.sock
    wait_ready hostsided "$BROKER_PID" 50 /run/hostside/ownclient/api.sock
    claude_arg=()
    # What the image was built without (image/build.sh --without), by its own ext4 label.
    image_without=$(e2label /host/image/sandbox-base.ext4)
    image_without=${image_without#without-}
    proof_long_arg=()
    [ "${HOSTSIDE_PROOF_LONG_CALL:-}" != 1 ] || proof_long_arg=(--long-call)
    if [ -e /host/claude ]; then
        wait_ready hostsided "$BROKER_PID" 50 /run/hostside/claudebot/api.sock
        claude_arg=(--claude-client-sock /run/hostside/claudebot/api.sock)
    fi
    python3 /host/scripts/cap_smoke.py \
        --sock /run/hostside/nocap/api.sock \
        --cap-client-sock /run/hostside/captest/api.sock \
        --control-sock /run/hostside/control/api.sock \
        --bundle-client-sock /run/hostside/bundlebot/api.sock \
        --daemon-client-sock /run/hostside/daemonbot/api.sock \
        --env-client-sock /run/hostside/envbot/api.sock \
        --build-client-sock /run/hostside/recipebot/api.sock \
        --wait-client-sock /run/hostside/waitbot/api.sock \
        --audit-client-sock /run/hostside/auditbot/api.sock \
        --trusted-client-sock /run/hostside/trustbot/api.sock \
        --trusted-cap-client-sock /run/hostside/trustcap/api.sock \
        --own-client-sock /run/hostside/ownclient/api.sock \
        --own-broker-state /var/lib/hostside \
        --own-runner-state /var/lib/hostside-runner \
        --disk-proof-runner-config /etc/hostside/runner.toml \
        --disk-proof-runner-sock /run/hostside-runner/api.sock \
        --own-gateway-state /var/lib/hostside-gateway \
        --hostside-bin /opt/hostside/hostside \
        --image-sha256 "$(proof_printed sandbox-base.ext4)" \
        --runner-image /var/lib/hostside-runner/images/sandbox-base.ext4 \
        --image-without "$image_without" \
        --hostside-gateway-restart /tmp/hostside-gateway-start.sh \
        --broker-restart /tmp/broker-restart.sh \
        --mock-url "http://127.0.0.1:$MOCK_PORT" \
        --own-mock-url "http://127.0.0.1:$OWN_MOCK_PORT" \
        --own-app-key /tmp/own-app.pem \
        --own-mock-tokens "$MOCK_HOME/own-tokens.json" \
        --mock-root "$MOCK_HOME/repos" \
        --mock-uid "$HOSTSIDE_MOCK_UID" \
        --mock-tokens "$MOCK_HOME/tokens.json" \
        --model-url "http://127.0.0.1:$MODEL_PORT" \
        --model-key-file "$MOCK_HOME/model.key" \
        "${proof_long_arg[@]}" \
        "${claude_arg[@]}" \
        --hostside-gateway-log /tmp/cap.log \
        --hostside-gateway-metrics http://127.0.0.1:19474/metrics \
        --hostside-gateway-audit /tmp/hostside-gateway-audit.sh \
        --broker-audit /tmp/broker-audit.sh \
        --broker-log /tmp/broker.log \
        --runner-log /tmp/runner.log
    # Phase 17 restarted the broker: the one running now is the restart's.
    BROKER_PID=$(cat /tmp/broker.pid)

    # The runner's own copy of the image: phase 9 of the smoke replaces it and puts it back, and the files-unchanged check below only
    # hashes the read-only host file. Before the live check boots from it, it must be the file the log printed.
    check_copy /var/lib/hostside-runner/images/sandbox-base.ext4 sandbox-base.ext4

    prove_runner_stop

    if [ -n "${HOSTSIDE_LIVE_CHECK:-}" ]; then
        run_live_check
    fi
    proof_files_checked
}

# HS-256: a runner that is stopped halts its guests first, so what a guest has written is on its
# disk. A file written in a kept sandbox, with no sync, then SIGTERM to the runner at once: the
# guest's own writeback would not have come for some 30 s. What the unit does after the runner
# has exited, SIGKILL of the rest of its subtree (KillMode=mixed), is done by hand here; the
# unit itself, and systemd's part, are not under proof.
prove_runner_stop() {
    local sock=/run/hostside/nocap/api.sock cli=/opt/hostside/hostside box want got
    box=$("$cli" --sock "$sock" new --keep)
    want=$("$cli" --sock "$sock" run "$box" sh -c 'head -c 1048576 /dev/urandom > /work/halt-proof && sha256sum < /work/halt-proof')
    kill -TERM "$RUNNER_PID"
    wait "$RUNNER_PID" || { echo "FAIL the runner did not exit cleanly on SIGTERM"; exit 1; }
    echo 1 > /sys/fs/cgroup/runner/cgroup.kill
    while [ -n "$(find /sys/fs/cgroup/runner -name cgroup.procs -exec cat {} +)" ]; do sleep 0.05; done
    # A new cgroup for the new runner, as systemd makes one: the old one has its controllers enabled, and takes no process.
    find /sys/fs/cgroup/runner -depth -type d -exec rmdir {} \;
    mkdir /sys/fs/cgroup/runner
    # The old socket's file stays behind: gone first, so that wait_ready waits for the new runner's.
    rm -f /run/hostside-runner/api.sock
    # A SIGTERM to a runner that is still starting (it hashes the image before it serves) ends it at once.
    (echo $BASHPID > /sys/fs/cgroup/runner/cgroup.procs; exec env RUST_LOG=info /opt/hostside-runner/hostside-runner --config /etc/hostside/runner.toml) >> /tmp/runner.log 2>&1 &
    RUNNER_PID=$!
    sleep 0.3
    local t0=$SECONDS
    kill -TERM "$RUNNER_PID"
    wait "$RUNNER_PID" || true
    [ $((SECONDS - t0)) -le 5 ] || { echo "FAIL a runner that was starting took $((SECONDS - t0)) s to exit on SIGTERM"; exit 1; }
    echo "ok a runner that is starting exits at once on SIGTERM"
    find /sys/fs/cgroup/runner -depth -type d -exec rmdir {} \;
    mkdir /sys/fs/cgroup/runner
    rm -f /run/hostside-runner/api.sock
    (echo $BASHPID > /sys/fs/cgroup/runner/cgroup.procs; exec env RUST_LOG=info /opt/hostside-runner/hostside-runner --config /etc/hostside/runner.toml) >> /tmp/runner.log 2>&1 &
    RUNNER_PID=$!
    wait_ready hostside-runner "$RUNNER_PID" 50 /run/hostside-runner/api.sock
    "$cli" --sock "$sock" resume "$box" > /dev/null
    got=$("$cli" --sock "$sock" run "$box" sh -c 'sha256sum < /work/halt-proof') || got="unreadable"
    if [ "$got" != "$want" ]; then
        echo "FAIL a file written just before the runner's stop is not intact after a resume: wrote $want, read $got"
        exit 1
    fi
    "$cli" --sock "$sock" rm "$box" > /dev/null
    echo "ok a file written just before the runner's SIGTERM is intact after the resume"
}

# HOSTSIDE_HOLD: the stack is up; say how to use it, and wait for the stop.
run_hold() {
    wait_ready hostsided "$BROKER_PID" 50 /hold/dev/api.sock
    # Until this chown the sockets are not open to anyone: the broker's and the gateway's listeners
    # themselves admit one uid alone, HOSTSIDE_HOLD_UID, by SO_PEERCRED on every accept (crates/broker/src/lib.rs,
    # the `accept` that compares `c.uid()` with the client's; crates/cap-gateway/src/lib.rs, the host
    # callers' loop, `cred.uid() == uid`), and the directory is the caller's, group the gateway's, mode 0770.
    # The chown is for the caller's own connect() to be allowed by the file's mode, not for its admission.
    chown "$HOSTSIDE_HOLD_UID" /hold/dev/api.sock
    chmod 0600 /hold/dev/api.sock
    # The gateway's socket for the caller on the host: made by the gateway (its uid, mode 0660,
    # bound before register.sock, so it is there by now); given to the caller as the broker's is.
    wait_ready hostside-gateway "$(cat /tmp/hostside-gateway.pid)" 50 /hold/dev/cap.sock
    chown "$HOSTSIDE_HOLD_UID" /hold/dev/cap.sock
    chmod 0600 /hold/dev/cap.sock
    local sets_text code_host_text model_text grants_text
    if [ -n "${HOSTSIDE_HOLD_GH_APP_ID:-}" ]; then
        code_host_text="code host   GitHub itself (HOSTSIDE_HOLD_GH_*: app ${HOSTSIDE_HOLD_GH_APP_ID}, installation of ${HOSTSIDE_HOLD_GH_INSTALLATION%%=*}); dev is granted ${HOSTSIDE_HOLD_GH_REPO//,/, } (the same prefix on each), branch prefix ${HOSTSIDE_HOLD_GH_BRANCH_PREFIX:-bot/}
           a push is a REAL push, and a pull request a real one: the repository's CI runs. dev_stack_check.py refuses this stack.
           (scripts/mock_github.py still runs in the container, unused.)"
    else
        code_host_text="repo       test-org/test-repo, branch prefix bot/   (the stand-in code host, scripts/mock_github.py)"
    fi
    # HOSTSIDE_HOLD_PROTECTED_REFS: said under the code host's lines (nothing is added when it is not set).
    [ -z "${HOSTSIDE_HOLD_PROTECTED_REFS:-}" ] || code_host_text="$code_host_text
protected  refs/heads/main, refs/heads/master, ${HOSTSIDE_HOLD_PROTECTED_REFS//,/, }   (main and master stay protected; HOSTSIDE_HOLD_PROTECTED_REFS adds the rest)
           no sandbox can write these, whatever the prefix allows: git.push refuses the whole push (\"the ref is protected\"); GET /_grants
           shows them as git.push's push.protected_refs."
    profiles_text="deny-all is the default; dev may switch to its own profiles (widen own-profiles), none are defined here (HOSTSIDE_HOLD_PROFILES)"
    [ -z "${HOSTSIDE_HOLD_PROFILES:-}" ] || profiles_text="deny-all is the default; dev may switch to its own (widen own-profiles): ${HOSTSIDE_HOLD_PROFILES//,/, } (HOSTSIDE_HOLD_PROFILES). Each is an allowlist of hosts, not a closed network; the sweep cuts one back to deny-all 900 s after the network left deny-all (the deps-* profiles: see below when HOSTSIDE_HOLD_PROFILE_OPEN_SECS is set; a profile of HOSTSIDE_HOLD_PROFILES_FILE has its own open_secs if it gives one), at its next pass (every 120 s), whatever runs; a client cannot renew the window, only cut and reopen"
    [ -z "${HOSTSIDE_HOLD_PROFILE_OPEN_SECS:-}" ] || profiles_text="$profiles_text; HOSTSIDE_HOLD_PROFILE_OPEN_SECS=$HOSTSIDE_HOLD_PROFILE_OPEN_SECS makes that window $HOSTSIDE_HOLD_PROFILE_OPEN_SECS s for the deps-* profiles (github keeps 900)"
    if [ "${HOSTSIDE_HOLD_TOOLS_IN_SETS:-}" = 1 ]; then
        sets_text='sets       read = git.fetch github.pr.read github.pr.reviews github.pr.review-comments github.pr.comments + tools.mcp
           work = read + git.push github.pr github.pr.comment github.pr.close github.pr.update   (so it holds tools.mcp too)
           tools = tools.mcp   (HOSTSIDE_HOLD_TOOLS_IN_SETS=1: read and work include tools.mcp; a create names one set, or an explicit {"grants": [...]})'
    else
        sets_text='sets       read = git.fetch github.pr.read github.pr.reviews github.pr.review-comments github.pr.comments
           work = read + git.push github.pr github.pr.comment github.pr.close github.pr.update
           tools = tools.mcp   (a create names one set, or an explicit {"grants": [...]} to mix; HOSTSIDE_HOLD_TOOLS_IN_SETS=1 would add it to read and work)'
    fi
    if [ -e /host/claude ]; then
        sets_text="$sets_text
           think = read + tools.mcp + model.messages + model.count_tokens   (HOSTSIDE_CLAUDE_BIN: no git.push, no github.pr, comment, close or update: a workspace while the agent works)
           agent = work + tools.mcp + model.messages + model.count_tokens   (HOSTSIDE_CLAUDE_BIN: client dev has the bundle /opt/bundle/claude, the CLI;
                   the model route is the one above; the stand-in also scripts a tool_use for a tool named *whoami and then echoes the tool_result)"
    fi
    grants_text="git.fetch git.push github.pr github.pr.read github.pr.reviews github.pr.review-comments
           github.pr.comments github.pr.comment github.pr.close github.pr.update tools.mcp"
    [ ! -e /host/claude ] || grants_text="$grants_text model.messages model.count_tokens"
    if [ -n "${HOSTSIDE_HOLD_MODEL_BASE:-}" ]; then
        model_text="model      a service (HOSTSIDE_HOLD_MODEL_BASE ${HOSTSIDE_HOLD_MODEL_BASE}), API key x-api-key from HOSTSIDE_HOLD_MODEL_KEY_FILE (an API key, never a subscription login or OAuth token);
           ceilings per_day ${HOSTSIDE_HOLD_MODEL_PER_DAY}, per_minute 20, concurrent 2. The gateway counts calls, not tokens or money: set the spend limit on the key, at the provider."
    else
        model_text="model      the stack's stand-in (scripts/mock_model_api.py, no real service)"
    fi
    local mcp_what="the stand-in, scripts/mock_mcp.py, on 127.0.0.1:$MCP_PORT in the container"
    [ -z "${HOSTSIDE_HOLD_MCP_BASE:-}" ] || mcp_what="$HOSTSIDE_HOLD_MCP_BASE (HOSTSIDE_HOLD_MCP_BASE; the token is the file of HOSTSIDE_HOLD_MCP_TOKEN_FILE)"
    # HOSTSIDE_HOLD_HOST_PR=1: what else the host caller holds, said after the host leg's own lines (nothing is added when it is not set).
    local host_pr_text=""
    if [ "${HOSTSIDE_HOLD_HOST_PR:-}" = 1 ]; then
        local host_pr_repos=${HOSTSIDE_HOLD_GH_REPO:-test-org/test-repo}
        host_pr_text="
the host caller also holds (HOSTSIDE_HOLD_HOST_PR=1; you call it on the gateway as above, over cap.sock):
capability github.pr: POST http://localhost/call/github.pr/repos/<owner>/<repo>/pulls opens a pull request
           scope: repos ${host_pr_repos//,/, }, a head under ${HOSTSIDE_HOLD_GH_BRANCH_PREFIX:-bot/} (what the broker's dev gives a sandbox for github.pr)
           and nothing else of the code host: no git.push, no github.pr.comment, .close or read. The push stays a sandbox's."
    fi
    local deadline=$(( $(date +%s) + HOSTSIDE_HOLD_MAX_SECS ))
    cat <<EOF
=== HELD-OPEN STACK: up ===
socket     $HOSTSIDE_HOLD_HOST_DIR/dev/api.sock   (the broker's API; the caller is uid $HOSTSIDE_HOLD_UID, by SO_PEERCRED)
client     dev   (budget dev: ${HOSTSIDE_HOLD_RUNNING_MAX:-2} running, 2 vCPUs each; $(( ${HOSTSIDE_HOLD_KEPT_MAX:-2} + ${HOSTSIDE_HOLD_RUNNING_MAX:-2} )) sandboxes, ${HOSTSIDE_HOLD_KEPT_MAX:-2} persistent; HOSTSIDE_HOLD_RUNNING_MAX, HOSTSIDE_HOLD_KEPT_MAX)
${HOSTSIDE_HOLD_ENVIRONMENTS_MAX:+envs       dev may keep up to $HOSTSIDE_HOLD_ENVIRONMENTS_MAX environments, each the disk of a stopped sandbox saved as a starting point (HOSTSIDE_HOLD_ENVIRONMENTS_MAX)
}sizes      dev's ceilings: ${HOSTSIDE_HOLD_MEM_MB_MAX:-1024} MB memory, ${HOSTSIDE_HOLD_DISK_MB_MAX:-4096} MB disk, 2 vCPUs (HOSTSIDE_HOLD_MEM_MB_MAX, HOSTSIDE_HOLD_DISK_MB_MAX; a create asks, its default stays 512 / 1024)
           a guest's disk is a sparse file: it grows in this container's filesystem as the guest writes, so the real limit is the host's disk under it, not df here
session    the broker's ceiling is $((${HOSTSIDE_HOLD_SESSION_MS:-1800000} / 1000)) s from the latest create or resume (HOSTSIDE_HOLD_SESSION_MAX_SECS; timeout_max_ms);
           a create with no timeout_ms gets 300 s, so ask for the time you want; kept alive by extends of at most 300 s (extend_max_ms);
           the runner refuses a deadline over $HOLD_RUNNER_LIFETIME_SECS s after a session's start (pinned here; its default is 86400)
$code_host_text
$model_text
grants     $grants_text
$sets_text
           default_grant_set: none
MCP, the three sockets, all under $HOSTSIDE_HOLD_HOST_DIR/dev (a directory of yours, group $HOSTSIDE_CAP_UID, mode 0770):
  api.sock   the broker's. Made by the broker; given to you (uid $HOSTSIDE_HOLD_UID, mode 0600). The broker requires peer uid $HOSTSIDE_HOLD_UID.
  cap.sock   the gateway's, for you. Made by the gateway; given to you (uid $HOSTSIDE_HOLD_UID, mode 0600). The gateway requires peer uid $HOSTSIDE_HOLD_UID.
  tool.sock  yours: YOU make it, as uid $HOSTSIDE_HOLD_UID, and chmod it 0666 (you cannot give it to group $HOSTSIDE_CAP_UID, and the gateway,
             uid $HOSTSIDE_CAP_UID in the container, needs write access to connect). A socket made on the host in this bind-mounted
             directory is connectable from inside the container. The peer uid you see on each connection is $HOSTSIDE_CAP_UID, the
             gateway's: admit that uid alone (SO_PEERCRED). Nothing need listen on it when the stack starts; a call is then upstream_error (502).
MCP, the host leg (you call a capability on the gateway, holding no upstream token):
capability jira.mcp: POST and DELETE http://localhost/call/jira.mcp$HOSTSIDE_HOLD_MCP_PATH over cap.sock
           (headers that pass: content-type accept mcp-session-id mcp-protocol-version; Authorization never does; GET is refused: 405 bad_request)
upstream   $mcp_what$host_pr_text
MCP, the guest leg (a guest calls a server that you run on the host):
capability tools.mcp: GET, POST and DELETE .../call/tools.mcp/mcp from a guest (under /mcp), which holds it by grant set tools;
           your server is sent Capability-Client (dev), Capability-Caller (vm), Capability-Sandbox, Capability-Session, Capability-Name,
           and Capability-Scope when the grant has one (it has none here), and the caller's other headers but Authorization and the like
gateway uid $HOSTSIDE_CAP_UID
profiles   $profiles_text
try        curl --unix-socket $HOSTSIDE_HOLD_HOST_DIR/dev/api.sock http://localhost/v1/status
stop       touch $HOSTSIDE_HOLD_HOST_DIR/stop     (or: kill $HOSTSIDE_HOLD_PID)
           the stop file works even if the client that started the script is killed (kill -9)
           it also stops by itself at $(date -u -d "@$deadline" +%FT%TZ) (HOSTSIDE_HOLD_MAX_SECS=$HOSTSIDE_HOLD_MAX_SECS)
last resort  docker rm -f \$(docker ps -q --filter 'label=hostside-hold=$HOSTSIDE_HOLD_HOST_DIR'); rm -rf '$HOSTSIDE_HOLD_HOST_DIR/dev' '$HOSTSIDE_HOLD_HOST_DIR/stop'
EOF
    while [ ! -e /hold/stop ]; do
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "=== HELD-OPEN STACK: HOSTSIDE_HOLD_MAX_SECS ($HOSTSIDE_HOLD_MAX_SECS) reached ==="
            proof_files_checked
            return 0
        fi
        for p in "$BROKER_PID" "$RUNNER_PID"; do
            if ! kill -0 "$p" 2>/dev/null; then
                echo "kvm_proof.sh: a process of the stack (pid $p) has exited" >&2
                return 1
            fi
        done
        sleep 1 &
        wait $! || true
    done
    echo "=== HELD-OPEN STACK: stop file seen ==="
    proof_files_checked
}

# HOSTSIDE_LIVE_CHECK: the dry run of scripts/cap_live_check.py, against the stack the smoke test
# has just used. What is not GitHub's here, the script is told (--stand-in) and says:
#   - the code host is scripts/mock_github.py, whose tokens begin tok-<marker>-, not ghs_:
#     the marker is given to the script to search for besides (--also-search);
#   - there is no systemd, so `journalctl` is a stand-in that prints the gateway's log file,
#     all of it and not only what was written since the run began;
#   - the gateway is sent SIGHUP first, as an operator would before a live run, so that it
#     holds no token and the run sees each token's first use.
run_live_check() {
    wait_ready hostsided "$BROKER_PID" 50 /run/hostside/livecheck/api.sock
    chgrp "$HOSTSIDE_LIVE_UID" /run/hostside/livecheck/api.sock
    mkdir -p /tmp/live-bin
    cat > /tmp/live-bin/journalctl <<'SHEOF'
#!/usr/bin/env bash
exec cat /tmp/cap.log
SHEOF
    chmod 0755 /tmp/live-bin/journalctl
    # --delete-branches in HOSTSIDE_LIVE_CHECK_ARGS: the menu's git.push allows deletes for this run (the
    # smoke test, which holds that a delete is refused, is over), and the gateway is started again
    # on it. Without the argument the menu is the smoke test's, the run's delete check is SKIPPED,
    # and the script's own check that a delete is refused is made.
    case " ${HOSTSIDE_LIVE_CHECK_ARGS:-} " in
        *" --delete-branches "*)
            sed -i 's/^allow_update_existing = true$/&\nallow_delete = true/' /etc/hostside-gateway/config.toml
            grep -q '^allow_delete = true$' /etc/hostside-gateway/config.toml
            as-uid "$HOSTSIDE_CAP_UID" /opt/hostside-gateway/hostside-gateway --check-config /etc/hostside-gateway/config.toml
            /tmp/hostside-gateway-start.sh
            wait_ready hostside-gateway "$(cat /tmp/hostside-gateway.pid)" 50 /run/hostside-gateway/front.sock /run/hostside-gateway/register.sock
            # The sockets are the old process's files until the new one has made its own: its
            # metrics, which it opens last, are what says it is up.
            for _ in $(seq 1 100); do
                curl -sf -o /dev/null http://127.0.0.1:19474/metrics && break
                sleep 0.1
            done
            curl -sf -o /dev/null http://127.0.0.1:19474/metrics
            ;;
    esac
    kill -HUP "$(cat /tmp/hostside-gateway.pid)"
    # A pull request of the repository that a person opened, from a branch outside bot/ and from
    # another repository: what --foreign-pull is for. The stand-in's own hand makes it, not the gateway.
    local foreign
    foreign=$(curl -sS -X POST -H 'Content-Type: application/json' \
        --data '{"repo": "test-org/test-repo", "head": "feature/by-someone-else", "fork": true}' \
        "http://127.0.0.1:$MOCK_PORT/_mock/pulls" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["number"])')
    local marker rc=0
    marker=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["marker"])' "$MOCK_HOME/tokens.json")
    # shellcheck disable=SC2086
    PATH=/tmp/live-bin:$PATH python3 -I /host/scripts/cap_live_check.py \
        --stand-in \
        --client-sock /run/hostside/livecheck/api.sock \
        --as-user "$HOSTSIDE_LIVE_UID" \
        --control-sock /run/hostside/control/api.sock \
        --repo test-org/test-repo \
        --other-repo test-org/other-repo \
        --other-owner-repo other-org/test-repo \
        --revoke-repo test-org/slow-repo \
        --metrics http://127.0.0.1:19474/metrics \
        --gateway-unit hostside-gateway \
        --gateway-audit /var/lib/hostside-gateway/audit.db \
        --broker-db /var/lib/hostside/broker.db \
        --also-search "tok-$marker" \
        --foreign-pull "$foreign" \
        --report /tmp/live-check.md \
        ${HOSTSIDE_LIVE_CHECK_ARGS:-} || rc=$?
    echo "=== LIVE CHECK RECORD (--report) ==="
    cat /tmp/live-check.md 2>/dev/null || true
    return "$rc"
}

if [ "${1:-}" = "--inner" ]; then
    run_inner
    exit 0
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/hostside
# The host's architecture picks the Firecracker build (and the kernel image/fetch-kernel.sh fetched).
case "$(uname -m)" in
    x86_64) FC_ARCH=x86_64 ;;
    aarch64 | arm64) FC_ARCH=aarch64 ;;
    *) echo "kvm_proof: unsupported architecture $(uname -m) (x86_64 or aarch64)" >&2; exit 2 ;;
esac
export FC_ARCH
FC_DIR="$CACHE/firecracker-v1.18.0/release/release-v1.18.0-$FC_ARCH"
KERNEL_DIR="$CACHE/kernel"
TAG=${HOSTSIDE_IMAGE_TAG:-sandbox-base:local}
BIN_DIR=${HOSTSIDE_BIN_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}/release}
IMAGE_DIR=${HOSTSIDE_IMAGE_DIR:-$ROOT/image/out}

for req in \
    "$FC_DIR/firecracker-v1.18.0-$FC_ARCH" \
    "$FC_DIR/jailer-v1.18.0-$FC_ARCH" \
    "$KERNEL_DIR/vmlinux-6.18.62" \
    "$IMAGE_DIR/sandbox-base.ext4" \
    "$BIN_DIR/hostsided" \
    "$BIN_DIR/hostside-runner" \
    "$BIN_DIR/hostside-proxy" \
    "$BIN_DIR/hostside-gateway-front" \
    "$BIN_DIR/hostside-gateway" \
    "$BIN_DIR/hostside-check" \
    "$BIN_DIR/hostside"
do
    if [ ! -e "$req" ]; then
        echo "kvm_proof.sh: missing prerequisite: $req" >&2
        exit 1
    fi
done

# HS-79: the files the proof names, hashed here before the container starts and printed (the container
# checks its copies against these, and re-hashes them after the last check). Each line is sha256sum's:
# the hash, two spaces, the name. Both blocks sorted with LC_ALL=C, as `sort SHA256SUMS` sorts a release's.
# A file that cannot be hashed ends the run here: the lines are made in this shell, not in a
# command substitution or a pipeline, where set -e would not see the failure.
proof_add() { # $1 the block's variable, $2 the file, $3 the name it is printed as
    local h
    if ! h=$(sha256sum < "$2") || [ "${#h}" -lt 64 ]; then
        echo "kvm_proof.sh: cannot hash $2" >&2
        exit 1
    fi
    printf -v "$1" '%s%s  %s\n' "${!1}" "${h%% *}" "$3"
}
proof_under='' proof_used=''
# -H: a release directory named by a link is followed (as the docker mount follows it); links
# inside it are not files of the release.
proof_names=$(find -H "$BIN_DIR" -mindepth 1 -maxdepth 1 -type f -printf '%f\n')
while IFS= read -r proof_f; do
    if [ -n "$proof_f" ]; then
        proof_add proof_under "$BIN_DIR/$proof_f" "release/$proof_f"
    fi
done <<< "$proof_names"
proof_add proof_under "$IMAGE_DIR/sandbox-base.ext4" image/sandbox-base.ext4
for proof_p in "$FC_DIR/firecracker-v1.18.0-$FC_ARCH" "$FC_DIR/jailer-v1.18.0-$FC_ARCH" "$KERNEL_DIR/vmlinux-6.18.62"; do
    proof_add proof_used "$proof_p" "$proof_p"
done
proof_under=$(printf '%s' "$proof_under" | LC_ALL=C sort)
proof_used=$(printf '%s' "$proof_used" | LC_ALL=C sort)
echo "kvm_proof: files under proof (sha256sum format, paths as in SHA256SUMS)"
printf '%s\n' "$proof_under"
echo "kvm_proof: also used (sha256sum format, absolute paths)"
printf '%s\n' "$proof_used"
echo "kvm_proof: end of files under proof"
export HOSTSIDE_PROOF_FILES_UNDER=$proof_under HOSTSIDE_PROOF_FILES_USED=$proof_used

hold_args=()
if [ -n "${HOSTSIDE_HOLD:-}" ]; then
    hold_lc_set=${LC_ALL+set}
    hold_lc_was=${LC_ALL-}
    # Every case pattern below is about ASCII bytes: [a-z] must not match A-Y or a letter of some locale.
    # Put back as it was after the block, so that the operator's own LC_ALL, exported or not, reaches docker.
    LC_ALL=C
    HOLD_DIR=${HOSTSIDE_HOLD_DIR:-}
    case "$HOLD_DIR" in
        /*) ;;
        *) echo "kvm_proof.sh: HOSTSIDE_HOLD needs HOSTSIDE_HOLD_DIR, an absolute path to an existing directory" >&2; exit 1 ;;
    esac
    case "$HOLD_DIR" in
        *[!A-Za-z0-9._/+-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_DIR may hold only the characters A-Z a-z 0-9 . _ / + - (the block prints commands that name it)" >&2; exit 1 ;;
    esac
    if [ ! -d "$HOLD_DIR" ] || [ ! -O "$HOLD_DIR" ]; then
        echo "kvm_proof.sh: HOSTSIDE_HOLD_DIR $HOLD_DIR is not a directory of yours" >&2
        exit 1
    fi
    if [ -e "$HOLD_DIR/dev" ]; then
        echo "kvm_proof.sh: $HOLD_DIR/dev exists: a held stack may be up there (touch $HOLD_DIR/stop), or remove it" >&2
        exit 1
    fi
    HOLD_MAX=${HOSTSIDE_HOLD_MAX_SECS:-43200}
    case "$HOLD_MAX" in
        ''|*[!0-9]*|???????*) HOLD_MAX=bad ;;
        *) HOLD_MAX=$((10#$HOLD_MAX)) ;;
    esac
    if [ "$HOLD_MAX" = bad ] || [ "$HOLD_MAX" -lt 1 ] || [ "$HOLD_MAX" -gt 604800 ]; then
        echo "kvm_proof.sh: HOSTSIDE_HOLD_MAX_SECS must be a whole number of seconds, 1 to 604800 (got '${HOSTSIDE_HOLD_MAX_SECS:-}')" >&2
        exit 1
    fi
    # dev's size ceilings: whole MB, memory 1024 to 8192 (the broker's default is 1024; 8192 because two running guests cost
    # 2 x (8192 + 224) MB of the runner's budget, which is the most a developer machine should be asked to account for),
    # disk 4096 to 32768 (the default is 4096; 32768 because four kept sandboxes of it are 128 GiB of sparse files, which the
    # runner's disks_max_bytes is then raised to admit). Set but empty is refused.
    HOLD_MEM=
    HOLD_DISK=
    # dev's counts: how many run at once (2 to 4: the runner's config here has 4 slots) and how many it keeps (2 to 16).
    HOLD_RUN=
    HOLD_KEPT=
    # dev's environments_max: how many environments it may keep (1 to 16, as its kept sandboxes). 0 is refused with the empty
    # value: unset is how to have none.
    HOLD_ENVS=
    for hold_v in RUNNING:RUN:2:4 KEPT:KEPT:2:16 ENVIRONMENTS:ENVS:1:16; do
        IFS=: read -r hold_k hold_to hold_lo hold_hi <<< "$hold_v"
        hold_name=HOSTSIDE_HOLD_${hold_k}_MAX
        if [ "${!hold_name+set}" = set ]; then
            hold_val=${!hold_name}
            case "$hold_val" in
                ''|*[!0-9]*|???*) hold_val=bad ;;
                *) hold_val=$((10#$hold_val)) ;;
            esac
            if [ "$hold_val" = bad ] || [ "$hold_val" -lt "$hold_lo" ] || [ "$hold_val" -gt "$hold_hi" ]; then
                echo "kvm_proof.sh: $hold_name must be a whole number, $hold_lo to $hold_hi (got '${!hold_name}')" >&2
                exit 1
            fi
            printf -v "HOLD_$hold_to" %s "$hold_val"
        fi
    done
    for hold_v in MEM:1024:8192 DISK:4096:32768; do
        IFS=: read -r hold_k hold_lo hold_hi <<< "$hold_v"
        hold_name=HOSTSIDE_HOLD_${hold_k}_MB_MAX
        if [ "${!hold_name+set}" = set ]; then
            hold_val=${!hold_name}
            case "$hold_val" in
                ''|*[!0-9]*|??????*) hold_val=bad ;;
                *) hold_val=$((10#$hold_val)) ;;
            esac
            if [ "$hold_val" = bad ] || [ "$hold_val" -lt "$hold_lo" ] || [ "$hold_val" -gt "$hold_hi" ]; then
                echo "kvm_proof.sh: $hold_name must be a whole number of MB, $hold_lo to $hold_hi (got '${!hold_name}')" >&2
                exit 1
            fi
            printf -v "HOLD_$hold_k" %s "$hold_val"
        fi
    done
    # dev's network profiles: a comma list of names, each at most once, from a closed set of four (github deps-npm deps-rust
    # deps-py) and, with HOSTSIDE_HOLD_PROFILES_FILE, from the profiles that file defines (at most 16 of them, so the list is at
    # most 20: the only cap there is, since the broker has none). Unset is none, as always; set but empty is refused (a line
    # `HOSTSIDE_HOLD_PROFILES=` is more likely a mistake than a request for none).
    HOLD_PFILE=
    HOLD_FILE_PROFILES=
    if [ "${HOSTSIDE_HOLD_PROFILES_FILE+set}" = set ]; then
        HOLD_PFILE=$HOSTSIDE_HOLD_PROFILES_FILE
        case "$HOLD_PFILE" in
            /*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILES_FILE must be an absolute path to a file (got '$HOLD_PFILE')" >&2; exit 1 ;;
        esac
        case "$HOLD_PFILE" in
            *[!A-Za-z0-9._/+-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILES_FILE may hold only the characters A-Z a-z 0-9 . _ / + - (it is named in the messages the start prints)" >&2; exit 1 ;;
        esac
        [ -n "${HOSTSIDE_HOLD_PROFILES:-}" ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILES_FILE goes with HOSTSIDE_HOLD_PROFILES naming at least one of its profiles; alone it would do nothing" >&2; exit 1; }
    fi
    HOLD_PROFILES=
    if [ "${HOSTSIDE_HOLD_PROFILES+set}" = set ]; then
        HOLD_PROFILES=$HOSTSIDE_HOLD_PROFILES
        hold_prof_msg="HOSTSIDE_HOLD_PROFILES is a comma-separated list, each at most once, of: github deps-npm deps-rust deps-py (got '$HOLD_PROFILES')"
        [ -z "$HOLD_PFILE" ] || hold_prof_msg="HOSTSIDE_HOLD_PROFILES is a comma-separated list, each at most once, of: github deps-npm deps-rust deps-py and the profiles of HOSTSIDE_HOLD_PROFILES_FILE (got '$HOLD_PROFILES')"
        case "$HOLD_PROFILES" in
            ''|,*|*,|*,,*) echo "kvm_proof.sh: $hold_prof_msg" >&2; exit 1 ;;
        esac
        if [ -n "$HOLD_PFILE" ]; then
            case "$HOLD_PROFILES" in *[!A-Za-z0-9_,-]*) echo "kvm_proof.sh: $hold_prof_msg" >&2; exit 1 ;; esac
        else
            case "$HOLD_PROFILES" in *[!a-z,-]*) echo "kvm_proof.sh: $hold_prof_msg" >&2; exit 1 ;; esac
        fi
        hold_seen=,
        IFS=, read -r -a hold_names <<< "$HOLD_PROFILES"
        for hold_n in "${hold_names[@]}"; do
            case "$hold_n" in
                github|deps-npm|deps-rust|deps-py) ;;
                *) [ -n "$HOLD_PFILE" ] || { echo "kvm_proof.sh: $hold_prof_msg" >&2; exit 1; } ;;   # with the file: its checker below says
            esac
            case "$hold_seen" in *,"$hold_n",*) echo "kvm_proof.sh: $hold_prof_msg" >&2; exit 1 ;; esac
            hold_seen="$hold_seen$hold_n,"
        done
        [ -z "$HOLD_PFILE" ] || HOLD_FILE_PROFILES=$(python3 -I "$ROOT/scripts/hold_inputs_check.py" profiles "$HOLD_PFILE" "$HOLD_PROFILES") || exit 1
    fi
    # The window a deps-* profile may stay open (its open_secs): whole seconds, more than the sweep's warning (300), to 86400; only
    # with a deps-* profile (else it would be ignored, which is worse than refused); set but empty is refused.
    HOLD_OPEN=
    if [ "${HOSTSIDE_HOLD_PROFILE_OPEN_SECS+set}" = set ]; then
        HOLD_OPEN=$HOSTSIDE_HOLD_PROFILE_OPEN_SECS
        case "$HOLD_OPEN" in
            ''|*[!0-9]*|??????*) HOLD_OPEN=bad ;;
            *) HOLD_OPEN=$((10#$HOLD_OPEN)) ;;
        esac
        if [ "$HOLD_OPEN" = bad ] || [ "$HOLD_OPEN" -lt 301 ] || [ "$HOLD_OPEN" -gt 86400 ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILE_OPEN_SECS must be a whole number of seconds, 301 to 86400 (more than the sweep's 300 s warning; got '${HOSTSIDE_HOLD_PROFILE_OPEN_SECS:-}')" >&2
            exit 1
        fi
        case ",$HOLD_PROFILES," in
            *,deps-npm,*|*,deps-rust,*|*,deps-py,*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROFILE_OPEN_SECS goes with a deps-* profile in HOSTSIDE_HOLD_PROFILES; without one it would be ignored" >&2; exit 1 ;;
        esac
    fi
    # dev's secret_env_allow (the names a command's env may carry a secret under): a comma list the broker's own rules hold
    # (crates/broker/src/config.rs): 1 to 16 names, each ^[A-Za-z_][A-Za-z0-9_]{0,63}$ (case-sensitive), none twice. Only a
    # name that passed goes into the container and from there into a TOML line. Unset: no line; set but empty is refused.
    HOLD_SECRET_ENV=
    if [ "${HOSTSIDE_HOLD_SECRET_ENV_ALLOW+set}" = set ]; then
        HOLD_SECRET_ENV=$HOSTSIDE_HOLD_SECRET_ENV_ALLOW
        hold_se_msg="HOSTSIDE_HOLD_SECRET_ENV_ALLOW is a comma-separated list of 1 to 16 variable names, each [A-Za-z_][A-Za-z0-9_]* of at most 64 bytes and at most once, case-sensitive (got ${#HOLD_SECRET_ENV} bytes)"
        case "$HOLD_SECRET_ENV" in
            ''|,*|*,|*,,*|*[!A-Za-z0-9_,]*) echo "kvm_proof.sh: $hold_se_msg" >&2; exit 1 ;;
        esac
        IFS=, read -r -a hold_se_names <<< "$HOLD_SECRET_ENV"
        [ "${#hold_se_names[@]}" -le 16 ] || { echo "kvm_proof.sh: $hold_se_msg" >&2; exit 1; }
        hold_se_seen=,
        for hold_se in "${hold_se_names[@]}"; do
            case "$hold_se" in [0-9]*) echo "kvm_proof.sh: $hold_se_msg" >&2; exit 1 ;; esac
            [ "${#hold_se}" -le 64 ] || { echo "kvm_proof.sh: $hold_se_msg" >&2; exit 1; }
            case "$hold_se_seen" in *,"$hold_se",*) echo "kvm_proof.sh: $hold_se_msg" >&2; exit 1 ;; esac
            hold_se_seen="$hold_se_seen$hold_se,"
        done
    fi
    # HOSTSIDE_HOLD_BUNDLE_DIR: a directory whose contents go onto the claude bundle disk beside `claude`. Only with
    # HOSTSIDE_CLAUDE_BIN (the bundle is made only with it). scripts/hold_inputs_check.py judges the tree (symlinks that leave
    # it or point to nothing, a top-level `claude`) and says how big the disk must be (never under 640 MiB, as before).
    HOLD_BUNDLE_DIR=
    HOLD_BUNDLE_MB=
    if [ "${HOSTSIDE_HOLD_BUNDLE_DIR+set}" = set ]; then
        HOLD_BUNDLE_DIR=$HOSTSIDE_HOLD_BUNDLE_DIR
        case "$HOLD_BUNDLE_DIR" in
            /*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_BUNDLE_DIR must be an absolute path to a directory (got '$HOLD_BUNDLE_DIR')" >&2; exit 1 ;;
        esac
        case "$HOLD_BUNDLE_DIR" in
            *[!A-Za-z0-9._/+-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_BUNDLE_DIR may hold only the characters A-Z a-z 0-9 . _ / + - (it goes into a docker mount)" >&2; exit 1 ;;
        esac
        [ -n "${HOSTSIDE_CLAUDE_BIN:-}" ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_BUNDLE_DIR goes with HOSTSIDE_CLAUDE_BIN (the bundle is made only with it)" >&2; exit 1; }
        HOLD_BUNDLE_MB=$(python3 -I "$ROOT/scripts/hold_inputs_check.py" bundle "$HOLD_BUNDLE_DIR" "$HOSTSIDE_CLAUDE_BIN") || exit 1
    fi
    # dev's session ceiling (timeout_max_ms): whole seconds, 60 to 86400, inside the runner's pinned max_lifetime_secs (691200, in the container's part).
    HOLD_SESSION=${HOSTSIDE_HOLD_SESSION_MAX_SECS-1800}   # set but empty is refused, not the default
    case "$HOLD_SESSION" in
        ''|*[!0-9]*|??????*) HOLD_SESSION=bad ;;
        *) HOLD_SESSION=$((10#$HOLD_SESSION)) ;;
    esac
    if [ "$HOLD_SESSION" = bad ] || [ "$HOLD_SESSION" -lt 60 ] || [ "$HOLD_SESSION" -gt 86400 ]; then
        echo "kvm_proof.sh: HOSTSIDE_HOLD_SESSION_MAX_SECS must be a whole number of seconds, 60 to 86400 (got '${HOSTSIDE_HOLD_SESSION_MAX_SECS:-}')" >&2
        exit 1
    fi
    # The MCP upstream: the stand-in, or a service of one's own. The three go together: a path or a
    # token file without a base would be ignored, which is worse than refused. Each is a value the
    # gateway's menu is written with, so each is held to what that file can carry unquoted.
    MCP_BASE=${HOSTSIDE_HOLD_MCP_BASE:-}
    MCP_PATH=${HOSTSIDE_HOLD_MCP_PATH:-}
    MCP_TOKEN_FILE=${HOSTSIDE_HOLD_MCP_TOKEN_FILE:-}
    mcp_args=()
    if [ -z "$MCP_BASE" ]; then
        if [ -n "$MCP_PATH" ] || [ -n "$MCP_TOKEN_FILE" ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_MCP_PATH and HOSTSIDE_HOLD_MCP_TOKEN_FILE go with HOSTSIDE_HOLD_MCP_BASE (an https base URL); without it the stand-in is used and they would be ignored" >&2
            exit 1
        fi
        MCP_PATH=/v2/mcp
    else
        hold_check_base HOSTSIDE_HOLD_MCP_BASE "$MCP_BASE"
        MCP_PATH=${MCP_PATH:-/v2/mcp}
        case "$MCP_PATH" in
            /*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_MCP_PATH must begin with / (the route's path template)" >&2; exit 1 ;;
        esac
        case "$MCP_PATH" in
            *[!A-Za-z0-9._/{}-]*|*//*|*/|*/./*|*/../*|*/.|*/..)
                echo "kvm_proof.sh: HOSTSIDE_HOLD_MCP_PATH may hold only the characters A-Z a-z 0-9 . _ - / { } , in plain segments, and no trailing slash" >&2; exit 1 ;;
        esac
        hold_check_secret_file HOSTSIDE_HOLD_MCP_TOKEN_FILE "$MCP_TOKEN_FILE" "the bearer token"
        mcp_args=(-v "$MCP_TOKEN_FILE:/host/mcp-token:ro" -e "HOSTSIDE_HOLD_MCP_BASE=$MCP_BASE")
    fi
    # The model API: a service in place of the stand-in, for `dev`'s model grants. Both, or neither. An API KEY
    # (one line, sent as x-api-key): never a subscription login or an OAuth token.
    MODEL_BASE=${HOSTSIDE_HOLD_MODEL_BASE:-}
    MODEL_KEY_FILE=${HOSTSIDE_HOLD_MODEL_KEY_FILE:-}
    MODEL_PER_DAY=${HOSTSIDE_HOLD_MODEL_PER_DAY:-}
    model_args=()
    if [ -n "$MODEL_BASE$MODEL_KEY_FILE$MODEL_PER_DAY" ]; then
        if [ -z "$MODEL_BASE" ] || [ -z "$MODEL_KEY_FILE" ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_MODEL_BASE and HOSTSIDE_HOLD_MODEL_KEY_FILE go together (HOSTSIDE_HOLD_MODEL_PER_DAY is optional, and only with them)" >&2
            exit 1
        fi
        hold_check_base HOSTSIDE_HOLD_MODEL_BASE "$MODEL_BASE"
        hold_check_secret_file HOSTSIDE_HOLD_MODEL_KEY_FILE "$MODEL_KEY_FILE" "an API key"
        case "$MODEL_PER_DAY" in
            '') MODEL_PER_DAY=300 ;;
            *[!0-9]*|0*|??????*) echo "kvm_proof.sh: HOSTSIDE_HOLD_MODEL_PER_DAY must be digits, 1 to 10000" >&2; exit 1 ;;
            *) [ "$MODEL_PER_DAY" -le 10000 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_MODEL_PER_DAY must be digits, 1 to 10000" >&2; exit 1; } ;;
        esac
        model_args=(-v "$MODEL_KEY_FILE:/host/model-key:ro" -e "HOSTSIDE_HOLD_MODEL_BASE=$MODEL_BASE" -e "HOSTSIDE_HOLD_MODEL_PER_DAY=$MODEL_PER_DAY")
    fi
    # The code host: GitHub in place of the stand-in. All of the four, or none; the prefix is optional with them.
    GH_APP_ID=${HOSTSIDE_HOLD_GH_APP_ID:-}
    GH_INSTALLATION=${HOSTSIDE_HOLD_GH_INSTALLATION:-}
    GH_KEY_FILE=${HOSTSIDE_HOLD_GH_KEY_FILE:-}
    GH_REPO=${HOSTSIDE_HOLD_GH_REPO:-}
    GH_PREFIX=${HOSTSIDE_HOLD_GH_BRANCH_PREFIX:-}
    gh_args=()
    if [ -n "$GH_APP_ID$GH_INSTALLATION$GH_KEY_FILE$GH_REPO$GH_PREFIX" ]; then
        if [ -z "$GH_APP_ID" ] || [ -z "$GH_INSTALLATION" ] || [ -z "$GH_KEY_FILE" ] || [ -z "$GH_REPO" ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_APP_ID, HOSTSIDE_HOLD_GH_INSTALLATION, HOSTSIDE_HOLD_GH_KEY_FILE and HOSTSIDE_HOLD_GH_REPO go together (HOSTSIDE_HOLD_GH_BRANCH_PREFIX is optional, and only with them)" >&2
            exit 1
        fi
        case "$GH_APP_ID" in
            ''|*[!0-9]*|0*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_APP_ID must be digits (no leading zero, at most 13)" >&2; exit 1 ;;
        esac
        [ "${#GH_APP_ID}" -le 13 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_APP_ID must be digits (no leading zero, at most 13)" >&2; exit 1; }
        case "$GH_INSTALLATION" in
            [a-z0-9]*=[1-9]*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_INSTALLATION must be <owner>=<digits>, the owner in lowercase" >&2; exit 1 ;;
        esac
        gh_owner=${GH_INSTALLATION%%=*}
        gh_inst=${GH_INSTALLATION#*=}
        # GitHub's own limits for an owner (39) and a repository's name (100); the gateway holds a segment to 128
        # (scope.rs, valid_segment) and the installations' owners to lowercase (config.rs); --check-config in the
        # container is the judge of the rest.
        case "$gh_owner" in
            *[!a-z0-9-]*|-*|*-) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_INSTALLATION's owner is lowercase letters, digits and - only (at most 39), not beginning or ending with -" >&2; exit 1 ;;
        esac
        [ "${#gh_owner}" -le 39 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_INSTALLATION's owner is lowercase letters, digits and - only (at most 39), not beginning or ending with -" >&2; exit 1; }
        case "$gh_inst" in
            ''|*[!0-9]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_INSTALLATION's id must be digits (at most 13)" >&2; exit 1 ;;
        esac
        [ "${#gh_inst}" -le 13 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_INSTALLATION's id must be digits (at most 13)" >&2; exit 1; }
        # One repository or up to four, comma-separated; no empty element (a leading, trailing or doubled comma). The
        # whole value's characters first: `read` below takes one line, so a newline would hide the rest from the checks.
        case "$GH_REPO" in
            *[!A-Za-z0-9._/,-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO may hold only the characters A-Z a-z 0-9 . _ - / and commas (one <owner>/<name>, or up to four)" >&2; exit 1 ;;
        esac
        case "$GH_REPO" in
            ,*|*,|*,,*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO is one <owner>/<name> or up to four separated by commas (no empty element)" >&2; exit 1 ;;
        esac
        IFS=, read -r -a gh_repos <<< "$GH_REPO"
        [ "${#gh_repos[@]}" -le 4 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO is one <owner>/<name> or up to four separated by commas (got ${#gh_repos[@]})" >&2; exit 1; }
        gh_seen=,
        for gh_one in "${gh_repos[@]}"; do
            case "$gh_one" in
                "$gh_owner"/?*) ;;
                *) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO must be <owner>/<name> with the installation's owner ($gh_owner), each element" >&2; exit 1 ;;
            esac
            gh_name=${gh_one#*/}
            gh_name_lc=${gh_name,,}
            case "$gh_name_lc" in
                *[!a-z0-9._-]*|.*|*.git) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO's names are A-Z a-z 0-9 . _ - only, at most 100, not beginning with . nor ending .git" >&2; exit 1 ;;
            esac
            [ "${#gh_name}" -le 100 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO's names are A-Z a-z 0-9 . _ - only, at most 100, not beginning with . nor ending .git" >&2; exit 1 ; }
            # GitHub does not tell A/B from a/b: a repeat in any case is a duplicate.
            case "$gh_seen" in
                *,"${gh_one,,}",*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_REPO names a repository twice" >&2; exit 1 ;;
            esac
            gh_seen="$gh_seen${gh_one,,},"
        done
        if [ -n "$GH_PREFIX" ]; then
            # The gateway's rule for what may follow refs/heads/ (crates/cap-gateway/src/scope.rs, valid_ref_prefix: 1 to 128 bytes).
            case "$GH_PREFIX" in
                *[!A-Za-z0-9._/-]*|/*|*//*|*..*|.*|*/.*|*.lock|*.lock/*)
                    echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_BRANCH_PREFIX is what may follow refs/heads/: A-Z a-z 0-9 . _ - / only, at most 128, not beginning with /, no // or .., no component beginning . or ending .lock" >&2; exit 1 ;;
            esac
            [ "${#GH_PREFIX}" -le 128 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_BRANCH_PREFIX is what may follow refs/heads/: A-Z a-z 0-9 . _ - / only, at most 128, not beginning with /, no // or .., no component beginning . or ending .lock" >&2; exit 1; }
        fi
        case "$GH_KEY_FILE" in
            /*) ;;
            *) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_KEY_FILE must be an absolute path" >&2; exit 1 ;;
        esac
        case "$GH_KEY_FILE" in
            *[!A-Za-z0-9._/+-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_KEY_FILE may hold only the characters A-Z a-z 0-9 . _ / + - (no spaces)" >&2; exit 1 ;;
            */../*|*/..|*/./*|*/.|*//*) echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_KEY_FILE may not have a . or .. component, or an empty one" >&2; exit 1 ;;
        esac
        if [ ! -f "$GH_KEY_FILE" ] || [ -L "$GH_KEY_FILE" ] || [ ! -r "$GH_KEY_FILE" ] || [ ! -s "$GH_KEY_FILE" ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_KEY_FILE $GH_KEY_FILE is not a readable regular file with something in it (a link is refused)" >&2
            exit 1
        fi
        # A PEM private key by its first line, and by its size; the content is never shown.
        if [ "$(python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read(16385)
first = b.split(b"\n", 1)[0].rstrip(b"\r")
print("ok" if len(b) <= 16384 and first in (b"-----BEGIN RSA " + b"PRIVATE KEY-----", b"-----BEGIN " + b"PRIVATE KEY-----") else "bad")' "$GH_KEY_FILE" 2>/dev/null)" != ok ]; then
            echo "kvm_proof.sh: HOSTSIDE_HOLD_GH_KEY_FILE must be a PEM private key (its first line a BEGIN line of an RSA private key or of a PKCS#8 one), at most 16 KiB" >&2
            exit 1
        fi
        gh_mode=$(stat -c %04a "$GH_KEY_FILE")
        case "$gh_mode" in
            ??[1-7]?|???[1-7]) echo "kvm_proof.sh: WARNING: HOSTSIDE_HOLD_GH_KEY_FILE is mode $gh_mode, readable by group or other on this host" >&2 ;;
        esac
        gh_args=(-v "$GH_KEY_FILE:/host/gh-key:ro" -e "HOSTSIDE_HOLD_GH_APP_ID=$GH_APP_ID" -e "HOSTSIDE_HOLD_GH_INSTALLATION=$GH_INSTALLATION" -e "HOSTSIDE_HOLD_GH_REPO=$GH_REPO")
        [ -z "$GH_PREFIX" ] || gh_args+=(-e "HOSTSIDE_HOLD_GH_BRANCH_PREFIX=$GH_PREFIX")
    fi
    case "${HOSTSIDE_HOLD_TOOLS_IN_SETS:-}" in
        ''|1) ;;
        *) echo "kvm_proof.sh: HOSTSIDE_HOLD_TOOLS_IN_SETS must be 1 or unset" >&2; exit 1 ;;
    esac
    [ -z "${HOSTSIDE_HOLD_TOOLS_IN_SETS:-}" ] || mcp_args+=(-e HOSTSIDE_HOLD_TOOLS_IN_SETS=1)
    case "${HOSTSIDE_HOLD_HOST_PR:-}" in
        ''|1) ;;
        *) echo "kvm_proof.sh: HOSTSIDE_HOLD_HOST_PR must be 1 or unset" >&2; exit 1 ;;
    esac
    [ -z "${HOSTSIDE_HOLD_HOST_PR:-}" ] || mcp_args+=(-e HOSTSIDE_HOLD_HOST_PR=1)
    # Refs that no sandbox may write (protected_refs on the menu's git.push), on the stand-in and with
    # HOSTSIDE_HOLD_GH_* alike: full ref names separated by commas. The whole value's characters first (`read`
    # below takes one line, so a newline would hide the rest from the checks), then each name by the
    # gateway's rule for a full ref name (crates/cap-gateway/src/gitpkt.rs, check_ref_format), held here
    # to the alphabet of a prefix, which is narrower: no space, quote, backslash or other byte that sed or
    # TOML would read as its own. hostside-gateway --check-config in the container is the judge of the rest.
    # refs/heads/main and refs/heads/master are always in the list the stack writes (the gateway's default,
    # which a list in the menu would otherwise replace), so either of them here is a duplicate.
    HOLD_PROTECTED=${HOSTSIDE_HOLD_PROTECTED_REFS:-}
    if [ -n "$HOLD_PROTECTED" ]; then
        case "$HOLD_PROTECTED" in
            *[!A-Za-z0-9._/,-]*) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS may hold only the characters A-Z a-z 0-9 . _ - / and commas (full ref names separated by commas: no spaces, no quotes, no backslash)" >&2; exit 1 ;;
        esac
        case "$HOLD_PROTECTED" in
            ,*|*,|*,,*) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS is one full ref name or several separated by commas (no empty element: no leading, doubled or trailing comma)" >&2; exit 1 ;;
        esac
        IFS=, read -r -a hold_protected <<< "$HOLD_PROTECTED"
        [ "${#hold_protected[@]}" -le 8 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS is at most 8 names (got ${#hold_protected[@]})" >&2; exit 1; }
        protected_seen=,
        for protected_one in "${hold_protected[@]}"; do
            case "$protected_one" in
                refs/heads/?*|refs/tags/?*) ;;
                *) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS: $protected_one is not a full ref name; each begins refs/heads/ or refs/tags/ and names something after it (for example refs/heads/bot/shared)" >&2; exit 1 ;;
            esac
            case "$protected_one" in
                *//*|*..*|*/|*.|*/.*|*.lock|*.lock/*) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS: $protected_one is not a ref name Git would take: no // or .., no component beginning . or ending .lock, not ending / or ." >&2; exit 1 ;;
            esac
            [ "${#protected_one}" -le 200 ] || { echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS: a name is at most 200 bytes" >&2; exit 1; }
            # The gateway compares a protected ref without regard to case: a repeat in any case is a duplicate.
            case "${protected_one,,}" in
                refs/heads/main|refs/heads/master) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS: $protected_one is a duplicate; refs/heads/main and refs/heads/master are always in the list (they stay protected, and the names given are added to them), so name neither" >&2; exit 1 ;;
            esac
            case "$protected_seen" in
                *,"${protected_one,,}",*) echo "kvm_proof.sh: HOSTSIDE_HOLD_PROTECTED_REFS names a ref twice (the gateway compares them without regard to case)" >&2; exit 1 ;;
            esac
            protected_seen="$protected_seen${protected_one,,},"
        done
        mcp_args+=(-e "HOSTSIDE_HOLD_PROTECTED_REFS=$HOLD_PROTECTED")
    fi
    rm -f "$HOLD_DIR/stop"
    # The checked profiles of HOSTSIDE_HOLD_PROFILES_FILE go in as one JSON value; the file is not mounted.
    fp_args=()
    [ -z "$HOLD_FILE_PROFILES" ] || fp_args=(-e "HOSTSIDE_HOLD_FILE_PROFILES=$HOLD_FILE_PROFILES")
    hold_args=(-v "$HOLD_DIR:/hold" --label "hostside-hold=$HOLD_DIR" -e "HOSTSIDE_HOLD_MAX_SECS=$HOLD_MAX" -e "HOSTSIDE_HOLD_SESSION_MS=$((HOLD_SESSION * 1000))" ${HOLD_PROFILES:+-e "HOSTSIDE_HOLD_PROFILES=$HOLD_PROFILES"} ${HOLD_OPEN:+-e "HOSTSIDE_HOLD_PROFILE_OPEN_SECS=$HOLD_OPEN"} ${fp_args[@]+"${fp_args[@]}"} ${HOLD_SECRET_ENV:+-e "HOSTSIDE_HOLD_SECRET_ENV_ALLOW=$HOLD_SECRET_ENV"} ${HOLD_BUNDLE_DIR:+-v "$HOLD_BUNDLE_DIR:/host/bundle-extra:ro" -e "HOSTSIDE_HOLD_BUNDLE_MB=$HOLD_BUNDLE_MB"} ${HOLD_MEM:+-e "HOSTSIDE_HOLD_MEM_MB_MAX=$HOLD_MEM"} ${HOLD_DISK:+-e "HOSTSIDE_HOLD_DISK_MB_MAX=$HOLD_DISK"} ${HOLD_RUN:+-e "HOSTSIDE_HOLD_RUNNING_MAX=$HOLD_RUN"} ${HOLD_KEPT:+-e "HOSTSIDE_HOLD_KEPT_MAX=$HOLD_KEPT"} ${HOLD_ENVS:+-e "HOSTSIDE_HOLD_ENVIRONMENTS_MAX=$HOLD_ENVS"} -e HOSTSIDE_HOLD -e "HOSTSIDE_HOLD_HOST_DIR=$HOLD_DIR" -e "HOSTSIDE_HOLD_UID=$(id -u)" -e "HOSTSIDE_HOLD_PID=$$" -e "HOSTSIDE_HOLD_MCP_PATH=$MCP_PATH" ${mcp_args[@]+"${mcp_args[@]}"} ${gh_args[@]+"${gh_args[@]}"} ${model_args[@]+"${model_args[@]}"})
    if [ -n "$hold_lc_set" ]; then LC_ALL=$hold_lc_was; else unset LC_ALL; fi
fi

# HOSTSIDE_PROOF_STATE_DIR: the runner's state on a directory of the host's (the header says why and what is left).
# The character check runs under LC_ALL=C, as HOSTSIDE_HOLD_DIR's does: a range in a pattern follows the locale otherwise.
state_dir_chars_ok() {
    local LC_ALL=C
    case "$1" in
        *[!A-Za-z0-9._/+-]*) return 1 ;;
    esac
    return 0
}
state_args=()
if [ -n "${HOSTSIDE_PROOF_STATE_DIR:-}" ]; then
    case "$HOSTSIDE_PROOF_STATE_DIR" in
        /*) ;;
        *) echo "kvm_proof.sh: HOSTSIDE_PROOF_STATE_DIR must be an absolute path to a directory (got '$HOSTSIDE_PROOF_STATE_DIR')" >&2; exit 1 ;;
    esac
    if ! state_dir_chars_ok "$HOSTSIDE_PROOF_STATE_DIR"; then
        echo "kvm_proof.sh: HOSTSIDE_PROOF_STATE_DIR may hold only the characters A-Z a-z 0-9 . _ / + - (no spaces)" >&2; exit 1
    fi
    case "/$HOSTSIDE_PROOF_STATE_DIR/" in
        */./*|*/../*) echo "kvm_proof.sh: HOSTSIDE_PROOF_STATE_DIR may hold no . or .. component" >&2; exit 1 ;;
    esac
    case "$HOSTSIDE_PROOF_STATE_DIR" in
        *//*) echo "kvm_proof.sh: HOSTSIDE_PROOF_STATE_DIR may hold no empty component (//)" >&2; exit 1 ;;
    esac
    if [ ! -d "$HOSTSIDE_PROOF_STATE_DIR" ]; then
        echo "kvm_proof.sh: HOSTSIDE_PROOF_STATE_DIR is not a directory: $HOSTSIDE_PROOF_STATE_DIR" >&2; exit 1
    fi
    state_run="${HOSTSIDE_PROOF_STATE_DIR%/}/proof-$(date -u +%Y%m%dT%H%M%SZ)-$$"
    if [ -e "$state_run" ] || [ -L "$state_run" ]; then
        echo "kvm_proof.sh: $state_run exists already: nothing of another run's is written over" >&2; exit 1
    fi
    echo "kvm_proof.sh: the runner's state for this run is kept in $state_run (left there afterwards, root's files)"
    state_args=(-v "$state_run:/var/lib/hostside-runner")
fi

container() { "$@" --rm \
    --cgroupns=private \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined \
    --cap-drop ALL \
    --cap-add CHOWN \
    --cap-add DAC_OVERRIDE \
    --cap-add FOWNER \
    --cap-add MKNOD \
    --cap-add SETUID \
    --cap-add SETGID \
    --cap-add SETPCAP \
    --cap-add KILL \
    --cap-add SYS_ADMIN \
    --device /dev/kvm \
    -v "$FC_DIR:/host/fc:ro" \
    -v "$KERNEL_DIR:/host/kernel:ro" \
    -v "$IMAGE_DIR:/host/image:ro" \
    -v "$BIN_DIR:/host/bin:ro" \
    -v "$ROOT/scripts:/host/scripts:ro" \
    ${HOSTSIDE_CLAUDE_BIN:+-v "$HOSTSIDE_CLAUDE_BIN:/host/claude:ro"} \
    ${hold_args[@]+"${hold_args[@]}"} \
    ${state_args[@]+"${state_args[@]}"} \
    -e FC_ARCH \
    -e HOSTSIDE_LIVE_CHECK \
    -e HOSTSIDE_LIVE_CHECK_ARGS \
    -e HOSTSIDE_PROOF_FILES_UNDER \
    -e HOSTSIDE_PROOF_FILES_USED \
    -e HOSTSIDE_PROOF_REAL_NET \
    -e HOSTSIDE_PROOF_GIT_URL \
    -e HOSTSIDE_PROOF_LONG_CALL \
    --entrypoint bash \
    "$TAG" \
    /host/scripts/kvm_proof.sh --inner
}
[ -z "${HOSTSIDE_HOLD:-}" ] || container exec docker run

# The proof's container goes with this script, however it ends but by SIGKILL. The signal alone would not do it: docker passes
# it to the container's bash, which as process 1 ignores one it has no trap for yet, and a client that dies leaves the container running.
# Made first and started after, so that what is removed is this run's own, by the id docker gave it. A held stack keeps its own ways
# to stop (the header).
id=
client=
container_goes() {
    trap '' HUP INT TERM
    [ -z "$client" ] || kill -KILL "$client" 2>/dev/null || true
    [ -z "$id" ] || docker rm -f "$id" >/dev/null 2>&1 || true
}
trap container_goes EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# bash runs a trap once this is over, with the id known; `setsid` keeps a Ctrl-C at a terminal from ending it half-way.
id=$(container setsid -w docker create)
# In the background, for bash runs a trap only between commands and in `wait`.
docker start --attach "$id" &
client=$!
status=0
wait "$client" || status=$?
client=
exit "$status"
