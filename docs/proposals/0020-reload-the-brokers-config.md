# 0020: Change the broker's config without a restart

Status: built. Accepted by the owner, 2026-12-30, with all six recommendations. HS-355.
Recommendation 5 was built first, by itself; the swap and then the reload came after the 0.8.0
release (docs/config-cookbook.md, *Changing the config without a restart*; SPEC.md, *Changing the
config*). Recommendation 6, adding a client without a restart, is not built.

## The problem

`hostsided` reads its config when it starts. To change one profile's `open_secs`, an operator
restarts it. Running sandboxes go on through that, but every open call is cut: a shell, an upload,
a command's output, a create waiting for room. So a small change waits for a quiet moment.
The runner has had a reload since HS-337 (docs/runner.md, *Changing the limits without a restart*).

## The rule

**A reload does to a running sandbox what a restart on the same file does today, and cuts no open call.**

SPEC.md already says what a changed config does to what is running, because a restart raises the
same question. A reload adds no second set of rules.

| you change | a sandbox that exists already |
|---|---|
| a profile's `open_secs`, or `network_open_secs` | goes by the new time from the next sweep. A shorter one can close its network then |
| `idle_secs`, `persistent_unused_secs`, `evictable` | goes by the new value from the next sweep. **A shorter time can stop or delete it then** |
| a profile's hosts, or a client's profiles | with named network grants: gets the new hosts at once. Without: keeps its hosts until its next change of network, its resume, or the end of its window |
| a client's `grants` | keeps those it holds until its next change of grants, one's timed end, or its resume; those go by the new list |
| `timeout_max_ms`, `extend_max_ms` | keeps the end it has. Its next extend, resume and command go by the new limit |
| a budget, or `[limits]` | is not ended or slowed. Its next call goes by the new numbers: with the CPU allowance spent, a new command is refused |

Two of these can surprise, and both are so after a restart today:

- **Taking a host out of a profile may not close it.** `hostsided control revoke` does, but it
  closes the sandbox's whole network and takes all its grants, for good.
- **A shorter `persistent_unused_secs` can delete a kept sandbox with no warning,** when it has
  already been unused for longer than the new time.

## Which keys

- **Live:** `[profiles]`, `[budgets]`, `[limits]`, `[audit]`, `[logs]`, `[sweep]` except
  `interval_secs`, and every key of a client except the two below.
- **Need a restart, at first:** `db_path`, `metrics_listen`, `[runners]`, `[control]`,
  `secret_patterns_extra`, `sweep.interval_secs`, adding or removing a client, and a client's
  `listen` and `runner`. Most of them are sockets or connections made at the start.

**Whole or nothing.** The file is checked in full, as `--check-config` does. A mistake in it, or a
change to a key that needs a restart, refuses all of it. Nothing changes, and each reason is
printed. So the file on disk is either in force, or the reload has said that it is not.

## Recommendations, all accepted

1. **The trigger is the runner's:** `sudo systemctl reload hostsided`, which runs
   `hostsided --reload`. It waits for the answer, prints each change, and exits 1 if refused. No
   call on the control socket: whoever can reload can already write the file.
2. **What is in force is a file, as the runner's is:** `in-force.json`, with the config's sha256,
   when it took effect, and what the last reload came to. **Its mode is 0600,** where the runner's
   is 0644: it can name every client and what each may reach.
3. **Each reload that applies is a row in the audit:** the time, the old and new sha256, and the
   names of the keys that changed. Today a restart on a wider config leaves no such row, so a
   start whose sha256 differs from the last one writes the row too.
4. **The answer says what is about to happen:** how many sandboxes the next sweep would stop,
   delete or cut under the new file, and how many still hold a host it no longer gives.
5. **Nothing kept is deleted for time before its warning has stood** for `persistent_warn_secs`,
   after a restart too. This changes what the broker does today, and could be done by itself.
6. **Adding a client waits.** It needs a new socket while the others serve. It is the likeliest
   next step, once the rest has proved itself.

## What it costs

The config is one value that about 150 places in the broker read. It becomes one that can be
swapped, and each decision must read one whole version of it, never half of each. That is most of
the work, and most of the risk: limits and network rules are decided there. A few things are done
once, at the start, and a reload must do them again: how many uploads and long calls a client may
have at once, and sending new hosts to sandboxes with named grants. I would build it as two pull
requests, the swap with no reload first, and then the reload.

**Not proposed:** handing the open connections to a new process at a restart. It would cover every
key and an upgrade too, but it is much more to build, and a mistake there breaks every call.
