# 0018: Moving a workspace between hosts: export and import

*This is a design record, kept for its reasoning. The specifications ([SPEC.md](../../SPEC.md), [docs/engine.md](../engine.md), [docs/runner.md](../runner.md), [docs/cli.md](../cli.md)) say what is built.*

| | |
|---|---|
| **Status** | **The owner took all six recommendations of §9**, 2026-12-22, and changed Q-199 to a warning on 2026-12-23. The build started the same day, at the owner's word |
| **Owner** | the repository owner |
| **Author** | Claude (a Claude Code session), 2026-12-22, at the owner's ask |
| **Tickets** | HS-258 (epic), HS-259 (this), HS-257 (`arch`), HS-260, HS-261, HS-262; later HS-263 and HS-264. Target: 0.4.0 |
| **Builds on** | [ADR-0002](../decisions/0002-a-workspace-is-a-disk.md) (a workspace is a disk), SPEC.md *Stream*, *Resume*, *Create*; docs/engine.md *The boot* |

## 1. What a person would see

One person has two hosts and wants to carry on elsewhere, with everything git does not carry: uncommitted work, a coding agent's conversation, installed packages.

```console
$ hostside stop sw-dev-4
$ hostside export sw-dev-4 dev.hsb
sw-dev-4: 1.6 GiB in 42,552 files; leaving out 610 MiB of caches (cargo, npm, pip, apt)
largest: /work/sandbox 700 MiB, /work/.cache/ms-playwright 400 MiB
wrote dev.hsb, 575 MiB. It holds this sandbox's files and agent logs: keep it private.
```

then, against the other host:

```console
$ hostside import dev.hsb --profile deps-npm
sw-dev-1: imported from sw-dev-4 (exported 2026-12-22, hostside 0.4.0, x86_64)
it was used with the grant gh.read, which this sandbox does not have
stopped; start it with: hostside resume sw-dev-1
```

(Outputs are illustrative.) The original stays, stopped. Afterwards the two are separate sandboxes; nothing syncs them.

**Not this:** giving a workspace to another person (that needs its own look at secrets and trust), backups on a schedule, live migration, or moving between architectures (§8).

## 2. What the trials showed

By hand, 2026-12-22, hostside 0.2.0, same architecture and base image, one workspace with Chromium, PostgreSQL, a venv, cargo and npm tools (42,552 entries, 17 checks):

| way | compressed | checks passed | lost |
|---|---|---|---|
| a list of what to include | 615 MB | 11 of 17 | cargo-installed tools, deletions, a file capability, an ACL, an empty directory; `tar` still exited 0 |
| **everything except caches** | 575 MB | 17 of 17 | the declared caches |
| the disk file | 2.0 GB | 17 of 17 | nothing; but command ids clashed (44 commands refused) |

- An interrupted agent resumed on the second host from the disk file and from an include list. **It was not tried from "everything except caches".**
- The disk file was inflated by about 1.2 GB of files already deleted. The guest's disk has no discard, so deleted data stays in the file.
- Every trial was between two stacks on one machine. No bundle has gone to another host of the same architecture.

## 3. The shape

**Export and import are commands of `hostside` over calls the broker already has, plus a helper in the guest image.** The broker and the runner gain no endpoint for them (§6 has the one field they need).

The guest does the packing and the unpacking. The host never reads a guest's filesystem today (docs/engine.md, *The boot*), and leaving caches out means reading it.

**Export**

1. The sandbox must be a kept one: any other is refused, running or not, since stopping it deletes it. It must be stopped: a running kept one is refused, "stop it first". Files copied while a database writes them are not a good copy. A protected or held sandbox is refused, as its resume is.
2. The CLI resumes it, starts the helper as root, and reads the bundle through the sandbox's stream (`POST …/stream`, to a Unix socket under `/run` that the helper makes, root's alone). A stream is not held to `stream_byte_cap`; a file read is, at 16 MiB by default. The stream and the helper's command each take one of the client's `long_calls_max` places. **The session is kept long enough by `extend`**, which the CLI sends whenever less than five minutes are left, until the job ends: for ten minutes, and when that is refused for one, since a host refuses an extend past its limit whole. The resume and the create carry no longer `timeout_ms` for it, since the broker stores that one for the sandbox's later sessions, and the helper's command has none of its own. An extend that is refused, or gains nothing, means the host's or the client's limit is reached: the job then fails at the session's end as any other failure does, and the message names the limit.
3. The helper ends by printing the size and SHA-256 of what it sent. The CLI compares them with what it received, syncs `FILE.part`, renames it to `FILE`, and stops the sandbox. A failure before the rename leaves no new `FILE` and an old one untouched; a stop that fails after it is a warning, since the file is whole. **Success says the file is what the guest sent.** Whether the guest sent a sound bundle is judged at import. A `FILE` that exists is refused before anything starts, unless `--force`.

The resume is an ordinary one: the sandbox's own profiles and grants are there while it packs, and so is its boot daemon if it has one. A daemon that writes meanwhile is copied mid-write, as a crash would leave it, and may change the original.

**Import**

1. The CLI reads the manifest and makes the checks of §5, before anything is made.
2. It creates a kept sandbox (its `task` is `import`; the old name need not be a valid task, and is in the marker), with the profile, grants and sizes given on the command line as `hostside new` takes them (no `--env`, which a kept sandbox may not have, and no source), and the bundle's disk size unless another is given.
3. The helper unpacks the stream into `/work/.sb/import/`, root's alone, holds it to every rule of §4, syncs the whole tree, and only then writes a marker, synced too: `import/.applied`, holding the old sandbox's name and the export's time. The helper's command names the file's size, and the helper reads exactly that many bytes: they are the whole file, and it waits for no end of the stream. It takes them as they come and syncs only after the last one. The CLI keeps its half of the stream open until the helper's command has ended (in an export too, where the guest's half ends first): once a client ends its half, the broker gives the guest 30 s, and a big sync can take longer. Nothing of the bundle has run at this point: the helper is started as a program with arguments, never through a shell. Its socket's directory under `/run` is one of its own, since the agent refuses streams into its own directories there. The session is extended as an export's is.
4. The CLI stops the sandbox and boots it once. **At that boot the agent moves the import into place**, after the workspace is mounted and its own directories are made, and before it mounts the root overlay. The kernel leaves changing an overlay's upper directory while it is mounted undefined.
5. The CLI asks the helper whether the import was applied, and stops the sandbox.

A failure at any step deletes the sandbox the import made, and says so. If the CLI itself is killed, that sandbox can be left behind, with or without the import in it.

**The boot step can be cut at any point and run again.** Each move is a rename within one filesystem, and what is still under `import/` says what is left to do:

| found at boot | done |
|---|---|
| `import/` and no marker | `import/` is removed |
| the marker | first, always: `root/work` is emptied |
| the marker, and `import/root` | `root/upper` (always there: the agent makes an empty one before this step) goes to `import/old-upper`, or is removed when that exists; `import/root` becomes `root/upper` |
| the marker, and entries in `import/work` | each in turn: what a new sandbox has at that name in `/work` is removed, the entry takes its place |
| the marker, and neither | the filesystem is synced; the record `.sb/imported`, with what the marker holds, is written under another name, synced and renamed into place; after another sync the marker, then the rest of `import/`, are removed |

The step runs in one thread and reaches every path through directory descriptors, following no link, as the helper does: the first boot's own daemon may have left a link in `/work`. Removing a tree is many steps and can be cut half way, which is why each entry's rename, and not the removal before it, is what counts as done.

A missing name under `import/` can stand for a finished move because ext4 journals renames in order: after a cut the disk holds the moves up to some point, and never a later one without the earlier. The build tests that by cutting a guest at each step. Success is read from `.sb/imported`, never from the marker's absence, so an unmarked `import/` can be removed whichever way it came about.

A step that fails, or a workspace that is not writable, ends the guest, as other boot faults do; the CLI then deletes the sandbox.

**Not guaranteed.** The calls are separate, so the same client can stop or delete the sandbox from another terminal half way, and that is not prevented: it can fail the export or import, or its clean-up. Leave the sandbox alone until the command ends. The answer in step 5 comes from a guest that by then runs the bundle's own files, so against a hostile bundle it is that guest's word.

## 4. The bundle

One tar in the pax format, compressed as one gzip member (Stage 2 may choose zstd before the first release, never after without a new `format`). GNU tar can list it, and root can unpack it with `--xattrs --xattrs-include='*' --numeric-owner` and without `--acls`, which would drop the ACLs; it can still exit 0 with something lost. **Only the helper's own reader is trusted to import it:**

| entry | holds |
|---|---|
| `manifest.json`, first | below; at most 1 MiB |
| `root/…` | the raw upper layer of the root overlay: ownership, modes, extended attributes, ACLs, and the overlay's deletion markers |
| `work/…` | `/work`, without `.sb` |
| `end.json`, last | the count of entries between it and `manifest.json`, neither counted, and the SHA-256 of the uncompressed tar's bytes before this entry's header |

The rules, held by the helper before it writes its marker:

- One `manifest.json`, first; one `end.json`, last; nothing after it but the tar's own end, and then the end of the file: only zero blocks up to the last of the file's bytes, no second compressed member, no stray bytes. Anything else is refused, a bundle cut short among them. The digest finds damage. It does not prove who made the bundle.
- Every path is relative, under `root/` or `work/`, in plain form (no `.`, `..`, empty part or NUL), and appears once. `work/.sb` is refused, and anything under it. The caps: ten million entries, the new disk's free space for the bytes unpacked, and Linux's own 4,096 bytes a path and 255 a name. A hard link's target is an earlier entry of the same tree: the first name of a file carries it, and later names link to it.
- Files, directories, symlinks, hard links and fifos are taken, sparse files as sparse (the old GNU `S` entry). The one device taken is the overlay's whiteout (character, 0:0), under `root/`. Sockets are left out at export and counted.
- Owners are numbers. Long paths and link targets travel as pax `path` and `linkpath` records, and the reader refuses GNU's `L` and `K` entries. Extended attributes travel as `SCHILY.xattr.<name>` pax records with their raw bytes (in the name, `%` is written `%25` and `=` `%3D`, as GNU tar reads them), `trusted.overlay.*`, `security.capability` and the ACLs (`system.posix_acl_*`) among them. The reader takes each pax record by its stated length: the `tar` crate's own parser splits at newlines, and a capability or an ACL can hold that byte. Modification times are kept, set after the contents; access and change times are not. The `root` entry's mode, owner and attributes become those of the guest's `/`; the `work` entry's are not applied. **What cannot be stored or restored fails the whole export or import**: a lost whiteout would bring a deleted file back.

Every parent directory has an earlier entry of its own: in the arm64 trial one was missing, and `~/.claude` arrived owned by root.

```json
{"format": 1,
 "recorded": {"exported_at": "2026-12-22T21:00:00Z", "sandbox": "sw-dev-4",
              "hostside": "0.4.0", "arch": "x86_64", "base": "<64 hex>",
              "os": "ubuntu 24.04",
              "disk_mib": 10240, "contents": "no-caches",
              "bundle_disk": false,
              "left_out": [{"path": "/work/.npm/_cacache", "bytes": 1234}],
              "used": {"profiles": ["deps-npm"], "allow": [], "grants": ["gh.read"]}},
 "labels": {"why": "before the trip"}}
```

- The CLI writes the manifest from the broker's answers, not from the guest's word. `left_out`, `bundle_disk` (whether something was mounted at `/opt/bundle`) and `os` (`ID` and `VERSION_ID` of its `/etc/os-release`, `null` where it has none) are the exceptions: the guest measured them.
- `labels` are the user's (`--label why="before the trip"`). They are shown and decide nothing.
- `used` is information. **An import never grants from it**: the sandbox gets what the command line asks for and the receiving host allows.
- The manifest is not signed. Whoever can change the file can change it.

**Left out by default:** the caches of cargo (`registry`), npm (`_cacache`), pip and apt, each by its exact place, in both trees (apt's is under `root/`), and Rust's `target`: a directory of that name with cargo's `CACHEDIR.TAG` in it, beside a `Cargo.toml`, under `/work/sandbox`, no more than four levels down. Not `~/.cache` whole, where Playwright keeps its browsers. The list lives in the helper, so it is the same for every client, and every export prints what it left out. `--exclude PATH` adds to it.

**Always left out:** the agent's own records (`.sb/cmd`, `.sb/daemon`, `.sb/stage`). Command ids are one counter per broker, so another host's records clash with the new host's commands. **The output of earlier `hostside run` commands is therefore not carried**, by either form of export. A coding agent's own logs are ordinary files, and are.

("Bundle" here is this file. It is neither a git bundle nor the read-only disk at `/opt/bundle`, which the config also calls a bundle.)

## 5. What import checks

| check | when it fails |
|---|---|
| `format` is known | refused |
| `arch` is the host's | refused, no override: the programs would not run (measured, §8) |
| `base` is the host's image, by the status before the create, and by the new sandbox's own `base` after the boot that applies it | said, naming both, and the import goes on (Q-199) |
| the bundle's `os` is the new guest's | said, where the images differ too: that move has not been tried |
| the disk fits the client's caps | the broker's own refusal, at the create |
| profiles and grants the bundle was used with | said, never refused |
| something was mounted at `/opt/bundle` there, and nothing is here | said, once the new guest has booted (of the owner's two hosts, one has such a disk configured) |
| both hosts have the helper (0.4.0) | refused, saying which does not |

**On a different base.** The root changes are a layer over the base image, and include whole files such as dpkg's list of packages. Over another base, those can disagree with what is there. hostside already does this to a kept sandbox at every upgrade, since each boot uses the host's current image, so it is not forbidden ground. But an import can also go to an *older* base, which an upgrade does not. The two hosts had the same image during the trials only because both were deployed from one build; since the desktop took 0.3.0 they do not.

**The same release is not the same base.** A release carries no image: each host builds its own, with whatever packages Ubuntu serves that day and a new filesystem identity, so two builds of one commit differ in their hash. A host that builds its own image therefore differs from every other, so a refusal would meet nearly every import, and teach people to pass the flag without reading. The trial between two images of one Ubuntu release (2026-12-23, both directions, 17 checks each) lost nothing; what differed was dpkg's list, which is the old host's: packages only this image has show as not installed, and versions read as the old ones, while installing and upgrading worked. So import warns and goes on. Two different releases were not tried, and a second warning says when that is the case.

## 6. What it adds

- `hostside export` and `hostside import`.
- `base` in two places, beside HS-257's `arch`. In `GET /v1/status`, the host's current image, which the broker already reads for an environment's `stale`. In the sandbox object, the image of that sandbox's last boot, which the runner already records; an export's manifest takes this one. `null` where there is no reading, and an import then refuses: it cannot tell what to warn of.
- In the guest image: the helper, and the boot step, which docs/engine.md, *The boot*, then describes.
- Nothing in the audit beyond what the calls record today: a resume, a command, a stream with its byte counts, a stop. The bundle's contents are never logged.

## 7. Security

**What an attacker controls:** everything in the bundle's `root/` and `work/`, since hostile code in the old sandbox may have written it (ADV-2), and the bytes the helper sends during an export. Not the CLI, the broker or either host.

- **Unpacking runs as root in the new guest, and nowhere else.** The most it can take is that guest, which the same code could take in the old one. The wall is the VM, as ever. The rules of §4 still hold, and the helper reaches every path and hard-link target through directory descriptors, following no link, as an upload does, so a bad bundle fails cleanly and never reaches the agent's own directory.
- **On the user's machine** the CLI reads only the first entry, the manifest, size-capped, and escapes it when printing. It never unpacks a bundle.
- **A guest that sends without end** would fill the user's disk: an export fails once it has received more than the sandbox's disk size and a tenth. That is a working limit, not the largest sound bundle: many small files that do not compress could pass it, and the message names `--max-size`.
- **What was in the old sandbox is in the new one**, a planted `.bashrc` included. Its network and grants are the new command line's.
- **A bundle is private.** It holds the agent's conversations, and any token a tool saved. The file is written `0600`.
- **`uploads_secret_check` does not see an import**, as it does not see any stream. An operator who set it should know.

## 8. Another architecture, later (HS-263)

Not in 0.4.0. A first trial by hand, 2026-12-22, x86-64 to arm64, moved only the project and the agent's logs (8.4 MiB) and rebuilt the rest from the project's setup script in 36 s. All 12 checks passed, and the agent's session resumed against a stand-in model. Copied x86 dependencies broke, and reinstalling over them left numpy broken while pip reported success. So that is a different kind of bundle, and `arch` in the manifest is what keeps this one from being used for it.

## 9. Decided by the owner, 2026-12-22

| | question | decided |
|---|---|---|
| **Q-196** | The commands: `hostside export BOX FILE` and `hostside import FILE`? | Yes. Two verbs at the top level, beside `new` and `resume` |
| **Q-197** | What does an import make: a sandbox or an environment? | **A stopped, kept sandbox.** What went in comes out. `hostside environment save` turns it into an environment when that is wanted. HS-259 had leaned to an environment |
| **Q-198** | What does the "whole disk" flag send? | **Every file but the agent's own records, caches included** (`--with-caches`), in the same format. Not the raw disk file: that carries deleted files, secrets among them, was 3.5 times the size, clashes on command ids, and needs a second path through the runner. The raw file's one gain is a sandbox that will not boot |
| **Q-199** | A different base image: always refuse, or allow an override? | **Warn and go on**, without a flag (2026-12-23, after the trial between two images passed). First decided as a refusal with `--other-base` |
| **Q-200** | `base` in the status and in the sandbox object, visible to the client? | Yes. It is a hash, and an environment already shows one |
| **Q-201** | May a project list its own caches in a file? | Later: HS-264. `--exclude` first |

## 10. Stages

1. **HS-257, and `base` beside it.**
2. **Export and import** (HS-260, HS-261). Done when: the messy workspace passes its 17 checks both ways; an interrupted agent resumes from a default bundle; a wrong architecture, a cut-short bundle, a hostile archive and one over the caps are each refused; a guest killed at each step of the boot move ends whole at its next boot; whiteouts, replaced directories, ACLs and capabilities survive the round trip; a different model has reviewed the boot step. A file capability and an ACL whose bytes include a newline survive too. The trial between two base images is here, and so is the choice of compression: one gzip thread took about 2.5 minutes for 575 MB.
3. **Between the owner's two hosts and back** (HS-262), with a docs page.

## 11. Looked at, and not proposed

- **New broker endpoints for a bundle.** Simpler for a client that is not `hostside`, but a second bulk path beside the stream. If another client wants it, this can become one.
- **Parts through file reads and uploads.** Works today, but needs room in the guest for a second copy, and some forty requests for a bundle of 575 MB.
- **A list of what to include.** Lost things and reported success (§2).
