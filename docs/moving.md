# Moving a workspace to another host

*`hostside export` writes a kept sandbox's workspace to one file, and
`hostside import` makes a new sandbox from that file on another host. It is for
carrying your own work between your own hosts: the project with its uncommitted
changes, the coding agent's logs, and the packages you installed. Both hosts
need hostside 0.4.0 or later and the same CPU architecture. The exact rules are
in [cli.md](cli.md).*

## The move

On the first host, stop the sandbox and export it:

```sh
hostside stop sw-dev-4
hostside export sw-dev-4 dev.hsb
```

The last line says how big the file is. Copy it to the other host as you would
any private file:

```sh
scp dev.hsb box.example.com:
```

On the other host, import it, giving the network and the capabilities it should
have there:

```sh
hostside import dev.hsb --profile deps-npm
```

It prints the new sandbox's name and leaves it stopped, with everything already on
that host's drive: a power cut after that loses nothing. Start it, and carry on:

```sh
hostside resume sw-dev-1
hostside shell sw-dev-1
```

The first sandbox is still on the first host, unchanged. The two are separate
from here on: nothing keeps them in step. Remove the old one when you are sure
of the new one (`hostside rm sw-dev-4`), and the file with it.

If you reach the other host by an `ssh://` address (in the release after 0.4.0) or a forwarded socket
([remote.md](remote.md)), there is nothing to copy: `hostside` reads and writes
the file on the machine you run it on.

```sh
hostside --sock ssh://proj@box.example.com import dev.hsb --profile deps-npm
```

## What goes, and what does not

| | |
|---|---|
| goes | all of `/work`: the project, its git state, uncommitted and untracked files, the agent's logs and settings |
| goes | what was changed outside `/work`: packages installed with `apt`, files in `/etc` or `/home` |
| left out by default | caches: cargo, npm, pip and apt, and Rust's `target` directories under `/work/sandbox`. `--with-caches` takes them too |
| left out when you say so | `--exclude PATH`, as often as you like |
| does not go | the sandbox's name and hostside's records of its commands: the new host gives a name of its own, and `hostside logs` there does not have the output of commands run before the move. A coding agent's own logs are files, and go |
| does not go | running processes and memory: the sandbox is stopped, so start servers again after the move. Check services installed with `apt` too: Redis was not running after the move, and `sudo service redis-server start` started it |
| does not go | grants, network profiles and allowed hosts. The import has only what you give it, and says which ones the old sandbox used and this one lacks |

## Keep the file private

It holds everything in the workspace. If you logged in to something inside the
sandbox, or put a key in a file there, that is in it too, and so are the agent's
conversations. `hostside` writes it readable by you alone, and does not encrypt
it. Do not use it to hand a workspace to someone else.

## Two hosts are rarely the same

**Another guest image** is a warning, and the import goes on. Each host builds
its own image, so expect it. If you installed packages with `apt`, the list of
installed packages comes from the old host: `apt` may call a package of the new
image missing or name an older version. Installing and upgrading still work.

**Another Ubuntu release in the image** gets a second warning. That move has not
been tried.

**Another architecture** is refused: programs built for x86-64 do not run on
arm64. Sandboxes on an Apple silicon Mac are arm64. Take the project over with git instead, in its
repository on your machine, and let `hostside up` build the environment again from
its recipe ([recipes.md](recipes.md)):

```sh
hostside --sock FIRST-HOST git fetch sw-dev-4 --uncommitted   # into the branch hostside/sw-dev-4
git switch hostside/sw-dev-4                                  # up sends the branch you are on
hostside --sock OTHER-HOST up
```

The agent's logs and the packages do not come along.

## If it stops half way

An export or import that fails or is interrupted cleans up after itself: a
half-written file or a half-made sandbox is removed. If the new sandbox could not
be deleted, the message names it. The sandbox you exported from is left as it
was. Run the command again.

If the host cannot be reached at that moment, as when an SSH link drops and stays
down, `hostside` cannot clean up there. It says so, with the command to run later,
and the sandbox runs on until the idle stop or the end of its session:

- **after an export**, the sandbox you exported from. It is then stopped, as it was
  before. To stop it now, `hostside stop` it.
- **after an import cut during the copy**, the new sandbox. Its project directory is
  empty: nothing of the bundle is put in place until all of it has arrived. Remove it with
  `hostside rm` and import again. `hostside ls` shows it with the task `import-unfinished`,
  where a finished import has `import` (a host still on 0.4.0 shows `import` for both). Unless you gave `--keep`, it is deleted a day after it stops.

The half-written file on your machine is removed either way.

## What has been checked

A workspace with an `apt` package and a git repository with uncommitted work went
from one x86-64 host to another and back, each with a guest image of its own. No
file of the workspace was lost or changed either way: contents, owners, modes,
links and times were compared. On one host, a coding agent stopped half way through a task
resumed after the move, on another image, and finished it.

A workspace also went from a sandbox on an Apple silicon Mac (hostside running on macOS itself,
which is a prototype and in no release yet) to a separate arm64 Linux host over a long-distance link,
and back, each with a guest image of its own. It had uncommitted work, an `apt` package
and changed files in `/etc`, and on the way there a 100 MB file: every file was the same after each
move, and `git status` too, also after a stop and a resume on each side.

A second workspace took the same route with a Redis server from `apt`. Its data, changed port and
file owners came along, and the server had to be started by hand on each host. A package installed
with `apt` after the move worked too, once the new sandbox was given its network hosts again.
