# Run a coding agent in a sandbox

The agent works in a microVM with no network, on a copy of your repository. It
reaches its model through a capability: the API key stays on the host, and the
agent is given an address and a dummy key. You fetch its commits when it is done.

| agent | how it was run here | last run |
|---|---|---|
| [Claude Code](#claude-code) 2.1.355 | model as a capability | 22 December 2026 |
| [opencode](#opencode) 1.19.6 | model as a capability | 22 December 2026 |
| [pi](#pi) 1.11.0 | model as a capability | 22 December 2026 |
| [Codex](#codex) 0.162.1 | signed in inside the sandbox | 11 December 2026 |
| [agy](#agy) 1.5.29 | signed in inside the sandbox | 11 December 2026 |

On 22 December the three agents did the same small task: add a function and a
test, run the tests, commit. The model was GLM 5.3 Flash, through z.ai's
Anthropic-compatible API.

## An API key, or your subscription

The two ways are not equally safe.

- **An API key, as a capability.** The key stays on the host, and nothing in the
  sandbox can read it. But anything that runs there can use it while the sandbox
  holds the grant: a test, a build script or a dependency as well as the agent.
  The gateway counts calls, not tokens or money, so put a spend limit on the key.
- **A subscription, signed in inside the sandbox.** The login is then a file in
  the sandbox. Anything that runs there can read it, and can send it to any host
  the network profile allows: the repository's own scripts and its
  dependencies too. It stays on the workspace until you delete the sandbox, and
  goes into every copy of it (`hostside environment save`, `hostside new --from`).
  Do this only with code you trust, and not for an agent that other people can
  instruct.

Either way, what the agent reads goes to the model's provider, even with the
network at `deny-all`. Text in a repository or a ticket can also mislead an agent.
Grant the sandbox only what the task needs.

Do not put a subscription's login behind a capability: see
[cap.md](cap.md), *An API key, not a subscription*.

## Before you start

The steps are for a [trusted client](config-cookbook.md#8-a-trusted-client-your-own-tool-on-your-own-machine)
with no `widen` and no `profiles` of its own in the config: your own client on
your own machine. In `hostside status`, `trusted` is `yes`.

Another client needs `kept sandboxes` to be `yes` there, room for an environment,
and these changes:

- **Grants.** Under `tighten-only` or `own-profiles` (the client's `widen`), add
  `grants = ["model.messages"]` at the top level of the recipe as well: a list in `[sandbox]` may only name what the build held. The setup script
  can then use the model too. Under `own-profiles` there is another way: a grant
  set that has the model, named as `grant_set` in `[sandbox]` in place of `grants`.
- **Network.** A client under `tighten-only` cannot open the network later with
  `hostside profile`. Install everything in `setup.sh`. The steps for Codex below
  do not work for it, as they open the network after the start.
- **Your own capabilities file** is for trusted clients alone. The operator adds
  the model.

**1. Have a model capability.** The agents below use one called `model.messages`,
an Anthropic-style Messages API. The host's operator adds it
([quickstart.md](quickstart.md#4-a-model-cli-inside)), or you define it in
[your own capabilities file](capabilities-file.md) if your client may send its own.
`hostside status` lists the ones the host gives you, under `grants`;
`hostside capabilities` lists your own.

**2. Write a recipe that installs the agent.** The build may reach the npm
registry. The sandbox made from it has no network, and holds the model grant.

```toml
# .hostside/env/recipe.toml
name = "my-project"
setup = "setup.sh"
profile = "deps-npm"
vcpus = 2
mem = "1G"
disk = "4G"
timeout = "15m"

[sandbox]
profile = "deny-all"
grants = ["model.messages"]
mem = "1G"
keep = "1d"
timeout = "30m"
```

```sh
#!/bin/sh
# .hostside/env/setup.sh: runs once, as root, while the environment is built
set -eu
git config --system user.name "agent"
git config --system user.email "agent@example.com"
# then the lines for your agent, from its section below
```

Make it executable: `chmod +x .hostside/env/setup.sh`. [recipes.md](recipes.md)
has every key, and `hostside status` shows the most memory, disk and time you may
ask for. Put no key and no login in the script: they would be on the disk
of every sandbox made from it.

**3. Start it, run the agent, fetch the work.** The repository needs at least one
commit: `up` sends the commit you have checked out, on its branch, and prints the
sandbox's name.

```sh
hostside up
hostside run BOX -- claude -p "Add a test for parse() and commit it." --dangerously-skip-permissions
hostside git fetch BOX
git log HEAD..hostside/BOX
```

`BOX` is the name `up` printed. `hostside rm BOX` deletes the sandbox when you
are done with it. The other agents' run lines are below. Each one
lets the agent act without asking: nobody is there to answer, and the sandbox is
what holds it.

If the project needs packages, install them in `setup.sh`, or open the network
for a while with `hostside profile BOX deps-npm`. `hostside network BOX` shows
which hosts were asked for and refused, and how many model calls were made.

## Claude Code

In `setup.sh`:

```sh
npm install --cache /tmp/npm-cache --prefix /opt/agent --no-fund --no-audit @anthropic-ai/claude-code
rm -rf /tmp/npm-cache
ln -s /opt/agent/node_modules/.bin/claude /usr/local/bin/claude

mkdir -p /etc/claude-code
cat > /etc/claude-code/managed-settings.json <<'JSON'
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:18787/call/model.messages",
    "ANTHROPIC_API_KEY": "guest-dummy-key",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}
JSON
```

Run it:

```sh
hostside run BOX -- claude -p "TASK" --dangerously-skip-permissions
```

With another provider's model, name it: `--model glm-5.3-flash` is what was run
here. Claude Code then warned that it does not know the model, and worked. Runs
against Anthropic's own API were on 7 December, with an earlier version
([status.md](status.md)).

## opencode

In `setup.sh`. This is opencode's built-in `anthropic` provider with another
address, and that address ends in `/v1`. Put your own model's name in both places.

```sh
npm install --cache /tmp/npm-cache --prefix /opt/agent --no-fund --no-audit opencode-ai
rm -rf /tmp/npm-cache
ln -s /opt/agent/node_modules/.bin/opencode /usr/local/bin/opencode

mkdir -p /etc/opencode
cat > /etc/opencode/opencode.json <<'JSON'
{
  "$schema": "https://opencode.ai/config.json",
  "model": "anthropic/glm-5.3-flash",
  "autoupdate": false,
  "share": "disabled",
  "provider": {
    "anthropic": {
      "options": {
        "baseURL": "http://127.0.0.1:18787/call/model.messages/v1",
        "apiKey": "guest-dummy-key"
      },
      "models": { "glm-5.3-flash": {} }
    }
  }
}
JSON
```

Run it:

```sh
hostside run BOX -- opencode run --auto "TASK"
```

`hostside network BOX` shows `models.opencode.ai` refused: opencode asks for its list
of models at each start, and works without it.

## pi

In `setup.sh`, with your own model's name as the `id`:

```sh
npm install --cache /tmp/npm-cache --prefix /opt/agent --no-fund --no-audit @earendil-works/pi-coding-agent
rm -rf /tmp/npm-cache
ln -s /opt/agent/node_modules/.bin/pi /usr/local/bin/pi

install -d -o sandbox -g sandbox /home/sandbox/.pi /home/sandbox/.pi/agent
cat > /home/sandbox/.pi/agent/models.json <<'JSON'
{
  "providers": {
    "host": {
      "baseUrl": "http://127.0.0.1:18787/call/model.messages",
      "api": "anthropic-messages",
      "apiKey": "guest-dummy-key",
      "models": [{ "id": "glm-5.3-flash" }]
    }
  }
}
JSON
```

Run it:

```sh
hostside run BOX -- pi -p --model host/glm-5.3-flash "TASK"
```

`host` is the provider's name in that file.

## Codex

Codex was run signed in with a ChatGPT plan, so its login was in the sandbox
([what that means](#an-api-key-or-your-subscription)). Running it on an API key
through a capability has not been tried.

It needs a network profile with its vendor's hosts, in the broker's config:

```toml
[profiles.vendor-openai]
allow = ["chatgpt.com", "auth.openai.com", "ab.chatgpt.com", "api.openai.com"]
open_secs = 7200
```

A trusted client with no `profiles` list has it at once. Do not write a list for
it: that turns off the client's own hosts and own capabilities. For a client that
has a list, the operator adds the name there.

In `setup.sh`:

```sh
npm install --cache /tmp/npm-cache --prefix /opt/agent --no-fund --no-audit @openai/codex
rm -rf /tmp/npm-cache
ln -s /opt/agent/node_modules/.bin/codex /usr/local/bin/codex
```

Then sign in, in the sandbox. The command prints an address and a code for your
own browser:

```sh
hostside profile BOX vendor-openai
hostside run BOX -- codex login --device-auth
hostside run BOX -- codex exec "TASK"
```

On 11 December the login and a small task worked with version 0.162.1, its files
copied in by hand. The npm install was checked on 22 December with 0.179.0: it
installs, and `codex --version` answers. That version was not signed in. Codex
runs its tools through a second program, `codex-code-mode-host`. The npm package
has it; if you copy Codex in yourself, copy that too.

Do not save a sandbox as an environment after signing in: every sandbox made from
it would hold the login.

## agy

Google's agy was also run signed in inside the sandbox. **Its login asks for the
`cloud-platform` scope**, which covers every Google Cloud project the account can
reach. Whoever holds that login holds all of it, so use an account with no
projects that matter.

On 11 December, version 1.5.29 was copied in by hand, and signed in with
`agy login --no-browser` on a profile that allowed Google's sign-in and API hosts.
The login worked. The task was refused because the account's quota was spent. A
job runner on the author's machine has finished jobs with agy in sandboxes since
([status.md](status.md)). There is no tested recipe for it here yet.

## Tools for the agent

An agent that speaks MCP can use the sandbox's other capabilities as tools.
`hostside-cap-mcp`, in the image, offers them, except the model's and git's
([cap.md](cap.md#capabilities-as-mcp-tools-hostside-cap-mcp)). A remote MCP server
can be a capability itself, with its key on the host
([capabilities-file.md](capabilities-file.md#mcp-servers)).
