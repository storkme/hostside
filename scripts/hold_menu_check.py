#!/usr/bin/env python3
"""Held stack: what the generated menus say, read as TOML and not as lines.

kvm_proof.sh rewrites the gateway's menu (and writes `dev`'s grants) with sed. A sed that matches nothing
exits 0, and the stack would then be on the stand-in's settings (allow_private, higher ceilings) with the
operator's words on top. This reads the two generated files after the rewrite and says `ok`, or `bad: ` and
the name of each field that is not what it should be, one line. It prints no value of the files; there is no
secret in either of them (a secret is a path of a file).

    hold_menu_check.py GATEWAY_TOML BROKER_TOML GH_WORD MODEL_WORD PREFIX REPOS
        [--gh APP_ID OWNER INSTALLATION_ID] [--model BASE PER_DAY] [--mcp-real BASE] [--session-max-ms MS] [--runner-toml PATH MAX_LIFETIME_SECS] [--profiles NAMES] [--file-profiles JSON] [--secret-env-allow NAMES] [--open-secs SECS] [--sizes MEM_MB DISK_MB] [--counts RUNNING KEPT] [--environments N] [--host-pr] [--protected-refs NAMES]

The six words are taken by position first, and only what follows them is read for the flags, one after the
other (each at most once, each with exactly its words: a malformed interleaving is an error), so that a prefix
that is itself "--gh" or "--model" (both are valid ref prefixes) is a prefix.

Always: the descriptions of git.fetch and github.pr end with GH_WORD, those of every capability on the
`model` upstream with MODEL_WORD, git.push's names PREFIX; every branch_prefix and github_pull_head_prefix
of the menu is PREFIX (ten of them); no capability on the `gh` upstream carries repos, tag_prefix or
allow_tags, allow_delete or protected_refs (the menu has none; with --protected-refs NAMES, HOSTSIDE_HOLD_PROTECTED_REFS: git.push, and it alone, carries
protected_refs, EXACTLY refs/heads/main, refs/heads/master and then the comma-separated NAMES, in that order: the switch adds to the gateway's
default and never drops it); every grant of the broker's `dev` that names a repository names EXACTLY REPOS (one repository, or several
separated by commas: the same list, in that order, on each) and no other, and
every branch prefix in a grant of `dev` is PREFIX. A grant's `scope` may be a name instead of a table (`scope = "repo-write"`,
the name of one of `dev`'s `[clients.dev.scopes.<name>]`): it is read as that table, and a name `dev` does not have is bad. Every
table under `dev`'s scopes holds only repos and branch_prefix, and those are REPOS and PREFIX (a stray key, or another value, is bad
and a table no grant names is bad). Each of the ten grants that name a repository is there, and its scope, resolved,
holds exactly repos (git.fetch) or exactly repos and branch_prefix (the other nine); dev's other grants have no `scope` key at all.
The sets `read` and `think` hold no git.push and no
writing github.pr grant, and `think` is there if and only if `agent` is. The gateway's host callers ([host_callers.<name>], the name since 2026-12-06; the old `agents` is refused here) are `dev` alone,
holding jira.mcp alone, with no scope
(with --host-pr, HOSTSIDE_HOLD_HOST_PR=1: jira.mcp, with no scope, and github.pr, and no other; github.pr's grant is a scope
and nothing else, repos EXACTLY REPOS and branch_prefix PREFIX, and is the very grant the broker's `dev` has for github.pr, with
its scope name, if it has one, read as the table it names). The
key files the upstreams name are the three paths of /etc/hostside-gateway/keys (app.pem, model.key, mcp.token).
The upstream `mcp` is written whole by kvm_proof.sh, not rewritten. The upstream's auth is bearer_file whatever the mode. Without --mcp-real (the stand-in), jira.mcp's
description ends with "Upstream: the stack's stand-in."; with it, upstreams.mcp has that base, no allow_private
and no ca_file, and jira.mcp's description ends with "Upstream: a service (HOSTSIDE_HOLD_MCP_BASE).".
Every capability on the model upstream has the template's body_max_bytes and response_max_bytes (4 MiB for
model.messages, 64 KiB for model.count_tokens).
Without --session-max-ms, clients.dev.timeout_max_ms must be 1800000; with it, that number; extend_max_ms must be 300000 either way.
With --open-secs SECS: the deps-* profiles also carry open_secs = SECS and github does not.
With --profiles NAMES (comma list, "" for none): [clients.dev] has profiles = [names] and the top-level [profiles.<name>] tables hold exactly those hosts, with
the closed set's hosts (github: github.com; deps-npm: registry.npmjs.org; deps-rust: index.crates.io, static.crates.io; deps-py:
pypi.org, files.pythonhosted.org) and no other profile.
With --file-profiles JSON (HOSTSIDE_HOLD_FILE_PROFILES: the profiles of HOSTSIDE_HOLD_PROFILES_FILE as the host checked them, the file
itself never read here): each name of --profiles that is not of the closed set is taken from that JSON and must be in dev's profiles with EXACTLY the file's allow list and, only if the file
gives one, its open_secs, and nothing else in it (--open-secs does not apply to it, whatever its name). Names of the closed set are as above.
With --secret-env-allow NAMES (comma list): clients.dev.secret_env_allow is EXACTLY those names, in that order. Without the flag it must be absent.
No other client has a secret_env_allow either. Only field names are printed, never a value of the files.
With --runner-toml PATH SECS: the runner's [limits] max_lifetime_secs is SECS, and dev's timeout_max_ms is no more than it.
With --gh: the descriptions of git.fetch and github.pr say "Repositories: a, b." before GH_WORD; [upstreams.gh] has exactly that app_id and that one installation, and none of api_base, git_base,
allow_private, ca_file.
With --model: [upstreams.model] has that base, header_file auth with header x-api-key, timeout_secs 120 and no
allow_private, and both model capabilities' ceilings carry per_day = PER_DAY, per_minute = 20, concurrent = 2.
"""
import json
import sys
import tomllib


def resolved_grant(dev, name):
    """dev's grant `name` with its scope read as a table: a scope written as a name is the table of that name in
    dev's scopes (the broker's rule, so the other keys of the grant are as they are). None when there is no such
    grant, or its scope names a scope dev does not have."""
    g = dev.get("grants", {}).get(name)
    if not isinstance(g, dict):
        return None
    s = g.get("scope", {})
    if isinstance(s, str):
        scopes = dev.get("scopes", {})
        if not isinstance(scopes, dict) or s not in scopes:
            return None
        return dict(g, scope=scopes[s])
    return g


# The grants of dev that name a repository, and the keys each one's scope holds, exactly: git.fetch refuses a
# branch_prefix; every other one has the prefix. dev's other grants (tools.mcp, the model's) have no scope.
DEV_REPO_GRANTS = {"git.fetch": {"repos"}} | {g: {"repos", "branch_prefix"} for g in (
    "git.push", "github.pr", "github.pr.read", "github.pr.reviews", "github.pr.review-comments",
    "github.pr.comments", "github.pr.comment", "github.pr.close", "github.pr.update")}


def dev_scope_bad(dev, repos, prefix):
    """The names of what is wrong with dev's scope tables and grants (not with the gateway): each table under
    dev's scopes holds only repos and branch_prefix, as given, and is named by a grant; each of the ten grants that
    name a repository is there, and its scope (resolved) holds exactly the keys DEV_REPO_GRANTS says, as given;
    every other grant has no scope."""
    bad = []
    scopes = dev.get("scopes", {})
    if not isinstance(scopes, dict):
        return ["clients.dev.scopes (a table of tables)"]
    for name, table in scopes.items():
        if not isinstance(table, dict):
            bad.append(f"clients.dev.scopes.{name} (a table)")
            continue
        for key in table:
            if key not in ("repos", "branch_prefix"):
                bad.append(f"clients.dev.scopes.{name}.{key} (not one this check knows)")
        if "repos" in table and table["repos"] != repos:
            bad.append(f"clients.dev.scopes.{name}.repos (exactly the list given)")
        if "branch_prefix" in table and table["branch_prefix"] != prefix:
            bad.append(f"clients.dev.scopes.{name}.branch_prefix")
    grants = dev.get("grants", {})
    used = set()
    for name in grants:
        g = grants[name]
        if isinstance(g, dict) and isinstance(g.get("scope"), str):
            used.add(g["scope"])
        r = resolved_grant(dev, name)
        if r is None:
            bad.append(f"clients.dev.grants.{name}.scope (a table, or the name of one of dev's scopes)")
            continue
        scope = r.get("scope", {})
        if not isinstance(scope, dict):
            bad.append(f"clients.dev.grants.{name}.scope (a table)")
            continue
        want = DEV_REPO_GRANTS.get(name, set())
        if not want and isinstance(g, dict) and "scope" in g:
            bad.append(f"clients.dev.grants.{name}.scope (must be absent)")
        elif set(scope) != want:
            bad.append(f"clients.dev.grants.{name}.scope (keys: exactly {', '.join(sorted(want)) or 'none'})")
        if "repos" in scope and scope["repos"] != repos:
            bad.append(f"clients.dev.grants.{name}.scope.repos (exactly the list given)")
        if "branch_prefix" in scope and scope["branch_prefix"] != prefix:
            bad.append(f"clients.dev.grants.{name}.scope.branch_prefix")
    for name in DEV_REPO_GRANTS:
        if name not in grants:
            bad.append(f"clients.dev.grants.{name} (must be there)")
    for name in scopes:
        if name not in used:
            bad.append(f"clients.dev.scopes.{name} (named by no grant)")
    return bad


def main(argv):
    gw_path, br_path, gh_word, model_word, prefix, repos = argv[:6]
    repos = repos.split(",")
    # The flags, one after the other, each at most once, each with exactly its words; anything else is an error.
    gh = model = mcp_real = None
    rest = list(argv[6:])
    arity = {"--gh": 3, "--model": 2, "--mcp-real": 1, "--session-max-ms": 1, "--runner-toml": 2, "--profiles": 1, "--file-profiles": 1, "--secret-env-allow": 1, "--open-secs": 1, "--sizes": 2, "--counts": 2, "--environments": 1, "--host-pr": 0, "--protected-refs": 1}
    seen = {}
    while rest:
        flag = rest.pop(0)
        if flag not in arity or flag in seen or len(rest) < arity[flag] or any(w in arity for w in rest[:arity[flag]]):
            raise ValueError("arguments")
        seen[flag] = rest[:arity[flag]]
        del rest[:arity[flag]]
    gh, model, mcp_real = seen.get("--gh"), seen.get("--model"), seen.get("--mcp-real")
    session_ms = seen.get("--session-max-ms", ["1800000"])[0]
    runner = seen.get("--runner-toml")
    asked = [n for n in seen.get("--profiles", [""])[0].split(",") if n]
    open_secs = seen.get("--open-secs", [""])[0]
    file_profiles = seen.get("--file-profiles", [None])[0]
    secret_env = [n for n in seen["--secret-env-allow"][0].split(",") if n] if "--secret-env-allow" in seen else None
    mem_max, disk_max = seen.get("--sizes", ["", ""])
    run_max, kept_max = seen.get("--counts", ["", ""])
    running, kept = int(run_max or 2), int(kept_max or 2)
    # HOSTSIDE_HOLD_ENVIRONMENTS_MAX: how many environments dev may keep; "" is the switch not set (dev has no environments_max and its
    # workspaces_max is as it was).
    env_max = seen.get("--environments", [""])[0]
    envs = int(env_max or 0)
    host_pr = "--host-pr" in seen
    # HOSTSIDE_HOLD_PROTECTED_REFS: what git.push must carry as protected_refs, the gateway's default two and then the names
    # given (said here and not taken from kvm_proof.sh's word, so that a list without main fails); None when the switch is not set.
    protected = ["refs/heads/main", "refs/heads/master"] + seen["--protected-refs"][0].split(",") if "--protected-refs" in seen else None
    with open(gw_path, "rb") as f:
        gw = tomllib.load(f)
    with open(br_path, "rb") as f:
        br = tomllib.load(f)
    bad = []
    dev = br.get("clients", {}).get("dev", {})

    def need(name, cond):
        if not cond:
            bad.append(name)

    ups = gw.get("upstreams", {})
    caps = gw.get("capabilities", {})

    def desc(cap):
        d = caps.get(cap, {}).get("description")
        return d if isinstance(d, str) else ""

    for cap in ("git.fetch", "github.pr"):
        need(f"capabilities.{cap}.description", desc(cap).endswith(" " + gh_word))
    model_caps = [n for n, c in caps.items() if c.get("upstream") == "model"]
    for cap in ("model.messages", "model.count_tokens"):
        need(f"capabilities.{cap} (on the model upstream)", cap in model_caps)
    for cap in model_caps:
        need(f"capabilities.{cap}.description", desc(cap).endswith(" " + model_word))
    for cap, c in caps.items():
        if c.get("upstream") == "gh":
            for key in ("repos", "tag_prefix", "allow_tags", "allow_delete", "protected_refs"):
                if key == "protected_refs" and cap == "git.push" and protected is not None:
                    need("capabilities.git.push.protected_refs (exactly refs/heads/main, refs/heads/master, then the names given)", c.get(key) == protected)
                else:
                    need(f"capabilities.{cap}.{key} (must be absent)", key not in c)
    keys = "/etc/hostside-gateway/keys/"
    need("upstreams.gh.private_key_file", ups.get("gh", {}).get("private_key_file") == keys + "app.pem")
    need("upstreams.model.auth.file", ups.get("model", {}).get("auth", {}).get("file") == keys + "model.key")
    need("upstreams.mcp.auth.file", ups.get("mcp", {}).get("auth", {}).get("file") == keys + "mcp.token")
    mcp = ups.get("mcp", {})
    need("upstreams.mcp.auth.kind", mcp.get("auth", {}).get("kind") == "bearer_file")
    if mcp_real is not None:
        need("upstreams.mcp.base", mcp.get("base") == mcp_real[0])
        need("upstreams.mcp.allow_private (must be absent)", "allow_private" not in mcp)
        need("upstreams.mcp.ca_file (must be absent)", "ca_file" not in mcp)
        need("capabilities.jira.mcp.description", desc("jira.mcp").endswith(" Upstream: a service (HOSTSIDE_HOLD_MCP_BASE)."))
    else:
        need("capabilities.jira.mcp.description", desc("jira.mcp").endswith(" Upstream: the stack's stand-in."))
    limits = {"model.messages": (4194304, 4194304), "model.count_tokens": (65536, 65536)}
    for cap in model_caps:  # a capability the template does not have has no expected limits: it fails
        c = caps.get(cap, {}).get("ceiling", {})
        body, resp = limits.get(cap, (None, None))
        need(f"capabilities.{cap}.ceiling.body_max_bytes", body is not None and c.get("body_max_bytes") == body)
        need(f"capabilities.{cap}.ceiling.response_max_bytes", resp is not None and c.get("response_max_bytes") == resp)
    # The gateway's host callers, under the name since 2026-12-06: the old one, `agents`, would be read with a warning.
    need("agents (the gateway's: must be absent, host_callers is the name)", "agents" not in gw)
    gw_callers = gw.get("host_callers", {})
    need("host_callers (the gateway's host callers are dev alone)", list(gw_callers) == ["dev"])
    gw_grants = gw_callers.get("dev", {}).get("grants", {})
    if host_pr:
        # HOSTSIDE_HOLD_HOST_PR=1: the host caller may also open a pull request, and nothing else of the code host. Its grant
        # is a scope alone (no limits of its own), the list and the prefix given, and the one the broker's dev has.
        need("host_callers.dev.grants (the gateway's, with --host-pr: jira.mcp and github.pr, no other)", sorted(gw_grants) == ["github.pr", "jira.mcp"])
        need("host_callers.dev.grants.jira.mcp (the gateway's: no scope)", not (isinstance(gw_grants.get("jira.mcp"), dict) and "scope" in gw_grants["jira.mcp"]))
        need("host_callers.dev.grants.github.pr (the gateway's: a scope alone, exactly the list given and the prefix)",
             gw_grants.get("github.pr") == {"scope": {"repos": repos, "branch_prefix": prefix}})
        need("host_callers.dev.grants.github.pr (the gateway's is the broker's dev's, its scope name read as the table)",
             "github.pr" in gw_grants and gw_grants["github.pr"] == resolved_grant(dev, "github.pr"))
    else:
        need("host_callers.dev.grants (the gateway's: jira.mcp alone)", list(gw_grants) == ["jira.mcp"])
        for name, g in gw_grants.items():
            need(f"host_callers.dev.grants.{name} (the gateway's: no scope)", not (isinstance(g, dict) and "scope" in g))
    need("capabilities.git.push.description", desc("git.push") == f"Push a branch under {prefix}")
    n = 0
    for name, cap in caps.items():
        for key in ("branch_prefix", "github_pull_head_prefix"):
            if key in cap:
                n += 1
                need(f"capabilities.{name}.{key}", cap[key] == prefix)
    need("capabilities.*.branch_prefix (count of ten)", n == 10)

    if gh is not None:
        app_id, owner, inst = gh
        up = ups.get("gh", {})
        need("upstreams.gh.app_id", up.get("app_id") == int(app_id))
        need("upstreams.gh.installations", up.get("installations") == {owner: int(inst)})
        for cap in ("git.fetch", "github.pr"):
            need(f"capabilities.{cap}.description (the repositories)", desc(cap).endswith(" Repositories: " + ", ".join(repos) + ". " + gh_word))
        for key in ("api_base", "git_base", "allow_private", "ca_file"):
            need(f"upstreams.gh.{key} (must be absent)", key not in up)

    if model is not None:
        base, per_day = model
        up = ups.get("model", {})
        need("upstreams.model.base", up.get("base") == base)
        need("upstreams.model.allow_private (must be absent)", "allow_private" not in up)
        need("upstreams.model.ca_file (must be absent)", "ca_file" not in up)
        auth = up.get("auth", {})
        need("upstreams.model.auth", auth.get("kind") == "header_file" and auth.get("header") == "x-api-key")
        need("upstreams.model.timeout_secs", up.get("timeout_secs") == 120)
        for cap in model_caps:
            c = caps.get(cap, {}).get("ceiling", {})
            need(f"capabilities.{cap}.ceiling.per_day", c.get("per_day") == int(per_day))
            need(f"capabilities.{cap}.ceiling.per_minute", c.get("per_minute") == 20)
            need(f"capabilities.{cap}.ceiling.concurrent", c.get("concurrent") == 2)

    if runner:
        with open(runner[0], "rb") as f:
            lifetime = tomllib.load(f).get("limits", {}).get("max_lifetime_secs")
        need("runner limits.max_lifetime_secs (what the start pinned)", str(lifetime) == runner[1])
        need("clients.dev.timeout_max_ms (inside the runner's max_lifetime_secs)",
             isinstance(lifetime, int) and int(session_ms) <= lifetime * 1000)
    sets = dev.get("grant_sets", {})
    table = {"github": ["github.com"], "deps-npm": ["registry.npmjs.org"],
             "deps-rust": ["index.crates.io", "static.crates.io"], "deps-py": ["pypi.org", "files.pythonhosted.org"]}
    have = br.get("profiles", {})
    listed = dev.get("profiles", [])
    need("clients.dev.profiles (exactly the names asked)", isinstance(listed, list) and sorted(listed) == sorted(asked))
    need("profiles (exactly the names asked)", isinstance(have, dict) and sorted(have) == sorted(asked))
    from_file = {}
    if file_profiles is not None:
        from_file = json.loads(file_profiles)
    for n in asked:
        if n in table:
            want = {"allow": table[n], "open_secs": int(open_secs)} if open_secs and n.startswith("deps-") else {"allow": table[n]}
        elif n in from_file and isinstance(from_file[n], dict):
            want = {k: from_file[n][k] for k in ("allow", "open_secs") if k in from_file[n]}
        else:
            want = None
        need(f"profiles.{n} (exactly its hosts, and nothing else in it)", want is not None and have.get(n) == want)
    # HOSTSIDE_HOLD_SECRET_ENV_ALLOW: dev's list is exactly the names given, in order; without the switch there is none (and no other client has one).
    need("clients.dev.secret_env_allow (exactly the names asked, in order)" if secret_env is not None else "clients.dev.secret_env_allow (must be absent)",
         dev.get("secret_env_allow") == secret_env if secret_env is not None else "secret_env_allow" not in dev)
    for other, oa in br.get("clients", {}).items():
        if other != "dev" and isinstance(oa, dict) and "secret_env_allow" in oa:
            need(f"clients.{other}.secret_env_allow (no other client has one)", False)
    # Counts: how many of dev's sandboxes run at once and how many it keeps are what was asked, or 2 and 2.
    # (The broker's keys are those of 2026-12-06: budgets, widen, _mib; kvm_proof.sh writes no old name, so the broker says no warning.)
    need("budgets.dev.max_running (what HOSTSIDE_HOLD_RUNNING_MAX asked, or 2)",
         br.get("budgets", {}).get("dev", {}).get("max_running") == running)
    need("clients.dev.max_persistent (what HOSTSIDE_HOLD_KEPT_MAX asked, or 2)", dev.get("max_persistent") == kept)
    need("clients.dev.workspaces_max (kept + running + environments)", dev.get("workspaces_max") == kept + running + envs)
    need("clients.dev.environments_max (what HOSTSIDE_HOLD_ENVIRONMENTS_MAX asked, or not set)",
         (dev.get("environments_max") == envs) if env_max else ("environments_max" not in dev))
    # Sizes: dev's ceilings are what was asked, or absent (the broker's own defaults); the runner follows only when asked.
    need("clients.dev.mem_mib_max (what HOSTSIDE_HOLD_MEM_MB_MAX asked, or not set)",
         (dev.get("mem_mib_max") == int(mem_max)) if mem_max else ("mem_mib_max" not in dev and "mem_mb_max" not in dev))
    need("clients.dev.disk_mib_max (what HOSTSIDE_HOLD_DISK_MB_MAX asked, or not set)",
         (dev.get("disk_mib_max") == int(disk_max)) if disk_max else ("disk_mib_max" not in dev and "disk_mb_max" not in dev))
    if runner:
        with open(runner[0], "rb") as f:
            lim = tomllib.load(f).get("limits", {})
        want = {"mem_budget_mib": 3072}
        if mem_max or run_max:
            want["mem_budget_mib"] = max(3072, running * (int(mem_max or 1024) + 224))
        if mem_max and int(mem_max) > 2048:
            want["mem_mib_max"] = int(mem_max)
        if disk_max and int(disk_max) > 16384:
            want["disk_mib_max"] = int(disk_max)
        if disk_max or run_max or kept_max or env_max:
            disks = ((kept + running + envs) * int(disk_max or 4096) + 10240) * 1048576
            if disks > 107374182400:
                want["disks_max_bytes"] = disks
        for k in ("mem_budget_mib", "mem_mib_max", "disk_mib_max", "disks_max_bytes"):
            need(f"runner limits.{k} (what the sizes need: {want.get(k, 'not set')})", lim.get(k) == want.get(k))
    need("clients.dev.widen (own-profiles)", dev.get("widen") == "own-profiles")
    need("no old key name in the broker's config (the broker would warn)",
         not ({"cap_groups"} & br.keys()) and all(not ({"cap_group", "switch", "mem_mb_max", "mem_mb_default", "disk_mb_max", "disk_mb_default"} & a.keys())
                                                       for a in br.get("clients", {}).values() if isinstance(a, dict)))
    for other, oa in br.get("clients", {}).items():
        if other != "dev" and isinstance(oa, dict) and oa.get("profiles"):
            need(f"clients.{other}.profiles (no other client has a named profile)", False)
    need("clients.dev.timeout_max_ms (what HOSTSIDE_HOLD_SESSION_MAX_SECS asked)", str(dev.get("timeout_max_ms")) == session_ms)
    need("clients.dev.extend_max_ms (stays 300000)", dev.get("extend_max_ms") == 300000)
    writes = {"git.push", "github.pr", "github.pr.comment", "github.pr.close", "github.pr.update"}
    for sname in ("read", "think"):
        lst = sets.get(sname)
        if lst is not None:
            need(f"clients.dev.grant_sets.{sname} (no git.push, no github.pr, .comment, .close or .update)",
                 isinstance(lst, list) and not (set(lst) & writes))
    need("clients.dev.grant_sets.read (must be there)", "read" in sets)
    need("clients.dev.grant_sets (think if and only if agent)", ("think" in sets) == ("agent" in sets))
    bad.extend(dev_scope_bad(dev, repos, prefix))
    print("ok" if not bad else "bad: " + ", ".join(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # a file that is not TOML, a missing table: said by its type, never by a value
        print("bad: could not read the files (" + type(e).__name__ + ")")
        sys.exit(1)
