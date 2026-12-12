//! Named scopes (2026-12-06), end to end: a scope written once under
//! `[clients.<a>.scopes.<name>]` and named by a grant reaches the runner, and
//! `/v1`, as the table written on the grant would; `--check-config` shows
//! which grants take one, warns of one no grant uses, and refuses a name the
//! client does not have.

mod common;
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// A directory of this test's own, with its `config.toml`.
struct Cfg {
    dir: PathBuf,
    path: PathBuf,
}

impl Cfg {
    fn new(tag: &str) -> Cfg {
        let dir = std::env::temp_dir().join(format!("sbx-scopes-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        Cfg { dir, path }
    }

    /// The harness's config, with its paths under this directory.
    fn base(&self) -> String {
        base_config(
            self.dir.join("runner.sock").to_str().unwrap(),
            self.dir.to_str().unwrap(),
            1000,
        )
    }

    /// Written to the file, then `--check-config` on it: (exit code, stdout, stderr).
    fn check(&self, text: &str) -> (Option<i32>, String, String) {
        std::fs::write(&self.path, text).unwrap();
        check_config(&self.path)
    }

    fn shown(&self) -> String {
        self.path.display().to_string()
    }
}

impl Drop for Cfg {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `assistant` with a named scope three grants take and one none does;
/// `chatbot-a` with its scope written on the grant.
fn with_named_scopes(base: &str) -> String {
    format!(
        "{}\n\
         [clients.assistant.scopes.repo]\n\
         repos = [\"example-org/example-repo\"]\n\
         [clients.assistant.scopes.docs]\n\
         hosts = [\"docs.example.org\"]\n\
         [clients.assistant.grants.\"git.fetch\"]\n\
         scope = \"repo\"\n\
         [clients.assistant.grants.\"git.push\"]\n\
         scope = \"repo\"\n\
         limits = {{ rpm = 5 }}\n\
         [clients.assistant.grants.\"github.pr\"]\n\
         scope = \"repo\"\n\
         [clients.chatbot-a.grants.\"github.pr\"]\n\
         scope = {{ repos = [\"example-org/example-repo\"] }}\n",
        base.trim_end_matches('\n')
    )
}

/// The grants of `with_named_scopes`, as `--check-config` lists them.
const ASSISTANT_LINE: &str = "client assistant: grants git.fetch (scope repo), git.push (scope repo), github.pr (scope repo); none is given unless a create names it (no default_grant_set)";

#[test]
fn check_config_shows_which_grants_take_a_named_scope_and_warns_of_one_unused() {
    let c = Cfg::new("show");
    // Inline scopes alone (the config as it was): the grants line is printed,
    // and no scope is said on either stream.
    let (code, out, err) = c.check(&pr_config(&c.base(), false));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.is_empty(), "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("client ")).collect();
    assert_eq!(
        lines,
        ["client assistant: grants git.fetch, git.push, github.pr; none is given unless a create names it or the default_grant_set \"pr\" gives it (git.fetch, git.push, github.pr)"]
    );
    assert!(!out.contains("(scope "), "{out}");
    let (code, out, err) = c.check(&with_named_scopes(&c.base()));
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("client ")).collect();
    assert_eq!(
        lines,
        [
            ASSISTANT_LINE,
            "client chatbot-a: grants github.pr; none is given unless a create names it (no default_grant_set)",
        ]
    );
    // The scope no grant uses: a warning on stderr, behind the program's name,
    // with the file; stdout is the report alone.
    assert_eq!(
        err,
        format!("hostsided: WARNING: {}: client assistant: scope docs is not used by any grant\n", c.shown())
    );
    assert!(!out.contains("scope docs") && !out.contains("WARNING"), "{out}");
    // Once a grant takes it, nothing is said; and the line says which scope that grant takes.
    let used = with_named_scopes(&c.base()).replace(
        "[clients.assistant.grants.\"github.pr\"]\nscope = \"repo\"\n",
        "[clients.assistant.grants.\"github.pr\"]\nscope = \"docs\"\n",
    );
    assert_ne!(used, with_named_scopes(&c.base()));
    let (code, out, err) = c.check(&used);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.is_empty(), "{err}");
    assert!(out.contains("github.pr (scope docs)"), "{out}");
}

#[test]
fn check_config_refuses_an_unknown_or_bad_scope_name_one_line_each() {
    let c = Cfg::new("refuse");
    let p = c.shown();
    // assistant's grant names a scope it does not have; chatbot-a's names
    // assistant's, which is not its own. Two lines, each its own, and no warning.
    let text = with_named_scopes(&c.base())
        .replace(
            "[clients.assistant.grants.\"git.fetch\"]\nscope = \"repo\"\n",
            "[clients.assistant.grants.\"git.fetch\"]\nscope = \"nope\"\n",
        )
        .replace("scope = { repos = [\"example-org/example-repo\"] }", "scope = \"repo\"");
    let (code, out, err) = c.check(&text);
    assert_eq!(code, Some(1));
    assert!(out.is_empty(), "{out}");
    assert_eq!(
        err,
        format!(
            "hostsided: {p}: client assistant: grant \"git.fetch\" names scope \"nope\", which is not one of this client's scopes (it has: docs, repo)\n\
             hostsided: {p}: client chatbot-a: grant \"github.pr\" names scope \"repo\", which is not one of this client's scopes (it has none)\n"
        )
    );
    // A name under no rule, and a scope that is no table (a header makes a
    // table, so this one is a dotted key): refused the same way.
    let text = format!(
        "{}\n[clients.assistant.scopes.\"Bot Repo\"]\nrepos = [\"o/r\"]\n",
        c.base()
            .replacen("[clients.chatbot-b]\n", "[clients.chatbot-b]\nscopes.docs = \"o/r\"\n", 1)
            .trim_end_matches('\n')
    );
    assert!(text.contains("scopes.docs"), "the key went under chatbot-b");
    let (code, out, err) = c.check(&text);
    assert_eq!(code, Some(1));
    assert!(out.is_empty(), "{out}");
    assert_eq!(
        err,
        format!(
            "hostsided: {p}: client assistant: scope \"Bot Repo\" must match ^[a-z0-9][a-z0-9._-]{{0,63}}$\n\
             hostsided: {p}: client chatbot-b: scope \"docs\" must be a table/object\n"
        )
    );
}

/// `assistant`'s pull-request setup, its default set all three grants: the
/// scope written once and named (`named`), or on every grant.
fn pr_config(base: &str, named: bool) -> String {
    // The same table, as the keys of a `[scopes.bot]` table and as an inline one.
    let (table, inline) = (
        "repos = [\"example-org/example-repo\"]\nbranch_prefix = \"bot/\"",
        "repos = [\"example-org/example-repo\"], branch_prefix = \"bot/\"",
    );
    let scopes = if named {
        format!("[clients.assistant.scopes.bot]\n{table}\n")
    } else {
        String::new()
    };
    let grant = |cap: &str, extra: &str| {
        let scope = if named { "scope = \"bot\"".to_string() } else { format!("scope = {{ {inline} }}") };
        format!("[clients.assistant.grants.\"{cap}\"]\n{scope}\n{extra}\n")
    };
    let was = base.to_string();
    let base = base.replacen(
        "profiles.open = { mode = \"allow-all\" }\n",
        "profiles.open = { mode = \"allow-all\" }\ndefault_grant_set = \"pr\"\n",
        1,
    );
    assert_ne!(base, was, "the default set went under the client");
    format!(
        "{}\n{scopes}{}{}{}[clients.assistant.grant_sets]\npr = [\"git.fetch\", \"git.push\", \"github.pr\"]\nread = [\"git.fetch\"]\n",
        base.trim_end_matches('\n'),
        grant("git.fetch", ""),
        grant("git.push", "limits = { rpm = 5 }"),
        grant("github.pr", "egress = false"),
    )
}

/// What the runner holds for a sandbox: the grants it was registered with.
fn runner_grants(h: &H, name: &str) -> Option<Value> {
    h.fake.lock().unwrap().vms[&h.vm_id(name)].grants.clone()
}

#[tokio::test]
async fn the_runner_and_v1_see_a_named_scope_as_the_inline_table() {
    let want = json!({
        "git.fetch": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {}},
        "git.push": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {"rpm": 5}},
        "github.pr": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {}},
    });
    for named in [false, true] {
        let h = start_with(|s| pr_config(&s, named)).await;
        // The default set: all three, each with the table the name stands for.
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
        assert_eq!(r.status, 201, "named: {named}: {}", r.json());
        let v = r.json();
        assert_eq!(v["grants"], json!(["git.fetch", "git.push", "github.pr"]), "named: {named}");
        let all = v["name"].as_str().unwrap().to_string();
        assert_eq!(runner_grants(&h, &all), Some(want.clone()), "named: {named}");
        // A set by name, and a selection: the same objects, for the grants picked.
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grant_set": "read"}))).await;
        assert_eq!(r.status, 201, "named: {named}: {}", r.json());
        let read = r.json()["name"].as_str().unwrap().to_string();
        assert_eq!(runner_grants(&h, &read), Some(json!({"git.fetch": want["git.fetch"]})), "named: {named}");
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["github.pr"]}))).await;
        assert_eq!(r.status, 201, "named: {named}: {}", r.json());
        let pr = r.json()["name"].as_str().unwrap().to_string();
        assert_eq!(runner_grants(&h, &pr), Some(json!({"github.pr": want["github.pr"]})), "named: {named}");
        // A narrowing on a running session carries the same table.
        let r = h.call("assistant", "PUT", &sb(&all, "/grants"), Some(json!({"grants": ["git.push"]}))).await;
        assert_eq!(r.status, 200, "named: {named}: {}", r.json());
        assert_eq!(runner_grants(&h, &all), Some(json!({"git.push": want["git.push"]})), "named: {named}");
        // `/v1/status` lists the names alone: no scope, and no scope name.
        let s = h.call("assistant", "GET", "/v1/status", None).await.json();
        assert_eq!(s["grants"], json!(["git.fetch", "git.push", "github.pr"]), "named: {named}");
        assert_eq!(s["grant_sets"], json!({"pr": ["git.fetch", "git.push", "github.pr"], "read": ["git.fetch"]}), "named: {named}");
        assert_eq!(s["default_grant_set"], "pr", "named: {named}");
        assert!(!s.to_string().contains("example-org") && !s.to_string().contains("\"bot\""), "named: {named}: {s}");
    }
}

/// The same config through the binary: with the default set, the grants line
/// ends as it always did.
#[test]
fn check_config_of_the_default_set_setup_is_as_before() {
    let c = Cfg::new("default");
    for named in [false, true] {
        let (code, out, err) = c.check(&pr_config(&c.base(), named));
        assert_eq!(code, Some(0), "named: {named}: {err}");
        assert!(err.is_empty(), "named: {named}: {err}");
        let said = out.lines().find(|l| l.starts_with("client assistant: grants")).unwrap();
        let scopes = if named {
            "git.fetch (scope bot), git.push (scope bot), github.pr (scope bot)"
        } else {
            "git.fetch, git.push, github.pr"
        };
        assert_eq!(
            said,
            format!("client assistant: grants {scopes}; none is given unless a create names it or the default_grant_set \"pr\" gives it (git.fetch, git.push, github.pr)"),
            "named: {named}"
        );
    }
}
