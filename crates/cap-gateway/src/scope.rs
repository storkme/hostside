//! What a grant's scope means, for the kinds where the gateway itself
//! enforces it (proposal 0005, `R-18a`, `R-19`, `K-24`, `Q-44`).
//!
//! A `backend` capability's scope is the tool's to read: the gateway
//! forwards it and enforces none of it (`K-26`). For `http_route` and the
//! `git_*` kinds there is no tool, so the scope is enforced here, and a key
//! the gateway does not know is refused when the grant is registered: a
//! misspelt constraint is an error, never a constraint that is silently off.
//!
//! **Repositories.** `repos` lists what a grant reaches, each entry
//! `owner/repo` or, in that one form, a whole owner: `owner/*` (`Q-44`). No
//! other pattern exists. Names are compared lowercased, as the code host
//! compares them. A menu entry may carry its own `repos` as a ceiling
//! (`K-24`): a grant's entry must be inside it, and a whole owner is inside
//! only the same whole owner.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::config::GrantError;
use crate::gitpkt::PushPolicy;

/// The most entries a `repos` list or a placeholder's list may hold.
pub const LIST_MAX: usize = 256;

/// Whether `s` may be an owner, a repository, or a placeholder's value:
/// one path segment of `[A-Za-z0-9._-]`, 1 to 128 bytes, not `.` or `..`
/// (`H-17`).
pub fn valid_segment(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A repository's name as it is compared and sent on: lowercased, with at
/// most one trailing `.git` taken off. `None` if nothing is left, or it is
/// not a segment.
pub fn repo_name(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let name = lower.strip_suffix(".git").unwrap_or(&lower);
    valid_segment(name).then(|| name.to_string())
}

pub fn owner_name(raw: &str) -> Option<String> {
    valid_segment(raw).then(|| raw.to_ascii_lowercase())
}

/// One entry of a `repos` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPat {
    pub owner: String,
    /// `None`: every repository of the owner (`owner/*`).
    pub repo: Option<String>,
}

impl RepoPat {
    pub fn parse(s: &str) -> Option<RepoPat> {
        let (owner, repo) = s.split_once('/')?;
        let owner = owner_name(owner)?;
        if repo == "*" {
            return Some(RepoPat { owner, repo: None });
        }
        Some(RepoPat { owner, repo: Some(repo_name(repo)?) })
    }

    fn allows(&self, owner: &str, repo: &str) -> bool {
        self.owner == owner && self.repo.as_deref().is_none_or(|r| r == repo)
    }

    /// Whether everything `inner` reaches, this reaches.
    fn covers(&self, inner: &RepoPat) -> bool {
        self.owner == inner.owner && (self.repo.is_none() || self.repo == inner.repo)
    }
}

/// A `repos` list, parsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoSet(pub Vec<RepoPat>);

impl RepoSet {
    /// From config or a grant: a non-empty list of strings, each an entry.
    pub fn parse<S: AsRef<str>>(list: &[S]) -> Option<RepoSet> {
        if list.is_empty() || list.len() > LIST_MAX {
            return None;
        }
        list.iter().map(|s| RepoPat::parse(s.as_ref())).collect::<Option<Vec<_>>>().map(RepoSet)
    }

    fn from_value(v: &Value) -> Option<RepoSet> {
        let strings: Vec<&str> = v.as_array()?.iter().map(|x| x.as_str()).collect::<Option<_>>()?;
        RepoSet::parse(&strings)
    }

    /// `owner` and `repo` as [`owner_name`] and [`repo_name`] give them.
    pub fn allows(&self, owner: &str, repo: &str) -> bool {
        self.0.iter().any(|p| p.allows(owner, repo))
    }

    pub fn within(&self, ceiling: &RepoSet) -> bool {
        self.0.iter().all(|mine| ceiling.0.iter().any(|c| c.covers(mine)))
    }

    pub fn owners(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|p| p.owner.as_str())
    }
}

/// What the gateway enforces of a grant's scope, parsed once when the grant
/// is registered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Rules {
    /// Nothing: the scope is a tool's to read (`backend`).
    #[default]
    Free,
    Route {
        repos: Option<RepoSet>,
        /// A placeholder's name to the values it may take.
        placeholders: BTreeMap<String, Vec<String>>,
        /// For a capability with `github_pull_head_prefix`: that prefix, or
        /// this grant's narrower one. The head branches that make a pull
        /// request this grant's own (proposal 0006, `R-22`).
        head_prefix: Option<String>,
    },
    Git {
        repos: RepoSet,
        /// For `git_push`: the menu's policy with this grant's tightening.
        push: Option<PushPolicy>,
    },
}

fn strings(v: &Value) -> Option<Vec<String>> {
    let list = v.as_array()?;
    if list.is_empty() || list.len() > LIST_MAX {
        return None;
    }
    list.iter().map(|x| x.as_str().map(str::to_string)).collect()
}

fn repos_of(scope: &serde_json::Map<String, Value>, required: bool, ceiling: Option<&RepoSet>) -> Result<Option<RepoSet>, GrantError> {
    let Some(raw) = scope.get("repos") else {
        return if required { Err(GrantError::BadScope) } else { Ok(None) };
    };
    let set = RepoSet::from_value(raw).ok_or(GrantError::BadScope)?;
    if ceiling.is_some_and(|c| !set.within(c)) {
        return Err(GrantError::OverCeiling);
    }
    Ok(Some(set))
}

/// An `http_route` grant's scope: `repos`, and a list per placeholder. The
/// constraints present all hold together. `repo_scoped`: the capability
/// names a repository (it has a `github_repo_placeholder`), and then a
/// grant must say which. One that names none takes no `repos`: no call to
/// it could be held to the list, and a rule nothing enforces is refused
/// here like a key that is misspelt.
///
/// `menu_head_prefix`: the capability's `github_pull_head_prefix`. With
/// one, a grant may carry `branch_prefix`, the key a push's grant narrows
/// its branches by, and it only narrows: so one scope serves an agent's
/// push and its routes. Without one the key is refused like any other the
/// capability does not know.
pub fn route_rules(scope: &Value, placeholders: &[String], repo_scoped: bool, ceiling: Option<&RepoSet>, menu_head_prefix: Option<&str>) -> Result<Rules, GrantError> {
    let scope = scope.as_object().ok_or(GrantError::BadScope)?;
    if !repo_scoped && scope.contains_key("repos") {
        return Err(GrantError::BadScope);
    }
    let repos = repos_of(scope, repo_scoped, ceiling)?;
    let head_prefix = match menu_head_prefix {
        Some(menu) => narrowed(&Some(menu.to_string()), scope.get("branch_prefix"))?,
        None => None,
    };
    let mut lists = BTreeMap::new();
    for (key, value) in scope {
        if key == "repos" || (key == "branch_prefix" && menu_head_prefix.is_some()) {
            continue;
        }
        if !placeholders.iter().any(|p| p == key) {
            return Err(GrantError::BadScope);
        }
        let values = strings(value).ok_or(GrantError::BadScope)?;
        if !values.iter().all(|v| valid_segment(v)) {
            return Err(GrantError::BadScope);
        }
        lists.insert(key.clone(), values);
    }
    Ok(Rules::Route { repos, placeholders: lists, head_prefix })
}

/// A branch or tag prefix: what may follow `refs/heads/` or `refs/tags/`.
pub fn valid_ref_prefix(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        && !s.starts_with('/')
        && !s.contains("//")
        && !s.contains("..")
        && !s.split('/').any(|c| c.starts_with('.') || c.ends_with(".lock"))
}

/// A grant may narrow a prefix and never widen it: with a menu prefix, the
/// grant's must begin with it.
fn narrowed(menu: &Option<String>, grant: Option<&Value>) -> Result<Option<String>, GrantError> {
    let Some(v) = grant else { return Ok(menu.clone()) };
    let s = v.as_str().filter(|s| valid_ref_prefix(s)).ok_or(GrantError::BadScope)?;
    if menu.as_deref().is_some_and(|m| !s.starts_with(m)) {
        return Err(GrantError::OverCeiling);
    }
    Ok(Some(s.to_string()))
}

/// A grant may turn a permission off and never on.
fn allowed(menu: bool, grant: Option<&Value>) -> Result<bool, GrantError> {
    match grant {
        None => Ok(menu),
        Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) if menu => Ok(true),
        Some(Value::Bool(true)) => Err(GrantError::OverCeiling),
        Some(_) => Err(GrantError::BadScope),
    }
}

/// A `git_fetch` or `git_push` grant's scope. `repos` is required. For a
/// push (`menu` is its policy) a grant may also carry `branch_prefix`,
/// `tag_prefix`, `allow_tags`, `allow_delete`, `allow_update_existing` and
/// `protected_refs`, each of which only tightens (`H-18`).
pub fn git_rules(scope: &Value, menu: Option<&PushPolicy>, ceiling: Option<&RepoSet>) -> Result<Rules, GrantError> {
    let scope = scope.as_object().ok_or(GrantError::BadScope)?;
    let repos = repos_of(scope, true, ceiling)?.ok_or(GrantError::BadScope)?;
    const PUSH_KEYS: [&str; 6] = ["branch_prefix", "tag_prefix", "allow_tags", "allow_delete", "allow_update_existing", "protected_refs"];
    for key in scope.keys() {
        if key != "repos" && !(menu.is_some() && PUSH_KEYS.contains(&key.as_str())) {
            return Err(GrantError::BadScope);
        }
    }
    let Some(menu) = menu else {
        return Ok(Rules::Git { repos, push: None });
    };
    let mut protected_refs = menu.protected_refs.clone();
    if let Some(v) = scope.get("protected_refs") {
        for r in strings(v).ok_or(GrantError::BadScope)? {
            if !crate::gitpkt::check_ref_format(&r) {
                return Err(GrantError::BadScope);
            }
            if !protected_refs.contains(&r) {
                protected_refs.push(r);
            }
        }
    }
    let push = PushPolicy {
        branch_prefix: narrowed(&menu.branch_prefix, scope.get("branch_prefix"))?,
        allow_tags: allowed(menu.allow_tags, scope.get("allow_tags"))?,
        tag_prefix: narrowed(&menu.tag_prefix, scope.get("tag_prefix"))?,
        allow_delete: allowed(menu.allow_delete, scope.get("allow_delete"))?,
        allow_update_existing: allowed(menu.allow_update_existing, scope.get("allow_update_existing"))?,
        protected_refs,
    };
    // As the menu's own rule: a grant that keeps deletes and turns off updates
    // would still move refs (delete, then create), so it is refused.
    if push.allow_delete && !push.allow_update_existing {
        return Err(GrantError::BadScope);
    }
    Ok(Rules::Git { repos, push: Some(push) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(list: &[&str]) -> RepoSet {
        RepoSet::parse(list).unwrap()
    }

    #[test]
    fn a_repository_is_named_one_way() {
        assert_eq!(repo_name("Example-Repo.git").as_deref(), Some("example-repo"));
        assert_eq!(repo_name("a.git.git").as_deref(), Some("a.git"), "one .git, no more");
        for bad in [".git", "", ".", "..", "a/b", "a b", "a%2fb", "*"] {
            assert_eq!(repo_name(bad), None, "{bad:?}");
        }
        assert_eq!(owner_name("Example-Org").as_deref(), Some("example-org"));
    }

    #[test]
    fn a_whole_owner_is_one_form_and_no_other_pattern() {
        assert_eq!(RepoPat::parse("Example-Org/*"), Some(RepoPat { owner: "example-org".into(), repo: None }));
        for bad in ["*/*", "*/repo", "example-org/re*", "example-org/**", "example-org", "example-org/a/b", "/repo", "example-org/"] {
            assert_eq!(RepoPat::parse(bad), None, "{bad:?}");
        }
        let s = set(&["example-org/one", "other/*"]);
        assert!(s.allows("example-org", "one"));
        assert!(!s.allows("example-org", "two"));
        assert!(s.allows("other", "anything"));
        assert!(!s.allows("another", "one"));
        assert!(RepoSet::parse::<&str>(&[]).is_none(), "an empty list reaches nothing, and is refused rather than read so");
    }

    #[test]
    fn a_ceiling_holds_a_grant_and_a_whole_owner_only_under_the_same() {
        let named = set(&["example-org/one", "example-org/two"]);
        let whole = set(&["example-org/*"]);
        assert!(set(&["example-org/one"]).within(&named));
        assert!(!set(&["example-org/three"]).within(&named));
        assert!(!set(&["example-org/*"]).within(&named), "named repositories admit no whole owner");
        assert!(set(&["example-org/*"]).within(&whole));
        assert!(set(&["example-org/anything"]).within(&whole));
        assert!(!set(&["other/one"]).within(&whole));
    }

    #[test]
    fn a_routes_scope_is_repos_and_placeholders_and_nothing_misspelt() {
        let names = vec!["owner".to_string(), "repo".to_string(), "number".to_string()];
        let rules = route_rules(&json!({"repos": ["example-org/one"], "number": ["1", "2"]}), &names, true, None, None).unwrap();
        let Rules::Route { repos, placeholders, head_prefix } = rules else { panic!() };
        assert_eq!(head_prefix, None);
        assert!(repos.unwrap().allows("example-org", "one"));
        assert_eq!(placeholders["number"], vec!["1", "2"]);

        assert_eq!(route_rules(&json!({}), &names, true, None, None), Err(GrantError::BadScope), "a repository-scoped capability needs repos");
        assert!(route_rules(&json!({}), &names, false, None, None).is_ok());
        assert!(route_rules(&json!({"number": ["1"]}), &names, false, None, None).is_ok());
        assert_eq!(route_rules(&json!({"repos": ["example-org/one"]}), &names, false, None, None), Err(GrantError::BadScope), "repos, where no call names a repository");
        assert_eq!(route_rules(&json!({"repos": ["example-org/one"], "nubmer": ["1"]}), &names, true, None, None), Err(GrantError::BadScope));
        assert_eq!(route_rules(&json!({"repos": []}), &names, true, None, None), Err(GrantError::BadScope));
        assert_eq!(route_rules(&json!({"repos": "example-org/one"}), &names, true, None, None), Err(GrantError::BadScope));
        assert_eq!(route_rules(&json!({"repos": ["example-org/one"], "number": ["../x"]}), &names, true, None, None), Err(GrantError::BadScope));
        let ceiling = set(&["example-org/one"]);
        assert_eq!(route_rules(&json!({"repos": ["example-org/two"]}), &names, true, Some(&ceiling), None), Err(GrantError::OverCeiling));
    }

    #[test]
    fn a_routes_grant_narrows_the_head_prefix_and_never_widens_it() {
        let names = vec!["owner".to_string(), "repo".to_string(), "number".to_string()];
        let prefix = |scope: Value, menu: Option<&str>| route_rules(&scope, &names, true, None, menu).map(|r| match r {
            Rules::Route { head_prefix, .. } => head_prefix,
            _ => panic!(),
        });
        // The capability's own, where the grant says nothing.
        assert_eq!(prefix(json!({"repos": ["example-org/one"]}), Some("bot/")), Ok(Some("bot/".to_string())));
        // The grant's, where it is under the capability's: by the key a push's grant uses.
        assert_eq!(prefix(json!({"repos": ["example-org/one"], "branch_prefix": "bot/agent-a/"}), Some("bot/")), Ok(Some("bot/agent-a/".to_string())));
        assert_eq!(prefix(json!({"repos": ["example-org/one"], "branch_prefix": "bot/"}), Some("bot/")), Ok(Some("bot/".to_string())));
        for (scope, why) in [
            (json!({"repos": ["example-org/one"], "branch_prefix": "feature/"}), "a prefix outside the capability's"),
            (json!({"repos": ["example-org/one"], "branch_prefix": "bo"}), "a shorter prefix"),
            (json!({"repos": ["example-org/one"], "branch_prefix": "Bot/a/"}), "another case"),
        ] {
            assert_eq!(prefix(scope, Some("bot/")), Err(GrantError::OverCeiling), "{why}");
        }
        for (scope, why) in [
            (json!({"repos": ["example-org/one"], "branch_prefix": "bot/../x"}), "not a prefix"),
            (json!({"repos": ["example-org/one"], "branch_prefix": ["bot/a/"]}), "not a string"),
            (json!({"repos": ["example-org/one"], "branch_prefix": ""}), "empty"),
        ] {
            assert_eq!(prefix(scope, Some("bot/")), Err(GrantError::BadScope), "{why}");
        }
        // On a capability with no head prefix the key holds nothing, and is refused like any it does not know.
        assert_eq!(prefix(json!({"repos": ["example-org/one"], "branch_prefix": "bot/"}), None), Err(GrantError::BadScope));
        assert_eq!(prefix(json!({"repos": ["example-org/one"]}), None), Ok(None));
    }

    fn menu() -> PushPolicy {
        PushPolicy {
            branch_prefix: Some("bot/".into()),
            allow_tags: false,
            tag_prefix: None,
            allow_delete: true,
            allow_update_existing: true,
            protected_refs: vec!["refs/heads/main".into()],
        }
    }

    #[test]
    fn a_push_grant_only_tightens() {
        let Rules::Git { push: Some(p), .. } = git_rules(&json!({"repos": ["example-org/one"]}), Some(&menu()), None).unwrap() else { panic!() };
        assert_eq!(p, menu(), "a grant that says nothing holds the menu's policy");

        let tight = json!({"repos": ["example-org/one"], "branch_prefix": "bot/agent-a/", "allow_delete": false, "protected_refs": ["refs/heads/bot/keep"]});
        let Rules::Git { push: Some(p), .. } = git_rules(&tight, Some(&menu()), None).unwrap() else { panic!() };
        assert_eq!(p.branch_prefix.as_deref(), Some("bot/agent-a/"));
        assert!(!p.allow_delete);
        assert!(p.allow_update_existing);
        assert_eq!(p.protected_refs, vec!["refs/heads/main", "refs/heads/bot/keep"]);

        for (wider, why) in [
            (json!({"repos": ["example-org/one"], "branch_prefix": "feature/"}), "a prefix outside the menu's"),
            (json!({"repos": ["example-org/one"], "branch_prefix": "bo"}), "a shorter prefix"),
            (json!({"repos": ["example-org/one"], "allow_tags": true}), "tags the menu does not allow"),
        ] {
            assert_eq!(git_rules(&wider, Some(&menu()), None), Err(GrantError::OverCeiling), "{why}");
        }
        for bad in [
            json!({}),
            json!({"repos": ["example-org/one"], "allow_delete": "no"}),
            json!({"repos": ["example-org/one"], "branch_prefix": "../x"}),
            json!({"repos": ["example-org/one"], "protected_refs": ["main"]}),
            json!({"repos": ["example-org/one"], "force": true}),
        ] {
            assert_eq!(git_rules(&bad, Some(&menu()), None), Err(GrantError::BadScope), "{bad}");
        }
        assert_eq!(git_rules(&json!({"repos": ["example-org/one"], "allow_delete": false}), None, None), Err(GrantError::BadScope), "a fetch has no push policy to tighten");
        // A grant that keeps deletes and turns updates off would still move refs.
        assert_eq!(
            git_rules(&json!({"repos": ["example-org/one"], "allow_update_existing": false}), Some(&menu()), None),
            Err(GrantError::BadScope),
            "delete without update"
        );
        assert!(git_rules(&json!({"repos": ["example-org/one"], "allow_update_existing": false, "allow_delete": false}), Some(&menu()), None).is_ok());
    }
}
