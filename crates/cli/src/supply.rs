//! Who supplies each name a start asks for, the one approval, and how the lists meet (proposal
//! 0016, stage 3: `R-95`, `R-97`, `R-98`, `R-100`, `R-105`, `R-107`, `R-108`).
//!
//! A start asks for names: a recipe's or an environment's (`grants`, needed; `wants`), a
//! stopped sandbox's, and the caller's own `--grant` and `--hold`. Each is looked up in the
//! caller's own file first, then in the host's menu (the grants the client holds); the first
//! that has it supplies it. Where a project's list draws on the caller's own file, the list is
//! printed and approved once, by a digest over what is printed and what would be sent.

use crate::own::{self, Approval, Own};
use hostside_client::display::{escape_display, escaped_path};
use serde_json::{json, Value};
use std::path::PathBuf;

/// What gets a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// The build's sandbox (a recipe's top-level `grants`).
    Build,
    /// The sandbox a start makes.
    Sandbox,
    /// A stopped sandbox, booted again.
    Resume,
}

impl Target {
    fn word(self) -> &'static str {
        match self {
            Target::Build => "the build",
            Target::Sandbox => "the sandbox",
            Target::Resume => "the sandbox",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Target::Build => "build",
            Target::Sandbox => "sandbox",
            Target::Resume => "resume",
        }
    }
}

/// Why a name is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Needed: a list's `grants`, or a stopped sandbox's granted name. Refused when nobody
    /// supplies it.
    Needed,
    /// Wanted: granted when someone supplies it, left out when nobody does.
    Wanted,
    /// A stopped sandbox's held name: sent again, not granted; dropped when the caller's file no
    /// longer has it.
    Held,
    /// `--grant`: the caller's own word, printed and not asked about.
    Grant,
    /// A name of `--grant-set`'s set: the caller's own word, the host's capability alone.
    GrantSet,
    /// `--hold`: the caller's own word, a capability of their file sent and not granted.
    Hold,
}

impl Role {
    /// A project's list (a recipe's, an environment's, a stopped sandbox's): what is approved.
    fn project(self) -> bool {
        matches!(self, Role::Needed | Role::Wanted | Role::Held)
    }
    fn key(self) -> &'static str {
        match self {
            Role::Needed => "needed",
            Role::Wanted => "wanted",
            Role::Held => "held",
            Role::Grant => "grant",
            Role::GrantSet => "grant_set",
            Role::Hold => "hold",
        }
    }
    fn word(self) -> &'static str {
        match self {
            Role::Needed => "needed",
            Role::Wanted => "wanted",
            Role::Held => "held",
            Role::Grant => "--grant",
            Role::GrantSet => "--grant-set",
            Role::Hold => "--hold",
        }
    }
    /// Granted, where supplied.
    fn granted(self) -> bool {
        matches!(self, Role::Needed | Role::Wanted | Role::Grant | Role::GrantSet)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supplier {
    /// The caller's own file.
    Mine,
    /// The host's menu.
    Host,
    Nobody,
}

impl Supplier {
    fn key(self) -> &'static str {
        match self {
            Supplier::Mine => "client",
            Supplier::Host => "host",
            Supplier::Nobody => "none",
        }
    }
}

/// One name asked for.
#[derive(Clone, Debug)]
pub struct Ask {
    pub target: Target,
    pub role: Role,
    pub name: String,
    pub describe: Option<String>,
    /// Looked up in one place alone: a stopped sandbox's name keeps its supplier (`R-108`), and
    /// a grant set selects the host's capabilities alone (`R-90`).
    pub only: Option<Supplier>,
}

impl Ask {
    pub fn new(target: Target, role: Role, name: &str, describe: Option<&str>) -> Ask {
        Ask { target, role, name: name.to_string(), describe: describe.map(str::to_string), only: None }
    }
    pub fn only(mut self, s: Supplier) -> Ask {
        self.only = Some(s);
        self
    }
}

/// Whose list an approval is of (`R-100`, as amended 2026-12-19): a project's, so that the same
/// list asked for by another checkout, environment or sandbox asks again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whose {
    /// `hostside up` and `hostside environment build`: the checkout's top directory, canonical.
    Checkout(PathBuf),
    /// A start from an environment: its name.
    Environment(String),
    /// A resume: the sandbox's name.
    Sandbox(String),
    /// A start with no project's list (`new` alone): nothing is approved.
    Nobody,
}

/// A path as a digest takes it in, under `key`: losslessly, so that two paths that differ only
/// in bytes that are not UTF-8 are two (a lossy string would make them one).
fn path_value(key: &str, p: &std::path::Path) -> Value {
    match p.to_str() {
        Some(s) => json!({ key: s }),
        None => {
            use std::os::unix::ffi::OsStrExt;
            json!({ format!("{key}_bytes"): p.as_os_str().as_bytes() })
        }
    }
}

impl Whose {
    /// What the digest takes in.
    fn value(&self) -> Value {
        match self {
            Whose::Checkout(p) => path_value("checkout", p),
            Whose::Environment(e) => json!({"environment": e}),
            Whose::Sandbox(b) => json!({"sandbox": b}),
            Whose::Nobody => Value::Null,
        }
    }
    /// As a person reads it, and as the trusted-capabilities file labels the approval.
    pub fn words(&self) -> String {
        match self {
            Whose::Checkout(p) => format!("the checkout {}", escaped_path(p)),
            Whose::Environment(e) => format!("the environment {}", escape_display(e)),
            Whose::Sandbox(b) => format!("the sandbox {}", escape_display(b)),
            Whose::Nobody => "this start".into(),
        }
    }
}

/// The names looked up: each with its supplier, and the caller's own file when it was read.
pub struct Plan {
    pub asks: Vec<(Ask, Supplier)>,
    mine: Option<(Own, PathBuf)>,
    /// Whose list it is: in every digest.
    pub whose: Whose,
    /// The host it is for (the command's one socket path, links resolved, which it connects
    /// to): in every digest, so that an approval given on one host
    /// is none on another (item 11).
    pub host: Option<PathBuf>,
    /// The wanted names only the caller's file has, on a client that may not send capabilities
    /// of its own: left out, and the list says why (HS-216).
    barred: Vec<String>,
}

/// Looks each name up (`R-95`): the caller's own file first, then the host's menu (the
/// `grants` of the client's status `st`), the first that has it supplying it; an ask with
/// `only` looks in that one place. `--hold` names a capability of the caller's file, or it is
/// an error. With no names, no file is read. A client that may not send capabilities of its own
/// (its status says so) is refused a name its file supplies, by name, before any key source is
/// read or run.
pub fn lookup(asks: Vec<Ask>, st: &Value) -> Result<Plan, String> {
    let mine = if asks.is_empty() { None } else { own::load_caller()? };
    let menu = menu_of(st);
    let mut plan = lookup_in(asks, &menu, mine)?;
    if !hostside_client::preflight::may_own(st) {
        // A wanted name only the caller's file supplies is left out, not refused (HS-216): this
        // client may not send capabilities of its own, and the start goes without it, as it
        // would without one nobody supplies. One the menu has too stays refused: it is sent
        // from the caller's file first, and that is what this line names.
        for (a, s) in plan.asks.iter_mut() {
            if a.role == Role::Wanted && *s == Supplier::Mine && !menu.contains(&a.name) {
                *s = Supplier::Nobody;
                plan.barred.push(a.name.clone());
            }
        }
        if let Some((a, _)) = plan.asks.iter().find(|(_, s)| *s == Supplier::Mine) {
            let menu = if menu_of(st).contains(&a.name) && a.only.is_none() {
                "; the host's menu has one of that name too: take it out of your file to be granted the host's"
            } else {
                ""
            };
            return Err(format!(
                "{}: your capabilities file ({}) supplies it, and this client may not send capabilities of its own{menu}",
                escape_display(&a.name),
                plan.file()
            ));
        }
    }
    Ok(plan)
}

/// The host's menu alone: the names looked up without reading the caller's own file (a list
/// that draws on nothing of the caller's, printed all the same).
pub fn menu_only(asks: Vec<Ask>, st: &Value) -> Result<Plan, String> {
    lookup_in(asks, &menu_of(st), None)
}

fn menu_of(st: &Value) -> Vec<String> {
    st.get("grants").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default()
}

fn lookup_in(asks: Vec<Ask>, menu: &[String], mine: Option<(Own, PathBuf)>) -> Result<Plan, String> {
    let has = |n: &str| mine.as_ref().is_some_and(|(o, _)| o.has(n));
    let mut out = Vec::new();
    for a in asks {
        let in_mine = a.only != Some(Supplier::Host) && has(&a.name);
        let in_menu = a.only != Some(Supplier::Mine) && menu.contains(&a.name);
        let supplier = if in_mine {
            Supplier::Mine
        } else if a.role == Role::Hold {
            let file = mine.as_ref().map(|(_, p)| escaped_path(p)).unwrap_or_else(|| own::caller_path().map(|p| escaped_path(&p)).unwrap_or_default());
            return Err(format!("--hold {}: your capabilities file ({file}) has no capability of that name; only a capability of yours is held", escape_display(&a.name)));
        } else if in_menu {
            Supplier::Host
        } else {
            Supplier::Nobody
        };
        out.push((a, supplier));
    }
    Ok(Plan { asks: out, mine, whose: Whose::Nobody, host: None, barred: Vec::new() })
}

/// What [`Plan::approve`] settled: the list's digest when a project's list drew on the caller's
/// own file, and a pending write to the trusted-capabilities file when the approval was given
/// now and has not yet been remembered.
#[derive(Debug, PartialEq, Eq)]
pub struct Approved {
    pub digest: Option<String>,
    pub pending: Option<own::PendingApproval>,
}

impl Plan {
    pub fn file(&self) -> String {
        self.mine.as_ref().map(|(_, p)| escaped_path(p)).unwrap_or_else(|| own::caller_path().map(|p| escaped_path(&p)).unwrap_or_default())
    }

    /// Whether a project's list draws on the caller's own file: then it is approved (`R-100`).
    pub fn asks_approval(&self) -> bool {
        self.asks.iter().any(|(a, s)| a.role.project() && *s == Supplier::Mine)
    }

    /// [`Plan::asks_approval`], for the lists of one target alone.
    pub fn asks_approval_for(&self, target: Target) -> bool {
        self.asks.iter().any(|(a, s)| a.target == target && a.role.project() && *s == Supplier::Mine)
    }

    /// A name two asks would have from two suppliers: in one sandbox a name is one capability
    /// (`R-88`), so the start is refused, naming both.
    pub fn conflict(&self) -> Option<String> {
        for (i, (a, s)) in self.asks.iter().enumerate() {
            for (b, t) in &self.asks[i + 1..] {
                if a.name == b.name && a.target == b.target && *s != *t && *s != Supplier::Nobody && *t != Supplier::Nobody {
                    let (mine, host) = if *s == Supplier::Mine { (a, b) } else { (b, a) };
                    return Some(format!(
                        "{} is asked for as {} from your capabilities file ({}) and as {} from the host's menu; in one sandbox a name is one capability",
                        escape_display(&a.name),
                        mine.role.word(),
                        self.file(),
                        host.role.word()
                    ));
                }
            }
        }
        None
    }

    /// The first needed name nobody supplies, and the first `--grant` nobody supplies, as the
    /// line that refuses the start.
    pub fn missing(&self, what: &str) -> Option<String> {
        for (a, s) in &self.asks {
            if *s != Supplier::Nobody {
                continue;
            }
            let line = a.describe.as_deref().map(|d| format!(" ({})", escape_display(d))).unwrap_or_default();
            match (a.role, a.only) {
                (Role::Needed, Some(Supplier::Mine)) => {
                    return Some(format!(
                        "{what} was granted {}{line} from your capabilities file, and it ({}) no longer has a capability of that name; it never becomes the host's: add it back, or resume with --grant-set or --no-grants",
                        escape_display(&a.name),
                        self.file()
                    ))
                }
                (Role::Needed, Some(Supplier::Host)) => {
                    return Some(format!("{what} was granted {}{line} from the host, and the host's menu no longer has it", escape_display(&a.name)))
                }
                (Role::Needed, _) => {
                    return Some(format!(
                        "{what} needs {}{line} for {}, and nobody supplies it: neither your capabilities file ({}) nor the host's menu has a capability of that name",
                        escape_display(&a.name),
                        a.target.word(),
                        self.file()
                    ))
                }
                (Role::Grant, _) => {
                    return Some(format!(
                        "--grant {}: neither your capabilities file ({}) nor the host's menu has a capability of that name",
                        escape_display(&a.name),
                        self.file()
                    ))
                }
                _ => {}
            }
        }
        None
    }

    /// The list as a person reads it: each name, what gets it, why, its line, and who supplies
    /// it; then, for the names from the caller's own file, their methods, paths, hosts and key
    /// sources (a helper's command too).
    pub fn print(&self, heading: &str) -> Result<String, String> {
        self.print_styled(heading, crate::style::enabled(crate::style::Stream::Stderr))
    }

    fn print_styled(&self, heading: &str, styled: bool) -> Result<String, String> {
        let mut rows = Vec::new();
        for (a, s) in &self.asks {
            let who = match (s, a.role) {
                (Supplier::Mine, _) => "you",
                (Supplier::Host, _) => "the host",
                (Supplier::Nobody, Role::Wanted) if self.barred.contains(&a.name) => "your file, but this client may not send its own: starting without",
                (Supplier::Nobody, Role::Wanted) => "nobody supplies it: starting without",
                (Supplier::Nobody, Role::Held) => "your file has none of that name: not sent",
                (Supplier::Nobody, _) => "nobody supplies it",
            };
            // Each role keeps its own word: `--hold` is this start's own flag, `held` a name the
            // stopped sandbox already held. Both are styled as held.
            let state = a.role.word();
            let state = if matches!(a.role, Role::Hold | Role::Held) {
                crate::style::held(state, styled)
            } else if *s == Supplier::Nobody {
                crate::style::refusal(state, styled)
            } else {
                crate::style::ok(state, styled)
            };
            rows.push(vec![escape_display(&a.name), a.target.word().to_string(), state, who.to_string(), a.describe.as_deref().map(escape_display).unwrap_or_default()]);
        }
        let mut out = String::new();
        if heading != "the recipe's names, and who supplies each:" {
            let short = heading.strip_suffix(", and who supplies each:").unwrap_or(heading);
            out.push_str(&format!("{short}:\n"));
        }
        out.push_str(&crate::style::table(&["CAPABILITY", "FOR", "STATE", "FROM", "WHAT"], &rows, styled));
        let names = self.mine_names();
        if let (Some((own, path)), false) = (&self.mine, names.is_empty()) {
            out.push_str(&format!("\n{}  {}\n", crate::style::bold("FROM YOUR FILE", styled), escaped_path(path)));
            out.push_str(&own.select_unlimited(&names)?.start_table()?);
        }
        Ok(out)
    }

    /// The names the caller's own file supplies, sorted, once each.
    pub fn mine_names(&self) -> Vec<String> {
        let mut n: Vec<String> = self.asks.iter().filter(|(_, s)| *s == Supplier::Mine).map(|(a, _)| a.name.clone()).collect();
        n.sort();
        n.dedup();
        n
    }

    /// The approval's digest (`R-100`): over the project's lists, target by target, each name
    /// with its description and its supplier, and for a name of the caller's own file its
    /// definition as it would be sent and its key source. Only the lists of `targets`.
    pub fn digest(&self, targets: &[Target]) -> Result<String, String> {
        self.digest_for(targets, &self.whose)
    }

    /// [`Plan::digest`], as the list of `whose`.
    pub fn digest_for(&self, targets: &[Target], whose: &Whose) -> Result<String, String> {
        let mut lines = Vec::new();
        let mut asks: Vec<&(Ask, Supplier)> = self.asks.iter().filter(|(a, _)| a.role.project() && targets.contains(&a.target)).collect();
        asks.sort_by(|x, y| (x.0.target, x.0.role, &x.0.name).cmp(&(y.0.target, y.0.role, &y.0.name)));
        for (a, s) in asks {
            let definition = match (s, &self.mine) {
                (Supplier::Mine, Some((own, _))) => own.entry(&a.name)?.unwrap_or(Value::Null),
                _ => Value::Null,
            };
            lines.push(json!({"target": a.target.key(), "role": a.role.key(), "name": a.name, "describe": a.describe, "supplier": s.key(), "definition": definition}));
        }
        let host = self.host.as_deref().map_or(Value::Null, |h| path_value("socket", h));
        Ok(own::digest(own::canonical(&json!({"for": whose.value(), "host": host, "lists": lines})).as_bytes()))
    }

    /// Prints the list (`R-95`: it says who supplies each name) and asks for its approval where
    /// a project's list draws on the caller's own file (`R-100`): once, by its digest over
    /// `targets` as [`Plan::whose`]'s list on [`Plan::host`]. One yes approves one project (item
    /// 11): only this digest is remembered, and only once the host accepts a call carrying it
    /// (HS-199), via [`Approved::pending`]. A digest in `approved` was printed (and approved,
    /// where one is asked) earlier in this command: it is neither printed nor asked again.
    /// `--trust` where nothing is asked is refused ([`NOTHING_TO_TRUST`]).
    pub fn approve(&self, heading: &str, targets: &[Target], trust: Option<&str>, approved: &[String]) -> Result<Approved, String> {
        let asks = self.asks_approval();
        if !asks && trust.is_some() {
            return Err(NOTHING_TO_TRUST.into());
        }
        // A list no start could send (more than a part holds, `R-98`), the caller's own
        // `--grant` and `--hold` among it, is refused before it is printed or asked about, so
        // that nothing is remembered or built for it.
        for t in targets {
            let names = self.mine_names_of(&[*t]);
            if let (Some((own, _)), false) = (&self.mine, names.is_empty()) {
                own.select(&names)?;
            }
        }
        let digest = self.digest(targets)?;
        if approved.contains(&digest) {
            return Ok(Approved { digest: asks.then_some(digest), pending: None });
        }
        if !asks {
            if !self.asks.is_empty() {
                eprint!("{}", self.print(heading)?);
            }
            return Ok(Approved { digest: None, pending: None });
        }
        eprint!("{}", self.print(heading)?);
        let label = self.whose.words();
        let approval = Approval { label: &label, digest: &digest };
        // Remembered: asked no more, and its digest not printed again (a `--trust` must still
        // be this list's).
        if trust.is_none() && approval.remembered()? {
            return Ok(Approved { digest: Some(digest), pending: None });
        }
        eprintln!("digest: {digest}  (every field: hostside capabilities)");
        let pending = approval.ask(trust)?;
        Ok(Approved { digest: Some(digest), pending })
    }

    /// The names of `targets` the caller's own file supplies, sorted, once each.
    fn mine_names_of(&self, targets: &[Target]) -> Vec<String> {
        let mut names: Vec<String> = self.asks.iter().filter(|(a, s)| *s == Supplier::Mine && targets.contains(&a.target)).map(|(a, _)| a.name.clone()).collect();
        names.sort();
        names.dedup();
        names
    }

    /// The part a start sends (`R-98`): the caller's capabilities among the names, their
    /// upstreams and keys, read now (`R-97`); none when the file supplies no name for those
    /// targets.
    pub fn part(&self, targets: &[Target], allow_open: bool) -> Result<Option<Value>, String> {
        let names = self.mine_names_of(targets);
        let Some((own, _)) = &self.mine else { return Ok(None) };
        if names.is_empty() {
            return Ok(None);
        }
        let part = own.select(&names)?.resolve(allow_open, std::time::Duration::from_secs(30))?;
        Ok(Some(part.0))
    }

    /// The names granted for these targets (`R-107`): needed and wanted names someone supplies,
    /// and `--grant`; sorted, once each.
    pub fn granted(&self, targets: &[Target]) -> Vec<String> {
        let mut g: Vec<String> = self.asks.iter().filter(|(a, s)| a.role.granted() && *s != Supplier::Nobody && targets.contains(&a.target)).map(|(a, _)| a.name.clone()).collect();
        g.sort();
        g.dedup();
        g
    }

    /// The names wanted and nothing more that someone supplies, for these targets (HS-216): sent
    /// in `wants`, beside `grants`; an unsupplied one is not sent. A wanted name the caller asks
    /// for too (`--grant`, `--grant-set`) is that word's, and stays in `grants`: the start is
    /// refused without it. Sorted, once each.
    pub fn wanted(&self, targets: &[Target]) -> Vec<String> {
        let here = |a: &Ask| targets.contains(&a.target);
        let asked = |n: &str| self.asks.iter().any(|(a, _)| here(a) && a.name == n && matches!(a.role, Role::Needed | Role::Grant | Role::GrantSet));
        let mut g: Vec<String> = self.asks.iter().filter(|(a, s)| a.role == Role::Wanted && *s != Supplier::Nobody && here(a) && !asked(&a.name)).map(|(a, _)| a.name.clone()).collect();
        g.sort();
        g.dedup();
        g
    }

    /// The stopped sandbox's held names the caller's file no longer has: dropped, each with a
    /// line (`R-108`).
    pub fn dropped(&self) -> Vec<String> {
        self.asks.iter().filter(|(a, s)| a.role == Role::Held && *s == Supplier::Nobody).map(|(a, _)| a.name.clone()).collect()
    }
}

/// `--trust` where the start draws on nothing of the caller's own file for a project's list.
pub const NOTHING_TO_TRUST: &str = "--trust: this start draws nothing from your capabilities file for a project's list, so there is nothing to approve; leave --trust out";

/// An approval's refusal as the command line's error: `--trust` with nothing to approve is a
/// usage error (2), the rest refusals (1).
pub fn approval_error(e: String) -> hostside_client::api::Error {
    if e == NOTHING_TO_TRUST {
        hostside_client::api::Error::Usage(e)
    } else {
        hostside_client::api::Error::Other(e)
    }
}

/// `--hold NAME` for a name a list grants or wants, or with `--grant NAME`: one or the other
/// (`R-107`). The usage error's line.
pub fn hold_conflict(hold: &[String], listed: &[String], grant: &[String], whose: &str) -> Option<String> {
    for h in hold {
        if listed.contains(h) {
            return Some(format!("--hold {}: {whose} grants or wants it already; one or the other", escape_display(h)));
        }
        if grant.contains(h) {
            return Some(format!("--hold {} and --grant {}: one or the other", escape_display(h), escape_display(h)));
        }
    }
    None
}

#[cfg(test)]
pub(crate) fn definition_digest(own: &Own, name: &str) -> String {
    let plan = Plan { asks: vec![(Ask::new(Target::Sandbox, Role::Needed, name, None), Supplier::Mine)], mine: Some((own.clone(), PathBuf::from("/fixture"))), whose: Whose::Nobody, host: None, barred: Vec::new() };
    plan.digest(&[Target::Sandbox]).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const FILE: &str = "[upstreams.a]\nbase='https://a.example.com'\nauth={kind='bearer',env='OWN_TEST_SUPPLY_A'}\n[capabilities.'repo.push']\nupstream='a'\n[capabilities.'tracker.write']\nupstream='a'\n";

    fn mine(text: &str) -> Option<(Own, PathBuf)> {
        let path = PathBuf::from("/home/u/.config/hostside/capabilities.toml");
        Some((Own::parse(Path::new(&path), text.as_bytes()).unwrap(), path))
    }

    fn plan(asks: Vec<Ask>, menu: &[&str]) -> Result<Plan, String> {
        let menu: Vec<String> = menu.iter().map(|s| s.to_string()).collect();
        lookup_in(asks, &menu, mine(FILE))
    }

    fn sandbox(role: Role, name: &str) -> Ask {
        Ask::new(Target::Sandbox, role, name, None)
    }

    #[test]
    fn the_caller_s_file_first_then_the_menu_and_only_where_it_says() {
        let p = plan(
            vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Needed, "gh.read"), sandbox(Role::Wanted, "nope"), sandbox(Role::Needed, "tracker.write").only(Supplier::Host)],
            &["repo.push", "gh.read", "tracker.write"],
        )
        .unwrap();
        let got: Vec<Supplier> = p.asks.iter().map(|(_, s)| *s).collect();
        assert_eq!(got, [Supplier::Mine, Supplier::Host, Supplier::Nobody, Supplier::Host]);
        // A wanted name nobody supplies is left out; the rest are granted.
        assert_eq!(p.granted(&[Target::Sandbox]), ["gh.read", "repo.push", "tracker.write"]);
        assert_eq!(p.missing("the environment e"), None);
        assert!(p.asks_approval());
        // A name kept as the client's is looked up in the file alone.
        let p = plan(vec![Ask::new(Target::Resume, Role::Needed, "gh.read", Some("reads")).only(Supplier::Mine)], &["gh.read"]).unwrap();
        assert_eq!(
            p.missing("sw-dev-1").unwrap(),
            "sw-dev-1 was granted gh.read (reads) from your capabilities file, and it (/home/u/.config/hostside/capabilities.toml) no longer has a capability of that name; it never becomes the host's: add it back, or resume with --grant-set or --no-grants"
        );
    }

    #[test]
    fn missing_names_holds_and_two_suppliers_are_refused() {
        let p = plan(vec![Ask::new(Target::Sandbox, Role::Needed, "ci.read", Some("reads the CI's logs"))], &[]).unwrap();
        assert_eq!(
            p.missing("the environment e").unwrap(),
            "the environment e needs ci.read (reads the CI's logs) for the sandbox, and nobody supplies it: neither your capabilities file (/home/u/.config/hostside/capabilities.toml) nor the host's menu has a capability of that name"
        );
        let p = plan(vec![sandbox(Role::Grant, "ci.read")], &[]).unwrap();
        assert!(p.missing("x").unwrap().starts_with("--grant ci.read: neither your capabilities file"));
        assert_eq!(
            plan(vec![sandbox(Role::Hold, "gh.read")], &["gh.read"]).err().unwrap(),
            "--hold gh.read: your capabilities file (/home/u/.config/hostside/capabilities.toml) has no capability of that name; only a capability of yours is held"
        );
        // A grant set's name the caller's file defines too: one name, two suppliers.
        let p = plan(vec![sandbox(Role::GrantSet, "repo.push").only(Supplier::Host), sandbox(Role::Grant, "repo.push")], &["repo.push"]).unwrap();
        assert_eq!(p.conflict().unwrap(), "repo.push is asked for as --grant from your capabilities file (/home/u/.config/hostside/capabilities.toml) and as --grant-set from the host's menu; in one sandbox a name is one capability");
        // A set's name is printed as the set's, granted, and not approved.
        let p = plan(vec![sandbox(Role::GrantSet, "gh.read").only(Supplier::Host)], &["gh.read"]).unwrap();
        assert!(p.print("h").unwrap().contains("gh.read     the sandbox  --grant-set  the host"), "{}", p.print("h").unwrap());
        assert_eq!((p.granted(&[Target::Sandbox]), p.asks_approval()), (vec!["gh.read".to_string()], false));
        assert_eq!(hold_conflict(&["a".into()], &["a".into()], &[], "the environment e").unwrap(), "--hold a: the environment e grants or wants it already; one or the other");
        assert_eq!(hold_conflict(&["a".into()], &[], &["a".into()], "x").unwrap(), "--hold a and --grant a: one or the other");
        assert_eq!(hold_conflict(&["a".into()], &["b".into()], &["c".into()], "x"), None);
    }

    #[test]
    fn a_list_no_start_could_send_is_refused_before_it_is_asked_about() {
        let many: String = (0..9).map(|i| format!("[upstreams.u{i}]\nbase='https://u{i}.example.com'\n[capabilities.'c{i}']\nupstream='u{i}'\n")).collect();
        let asks: Vec<Ask> = (0..9).map(|i| sandbox(Role::Needed, &format!("c{i}"))).collect();
        let p = lookup_in(asks, &[], mine(&many)).unwrap();
        assert!(p.asks_approval());
        // Refused before the list is printed or the trust file is opened: nothing is remembered.
        let e = p.approve("h", &[Target::Sandbox], Some("sha256:x"), &[]).unwrap_err();
        assert_eq!(e, "this start would send 9 capabilities on 9 upstreams of your capabilities file; a sandbox holds at most 8 of each");
        // The caller's own `--grant` and `--hold` count too, though nothing is asked of them.
        let asks: Vec<Ask> = (0..9).map(|i| sandbox(if i % 2 == 0 { Role::Grant } else { Role::Hold }, &format!("c{i}"))).collect();
        let p = lookup_in(asks, &[], mine(&many)).unwrap();
        assert!(!p.asks_approval());
        assert_eq!(p.approve("h", &[Target::Sandbox], None, &[]).unwrap_err(), e);
        // Eight in the build and eight in the sandbox are two parts, each within the limit.
        let asks: Vec<Ask> = (0..8).map(|i| sandbox(Role::Needed, &format!("c{i}"))).chain(std::iter::once(Ask::new(Target::Build, Role::Needed, "c8", None))).collect();
        let p = lookup_in(asks, &[], mine(&many)).unwrap();
        assert!(p.approve("h", &[Target::Build, Target::Sandbox], Some("sha256:x"), &[]).unwrap_err().contains("not the one --trust gives"));
    }

    /// The digest takes in the host (item 11): another socket is another approval; the same
    /// one the same; a plan with no host is none of them. (A link to a socket is resolved once
    /// by the command, before this: the build tests show it asks nothing.)
    #[test]
    fn fixture_digest_is_stable() {
        let mut p = plan(vec![sandbox(Role::Needed, "repo.push")], &[]).unwrap();
        p.whose = Whose::Environment("dev".into());
        p.host = Some(PathBuf::from("/run/a.sock"));
        let before = p.digest(&[Target::Sandbox]).unwrap();
        assert_eq!(before, "sha256:c82b573dee703ace410f4c346b92532b010c59834d35592c9279c2d2769ee2eb");
        p.print_styled("the recipe's names, and who supplies each:", false).unwrap();
        p.print_styled("the recipe's names, and who supplies each:", true).unwrap();
        assert_eq!(p.digest(&[Target::Sandbox]).unwrap(), before);
    }

    #[test]
    fn the_digest_takes_in_the_host() {
        let mut p = plan(vec![sandbox(Role::Needed, "repo.push")], &[]).unwrap();
        p.whose = Whose::Environment("dev".into());
        let mut d = |h: Option<&str>| {
            p.host = h.map(PathBuf::from);
            p.digest(&[Target::Sandbox]).unwrap()
        };
        let (a, b, again, none) = (d(Some("/run/a.sock")), d(Some("/run/b.sock")), d(Some("/run/a.sock")), d(None));
        assert_ne!(a, b);
        assert_eq!(a, again);
        assert_ne!(a, none);
    }

    #[test]
    fn two_checkouts_whose_paths_differ_only_in_bytes_not_utf8_are_two_projects() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let p = plan(vec![sandbox(Role::Needed, "repo.push")], &[]).unwrap();
        let at = |b: &[u8]| Whose::Checkout(PathBuf::from(OsStr::from_bytes(b)));
        let (ff, fe) = (at(b"/w/a\xff"), at(b"/w/a\xfe"));
        let d = |w: &Whose| p.digest_for(&[Target::Sandbox], w).unwrap();
        assert_ne!(d(&ff), d(&fe));
        // Nor is either the checkout whose UTF-8 name a lossy reading gives.
        assert_ne!(d(&ff), d(&Whose::Checkout(PathBuf::from("/w/a\u{fffd}"))));
        assert_eq!(d(&at(b"/w/a")), d(&Whose::Checkout(PathBuf::from("/w/a"))));
    }

    #[test]
    fn the_digest_is_of_the_project_s_lists_and_what_they_draw() {
        let d = |asks: Vec<Ask>, text: &str| lookup_in(asks, &["gh.read".to_string()], mine(text)).unwrap().digest(&[Target::Build, Target::Sandbox]).unwrap();
        let base = d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read")], FILE);
        // The caller's own word is not in it.
        assert_eq!(base, d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read"), sandbox(Role::Grant, "tracker.write")], FILE));
        // A name moved to the build, a line, a role, a definition: each another digest.
        let moved = d(vec![Ask::new(Target::Build, Role::Needed, "repo.push", None), sandbox(Role::Wanted, "gh.read")], FILE);
        let described = d(vec![Ask::new(Target::Sandbox, Role::Needed, "repo.push", Some("pushes")), sandbox(Role::Wanted, "gh.read")], FILE);
        let wanted = d(vec![sandbox(Role::Wanted, "repo.push"), sandbox(Role::Wanted, "gh.read")], FILE);
        let edited = d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read")], &FILE.replace("a.example.com", "b.example.com"));
        let rekeyed = d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read")], &FILE.replace("OWN_TEST_SUPPLY_A", "OWN_TEST_SUPPLY_B"));
        let all = [&base, &moved, &described, &wanted, &edited, &rekeyed];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // A supplier alone (a wanted name nobody supplied, now the host's menu's; the definition
        // is none either way) is another digest.
        let wanted = |menu: &[&str]| {
            let menu: Vec<String> = menu.iter().map(|s| s.to_string()).collect();
            lookup_in(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "ci.read")], &menu, mine(FILE)).unwrap().digest(&[Target::Sandbox]).unwrap()
        };
        assert_ne!(wanted(&[]), wanted(&["ci.read"]));
        // A list the host's menu alone supplies asks nothing, and --trust there is refused.
        let p = lookup_in(vec![sandbox(Role::Needed, "gh.read")], &["gh.read".to_string()], mine(FILE)).unwrap();
        assert!(!p.asks_approval());
        assert_eq!(p.approve("h", &[Target::Sandbox], Some("sha256:x"), &[]).unwrap_err(), NOTHING_TO_TRUST);
        assert_eq!(p.approve("h", &[Target::Sandbox], None, &[]).unwrap(), Approved { digest: None, pending: None });
        // An approved digest is not asked again.
        let p = plan(vec![sandbox(Role::Needed, "repo.push")], &[]).unwrap();
        let digest = p.digest(&[Target::Sandbox]).unwrap();
        assert_eq!(p.approve("h", &[Target::Sandbox], None, std::slice::from_ref(&digest)).unwrap(), Approved { digest: Some(digest), pending: None });
    }

    #[test]
    fn a_hold_flag_keeps_its_own_word_and_descriptions_are_escaped_before_styling() {
        let p = plan(vec![Ask::new(Target::Sandbox, Role::Hold, "tracker.write", Some("unsafe\u{1b}[31m"))], &[]).unwrap();
        let plain = p.print_styled("the recipe's names, and who supplies each:", false).unwrap();
        assert!(plain.contains("--hold") && !plain.contains('\x1b'), "{plain:?}");
        let styled = p.print_styled("the recipe's names, and who supplies each:", true).unwrap();
        assert!(styled.contains("\x1b[33m--hold\x1b[0m"), "{styled:?}");
        assert!(!styled.contains("unsafe\x1b"), "{styled:?}");
        assert!(styled.contains("unsafe\\x1B[31m"), "{styled:?}");
    }

    #[test]
    fn the_printed_list_says_who_supplies_each_name() {
        let p = plan(
            vec![Ask::new(Target::Sandbox, Role::Needed, "repo.push", Some("pushes the branch")), sandbox(Role::Wanted, "gh.read"), sandbox(Role::Wanted, "nope"), Ask::new(Target::Resume, Role::Held, "gone", None).only(Supplier::Mine)],
            &["gh.read"],
        )
        .unwrap();
        let text = p.print("the environment e's names, and who supplies each:").unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "the environment e's names:");
        assert!(text.contains("CAPABILITY") && text.contains("FOR") && text.contains("STATE") && text.contains("FROM") && text.contains("WHAT"), "{text}");
        for expected in ["repo.push", "needed", "you", "pushes the branch", "the host", "nobody supplies it: starting without", "your file has none of that name: not sent", "FROM YOUR FILE", "a.example.com"] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        let styled = p.print_styled("the recipe's names, and who supplies each:", true).unwrap();
        assert!(styled.contains("\x1b[1mCAPABILITY\x1b[0m"));
        assert!(styled.contains("\x1b[33mheld\x1b[0m"));
        assert!(!text.contains('\x1b'));
        assert_eq!(p.dropped(), ["gone"]);
    }

    #[test]
    fn the_digest_holds_under_encoding_ambiguities_and_a_name_added() {
        let d = |asks: Vec<Ask>, text: &str| lookup_in(asks, &["gh.read".to_string()], mine(text)).unwrap().digest(&[Target::Sandbox]).unwrap();
        // A name carrying JSON's own punctuation cannot pass for a second ask, a describe, a
        // supplier, or a definition: the canonical form escapes it, so each pair differs.
        let sneaky_name = d(vec![sandbox(Role::Needed, "x\",\"role\":\"needed\",\"name\":\"y")], FILE);
        let two_names = d(vec![sandbox(Role::Needed, "x"), sandbox(Role::Needed, "y")], FILE);
        assert_ne!(sneaky_name, two_names);
        let sneaky_def = d(vec![sandbox(Role::Needed, "repo.push\",\"definition\":{\"key\":{\"env\":\"EV\"}}")], FILE);
        let honest = d(vec![sandbox(Role::Needed, "repo.push")], FILE);
        assert_ne!(sneaky_def, honest);
        let sneaky_describe = d(vec![Ask::new(Target::Sandbox, Role::Needed, "repo.push", Some(r#"}","supplier":"host""#))], FILE);
        assert_ne!(sneaky_describe, honest);
        let sneaky_newline = d(vec![sandbox(Role::Needed, "x\ny")], FILE);
        let two_lines = d(vec![sandbox(Role::Needed, "x"), sandbox(Role::Needed, "y")], FILE);
        assert_ne!(sneaky_newline, two_lines);
        // A name added to a list, or one more wanted name, is another digest.
        let plus = d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read"), sandbox(Role::Wanted, "tracker.write")], FILE);
        assert_ne!(plus, d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Wanted, "gh.read")], FILE));
        assert_ne!(plus, d(vec![sandbox(Role::Needed, "repo.push"), sandbox(Role::Needed, "tracker.write"), sandbox(Role::Wanted, "gh.read")], FILE));
        // The reverse of the lookup's first place: a name that was the host's (a stored host
        // grant, a grant set's) stays the host's even where the caller's file has it too, and
        // one that was the caller's is looked for there alone.
        let p = lookup_in(vec![Ask::new(Target::Resume, Role::Needed, "repo.push", None).only(Supplier::Host)], &["repo.push".to_string()], mine(FILE)).unwrap();
        assert_eq!(p.asks[0].1, Supplier::Host);
        assert!(p.part(&[Target::Resume], false).unwrap().is_none());
    }
}
