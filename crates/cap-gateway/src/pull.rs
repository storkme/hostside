//! Whose pull request a call names (docs/cap.md, *The ownership rule*;
//! proposal 0006, `R-22`, `H-20`).
//!
//! A token is scoped by repository and by permission. GitHub has no scope
//! for "the pull requests made from this client's branches", so a route that
//! names a pull request by its number would reach anyone's. A capability
//! under the ownership rule is held to its own: before a call is sent, the
//! gateway asks the code host for the pull request the call names, and
//! sends the call on only if that pull request's head is a branch under
//! **the calling grant's** prefix **in the repository itself**. A fork's
//! branch of the same name is not one.
//!
//! This module is the parts of that which touch no network: the number's
//! form, what is made of the code host's answer, and the memory of what
//! was learned. The asking is `crate::plan::pull_head`.
//!
//! What is remembered is the fact and never a verdict: a pull request's
//! head branch, for the pull requests whose head is in the repository
//! itself. Whether that branch is the caller's is judged for every call,
//! against the prefix of the grant that call was made under. So a pull
//! request one capability or one client was admitted to is not thereby
//! another's.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;

/// The most of the code host's answer that is read. A pull request as
/// GitHub describes one is some tens of kilobytes; its description, the
/// largest part a person writes, is bounded by GitHub at about a quarter
/// of this.
pub const ANSWER_MAX: usize = 1 << 20;

/// The most pull requests remembered, all upstreams together.
pub const MEMO_MAX: usize = 4096;

/// How long one is remembered. A head branch does not change while its
/// pull request exists (`A-18`); a repository can be deleted and made
/// again under its name, its numbers starting over (`K-33`), and this is
/// how long the old one's are then believed.
pub const MEMO_FOR: Duration = Duration::from_secs(3600);

/// A head branch longer than this is judged and not remembered. Git takes
/// no ref name near it.
const HEAD_MAX: usize = 1024;

/// The pull request a call names, and the prefix its caller is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pull {
    /// The upstream's name in the menu.
    pub upstream: String,
    /// `owner/repo`, lowercased.
    pub repo: String,
    pub number: u64,
    /// The head branches that make a pull request this call's own: the
    /// capability's prefix, or the grant's narrower one.
    pub prefix: String,
    /// What is asked of the code host: `{api prefix}/repos/{owner}/{repo}/pulls/{number}`.
    pub path: String,
}

impl Pull {
    /// Whether a head branch makes the pull request this call's own.
    pub fn admits(&self, head: &str) -> bool {
        crate::body::under(head, &self.prefix)
    }
}

/// A pull request's number as a path names one: decimal, 1 to 10 digits,
/// no leading zero. So one number has one spelling, and nothing that is
/// not a number is ever asked of the code host.
pub fn number(segment: &str) -> Option<u64> {
    let b = segment.as_bytes();
    if !(1..=10).contains(&b.len()) || b[0] == b'0' || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    segment.parse().ok()
}

#[derive(Deserialize)]
struct Repo {
    /// A number, or the answer is not one to go by: `null` equal to `null`
    /// is not two repositories that are the same.
    id: u64,
}

#[derive(Deserialize)]
struct Head {
    #[serde(rename = "ref")]
    name: String,
    /// `null` for a head whose fork was deleted; absent is not `null`.
    #[serde(deserialize_with = "nullable")]
    repo: Option<Repo>,
}

#[derive(Deserialize)]
struct BaseRepo {
    id: u64,
    /// `owner/repo` as the code host spells it: a string, or the answer is
    /// not one to go by.
    full_name: String,
}

#[derive(Deserialize)]
struct Base {
    #[serde(deserialize_with = "nullable_base")]
    repo: Option<BaseRepo>,
}

fn nullable_base<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<BaseRepo>, D::Error> {
    Option::<BaseRepo>::deserialize(d)
}

/// A field that is there, and is `null` or a repository: with this, one that
/// is left out is an error, and not a `null`.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Repo>, D::Error> {
    Option::<Repo>::deserialize(d)
}

/// The code host's answer for one pull request, as much of it as is read.
#[derive(Deserialize)]
struct Answer {
    number: u64,
    head: Head,
    base: Base,
}

/// What a `200` for a pull request says of whose it is.
#[derive(Debug, PartialEq, Eq)]
pub enum Judged {
    /// The repository's own pull request, and its head branch.
    Own(String),
    /// A fork's, or one whose repository is gone: not the repository's own.
    NotOwn,
    /// Not an answer that can be judged: not the JSON expected, any field of
    /// it missing or of another type, or the number not the one asked. The code
    /// host said something the gateway cannot read, which is not "not yours".
    Unreadable,
}

/// Judges the body of a `200` for the pull request `number` of the
/// repository `repo` (`owner/repo`, as asked): **the repository's own** if it
/// is the one asked for, its head and its base are each in a repository with
/// an unsigned-integer `id`, the two the same, the base repository's
/// `full_name` is `repo` (ignoring ASCII case), and the head branch is a
/// plain branch name (`crate::body::branch_name`, the check a new pull
/// request's head is held to). A `null` repository (a fork that was deleted)
/// is [`Judged::NotOwn`]; anything the expected shape does not allow, and an
/// answer about another repository or a head that is no branch name, is
/// [`Judged::Unreadable`]: the code host answered about something the gateway
/// did not ask about.
pub fn own_head(answer: &[u8], number: u64, repo: &str) -> Judged {
    let Ok(pr) = serde_json::from_slice::<Answer>(answer) else { return Judged::Unreadable };
    if pr.number != number {
        return Judged::Unreadable;
    }
    if pr.base.repo.as_ref().is_some_and(|base| !base.full_name.eq_ignore_ascii_case(repo)) {
        return Judged::Unreadable;
    }
    match (pr.head.repo, pr.base.repo) {
        (Some(head), Some(base)) if head.id == base.id => {
            if crate::body::branch_name(&pr.head.name) {
                Judged::Own(pr.head.name)
            } else {
                Judged::Unreadable
            }
        }
        _ => Judged::NotOwn,
    }
}

type Key = (String, String, u64);

#[derive(Default)]
struct Known {
    /// What was last learned of a pull request: its head branch, or `None` for
    /// a tombstone (a lookup that did not end in "its own"), and when the lookup
    /// that learned it STARTED.
    heads: HashMap<Key, (Option<String>, Instant, u64)>,
    /// The last number handed to a lookup (`Memo::begin`).
    seq: u64,
    /// The number `forget` found `seq` at: a lookup numbered at or below it
    /// began before the forgetting, and learns nothing.
    floor: u64,
    /// The order they were learned in, each once: the oldest goes first,
    /// when its hour is over or the table is full. Tombstones are in it too.
    order: VecDeque<Key>,
}

/// The head branches already learned, in memory: one table for the
/// gateway, by upstream, repository and number. An entry lasts
/// [`MEMO_FOR`], and the table holds [`MEMO_MAX`]. Only a repository's own
/// pull requests are here (`own_head`), so a caller cannot fill it with
/// numbers that are nobody's, except by the tombstones a lookup that did
/// not end in "its own" leaves, which are bounded and expire as entries do.
///
/// **The lookup that started last wins.** Each lookup takes a [`Ticket`]
/// (`begin`), whose number is unique and increasing: the order is the
/// memo's, not the clock's, so two cannot tie. `learn` and `forget_at` are
/// ignored if the pull request's entry (or tombstone) already carries a
/// later number, or if the number is at or below the floor a `forget`
/// (`SIGHUP`) set, so an older lookup that ends late cannot put back what a
/// newer one, or the operator, took out. The clock is only for the hour. A read that already took
/// a remembered head is not held against a write that is asking meanwhile:
/// that is the documented staleness of reads (`K-54`).
#[derive(Default)]
pub struct Memo {
    known: Mutex<Known>,
}

/// A lookup's place in the memo's order, and when it began (for the hour).
#[derive(Debug, Clone, Copy)]
pub struct Ticket {
    seq: u64,
    at: Instant,
}

impl Memo {
    /// Numbers a lookup that is about to ask. Take it before asking.
    pub fn begin(&self, now: Instant) -> Ticket {
        let mut known = self.known();
        known.seq += 1;
        Ticket { seq: known.seq, at: now }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        // Every change under the lock is whole, so a poisoned one still guards whole data.
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn key(pull: &Pull) -> Key {
        (pull.upstream.clone(), pull.repo.clone(), pull.number)
    }

    /// The head branch of the pull request a call names, if it was learned
    /// within the hour and not forgotten since. The caller still judges it
    /// (`Pull::admits`).
    pub fn head(&self, pull: &Pull, now: Instant) -> Option<String> {
        let known = self.known();
        let (head, learned, _) = known.heads.get(&Self::key(pull))?;
        if now.saturating_duration_since(*learned) < MEMO_FOR {
            head.clone()
        } else {
            None
        }
    }

    /// The lookup `ticket` found the pull request's own, with this head.
    pub fn learn(&self, pull: &Pull, head: &str, ticket: Ticket) {
        if head.len() > HEAD_MAX {
            // Not kept, and what an older lookup learned is not believed over it.
            self.forget_at(pull, ticket);
            return;
        }
        self.put(pull, Some(head.to_string()), ticket);
    }

    /// The lookup `ticket` did not end in "its own" (not its own,
    /// unreadable, failed, timed out, cancelled): what is remembered goes, and a
    /// tombstone keeps an older lookup's late answer from coming back.
    pub fn forget_at(&self, pull: &Pull, ticket: Ticket) {
        self.put(pull, None, ticket);
    }

    fn put(&self, pull: &Pull, head: Option<String>, ticket: Ticket) {
        let mut known = self.known();
        let key = Self::key(pull);
        if ticket.seq <= known.floor || known.heads.get(&key).is_some_and(|(_, _, seq)| *seq >= ticket.seq) {
            return;
        }
        // Learned again (its hour was over, or two calls asked at once): it takes
        // its place at the end, and has one place.
        if known.heads.insert(key.clone(), (head, ticket.at, ticket.seq)).is_some() {
            known.order.retain(|k| *k != key);
        }
        known.order.push_back(key);
        // What is past its hour goes, and then the oldest while there are too many.
        while let Some(oldest) = known.order.front().cloned() {
            let over = known.heads.get(&oldest).is_none_or(|(_, at, _)| ticket.at.saturating_duration_since(*at) >= MEMO_FOR);
            if !over && known.order.len() <= MEMO_MAX {
                break;
            }
            known.order.pop_front();
            known.heads.remove(&oldest);
        }
    }

    /// Forgets everything (`SIGHUP`): the next call for each pull request
    /// asks again. For an operator who has replaced a repository under a
    /// name the gateway knew, and does not want to wait the hour. Lookups
    /// already in flight learn nothing.
    pub fn forget(&self) {
        let mut known = self.known();
        known.heads.clear();
        known.order.clear();
        // A lookup in flight began before this, and what it finds is not learned.
        known.floor = known.seq;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_number_has_one_spelling() {
        assert_eq!(number("1"), Some(1));
        assert_eq!(number("42"), Some(42));
        assert_eq!(number("9999999999"), Some(9_999_999_999));
        for bad in ["", "0", "07", "00", "12345678901", "1a", "a1", "-1", "+1", "1.0", "1e3", "0x10", "１", " 1", "1 "] {
            assert_eq!(number(bad), None, "{bad:?}");
        }
    }

    const REPO: &str = "example-org/one";

    fn answer(number: u64, head_ref: &str, head_repo: serde_json::Value, base_repo: serde_json::Value) -> Vec<u8> {
        json!({
            "number": number,
            "state": "open",
            "title": "anything a person wrote",
            "head": { "ref": head_ref, "sha": "0".repeat(40), "repo": head_repo },
            "base": { "ref": "main", "repo": base_repo },
        })
        .to_string()
        .into_bytes()
    }

    fn own(answer: &[u8], number: u64) -> Option<String> {
        match own_head(answer, number, REPO) {
            Judged::Own(head) => Some(head),
            _ => None,
        }
    }

    #[test]
    fn a_pull_request_is_the_repositorys_own_by_two_ids_that_are_numbers_and_equal() {
        let same = || json!({ "id": 7, "full_name": "example-org/one" });
        assert_eq!(own_head(&answer(12, "bot/fix", same(), same()), 12, REPO), Judged::Own("bot/fix".into()));
        // Whatever its branch: whose that is, is the caller's grant's to say.
        assert_eq!(own(&answer(12, "main", same(), same()), 12).as_deref(), Some("main"));

        // A fork with a branch of the same name, and a fork that is gone: not the repository's own.
        assert_eq!(own_head(&answer(12, "bot/fix", json!({ "id": 8 }), same()), 12, REPO), Judged::NotOwn);
        assert_eq!(own_head(&answer(12, "bot/fix", json!(null), same()), 12, REPO), Judged::NotOwn);
        // No base repository; and null is not equal to null.
        assert_eq!(own_head(&answer(12, "bot/fix", same(), json!(null)), 12, REPO), Judged::NotOwn);
        assert_eq!(own_head(&answer(12, "bot/fix", json!(null), json!(null)), 12, REPO), Judged::NotOwn);
        // Ids that are not unsigned integers, though they are the same: not an answer to judge.
        for id in [json!("7"), json!(null), json!(true), json!(7.5), json!(7.0), json!(-7), json!([7]), json!({})] {
            let repo = || json!({ "id": id.clone() });
            assert_eq!(own_head(&answer(12, "bot/fix", repo(), repo()), 12, REPO), Judged::Unreadable, "{id}");
        }
        assert_eq!(own_head(&answer(12, "bot/fix", json!({}), json!({})), 12, REPO), Judged::Unreadable);
        // A repository that is neither null nor an object.
        for repo in [json!(7), json!("x"), json!([]), json!(true)] {
            assert_eq!(own_head(&answer(12, "bot/fix", repo.clone(), same()), 12, REPO), Judged::Unreadable, "{repo}");
            assert_eq!(own_head(&answer(12, "bot/fix", same(), repo.clone()), 12, REPO), Judged::Unreadable, "{repo}");
        }
        // An answer about another repository, or with no name for it, is not about what was asked.
        let named = |name: serde_json::Value| json!({ "id": 7, "full_name": name });
        assert_eq!(own_head(&answer(12, "bot/fix", same(), named(json!("Example-Org/ONE"))), 12, REPO), Judged::Own("bot/fix".into()), "case is not a difference");
        for name in [json!("example-org/two"), json!("other/one"), json!("example-org/one "), json!("example-org/one/x"), json!(""), json!(7), json!(null), json!(["example-org/one"]), json!({})] {
            assert_eq!(own_head(&answer(12, "bot/fix", same(), named(name.clone())), 12, REPO), Judged::Unreadable, "{name}");
            // Whoever the head is: a fork's pull request named for another repository is not an answer to go by.
            assert_eq!(own_head(&answer(12, "bot/fix", json!({ "id": 8 }), named(name.clone())), 12, REPO), Judged::Unreadable, "{name}");
        }
        assert_eq!(own_head(&answer(12, "bot/fix", same(), json!({ "id": 7 })), 12, REPO), Judged::Unreadable, "no name at all");
        // A head that is no branch name is not an answer to go by, though the ids agree.
        for bad in ["", "bot/../main", "bot/x y", "other-org:bot/x", "bot/", "bot//x", "bot/x.lock", "bot/x\n", "bot/\u{7f}"] {
            assert_eq!(own_head(&answer(12, bad, same(), same()), 12, REPO), Judged::Unreadable, "{bad:?}");
        }
        // ... and a fork's with such a head stays a fork's.
        assert_eq!(own_head(&answer(12, "other-org:bot/x", json!({ "id": 8 }), same()), 12, REPO), Judged::NotOwn);
        // Not the pull request that was asked for.
        assert_eq!(own_head(&answer(13, "bot/fix", same(), same()), 12, REPO), Judged::Unreadable);
        // Not the JSON expected, or a field of it left out or of another type.
        for bad in [
            &b""[..],
            b"[]",
            b"null",
            b"{}",
            b"\xff\xfe",
            br#"{"number":12,"head":{"ref":"bot/fix"},"base":{}}"#,
            br#"{"number":12,"head":{"ref":"bot/fix","repo":{"id":7}}}"#,
            br#"{"number":12,"head":{"ref":"bot/fix"},"base":{"repo":{"id":7}}}"#,
            br#"{"number":12,"head":{"ref":"bot/fix","repo":{"id":7}},"base":{}}"#,
            br#"{"number":12,"head":"x","base":{"repo":{"id":7}}}"#,
            br#"{"number":12,"head":{"ref":["bot/fix"],"repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            br#"{"number":12,"head":{"ref":null,"repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            br#"{"number":12,"head":{"repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            br#"{"number":"12","head":{"ref":"bot/fix","repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            br#"{"head":{"ref":"bot/fix","repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            // Said twice: which one a reader keeps is not this gateway's to guess.
            br#"{"number":12,"head":{"ref":"main","repo":{"id":7}},"head":{"ref":"bot/fix","repo":{"id":7}},"base":{"repo":{"id":7}}}"#,
            br#"{"message":"Not Found"}"#,
            b"<html>",
        ] {
            assert_eq!(own_head(bad, 12, REPO), Judged::Unreadable, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    fn pull(upstream: &str, repo: &str, number: u64, prefix: &str) -> Pull {
        Pull { upstream: upstream.into(), repo: repo.into(), number, prefix: prefix.into(), path: String::new() }
    }

    #[test]
    fn a_call_is_admitted_by_its_own_prefix() {
        let wide = pull("hub", "example-org/one", 12, "bot/");
        let narrow = pull("hub", "example-org/one", 12, "bot/agent-a/");
        assert!(wide.admits("bot/fix") && wide.admits("bot/agent-a/fix") && wide.admits("bot/agent-b/fix"));
        assert!(narrow.admits("bot/agent-a/fix"));
        assert!(!narrow.admits("bot/agent-b/fix") && !narrow.admits("bot/fix"));
        // Another branch; the prefix and nothing more; another case; the prefix further in.
        for head in ["main", "feature/bot/fix", "bot", "bot/", "Bot/fix", "robot/fix", " bot/fix", ""] {
            assert!(!wide.admits(head), "{head:?}");
        }
    }

    #[test]
    fn the_memo_holds_a_head_branch_and_no_verdict() {
        let memo = Memo::default();
        let now = Instant::now();
        let one = pull("hub", "example-org/one", 12, "bot/agent-a/");
        assert_eq!(memo.head(&one, now), None);
        memo.learn(&one, "bot/agent-a/fix", memo.begin(now));
        assert_eq!(memo.head(&one, now).as_deref(), Some("bot/agent-a/fix"));
        // The same pull request under another prefix: the same fact, and that prefix's own verdict.
        let other = pull("hub", "example-org/one", 12, "bot/agent-b/");
        let head = memo.head(&other, now).unwrap();
        assert!(one.admits(&head) && !other.admits(&head));
        // Another number, another repository, another upstream: nothing is known.
        for unknown in [pull("hub", "example-org/one", 13, "bot/"), pull("hub", "example-org/two", 12, "bot/"), pull("other", "example-org/one", 12, "bot/")] {
            assert_eq!(memo.head(&unknown, now), None, "{unknown:?}");
        }
        // One forgotten is the one; the rest stay.
        memo.learn(&pull("hub", "example-org/one", 13, "bot/"), "bot/more", memo.begin(now));
        memo.forget_at(&one, memo.begin(now));
        assert_eq!(memo.head(&one, now), None);
        assert_eq!(memo.known().order.len(), 2, "the one forgotten leaves a tombstone, and the other stays");
        assert!(memo.head(&pull("hub", "example-org/one", 13, "bot/"), now).is_some());
        memo.forget();
        assert_eq!(memo.head(&one, now), None);
        // A name no branch has is judged where it was read, and not kept.
        memo.learn(&one, &"x".repeat(HEAD_MAX + 1), memo.begin(now));
        assert_eq!(memo.head(&one, now), None);
    }

    #[test]
    fn the_memo_forgets_after_an_hour() {
        let memo = Memo::default();
        let start = Instant::now();
        let one = pull("hub", "example-org/one", 12, "bot/");
        memo.learn(&one, "bot/fix", memo.begin(start));
        assert!(memo.head(&one, start + MEMO_FOR - Duration::from_secs(1)).is_some());
        assert_eq!(memo.head(&one, start + MEMO_FOR), None);
        // Learned again, it is good for an hour from then, and the old entry's end does not take it.
        let later = start + MEMO_FOR / 2;
        memo.learn(&one, "bot/fix", memo.begin(later));
        let two = pull("hub", "example-org/one", 13, "bot/");
        memo.learn(&two, "bot/more", memo.begin(start + MEMO_FOR + Duration::from_secs(1)));
        assert!(memo.head(&one, start + MEMO_FOR + Duration::from_secs(2)).is_some());
        assert_eq!(memo.head(&one, later + MEMO_FOR), None);
        // What is past its hour is dropped when the next is learned.
        memo.learn(&two, "bot/more", memo.begin(later + MEMO_FOR + MEMO_FOR));
        assert_eq!(memo.known().heads.len(), 1);
    }

    #[test]
    fn the_memo_is_bounded_and_forgets_the_oldest() {
        let memo = Memo::default();
        let now = Instant::now();
        for n in 1..=(MEMO_MAX as u64 + 10) {
            memo.learn(&pull("hub", "example-org/one", n, "bot/"), "bot/fix", memo.begin(now));
        }
        assert_eq!(memo.head(&pull("hub", "example-org/one", 1, "bot/"), now), None);
        assert_eq!(memo.head(&pull("hub", "example-org/one", 10, "bot/"), now), None);
        assert!(memo.head(&pull("hub", "example-org/one", 11, "bot/"), now).is_some());
        assert!(memo.head(&pull("hub", "example-org/one", MEMO_MAX as u64 + 10, "bot/"), now).is_some());
        assert_eq!(memo.known().heads.len(), MEMO_MAX);
        // One learned over and over takes one place.
        for _ in 0..100 {
            memo.learn(&pull("hub", "example-org/one", 11, "bot/"), "bot/fix", memo.begin(now));
        }
        assert_eq!(memo.known().heads.len(), MEMO_MAX);
        assert_eq!(memo.known().order.len(), MEMO_MAX);
        assert!(memo.head(&pull("hub", "example-org/one", 11, "bot/"), now).is_some());
        assert!(memo.head(&pull("hub", "example-org/one", 12, "bot/"), now).is_some());
    }

    #[test]
    fn the_lookup_that_started_last_wins() {
        let memo = Memo::default();
        let t0 = Instant::now();
        let one = pull("hub", "example-org/one", 12, "bot/");
        let (older, newer) = (memo.begin(t0), memo.begin(t0));
        assert_ne!(older.seq, newer.seq, "two lookups cannot tie, though the clock does");

        // An older lookup that ends after a newer one forgot is ignored, though they began at one instant.
        memo.forget_at(&one, newer);
        memo.learn(&one, "bot/stale", older);
        assert_eq!(memo.head(&one, t0), None);
        // ... and so is an older forget after a newer learn.
        let (older, newer) = (memo.begin(t0), memo.begin(t0));
        memo.learn(&one, "bot/fresh", newer);
        memo.forget_at(&one, older);
        assert_eq!(memo.head(&one, t0).as_deref(), Some("bot/fresh"));
        // Older learn after a newer learn: the newer stays.
        memo.learn(&one, "bot/stale", older);
        assert_eq!(memo.head(&one, t0).as_deref(), Some("bot/fresh"));
        // A later one replaces; a forget after a learn takes it.
        memo.forget_at(&one, memo.begin(t0));
        assert_eq!(memo.head(&one, t0), None);
        memo.learn(&one, "bot/again", memo.begin(t0));
        assert_eq!(memo.head(&one, t0).as_deref(), Some("bot/again"));
        // Another pull request is its own.
        assert_eq!(memo.head(&pull("hub", "example-org/one", 13, "bot/"), t0), None);
    }

    #[test]
    fn a_forget_all_fences_off_the_lookups_in_flight() {
        let memo = Memo::default();
        let now = Instant::now();
        let one = pull("hub", "example-org/one", 12, "bot/");
        let before = memo.begin(now);
        memo.learn(&one, "bot/old", memo.begin(now));
        memo.forget();
        assert_eq!(memo.head(&one, now), None);
        // Began before the forgetting, ends after it: learns nothing, and leaves no tombstone either.
        memo.learn(&one, "bot/stale", before);
        memo.forget_at(&one, before);
        assert_eq!(memo.head(&one, now), None);
        assert!(memo.known().heads.is_empty());
        // Began after it: learned.
        memo.learn(&one, "bot/new", memo.begin(now));
        assert_eq!(memo.head(&one, now).as_deref(), Some("bot/new"));
    }

    #[test]
    fn a_tombstone_expires_and_the_bound_holds_with_tombstones() {
        let memo = Memo::default();
        let start = Instant::now();
        let one = pull("hub", "example-org/one", 12, "bot/");
        let early = memo.begin(start);
        memo.forget_at(&one, memo.begin(start));
        assert_eq!(memo.known().heads.len(), 1);
        // Past its hour it is dropped when the next is put.
        let later = start + MEMO_FOR + Duration::from_secs(1);
        memo.learn(&pull("hub", "example-org/one", 13, "bot/"), "bot/x", memo.begin(later));
        assert_eq!(memo.known().heads.len(), 1);
        memo.learn(&one, "bot/new", early);
        assert_eq!(memo.head(&one, start).as_deref(), Some("bot/new"));

        // Tombstones and entries share the bound and the one queue.
        let memo = Memo::default();
        let now = Instant::now();
        for n in 1..=(MEMO_MAX as u64 + 10) {
            let p = pull("hub", "example-org/one", n, "bot/");
            if n % 2 == 0 {
                memo.forget_at(&p, memo.begin(now));
            } else {
                memo.learn(&p, "bot/fix", memo.begin(now));
            }
        }
        assert_eq!(memo.known().heads.len(), MEMO_MAX);
        assert_eq!(memo.known().order.len(), MEMO_MAX);
        assert!(memo.known().heads.get(&("hub".to_string(), "example-org/one".to_string(), 1)).is_none(), "the oldest went first");
        assert!(memo.known().heads.get(&("hub".to_string(), "example-org/one".to_string(), MEMO_MAX as u64 + 10)).is_some());
        // One forgotten over and over takes one place.
        for _ in 0..50 {
            memo.forget_at(&pull("hub", "example-org/one", MEMO_MAX as u64 + 10, "bot/"), memo.begin(now));
        }
        assert_eq!(memo.known().order.len(), MEMO_MAX);
    }
}
