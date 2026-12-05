//! What a push asks for, read from its own bytes (proposal 0005, `H-18`).
//!
//! A guest pushes to a Git host through the gateway, and the gateway holds
//! the token. So whether a push is allowed is decided here, from the body of
//! `POST …/git-receive-pack`, before one byte of it goes to the Git host.
//! Nothing here does I/O: a caller hands over the whole body, gets back the
//! ref updates it asks for (`parse_push`), and asks whether a policy allows
//! them (`judge_push`).
//!
//! The body, in Git's grammar (gitprotocol-pack(5), *Reference Update
//! Request*):
//!
//! ```text
//! update-requests = *shallow ( command-list | push-cert )
//! shallow         = PKT-LINE("shallow" SP obj-id)
//! command-list    = PKT-LINE(command NUL capability-list) *PKT-LINE(command) flush-pkt
//! command         = old-id SP new-id SP refname
//! ```
//!
//! and then a pack, unless every command is a delete.
//!
//! Two readers see these bytes: this one, and then the Git host's. A push is
//! judged rightly only while both read the same commands out of them, so
//! this reader takes less than Git's does wherever a second reading could
//! hide. Git's own `receive-pack` (2.43, tried against these cases) takes a
//! pkt-line length and an object id in either case of hex; ends the command
//! list at a delimiter packet as it does at the flush; takes a capability
//! list after a NUL on any line, not the first alone; and splits that list
//! on a tab or a newline as on a space, so that `agent=x<TAB>push-options`
//! asks for push options. Here lengths and ids are lowercase, a special
//! packet is refused, a NUL belongs to the first command only, a capability
//! is one of a short list, and a capability's value holds no whitespace.
//! `push-options` is refused outright: it would put a second pkt-line
//! section between the commands and the pack, which nothing here reads. A
//! push certificate carries its commands inside a signed text, and is
//! refused for the same reason.
//!
//! What this cannot judge. A command's `old` id is the caller's claim: one
//! that says `old = 0` for a branch that exists is caught by the Git host,
//! which checks the claim against the ref, and not here, where the remote's
//! refs are not seen. For the same reason a move of an existing ref is not
//! known to be a fast-forward (`K-19`). And which ref a push names says
//! nothing of what its commits hold (`K-23`).
//!
//! A refusal names a rule in a closed phrase (`Why::reason`), and the sentence a
//! caller is told BEGINS with that phrase, then says what to do instead (`advice`).
//! Nothing of the caller's bytes is ever in one: the advice is built from the
//! grant's own policy.

/// The command section of a push may be at most this long (everything up to and including the flush).
pub const COMMANDS_MAX_BYTES: usize = 64 << 10;

/// The longest pkt-line Git allows, its four length digits included.
const PKT_MAX: usize = 65520;
/// The most ref updates in one push.
const COMMANDS_MAX: usize = 256;
/// The longest ref name taken.
const REFNAME_MAX: usize = 1024;
/// The longest value of `agent=` or `session-id=`.
const CAP_VALUE_MAX: usize = 256;
/// A pack's header: `PACK`, a version, a count of objects.
const PACK_HEADER: usize = 12;

/// One ref update a push asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub refname: String,
}

fn zero(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b == b'0')
}

impl Command {
    /// The caller says the ref does not exist yet (`old` is all zeros).
    pub fn is_create(&self) -> bool {
        zero(&self.old)
    }

    /// The ref is to be removed (`new` is all zeros).
    pub fn is_delete(&self) -> bool {
        zero(&self.new)
    }
}

/// What a push may do: the menu's policy with the grant's tightening already folded in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushPolicy {
    /// Branches must be `refs/heads/<branch_prefix>…` (e.g. `bot/`). None: any branch.
    pub branch_prefix: Option<String>,
    pub allow_tags: bool,
    /// Tags must be `refs/tags/<tag_prefix>…`. None: any tag (when tags are allowed at all).
    pub tag_prefix: Option<String>,
    pub allow_delete: bool,
    /// Whether a ref that exists may be moved (old != 0 and new != 0).
    pub allow_update_existing: bool,
    /// Full ref names never written, whatever else allows them.
    pub protected_refs: Vec<String>,
}

/// Which rule refused a well-formed push. `reason` is the closed phrase that names
/// the rule; `advice` is the sentence a caller is told, with what to do instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    NoTags,
    NotBranchOrTag,
    /// Outside the branch prefix (`tag: false`) or the tag prefix.
    OutsidePrefix { tag: bool },
    PrefixOnly { tag: bool },
    Protected,
    NoDelete,
    NoMove { tag: bool },
    BadName,
    NoCommand,
}

impl Why {
    pub fn reason(self) -> &'static str {
        match self {
            Why::NoTags => "tags may not be pushed",
            Why::NotBranchOrTag => "only branches and tags may be pushed",
            Why::OutsidePrefix { .. } => "the ref is outside the allowed prefix",
            Why::PrefixOnly { .. } => "the ref is the prefix and nothing more",
            Why::Protected => "the ref is protected",
            Why::NoDelete => "deleting a ref is not allowed",
            Why::NoMove { .. } => "moving an existing ref is not allowed",
            Why::BadName => "a ref name that is not well-formed",
            Why::NoCommand => "a push with no command",
        }
    }
}

/// A prefix of the caller's own grant, as it may be written into a sentence: only the
/// bytes a valid prefix holds (`[A-Za-z0-9._/-]`), and short.
fn shown(prefix: Option<&str>) -> Option<&str> {
    prefix.filter(|p| !p.is_empty() && p.len() <= 64 && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')))
}

/// What a caller is told when `why` refused its push: the closed phrase of the rule, then
/// what to do instead. Built from the grant's own policy, never from a ref the caller sent.
/// Under 300 bytes, plain ASCII. The example is a concrete refspec, not a placeholder (which
/// would itself be a valid ref name).
pub fn advice(why: Why, policy: &PushPolicy, host_agent: bool) -> String {
    // A host agent is not a sandbox: the same advice, said of the caller.
    let who = if host_agent { "this caller" } else { "this sandbox" };
    let bp = shown(policy.branch_prefix.as_deref());
    let example = match bp {
        Some(p) => format!("HEAD:refs/heads/{p}my-change"),
        None => "HEAD:refs/heads/my-change".to_string(),
    };
    let phrase = why.reason();
    let rest = match why {
        Why::NoTags => format!("tags may not be pushed from {who}, and no other way of pushing will change that"),
        Why::NotBranchOrTag => format!("only branches (and tags where allowed) can be pushed from {who}; push to {example} instead"),
        Why::OutsidePrefix { tag: false } | Why::PrefixOnly { tag: false } => match bp {
            Some(p) => format!("pushes from {who} go to branches under {p} only; push to {example} instead"),
            None => format!("push to a branch name this grant allows (branch_prefix, listed at GET /_grants), such as {example}"),
        },
        Why::OutsidePrefix { tag: true } | Why::PrefixOnly { tag: true } => match shown(policy.tag_prefix.as_deref()) {
            Some(p) => format!("tags from {who} must start with {p}; push to HEAD:refs/tags/{p}my-tag instead"),
            None => "tag names must follow this grant's tag_prefix, listed at GET /_grants".to_string(),
        },
        Why::Protected => match bp {
            Some(p) => format!("that ref is never written from {who}; push to a branch under {p} and open a pull request instead"),
            None => format!("that ref is never written from {who}; push to another branch and open a pull request instead"),
        },
        Why::NoDelete => format!("no ref can be deleted from {who}, and no other way of pushing will change that"),
        Why::NoMove { tag: false } => format!("{who} may only create branches, not move one that exists; push to a new branch name instead"),
        Why::NoMove { tag: true } => format!("{who} may only create tags, not move one that exists; push to a new tag name instead"),
        Why::BadName => format!("choose a plain name such as {example}"),
        Why::NoCommand => return phrase.to_string(),
    };
    format!("{phrase}: {rest}")
}

/// The sentence for a push this gateway cannot read, `bad_request` as ever. It begins with the
/// phrase it always had; for the two reasons that name a ref, it says what the gateway takes and
/// what to do, without the name. For "not well-formed" it states every rule `check_ref_format`
/// applies (any name that function refuses, `HEAD` included, gets this sentence), so that a name
/// made to fit it is never refused for this reason again.
pub fn malformed_advice(reason: &str) -> String {
    let phrase = "the push is not one this gateway takes";
    match reason {
        "a ref name that is not well-formed" => format!(
            "{phrase}: a ref name in it is not one this gateway takes. It takes a full ref name such as refs/heads/<prefix>my-change: starting with refs/, printable ASCII only, no space or any of ~ ^ : ? * [ \\, no .. or @{{, no empty part, no part starting with a dot or ending in .lock, and no trailing dot; push the other refs separately"
        ),
        "a ref name that is too long" => format!("{phrase}: a ref name in it is too long; push that ref with a shorter name, and the others separately"),
        _ => phrase.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// The bytes are not a push this gateway takes: answered 400, word `bad_request`.
    Malformed(&'static str),
    /// A well-formed push that asks for something not allowed: answered 403, word `scope`.
    Refused(Why),
}

impl PushError {
    /// Which rule refused: a short closed phrase, never a caller's bytes.
    pub fn reason(self) -> &'static str {
        match self {
            PushError::Malformed(reason) => reason,
            PushError::Refused(why) => why.reason(),
        }
    }
}

use PushError::{Malformed, Refused};

enum Pkt<'a> {
    Flush,
    Data(&'a [u8]),
}

/// The pkt-line at the front of `buf`, and what follows it.
fn read_pkt(buf: &[u8]) -> Result<(Pkt<'_>, &[u8]), PushError> {
    let Some(digits) = buf.get(..4) else { return Err(Malformed("a pkt-line is cut short")) };
    let mut len = 0usize;
    for &d in digits {
        // Lowercase only: Git writes `%04x`, and one spelling of a length is one reading of it.
        let v = match d {
            b'0'..=b'9' => d - b'0',
            b'a'..=b'f' => d - b'a' + 10,
            _ => return Err(Malformed("a pkt-line length that is not four lowercase hex digits")),
        };
        len = (len << 4) | usize::from(v);
    }
    match len {
        0 => Ok((Pkt::Flush, &buf[4..])),
        // 0001 and 0002 are protocol v2's delimiter and response-end; 0003 is no packet at all.
        1..=3 => Err(Malformed("a special pkt-line in a push")),
        4 => Err(Malformed("an empty pkt-line")),
        _ if len > PKT_MAX => Err(Malformed("a pkt-line longer than Git allows")),
        _ => match buf.get(4..len) {
            Some(data) => Ok((Pkt::Data(data), &buf[len..])),
            None => Err(Malformed("a pkt-line is cut short")),
        },
    }
}

/// An object id as Git writes one: lowercase hex, as long as SHA-1's or SHA-256's.
fn oid(id: &[u8]) -> Result<&str, PushError> {
    let hex = id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match std::str::from_utf8(id) {
        Ok(s) if hex && matches!(id.len(), 40 | 64) => Ok(s),
        _ => Err(Malformed("an object id that is not 40 or 64 lowercase hex digits")),
    }
}

/// Every id in one push is of one hash: the first one seen says which.
fn one_width(width: &mut Option<usize>, id: &str) -> Result<(), PushError> {
    if *width.get_or_insert(id.len()) == id.len() {
        Ok(())
    } else {
        Err(Malformed("object ids of two lengths in one push"))
    }
}

/// `old SP new SP refname`, each part in its one form.
fn command(text: &[u8]) -> Result<Command, PushError> {
    let mut parts = text.splitn(3, |&b| b == b' ');
    let (Some(old), Some(new), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Malformed("a command that is not `old new ref`"));
    };
    let (old, new) = (oid(old)?, oid(new)?);
    if old.len() != new.len() {
        return Err(Malformed("object ids of two lengths in one push"));
    }
    if old == new {
        return Err(Malformed("a command whose old and new ids are the same"));
    }
    if name.len() > REFNAME_MAX {
        return Err(Malformed("a ref name that is too long"));
    }
    // Whatever follows the second space is the name, further spaces and all: the rules
    // for a name then refuse it, where splitting again would have dropped a part unseen.
    let Some(name) = std::str::from_utf8(name).ok().filter(|n| check_ref_format(n)) else {
        return Err(Malformed("a ref name that is not well-formed"));
    };
    Ok(Command { old: old.to_string(), new: new.to_string(), refname: name.to_string() })
}

/// The capability list of the first command, against the allowlist. `width` is the length
/// of the ids in this push, which an `object-format` in the list has to agree with.
fn capabilities(list: &[u8], width: usize) -> Result<(), PushError> {
    let list = list.strip_suffix(b"\n").unwrap_or(list);
    // Git itself writes the list with a space in front of every capability, the first
    // included, so an empty piece between two spaces is no capability and no harm.
    for cap in list.split(|&b| b == b' ').filter(|c| !c.is_empty()) {
        let format = match cap {
            b"report-status" | b"report-status-v2" | b"side-band-64k" | b"quiet" | b"ofs-delta" | b"delete-refs" | b"atomic" => None,
            b"object-format=sha1" => Some(40),
            b"object-format=sha256" => Some(64),
            b"push-options" => return Err(Malformed("push-options is not taken")),
            _ => {
                // Printable and no space, which is also no tab and no newline: Git's reader
                // would start a new capability at either, and this one would not have seen it.
                let value = cap.strip_prefix(b"agent=").or_else(|| cap.strip_prefix(b"session-id="));
                let taken = value.is_some_and(|v| (1..=CAP_VALUE_MAX).contains(&v.len()) && v.iter().all(u8::is_ascii_graphic));
                if !taken {
                    return Err(Malformed("a capability that is not taken"));
                }
                None
            }
        };
        if format.is_some_and(|f| f != width) {
            return Err(Malformed("object ids that are not of the object format named"));
        }
    }
    Ok(())
}

/// The whole request body of `POST …/git-receive-pack`: its commands, if it is well-formed.
pub fn parse_push(body: &[u8]) -> Result<Vec<Command>, PushError> {
    let mut commands: Vec<Command> = Vec::new();
    let mut width = None;
    let mut rest = body;
    loop {
        let (pkt, after) = read_pkt(rest)?;
        rest = after;
        if body.len() - rest.len() > COMMANDS_MAX_BYTES {
            return Err(Malformed("the command section is too long"));
        }
        let Pkt::Data(line) = pkt else { break };

        if line.starts_with(b"push-cert") {
            return Err(Malformed("a push certificate is not taken"));
        }
        if let Some(id) = line.strip_prefix(b"shallow ") {
            // A push from a shallow clone opens with the commits its history stops at.
            // Git's reader takes such a line anywhere; its grammar puts them first.
            if !commands.is_empty() {
                return Err(Malformed("a shallow line after a command"));
            }
            one_width(&mut width, oid(id.strip_suffix(b"\n").unwrap_or(id))?)?;
            continue;
        }

        let cmd = if commands.is_empty() {
            // The first command: one NUL, and the capability list after it. A newline
            // before the NUL is not a line's end, so it stays in the name and fails there.
            let Some(nul) = line.iter().position(|&b| b == 0) else {
                return Err(Malformed("the first command has no capability list"));
            };
            let (text, caps) = (&line[..nul], &line[nul + 1..]);
            if caps.contains(&0) {
                return Err(Malformed("a second NUL in the first command"));
            }
            let cmd = command(text)?;
            one_width(&mut width, &cmd.old)?;
            capabilities(caps, cmd.old.len())?;
            cmd
        } else {
            // Git's reader would take a second capability list here, and add what it
            // asks for to what the first asked: a list this reader had not judged.
            if line.contains(&0) {
                return Err(Malformed("a NUL after the first command"));
            }
            let cmd = command(line.strip_suffix(b"\n").unwrap_or(line))?;
            one_width(&mut width, &cmd.old)?;
            cmd
        };
        if commands.len() == COMMANDS_MAX {
            return Err(Malformed("too many commands in one push"));
        }
        if commands.iter().any(|c| c.refname == cmd.refname) {
            return Err(Malformed("the same ref twice in one push"));
        }
        commands.push(cmd);
    }

    if commands.is_empty() {
        return Err(Malformed("a push with no command"));
    }
    // What follows the flush is the pack and nothing else, or nothing at all: Git sends
    // no pack when every command is a delete, and always one otherwise (an empty pack,
    // if the host has the objects). The pack is not read past its header here.
    if commands.iter().all(Command::is_delete) {
        if !rest.is_empty() {
            return Err(Malformed("bytes after a push that only deletes"));
        }
    } else if !matches!(rest.get(..PACK_HEADER), Some([b'P', b'A', b'C', b'K', 0, 0, 0, 2 | 3, ..])) {
        return Err(Malformed("the commands are not followed by a pack"));
    }
    Ok(commands)
}

fn ref_byte(b: u8) -> bool {
    // 0x21..0x7f: no control byte, no space, no DEL, nothing outside ASCII.
    (0x21..0x7f).contains(&b) && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
}

fn ref_component(c: &str) -> bool {
    !c.is_empty() && !c.starts_with('.') && !c.ends_with(".lock")
}

/// `git check-ref-format` (the full-refname rules), as a function.
///
/// Git's rules, all of them: two components or more; none empty (no `//`,
/// no `/` at either end), none starting with `.`, none ending in `.lock`;
/// no `..` and no `@{` anywhere; no control byte, DEL, space, `~`, `^`,
/// `:`, `?`, `*`, `[` or `\`; not ending in `.`; not the one character `@`.
///
/// And two of this gateway's own. The name starts with `refs/`, since no
/// other name is ever written here (which is also why `@` alone and a name
/// of one component never get as far as their own rules). And no byte is
/// outside ASCII: Git allows those, but then two names can be one name to a
/// host that folds case or normalises Unicode, and a rule that names a
/// protected ref could not know every spelling of it.
pub fn check_ref_format(refname: &str) -> bool {
    let Some(rest) = refname.strip_prefix("refs/") else { return false };
    refname.bytes().all(ref_byte)
        && !refname.ends_with('.')
        && !refname.contains("..")
        && !refname.contains("@{")
        && rest.split('/').all(ref_component)
}

fn judge(c: &Command, policy: &PushPolicy) -> Result<(), PushError> {
    let name = c.refname.as_str();
    let is_tag = name.starts_with("refs/tags/");
    let (rest, prefix) = if let Some(rest) = name.strip_prefix("refs/heads/") {
        (rest, policy.branch_prefix.as_deref())
    } else if let Some(rest) = name.strip_prefix("refs/tags/") {
        if !policy.allow_tags {
            return Err(Refused(Why::NoTags));
        }
        (rest, policy.tag_prefix.as_deref())
    } else {
        // refs/pull, refs/notes, refs/remotes, refs/meta, HEAD and whatever a host adds next.
        return Err(Refused(Why::NotBranchOrTag));
    };
    // On the bytes as they are. A prefix ends where its author ended it: `bot/` admits
    // `bot/x` and not `bot`, `bot` admits `bot-x` too.
    let rest = match prefix {
        Some(p) => rest.strip_prefix(p).ok_or(Refused(Why::OutsidePrefix { tag: is_tag }))?,
        None => rest,
    };
    if rest.is_empty() {
        return Err(Refused(Why::PrefixOnly { tag: is_tag }));
    }
    // Without regard to ASCII case, deliberately, where the prefixes above are exact: on
    // a host whose filesystem or policy folds case, `refs/heads/Main` is `refs/heads/main`,
    // and must not slip past a rule that names the one spelling. Refusing a name that a
    // case-sensitive host would have kept apart costs a caller one branch name.
    if policy.protected_refs.iter().any(|p| p.eq_ignore_ascii_case(name)) {
        return Err(Refused(Why::Protected));
    }
    if c.is_delete() {
        if !policy.allow_delete {
            return Err(Refused(Why::NoDelete));
        }
    } else if !c.is_create() && !policy.allow_update_existing {
        // `old` is the caller's word. One that says "new" of a ref that exists passes
        // here and is refused by the Git host, which holds the ref (`K-19`).
        return Err(Refused(Why::NoMove { tag: is_tag }));
    }
    // `parse_push` has said so already; a command built any other way has not been asked.
    if !check_ref_format(name) {
        return Err(Refused(Why::BadName));
    }
    Ok(())
}

/// Whether every command is allowed. One that is not refuses the whole push.
///
/// No command at all is refused too: `parse_push` never returns that, and
/// "nothing was forbidden" is not the answer to give a caller that lost them.
pub fn judge_push(commands: &[Command], policy: &PushPolicy) -> Result<(), PushError> {
    if commands.is_empty() {
        return Err(Refused(Why::NoCommand));
    }
    commands.iter().try_for_each(|c| judge(c, policy))
}

#[cfg(test)]
mod tests {
    use super::*;

    const Z: &str = "0000000000000000000000000000000000000000";
    const A: &str = "c44920d6ec6823a5128a1c1dea5a4a7fc15fd4b5";
    const B: &str = "cfd93fc49f26d774579ba3fe3636177ca6470b69";
    const Z256: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const A256: &str = "fb5301c8383f586e28d7e9ef5db56d67e4806e3d705997574f606f3178d78fd6";
    /// The pack Git sends when the host has every object already: a header that counts none, and its SHA-1.
    const EMPTY_PACK: &str = "5041434b0000000200000000029d08823bd8a8eab510ad6ac75c823cfd3ed31e";
    /// The pack of the first capture below: the one commit `A`, its tree, its blob.
    const PACK_OF_A: &str = concat!(
        "5041434b00000002000000039a08789c8dca5d0ac2300c00e0f79e22efc24863ff02225e25ebb24db0564a061e5f8fb0",
        "eff9b3a10a3570e1bc12af5c3c0bca9c4ac4252b5108d78845bc102fd1c9617b1f6070b3877ea57d5e3af5b1ddc1e794",
        "896242840bfeb9da5b7b9ae9a9ecfa5bdd0fc1a826d6ad01789c33343030333151486470ddd9bccf6cbb0d7bc79d397b",
        "b6e7ec6ef853bd211c00987d0cb833789ccbc8e40200021700dc8bd0173f1f7aa025d4f0562609b04a8e2ff7904d",
    );

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn pkt(data: &[u8]) -> Vec<u8> {
        let mut out = format!("{:04x}", data.len() + 4).into_bytes();
        out.extend_from_slice(data);
        out
    }

    /// A body: each line as a pkt-line, the flush, and what follows it.
    fn push(lines: &[&[u8]], tail: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = lines.iter().flat_map(|l| pkt(l)).collect();
        out.extend_from_slice(b"0000");
        out.extend_from_slice(tail);
        out
    }

    fn pack() -> Vec<u8> {
        hex(EMPTY_PACK)
    }

    /// A push that creates `name`, with the capability list `caps`.
    fn create_with(name: &str, caps: &str) -> Vec<u8> {
        push(&[format!("{Z} {A} {name}\0{caps}").as_bytes()], &pack())
    }

    fn create(name: &str) -> Vec<u8> {
        create_with(name, "report-status\n")
    }

    fn cmd(old: &str, new: &str, refname: &str) -> Command {
        Command { old: old.into(), new: new.into(), refname: refname.into() }
    }

    fn malformed(body: &[u8]) -> &'static str {
        match parse_push(body) {
            Err(e @ PushError::Malformed(reason)) => {
                assert_eq!(e.reason(), reason);
                reason
            }
            other => panic!("not refused as malformed: {other:?}"),
        }
    }

    fn refused(commands: &[Command], policy: &PushPolicy) -> &'static str {
        match judge_push(commands, policy) {
            Err(PushError::Refused(why)) => why.reason(),
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn advice_begins_with_the_rule_and_names_the_grants_own_prefix() {
        let all = [
            Why::NoTags, Why::NotBranchOrTag, Why::OutsidePrefix { tag: false }, Why::OutsidePrefix { tag: true },
            Why::PrefixOnly { tag: false }, Why::PrefixOnly { tag: true }, Why::Protected, Why::NoDelete,
            Why::NoMove { tag: false }, Why::NoMove { tag: true }, Why::BadName, Why::NoCommand,
        ];
        let p = PushPolicy { allow_tags: true, tag_prefix: Some("v".into()), ..bot() };
        let longest = "p".repeat(63) + "/";
        let wide = PushPolicy { branch_prefix: Some(longest.clone()), tag_prefix: Some(longest.clone()), ..p.clone() };
        for policy in [&p, &wide] {
            for why in all {
                let text = advice(why, policy, false);
                assert!(text.starts_with(why.reason()), "{why:?}: {text:?}");
                assert!(text.len() < 300 && text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{why:?}: {} bytes {text:?}", text.len());
                assert!(!text.contains('<') && !text.contains('>'), "{text:?}");
            }
        }
        // Said to a host agent, it is "this caller", never "this sandbox".
        for why in all {
            let text = advice(why, &p, true);
            assert!(!text.contains("sandbox"), "{why:?}: {text:?}");
        }
        assert_eq!(
            advice(Why::OutsidePrefix { tag: false }, &p, false),
            "the ref is outside the allowed prefix: pushes from this sandbox go to branches under bot/ only; push to HEAD:refs/heads/bot/my-change instead"
        );
        assert!(advice(Why::Protected, &p, false).contains("push to a branch under bot/ and open a pull request"));
        assert!(advice(Why::NoMove { tag: false }, &p, false).contains("create branches") && advice(Why::NoMove { tag: false }, &p, false).contains("new branch name"));
        let tag_move = advice(Why::NoMove { tag: true }, &p, false);
        assert!(tag_move.contains("create tags") && !tag_move.contains("branch"), "{tag_move}");
        assert!(advice(Why::OutsidePrefix { tag: true }, &p, false).contains("must start with v; push to HEAD:refs/tags/vmy-tag"));
        // A prefix that a valid prefix cannot be is not written into a sentence, and no ref name ever is.
        for odd in ["bot/\u{1b}[31m", "b ot/", "bot/<x>", "bot/'x", &"x".repeat(65), ""] {
            let q = PushPolicy { branch_prefix: Some(odd.to_string()), ..bot() };
            for why in all {
                let text = advice(why, &q, false);
                assert!(odd.is_empty() || !text.contains(odd), "{why:?}: {text:?}");
                assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text:?}");
            }
        }
        let none = PushPolicy { branch_prefix: None, ..bot() };
        assert!(advice(Why::OutsidePrefix { tag: false }, &none, false).contains("HEAD:refs/heads/my-change"));
    }

    #[test]
    fn a_push_that_cannot_be_read_says_the_rule_for_a_ref_name_and_never_the_name() {
        let ascii = malformed_advice("a ref name that is not well-formed");
        assert!(ascii.starts_with("the push is not one this gateway takes: ") && ascii.contains("printable ASCII") && ascii.contains("separately"), "{ascii}");
        assert!(ascii.len() < 400 && ascii.is_ascii(), "{} {ascii}", ascii.len());
        // True for every refusal: a name made as the sentence says (with the one prefix) passes,
        // and each rule it names is one `check_ref_format` applies.
        assert!(check_ref_format("refs/heads/bot/my-change"));
        for bad in ["HEAD", "heads/x", "refs/heads/a//b", "refs/heads/.x", "refs/heads/x.", "refs/heads/a@{b", "refs/heads/x.lock", "refs/heads/a..b", "refs/heads/a b", "refs/heads/caf\u{e9}", "refs/heads/a~b"] {
            assert!(!check_ref_format(bad), "{bad}");
        }
        for word in ["refs/", "printable ASCII", "no empty part", "starting with a dot", ".lock", "trailing dot", "@{", ".."] {
            assert!(ascii.contains(word), "the sentence leaves out {word:?}");
        }
        assert!(malformed_advice("a ref name that is too long").contains("shorter name"));
        assert_eq!(malformed_advice("an empty pkt-line"), "the push is not one this gateway takes");
        // The reason a name with a byte outside ASCII gets from the parser.
        let body = push(&[format!("{Z} {A} refs/heads/bot/caf\u{e9}\0report-status\n").as_bytes()], &pack());
        assert_eq!(parse_push(&body), Err(PushError::Malformed("a ref name that is not well-formed")));
    }

    /// The policy of a bot that may open branches under `bot/` and do nothing else.
    fn bot() -> PushPolicy {
        PushPolicy {
            branch_prefix: Some("bot/".into()),
            allow_tags: false,
            tag_prefix: None,
            allow_delete: false,
            allow_update_existing: false,
            protected_refs: vec!["refs/heads/main".into(), "refs/heads/master".into()],
        }
    }

    /// A policy that allows whatever a policy can allow.
    fn open() -> PushPolicy {
        PushPolicy { branch_prefix: None, allow_tags: true, tag_prefix: None, allow_delete: true, allow_update_existing: true, protected_refs: vec![] }
    }

    // What Git really sends. Each of these was captured from git 2.43.0 pushing over
    // smart HTTP to a `git receive-pack --stateless-rpc` on loopback, and is the request
    // body byte for byte: the command lines as text here, the pack as hex.

    #[test]
    fn a_new_branch_as_git_sends_it() {
        let mut body = Vec::new();
        body.extend_from_slice(b"00b40000000000000000000000000000000000000000 c44920d6ec6823a5128a1c1dea5a4a7fc15fd4b5 refs/heads/bot/topic\0 report-status-v2 side-band-64k quiet object-format=sha1 agent=git/2.43.0");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&hex(PACK_OF_A));
        assert_eq!(body.len(), 374, "as captured");
        let commands = parse_push(&body).unwrap();
        assert_eq!(commands, vec![cmd(Z, A, "refs/heads/bot/topic")]);
        assert!(commands[0].is_create() && !commands[0].is_delete());
        assert_eq!(judge_push(&commands, &bot()), Ok(()));
    }

    #[test]
    fn a_branch_and_a_tag_a_move_and_a_delete_as_git_sends_them() {
        // Two refs in one push, the second line bare: no NUL, and no newline either.
        let two = push(
            &[
                format!("{Z} {B} refs/heads/bot/two\0 report-status-v2 side-band-64k quiet object-format=sha1 agent=git/2.43.0").as_bytes(),
                format!("{Z} {B} refs/tags/v1").as_bytes(),
            ],
            &pack(),
        );
        assert!(two.starts_with(b"00b2") && two[0xb2..].starts_with(b"0062"), "the lengths git wrote");
        let commands = parse_push(&two).unwrap();
        assert_eq!(commands, vec![cmd(Z, B, "refs/heads/bot/two"), cmd(Z, B, "refs/tags/v1")]);
        assert_eq!(refused(&commands, &bot()), "tags may not be pushed");
        assert_eq!(judge_push(&commands, &PushPolicy { allow_tags: true, ..bot() }), Ok(()));

        // A move of a branch the host has: 216 bytes, the pack empty.
        let moved = push(&[format!("{A} {B} refs/heads/bot/topic\0 report-status-v2 side-band-64k quiet object-format=sha1 agent=git/2.43.0").as_bytes()], &pack());
        assert_eq!(moved.len(), 216);
        let commands = parse_push(&moved).unwrap();
        assert!(!commands[0].is_create() && !commands[0].is_delete());
        assert_eq!(refused(&commands, &bot()), "moving an existing ref is not allowed");
        assert_eq!(judge_push(&commands, &PushPolicy { allow_update_existing: true, ..bot() }), Ok(()));

        // A delete: 182 bytes, and the body ends at the flush.
        let delete = push(&[format!("{B} {Z} refs/heads/bot/two\0 report-status-v2 side-band-64k quiet object-format=sha1 agent=git/2.43.0").as_bytes()], b"");
        assert_eq!(delete.len(), 182);
        let commands = parse_push(&delete).unwrap();
        assert!(commands[0].is_delete() && !commands[0].is_create());
        assert_eq!(refused(&commands, &bot()), "deleting a ref is not allowed");
        assert_eq!(judge_push(&commands, &PushPolicy { allow_delete: true, ..bot() }), Ok(()));
    }

    #[test]
    fn a_push_from_a_shallow_clone_as_git_sends_it() {
        let mut body = Vec::new();
        body.extend_from_slice(b"0035shallow cfd93fc49f26d774579ba3fe3636177ca6470b69\n");
        body.extend_from_slice(b"00b60000000000000000000000000000000000000000 8d65e569c0c55160b147d06bfac4cf931f1a1bb9 refs/heads/bot/shallow\0 report-status-v2 side-band-64k quiet object-format=sha1 agent=git/2.43.0");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&hex(concat!(
            "5041434b00000002000000039e0b789c8dca510ac2300c00d0ff9ea2ff8234e996b420e255b23675c266a546f4f87a04",
            "dff7b3a1ea59924604552459721001ac90126a82c44d0114534506f790a177f3a5d51c5b997243aaccd3cc7991d83452",
            "24602e42138785b29397ad7d78f327bbe847f6c7a6c73eae670f4c8c385308fe107e5ce9fb7e33d3bfb27baeb26dfded",
            "be7ea4369aaa03789c333430303331514864981477e6d235b7fab214a1030cf33b631e05af117032844826316c603c5f",
            "b4582e7ed61e91a3bbffc625fa78056bb000006dd215bb33789c2bcee00200023600e616504f8c81667e1eedcfcba887",
            "141989f053dcaf",
        )));
        assert_eq!(body.len(), 486, "as captured");
        assert_eq!(parse_push(&body).unwrap(), vec![cmd(Z, "8d65e569c0c55160b147d06bfac4cf931f1a1bb9", "refs/heads/bot/shallow")]);
    }

    #[test]
    fn a_sha256_push_as_git_sends_it() {
        let line = format!("{Z256} {A256} refs/heads/bot/topic\0 report-status-v2 side-band-64k quiet object-format=sha256 agent=git/2.43.0");
        // Git's pack for it was 228 bytes; its header is all that is read here.
        let body = push(&[line.as_bytes()], b"PACK\0\0\0\x02\0\0\0\x03");
        assert!(body.starts_with(b"00e6"), "the length git wrote");
        assert_eq!(parse_push(&body).unwrap(), vec![cmd(Z256, A256, "refs/heads/bot/topic")]);
    }

    #[test]
    fn push_options_as_git_sends_them_are_refused() {
        // `git push --atomic -o hello=1`, to a host that advertises push options: the
        // options are a second pkt-line section, between the commands' flush and the pack.
        let line = format!("{Z} {B} refs/heads/bot/opt\0 report-status-v2 side-band-64k quiet atomic push-options object-format=sha1 agent=git/2.43.0");
        let mut tail = b"000bhello=10000".to_vec();
        tail.extend_from_slice(&pack());
        let body = push(&[line.as_bytes()], &tail);
        assert_eq!(body.len(), 249, "as captured");
        assert_eq!(malformed(&body), "push-options is not taken");
        // The same push without `-o` is taken, `atomic` and all.
        let plain = push(&[line.replace(" push-options", "").as_bytes()], &pack());
        assert_eq!(parse_push(&plain).unwrap(), vec![cmd(Z, B, "refs/heads/bot/opt")]);
        // And the options section without the capability is not a pack.
        assert_eq!(malformed(&push(&[line.replace(" push-options", "").as_bytes()], &tail)), "the commands are not followed by a pack");
    }

    /// The body `git-remote-cap` builds (crates/agent/src/bin/git_remote_cap.rs, `push_batch`):
    /// the first line `<old> <new> <dst>\0report-status\n`, each later one `<old> <new> <dst>\n`,
    /// the flush, and a pack from `git pack-objects` unless every update is a delete.
    fn remote_cap_body(updates: &[(&str, &str, &str)], pack: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (i, (old, new, dst)) in updates.iter().enumerate() {
            let line = if i == 0 { format!("{old} {new} {dst}\0report-status\n") } else { format!("{old} {new} {dst}\n") };
            body.extend_from_slice(format!("{:04x}", line.len() + 4).as_bytes());
            body.extend_from_slice(line.as_bytes());
        }
        body.extend_from_slice(b"0000");
        body.extend_from_slice(pack);
        body
    }

    #[test]
    fn what_git_remote_cap_sends_is_taken() {
        let body = remote_cap_body(&[(Z, A, "refs/heads/bot/topic"), (A, B, "refs/heads/bot/moved"), (B, Z, "refs/heads/bot/gone")], &hex(PACK_OF_A));
        let commands = parse_push(&body).unwrap();
        assert_eq!(commands, vec![cmd(Z, A, "refs/heads/bot/topic"), cmd(A, B, "refs/heads/bot/moved"), cmd(B, Z, "refs/heads/bot/gone")]);
        assert_eq!(judge_push(&commands, &PushPolicy { allow_delete: true, allow_update_existing: true, ..bot() }), Ok(()));
        // Only deletes: no pack, and the body ends at the flush.
        let body = remote_cap_body(&[(A, Z, "refs/heads/bot/gone")], b"");
        assert_eq!(parse_push(&body).unwrap(), vec![cmd(A, Z, "refs/heads/bot/gone")]);
        // It names no object format, whatever the ids' length.
        let body = remote_cap_body(&[(Z256, A256, "refs/heads/bot/topic")], &pack());
        assert_eq!(parse_push(&body).unwrap(), vec![cmd(Z256, A256, "refs/heads/bot/topic")]);
    }

    #[test]
    fn a_pkt_line_length_is_four_lowercase_hex_digits() {
        let not_hex = "a pkt-line length that is not four lowercase hex digits";
        let good = create("refs/heads/bot/xxxxxx");
        assert!(good.starts_with(b"007a") && good[0x7a..].starts_with(b"0000PACK"));
        assert!(parse_push(&good).is_ok());
        // Rust's own hex parser would take the second of these, and Git's the first.
        for bad in [b"007A", b"+07a", b"007 ", b" 07a", b"0x7a", b"07a\n", b"7a\0\0", b"00\xff4", b"007g", b"-07a"] {
            let mut body = good.clone();
            body[..4].copy_from_slice(bad);
            assert_eq!(malformed(&body), not_hex, "{bad:?}");
        }
        // The flush's own digits, too.
        for bad in [b"000O", b"0 00", b"\0\0\0\0", b"000\n"] {
            let mut body = good.clone();
            body[0x7a..0x7e].copy_from_slice(bad);
            assert_eq!(malformed(&body), not_hex, "{bad:?}");
        }
    }

    #[test]
    fn special_and_empty_packets_are_refused() {
        let line = format!("{Z} {A} refs/heads/bot/x\0report-status\n");
        for special in ["0001", "0002", "0003"] {
            // Where the flush belongs, before the first command, and between two.
            let mut at_end = pkt(line.as_bytes());
            at_end.extend_from_slice(special.as_bytes());
            at_end.extend_from_slice(&pack());
            assert_eq!(malformed(&at_end), "a special pkt-line in a push", "{special}");
            let mut first = special.as_bytes().to_vec();
            first.extend_from_slice(&create("refs/heads/bot/x"));
            assert_eq!(malformed(&first), "a special pkt-line in a push", "{special}");
            let mut between = pkt(line.as_bytes());
            between.extend_from_slice(special.as_bytes());
            between.extend_from_slice(&push(&[format!("{Z} {A} refs/heads/main\n").as_bytes()], &pack()));
            assert_eq!(malformed(&between), "a special pkt-line in a push", "{special}");
        }
        let mut empty = pkt(line.as_bytes());
        empty.extend_from_slice(b"00040000");
        empty.extend_from_slice(&pack());
        assert_eq!(malformed(&empty), "an empty pkt-line");
        assert_eq!(malformed(&[b"0004".as_slice(), &create("refs/heads/bot/x")].concat()), "an empty pkt-line");
    }

    #[test]
    fn a_line_that_runs_past_the_body_is_refused() {
        let good = create("refs/heads/bot/x");
        let section = good.len() - pack().len();
        // Anywhere before the flush is whole: in a length, in a line, between two lines.
        for cut in 0..section {
            assert_eq!(malformed(&good[..cut]), "a pkt-line is cut short", "cut at {cut}");
        }
        assert_eq!(malformed(&good[..section]), "the commands are not followed by a pack");
        // A length that claims one byte more than there is.
        let mut body = pkt(format!("{Z} {A} refs/heads/bot/x\0report-status\n").as_bytes());
        let claimed = format!("{:04x}", body.len() + 1);
        body[..4].copy_from_slice(claimed.as_bytes());
        assert_eq!(malformed(&body), "a pkt-line is cut short");
        assert_eq!(malformed(b""), "a pkt-line is cut short");
        assert_eq!(malformed(b"ffff"), "a pkt-line longer than Git allows");
        assert_eq!(malformed(b"fff0"), "a pkt-line is cut short");
    }

    /// The payload of a first command line that is exactly `len` bytes: the capability
    /// list padded with `quiet`s and one `agent` of the length that makes up the rest.
    fn line_of(len: usize) -> Vec<u8> {
        let mut line = format!("{Z} {A} refs/heads/bot/x\0").into_bytes();
        let room = len - line.len();
        let agent = (room - 8) % 6 + 1;
        for _ in 0..(room - 7 - agent) / 6 {
            line.extend_from_slice(b" quiet");
        }
        line.extend_from_slice(b" agent=");
        line.resize(line.len() + agent, b'a');
        assert_eq!(line.len(), len);
        line
    }

    #[test]
    fn a_pkt_line_is_no_longer_than_git_allows() {
        // 65520 with its length digits: the longest there is. With the flush it is still
        // inside the command section's own limit, so this rule is the one that speaks.
        let longest = push(&[&line_of(PKT_MAX - 4)], &pack());
        assert!(longest.starts_with(b"fff0"));
        assert_eq!(parse_push(&longest).unwrap().len(), 1);
        let longer = push(&[&line_of(PKT_MAX - 3)], &pack());
        assert!(longer.starts_with(b"fff1"));
        assert_eq!(malformed(&longer), "a pkt-line longer than Git allows");
    }

    /// A push of commands with long names whose command section, flush included, is `total` bytes.
    fn section_of(total: usize) -> Vec<u8> {
        let name = |i: usize, len: usize| format!("refs/heads/bot/{i:03}{}", "x".repeat(len - 18));
        let mut lines = vec![format!("{Z} {A} {}\0report-status\n", name(0, 1000)).into_bytes()];
        lines.extend((1..60).map(|i| format!("{Z} {A} {}\n", name(i, 1000)).into_bytes()));
        let used: usize = lines.iter().map(|l| l.len() + 4).sum::<usize>() + 4;
        // One more line makes up the rest: 4 digits, two ids, two spaces, the name, a newline.
        lines.push(format!("{Z} {A} {}\n", name(60, total - used - 87)).into_bytes());
        let lines: Vec<&[u8]> = lines.iter().map(|l| l.as_slice()).collect();
        let body = push(&lines, &pack());
        assert_eq!(body.len() - pack().len(), total);
        body
    }

    #[test]
    fn the_command_section_has_a_limit() {
        assert_eq!(parse_push(&section_of(COMMANDS_MAX_BYTES)).unwrap().len(), 61);
        assert_eq!(malformed(&section_of(COMMANDS_MAX_BYTES + 1)), "the command section is too long");
        // The limit is on the section, not on the body: the pack is not counted.
        let mut big = section_of(COMMANDS_MAX_BYTES);
        big.resize(big.len() + (1 << 20), 0);
        assert_eq!(parse_push(&big).unwrap().len(), 61);
        // A section that never ends is refused at the limit, with no flush seen.
        let line = pkt(format!("{Z} {A} refs/heads/bot/{}\n", "x".repeat(1000)).as_bytes());
        let mut endless = pkt(format!("{Z} {A} refs/heads/bot/first\0\n").as_bytes());
        for i in 0..70 {
            let mut l = line.clone();
            l[101..104].copy_from_slice(format!("{i:03}").as_bytes());
            endless.extend_from_slice(&l);
        }
        assert_eq!(malformed(&endless), "the command section is too long");
    }

    #[test]
    fn a_line_may_end_with_one_newline() {
        let with = push(&[format!("{Z} {A} refs/heads/bot/a\0report-status\n").as_bytes(), format!("{Z} {A} refs/heads/bot/b\n").as_bytes()], &pack());
        let without = push(&[format!("{Z} {A} refs/heads/bot/a\0report-status").as_bytes(), format!("{Z} {A} refs/heads/bot/b").as_bytes()], &pack());
        let expected = vec![cmd(Z, A, "refs/heads/bot/a"), cmd(Z, A, "refs/heads/bot/b")];
        assert_eq!(parse_push(&with).unwrap(), expected);
        assert_eq!(parse_push(&without).unwrap(), expected);
        // Two newlines: the first is in the name.
        let two = push(&[format!("{Z} {A} refs/heads/bot/a\0report-status\n").as_bytes(), format!("{Z} {A} refs/heads/bot/b\n\n").as_bytes()], &pack());
        assert_eq!(malformed(&two), "a ref name that is not well-formed");
        // On the first line the newline belongs after the capabilities, not before the NUL.
        assert_eq!(malformed(&create_with("refs/heads/bot/a\n", "report-status")), "a ref name that is not well-formed");
        assert_eq!(malformed(&create_with("refs/heads/bot/a", "report-status\n\n")), "a capability that is not taken");
        assert_eq!(malformed(&create_with("refs/heads/bot/a", "\nreport-status")), "a capability that is not taken");
        assert_eq!(malformed(&create_with("refs/heads/bot/a", "report-status\r\n")), "a capability that is not taken");
    }

    #[test]
    fn one_nul_and_on_the_first_command_only() {
        let first = format!("{Z} {A} refs/heads/bot/a\0report-status\n");
        let second = format!("{Z} {A} refs/heads/bot/b\n");
        assert_eq!(parse_push(&push(&[first.as_bytes(), second.as_bytes()], &pack())).unwrap().len(), 2);

        // None: Git itself would take this (and report nothing back); this gateway's callers always send one.
        assert_eq!(malformed(&push(&[second.as_bytes()], &pack())), "the first command has no capability list");
        // A second one, wherever it is.
        for caps in ["report-status\0", "\0report-status", "report-status\0quiet", "report-status\0\n", "\0"] {
            assert_eq!(malformed(&create_with("refs/heads/bot/a", caps)), "a second NUL in the first command", "{caps:?}");
        }
        // One on a later line: Git would read a capability list there.
        for later in [
            format!("{Z} {A} refs/heads/bot/b\0\n"),
            format!("{Z} {A} refs/heads/bot/b\0report-status\n"),
            format!("{Z} {A} refs/heads/bot/b\0push-options"),
            format!("{Z} {A} refs/heads/bot/b\n\0"),
            format!("\0{Z} {A} refs/heads/bot/b\n"),
            format!("{Z} {A}\0 refs/heads/bot/b\n"),
        ] {
            assert_eq!(malformed(&push(&[first.as_bytes(), later.as_bytes()], &pack())), "a NUL after the first command", "{later:?}");
            let third = format!("{B} {A} refs/heads/bot/c\n");
            assert_eq!(malformed(&push(&[first.as_bytes(), third.as_bytes(), later.as_bytes()], &pack())), "a NUL after the first command", "{later:?}");
        }
    }

    #[test]
    fn capabilities_are_an_allowlist() {
        let long = "x".repeat(CAP_VALUE_MAX);
        for caps in [
            "", "\n", " ", "report-status", "report-status\n", "report-status-v2", "side-band-64k", "quiet", "ofs-delta", "delete-refs", "atomic",
            "object-format=sha1", "agent=git/2.43.0", "agent=g", "agent=git/2.47.1.windows.2-(x86_64)~!\"#$%&'()*+,;<=>?@[\\]^_`{|}",
            "session-id=1733140000-abcdef", &format!("agent={long}"), &format!("session-id={long}\n"),
            // As Git writes it, a space first; as git-remote-cap does, none; and spaces to spare.
            " report-status-v2 side-band-64k quiet atomic object-format=sha1 agent=git/2.43.0",
            "report-status side-band-64k\n",
            "report-status  quiet \n",
            "quiet quiet",
        ] {
            assert_eq!(parse_push(&create_with("refs/heads/bot/x", caps)).map(|c| c.len()), Ok(1), "{caps:?}");
        }
        for caps in [
            "push-cert", "push-cert=nonce", "side-band", "thin-pack", "no-thin", "shallow", "multi_ack", "include-tag", "no-progress",
            "Report-Status", "REPORT-STATUS", "report-status-v3", "report-statu", "report-status=1", "object-format", "object-format=",
            "object-format=sha512", "object-format=SHA1", "agent", "agent=", "session-id=", "session-id", "sid=x", &format!("agent={long}x"),
            &format!("session-id={long}x"), "agent=a\tb", "agent=a\nb", "agent=a\rb", "agent=a\x0bb", "agent=a\x0cb", "agent=a\x7fb", "agent=a\x1bb",
            "agent=caf\u{e9}", "report-status\tquiet", "report-status\nquiet", "report-status,quiet", "report-status unknown quiet", "x",
        ] {
            assert_eq!(malformed(&create_with("refs/heads/bot/x", caps)), "a capability that is not taken", "{caps:?}");
        }
        // Push options, however they are spelled into the list. Git's own reader splits on
        // a tab and a newline too, so a value may hold neither.
        for caps in ["push-options", " push-options", "report-status push-options", "push-options report-status\n", "push-options\n"] {
            assert_eq!(malformed(&create_with("refs/heads/bot/x", caps)), "push-options is not taken", "{caps:?}");
        }
        for caps in ["agent=x\tpush-options", "agent=x\npush-options", "report-status\tpush-options", "push-options=1", "Push-Options"] {
            assert_eq!(malformed(&create_with("refs/heads/bot/x", caps)), "a capability that is not taken", "{caps:?}");
        }
    }

    #[test]
    fn object_ids_are_lowercase_and_of_one_length() {
        let bad_id = "an object id that is not 40 or 64 lowercase hex digits";
        let one = |old: &str, new: &str| push(&[format!("{old} {new} refs/heads/bot/x\0report-status\n").as_bytes()], &pack());
        assert!(parse_push(&one(Z, A)).is_ok());
        assert!(parse_push(&one(A, B)).is_ok());
        assert!(parse_push(&one(Z256, A256)).is_ok());

        let upper = A.to_uppercase();
        let mixed = A.replacen('c', "C", 1);
        for (old, new) in [(Z, upper.as_str()), (upper.as_str(), B), (Z, mixed.as_str()), (mixed.as_str(), B)] {
            assert_eq!(malformed(&one(old, new)), bad_id, "{old} {new}");
        }
        for id in [&A[..39], &format!("{A}0"), "", "0", &A256[..63], &format!("{A256}0"), &A.replacen('c', "g", 1), &A.replacen('c', "-", 1), &A.replacen('c', "\n", 1), &format!("0x{}", &A[2..])] {
            assert_eq!(malformed(&one(Z, id)), bad_id, "{id:?}");
            assert_eq!(malformed(&one(id, B)), bad_id, "{id:?}");
        }
        // Both well-formed, and of two hashes.
        assert_eq!(malformed(&one(Z, A256)), "object ids of two lengths in one push");
        assert_eq!(malformed(&one(Z256, A)), "object ids of two lengths in one push");
        let later = |second: &str| push(&[format!("{Z} {A} refs/heads/bot/x\0report-status\n").as_bytes(), second.as_bytes()], &pack());
        assert!(parse_push(&later(&format!("{Z} {B} refs/heads/bot/y\n"))).is_ok());
        assert_eq!(malformed(&later(&format!("{Z256} {A256} refs/heads/bot/y\n"))), "object ids of two lengths in one push");
        assert_eq!(malformed(&later(&format!("{Z} {} refs/heads/bot/y\n", B.to_uppercase()))), bad_id);

        // Nothing changes, or nothing at all.
        assert_eq!(malformed(&one(A, A)), "a command whose old and new ids are the same");
        assert_eq!(malformed(&one(Z, Z)), "a command whose old and new ids are the same");
    }

    #[test]
    fn the_object_format_agrees_with_the_ids() {
        let one = |old: &str, new: &str, caps: &str| push(&[format!("{old} {new} refs/heads/bot/x\0{caps}").as_bytes()], &pack());
        assert!(parse_push(&one(Z, A, "object-format=sha1")).is_ok());
        assert!(parse_push(&one(Z256, A256, "object-format=sha256")).is_ok());
        assert!(parse_push(&one(Z256, A256, "report-status")).is_ok(), "none named");
        let wrong = "object ids that are not of the object format named";
        assert_eq!(malformed(&one(Z, A, "object-format=sha256")), wrong);
        assert_eq!(malformed(&one(Z256, A256, "object-format=sha1")), wrong);
        // Named twice and differently, no ids agree with both.
        assert_eq!(malformed(&one(Z, A, "object-format=sha1 object-format=sha256")), wrong);
        assert_eq!(malformed(&one(Z256, A256, "object-format=sha1 object-format=sha256")), wrong);
    }

    #[test]
    fn a_command_is_two_ids_and_a_name() {
        let not = "a command that is not `old new ref`";
        for line in [format!("{Z}\0"), format!("{Z} {A}\0"), format!("{Z}{A}refs/heads/bot/x\0"), format!("{Z}\t{A} refs/heads/bot/x\0"), "\0".to_string(), "hello\0".to_string()] {
            assert_eq!(malformed(&push(&[line.as_bytes()], &pack())), not, "{line:?}");
        }
        // Separated by one space each, and nothing else.
        let bad_id = "an object id that is not 40 or 64 lowercase hex digits";
        for line in [format!("{Z}  {A} refs/heads/bot/x\0"), format!(" {Z} {A} refs/heads/bot/x\0"), format!("{Z} {A}\trefs/heads/bot/x refs/heads/bot/y\0")] {
            assert_eq!(malformed(&push(&[line.as_bytes()], &pack())), bad_id, "{line:?}");
        }
        for line in [format!("{Z} {A}  refs/heads/bot/x\0"), format!("{Z} {A} refs/heads/bot/x \0"), format!("{Z} {A} refs/heads/bot/x refs/heads/main\0"), format!("{Z} {A} \0")] {
            assert_eq!(malformed(&push(&[line.as_bytes()], &pack())), "a ref name that is not well-formed", "{line:?}");
        }
    }

    #[test]
    fn a_push_holds_one_command_to_256() {
        let lines = |n: usize| {
            let mut lines = vec![format!("{Z} {A} refs/heads/bot/0\0report-status\n").into_bytes()];
            lines.extend((1..n).map(|i| format!("{Z} {A} refs/heads/bot/{i}\n").into_bytes()));
            lines
        };
        let body = |n: usize| {
            let lines = lines(n);
            push(&lines.iter().map(|l| l.as_slice()).collect::<Vec<_>>(), &pack())
        };
        assert_eq!(parse_push(&body(1)).unwrap().len(), 1);
        assert_eq!(parse_push(&body(256)).unwrap().len(), 256);
        assert_eq!(malformed(&body(257)), "too many commands in one push");

        // None. The first of these is what stock Git's HTTP transport sends as a probe
        // before a body larger than `http.postBuffer`: it is not a push, and not taken.
        assert_eq!(malformed(b"0000"), "a push with no command");
        assert_eq!(malformed(&push(&[], &pack())), "a push with no command");
        assert_eq!(malformed(&push(&[format!("shallow {A}\n").as_bytes()], &pack())), "a push with no command");
    }

    #[test]
    fn every_name_is_a_ref_name_and_named_once() {
        let bad = "a ref name that is not well-formed";
        for name in [
            "refs/heads/x.lock", "refs/heads/a.lock/b", "refs/heads/a@{b", "refs/heads/@{1}", "refs/heads/a..b", "refs/heads/../main",
            "refs/heads//x", "refs/heads/x/", "refs/heads/.x", "refs/heads/x.", "refs/heads/a b", "refs/heads/a~1", "refs/heads/a^", "refs/heads/a:b",
            "refs/heads/a?", "refs/heads/*", "refs/heads/a[0]", "refs/heads/a\\b", "refs/heads/a\tb", "refs/heads/a\x7fb", "refs/heads/caf\u{e9}",
            "HEAD", "main", "heads/main", "",
        ] {
            assert_eq!(malformed(&create(name)), bad, "{name:?}");
        }
        // Bytes that are no text at all.
        let mut raw = format!("{Z} {A} refs/heads/bot/").into_bytes();
        raw.extend_from_slice(b"\xff\xfe\0report-status\n");
        assert_eq!(malformed(&push(&[&raw], &pack())), bad);

        let longest = format!("refs/heads/{}", "x".repeat(REFNAME_MAX - 11));
        assert_eq!(parse_push(&create(&longest)).unwrap()[0].refname, longest);
        assert_eq!(malformed(&create(&format!("{longest}x"))), "a ref name that is too long");

        let twice = |a: &str, b: &str| {
            push(&[format!("{Z} {A} {a}\0report-status\n").as_bytes(), format!("{Z} {B} refs/heads/bot/other\n").as_bytes(), format!("{A} {B} {b}\n").as_bytes()], &pack())
        };
        assert_eq!(parse_push(&twice("refs/heads/bot/x", "refs/heads/bot/y")).unwrap().len(), 3);
        assert_eq!(malformed(&twice("refs/heads/bot/x", "refs/heads/bot/x")), "the same ref twice in one push");
        // Two spellings are two names here; which of them a policy allows is `judge_push`'s to say.
        assert_eq!(parse_push(&twice("refs/heads/bot/x", "refs/heads/bot/X")).unwrap().len(), 3);
    }

    #[test]
    fn after_the_flush_a_pack_or_nothing() {
        let no_pack = "the commands are not followed by a pack";
        let line = format!("{Z} {A} refs/heads/bot/x\0report-status\n");
        let with = |tail: &[u8]| push(&[line.as_bytes()], tail);
        assert!(parse_push(&with(b"PACK\0\0\0\x02\0\0\0\0")).is_ok(), "a header and no more");
        assert!(parse_push(&with(b"PACK\0\0\0\x03\0\0\0\x07 and whatever a pack holds")).is_ok());
        assert!(parse_push(&with(&hex(PACK_OF_A))).is_ok());
        for tail in [
            b"".as_slice(), b"PACK", b"PACK\0\0\0\x02\0\0\0", b"PACK\0\0\0\x01\0\0\0\0", b"PACK\0\0\0\x04\0\0\0\0", b"PACK\0\0\x01\x02\0\0\0\0",
            b"PACK\x02\0\0\0\0\0\0\0", b"pack\0\0\0\x02\0\0\0\0", b" PACK\0\0\0\x02\0\0\0\0", b"\nPACK\0\0\0\x02\0\0\0\0",
            b"0000PACK\0\0\0\x02\0\0\0\0", b"0009hello0000PACK\0\0\0\x02\0\0\0\0", b"garbage after the flush", b"\0\0\0\0\0\0\0\0\0\0\0\0",
        ] {
            assert_eq!(malformed(&with(tail)), no_pack, "{tail:?}");
        }

        // Only deletes: the body ends at the flush. Git would not read a byte more, so
        // a byte more is nobody's.
        let delete = format!("{A} {Z} refs/heads/bot/x\0report-status\n");
        let second = format!("{B} {Z} refs/heads/bot/y\n");
        assert_eq!(parse_push(&push(&[delete.as_bytes(), second.as_bytes()], b"")).unwrap().len(), 2);
        for tail in [b"\n".as_slice(), b"0000", b"x", &pack()[..], &hex(PACK_OF_A)[..]] {
            assert_eq!(malformed(&push(&[delete.as_bytes(), second.as_bytes()], tail)), "bytes after a push that only deletes", "{tail:?}");
        }
        // A delete beside a create: a pack, as for the create alone.
        let created = format!("{Z} {A} refs/heads/bot/z\n");
        assert_eq!(parse_push(&push(&[delete.as_bytes(), created.as_bytes()], &pack())).unwrap().len(), 2);
        assert_eq!(malformed(&push(&[delete.as_bytes(), created.as_bytes()], b"")), no_pack);
    }

    #[test]
    fn shallow_lines_come_first_or_not_at_all() {
        let first = format!("{Z} {A} refs/heads/bot/x\0report-status\n");
        let second = format!("{Z} {A} refs/heads/bot/y\n");
        let shallow = format!("shallow {B}\n");
        let bare = format!("shallow {A}");
        let expected = vec![cmd(Z, A, "refs/heads/bot/x"), cmd(Z, A, "refs/heads/bot/y")];
        assert_eq!(parse_push(&push(&[shallow.as_bytes(), bare.as_bytes(), first.as_bytes(), second.as_bytes()], &pack())).unwrap(), expected);
        // Before a push that only deletes, too.
        let delete = format!("{A} {Z} refs/heads/bot/x\0report-status\n");
        assert_eq!(parse_push(&push(&[shallow.as_bytes(), delete.as_bytes()], b"")).unwrap().len(), 1);

        assert_eq!(malformed(&push(&[first.as_bytes(), shallow.as_bytes(), second.as_bytes()], &pack())), "a shallow line after a command");
        assert_eq!(malformed(&push(&[first.as_bytes(), second.as_bytes(), shallow.as_bytes()], &pack())), "a shallow line after a command");
        assert_eq!(malformed(&push(&[shallow.as_bytes(), first.as_bytes(), bare.as_bytes()], &pack())), "a shallow line after a command");

        let bad_id = "an object id that is not 40 or 64 lowercase hex digits";
        for line in [
            "shallow \n".to_string(),
            format!("shallow {}\n", &A[..39]),
            format!("shallow {}\n", A.to_uppercase()),
            format!("shallow {A}\n\n"),
            format!("shallow {A} {B}\n"),
            format!("shallow {A}\0report-status\n"),
            format!("shallow  {A}\n"),
            // Git's reader takes the id and ignores what follows it.
            format!("shallow {A}junk\n"),
        ] {
            assert_eq!(malformed(&push(&[line.as_bytes(), first.as_bytes()], &pack())), bad_id, "{line:?}");
        }
        // Of the hash the commands are of.
        assert_eq!(malformed(&push(&[format!("shallow {A256}\n").as_bytes(), first.as_bytes()], &pack())), "object ids of two lengths in one push");
        assert_eq!(malformed(&push(&[format!("shallow {A}\n").as_bytes(), format!("shallow {A256}\n").as_bytes(), first.as_bytes()], &pack())), "object ids of two lengths in one push");
        // Not quite the word.
        for line in [format!("shallow{A}\n"), format!("Shallow {A}\n"), format!("unshallow {A}\n"), format!("deepen {A}\n")] {
            assert!(matches!(parse_push(&push(&[line.as_bytes(), first.as_bytes()], &pack())), Err(PushError::Malformed(_))), "{line:?}");
        }
    }

    #[test]
    fn a_push_certificate_is_refused() {
        // gitprotocol-pack(5): the certificate's lines stand where the command list would,
        // and the commands are inside it.
        let command = format!("{Z} {A} refs/heads/main\n");
        let cert: [&[u8]; 9] = [
            b"push-cert\0report-status\n",
            b"certificate version 0.1\n",
            b"pusher A Pusher <pusher> 1733140000 +0000\n",
            b"pushee https://git.example.org/o/r.git\n",
            b"nonce 1733140000-abcdef\n",
            b"\n",
            command.as_bytes(),
            b"-----BEGIN PGP SIGNATURE-----\n",
            b"push-cert-end\n",
        ];
        assert_eq!(malformed(&push(&cert, &pack())), "a push certificate is not taken");
        // After shallow lines, and after a command, as well.
        let shallow = format!("shallow {A}\n");
        assert_eq!(malformed(&push(&[shallow.as_bytes(), cert[0]], &pack())), "a push certificate is not taken");
        let first = format!("{Z} {A} refs/heads/bot/x\0report-status\n");
        assert_eq!(malformed(&push(&[first.as_bytes(), b"push-cert\n"], &pack())), "a push certificate is not taken");
    }

    /// Names on which this function and `git check-ref-format` are to agree.
    const SAME_AS_GIT: &[(&str, bool)] = &[
        ("refs/heads/main", true), ("refs/heads/bot/topic", true), ("refs/heads/a/b/c/d", true), ("refs/tags/v1.0", true), ("refs/x", true),
        ("refs/heads/a.b", true), ("refs/heads/a./b", true), ("refs/heads/@", true), ("refs/heads/a@b", true), ("refs/heads/@a", true),
        ("refs/heads/a@", true), ("refs/heads/{a}", true), ("refs/heads/a{", true), ("refs/heads/a}@", true), ("refs/heads/-x", true),
        ("refs/heads/lock", true), ("refs/heads/a.lockb", true), ("refs/heads/a.lock.x", true), ("refs/heads/x.LOCK", true),
        ("refs/heads/x.loc", true), ("refs/heads/HEAD", true), ("refs/heads/a%b", true), ("refs/heads/a\"b'c", true), ("refs/heads/a|b<c>d", true),
        ("refs/heads/a$b&c;d", true), ("refs/heads/a=b,c+d", true), ("refs/heads/a#b!c", true), ("refs/heads/a(b)c", true), ("refs/heads/a]b", true),
        ("refs/heads/a`b", true), ("refs/heads/a_b-c", true), ("refs/heads/Main", true), ("refs/heads/0", true), ("", false), ("refs", false),
        ("refs/", false), ("/refs/heads/x", false), ("refs//heads/x", false), ("refs/heads//x", false), ("refs/heads/x/", false),
        ("refs/heads/x//", false), ("refs/heads/.x", false), ("refs/heads/a/.b", false), ("refs/.heads/x", false), ("refs/heads/.", false),
        ("refs/heads/x/.", false), ("refs/heads/..", false), ("refs/heads/a..b", false), ("refs/heads/a/../b", false), ("refs/heads/x.lock", false),
        ("refs/heads/a.lock/b", false), ("refs/x.lock/y", false), ("refs/heads/.lock", false), ("refs/heads/x.", false), ("refs/heads/a/b.", false),
        ("refs/heads/a b", false), ("refs/heads/ x", false), ("refs/heads/x ", false), ("refs/heads/a~b", false), ("refs/heads/a^b", false),
        ("refs/heads/a:b", false), ("refs/heads/a?b", false), ("refs/heads/a*b", false), ("refs/heads/*", false), ("refs/heads/a[b", false),
        ("refs/heads/a\\b", false), ("refs/heads/a@{b", false), ("refs/heads/@{", false), ("refs/heads/a@{0}", false), ("refs/heads/a\tb", false),
        ("refs/heads/a\nb", false), ("refs/heads/a\rb", false), ("refs/heads/x\n", false), ("refs/heads/a\x01b", false), ("refs/heads/a\x1fb", false),
        ("refs/heads/a\x7fb", false), ("main", false), ("HEAD", false), ("@", false), ("refs.lock/x", false),
    ];

    /// Names Git takes and this gateway does not: no `refs/` in front, or a byte outside ASCII.
    const STRICTER_THAN_GIT: &[&str] = &["heads/main", "a/b", "HEAD/x", "ref/heads/x", "Refs/heads/x", "refs/heads/caf\u{e9}", "refs/heads/\u{202e}x", "refs/heads/\u{ff21}"];

    #[test]
    fn a_ref_name_by_gits_rules() {
        for (name, ok) in SAME_AS_GIT {
            assert_eq!(check_ref_format(name), *ok, "{name:?}");
        }
        for name in STRICTER_THAN_GIT {
            assert!(!check_ref_format(name), "{name:?}");
        }
        // A NUL cannot be asked of Git on a command line; it is a control byte like any other.
        assert!(!check_ref_format("refs/heads/a\0b"));
        assert!(!check_ref_format("refs/heads/x\0"));
        // Every byte, in the middle of a name.
        for b in 0..=255u8 {
            let Ok(name) = String::from_utf8(vec![b'r', b'e', b'f', b's', b'/', b'h', b'/', b'a', b, b'z']) else { continue };
            let ok = b.is_ascii_graphic() && !b"~^:?*[\\".contains(&b);
            // `a/z` is two components, and `a.z` a dot between letters: both fine.
            assert_eq!(check_ref_format(&name), ok, "{b:#04x}");
        }
    }

    fn real_git() -> Option<std::process::Command> {
        let mut git = std::process::Command::new("git");
        git.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        git.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        match std::process::Command::new("git").arg("--version").output() {
            Ok(out) if out.status.success() => Some(git),
            _ => None,
        }
    }

    #[test]
    fn a_ref_name_as_git_itself_judges_it() {
        if real_git().is_none() {
            println!("note: git is not on this machine; check_ref_format was not compared with it");
            return;
        }
        let git_says = |name: &str| {
            let mut git = real_git().unwrap();
            git.args(["check-ref-format", name]).stdout(std::process::Stdio::null()).status().unwrap().success()
        };
        for (name, ok) in SAME_AS_GIT {
            assert_eq!(git_says(name), *ok, "git on {name:?}");
            assert_eq!(check_ref_format(name), git_says(name), "{name:?}");
        }
        for name in STRICTER_THAN_GIT {
            assert!(git_says(name) && !check_ref_format(name), "{name:?}");
        }
    }

    #[test]
    fn a_ref_is_a_branch_or_an_allowed_tag() {
        let one = |name: &str| vec![cmd(Z, A, name)];
        assert_eq!(judge_push(&one("refs/heads/topic"), &open()), Ok(()));
        assert_eq!(judge_push(&one("refs/tags/v1"), &open()), Ok(()));
        for name in [
            "refs/pull/1/head", "refs/pull/1/merge", "refs/notes/commits", "refs/remotes/origin/main", "refs/meta/config", "refs/for/main",
            "refs/changes/01/1/1", "refs/stash", "refs/replace/c44920d6ec6823a5128a1c1dea5a4a7fc15fd4b5", "refs/Heads/x", "refs/headsx/y",
            "refs/heads", "refs/tags", "HEAD", "heads/x", "",
        ] {
            assert_eq!(refused(&one(name), &open()), "only branches and tags may be pushed", "{name:?}");
        }
        let no_tags = PushPolicy { allow_tags: false, ..open() };
        assert_eq!(refused(&one("refs/tags/v1"), &no_tags), "tags may not be pushed");
        assert_eq!(judge_push(&one("refs/heads/tags/v1"), &no_tags), Ok(()));
        // A tag prefix without tags allowed allows no tag.
        assert_eq!(refused(&one("refs/tags/bot-1"), &PushPolicy { allow_tags: false, tag_prefix: Some("bot-".into()), ..open() }), "tags may not be pushed");
    }

    #[test]
    fn a_ref_is_under_its_prefix() {
        let one = |name: &str| vec![cmd(Z, A, name)];
        let outside = "the ref is outside the allowed prefix";
        let p = bot();
        assert_eq!(judge_push(&one("refs/heads/bot/x"), &p), Ok(()));
        assert_eq!(judge_push(&one("refs/heads/bot/a/b"), &p), Ok(()));
        for name in ["refs/heads/topic", "refs/heads/bot", "refs/heads/bots/x", "refs/heads/Bot/x", "refs/heads/BOT/x", "refs/heads/x/bot/y", "refs/heads/bo", "refs/heads/main"] {
            assert_eq!(refused(&one(name), &p), outside, "{name}");
        }
        // The prefix whole, and nothing after it.
        assert_eq!(refused(&one("refs/heads/bot/"), &p), "the ref is the prefix and nothing more");
        let dash = PushPolicy { branch_prefix: Some("bot-".into()), ..bot() };
        assert_eq!(refused(&one("refs/heads/bot-"), &dash), "the ref is the prefix and nothing more");
        assert_eq!(judge_push(&one("refs/heads/bot-1"), &dash), Ok(()));
        assert_eq!(refused(&one("refs/heads/bot/1"), &dash), outside);
        assert_eq!(refused(&one("refs/heads/"), &open()), "the ref is the prefix and nothing more");
        assert_eq!(refused(&one("refs/tags/"), &open()), "the ref is the prefix and nothing more");
        // A branch's prefix is not a tag's, nor a tag's a branch's.
        let tags = PushPolicy { allow_tags: true, tag_prefix: Some("release-".into()), ..bot() };
        assert_eq!(judge_push(&one("refs/tags/release-1"), &tags), Ok(()));
        assert_eq!(refused(&one("refs/tags/release-"), &tags), "the ref is the prefix and nothing more");
        assert_eq!(refused(&one("refs/tags/v1"), &tags), outside);
        assert_eq!(refused(&one("refs/tags/bot/1"), &tags), outside);
        assert_eq!(refused(&one("refs/tags/Release-1"), &tags), outside);
        assert_eq!(refused(&one("refs/heads/release-1"), &tags), outside);
        // Tags allowed and no prefix for them: any tag, while branches keep theirs.
        let any_tag = PushPolicy { allow_tags: true, ..bot() };
        assert_eq!(judge_push(&one("refs/tags/v1"), &any_tag), Ok(()));
        assert_eq!(refused(&one("refs/heads/v1"), &any_tag), outside);
        // An empty prefix is no prefix.
        assert_eq!(judge_push(&one("refs/heads/x"), &PushPolicy { branch_prefix: Some(String::new()), ..bot() }), Ok(()));
    }

    #[test]
    fn a_protected_ref_is_never_written() {
        let p = PushPolicy { protected_refs: vec!["refs/heads/main".into(), "refs/heads/master".into(), "refs/tags/Stable".into()], ..open() };
        for name in ["refs/heads/main", "refs/heads/master", "refs/heads/Main", "refs/heads/MAIN", "refs/heads/mAiN", "refs/heads/MASTER", "refs/tags/Stable", "refs/tags/stable", "refs/tags/STABLE"] {
            for c in [cmd(Z, A, name), cmd(A, B, name), cmd(A, Z, name)] {
                assert_eq!(refused(&[c], &p), "the ref is protected", "{name}");
            }
        }
        // The fold is ASCII's, and of the whole name: nothing near a protected name is caught by it.
        for name in ["refs/heads/main2", "refs/heads/mai", "refs/heads/main/x", "refs/heads/x/main", "refs/heads/maın", "refs/tags/main", "refs/heads/stable"] {
            assert_ne!(judge_push(&[cmd(Z, A, name)], &p), Err(PushError::Refused(Why::Protected)), "{name}");
        }
        assert_eq!(judge_push(&[cmd(Z, A, "refs/heads/main2")], &p), Ok(()));
        // Under an allowed prefix and protected: protected.
        let p = PushPolicy { protected_refs: vec!["refs/heads/bot/keep".into()], ..bot() };
        assert_eq!(refused(&[cmd(Z, A, "refs/heads/bot/Keep")], &p), "the ref is protected");
        assert_eq!(judge_push(&[cmd(Z, A, "refs/heads/bot/keeps")], &p), Ok(()));
    }

    #[test]
    fn deleting_and_moving_need_their_own_leave() {
        let name = "refs/heads/bot/x";
        let (create, moved, delete) = (cmd(Z, A, name), cmd(A, B, name), cmd(A, Z, name));
        let p = bot();
        assert_eq!(judge_push(std::slice::from_ref(&create), &p), Ok(()));
        assert_eq!(refused(std::slice::from_ref(&moved), &p), "moving an existing ref is not allowed");
        assert_eq!(refused(std::slice::from_ref(&delete), &p), "deleting a ref is not allowed");

        let may_move = PushPolicy { allow_update_existing: true, ..bot() };
        assert_eq!(judge_push(std::slice::from_ref(&moved), &may_move), Ok(()));
        assert_eq!(refused(std::slice::from_ref(&delete), &may_move), "deleting a ref is not allowed");

        let may_delete = PushPolicy { allow_delete: true, ..bot() };
        assert_eq!(judge_push(std::slice::from_ref(&delete), &may_delete), Ok(()));
        assert_eq!(refused(std::slice::from_ref(&moved), &may_delete), "moving an existing ref is not allowed");
        assert_eq!(judge_push(std::slice::from_ref(&create), &may_delete), Ok(()));

        // The same for tags, and for SHA-256's longer zeros.
        let tags = PushPolicy { allow_tags: true, ..bot() };
        assert_eq!(judge_push(&[cmd(Z, A, "refs/tags/v1")], &tags), Ok(()));
        assert_eq!(refused(&[cmd(A, B, "refs/tags/v1")], &tags), "moving an existing ref is not allowed");
        assert_eq!(refused(&[cmd(A, Z, "refs/tags/v1")], &tags), "deleting a ref is not allowed");
        assert_eq!(judge_push(&[cmd(Z256, A256, name)], &p), Ok(()));
        assert_eq!(refused(&[cmd(A256, Z256, name)], &p), "deleting a ref is not allowed");
        assert!(cmd(Z256, A256, name).is_create() && cmd(A256, Z256, name).is_delete());
        // An id of no digits is not a zero id.
        assert!(!cmd("", A, name).is_create() && !cmd(A, "", name).is_delete());
    }

    #[test]
    fn one_forbidden_ref_refuses_the_whole_push() {
        let p = bot();
        let allowed = cmd(Z, A, "refs/heads/bot/ok");
        assert_eq!(judge_push(&[allowed.clone(), cmd(Z, B, "refs/heads/bot/also")], &p), Ok(()));
        for (forbidden, why) in [
            (cmd(Z, A, "refs/heads/main"), "the ref is outside the allowed prefix"),
            (cmd(Z, A, "refs/heads/elsewhere"), "the ref is outside the allowed prefix"),
            (cmd(Z, A, "refs/tags/v1"), "tags may not be pushed"),
            (cmd(Z, A, "refs/pull/1/head"), "only branches and tags may be pushed"),
            (cmd(A, Z, "refs/heads/bot/gone"), "deleting a ref is not allowed"),
            (cmd(A, B, "refs/heads/bot/moved"), "moving an existing ref is not allowed"),
        ] {
            assert_eq!(refused(&[allowed.clone(), forbidden.clone()], &p), why);
            assert_eq!(refused(&[forbidden.clone(), allowed.clone()], &p), why);
            assert_eq!(refused(&[allowed.clone(), forbidden, cmd(Z, B, "refs/heads/bot/third")], &p), why);
        }
        // From the wire: one body, an allowed ref and the protected one.
        let body = remote_cap_body(&[(Z, A, "refs/heads/bot/ok"), (A, B, "refs/heads/Main")], &pack());
        let commands = parse_push(&body).unwrap();
        assert_eq!(commands.len(), 2);
        assert_eq!(refused(&commands, &PushPolicy { branch_prefix: None, allow_update_existing: true, ..bot() }), "the ref is protected");
    }

    #[test]
    fn a_command_not_from_the_parser_is_judged_no_more_kindly() {
        assert_eq!(refused(&[], &open()), "a push with no command");
        for name in ["refs/heads/a..b", "refs/heads/x.lock", "refs/heads/a b", "refs/heads/a\nrefs/heads/main", "refs/heads/x/", "refs/heads/caf\u{e9}"] {
            assert_eq!(refused(&[cmd(Z, A, name)], &open()), "a ref name that is not well-formed", "{name:?}");
        }
    }

    // The adversarial part: one valid body, damaged every way one byte can be damaged.

    /// How Git's own reader takes a command section (`read_head_info` in Git's
    /// builtin/receive-pack.c, as its behaviour was observed on 2.43), written loosely on
    /// purpose: hex in either case, a delimiter packet ending the list like a flush, one
    /// newline chomped from a line's end, a command ending at its line's first NUL, and a
    /// capability list taken after a NUL on any line and split on any whitespace. Returns
    /// the commands it would queue, whether it would go on to read push options, and where
    /// it would start reading the pack; None where it would die.
    #[allow(clippy::type_complexity)]
    fn as_git_reads(body: &[u8]) -> Option<(Vec<(String, String, String)>, bool, usize)> {
        let hexdigits = |s: &[u8]| matches!(s.len(), 40 | 64) && s.iter().all(u8::is_ascii_hexdigit);
        let (mut at, mut commands, mut options) = (0, Vec::new(), false);
        loop {
            let len = usize::from_str_radix(std::str::from_utf8(body.get(at..at + 4)?).ok()?, 16).ok()?;
            if body[at..at + 4].iter().any(|b| !b.is_ascii_hexdigit()) || len == 3 {
                return None;
            }
            if len < 3 {
                at += 4;
                break;
            }
            let mut line = body.get(at + 4..at + len)?;
            at += len;
            line = line.strip_suffix(b"\n").unwrap_or(line);
            if let Some(id) = line.strip_prefix(b"shallow ") {
                if !hexdigits(id.get(..40)?) {
                    return None;
                }
                continue;
            }
            let end = line.iter().position(|&b| b == 0).unwrap_or(line.len());
            if end < line.len() {
                let caps = &line[end + 1..];
                let caps = &caps[..caps.iter().position(|&b| b == 0).unwrap_or(caps.len())];
                options |= caps.split(|b| b.is_ascii_whitespace()).any(|c| c == b"push-options");
            }
            let mut parts = line[..end].splitn(3, |&b| b == b' ');
            let (old, new, name) = (parts.next()?, parts.next()?, parts.next()?);
            if !hexdigits(old) || !hexdigits(new) || old.len() != new.len() {
                return None;
            }
            let text = |b: &[u8]| String::from_utf8_lossy(b).to_ascii_lowercase();
            commands.push((text(old), text(new), String::from_utf8_lossy(name).into_owned()));
        }
        Some((commands, options, at))
    }

    /// What must hold of anything `parse_push` takes, whatever was done to the bytes.
    fn holds(body: &[u8], original: &[Command], policy: &PushPolicy) -> Option<Vec<Command>> {
        let commands = parse_push(body).ok()?;
        // Git's reader finds the same commands in these bytes, no push options, and the
        // pack where this reader found it.
        let (theirs, options, pack_at) = as_git_reads(body).expect("taken here, and Git would die on it");
        let ours: Vec<_> = commands.iter().map(|c| (c.old.clone(), c.new.clone(), c.refname.clone())).collect();
        assert_eq!(ours, theirs, "two readings of one body");
        assert!(!options, "push options were asked for");
        let nothing = commands.iter().all(Command::is_delete) && pack_at == body.len();
        assert!(nothing || body[pack_at..].starts_with(b"PACK"), "the pack is not where Git reads it");
        // Each name is on the wire as it was returned, and is a name.
        for c in &commands {
            let wire = format!("{} {} {}", c.old, c.new, c.refname);
            assert!(body.windows(wire.len()).any(|w| w == wire.as_bytes()), "a command that is not in the body");
            assert!(check_ref_format(&c.refname));
        }
        // And if the damage changed what is asked, the policy still judges what is asked:
        // nothing passes that is not a new branch under `bot/`.
        if commands != original && judge_push(&commands, policy).is_ok() {
            for c in &commands {
                assert!(c.refname.starts_with("refs/heads/bot/") && c.refname.len() > "refs/heads/bot/".len(), "{c:?}");
                assert!(!c.refname.eq_ignore_ascii_case("refs/heads/bot/keep"), "{c:?}");
                assert!(c.is_create() && !c.is_delete(), "{c:?}");
            }
        }
        Some(commands)
    }

    fn victim() -> (Vec<u8>, usize, Vec<Command>, PushPolicy) {
        let body = remote_cap_body(&[(Z, A, "refs/heads/bot/topic"), (Z, B, "refs/heads/bot/keeq"), (Z, A, "refs/heads/bot/third")], &hex(PACK_OF_A));
        let section = body.len() - hex(PACK_OF_A).len();
        let original = parse_push(&body).unwrap();
        let policy = PushPolicy { protected_refs: vec!["refs/heads/bot/keep".into(), "refs/heads/main".into()], ..bot() };
        assert_eq!(judge_push(&original, &policy), Ok(()));
        (body, section, original, policy)
    }

    #[test]
    fn no_damage_to_a_push_gets_a_forbidden_ref_through() {
        let (body, section, original, policy) = victim();
        let (mut taken, mut changed) = (0u32, 0u32);
        let mut count = |r: Option<Vec<Command>>| {
            if let Some(commands) = r {
                taken += 1;
                changed += u32::from(commands != original);
            }
        };

        // Cut short anywhere in the commands or the pack's header: never a push.
        for cut in 0..section + PACK_HEADER {
            assert!(parse_push(&body[..cut]).is_err(), "cut at {cut}");
        }
        for at in 0..section + PACK_HEADER {
            // Every other value of the byte.
            for b in 0..=255u8 {
                if b != body[at] {
                    let mut damaged = body.clone();
                    damaged[at] = b;
                    count(holds(&damaged, &original, &policy));
                }
            }
            // The byte gone.
            let mut damaged = body.clone();
            damaged.remove(at);
            count(holds(&damaged, &original, &policy));
            // A byte more, of the kinds a reader gives meaning to.
            for b in [0, b'\n', b' ', b'\t', b'0', b'f', b'/', b'.', b'@', b'{', 0x7f, 0xff] {
                let mut damaged = body.clone();
                damaged.insert(at, b);
                count(holds(&damaged, &original, &policy));
            }
            // The body from here on dropped, and the rest of the commands with it.
            let mut damaged = body[..at].to_vec();
            damaged.extend_from_slice(&body[section - 4..]);
            count(holds(&damaged, &original, &policy));
        }
        // The loop did meet bodies that parse and ask for something else (an id's digit,
        // a letter of a name), so the checks in `holds` were not vacuous.
        assert!(taken > 1000 && changed > 1000, "{taken} taken, {changed} changed");
    }

    #[test]
    fn no_bytes_make_the_parser_panic() {
        let (body, section, original, policy) = victim();
        // A small generator of its own, so the run is the same every time.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        let salt: &[&[u8]] = &[b"0000", b"0001", b"0004", b"\0", b"\n", b" ", b"PACK", b"shallow ", b"push-cert", b"push-options", b"refs/heads/main", b"ffff", b"fff0", b"0045"];
        for _ in 0..20_000 {
            let mut damaged = body.clone();
            for _ in 0..1 + next(4) {
                let at = next(section + PACK_HEADER);
                match next(5) {
                    0 => {
                        let at = at.min(damaged.len() - 1);
                        damaged[at] = next(256) as u8;
                    }
                    1 => damaged.truncate(at),
                    2 => {
                        let piece = salt[next(salt.len())];
                        let at = at.min(damaged.len());
                        damaged.splice(at..at, piece.iter().copied());
                    }
                    3 => {
                        let at = at.min(damaged.len());
                        let end = (at + next(8)).min(damaged.len());
                        damaged.drain(at..end);
                    }
                    _ => {
                        // A line of the body again, somewhere else in it.
                        let from = next(section);
                        let piece = damaged.get(from..from + next(120)).map(<[u8]>::to_vec).unwrap_or_default();
                        let at = at.min(damaged.len());
                        damaged.splice(at..at, piece);
                    }
                }
                if damaged.is_empty() {
                    break;
                }
            }
            holds(&damaged, &original, &policy);
        }
        // And bytes that were never a push.
        for len in 0..600 {
            let noise: Vec<u8> = (0..len).map(|_| next(256) as u8).collect();
            assert!(parse_push(&noise).is_err());
            let mut headed = b"0040".to_vec();
            headed.extend_from_slice(&noise);
            let _ = parse_push(&headed);
        }
    }

    /// What `git receive-pack` itself reports for `body`, pushed into the repository at
    /// `repo`: the name on each `ok`/`ng` line, in order. None if it reported nothing.
    fn receive_pack(repo: &std::path::Path, body: &[u8]) -> Option<Vec<String>> {
        use std::io::Write;
        let mut git = real_git()?;
        git.args(["-c", "receive.autogc=false", "receive-pack", "--stateless-rpc"]).arg(repo);
        let mut child = git.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().ok()?;
        // Git may stop reading before the end (it does, when it dies): not this test's failure.
        let _ = child.stdin.take()?.write_all(body);
        let out = child.wait_with_output().ok()?.stdout;
        let mut rest = out.as_slice();
        let mut names = Vec::new();
        let mut unpack = false;
        while let Ok((Pkt::Data(line), after)) = read_pkt(rest) {
            rest = after;
            let line = String::from_utf8_lossy(line);
            let mut words = line.trim_end_matches('\n').splitn(3, ' ');
            match (words.next(), words.next()) {
                (Some("unpack"), _) => unpack = true,
                (Some("ok" | "ng"), Some(name)) => names.push(name.to_string()),
                _ => return None,
            }
        }
        unpack.then_some(names)
    }

    #[test]
    fn git_itself_reads_the_same_commands() {
        if real_git().is_none() {
            println!("note: git is not on this machine; no body was read by a real git receive-pack");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("host.git");
        assert!(real_git().unwrap().args(["init", "-q", "--bare"]).arg(&repo).stdout(std::process::Stdio::null()).status().unwrap().success());
        let names = |commands: &[Command]| commands.iter().map(|c| c.refname.clone()).collect::<Vec<_>>();

        // The body as git-remote-cap builds it, into an empty repository: Git takes it.
        let (body, section, original, policy) = victim();
        assert_eq!(receive_pack(&repo, &body), Some(names(&original)));
        let refs = real_git().unwrap().arg("--git-dir").arg(&repo).args(["for-each-ref", "--format=%(objectname) %(refname)"]).output().unwrap().stdout;
        assert_eq!(String::from_utf8_lossy(&refs), format!("{A} refs/heads/bot/third\n{A} refs/heads/bot/topic\n"), "the second ref's commit is not in the pack");

        // Then, at every offset of the command section, one damaged body that this reader
        // still takes (where there is one): Git reports on exactly the refs returned here.
        let mut compared = 0;
        for at in 0..section {
            for step in 1..=255u8 {
                let mut damaged = body.clone();
                damaged[at] = body[at].wrapping_add(step.wrapping_mul(37));
                if let Some(commands) = holds(&damaged, &original, &policy) {
                    assert_eq!(receive_pack(&repo, &damaged), Some(names(&commands)), "byte {at} made {:#04x}", damaged[at]);
                    compared += 1;
                    break;
                }
            }
        }
        assert!(compared > 100, "{compared} bodies compared");

        // And the readings this module refuses because Git's are wider. Each is refused
        // here; what Git makes of it is the reason, shown on the real thing: it reports on
        // the refs named, and has written them.
        let written = |body: &[u8], refs: &[&str]| {
            assert_eq!(receive_pack(&repo, body), Some(refs.iter().map(|r| r.to_string()).collect()));
            refs.iter().all(|name| {
                let out = real_git().unwrap().arg("--git-dir").arg(&repo).args(["for-each-ref", "--format=%(objectname)", name]).output().unwrap();
                out.stdout == format!("{A}\n").as_bytes()
            })
        };
        // A delimiter packet ends Git's command list as the flush does, and the pack follows it.
        let mut delim = pkt(format!("{Z} {A} refs/heads/bot/w1\0report-status\n").as_bytes());
        delim.extend_from_slice(b"0001");
        delim.extend_from_slice(&hex(PACK_OF_A));
        assert_eq!(malformed(&delim), "a special pkt-line in a push");
        assert!(written(&delim, &["refs/heads/bot/w1"]));
        // A capability list on the second line is honoured: the report was asked for there alone.
        let late = push(&[format!("{Z} {A} refs/heads/bot/w2\0\n").as_bytes(), format!("{Z} {A} refs/heads/bot/w3\0report-status\n").as_bytes()], &hex(PACK_OF_A));
        assert_eq!(malformed(&late), "a NUL after the first command");
        assert!(written(&late, &["refs/heads/bot/w2", "refs/heads/bot/w3"]));
        // Uppercase in an id, and in a length.
        let upper = push(&[format!("{Z} {} refs/heads/bot/w4\0report-status\n", A.to_uppercase()).as_bytes()], &hex(PACK_OF_A));
        assert_eq!(malformed(&upper), "an object id that is not 40 or 64 lowercase hex digits");
        assert!(written(&upper, &["refs/heads/bot/w4"]));
        let mut upper = push(&[format!("{Z} {A} refs/heads/bot/w4-upper\0report-status\n").as_bytes()], &hex(PACK_OF_A));
        assert!(upper.starts_with(b"007c"));
        upper[..4].copy_from_slice(b"007C");
        assert_eq!(malformed(&upper), "a pkt-line length that is not four lowercase hex digits");
        assert!(written(&upper, &["refs/heads/bot/w4-upper"]));

        // A tab in a capability's value starts a new capability, for Git. On a host that
        // takes push options, the section after the flush is then read as options and the
        // pack found behind it: a reader that took the list for one `agent` would have
        // looked for the pack in the wrong place.
        assert!(real_git().unwrap().arg("--git-dir").arg(&repo).args(["config", "receive.advertisePushOptions", "true"]).status().unwrap().success());
        let mut tail = b"0007opt0000".to_vec();
        tail.extend_from_slice(&hex(PACK_OF_A));
        let smuggled = push(&[format!("{Z} {A} refs/heads/bot/w5\0report-status agent=x\tpush-options\n").as_bytes()], &tail);
        assert_eq!(malformed(&smuggled), "a capability that is not taken");
        assert!(written(&smuggled, &["refs/heads/bot/w5"]), "Git read the options, and then the pack");
    }
}
