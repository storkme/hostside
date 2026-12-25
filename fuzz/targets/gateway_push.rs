//! What a push asks for (crates/cap-gateway, gitpkt.rs), against Git's own reading of it.
//!
//! - Whatever is taken, Git's `receive-pack` reads the same commands from, and nothing more:
//!   `git` below is its reader (builtin/receive-pack.c, `read_head_info`), written again.
//! - Each name is one `git check-ref-format` takes; the commands written out again read the same.
//! - What a policy lets through is what the policy says, put here in other words.
#![no_main]

use hostside_fuzz::Src;
use hostside_gateway::gitpkt::{judge_push, parse_push, Command, PushPolicy, COMMANDS_MAX_BYTES};
use libfuzzer_sys::fuzz_target;

const A: &[u8] = b"1111111111111111111111111111111111111111";
const B: &[u8] = b"abcdefabcdefabcdefabcdefabcdefabcdefabcd";
const ZERO: &[u8] = b"0000000000000000000000000000000000000000";
const LONG: &[u8] = b"2222222222222222222222222222222222222222222222222222222222222222";
const LONG_ZERO: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Default, PartialEq, Debug)]
struct Git {
    commands: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    features: Vec<u8>,
    cert: bool,
}

/// `None` where Git dies. `width` is the length of the host's ids.
fn git(mut b: &[u8], width: usize) -> Option<Git> {
    let mut out = Git::default();
    loop {
        let len = usize::from_str_radix(std::str::from_utf8(b.get(..4)?).ok()?, 16).ok()?;
        if len < 4 {
            // A flush, or a special packet: the list ends at either.
            return (len < 3).then_some(out);
        }
        let line = b.get(4..len)?;
        b = &b[len..];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if let Some(id) = line.strip_prefix(b"shallow ") {
            if id.len() < width || !id[..width].iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            continue;
        }
        let text = line.split(|&b| b == 0).next().unwrap();
        if text.len() < line.len() {
            out.features.extend_from_slice(&line[text.len() + 1..]);
            out.features.push(b' ');
        }
        if text == b"push-cert" {
            out.cert = true;
            return Some(out);
        }
        let id = |at: usize| text.get(at..at + width).filter(|id| id.iter().all(u8::is_ascii_hexdigit));
        let (old, new) = (id(0)?, id(width + 1)?);
        if text.get(width) != Some(&b' ') || text.get(2 * width + 1) != Some(&b' ') {
            return None;
        }
        out.commands.push((old.to_vec(), new.to_vec(), text[2 * width + 2..].to_vec()));
    }
}

/// `git check-ref-format`'s rules, from its manual.
fn a_ref(n: &[u8]) -> bool {
    n.split(|&b| b == b'/').count() > 1
        && n.split(|&b| b == b'/').all(|c| !c.is_empty() && c[0] != b'.' && !c.ends_with(b".lock"))
        && !n.windows(2).any(|w| w == b".." || w == b"@{")
        && !n.iter().any(|&b| b < 0x20 || b == 0x7f || b" ~^:?*[\\".contains(&b))
        && !n.ends_with(b".")
}

fn body(s: &mut Src<'_>) -> Vec<u8> {
    const CAPS: [&[u8]; 14] = [
        b"report-status", b"report-status-v2", b"side-band-64k", b"object-format=sha1", b"object-format=sha256", b"agent=git/2.43.0", b"quiet", b"atomic",
        b"ofs-delta", b"delete-refs", b"push-options", b"agent=x\tpush-options", b"session-id=1", b"agent=x\npush-options",
    ];
    const REFS: [&[u8]; 14] = [
        b"refs/heads/bot/x", b"refs/heads/bot/", b"refs/heads/main", b"refs/heads/Main", b"refs/tags/v1", b"refs/heads/bot/a", b"refs/heads/bot/b", b"refs/pull/1/head",
        b"HEAD", b"refs/heads/bot/x.lock", b"refs/heads/bot/../main", b"refs/heads/bot/@{", b"refs/heads/bot/x\n", b"refs/heads/b",
    ];
    let mut out = Vec::new();
    let mut first = true;
    let mut flushed = false;
    while !s.is_empty() && out.len() < 100_000 {
        let op = s.u8();
        let mut line = Vec::new();
        match op % 16 {
            0..=9 => {
                let ids = [ZERO, A, B, A, B, LONG, LONG_ZERO, ZERO];
                line.extend_from_slice(s.pick(&ids));
                line.push(b' ');
                line.extend_from_slice(s.pick(&ids));
                line.push(b' ');
                match s.u8() {
                    n if n < 200 => line.extend_from_slice(REFS[usize::from(n) % REFS.len()]),
                    _ => line.extend_from_slice(s.bytes()),
                }
                if first || op & 0x80 != 0 {
                    line.push(0);
                    for _ in 0..s.u8() % 6 {
                        line.push(b' ');
                        line.extend_from_slice(s.pick(&CAPS));
                    }
                    first = false;
                }
                if op & 0x40 != 0 {
                    line.push(b'\n');
                }
            }
            10 => line = [b"shallow ".as_slice(), s.pick(&[A, B, LONG])].concat(),
            11 => line.extend_from_slice(s.bytes()),
            12 => {
                out.extend_from_slice(s.bytes());
                continue;
            }
            13 => {
                out.extend_from_slice(s.pick(&[b"0001".as_slice(), b"0002", b"0003", b"0004", b"push-cert"]));
                continue;
            }
            _ => {
                out.extend_from_slice(b"0000");
                flushed = true;
                break;
            }
        }
        let upper = op & 0x20 != 0 && s.u8() == 1;
        let len = line.len() + 4;
        out.extend_from_slice(if upper { format!("{len:04X}") } else { format!("{len:04x}") }.as_bytes());
        out.extend(line);
    }
    if !flushed {
        out.extend_from_slice(b"0000");
    }
    if s.u8() % 4 != 1 {
        out.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
    }
    out.extend_from_slice(s.0);
    out
}

fn allowed(c: &Command, p: &PushPolicy) -> bool {
    let zero = |id: &str| id.trim_start_matches('0').is_empty();
    let under = |tree: &str, prefix: &Option<String>| {
        let full = format!("{tree}{}", prefix.as_deref().unwrap_or(""));
        c.refname.starts_with(&full) && c.refname.len() > full.len()
    };
    (under("refs/heads/", &p.branch_prefix) || (p.allow_tags && under("refs/tags/", &p.tag_prefix)))
        && !p.protected_refs.iter().any(|r| r.to_ascii_lowercase() == c.refname.to_ascii_lowercase())
        && (p.allow_delete || !zero(&c.new))
        && (p.allow_update_existing || zero(&c.old) || zero(&c.new))
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();
    let bytes = if how & 1 == 0 { s.0.to_vec() } else { body(&mut s) };
    let Ok(commands) = parse_push(&bytes) else { return };
    assert!((1..=256).contains(&commands.len()));

    let width = commands[0].old.len();
    let theirs = git(&bytes, width).expect("Git dies at what the gateway took");
    let ours: Vec<_> = commands.iter().map(|c| (c.old.clone().into_bytes(), c.new.clone().into_bytes(), c.refname.clone().into_bytes())).collect();
    assert_eq!(ours, theirs.commands, "Git reads other commands");
    assert!(!theirs.cert);
    // Git parts the list at a space, a tab or a newline.
    assert!(!theirs.features.split(|b| b" \t\n".contains(b)).any(|f| f.starts_with(b"push-options")), "Git reads push-options");

    let mut again = Vec::new();
    for (i, c) in commands.iter().enumerate() {
        assert!(a_ref(c.refname.as_bytes()) && c.refname.starts_with("refs/"), "{:?}", c.refname);
        assert!(!commands[..i].iter().any(|d| d.refname == c.refname));
        let caps = if i == 0 { "\0" } else { "" };
        let line = format!("{} {} {}{caps}", c.old, c.new, c.refname);
        again.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
    }
    again.extend_from_slice(b"0000");
    if commands.iter().any(|c| !c.is_delete()) {
        again.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
    }
    if again.len() <= COMMANDS_MAX_BYTES {
        assert_eq!(parse_push(&again).as_ref(), Ok(&commands), "written again it reads otherwise");
    }

    let on = |bit: u8| how >> bit & 1 == 1;
    let policy = PushPolicy {
        branch_prefix: on(1).then(|| "bot/".to_string()),
        allow_tags: on(2),
        tag_prefix: on(3).then(|| "v".to_string()),
        allow_delete: on(4),
        allow_update_existing: on(5),
        protected_refs: vec!["refs/heads/main".into()],
    };
    assert_eq!(judge_push(&commands, &policy).is_ok(), commands.iter().all(|c| allowed(c, &policy)), "{commands:?} under {policy:?}");
});
