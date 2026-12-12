//! The subordinate uid and gid ranges (`/etc/subuid`, `/etc/subgid`) against the
//! runner's uids and gids (HS-80).
//!
//! The gateway's front socket is 0666, and its control is the peer's uid
//! (`SO_PEERCRED`) matched against the runner's slot table. A user namespace
//! mapped from `/etc/subuid` or `/etc/subgid` can hold any uid in the user's
//! range, so a range that covers a guest's, a proxy's or a front's uid lets
//! that user appear as it. This is a warning, not an error: the host may have
//! put the range there on purpose, and the check cannot know.
//!
//! [`subordinate_ranges`] is a pure function of the two files' text, as the
//! binary read them (`None` when a file is not there), and the runner's config.

use hostside_runner::config::{Config as RunnerConfig, DEFAULT_CAP_UID_BASE};

use crate::{File, Finding};

/// A subordinate range as a line gives it: the first field as written, and the
/// start and count. Both are `u32` (a uid is one), so `start + count` cannot
/// overflow a `u64`.
struct Range<'a> {
    name: &'a str,
    start: u32,
    count: u32,
}

/// One of the runner's ranges of ids: the key of the runner's config that gives
/// its base, whom it is for, and its base and slot count.
struct RunnerRange {
    key: &'static str,
    who: &'static str,
    base: u32,
    slots: u16,
}

/// The runner's ranges, as the runner uses them: the guests' and the proxies',
/// and the fronts' when capabilities are on (`cap_service_uid` set), with
/// `cap_uid_base` or its default. Slot `n` of each runs as `base + n`, both uid
/// and gid.
fn runner_ranges(runner: &RunnerConfig) -> Vec<RunnerRange> {
    let mut out = vec![
        RunnerRange {
            key: "vm_uid_base",
            who: "guests'",
            base: runner.vm_uid_base,
            slots: runner.slots,
        },
        RunnerRange {
            key: "proxy_uid_base",
            who: "proxies'",
            base: runner.proxy_uid_base,
            slots: runner.slots,
        },
    ];
    if runner.cap_service_uid.is_some() {
        out.push(RunnerRange {
            key: "cap_uid_base",
            who: "fronts'",
            base: runner.cap_uid_base.unwrap_or(DEFAULT_CAP_UID_BASE),
            slots: runner.slots,
        });
    }
    out
}

/// `name:start:count`, with exactly three fields, two numbers and a count above
/// 0 (a range of none is not one). `None` for anything else.
fn parse(line: &str) -> Option<Range<'_>> {
    let mut fields = line.split(':');
    let (name, start, count) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() || name.is_empty() {
        return None;
    }
    let count = count.parse().ok().filter(|&c| c > 0)?;
    Some(Range {
        name,
        start: start.parse().ok()?,
        count,
    })
}

/// The ids both ranges hold, as `lo..=hi`, or `None` when they hold none in common.
/// Half-open arithmetic in `u64`.
fn overlap(range: &Range<'_>, base: u32, slots: u16) -> Option<(u64, u64)> {
    let (a0, a1) = (range.start as u64, range.start as u64 + range.count as u64);
    let (b0, b1) = (base as u64, base as u64 + slots as u64);
    let (lo, hi) = (a0.max(b0), a1.min(b1));
    (lo < hi).then_some((lo, hi - 1))
}

/// The findings for `/etc/subuid` and `/etc/subgid`, in file order then line
/// order: one warning per (line, runner range) the line overlaps, and one per
/// malformed line. Blank lines and `#` comments are skipped. A file that is
/// `None` (not there) gives nothing.
pub fn subordinate_ranges(
    subuid: Option<&str>,
    subgid: Option<&str>,
    runner: &RunnerConfig,
) -> Vec<Finding> {
    let ranges = runner_ranges(runner);
    let mut out = Vec::new();
    for (file, text, unit) in [(File::Subuid, subuid, "uids"), (File::Subgid, subgid, "gids")] {
        let Some(text) = text else { continue };
        for (i, line) in text.lines().enumerate() {
            let at = format!("line {}", i + 1);
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let Some(range) = parse(line) else {
                out.push(Finding::warning(
                    file,
                    at,
                    "malformed: expected name:start:count, with start and count as numbers up to 4294967295; this line is not read",
                ));
                continue;
            };
            for r in &ranges {
                let Some((lo, hi)) = overlap(&range, r.base, r.slots) else {
                    continue;
                };
                out.push(Finding::warning(
                    file,
                    at.clone(),
                    format!(
                        "{}'s range {}:{} overlaps the {} {unit} {lo}..{hi} ({} {}, {} slots): a user namespace mapped from this line can hold those {unit}",
                        range.name, range.start, range.count, r.who, r.key, r.base, r.slots
                    ),
                ));
            }
        }
    }
    out
}
