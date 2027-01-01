//! Walks the overlay upper layer (`root/`) and workspace (`work/`) trees and streams a
//! deterministic workspace bundle through [`crate::bundle_write::Writer`].

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags, RawDir, SeekFrom};
use rustix::io::Errno;
use serde::Serialize;

use crate::bundle_entry::{Entry, Kind};
use crate::bundle_pax::{MAX_XATTR_NAME, MAX_XATTR_VALUE};
use crate::bundle_write::Writer;

const MAX_PATH: usize = 4096;
const MAX_NAME: usize = 255;
const MAX_SPARSE_SEGMENTS: usize = 1_000_000;
const MAX_OPEN_DIRS: usize = 256;
const MAX_TARGET_DEPTH: usize = 4;
const XATTR_RETRIES: usize = 8;

/// Default caches whose contents (not the directories themselves) are left out unless
/// `with_caches` is set.
const WORK_CACHES: &[&[&[u8]]] = &[&[b".cargo", b"registry"], &[b".npm", b"_cacache"], &[b".cache", b"pip"]];
const ROOT_CACHES: &[&[&[u8]]] = &[
    &[b"home", b"sandbox", b".cargo", b"registry"],
    &[b"home", b"sandbox", b".npm", b"_cacache"],
    &[b"home", b"sandbox", b".cache", b"pip"],
    &[b"root", b".cargo", b"registry"],
    &[b"root", b".npm", b"_cacache"],
    &[b"root", b".cache", b"pip"],
    &[b"var", b"cache", b"apt"],
    &[b"var", b"lib", b"apt", b"lists"],
];

/// Options controlling what [`pack`] leaves out and which path it probes for `bundle_disk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub with_caches: bool,
    pub exclude: Vec<PathBuf>,
    pub bundle_disk: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            with_caches: false,
            exclude: Vec::new(),
            bundle_disk: PathBuf::from("/opt/bundle"),
        }
    }
}

/// A guest path paired with its byte count, used for `left_out` and `largest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathBytes {
    pub path: String,
    pub bytes: u64,
}

/// Summary fields printed by the guest helper after packing finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub bytes: u64,
    pub sha256: String,
    pub entries: u64,
    pub unpacked_bytes: u64,
    pub sockets: u64,
    pub changed: u64,
    pub left_out: Vec<PathBytes>,
    pub largest: Vec<PathBytes>,
}

/// A failure during packing, formatted as a plain sentence naming the escaped path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackError(String);

impl PackError {
    fn plain(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }

    fn at_path(action: &str, path: &[u8], err: impl fmt::Display) -> Self {
        Self(format!("{action} {}: {err}", escape_path(path)))
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PackError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tree {
    Root,
    Work,
}

impl Tree {
    fn prefix(self) -> &'static [u8] {
        match self {
            Tree::Root => b"root",
            Tree::Work => b"work",
        }
    }

    fn guest_path(self, rel: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Tree::Root => {
                if rel.is_empty() {
                    out.push(b'/');
                } else {
                    for c in rel {
                        out.push(b'/');
                        out.extend_from_slice(c);
                    }
                }
            }
            Tree::Work => {
                out.extend_from_slice(b"/work");
                for c in rel {
                    out.push(b'/');
                    out.extend_from_slice(c);
                }
            }
        }
        out
    }

    fn bundle_path(self, rel: &[Vec<u8>]) -> Vec<u8> {
        let mut out = self.prefix().to_vec();
        for c in rel {
            out.push(b'/');
            out.extend_from_slice(c);
        }
        out
    }
}

/// Escape control characters, backslashes, and non-UTF-8 bytes so error messages stay one line.
fn escape_path(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                push_escaped_str(&mut out, s);
                break;
            }
            Err(e) => {
                let valid = &rest[..e.valid_up_to()];
                if !valid.is_empty() {
                    // Safety: valid_up_to is guaranteed to be valid UTF-8.
                    push_escaped_str(&mut out, std::str::from_utf8(valid).unwrap());
                }
                let bad_len = e.error_len().unwrap_or(rest.len() - e.valid_up_to());
                for &b in &rest[e.valid_up_to()..e.valid_up_to() + bad_len] {
                    out.push_str(&format!("\\x{b:02x}"));
                }
                rest = &rest[e.valid_up_to() + bad_len..];
            }
        }
    }
    out
}

fn push_escaped_str(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                if (c as u32) < 0x80 {
                    out.push_str(&format!("\\x{:02x}", c as u32));
                } else {
                    out.push_str(&format!("\\u{{{:x}}}", c as u32));
                }
            }
            c => out.push(c),
        }
    }
}

/// Format a guest path for JSON (`left_out`, `largest`): verbatim if valid UTF-8 without controls.
fn json_path(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !s.chars().any(char::is_control) {
            return s.to_owned();
        }
    }
    escape_path(bytes)
}

fn hex_sha256(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        use fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Pack `upper` (as `root/`) and `work` (as `work/`) into a compressed bundle written to `out`.
///
/// Pass 1 validates `--exclude`, discovers and measures left-out caches/excludes, and probes
/// `opts.bundle_disk` so `manifest.json` can be written first. Pass 2 streams every kept entry
/// in sorted byte order.
pub fn pack(
    upper: &OwnedFd,
    work: &OwnedFd,
    opts: &Options,
    mut manifest: serde_json::Value,
    out: impl Write,
) -> Result<Report, PackError> {
    let upper_st = rfs::fstat(upper)
        .map_err(|e| PackError::at_path("cannot stat", b"/", io::Error::from(e)))?;
    if !is_dir_mode(upper_st.st_mode) {
        return Err(PackError::plain("upper root / is not a directory"));
    }
    let work_st = rfs::fstat(work)
        .map_err(|e| PackError::at_path("cannot stat", b"/work", io::Error::from(e)))?;
    if !is_dir_mode(work_st.st_mode) {
        return Err(PackError::plain("work root /work is not a directory"));
    }
    let upper_dev = upper_st.st_dev;
    let work_dev = work_st.st_dev;

    // Validate the manifest shape before doing filesystem work.
    let manifest_obj = manifest
        .as_object_mut()
        .ok_or_else(|| PackError::plain("manifest must be a JSON object"))?;
    let recorded_entry = manifest_obj
        .entry("recorded")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if !recorded_entry.is_object() {
        return Err(PackError::plain("manifest recorded field must be a JSON object"));
    }

    // Pass 1: validate excludes, find default caches, measure left-out allocated bytes, and
    // probe `bundle_disk`.
    let plan = pass1(upper, upper_dev, work, work_dev, opts)?;
    let bundle_disk = is_mount_point(&opts.bundle_disk)?;

    let recorded = manifest
        .get_mut("recorded")
        .and_then(serde_json::Value::as_object_mut)
        .expect("validated recorded object");
    recorded.insert("bundle_disk".into(), serde_json::Value::Bool(bundle_disk));
    recorded.insert(
        "left_out".into(),
        serde_json::to_value(&plan.left_out)
            .map_err(|e| PackError::plain(format!("cannot serialize left_out: {e}")))?,
    );
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| PackError::plain(format!("cannot serialize manifest: {e}")))?;

    let mut writer = Writer::new(out, &manifest_bytes)
        .map_err(|e| PackError::plain(format!("cannot write manifest.json: {e}")))?;

    // Pass 2: walk both trees in deterministic byte order and stream entries to `writer`.
    let mut state = PackState::default();
    pack_tree(Tree::Root, upper, upper_dev, &plan, &mut writer, &mut state)?;
    pack_tree(Tree::Work, work, work_dev, &plan, &mut writer, &mut state)?;

    let done = writer
        .finish()
        .map_err(|e| PackError::plain(format!("cannot finish bundle: {e}")))?;

    let largest = compute_largest(&state.depth2, &state.depth3);

    Ok(Report {
        bytes: done.compressed_bytes,
        sha256: hex_sha256(&done.sha256),
        entries: done.entries,
        unpacked_bytes: done.unpacked_bytes,
        sockets: state.sockets,
        changed: state.changed,
        left_out: plan.left_out,
        largest,
    })
}

fn is_dir_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

fn is_reg_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFREG
}

fn is_mount_point(path: &Path) -> Result<bool, PackError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(PackError::at_path("invalid bundle_disk path", raw, "contains NUL or is empty"));
    }
    // Trim trailing slashes so lstat does not follow a symlink at the mount path.
    let trimmed = trim_trailing_slashes(raw);
    if trimmed == b"/" {
        return Ok(false);
    }
    let parent = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(0) => &b"/"[..],
        Some(pos) => &trimmed[..pos],
        None => &b"."[..],
    };
    let child_st = match rfs::lstat(trimmed) {
        Ok(st) => st,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(false),
        Err(e) => return Err(PackError::at_path("cannot stat bundle_disk", raw, io::Error::from(e))),
    };
    let parent_st = match rfs::lstat(parent) {
        Ok(st) => st,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(false),
        Err(e) => return Err(PackError::at_path("cannot stat bundle_disk parent", parent, io::Error::from(e))),
    };
    Ok(is_dir_mode(child_st.st_mode) && child_st.st_dev != parent_st.st_dev)
}

fn trim_trailing_slashes(raw: &[u8]) -> &[u8] {
    let mut end = raw.len();
    while end > 1 && raw[end - 1] == b'/' {
        end -= 1;
    }
    &raw[..end]
}

// ---------------------------------------------------------------------------
// Pass 1: exclude validation, cache discovery, allocated-byte measurement
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TargetPath {
    tree: Tree,
    rel: Vec<Vec<u8>>,
}

impl TargetPath {
    fn guest_path(&self) -> Vec<u8> {
        self.tree.guest_path(&self.rel)
    }

    fn bundle_path(&self) -> Vec<u8> {
        self.tree.bundle_path(&self.rel)
    }

    fn is_strict_ancestor_of(&self, other: &TargetPath) -> bool {
        self.tree == other.tree
            && self.rel.len() < other.rel.len()
            && other.rel[..self.rel.len()] == self.rel[..]
    }
}

struct Pass1Plan {
    /// Bundle paths whose entry and entire subtree are omitted (`--exclude`).
    exclude_bundle_paths: HashSet<Vec<u8>>,
    /// Bundle paths of cache directories whose contents are omitted while the dir itself stays.
    cache_dir_bundle_paths: HashSet<Vec<u8>>,
    /// Measured left-out items in deterministic guest-path order.
    left_out: Vec<PathBytes>,
}

fn parse_exclude(raw: &[u8]) -> Result<TargetPath, PackError> {
    if raw.is_empty() || raw[0] != b'/' {
        return Err(PackError::plain(format!(
            "excluded path {} must be absolute",
            escape_path(raw)
        )));
    }
    if raw.contains(&0) || raw.len() > MAX_PATH {
        return Err(PackError::plain(format!(
            "excluded path {} is invalid",
            escape_path(raw)
        )));
    }
    if raw == b"/" {
        return Err(PackError::plain("excluded path / is not allowed"));
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for seg in raw[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg.len() > MAX_NAME {
            return Err(PackError::plain(format!(
                "excluded path {} must be in plain form",
                escape_path(raw)
            )));
        }
        parts.push(seg.to_vec());
    }
    if parts[0] == b"work" {
        if parts.len() == 1 {
            return Err(PackError::plain("excluded path /work is not allowed"));
        }
        if parts[1] == b".sb" {
            return Err(PackError::plain(format!(
                "excluded path {} under /work/.sb is not allowed",
                escape_path(raw)
            )));
        }
        Ok(TargetPath {
            tree: Tree::Work,
            rel: parts.split_off(1),
        })
    } else {
        Ok(TargetPath {
            tree: Tree::Root,
            rel: parts,
        })
    }
}

/// Open a directory relative to `parent`, never following symlinks, verifying it stays on `dev`.
fn open_dir_same_dev(parent: BorrowedFd<'_>, name: &[u8], dev: u64) -> Result<Option<OwnedFd>, Errno> {
    let fd = match rfs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    let st = rfs::fstat(&fd)?;
    if st.st_dev != dev {
        return Ok(None);
    }
    Ok(Some(fd))
}

/// Re-open a directory root at `.` so we never disturb the caller's fd offset.
fn open_self_dir(root: &OwnedFd, guest_root: &[u8]) -> Result<OwnedFd, PackError> {
    rfs::openat(
        root,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| PackError::at_path("cannot open", guest_root, io::Error::from(e)))
}

/// Verify an `--exclude` target exists in its tree without crossing symlinks or mounts.
fn verify_exclude_exists(
    root_fd: &OwnedFd,
    root_dev: u64,
    target: &TargetPath,
) -> Result<(), PackError> {
    let guest = target.guest_path();
    let mut cur: Option<OwnedFd> = None;
    for comp in &target.rel[..target.rel.len() - 1] {
        let dir_ref = cur.as_ref().map_or(root_fd.as_fd(), AsFd::as_fd);
        match open_dir_same_dev(dir_ref, comp, root_dev) {
            Ok(Some(next)) => cur = Some(next),
            Ok(None) => {
                return Err(PackError::plain(format!(
                    "excluded path {} does not exist",
                    escape_path(&guest)
                )));
            }
            Err(e) => {
                return Err(PackError::at_path(
                    "cannot inspect excluded path",
                    &guest,
                    io::Error::from(e),
                ));
            }
        }
    }
    let parent_ref = cur.as_ref().map_or(root_fd.as_fd(), AsFd::as_fd);
    let last = target.rel.last().expect("non-empty exclude path");
    match rfs::statat(parent_ref, last.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(()),
        Err(Errno::NOENT | Errno::NOTDIR) => Err(PackError::plain(format!(
            "excluded path {} does not exist",
            escape_path(&guest)
        ))),
        Err(e) => Err(PackError::at_path(
            "cannot stat excluded path",
            &guest,
            io::Error::from(e),
        )),
    }
}

fn pass1(
    upper: &OwnedFd,
    upper_dev: u64,
    work: &OwnedFd,
    work_dev: u64,
    opts: &Options,
) -> Result<Pass1Plan, PackError> {
    // 1. Parse and verify every --exclude path.
    let mut raw_excludes: Vec<TargetPath> = Vec::with_capacity(opts.exclude.len());
    let mut seen_excludes: HashSet<TargetPath> = HashSet::new();
    for p in &opts.exclude {
        let target = parse_exclude(p.as_os_str().as_bytes())?;
        let (root_fd, root_dev) = match target.tree {
            Tree::Root => (upper, upper_dev),
            Tree::Work => (work, work_dev),
        };
        verify_exclude_exists(root_fd, root_dev, &target)?;
        if seen_excludes.insert(target.clone()) {
            raw_excludes.push(target);
        }
    }

    // Keep only top-most excludes for measurement so nested excludes are not double-counted.
    let top_excludes: Vec<TargetPath> = raw_excludes
        .iter()
        .filter(|cand| !raw_excludes.iter().any(|other| other.is_strict_ancestor_of(cand)))
        .cloned()
        .collect();

    let exclude_bundle_paths: HashSet<Vec<u8>> =
        top_excludes.iter().map(TargetPath::bundle_path).collect();

    // 2. Discover default caches when `--with-caches` is not set.
    let mut cache_dirs: Vec<TargetPath> = Vec::new();
    if !opts.with_caches {
        for parts in ROOT_CACHES {
            let target = TargetPath {
                tree: Tree::Root,
                rel: parts.iter().map(|s| s.to_vec()).collect(),
            };
            if is_covered_by_excludes(&target, &top_excludes) {
                continue;
            }
            if walk_real_dir(Tree::Root, upper, upper_dev, &target.rel)?.is_some() {
                cache_dirs.push(target);
            }
        }
        for parts in WORK_CACHES {
            let target = TargetPath {
                tree: Tree::Work,
                rel: parts.iter().map(|s| s.to_vec()).collect(),
            };
            if is_covered_by_excludes(&target, &top_excludes) {
                continue;
            }
            if walk_real_dir(Tree::Work, work, work_dev, &target.rel)?.is_some() {
                cache_dirs.push(target);
            }
        }
        discover_target_dirs(work, work_dev, &top_excludes, &mut cache_dirs)?;
    }

    let cache_dir_bundle_paths: HashSet<Vec<u8>> =
        cache_dirs.iter().map(TargetPath::bundle_path).collect();

    // 3. Measure allocated bytes for top-level excludes (skipping any strictly inside a cache dir,
    // whose whole contents are already measured under that cache dir) and for each cache dir.
    let mut left_out_raw: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut counted_inodes: HashSet<(u64, u64)> = HashSet::new();

    for ex in &top_excludes {
        if cache_dirs.iter().any(|c| c.is_strict_ancestor_of(ex)) {
            continue;
        }
        let (root_fd, root_dev) = match ex.tree {
            Tree::Root => (upper, upper_dev),
            Tree::Work => (work, work_dev),
        };
        let bytes = measure_excluded_entry(root_fd, root_dev, ex, &mut counted_inodes)?;
        left_out_raw.push((ex.guest_path(), bytes));
    }

    for cache in &cache_dirs {
        let (root_fd, root_dev) = match cache.tree {
            Tree::Root => (upper, upper_dev),
            Tree::Work => (work, work_dev),
        };
        if let Some(dir_fd) = walk_real_dir(cache.tree, root_fd, root_dev, &cache.rel)? {
            let (has_children, bytes) =
                measure_dir_contents(cache.tree, root_fd, root_dev, &cache.rel, dir_fd, &mut counted_inodes)?;
            if has_children {
                left_out_raw.push((cache.guest_path(), bytes));
            }
        }
    }

    left_out_raw.sort_by(|a, b| a.0.cmp(&b.0));
    let left_out = left_out_raw
        .into_iter()
        .map(|(path, bytes)| PathBytes {
            path: json_path(&path),
            bytes,
        })
        .collect();

    Ok(Pass1Plan {
        exclude_bundle_paths,
        cache_dir_bundle_paths,
        left_out,
    })
}

fn is_covered_by_excludes(target: &TargetPath, excludes: &[TargetPath]) -> bool {
    excludes
        .iter()
        .any(|ex| ex == target || ex.is_strict_ancestor_of(target))
}

fn walk_real_dir(
    tree: Tree,
    root_fd: &OwnedFd,
    root_dev: u64,
    rel: &[Vec<u8>],
) -> Result<Option<OwnedFd>, PackError> {
    let mut cur: Option<OwnedFd> = None;
    for (idx, comp) in rel.iter().enumerate() {
        let dir_ref = cur.as_ref().map_or(root_fd.as_fd(), AsFd::as_fd);
        match open_dir_same_dev(dir_ref, comp, root_dev) {
            Ok(Some(next)) => cur = Some(next),
            Ok(None) => return Ok(None),
            Err(e) => {
                let path = tree.guest_path(&rel[..=idx]);
                return Err(PackError::at_path("cannot open", &path, io::Error::from(e)));
            }
        }
    }
    Ok(cur)
}

/// Find `target` directories under `/work/sandbox` (depth 1..=4) with a sibling `Cargo.toml`
/// and an internal `CACHEDIR.TAG`, without crossing symlinks or mounts.
fn discover_target_dirs(
    work: &OwnedFd,
    work_dev: u64,
    excludes: &[TargetPath],
    out: &mut Vec<TargetPath>,
) -> Result<(), PackError> {
    let sandbox_target = TargetPath {
        tree: Tree::Work,
        rel: vec![b"sandbox".to_vec()],
    };
    if is_covered_by_excludes(&sandbox_target, excludes) {
        return Ok(());
    }
    let Some(sandbox_fd) = (match open_dir_same_dev(work.as_fd(), b"sandbox", work_dev) {
        Ok(fd) => fd,
        Err(e) => return Err(PackError::at_path("cannot open", b"/work/sandbox", io::Error::from(e))),
    }) else {
        return Ok(());
    };

    struct Frame {
        fd: OwnedFd,
        rel: Vec<Vec<u8>>,
        depth: usize, // 0 at /work/sandbox; children are depth 1..=MAX_TARGET_DEPTH
        names: Vec<Vec<u8>>,
        idx: usize,
        has_cargo_toml: bool,
    }

    let names = read_sorted_names(sandbox_fd.as_fd(), b"/work/sandbox")?;
    let has_cargo_toml = has_regular_file(sandbox_fd.as_fd(), b"Cargo.toml");
    let mut stack = vec![Frame {
        fd: sandbox_fd,
        rel: vec![b"sandbox".to_vec()],
        depth: 0,
        names,
        idx: 0,
        has_cargo_toml,
    }];

    while let Some(frame) = stack.last_mut() {
        if frame.idx >= frame.names.len() {
            stack.pop();
            continue;
        }
        let name = frame.names[frame.idx].clone();
        frame.idx += 1;

        let child_depth = frame.depth + 1;
        let mut child_rel = frame.rel.clone();
        child_rel.push(name.clone());
        let child_target = TargetPath {
            tree: Tree::Work,
            rel: child_rel.clone(),
        };
        if is_covered_by_excludes(&child_target, excludes) {
            continue;
        }

        // Only inspect real directories on `work_dev`.
        let st = match rfs::statat(frame.fd.as_fd(), name.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(e) => {
                let guest = Tree::Work.guest_path(&child_rel);
                return Err(PackError::at_path("cannot stat", &guest, io::Error::from(e)));
            }
        };
        if !is_dir_mode(st.st_mode) || st.st_dev != work_dev {
            continue;
        }
        let parent_has_cargo = frame.has_cargo_toml;
        let child_fd = match open_dir_same_dev(frame.fd.as_fd(), &name, work_dev) {
            Ok(Some(fd)) => fd,
            Ok(None) => continue,
            Err(e) => {
                let guest = Tree::Work.guest_path(&child_rel);
                return Err(PackError::at_path("cannot open", &guest, io::Error::from(e)));
            }
        };

        if name == b"target" && parent_has_cargo && has_regular_file(child_fd.as_fd(), b"CACHEDIR.TAG") {
            out.push(child_target);
            continue;
        }

        if child_depth < MAX_TARGET_DEPTH {
            let guest = Tree::Work.guest_path(&child_rel);
            let child_names = read_sorted_names(child_fd.as_fd(), &guest)?;
            let child_cargo = has_regular_file(child_fd.as_fd(), b"Cargo.toml");
            stack.push(Frame {
                fd: child_fd,
                rel: child_rel,
                depth: child_depth,
                names: child_names,
                idx: 0,
                has_cargo_toml: child_cargo,
            });
        }
    }

    Ok(())
}

fn has_regular_file(dir_fd: BorrowedFd<'_>, name: &[u8]) -> bool {
    match rfs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => is_reg_mode(st.st_mode),
        Err(_) => false,
    }
}

fn allocated_bytes(st: &rfs::Stat, counted: &mut HashSet<(u64, u64)>) -> u64 {
    if st.st_nlink > 1 && !counted.insert((st.st_dev, st.st_ino)) {
        return 0;
    }
    u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512)
}

fn measure_excluded_entry(
    root_fd: &OwnedFd,
    root_dev: u64,
    target: &TargetPath,
    counted: &mut HashSet<(u64, u64)>,
) -> Result<u64, PackError> {
    let parent_fd = if target.rel.len() > 1 {
        walk_real_dir(target.tree, root_fd, root_dev, &target.rel[..target.rel.len() - 1])?
    } else {
        None
    };
    if target.rel.len() > 1 && parent_fd.is_none() {
        return Ok(0);
    }
    let parent_ref = parent_fd.as_ref().map_or(root_fd.as_fd(), AsFd::as_fd);
    let last = target.rel.last().expect("non-empty exclude");
    let st = match rfs::statat(parent_ref, last.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(0),
        Err(e) => {
            return Err(PackError::at_path(
                "cannot stat",
                &target.guest_path(),
                io::Error::from(e),
            ));
        }
    };
    if is_dir_mode(st.st_mode) && st.st_dev != root_dev {
        return Ok(0);
    }
    let mut total = allocated_bytes(&st, counted);
    if is_dir_mode(st.st_mode) {
        if let Ok(Some(dir_fd)) = open_dir_same_dev(parent_ref, last, root_dev) {
            let (_, sub) =
                measure_dir_contents(target.tree, root_fd, root_dev, &target.rel, dir_fd, counted)?;
            total = total.saturating_add(sub);
        }
    }
    Ok(total)
}

/// Measure allocated bytes of all descendants inside `start_fd` without crossing mounts or links.
/// Uses an explicit stack and bounds open fds so deep left-out trees never hit stack/fd limits.
fn measure_dir_contents(
    tree: Tree,
    root_fd: &OwnedFd,
    root_dev: u64,
    start_rel: &[Vec<u8>],
    start_fd: OwnedFd,
    counted: &mut HashSet<(u64, u64)>,
) -> Result<(bool, u64), PackError> {
    struct Frame {
        fd: Option<OwnedFd>,
        rel: Vec<Vec<u8>>,
        names: Vec<Vec<u8>>,
        idx: usize,
    }

    let names = match read_sorted_names_allow_gone(start_fd.as_fd()) {
        Ok(Some(n)) => n,
        Ok(None) => return Ok((false, 0)),
        Err(e) => {
            let path = tree.guest_path(start_rel);
            return Err(PackError::at_path("cannot read directory", &path, io::Error::from(e)));
        }
    };
    let has_children = !names.is_empty();
    let mut total = 0u64;
    let mut open_count = 1usize;
    let mut stack = vec![Frame {
        fd: Some(start_fd),
        rel: start_rel.to_vec(),
        names,
        idx: 0,
    }];

    while let Some(top_idx) = stack.len().checked_sub(1) {
        if stack[top_idx].idx >= stack[top_idx].names.len() {
            if stack[top_idx].fd.take().is_some() {
                open_count -= 1;
            }
            stack.pop();
            continue;
        }

        // Reopen this directory via openat chain if its fd was evicted under deep nesting.
        if stack[top_idx].fd.is_none() {
            match reopen_frame_dir(root_fd, root_dev, &stack, top_idx, |f| (&f.fd, &f.rel)) {
                Ok(Some(fd)) => {
                    stack[top_idx].fd = Some(fd);
                    open_count += 1;
                }
                Ok(None) => {
                    stack.pop();
                    continue;
                }
                Err(_) => {
                    // A left-out path changing during measurement is not fatal.
                    stack.pop();
                    continue;
                }
            }
        }

        let name = stack[top_idx].names[stack[top_idx].idx].clone();
        stack[top_idx].idx += 1;

        let dir_fd = stack[top_idx].fd.as_ref().expect("reopened above").as_fd();
        let st = match rfs::statat(dir_fd, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(_) => continue,
        };
        if is_dir_mode(st.st_mode) && st.st_dev != root_dev {
            continue;
        }
        total = total.saturating_add(allocated_bytes(&st, counted));

        if is_dir_mode(st.st_mode) {
            if open_count >= MAX_OPEN_DIRS {
                for f in &mut stack[..top_idx] {
                    if f.fd.take().is_some() {
                        open_count -= 1;
                        break;
                    }
                }
            }
            let dir_fd = stack[top_idx].fd.as_ref().expect("current frame open").as_fd();
            if let Ok(Some(child_fd)) = open_dir_same_dev(dir_fd, &name, root_dev) {
                open_count += 1;
                if let Ok(Some(child_names)) = read_sorted_names_allow_gone(child_fd.as_fd()) {
                    let mut child_rel = stack[top_idx].rel.clone();
                    child_rel.push(name);
                    stack.push(Frame {
                        fd: Some(child_fd),
                        rel: child_rel,
                        names: child_names,
                        idx: 0,
                    });
                } else {
                    drop(child_fd);
                    open_count -= 1;
                }
            }
        }
    }

    Ok((has_children, total))
}

/// Reopen `stack[target_idx]`'s directory by stepping down from the nearest still-open ancestor.
fn reopen_frame_dir<F>(
    root_fd: &OwnedFd,
    root_dev: u64,
    stack: &[F],
    target_idx: usize,
    get: impl Fn(&F) -> (&Option<OwnedFd>, &Vec<Vec<u8>>),
) -> Result<Option<OwnedFd>, Errno> {
    let (_, target_rel) = get(&stack[target_idx]);
    let mut start_fd: Option<BorrowedFd<'_>> = None;
    let mut start_depth = 0usize;
    for frame in stack[..target_idx].iter().rev() {
        let (fd_opt, rel) = get(frame);
        if let Some(fd) = fd_opt {
            start_fd = Some(fd.as_fd());
            start_depth = rel.len();
            break;
        }
    }
    let mut owned: Option<OwnedFd> = None;
    for comp in &target_rel[start_depth..] {
        let base = match &owned {
            Some(fd) => fd.as_fd(),
            None => start_fd.unwrap_or_else(|| root_fd.as_fd()),
        };
        match open_dir_same_dev(base, comp, root_dev)? {
            Some(next) => owned = Some(next),
            None => return Ok(None),
        }
    }
    match owned {
        Some(fd) => Ok(Some(fd)),
        None => {
            // target_rel was empty (the tree root itself).
            rfs::openat(
                root_fd,
                c".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(Some)
        }
    }
}

// ---------------------------------------------------------------------------
// Pass 2: deterministic descriptor-based tree walk and bundle emission
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PackState {
    sockets: u64,
    changed: u64,
    /// Guest path at depth 2 -> packed logical bytes of regular files beneath it.
    depth2: HashMap<Vec<u8>, u64>,
    /// Depth-2 guest path -> (depth-3 guest path -> packed logical bytes).
    depth3: HashMap<Vec<u8>, HashMap<Vec<u8>, u64>>,
}

impl PackState {
    fn record_file_bytes(&mut self, tree: Tree, rel: &[Vec<u8>], bytes: u64) {
        if bytes == 0 {
            return;
        }
        // Guest depth of a file's ancestor directories:
        // Root: rel = [d1, d2, ...] -> depth-2 dir is /d1/d2 (needs rel.len() >= 3 for a file inside it)
        // Work: rel = [d2, ...]     -> depth-2 dir is /work/d2 (needs rel.len() >= 2 for a file inside it)
        let (d2_dir, d3_dir) = match tree {
            Tree::Root => {
                if rel.len() < 3 {
                    return;
                }
                let d2 = Tree::Root.guest_path(&rel[..2]);
                let d3 = if rel.len() >= 4 {
                    Some(Tree::Root.guest_path(&rel[..3]))
                } else {
                    None
                };
                (d2, d3)
            }
            Tree::Work => {
                if rel.len() < 2 {
                    return;
                }
                let d2 = Tree::Work.guest_path(&rel[..1]);
                let d3 = if rel.len() >= 3 {
                    Some(Tree::Work.guest_path(&rel[..2]))
                } else {
                    None
                };
                (d2, d3)
            }
        };
        *self.depth2.entry(d2_dir.clone()).or_insert(0) += bytes;
        if let Some(d3) = d3_dir {
            *self
                .depth3
                .entry(d2_dir)
                .or_default()
                .entry(d3)
                .or_insert(0) += bytes;
        }
    }
}

fn compute_largest(
    depth2: &HashMap<Vec<u8>, u64>,
    depth3: &HashMap<Vec<u8>, HashMap<Vec<u8>, u64>>,
) -> Vec<PathBytes> {
    let mut candidates: Vec<(Vec<u8>, u64)> = Vec::new();
    for (d2_path, &d2_bytes) in depth2 {
        if d2_bytes == 0 {
            continue;
        }
        let drill_down = depth3
            .get(d2_path)
            .and_then(|children| children.values().copied().max())
            .is_some_and(|max_d3| u128::from(max_d3) * 10 >= u128::from(d2_bytes) * 8);
        if drill_down {
            if let Some(children) = depth3.get(d2_path) {
                for (d3_path, &d3_bytes) in children {
                    if d3_bytes > 0 {
                        candidates.push((d3_path.clone(), d3_bytes));
                    }
                }
            }
        } else {
            candidates.push((d2_path.clone(), d2_bytes));
        }
    }
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    candidates.truncate(5);
    candidates
        .into_iter()
        .map(|(path, bytes)| PathBytes {
            path: json_path(&path),
            bytes,
        })
        .collect()
}

fn pack_tree<W: Write>(
    tree: Tree,
    root_fd: &OwnedFd,
    root_dev: u64,
    plan: &Pass1Plan,
    writer: &mut Writer<W>,
    state: &mut PackState,
) -> Result<(), PackError> {
    struct Frame {
        fd: Option<OwnedFd>,
        rel: Vec<Vec<u8>>,
        names: Vec<Vec<u8>>,
        idx: usize,
    }

    let root_guest = tree.guest_path(&[]);
    let root_bundle = tree.bundle_path(&[]);
    let self_fd = open_self_dir(root_fd, &root_guest)?;
    let root_st = rfs::fstat(&self_fd)
        .map_err(|e| PackError::at_path("cannot stat", &root_guest, io::Error::from(e)))?;
    let root_xattrs = read_xattrs_fd(self_fd.as_fd(), &root_guest)?;
    let root_entry = make_entry(root_bundle, Kind::Dir, &root_st, root_xattrs);
    writer
        .append(&root_entry, &mut io::empty())
        .map_err(|e| PackError::at_path("cannot write", &root_guest, e))?;

    let root_names = read_sorted_names(self_fd.as_fd(), &root_guest)?;
    // The files of more than one name packed so far. An inode number alone does not say that it is
    // still the same file: one deleted meanwhile gives its number to the next new one.
    let mut hardlinks: HashMap<(u64, u64), (Vec<u8>, Stamp)> = HashMap::new();
    let mut open_count = 1usize;
    let mut stack = vec![Frame {
        fd: Some(self_fd),
        rel: Vec::new(),
        names: root_names,
        idx: 0,
    }];

    while let Some(top_idx) = stack.len().checked_sub(1) {
        if stack[top_idx].idx >= stack[top_idx].names.len() {
            if stack[top_idx].fd.take().is_some() {
                open_count -= 1;
            }
            stack.pop();
            continue;
        }

        if stack[top_idx].fd.is_none() {
            match reopen_frame_dir(root_fd, root_dev, &stack, top_idx, |f| (&f.fd, &f.rel)) {
                Ok(Some(fd)) => {
                    stack[top_idx].fd = Some(fd);
                    open_count += 1;
                }
                Ok(None) => {
                    state.changed += 1;
                    stack.pop();
                    continue;
                }
                Err(e) => {
                    let guest = tree.guest_path(&stack[top_idx].rel);
                    return Err(PackError::at_path("cannot reopen", &guest, io::Error::from(e)));
                }
            }
        }

        let name = stack[top_idx].names[stack[top_idx].idx].clone();
        stack[top_idx].idx += 1;

        // `.sb` at the top of work is never entered.
        if tree == Tree::Work && stack[top_idx].rel.is_empty() && name == b".sb" {
            continue;
        }

        let mut child_rel = stack[top_idx].rel.clone();
        child_rel.push(name.clone());
        let bundle_path = tree.bundle_path(&child_rel);
        let guest_path = tree.guest_path(&child_rel);

        if plan.exclude_bundle_paths.contains(&bundle_path) {
            continue;
        }
        if name.len() > MAX_NAME || bundle_path.len() > MAX_PATH || name.contains(&0) {
            return Err(PackError::plain(format!(
                "path {} exceeds bundle limits",
                escape_path(&guest_path)
            )));
        }

        let parent_fd = stack[top_idx].fd.as_ref().expect("open above").as_fd();
        let st = match rfs::statat(parent_fd, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => {
                state.changed += 1;
                continue;
            }
            Err(e) => {
                return Err(PackError::at_path("cannot stat", &guest_path, io::Error::from(e)));
            }
        };

        // Mount point: emit as an empty directory and do not cross into it.
        // Only directories are tested against root_dev: on overlayfs, non-directories report
        // the underlying layer's st_dev while directories report the overlay's pseudo-dev.
        if is_dir_mode(st.st_mode) && st.st_dev != root_dev {
            let entry = make_entry(bundle_path, Kind::Dir, &st, Vec::new());
            writer
                .append(&entry, &mut io::empty())
                .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
            continue;
        }

        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                if open_count >= MAX_OPEN_DIRS {
                    for f in &mut stack[..top_idx] {
                        if f.fd.take().is_some() {
                            open_count -= 1;
                            break;
                        }
                    }
                }
                let parent_fd = stack[top_idx].fd.as_ref().expect("current open").as_fd();
                let child_fd = match rfs::openat(
                    parent_fd,
                    name.as_slice(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {
                        state.changed += 1;
                        continue;
                    }
                    Err(e) => {
                        return Err(PackError::at_path(
                            "cannot open directory",
                            &guest_path,
                            io::Error::from(e),
                        ));
                    }
                };
                let dir_st = rfs::fstat(&child_fd).map_err(|e| {
                    PackError::at_path("cannot stat directory", &guest_path, io::Error::from(e))
                })?;
                if dir_st.st_dev != root_dev {
                    // Mount appeared between statat and openat.
                    let entry = make_entry(bundle_path, Kind::Dir, &dir_st, Vec::new());
                    writer
                        .append(&entry, &mut io::empty())
                        .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                    continue;
                }
                let xattrs = read_xattrs_fd(child_fd.as_fd(), &guest_path)?;
                let is_cache_dir = plan.cache_dir_bundle_paths.contains(&bundle_path);
                let entry = make_entry(bundle_path, Kind::Dir, &dir_st, xattrs);
                writer
                    .append(&entry, &mut io::empty())
                    .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                if is_cache_dir {
                    continue;
                }
                let child_names = read_sorted_names(child_fd.as_fd(), &guest_path)?;
                open_count += 1;
                stack.push(Frame {
                    fd: Some(child_fd),
                    rel: child_rel,
                    names: child_names,
                    idx: 0,
                });
            }
            libc::S_IFREG => {
                if st.st_nlink > 1 {
                    if let Some((first_path, _)) =
                        hardlinks.get(&(st.st_dev, st.st_ino)).filter(|(_, was)| *was == Stamp::of(&st))
                    {
                        let entry =
                            make_entry(bundle_path, Kind::Hardlink(first_path.clone()), &st, Vec::new());
                        writer
                            .append(&entry, &mut io::empty())
                            .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                        continue;
                    }
                }
                // O_NONBLOCK ensures we never hang if a FIFO raced into this name.
                let file_fd = match rfs::openat(
                    parent_fd,
                    name.as_slice(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT | Errno::LOOP) => {
                        state.changed += 1;
                        continue;
                    }
                    Err(e) => {
                        return Err(PackError::at_path(
                            "cannot open file",
                            &guest_path,
                            io::Error::from(e),
                        ));
                    }
                };
                let file_st = rfs::fstat(&file_fd).map_err(|e| {
                    PackError::at_path("cannot stat file", &guest_path, io::Error::from(e))
                })?;
                if !is_reg_mode(file_st.st_mode) {
                    state.changed += 1;
                    continue;
                }
                let mut changed = false;
                if file_st.st_nlink > 1 {
                    if let Some((first_path, was)) = hardlinks.get(&(file_st.st_dev, file_st.st_ino)) {
                        if *was == Stamp::of(&file_st) {
                            let entry = make_entry(
                                bundle_path,
                                Kind::Hardlink(first_path.clone()),
                                &file_st,
                                Vec::new(),
                            );
                            writer
                                .append(&entry, &mut io::empty())
                                .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                            continue;
                        }
                        // Another file by now, or this one changed: packed in full, and the names
                        // after it link here.
                        changed = true;
                    }
                }
                let size = u64::try_from(file_st.st_size).map_err(|_| {
                    PackError::plain(format!("negative file size at {}", escape_path(&guest_path)))
                })?;
                let xattrs = read_xattrs_fd(file_fd.as_fd(), &guest_path)?;
                let segments = find_data_segments(file_fd.as_fd(), size, &guest_path)?;
                let entry = make_entry(
                    bundle_path.clone(),
                    Kind::File {
                        size,
                        data: segments.clone(),
                    },
                    &file_st,
                    xattrs,
                );
                let mut reader = SegmentReader::new(file_fd.as_fd(), &segments);
                writer
                    .append(&entry, &mut reader)
                    .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                let after = rfs::fstat(&file_fd).map(|s| Stamp::of(&s));
                changed |= reader.short_read || after != Ok(Stamp::of(&file_st));
                state.changed += u64::from(changed);
                if file_st.st_nlink > 1 {
                    hardlinks.insert((file_st.st_dev, file_st.st_ino), (bundle_path, Stamp::of(&file_st)));
                }
                state.record_file_bytes(tree, &child_rel, size);
            }
            libc::S_IFLNK => {
                let target = match rfs::readlinkat(parent_fd, name.as_slice(), Vec::new()) {
                    Ok(t) => t.into_bytes(),
                    Err(Errno::NOENT | Errno::INVAL) => {
                        state.changed += 1;
                        continue;
                    }
                    Err(e) => {
                        return Err(PackError::at_path(
                            "cannot read symlink",
                            &guest_path,
                            io::Error::from(e),
                        ));
                    }
                };
                if target.len() > MAX_PATH || target.contains(&0) {
                    return Err(PackError::plain(format!(
                        "symlink target at {} exceeds bundle limits",
                        escape_path(&guest_path)
                    )));
                }
                let Some(xattrs) = read_xattrs_parent_child(parent_fd, &name, &guest_path)? else {
                    state.changed += 1;
                    continue;
                };
                let entry = make_entry(bundle_path, Kind::Symlink(target), &st, xattrs);
                writer
                    .append(&entry, &mut io::empty())
                    .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
            }
            libc::S_IFIFO => {
                let Some(xattrs) = read_xattrs_parent_child(parent_fd, &name, &guest_path)? else {
                    state.changed += 1;
                    continue;
                };
                let entry = make_entry(bundle_path, Kind::Fifo, &st, xattrs);
                writer
                    .append(&entry, &mut io::empty())
                    .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
            }
            libc::S_IFCHR => {
                let maj = rfs::major(st.st_rdev);
                let min = rfs::minor(st.st_rdev);
                if tree == Tree::Root && maj == 0 && min == 0 {
                    let Some(xattrs) = read_xattrs_parent_child(parent_fd, &name, &guest_path)? else {
                        state.changed += 1;
                        continue;
                    };
                    let entry = make_entry(bundle_path, Kind::Whiteout, &st, xattrs);
                    writer
                        .append(&entry, &mut io::empty())
                        .map_err(|e| PackError::at_path("cannot write", &guest_path, e))?;
                } else {
                    return Err(PackError::plain(format!(
                        "unsupported character device {maj}:{min} at {}",
                        escape_path(&guest_path)
                    )));
                }
            }
            libc::S_IFBLK => {
                let maj = rfs::major(st.st_rdev);
                let min = rfs::minor(st.st_rdev);
                return Err(PackError::plain(format!(
                    "unsupported block device {maj}:{min} at {}",
                    escape_path(&guest_path)
                )));
            }
            libc::S_IFSOCK => {
                state.sockets += 1;
            }
            other => {
                return Err(PackError::plain(format!(
                    "unsupported file type 0o{other:o} at {}",
                    escape_path(&guest_path)
                )));
            }
        }
    }

    Ok(())
}

type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

/// What a write to a file moves. A program can set the mtime back, but not the ctime. Reading
/// moves neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    size: i64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    // The types of the nanoseconds differ between targets.
    #[allow(clippy::unnecessary_cast)]
    fn of(st: &rfs::Stat) -> Self {
        Self {
            size: st.st_size as i64,
            mtime: (st.st_mtime as i64, st.st_mtime_nsec as i64),
            ctime: (st.st_ctime as i64, st.st_ctime_nsec as i64),
        }
    }
}

fn make_entry(path: Vec<u8>, kind: Kind, st: &rfs::Stat, xattrs: Xattrs) -> Entry {
    let nsec = u32::try_from(st.st_mtime_nsec)
        .unwrap_or(0)
        .min(999_999_999);
    Entry {
        path,
        kind,
        mode: st.st_mode & 0o7777,
        uid: st.st_uid,
        gid: st.st_gid,
        mtime: (st.st_mtime, nsec),
        xattrs,
    }
}

// ---------------------------------------------------------------------------
// Directory reading (sorted byte order)
// ---------------------------------------------------------------------------

fn read_sorted_names(dir_fd: BorrowedFd<'_>, guest_path: &[u8]) -> Result<Vec<Vec<u8>>, PackError> {
    read_sorted_names_raw(dir_fd)
        .map_err(|e| PackError::at_path("cannot read directory", guest_path, io::Error::from(e)))
}

fn read_sorted_names_allow_gone(dir_fd: BorrowedFd<'_>) -> Result<Option<Vec<Vec<u8>>>, Errno> {
    match read_sorted_names_raw(dir_fd) {
        Ok(names) => Ok(Some(names)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_sorted_names_raw(dir_fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, Errno> {
    let mut names = Vec::new();
    let mut buf = [std::mem::MaybeUninit::uninit(); 8192];
    let mut iter = RawDir::new(dir_fd, &mut buf);
    while let Some(entry) = iter.next() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(name.to_vec());
    }
    names.sort();
    Ok(names)
}

// ---------------------------------------------------------------------------
// Sparse segment discovery & padded/clamped segment reader
// ---------------------------------------------------------------------------

fn find_data_segments(
    fd: BorrowedFd<'_>,
    size: u64,
    guest_path: &[u8],
) -> Result<Vec<(u64, u64)>, PackError> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut segments: Vec<(u64, u64)> = Vec::new();
    let mut pos = 0u64;
    while pos < size {
        let data_start = match rfs::seek(fd, SeekFrom::Data(pos)) {
            Ok(off) => off,
            Err(Errno::NXIO) => break,
            Err(Errno::INVAL | Errno::OPNOTSUPP) => {
                // Filesystem does not support SEEK_DATA/SEEK_HOLE: pack whole file.
                return Ok(vec![(0, size)]);
            }
            Err(e) => {
                return Err(PackError::at_path(
                    "cannot inspect holes in",
                    guest_path,
                    io::Error::from(e),
                ));
            }
        };
        if data_start >= size {
            break;
        }
        let hole_start = match rfs::seek(fd, SeekFrom::Hole(data_start)) {
            Ok(off) => off.min(size),
            Err(Errno::NXIO) => break,
            Err(Errno::INVAL | Errno::OPNOTSUPP) => return Ok(vec![(0, size)]),
            Err(e) => {
                return Err(PackError::at_path(
                    "cannot inspect holes in",
                    guest_path,
                    io::Error::from(e),
                ));
            }
        };
        if hole_start <= data_start {
            break;
        }
        // Merge overlapping or touching segments caused by concurrent writes.
        if let Some(last) = segments.last_mut() {
            let last_end = last.0 + last.1;
            if data_start <= last_end {
                let new_end = hole_start.max(last_end);
                last.1 = new_end - last.0;
                pos = new_end;
                continue;
            }
        }
        if segments.len() >= MAX_SPARSE_SEGMENTS {
            return Err(PackError::plain(format!(
                "file {} has more than {MAX_SPARSE_SEGMENTS} sparse segments",
                escape_path(guest_path)
            )));
        }
        segments.push((data_start, hole_start - data_start));
        pos = hole_start;
    }
    Ok(segments)
}

/// Reads exactly the bytes of `segments` in order using `pread`, padding with zeroes if the file
/// shrinks concurrently and never reading past the segment bounds if it grows.
struct SegmentReader<'a> {
    fd: BorrowedFd<'a>,
    segments: &'a [(u64, u64)],
    idx: usize,
    offset_in_seg: u64,
    short_read: bool,
}

impl<'a> SegmentReader<'a> {
    fn new(fd: BorrowedFd<'a>, segments: &'a [(u64, u64)]) -> Self {
        Self {
            fd,
            segments,
            idx: 0,
            offset_in_seg: 0,
            short_read: false,
        }
    }
}

impl Read for SegmentReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.idx < self.segments.len() && self.offset_in_seg >= self.segments[self.idx].1 {
            self.idx += 1;
            self.offset_in_seg = 0;
        }
        if self.idx >= self.segments.len() {
            return Ok(0);
        }
        let (seg_start, seg_len) = self.segments[self.idx];
        let remaining = seg_len - self.offset_in_seg;
        let to_read = buf.len().min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let file_off = seg_start + self.offset_in_seg;
        loop {
            match rustix::io::pread(self.fd, &mut buf[..to_read], file_off) {
                Ok(0) => {
                    self.short_read = true;
                    buf[..to_read].fill(0);
                    self.offset_in_seg += to_read as u64;
                    return Ok(to_read);
                }
                Ok(n) => {
                    self.offset_in_seg += n as u64;
                    return Ok(n);
                }
                Err(Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from(e)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Extended attributes: by fd for files/dirs, via /proc/self/fd for links/fifos/whiteouts
// ---------------------------------------------------------------------------

fn read_xattrs_fd(fd: BorrowedFd<'_>, guest_path: &[u8]) -> Result<Xattrs, PackError> {
    for _ in 0..XATTR_RETRIES {
        let names_buf = match flistxattr_all(fd) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(Vec::new()),
            Err(e) => {
                return Err(PackError::at_path(
                    "cannot list xattrs on",
                    guest_path,
                    e,
                ));
            }
        };
        let mut names = parse_xattr_names(&names_buf, guest_path)?;
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        let mut retry = false;
        for name in names {
            let cname = CString::new(name.as_slice())
                .map_err(|_| PackError::plain(format!("invalid xattr name on {}", escape_path(guest_path))))?;
            match fgetxattr_one(fd, &cname) {
                Ok(val) => {
                    if val.len() > MAX_XATTR_VALUE {
                        return Err(PackError::plain(format!(
                            "xattr value exceeds {MAX_XATTR_VALUE} bytes on {}",
                            escape_path(guest_path)
                        )));
                    }
                    out.push((name, val));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENODATA) => {
                    // Xattr may have disappeared between list and get; re-list once.
                    retry = true;
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                    return Ok(Vec::new());
                }
                Err(e) => {
                    return Err(PackError::at_path(
                        "cannot read xattr on",
                        guest_path,
                        e,
                    ));
                }
            }
        }
        if !retry {
            return Ok(out);
        }
    }
    Err(PackError::plain(format!(
        "xattrs kept changing on {}",
        escape_path(guest_path)
    )))
}

/// Read xattrs on a non-opened entry (symlink, fifo, whiteout) using `/proc/self/fd/<parent>/<name>`
/// with `llistxattr` / `lgetxattr`. Returns `Ok(None)` if the entry vanished concurrently.
fn read_xattrs_parent_child(
    parent_fd: BorrowedFd<'_>,
    name: &[u8],
    guest_path: &[u8],
) -> Result<Option<Xattrs>, PackError> {
    let mut path_bytes = format!("/proc/self/fd/{}/", parent_fd.as_raw_fd()).into_bytes();
    path_bytes.extend_from_slice(name);
    let cpath = CString::new(path_bytes)
        .map_err(|_| PackError::plain(format!("invalid path {}", escape_path(guest_path))))?;

    for _ in 0..XATTR_RETRIES {
        let names_buf = match llistxattr_all(&cpath) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(Some(Vec::new())),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => {
                return Err(PackError::at_path(
                    "cannot list xattrs on",
                    guest_path,
                    e,
                ));
            }
        };
        let mut names = parse_xattr_names(&names_buf, guest_path)?;
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        let mut retry = false;
        for xname in names {
            let cname = CString::new(xname.as_slice())
                .map_err(|_| PackError::plain(format!("invalid xattr name on {}", escape_path(guest_path))))?;
            match lgetxattr_one(&cpath, &cname) {
                Ok(val) => {
                    if val.len() > MAX_XATTR_VALUE {
                        return Err(PackError::plain(format!(
                            "xattr value exceeds {MAX_XATTR_VALUE} bytes on {}",
                            escape_path(guest_path)
                        )));
                    }
                    out.push((xname, val));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
                Err(e) if e.raw_os_error() == Some(libc::ENODATA) => {
                    retry = true;
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                    return Ok(Some(Vec::new()));
                }
                Err(e) => {
                    return Err(PackError::at_path(
                        "cannot read xattr on",
                        guest_path,
                        e,
                    ));
                }
            }
        }
        if !retry {
            return Ok(Some(out));
        }
    }
    Err(PackError::plain(format!(
        "xattrs kept changing on {}",
        escape_path(guest_path)
    )))
}

fn parse_xattr_names(buf: &[u8], guest_path: &[u8]) -> Result<Vec<Vec<u8>>, PackError> {
    let mut names = Vec::new();
    for part in buf.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        if part.len() > MAX_XATTR_NAME || part.contains(&b'\n') {
            return Err(PackError::plain(format!(
                "invalid xattr name on {}",
                escape_path(guest_path)
            )));
        }
        names.push(part.to_vec());
    }
    Ok(names)
}

/// The bytes of a list or a value whose size is asked for first; one that grew in between is asked
/// for again. `size` is rustix's own `_query` call: with an empty buffer, its other one answers 0.
fn sized(
    max: usize,
    size: impl Fn() -> Result<usize, Errno>,
    call: impl Fn(&mut [u8]) -> Result<usize, Errno>,
) -> io::Result<Vec<u8>> {
    for _ in 0..XATTR_RETRIES {
        let len = size()?;
        if len > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("xattr value exceeds {max} bytes")));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len];
        match call(&mut buf) {
            Ok(got) => {
                buf.truncate(got);
                return Ok(buf);
            }
            Err(Errno::RANGE) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Errno::RANGE.into())
}

/// `None` where the filesystem has no xattrs.
fn listed(names: io::Result<Vec<u8>>) -> io::Result<Option<Vec<u8>>> {
    match names {
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => Ok(None),
        names => names.map(Some),
    }
}

fn flistxattr_all(fd: BorrowedFd<'_>) -> io::Result<Option<Vec<u8>>> {
    listed(sized(usize::MAX, || rfs::flistxattr_query(fd), |buf| rfs::flistxattr(fd, buf)))
}

fn fgetxattr_one(fd: BorrowedFd<'_>, name: &CStr) -> io::Result<Vec<u8>> {
    sized(MAX_XATTR_VALUE, || rfs::fgetxattr_query(fd, name), |buf| rfs::fgetxattr(fd, name, buf))
}

fn llistxattr_all(path: &CStr) -> io::Result<Option<Vec<u8>>> {
    listed(sized(usize::MAX, || rfs::llistxattr_query(path), |buf| rfs::llistxattr(path, buf)))
}

fn lgetxattr_one(path: &CStr, name: &CStr) -> io::Result<Vec<u8>> {
    sized(MAX_XATTR_VALUE, || rfs::lgetxattr_query(path, name), |buf| rfs::lgetxattr(path, name, buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use flate2::read::GzDecoder;
    use sha2::{Digest, Sha256};

    use crate::bundle_pax;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTree {
        root: PathBuf,
        upper: PathBuf,
        work: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Self {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            // Put temp trees under /work/sandbox's target or /tmp (use /work/target if available
            // or std::env::temp_dir, preferring temp_dir; note /tmp on overlay supports user.* xattrs
            // on ext4 /work or tmpfs; let's check both cleanly).
            let base = std::env::temp_dir().join(format!(
                "hostside-bundle-pack-{}-{}-{}",
                label,
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&base);
            let upper = base.join("upper");
            let work = base.join("work");
            fs::create_dir_all(&upper).unwrap();
            fs::create_dir_all(&work).unwrap();
            Self { root: base, upper, work }
        }

        fn open_upper(&self) -> OwnedFd {
            open_dir_path(&self.upper)
        }

        fn open_work(&self) -> OwnedFd {
            open_dir_path(&self.work)
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = restore_perms_and_remove(&self.root);
            // What is left is a tree deeper than a path can name (the deep test's): removed by descriptors.
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn restore_perms_and_remove(path: &Path) -> io::Result<()> {
        if let Ok(md) = fs::symlink_metadata(path) {
            if md.is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
                if let Ok(rd) = fs::read_dir(path) {
                    for ent in rd.flatten() {
                        let _ = restore_perms_and_remove(&ent.path());
                    }
                }
                let _ = fs::remove_dir(path);
            } else {
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }

    fn open_dir_path(p: &Path) -> OwnedFd {
        rfs::openat(
            rfs::CWD,
            p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    fn base_manifest() -> serde_json::Value {
        serde_json::json!({
            "format": 1,
            "recorded": {
                "exported_at": "2026-12-22T21:00:00Z",
                "sandbox": "sw-test",
                "hostside": "0.4.0",
                "arch": "x86_64",
                "base": "0".repeat(64),
                "disk_mib": 1024,
                "contents": "no-caches",
                "used": {"profiles": [], "allow": [], "grants": []}
            },
            "labels": {"env": "test"}
        })
    }

    // -----------------------------------------------------------------------
    // Hand bundle parser (uses bundle_pax, verifies manifest, entries, end.json)
    // -----------------------------------------------------------------------

    #[derive(Debug, Clone)]
    struct ParsedEntry {
        path: Vec<u8>,
        kind: u8,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
        mtime_nsec: u32,
        link: Vec<u8>,
        logical_size: u64,
        data: Vec<u8>,
        xattrs: Vec<(Vec<u8>, Vec<u8>)>,
        sparse_map: Vec<(u64, u64)>,
    }

    #[derive(Debug)]
    struct ParsedBundle {
        manifest: serde_json::Value,
        entries: Vec<ParsedEntry>,
        end: serde_json::Value,
    }

    fn parse_tar_num(field: &[u8]) -> u64 {
        if field[0] & 0x80 != 0 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&field[field.len() - 8..]);
            u64::from_be_bytes(b)
        } else {
            let s = field
                .iter()
                .copied()
                .take_while(|&c| c != 0 && c != b' ')
                .collect::<Vec<_>>();
            if s.is_empty() {
                return 0;
            }
            u64::from_str_radix(std::str::from_utf8(&s).unwrap().trim(), 8).unwrap()
        }
    }

    fn parse_cstr(field: &[u8]) -> Vec<u8> {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        field[..end].to_vec()
    }

    fn parse_bundle(compressed: &[u8], report: &Report) -> ParsedBundle {
        assert_eq!(report.bytes, compressed.len() as u64);
        let actual_sha: [u8; 32] = Sha256::digest(compressed).into();
        assert_eq!(report.sha256, hex_sha256(&actual_sha));

        let mut tar_bytes = Vec::new();
        GzDecoder::new(compressed).read_to_end(&mut tar_bytes).unwrap();
        assert_eq!(tar_bytes.len() % 512, 0);

        let mut pos = 0usize;
        let mut manifest: Option<serde_json::Value> = None;
        let mut end: Option<serde_json::Value> = None;
        let mut entries: Vec<ParsedEntry> = Vec::new();
        let mut pending_pax: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        while pos + 512 <= tar_bytes.len() {
            let hdr = &tar_bytes[pos..pos + 512];
            if hdr.iter().all(|&b| b == 0) {
                assert!(tar_bytes[pos..].iter().all(|&b| b == 0), "stray non-zero bytes after end");
                break;
            }
            let hdr_pos = pos;
            pos += 512;

            let kind = hdr[156];
            let raw_size = parse_tar_num(&hdr[124..136]);

            if kind == b'x' {
                let payload = &tar_bytes[pos..pos + raw_size as usize];
                for (k, v) in bundle_pax::records(payload).unwrap() {
                    pending_pax.push((k.to_vec(), v.to_vec()));
                }
                let padded = (raw_size as usize).div_ceil(512) * 512;
                pos += padded;
                continue;
            }

            let mut path = parse_cstr(&hdr[0..100]);
            let mut link = parse_cstr(&hdr[157..257]);
            let mode = parse_tar_num(&hdr[100..108]) as u32;
            let mut uid = parse_tar_num(&hdr[108..116]) as u32;
            let mut gid = parse_tar_num(&hdr[116..124]) as u32;
            let mut size = raw_size;
            let mut mtime_sec = parse_tar_num(&hdr[136..148]) as i64;
            let mut mtime_nsec = 0u32;
            let mut xattrs = Vec::new();

            for (k, v) in pending_pax.drain(..) {
                if k == b"path" {
                    path = v;
                } else if k == b"linkpath" {
                    link = v;
                } else if k == b"uid" {
                    uid = std::str::from_utf8(&v).unwrap().parse().unwrap();
                } else if k == b"gid" {
                    gid = std::str::from_utf8(&v).unwrap().parse().unwrap();
                } else if k == b"size" {
                    size = std::str::from_utf8(&v).unwrap().parse().unwrap();
                } else if k == b"mtime" {
                    let s = std::str::from_utf8(&v).unwrap();
                    let neg = s.starts_with('-');
                    let body = s.strip_prefix('-').unwrap_or(s);
                    let (sec_s, nsec_s) = body.split_once('.').unwrap_or((body, "0"));
                    let sec: i64 = sec_s.parse().unwrap();
                    let mut nsec_pad = nsec_s.to_string();
                    while nsec_pad.len() < 9 {
                        nsec_pad.push('0');
                    }
                    let nsec: u32 = nsec_pad[..9].parse().unwrap();
                    if neg && nsec > 0 {
                        mtime_sec = -sec - 1;
                        mtime_nsec = 1_000_000_000 - nsec;
                    } else if neg {
                        mtime_sec = -sec;
                        mtime_nsec = 0;
                    } else {
                        mtime_sec = sec;
                        mtime_nsec = nsec;
                    }
                } else if let Some(enc) = k.strip_prefix(b"SCHILY.xattr.") {
                    let xname = bundle_pax::xattr_name(enc).unwrap();
                    xattrs.push((xname, v));
                }
            }

            let mut sparse_map = Vec::new();
            let logical_size;
            let data;

            if kind == b'S' {
                for i in 0..4 {
                    let off = parse_tar_num(&hdr[386 + i * 24..398 + i * 24]);
                    let len = parse_tar_num(&hdr[398 + i * 24..410 + i * 24]);
                    if off != 0 || len != 0 {
                        sparse_map.push((off, len));
                    }
                }
                logical_size = parse_tar_num(&hdr[483..495]);
                let mut is_ext = hdr[482] != 0;
                while is_ext {
                    let ext = &tar_bytes[pos..pos + 512];
                    pos += 512;
                    for i in 0..21 {
                        let off = parse_tar_num(&ext[i * 24..i * 24 + 12]);
                        let len = parse_tar_num(&ext[i * 24 + 12..i * 24 + 24]);
                        if off != 0 || len != 0 {
                            sparse_map.push((off, len));
                        }
                    }
                    is_ext = ext[504] != 0;
                }
                let raw_data = &tar_bytes[pos..pos + size as usize];
                let padded = (size as usize).div_ceil(512) * 512;
                pos += padded;
                let mut full = vec![0u8; logical_size as usize];
                let mut cursor = 0usize;
                for &(off, len) in &sparse_map {
                    if len == 0 {
                        continue;
                    }
                    full[off as usize..(off + len) as usize]
                        .copy_from_slice(&raw_data[cursor..cursor + len as usize]);
                    cursor += len as usize;
                }
                assert_eq!(cursor, size as usize);
                data = full;
            } else {
                logical_size = size;
                data = tar_bytes[pos..pos + size as usize].to_vec();
                let padded = (size as usize).div_ceil(512) * 512;
                pos += padded;
            }

            if manifest.is_none() {
                assert_eq!(path, b"manifest.json");
                manifest = Some(serde_json::from_slice(&data).unwrap());
                continue;
            }
            if path == b"end.json" {
                let parsed_end: serde_json::Value = serde_json::from_slice(&data).unwrap();
                let expected_tar_sha: [u8; 32] = Sha256::digest(&tar_bytes[..hdr_pos]).into();
                assert_eq!(parsed_end["entries"].as_u64().unwrap(), entries.len() as u64);
                assert_eq!(parsed_end["sha256"].as_str().unwrap(), hex_sha256(&expected_tar_sha));
                end = Some(parsed_end);
                continue;
            }
            assert!(end.is_none(), "entry found after end.json");
            entries.push(ParsedEntry {
                path,
                kind,
                mode,
                uid,
                gid,
                mtime_sec,
                mtime_nsec,
                link,
                logical_size,
                data,
                xattrs,
                sparse_map,
            });
        }

        let manifest = manifest.expect("missing manifest.json");
        let end = end.expect("missing end.json");
        assert_eq!(report.entries, entries.len() as u64);
        ParsedBundle { manifest, entries, end }
    }

    fn set_user_xattr(path: &Path, name: &CStr, value: &[u8]) -> io::Result<()> {
        rfs::lsetxattr(path, name, value, rfs::XattrFlags::empty()).map_err(Into::into)
    }

    fn mount_tmpfs(on: &Path) -> io::Result<()> {
        rustix::mount::mount(c"tmpfs", on, c"tmpfs", rustix::mount::MountFlags::empty(), None).map_err(Into::into)
    }

    fn mkchar(path: &Path, mode: u32, major: u32, minor: u32) -> io::Result<()> {
        let dev = rfs::makedev(major, minor);
        rfs::mknodat(rfs::CWD, path, rfs::FileType::CharacterDevice, Mode::from_raw_mode(mode), dev).map_err(Into::into)
    }

    #[test]
    fn pack_entries_determinism_hardlinks_fifos_sockets_sb_and_gnu_tar() {
        let t = TempTree::new("basic");
        // Upper tree: regular file, non-UTF-8 file, symlink, fifo, empty dir, socket.
        fs::create_dir_all(t.upper.join("etc/empty")).unwrap();
        fs::write(t.upper.join("etc/b.txt"), b"hello").unwrap();
        fs::write(t.upper.join("etc/a.txt"), b"").unwrap();
        fs::set_permissions(t.upper.join("etc/b.txt"), fs::Permissions::from_mode(0o640)).unwrap();
        let odd_name = std::ffi::OsStr::from_bytes(b"odd\xff");
        fs::write(t.upper.join("etc").join(odd_name), b"bin").unwrap();
        symlink("/does/not/exist", t.upper.join("etc/dangling")).unwrap();
        rfs::mkfifoat(rfs::CWD, t.upper.join("etc/pipe"), Mode::from_raw_mode(0o600)).unwrap();
        let _sock1 = UnixListener::bind(t.upper.join("etc/sock")).unwrap();

        // Work tree: hardlinks within work, hardlink across upper+work (must NOT become cross-tree
        // hardlink), .sb at top (never entered, with unreadable dir & socket), deeper .sb (kept!).
        fs::create_dir_all(t.work.join("sandbox/.sb")).unwrap();
        fs::write(t.work.join("sandbox/.sb/keep.txt"), b"kept").unwrap();
        fs::write(t.work.join("sandbox/z_link"), b"shared-content").unwrap();
        fs::hard_link(t.work.join("sandbox/z_link"), t.work.join("sandbox/a_link")).unwrap();
        // Cross-tree hardlink on same temp fs:
        fs::hard_link(t.upper.join("etc/b.txt"), t.work.join("sandbox/cross_link")).unwrap();

        fs::create_dir_all(t.work.join(".sb/secret")).unwrap();
        let _sock_sb = UnixListener::bind(t.work.join(".sb/ignored.sock")).unwrap();
        fs::write(t.work.join(".sb/secret/cmd"), b"private").unwrap();
        fs::set_permissions(t.work.join(".sb/secret"), fs::Permissions::from_mode(0o000)).unwrap();

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: t.root.join("no-such-mount"),
        };
        let mut out1 = Vec::new();
        let rep1 = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out1).unwrap();
        let mut out2 = Vec::new();
        let rep2 = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out2).unwrap();

        // Identical tree -> byte-for-byte identical bundle.
        assert_eq!(out1, out2);
        assert_eq!(rep1, rep2);
        assert_eq!(rep1.sockets, 1); // only etc/sock, NOT .sb/ignored.sock
        assert_eq!(rep1.changed, 0);

        let parsed = parse_bundle(&out1, &rep1);
        assert_eq!(parsed.manifest["recorded"]["bundle_disk"], false);
        assert_eq!(parsed.manifest["recorded"]["left_out"], serde_json::json!([]));
        assert_eq!(parsed.end["entries"].as_u64().unwrap(), rep1.entries);

        let b_md = fs::symlink_metadata(t.upper.join("etc/b.txt")).unwrap();
        let b_ent = parsed.entries.iter().find(|e| e.path == b"root/etc/b.txt").unwrap();
        assert_eq!(b_ent.mode, 0o640);
        assert_eq!(b_ent.uid, b_md.uid());
        assert_eq!(b_ent.gid, b_md.gid());
        assert_eq!(b_ent.mtime_sec, b_md.mtime());
        assert_eq!(b_ent.mtime_nsec, b_md.mtime_nsec() as u32);

        let names: Vec<&[u8]> = parsed.entries.iter().map(|e| e.path.as_slice()).collect();
        // Sorted byte order inside etc/: a.txt < b.txt < dangling < empty < odd\xff < pipe
        let etc_children: Vec<&[u8]> = names
            .iter()
            .copied()
            .filter(|p| p.starts_with(b"root/etc/"))
            .collect();
        assert_eq!(
            etc_children,
            vec![
                &b"root/etc/a.txt"[..],
                &b"root/etc/b.txt"[..],
                &b"root/etc/dangling"[..],
                &b"root/etc/empty"[..],
                &b"root/etc/odd\xff"[..],
                &b"root/etc/pipe"[..],
            ]
        );
        // .sb at top of work is absent; deeper sandbox/.sb/keep.txt is present.
        assert!(!names.iter().any(|p| *p == b"work/.sb" || p.starts_with(b"work/.sb/")));
        assert!(names.contains(&&b"work/sandbox/.sb/keep.txt"[..]));

        // Hard link in work: a_link comes first (File), z_link comes second (Hardlink -> work/sandbox/a_link).
        let a_link = parsed.entries.iter().find(|e| e.path == b"work/sandbox/a_link").unwrap();
        let z_link = parsed.entries.iter().find(|e| e.path == b"work/sandbox/z_link").unwrap();
        assert_eq!(a_link.kind, b'0');
        assert_eq!(a_link.data, b"shared-content");
        assert_eq!(z_link.kind, b'1');
        assert_eq!(z_link.link, b"work/sandbox/a_link");
        assert!(z_link.xattrs.is_empty());

        // Cross-tree hardlink is a regular File, never a Hardlink to root/.
        let cross = parsed.entries.iter().find(|e| e.path == b"work/sandbox/cross_link").unwrap();
        assert_eq!(cross.kind, b'0');
        assert_eq!(cross.data, b"hello");

        // Symlink and FIFO check.
        let sym = parsed.entries.iter().find(|e| e.path == b"root/etc/dangling").unwrap();
        assert_eq!(sym.kind, b'2');
        assert_eq!(sym.link, b"/does/not/exist");
        let fifo = parsed.entries.iter().find(|e| e.path == b"root/etc/pipe").unwrap();
        assert_eq!(fifo.kind, b'6');

        // GNU tar interoperability check.
        if Command::new("tar")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"tar (GNU tar)"))
        {
            let ext = t.root.join("extracted");
            fs::create_dir_all(&ext).unwrap();
            let tar_file = t.root.join("bundle.hsb");
            fs::write(&tar_file, &out1).unwrap();
            let status = Command::new("tar")
                .args(["-xzf"])
                .arg(&tar_file)
                .arg("-C")
                .arg(&ext)
                .status()
                .unwrap();
            assert!(status.success());
            assert_eq!(fs::read(ext.join("work/sandbox/z_link")).unwrap(), b"shared-content");
            assert_eq!(
                fs::metadata(ext.join("work/sandbox/a_link")).unwrap().ino(),
                fs::metadata(ext.join("work/sandbox/z_link")).unwrap().ino()
            );
            assert!(!fs::symlink_metadata(ext.join("root/etc/pipe")).unwrap().file_type().is_file());
            assert_eq!(
                fs::read_link(ext.join("root/etc/dangling")).unwrap(),
                PathBuf::from("/does/not/exist")
            );
        }
    }

    #[test]
    fn default_caches_and_target_rules() {
        let t = TempTree::new("caches");
        let data = vec![b'x'; 8192];

        // All 9 fixed cache paths.
        let root_caches = [
            "home/sandbox/.cargo/registry",
            "home/sandbox/.npm/_cacache",
            "home/sandbox/.cache/pip",
            "root/.cargo/registry",
            "root/.npm/_cacache",
            "root/.cache/pip",
            "var/cache/apt",
            "var/lib/apt/lists",
        ];
        for c in root_caches {
            let dir = t.upper.join(c);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("cached.bin"), &data).unwrap();
        }
        fs::create_dir_all(t.work.join(".cargo/registry")).unwrap();
        fs::write(t.work.join(".cargo/registry/crate.crate"), &data).unwrap();
        for c in [".npm/_cacache", ".cache/pip"] {
            fs::create_dir_all(t.work.join(c)).unwrap();
            fs::write(t.work.join(c).join("cached.bin"), &data).unwrap();
        }

        // Non-cache under ~/.cache must be kept (Playwright rule).
        fs::create_dir_all(t.upper.join("home/sandbox/.cache/ms-playwright")).unwrap();
        fs::write(t.upper.join("home/sandbox/.cache/ms-playwright/browser"), b"keep").unwrap();

        // Rust target dirs under /work/sandbox:
        // Level 1: left out
        fs::create_dir_all(t.work.join("sandbox/target")).unwrap();
        fs::write(t.work.join("sandbox/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("sandbox/target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        fs::write(t.work.join("sandbox/target/artifact"), &data).unwrap();

        // Level 4: left out (/work/sandbox/a/b/c/target)
        fs::create_dir_all(t.work.join("sandbox/a/b/c/target")).unwrap();
        fs::write(t.work.join("sandbox/a/b/c/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("sandbox/a/b/c/target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        fs::write(t.work.join("sandbox/a/b/c/target/artifact"), &data).unwrap();

        // Level 5: KEPT (too deep: /work/sandbox/a/b/c/d/target)
        fs::create_dir_all(t.work.join("sandbox/a/b/c/d/target")).unwrap();
        fs::write(t.work.join("sandbox/a/b/c/d/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("sandbox/a/b/c/d/target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        fs::write(t.work.join("sandbox/a/b/c/d/target/artifact"), b"keep5").unwrap();

        // Missing Cargo.toml -> KEPT
        fs::create_dir_all(t.work.join("sandbox/no_toml/target")).unwrap();
        fs::write(t.work.join("sandbox/no_toml/target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        fs::write(t.work.join("sandbox/no_toml/target/keep"), b"k1").unwrap();

        // Missing CACHEDIR.TAG -> KEPT
        fs::create_dir_all(t.work.join("sandbox/no_tag/target")).unwrap();
        fs::write(t.work.join("sandbox/no_tag/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("sandbox/no_tag/target/keep"), b"k2").unwrap();

        // Outside /work/sandbox -> KEPT
        fs::create_dir_all(t.work.join("other/target")).unwrap();
        fs::write(t.work.join("other/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("other/target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        fs::write(t.work.join("other/target/keep"), b"k3").unwrap();

        // Symlink named target -> NOT left out
        fs::create_dir_all(t.work.join("sandbox/symproj/real_target")).unwrap();
        fs::write(t.work.join("sandbox/symproj/Cargo.toml"), b"[package]\n").unwrap();
        fs::write(t.work.join("sandbox/symproj/real_target/CACHEDIR.TAG"), b"Signature\n").unwrap();
        symlink("real_target", t.work.join("sandbox/symproj/target")).unwrap();

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out, &rep);
        let names: HashSet<Vec<u8>> = parsed.entries.iter().map(|e| e.path.clone()).collect();

        // Cache directories themselves stay, contents go.
        assert!(names.contains(&b"work/.cargo/registry"[..]));
        assert!(!names.contains(&b"work/.cargo/registry/crate.crate"[..]));
        assert!(!names.contains(&b"work/.npm/_cacache/cached.bin"[..]));
        assert!(!names.contains(&b"work/.cache/pip/cached.bin"[..]));
        for c in root_caches {
            let p = format!("root/{c}").into_bytes();
            let f = format!("root/{c}/cached.bin").into_bytes();
            assert!(names.contains(&p), "missing cache dir {c}");
            assert!(!names.contains(&f), "cache content leaked {c}");
        }
        assert!(names.contains(&b"root/home/sandbox/.cache/ms-playwright/browser"[..]));

        // Targets: level 1 and 4 left out; level 5, no_toml, no_tag, other, symlink kept.
        assert!(names.contains(&b"work/sandbox/target"[..]));
        assert!(!names.contains(&b"work/sandbox/target/artifact"[..]));
        assert!(!names.contains(&b"work/sandbox/target/CACHEDIR.TAG"[..]));
        assert!(names.contains(&b"work/sandbox/a/b/c/target"[..]));
        assert!(!names.contains(&b"work/sandbox/a/b/c/target/artifact"[..]));

        assert!(names.contains(&b"work/sandbox/a/b/c/d/target/artifact"[..]));
        assert!(names.contains(&b"work/sandbox/no_toml/target/keep"[..]));
        assert!(names.contains(&b"work/sandbox/no_tag/target/keep"[..]));
        assert!(names.contains(&b"work/other/target/keep"[..]));
        assert!(names.contains(&b"work/sandbox/symproj/real_target/CACHEDIR.TAG"[..]));

        let left_paths: Vec<&str> = rep.left_out.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(left_paths.len(), 13); // 11 fixed + 2 target dirs
        assert!(left_paths.contains(&"/work/.cargo/registry"));
        assert!(left_paths.contains(&"/work/sandbox/target"));
        assert!(left_paths.contains(&"/work/sandbox/a/b/c/target"));
        assert!(left_paths.contains(&"/var/cache/apt"));
        assert_eq!(
            parsed.manifest["recorded"]["left_out"],
            serde_json::to_value(&rep.left_out).unwrap()
        );

        // With `--with-caches`: everything is kept and left_out is empty.
        let opts_all = Options {
            with_caches: true,
            exclude: vec![],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out_all = Vec::new();
        let rep_all =
            pack(&t.open_upper(), &t.open_work(), &opts_all, base_manifest(), &mut out_all).unwrap();
        let parsed_all = parse_bundle(&out_all, &rep_all);
        let names_all: HashSet<Vec<u8>> = parsed_all.entries.iter().map(|e| e.path.clone()).collect();
        assert!(rep_all.left_out.is_empty());
        assert!(names_all.contains(&b"work/.cargo/registry/crate.crate"[..]));
        assert!(names_all.contains(&b"work/sandbox/target/artifact"[..]));
        assert!(names_all.contains(&b"root/var/cache/apt/cached.bin"[..]));
    }

    #[test]
    fn symlink_in_cache_path_is_not_left_out() {
        let t = TempTree::new("symcache");
        fs::create_dir_all(t.work.join("real_reg")).unwrap();
        fs::write(t.work.join("real_reg/x"), b"data").unwrap();
        fs::create_dir_all(t.work.join(".cargo")).unwrap();
        symlink("../real_reg", t.work.join(".cargo/registry")).unwrap();

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        assert!(rep.left_out.is_empty());
        let parsed = parse_bundle(&out, &rep);
        let reg = parsed.entries.iter().find(|e| e.path == b"work/.cargo/registry").unwrap();
        assert_eq!(reg.kind, b'2');
    }

    #[test]
    fn exclude_validation_and_behavior() {
        let t = TempTree::new("exclude");
        fs::create_dir_all(t.upper.join("var/log/huge")).unwrap();
        fs::write(t.upper.join("var/log/huge/a.log"), vec![b'a'; 8192]).unwrap();
        fs::create_dir_all(t.work.join("bigdir/sub")).unwrap();
        fs::write(t.work.join("bigdir/sub/file"), vec![b'b'; 8192]).unwrap();
        fs::create_dir_all(t.work.join(".cargo/registry")).unwrap();
        fs::write(t.work.join(".cargo/registry/x"), b"1234").unwrap();
        fs::create_dir_all(t.work.join(".sb/cmd")).unwrap();
        fs::write(t.work.join("keep.txt"), b"ok").unwrap();

        // Valid excludes: a root dir, nested work dirs, and a cache dir itself (removes the dir too).
        let opts = Options {
            with_caches: false,
            exclude: vec![
                PathBuf::from("/var/log/huge"),
                PathBuf::from("/work/bigdir"),
                PathBuf::from("/work/bigdir/sub"),
                PathBuf::from("/work/.cargo/registry"),
            ],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out, &rep);
        let names: HashSet<Vec<u8>> = parsed.entries.iter().map(|e| e.path.clone()).collect();
        assert!(!names.contains(&b"root/var/log/huge"[..]));
        assert!(!names.contains(&b"work/bigdir"[..]));
        assert!(!names.contains(&b"work/.cargo/registry"[..]));
        assert!(names.contains(&b"work/keep.txt"[..]));

        let left_paths: Vec<&str> = rep.left_out.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(left_paths, vec!["/var/log/huge", "/work/.cargo/registry", "/work/bigdir"]);

        // Invalid excludes must fail with an escaped plain sentence.
        let bad = [
            "/",
            "/work",
            "/work/.sb",
            "/work/.sb/cmd",
            "work/keep.txt",
            "/work/./keep.txt",
            "/work/../keep.txt",
            "/work/bigdir/",
            "/work//keep.txt",
            "/work/missing",
            "/missing",
            "/work/bad\nname",
        ];
        for p in bad {
            let opts = Options {
                with_caches: false,
                exclude: vec![PathBuf::from(p)],
                bundle_disk: t.root.join("no-mount"),
            };
            let err = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), Vec::new())
                .unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains('\n'), "error message must escape newlines: {msg:?}");
        }
    }

    #[test]
    fn xattrs_binary_and_escaping_on_file_dir_and_cache_dir() {
        let t = TempTree::new("xattr");
        let file = t.work.join("f");
        fs::write(&file, b"payload").unwrap();
        let cache_dir = t.work.join(".cargo/registry");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("ignored"), b"x").unwrap();

        if let Err(e) = set_user_xattr(&file, c"user.plain", b"hello") {
            if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
                eprintln!("temp filesystem does not support user.* xattrs; skipping");
                return;
            }
            panic!("setxattr failed unexpectedly: {e}");
        }
        set_user_xattr(&file, c"user.a%=b", b"line1\n\0line2").unwrap();
        set_user_xattr(&file, c"user.empty", b"").unwrap();
        set_user_xattr(&cache_dir, c"user.keepdir", b"dirval").unwrap();

        // Real POSIX ACL with uid=10 (byte 0x0a == '\n') to test binary ACL survival.
        let mut acl = Vec::new();
        acl.extend_from_slice(&2u32.to_le_bytes());
        for (tag, perm, id) in [
            (0x01u16, 0o6u16, u32::MAX), // ACL_USER_OBJ
            (0x02u16, 0o4u16, 10u32),    // ACL_USER uid=10 (0x0a)
            (0x04u16, 0o4u16, u32::MAX), // ACL_GROUP_OBJ
            (0x10u16, 0o4u16, u32::MAX), // ACL_MASK
            (0x20u16, 0o0u16, u32::MAX), // ACL_OTHER
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let acl_set = set_user_xattr(&file, c"system.posix_acl_access", &acl).is_ok();

        // Hardlink to `file`: second name must carry empty xattrs.
        fs::hard_link(&file, t.work.join("g")).unwrap();

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out, &rep);

        let f_ent = parsed.entries.iter().find(|e| e.path == b"work/f").unwrap();
        let mut expected = vec![
            (b"user.a%=b".to_vec(), b"line1\n\0line2".to_vec()),
            (b"user.empty".to_vec(), b"".to_vec()),
            (b"user.plain".to_vec(), b"hello".to_vec()),
        ];
        if acl_set {
            expected.push((b"system.posix_acl_access".to_vec(), acl));
            expected.sort_by(|a, b| a.0.cmp(&b.0));
        }
        assert_eq!(f_ent.xattrs, expected);
        let g_ent = parsed.entries.iter().find(|e| e.path == b"work/g").unwrap();
        assert_eq!(g_ent.kind, b'1');
        assert!(g_ent.xattrs.is_empty());

        let c_ent = parsed.entries.iter().find(|e| e.path == b"work/.cargo/registry").unwrap();
        assert_eq!(c_ent.kind, b'5');
        assert_eq!(c_ent.xattrs, vec![(b"user.keepdir".to_vec(), b"dirval".to_vec())]);
    }

    #[test]
    fn sparse_files_and_all_hole_files() {
        use std::os::unix::fs::FileExt;

        let t = TempTree::new("sparse");
        let sparse_path = t.work.join("sparse.bin");
        {
            let f = File::create(&sparse_path).unwrap();
            f.set_len(512 * 1024).unwrap();
            f.write_all_at(&[b'A'; 4096], 64 * 1024).unwrap();
            f.write_all_at(&[b'B'; 4096], 256 * 1024).unwrap();
        }
        let all_hole = t.work.join("all_hole.bin");
        {
            let f = File::create(&all_hole).unwrap();
            f.set_len(128 * 1024).unwrap();
        }

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: t.root.join("no-mount"),
        };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out, &rep);

        let sp = parsed.entries.iter().find(|e| e.path == b"work/sparse.bin").unwrap();
        assert_eq!(sp.kind, b'S');
        assert_eq!(sp.logical_size, 512 * 1024);
        assert!(!sp.sparse_map.is_empty());
        assert!(sp.data[..64 * 1024].iter().all(|&b| b == 0));
        assert!(sp.data[64 * 1024..68 * 1024].iter().all(|&b| b == b'A'));
        assert!(sp.data[68 * 1024..256 * 1024].iter().all(|&b| b == 0));
        assert!(sp.data[256 * 1024..260 * 1024].iter().all(|&b| b == b'B'));
        assert!(sp.data[260 * 1024..].iter().all(|&b| b == 0));

        let ah = parsed.entries.iter().find(|e| e.path == b"work/all_hole.bin").unwrap();
        assert_eq!(ah.kind, b'S');
        assert_eq!(ah.logical_size, 128 * 1024);
        assert!(ah.data.iter().all(|&b| b == 0));

        if Command::new("tar")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"tar (GNU tar)"))
        {
            let ext = t.root.join("ext");
            fs::create_dir_all(&ext).unwrap();
            let tar_file = t.root.join("sp.hsb");
            fs::write(&tar_file, &out).unwrap();
            assert!(Command::new("tar")
                .args(["-xzf"])
                .arg(&tar_file)
                .arg("-C")
                .arg(&ext)
                .status()
                .unwrap()
                .success());
            let md = fs::metadata(ext.join("work/sparse.bin")).unwrap();
            assert_eq!(md.len(), 512 * 1024);
            assert!(md.blocks() * 512 < 128 * 1024, "holes should stay sparse");
        }
    }

    /// A `Write` wrapper that triggers a callback once written bytes cross a threshold,
    /// allowing deterministic mid-stream filesystem mutations in tests.
    struct TriggerWriter<F> {
        inner: Vec<u8>,
        threshold: usize,
        trigger: Option<F>,
    }

    impl<F: FnOnce()> TriggerWriter<F> {
        fn new(threshold: usize, trigger: F) -> Self {
            Self {
                inner: Vec::new(),
                threshold,
                trigger: Some(trigger),
            }
        }
    }

    impl<F: FnOnce()> Write for TriggerWriter<F> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.inner.extend_from_slice(buf);
            if self.inner.len() >= self.threshold {
                if let Some(f) = self.trigger.take() {
                    f();
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn incompressible(len: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push((x & 0xff) as u8);
        }
        out
    }

    /// A database's pages, written in place while the file is read: the size stays, the copy is
    /// half old and half new, and the count must say so.
    #[test]
    fn a_rewrite_of_the_same_size_is_counted_and_packing_alone_is_not() {
        let t = TempTree::new("rewrite");
        let p = t.work.join("db");
        let old = incompressible(512 * 1024);
        fs::write(&p, &old).unwrap();
        let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };

        // Reading a file moves none of the times that are compared.
        let times = |md: fs::Metadata| (md.mtime(), md.mtime_nsec(), md.ctime(), md.ctime_nsec());
        let before = times(fs::metadata(&p).unwrap());
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut Vec::new()).unwrap();
        assert_eq!(rep.changed, 0);
        assert_eq!(times(fs::metadata(&p).unwrap()), before);

        // Older kernels stamp a file by the clock's tick: the rewrite must fall in a later one.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let p_clone = p.clone();
        let mut w = TriggerWriter::new(64 * 1024, move || {
            use std::os::unix::fs::FileExt;
            let f = fs::OpenOptions::new().write(true).open(&p_clone).unwrap();
            f.write_all_at(b"NEW!", 0).unwrap();
            f.write_all_at(b"NEW!", 512 * 1024 - 4).unwrap();
        });
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut w).unwrap();
        let parsed = parse_bundle(&w.inner, &rep);
        let ent = parsed.entries.iter().find(|e| e.path == b"work/db").unwrap();
        assert_eq!(ent.data[..4], old[..4], "the head was read before the rewrite");
        assert_eq!(ent.data[512 * 1024 - 4..], *b"NEW!", "the tail after it");
        assert_eq!(rep.changed, 1);
    }

    /// ext4 gives a deleted file's inode number to the next new file. One that comes back with two
    /// names while the walk goes on is not another name of the file that had the number.
    #[test]
    fn a_reused_inode_number_is_not_a_link_to_the_old_file() {
        for round in 0..20 {
            let t = TempTree::new(&format!("ino{round}"));
            let w = &t.work;
            for (first, second, data) in [("a1", "a2", "OLD"), ("z1", "z2", "z")] {
                fs::write(w.join(first), data).unwrap();
                fs::hard_link(w.join(first), w.join(second)).unwrap();
            }
            fs::write(w.join("m"), incompressible(512 * 1024)).unwrap();
            let ino = fs::metadata(w.join("a1")).unwrap().ino();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let dir = w.clone();
            let mut out = TriggerWriter::new(64 * 1024, move || {
                for n in ["a1", "a2", "z1", "z2"] {
                    fs::remove_file(dir.join(n)).unwrap();
                }
                for n in 0..64 {
                    let p = dir.join(format!("zz-new{n}"));
                    fs::write(&p, b"NEW").unwrap();
                    if fs::metadata(&p).unwrap().ino() == ino {
                        fs::rename(&p, dir.join("z1")).unwrap();
                        fs::hard_link(dir.join("z1"), dir.join("z2")).unwrap();
                        return;
                    }
                }
            });
            let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
            let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
            if !w.join("z1").exists() {
                continue; // another test's file took the number
            }
            let parsed = parse_bundle(&out.inner, &rep);
            let z1 = parsed.entries.iter().find(|e| e.path == b"work/z1").unwrap();
            assert_eq!((z1.kind, &z1.data[..]), (b'0', &b"NEW"[..]));
            // Its own second name is a link again, to it.
            let z2 = parsed.entries.iter().find(|e| e.path == b"work/z2").unwrap();
            assert_eq!((z2.kind, &z2.link[..]), (b'1', &b"work/z1"[..]));
            assert_eq!(rep.changed, 1);
            return;
        }
        eprintln!("this filesystem did not reuse an inode number; skipping");
    }

    /// Another name for a file already packed moves its ctime. The names not reached yet are then
    /// packed as a file of their own, with the right contents.
    #[test]
    fn a_link_added_while_packing_costs_at_most_the_link() {
        let t = TempTree::new("relink");
        let w = &t.work;
        fs::write(w.join("a"), b"same").unwrap();
        for n in ["y1", "y2"] {
            fs::hard_link(w.join("a"), w.join(n)).unwrap();
        }
        fs::write(w.join("m"), incompressible(512 * 1024)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let dir = w.clone();
        let mut out = TriggerWriter::new(64 * 1024, move || fs::hard_link(dir.join("a"), dir.join("later")).unwrap());
        let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out.inner, &rep);
        let y1 = parsed.entries.iter().find(|e| e.path == b"work/y1").unwrap();
        assert_eq!((y1.kind, &y1.data[..]), (b'0', &b"same"[..]));
        let y2 = parsed.entries.iter().find(|e| e.path == b"work/y2").unwrap();
        assert_eq!((y2.kind, &y2.link[..]), (b'1', &b"work/y1"[..]));
        assert_eq!(rep.changed, 1);
    }

    #[test]
    fn concurrent_shrink_grow_vanish_and_left_out_mutations() {
        let payload = incompressible(512 * 1024);

        // 1. File shrinks while being read -> padded with zeroes, counted in changed.
        {
            let t = TempTree::new("shrink");
            let p = t.work.join("changing.bin");
            fs::write(&p, &payload).unwrap();
            let p_clone = p.clone();
            let mut w = TriggerWriter::new(64 * 1024, move || {
                let f = fs::OpenOptions::new().write(true).open(&p_clone).unwrap();
                f.set_len(16 * 1024).unwrap();
            });
            let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
            let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut w).unwrap();
            assert_eq!(rep.changed, 1);
            let parsed = parse_bundle(&w.inner, &rep);
            let ent = parsed.entries.iter().find(|e| e.path == b"work/changing.bin").unwrap();
            assert_eq!(ent.logical_size, payload.len() as u64);
            assert_eq!(&ent.data[..16 * 1024], &payload[..16 * 1024]);
            assert!(ent.data[ent.data.len() - 64 * 1024..].iter().all(|&b| b == 0));
        }

        // 2. File grows while being read -> cut to initial size, counted in changed.
        {
            let t = TempTree::new("grow");
            let p = t.work.join("growing.bin");
            fs::write(&p, &payload).unwrap();
            let p_clone = p.clone();
            let mut w = TriggerWriter::new(64 * 1024, move || {
                let mut f = fs::OpenOptions::new().append(true).open(&p_clone).unwrap();
                f.write_all(&[0x55; 64 * 1024]).unwrap();
            });
            let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
            let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut w).unwrap();
            assert_eq!(rep.changed, 1);
            let parsed = parse_bundle(&w.inner, &rep);
            let ent = parsed.entries.iter().find(|e| e.path == b"work/growing.bin").unwrap();
            assert_eq!(ent.logical_size, payload.len() as u64);
            assert_eq!(ent.data, payload);
        }

        // 3. Sibling file vanishes between readdir and open -> skipped, counted in changed.
        {
            let t = TempTree::new("vanish");
            fs::write(t.work.join("a_big.bin"), &payload).unwrap();
            let b_path = t.work.join("b_vanish.bin");
            fs::write(&b_path, b"gone").unwrap();
            let b_clone = b_path.clone();
            let mut w = TriggerWriter::new(64 * 1024, move || {
                let _ = fs::remove_file(&b_clone);
            });
            let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
            let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut w).unwrap();
            assert_eq!(rep.changed, 1);
            let parsed = parse_bundle(&w.inner, &rep);
            assert!(!parsed.entries.iter().any(|e| e.path == b"work/b_vanish.bin"));
        }

        // 4. Left-out cache and excluded file change between pass 1 and pass 2 -> not an error.
        {
            let t = TempTree::new("leftout_race");
            fs::write(t.work.join("a_big.bin"), &payload).unwrap();
            let reg_file = t.work.join(".cargo/registry/item");
            fs::create_dir_all(reg_file.parent().unwrap()).unwrap();
            fs::write(&reg_file, b"cachedata").unwrap();
            let ex_file = t.work.join("z_excluded");
            fs::write(&ex_file, b"exdata").unwrap();

            let reg_clone = reg_file.clone();
            let ex_clone = ex_file.clone();
            let mut w = TriggerWriter::new(64 * 1024, move || {
                let _ = fs::remove_file(&reg_clone);
                let _ = fs::remove_file(&ex_clone);
            });
            let opts = Options {
                with_caches: false,
                exclude: vec![PathBuf::from("/work/z_excluded")],
                bundle_disk: t.root.join("no"),
            };
            let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut w).unwrap();
            assert_eq!(rep.changed, 0);
            let parsed = parse_bundle(&w.inner, &rep);
            assert!(!parsed.entries.iter().any(|e| e.path == b"work/z_excluded"));
        }
    }

    #[test]
    fn deep_tree_exceeding_open_fd_budget_and_path_limit() {
        let t = TempTree::new("deep");
        // Build 600 levels of `a/a/...` (~1205 bytes, well under 4096, > MAX_OPEN_DIRS=256).
        let mut cur = t.open_work();
        for _ in 0..600 {
            rfs::mkdirat(&cur, "a", Mode::from_raw_mode(0o755)).unwrap();
            cur = rfs::openat(
                &cur,
                "a",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
        }
        let leaf = rfs::openat(
            &cur,
            "leaf.txt",
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .unwrap();
        rustix::io::write(&leaf, b"deep-ok").unwrap();
        drop(leaf);
        drop(cur);

        let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        let parsed = parse_bundle(&out, &rep);
        let expected_path = format!("work/{}leaf.txt", "a/".repeat(600)).into_bytes();
        let leaf_ent = parsed.entries.iter().find(|e| e.path == expected_path).unwrap();
        assert_eq!(leaf_ent.data, b"deep-ok");

        // Now add directories pushing bundle path past 4096 bytes -> must fail cleanly.
        let mut cur = t.open_work();
        for _ in 0..600 {
            cur = rfs::openat(
                &cur,
                "a",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
        }
        let long_seg = "x".repeat(200);
        for _ in 0..16 {
            rfs::mkdirat(&cur, long_seg.as_str(), Mode::from_raw_mode(0o755)).unwrap();
            cur = rfs::openat(
                &cur,
                long_seg.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
        }
        drop(cur);

        let err = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), Vec::new()).unwrap_err();
        assert!(err.to_string().contains("exceeds bundle limits"), "unexpected error: {err}");
    }

    #[test]
    fn largest_reports_at_most_five_depth2_or_depth3_dirs() {
        let t = TempTree::new("largest");
        // /work/sandbox (depth 2) has spread files -> stays at depth 2 (7000 bytes).
        fs::create_dir_all(t.work.join("sandbox/a")).unwrap();
        fs::create_dir_all(t.work.join("sandbox/b")).unwrap();
        fs::write(t.work.join("sandbox/a/f"), vec![0; 4000]).unwrap();
        fs::write(t.work.join("sandbox/b/f"), vec![0; 3000]).unwrap();

        // /work/.cache/ms-playwright dominates /work/.cache -> drills down to depth 3 (5000 bytes).
        fs::create_dir_all(t.work.join(".cache/ms-playwright")).unwrap();
        fs::write(t.work.join(".cache/ms-playwright/bin"), vec![0; 5000]).unwrap();

        // Five more depth-2 dirs in root/ and work/ to test top-5 truncation.
        for (i, sz) in [(1, 1000), (2, 2000), (3, 3000), (4, 4000), (5, 500)] {
            let d = t.upper.join(format!("opt/d{i}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("f"), vec![0; sz]).unwrap();
        }

        let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        assert_eq!(rep.largest.len(), 5);
        assert_eq!(rep.largest[0], PathBytes { path: "/work/sandbox".into(), bytes: 7000 });
        assert_eq!(
            rep.largest[1],
            PathBytes { path: "/work/.cache/ms-playwright".into(), bytes: 5000 }
        );
        assert_eq!(rep.largest[2], PathBytes { path: "/opt/d4".into(), bytes: 4000 });
        assert_eq!(rep.largest[3], PathBytes { path: "/opt/d3".into(), bytes: 3000 });
        assert_eq!(rep.largest[4], PathBytes { path: "/opt/d2".into(), bytes: 2000 });

        // Verify Report serializes with the exact pack-line keys from brief-helper-2.
        let v = serde_json::to_value(&rep).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec!["bytes", "changed", "entries", "largest", "left_out", "sha256", "sockets", "unpacked_bytes"]
        );
    }

    #[test]
    fn unreadable_file_fails_with_escaped_path_and_left_out_dedups_hardlinks() {
        let t = TempTree::new("err_and_dedup");
        // Hardlink deduplication in left_out allocated byte measurement.
        let reg = t.work.join(".cargo/registry");
        fs::create_dir_all(&reg).unwrap();
        let f1 = reg.join("a.crate");
        let f2 = reg.join("b.crate");
        fs::write(&f1, vec![b'z'; 16 * 1024]).unwrap();
        fs::hard_link(&f1, &f2).unwrap();
        let expected_alloc = fs::metadata(&f1).unwrap().blocks() * 512;

        let opts = Options { bundle_disk: t.root.join("no"), ..Options::default() };
        let mut out = Vec::new();
        let rep = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), &mut out).unwrap();
        assert_eq!(rep.left_out.len(), 1);
        assert_eq!(rep.left_out[0].path, "/work/.cargo/registry");
        assert_eq!(rep.left_out[0].bytes, expected_alloc);

        // Unreadable file with control character and non-UTF-8 byte in name fails with escaped path.
        if rustix::process::geteuid().as_raw() != 0 {
            let weird = t.work.join(std::ffi::OsStr::from_bytes(b"bad\n\xff.txt"));
            fs::write(&weird, b"secret").unwrap();
            fs::set_permissions(&weird, fs::Permissions::from_mode(0o000)).unwrap();
            let err = pack(&t.open_upper(), &t.open_work(), &opts, base_manifest(), Vec::new())
                .unwrap_err();
            let msg = err.to_string();
            assert!(!msg.contains('\n'), "must escape newline: {msg:?}");
            assert!(msg.contains("/work/bad\\n\\xff.txt"), "must name escaped path: {msg:?}");
        }
    }

    #[test]
    fn root_features_in_user_namespace() {
        const ENV_KEY: &str = "HOSTSIDE_BUNDLE_PACK_IN_UNSHARE";
        if std::env::var_os(ENV_KEY).is_none() {
            let probe = Command::new("unshare").args(["-Urm", "true"]).status();
            if !probe.is_ok_and(|s| s.success()) {
                eprintln!("unshare -Urm not permitted; skipping root-requiring pack tests");
                return;
            }
            let exe = std::env::current_exe().unwrap();
            // The directory is this process's, outside the namespace: the child's mounts are
            // gone when it has ended, and only then can the directory be removed.
            let tmp = tempfile::tempdir().unwrap();
            let out = Command::new("unshare")
                .args(["-Urm", "--"])
                .arg(&exe)
                .args([
                    "--exact",
                    "bundle_pack::tests::root_features_in_user_namespace",
                    "--nocapture",
                ])
                .env(ENV_KEY, tmp.path())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "unshare child failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if !out.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&out.stderr));
            }
            return;
        }

        // Inside `unshare -Urm`: mount a tmpfs so we can test mount boundaries, bundle_disk,
        // whiteouts (char 0:0), and xattrs cleanly.
        let base_tmp = std::path::PathBuf::from(std::env::var_os(ENV_KEY).unwrap()).join("fs");
        fs::create_dir_all(&base_tmp).unwrap();
        if let Err(e) = mount_tmpfs(&base_tmp) {
            eprintln!("mount tmpfs failed in unshare: {e}; skipping");
            return;
        }

        let upper = base_tmp.join("upper");
        let work = base_tmp.join("work");
        let mnt = upper.join("mnt");
        let bdisk = base_tmp.join("bundle_disk");
        fs::create_dir_all(&mnt).unwrap();
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&bdisk).unwrap();

        // Mount separate tmpfs instances at upper/mnt and bundle_disk.
        for mp in [&mnt, &bdisk] {
            mount_tmpfs(mp).unwrap();
        }
        fs::write(mnt.join("do_not_cross"), b"secret").unwrap();

        // Create char 0:0 whiteout in upper/ and a whiteout on a cache path (var/cache/apt).
        let wh = upper.join("deleted_file");
        mkchar(&wh, 0, 0, 0).unwrap();

        fs::create_dir_all(upper.join("var/cache")).unwrap();
        let apt_wh = upper.join("var/cache/apt");
        mkchar(&apt_wh, 0, 0, 0).unwrap();

        // Check V3 namespaced security.capability xattr (supported inside userns on Linux 4.14+)
        // and POSIX ACL xattr (system.posix_acl_access).
        let cap_file = upper.join("with_cap");
        fs::write(&cap_file, b"elf").unwrap();
        // VFS_CAP_REVISION_3 | VFS_CAP_FLAGS_EFFECTIVE = 0x03000001, cap_net_bind_service (bit 10),
        // rootid = 0 (mapped root inside this user namespace).
        let mut cap_v3 = [0u8; 24];
        cap_v3[0..4].copy_from_slice(&0x0300_0001u32.to_le_bytes());
        cap_v3[4..8].copy_from_slice(&(1u32 << 10).to_le_bytes());
        let cap_supported = match set_user_xattr(&cap_file, c"security.capability", &cap_v3) {
            Ok(()) => true,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EOPNOTSUPP | libc::EINVAL)) => {
                eprintln!("security.capability not supported in this userns ({e}); skipping");
                false
            }
            Err(e) => panic!("unexpected security.capability error: {e}"),
        };

        // Minimal valid POSIX ACL with mapped uid=0 inside this userns.
        let mut acl = Vec::new();
        acl.extend_from_slice(&2u32.to_le_bytes()); // POSIX_ACL_XATTR_VERSION
        for (tag, perm, id) in [
            (0x01u16, 0o7u16, u32::MAX), // ACL_USER_OBJ
            (0x02u16, 0o5u16, 0u32),     // ACL_USER uid=0 (mapped in unshare -Ur)
            (0x04u16, 0o5u16, u32::MAX), // ACL_GROUP_OBJ
            (0x10u16, 0o5u16, u32::MAX), // ACL_MASK
            (0x20u16, 0o0u16, u32::MAX), // ACL_OTHER
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let acl_supported = match set_user_xattr(&cap_file, c"system.posix_acl_access", &acl) {
            Ok(()) => true,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EOPNOTSUPP | libc::EINVAL)) => {
                eprintln!("POSIX ACL xattr not supported here ({e}); skipping");
                false
            }
            Err(e) => panic!("unexpected POSIX ACL error: {e}"),
        };

        // Check trusted.* xattr on dir, file, and symlink (only allowed with initial-userns root).
        let sym = upper.join("sym");
        symlink("target", &sym).unwrap();
        let xfile = upper.join("xfile");
        fs::write(&xfile, b"hi").unwrap();
        let trusted_supported = match set_user_xattr(&upper, c"trusted.overlay.opaque", b"y") {
            Ok(()) => {
                set_user_xattr(&xfile, c"trusted.test", b"v\n\0").unwrap();
                set_user_xattr(&sym, c"trusted.sym", b"sv").unwrap();
                true
            }
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
                eprintln!("trusted.* xattrs require initial-userns CAP_SYS_ADMIN; skipping trusted.* check");
                false
            }
            Err(e) => panic!("unexpected trusted.* error: {e}"),
        };

        let opts = Options {
            with_caches: false,
            exclude: vec![],
            bundle_disk: bdisk.clone(),
        };
        let mut out = Vec::new();
        let rep = pack(
            &open_dir_path(&upper),
            &open_dir_path(&work),
            &opts,
            base_manifest(),
            &mut out,
        )
        .unwrap();
        let parsed = parse_bundle(&out, &rep);

        // bundle_disk detected as mount point.
        assert_eq!(parsed.manifest["recorded"]["bundle_disk"], true);

        // Mount point upper/mnt went in as an empty directory; do_not_cross was NOT packed.
        let mnt_ent = parsed.entries.iter().find(|e| e.path == b"root/mnt").unwrap();
        assert_eq!(mnt_ent.kind, b'5');
        assert!(!parsed.entries.iter().any(|e| e.path == b"root/mnt/do_not_cross"));

        // Whiteouts under root/ are kept as char 0:0 (including on cache path var/cache/apt).
        let wh_ent = parsed.entries.iter().find(|e| e.path == b"root/deleted_file").unwrap();
        assert_eq!(wh_ent.kind, b'3');
        let apt_ent = parsed.entries.iter().find(|e| e.path == b"root/var/cache/apt").unwrap();
        assert_eq!(apt_ent.kind, b'3');

        if cap_supported || acl_supported {
            let cf = parsed.entries.iter().find(|e| e.path == b"root/with_cap").unwrap();
            if cap_supported {
                assert!(
                    cf.xattrs.iter().any(|(k, _)| k == b"security.capability"),
                    "missing security.capability in {:?}",
                    cf.xattrs
                );
            }
            if acl_supported {
                assert!(
                    cf.xattrs.iter().any(|(k, v)| k == b"system.posix_acl_access" && v == &acl),
                    "missing or altered system.posix_acl_access in {:?}",
                    cf.xattrs
                );
            }
        }

        if trusted_supported {
            let root_ent = parsed.entries.iter().find(|e| e.path == b"root").unwrap();
            assert!(root_ent.xattrs.contains(&(b"trusted.overlay.opaque".to_vec(), b"y".to_vec())));
            let xf = parsed.entries.iter().find(|e| e.path == b"root/xfile").unwrap();
            assert!(xf.xattrs.contains(&(b"trusted.test".to_vec(), b"v\n\0".to_vec())));
            let se = parsed.entries.iter().find(|e| e.path == b"root/sym").unwrap();
            assert!(se.xattrs.contains(&(b"trusted.sym".to_vec(), b"sv".to_vec())));
        }

        // Any device under work/ (even char 0:0) MUST fail the run.
        let bad_wh = work.join("bad_wh");
        mkchar(&bad_wh, 0, 0, 0).unwrap();
        let err = pack(
            &open_dir_path(&upper),
            &open_dir_path(&work),
            &opts,
            base_manifest(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("/work/bad_wh"), "unexpected error: {err}");
        let _ = fs::remove_file(&bad_wh);

        // Non-whiteout char device in upper/ (when permitted by kernel) MUST fail the run.
        let devnull = upper.join("bad_dev");
        if mkchar(&devnull, 0o666, 1, 3).is_ok() {
            let err = pack(
                &open_dir_path(&upper),
                &open_dir_path(&work),
                &opts,
                base_manifest(),
                Vec::new(),
            )
            .unwrap_err();
            assert!(err.to_string().contains("/bad_dev"), "unexpected error: {err}");
        } else {
            eprintln!("mknod char 1:3 requires initial-userns CAP_MKNOD; skipping non-whiteout device check");
        }
    }
}
