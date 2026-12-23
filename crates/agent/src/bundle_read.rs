//! Streaming reader for workspace bundles (docs/proposals/0018, §4).
//!
//! Reads a single gzip-compressed PAX tar stream without touching the filesystem, enforcing every
//! structural rule and cap before the caller can act on an entry or consider the bundle whole.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufReader, Read};

use flate2::bufread::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::bundle_entry::{Entry, Kind};
use crate::bundle_pax::{self, MAX_PAX, MAX_XATTR_VALUE};

pub const MAX_MANIFEST: usize = 1024 * 1024;
pub const MAX_END: usize = 64 * 1024;
pub const MAX_ENTRIES: u64 = 10_000_000;
pub const MAX_PATH: usize = 4096;
pub const MAX_NAME: usize = 255;
pub const MAX_SPARSE_SEGMENTS: usize = 1_000_000;

const BLOCK_SIZE: usize = 512;
const GNU_HEADER_SPARSE_SLOTS: usize = 4;
const GNU_EXT_SPARSE_SLOTS: usize = 21;
const DISPLAY_NAME_LIMIT: usize = 256;

/// Why a bundle was refused: a plain sentence naming any offending entry, escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(String);

impl Refusal {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

/// Totals verified when [`Reader::finish`] confirms the bundle is whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub entries: u64,
    pub unpacked_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum PathKind {
    Dir = 1,
    File = 2,
    Other = 3,
}

impl PathKind {
    fn from_tag(tag: u128) -> Option<Self> {
        match tag {
            1 => Some(Self::Dir),
            2 => Some(Self::File),
            3 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Compact open-addressed table of seen paths keyed with a per-reader random SHA-256 prefix.
///
/// Each slot is a single `u128` packing a 126-bit hash in the upper bits and a 2-bit [`PathKind`]
/// tag (1..=3) in the low bits, with 0 marking an empty slot. At 10,000,000 entries the table
/// holds 2^24 slots = 256 MiB (384 MiB transiently during the last resize) with collision odds
/// under 10^-24.
struct PathTable {
    hasher: Sha256,
    slots: Vec<u128>,
    len: usize,
}

impl PathTable {
    fn new() -> Self {
        // Derive a 64-byte key block from OS-seeded RandomState without touching the filesystem.
        let mut key = [0u8; 64];
        for (i, chunk) in key.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut h = RandomState::new().build_hasher();
            h.write_usize(i);
            chunk.copy_from_slice(&h.finish().to_le_bytes());
        }
        let mut hasher = Sha256::new();
        hasher.update(key);
        Self { hasher, slots: Vec::new(), len: 0 }
    }

    /// Returns the upper 126 bits of the keyed SHA-256 of `path`, with the low 2 bits zeroed.
    fn hash(&self, path: &[u8]) -> u128 {
        let mut h = self.hasher.clone();
        h.update(path);
        let digest = h.finalize();
        let raw = u128::from_le_bytes(digest[..16].try_into().expect("sha256 is 32 bytes"));
        raw & !3u128
    }

    fn get(&self, key: u128) -> Option<PathKind> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut idx = ((key >> 2) as usize) & mask;
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                return None;
            }
            if (slot & !3u128) == key {
                return PathKind::from_tag(slot & 3u128);
            }
            idx = (idx + 1) & mask;
        }
    }

    fn insert(&mut self, key: u128, kind: PathKind) -> bool {
        if self.slots.is_empty() {
            self.slots = vec![0u128; 64];
        } else if (self.len + 1) * 4 > self.slots.len() * 3 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut idx = ((key >> 2) as usize) & mask;
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                self.slots[idx] = key | (kind as u128);
                self.len += 1;
                return true;
            }
            if (slot & !3u128) == key {
                return false;
            }
            idx = (idx + 1) & mask;
        }
    }

    fn grow(&mut self) {
        let new_cap = self.slots.len() * 2;
        let mut new_slots = vec![0u128; new_cap];
        let mask = new_cap - 1;
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let mut idx = ((slot >> 2) as usize) & mask;
            while new_slots[idx] != 0 {
                idx = (idx + 1) & mask;
            }
            new_slots[idx] = slot;
        }
        self.slots = new_slots;
    }
}

enum State {
    Reading,
    AtEnd(Box<[u8; BLOCK_SIZE]>),
    Failed,
}

#[derive(Default)]
struct PaxData {
    path: Option<Vec<u8>>,
    linkpath: Option<Vec<u8>>,
    size: Option<u64>,
    mtime: Option<(i64, u32)>,
    uid: Option<u32>,
    gid: Option<u32>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    /// Where each name is in `xattrs`: 1 MiB of headers holds tens of thousands of names, and a
    /// search of the list for each would let a small file take minutes.
    xattr_at: std::collections::HashMap<Vec<u8>, usize>,
}

struct RawHeader {
    name: Vec<u8>,
    linkname: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    devmajor: u32,
    devminor: u32,
    is_gnu: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndJson {
    entries: u64,
    sha256: String,
}

/// Streaming bundle reader.
pub struct Reader<R> {
    gz: GzDecoder<BufReader<R>>,
    hasher: Sha256,
    manifest: serde_json::Value,
    max_unpacked_bytes: u64,
    unpacked_bytes: u64,
    entries: u64,
    data_remaining: u64,
    pad_remaining: usize,
    current_entry: Vec<u8>,
    paths: PathTable,
    state: State,
}

impl<R: Read> Reader<R> {
    /// Start reading a compressed bundle, verifying `manifest.json` before returning.
    pub fn new(r: R, max_unpacked_bytes: u64) -> Result<Self, Refusal> {
        let mut gz = GzDecoder::new(BufReader::new(r));
        let mut hasher = Sha256::new();

        let block = match read_block(&mut gz) {
            Ok(Some(b)) => b,
            Ok(None) => return Err(plain("unexpected end of bundle before manifest.json")),
            Err(e) => return Err(plain(format!("invalid gzip stream before manifest.json: {e}"))),
        };
        if is_zero_block(&block) {
            return Err(plain("empty archive: missing manifest.json"));
        }

        let hdr = parse_header(&block)?;
        if hdr.typeflag == b'x' || hdr.typeflag == b'g' || hdr.typeflag == b'L' || hdr.typeflag == b'K' {
            return Err(plain("manifest.json must be the first entry with no extended headers"));
        }
        if hdr.name != b"manifest.json" {
            return Err(entry_err(&hdr.name, "first entry must be manifest.json"));
        }
        if !matches!(hdr.typeflag, b'0' | 0) {
            return Err(entry_err(b"manifest.json", "manifest.json must be a regular file"));
        }
        if !hdr.linkname.is_empty() {
            return Err(entry_err(b"manifest.json", "manifest.json must not have a link target"));
        }
        if hdr.size > MAX_MANIFEST as u64 {
            return Err(entry_err(b"manifest.json", "manifest.json exceeds the 1 MiB cap"));
        }

        hasher.update(block);
        let size = hdr.size as usize;
        let mut payload = vec![0u8; size];
        read_exact_retry(&mut gz, &mut payload)
            .map_err(|e| entry_err(b"manifest.json", &format!("failed to read manifest.json: {e}")))?;
        hasher.update(&payload);
        read_and_hash_padding(&mut gz, Some(&mut hasher), hdr.size, b"manifest.json")?;

        let manifest = parse_manifest(&payload)?;

        Ok(Self {
            gz,
            hasher,
            manifest,
            max_unpacked_bytes,
            unpacked_bytes: 0,
            entries: 0,
            data_remaining: 0,
            pad_remaining: 0,
            current_entry: Vec::new(),
            paths: PathTable::new(),
            state: State::Reading,
        })
    }

    /// The parsed `manifest.json` from the start of the bundle.
    pub fn manifest(&self) -> &serde_json::Value {
        &self.manifest
    }

    /// Read bytes from the current file's data segments, joined in order.
    pub fn read_data(&mut self, buf: &mut [u8]) -> Result<usize, Refusal> {
        match self.state {
            State::Failed => return Err(plain("bundle reader already failed")),
            State::AtEnd(_) => return Ok(0),
            State::Reading => {}
        }
        if buf.is_empty() || self.data_remaining == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.data_remaining) as usize;
        loop {
            match self.gz.read(&mut buf[..want]) {
                Ok(0) => {
                    self.state = State::Failed;
                    return Err(entry_err(&self.current_entry, "unexpected end of bundle while reading file data"));
                }
                Ok(n) => {
                    self.hasher.update(&buf[..n]);
                    self.data_remaining -= n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.state = State::Failed;
                    return Err(entry_err(&self.current_entry, &format!("failed to read file data: {e}")));
                }
            }
        }
    }

    /// Advance to the next tree entry, returning `None` once `end.json` is reached.
    ///
    /// Any unread bytes of the previous file are skipped and still hashed.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Entry>, Refusal> {
        match self.state {
            State::Failed => return Err(plain("bundle reader already failed")),
            State::AtEnd(_) => return Ok(None),
            State::Reading => {}
        }
        match self.next_inner() {
            Ok(entry) => Ok(entry),
            Err(err) => {
                self.state = State::Failed;
                Err(err)
            }
        }
    }

    /// Verify `end.json`, the trailing zero blocks, and the end of the single gzip stream.
    ///
    /// Only valid after [`Self::next`] has returned `Ok(None)`; returning `Ok` here is the sole
    /// proof that the bundle is whole.
    pub fn finish(mut self) -> Result<Stats, Refusal> {
        let end_block = match std::mem::replace(&mut self.state, State::Failed) {
            State::AtEnd(block) => block,
            State::Reading => return Err(plain("finish called before reaching the end of the bundle")),
            State::Failed => return Err(plain("bundle reader already failed")),
        };

        let hdr = parse_header(&end_block)?;
        if !matches!(hdr.typeflag, b'0' | 0) {
            return Err(entry_err(b"end.json", "end.json must be a regular file"));
        }
        if !hdr.linkname.is_empty() {
            return Err(entry_err(b"end.json", "end.json must not have a link target"));
        }
        if hdr.size > MAX_END as u64 {
            return Err(entry_err(b"end.json", "end.json exceeds the 64 KiB cap"));
        }

        let mut payload = vec![0u8; hdr.size as usize];
        read_exact_retry(&mut self.gz, &mut payload)
            .map_err(|e| entry_err(b"end.json", &format!("failed to read end.json: {e}")))?;
        read_and_hash_padding(&mut self.gz, None, hdr.size, b"end.json")?;

        let end: EndJson = serde_json::from_slice(&payload)
            .map_err(|e| entry_err(b"end.json", &format!("invalid end.json: {e}")))?;
        if !is_lower_hex_sha256(&end.sha256) {
            return Err(entry_err(b"end.json", "end.json sha256 must be 64 lowercase hex digits"));
        }
        if end.entries != self.entries {
            return Err(entry_err(
                b"end.json",
                &format!("entry count mismatch: end.json says {}, saw {}", end.entries, self.entries),
            ));
        }

        let digest = hex_lower(&self.hasher.finalize());
        if end.sha256 != digest {
            return Err(entry_err(b"end.json", "tar digest does not match end.json"));
        }

        let mut zero_blocks = 0u64;
        while let Some(block) = read_block(&mut self.gz)
            .map_err(|e| entry_err(b"end.json", &format!("invalid trailing data after end.json: {e}")))?
        {
            if !is_zero_block(&block) {
                return Err(entry_err(b"end.json", "non-zero block after end.json"));
            }
            zero_blocks = zero_blocks.saturating_add(1);
        }
        if zero_blocks < 2 {
            return Err(entry_err(b"end.json", "fewer than two zero blocks after end.json"));
        }

        // GzDecoder stops after one gzip member; consume the rest of R to confirm nothing follows.
        let mut inner = self.gz.into_inner();
        let mut probe = [0u8; 1];
        loop {
            match inner.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => return Err(plain("trailing bytes or a second gzip member after the bundle")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(plain(format!("failed to read end of bundle stream: {e}"))),
            }
        }

        Ok(Stats { entries: self.entries, unpacked_bytes: self.unpacked_bytes })
    }

    fn next_inner(&mut self) -> Result<Option<Entry>, Refusal> {
        self.skip_remaining()?;

        let mut pax: Option<PaxData> = None;
        let mut pax_bytes: usize = 0;
        let mut pax_headers: usize = 0;

        let (block, hdr) = loop {
            let block = match read_block(&mut self.gz) {
                Ok(Some(b)) => b,
                Ok(None) => return Err(plain("unexpected end of bundle before end.json")),
                Err(e) => return Err(plain(format!("corrupt gzip stream: {e}"))),
            };
            if is_zero_block(&block) {
                return if pax.is_some() {
                    Err(plain("dangling PAX header before end of archive"))
                } else {
                    Err(plain("unexpected end of archive before end.json"))
                };
            }

            let hdr = parse_header(&block)?;
            match hdr.typeflag {
                b'L' => return Err(entry_err(&hdr.name, "GNU long name header (L) is not allowed")),
                b'K' => return Err(entry_err(&hdr.name, "GNU long link header (K) is not allowed")),
                b'g' => return Err(entry_err(&hdr.name, "PAX global header (g) is not allowed")),
                b'x' => {
                    pax_headers += 1;
                    if pax_headers > 64 {
                        return Err(entry_err(&hdr.name, "too many consecutive PAX headers"));
                    }
                    self.hasher.update(block);
                    let size = usize::try_from(hdr.size)
                        .ok()
                        .filter(|&n| pax_bytes.checked_add(n).is_some_and(|t| t <= MAX_PAX))
                        .ok_or_else(|| entry_err(&hdr.name, "PAX headers exceed the 1 MiB cap"))?;
                    let payload = {
                        let mut hr = HashingRead { inner: &mut self.gz, hasher: &mut self.hasher };
                        bundle_pax::read_payload(&mut hr, size as u64)
                            .map_err(|e| entry_err(&hdr.name, &format!("invalid PAX payload: {e}")))?
                    };
                    read_and_hash_padding(&mut self.gz, Some(&mut self.hasher), hdr.size, &hdr.name)?;
                    apply_pax_records(&payload, &hdr.name, pax.get_or_insert_with(PaxData::default))?;
                    pax_bytes += size;
                }
                _ => {
                    if pax.is_none() && hdr.name == b"end.json" {
                        self.state = State::AtEnd(Box::new(block));
                        return Ok(None);
                    }
                    let effective_name = pax.as_ref().and_then(|p| p.path.as_deref()).unwrap_or(&hdr.name);
                    if effective_name == b"end.json" {
                        return Err(entry_err(b"end.json", "end.json must not have PAX headers"));
                    }
                    self.hasher.update(block);
                    break (block, hdr);
                }
            }
        };

        let mut pax = pax.unwrap_or_default();
        let raw_path = pax.path.take().unwrap_or(hdr.name);
        let linkpath = match pax.linkpath.take() {
            Some(lp) => Some(lp),
            None if !hdr.linkname.is_empty() => Some(hdr.linkname),
            None => None,
        };
        let mode = hdr.mode & 0o7777;
        let uid = pax.uid.unwrap_or(hdr.uid);
        let gid = pax.gid.unwrap_or(hdr.gid);
        let mtime = pax.mtime.unwrap_or((hdr.mtime, 0));
        let stored_size = pax.size.unwrap_or(hdr.size);
        let xattrs = pax.xattrs;

        // Tar writers commonly add one trailing '/' to directory paths; Entry paths omit it.
        let path = if hdr.typeflag == b'5' && raw_path.ends_with(b"/") {
            raw_path[..raw_path.len() - 1].to_vec()
        } else {
            raw_path
        };

        validate_bundle_path(&path)?;
        if self.entries >= MAX_ENTRIES {
            return Err(entry_err(&path, "bundle exceeds the ten million entry cap"));
        }
        if (path == b"root" || path == b"work") && hdr.typeflag != b'5' {
            return Err(entry_err(&path, "tree root must be a directory"));
        }

        let path_hash = self.paths.hash(&path);
        if self.paths.get(path_hash).is_some() {
            return Err(entry_err(&path, "duplicate path"));
        }
        if let Some(slash) = path.iter().rposition(|&b| b == b'/') {
            let parent = &path[..slash];
            if self.paths.get(self.paths.hash(parent)) != Some(PathKind::Dir) {
                return Err(entry_err(
                    &path,
                    &format!("parent directory {} was not seen earlier", escape_bytes(parent)),
                ));
            }
        }

        let (kind, file_data_len, path_kind) = match hdr.typeflag {
            b'0' | 0 => {
                if linkpath.is_some() {
                    return Err(entry_err(&path, "regular file must not have a link target"));
                }
                let data = if stored_size == 0 { Vec::new() } else { vec![(0, stored_size)] };
                (Kind::File { size: stored_size, data }, stored_size, PathKind::File)
            }
            b'S' => {
                if !hdr.is_gnu {
                    return Err(entry_err(&path, "sparse entry must use an old-GNU header"));
                }
                if linkpath.is_some() {
                    return Err(entry_err(&path, "sparse file must not have a link target"));
                }
                if self.unpacked_bytes.checked_add(stored_size).is_none_or(|t| t > self.max_unpacked_bytes) {
                    return Err(entry_err(&path, "there is no room for it on the disk (import with a larger --disk)"));
                }
                let (realsize, data) = self.read_sparse_map(&block, stored_size, &path)?;
                (Kind::File { size: realsize, data }, stored_size, PathKind::File)
            }
            b'5' => {
                if stored_size != 0 {
                    return Err(entry_err(&path, "directory must have size 0"));
                }
                if linkpath.is_some() {
                    return Err(entry_err(&path, "directory must not have a link target"));
                }
                (Kind::Dir, 0, PathKind::Dir)
            }
            b'2' => {
                if stored_size != 0 {
                    return Err(entry_err(&path, "symlink must have size 0"));
                }
                let target = linkpath.ok_or_else(|| entry_err(&path, "symlink is missing its target"))?;
                if target.is_empty() {
                    return Err(entry_err(&path, "symlink target must not be empty"));
                }
                if target.len() > MAX_PATH {
                    return Err(entry_err(&path, "symlink target exceeds 4096 bytes"));
                }
                if target.contains(&0) {
                    return Err(entry_err(&path, "symlink target contains a NUL byte"));
                }
                (Kind::Symlink(target), 0, PathKind::Other)
            }
            b'1' => {
                if stored_size != 0 {
                    return Err(entry_err(&path, "hard link must have size 0"));
                }
                if !xattrs.is_empty() {
                    return Err(entry_err(&path, "hard link must not carry extended attributes"));
                }
                let target = linkpath.ok_or_else(|| entry_err(&path, "hard link is missing its target"))?;
                validate_bundle_path(&target).map_err(|_| {
                    entry_err(&path, &format!("hard link target {} is not a valid bundle path", escape_bytes(&target)))
                })?;
                if tree_of(&path) != tree_of(&target) {
                    return Err(entry_err(
                        &path,
                        &format!("hard link target {} is not in the same tree", escape_bytes(&target)),
                    ));
                }
                if self.paths.get(self.paths.hash(&target)) != Some(PathKind::File) {
                    return Err(entry_err(
                        &path,
                        &format!("hard link target {} is not an earlier regular file", escape_bytes(&target)),
                    ));
                }
                (Kind::Hardlink(target), 0, PathKind::Other)
            }
            b'6' => {
                if stored_size != 0 {
                    return Err(entry_err(&path, "fifo must have size 0"));
                }
                if linkpath.is_some() {
                    return Err(entry_err(&path, "fifo must not have a link target"));
                }
                (Kind::Fifo, 0, PathKind::Other)
            }
            b'3' => {
                if stored_size != 0 {
                    return Err(entry_err(&path, "whiteout must have size 0"));
                }
                if linkpath.is_some() {
                    return Err(entry_err(&path, "whiteout must not have a link target"));
                }
                if hdr.devmajor != 0 || hdr.devminor != 0 {
                    return Err(entry_err(&path, "only character device 0:0 whiteouts are allowed"));
                }
                if !path.starts_with(b"root/") {
                    return Err(entry_err(&path, "whiteout is only allowed under root/"));
                }
                (Kind::Whiteout, 0, PathKind::Other)
            }
            other => {
                return Err(entry_err(&path, &format!("unsupported entry type {}", escape_bytes(&[other]))));
            }
        };

        let new_unpacked = self
            .unpacked_bytes
            .checked_add(file_data_len)
            .filter(|&total| total <= self.max_unpacked_bytes)
            .ok_or_else(|| entry_err(&path, "there is no room for it on the disk (import with a larger --disk)"))?;

        self.unpacked_bytes = new_unpacked;
        self.entries += 1;
        self.paths.insert(path_hash, path_kind);
        self.data_remaining = file_data_len;
        self.pad_remaining = pad_len(file_data_len);
        if file_data_len > 0 {
            self.current_entry = path.clone();
        }

        Ok(Some(Entry { path, kind, mode, uid, gid, mtime, xattrs }))
    }

    fn skip_remaining(&mut self) -> Result<(), Refusal> {
        let mut to_skip = self.data_remaining + self.pad_remaining as u64;
        if to_skip == 0 {
            return Ok(());
        }
        let mut buf = [0u8; 8192];
        while to_skip > 0 {
            let want = (buf.len() as u64).min(to_skip) as usize;
            match self.gz.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(entry_err(&self.current_entry, "unexpected end of bundle while skipping file data"));
                }
                Ok(n) => {
                    self.hasher.update(&buf[..n]);
                    to_skip -= n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(entry_err(&self.current_entry, &format!("failed to skip file data: {e}")));
                }
            }
        }
        self.data_remaining = 0;
        self.pad_remaining = 0;
        self.current_entry.clear();
        Ok(())
    }

    fn read_sparse_map(
        &mut self,
        header: &[u8; BLOCK_SIZE],
        stored_size: u64,
        path: &[u8],
    ) -> Result<(u64, Vec<(u64, u64)>), Refusal> {
        let realsize = parse_u64_field(&header[483..495], true)
            .map_err(|m| entry_err(path, &format!("invalid sparse realsize: {m}")))?;

        let mut acc = SparseAcc {
            realsize,
            path,
            data: Vec::new(),
            raw_segments: 0,
            prev_end: 0,
            segment_sum: 0,
            ended: false,
        };

        acc.push_slots(&header[386..482], GNU_HEADER_SPARSE_SLOTS)?;
        let mut isextended = header[482] != 0;
        let mut ext_blocks: usize = 0;
        let max_ext_blocks = MAX_SPARSE_SEGMENTS / GNU_EXT_SPARSE_SLOTS + 2;

        while isextended {
            if acc.ended {
                return Err(entry_err(path, "sparse extension flag set after end of sparse map"));
            }
            ext_blocks += 1;
            if ext_blocks > max_ext_blocks {
                return Err(entry_err(path, "sparse file exceeds the 1,000,000 segment cap"));
            }
            let ext = match read_block(&mut self.gz) {
                Ok(Some(b)) => b,
                Ok(None) => return Err(entry_err(path, "unexpected end of bundle inside sparse extension block")),
                Err(e) => return Err(entry_err(path, &format!("failed to read sparse extension block: {e}"))),
            };
            self.hasher.update(ext);
            acc.push_slots(&ext[0..504], GNU_EXT_SPARSE_SLOTS)?;
            isextended = ext[504] != 0;
        }

        if acc.segment_sum != stored_size {
            return Err(entry_err(
                path,
                &format!(
                    "sparse segment total ({}) does not match stored size ({stored_size})",
                    acc.segment_sum
                ),
            ));
        }

        Ok((realsize, acc.data))
    }
}

struct SparseAcc<'a> {
    realsize: u64,
    path: &'a [u8],
    data: Vec<(u64, u64)>,
    raw_segments: usize,
    prev_end: u64,
    segment_sum: u64,
    ended: bool,
}

impl SparseAcc<'_> {
    fn push_slots(&mut self, slots: &[u8], count: usize) -> Result<(), Refusal> {
        for i in 0..count {
            let slot = &slots[i * 24..(i + 1) * 24];
            if slot.iter().all(|&b| b == 0) {
                self.ended = true;
                continue;
            }
            if self.ended {
                return Err(entry_err(self.path, "non-empty sparse slot after end of sparse map"));
            }
            let offset = parse_u64_field(&slot[0..12], true)
                .map_err(|m| entry_err(self.path, &format!("invalid sparse offset: {m}")))?;
            let len = parse_u64_field(&slot[12..24], true)
                .map_err(|m| entry_err(self.path, &format!("invalid sparse length: {m}")))?;
            if len == 0 {
                // GNU tar writes a trailing (realsize, 0) marker when a sparse file ends in a hole.
                if offset == self.realsize && offset >= self.prev_end {
                    self.ended = true;
                    continue;
                }
                return Err(entry_err(self.path, "zero-length sparse segment is not at file end"));
            }
            if self.raw_segments >= MAX_SPARSE_SEGMENTS {
                return Err(entry_err(self.path, "sparse file exceeds the 1,000,000 segment cap"));
            }
            self.raw_segments += 1;
            if offset < self.prev_end {
                return Err(entry_err(self.path, "sparse segments are out of order or overlapping"));
            }
            let end = offset
                .checked_add(len)
                .filter(|&e| e <= self.realsize)
                .ok_or_else(|| entry_err(self.path, "sparse segment extends past realsize"))?;
            self.segment_sum = self
                .segment_sum
                .checked_add(len)
                .ok_or_else(|| entry_err(self.path, "sparse segment sizes overflow"))?;
            // Merge touching segments so Entry::kind keeps its non-touching invariant.
            if let Some(last) = self.data.last_mut() {
                if last.0 + last.1 == offset {
                    last.1 += len;
                } else {
                    self.data.push((offset, len));
                }
            } else {
                self.data.push((offset, len));
            }
            self.prev_end = end;
        }
        Ok(())
    }
}

struct HashingRead<'a, R> {
    inner: &'a mut R,
    hasher: &'a mut Sha256,
}

impl<R: Read> Read for HashingRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn plain(msg: impl Into<String>) -> Refusal {
    Refusal(msg.into())
}

fn entry_err(path: &[u8], reason: &str) -> Refusal {
    Refusal(format!("entry {}: {reason}", escape_bytes(path)))
}

fn escape_bytes(bytes: &[u8]) -> String {
    let truncated = bytes.len() > DISPLAY_NAME_LIMIT;
    let slice = if truncated { &bytes[..DISPLAY_NAME_LIMIT] } else { bytes };
    let mut out = String::with_capacity(slice.len() + 2);
    out.push('"');
    for &b in slice {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                use fmt::Write as _;
                let _ = write!(out, "\\x{b:02X}");
            }
        }
    }
    if truncated {
        out.push_str("...");
    }
    out.push('"');
    out
}

fn is_zero_block(block: &[u8; BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn pad_len(size: u64) -> usize {
    let rem = (size % BLOCK_SIZE as u64) as usize;
    if rem == 0 { 0 } else { BLOCK_SIZE - rem }
}

fn read_exact_retry(r: &mut impl Read, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match r.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected end of stream")),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read one 512-byte tar block, returning `Ok(None)` only at a clean block-aligned EOF.
fn read_block(r: &mut impl Read) -> io::Result<Option<[u8; BLOCK_SIZE]>> {
    let mut block = [0u8; BLOCK_SIZE];
    let mut got = 0;
    while got < BLOCK_SIZE {
        match r.read(&mut block[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated tar block"));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(block))
}

fn read_and_hash_padding(
    r: &mut impl Read,
    hasher: Option<&mut Sha256>,
    size: u64,
    name: &[u8],
) -> Result<(), Refusal> {
    let pad = pad_len(size);
    if pad == 0 {
        return Ok(());
    }
    let mut buf = [0u8; BLOCK_SIZE];
    read_exact_retry(r, &mut buf[..pad])
        .map_err(|e| entry_err(name, &format!("failed to read tar block padding: {e}")))?;
    if let Some(h) = hasher {
        h.update(&buf[..pad]);
    }
    Ok(())
}

fn cstr_slice(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == 0) {
        Some(end) => &field[..end],
        None => field,
    }
}

fn parse_header(block: &[u8; BLOCK_SIZE]) -> Result<RawHeader, Refusal> {
    let raw_name = cstr_slice(&block[0..100]);

    let stored_sum = parse_octal_u64(&block[148..156], false)
        .map_err(|m| entry_err(raw_name, &format!("invalid header checksum field: {m}")))?;
    let mut computed_sum: u64 = 0;
    for (i, &b) in block.iter().enumerate() {
        computed_sum += if (148..156).contains(&i) { b' ' as u64 } else { b as u64 };
    }
    if stored_sum != computed_sum {
        return Err(entry_err(raw_name, "tar header checksum mismatch"));
    }

    let is_ustar = &block[257..263] == b"ustar\0" && &block[263..265] == b"00";
    let is_gnu = &block[257..263] == b"ustar " && &block[263..265] == b" \0";
    let is_v7 = block[257..265].iter().all(|&b| b == 0);
    if !is_ustar && !is_gnu && !is_v7 {
        return Err(entry_err(raw_name, "unrecognized tar header magic"));
    }

    let name = if is_ustar {
        let prefix = cstr_slice(&block[345..500]);
        if !prefix.is_empty() {
            let mut joined = Vec::with_capacity(prefix.len() + 1 + raw_name.len());
            joined.extend_from_slice(prefix);
            joined.push(b'/');
            joined.extend_from_slice(raw_name);
            joined
        } else {
            raw_name.to_vec()
        }
    } else {
        raw_name.to_vec()
    };

    let mode_u64 = parse_u64_field(&block[100..108], true)
        .map_err(|m| entry_err(&name, &format!("invalid mode field: {m}")))?;
    let mode = u32::try_from(mode_u64)
        .map_err(|_| entry_err(&name, "mode field exceeds 32 bits"))?;
    let uid_u64 = parse_u64_field(&block[108..116], true)
        .map_err(|m| entry_err(&name, &format!("invalid uid field: {m}")))?;
    let uid = u32::try_from(uid_u64)
        .map_err(|_| entry_err(&name, "uid field exceeds 32 bits"))?;
    let gid_u64 = parse_u64_field(&block[116..124], true)
        .map_err(|m| entry_err(&name, &format!("invalid gid field: {m}")))?;
    let gid = u32::try_from(gid_u64)
        .map_err(|_| entry_err(&name, "gid field exceeds 32 bits"))?;
    let size = parse_u64_field(&block[124..136], true)
        .map_err(|m| entry_err(&name, &format!("invalid size field: {m}")))?;
    let mtime = parse_i64_field(&block[136..148], true)
        .map_err(|m| entry_err(&name, &format!("invalid mtime field: {m}")))?;

    let typeflag = block[156];
    let linkname = cstr_slice(&block[157..257]).to_vec();

    let (devmajor, devminor) = if typeflag == b'3' {
        let maj = parse_u64_field(&block[329..337], true)
            .map_err(|m| entry_err(&name, &format!("invalid devmajor field: {m}")))?;
        let min = parse_u64_field(&block[337..345], true)
            .map_err(|m| entry_err(&name, &format!("invalid devminor field: {m}")))?;
        (
            u32::try_from(maj).map_err(|_| entry_err(&name, "devmajor exceeds 32 bits"))?,
            u32::try_from(min).map_err(|_| entry_err(&name, "devminor exceeds 32 bits"))?,
        )
    } else {
        (0, 0)
    };

    Ok(RawHeader { name, linkname, mode, uid, gid, size, mtime, typeflag, devmajor, devminor, is_gnu })
}

fn parse_octal_u64(field: &[u8], allow_empty: bool) -> Result<u64, &'static str> {
    let mut i = 0;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    let start = i;
    let mut val = 0u64;
    while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(field[i] - b'0')))
            .ok_or("octal field overflows u64")?;
        i += 1;
    }
    if i == start {
        if allow_empty && field[i..].iter().all(|&b| b == 0 || b == b' ') {
            return Ok(0);
        }
        return Err("expected octal digits");
    }
    if !field[i..].iter().all(|&b| b == 0 || b == b' ') {
        return Err("non-octal trailing byte");
    }
    Ok(val)
}

fn parse_base256_i128(field: &[u8]) -> i128 {
    let negative = (field[0] & 0x40) != 0;
    let mut val: i128 = if negative {
        i128::from(field[0] as i8)
    } else {
        i128::from(field[0] & 0x3f)
    };
    for &b in &field[1..] {
        val = (val << 8) | i128::from(b);
    }
    val
}

fn parse_u64_field(field: &[u8], allow_empty: bool) -> Result<u64, &'static str> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let v = parse_base256_i128(field);
        return u64::try_from(v).map_err(|_| "base-256 value out of u64 range");
    }
    parse_octal_u64(field, allow_empty)
}

fn parse_i64_field(field: &[u8], allow_empty: bool) -> Result<i64, &'static str> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let v = parse_base256_i128(field);
        return i64::try_from(v).map_err(|_| "base-256 value out of i64 range");
    }
    let u = parse_octal_u64(field, allow_empty)?;
    i64::try_from(u).map_err(|_| "octal value out of i64 range")
}

fn apply_pax_records(payload: &[u8], header_name: &[u8], out: &mut PaxData) -> Result<(), Refusal> {
    let recs = bundle_pax::records(payload)
        .map_err(|e| entry_err(header_name, &format!("malformed PAX records: {e}")))?;
    for (key, val) in recs {
        match key {
            b"path" => {
                // Allow one extra byte for a trailing directory slash before normalization.
                if val.len() > MAX_PATH + 1 {
                    return Err(entry_err(val, "PAX path exceeds 4096 bytes"));
                }
                out.path = Some(val.to_vec());
            }
            b"linkpath" => {
                if val.len() > MAX_PATH {
                    return Err(entry_err(header_name, "PAX linkpath exceeds 4096 bytes"));
                }
                out.linkpath = Some(val.to_vec());
            }
            b"size" => {
                let n = parse_decimal_u64(val)
                    .map_err(|m| entry_err(header_name, &format!("invalid PAX size: {m}")))?;
                out.size = Some(n);
            }
            b"mtime" => {
                let ts = parse_pax_mtime(val)
                    .map_err(|m| entry_err(header_name, &format!("invalid PAX mtime: {m}")))?;
                out.mtime = Some(ts);
            }
            b"uid" => {
                let n = parse_decimal_u64(val)
                    .and_then(|v| u32::try_from(v).map_err(|_| "exceeds u32"))
                    .map_err(|m| entry_err(header_name, &format!("invalid PAX uid: {m}")))?;
                out.uid = Some(n);
            }
            b"gid" => {
                let n = parse_decimal_u64(val)
                    .and_then(|v| u32::try_from(v).map_err(|_| "exceeds u32"))
                    .map_err(|m| entry_err(header_name, &format!("invalid PAX gid: {m}")))?;
                out.gid = Some(n);
            }
            _ if key.starts_with(b"SCHILY.xattr.") => {
                let encoded = &key[b"SCHILY.xattr.".len()..];
                let name = bundle_pax::xattr_name(encoded)
                    .map_err(|e| entry_err(header_name, &format!("invalid PAX xattr name: {e}")))?;
                if val.len() > MAX_XATTR_VALUE {
                    return Err(entry_err(header_name, "PAX xattr value exceeds 64 KiB cap"));
                }
                if let Some(&at) = out.xattr_at.get(&name) {
                    out.xattrs[at].1 = val.to_vec();
                } else {
                    out.xattr_at.insert(name.clone(), out.xattrs.len());
                    out.xattrs.push((name, val.to_vec()));
                }
            }
            _ => {
                return Err(entry_err(
                    header_name,
                    &format!("unsupported PAX key {}", escape_bytes(key)),
                ));
            }
        }
    }
    Ok(())
}

fn parse_decimal_u64(bytes: &[u8]) -> Result<u64, &'static str> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err("expected ASCII digits");
    }
    let mut val = 0u64;
    for &b in bytes {
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or("decimal integer overflow")?;
    }
    Ok(val)
}

/// Parse a POSIX PAX timestamp (`[-]<secs>[.<frac>]`) into `(tv_sec, tv_nsec)` with
/// `0 <= tv_nsec < 1_000_000_000`.
fn parse_pax_mtime(bytes: &[u8]) -> Result<(i64, u32), &'static str> {
    if bytes.is_empty() {
        return Err("empty timestamp");
    }
    let (neg, rest) = if bytes[0] == b'-' { (true, &bytes[1..]) } else { (false, bytes) };
    if rest.is_empty() {
        return Err("missing seconds");
    }
    let (sec_bytes, frac_bytes) = match rest.iter().position(|&b| b == b'.') {
        Some(dot) => {
            let f = &rest[dot + 1..];
            if f.is_empty() {
                return Err("empty fractional seconds");
            }
            (&rest[..dot], Some(f))
        }
        None => (rest, None),
    };
    if sec_bytes.is_empty() || !sec_bytes.iter().all(u8::is_ascii_digit) {
        return Err("invalid seconds");
    }

    let mut mag: u64 = 0;
    for &b in sec_bytes {
        mag = mag
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or("seconds overflow")?;
    }

    let mut frac_nsec: u32 = 0;
    if let Some(frac) = frac_bytes {
        if !frac.iter().all(u8::is_ascii_digit) {
            return Err("invalid fractional seconds");
        }
        // Truncate past nanoseconds (9 digits), matching POSIX/GNU tar.
        let mut scale: u32 = 100_000_000;
        for &b in frac.iter().take(9) {
            frac_nsec += u32::from(b - b'0') * scale;
            scale /= 10;
        }
    }

    if !neg {
        let sec = i64::try_from(mag).map_err(|_| "seconds overflow")?;
        Ok((sec, frac_nsec))
    } else if mag == 0 {
        if frac_nsec == 0 {
            Ok((0, 0))
        } else {
            Ok((-1, 1_000_000_000 - frac_nsec))
        }
    } else {
        // Convert `-mag` to i64 safely, including i64::MIN (`mag == 1 << 63`).
        let sec = if mag == (i64::MIN as u64) {
            i64::MIN
        } else {
            let pos = i64::try_from(mag).map_err(|_| "seconds overflow")?;
            -pos
        };
        if frac_nsec == 0 {
            Ok((sec, 0))
        } else {
            let adj = sec.checked_sub(1).ok_or("seconds underflow")?;
            Ok((adj, 1_000_000_000 - frac_nsec))
        }
    }
}

fn parse_manifest(payload: &[u8]) -> Result<serde_json::Value, Refusal> {
    let val: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| entry_err(b"manifest.json", &format!("invalid JSON: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| entry_err(b"manifest.json", "manifest.json must be a JSON object"))?;
    match obj.get("format") {
        Some(v) if v.as_u64() == Some(1) => {}
        _ => return Err(entry_err(b"manifest.json", "manifest format must be 1")),
    }
    for (key, value) in obj {
        match key.as_str() {
            "format" => {}
            "recorded" | "labels" => {
                if !value.is_object() {
                    return Err(entry_err(
                        b"manifest.json",
                        &format!("manifest field {} must be a JSON object", escape_bytes(key.as_bytes())),
                    ));
                }
            }
            _ => {
                return Err(entry_err(
                    b"manifest.json",
                    &format!("unknown manifest top-level field {}", escape_bytes(key.as_bytes())),
                ));
            }
        }
    }
    Ok(val)
}

fn validate_bundle_path(path: &[u8]) -> Result<(), Refusal> {
    if path.is_empty() {
        return Err(entry_err(path, "path must not be empty"));
    }
    if path.len() > MAX_PATH {
        return Err(entry_err(path, "path exceeds 4096 bytes"));
    }
    if path.contains(&0) {
        return Err(entry_err(path, "path contains a NUL byte"));
    }
    if path[0] == b'/' || path[path.len() - 1] == b'/' {
        return Err(entry_err(path, "path must be relative with no trailing slash"));
    }

    let mut parts = path.split(|&b| b == b'/');
    let first = parts.next().expect("non-empty slice has first part");
    if first != b"root" && first != b"work" {
        return Err(entry_err(path, "path must be under root/ or work/"));
    }
    for part in parts {
        if part.is_empty() {
            return Err(entry_err(path, "path contains an empty component"));
        }
        if part == b"." || part == b".." {
            return Err(entry_err(path, "path must be in plain form without '.' or '..'"));
        }
        if part.len() > MAX_NAME {
            return Err(entry_err(path, "path component exceeds 255 bytes"));
        }
    }

    if path == b"work/.sb" || path.starts_with(b"work/.sb/") {
        return Err(entry_err(path, "paths under work/.sb are forbidden"));
    }
    Ok(())
}

fn tree_of(path: &[u8]) -> u8 {
    if path == b"root" || path.starts_with(b"root/") { b'r' } else { b'w' }
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn write_octal(slot: &mut [u8], val: u64) {
        let width = slot.len() - 1;
        let s = format!("{val:0width$o}");
        assert!(s.len() <= width, "value {val} does not fit in {width} octal digits");
        slot[..width].copy_from_slice(s.as_bytes());
        slot[width] = 0;
    }

    fn write_base256_u64(slot: &mut [u8], val: u64) {
        slot.fill(0);
        let bytes = val.to_be_bytes();
        let start = slot.len() - 8;
        slot[start..].copy_from_slice(&bytes);
        assert_eq!(slot[0] & 0xc0, 0, "value {val} does not fit in base-256 slot");
        slot[0] |= 0x80;
    }

    fn write_base256_i64(slot: &mut [u8], val: i64) {
        if val >= 0 {
            write_base256_u64(slot, val as u64);
        } else {
            slot.fill(0xff);
            let bytes = val.to_be_bytes();
            let start = slot.len() - 8;
            slot[start..].copy_from_slice(&bytes);
        }
    }

    fn set_checksum(block: &mut [u8; 512]) {
        block[148..156].fill(b' ');
        let sum: u64 = block.iter().map(|&b| b as u64).sum();
        let s = format!("{sum:06o}\0 ");
        block[148..156].copy_from_slice(s.as_bytes());
    }

    fn make_ustar(name: &[u8], typeflag: u8, size: u64) -> [u8; 512] {
        let mut h = [0u8; 512];
        assert!(name.len() <= 100);
        h[..name.len()].copy_from_slice(name);
        write_octal(&mut h[100..108], 0o644);
        write_octal(&mut h[108..116], 1000);
        write_octal(&mut h[116..124], 1000);
        write_octal(&mut h[124..136], size);
        write_octal(&mut h[136..148], 1_700_000_000);
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        set_checksum(&mut h);
        h
    }

    fn make_gnu(name: &[u8], typeflag: u8, size: u64) -> [u8; 512] {
        let mut h = make_ustar(name, typeflag, size);
        h[257..263].copy_from_slice(b"ustar ");
        h[263..265].copy_from_slice(b" \0");
        set_checksum(&mut h);
        h
    }

    fn make_pax_record(key: &[u8], val: &[u8]) -> Vec<u8> {
        let body_len = key.len() + 1 + val.len() + 1; // key=val\n
        let mut total = body_len + 2;
        loop {
            let digits = total.to_string().len();
            let candidate = digits + 1 + body_len;
            if candidate == total {
                break;
            }
            total = candidate;
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(total.to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(key);
        out.push(b'=');
        out.extend_from_slice(val);
        out.push(b'\n');
        out
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    struct TarBuilder {
        raw: Vec<u8>,
        entries: u64,
    }

    impl TarBuilder {
        fn new() -> Self {
            Self { raw: Vec::new(), entries: 0 }
        }

        fn with_manifest(manifest: &str) -> Self {
            let mut b = Self::new();
            b.push_raw_entry(b"manifest.json", b'0', manifest.as_bytes());
            b
        }

        fn with_default_manifest() -> Self {
            Self::with_manifest(r#"{"format":1,"recorded":{"sandbox":"sw-1","extra_rec":true},"labels":{"why":"test"}}"#)
        }

        fn push_block(&mut self, block: &[u8; 512]) {
            self.raw.extend_from_slice(block);
        }

        fn push_padded(&mut self, data: &[u8]) {
            self.raw.extend_from_slice(data);
            let pad = pad_len(data.len() as u64);
            if pad > 0 {
                self.raw.resize(self.raw.len() + pad, 0);
            }
        }

        fn push_raw_entry(&mut self, name: &[u8], typeflag: u8, data: &[u8]) {
            let h = make_ustar(name, typeflag, data.len() as u64);
            self.push_block(&h);
            self.push_padded(data);
        }

        fn push_pax(&mut self, records: &[(&[u8], &[u8])]) {
            let mut payload = Vec::new();
            for &(k, v) in records {
                payload.extend_from_slice(&make_pax_record(k, v));
            }
            let h = make_ustar(b"PaxHeader", b'x', payload.len() as u64);
            self.push_block(&h);
            self.push_padded(&payload);
        }

        fn push_dir(&mut self, path: &[u8]) {
            let mut h = make_ustar(path, b'5', 0);
            write_octal(&mut h[100..108], 0o755);
            set_checksum(&mut h);
            self.push_block(&h);
            self.entries += 1;
        }

        fn push_file(&mut self, path: &[u8], data: &[u8]) {
            let h = make_ustar(path, b'0', data.len() as u64);
            self.push_block(&h);
            self.push_padded(data);
            self.entries += 1;
        }

        fn push_symlink(&mut self, path: &[u8], target: &[u8]) {
            let mut h = make_ustar(path, b'2', 0);
            write_octal(&mut h[100..108], 0o777);
            h[157..157 + target.len()].copy_from_slice(target);
            set_checksum(&mut h);
            self.push_block(&h);
            self.entries += 1;
        }

        fn push_hardlink(&mut self, path: &[u8], target: &[u8]) {
            let mut h = make_ustar(path, b'1', 0);
            h[157..157 + target.len()].copy_from_slice(target);
            set_checksum(&mut h);
            self.push_block(&h);
            self.entries += 1;
        }

        fn push_fifo(&mut self, path: &[u8]) {
            let mut h = make_ustar(path, b'6', 0);
            write_octal(&mut h[100..108], 0o600);
            set_checksum(&mut h);
            self.push_block(&h);
            self.entries += 1;
        }

        fn push_whiteout(&mut self, path: &[u8], major: u64, minor: u64) {
            let mut h = make_ustar(path, b'3', 0);
            write_octal(&mut h[329..337], major);
            write_octal(&mut h[337..345], minor);
            set_checksum(&mut h);
            self.push_block(&h);
            self.entries += 1;
        }

        fn push_sparse(
            &mut self,
            name: &[u8],
            realsize: u64,
            segments: &[(u64, u64)],
            stored_data: &[u8],
            trailing_sentinel: bool,
            use_base256_realsize: bool,
        ) {
            let mut all_slots: Vec<(u64, u64)> = segments.to_vec();
            if trailing_sentinel {
                all_slots.push((realsize, 0));
            }
            let mut h = make_gnu(name, b'S', stored_data.len() as u64);
            if use_base256_realsize {
                write_base256_u64(&mut h[483..495], realsize);
            } else {
                write_octal(&mut h[483..495], realsize);
            }
            for (i, &(off, len)) in all_slots.iter().take(4).enumerate() {
                let base = 386 + i * 24;
                if off >= (1u64 << 33) {
                    write_base256_u64(&mut h[base..base + 12], off);
                } else {
                    write_octal(&mut h[base..base + 12], off);
                }
                write_octal(&mut h[base + 12..base + 24], len);
            }
            let has_ext = all_slots.len() > 4;
            h[482] = u8::from(has_ext);
            set_checksum(&mut h);
            self.push_block(&h);

            if has_ext {
                let rest = &all_slots[4..];
                let chunks: Vec<&[(u64, u64)]> = rest.chunks(21).collect();
                for (ci, chunk) in chunks.iter().enumerate() {
                    let mut ext = [0u8; 512];
                    for (i, &(off, len)) in chunk.iter().enumerate() {
                        let base = i * 24;
                        if off >= (1u64 << 33) {
                            write_base256_u64(&mut ext[base..base + 12], off);
                        } else {
                            write_octal(&mut ext[base..base + 12], off);
                        }
                        write_octal(&mut ext[base + 12..base + 24], len);
                    }
                    ext[504] = u8::from(ci + 1 < chunks.len());
                    self.push_block(&ext);
                }
            }
            self.push_padded(stored_data);
            self.entries += 1;
        }

        fn finish_raw(mut self, zero_blocks: usize) -> Vec<u8> {
            let digest = hex_lower(&Sha256::digest(&self.raw));
            let end = format!(r#"{{"entries":{},"sha256":"{digest}"}}"#, self.entries);
            self.push_raw_entry(b"end.json", b'0', end.as_bytes());
            self.raw.resize(self.raw.len() + zero_blocks * 512, 0);
            self.raw
        }

        fn finish_gz(self) -> Vec<u8> {
            gzip_bytes(&self.finish_raw(2))
        }
    }

    type BundleOut = (serde_json::Value, Vec<(Entry, Vec<u8>)>, Stats);

    fn read_all(gz: &[u8], cap: u64) -> Result<BundleOut, Refusal> {
        let mut reader = Reader::new(gz, cap)?;
        let manifest = reader.manifest().clone();
        let mut out = Vec::new();
        while let Some(entry) = reader.next()? {
            let mut data = Vec::new();
            let mut buf = [0u8; 37]; // intentionally odd small buffer to exercise chunking
            loop {
                let n = reader.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((entry, data));
        }
        let stats = reader.finish()?;
        Ok((manifest, out, stats))
    }

    fn assert_refused_and_cut(gz: &[u8], cap: u64, label: &str) {
        assert!(read_all(gz, cap).is_err(), "expected refusal for {label}");
        let len = gz.len();
        let mut cuts = Vec::new();
        for i in 0..len.min(8) {
            cuts.push(i);
        }
        let step = (len / 20).max(1);
        let mut pos = 8;
        while pos < len {
            cuts.push(pos);
            pos += step;
        }
        for i in len.saturating_sub(8)..len {
            cuts.push(i);
        }
        cuts.sort_unstable();
        cuts.dedup();
        for cut in cuts {
            assert!(
                read_all(&gz[..cut], cap).is_err(),
                "expected refusal for {label} cut at {cut}/{len}"
            );
        }
    }

    fn build_full_good_bundle() -> Vec<u8> {
        let mut b = TarBuilder::with_default_manifest();

        // 1. root/ (with trailing slash, setuid+sticky, subsecond mtime, xattr)
        b.push_pax(&[
            (b"mtime", b"1700000001.123456789"),
            (b"SCHILY.xattr.trusted.overlay.opaque", b"y"),
        ]);
        let mut root_h = make_ustar(b"root/", b'5', 0);
        write_octal(&mut root_h[100..108], 0o104755); // includes type bits to verify & 0o7777
        write_octal(&mut root_h[108..116], 0);
        write_octal(&mut root_h[116..124], 0);
        set_checksum(&mut root_h);
        b.push_block(&root_h);
        b.entries += 1;

        // 2. root/hello.txt with binary xattrs containing newline, NUL, '=', '%' and escaped name
        b.push_pax(&[
            (b"SCHILY.xattr.user.a%25%3Db", b"line1\nline2\0=val%"),
            (b"SCHILY.xattr.security.capability", b"\x01\x00\x00\x02\n\x00\xff"),
        ]);
        b.push_file(b"root/hello.txt", b"hello world!");

        // 3. root/empty (empty regular file)
        b.push_file(b"root/empty", b"");

        // 4. root/dir (without trailing slash)
        b.push_dir(b"root/dir");

        // 5. non-UTF-8 filename under root/dir
        b.push_file(b"root/dir/raw\xff\xfe.bin", b"bytes");

        // 6. long path (> 100 bytes) via PAX path
        let long_path = format!("root/dir/{}", "a".repeat(140));
        b.push_pax(&[(b"path", long_path.as_bytes())]);
        b.push_file(b"root/dir/truncated", b"long");

        // 7. ustar prefix + name joining
        let mut pref_h = make_ustar(b"prefixed.txt", b'0', 4);
        pref_h[345..353].copy_from_slice(b"root/dir");
        set_checksum(&mut pref_h);
        b.push_block(&pref_h);
        b.push_padded(b"pref");
        b.entries += 1;

        // 8. old-GNU sparse file with 2 segments + GNU trailing (realsize, 0) sentinel
        b.push_sparse(
            b"root/sparse_simple",
            100_000,
            &[(0, 5), (4096, 7)],
            b"12345abcdefg",
            true,
            false,
        );

        // 9. old-GNU sparse file with 30 segments (4 in header + 21 in ext1 + 5 in ext2),
        //    base-256 realsize > 8 GiB, and PAX xattr
        let realsize_big: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
        let mut segs = Vec::new();
        let mut seg_data = Vec::new();
        for i in 0..30u64 {
            let off = i * 1024 * 1024 + if i == 29 { 9 * 1024 * 1024 * 1024 } else { 0 };
            segs.push((off, 3));
            seg_data.extend_from_slice(&[b'A' + (i % 26) as u8; 3]);
        }
        b.push_pax(&[(b"SCHILY.xattr.user.sparse", b"yes")]);
        b.push_sparse(b"root/sparse_ext", realsize_big, &segs, &seg_data, false, true);

        // 10. all-hole sparse file
        b.push_sparse(b"root/sparse_holes", 65536, &[], b"", true, false);

        // 11. sparse file with touching segments merged to keep Kind::File invariant
        b.push_sparse(b"root/sparse_touch", 100, &[(10, 4), (14, 3)], b"1234567", false, false);

        // 12. base-256 uid, gid, size, and negative base-256 mtime
        let mut b256 = make_ustar(b"root/b256", b'0', 0);
        write_base256_u64(&mut b256[108..116], u32::MAX as u64);
        write_base256_u64(&mut b256[116..124], 0x1234_5678);
        write_base256_u64(&mut b256[124..136], 6);
        write_base256_i64(&mut b256[136..148], -86400);
        set_checksum(&mut b256);
        b.push_block(&b256);
        b.push_padded(b"base25");
        b.entries += 1;

        // 13. negative fractional PAX mtime (-1.25 -> (-2, 750_000_000)) and PAX uid/gid
        b.push_pax(&[
            (b"mtime", b"-1.25"),
            (b"uid", b"4294967294"),
            (b"gid", b"65534"),
        ]);
        b.push_file(b"root/neg_mtime", b"t");

        // 14. symlink (relative and long PAX linkpath with non-UTF-8)
        b.push_symlink(b"root/sym", b"../etc/hosts");
        let mut long_target = vec![b'/'; 1];
        long_target.extend(std::iter::repeat_n(b'x', 120));
        long_target.push(0xff);
        b.push_pax(&[(b"linkpath", &long_target)]);
        b.push_symlink(b"root/sym_long", b"placeholder");

        // 15. hard links to earlier regular and sparse files in root/
        b.push_hardlink(b"root/hl_reg", b"root/hello.txt");
        b.push_hardlink(b"root/hl_sparse", b"root/sparse_simple");

        // 16. fifo
        b.push_fifo(b"root/pipe");

        // 17. whiteout (0:0 char device under root/)
        b.push_whiteout(b"root/deleted", 0, 0);

        // 18. work tree: work/, work/.sb2 (allowed), work/a (NUL typeflag regular file), work/b -> work/a
        b.push_dir(b"work/");
        b.push_file(b"work/.sb2", b"ok");
        let h_nul = make_ustar(b"work/a", 0, 8);
        b.push_block(&h_nul);
        b.push_padded(b"workdata");
        b.entries += 1;
        b.push_hardlink(b"work/b", b"work/a");

        gzip_bytes(&b.finish_raw(4))
    }

    #[test]
    fn good_bundle_with_every_kind() {
        let gz = build_full_good_bundle();
        let (manifest, entries, stats) = read_all(&gz, 1024 * 1024).unwrap();

        assert_eq!(manifest["format"], 1);
        assert_eq!(manifest["recorded"]["extra_rec"], true);
        assert_eq!(manifest["labels"]["why"], "test");
        assert_eq!(stats.entries, entries.len() as u64);
        assert_eq!(entries.len(), 23);

        // root dir normalized from "root/", mode masked to 0o7777
        assert_eq!(entries[0].0.path, b"root");
        assert_eq!(entries[0].0.kind, Kind::Dir);
        assert_eq!(entries[0].0.mode, 0o4755);
        assert_eq!(entries[0].0.mtime, (1_700_000_001, 123_456_789));
        assert_eq!(entries[0].0.xattrs, vec![(b"trusted.overlay.opaque".to_vec(), b"y".to_vec())]);

        // hello.txt binary xattrs with newline and NUL
        assert_eq!(entries[1].0.path, b"root/hello.txt");
        assert_eq!(entries[1].0.kind, Kind::File { size: 12, data: vec![(0, 12)] });
        assert_eq!(entries[1].1, b"hello world!");
        assert_eq!(
            entries[1].0.xattrs,
            vec![
                (b"user.a%=b".to_vec(), b"line1\nline2\0=val%".to_vec()),
                (b"security.capability".to_vec(), b"\x01\x00\x00\x02\n\x00\xff".to_vec()),
            ]
        );

        // empty file has empty data segment list
        assert_eq!(entries[2].0.kind, Kind::File { size: 0, data: vec![] });
        assert!(entries[2].1.is_empty());

        // non-UTF-8 path, long PAX path, ustar prefix+name
        assert_eq!(entries[4].0.path, b"root/dir/raw\xff\xfe.bin");
        assert_eq!(entries[5].0.path.len(), "root/dir/".len() + 140);
        assert_eq!(entries[6].0.path, b"root/dir/prefixed.txt");
        assert_eq!(entries[6].1, b"pref");

        // sparse_simple
        assert_eq!(entries[7].0.kind, Kind::File { size: 100_000, data: vec![(0, 5), (4096, 7)] });
        assert_eq!(entries[7].1, b"12345abcdefg");

        // sparse_ext (30 segments across 2 extension blocks)
        match &entries[8].0.kind {
            Kind::File { size, data } => {
                assert_eq!(*size, 10 * 1024 * 1024 * 1024);
                assert_eq!(data.len(), 30);
                assert_eq!(data[29], (29 * 1024 * 1024 + 9 * 1024 * 1024 * 1024, 3));
            }
            other => panic!("expected sparse file, got {other:?}"),
        }
        assert_eq!(entries[8].1.len(), 90);
        assert_eq!(entries[8].0.xattrs, vec![(b"user.sparse".to_vec(), b"yes".to_vec())]);

        // all-hole sparse
        assert_eq!(entries[9].0.kind, Kind::File { size: 65536, data: vec![] });
        assert!(entries[9].1.is_empty());

        // touching sparse segments merged
        assert_eq!(entries[10].0.kind, Kind::File { size: 100, data: vec![(10, 7)] });
        assert_eq!(entries[10].1, b"1234567");

        // base-256 numeric fields
        assert_eq!(entries[11].0.uid, u32::MAX);
        assert_eq!(entries[11].0.gid, 0x1234_5678);
        assert_eq!(entries[11].0.mtime, (-86400, 0));
        assert_eq!(entries[11].1, b"base25");

        // negative fractional PAX mtime
        assert_eq!(entries[12].0.mtime, (-2, 750_000_000));
        assert_eq!(entries[12].0.uid, 4_294_967_294);
        assert_eq!(entries[12].0.gid, 65534);

        // symlinks, hardlinks, fifo, whiteout
        assert_eq!(entries[13].0.kind, Kind::Symlink(b"../etc/hosts".to_vec()));
        assert!(matches!(&entries[14].0.kind, Kind::Symlink(t) if t.len() == 122 && t[121] == 0xff));
        assert_eq!(entries[15].0.kind, Kind::Hardlink(b"root/hello.txt".to_vec()));
        assert_eq!(entries[16].0.kind, Kind::Hardlink(b"root/sparse_simple".to_vec()));
        assert_eq!(entries[17].0.kind, Kind::Fifo);
        assert_eq!(entries[18].0.kind, Kind::Whiteout);
        assert_eq!(entries[19].0.path, b"work");
        assert_eq!(entries[20].0.path, b"work/.sb2");
        assert_eq!(entries[22].0.kind, Kind::Hardlink(b"work/a".to_vec()));

        let expected_unpacked: u64 = entries.iter().map(|(_, d)| d.len() as u64).sum();
        assert_eq!(stats.unpacked_bytes, expected_unpacked);
    }

    #[test]
    fn good_empty_bundle() {
        let gz = TarBuilder::with_default_manifest().finish_gz();
        let (_, entries, stats) = read_all(&gz, 0).unwrap();
        assert!(entries.is_empty());
        assert_eq!(stats, Stats { entries: 0, unpacked_bytes: 0 });
    }

    #[test]
    fn unread_and_partially_read_data_is_skipped_and_hashed() {
        let gz = build_full_good_bundle();
        let mut reader = Reader::new(gz.as_slice(), 1024 * 1024).unwrap();
        let mut count = 0u64;
        while let Some(_entry) = reader.next().unwrap() {
            // Read 2 bytes on even entries and 0 bytes on odd entries.
            if count.is_multiple_of(2) {
                let mut two = [0u8; 2];
                let _ = reader.read_data(&mut two).unwrap();
            }
            count += 1;
        }
        // Calling next() again after None stays None.
        assert!(reader.next().unwrap().is_none());
        let stats = reader.finish().unwrap();
        assert_eq!(stats.entries, count);
    }

    #[test]
    fn refuse_gzip_layer_violations() {
        let good = build_full_good_bundle();

        // Not gzip (raw uncompressed tar).
        let raw = TarBuilder::with_default_manifest().finish_raw(2);
        assert_refused_and_cut(&raw, 1024, "uncompressed tar");

        // Second gzip member, stray zero byte, or stray non-zero byte after a valid bundle:
        // cutting at every offset except the exact valid boundary must fail.
        for (label, extra) in [
            ("second gzip member", gzip_bytes(b"extra")),
            ("trailing zero byte", vec![0u8]),
            ("trailing stray byte", vec![0x42u8]),
        ] {
            let mut appended = good.clone();
            appended.extend_from_slice(&extra);
            assert!(read_all(&appended, 1024 * 1024).is_err(), "expected refusal for {label}");
            for cut in (0..appended.len()).step_by(31).chain(appended.len().saturating_sub(8)..appended.len()) {
                if cut == good.len() {
                    assert!(read_all(&appended[..cut], 1024 * 1024).is_ok());
                } else {
                    assert!(
                        read_all(&appended[..cut], 1024 * 1024).is_err(),
                        "expected refusal for {label} cut at {cut}/{}",
                        appended.len()
                    );
                }
            }
        }

        // Corrupt gzip CRC (4 bytes before the last 4 bytes).
        let mut bad_crc = good.clone();
        let n = bad_crc.len();
        bad_crc[n - 6] ^= 0xff;
        assert_refused_and_cut(&bad_crc, 1024 * 1024, "corrupt gzip CRC");

        // Corrupt gzip ISIZE (last 4 bytes).
        let mut bad_isize = good;
        let n = bad_isize.len();
        bad_isize[n - 1] ^= 0x01;
        assert_refused_and_cut(&bad_isize, 1024 * 1024, "corrupt gzip ISIZE");
    }

    #[test]
    fn refuse_manifest_violations() {
        // Empty tar (zero blocks only).
        assert_refused_and_cut(&gzip_bytes(&[0u8; 1024]), 1024, "empty tar");

        // First entry is root, not manifest.json.
        let mut b = TarBuilder::new();
        b.push_dir(b"root");
        assert_refused_and_cut(&b.finish_gz(), 1024, "missing manifest");

        // manifest.json is a directory.
        let mut b = TarBuilder::new();
        b.push_raw_entry(b"manifest.json", b'5', b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "manifest is dir");

        // PAX header before manifest.json.
        let mut b = TarBuilder::new();
        b.push_pax(&[(b"mtime", b"1700000000")]);
        b.push_raw_entry(b"manifest.json", b'0', br#"{"format":1}"#);
        assert_refused_and_cut(&b.finish_gz(), 1024, "pax before manifest");

        // manifest.json exceeds 1 MiB (claimed in header without needing 1 MiB payload).
        let h = make_ustar(b"manifest.json", b'0', MAX_MANIFEST as u64 + 1);
        assert_refused_and_cut(&gzip_bytes(&h), 10 * 1024 * 1024, "manifest over 1 MiB");

        // Invalid JSON, wrong format, float format, string format, missing format, unknown key, bad recorded.
        for bad in [
            "not json",
            "[]",
            "{}",
            r#"{"format":2}"#,
            r#"{"format":1.0}"#,
            r#"{"format":"1"}"#,
            r#"{"format":1,"extra":true}"#,
            r#"{"format":1,"recorded":[]}"#,
            r#"{"format":1,"labels":42}"#,
        ] {
            let gz = TarBuilder::with_manifest(bad).finish_gz();
            assert_refused_and_cut(&gz, 1024, bad);
        }
    }

    #[test]
    fn refuse_end_json_and_trailer_violations() {
        // Missing end.json before zero blocks.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut raw = b.raw;
        raw.resize(raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&raw), 1024, "missing end.json before zero blocks");

        // Missing end.json (EOF immediately after entry).
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "missing end.json at EOF");

        // Wrong entry count.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let digest = hex_lower(&Sha256::digest(&b.raw));
        b.push_raw_entry(b"end.json", b'0', format!(r#"{{"entries":2,"sha256":"{digest}"}}"#).as_bytes());
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "wrong end.json count");

        // Wrong digest.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let bad_digest = "0".repeat(64);
        b.push_raw_entry(b"end.json", b'0', format!(r#"{{"entries":1,"sha256":"{bad_digest}"}}"#).as_bytes());
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "wrong end.json digest");

        // Uppercase hex in sha256.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let upper = hex_lower(&Sha256::digest(&b.raw)).to_uppercase();
        b.push_raw_entry(b"end.json", b'0', format!(r#"{{"entries":1,"sha256":"{upper}"}}"#).as_bytes());
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "uppercase hex in end.json");

        // Unknown key in end.json.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let digest = hex_lower(&Sha256::digest(&b.raw));
        b.push_raw_entry(
            b"end.json",
            b'0',
            format!(r#"{{"entries":1,"sha256":"{digest}","extra":1}}"#).as_bytes(),
        );
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "unknown key in end.json");

        // end.json exceeds 64 KiB cap.
        let mut b = TarBuilder::with_default_manifest();
        let h = make_ustar(b"end.json", b'0', MAX_END as u64 + 1);
        b.push_block(&h);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "end.json over 64 KiB");

        // end.json is a directory.
        let mut b = TarBuilder::with_default_manifest();
        b.push_raw_entry(b"end.json", b'5', b"");
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "end.json is dir");

        // PAX header before end.json.
        let mut b = TarBuilder::with_default_manifest();
        b.push_pax(&[(b"mtime", b"1700000000")]);
        let digest = hex_lower(&Sha256::digest(&b.raw));
        b.push_raw_entry(b"end.json", b'0', format!(r#"{{"entries":0,"sha256":"{digest}"}}"#).as_bytes());
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "pax before end.json");

        // Fewer than two zero blocks (0 and 1).
        for zeros in [0, 1] {
            let raw = TarBuilder::with_default_manifest().finish_raw(zeros);
            assert_refused_and_cut(&gzip_bytes(&raw), 1024, "too few zero blocks");
        }

        // Non-zero block after end.json (and after two zero blocks).
        let mut raw = TarBuilder::with_default_manifest().finish_raw(2);
        let mut stray = [0u8; 512];
        stray[511] = 1;
        raw.extend_from_slice(&stray);
        assert_refused_and_cut(&gzip_bytes(&raw), 1024, "non-zero block after end.json");

        // Partial zero block after two zero blocks.
        let mut raw = TarBuilder::with_default_manifest().finish_raw(2);
        raw.extend_from_slice(&[0u8; 100]);
        assert_refused_and_cut(&gzip_bytes(&raw), 1024, "partial zero block after end.json");
    }

    #[test]
    fn refuse_bad_header_checksum_and_magic() {
        // Bad checksum on manifest.
        let mut raw = TarBuilder::with_default_manifest().finish_raw(2);
        raw[0] ^= 0x01;
        assert_refused_and_cut(&gzip_bytes(&raw), 1024, "bad manifest checksum");

        // Bad checksum on a tree entry.
        let mut b = TarBuilder::with_default_manifest();
        let mut h = make_ustar(b"root", b'5', 0);
        h[148] = b'7';
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "bad entry checksum");

        // Unrecognized tar magic.
        let mut b = TarBuilder::with_default_manifest();
        let mut h = make_ustar(b"root", b'5', 0);
        h[257..265].copy_from_slice(b"bogus!\0\0");
        set_checksum(&mut h);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "bogus tar magic");
    }

    #[test]
    fn refuse_path_and_hierarchy_violations() {
        // Plain path violations.
        let bad_paths: &[&[u8]] = &[
            b"/root/a",
            b".",
            b"..",
            b"root/./a",
            b"root/../work/a",
            b"root//a",
            b"etc/passwd",
            b"root2/a",
            b"root/file/",
            b"work/.sb",
            b"work/.sb/cmd",
        ];
        for &p in bad_paths {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_dir(b"work");
            b.push_file(p, b"x");
            assert_refused_and_cut(&b.finish_gz(), 1024, &String::from_utf8_lossy(p));
        }

        // Double trailing slash on directory.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root//");
        assert_refused_and_cut(&b.finish_gz(), 1024, "root//");

        // NUL byte inside PAX path.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_pax(&[(b"path", b"root/a\0b")]);
        b.push_file(b"root/placeholder", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "nul in pax path");

        // Path > 4096 bytes.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut cur = b"root".to_vec();
        for _ in 0..21 {
            cur.push(b'/');
            cur.extend(std::iter::repeat_n(b'a', 200));
            if cur.len() <= MAX_PATH {
                b.push_pax(&[(b"path", &cur)]);
                b.push_dir(b"root/p");
            }
        }
        assert!(cur.len() > MAX_PATH);
        b.push_pax(&[(b"path", &cur)]);
        b.push_file(b"root/p", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "path > 4096");

        // Component > 255 bytes.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut long_comp = b"root/".to_vec();
        long_comp.extend(std::iter::repeat_n(b'z', 256));
        b.push_pax(&[(b"path", &long_comp)]);
        b.push_file(b"root/p", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "component > 255");

        // root or work as non-Dir.
        let mut b = TarBuilder::with_default_manifest();
        b.push_file(b"root", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "root as file");

        let mut b = TarBuilder::with_default_manifest();
        b.push_symlink(b"work", b"/tmp");
        assert_refused_and_cut(&b.finish_gz(), 1024, "work as symlink");

        // Duplicate path (exact and with trailing slash on dir).
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/a", b"1");
        b.push_file(b"root/a", b"2");
        assert_refused_and_cut(&b.finish_gz(), 1024, "duplicate file");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_dir(b"root/d");
        b.push_dir(b"root/d/");
        assert_refused_and_cut(&b.finish_gz(), 1024, "duplicate dir with slash");

        // Missing parent directory.
        let mut b = TarBuilder::with_default_manifest();
        b.push_file(b"root/a", b"x");
        assert_refused_and_cut(&b.finish_gz(), 1024, "missing root dir");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/sub/a", b"x");
        assert_refused_and_cut(&b.finish_gz(), 1024, "missing parent subdir");

        // Parent is a file, not a directory.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/f", b"x");
        b.push_file(b"root/f/child", b"y");
        assert_refused_and_cut(&b.finish_gz(), 1024, "parent is file");
    }

    #[test]
    fn refuse_types_extensions_whiteouts_and_hardlinks() {
        // Unsupported types: block device, contiguous, volume, unknown.
        for ty in *b"47VZ" {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            let h = make_ustar(b"root/x", ty, 0);
            b.push_block(&h);
            b.entries += 1;
            assert_refused_and_cut(&b.finish_gz(), 1024, "unsupported type");
        }

        // Forbidden L, K, g headers.
        for ty in *b"LKg" {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_raw_entry(b"ext", ty, b"root/x\0");
            b.push_file(b"root/x", b"");
            assert_refused_and_cut(&b.finish_gz(), 1024, "forbidden L/K/g");
        }

        // Dangling PAX x before zero blocks.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_pax(&[(b"mtime", b"1700000000")]);
        b.raw.resize(b.raw.len() + 1024, 0);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "dangling pax");

        // Whiteout violations: non-0:0 dev, whiteout at root, whiteout under work/.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_whiteout(b"root/dev", 1, 3);
        assert_refused_and_cut(&b.finish_gz(), 1024, "char dev 1:3");

        let mut b = TarBuilder::with_default_manifest();
        b.push_whiteout(b"root", 0, 0);
        assert_refused_and_cut(&b.finish_gz(), 1024, "whiteout at root");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"work");
        b.push_whiteout(b"work/wo", 0, 0);
        assert_refused_and_cut(&b.finish_gz(), 1024, "whiteout under work/");

        // Hardlink cross-tree.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/f", b"hi");
        b.push_dir(b"work");
        b.push_hardlink(b"work/hl", b"root/f");
        assert_refused_and_cut(&b.finish_gz(), 1024, "cross-tree hardlink");

        // Hardlink to future file / nonexistent / self.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_hardlink(b"root/hl", b"root/later");
        b.push_file(b"root/later", b"hi");
        assert_refused_and_cut(&b.finish_gz(), 1024, "hardlink to future file");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_hardlink(b"root/self", b"root/self");
        assert_refused_and_cut(&b.finish_gz(), 1024, "hardlink to self");

        // Hardlink to Dir, Symlink, Fifo, Whiteout, and another Hardlink.
        for target in [b"root/d".as_slice(), b"root/s", b"root/p", b"root/w", b"root/hl1"] {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_file(b"root/f", b"x");
            b.push_dir(b"root/d");
            b.push_symlink(b"root/s", b"f");
            b.push_fifo(b"root/p");
            b.push_whiteout(b"root/w", 0, 0);
            b.push_hardlink(b"root/hl1", b"root/f");
            b.push_hardlink(b"root/hl2", target);
            assert_refused_and_cut(&b.finish_gz(), 1024, "hardlink to non-file");
        }

        // Hardlink with xattr.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/f", b"x");
        b.push_pax(&[(b"SCHILY.xattr.user.k", b"v")]);
        b.push_hardlink(b"root/hl", b"root/f");
        assert_refused_and_cut(&b.finish_gz(), 1024, "hardlink with xattr");

        // Non-zero size on Dir; empty/NUL symlink target; link target on regular file.
        let mut b = TarBuilder::with_default_manifest();
        b.push_raw_entry(b"root", b'5', b"data");
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "dir with data");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_symlink(b"root/s", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "empty symlink target");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_pax(&[(b"linkpath", b"a\0b")]);
        b.push_symlink(b"root/s", b"ok");
        assert_refused_and_cut(&b.finish_gz(), 1024, "symlink target with NUL");

        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_ustar(b"root/f", b'0', 0);
        h[157..161].copy_from_slice(b"evil");
        set_checksum(&mut h);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "regular file with linkname");
    }

    #[test]
    fn many_xattrs_in_one_header_are_not_searched_one_by_one() {
        let mut payload = Vec::new();
        for i in 0..32_000 {
            payload.extend(make_pax_record(format!("SCHILY.xattr.user.{i}").as_bytes(), b""));
        }
        payload.extend(make_pax_record(b"SCHILY.xattr.user.7", b"last"));
        assert!(payload.len() < MAX_PAX);
        let (mut out, t0) = (PaxData::default(), std::time::Instant::now());
        for _ in 0..5 {
            apply_pax_records(&payload, b"x", &mut out).unwrap();
        }
        assert_eq!((out.xattrs.len(), &out.xattrs[7].1[..]), (32_000, &b"last"[..]));
        // One by one it is 2.5 thousand million comparisons.
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    #[test]
    fn refuse_pax_violations() {
        // Unsupported PAX keys.
        for key in [
            b"atime".as_slice(),
            b"ctime",
            b"uname",
            b"gname",
            b"GNU.sparse.major",
            b"comment",
        ] {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_pax(&[(key, b"1")]);
            b.push_file(b"root/f", b"");
            assert_refused_and_cut(&b.finish_gz(), 1024, &String::from_utf8_lossy(key));
        }

        // PAX payload > 1 MiB (single header, unchecked length caught before reading).
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let h = make_ustar(b"PaxHeader", b'x', MAX_PAX as u64 + 1);
        b.push_block(&h);
        assert_refused_and_cut(&gzip_bytes(&b.raw), 1024, "single pax > 1 MiB");

        // Combined consecutive PAX headers > 1 MiB.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let big_val = vec![b'x'; 60_000];
        let mut recs = Vec::new();
        for i in 0..10 {
            recs.push((format!("SCHILY.xattr.user.k{i}").into_bytes(), big_val.clone()));
        }
        let rec_refs: Vec<(&[u8], &[u8])> = recs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        b.push_pax(&rec_refs);
        b.push_pax(&rec_refs);
        b.push_file(b"root/f", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "combined pax > 1 MiB");

        // Xattr value > 64 KiB.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let too_big = vec![b'v'; MAX_XATTR_VALUE + 1];
        b.push_pax(&[(b"SCHILY.xattr.user.big", &too_big)]);
        b.push_file(b"root/f", b"");
        assert_refused_and_cut(&b.finish_gz(), 1024, "xattr value > 64 KiB");

        // Invalid xattr escape (%3d lowercase or %00) and > 255 byte name.
        for bad_key in [
            b"SCHILY.xattr.user.a%3db".to_vec(),
            b"SCHILY.xattr.user.%00".to_vec(),
            format!("SCHILY.xattr.{}", "a".repeat(256)).into_bytes(),
        ] {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_pax(&[(&bad_key, b"v")]);
            b.push_file(b"root/f", b"");
            assert_refused_and_cut(&b.finish_gz(), 1024, "bad xattr name");
        }

        // Invalid PAX uid (> u32::MAX), size, mtime.
        for &(k, v) in &[
            (b"uid".as_slice(), b"4294967296".as_slice()),
            (b"gid", b"-1"),
            (b"size", b"abc"),
            (b"mtime", b"123."),
            (b"mtime", b"+123"),
            (b"mtime", b".5"),
            (b"mtime", b"-"),
        ] {
            let mut b = TarBuilder::with_default_manifest();
            b.push_dir(b"root");
            b.push_pax(&[(k, v)]);
            b.push_file(b"root/f", b"");
            assert_refused_and_cut(&b.finish_gz(), 1024, "invalid pax value");
        }
    }

    #[test]
    fn refuse_sparse_and_numeric_violations() {
        // Type S with ustar magic instead of GNU.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let h = make_ustar(b"root/s", b'S', 0);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse with ustar magic");

        // Out-of-order segments.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/s", 1000, &[(500, 4), (100, 4)], b"12345678", false, false);
        assert_refused_and_cut(&b.finish_gz(), 1024, "out-of-order sparse");

        // Overlapping segments.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/s", 1000, &[(100, 10), (105, 10)], &[0u8; 20], false, false);
        assert_refused_and_cut(&b.finish_gz(), 1024, "overlapping sparse");

        // Segment extends past realsize.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/s", 100, &[(95, 10)], &[0u8; 10], false, false);
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse past realsize");

        // Segment offset + len u64 overflow in base-256.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_gnu(b"root/s", b'S', 10);
        write_base256_u64(&mut h[483..495], u64::MAX);
        write_base256_u64(&mut h[386..398], u64::MAX - 5);
        write_octal(&mut h[398..410], 10);
        set_checksum(&mut h);
        b.push_block(&h);
        b.push_padded(&[0u8; 10]);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse offset+len overflow");

        // Segment sum does not match stored size.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/s", 1000, &[(0, 5)], b"123456", false, false);
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse stored size mismatch");

        // Zero-length segment not at realsize.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/s", 1000, &[(500, 0)], b"", false, false);
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse zero-len mid-file");

        // isextended set after empty slot.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_gnu(b"root/s", b'S', 0);
        write_octal(&mut h[483..495], 100);
        h[482] = 1;
        set_checksum(&mut h);
        b.push_block(&h);
        b.push_block(&[0u8; 512]);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "sparse isextended after empty");

        // Invalid octal digit '8' in size.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_ustar(b"root/f", b'0', 0);
        h[124..136].copy_from_slice(b"00000000008\0");
        set_checksum(&mut h);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "invalid octal digit");

        // Negative base-256 in unsigned size field.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_ustar(b"root/f", b'0', 0);
        write_base256_i64(&mut h[124..136], -1);
        set_checksum(&mut h);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "negative base-256 size");

        // Base-256 uid > u32::MAX.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let mut h = make_ustar(b"root/f", b'0', 0);
        h[108..116].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0]);
        set_checksum(&mut h);
        b.push_block(&h);
        b.entries += 1;
        assert_refused_and_cut(&b.finish_gz(), 1024, "base-256 uid > u32::MAX");
    }

    #[test]
    fn pax_mtime_edge_cases_and_poisoned_reader() {
        assert_eq!(parse_pax_mtime(b"0").unwrap(), (0, 0));
        assert_eq!(parse_pax_mtime(b"-0.0").unwrap(), (0, 0));
        assert_eq!(parse_pax_mtime(b"-0.25").unwrap(), (-1, 750_000_000));
        assert_eq!(parse_pax_mtime(b"-1.000000000").unwrap(), (-1, 0));
        assert_eq!(parse_pax_mtime(b"-1.25").unwrap(), (-2, 750_000_000));
        assert_eq!(parse_pax_mtime(b"1700000000.5").unwrap(), (1_700_000_000, 500_000_000));
        assert_eq!(parse_pax_mtime(b"1700000000.123456789999").unwrap(), (1_700_000_000, 123_456_789));
        assert_eq!(parse_pax_mtime(b"-9223372036854775808").unwrap(), (i64::MIN, 0));
        assert!(parse_pax_mtime(b"-9223372036854775808.1").is_err());

        // Poisoned reader refuses all subsequent calls.
        let mut b = TarBuilder::with_default_manifest();
        b.push_file(b"root/no_parent", b"x");
        let gz = b.finish_gz();
        let mut reader = Reader::new(gz.as_slice(), 1024).unwrap();
        assert!(reader.next().is_err());
        assert!(reader.next().is_err());
        assert!(reader.read_data(&mut [0u8; 4]).is_err());
        assert!(reader.finish().is_err());
    }

    #[test]
    fn refuse_over_unpacked_byte_cap_and_premature_finish() {
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_file(b"root/a", &[b'a'; 100]);
        b.push_file(b"root/b", &[b'b'; 50]);
        let gz = b.finish_gz();

        // Exact cap passes.
        assert!(read_all(&gz, 150).is_ok());
        // One byte under cap fails.
        assert!(read_all(&gz, 149).is_err());

        // Sparse file uses stored size, not realsize, against the byte cap.
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        b.push_sparse(b"root/sp", 1_000_000, &[(500_000, 10)], b"0123456789", true, false);
        let sp_gz = b.finish_gz();
        assert!(read_all(&sp_gz, 10).is_ok());
        assert!(read_all(&sp_gz, 9).is_err());

        // finish() before next() returned None must fail.
        let reader = Reader::new(gz.as_slice(), 1024).unwrap();
        assert!(reader.finish().is_err());

        let mut reader = Reader::new(gz.as_slice(), 1024).unwrap();
        assert!(reader.next().unwrap().is_some());
        assert!(reader.finish().is_err());
    }

    #[test]
    fn refusal_escapes_hostile_names() {
        let mut b = TarBuilder::with_default_manifest();
        b.push_dir(b"root");
        let evil = b"bad/\x1b[31mred\n\r\t\"\xff\\";
        b.push_pax(&[(b"path", evil)]);
        b.push_file(b"root/p", b"");
        let err = read_all(&b.finish_gz(), 1024).unwrap_err();
        let msg = err.to_string();
        assert!(msg.is_ascii(), "refusal must be pure ASCII: {msg:?}");
        assert!(!msg.bytes().any(|b| b < 0x20 || b == 0x7f), "control char leaked: {msg:?}");
        assert!(msg.contains("\\x1B[31mred\\n\\r\\t\\\"\\xFF\\\\"), "unexpected escape: {msg}");
    }

    #[test]
    fn truncated_bundles_refused_at_every_offset() {
        // Test EVERY byte offset of the comprehensive good bundle (covers gzip header, manifest,
        // PAX, regular data, sparse extension blocks, end.json, zero blocks, gzip trailer).
        let good = build_full_good_bundle();
        for cut in 0..good.len() {
            assert!(
                read_all(&good[..cut], 1024 * 1024).is_err(),
                "expected refusal when good bundle cut at {cut}/{}",
                good.len()
            );
        }

        // Also cut several hostile/edge archives at dense offsets to ensure no panics or leaks.
        let mut bad_pax = TarBuilder::with_default_manifest();
        bad_pax.push_dir(b"root");
        bad_pax.push_pax(&[(b"atime", b"1700000000")]);
        bad_pax.push_file(b"root/f", b"payload");
        let bad_pax_gz = bad_pax.finish_gz();

        let mut bad_sparse = TarBuilder::with_default_manifest();
        bad_sparse.push_dir(b"root");
        bad_sparse.push_sparse(b"root/s", 1000, &[(500, 4), (100, 4)], b"12345678", false, false);
        let bad_sparse_gz = bad_sparse.finish_gz();

        for gz in [&bad_pax_gz, &bad_sparse_gz] {
            for cut in (0..=gz.len()).step_by(7) {
                assert!(read_all(&gz[..cut], 1024 * 1024).is_err());
            }
        }
    }

    #[test]
    fn path_table_scales_and_distinguishes_kinds() {
        let mut table = PathTable::new();
        for i in 0..5000u32 {
            let p = format!("root/dir/{i}");
            let kind = match i % 3 {
                0 => PathKind::Dir,
                1 => PathKind::File,
                _ => PathKind::Other,
            };
            let h = table.hash(p.as_bytes());
            assert!(table.insert(h, kind));
            assert!(!table.insert(h, kind)); // duplicate rejected
        }
        for i in 0..5000u32 {
            let p = format!("root/dir/{i}");
            let expected = match i % 3 {
                0 => PathKind::Dir,
                1 => PathKind::File,
                _ => PathKind::Other,
            };
            assert_eq!(table.get(table.hash(p.as_bytes())), Some(expected));
        }
        assert_eq!(table.get(table.hash(b"root/dir/missing")), None);
    }
}
