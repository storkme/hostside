//! One entry of a workspace bundle, as the reader gives it and the writer takes it
//! (docs/proposals/0018, §4). Paths and link targets are raw bytes: a file's name need not be
//! UTF-8.

/// What an entry is. The two trees hold no other kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `size` is the file's length; `data` the segments (offset, length) that hold bytes, in
    /// order, not touching or overlapping. A file with no holes has one, an empty file none.
    File { size: u64, data: Vec<(u64, u64)> },
    Dir,
    /// The target as it stands, never followed.
    Symlink(Vec<u8>),
    /// A path of the bundle (`root/…` or `work/…`), of an earlier `File` entry of the same tree.
    Hardlink(Vec<u8>),
    Fifo,
    /// The overlay's deletion marker, a character device 0:0; under `root/` alone.
    Whiteout,
}

/// One entry of the trees. `manifest.json` and `end.json` are the reader's and the writer's own
/// and never one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `root`, `work`, or below one of them; plain, with no `/` at its end.
    pub path: Vec<u8>,
    pub kind: Kind,
    /// The permission bits, setuid, setgid and sticky among them (`& 0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds since 1970, and the nanoseconds past them.
    pub mtime: (i64, u32),
    /// Names as the kernel gives them, values raw. Empty on a hard link: its first name has them.
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}
