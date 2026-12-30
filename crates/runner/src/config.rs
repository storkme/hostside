//! The runner's configuration (`/etc/hostside/runner.toml`): what it
//! takes, and what stops the start when it is wrong. `hostside-runner
//! --check-config [PATH]` runs [`Config::check`] and starts nothing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::os;

/// What a listener's path may be: the broker reads its own with the same rule.
#[path = "../../socket_path.rs"]
mod socket_path;

/// Check all directories used to resolve the configured path, including the ancestors of
/// intermediate symlink targets. A symlink is safe only within directories root controls.
fn check_state_path(path: &Path, problems: &mut Vec<String>) -> Option<(PathBuf, os::Stat)> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(path) => path,
        Err(e) => {
            problems.push(format!("state_dir: {}: {}", path.display(), path_error(&e)));
            return None;
        }
    };
    let state = match os::stat(&resolved) {
        Ok(st) if st.kind == os::Kind::Dir => st,
        Ok(_) => {
            problems.push(format!("state_dir: {} resolves to {} which is not a directory", path.display(), resolved.display()));
            return None;
        }
        Err(e) => {
            problems.push(format!("state_dir: {}: {}", resolved.display(), path_error(&e)));
            return None;
        }
    };
    // Walk every symlink target as written, not only the final canonical path: a link may
    // visit a writable directory before another link points back into a trusted tree.
    let mut directories = BTreeSet::new();
    let mut pending: VecDeque<_> = path.components().map(|c| c.as_os_str().to_os_string()).collect();
    let mut current = PathBuf::from("/");
    let mut links = 0;
    directories.insert(current.clone());
    while let Some(part) = pending.pop_front() {
        if part == "/" { current = PathBuf::from("/"); continue; }
        if part == "." { continue; }
        if part == ".." { current.pop(); continue; }
        let next = current.join(&part);
        let meta = match std::fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) => {
                problems.push(format!("state_dir: {}: {}", next.display(), path_error(&e)));
                return None;
            }
        };
        if meta.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                problems.push(format!("state_dir: {}: too many symlinks", path.display()));
                return None;
            }
            match std::fs::read_link(&next) {
                Ok(target) => {
                    if target.is_absolute() { current = PathBuf::from("/"); }
                    for item in target.components().rev() {
                        pending.push_front(item.as_os_str().to_os_string());
                    }
                }
                Err(e) => {
                    problems.push(format!("state_dir: {}: {}", next.display(), path_error(&e)));
                    return None;
                }
            }
        } else {
            current = next;
            directories.insert(current.clone());
        }
    }
    directories.extend(resolved.ancestors().map(Path::to_path_buf));
    for dir in directories {
        let st = match os::lstat(&dir) {
            Ok(st) => st,
            Err(e) => {
                problems.push(format!("state_dir: {}: {}", dir.display(), path_error(&e)));
                continue;
            }
        };
        if st.kind != os::Kind::Dir {
            problems.push(format!("state_dir: {} is not a directory", dir.display()));
            continue;
        }
        if st.uid != 0 {
            problems.push(format!("state_dir: {} is owned by uid {}, not root; run: chown {ROOT} {}", dir.display(), st.uid, dir.display()));
        }
        if dir == resolved {
            if st.mode & 0o077 != 0 {
                problems.push(format!(
                    "state_dir: {} must not be accessible by group or others (mode {:o}); run: chmod 0700 {}",
                    dir.display(),
                    st.mode,
                    dir.display()
                ));
            }
        } else if st.mode & 0o022 != 0 {
            problems.push(format!(
                "state_dir: {} is writable by group or others (mode {:o}); run: chmod go-w {}",
                dir.display(),
                st.mode,
                dir.display()
            ));
        }
    }
    Some((resolved, state))
}

/// Root and its group, as `chown` takes them.
const ROOT: &str = if cfg!(target_os = "macos") { "root:wheel" } else { "root:root" };

/// The most vCPUs `limits.vcpus_max` may be. hostsided's budgets may ask for
/// as many (`hostsided::config::MAX_VCPUS`); hostside-check's test holds the
/// two equal.
pub const VCPUS_MAX_CEILING: u32 = 16;

/// The most seconds `limits.max_lifetime_secs` may be: as milliseconds it is an `i64` where a
/// deadline is judged, and more read as a time below 0 there.
const MAX_LIFETIME_SECS: u64 = i64::MAX as u64 / 1000;

/// How long the check looks for accounts in the pools of uids: a directory service that does not
/// answer must not hold up a start.
const ACCOUNTS_WITHIN: Duration = Duration::from_secs(3);

/// The defaults of `[limits]`, as docs/runner.md lists them.
pub const DEFAULT_LIMITS: Limits = Limits {
    vcpus_max: 2,
    mem_mib_max: 2048,
    mem_budget_mib: 3584,
    vmm_overhead_mib: 128,
    proxy_mem_mib: 64,
    cap_front_mem_mib: 32,
    disk_mib_max: 16384,
    disks_max_bytes: 107_374_182_400,
    state_reserve_bytes: 10_737_418_240,
    max_lifetime_secs: Some(86_400),
    halt_grace_secs: 10,
    halt_ack_secs: 2,
    ready_timeout_secs: 30,
    console_keep_bytes: 1_048_576,
    consoles_kept_max_bytes: 268_435_456,
};

/// The default of `cap_front_sock` when `cap_service_uid` is set: the gateway's `[listen]
/// front_sock` (deploy/hostside-gateway.toml).
pub const DEFAULT_CAP_FRONT_SOCK: &str = "/run/hostside-gateway/front.sock";
/// The default of `cap_register_sock` when `cap_service_uid` is set: the gateway's `[listen]
/// register_sock`.
pub const DEFAULT_CAP_REGISTER_SOCK: &str = "/run/hostside-gateway/register.sock";
/// The default of `cap_front` when `cap_service_uid` is set: this file in the runner's directory:
/// the running `hostside-runner`'s (`/opt/hostside-runner/`, where deploy/ puts both), or the
/// directory a caller that is not the runner names ([`Config::load_and_check_beside`]).
pub const CAP_FRONT_FILE: &str = "hostside-gateway-front";
/// The default of `cap_uid_base` when `cap_service_uid` is set: where every example lays the
/// fronts' range, past the guests' (900000) and the proxies' (910000) (deploy/runner.toml,
/// docs/runner.md). A fixed number, not one counted from those two or from `slots`: the fronts'
/// uids stay where they are when `slots` changes. It gets the checks a given one does
/// ([`Config::check_filled`]).
pub const DEFAULT_CAP_UID_BASE: u32 = 920_000;

/// The directory of the running binary: where [`CAP_FRONT_FILE`] is looked for when the caller is
/// the runner itself.
fn running_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} is not in a directory", exe.display())))?;
    Ok(dir.to_path_buf())
}

/// The default of `cap_front`: [`CAP_FRONT_FILE`] in `runner_dir`, the runner's directory (the
/// running binary's, for the runner; a caller that is not the runner names the installed one).
fn default_cap_front(runner_dir: &io::Result<PathBuf>) -> io::Result<PathBuf> {
    match runner_dir {
        Ok(dir) => Ok(dir.join(CAP_FRONT_FILE)),
        Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
    }
}

/// A uid as the config gives it: a number, or a user's name (`"hostside-gateway"`). Either parses, and
/// nothing is looked up until [`Uid::resolve`] (the check, which every load runs), so a file
/// that names a user parses on any host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Uid {
    Number(u32),
    Name(String),
}

impl Uid {
    /// The uid: the number, or the uid of the user named (`no user named …` when there is none).
    pub fn resolve(&self) -> io::Result<u32> {
        self.resolve_with(&os::resolve_uid)
    }

    /// The uid, a name looked up by `user`: this host's users ([`Uid::resolve`]), or whatever a
    /// caller that is not on the host gives (`hostside-check --off-host`).
    pub fn resolve_with(&self, user: &dyn Fn(&str) -> io::Result<u32>) -> io::Result<u32> {
        match self {
            Uid::Number(n) => Ok(*n),
            Uid::Name(name) => user(name),
        }
    }
}

/// What a check does not ask of the machine it runs on (`hostside-check --off-host`): who the
/// users are, and what is at each path. `user` looks a name up (a number is itself, as
/// [`os::resolve_uid`] takes it); `unlooked` collects, in the order they were passed over,
/// the keys whose path was not looked at. The daemons never make one: their check asks all of it.
pub struct OffHost<'a> {
    pub user: &'a dyn Fn(&str) -> io::Result<u32>,
    pub unlooked: std::cell::RefCell<Vec<String>>,
}

impl OffHost<'_> {
    fn skip(&self, key: impl Into<String>) {
        self.unlooked.borrow_mut().push(key.into());
    }
}

/// An error of touching a path as the check does it, said with who reads the path in service when
/// the answer was "Permission denied": the runner's check ran as some user, and the runner reads
/// as root (deploy/hostside-runner.service has no `User=`; docs/runner.md, *Where it runs, and as
/// whom*). The one shape of that sentence: the gateway's and the checker's say it the same way.
pub fn path_error(e: &io::Error) -> String {
    access_error(e, "the runner (root)")
}

/// `e`, and for a "Permission denied" which uid tried and who reads it in service.
pub fn access_error(e: &io::Error, reader: &str) -> String {
    if e.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "{e}: this check ran as uid {}; in service {reader} reads it, so run the check as that user",
            os::euid()
        )
    } else {
        e.to_string()
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Uid::Number(n) => write!(f, "{n}"),
            Uid::Name(name) => f.write_str(name),
        }
    }
}

impl<'de> Deserialize<'de> for Uid {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Uid;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a uid: a number or a user's name")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Uid, E> {
                u32::try_from(v).map(Uid::Number).map_err(|_| E::custom(format!("{v} is not a uid: below 0 or over u32")))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Uid, E> {
                u32::try_from(v).map(Uid::Number).map_err(|_| E::custom(format!("{v} is over u32")))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Uid, E> {
                Ok(Uid::Name(v.to_owned()))
            }
        }
        d.deserialize_any(V)
    }
}

/// Where the config is when no flag says.
pub const DEFAULT_PATH: &str = "/etc/hostside/runner.toml";

/// A load and check with the sha256 of the bytes checked: the config, the report and the hash;
/// or every problem, and the hash when the file could be read.
pub type Hashed = Result<(Config, Vec<String>, String), (Vec<String>, Option<String>)>;

/// The sha256 of `bytes`, in lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
/// Where it was before the rename to hostside: not read, only looked for.
const OLD_DEFAULT_PATH: &str = "/etc/sandbox-broker/runner.toml";

/// What to add to the error for a config that is not there, when `path` is the default
/// and a file is still at the old one: without it an operator who has not moved the file
/// is told only that there is none.
pub fn old_default_note(path: &Path) -> String {
    old_default_note_with(path, |p| p.exists())
}

fn old_default_note_with(path: &Path, exists: impl Fn(&Path) -> bool) -> String {
    if path == Path::new(DEFAULT_PATH) && exists(Path::new(OLD_DEFAULT_PATH)) {
        format!(" ({OLD_DEFAULT_PATH} is there, and is not read: move it to {DEFAULT_PATH})")
    } else {
        String::new()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: Listen,
    /// `/var/lib/hostside-runner`: the records and disks (`vms/<id>/`), the jails (`jail/`).
    pub state_dir: PathBuf,
    #[cfg(target_os = "linux")]
    pub jailer: PathBuf,
    /// The Firecracker binary, at a file named `firecracker`: the jailer names the jail after it.
    #[cfg(target_os = "linux")]
    pub firecracker: PathBuf,
    /// `hostside-vm`, one process of which runs each guest: a Mac's place of the two above.
    #[cfg(target_os = "macos")]
    pub vm_helper: PathBuf,
    pub proxy: PathBuf,
    pub kernel: PathBuf,
    pub image: PathBuf,
    /// Slot `n`'s guest runs as uid and gid `vm_uid_base + n`.
    pub vm_uid_base: u32,
    /// Slot `n`'s proxy runs as uid and gid `proxy_uid_base + n`.
    pub proxy_uid_base: u32,
    /// Guests at once, at most.
    pub slots: u16,
    /// Beyond the interfaces' own prefixes, which are always refused: passed to the proxy as `--own`.
    #[serde(default)]
    pub own_addresses: Vec<String>,
    /// What each guest's proxy does with the first TLS record of a tunnel (HS-71): `enforce`
    /// (the default: the tunnel is refused unless the record is a TLS hello naming the granted
    /// name), `log` (the operator's opt-out: the bytes pass and such a record is counted as a
    /// warning) or `off` (no check). Passed to the proxy as `--tls-name-check`.
    #[serde(default)]
    pub tls_name_check: TlsNameCheck,
    /// Named read-only bundle images (`name = "/path/to/bundle.ext4"`), mounted at `/opt/bundle`.
    #[serde(default)]
    pub bundles: BTreeMap<String, PathBuf>,
    /// The capability front binary (`hostside-gateway-front`) when capabilities are on ([`Config::cap_service_uid`]):
    /// given, else [`CAP_FRONT_FILE`] in the runner's directory (the running `hostside-runner`'s).
    #[serde(default)]
    pub cap_front: Option<PathBuf>,
    /// Slot `n`'s `hostside-gateway-front` runs as uid and gid `cap_uid_base + n` when capabilities are on:
    /// given, else [`DEFAULT_CAP_UID_BASE`].
    #[serde(default)]
    pub cap_uid_base: Option<u32>,
    /// Host capability service front socket (`front.sock`), passed to `hostside-gateway-front --front`:
    /// given, else [`DEFAULT_CAP_FRONT_SOCK`].
    #[serde(default)]
    pub cap_front_sock: Option<PathBuf>,
    /// Host capability service registration socket (`register.sock`): given, else
    /// [`DEFAULT_CAP_REGISTER_SOCK`].
    #[serde(default)]
    pub cap_register_sock: Option<PathBuf>,
    /// The gateway's uid on `cap_register_sock` (`SO_PEERCRED`): a number or a user's name.
    /// Set alone it turns capabilities on; the other four `cap_*` keys are then optional
    /// (their defaults are filled in at a load), and without it they are refused.
    #[serde(default)]
    pub cap_service_uid: Option<Uid>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// `/run/hostside-runner/api.sock`.
    pub path: PathBuf,
    /// The broker's uid: a number or a user's name. Alone admitted.
    pub uid: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub vcpus_max: u32,
    pub mem_mib_max: u32,
    /// Guests are admitted while the sum, over every guest holding a slot, of `mem_mib +
    /// vmm_overhead_mib + proxy_mem_mib` stays within this: size it inside the unit's `MemoryMax`.
    pub mem_budget_mib: u32,
    /// Added to a guest's memory for what its jailer cgroup is admitted at: Firecracker's own
    /// footprint and the host's page cache for its disk. The cgroup's `memory.max` is 128 MiB above.
    pub vmm_overhead_mib: u32,
    /// The proxy cgroup's `memory.max`.
    pub proxy_mem_mib: u32,
    /// The `hostside-gateway-front` cgroup's `memory.max` when capabilities are enabled.
    pub cap_front_mem_mib: u32,
    pub disk_mib_max: u32,
    /// The sum of every guest's disk size, running or stopped.
    pub disks_max_bytes: u64,
    /// A create is refused while the state filesystem has less free.
    pub state_reserve_bytes: u64,
    /// No deadline further than this from a session's start (a create's or a start's): a
    /// backstop on one session, extends included. No smaller than the broker's largest
    /// `timeout_max_ms`. `"none"` (None): no maximum, and a session may have no deadline at all.
    #[serde(with = "none_or_secs")]
    pub max_lifetime_secs: Option<u64>,
    pub halt_grace_secs: u64,
    pub halt_ack_secs: u64,
    pub ready_timeout_secs: u64,
    /// The last of the console that is kept, in bytes.
    pub console_keep_bytes: usize,
    /// The most the consoles of deleted guests hold together, in bytes (`kept.rs`): past it
    /// the oldest kept go first. 0 keeps none.
    pub consoles_kept_max_bytes: u64,
}

/// `max_lifetime_secs`: a number of seconds, or the word `"none"` for no maximum.
mod none_or_secs {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_u64(*n),
            None => s.serialize_str("none"),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Secs(u64),
            Word(String),
        }
        match Wire::deserialize(d) {
            Ok(Wire::Secs(n)) => Ok(Some(n)),
            Ok(Wire::Word(w)) if w == "none" => Ok(None),
            _ => Err(serde::de::Error::custom("a number of seconds, or \"none\" for no maximum")),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        DEFAULT_LIMITS
    }
}

impl Limits {
    pub fn halt_grace(&self) -> Duration {
        Duration::from_secs(self.halt_grace_secs)
    }
    pub fn halt_ack(&self) -> Duration {
        Duration::from_secs(self.halt_ack_secs)
    }
    pub fn ready_timeout(&self) -> Duration {
        Duration::from_secs(self.ready_timeout_secs)
    }

    /// What to say when `disks_max_bytes` and `state_reserve_bytes` together are more than a
    /// state filesystem of `total` bytes holds. The disks are sparse and admitted by their
    /// sizes, and the reserve is asked only at a create and a growth: over a filesystem smaller
    /// than the two, guests writing their own admitted disks can fill it.
    /// A pool of kept consoles with room, but less than one guest's console and its entry: a
    /// deleted guest's console that the guest filled is dropped as soon as it is kept (0 keeps
    /// none, as meant).
    pub fn pool_under_one_console(&self) -> Option<String> {
        let keep = self.console_keep_bytes as u64;
        let one = keep + crate::kept::ENTRY_BYTES;
        (self.consoles_kept_max_bytes > 0 && self.consoles_kept_max_bytes < one).then(|| {
            format!(
                "limits.consoles_kept_max_bytes ({}) is less than one kept console, limits.console_keep_bytes ({keep}) and {} for its entry: a deleted guest's console that reached its keep does not fit the pool, and is dropped as soon as it is kept",
                self.consoles_kept_max_bytes,
                crate::kept::ENTRY_BYTES
            )
        })
    }

    pub fn over_filesystem(&self, total: u64) -> Option<String> {
        let wanted = self.disks_max_bytes.saturating_add(self.state_reserve_bytes);
        (wanted > total).then(|| {
            format!(
                "limits.disks_max_bytes ({}) and limits.state_reserve_bytes ({}) are {wanted} bytes together, more than the state filesystem holds ({total} bytes): guests writing the disks they were admitted with can fill it; lower disks_max_bytes or give the state directory a larger filesystem",
                self.disks_max_bytes, self.state_reserve_bytes
            )
        })
    }
}

/// What slot `n` is: the uid and gid of its guest, of its proxy, its optional cap-front, and its vsock CID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub n: u16,
    pub vm_uid: u32,
    pub proxy_uid: u32,
    pub cap_uid: Option<u32>,
    pub cid: u32,
}

/// One of the runner's pools of ids: slot `n` runs as uid and gid `base + n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    /// The key that gives its base.
    pub key: &'static str,
    /// What runs as its ids: `guests`.
    pub what: &'static str,
    pub base: u32,
    pub slots: u16,
}

impl Pool {
    /// One past its last id.
    pub fn end(&self) -> u64 {
        u64::from(self.base) + u64::from(self.slots)
    }

    pub fn holds(&self, uid: u32) -> bool {
        (u64::from(self.base)..self.end()).contains(&u64::from(uid))
    }
}

/// The accounts that have a uid of `pools`, as `account` finds them, and how many uids it was not
/// known of `within` the time. Asked uid by uid, which a directory service that does not list
/// its users still answers; on a thread, as a lookup that hangs cannot be broken off.
fn accounts_in(
    pools: &[Pool],
    within: Duration,
    account: impl Fn(u32) -> io::Result<Option<String>> + Send + 'static,
) -> (Vec<(Pool, u32, String)>, usize) {
    let slots = pools.iter().map(|p| p.slots).max().unwrap_or(0);
    // The first slot of every pool first: those are the uids most used.
    let asked: Vec<(Pool, u32)> = (0..slots).flat_map(|n| pools.iter().filter(move |p| n < p.slots).map(move |p| (*p, p.base + u32::from(n)))).collect();
    let until = std::time::Instant::now() + within;
    let (tx, rx) = std::sync::mpsc::channel();
    let uids: Vec<u32> = asked.iter().map(|(_, uid)| *uid).collect();
    let thread = std::thread::spawn(move || {
        for uid in uids {
            if tx.send(account(uid)).is_err() {
                return;
            }
        }
    });
    let (mut found, mut unknown) = (Vec::new(), 0);
    for (i, (pool, uid)) in asked.iter().enumerate() {
        match rx.recv_timeout(until.saturating_duration_since(std::time::Instant::now())) {
            Ok(Ok(Some(name))) => found.push((*pool, *uid, name)),
            Ok(Ok(None)) => {}
            Ok(Err(_)) => unknown += 1,
            // The thread is left to its lookup, and ends with it.
            Err(_) => return (found, unknown + asked.len() - i),
        }
    }
    let _ = thread.join();
    (found, unknown)
}

/// The name of the account that has `uid` on this host, if one does.
fn account_of(uid: u32) -> io::Result<Option<String>> {
    let mut buf = vec![0u8; 4096];
    loop {
        let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pw`, `buf` (by its own length) and `out` outlive the call. It returns 0 with
        // `out` null, or with `out` at `pw`, filled in, whose `pw_name` is a string in `buf` that
        // ends in NUL; it is read here, before `buf` changes.
        let (r, name) = unsafe {
            let r = libc::getpwuid_r(uid, pw.as_mut_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out);
            (r, (r == 0 && !out.is_null()).then(|| std::ffi::CStr::from_ptr((*out).pw_name).to_string_lossy().into_owned()))
        };
        match r {
            libc::ERANGE if buf.len() < 1 << 20 => buf.resize(buf.len() * 4, 0),
            // The last two: some libraries say "none" so.
            0 | libc::ENOENT | libc::ESRCH => return Ok(name),
            r => return Err(io::Error::from_raw_os_error(r)),
        }
    }
}

impl Config {
    /// The runner's pools of ids: the guests', the proxies' and, with capabilities on, the fronts'.
    pub fn pools(&self) -> Vec<Pool> {
        let pool = |key, what, base| Pool { key, what, base, slots: self.slots };
        let mut out = vec![pool("vm_uid_base", "guests", self.vm_uid_base), pool("proxy_uid_base", "proxies", self.proxy_uid_base)];
        if self.cap_service_uid.is_some() {
            out.push(pool("cap_uid_base", "fronts", self.cap_uid_base.unwrap_or(DEFAULT_CAP_UID_BASE)));
        }
        out
    }

    /// No uid of the pools is a service's of this file, or an account's of this host: a guest that
    /// broke out of its machine would be that user, and on a Mac a starting runner ends every
    /// process of each slot's uid.
    fn check_pools(&self, defaulted: &[&str], off: Option<&OffHost>, problems: &mut Vec<String>, report: &mut Vec<String>) {
        let pools = self.pools();
        let user = off.map_or(&os::resolve_uid as &dyn Fn(&str) -> io::Result<u32>, |off| off.user);
        // One that does not resolve is said where the uid itself is judged.
        let services = [
            ("listen.uid", user(&self.listen.uid).ok()),
            ("cap_service_uid", self.cap_service_uid.as_ref().and_then(|uid| uid.resolve_with(user).ok())),
        ];
        // The key may not be in the operator's file.
        let instead = |pool: &Pool| if defaulted.contains(&pool.key) {
            format!("{} is the default: set {} to `slots` uids that nobody has", pool.base, pool.key)
        } else {
            "choose `slots` uids that nobody has".to_string()
        };
        let mut said = BTreeSet::new();
        for (key, uid) in services.into_iter().filter_map(|(key, uid)| Some((key, uid?))) {
            for pool in pools.iter().filter(|pool| pool.holds(uid)) {
                said.insert(uid);
                problems.push(format!(
                    "{}: its uids [{}, {}) hold {uid}, which is {key}: {} would run as that service; {}",
                    pool.key, pool.base, pool.end(), pool.what, instead(pool)
                ));
            }
        }
        if off.is_some() {
            return;
        }
        let (found, unknown) = accounts_in(&pools, ACCOUNTS_WITHIN, account_of);
        for pool in &pools {
            let mut of_pool = found.iter().filter(|(p, uid, _)| p == pool && !said.contains(uid));
            let Some((_, uid, name)) = of_pool.next() else { continue };
            let more = match of_pool.count() {
                0 => String::new(),
                n => format!(" (and {n} more of them are accounts)"),
            };
            problems.push(format!(
                "{}: its uids [{}, {}) hold {uid}, the account {name:?} of this host{more}: {} would run as that user; {}",
                pool.key, pool.base, pool.end(), pool.what, instead(pool)
            ));
        }
        if unknown > 0 {
            report.push(format!(
                "warning: {}: {unknown} of their uids could not be looked up within {} s, so whether an account of this host has one is not known",
                pools.iter().map(|p| p.key).collect::<Vec<_>>().join(", "),
                ACCOUNTS_WITHIN.as_secs()
            ));
        }
    }

    pub fn slot(&self, n: u16) -> Slot {
        Slot {
            n,
            vm_uid: self.vm_uid_base + n as u32,
            proxy_uid: self.proxy_uid_base + n as u32,
            cap_uid: self.cap_uid_base.map(|b| b + n as u32),
            cid: 3 + n as u32,
        }
    }

    /// A configuration for the tests: real paths are never touched, so they are dummies; the
    /// limits are as given, except that a state reserve left at the default (10 GiB) is
    /// 1 byte: a test that creates a guest would otherwise pass or fail by how full the machine
    /// running it is. A test that sets its own reserve keeps it.
    pub fn for_tests(state_dir: PathBuf, listen_path: PathBuf, mut limits: Limits) -> Config {
        if limits.state_reserve_bytes == Limits::default().state_reserve_bytes {
            limits.state_reserve_bytes = 1;
        }
        Config {
            listen: Listen { path: listen_path, uid: "0".into() },
            state_dir,
            #[cfg(target_os = "linux")]
            jailer: "/nonexistent/jailer".into(),
            #[cfg(target_os = "linux")]
            firecracker: "/nonexistent/firecracker".into(),
            #[cfg(target_os = "macos")]
            vm_helper: "/nonexistent/hostside-vm".into(),
            proxy: "/nonexistent/hostside-proxy".into(),
            kernel: "/nonexistent/vmlinux".into(),
            image: "/nonexistent/sandbox-base.ext4".into(),
            vm_uid_base: 900000,
            proxy_uid_base: 910000,
            slots: 2,
            own_addresses: vec![],
            tls_name_check: TlsNameCheck::default(),
            bundles: BTreeMap::new(),
            cap_front: None,
            cap_uid_base: None,
            cap_front_sock: None,
            cap_register_sock: None,
            cap_service_uid: None,
            limits,
        }
    }

    /// What a valid configuration still wants an operator to see: said by `--check-config`
    /// (`warning: …`) and logged at every start. Nothing here stops a start.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Ok(total) = os::statfs_total(&self.state_dir) {
            warnings.extend(self.limits.over_filesystem(total));
        }
        warnings.extend(self.limits.pool_under_one_console());
        warnings
    }

    /// Parses the file, gives the `cap_*` keys that have a default theirs when `cap_service_uid`
    /// is set ([`Config::fill_cap_defaults`]), then checks everything that can be checked
    /// without starting: values, paths, the image and the state directory on one filesystem,
    /// the uids the broker and the gateway will come from, and the owners of the files a
    /// guest's jail is built from. Every problem is a line; the first is the error, the rest
    /// are said too. `cap_front`'s default is looked for beside the running binary, which is the
    /// runner's own directory when this is the runner; a caller that is another program uses
    /// [`Config::load_and_check_beside`].
    pub fn load_and_check(path: &Path) -> Result<(Config, Vec<String>), Vec<String>> {
        Self::load_and_check_in(path, &running_dir())
    }

    /// [`Config::load_and_check`] for a caller that is not the runner (`hostside-check`): the
    /// default of `cap_front` is `hostside-gateway-front` in `runner_dir`, the installed
    /// runner's directory, not the caller's own.
    pub fn load_and_check_beside(path: &Path, runner_dir: &Path) -> Result<(Config, Vec<String>), Vec<String>> {
        Self::load_and_check_in(path, &Ok(runner_dir.to_path_buf()))
    }

    /// [`Config::load_and_check_beside`] on a machine that is not the runner's
    /// (`hostside-check --off-host`): every rule inside the file holds as it does there, and what
    /// only the host can answer (the users, and what is at each path) is not asked: `off` says
    /// how, and collects what was passed over.
    pub fn load_and_check_off_host(path: &Path, runner_dir: &Path, off: &OffHost) -> Result<(Config, Vec<String>), Vec<String>> {
        Self::load_and_check_with(path, &Ok(runner_dir.to_path_buf()), Some(off))
    }

    fn load_and_check_in(path: &Path, runner_dir: &io::Result<PathBuf>) -> Result<(Config, Vec<String>), Vec<String>> {
        Self::load_and_check_with(path, runner_dir, None)
    }

    fn load_and_check_with(
        path: &Path,
        runner_dir: &io::Result<PathBuf>,
        off: Option<&OffHost>,
    ) -> Result<(Config, Vec<String>), Vec<String>> {
        Self::load_hashed_with(path, runner_dir, off).map(|(cfg, report, _)| (cfg, report)).map_err(|(problems, _)| problems)
    }

    /// [`Config::load_and_check`], and the sha256 of the very bytes it checked. A reload
    /// matches the runner's answer to the file by it. A refusal carries the hash too, when
    /// the file could be read.
    pub fn load_and_check_hashed(path: &Path) -> Hashed {
        Self::load_hashed_with(path, &running_dir(), None)
    }

    fn load_hashed_with(
        path: &Path,
        runner_dir: &io::Result<PathBuf>,
        off: Option<&OffHost>,
    ) -> Hashed {
        let read = |e: io::Error| {
            let note = if e.kind() == io::ErrorKind::NotFound { old_default_note(path) } else { String::new() };
            vec![format!("{}: {e}{note}", path.display())]
        };
        let bytes = std::fs::read(path).map_err(|e| (read(e), None))?;
        let sha = sha256_hex(&bytes);
        let text = String::from_utf8(bytes).map_err(|_| (read(io::Error::new(io::ErrorKind::InvalidData, "stream did not contain valid UTF-8")), Some(sha.clone())))?;
        let mut cfg: Config = toml::from_str(&text).map_err(|e| (vec![format!("{path:?}: {e}")], Some(sha.clone())))?;
        let defaulted = cfg.fill_cap_defaults(runner_dir);
        let report = cfg.check_filled(&defaulted, runner_dir, off).map_err(|p| (p, Some(sha.clone())))?;
        Ok((cfg, report, sha))
    }

    /// The keys that differ from `new` and are read only at the start: one line each, which a
    /// reload refuses with. Every key is named here, with no `..`: a key added to `Config` does
    /// not compile until it is put among these or among the live ones ([`Config::live_changes`]).
    pub fn restart_keys_changed(&self, new: &Config) -> Vec<String> {
        let Config {
            listen,
            state_dir,
            #[cfg(target_os = "linux")]
            jailer,
            #[cfg(target_os = "linux")]
            firecracker,
            #[cfg(target_os = "macos")]
            vm_helper,
            proxy,
            kernel,
            image,
            vm_uid_base,
            proxy_uid_base,
            slots: _,
            own_addresses,
            tls_name_check,
            bundles,
            cap_front,
            cap_uid_base,
            cap_front_sock,
            cap_register_sock,
            cap_service_uid,
            limits: _,
        } = self;
        let mut out = Vec::new();
        let mut differs = |changed: bool, key: &str, why: &str| {
            if changed {
                out.push(format!("{key}: changed, needs a restart ({why}); a restart ends every guest"));
            }
        };
        differs(listen.path != new.listen.path, "listen.path", "the socket is bound once, at the start");
        differs(listen.uid != new.listen.uid, "listen.uid", "the broker's uid is taken once, at the start");
        differs(*state_dir != new.state_dir, "state_dir", "every guest's record, disk and jail are under it");
        #[cfg(target_os = "linux")]
        differs(*jailer != new.jailer, "jailer", "the launcher is made once, at the start");
        #[cfg(target_os = "linux")]
        differs(*firecracker != new.firecracker, "firecracker", "the launcher is made once, at the start");
        #[cfg(target_os = "macos")]
        differs(*vm_helper != new.vm_helper, "vm_helper", "the launcher is made once, at the start");
        differs(*proxy != new.proxy, "proxy", "the launcher is made once, at the start");
        differs(*kernel != new.kernel, "kernel", "the launcher is made once, at the start");
        differs(*image != new.image, "image", "its hash is kept from the start, and the broker compares it");
        differs(*vm_uid_base != new.vm_uid_base, "vm_uid_base", "running guests run as its uids");
        differs(*proxy_uid_base != new.proxy_uid_base, "proxy_uid_base", "running proxies run as its uids");
        differs(*own_addresses != new.own_addresses, "own_addresses", "each guest's proxy was given it at its boot");
        differs(*tls_name_check != new.tls_name_check, "tls_name_check", "each guest's proxy was given it at its boot");
        differs(*bundles != new.bundles, "bundles", "they are checked once, at the start");
        differs(*cap_front != new.cap_front, "cap_front", "capabilities are set up once, at the start");
        differs(*cap_uid_base != new.cap_uid_base, "cap_uid_base", "running fronts run as its uids");
        differs(*cap_front_sock != new.cap_front_sock, "cap_front_sock", "capabilities are set up once, at the start");
        differs(*cap_register_sock != new.cap_register_sock, "cap_register_sock", "capabilities are set up once, at the start");
        differs(*cap_service_uid != new.cap_service_uid, "cap_service_uid", "capabilities are set up once, at the start");
        out
    }

    /// The live keys that differ from `new`, one line each: `limits.mem_budget_mib: 20480 -> 40960`.
    /// Every limit is named, with no `..`, as in [`Config::restart_keys_changed`].
    pub fn live_changes(&self, new: &Config) -> Vec<String> {
        let Limits {
            vcpus_max,
            mem_mib_max,
            mem_budget_mib,
            vmm_overhead_mib,
            proxy_mem_mib,
            cap_front_mem_mib,
            disk_mib_max,
            disks_max_bytes,
            state_reserve_bytes,
            max_lifetime_secs,
            halt_grace_secs,
            halt_ack_secs,
            ready_timeout_secs,
            console_keep_bytes,
            consoles_kept_max_bytes,
        } = self.limits;
        let n = &new.limits;
        let mut out = Vec::new();
        if self.slots != new.slots {
            out.push(format!("slots: {} -> {}", self.slots, new.slots));
        }
        let mut was = |key: &str, old: String, new: String| {
            if old != new {
                out.push(format!("limits.{key}: {old} -> {new}"));
            }
        };
        let word = |v: Option<u64>| v.map_or_else(|| "none".to_string(), |n| n.to_string());
        was("vcpus_max", vcpus_max.to_string(), n.vcpus_max.to_string());
        was("mem_mib_max", mem_mib_max.to_string(), n.mem_mib_max.to_string());
        was("mem_budget_mib", mem_budget_mib.to_string(), n.mem_budget_mib.to_string());
        was("vmm_overhead_mib", vmm_overhead_mib.to_string(), n.vmm_overhead_mib.to_string());
        was("proxy_mem_mib", proxy_mem_mib.to_string(), n.proxy_mem_mib.to_string());
        was("cap_front_mem_mib", cap_front_mem_mib.to_string(), n.cap_front_mem_mib.to_string());
        was("disk_mib_max", disk_mib_max.to_string(), n.disk_mib_max.to_string());
        was("disks_max_bytes", disks_max_bytes.to_string(), n.disks_max_bytes.to_string());
        was("state_reserve_bytes", state_reserve_bytes.to_string(), n.state_reserve_bytes.to_string());
        was("max_lifetime_secs", word(max_lifetime_secs), word(n.max_lifetime_secs));
        was("halt_grace_secs", halt_grace_secs.to_string(), n.halt_grace_secs.to_string());
        was("halt_ack_secs", halt_ack_secs.to_string(), n.halt_ack_secs.to_string());
        was("ready_timeout_secs", ready_timeout_secs.to_string(), n.ready_timeout_secs.to_string());
        was("console_keep_bytes", console_keep_bytes.to_string(), n.console_keep_bytes.to_string());
        was("consoles_kept_max_bytes", consoles_kept_max_bytes.to_string(), n.consoles_kept_max_bytes.to_string());
        out
    }

    /// This config with `new`'s live keys: the limits and `slots`. Every other key stays the
    /// one the runner started with.
    pub fn with_live_of(&self, new: &Config) -> Config {
        Config { limits: new.limits, slots: new.slots, ..self.clone() }
    }

    /// The check, over a copy of this config whose capability defaults are filled in (as a load
    /// does before it): what is in force is what is checked and said.
    pub fn check(&self) -> Result<Vec<String>, Vec<String>> {
        let mut filled = self.clone();
        let dir = running_dir();
        let defaulted = filled.fill_cap_defaults(&dir);
        filled.check_filled(&defaulted, &dir, None)
    }

    /// Gives the other four `cap_*` keys theirs by default when `cap_service_uid` is set and they
    /// are not, and says which it filled (`--check-config` marks them `default`): `cap_uid_base`
    /// to [`DEFAULT_CAP_UID_BASE`], the two sockets to the gateway's, and `cap_front` to
    /// [`CAP_FRONT_FILE`] in `runner_dir`, the runner's directory, which is not to be had
    /// without that directory and is then left and refused by [`Config::check_filled`]. Nothing is
    /// filled when capabilities are off.
    fn fill_cap_defaults(&mut self, runner_dir: &io::Result<PathBuf>) -> Vec<&'static str> {
        let mut defaulted = Vec::new();
        if self.cap_service_uid.is_none() {
            return defaulted;
        }
        if self.cap_uid_base.is_none() {
            self.cap_uid_base = Some(DEFAULT_CAP_UID_BASE);
            defaulted.push("cap_uid_base");
        }
        if self.cap_front_sock.is_none() {
            self.cap_front_sock = Some(PathBuf::from(DEFAULT_CAP_FRONT_SOCK));
            defaulted.push("cap_front_sock");
        }
        if self.cap_register_sock.is_none() {
            self.cap_register_sock = Some(PathBuf::from(DEFAULT_CAP_REGISTER_SOCK));
            defaulted.push("cap_register_sock");
        }
        if self.cap_front.is_none() {
            if let Ok(path) = default_cap_front(runner_dir) {
                self.cap_front = Some(path);
                defaulted.push("cap_front");
            }
        }
        defaulted
    }

    /// The gateway's uid on `cap_register_sock`, resolved: what the check at the load found for
    /// a name, a moment before a start (so this cannot fail past it). `None` when capabilities
    /// are off.
    pub fn gateway_uid(&self) -> Option<u32> {
        self.cap_service_uid.as_ref().map(|uid| uid.resolve().expect("cap_service_uid: resolved by the check at the load"))
    }

    /// What `--check-config` says of capabilities: `off`, or `on` and each of the five `cap_*`
    /// settings in force, marked `given` or `default`. `Err` names a user the host has not.
    #[cfg(test)]
    fn cap_report(&self, defaulted: &[&'static str]) -> Result<Vec<String>, String> {
        self.cap_report_off(defaulted, None)
    }

    /// [`Config::cap_report`], the user looked up as `off` says when it is given.
    fn cap_report_off(&self, defaulted: &[&'static str], off: Option<&OffHost>) -> Result<Vec<String>, String> {
        let mark = |key: &'static str| if defaulted.contains(&key) { "default" } else { "given" };
        let Some(uid) = &self.cap_service_uid else {
            return Ok(vec!["capabilities: off".into()]);
        };
        let resolved = match off {
            Some(off) => uid.resolve_with(off.user),
            None => uid.resolve(),
        }
        .map_err(|e| format!("cap_service_uid: {uid}: {e}"))?;
        Ok(vec![
            "capabilities: on".into(),
            match uid {
                Uid::Number(_) => format!("cap_service_uid: {uid} ({})", mark("cap_service_uid")),
                Uid::Name(_) => format!("cap_service_uid: {uid} is uid {resolved} ({})", mark("cap_service_uid")),
            },
            format!("cap_front: {} ({})", self.cap_front.as_ref().expect("checked: given or by default").display(), mark("cap_front")),
            format!("cap_uid_base: {} ({})", self.cap_uid_base.expect("checked: given or by default"), mark("cap_uid_base")),
            format!("cap_front_sock: {} ({})", self.cap_front_sock.as_ref().expect("checked: given or by default").display(), mark("cap_front_sock")),
            format!("cap_register_sock: {} ({})", self.cap_register_sock.as_ref().expect("checked: given or by default").display(), mark("cap_register_sock")),
        ])
    }

    /// The check, over a config whose capability defaults are filled in (`defaulted` says which
    /// were). [`Config::check`] and [`Config::load_and_check`] are the way in.
    fn check_filled(&self, defaulted: &[&'static str], runner_dir: &io::Result<PathBuf>, off: Option<&OffHost>) -> Result<Vec<String>, Vec<String>> {
        let mut problems = Vec::new();
        let mut report = Vec::new();
        let lim = &self.limits;
        if self.slots == 0 || self.slots > 1024 {
            problems.push(format!("slots: {} (1 to 1024)", self.slots));
        }
        if self.vm_uid_base == 0 || self.proxy_uid_base == 0 {
            problems.push("vm_uid_base and proxy_uid_base: neither may be 0 (root)".into());
        }
        let (a, b, n) = (self.vm_uid_base as u64, self.proxy_uid_base as u64, self.slots as u64);
        if a.max(b) - a.min(b) < n {
            problems.push("vm_uid_base and proxy_uid_base: the two ranges of slots overlap".into());
        }
        for (key, base) in [("vm_uid_base", a), ("proxy_uid_base", b)] {
            if base + n > u32::MAX as u64 {
                problems.push(format!("{key}: the range of slots runs past u32"));
            }
        }
        // Capabilities: `cap_service_uid` alone turns them on. The other four are then optional
        // (their defaults are filled in before this, and the report marks them; a default
        // `cap_uid_base` gets the checks below, and a failed one's line says it is the default);
        // without it they are refused, whichever and however many are set.
        let on = self.cap_service_uid.is_some();
        let others: Vec<&str> = [
            ("cap_front", self.cap_front.is_some()),
            ("cap_uid_base", self.cap_uid_base.is_some()),
            ("cap_front_sock", self.cap_front_sock.is_some()),
            ("cap_register_sock", self.cap_register_sock.is_some()),
        ]
        .into_iter()
        .filter(|(_, set)| *set)
        .map(|(key, _)| key)
        .collect();
        if !on && !others.is_empty() {
            let list = others.join(", ");
            problems.push(format!(
                "{list}: set without cap_service_uid, which alone turns capabilities on (the gateway's uid: a number or a user's name); set it too, or omit {list}"
            ));
        }
        if on {
            if self.cap_front.is_none() {
                let why = default_cap_front(runner_dir).err().map(|e| e.to_string()).unwrap_or_else(|| "not filled".into());
                problems.push(format!(
                    "cap_front: not set, and its default (`{CAP_FRONT_FILE}` in the runner's directory) is not to be had: {why}"
                ));
            }
            if let Some(cap_base) = self.cap_uid_base {
                // The default gets the same checks; one it fails says so, and names the way out.
                let by_default = defaulted.contains(&"cap_uid_base");
                let said = |what: &str| {
                    if by_default {
                        format!("{what} ({DEFAULT_CAP_UID_BASE} is the default: set cap_uid_base to `slots` uids that overlap neither the guests' nor the proxies', and not 0)")
                    } else {
                        what.to_string()
                    }
                };
                if cap_base == 0 {
                    problems.push(said("cap_uid_base: may not be 0 (root)"));
                }
                let c = cap_base as u64;
                if c + n > u32::MAX as u64 {
                    problems.push(said("cap_uid_base: the range of slots runs past u32"));
                }
                if a.max(c) - a.min(c) < n {
                    problems.push(said("cap_uid_base and vm_uid_base: the two ranges of slots overlap"));
                }
                if b.max(c) - b.min(c) < n {
                    problems.push(said("cap_uid_base and proxy_uid_base: the two ranges of slots overlap"));
                }
            }
            for (name, path) in [
                ("cap_front", &self.cap_front),
                ("cap_front_sock", &self.cap_front_sock),
                ("cap_register_sock", &self.cap_register_sock),
            ]
            .into_iter()
            .filter_map(|(name, path)| path.as_ref().map(|path| (name, path)))
            {
                if !path.is_absolute() {
                    problems.push(format!("{name}: {} is not an absolute path", path.display()));
                }
                if let Some(why) = socket_path::too_long(path).filter(|_| name != "cap_front") {
                    problems.push(format!("{name}: {why}"));
                }
            }
        }
        if lim.vcpus_max == 0 || lim.vcpus_max > VCPUS_MAX_CEILING {
            problems.push(format!("limits.vcpus_max: {} (1 to {VCPUS_MAX_CEILING})", lim.vcpus_max));
        }
        if lim.mem_mib_max == 0 || lim.mem_mib_max > 1_048_576 {
            problems.push("limits.mem_mib_max: 1 to 1048576".into());
        }
        if lim.vmm_overhead_mib == 0 {
            problems.push("limits.vmm_overhead_mib: not 0".into());
        }
        if lim.proxy_mem_mib == 0 {
            problems.push("limits.proxy_mem_mib: not 0".into());
        }
        if lim.cap_front_mem_mib == 0 {
            problems.push("limits.cap_front_mem_mib: not 0".into());
        }
        let cap_mem = if self.cap_front.is_some() { lim.cap_front_mem_mib as u64 } else { 0 };
        let one_guest = lim.mem_mib_max as u64 + lim.vmm_overhead_mib as u64 + lim.proxy_mem_mib as u64 + cap_mem;
        if (lim.mem_budget_mib as u64) < one_guest {
            problems.push(format!(
                "limits.mem_budget_mib: {} is less than one guest of mem_mib_max ({} + {} + {} + {} = {one_guest} MiB)",
                lim.mem_budget_mib, lim.mem_mib_max, lim.vmm_overhead_mib, lim.proxy_mem_mib, cap_mem
            ));
        }
        if lim.disk_mib_max == 0 || lim.disk_mib_max as u64 > 16 * 1024 * 1024 {
            problems.push("limits.disk_mib_max: 1 to 16777216".into());
        }
        if lim.disks_max_bytes < 1 << 20 {
            problems.push(format!("limits.disks_max_bytes: {} is less than the smallest disk, 1 MiB (1048576): it is in bytes, and every create would be refused", lim.disks_max_bytes));
        }
        if lim.state_reserve_bytes == 0 {
            problems.push("limits.state_reserve_bytes: not 0".into());
        }
        for (name, v) in [
            ("max_lifetime_secs", lim.max_lifetime_secs.unwrap_or(1)),
            ("halt_grace_secs", lim.halt_grace_secs),
            ("halt_ack_secs", lim.halt_ack_secs),
            ("ready_timeout_secs", lim.ready_timeout_secs),
        ] {
            if v == 0 {
                problems.push(format!("limits.{name}: not 0"));
            }
        }
        if lim.max_lifetime_secs.is_some_and(|n| n > MAX_LIFETIME_SECS) {
            problems.push(format!("limits.max_lifetime_secs: at most {MAX_LIFETIME_SECS}"));
        }
        if lim.console_keep_bytes < 4096 {
            problems.push("limits.console_keep_bytes: at least 4096".into());
        }
        for p in &self.own_addresses {
            if !valid_prefix(p) {
                problems.push(format!("own_addresses: {p:?} is not a prefix like 10.0.0.0/8"));
            }
        }
        for (name, path) in self.vmm_programs().into_iter().chain([
            ("proxy", &self.proxy),
            ("kernel", &self.kernel),
            ("image", &self.image),
            ("state_dir", &self.state_dir),
            ("listen.path", &self.listen.path),
        ]) {
            if !path.is_absolute() {
                problems.push(format!("{name}: {} is not an absolute path", path.display()));
            }
        }
        if let Some(why) = socket_path::fault(&self.listen.path).filter(|_| self.listen.path.is_absolute()) {
            problems.push(format!("listen.path: {why}"));
        }
        for (name, path) in &self.bundles {
            if !crate::id::valid_id(name) {
                problems.push(format!("bundles.{name}: id must match ^[a-z0-9][a-z0-9-]{{0,39}}$"));
            }
            if !path.is_absolute() {
                problems.push(format!("bundles.{name}: {} is not an absolute path", path.display()));
            }
        }
        if problems.is_empty() {
            match off {
                Some(off) => self.check_files_off_host(off, &mut problems, &mut report),
                None => self.check_files(defaulted, &mut problems, &mut report),
            }
            self.check_pools(defaulted, off, &mut problems, &mut report);
        }
        if problems.is_empty() {
            let user = off.map_or(&os::resolve_uid as &dyn Fn(&str) -> io::Result<u32>, |off| off.user);
            match user(&self.listen.uid) {
                Ok(uid) => report.push(format!("listen.uid: {} is uid {uid}", self.listen.uid)),
                Err(e) => problems.push(format!("listen.uid: {}: {e}", self.listen.uid)),
            }
        }
        if problems.is_empty() {
            match self.cap_report_off(defaulted, off) {
                Ok(lines) => report.extend(lines),
                Err(problem) => problems.push(problem),
            }
        }
        if problems.is_empty() {
            Ok(report)
        } else {
            Err(problems)
        }
    }

    /// What runs a guest on this system, by its keys.
    #[cfg(target_os = "linux")]
    fn vmm_programs(&self) -> Vec<(&'static str, &PathBuf)> {
        vec![("jailer", &self.jailer), ("firecracker", &self.firecracker)]
    }
    #[cfg(target_os = "macos")]
    fn vmm_programs(&self) -> Vec<(&'static str, &PathBuf)> {
        vec![("vm_helper", &self.vm_helper)]
    }

    /// No rule of a Mac's.
    #[cfg(target_os = "macos")]
    fn firecracker_name_problem(&self) -> Option<String> {
        None
    }

    /// The jailer names the jail after the firecracker binary's file name: a rule of the path as
    /// written, which needs no host.
    #[cfg(target_os = "linux")]
    fn firecracker_name_problem(&self) -> Option<String> {
        self.firecracker.file_name().map(|n| n != "firecracker").unwrap_or(true).then(|| {
            format!(
                "firecracker: {} is not a file named `firecracker`: the jailer names the jail after it",
                self.firecracker.display()
            )
        })
    }

    /// The sockets' paths are bounded by sockaddr_un (104 bytes with its NUL on a Mac), and are
    /// beside the state directory there.
    #[cfg(target_os = "macos")]
    fn socket_path_problem(&self) -> Option<String> {
        let longest = crate::helper::jail_of(&self.state_dir, &"x".repeat(40)).vsock;
        (longest.as_os_str().len() > 103).then(|| format!("state_dir: {} is too long: a guest's socket path would exceed 103 bytes", self.state_dir.display()))
    }

    /// The vsock socket's path is bounded by sockaddr_un (108 bytes with its NUL): a rule of the
    /// path as written, which needs no host.
    #[cfg(target_os = "linux")]
    fn socket_path_problem(&self) -> Option<String> {
        let longest = self
            .state_dir
            .join("jail/firecracker")
            .join("x".repeat(40))
            .join("root/v.sock_1080");
        (longest.as_os_str().len() > 107).then(|| {
            format!(
                "state_dir: {} is too long: a jail's socket path would exceed 107 bytes",
                self.state_dir.display()
            )
        })
    }

    /// [`Config::check_files`] for a check off the host: the two rules of the paths as written
    /// hold, and every path is passed over, said to `off` by its key, with no look at what is
    /// there (whether it is, whose, its mode, its filesystem and what is free on it).
    fn check_files_off_host(&self, off: &OffHost, problems: &mut Vec<String>, report: &mut Vec<String>) {
        for key in self.vmm_programs().iter().map(|(key, _)| *key).chain(["proxy", "kernel", "image"]) {
            off.skip(key);
        }
        if self.cap_front.is_some() {
            off.skip("cap_front");
        }
        for name in self.bundles.keys() {
            off.skip(format!("bundles.{name}"));
        }
        off.skip("state_dir");
        // What the host's stat refuses from the path's bytes alone (a NUL) is refused here too.
        let mut paths: Vec<(String, &PathBuf)> = self.vmm_programs().into_iter().chain([("proxy", &self.proxy), ("kernel", &self.kernel), ("image", &self.image)])
            .map(|(key, path)| (key.into(), path))
            .collect();
        paths.extend(self.cap_front.iter().map(|p| ("cap_front".to_string(), p)));
        paths.extend(self.bundles.iter().map(|(n, p)| (format!("bundles.{n}"), p)));
        paths.push(("state_dir".into(), &self.state_dir));
        for (name, path) in paths {
            if let Err(e) = os::cstr(path) {
                problems.push(format!("{name}: {}: {}", path.display(), path_error(&e)));
            }
        }
        problems.extend(self.firecracker_name_problem());
        problems.extend(self.socket_path_problem());
        report.extend(self.limits.pool_under_one_console().into_iter().map(|w| format!("warning: {w}")));
    }

    fn check_files(&self, defaulted: &[&'static str], problems: &mut Vec<String>, report: &mut Vec<String>) {
        let mut file_checks: Vec<(String, &PathBuf, bool, bool, Option<u32>)> =
            self.vmm_programs().into_iter().map(|(key, path)| (key.into(), path, true, true, None)).collect();
        file_checks.extend([
            ("proxy".into(), &self.proxy, true, true, None),
            ("kernel".into(), &self.kernel, false, false, None),
            ("image".into(), &self.image, false, false, None),
        ]);
        if let Some(cap_front) = &self.cap_front {
            file_checks.push(("cap_front".into(), cap_front, true, true, None));
        }
        for (name, path) in &self.bundles {
            file_checks.push((format!("bundles.{name}"), path, false, false, Some(0o444)));
        }
        for (name, path, exec, follow, exact_mode) in file_checks {
            let st_res = if follow { os::stat(path) } else { os::lstat(path) };
            match st_res {
                Err(e) => problems.push(format!("{name}: {}: {}", path.display(), path_error(&e))),
                Ok(st) => {
                    if st.kind != os::Kind::File {
                        problems.push(format!("{name}: {} is not a regular file", path.display()));
                        continue;
                    }
                    if st.uid != 0 {
                        problems.push(format!("{name}: {} is owned by uid {}, not root", path.display(), st.uid));
                    }
                    if st.mode & 0o022 != 0 {
                        problems.push(format!("{name}: {} is writable by group or others ({:o})", path.display(), st.mode));
                    }
                    if let Some(expected) = exact_mode {
                        if st.mode != expected {
                            problems.push(format!(
                                "{name}: {} must have mode {:04o} (is {:04o})",
                                path.display(),
                                expected,
                                st.mode
                            ));
                        }
                    }
                    if exec && st.mode & 0o111 == 0 {
                        problems.push(format!("{name}: {} is not executable", path.display()));
                    }
                    report.push(format!("{name}: {} ({} bytes, root's, mode {:o})", path.display(), st.size, st.mode));
                }
            }
        }
        // A default `cap_front` that failed its check is said to be one: the way out is the key.
        if defaulted.contains(&"cap_front") && problems.iter().any(|p| p.starts_with("cap_front:")) {
            let dir = self.cap_front.as_ref().and_then(|p| p.parent()).map(|d| d.display().to_string()).unwrap_or_default();
            problems.push(format!(
                "cap_front is not set: its default is `{CAP_FRONT_FILE}` in the runner's directory ({dir}); set cap_front to name another file"
            ));
        }
        problems.extend(self.firecracker_name_problem());
        let Some((resolved_state, state)) = check_state_path(&self.state_dir, problems) else { return };
        report.push(format!("state_dir: {} (mode {:o})", self.state_dir.display(), state.mode));
        #[cfg(target_os = "macos")]
        {
            let helper = crate::helper::real(&self.vm_helper);
            problems.extend(not_walkable("state_dir", &resolved_state));
            problems.extend(not_walkable("vm_helper", &helper));
            if resolved_state.to_str().is_none_or(|p| p.contains(['"', '\\'])) {
                problems.push(format!("state_dir: {} has a character the helper's Seatbelt profile cannot hold", resolved_state.display()));
            }
            if !resolved_state.parent().is_some_and(|above| os::stat(above).is_ok_and(|st| st.dev == state.dev)) {
                problems.push(format!("state_dir: {} is a volume's top: the guests' directories are beside it and hard-link its disks, so give a directory in the volume", resolved_state.display()));
            }
            if os::stat(&helper).is_ok_and(|st| st.mode & 0o011 != 0o011) {
                problems.push(format!("vm_helper: {} must be everybody's to execute (chmod go+x): it runs as each guest's uid", helper.display()));
            }
        }
        let mut same_fs: Vec<(String, &PathBuf)> = vec![
            ("kernel".into(), &self.kernel),
            ("image".into(), &self.image),
        ];
        for (name, path) in &self.bundles {
            same_fs.push((format!("bundles.{name}"), path));
        }
        // The jail hard-links each of these into the state directory, which `link(2)` allows
        // within one filesystem alone, so the link itself is asked: one is made in the state
        // directory under a name of this process's and removed at once ([`os::Dir::hard_link_holds`]),
        // wherever that can be done (the start and a check as root: the directory is root's and
        // writable), and its `EXDEV` is the refusal. The trial is the jail's link in miniature, and
        // does to a file what that does: nothing, but for a file on an overlay's lower layer, which
        // is copied up. Where the link could not be tried (a check by an operator who cannot write
        // the state directory, a read-only or full filesystem, `fs.protected_hardlinks` for a file
        // that is not the caller's) the device numbers `stat(2)` reports decide, as they alone did
        // before. They are not enough by themselves: on an overlay filesystem whose layers are on
        // two filesystems (a tmpfs upper over an ext4 lower) a directory reports the overlay's own
        // number and a file its layer's, so they said of every kernel and image that it was not on
        // one filesystem with the state directory, however it was laid out, though the link holds
        // (the file is copied up).
        let probe = os::Dir::open(&resolved_state).ok().map(|dir| (dir, link_probe_name()));
        for (name, path) in same_fs {
            if let Ok(st) = os::stat(path) {
                let holds = match &probe {
                    Some((dir, probe_name)) => dir.hard_link_holds(path, probe_name).unwrap_or(st.dev == state.dev),
                    None => st.dev == state.dev,
                };
                if !holds {
                    problems.push(format!(
                        "{name}: {} and the state directory are not on one filesystem: the jail's hard links need it",
                        path.display()
                    ));
                }
            }
        }
        problems.extend(self.socket_path_problem());
        match os::statfs_available(&self.state_dir) {
            Ok(free) => report.push(format!("state filesystem: {free} bytes free")),
            Err(e) => problems.push(format!("state_dir: {e}")),
        }
        report.extend(self.warnings().into_iter().map(|w| format!("warning: {w}")));
    }
}

/// The first directory above `path` that a guest's uid may not walk through: it reaches the helper
/// and its own files, which are beside the state directory (`helper::jail_of`), under its own uid.
/// The group's bit too: a slot's gid may be the directory's.
#[cfg(target_os = "macos")]
fn not_walkable(key: &str, path: &Path) -> Option<String> {
    let shut = path.ancestors().skip(1).find(|d| !os::stat(d).is_ok_and(|st| st.mode & 0o011 == 0o011))?;
    Some(format!("{key}: {} must be everybody's to walk through (chmod go+x): each guest's uid passes it", shut.display()))
}

fn valid_prefix(p: &str) -> bool {
    parse_prefix(p).is_some()
}

/// The name under which [`Config::check_filled`] tries the jail's hard link in the state directory:
/// this process's, so that two checks at once do not meet in one state directory, and one
/// nothing else reads (the state directory holds `vms/`, `jail/` and, by the install, `images/`).
fn link_probe_name() -> String {
    format!(".hostside-link-probe-{}", std::process::id())
}

/// The values of `tls_name_check`, as the proxy's `--tls-name-check` takes them. An unknown
/// value is refused when the config is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsNameCheck {
    Off,
    Log,
    #[default]
    Enforce,
}

impl TlsNameCheck {
    pub const fn word(self) -> &'static str {
        match self {
            TlsNameCheck::Off => "off",
            TlsNameCheck::Log => "log",
            TlsNameCheck::Enforce => "enforce",
        }
    }
}

/// A prefix `10.0.0.0/8` or `fd00::/8`, as `own_addresses` holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: std::net::IpAddr,
    pub len: u8,
}

/// Parses `addr/len`, or a bare address (its whole length), as the proxy's `Prefix::parse`
/// does: the length must fit the address, and no bit may be set past the length (the proxy
/// refuses a prefix with host bits at its start).
pub fn parse_prefix(text: &str) -> Option<Cidr> {
    let (a, l) = match text.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (text, None),
    };
    let addr: std::net::IpAddr = a.parse().ok()?;
    let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let len = match l {
        None => max,
        Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) => l.parse().ok()?,
        Some(_) => return None,
    };
    if len > max {
        return None;
    }
    if first_address(addr, len) != addr {
        return None;
    }
    Some(Cidr { addr, len })
}

/// The address with the bits past `len` cleared.
fn first_address(addr: std::net::IpAddr, len: u8) -> std::net::IpAddr {
    match addr {
        std::net::IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(bits & mask))
        }
        std::net::IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(bits & mask))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The note is for the default path with a file left at the old one, and no other case:
    /// catches an operator told only "not there", and the note on a path of their own.
    #[test]
    fn a_config_left_at_the_old_default_path_is_said() {
        let old = Path::new(OLD_DEFAULT_PATH);
        let note = old_default_note_with(Path::new(DEFAULT_PATH), |p| p == old);
        assert!(note.contains(OLD_DEFAULT_PATH) && note.contains("is not read") && note.contains(DEFAULT_PATH), "{note}");
        assert_eq!(old_default_note_with(Path::new(DEFAULT_PATH), |_| false), "");
        assert_eq!(old_default_note_with(Path::new("/tmp/x.toml"), |_| true), "");
    }

    // Root's positive checks need trusted ancestors; /tmp is deliberately not trusted.
    fn test_dir() -> tempfile::TempDir {
        // (On a Mac these run as a user, as in CI: there is no such place for root's there.)
        // Its real path, as the checks say it: a Mac's $TMPDIR is behind a symlink.
        tempfile::tempdir_in(if os::is_root() { "/root".into() } else { std::env::temp_dir().canonicalize().unwrap() }).unwrap()
    }

    /// A config with Linux's two programs as this system's: on a Mac one, of the second's path.
    fn here(linux: String) -> String {
        if !cfg!(target_os = "macos") {
            return linux;
        }
        linux.lines().filter(|l| !l.starts_with("jailer = ")).map(|l| l.replace("firecracker = ", "vm_helper = ") + "\n").collect()
    }

    fn text() -> String {
        here(String::from(
            r#"
listen = { path = "/run/hostside-runner/api.sock", uid = "hostsided" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.18.62"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 8
"#
        ))
    }

    #[test]
    fn parses_the_example_with_defaults() {
        let cfg: Config = toml::from_str(&text()).unwrap();
        assert_eq!(cfg.limits, DEFAULT_LIMITS);
        assert_eq!(cfg.slot(3).vm_uid, 900003);
        assert_eq!(cfg.slot(3).proxy_uid, 910003);
        assert_eq!(cfg.slot(3).cid, 6);
        assert!(cfg.own_addresses.is_empty());
        assert_eq!(cfg.tls_name_check, TlsNameCheck::Enforce, "the shipped default (HS-226)");
    }

    #[test]
    fn a_config_without_the_key_gives_enforce() {
        let cfg: Config = toml::from_str(&text()).unwrap();
        assert_eq!(cfg.tls_name_check, TlsNameCheck::Enforce, "enforce is the default (HS-226)");
        assert_eq!(cfg.tls_name_check.word(), "enforce");
    }

    #[test]
    fn tls_name_check_takes_its_three_words_and_no_other() {
        let with = |value: &str| toml::from_str::<Config>(&(text() + &format!("\ntls_name_check = {value}\n")));
        for (value, mode) in [("\"off\"", TlsNameCheck::Off), ("\"log\"", TlsNameCheck::Log), ("\"enforce\"", TlsNameCheck::Enforce)] {
            let cfg = with(value).unwrap();
            assert_eq!(cfg.tls_name_check, mode);
            assert_eq!(mode.word(), value.trim_matches('"'));
        }
        for bad in ["\"Enforce\"", "\"warn\"", "\"\"", "true", "1"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn limits_larger_than_the_state_filesystem_are_said() {
        let gib = 1u64 << 30;
        let lim = DEFAULT_LIMITS; // 100 GiB of disks, 10 GiB of reserve
        assert_eq!(lim.over_filesystem(110 * gib), None, "the two fit exactly");
        assert_eq!(lim.over_filesystem(500 * gib), None);
        let said = lim.over_filesystem(60 * gib).expect("60 GiB holds neither");
        assert!(said.contains("disks_max_bytes") && said.contains("state_reserve_bytes") && said.contains(&(60 * gib).to_string()), "{said}");
        let lim = Limits { disks_max_bytes: u64::MAX, ..DEFAULT_LIMITS };
        assert!(lim.over_filesystem(u64::MAX - 1).is_some(), "no overflow");
        // The check itself, on a real directory: a filesystem holds less than 2^64 bytes.
        let dir = test_dir();
        let mut cfg = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), lim);
        assert_eq!(cfg.warnings().len(), 1);
        cfg.limits.disks_max_bytes = 1;
        cfg.limits.state_reserve_bytes = 1;
        assert!(cfg.warnings().is_empty());
        // A pool of kept consoles smaller than one console.
        cfg.limits.consoles_kept_max_bytes = 4096;
        let said = cfg.warnings();
        assert!(said.len() == 1 && said[0].contains("consoles_kept_max_bytes (4096)"), "{said:?}");
        cfg.limits.consoles_kept_max_bytes = 0;
        assert!(cfg.warnings().is_empty(), "0 keeps none, as meant");
        cfg.limits.consoles_kept_max_bytes = cfg.limits.console_keep_bytes as u64;
        assert_eq!(cfg.warnings().len(), 1, "a console that fills its keep, and its entry");
        cfg.limits.consoles_kept_max_bytes = cfg.limits.console_keep_bytes as u64 + crate::kept::ENTRY_BYTES;
        assert!(cfg.warnings().is_empty());
    }

    #[test]
    fn the_pool_of_kept_consoles_is_256_mib_unless_set() {
        let cfg: Config = toml::from_str(&text()).unwrap();
        assert_eq!(cfg.limits.consoles_kept_max_bytes, 268_435_456);
        let t = text() + "\nlimits = { consoles_kept_max_bytes = 0 }\n";
        let cfg: Config = toml::from_str(&t).unwrap();
        assert_eq!(cfg.limits.consoles_kept_max_bytes, 0, "0 keeps none");
        assert_eq!(cfg.limits.console_keep_bytes, 1_048_576, "the others keep their defaults");
        let t = text() + "\nlimits = { consoles_kept_max_bytes = -1 }\n";
        assert!(toml::from_str::<Config>(&t).is_err());
    }

    #[test]
    fn a_bad_value_does_not_parse() {
        let t = text() + "\nslots = \"eight\"\n";
        assert!(toml::from_str::<Config>(&t).is_err());
        let t = text() + "\nlimits = { vcpus_max = \"two\" }\n";
        assert!(toml::from_str::<Config>(&t).is_err());
        let t = text() + "\nunknown_key = 1\n";
        assert!(toml::from_str::<Config>(&t).is_err());
    }

    #[test]
    fn checks_refuse_the_wrong_values() {
        let base = |key: &str| -> String {
            // the base without the line the case overrides
            text().lines().filter(|l| !l.starts_with(&format!("{key} = "))).collect::<Vec<_>>().join("\n")
        };
        for (extra, word) in [
            ("slots = 0", "slots"),
            ("vm_uid_base = 0", "root"),
            ("vm_uid_base = 910000", "overlap"),
            ("[limits]\nvcpus_max = 0", "vcpus_max"),
            ("[limits]\nvmm_overhead_mib = 0", "vmm_overhead_mib"),
            ("[limits]\nproxy_mem_mib = 0", "proxy_mem_mib"),
            ("[limits]\nmem_budget_mib = 2000\nmem_mib_max = 1900", "mem_budget_mib"),
            ("[limits]\nhalt_grace_secs = 0", "halt_grace_secs"),
            ("own_addresses = [\"10.0.0.0/40\"]", "own_addresses"),
            ("kernel = \"vmlinux\"", "absolute"),
        ] {
            let key = extra.split('=').next().unwrap().trim();
            let t = base(key) + "\n" + extra + "\n";
            let cfg: Config = toml::from_str(&t).unwrap();
            let problems = cfg.check().unwrap_err();
            assert!(problems.iter().any(|p| p.contains(word)), "{extra}: {problems:?}");
        }
    }

    #[test]
    fn checks_the_files() {
        let dir = test_dir();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["jailer", "firecracker", "hostside-proxy"] {
            let p = bin.join(name);
            std::fs::write(&p, b"#!").unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            m.set_mode(0o755);
            std::fs::set_permissions(&p, m.clone()).unwrap();
        }
        let img = dir.path().join("img");
        std::fs::create_dir(&img).unwrap();
        let kernel = img.join("vmlinux");
        let image = img.join("sandbox-base.ext4");
        std::fs::write(&kernel, b"k").unwrap();
        std::fs::write(&image, b"i").unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let t = here(format!(
            "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
            state, bin.join("jailer"), bin.join("firecracker"), bin.join("hostside-proxy"), kernel, image
        ));
        let cfg: Config = toml::from_str(&t).unwrap();
        let report = cfg.check();
        // The check tried its link in the state directory and removed it: nothing is there.
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
        if os::is_root() {
            assert!(report.is_ok(), "{report:?}");
        } else {
            // Not root, the five files and state directory are ours.
            let problems = report.unwrap_err();
            assert!(problems.iter().filter(|p| p.contains("not root")).count() >= 6, "{problems:?}");
        }
        if cfg!(target_os = "macos") {
            return; // no jail there is named after a program
        }
        std::fs::write(bin.join("fc"), b"#!").unwrap();
        let t2 = t.replace("bin/firecracker\"", "bin/fc\"");
        assert!(t2 != t);
        let cfg2: Config = toml::from_str(&t2).unwrap();
        let problems = cfg2.check().unwrap_err();
        assert!(problems.iter().any(|p| p.contains("named `firecracker`")), "{problems:?}");
    }

    /// The refusal itself, asked of the link: the kernel and the image on the temporary directory's
    /// filesystem, the state directory on another's. The link is tried as root and as non-root
    /// here alike (the state directory is the test's own), so the two lines are had on any host,
    /// whatever the host's filesystems report; as root they are the whole of the problems, as
    /// non-root the files' owners are said with them. That it is the link that asks, and not the
    /// device numbers alone, is what makes the check right on an overlay filesystem whose layers
    /// are on two filesystems, where the numbers disagree though the link holds (HS-41): a host
    /// to have by `TMPDIR` on such an overlay, where these tests then run without a skip.
    #[test]
    fn files_on_another_filesystem_than_the_state_directory_are_refused_by_the_link() {
        use std::os::unix::fs::PermissionsExt;
        let Some(other) = os::a_directory_on_another_filesystem() else { return };
        let dir = test_dir();
        let base = base_with_files(dir.path());
        // The kernel and the image moved to the other filesystem (a copy keeps the mode).
        let (kernel, image) = (other.path().join("vmlinux"), other.path().join("sandbox-base.ext4"));
        for (from, to) in [(dir.path().join("img/vmlinux"), &kernel), (dir.path().join("img/sandbox-base.ext4"), &image)] {
            std::fs::copy(from, to).unwrap();
            assert_eq!(std::fs::metadata(to).unwrap().permissions().mode() & 0o777, 0o644);
        }
        let t = base
            .replace(&format!("kernel = {:?}", dir.path().join("img/vmlinux")), &format!("kernel = {kernel:?}"))
            .replace(&format!("image = {:?}", dir.path().join("img/sandbox-base.ext4")), &format!("image = {image:?}"));
        assert_ne!(t, base);
        let cfg: Config = toml::from_str(&t).unwrap();
        let problems = cfg.check().unwrap_err();
        let said = "and the state directory are not on one filesystem: the jail's hard links need it";
        let (kernel_said, image_said) = (format!("kernel: {} {said}", kernel.display()), format!("image: {} {said}", image.display()));
        assert_eq!(
            problems.iter().filter(|p| p.contains("one filesystem")).map(String::as_str).collect::<Vec<&str>>(),
            [kernel_said.as_str(), image_said.as_str()],
            "{problems:?}"
        );
        if os::is_root() {
            assert_eq!(problems.len(), 2, "the two lines alone: {problems:?}");
        } else {
            assert!(problems.iter().filter(|p| p.contains("not root")).count() >= 6, "{problems:?}");
        }
        // Nothing was left where the link was tried, nor where it was tried from.
        let mut there: Vec<String> = std::fs::read_dir(other.path()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        there.sort();
        assert_eq!(there, ["sandbox-base.ext4", "vmlinux"]);
        assert_eq!(std::fs::read_dir(dir.path().join("state")).unwrap().count(), 0);
    }

    /// Where the link cannot be tried, the device numbers decide, as they did before the link was
    /// asked: as non-root, with a state directory the checker cannot write to, the check says of
    /// each file exactly what the numbers `stat(2)` reports say (on most hosts they agree with the
    /// state directory's for a kernel beside it, and nothing is said; on an overlay filesystem
    /// whose layers are on two filesystems they do not, and the old refusal is had there, confined
    /// now to where the link was not tried), so a kernel on another filesystem is refused. Root
    /// writes anywhere, so the link is always tried for root: the test skips as root.
    #[test]
    fn where_the_link_cannot_be_tried_the_device_numbers_decide() {
        use std::os::unix::fs::PermissionsExt;
        if os::is_root() {
            eprintln!("skipping: root writes into any directory, so the link is always tried");
            return;
        }
        let dir = test_dir();
        let base = base_with_files(dir.path());
        let state = dir.path().join("state");
        let (locked, opened) = (std::fs::Permissions::from_mode(0o500), std::fs::Permissions::from_mode(0o700));
        // What the numbers say of each file is exactly what the check says: not on one filesystem
        // with the state directory when its number differs from the directory's, and nothing else.
        let as_the_numbers_say = |problems: &[String], files: &[(&str, &Path)]| {
            let state_dev = os::stat(&state).unwrap().dev;
            let lines: Vec<String> = files.iter().map(|(name, path)| format!("{name}: {} and the state directory are not on one filesystem: the jail's hard links need it", path.display())).collect();
            let expected: Vec<&String> = lines.iter().zip(files).filter(|(_, (_, path))| os::stat(path).unwrap().dev != state_dev).map(|(line, _)| line).collect();
            assert_eq!(problems.iter().filter(|p| p.contains("one filesystem")).collect::<Vec<&String>>(), expected, "{problems:?}");
        };
        // The kernel and the image beside the state directory.
        let (kernel, image) = (dir.path().join("img/vmlinux"), dir.path().join("img/sandbox-base.ext4"));
        std::fs::set_permissions(&state, locked.clone()).unwrap();
        let cfg: Config = toml::from_str(&base).unwrap();
        let problems = cfg.check().unwrap_err();
        std::fs::set_permissions(&state, opened.clone()).unwrap();
        as_the_numbers_say(&problems, &[("kernel", &kernel), ("image", &image)]);
        // The kernel on another filesystem: its number differs from the directory's on every host,
        // and the link would be refused too.
        let Some(other) = os::a_directory_on_another_filesystem() else { return };
        let kernel = other.path().join("vmlinux");
        std::fs::copy(dir.path().join("img/vmlinux"), &kernel).unwrap();
        let t = base.replace(&format!("kernel = {:?}", dir.path().join("img/vmlinux")), &format!("kernel = {kernel:?}"));
        assert_ne!(t, base);
        std::fs::set_permissions(&state, locked).unwrap();
        let cfg: Config = toml::from_str(&t).unwrap();
        let problems = cfg.check().unwrap_err();
        std::fs::set_permissions(&state, opened).unwrap();
        assert!(problems.iter().any(|p| p.starts_with(&format!("kernel: {} and the state directory are not on one filesystem", kernel.display()))), "{problems:?}");
        as_the_numbers_say(&problems, &[("kernel", &kernel), ("image", &image)]);
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
    }

    #[test]
    fn prefixes() {
        assert_eq!(parse_prefix("10.0.0.0/8"), Some(Cidr { addr: "10.0.0.0".parse().unwrap(), len: 8 }));
        assert_eq!(parse_prefix("fd00::/8").unwrap().len, 8);
        assert!(parse_prefix("10.0.0.0/33").is_none());
        assert_eq!(parse_prefix("10.1.2.3").unwrap().len, 32, "a bare address is its whole length");
        assert!(parse_prefix("10.0.0.1/8").is_none(), "host bits past the length");
        assert!(parse_prefix("fd00::1/8").is_none(), "host bits past the length");
        assert!(parse_prefix("x/8").is_none());
        assert!(parse_prefix("10.0.0.0/x").is_none());
    }

    #[test]
    fn max_lifetime_accepts_over_24h_and_rejects_zero() {
        let dir = test_dir();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["jailer", "firecracker", "hostside-proxy"] {
            let p = bin.join(name);
            std::fs::write(&p, b"#!").unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            m.set_mode(0o755);
            std::fs::set_permissions(&p, m).unwrap();
        }
        let img = dir.path().join("img");
        std::fs::create_dir(&img).unwrap();
        let kernel = img.join("vmlinux");
        let image = img.join("sandbox-base.ext4");
        for p in [&kernel, &image] {
            std::fs::write(p, b"img").unwrap();
            let mut m = std::fs::metadata(p).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            m.set_mode(0o644);
            std::fs::set_permissions(p, m).unwrap();
        }
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let base = here(format!(
            "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
            state, bin.join("jailer"), bin.join("firecracker"), bin.join("hostside-proxy"), kernel, image
        ));

        let seven_days = format!("{base}\n[limits]\nmax_lifetime_secs = 604800\n");
        let cfg: Config = toml::from_str(&seven_days).unwrap();
        assert_eq!(cfg.limits.max_lifetime_secs, Some(604_800));
        let res = cfg.check();
        if os::is_root() {
            assert!(res.is_ok(), "{res:?}");
        } else {
            let problems = res.unwrap_err();
            assert!(problems.iter().filter(|p| p.contains("not root")).count() >= 6, "{problems:?}");
        }

        let zero = format!("{base}\n[limits]\nmax_lifetime_secs = 0\n");
        let cfg_zero: Config = toml::from_str(&zero).unwrap();
        let problems = cfg_zero.check().unwrap_err();
        assert!(
            problems.iter().any(|p| p.contains("max_lifetime_secs")),
            "{problems:?}"
        );
        // "none": no maximum, and a session may have no deadline. The word alone: no other.
        let none: Config = toml::from_str(&format!("{base}\n[limits]\nmax_lifetime_secs = \"none\"\n")).unwrap();
        assert_eq!(none.limits.max_lifetime_secs, None);
        if !os::is_root() {
            assert!(!none.check().unwrap_err().iter().any(|p| p.contains("max_lifetime_secs")));
        }
        assert_eq!(serde_json::to_value(none.limits).unwrap()["max_lifetime_secs"], "none", "as the reload's record says it");
        assert_eq!(serde_json::to_value(cfg.limits).unwrap()["max_lifetime_secs"], 604800);
        for word in ["\"None\"", "\"never\"", "\"\"", "-1", "true"] {
            let e = toml::from_str::<Config>(&format!("{base}\n[limits]\nmax_lifetime_secs = {word}\n")).unwrap_err().to_string();
            assert!(e.contains("a number of seconds, or \"none\" for no maximum"), "{word}: {e}");
        }
        // A reload that takes it away, or gives it, says so in words.
        assert_eq!(none.live_changes(&cfg), ["limits.max_lifetime_secs: none -> 604800"]);
        assert_eq!(cfg.live_changes(&none), ["limits.max_lifetime_secs: 604800 -> none"]);
        assert!(none.live_changes(&none).is_empty());
    }

    #[test]
    fn bundles_are_validated_like_image() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["jailer", "firecracker", "hostside-proxy"] {
            let p = bin.join(name);
            std::fs::write(&p, b"#!").unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            m.set_mode(0o755);
            std::fs::set_permissions(&p, m).unwrap();
        }
        let img = dir.path().join("img");
        std::fs::create_dir(&img).unwrap();
        let kernel = img.join("vmlinux");
        let image = img.join("sandbox-base.ext4");
        let bundle = img.join("bot-runtime.ext4");
        for p in [&kernel, &image, &bundle] {
            std::fs::write(p, b"img").unwrap();
            let mut m = std::fs::metadata(p).unwrap().permissions();
            m.set_mode(0o644);
            std::fs::set_permissions(p, m).unwrap();
        }
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let base = here(format!(
            "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
            state, bin.join("jailer"), bin.join("firecracker"), bin.join("hostside-proxy"), kernel, image
        ));

        // Bad bundle id and relative path refused before stat.
        let bad_id: Config = toml::from_str(&format!("{base}\n[bundles]\nBad_Id = {:?}\n", bundle)).unwrap();
        assert!(bad_id.check().unwrap_err().iter().any(|p| p.contains("bundles.Bad_Id")));
        let rel: Config = toml::from_str(&format!("{base}\n[bundles]\nbot-runtime = \"rel.ext4\"\n")).unwrap();
        assert!(rel.check().unwrap_err().iter().any(|p| p.contains("absolute")));

        // Valid bundle path checked (mode/owner).
        let mut ww = std::fs::metadata(&bundle).unwrap().permissions();
        ww.set_mode(0o666);
        std::fs::set_permissions(&bundle, ww).unwrap();
        let cfg_ww: Config = toml::from_str(&format!("{base}\n[bundles]\nbot-runtime = {:?}\n", bundle)).unwrap();
        let errs = cfg_ww.check().unwrap_err();
        assert!(errs.iter().any(|p| p.contains("bundles.bot-runtime") && p.contains("writable")), "{errs:?}");

        let mut ro = std::fs::metadata(&bundle).unwrap().permissions();
        ro.set_mode(0o644);
        std::fs::set_permissions(&bundle, ro.clone()).unwrap();
        let cfg_644: Config = toml::from_str(&format!("{base}\n[bundles]\nbot-runtime = {:?}\n", bundle)).unwrap();
        let errs_644 = cfg_644.check().unwrap_err();
        assert!(errs_644.iter().any(|p| p.contains("bundles.bot-runtime") && p.contains("0444")), "{errs_644:?}");

        ro.set_mode(0o444);
        std::fs::set_permissions(&bundle, ro).unwrap();

        // Symlinked bundle is rejected by lstat.
        let bundle_link = img.join("bot-link.ext4");
        std::os::unix::fs::symlink(&bundle, &bundle_link).unwrap();
        let cfg_link: Config = toml::from_str(&format!("{base}\n[bundles]\nbot-runtime = {:?}\n", bundle_link)).unwrap();
        let errs = cfg_link.check().unwrap_err();
        assert!(errs.iter().any(|p| p.contains("bundles.bot-runtime") && p.contains("not a regular file")), "{errs:?}");

        let cfg_ok: Config = toml::from_str(&format!("{base}\n[bundles]\nbot-runtime = {:?}\n", bundle)).unwrap();
        let res = cfg_ok.check();
        if os::is_root() {
            assert!(res.is_ok(), "{res:?}");
        } else {
            let errs = res.unwrap_err();
            assert!(errs.iter().filter(|p| p.contains("not root")).count() >= 7, "{errs:?}");
            assert!(errs.iter().any(|p| p.contains("bundles.bot-runtime") && p.contains("not root")));
        }
    }

    #[test]
    fn cap_config_validation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["jailer", "firecracker", "hostside-proxy", "hostside-gateway-front"] {
            let p = bin.join(name);
            std::fs::write(&p, b"#!").unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            m.set_mode(0o755);
            std::fs::set_permissions(&p, m).unwrap();
        }
        let img = dir.path().join("img");
        std::fs::create_dir(&img).unwrap();
        let kernel = img.join("vmlinux");
        let image = img.join("sandbox-base.ext4");
        for p in [&kernel, &image] {
            std::fs::write(p, b"img").unwrap();
            let mut m = std::fs::metadata(p).unwrap().permissions();
            m.set_mode(0o644);
            std::fs::set_permissions(p, m).unwrap();
        }
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let base = here(format!(
            "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
            state, bin.join("jailer"), bin.join("firecracker"), bin.join("hostside-proxy"), kernel, image
        ));

        // Partial cap config (including missing cap_service_uid) is refused.
        let partial: Config = toml::from_str(&format!("{base}\ncap_front = {:?}\n", bin.join("hostside-gateway-front"))).unwrap();
        assert!(partial.check().unwrap_err().iter().any(|p| p.contains("set without cap_service_uid")));
        let missing_service_uid: Config = toml::from_str(&format!(
            "{base}\ncap_front = {:?}\ncap_uid_base = 920000\ncap_front_sock = \"/run/hostside-gateway/front.sock\"\ncap_register_sock = \"/run/hostside-gateway/register.sock\"\n",
            bin.join("hostside-gateway-front")
        ))
        .unwrap();
        assert!(missing_service_uid.check().unwrap_err().iter().any(|p| p.contains("set without cap_service_uid")));
        // cap_uid_base = 0 and overlap are refused.
        let cap_tail = format!(
            "cap_front = {:?}\ncap_front_sock = \"/run/hostside-gateway/front.sock\"\ncap_register_sock = \"/run/hostside-gateway/register.sock\"\ncap_service_uid = 930000\n",
            bin.join("hostside-gateway-front")
        );
        let zero_uid: Config = toml::from_str(&format!("{base}\n{cap_tail}\ncap_uid_base = 0\n")).unwrap();
        assert!(zero_uid.check().unwrap_err().iter().any(|p| p.contains("cap_uid_base")));

        let overlap_vm: Config = toml::from_str(&format!("{base}\n{cap_tail}\ncap_uid_base = 900007\n")).unwrap();
        assert!(overlap_vm.check().unwrap_err().iter().any(|p| p.contains("overlap")));

        let overlap_proxy: Config = toml::from_str(&format!("{base}\n{cap_tail}\ncap_uid_base = 910007\n")).unwrap();
        assert!(overlap_proxy.check().unwrap_err().iter().any(|p| p.contains("overlap")));

        // Relative socket path refused.
        let rel: Config = toml::from_str(&format!(
            "{base}\ncap_front = {:?}\ncap_uid_base = 920000\ncap_front_sock = \"front.sock\"\ncap_register_sock = \"/run/hostside-gateway/register.sock\"\ncap_service_uid = 930000\n",
            bin.join("hostside-gateway-front")
        ))
        .unwrap();
        assert!(rel.check().unwrap_err().iter().any(|p| p.contains("cap_front_sock") && p.contains("absolute")));

        // cap_front_mem_mib = 0 and budget too small for cap_front_mem_mib refused.
        let zero_mem: Config = toml::from_str(&format!(
            "{base}\n{cap_tail}\ncap_uid_base = 920000\n[limits]\ncap_front_mem_mib = 0\n"
        ))
        .unwrap();
        assert!(zero_mem.check().unwrap_err().iter().any(|p| p.contains("cap_front_mem_mib")));

        let small_budget: Config = toml::from_str(&format!(
            "{base}\n{cap_tail}\ncap_uid_base = 920000\n[limits]\nmem_mib_max = 1024\nmem_budget_mib = 1216\n"
        ))
        .unwrap();
        assert!(small_budget.check().unwrap_err().iter().any(|p| p.contains("mem_budget_mib")));

        // Complete valid cap config passes (checking 6 files).
        let ok_cfg: Config = toml::from_str(&format!("{base}\n{cap_tail}\ncap_uid_base = 920000\n")).unwrap();
        assert_eq!(ok_cfg.slot(3).cap_uid, Some(920003));
        assert_eq!(ok_cfg.limits.cap_front_mem_mib, 32);
        let res = ok_cfg.check();
        if os::is_root() {
            assert!(res.is_ok(), "{res:?}");
        } else {
            let errs = res.unwrap_err();
            assert!(errs.iter().filter(|p| p.contains("not root")).count() >= 7, "{errs:?}");
            assert!(errs.iter().any(|p| p.contains("cap_front") && p.contains("not root")));
        }
    }

    #[test]
    fn state_directory_must_be_private_root_owned_and_can_use_safe_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = test_dir();
        let text = base_with_files(dir.path());
        let mut cfg: Config = toml::from_str(&text).unwrap();
        let state = cfg.state_dir.clone();
        for mode in [0o755, 0o770] {
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode)).unwrap();
            let problems = cfg.check().unwrap_err();
            assert!(problems.iter().any(|p| p.contains(&format!("chmod 0700 {}", state.display()))), "{problems:?}");
        }
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        if os::is_root() { os::chown(&state, 12345, 12345).unwrap(); }
        assert!(cfg.check().unwrap_err().iter().any(|p| p.contains(&format!("chown {ROOT} {}", state.display()))));
        if os::is_root() { os::chown(&state, 0, 0).unwrap(); }
        let link = dir.path().join("state-link");
        symlink("state", &link).unwrap();
        for spelling in [link.clone(), link.join("")] {
            cfg.state_dir = spelling;
            let mut problems = Vec::new();
            assert!(check_state_path(&cfg.state_dir, &mut problems).is_some());
            if os::is_root() { assert!(problems.is_empty(), "{problems:?}"); }
            assert!(!problems.iter().any(|p| p.contains("not a directory")), "{problems:?}");
        }
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let file_link = dir.path().join("file-link");
        symlink("not-a-dir", &file_link).unwrap();
        let mut problems = Vec::new();
        assert!(check_state_path(&file_link, &mut problems).is_none());
        assert!(problems.iter().any(|p| p.contains("is not a directory")), "{problems:?}");
    }

    #[test]
    fn state_directory_rejects_unsafe_ancestors_and_intermediate_symlink_targets() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = test_dir();
        let state = dir.path().join("state");
        let unsafe_dir = dir.path().join("unsafe");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink("../state", unsafe_dir.join("hop")).unwrap();
        symlink("unsafe/hop", dir.path().join("link")).unwrap();
        let mut problems = Vec::new();
        assert!(check_state_path(&dir.path().join("link"), &mut problems).is_some());
        assert!(problems.iter().any(|p| p.contains(&format!("chmod go-w {}", unsafe_dir.display()))), "{problems:?}");
        // A configured path which traverses a writable directory is refused too.
        let mut problems = Vec::new();
        check_state_path(&unsafe_dir.join("hop"), &mut problems).unwrap();
        assert!(problems.iter().any(|p| p.contains(&format!("chmod go-w {}", unsafe_dir.display()))), "{problems:?}");
    }

    /// A directory with the jail's files and private state directory, and the TOML naming them.
    fn base_with_files(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["jailer", "firecracker", "hostside-proxy", "hostside-gateway-front"] {
            let p = bin.join(name);
            std::fs::write(&p, b"#!").unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            m.set_mode(0o755);
            std::fs::set_permissions(&p, m).unwrap();
        }
        let img = dir.join("img");
        std::fs::create_dir(&img).unwrap();
        let kernel = img.join("vmlinux");
        let image = img.join("sandbox-base.ext4");
        for p in [&kernel, &image] {
            std::fs::write(p, b"img").unwrap();
            let mut m = std::fs::metadata(p).unwrap().permissions();
            m.set_mode(0o644);
            std::fs::set_permissions(p, m).unwrap();
        }
        let state = dir.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        here(format!(
            "listen = {{ path = \"/run/x.sock\", uid = \"0\" }}\nstate_dir = {:?}\njailer = {:?}\nfirecracker = {:?}\nproxy = {:?}\nkernel = {:?}\nimage = {:?}\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 8\n",
            state, bin.join("jailer"), bin.join("firecracker"), bin.join("hostside-proxy"), kernel, image
        ))
    }

    /// `[limits]` too small for the state filesystem to be warned about: appended after the keys a
    /// test adds, as a table comes last.
    const QUIET_LIMITS: &str = "[limits]\ndisks_max_bytes = 1048576\nstate_reserve_bytes = 1\n";

    #[test]
    fn cap_service_uid_is_a_number_or_a_users_name() {
        let dir = test_dir();
        let base = base_with_files(dir.path());
        let number: Config = toml::from_str(&format!("{base}cap_service_uid = 950\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(number.cap_service_uid, Some(Uid::Number(950)));
        assert_eq!(number.gateway_uid(), Some(950));
        let name: Config = toml::from_str(&format!("{base}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(name.cap_service_uid, Some(Uid::Name("root".into())));
        assert_eq!(name.gateway_uid(), Some(0), "root is uid 0 on every host");
        for bad in ["cap_service_uid = -1", "cap_service_uid = 4294967296", "cap_service_uid = true", "cap_service_uid = [950]"] {
            assert!(toml::from_str::<Config>(&format!("{base}{bad}\n{QUIET_LIMITS}")).is_err(), "{bad}");
        }
        // Nothing is looked up at the parse: a name the host has not parses, and the check says so.
        let mut gone: Config = toml::from_str(&format!("{base}cap_service_uid = \"hostside-no-such-user\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        let defaulted = gone.fill_cap_defaults(&running_dir());
        let said = gone.cap_report(&defaulted).unwrap_err();
        assert_eq!(said, "cap_service_uid: hostside-no-such-user: no user named hostside-no-such-user");
        // The check of a name the host has ends in the report's line, as listen.uid's does.
        let mut named: Config = toml::from_str(&format!("{base}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        let defaulted = named.fill_cap_defaults(&running_dir());
        assert!(named.cap_report(&defaulted).unwrap().contains(&"cap_service_uid: root is uid 0 (given)".to_string()));
    }

    #[test]
    fn the_other_four_cap_keys_are_refused_without_cap_service_uid() {
        let dir = test_dir();
        let base = base_with_files(dir.path());
        let front = format!("cap_front = {:?}", dir.path().join("bin/hostside-gateway-front"));
        let sock = "cap_front_sock = \"/run/hostside-gateway/front.sock\"";
        let reg = "cap_register_sock = \"/run/hostside-gateway/register.sock\"";
        for (given, keys) in [
            (front.as_str(), "cap_front"),
            ("cap_uid_base = 920000", "cap_uid_base"),
            (sock, "cap_front_sock"),
            (reg, "cap_register_sock"),
            (format!("{front}\ncap_uid_base = 920000\n{sock}\n{reg}").as_str(), "cap_front, cap_uid_base, cap_front_sock, cap_register_sock"),
        ] {
            let cfg: Config = toml::from_str(&format!("{base}{given}\n{QUIET_LIMITS}")).unwrap();
            let problems = cfg.check().unwrap_err();
            let line = problems.iter().find(|p| p.contains("set without cap_service_uid")).expect("refused");
            assert!(line.starts_with(&format!("{keys}: set without cap_service_uid")), "{line}");
            assert!(line.ends_with(&format!("set it too, or omit {keys}")), "{line}");
        }
        // None of the five: capabilities are off, nothing is filled, and the check says `off`.
        let mut off: Config = toml::from_str(&format!("{base}{QUIET_LIMITS}")).unwrap();
        assert_eq!(off.fill_cap_defaults(&running_dir()), Vec::<&str>::new());
        assert_eq!(off.cap_report(&[]).unwrap(), ["capabilities: off"]);
    }

    #[test]
    fn cap_service_uid_turns_capabilities_on_and_the_rest_takes_its_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let base = base_with_files(dir.path());
        // The default `cap_front` is `hostside-gateway-front` beside the running binary: for a test, its own
        // directory. A former run that ended before its cleanup is not to decide this one.
        let beside = default_cap_front(&running_dir()).unwrap();
        assert_eq!(beside.file_name().and_then(|n| n.to_str()), Some(CAP_FRONT_FILE));
        let _ = std::fs::remove_file(&beside);
        let file = dir.path().join("runner.toml");
        let text = format!("{base}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}");
        std::fs::write(&file, &text).unwrap();

        // Without that file the default is said, and what to do about it.
        let problems = Config::load_and_check(&file).unwrap_err();
        let missing = problems.iter().find(|p| p.starts_with("cap_front:")).unwrap();
        assert!(missing.contains(&beside.display().to_string()), "{missing}");
        assert!(missing.contains("No such file"), "{missing}");
        assert!(problems.iter().any(|p| p.starts_with("cap_front is not set: its default is `hostside-gateway-front` in the runner's directory")), "{problems:?}");

        std::fs::write(&beside, b"#!").unwrap();
        let mut m = std::fs::metadata(&beside).unwrap().permissions();
        m.set_mode(0o755);
        std::fs::set_permissions(&beside, m).unwrap();
        let loaded = Config::load_and_check(&file);
        if os::is_root() {
            // A name the host has not is the one problem of an otherwise sound file (as non-root
            // the files' owners are said first, and this line with them is not reached).
            let gone = dir.path().join("gone.toml");
            std::fs::write(&gone, format!("{base}cap_service_uid = \"hostside-no-such-user\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
            let problems = Config::load_and_check(&gone).unwrap_err();
            assert_eq!(problems, ["cap_service_uid: hostside-no-such-user: no user named hostside-no-such-user"], "{problems:?}");
            // Alone, `cap_uid_base` left out too: the load passes on that, with 920000 by default.
            let bare = dir.path().join("bare.toml");
            std::fs::write(&bare, format!("{base}cap_service_uid = \"root\"\n{QUIET_LIMITS}")).unwrap();
            let (bare, report) = Config::load_and_check(&bare).unwrap();
            assert_eq!(bare.cap_uid_base, Some(DEFAULT_CAP_UID_BASE));
            assert!(report.contains(&"cap_uid_base: 920000 (default)".to_string()), "{report:?}");
        }
        std::fs::remove_file(&beside).unwrap();
        let expect_lines = |cfg: &Config, defaulted: &[&'static str]| {
            assert_eq!(cfg.cap_front.as_deref(), Some(beside.as_path()));
            assert_eq!(cfg.cap_front_sock.as_deref(), Some(Path::new(DEFAULT_CAP_FRONT_SOCK)));
            assert_eq!(cfg.cap_register_sock.as_deref(), Some(Path::new(DEFAULT_CAP_REGISTER_SOCK)));
            assert_eq!(cfg.cap_uid_base, Some(920000), "given: the same number as the default, and the report says `given`");
            assert_eq!(cfg.cap_report(defaulted).unwrap(), [
                "capabilities: on",
                "cap_service_uid: root is uid 0 (given)",
                &format!("cap_front: {} (default)", beside.display()),
                "cap_uid_base: 920000 (given)",
                "cap_front_sock: /run/hostside-gateway/front.sock (default)",
                "cap_register_sock: /run/hostside-gateway/register.sock (default)",
            ]);
        };
        match loaded {
            Ok((cfg, report)) => {
                expect_lines(&cfg, &["cap_front_sock", "cap_register_sock", "cap_front"]);
                let cap: Vec<&String> = report.iter().filter(|l| l.starts_with("capabilities:") || l.starts_with("cap_")).collect();
                assert_eq!(cap.len(), 7, "the six lines and the file's: {report:?}");
                assert!(report.iter().any(|l| l.starts_with(&format!("cap_front: {} (", beside.display())) && !l.contains("(default)")), "the file's own line, as for an explicit path: {report:?}");
            }
            Err(problems) => {
                // Not root: the six files are ours, and the default cap_front is checked like an explicit one.
                assert!(problems.iter().filter(|p| p.contains("not root")).count() >= 7, "{problems:?}");
                assert!(problems.iter().any(|p| p.starts_with(&format!("cap_front: {} is owned by", beside.display()))), "{problems:?}");
                assert!(problems.iter().any(|p| p.starts_with("cap_front is not set: its default is")), "{problems:?}");
                let mut cfg: Config = toml::from_str(&text).unwrap();
                let defaulted = cfg.fill_cap_defaults(&running_dir());
                assert_eq!(defaulted, ["cap_front_sock", "cap_register_sock", "cap_front"]);
                expect_lines(&cfg, &defaulted);
            }
        }
        // The check alone does not touch the config it is given: the load is what fills it.
        let parsed: Config = toml::from_str(&text).unwrap();
        let before = format!("{parsed:?}");
        let _ = parsed.check();
        assert_eq!(format!("{parsed:?}"), before);
        assert!(parsed.cap_front.is_none() && parsed.cap_front_sock.is_none());
        assert_eq!(parsed.cap_uid_base, Some(920000), "the file's own");
    }

    #[test]
    fn cap_uid_base_defaults_to_920000_and_the_default_is_checked_as_a_given_one_is() {
        let dir = test_dir();
        let base = base_with_files(dir.path());
        let said = format!(
            " ({} is the default: set cap_uid_base to `slots` uids that overlap neither the guests' nor the proxies', and not 0)",
            DEFAULT_CAP_UID_BASE
        );

        // `cap_service_uid` alone: 920000, filled at a load and marked `default`; the slots' uids
        // follow it. (That the whole check then passes is shown as root by
        // `cap_service_uid_turns_capabilities_on_and_the_rest_takes_its_defaults`.)
        let mut alone: Config = toml::from_str(&format!("{base}cap_service_uid = \"root\"\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(alone.cap_uid_base, None, "nothing is filled at the parse");
        let defaulted = alone.fill_cap_defaults(&running_dir());
        assert_eq!(defaulted, ["cap_uid_base", "cap_front_sock", "cap_register_sock", "cap_front"]);
        assert_eq!(alone.cap_uid_base, Some(DEFAULT_CAP_UID_BASE));
        assert_eq!(alone.slot(7).cap_uid, Some(920_007));
        assert_eq!(alone.cap_report(&defaulted).unwrap(), [
            "capabilities: on",
            "cap_service_uid: root is uid 0 (given)",
            &format!("cap_front: {} (default)", default_cap_front(&running_dir()).unwrap().display()),
            "cap_uid_base: 920000 (default)",
            "cap_front_sock: /run/hostside-gateway/front.sock (default)",
            "cap_register_sock: /run/hostside-gateway/register.sock (default)",
        ]);

        // The default gets the checks a given one gets. A value's refusal is the one line on any
        // host, and here it says the base is the default and names the key.
        let over_guests = base.replace("vm_uid_base = 900000", "vm_uid_base = 919996");
        assert_ne!(over_guests, base);
        let cfg: Config = toml::from_str(&format!("{over_guests}cap_service_uid = \"root\"\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(cfg.check().unwrap_err(), [format!("cap_uid_base and vm_uid_base: the two ranges of slots overlap{said}")]);
        let over_proxies = base.replace("proxy_uid_base = 910000", "proxy_uid_base = 919995");
        assert_ne!(over_proxies, base);
        let cfg: Config = toml::from_str(&format!("{over_proxies}cap_service_uid = \"root\"\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(cfg.check().unwrap_err(), [format!("cap_uid_base and proxy_uid_base: the two ranges of slots overlap{said}")]);

        // A given one is kept as it is and marked `given`, and its refusals do not speak of a default:
        // not even the default's own number, given.
        let mut other: Config = toml::from_str(&format!("{over_guests}cap_service_uid = \"root\"\ncap_uid_base = 930000\n{QUIET_LIMITS}")).unwrap();
        let defaulted = other.fill_cap_defaults(&running_dir());
        assert!(!defaulted.contains(&"cap_uid_base"), "{defaulted:?}");
        assert_eq!(other.slot(7).cap_uid, Some(930_007));
        assert!(other.cap_report(&defaulted).unwrap().contains(&"cap_uid_base: 930000 (given)".to_string()));
        let given: Config = toml::from_str(&format!("{over_guests}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        assert_eq!(given.check().unwrap_err(), ["cap_uid_base and vm_uid_base: the two ranges of slots overlap"]);
    }

    #[test]
    fn cap_front_default_is_looked_for_in_the_directory_the_caller_names() {
        let dir = test_dir();
        let base = base_with_files(dir.path());
        let file = dir.path().join("runner.toml");
        std::fs::write(&file, format!("{base}cap_service_uid = \"root\"\ncap_uid_base = 920000\n{QUIET_LIMITS}")).unwrap();
        let elsewhere = dir.path().join("installed-runner");
        let want = elsewhere.join(CAP_FRONT_FILE);
        let problems = Config::load_and_check_beside(&file, &elsewhere).unwrap_err();
        let missing = problems.iter().find(|p| p.starts_with("cap_front:")).unwrap();
        assert!(missing.contains(&want.display().to_string()), "{missing}");
        let said = problems.iter().find(|p| p.starts_with("cap_front is not set:")).unwrap();
        assert!(said.contains(&format!("in the runner's directory ({})", elsewhere.display())), "{said}");
        assert!(!said.contains(&running_dir().unwrap().display().to_string()), "{said}");
        let mut cfg: Config = toml::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let defaulted = cfg.fill_cap_defaults(&Ok(elsewhere.clone()));
        assert!(defaulted.contains(&"cap_front"));
        assert_eq!(cfg.cap_front.as_deref(), Some(want.as_path()));
    }

    #[test]
    fn check_config_marks_each_capability_setting_given_or_default() {
        let dir = test_dir();
        let quiet = Limits { disks_max_bytes: 1 << 20, ..Limits::default() }; // no warning of the state filesystem
        let beside = default_cap_front(&running_dir()).unwrap();
        let mut cfg = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), quiet);
        assert_eq!(cfg.cap_report(&[]).unwrap(), ["capabilities: off"]);
        cfg.cap_service_uid = Some(Uid::Number(950));
        cfg.cap_uid_base = Some(920000);
        let defaulted = cfg.fill_cap_defaults(&running_dir());
        assert_eq!(defaulted, ["cap_front_sock", "cap_register_sock", "cap_front"]);
        assert_eq!(cfg.cap_report(&defaulted).unwrap(), [
            "capabilities: on",
            "cap_service_uid: 950 (given)",
            &format!("cap_front: {} (default)", beside.display()),
            "cap_uid_base: 920000 (given)",
            "cap_front_sock: /run/hostside-gateway/front.sock (default)",
            "cap_register_sock: /run/hostside-gateway/register.sock (default)",
        ]);
        // Some given, the rest by default: each line says which.
        let mut some = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), quiet);
        some.cap_service_uid = Some(Uid::Number(950));
        some.cap_uid_base = Some(920000);
        some.cap_front = Some(PathBuf::from("/opt/hostside-runner/hostside-gateway-front"));
        some.cap_register_sock = Some(PathBuf::from("/run/hostside-gateway/register.sock"));
        let defaulted = some.fill_cap_defaults(&running_dir());
        assert_eq!(defaulted, ["cap_front_sock"]);
        let lines = some.cap_report(&defaulted).unwrap();
        assert_eq!(lines, [
            "capabilities: on",
            "cap_service_uid: 950 (given)",
            "cap_front: /opt/hostside-runner/hostside-gateway-front (given)",
            "cap_uid_base: 920000 (given)",
            "cap_front_sock: /run/hostside-gateway/front.sock (default)",
            "cap_register_sock: /run/hostside-gateway/register.sock (given)",
        ]);

        // The old shape, all five given: nothing is filled, no line is marked `default`, and no
        // warning is said of it.
        let mut old = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), quiet);
        old.cap_service_uid = Some(Uid::Number(950));
        old.cap_uid_base = Some(920000);
        old.cap_front = Some(PathBuf::from("/opt/hostside-runner/hostside-gateway-front"));
        old.cap_front_sock = Some(PathBuf::from("/run/hostside-gateway/front.sock"));
        old.cap_register_sock = Some(PathBuf::from("/run/hostside-gateway/register.sock"));
        assert_eq!(old.fill_cap_defaults(&running_dir()), Vec::<&str>::new());
        let lines = old.cap_report(&[]).unwrap();
        assert_eq!(lines.len(), 6);
        assert!(lines.iter().skip(1).all(|l| l.ends_with("(given)")), "{lines:?}");
        assert!(old.warnings().is_empty(), "{:?}", old.warnings());
    }

    /// The problems of `text()` with some of its words changed and `limits` at its end, off the
    /// host, where `hostsided` is uid 900 and any other name 950.
    fn off_host_problems(changes: &[(&str, &str)], limits: &str) -> Vec<String> {
        let mut t = text();
        for (from, to) in changes {
            assert!(t.contains(from), "{from}");
            t = t.replacen(from, to, 1);
        }
        let dir = test_dir();
        let file = dir.path().join("runner.toml");
        std::fs::write(&file, format!("{t}\n[limits]\n{limits}\n")).unwrap();
        let user = |name: &str| Ok(name.parse().unwrap_or(if name == "hostsided" { 900 } else { 950 }));
        let off = OffHost { user: &user, unlooked: Default::default() };
        Config::load_and_check_off_host(&file, Path::new("/opt/hostside-runner"), &off).err().unwrap_or_default()
    }

    /// The services' own uids are known from the file, off the host as on it.
    #[test]
    fn a_pool_that_holds_a_services_uid_is_refused() {
        assert_eq!(off_host_problems(&[], ""), Vec::<String>::new());
        assert_eq!(
            off_host_problems(&[("vm_uid_base = 900000", "vm_uid_base = 899")], ""),
            ["vm_uid_base: its uids [899, 907) hold 900, which is listen.uid: guests would run as that service; choose `slots` uids that nobody has"]
        );
        assert_eq!(
            off_host_problems(&[("proxy_uid_base = 910000", "proxy_uid_base = 950\ncap_service_uid = \"gateway\"")], ""),
            ["proxy_uid_base: its uids [950, 958) hold 950, which is cap_service_uid: proxies would run as that service; choose `slots` uids that nobody has"]
        );
        assert_eq!(
            off_host_problems(&[("proxy_uid_base = 910000", "proxy_uid_base = 910000\ncap_uid_base = 44\ncap_service_uid = 51")], ""),
            ["cap_uid_base: its uids [44, 52) hold 51, which is cap_service_uid: fronts would run as that service; choose `slots` uids that nobody has"]
        );
        // A base the file does not write is said to be the default.
        assert_eq!(
            off_host_problems(&[("slots = ", "cap_service_uid = 920001\nslots = ")], ""),
            ["cap_uid_base: its uids [920000, 920008) hold 920001, which is cap_service_uid: fronts would run as that service; 920000 is the default: set cap_uid_base to `slots` uids that nobody has"]
        );
        // One past the pool's last is not in it.
        assert_eq!(off_host_problems(&[("vm_uid_base = 900000", "vm_uid_base = 892")], ""), Vec::<String>::new());
    }

    #[test]
    fn limits_that_refuse_every_create_and_paths_no_socket_can_have_are_refused() {
        assert_eq!(
            off_host_problems(&[], "disks_max_bytes = 1048575"),
            ["limits.disks_max_bytes: 1048575 is less than the smallest disk, 1 MiB (1048576): it is in bytes, and every create would be refused"]
        );
        assert_eq!(off_host_problems(&[], "disks_max_bytes = 1048576\nmax_lifetime_secs = 9223372036854775"), Vec::<String>::new());
        assert_eq!(off_host_problems(&[], "max_lifetime_secs = 9223372036854776"), ["limits.max_lifetime_secs: at most 9223372036854775"]);
        let listen = |path: &str| off_host_problems(&[("/run/hostside-runner/api.sock", path)], "");
        assert_eq!(listen("run/api.sock"), ["listen.path: run/api.sock is not an absolute path"]);
        assert!(listen("/run/x/../api.sock")[0].starts_with("listen.path: must have no `.`"));
        let long = format!("/run/{}", "x".repeat(socket_path::MAX - 4));
        assert_eq!(listen(&long), [format!("listen.path: is {} bytes, and a socket's path is at most {} ({long})", long.len(), socket_path::MAX)]);
        let cap = format!("cap_service_uid = 51\ncap_front_sock = {long:?}\nslots = ");
        let said = off_host_problems(&[("slots = ", &cap)], "");
        assert!(said.len() == 1 && said[0].starts_with("cap_front_sock: is "), "{said:?}");
        assert_eq!(off_host_problems(&[("vm_uid_base = 900000", "vm_uid_base = 4294967290")], ""), ["vm_uid_base: the range of slots runs past u32"]);
    }

    fn pool(key: &'static str, base: u32, slots: u16) -> Pool {
        Pool { key, what: "guests", base, slots }
    }

    #[test]
    fn accounts_in_the_pools_are_found_and_a_lookup_that_hangs_is_left() {
        let (a, b) = (pool("a", 100, 3), pool("b", 200, 3));
        let of = |uid: u32| Ok((uid == 102 || uid == 200).then(|| format!("u{uid}")));
        assert_eq!(accounts_in(&[a, b], Duration::from_secs(60), of), (vec![(b, 200, "u200".into()), (a, 102, "u102".into())], 0));
        // What a lookup fails for is not known, and the rest is still asked.
        let of = |uid: u32| if uid == 100 { Err(io::Error::from_raw_os_error(libc::EIO)) } else { Ok((uid == 101).then(|| "x".into())) };
        assert_eq!(accounts_in(&[a], Duration::from_secs(60), of), (vec![(a, 101, "x".into())], 1));
        // One that does not answer: what was found before it counts, and the wait has an end.
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let of = move |uid: u32| {
            if uid == 101 {
                let _ = held.recv();
            }
            Ok((uid == 100).then(|| "x".into()))
        };
        assert_eq!(accounts_in(&[a], Duration::from_millis(300), of), (vec![(a, 100, "x".into())], 2));
        drop(hold);
    }

    /// This host's own accounts, through the C library: root is one everywhere, and the uid just
    /// under `nobody`'s of a 16-bit system is nobody's.
    #[test]
    fn an_account_of_the_host_is_known_by_its_uid() {
        assert_eq!(account_of(0).unwrap().as_deref(), Some("root"));
        assert_eq!(account_of(4_100_000_000).unwrap(), None);
    }

    /// The whole rule on a host: a pool over the uids of its accounts names the key, the uid and
    /// the account, once.
    #[test]
    fn a_pool_that_holds_an_account_of_the_host_is_refused() {
        // The first account after root's, whatever this system calls it.
        let (uid, name) = (1..2000).find_map(|uid| account_of(uid).unwrap().map(|name| (uid, name))).expect("a system has accounts");
        let mut cfg: Config = toml::from_str(&text()).unwrap();
        cfg.listen.uid = "4100000000".into();
        cfg.vm_uid_base = uid;
        cfg.slots = 1;
        let (mut problems, mut report) = (Vec::new(), Vec::new());
        cfg.check_pools(&[], None, &mut problems, &mut report);
        assert_eq!(problems, [format!("vm_uid_base: its uids [{uid}, {}) hold {uid}, the account {name:?} of this host: guests would run as that user; choose `slots` uids that nobody has", uid + 1)]);
        assert_eq!(report, Vec::<String>::new());
        // A service's own account is said as the service, not twice.
        cfg.listen.uid = uid.to_string();
        problems.clear();
        cfg.check_pools(&[], None, &mut problems, &mut report);
        assert!(problems.len() == 1 && problems[0].contains("which is listen.uid"), "{problems:?}");
    }
}
