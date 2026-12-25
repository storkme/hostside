//! `hostside export` and `hostside import` (proposal 0018): pack a stopped, kept
//! sandbox into a local `.hsb` bundle file via the guest's `/usr/local/bin/hostside-bundle`,
//! and import one into a new stopped, kept sandbox on the same or another host.

use crate::api::{fields, pct, sb, Client, Error};
use crate::args::{ExportOpts, GrantSel, ImportOpts, New};
use crate::ndjson::{self, End, Line};
use crate::{create_body, limit_grants, out, progress, raw, resume_body, say, say_resume_unanswered, wait_for_room, CREATE_UNANSWERED, EXIT_INTERRUPTED};
use flate2::read::GzDecoder;
use hostside_client::display::{escape_display, escaped_path, said};
use hostside_client::units::{self, fmt_bytes, fmt_count};
use hostside_client::WAITING_FOR_ROOM;
use hyper::Method;
use rustix::fs::Access;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

/// Guest helper binary path (installed in guest images from 0.4.0 on).
pub const HELPER_BIN: &str = "/usr/local/bin/hostside-bundle";
/// Maximum allowed `manifest.json` size in a bundle (proposal 0018, §4).
pub const MAX_MANIFEST: usize = 1024 * 1024;
/// Maximum stdout/stderr kept from the helper command.
const HELPER_STDOUT_MAX: usize = 1024 * 1024;
const HELPER_STDERR_MAX: usize = 64 * 1024;
/// How long to retry opening the stream to the helper's Unix socket.
const SOCKET_WAIT: Duration = Duration::from_secs(15);
const SOCKET_RETRY_STEP: Duration = Duration::from_millis(50);
/// How long the helper's own reason is waited for after its stream broke.
const HELPER_REASON_WAIT: Duration = Duration::from_secs(5);
/// Session extend policy (proposal 0018, §3): under 5 minutes left, ask for 10; refused, ask for 1.
const EXTEND_THRESHOLD: Duration = Duration::from_secs(5 * 60);
const EXTEND_BIG_MS: u64 = 10 * 60 * 1000;
const EXTEND_SMALL_MS: u64 = 60 * 1000;
/// After an extend that got no answer from the broker's rules (a broken connection, a 5xx).
const EXTEND_RETRY: Duration = Duration::from_secs(10);
/// How long a Ctrl-C waits for the answer to a create or a resume already sent.
const UNDO_WAIT: Duration = Duration::from_secs(20);
/// Default keep expiry for `import` when `--keep` is omitted (matches `new`'s 1d default).
const DEFAULT_KEEP_MS: u64 = 86_400_000;
/// Progress line redraw interval on a terminal.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

/// Parsed manifest from a bundle's leading `manifest.json` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub raw: Value,
    pub format: u64,
    pub exported_at: String,
    pub sandbox: String,
    pub hostside: Option<String>,
    pub arch: String,
    pub base: String,
    /// The guest's system and release (`ubuntu 24.04`), where it said.
    pub os: Option<String>,
    pub disk_mib: u64,
    pub contents: Option<String>,
    pub bundle_disk: bool,
    pub used_profiles: Vec<String>,
    pub used_allow: Vec<String>,
    pub used_grants: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

/// Summary line printed on stdout by `hostside-bundle pack`.
#[derive(Debug, Clone, PartialEq)]
struct PackReport {
    bytes: u64,
    sha256: String,
    entries: u64,
    unpacked_bytes: u64,
    sockets: u64,
    changed: u64,
    left_out: Vec<PathBytes>,
    largest: Vec<PathBytes>,
}

/// Summary line printed on stdout by `hostside-bundle unpack`.
#[derive(Debug, Clone, PartialEq)]
struct UnpackReport {
    entries: u64,
    unpacked_bytes: u64,
    /// The new guest's own system and release, before the import is applied.
    os: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct PathBytes {
    path: String,
    bytes: u64,
}

/// Result of an attached helper command.
struct HelperResult {
    stdout: String,
    stderr: String,
    end: End,
}

/// Signal watcher: first signal cancels cleanly, second aborts cleanup.
struct Signals {
    tx: watch::Sender<u32>,
    task: tokio::task::JoinHandle<()>,
}

impl Signals {
    fn start() -> Result<Self, Error> {
        use tokio::signal::unix::{signal, SignalKind};
        let mut int = signal(SignalKind::interrupt()).map_err(|e| Error::other(format!("signals: {e}")))?;
        let mut term = signal(SignalKind::terminate()).map_err(|e| Error::other(format!("signals: {e}")))?;
        let mut hup = signal(SignalKind::hangup()).map_err(|e| Error::other(format!("signals: {e}")))?;
        let (tx, _rx) = watch::channel(0u32);
        let tx2 = tx.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = int.recv() => {},
                    _ = term.recv() => {},
                    _ = hup.recv() => {},
                }
                tx2.send_modify(|n| *n += 1);
            }
        });
        Ok(Signals { tx, task })
    }

    fn count(&self) -> u32 {
        *self.tx.borrow()
    }

    async fn wait_first(&self) {
        self.wait_more_than(0).await
    }

    async fn wait_second(&self) {
        self.wait_more_than(1).await
    }

    async fn wait_more_than(&self, seen: u32) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|&n| n > seen).await;
    }

    /// The broker's answer to a call that starts a sandbox. A Ctrl-C does not drop the call, which
    /// would leave the sandbox running and unnamed: the answer is waited for a little longer, so
    /// that the caller can undo it. `None`: a second Ctrl-C, or no answer in that time.
    async fn answer<T>(&self, call: impl std::future::Future<Output = T>) -> Option<T> {
        tokio::pin!(call);
        tokio::select! {
            biased;
            r = &mut call => return Some(r),
            _ = self.wait_first() => {}
        }
        say("hostside: interrupted; waiting for the broker's answer, to undo it (Ctrl-C again leaves now)");
        tokio::select! {
            biased;
            r = &mut call => Some(r),
            _ = self.wait_second() => None,
            _ = tokio::time::sleep(UNDO_WAIT) => None,
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Single-line in-place transfer progress on stderr (only when stderr is a terminal and not `--json`).
struct TransferProgress {
    enabled: bool,
    drawn: bool,
    start: Instant,
    last_draw: Option<Instant>,
}

impl TransferProgress {
    fn new(json_out: bool) -> Self {
        TransferProgress {
            enabled: progress::wanted(json_out),
            drawn: false,
            start: Instant::now(),
            last_draw: None,
        }
    }

    fn update_export(&mut self, sandbox: &str, bytes: u64) {
        if !self.enabled {
            return;
        }
        if self.last_draw.is_some_and(|t| t.elapsed() < PROGRESS_INTERVAL) {
            return;
        }
        let elapsed = progress::elapsed_text(self.start.elapsed().as_millis() as u64);
        let line = format!("exporting {}: {} ({elapsed})", escape_display(sandbox), fmt_bytes(bytes));
        self.draw(&line);
    }

    fn update_import(&mut self, file: &Path, sent: u64, total: u64) {
        if !self.enabled {
            return;
        }
        if self.last_draw.is_some_and(|t| t.elapsed() < PROGRESS_INTERVAL) {
            return;
        }
        let pct = if total == 0 { 100 } else { ((sent as u128 * 100) / total as u128).min(100) as u64 };
        let line = format!("importing {}: {} / {} ({pct}%)", escaped_path(file), fmt_bytes(sent), fmt_bytes(total));
        self.draw(&line);
    }

    fn draw(&mut self, text: &str) {
        let w = progress::width().max(1);
        let cut: String = text.chars().take(w).collect();
        let mut e = io::stderr().lock();
        let _ = write!(e, "\r\x1b[2K{cut}");
        let _ = e.flush();
        self.drawn = true;
        self.last_draw = Some(Instant::now());
    }

    fn clear(&mut self) {
        if self.drawn {
            let mut e = io::stderr().lock();
            let _ = write!(e, "\r\x1b[2K");
            let _ = e.flush();
            self.drawn = false;
        }
    }
}

impl Drop for TransferProgress {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Removes `FILE.part` when dropped unless disarmed (after rename), verifying device and inode
/// so another file placed at the same path is never touched.
struct PartGuard {
    path: PathBuf,
    id: Option<(u64, u64)>,
}

impl PartGuard {
    /// Guards the file just created at `path`, by its metadata. Without that nothing could tell the
    /// file from another later, so it is removed now.
    fn new(path: PathBuf, meta: io::Result<fs::Metadata>) -> Result<Self, Error> {
        match meta {
            Ok(m) => Ok(PartGuard { path, id: Some((m.dev(), m.ino())) }),
            Err(e) => {
                let _ = fs::remove_file(&path);
                Err(Error::other(format!("{}: {e}", escaped_path(&path))))
            }
        }
    }

    fn disarm(&mut self) {
        self.id = None;
    }

    fn remove_now(&mut self) {
        if let Some(id) = self.id.take() {
            let now = fs::symlink_metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
            if now == Some(id) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

impl Drop for PartGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Random 16-hex token for the guest socket path (`/run/bundle-<hex>/s`).
/// The first component under `/run/` is `bundle-<hex>`, which is neither `hostside` nor `sb`
/// (crates/agent/src/connect.rs).
fn random_socket_path() -> String {
    let mut b = [0u8; 8];
    if File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let t = (units::now_ms() as u64) ^ ((std::process::id() as u64) << 32);
        b.copy_from_slice(&t.to_be_bytes());
    }
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("/run/bundle-{hex}/s")
}

/// `FILE.part` beside `FILE`.
pub fn part_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_os_string();
    s.push(".part");
    PathBuf::from(s)
}

/// Parent directory of `path` (`.` when bare).
fn parent_dir(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Verify `dir` exists, is a directory, and is writable by this process.
fn check_dir_writable(dir: &Path) -> Result<(), Error> {
    let meta = fs::metadata(dir).map_err(|e| Error::other(format!("{}: {e}", escaped_path(dir))))?;
    if !meta.is_dir() {
        return Err(Error::other(format!("{}: not a directory", escaped_path(dir))));
    }
    rustix::fs::access(dir, Access::WRITE_OK | Access::EXEC_OK)
        .map_err(|e| Error::other(format!("{}: directory is not writable: {}", escaped_path(dir), io::Error::from(e))))
}

/// Create `FILE.part` exclusively with mode `0600` (`O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
/// If an old `.part` file exists and is our own (regular file, not a symlink, owned by our uid,
/// mode `0600`), remove it once and retry exclusive creation.
fn create_part_file(part: &Path) -> Result<(File, PartGuard), Error> {
    let open_excl = || {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(part)
    };
    let f = match open_excl() {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(part)
                .map_err(|err| Error::other(format!("{}: {err}", escaped_path(part))))?;
            let my_uid = rustix::process::geteuid().as_raw();
            let is_ours = meta.file_type().is_file()
                && meta.uid() == my_uid
                && (meta.permissions().mode() & 0o777) == 0o600;
            if !is_ours {
                return Err(Error::other(format!(
                    "{}: partial file already exists and is not an old partial file of ours",
                    escaped_path(part)
                )));
            }
            fs::remove_file(part).map_err(|err| Error::other(format!("{}: {err}", escaped_path(part))))?;
            open_excl().map_err(|err| Error::other(format!("{}: {err}", escaped_path(part))))?
        }
        Err(e) => return Err(Error::other(format!("{}: {e}", escaped_path(part)))),
    };
    let guard = PartGuard::new(part.to_path_buf(), f.metadata())?;
    Ok((f, guard))
}

/// Check that the broker's `/v1/status` carries non-null `arch` and `base` (0.4.0+).
fn require_host_arch_and_base(status: &Value) -> Result<(String, String), Error> {
    let obj = status.as_object().ok_or_else(|| Error::other("the broker's status is not a JSON object"))?;
    if !obj.contains_key("arch") || !obj.contains_key("base") {
        return Err(Error::other(
            "this host's broker is older than 0.4.0 (its status has no arch or base); upgrade the host",
        ));
    }
    let arch = obj
        .get("arch")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::other("this host's status has no arch (null); wait for the host's health check or upgrade the runner")
        })?;
    let base = obj
        .get("base")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::other("this host's status has no base image (null); wait for the host's health check or upgrade the runner")
        })?;
    Ok((arch.to_string(), base.to_string()))
}

/// The label of a sandbox an import made, and the one it has until the bundle is applied.
const IMPORTED: &str = "import";
const UNFINISHED: &str = "import-unfinished";

/// Whether this host's resume takes a `task` (HS-275): the first release with it is the one after
/// 0.4.0. An older one refuses the field, which would end the import at its last step. A build
/// between the two says 0.4.0 and is taken as an old one: its import works, with the one label.
fn resume_takes_task(status: &Value) -> bool {
    let version = status.get("version").and_then(Value::as_str).unwrap_or("");
    let parts: Option<Vec<u64>> = version.split('.').map(|p| p.parse().ok()).collect();
    matches!(parts.as_deref(), Some(v @ [_, _, _]) if *v >= [0, 5, 0][..])
}

/// Parse an octal field from a 512-byte tar header.
fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        return Err("tar header uses base-256 size (exceeds manifest limit)".into());
    }
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "tar header field is not valid ASCII".to_string())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal field in tar header: {}", escape_display(s)))
}

/// Decode the start of a bundle's gzip member and its first 512-byte tar header directly
/// (without linking `hostside-agent`), reading at most 1 MiB for `manifest.json`.
pub fn read_manifest<R: Read>(reader: R) -> Result<Manifest, String> {
    let mut gz = GzDecoder::new(reader);
    let mut hdr = [0u8; 512];
    gz.read_exact(&mut hdr).map_err(|e| format!("cannot read bundle header: {e}"))?;
    if hdr.iter().all(|&b| b == 0) {
        return Err("bundle archive is empty".into());
    }
    // Verify ustar / GNU tar magic.
    if &hdr[257..263] != b"ustar\0" && &hdr[257..263] != b"ustar " {
        return Err("bundle is not a tar archive (missing ustar magic)".into());
    }
    // Verify header checksum (unsigned sum with checksum field [148..156] as spaces).
    let expected_sum = parse_tar_octal(&hdr[148..156])?;
    let actual_sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(b) })
        .sum();
    if actual_sum != expected_sum {
        return Err("bundle tar header checksum mismatch".into());
    }
    // First entry must be a regular file named `manifest.json`.
    let kind = hdr[156];
    if kind != b'0' && kind != 0 {
        return Err("bundle's first entry is not a regular file (expected manifest.json)".into());
    }
    let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name = &hdr[..name_end];
    let prefix = if &hdr[257..263] == b"ustar\0" {
        let p_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        &hdr[345..345 + p_end]
    } else {
        &[][..]
    };
    let full_name_ok = prefix.is_empty() && name == b"manifest.json";
    if !full_name_ok {
        return Err("bundle's first entry is not manifest.json".into());
    }
    let size = parse_tar_octal(&hdr[124..136])?;
    if size > MAX_MANIFEST as u64 {
        return Err(format!("bundle manifest.json is {} bytes (limit is {} bytes)", size, MAX_MANIFEST));
    }
    let mut buf = vec![0u8; size as usize];
    gz.read_exact(&mut buf).map_err(|e| format!("cannot read bundle manifest.json: {e}"))?;
    let v: Value = serde_json::from_slice(&buf).map_err(|e| format!("bundle manifest.json is not valid JSON: {e}"))?;
    parse_manifest_value(v)
}

/// Validate a parsed `manifest.json` JSON value (accepting unknown keys under `recorded` and `labels`).
pub fn parse_manifest_value(v: Value) -> Result<Manifest, String> {
    let obj = v.as_object().ok_or_else(|| "bundle manifest must be a JSON object".to_string())?;
    let format = match obj.get("format") {
        Some(f) => match f.as_u64() {
            Some(1) => 1,
            Some(other) => return Err(format!("unsupported bundle format {other} (this hostside supports format 1)")),
            None => return Err("bundle manifest format must be 1".into()),
        },
        None => return Err("bundle manifest has no format field".into()),
    };
    let rec = obj
        .get("recorded")
        .and_then(Value::as_object)
        .ok_or_else(|| "bundle manifest is missing recorded object".to_string())?;
    let req_str = |k: &str| -> Result<String, String> {
        rec.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .ok_or_else(|| format!("bundle manifest is missing recorded.{k}"))
    };
    let exported_at = req_str("exported_at")?;
    let sandbox = req_str("sandbox")?;
    let arch = req_str("arch")?;
    let base = req_str("base")?;
    let disk_mib = rec
        .get("disk_mib")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or_else(|| "bundle manifest is missing positive recorded.disk_mib".to_string())?;
    let hostside = rec.get("hostside").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    let os = rec.get("os").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    let contents = rec.get("contents").and_then(Value::as_str).map(String::from);
    let bundle_disk = rec.get("bundle_disk").and_then(Value::as_bool).unwrap_or(false);
    let used = rec.get("used").and_then(Value::as_object);
    let str_vec = |o: Option<&Map<String, Value>>, k: &str| -> Vec<String> {
        o.and_then(|u| u.get(k))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default()
    };
    let used_profiles = str_vec(used, "profiles");
    let used_allow = str_vec(used, "allow");
    let used_grants = str_vec(used, "grants");
    let mut labels = BTreeMap::new();
    if let Some(lbls) = obj.get("labels").and_then(Value::as_object) {
        for (k, val) in lbls {
            let s = val.as_str().map(String::from).unwrap_or_else(|| val.to_string());
            labels.insert(k.clone(), s);
        }
    }
    Ok(Manifest {
        raw: v,
        format,
        exported_at,
        sandbox,
        hostside,
        arch,
        base,
        os,
        disk_mib,
        contents,
        bundle_disk,
        used_profiles,
        used_allow,
        used_grants,
        labels,
    })
}

/// Extract profiles from a sandbox JSON object (`profiles` array or single `profile` string).
fn sandbox_profiles(sb_obj: &Value) -> Vec<String> {
    if let Some(arr) = sb_obj.get("profiles").and_then(Value::as_array) {
        arr.iter().filter_map(Value::as_str).map(String::from).collect()
    } else if let Some(one) = sb_obj.get("profile").and_then(Value::as_str) {
        vec![one.to_string()]
    } else {
        Vec::new()
    }
}

fn sandbox_strings(sb_obj: &Value, key: &str) -> Vec<String> {
    sb_obj
        .get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default()
}

/// Background session extender (proposal 0018, §3):
/// whenever less than 5 minutes are left on the session, ask for 10 minutes; if refused, ask
/// for 1 minute; if refused or nothing is gained, record the limit and let the job continue to
/// the session's end.
fn spawn_extender(
    client: Client,
    sandbox: String,
    expires_at: Option<String>,
    limit_hit: Arc<Mutex<Option<String>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(mut expires_ms) = expires_at.as_deref().and_then(units::parse_time_ms) else {
            return;
        };
        let mut deadline =
            tokio::time::Instant::now() + Duration::from_millis((expires_ms - units::now_ms()).max(0) as u64);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left > EXTEND_THRESHOLD {
                tokio::time::sleep(left - EXTEND_THRESHOLD).await;
            }
            let path = sb(&sandbox, "/extend");
            let attempt = match client.json(Method::POST, &path, Some(&json!({"ms": EXTEND_BIG_MS}))).await {
                Ok((v, _)) => Ok(v),
                Err(_) => client
                    .json(Method::POST, &path, Some(&json!({"ms": EXTEND_SMALL_MS})))
                    .await
                    .map(|(v, _)| v),
            };
            match attempt {
                Ok(v) => {
                    let new_ms = v
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .and_then(units::parse_time_ms);
                    match new_ms {
                        Some(ms) if ms > expires_ms => {
                            expires_ms = ms;
                            deadline = tokio::time::Instant::now()
                                + Duration::from_millis((expires_ms - units::now_ms()).max(0) as u64);
                            // Brief pause to avoid tight looping when the host's extend cap is under 5 minutes.
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        _ => {
                            *limit_hit.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some("the session's extend limit was reached (extend gained no time)".into());
                            return;
                        }
                    }
                }
                // Only a refusal is a limit; anything else is asked again until the session's end.
                Err(e) if !matches!(e, Error::Broker { status, .. } if status < 500) => {
                    if tokio::time::Instant::now() >= deadline {
                        return;
                    }
                    tokio::time::sleep(EXTEND_RETRY).await;
                }
                Err(e) => {
                    *limit_hit.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("the session's extend limit was reached ({e})"));
                    return;
                }
            }
        }
    })
}

/// Append the recorded extend-limit reason to an error if one was hit.
fn attach_extend_limit(err: Error, limit_hit: &Arc<Mutex<Option<String>>>) -> Error {
    let reason = limit_hit.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match reason {
        Some(r) => Error::other(format!("{err}; {r}")),
        None => err,
    }
}

/// Start an attached root command (no shell, no `timeout_ms`) and follow its ND-JSON output
/// on a background task, returning `(command_id, handle)`.
async fn start_root_cmd(
    c: &Client,
    sandbox: &str,
    command: &str,
    args: &[String],
) -> Result<(Option<String>, tokio::task::JoinHandle<HelperResult>), Error> {
    let body = json!({
        "command": command,
        "args": args,
        "sudo": true,
    });
    let resp = c.open(Method::POST, &sb(sandbox, "/commands"), Some(&body)).await?;
    let cmd_id = resp
        .headers()
        .get("broker-command-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let handle = tokio::spawn(async move {
        let mut stdout = String::new();
        let mut stderr = String::new();
        let end = ndjson::follow(resp.into_body(), |line, _| {
            if let Line::Out { stderr: is_err, data } = line {
                if *is_err {
                    let room = HELPER_STDERR_MAX.saturating_sub(stderr.len());
                    if room > 0 {
                        let cut = floor_char_boundary(data, room);
                        stderr.push_str(&data[..cut]);
                    }
                } else {
                    let room = HELPER_STDOUT_MAX.saturating_sub(stdout.len());
                    if room > 0 {
                        let cut = floor_char_boundary(data, room);
                        stdout.push_str(&data[..cut]);
                    }
                }
            }
        })
        .await;
        HelperResult { stdout, stderr, end }
    });
    Ok((cmd_id, handle))
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if s.len() <= max_bytes {
        return s.len();
    }
    let mut i = max_bytes;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Detect a missing `/usr/local/bin/hostside-bundle` (guest image older than 0.4.0).
fn is_missing_bundle_helper(res: &HelperResult) -> bool {
    let code = match res.end {
        End::Exit { code, timed_out: false, .. } => code,
        _ => return false,
    };
    if code != Some(127) && code.is_some() {
        return false;
    }
    let t = res.stderr.trim();
    if code.is_none() && t.is_empty() {
        return true;
    }
    t.contains(HELPER_BIN)
        && (t.ends_with(&format!(": {}", libc::ENOENT))
            || t.contains("No such file or directory")
            || t.contains("not found"))
        || (code == Some(127) && t.is_empty())
}

/// Format a non-zero or failed helper result as an `Error`.
fn helper_failure(res: &HelperResult, role: &str) -> Error {
    if is_missing_bundle_helper(res) {
        return Error::other(format!(
            "this host's guest image does not have {HELPER_BIN} (hostside 0.4.0 is required for {role})"
        ));
    }
    let detail = res.stderr.trim();
    if role == "import" && cut_short(detail) {
        return Error::other(CUT_SHORT);
    }
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {}", said(detail))
    };
    match &res.end {
        End::Exit { code: Some(c), timed_out: false, .. } => {
            Error::other(format!("the bundle helper failed (exit {c}){suffix}"))
        }
        End::Exit { timed_out: true, .. } => {
            Error::other(format!("the bundle helper timed out{suffix}"))
        }
        End::Exit { code: None, .. } => {
            Error::other(format!("the bundle helper could not be started{suffix}"))
        }
        End::Error { code, message } => {
            Error::other(format!(
                "the bundle helper stream failed ({}: {}){suffix}",
                escape_display(code),
                escape_display(message)
            ))
        }
        End::Broke(why) => {
            Error::other(format!("the bundle helper's connection broke ({why}){suffix}"))
        }
        End::Cut(_) | End::Running => {
            Error::other(format!("the bundle helper ended unexpectedly{suffix}"))
        }
    }
}

/// The end of a transfer whose stream broke (`broke`). The helper's own reason is the better one, so
/// it is waited for a little, unless the helper has ended already (`done`). `Ok(None)`: a Ctrl-C.
async fn after_break<T>(
    helper: &mut tokio::task::JoinHandle<HelperResult>,
    done: Option<HelperResult>,
    signals: &Signals,
    role: &str,
    broke: Error,
) -> Result<Option<T>, Error> {
    let res = match done {
        Some(res) => Some(res),
        None => tokio::select! {
            biased;
            _ = signals.wait_first() => {
                helper.abort();
                return Ok(None);
            }
            r = tokio::time::timeout(HELPER_REASON_WAIT, &mut *helper) => r.ok().and_then(Result::ok),
        },
    };
    match res {
        Some(res) if !matches!(res.end, End::Exit { code: Some(0), timed_out: false, .. }) => Err(helper_failure(&res, role)),
        _ => Err(broke),
    }
}

/// Whether a `/stream` error means the helper has not bound/listened on its Unix socket yet.
fn is_socket_not_ready(e: &Error) -> bool {
    match e {
        Error::Broker { code, .. } if code == "broker_no_such_file" || code == "broker_not_found" => true,
        Error::Broker { code, message, .. }
            if code == "broker_upstream" && message.contains("could not connect to the guest target") =>
        {
            true
        }
        _ => false,
    }
}

enum ConnectOutcome {
    Connected(hostside_client::ssh::Conn, bytes::Bytes, Option<HelperResult>),
    Interrupted,
}

/// Retry opening `/stream?unix=<sock>` until connected, the helper exits early, Ctrl-C arrives,
/// or `SOCKET_WAIT` expires.
///
/// A small export bundle can fit entirely inside the kernel socket buffer, so the helper may
/// accept, write, close, and exit 0 before the client finishes reading the 101 upgrade. We
/// therefore poll the in-flight stream connect ahead of helper completion, and if the helper
/// finishes with exit 0 while an open is in flight we still let that open complete and hand
/// its `HelperResult` back alongside the connected stream.
async fn connect_helper_socket(
    c: &Client,
    sandbox: &str,
    sock: &str,
    role: &str,
    helper: &mut tokio::task::JoinHandle<HelperResult>,
    signals: &Signals,
) -> Result<ConnectOutcome, Error> {
    let query = format!("unix={}", pct(sock, true));
    let deadline = tokio::time::Instant::now() + SOCKET_WAIT;
    let mut helper_done: Option<HelperResult> = None;
    loop {
        if signals.count() >= 1 {
            return Ok(ConnectOutcome::Interrupted);
        }
        let open = c.stream(sandbox, &query);
        let attempt = if helper_done.is_some() {
            tokio::select! {
                biased;
                _ = signals.wait_first() => return Ok(ConnectOutcome::Interrupted),
                r = open => r,
            }
        } else {
            tokio::pin!(open);
            tokio::select! {
                biased;
                _ = signals.wait_first() => return Ok(ConnectOutcome::Interrupted),
                r = &mut open => r,
                res = &mut *helper => {
                    let res = res.map_err(|e| Error::other(format!("bundle helper task failed: {e}")))?;
                    if !matches!(res.end, End::Exit { code: Some(0), timed_out: false, .. }) {
                        return Err(helper_failure(&res, role));
                    }
                    helper_done = Some(res);
                    tokio::select! {
                        biased;
                        _ = signals.wait_first() => return Ok(ConnectOutcome::Interrupted),
                        r = open => r,
                    }
                }
            }
        };
        match attempt {
            Ok((stream, ahead)) => return Ok(ConnectOutcome::Connected(stream, ahead, helper_done)),
            Err(e) if is_socket_not_ready(&e) => {
                if helper_done.is_some() {
                    return Err(Error::other("the bundle helper exited before opening its stream"));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(Error::other(format!(
                        "timed out waiting for the bundle helper's socket ({e})"
                    )));
                }
                tokio::select! {
                    biased;
                    _ = signals.wait_first() => return Ok(ConnectOutcome::Interrupted),
                    res = &mut *helper => {
                        let res = res.map_err(|e| Error::other(format!("bundle helper task failed: {e}")))?;
                        return Err(match res.end {
                            End::Exit { code: Some(0), timed_out: false, .. } => {
                                Error::other("the bundle helper exited before opening its stream")
                            }
                            _ => helper_failure(&res, role),
                        });
                    }
                    _ = tokio::time::sleep(SOCKET_RETRY_STEP) => {}
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn parse_path_bytes_list(v: Option<&Value>) -> Vec<PathBytes> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let path = item.get("path")?.as_str()?.to_string();
                    let bytes = item.get("bytes")?.as_u64()?;
                    Some(PathBytes { path, bytes })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_pack_report(stdout: &str) -> Result<PackReport, Error> {
    let line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| Error::other("the bundle helper printed no summary line"))?;
    let v: Value = serde_json::from_str(line)
        .map_err(|e| Error::other(format!("the bundle helper's summary is not valid JSON: {e}")))?;
    let bytes = v
        .get("bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::other("the bundle helper's summary is missing bytes"))?;
    let sha256 = v
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| Error::other("the bundle helper's summary has an invalid sha256"))?
        .to_ascii_lowercase();
    let entries = v
        .get("entries")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::other("the bundle helper's summary is missing entries"))?;
    let unpacked_bytes = v
        .get("unpacked_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::other("the bundle helper's summary is missing unpacked_bytes"))?;
    let sockets = v.get("sockets").and_then(Value::as_u64).unwrap_or(0);
    let changed = v.get("changed").and_then(Value::as_u64).unwrap_or(0);
    let left_out = parse_path_bytes_list(v.get("left_out"));
    let largest = parse_path_bytes_list(v.get("largest"));
    Ok(PackReport { bytes, sha256, entries, unpacked_bytes, sockets, changed, left_out, largest })
}

fn parse_unpack_report(stdout: &str) -> Result<UnpackReport, Error> {
    let line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| Error::other("the bundle helper printed no summary line"))?;
    let v: Value = serde_json::from_str(line)
        .map_err(|e| Error::other(format!("the bundle helper's summary is not valid JSON: {e}")))?;
    let entries = v
        .get("entries")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::other("the bundle helper's summary is missing entries"))?;
    let unpacked_bytes = v
        .get("unpacked_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::other("the bundle helper's summary is missing unpacked_bytes"))?;
    let os = v.get("os").and_then(Value::as_str).map(String::from);
    Ok(UnpackReport { entries, unpacked_bytes, os })
}

/// Best-effort stop of a sandbox during export failure/interrupt cleanup.
async fn stop_after_export_abort(c: &Client, name: &str, signals: &Signals) -> Result<(), Error> {
    let path = sb(name, "/stop");
    tokio::select! {
        biased;
        r = c.call(Method::POST, &path, None) => r.map(|_| ()),
        _ = signals.wait_second() => Err(Error::other("interrupted again while stopping the sandbox")),
    }
}

/// Best-effort delete of a sandbox after an import failure or interrupt, always reporting what
/// happened (and naming the sandbox if deletion failed).
async fn delete_imported_sandbox(c: &Client, name: &str, signals: &Signals) {
    let shown = escape_display(name);
    let path = sb(name, "");
    let res = tokio::select! {
        biased;
        r = c.call(Method::DELETE, &path, None) => r.map(|_| ()),
        _ = signals.wait_second() => Err(Error::other("interrupted again while deleting")),
    };
    match res {
        Ok(()) => say(&format!("hostside: deleted {shown}")),
        Err(e) => say(&format!(
            "hostside: could not delete {shown}: {e} (remove it with: hostside rm {shown})"
        )),
    }
}

fn hex_sha256(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What an export records and allows, from the broker's answers before the resume.
struct ExportPlan {
    manifest: Value,
    max_size: u64,
}

/// A bundle that is whole in FILE.part, and what the helper said of it.
struct Packed {
    report: PackReport,
    bytes: u64,
    sha256: String,
}

/// `hostside export BOX FILE ...`
pub async fn run_export(c: &Client, opts: &ExportOpts, json_out: bool) -> Result<i32, Error> {
    let shown_box = escape_display(&opts.name);

    // 1. Local pre-flight checks before touching the broker.
    check_destination(opts)?;

    // 2. Broker pre-flight checks before resuming anything.
    let plan = plan_export(c, opts).await?;

    // 3. Create FILE.part (0600, O_EXCL; replaces an old one of ours) before resuming.
    let signals = Signals::start()?;
    let part = part_path(&opts.file);
    let (mut part_file, mut part_guard) = create_part_file(&part)?;

    if signals.count() >= 1 {
        part_guard.remove_now();
        say("hostside: interrupted");
        return Ok(EXIT_INTERRUPTED);
    }

    // 4. Resume the sandbox (no `own`, no `timeout_ms` change).
    let Some(resumed) = resume_for_export(c, opts, &signals, &mut part_guard).await? else {
        return Ok(EXIT_INTERRUPTED);
    };

    // From here on, the sandbox is running: any failure or Ctrl-C removes FILE.part AND stops it.
    let limit_hit = Arc::new(Mutex::new(None));
    let extender = spawn_extender(
        c.clone(),
        opts.name.clone(),
        resumed.get("expires_at").and_then(Value::as_str).map(String::from),
        limit_hit.clone(),
    );
    let mut prog = TransferProgress::new(json_out);

    let work_result = pack_into_part(c, opts, &plan, &signals, &part, &mut part_file, &mut prog).await;

    extender.abort();
    prog.clear();
    drop(part_file);

    let packed = match work_result {
        Ok(Some(packed)) => packed,
        Ok(None) => {
            // Ctrl-C / signal: remove FILE.part and stop the sandbox.
            part_guard.remove_now();
            stop_interrupted_export(c, opts, &signals).await;
            return Ok(EXIT_INTERRUPTED);
        }
        Err(e) => {
            part_guard.remove_now();
            let err = attach_extend_limit(e, &limit_hit);
            stop_failed_export(c, opts, &signals).await;
            return Err(err);
        }
    };

    // 5. Rename FILE.part -> FILE and fsync the parent directory.
    if let Err(e) = rename_bundle(&part, &opts.file, opts.force) {
        part_guard.remove_now();
        stop_failed_export(c, opts, &signals).await;
        return Err(e);
    }
    part_guard.disarm();
    if let Ok(d) = File::open(parent_dir(&opts.file)) {
        let _ = d.sync_all();
    }

    // 6. Stop the sandbox (a failure after rename is a warning, since the file is whole).
    if let Err(e) = c.call(Method::POST, &sb(&opts.name, "/stop"), None).await {
        say(&format!("hostside: warning: could not stop {shown_box} after export: {e} (it stops by itself once idle, or when its session ends; to stop it now: hostside stop {shown_box})"));
    }

    print_export_done(opts, plan.manifest, &packed, json_out);
    Ok(0)
}

/// FILE names a file that may be written, in a directory that can be. The broker is not asked.
fn check_destination(opts: &ExportOpts) -> Result<(), Error> {
    let shown_file = escaped_path(&opts.file);
    if opts.file.as_os_str().is_empty() || opts.file.as_os_str().as_bytes().ends_with(b"/") {
        return Err(Error::Usage(format!("{shown_file}: must name a file, not a directory")));
    }
    if let Ok(meta) = fs::symlink_metadata(&opts.file) {
        if meta.is_dir() {
            return Err(Error::other(format!("{shown_file}: is a directory")));
        }
        if !opts.force {
            return Err(Error::other(format!("{shown_file}: already exists (pass --force to replace)")));
        }
    }
    check_dir_writable(parent_dir(&opts.file))
}

/// The status and the sandbox as the broker has them: whether it can be exported, the manifest to
/// record, and the largest bundle taken. Reads only.
async fn plan_export(c: &Client, opts: &ExportOpts) -> Result<ExportPlan, Error> {
    let shown_box = escape_display(&opts.name);
    let (status, _) = c.json(Method::GET, "/v1/status", None).await?;
    let (host_arch, _host_base) = require_host_arch_and_base(&status)?;

    let (sb_obj, _) = c.json(Method::GET, &sb(&opts.name, ""), None).await?;
    check_exportable(&shown_box, &sb_obj)?;
    // Read the sandbox's own base image BEFORE resuming: the image it was last used on.
    let Some(sandbox_base) = sb_obj.get("base").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Err(Error::other(format!(
            "{shown_box}: it has not run since the host was upgraded; run it once, stop it, and export again"
        )));
    };
    let disk_mib = fields::read(&sb_obj, fields::DISK_READ)
        .filter(|&d| d > 0)
        .ok_or_else(|| Error::other(format!("{shown_box}: broker did not report disk size")))?;
    let default_max_bytes = {
        let disk_bytes = disk_mib.saturating_mul(units::MIB);
        disk_bytes.saturating_add(disk_bytes / 10)
    };
    let max_size = opts.max_size.unwrap_or(default_max_bytes);

    let used_profiles = sandbox_profiles(&sb_obj);
    let used_allow = sandbox_strings(&sb_obj, "allow");
    let used_grants = sandbox_strings(&sb_obj, "grants");
    let mut labels_map = Map::new();
    for (k, v) in &opts.labels {
        labels_map.insert(k.clone(), json!(v));
    }
    let manifest = json!({
        "format": 1,
        "recorded": {
            "exported_at": units::rfc3339_now(),
            "sandbox": opts.name,
            "hostside": hostside_client::build_stamp::VERSION,
            "arch": host_arch,
            "base": sandbox_base,
            "disk_mib": disk_mib,
            "contents": if opts.with_caches { "with-caches" } else { "no-caches" },
            "used": {
                "profiles": used_profiles,
                "allow": used_allow,
                "grants": used_grants,
            },
        },
        "labels": Value::Object(labels_map),
    });
    Ok(ExportPlan { manifest, max_size })
}

/// Only a kept, stopped sandbox that is neither protected nor held.
fn check_exportable(shown_box: &str, sb_obj: &Value) -> Result<(), Error> {
    let persistent = sb_obj.get("persistent").and_then(Value::as_bool).unwrap_or(false);
    if !persistent {
        return Err(Error::other(format!(
            "{shown_box} is not a kept sandbox: only a kept sandbox can be exported"
        )));
    }
    let sb_status = sb_obj.get("status").and_then(Value::as_str).unwrap_or("");
    if sb_status == "running" {
        return Err(Error::other(format!(
            "{shown_box} is running; stop it first (hostside stop {shown_box})"
        )));
    }
    if sb_status != "stopped" {
        return Err(Error::other(format!(
            "{shown_box} is {} (must be stopped to export)",
            escape_display(sb_status)
        )));
    }
    if sb_obj.get("protected").and_then(Value::as_bool) == Some(true) {
        return Err(Error::other(format!(
            "{shown_box} is protected; unprotect it first (hostside unprotect {shown_box})"
        )));
    }
    if sb_obj.get("held").and_then(Value::as_bool) == Some(true) {
        return Err(Error::other(format!(
            "{shown_box} is held by an operator and cannot be exported"
        )));
    }
    Ok(())
}

/// Resumes the sandbox and returns the broker's answer. `None`: a Ctrl-C, and then no answer or a
/// failure; what is to be said of it has been said. FILE.part is removed here then, and on an error;
/// where the resume may have been done all the same, the sandbox is asked to stop.
async fn resume_for_export(c: &Client, opts: &ExportOpts, signals: &Signals, part_guard: &mut PartGuard) -> Result<Option<Value>, Error> {
    let shown_box = escape_display(&opts.name);
    let resume_path = sb(&opts.name, "/resume");
    let empty_body = json!({});
    // After a Ctrl-C with an answer, the steps below see the signal first: they stop the sandbox.
    let resumed = match signals.answer(c.json(Method::POST, &resume_path, Some(&empty_body))).await {
        Some(r) => r,
        None => {
            part_guard.remove_now();
            // Its name is known, so it is asked to stop, unless a second Ctrl-C said to leave now.
            // The resume is still unanswered: a stop that comes first is answered as done, and
            // the sandbox starts after it. So this never says that it is stopped.
            if stop_after_export_abort(c, &opts.name, signals).await.is_ok() {
                say(&format!("hostside: interrupted; asked {shown_box} to stop (check with hostside show {shown_box})"));
                return Ok(None);
            }
            say(&format!("hostside: interrupted; {shown_box} may have started (check with hostside show {shown_box})"));
            return Ok(None);
        }
    };
    match resumed {
        Ok((v, _)) => Ok(Some(v)),
        Err(e) => {
            part_guard.remove_now();
            let unanswered = e.may_have_been_done();
            // The link may be back, or hang: this stop is waited for no longer than an answer after a
            // Ctrl-C, and the next Ctrl-C leaves it.
            let (seen, stop_path) = (signals.count(), sb(&opts.name, "/stop"));
            let asked = unanswered && tokio::select! {
                biased;
                r = c.call(Method::POST, &stop_path, None) => r.is_ok(),
                _ = signals.wait_more_than(seen) => false,
                _ = tokio::time::sleep(UNDO_WAIT) => false,
            };
            let interrupted = signals.count() >= 1;
            if interrupted {
                say(&format!("hostside: interrupted; the resume of {shown_box} failed: {e}"));
            }
            // As above, this never says that it is stopped.
            if asked {
                say(&format!("hostside: the resume was not answered; asked {shown_box} to stop (check with hostside show {shown_box})"));
            } else if unanswered {
                say_resume_unanswered(&opts.name);
            }
            if interrupted { Ok(None) } else { Err(e) }
        }
    }
}

/// The guest helper's arguments.
fn pack_args(opts: &ExportOpts, sock: &str, manifest: &Value) -> Vec<String> {
    let mut helper_args = vec![
        "pack".to_string(),
        "--upper".to_string(),
        "/work/.sb/root/upper".to_string(),
        "--work".to_string(),
        "/work".to_string(),
        "--socket".to_string(),
        sock.to_string(),
        "--manifest".to_string(),
        manifest.to_string(),
    ];
    if opts.with_caches {
        helper_args.push("--with-caches".to_string());
    }
    for ex in &opts.exclude {
        helper_args.push("--exclude".to_string());
        helper_args.push(ex.clone());
    }
    helper_args
}

/// Runs the helper in the sandbox and writes what it sends to FILE.part, checked against the
/// helper's own count and hash and synced. `None`: a Ctrl-C. Removing FILE.part and stopping the
/// sandbox are the caller's, whatever this returns.
async fn pack_into_part(
    c: &Client,
    opts: &ExportOpts,
    plan: &ExportPlan,
    signals: &Signals,
    part: &Path,
    part_file: &mut File,
    prog: &mut TransferProgress,
) -> Result<Option<Packed>, Error> {
    let sock = random_socket_path();
    let helper_args = pack_args(opts, &sock, &plan.manifest);
    let (_cmd_id, mut helper) = tokio::select! {
        biased;
        _ = signals.wait_first() => return Ok(None),
        r = start_root_cmd(c, &opts.name, HELPER_BIN, &helper_args) => r?,
    };
    let (stream, ahead, helper_done) = match connect_helper_socket(c, &opts.name, &sock, "export", &mut helper, signals).await? {
        ConnectOutcome::Connected(s, a, done) => (s, a, done),
        ConnectOutcome::Interrupted => {
            helper.abort();
            return Ok(None);
        }
    };
    // Keep the write half open until the helper command finishes (proposal 0018, §3).
    let (mut rd, _wr) = tokio::io::split(stream);
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;

    let mut take_chunk = |chunk: &[u8], file: &mut File, prog: &mut TransferProgress| -> Result<(), Error> {
        received = received.saturating_add(chunk.len() as u64);
        if received > plan.max_size {
            return Err(Error::other(format!(
                "bundle exceeds the size limit of {} ({} bytes); pass --max-size SIZE to raise it",
                fmt_bytes(plan.max_size),
                plan.max_size
            )));
        }
        hasher.update(chunk);
        file.write_all(chunk).map_err(|e| Error::other(format!("{}: {e}", escaped_path(part))))?;
        prog.update_export(&opts.name, received);
        Ok(())
    };

    if !ahead.is_empty() {
        take_chunk(&ahead, part_file, prog)?;
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = tokio::select! {
            biased;
            _ = signals.wait_first() => {
                helper.abort();
                return Ok(None);
            }
            r = rd.read(&mut buf) => match r {
                Ok(n) => n,
                Err(e) => {
                    drop(_wr);
                    drop(rd);
                    let broke = Error::other(format!("the bundle stream broke: {e}"));
                    return after_break(&mut helper, helper_done, signals, "export", broke).await;
                }
            },
        };
        if n == 0 {
            break;
        }
        take_chunk(&buf[..n], part_file, prog)?;
    }
    part_file.flush().map_err(|e| Error::other(format!("{}: {e}", escaped_path(part))))?;

    // Wait for the helper command to exit while keeping `_wr` open.
    let helper_res = match helper_done {
        Some(res) => res,
        None => tokio::select! {
            biased;
            _ = signals.wait_first() => {
                helper.abort();
                return Ok(None);
            }
            r = &mut helper => r.map_err(|e| Error::other(format!("bundle helper task failed: {e}")))?,
        },
    };
    drop(_wr);
    drop(rd);

    if !matches!(helper_res.end, End::Exit { code: Some(0), timed_out: false, .. }) {
        return Err(helper_failure(&helper_res, "export"));
    }
    let report = parse_pack_report(&helper_res.stdout)?;
    let digest = hex_sha256(&hasher.finalize());
    if received != report.bytes {
        return Err(Error::other(format!(
            "bundle transfer was cut short or changed size: received {} bytes, helper sent {} bytes",
            received, report.bytes
        )));
    }
    if digest != report.sha256 {
        return Err(Error::other(format!(
            "bundle SHA-256 mismatch: received {}, helper sent {}",
            digest, report.sha256
        )));
    }
    hostside_client::cp::sync_file(part_file).map_err(|e| Error::other(format!("{}: {e}", escaped_path(part))))?;
    Ok(Some(Packed { report, bytes: received, sha256: digest }))
}

/// Stops the sandbox of an interrupted export and says how that went.
async fn stop_interrupted_export(c: &Client, opts: &ExportOpts, signals: &Signals) {
    let shown_box = escape_display(&opts.name);
    match stop_after_export_abort(c, &opts.name, signals).await {
        Ok(()) => say(&format!("hostside: interrupted; removed partial file and stopped {shown_box}")),
        Err(e) => say(&format!(
            "hostside: interrupted; removed partial file, but could not stop {shown_box}: {e} (it stops by itself once idle, or when its session ends; to stop it now: hostside stop {shown_box})"
        )),
    }
}

/// Stops the sandbox of a failed export; only a stop that fails is said.
async fn stop_failed_export(c: &Client, opts: &ExportOpts, signals: &Signals) {
    let shown_box = escape_display(&opts.name);
    if let Err(stop_err) = stop_after_export_abort(c, &opts.name, signals).await {
        say(&format!("hostside: warning: could not stop {shown_box} after failed export: {stop_err} (it stops by itself once idle, or when its session ends; to stop it now: hostside stop {shown_box})"));
    }
}

/// What the export wrote, on stdout.
fn print_export_done(opts: &ExportOpts, mut manifest: Value, packed: &Packed, json_out: bool) {
    let shown_box = escape_display(&opts.name);
    let shown_file = escaped_path(&opts.file);
    let report = &packed.report;

    // Populate left_out on manifest for --json output.
    if let Some(rec) = manifest.get_mut("recorded").and_then(Value::as_object_mut) {
        let left_out_json: Vec<Value> = report
            .left_out
            .iter()
            .map(|p| json!({"path": p.path, "bytes": p.bytes}))
            .collect();
        rec.insert("left_out".into(), Value::Array(left_out_json));
    }

    if json_out {
        let obj = json!({
            "file": opts.file.to_string_lossy(),
            "sandbox": opts.name,
            "bytes": packed.bytes,
            "sha256": packed.sha256,
            "entries": report.entries,
            "unpacked_bytes": report.unpacked_bytes,
            "sockets": report.sockets,
            "changed": report.changed,
            "left_out": report.left_out.iter().map(|p| json!({"path": p.path, "bytes": p.bytes})).collect::<Vec<_>>(),
            "largest": report.largest.iter().map(|p| json!({"path": p.path, "bytes": p.bytes})).collect::<Vec<_>>(),
            "manifest": manifest,
        });
        raw(obj.to_string().as_bytes());
    } else {
        let mut line1 = format!(
            "{}: {} in {} files",
            shown_box,
            fmt_bytes(report.unpacked_bytes),
            fmt_count(report.entries)
        );
        if !report.left_out.is_empty() {
            let left_total: u64 = report.left_out.iter().map(|p| p.bytes).fold(0u64, u64::saturating_add);
            let paths: Vec<String> = report.left_out.iter().map(|p| escape_display(&p.path)).collect();
            line1.push_str(&format!("; left out {} ({})", fmt_bytes(left_total), paths.join(", ")));
        }
        if report.sockets > 0 {
            line1.push_str(&format!(
                "; skipped {} socket{}",
                report.sockets,
                if report.sockets == 1 { "" } else { "s" }
            ));
        }
        if report.changed > 0 {
            line1.push_str(&format!(
                "; {} file{} changed while packing",
                report.changed,
                if report.changed == 1 { "" } else { "s" }
            ));
        }
        out(&format!("{line1}\n"));
        if !report.largest.is_empty() {
            let items: Vec<String> = report
                .largest
                .iter()
                .map(|p| format!("{} {}", escape_display(&p.path), fmt_bytes(p.bytes)))
                .collect();
            out(&format!("largest: {}\n", items.join(", ")));
        }
        out(&format!(
            "wrote {}, {}. It holds this sandbox's files and agent logs: keep it private.\n",
            shown_file,
            fmt_bytes(packed.bytes)
        ));
    }
}

/// Whether a rename that must not replace failed because the file system has no such rename.
/// macOS says ENOTSUP (exFAT, a network share) where Linux says EINVAL.
fn no_replace_unsupported(e: rustix::io::Errno) -> bool {
    use rustix::io::Errno;
    matches!(e, Errno::NOSYS | Errno::INVAL) || (cfg!(target_os = "macos") && e == Errno::NOTSUP)
}

/// Atomically rename `part` to `dest`, refusing to clobber `dest` when `!force`.
fn rename_bundle(part: &Path, dest: &Path, force: bool) -> Result<(), Error> {
    if !force {
        match rustix::fs::renameat_with(
            rustix::fs::CWD,
            part,
            rustix::fs::CWD,
            dest,
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::EXIST) => {
                return Err(Error::other(format!(
                    "{}: already exists (pass --force to replace)",
                    escaped_path(dest)
                )));
            }
            // Fall back on filesystems that do not support RENAME_NOREPLACE.
            Err(e) if no_replace_unsupported(e) => {
                if fs::symlink_metadata(dest).is_ok() {
                    return Err(Error::other(format!(
                        "{}: already exists (pass --force to replace)",
                        escaped_path(dest)
                    )));
                }
            }
            Err(e) => {
                return Err(Error::other(format!(
                    "{}: {}",
                    escaped_path(dest),
                    io::Error::from(e)
                )));
            }
        }
    }
    fs::rename(part, dest).map_err(|e| Error::other(format!("{}: {e}", escaped_path(dest))))
}

fn other_base_warning(bundle_base: &str, host_base: &str) -> String {
    let short = |base: &str| escape_display(&base.chars().take(12).collect::<String>());
    format!(
        "hostside: warning: this host's base image ({}) is not the bundle's ({}); importing anyway. If packages were \
         installed with apt, the list of them comes from the old host and may not match what is here",
        short(host_base),
        short(bundle_base)
    )
}

/// `None` when the two are the same, or either is not known.
fn other_os_warning(bundle_os: Option<&str>, here: Option<&str>) -> Option<String> {
    let (theirs, ours) = (bundle_os?, here?);
    (theirs != ours).then(|| {
        format!(
            "hostside: warning: the bundle comes from {} and this host's sandboxes run {}; what was installed or built \
             there may not work here",
            escape_display(theirs),
            escape_display(ours)
        )
    })
}

/// Whether an error, the helper's own words among them, is of a bundle that ends too early. The reason is a
/// message's end; before it there may be a name from the bundle, which can hold any words.
fn cut_short(e: &str) -> bool {
    [
        "incomplete deflate stream",
        "failed to fill whole buffer",
        "unexpected end of file",
        "unexpected end of stream",
        "truncated tar block",
        "unexpected end of bundle before manifest.json",
        "unexpected end of bundle before end.json",
        "unexpected end of archive before end.json",
        "unexpected end of bundle while reading file data",
        "unexpected end of bundle while skipping file data",
        "unexpected end of bundle inside sparse extension block",
    ]
    .iter()
    .any(|w| e.trim_end().ends_with(w))
}

const CUT_SHORT: &str = "an incomplete export file: it ends too early, as when a copy or a download stopped half way; copy it again, or export again";

/// The refusal, and the way that does work: `fetch` puts the work in the branch `hostside/BOX`, and `up` sends the
/// branch you are on.
fn other_architecture(m: &Manifest, host: &str) -> String {
    // The file's word, so only as a name can be before it goes into a command to copy.
    let plain = !m.sandbox.is_empty() && m.sandbox.starts_with(|c: char| c.is_ascii_alphanumeric()) && m.sandbox.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let name = if plain { m.sandbox.as_str() } else { "BOX" };
    format!(
        "architecture mismatch: bundle is {}, this host is {}, and programs built for one do not run on the other\n  \
         take the project over with git instead, in its repository on your machine:\n    \
         hostside --sock FIRST-HOST git fetch {name} --uncommitted\n    \
         git switch hostside/{name}\n    \
         hostside --sock THIS-HOST up",
        escape_display(&m.arch),
        escape_display(host)
    )
}

/// `hostside import FILE ...`
pub async fn run_import(c: &Client, opts: &ImportOpts, json_out: bool) -> Result<i32, Error> {
    let shown_file = escaped_path(&opts.file);

    // 1. Open bundle, verify it is a regular file, record exact size, and decode manifest.json.
    let mut file = File::open(&opts.file).map_err(|e| Error::other(format!("{shown_file}: {e}")))?;
    let meta = file.metadata().map_err(|e| Error::other(format!("{shown_file}: {e}")))?;
    if !meta.is_file() {
        return Err(Error::other(format!("{shown_file}: not a regular file")));
    }
    let file_size = meta.len();
    let manifest = read_manifest(&mut file)
        .map_err(|e| Error::other(format!("{shown_file}: {}", if cut_short(&e) { CUT_SHORT } else { &e })))?;

    // 2. Check broker status: arch and base must exist and be non-null; arch must match. Another
    // base is said, and the import goes on: each host builds its own image, so they often differ.
    let (status, _) = c.json(Method::GET, "/v1/status", None).await?;
    let (host_arch, host_base) = require_host_arch_and_base(&status)?;
    if manifest.arch != host_arch {
        return Err(Error::other(other_architecture(&manifest, &host_arch)));
    }
    let other_base = manifest.base != host_base;
    if other_base {
        say(&other_base_warning(&manifest.base, &host_base));
    }

    // A sandbox this import cannot delete, the link being down, says by its label that it is not whole.
    let relabel = resume_takes_task(&status);

    let signals = Signals::start()?;
    if signals.count() >= 1 {
        say("hostside: interrupted");
        return Ok(EXIT_INTERRUPTED);
    }

    // 3. Create a kept sandbox via the same `create_body` as `new` (no `own`,
    // disk = --disk or manifest.disk_mib).
    let create_new = New {
        task: Some(if relabel { UNFINISHED } else { IMPORTED }.to_string()),
        profiles: opts.profiles.clone(),
        allow: opts.allow.clone(),
        keep: Some(opts.keep.unwrap_or(DEFAULT_KEEP_MS)),
        no_keep: false,
        vcpus: opts.vcpus,
        mem_mib: opts.mem_mib,
        disk_mib: opts.disk_mib.or(Some(manifest.disk_mib)),
        timeout_ms: opts.timeout_ms,
        wait_ms: opts.wait_ms,
        grants: opts.grants.clone(),
        for_ms: opts.for_ms,
        env: Vec::new(),
        source: None,
        own: Default::default(),
    };
    let mut body = create_body(&create_new);
    let stated = match &create_new.grants {
        Some(GrantSel::Grants(g)) => g.clone(),
        _ => Vec::new(),
    };
    limit_grants(&mut body, &Value::Null, &stated, create_new.for_ms);

    // After a Ctrl-C with an answer, the import below sees the signal first, and the sandbox goes.
    let create = wait_for_room(
        opts.wait_ms,
        || eprintln!("hostside: {WAITING_FOR_ROOM}"),
        c.json(Method::POST, "/v1/sandboxes", Some(&body)),
    );
    let created = match signals.answer(create).await {
        Some(Err(e)) => {
            let interrupted = signals.count() >= 1;
            if interrupted {
                say(&format!("hostside: interrupted; the create failed: {e}"));
            }
            if e.may_have_been_done() {
                say(CREATE_UNANSWERED);
            }
            return if interrupted { Ok(EXIT_INTERRUPTED) } else { Err(e) };
        }
        Some(Ok(created)) => created,
        None => {
            say("hostside: interrupted; a sandbox may have been made (check with hostside ls)");
            return Ok(EXIT_INTERRUPTED);
        }
    };
    let created = created.0;
    let new_name = created
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::other("the broker's create answer did not name a sandbox"))?
        .to_string();

    // From here on, ANY failure or Ctrl-C deletes `new_name` and says so.
    let outcome = import_into_created(c, opts, &mut file, file_size, &manifest, &created, &new_name, relabel, other_base, json_out, &signals).await;
    match outcome {
        Ok(Some((final_sb, unpack, missing_bundle_disk))) => {
            print_import_done(&new_name, &final_sb, &manifest, &unpack, missing_bundle_disk, json_out);
            Ok(0)
        }
        Ok(None) => {
            say("hostside: interrupted");
            delete_imported_sandbox(c, &new_name, &signals).await;
            Ok(EXIT_INTERRUPTED)
        }
        Err(e) => {
            delete_imported_sandbox(c, &new_name, &signals).await;
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn import_into_created(
    c: &Client,
    opts: &ImportOpts,
    file: &mut File,
    file_size: u64,
    manifest: &Manifest,
    created: &Value,
    new_name: &str,
    relabel: bool,
    other_base: bool,
    json_out: bool,
    signals: &Signals,
) -> Result<Option<(Value, UnpackReport, bool)>, Error> {
    // Start the session extender for the unpack transfer.
    let limit_hit = Arc::new(Mutex::new(None));
    let extender = spawn_extender(
        c.clone(),
        new_name.to_string(),
        created.get("expires_at").and_then(Value::as_str).map(String::from),
        limit_hit.clone(),
    );
    let mut prog = TransferProgress::new(json_out);

    let sock = random_socket_path();
    let helper_args = vec![
        "unpack".to_string(),
        "--into".to_string(),
        "/work/.sb/import".to_string(),
        "--size".to_string(),
        file_size.to_string(),
        "--socket".to_string(),
        sock.clone(),
    ];

    let unpack_result: Result<Option<UnpackReport>, Error> = async {
        let (_cmd_id, mut helper) = tokio::select! {
            biased;
            _ = signals.wait_first() => return Ok(None),
            r = start_root_cmd(c, new_name, HELPER_BIN, &helper_args) => r?,
        };
        let (stream, _ahead, helper_done) = match connect_helper_socket(c, new_name, &sock, "import", &mut helper, signals).await? {
            ConnectOutcome::Connected(s, a, done) => (s, a, done),
            ConnectOutcome::Interrupted => {
                helper.abort();
                return Ok(None);
            }
        };
        let (_rd, mut wr) = tokio::io::split(stream);

        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::other(format!("{}: {e}", escaped_path(&opts.file))))?;
        let cur_len = file
            .metadata()
            .map_err(|e| Error::other(format!("{}: {e}", escaped_path(&opts.file))))?
            .len();
        if cur_len != file_size {
            return Err(Error::other(format!(
                "{}: file size changed from {file_size} to {cur_len} bytes",
                escaped_path(&opts.file)
            )));
        }

        let mut sent: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];
        while sent < file_size {
            let want = ((file_size - sent) as usize).min(buf.len());
            let n = file
                .read(&mut buf[..want])
                .map_err(|e| Error::other(format!("{}: {e}", escaped_path(&opts.file))))?;
            if n == 0 {
                return Err(Error::other(format!(
                    "{}: file size changed while reading (shrank from {file_size} to {sent} bytes)",
                    escaped_path(&opts.file)
                )));
            }
            tokio::select! {
                biased;
                _ = signals.wait_first() => {
                    helper.abort();
                    return Ok(None);
                }
                r = wr.write_all(&buf[..n]) => {
                    if let Err(write_err) = r {
                        // If the helper already exited with a reason (e.g. refused archive),
                        // report its stderr rather than a bare broken pipe.
                        drop(wr);
                        drop(_rd);
                        let broke = Error::other(format!("the bundle stream broke while sending: {write_err}"));
                        return after_break(&mut helper, helper_done, signals, "import", broke).await;
                    }
                }
            }
            sent += n as u64;
            prog.update_import(&opts.file, sent, file_size);
        }
        // Fail if the file grew past `file_size`.
        let mut extra = [0u8; 1];
        let extra_n = file
            .read(&mut extra)
            .map_err(|e| Error::other(format!("{}: {e}", escaped_path(&opts.file))))?;
        let end_len = file
            .metadata()
            .map_err(|e| Error::other(format!("{}: {e}", escaped_path(&opts.file))))?
            .len();
        if extra_n > 0 || end_len != file_size {
            return Err(Error::other(format!(
                "{}: file size changed while reading (expected {file_size} bytes)",
                escaped_path(&opts.file)
            )));
        }
        // Over `ssh://` the last bytes may still be on their way, so this waits and fails as a write does.
        tokio::select! {
            biased;
            _ = signals.wait_first() => {
                helper.abort();
                return Ok(None);
            }
            r = wr.flush() => {
                if let Err(e) = r {
                    drop(wr);
                    drop(_rd);
                    let broke = Error::other(format!("the bundle stream broke while sending: {e}"));
                    return after_break(&mut helper, helper_done, signals, "import", broke).await;
                }
            }
        }

        // Keep our write half open until the helper's command has ended (proposal 0018, §3).
        let helper_res = match helper_done {
            Some(res) => res,
            None => tokio::select! {
                biased;
                _ = signals.wait_first() => {
                    helper.abort();
                    return Ok(None);
                }
                r = &mut helper => r.map_err(|e| Error::other(format!("bundle helper task failed: {e}")))?,
            },
        };
        drop(wr);
        drop(_rd);

        if !matches!(helper_res.end, End::Exit { code: Some(0), timed_out: false, .. }) {
            return Err(helper_failure(&helper_res, "import"));
        }
        let report = parse_unpack_report(&helper_res.stdout)?;
        Ok(Some(report))
    }
    .await;

    extender.abort();
    prog.clear();

    let unpack = match unpack_result {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(None),
        Err(e) => return Err(attach_extend_limit(e, &limit_hit)),
    };

    // 4. Stop, then resume (the boot that applies `/work/.sb/import`). No `own`, no `timeout_ms`.
    let stop_path = sb(new_name, "/stop");
    tokio::select! {
        biased;
        _ = signals.wait_first() => return Ok(None),
        r = c.call(Method::POST, &stop_path, None) => { r?; }
    }
    let mut resume_req = resume_body(None, None, opts.wait_ms, None);
    if relabel {
        // Written only if the boot succeeds, and a bundle that cannot be applied ends the boot.
        resume_req["task"] = json!(IMPORTED);
    }
    let resume_path = sb(new_name, "/resume");
    let resumed = tokio::select! {
        biased;
        _ = signals.wait_first() => return Ok(None),
        r = wait_for_room(
            opts.wait_ms,
            || eprintln!("hostside: {WAITING_FOR_ROOM}"),
            c.json(Method::POST, &resume_path, Some(&resume_req)),
        ) => r?.0,
    };
    let resumed_base = resumed.get("base").and_then(Value::as_str).filter(|s| !s.is_empty());
    // The host's image can change after the first look: this is the one the import was applied on.
    let changed = resumed_base.filter(|b| !other_base && *b != manifest.base);
    if let Some(base) = changed {
        say(&other_base_warning(&manifest.base, base));
    }
    if other_base || changed.is_some() {
        if let Some(warning) = other_os_warning(manifest.os.as_deref(), unpack.os.as_deref()) {
            say(&warning);
        }
    }

    // 5. Read `/work/.sb/imported` as root and compare it with the manifest.
    let cat_args = ["/work/.sb/imported".to_string()];
    let (_cat_id, cat_handle) = tokio::select! {
        biased;
        _ = signals.wait_first() => return Ok(None),
        r = start_root_cmd(c, new_name, "cat", &cat_args) => r?,
    };
    let cat_res = tokio::select! {
        biased;
        _ = signals.wait_first() => {
            return Ok(None);
        }
        r = cat_handle => r.map_err(|e| Error::other(format!("reading /work/.sb/imported failed: {e}")))?,
    };
    if !matches!(cat_res.end, End::Exit { code: Some(0), timed_out: false, .. }) {
        let detail = cat_res.stderr.trim();
        let why = if detail.is_empty() {
            "marker not found or unreadable".to_string()
        } else {
            said(detail)
        };
        return Err(Error::other(format!(
            "import was not applied (/work/.sb/imported could not be read: {why})"
        )));
    }
    let imported: Value = serde_json::from_str(cat_res.stdout.trim()).map_err(|e| {
        Error::other(format!("import marker /work/.sb/imported is not valid JSON: {e}"))
    })?;
    let got_sandbox = imported.get("sandbox").and_then(Value::as_str);
    let got_exported = imported.get("exported_at").and_then(Value::as_str);
    if got_sandbox != Some(manifest.sandbox.as_str()) || got_exported != Some(manifest.exported_at.as_str()) {
        return Err(Error::other(format!(
            "import marker /work/.sb/imported does not match the bundle manifest (got sandbox={}, exported_at={})",
            got_sandbox.map(escape_display).unwrap_or_else(|| "null".into()),
            got_exported.map(escape_display).unwrap_or_else(|| "null".into())
        )));
    }

    // If the source sandbox had `/opt/bundle` mounted, check whether this host does too.
    let mut missing_bundle_disk = false;
    if manifest.bundle_disk {
        let mp_args = ["-q".to_string(), "/opt/bundle".to_string()];
        let started = tokio::select! {
            biased;
            _ = signals.wait_first() => return Ok(None),
            r = start_root_cmd(c, new_name, "mountpoint", &mp_args) => r,
        };
        if let Ok((_, mp_handle)) = started {
            let mp_res = tokio::select! {
                biased;
                _ = signals.wait_first() => return Ok(None),
                r = mp_handle => r.ok(),
            };
            if !matches!(mp_res.map(|r| r.end), Some(End::Exit { code: Some(0), timed_out: false, .. })) {
                missing_bundle_disk = true;
            }
        } else {
            missing_bundle_disk = true;
        }
    }

    // 6. Final stop: the imported sandbox stays stopped and kept.
    let (final_sb, _) = tokio::select! {
        biased;
        _ = signals.wait_first() => return Ok(None),
        r = c.json(Method::POST, &stop_path, None) => r?,
    };
    Ok(Some((final_sb, unpack, missing_bundle_disk)))
}

fn missing_items(used: &[String], have: &[String]) -> Vec<String> {
    used.iter().filter(|u| !have.contains(*u)).cloned().collect()
}

fn format_date_short(exported_at: &str) -> String {
    let b = exported_at.as_bytes();
    if b.len() >= 10 && b[4] == b'-' && b[7] == b'-' && b[..4].iter().all(u8::is_ascii_digit) {
        // The text is the bundle's: byte 10 may be inside a character.
        escape_display(exported_at.get(..10).unwrap_or(exported_at))
    } else {
        escape_display(exported_at)
    }
}

fn print_import_done(
    new_name: &str,
    final_sb: &Value,
    manifest: &Manifest,
    unpack: &UnpackReport,
    missing_bundle_disk: bool,
    json_out: bool,
) {
    let have_grants = sandbox_strings(final_sb, "grants");
    let have_profiles = sandbox_profiles(final_sb);
    let have_allow = sandbox_strings(final_sb, "allow");
    let missing_grants = missing_items(&manifest.used_grants, &have_grants);
    let missing_profiles = missing_items(&manifest.used_profiles, &have_profiles);
    let missing_allow = missing_items(&manifest.used_allow, &have_allow);

    if json_out {
        let obj = json!({
            "sandbox": final_sb,
            "manifest": manifest.raw,
            "entries": unpack.entries,
            "unpacked_bytes": unpack.unpacked_bytes,
            "missing_grants": missing_grants,
            "missing_profiles": missing_profiles,
            "missing_allow": missing_allow,
            "missing_bundle_disk": missing_bundle_disk,
        });
        raw(obj.to_string().as_bytes());
        return;
    }

    let shown_new = escape_display(new_name);
    let shown_old = escape_display(&manifest.sandbox);
    let date = format_date_short(&manifest.exported_at);
    let mut details = vec![format!("exported {date}")];
    if let Some(ver) = &manifest.hostside {
        details.push(format!("hostside {}", escape_display(ver)));
    }
    details.push(escape_display(&manifest.arch));
    out(&format!("{shown_new}: imported from {shown_old} ({})\n", details.join(", ")));

    if !manifest.labels.is_empty() {
        let pairs: Vec<String> = manifest
            .labels
            .iter()
            .map(|(k, v)| format!("{}={}", escape_display(k), escape_display(v)))
            .collect();
        out(&format!("labels: {}\n", pairs.join(", ")));
    }

    if !missing_grants.is_empty() {
        let list: Vec<String> = missing_grants.iter().map(|s| escape_display(s)).collect();
        let word = if list.len() == 1 { "grant" } else { "grants" };
        out(&format!("it was used with the {word} {}, which this sandbox does not have\n", list.join(", ")));
    }
    if !missing_profiles.is_empty() {
        let list: Vec<String> = missing_profiles.iter().map(|s| escape_display(s)).collect();
        let word = if list.len() == 1 { "profile" } else { "profiles" };
        out(&format!("it was used with the {word} {}, which this sandbox does not have\n", list.join(", ")));
    }
    if !missing_allow.is_empty() {
        let list: Vec<String> = missing_allow.iter().map(|s| escape_display(s)).collect();
        let word = if list.len() == 1 { "allowed host" } else { "allowed hosts" };
        out(&format!("it was used with the {word} {}, which this sandbox does not have\n", list.join(", ")));
    }
    if missing_bundle_disk {
        out("the original sandbox had a disk mounted at /opt/bundle, and this host has none\n");
    }
    out(&format!("stopped; start it with: hostside resume {shown_new}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn make_tar_gz(name: &[u8], kind: u8, data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        let write_oct = |dst: &mut [u8], n: u64| {
            let nlen = dst.len() - 1;
            let s = format!("{n:0width$o}", width = nlen);
            dst[..nlen].copy_from_slice(s.as_bytes());
            dst[nlen] = 0;
        };
        write_oct(&mut h[100..108], 0o644);
        write_oct(&mut h[108..116], 0);
        write_oct(&mut h[116..124], 0);
        write_oct(&mut h[124..136], data.len() as u64);
        write_oct(&mut h[136..148], 0);
        h[148..156].fill(b' ');
        h[156] = kind;
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        write_oct(&mut h[148..156], sum);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&h).unwrap();
        gz.write_all(data).unwrap();
        let pad = (512 - data.len() % 512) % 512;
        gz.write_all(&vec![0u8; pad]).unwrap();
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap()
    }

    /// What `after_break` makes of a helper that ended before the break, or not yet, or never.
    #[tokio::test(start_paused = true)]
    async fn after_a_break_the_helpers_reason_is_said_and_a_signal_is_an_interrupt() {
        let ended = |code: i64| HelperResult {
            stdout: String::new(),
            stderr: "no room".into(),
            end: End::Exit { code: Some(code), timed_out: false, duration_ms: None, capped: false },
        };
        let signals = Signals { tx: watch::channel(0).0, task: tokio::spawn(async {}) };
        let broke = || Error::other("broke");
        let text = |r: Result<Option<()>, Error>| r.map_err(|e| e.to_string());
        let reason = Err("the bundle helper failed (exit 1): no room".to_string());

        // Ended, and its handle already read: reading that again would panic.
        let mut helper = tokio::spawn(async {
            HelperResult { stdout: String::new(), stderr: String::new(), end: End::Running }
        });
        let _ = (&mut helper).await;
        assert_eq!(text(after_break(&mut helper, Some(ended(0)), &signals, "export", broke()).await), Err("broke".into()));
        assert_eq!(text(after_break(&mut helper, Some(ended(1)), &signals, "export", broke()).await), reason);

        // It ends within the wait, and it does not.
        let late = ended(1);
        let mut helper = tokio::spawn(async move {
            tokio::time::sleep(HELPER_REASON_WAIT / 2).await;
            late
        });
        assert_eq!(text(after_break(&mut helper, None, &signals, "export", broke()).await), reason);
        let mut helper = tokio::spawn(std::future::pending());
        assert_eq!(text(after_break(&mut helper, None, &signals, "export", broke()).await), Err("broke".into()));

        // A signal during the wait.
        let mut helper = tokio::spawn(std::future::pending());
        let (r, ()) = tokio::join!(after_break(&mut helper, None, &signals, "export", broke()), async {
            tokio::time::sleep(HELPER_REASON_WAIT / 2).await;
            signals.tx.send_modify(|n| *n += 1);
        });
        assert_eq!(text(r), Ok(None));
    }

    #[test]
    fn a_part_file_that_cannot_be_told_from_another_is_removed_at_once() {
        let part = std::env::temp_dir().join(format!("hostside-part-{}.part", std::process::id()));
        fs::write(&part, b"").unwrap();
        let e = PartGuard::new(part.clone(), Err(io::Error::from_raw_os_error(libc::EIO))).err().unwrap();
        assert_eq!(e.to_string(), format!("{}: Input/output error (os error 5)", part.display()));
        assert!(!part.exists());
    }

    #[test]
    fn a_resume_is_sent_a_task_only_from_the_release_that_takes_one() {
        for v in ["0.5.0", "0.5.1", "0.10.0", "1.0.0"] {
            assert!(resume_takes_task(&json!({"version": v})), "{v}");
        }
        for v in [json!("0.4.0"), json!("0.4.9"), json!("0.3.12"), json!("0.5"), json!("0.5.0-rc1"), json!("x"), json!(""), json!(5), Value::Null] {
            assert!(!resume_takes_task(&json!({"version": v})), "{v}");
        }
        assert!(!resume_takes_task(&json!({})));
    }

    #[test]
    fn a_bundle_cut_short_is_told_by_the_reason_not_by_a_name() {
        assert!(cut_short("hostside-bundle: entry \"work/f\": failed to read file data: incomplete deflate stream\n"));
        assert!(cut_short("hostside-bundle: unexpected end of bundle before end.json"));
        assert!(!cut_short("hostside-bundle: entry \"unexpected end of file\": a second entry of that name"));
        assert!(!cut_short("cannot read bundle header: invalid gzip header"));
    }

    #[test]
    fn reads_valid_manifest_and_accepts_unknown_keys() {
        let body = json!({
            "format": 1,
            "recorded": {
                "exported_at": "2026-12-22T21:00:00Z",
                "sandbox": "sw-dev-4",
                "hostside": "0.4.0",
                "arch": "x86_64",
                "base": "a".repeat(64),
                "disk_mib": 10240,
                "contents": "no-caches",
                "bundle_disk": true,
                "future_field": 42,
                "used": {"profiles": ["deps-npm"], "allow": ["api.example.com"], "grants": ["gh.read"]}
            },
            "labels": {"why": "before the trip", "count": 3}
        });
        let gz = make_tar_gz(b"manifest.json", b'0', body.to_string().as_bytes());
        let m = read_manifest(gz.as_slice()).unwrap();
        assert_eq!(m.format, 1);
        assert_eq!(m.sandbox, "sw-dev-4");
        assert_eq!(m.arch, "x86_64");
        assert_eq!(m.disk_mib, 10240);
        assert!(m.bundle_disk);
        assert_eq!(m.used_grants, ["gh.read"]);
        assert_eq!(m.labels.get("why").map(String::as_str), Some("before the trip"));
        assert_eq!(m.labels.get("count").map(String::as_str), Some("3"));
    }

    #[test]
    fn refuses_bad_manifests_and_oversized_header() {
        // Wrong first entry name.
        let gz = make_tar_gz(b"other.json", b'0', b"{}");
        assert!(read_manifest(gz.as_slice()).unwrap_err().contains("manifest.json"));
        // Wrong entry type (symlink).
        let gz = make_tar_gz(b"manifest.json", b'2', b"");
        assert!(read_manifest(gz.as_slice()).unwrap_err().contains("regular file"));
        // Unsupported format.
        let gz = make_tar_gz(b"manifest.json", b'0', br#"{"format":2,"recorded":{}}"#);
        assert!(read_manifest(gz.as_slice()).unwrap_err().contains("format 2"));
        // Oversized manifest (> 1 MiB) refused before allocation.
        let mut h = [0u8; 512];
        h[..13].copy_from_slice(b"manifest.json");
        let sz = format!("{:011o}", MAX_MANIFEST + 1);
        h[124..135].copy_from_slice(sz.as_bytes());
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let sum_s = format!("{sum:07o}");
        h[148..155].copy_from_slice(sum_s.as_bytes());
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&h).unwrap();
        let bytes = gz.finish().unwrap();
        assert!(read_manifest(bytes.as_slice()).unwrap_err().contains("1048576"));
    }

    #[test]
    fn socket_path_is_allowed_by_agent_rules() {
        let p = random_socket_path();
        assert!(p.starts_with("/run/bundle-") && p.ends_with("/s"), "{p}");
        assert!(p.len() <= 107);
        let first = p.strip_prefix("/run/").unwrap().split('/').next().unwrap();
        assert!(first != "hostside" && first != "sb" && !first.starts_with("hostside"));
    }
}

#[cfg(test)]
mod date_tests {
    #[test]
    fn a_date_cut_inside_a_character_is_shown_whole() {
        assert_eq!(super::format_date_short("2026-12-22T21:00:00Z"), "2026-12-22");
        assert_eq!(super::format_date_short("2026-12-2é"), super::escape_display("2026-12-2é"));
    }
}
