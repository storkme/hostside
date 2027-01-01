//! The sandbox side: running git in `/work/sandbox` and moving files, behind a trait with
//! an API implementation and a local one for tests (SCOPE.md, *Tests*).
//!
//! Nothing above this file names `/work/sandbox` or `/tmp`: [`Sandbox::work_dir`] and
//! [`Sandbox::tmp_dir`] give them. Commands go as argv; where a sequence is needed it is
//! `sh -c 'script' sh "$@"` with the values as positional arguments ([`sh`]), never spliced
//! into the script. The environment of every git run in the sandbox is [`git_env`]
//! (`GIT_CEILING_DIRECTORIES` at the work directory's parent, so a repository above it is
//! never used, and `GIT_CONFIG_NOSYSTEM=1`), and git itself is [`git`], with
//! `core.hooksPath=/dev/null` (I2) and `--no-optional-locks`: a read in the sandbox takes no
//! lock and writes no index (SCOPE.md v3).
//!
//! The API's files go only under `/work` (the agent's `files_put` and `files_get`, SPEC.md):
//! a file bound for elsewhere (`/tmp`) is uploaded into a staging directory beside the work
//! directory and moved by a command; one read from elsewhere is copied into a staging
//! directory first.
//!
//! Errors tell apart a refusal ([`Error::Broker`]: the broker's answer, or a socket that could
//! not be connected: exit 1), a call sent and not answered ([`Error::Unanswered`]: the guest
//! closed the connection, the broker's `broker_upstream` or `broker_internal`, an answer that
//! broke off: exit 4 once anything may have changed) and the rest ([`Error::Other`]: exit 3).
//!
//! Two caps are read from the broker's status (`GET /v1/status`): an upload's
//! ([`Sandbox::upload_cap`]) and a read's ([`Sandbox::read_cap`]). The broker refuses a file announced over its
//! `stream_byte_cap` (SPEC.md, *Byte caps on streams*), lower than the agent's
//! own 64 MiB by default, so a file read whole is refused over it before a byte.

use crate::api::{self, pct, sb, Client, Error as ApiError};
use bytes::Bytes;
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

/// A future boxed so the trait is one a `dyn` can stand for.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a command ended in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exit {
    /// Its exit status; negative under Rust's convention when a signal ended it.
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug)]
pub enum Error {
    /// The broker refused, or the socket could not be connected (nothing was sent): passed on
    /// as every command does.
    Broker(ApiError),
    /// A call was sent and the sandbox never answered it: the guest closed the connection (the
    /// broker's `broker_upstream`), the broker failed on the way (`broker_internal`), or the
    /// answer broke off. Once anything may have changed, the sandbox's state is not known
    /// (exit 4); before, nothing did (exit 1).
    Unanswered(ApiError),
    /// Anything else: an error line on a stream, a command that could not start, a local file.
    Other(String),
}

impl Error {
    pub fn other(s: impl Into<String>) -> Error {
        Error::Other(s.into())
    }

    /// The line for it, as a person reads it.
    pub fn line(&self) -> String {
        match self {
            Error::Broker(e) => e.to_string(),
            Error::Unanswered(e) => e.one_line(),
            Error::Other(s) => s.clone(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.line())
    }
}

/// How a call that did not succeed is read: a refusal (the broker's answer, or no connection
/// at all), or one that was sent and not answered, as `build.rs` reads the same two.
fn sent(e: ApiError) -> Error {
    match e {
        // Nothing was sent, or the broker answered with a refusal.
        ApiError::Connect { .. } | ApiError::Broker { .. } if !matches!(e.code(), Some("broker_upstream" | "broker_internal")) => Error::Broker(e),
        // Sent, and the sandbox never answered it: the guest closed the connection, or the
        // broker failed on the way (`broker_upstream`, `broker_internal`, as `build.rs` reads
        // the save's), or no whole answer came.
        other => Error::Unanswered(other),
    }
}

/// The sandbox, as the two commands need it.
pub trait Sandbox {
    /// The sandbox's working directory, where its repository is (`/work/sandbox`).
    fn work_dir(&self) -> &Path;
    /// Where files may be put for a while (`/tmp`), outside the work directory.
    fn tmp_dir(&self) -> &Path;
    /// Runs a command (argv) with `env` over the sandbox's own environment, and returns how
    /// it ended. No stdin. Stdout comes back whole (up to [`OUT_MAX`]: past it, an error),
    /// stderr as its end: a list read in part would be acted on as whole.
    fn run(&self, argv: Vec<String>, env: Vec<(String, String)>) -> BoxFuture<'_, Result<Exit, Error>>;
    /// Unpacks a tar.gz under `dir` (made if missing; a tree there is merged with, as the
    /// agent does).
    fn put_tar(&self, dir: &Path, tgz: Vec<u8>) -> BoxFuture<'_, Result<(), Error>>;
    /// Writes one file at `path`.
    fn put_file(&self, path: &Path, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), Error>>;
    /// Reads one file. Over [`Sandbox::read_cap`] the broker aborts the body (it never
    /// answers a short file that looks whole): an error, never a cut.
    fn get_file(&self, path: &Path) -> BoxFuture<'_, Result<Vec<u8>, Error>>;
    /// The most one upload may be: the client's cap as the broker's status gives it
    /// (`caps.upload_max_bytes`), the broker's hard cap when it names none.
    fn upload_cap(&self) -> BoxFuture<'_, Result<u64, Error>>;
    /// The most one read from a sandbox takes whole: the client's cap as the broker's status
    /// gives it (`caps.stream_byte_cap`: files announced over it are refused), at most the
    /// agent's own [`GET_MAX`]. `Ok(None)` when the status names none: the limit is not known,
    /// and the caller refuses rather than reads.
    fn read_cap(&self) -> BoxFuture<'_, Result<Option<u64>, Error>>;
    /// [`git`] in the work directory, with [`git_env`]: every git run of these commands.
    fn git(&self, args: &[&str]) -> BoxFuture<'_, Result<Exit, Error>> {
        let work = self.work_dir().to_path_buf();
        let argv = git(&work, args);
        let env = git_env(&work);
        let fut = self.run(argv, env);
        Box::pin(fut)
    }
}

/// `sh -c 'script' sh "$@"`: the script, and the values as its positional arguments.
pub fn sh(script: &str, args: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = vec!["sh".into(), "-c".into(), script.into(), "sh".into()];
    argv.extend(args.iter().map(|s| s.to_string()));
    argv
}

/// The environment of every git run in the sandbox: `GIT_CEILING_DIRECTORIES` at the work
/// directory's parent and `GIT_CONFIG_NOSYSTEM=1`.
pub fn git_env(work: &Path) -> Vec<(String, String)> {
    let parent = work.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("/"));
    vec![
        ("GIT_CEILING_DIRECTORIES".to_string(), parent.to_string_lossy().into_owned()),
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
    ]
}

/// `git --no-optional-locks -c core.hooksPath=/dev/null -C WORK ARGS...`, to run with
/// [`git_env`]. No hook runs, and a read (`status`, `rev-parse`, ...) takes no lock: the
/// locks a write needs (`push`, `fetch`, `update-ref`) are not optional ones.
pub fn git(work: &Path, args: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = vec!["git".into(), "--no-optional-locks".into(), "-c".into(), "core.hooksPath=/dev/null".into(), "-C".into(), work.to_string_lossy().into_owned()];
    argv.extend(args.iter().map(|s| s.to_string()));
    argv
}

/// A tar.gz of the tree at `dir`, as entries under `name`: directories, regular files and
/// symlinks, with their modes and no owner (the agent gives every file the sandbox user).
pub fn tar_gz(dir: &Path, name: &str) -> std::io::Result<Vec<u8>> {
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
    t.follow_symlinks(false);
    add_tree(&mut t, dir, name)?;
    t.into_inner()?.finish()
}

fn header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode & 0o777);
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h
}

fn add_tree(t: &mut tar::Builder<flate2::write::GzEncoder<Vec<u8>>>, path: &Path, name: &str) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = std::fs::read_link(path)?;
        let mut h = header(tar::EntryType::Symlink, 0o777, 0);
        return t.append_link(&mut h, name, &target);
    } else if ft.is_dir() {
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        let mut h = header(tar::EntryType::Directory, mode, 0);
        t.append_data(&mut h, format!("{name}/"), std::io::empty())?;
        let mut kids: Vec<_> = std::fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        kids.sort_by_key(|k| k.file_name());
        for k in kids {
            let kname = k.file_name().to_string_lossy().into_owned();
            add_tree(t, &k.path(), &format!("{name}/{kname}"))?;
        }
    } else if ft.is_file() {
        let f = std::fs::File::open(path)?;
        let mut h = header(tar::EntryType::Regular, {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        }, meta.len());
        t.append_data(&mut h, name, f.take(meta.len()))?;
    } else {
        return Err(std::io::Error::other(format!("{}: not a file, a directory or a symlink", path.display())));
    }
    Ok(())
}

/// A tar.gz of one regular file, `name` at its top.
pub fn tar_gz_of_file(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
    let mut h = header(tar::EntryType::Regular, 0o644, bytes.len() as u64);
    t.append_data(&mut h, name, bytes).expect("a header for a file in memory");
    t.into_inner().expect("a tar in memory").finish().expect("gzip in memory")
}

/// Unpacks a tar.gz under `dir` as the agent does: a tree there is merged with, files
/// overwritten, no owner kept.
pub fn untar_gz(tgz: &[u8], dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(tgz));
    a.set_preserve_permissions(false);
    a.set_preserve_ownerships(false);
    a.set_unpack_xattrs(false);
    a.set_overwrite(true);
    for e in a.entries()? {
        let mut e = e?;
        if !e.unpack_in(dir)? {
            return Err(std::io::Error::other("an entry tar would not unpack"));
        }
        let path = dir.join(e.path()?);
        let mode = e.header().mode().unwrap_or(0o644) & 0o777;
        if e.header().entry_type().is_dir() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
        }
    }
    Ok(())
}

static STAGE_N: AtomicU64 = AtomicU64::new(0);

/// A name for a file or a ref that is nobody's: the process, the moment, a counter.
pub fn unique() -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}-{:x}-{}", std::process::id(), nanos, STAGE_N.fetch_add(1, Ordering::Relaxed))
}

/// Over the broker's API: commands as attached streams (`POST …/commands`), files with
/// `PUT …/files` and `GET …/files` (SPEC.md, *The broker's own API*).
pub struct ApiSandbox {
    pub c: Client,
    pub name: String,
    work: PathBuf,
    tmp: PathBuf,
    /// Where the agent takes files: the workspace.
    files_root: PathBuf,
    /// Where a file bound elsewhere waits: a directory beside the work directory.
    stage_root: PathBuf,
}

/// The most one file read from a sandbox is (SPEC.md: `GET …/files`, 64 MiB).
pub const GET_MAX: u64 = 64 << 20;

/// The broker's hard cap on an upload (SPEC.md: `PUT …/files`, 32 MiB).
pub const HARD_UPLOAD_CAP: u64 = 32 << 20;

/// The most stdout one command's answer is read whole to (the broker's `stream_byte_cap`, 16
/// MiB by default: past it the broker stops forwarding output and, since HS-138, keeps
/// reading until the command ends, saying `"capped": true` on its exit line). Past it here,
/// the read is an error, never a cut: a list of commits read in part would be acted on as
/// whole.
pub const OUT_MAX: usize = 16 << 20;

impl ApiSandbox {
    /// The sandbox `name`'s: `/work/sandbox`, `/tmp`, files through `/work`.
    pub fn new(c: Client, name: &str) -> ApiSandbox {
        ApiSandbox {
            c,
            name: name.to_string(),
            work: PathBuf::from("/work/sandbox"),
            tmp: PathBuf::from("/tmp"),
            files_root: PathBuf::from("/work"),
            stage_root: PathBuf::from("/work"),
        }
    }

    /// Whether `path` is where the agent takes files from or to.
    fn under_files(&self, path: &Path) -> bool {
        path == self.files_root || path.starts_with(&self.files_root)
    }

    fn stage(&self) -> PathBuf {
        self.stage_root.join(format!(".hostside-{}", unique()))
    }

    async fn upload(&self, dir: &Path, body: Vec<u8>) -> Result<(), Error> {
        let path = sb(&self.name, &format!("/files?cwd={}", pct(&dir.to_string_lossy(), true)));
        // `send` answers a refusal as a 4xx/5xx to read whole here (the body says why).
        let resp = self.c.send(hyper::Method::PUT, &path, Some((Bytes::from(body), "application/gzip"))).await.map_err(sent)?;
        let status = resp.status();
        let bytes = api::read_all(resp.into_body()).await.map_err(Error::Unanswered)?;
        upload_answer(status.as_u16(), bytes)
    }

    /// `PUT …/files?cwd=dir` with one file as a one-entry tar.gz.
    async fn put_one(&self, dir: &Path, name: &str, bytes: Vec<u8>) -> Result<(), Error> {
        self.upload(dir, tar_gz_of_file(name, &bytes)).await
    }

    async fn download(&self, path: &Path) -> Result<Vec<u8>, Error> {
        let p = sb(&self.name, &format!("/files?path={}", pct(&path.to_string_lossy(), true)));
        // `open` answers a refusal (a file that is not there) as the broker's own.
        let resp = self.c.open(hyper::Method::GET, &p, None).await.map_err(sent)?;
        let mut body = resp.into_body();
        use http_body_util::BodyExt;
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| Error::Unanswered(ApiError::other(format!("the file's transfer broke off: {e}"))))?;
            if let Ok(data) = frame.into_data() {
                if out.len() + data.len() > GET_MAX as usize + 1 {
                    return Err(Error::other("the file is over 64 MiB, the most one read takes"));
                }
                out.extend_from_slice(&data);
            }
        }
        Ok(out)
    }

    /// A command's stream, read to its end (ndjson.rs): both outputs and the exit. Stdout is
    /// kept whole (up to [`OUT_MAX`]: past it an error, never a cut), stderr's end only.
    async fn stream(&self, body: serde_json::Value, what: &str) -> Result<Exit, Error> {
        use crate::ndjson::{self, End, Line};
        let resp = self.c.open(hyper::Method::POST, &sb(&self.name, "/commands"), Some(&body)).await.map_err(sent)?;
        let mut out = Collected::default();
        let end = ndjson::follow(resp.into_body(), |l, _| if let Line::Out { stderr, data } = l { out.push(*stderr, data) })
        .await;
        if out.over {
            return Err(Error::Unanswered(ApiError::other(format!(
                "{what} printed more than {} on stdout, more than one answer carries: the read stopped",
                crate::units::fmt_bytes(OUT_MAX as u64)
            ))));
        }
        let Collected { stdout, stderr, .. } = out;
        match end {
            End::Exit { capped: true, .. } => Err(Error::Unanswered(ApiError::other(format!("{what}: output past the cap was not kept")))),
            End::Exit { code: Some(c), timed_out: false, .. } => Ok(Exit { code: c as i32, stdout, stderr }),
            End::Exit { timed_out: true, .. } => Err(Error::other(format!("{what} reached its timeout in the sandbox"))),
            End::Exit { code: None, .. } => Err(Error::other(format!(
                "{what} could not be started in the sandbox (the agent could not fork it or open its pipes)"
            ))),
            End::Error { code, message } => Err(Error::Unanswered(ApiError::other(format!("{code}: {message}")))),
            End::Cut(_) | End::Running => Err(Error::other(format!("the stream of {what} ended with a line that is not a command's"))),
            End::Broke(why) => Err(Error::Unanswered(ApiError::other(format!("the stream of {what} ended without an exit line: {why}")))),
        }
    }
}

/// How an upload's answer is read, as [`sent`] reads a call: a refusal is the broker's (2xx is
/// success); `broker_upstream` and `broker_internal` are a call sent and not answered: the
/// guest may hold the file.
fn upload_answer(status: u16, bytes: Bytes) -> Result<(), Error> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(sent(api::refusal(status, bytes)))
}

/// What a command printed, as its stream is read: stdout whole, stderr's end.
#[derive(Default)]
struct Collected {
    stdout: String,
    stderr: String,
    /// Stdout went past [`OUT_MAX`]: nothing more of it is kept, and the read is an error.
    over: bool,
}

impl Collected {
    fn push(&mut self, stderr: bool, data: &str) {
        if stderr {
            self.stderr.push_str(data);
            keep_tail(&mut self.stderr);
        } else if self.stdout.len() + data.len() > OUT_MAX {
            self.over = true;
        } else {
            self.stdout.push_str(data);
        }
    }
}

fn keep_tail(s: &mut String) {
    const MAX: usize = 64 * 1024;
    if s.len() > 4 * MAX {
        let mut at = s.len() - 2 * MAX;
        while !s.is_char_boundary(at) {
            at += 1;
        }
        s.drain(..at);
    }
}

impl ApiSandbox {
    /// The broker's status, as a call's errors are read: a refusal (or a socket that could
    /// not be connected) is the broker's; anything else was sent and not answered.
    async fn status(&self) -> Result<serde_json::Value, Error> {
        let (v, _) = self.c.json(hyper::Method::GET, "/v1/status", None).await.map_err(|e| match e {
            e @ (ApiError::Connect { .. } | ApiError::Broker { .. }) => Error::Broker(e),
            other => Error::Unanswered(other),
        })?;
        Ok(v)
    }
}

impl Sandbox for ApiSandbox {
    fn work_dir(&self) -> &Path {
        &self.work
    }

    fn tmp_dir(&self) -> &Path {
        &self.tmp
    }

    fn run(&self, argv: Vec<String>, env: Vec<(String, String)>) -> BoxFuture<'_, Result<Exit, Error>> {
        Box::pin(async move {
            let (command, args) = match argv.split_first() {
                Some((c, rest)) => (c.clone(), rest),
                None => return Err(Error::other("no command to run")),
            };
            let body = serde_json::json!({
                "command": command, "args": args, "cwd": "/",
                "env": env.into_iter().map(|(k, v)| (k, serde_json::json!(v))).collect::<serde_json::Map<String, serde_json::Value>>(),
            });
            self.stream(body, &format!("{} {}", command, args.join(" "))).await
        })
    }

    fn put_tar(&self, dir: &Path, tgz: Vec<u8>) -> BoxFuture<'_, Result<(), Error>> {
        let dir = dir.to_path_buf();
        Box::pin(async move {
            if self.under_files(&dir) {
                return self.upload(&dir, tgz).await;
            }
            let stage = self.stage();
            let r = async {
                self.upload(&stage, tgz).await?;
                self.run(sh("set -e\nmkdir -p \"$1\"\ncp -a \"$2\"/. \"$1\"/\nrm -rf \"$2\"\n", &[&dir.to_string_lossy(), &stage.to_string_lossy()]), vec![])
                    .await?
                    .ok_or("moving an upload into place in the sandbox")?;
                Ok(())
            }
            .await;
            if r.is_err() {
                let _ = self.run(sh("rm -rf \"$1\"\n", &[&stage.to_string_lossy()]), vec![]).await;
            }
            r
        })
    }

    fn put_file(&self, path: &Path, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), Error>> {
        let path = path.to_path_buf();
        Box::pin(async move {
            if self.under_files(path.parent().unwrap_or(Path::new("/"))) {
                let dir = path.parent().unwrap_or(Path::new("/")).to_path_buf();
                return self.put_one(&dir, &path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), bytes).await;
            }
            let stage = self.stage();
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let r = async {
                self.put_one(&stage, &name, bytes).await?;
                self.run(
                    sh("set -e\nmkdir -p \"$(dirname \"$1\")\"\nmv \"$2/$3\" \"$1\"\nrm -rf \"$2\"\n", &[&path.to_string_lossy(), &stage.to_string_lossy(), &name]),
                    vec![],
                )
                .await?
                .ok_or("moving an upload into place in the sandbox")?;
                Ok(())
            }
            .await;
            if r.is_err() {
                let _ = self.run(sh("rm -rf \"$1\"\n", &[&stage.to_string_lossy()]), vec![]).await;
            }
            r
        })
    }

    fn get_file(&self, path: &Path) -> BoxFuture<'_, Result<Vec<u8>, Error>> {
        let path = path.to_path_buf();
        Box::pin(async move {
            if self.under_files(&path) {
                return self.download(&path).await;
            }
            let stage = self.stage();
            let r = async {
                self.run(sh("set -e\nmkdir -p \"$1\"\ncp \"$2\" \"$1/f\"\n", &[&stage.to_string_lossy(), &path.to_string_lossy()]), vec![])
                    .await?
                    .ok_or("staging a file of the sandbox to read it")?;
                self.download(&stage.join("f")).await
            }
            .await;
            let _ = self.run(sh("rm -rf \"$1\"\n", &[&stage.to_string_lossy()]), vec![]).await;
            r
        })
    }

    fn upload_cap(&self) -> BoxFuture<'_, Result<u64, Error>> {
        Box::pin(async move {
            let v = self.status().await?;
            Ok(v.pointer("/caps/upload_max_bytes").and_then(serde_json::Value::as_u64).filter(|n| *n > 0).unwrap_or(HARD_UPLOAD_CAP))
        })
    }

    fn read_cap(&self) -> BoxFuture<'_, Result<Option<u64>, Error>> {
        Box::pin(async move {
            let v = self.status().await?;
            // A cap of 0 or less, or not a whole number, is none: the status's caps that do not
            // apply are null (SPEC.md, `/v1/status`), and no read takes nothing.
            Ok(v.pointer("/caps/stream_byte_cap").and_then(serde_json::Value::as_u64).filter(|n| *n > 0).map(|n| n.min(GET_MAX)))
        })
    }
}

impl Exit {
    /// `Ok` when the exit is 0, else an [`Error::Other`] naming the command and the end of
    /// its output.
    pub fn ok(self) -> Result<Exit, Error> {
        self.ok_or("")
    }

    /// As [`Exit::ok`], with `what` in the error's line.
    pub fn ok_or(self, what: &str) -> Result<Exit, Error> {
        if self.code == 0 {
            return Ok(self);
        }
        Err(Error::other(format!(
            "{}ended with {} in the sandbox: {}",
            if what.is_empty() { String::new() } else { format!("{what} ") },
            self.code,
            tail(&format!("{}{}", self.stderr, self.stdout))
        )))
    }
}

/// The last 2 KiB of what a command printed, as a line's content.
pub fn tail(s: &str) -> String {
    const MAX: usize = 2048;
    let s = s.trim_end();
    if s.len() <= MAX {
        return s.replace('\n', " | ");
    }
    let mut at = s.len() - MAX;
    while !s.is_char_boundary(at) {
        at += 1;
    }
    s[at..].replace('\n', " | ")
}

/// A directory standing in for the sandbox: `root/sandbox` is the work directory (made when
/// something is put there), `root/tmp` the temporary one, and commands run on this machine
/// with a plain environment (none of the caller's `GIT_*`, `HOME` under `root`), so every
/// rule is tested with real git and no sandbox.
pub struct LocalSandbox {
    root: PathBuf,
    work: PathBuf,
    tmp: PathBuf,
    home: PathBuf,
    /// What a command's `PATH` is: the caller's, else this.
    path: std::sync::Mutex<Option<std::ffi::OsString>>,
    cap: AtomicU64,
    /// What the broker's status says of `stream_byte_cap`: the broker's default (config.rs,
    /// which `OUT_MAX` mirrors) until a test sets it, `None` for a status that names none.
    stream_cap: std::sync::Mutex<Option<u64>>,
    uploads: AtomicU64,
    calls: AtomicU64,
    /// The calls (counted from 1) whose answer never comes.
    unanswered: std::sync::Mutex<Vec<u64>>,
    /// Every upload refused, as the broker would.
    refuse_uploads: std::sync::atomic::AtomicBool,
    /// Whether `root` is this one's own (made by `new`, `with_cap`): removed when it is dropped.
    owns_root: bool,
    /// The commands still running on a thread of their own: one whose call was dropped goes on
    /// running, and would make its directories again after `root` was removed.
    running: std::sync::Arc<AtomicU64>,
}

/// Counts a running command (or an unpacking) from its making to when it ends, or the thread that
/// ran it does.
struct Running(std::sync::Arc<AtomicU64>);

impl Running {
    fn new(count: &std::sync::Arc<AtomicU64>) -> Running {
        count.fetch_add(1, Ordering::SeqCst);
        Running(count.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for LocalSandbox {
    fn drop(&mut self) {
        if self.owns_root {
            // What still runs is waited for, for 20 seconds at most, before `root` goes.
            let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while self.running.load(Ordering::SeqCst) > 0 && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

impl LocalSandbox {
    /// A fresh one under the system's temporary directory: `hostside-sandbox-<unique>`.
    pub fn new() -> std::io::Result<LocalSandbox> {
        LocalSandbox::with_cap(HARD_UPLOAD_CAP)
    }

    /// One whose upload cap is `cap` bytes (the broker's hard cap by default).
    pub fn with_cap(cap: u64) -> std::io::Result<LocalSandbox> {
        let root = std::env::temp_dir().join(format!("hostside-sandbox-{}", unique()));
        std::fs::create_dir_all(root.join("tmp"))?;
        std::fs::create_dir_all(root.join("home"))?;
        let mut sb = LocalSandbox::with_cap_at(cap, root)?;
        sb.owns_root = true;
        Ok(sb)
    }

    /// One whose directories are under `root` already (the temporary and home ones made here).
    pub fn at(root: PathBuf) -> std::io::Result<LocalSandbox> {
        LocalSandbox::with_cap_at(HARD_UPLOAD_CAP, root)
    }

    pub fn with_cap_at(cap: u64, root: PathBuf) -> std::io::Result<LocalSandbox> {
        std::fs::create_dir_all(root.join("tmp"))?;
        std::fs::create_dir_all(root.join("home"))?;
        Ok(LocalSandbox {
            work: root.join("sandbox"),
            tmp: root.join("tmp"),
            home: root.join("home"),
            root,
            path: std::sync::Mutex::new(None),
            cap: AtomicU64::new(cap),
            stream_cap: std::sync::Mutex::new(Some(OUT_MAX as u64)),
            uploads: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            unanswered: std::sync::Mutex::new(vec![]),
            refuse_uploads: std::sync::atomic::AtomicBool::new(false),
            owns_root: false,
            running: std::sync::Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn set_cap(&self, cap: u64) {
        self.cap.store(cap, Ordering::Relaxed);
    }

    /// What the broker's status says of `stream_byte_cap`: `Some(n)`, or `None` for a status
    /// that names none. A file announced over it is refused by the broker.
    pub fn set_stream_cap(&self, cap: Option<u64>) {
        *self.stream_cap.lock().unwrap() = cap;
    }

    /// The uploads made so far.
    pub fn uploads(&self) -> u64 {
        self.uploads.load(Ordering::Relaxed)
    }

    /// The calls (commands, files, reads) made so far.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    pub fn reset_calls(&self) {
        self.calls.store(0, Ordering::Relaxed);
        self.uploads.store(0, Ordering::Relaxed);
    }

    /// Makes the calls numbered so (from 1) ones that are sent and never answered.
    pub fn leave_unanswered(&self, calls: &[u64]) {
        *self.unanswered.lock().unwrap() = calls.to_vec();
    }

    /// Makes every upload refused, as the broker refuses one.
    pub fn refuse_uploads(&self, yes: bool) {
        self.refuse_uploads.store(yes, Ordering::Relaxed);
    }

    /// What a command's `PATH` is (a directory with a stand-in `git`, for one).
    pub fn set_path(&self, path: std::ffi::OsString) {
        *self.path.lock().unwrap() = Some(path);
    }

    /// The sandbox's root: everything under it is the stand-in's.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Counts a call: `true` when it is one left unanswered.
    fn tick(&self) -> bool {
        let n = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        self.unanswered.lock().unwrap().contains(&n)
    }

    fn refused(&self) -> Error {
        Error::Broker(ApiError::Broker { status: 413, code: "broker_bad_request".into(), message: "uploads are capped at 1048576 bytes".into(), extra: vec![], raw: bytes::Bytes::from_static(b"{\"error\":{\"code\":\"broker_bad_request\",\"message\":\"uploads are capped at 1048576 bytes\"}}") })
    }

    /// Everything under it, removed.
    pub fn remove(&self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }

    fn env(&self, more: &[(String, String)]) -> Vec<(String, String)> {
        // What the agent gives a command (exec.rs): a PATH and a HOME of the sandbox's own.
        let mut env: Vec<(String, String)> = vec![("HOME".into(), self.home.to_string_lossy().into_owned())];
        let path = self.path.lock().unwrap().clone().or_else(|| std::env::var_os("PATH"));
        if let Some(p) = path {
            env.push(("PATH".into(), p.to_string_lossy().into_owned()));
        }
        env.extend(more.iter().cloned());
        env
    }
}

impl Sandbox for LocalSandbox {
    fn work_dir(&self) -> &Path {
        &self.work
    }

    fn tmp_dir(&self) -> &Path {
        &self.tmp
    }

    fn run(&self, argv: Vec<String>, env: Vec<(String, String)>) -> BoxFuture<'_, Result<Exit, Error>> {
        let env = self.env(&env);
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        Box::pin(async move {
            let (command, args) = match argv.split_first() {
                Some((c, rest)) => (c.clone(), rest.to_vec()),
                None => return Err(Error::other("no command to run")),
            };
            let running = Running::new(&self.running);
            tokio::task::spawn_blocking(move || {
                let _running = running;
                let shown = argv.join(" ");
                let out = std::process::Command::new(command)
                    .args(&args)
                    .env_clear()
                    .envs(env)
                    .current_dir("/")
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(|e| Error::other(format!("could not run {shown}: {e}")))?;
                // As the API's: stdout whole, or an error past the limit; never a cut.
                if out.stdout.len() > OUT_MAX {
                    return Err(Error::Unanswered(ApiError::other(format!("{shown} printed more than {} on stdout, more than one answer carries: the read stopped", crate::units::fmt_bytes(OUT_MAX as u64)))));
                }
                Ok(Exit { code: out.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&out.stdout).into_owned(), stderr: String::from_utf8_lossy(&out.stderr).into_owned() })
            })
            .await
            .map_err(|e| Error::other(format!("a command's thread: {e}")))?
        })
    }

    fn put_tar(&self, dir: &Path, tgz: Vec<u8>) -> BoxFuture<'_, Result<(), Error>> {
        self.uploads.fetch_add(1, Ordering::Relaxed);
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        if self.refuse_uploads.load(Ordering::Relaxed) {
            return Box::pin(async { Err(self.refused()) });
        }
        let dir = dir.to_path_buf();
        Box::pin(async move {
            let running = Running::new(&self.running);
            tokio::task::spawn_blocking(move || {
                let _running = running;
                untar_gz(&tgz, &dir).map_err(|e| Error::other(format!("{}: {e}", dir.display())))
            })
            .await.map_err(|e| Error::other(format!("a thread: {e}")))?
        })
    }

    fn put_file(&self, path: &Path, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), Error>> {
        self.uploads.fetch_add(1, Ordering::Relaxed);
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        if self.refuse_uploads.load(Ordering::Relaxed) {
            return Box::pin(async { Err(self.refused()) });
        }
        let path = path.to_path_buf();
        Box::pin(async move {
            if let Some(p) = path.parent() {
                std::fs::create_dir_all(p).map_err(|e| Error::other(format!("{}: {e}", p.display())))?;
            }
            let mut f = std::fs::File::create(&path).map_err(|e| Error::other(format!("{}: {e}", path.display())))?;
            f.write_all(&bytes).map_err(|e| Error::other(format!("{}: {e}", path.display())))?;
            Ok(())
        })
    }

    fn get_file(&self, path: &Path) -> BoxFuture<'_, Result<Vec<u8>, Error>> {
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        let path = path.to_path_buf();
        let cap = *self.stream_cap.lock().unwrap();
        Box::pin(async move {
            let mut out = Vec::new();
            std::fs::File::open(&path).map_err(|e| Error::other(format!("{}: {e}", path.display())))?.read_to_end(&mut out).map_err(|e| Error::other(format!("{}: {e}", path.display())))?;
            // As the broker's: past its `stream_byte_cap` a read is refused, so the read is a
            // call not answered, never a cut that looks whole.
            if let Some(cap) = cap.filter(|cap| out.len() as u64 > *cap) {
                return Err(Error::Unanswered(ApiError::other(format!("the file's transfer broke off: byte cap reached ({} over {})", crate::units::fmt_bytes(out.len() as u64), crate::units::fmt_bytes(cap)))));
            }
            Ok(out)
        })
    }

    fn upload_cap(&self) -> BoxFuture<'_, Result<u64, Error>> {
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        let cap = self.cap.load(Ordering::Relaxed);
        Box::pin(async move { Ok(cap) })
    }

    fn read_cap(&self) -> BoxFuture<'_, Result<Option<u64>, Error>> {
        if self.tick() {
            return Box::pin(async { Err(Error::Unanswered(ApiError::other("sent, not answered"))) });
        }
        let cap = *self.stream_cap.lock().unwrap();
        Box::pin(async move { Ok(cap) })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tail_preserves_guest_terminal_sequences_for_json() {
        assert_eq!(tail("hello\n\x1b]x\u{9d}\u{202e}"), "hello | \x1b]x\u{9d}\u{202e}");
    }

    use super::*;

    #[test]
    fn a_tar_round_trips_as_the_agent_takes_it() {
        let _guard = tempfile::tempdir().unwrap();
        let root = _guard.path().join("d");
        std::fs::create_dir_all(root.join("tree/sub")).unwrap();
        std::fs::write(root.join("tree/a"), b"alpha").unwrap();
        std::fs::write(root.join("tree/sub/b"), b"beta").unwrap();
        let gz = tar_gz(&root.join("tree"), ".git").unwrap();
        untar_gz(&gz, &root.join("out")).unwrap();
        assert_eq!(std::fs::read(root.join("out/.git/sub/b")).unwrap(), b"beta");
        // Merged with, as the agent does: a file there is overwritten, another stays.
        std::fs::write(root.join("out/.git/stay"), b"kept").unwrap();
        std::fs::write(root.join("tree/a"), b"new").unwrap();
        let gz = tar_gz(&root.join("tree"), ".git").unwrap();
        untar_gz(&gz, &root.join("out")).unwrap();
        assert_eq!(std::fs::read(root.join("out/.git/a")).unwrap(), b"new");
        assert_eq!(std::fs::read(root.join("out/.git/stay")).unwrap(), b"kept");
        let one = tar_gz_of_file("x.bundle", b"PACK");
        untar_gz(&one, &root.join("one")).unwrap();
        assert_eq!(std::fs::read(root.join("one/x.bundle")).unwrap(), b"PACK");
    }

    #[test]
    fn commands_and_files_through_the_local_one() {
        let t = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        t.block_on(async {
            let sb = LocalSandbox::new().unwrap();
            let out = sb.run(sh("printf '%s' \"$1\"", &["héllo"]), vec![]).await.unwrap();
            assert_eq!((out.code, out.stdout.as_str()), (0, "héllo"));
            let work = sb.work_dir().to_path_buf();
            assert_eq!(git_env(&work)[0].1, work.parent().unwrap().to_str().unwrap());
            sb.put_file(&sb.tmp_dir().join("d/f"), b"bytes".to_vec()).await.unwrap();
            assert_eq!(sb.get_file(&sb.tmp_dir().join("d/f")).await.unwrap(), b"bytes");
            assert!(sb.get_file(&sb.tmp_dir().join("d/none")).await.is_err());
            // None of the caller's GIT_* reaches a command; HOME is the one of the stand-in.
            let e = sb.run(vec!["sh".into(), "-c".into(), "echo $HOME; env | grep -c '^GIT_' || true".into()], vec![]).await.unwrap();
            let mut lines = e.stdout.lines();
            assert_eq!(lines.next(), Some(sb.home.to_str().unwrap()));
            assert_eq!(lines.next(), Some("0"));
            // As the API's: stdout past the limit is an error, never a cut.
            let e = sb.run(sh("head -c 16777217 /dev/zero", &[]), vec![]).await;
            assert!(matches!(&e, Err(Error::Unanswered(_))), "{e:?}");
            assert!(e.unwrap_err().line().contains("printed more than 16 MiB on stdout"));
            assert!(sb.run(sh("head -c 16777216 /dev/zero", &[]), vec![]).await.unwrap().stdout.len() == OUT_MAX);
            sb.remove();
        });
    }

    #[test]
    fn an_exit_that_is_not_zero_is_an_error_with_the_tail() {
        let e = Exit { code: 128, stdout: String::new(), stderr: "fatal: not a git repository\n".into() }.ok_or("git x");
        assert_eq!(e.unwrap_err().line(), "git x ended with 128 in the sandbox: fatal: not a git repository");
        assert_eq!(tail("a\nb\n"), "a | b");
        assert!(Exit { code: 0, stdout: String::new(), stderr: String::new() }.ok().is_ok());
    }

    #[test]
    fn stdout_comes_back_whole_and_stderr_keeps_its_end() {
        // What a fetch's rev-list prints: 10,000 lines, far past the 256 KiB a tail kept.
        let mut c = Collected::default();
        for i in 0..10_000 {
            c.push(false, &format!("{:040x} commit {}\n", i, i));
            c.push(true, &format!("warning {i} {}\n", "x".repeat(100)));
        }
        assert!(!c.over);
        let lines: Vec<&str> = c.stdout.lines().collect();
        assert_eq!(lines.len(), 10_000);
        assert_eq!(lines[0], format!("{:040x} commit 0", 0));
        assert_eq!(lines[9_999], format!("{:040x} commit 9999", 9_999));
        assert!(c.stderr.len() <= 256 * 1024 && c.stderr.ends_with(&format!("warning 9999 {}\n", "x".repeat(100))), "{} bytes", c.stderr.len());
        assert!(!c.stderr.starts_with("warning 0\n") && c.stderr.contains("warning 9999 "), "the front of stderr is gone");
        // Past the hard limit: flagged, not cut.
        let mut c = Collected::default();
        let chunk = "x".repeat(1 << 20);
        for _ in 0..16 {
            c.push(false, &chunk);
        }
        assert!(!c.over && c.stdout.len() == OUT_MAX);
        c.push(false, "one more");
        assert!(c.over);
    }

    #[test]
    fn an_upload_answer_is_read_as_sent_or_refused() {
        use ApiError;
        assert!(upload_answer(200, Bytes::new()).is_ok());
        // The guest closed the connection on the way: sent, not answered (the file may be there).
        let e = upload_answer(502, Bytes::from_static(b"{\"error\":{\"code\":\"broker_upstream\",\"message\":\"the guest closed the connection\"}}")).err().unwrap();
        assert!(matches!(&e, Error::Unanswered(ApiError::Broker { status: 502, code, .. }) if code == "broker_upstream"), "{e:?}");
        assert!(matches!(upload_answer(500, Bytes::from_static(b"{\"error\":{\"code\":\"broker_internal\",\"message\":\"boom\"}}")).err(), Some(Error::Unanswered(_))));
        // The broker's own refusals: never sent, or refused by name.
        let e = upload_answer(413, Bytes::from_static(b"{\"error\":{\"code\":\"broker_too_large\",\"message\":\"too big\"}}")).err().unwrap();
        assert!(matches!(&e, Error::Broker(ApiError::Broker { status: 413, code, .. }) if code == "broker_too_large"), "{e:?}");
        assert!(matches!(upload_answer(404, Bytes::from_static(b"nope")).err(), Some(Error::Unanswered(ApiError::Other(_)))));
    }
}
