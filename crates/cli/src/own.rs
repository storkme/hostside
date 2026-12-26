//! Project-owned capability definitions and their locally resolved keys.
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    os::fd::AsFd,
    os::unix::fs::MetadataExt,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
enum Source {
    Env(String),
    File(String),
    Helper(String),
}
impl Source {
    fn description(&self) -> String {
        match self {
            Self::Env(s) => format!("env {s}"),
            Self::File(s) => format!("file {s}"),
            Self::Helper(s) => format!("helper {s}"),
        }
    }
}

#[cfg_attr(test, derive(Clone))]
pub struct Own {
    definitions: Value,
    sources: BTreeMap<String, Source>,
    helpers: RefCell<Option<toml::Value>>,
}
impl std::fmt::Debug for Own {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Own")
    }
}
/// A part as it is sent: the definitions with the keys read. Never printed (its `Debug` is
/// redacted).
pub struct Resolved(pub Value);
use hostside_client::display::{escape_display, said};
pub(crate) use hostside_client::display::escaped_path;

fn civil_date(days: i64) -> String {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}
impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Own {
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<Self, String> {
        let file = escaped_path(path);
        let text = std::str::from_utf8(bytes).map_err(|_| format!("{file}: file is not TOML"))?;
        let mut root: toml::Value = text
            .parse()
            .map_err(|_| format!("{file}: file is not TOML"))?;
        let table = root
            .as_table_mut()
            .ok_or_else(|| format!("{file}: file is not TOML"))?;
        if table
            .keys()
            .any(|k| k != "upstreams" && k != "capabilities")
        {
            return Err(format!(
                "{file}: top level may contain only upstreams and capabilities"
            ));
        }
        for name in ["upstreams", "capabilities"] {
            if !table.contains_key(name) {
                table.insert(name.into(), toml::Value::Table(Default::default()));
            }
            if !table[name].is_table() {
                return Err(format!("{file}: [{name}] must be a table"));
            }
        }
        let mut sources = BTreeMap::new();
        let upstreams = table.get_mut("upstreams").unwrap().as_table_mut().unwrap();
        for (name, val) in upstreams.iter_mut() {
            let shown_name = escape_display(name);
            if !plain_name(name) {
                return Err(format!("{file}: [upstreams.{shown_name}]: an upstream's name is 1 to 64 of a-z, 0-9, _ and -, the first a letter or a digit"));
            }
            let u = val
                .as_table_mut()
                .ok_or_else(|| format!("{file}: [upstreams.{shown_name}] must be a table"))?;
            let app = u.get("kind").and_then(toml::Value::as_str) == Some("github_app");
            if u.get("kind").and_then(toml::Value::as_str) == Some("unix") && u.contains_key("auth")
            {
                return Err(format!(
                    "{file}: [upstreams.{shown_name}] unix cannot have auth"
                ));
            }
            if app && u.contains_key("auth") {
                return Err(format!(
                    "{file}: [upstreams.{shown_name}] github_app cannot have auth"
                ));
            }
            if !app && u.contains_key("private_key") {
                return Err(format!(
                    "{file}: [upstreams.{shown_name}] private_key is only for github_app"
                ));
            }
            if app {
                let key = u.remove("private_key").ok_or_else(|| {
                    format!("{file}: [upstreams.{shown_name}] github_app requires private_key")
                })?;
                let a = key.as_table().ok_or_else(|| format!("{file}: [upstreams.{shown_name}] private_key must have exactly one of env, file or helper"))?;
                if a.len() != 1
                    || !a
                        .keys()
                        .all(|k| ["env", "file", "helper"].contains(&k.as_str()))
                    || !a.values().all(toml::Value::is_str)
                {
                    return Err(format!("{file}: [upstreams.{shown_name}] private_key must have exactly one of env, file or helper"));
                }
                let (kind, value) = a.iter().next().unwrap();
                let value = value.as_str().unwrap().to_owned();
                let source = match kind.as_str() {
                    "env" => Source::Env(value),
                    "file" => {
                        if !Path::new(&value).is_absolute() && !value.starts_with("~/") {
                            return Err(format!("{file}: [upstreams.{shown_name}] private_key file path must be absolute or start with ~/"));
                        }
                        Source::File(value)
                    }
                    _ => Source::Helper(value),
                };
                sources.insert(name.clone(), source);
            }
            if let Some(auth) = u.get_mut("auth") {
                let a = auth.as_table_mut().ok_or_else(|| format!("{file}: [upstreams.{shown_name}] auth must have exactly one source and only kind, header, env, file or helper"))?;
                let source_keys: Vec<_> = ["env", "file", "helper"]
                    .into_iter()
                    .filter(|k| a.contains_key(*k))
                    .collect();
                if source_keys.len() != 1
                    || a.keys()
                        .any(|k| !["kind", "header", "env", "file", "helper"].contains(&k.as_str()))
                    || a.get(source_keys[0])
                        .and_then(toml::Value::as_str)
                        .is_none()
                {
                    return Err(format!("{file}: [upstreams.{shown_name}] auth must have exactly one source and only kind, header, env, file or helper"));
                }
                let key = source_keys[0];
                let value = a.remove(key).unwrap().as_str().unwrap().to_owned();
                let source = match key {
                    "env" => Source::Env(value),
                    "file" => {
                        if !Path::new(&value).is_absolute() && !value.starts_with("~/") {
                            return Err(format!("{file}: [upstreams.{shown_name}] auth file path must be absolute or start with ~/"));
                        }
                        Source::File(value)
                    }
                    _ => Source::Helper(value),
                };
                sources.insert(name.clone(), source);
            }
        }
        let names: Vec<String> = upstreams.keys().cloned().collect();
        for (name, val) in table["capabilities"].as_table().unwrap() {
            let shown_name = escape_display(name);
            // A name is any name by the capability rule (proposal 0016, `R-86`): no prefix says
            // whose it is. Judged here, so that a file with a name off the rule is refused at
            // once, by every command that reads it, and never written by an import.
            if !cap_name(name) {
                return Err(format!("{file}: [capabilities.{shown_name}]: a capability's name is 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"));
            }
            let cap = val
                .as_table()
                .ok_or_else(|| format!("{file}: [capabilities.{shown_name}] must be a table"))?;
            if !cap
                .get("upstream")
                .and_then(toml::Value::as_str)
                .is_some_and(|s| names.iter().any(|n| n == s))
            {
                return Err(format!(
                    "{file}: [capabilities.{shown_name}] upstream must name an upstream in this file"
                ));
            }
        }
        for name in &names {
            let shown_name = escape_display(name);
            if !table["capabilities"]
                .as_table()
                .unwrap()
                .values()
                .any(|cap| cap.get("upstream").and_then(toml::Value::as_str) == Some(name))
            {
                return Err(format!(
                    "{file}: upstream \"{shown_name}\" is used by no capability"
                ));
            }
        }
        Ok(Self {
            definitions: serde_json::to_value(root)
                .map_err(|_| format!("{file}: file cannot be represented as JSON"))?,
            sources,
            helpers: RefCell::new(None),
        })
    }
    pub fn resolve(&self, allow_open: bool, timeout: Duration) -> Result<Resolved, String> {
        let mut keys = serde_json::Map::new();
        for (name, source) in &self.sources {
            let shown_name = escape_display(name);
            let app = self.definitions["upstreams"][name]["kind"] == "github_app";
            let bytes = match source {
                Source::Env(var) => {
                    let shown_var = escape_display(var);
                    std::env::var_os(var)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        format!("upstream {shown_name}: environment variable {shown_var} is unset or empty")
                    })?
                    .as_encoded_bytes()
                    .to_vec()
                }
                Source::File(path) => {
                    let shown_path = escape_display(path);
                    let p = expand(path)?;
                    let mut f = {
                        use std::os::unix::fs::OpenOptionsExt;
                        fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_NONBLOCK)
                            .open(&p)
                    }
                    .map_err(|_| {
                        format!("upstream {shown_name}: cannot open key file {shown_path}")
                    })?;
                    check_file(&f, &p, 0o077, allow_open)?;
                    // No more than the check below can take, and a line feed (a key file
                    // is named by a definition, perhaps an imported one: it may be any
                    // large file of the caller's).
                    let mut b = Vec::new();
                    (&mut f).take(if app { 8192 } else { 4096 } + 2).read_to_end(&mut b).map_err(|_| {
                        format!("upstream {shown_name}: cannot read key file {shown_path}")
                    })?;
                    if !app {
                        trim_newline(&mut b);
                    }
                    b
                }
                Source::Helper(helper) => run_command_raw(
                    helper,
                    &helper_command(helper, &self.helpers)?,
                    timeout,
                    !app,
                )?,
            };
            if bytes.is_empty()
                || bytes.len() > if app { 8192 } else { 4096 }
                || bytes
                    .iter()
                    .any(|b| (*b < 32 && !(app && (*b == b'\n' || *b == b'\r'))) || *b == 127)
                || std::str::from_utf8(&bytes).is_err()
            {
                return Err(if app {
                    format!("upstream {shown_name}: {} must supply 1 to 8192 UTF-8 bytes without control bytes other than line feeds and carriage returns", escape_display(&source.description()))
                } else {
                    format!(
                        "upstream {shown_name}: {} must supply 1 to 4096 bytes without control bytes",
                        escape_display(&source.description())
                    )
                });
            }
            if app
                && !bytes
                    .split(|b| *b == b'\n')
                    .any(|line| line.starts_with(b"-----BEGIN "))
            {
                return Err(format!(
                    "the key for upstream \"{shown_name}\" is not a PEM private key"
                ));
            }
            keys.insert(
                name.clone(),
                Value::String(String::from_utf8(bytes).expect("validated UTF-8")),
            );
        }
        let mut value = self.definitions.clone();
        value["keys"] = Value::Object(keys);
        Ok(Resolved(value))
    }
}
fn trim_newline(bytes: &mut Vec<u8>) {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
}
fn expand(path: &str) -> Result<PathBuf, String> {
    if let Some(rest) = path.strip_prefix("~/") {
        Ok(PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(rest))
    } else {
        Ok(path.into())
    }
}
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn check_file(f: &File, path: &Path, mask: u32, allow_open: bool) -> Result<(), String> {
    let m = f
        .metadata()
        .map_err(|_| format!("cannot inspect {}", escaped_path(path)))?;
    if !m.is_file() || m.uid() != uid() {
        return Err(format!(
            "{} must be a regular file owned by the caller; fix its ownership and run chmod 600 {}",
            escaped_path(path),
            escaped_path(path)
        ));
    }
    if m.mode() & mask != 0 && mask == 0o077 {
        let mode = m.mode() & 0o7777;
        if allow_open {
            eprintln!("hostside: warning: the key file {} can be read by group or others (mode {mode:04o}); read anyway (--allow-open-key-file)", escaped_path(path));
            return Ok(());
        }
        return Err(format!("the key file {} can be read by group or others (mode {mode:04o}); run chmod 600 {}, or pass --allow-open-key-file for this one command", escaped_path(path), escaped_path(path)));
    }
    if m.mode() & mask != 0 {
        let msg = format!(
            "{} has open permissions; run chmod 600 {}",
            escaped_path(path),
            escaped_path(path)
        );
        if allow_open {
            eprintln!("hostside: warning: {msg}");
        } else {
            return Err(msg);
        }
    }
    Ok(())
}
fn helpers_path() -> Result<PathBuf, String> {
    Ok(
        match std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => expand("~/.config")?,
        }
        .join("hostside/helpers.toml"),
    )
}
fn helper_command(name: &str, cache: &RefCell<Option<toml::Value>>) -> Result<Vec<String>, String> {
    let path = helpers_path()?;
    helper_command_at(name, cache, &path)
}
fn helper_command_at(
    name: &str,
    cache: &RefCell<Option<toml::Value>>,
    path: &Path,
) -> Result<Vec<String>, String> {
    let shown_name = escape_display(name);
    if cache.borrow().is_none() {
        let mut file = File::open(path).map_err(|_| {
            format!(
                "helper {shown_name} is not defined in {}",
                escaped_path(path)
            )
        })?;
        check_file(&file, path, 0o022, false)?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|_| format!("cannot read {}", escaped_path(path)))?;
        let root: toml::Value = text
            .parse()
            .map_err(|_| format!("{} is not TOML", escaped_path(path)))?;
        *cache.borrow_mut() = Some(root);
    }
    let cache = cache.borrow();
    let args = cache
        .as_ref()
        .unwrap()
        .get("helpers")
        .and_then(|v| v.get(name))
        .and_then(|v| v.get("command"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| {
            format!(
                "helper {shown_name} is not defined in {}",
                escaped_path(path)
            )
        })?;
    let args: Vec<&str> = args
        .iter()
        .map(toml::Value::as_str)
        .collect::<Option<_>>()
        .filter(|v: &Vec<&str>| !v.is_empty() && !v[0].is_empty())
        .ok_or_else(|| {
            format!(
                "helper {shown_name} in {} must have a nonempty command array",
                escaped_path(path)
            )
        })?;
    Ok(args.into_iter().map(str::to_owned).collect())
}
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// The capability rule for a name (the broker's and the gateway's `valid_cap_name`).
pub fn cap_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// The gateway's rule for an upstream's name (`valid_plain_name`): the capability rule
/// without the dot.
fn plain_name(s: &str) -> bool {
    cap_name(s) && !s.contains('.')
}

#[cfg(test)]
fn run_command(name: &str, args: &[String], timeout: Duration) -> Result<Vec<u8>, String> {
    run_command_raw(name, args, timeout, true)
}
fn run_command_raw(
    name: &str,
    args: &[String],
    timeout: Duration,
    trim: bool,
) -> Result<Vec<u8>, String> {
    use std::os::unix::process::ExitStatusExt;
    let shown_name = escape_display(name);
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("helper {shown_name} could not be started: {}", said(&e.to_string())))?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    if rustix::fs::fcntl_setfl(stdout.as_fd(), rustix::fs::OFlags::NONBLOCK).is_err() {
        end_helper(&mut child);
        return Err(format!("helper {shown_name} failed: its output could not be read"));
    }
    let start = Instant::now();
    let mut output = Vec::new();
    let mut eof = false;
    loop {
        if !eof && read_available(&mut stdout, &mut output, &mut eof).is_err() {
            end_helper(&mut child);
            return Err(format!("helper {shown_name} failed: its output is over the 8192 bytes this read keeps, or could not be read"));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // The leader is reaped: its group id is no longer ours to signal.
                if !eof && read_available(&mut stdout, &mut output, &mut eof).is_err() {
                    return Err(format!("helper {shown_name} failed: its output is over the 8192 bytes this read keeps, or could not be read"));
                }
                if !status.success() {
                    // Which it was: its exit status, or the signal that ended it. Its stderr
                    // went to the caller's own already.
                    return Err(if let Some(sig) = status.signal() {
                        format!("helper {shown_name} failed: killed by signal {sig}")
                    } else if let Some(code) = status.code() {
                        format!("helper {shown_name} failed: exit status {code}")
                    } else {
                        format!("helper {shown_name} failed")
                    });
                }
                if trim {
                    trim_newline(&mut output);
                }
                return Ok(output);
            }
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                end_helper(&mut child);
                return Err(format!(
                    "helper {shown_name} timed out after {}",
                    hostside_client::units::fmt_ms(timeout.as_millis() as u64)
                ));
            }
            Err(_) => {
                // The wait itself failed: the helper may still run. End it as at the limit.
                end_helper(&mut child);
                return Err(format!("helper {shown_name} failed: it could not be waited on"));
            }
        }
    }
}

fn read_available(stdout: &mut impl Read, output: &mut Vec<u8>, eof: &mut bool) -> Result<(), ()> {
    let mut b = [0; 4096];
    while !*eof {
        match stdout.read(&mut b) {
            Ok(0) => *eof = true,
            Ok(n) => {
                if output.len() + n > 8192 {
                    return Err(());
                }
                output.extend_from_slice(&b[..n]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn end_helper(child: &mut Child) {
    if rustix::process::kill_process_group(
        rustix::process::Pid::from_child(child),
        rustix::process::Signal::KILL,
    )
    .is_err()
    {
        let _ = child.kill();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if Instant::now() >= deadline => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn state_path() -> Result<PathBuf, String> {
    state_file("trusted-capabilities")
}

/// The file `name` of hostside's own state: under `$XDG_STATE_HOME`, or `~/.local/state`.
pub(crate) fn state_file(name: &str) -> Result<PathBuf, String> {
    Ok(
        match std::env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => expand("~/.local/state")?,
        }
        .join("hostside")
        .join(name),
    )
}
/// A state file opened (read and append, made 0600 when there is none, never through a link),
/// in a directory and as a file that only the caller can write.
pub(crate) fn trust_file(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| format!("cannot create {}", escaped_path(dir)))?;
    let metadata =
        fs::metadata(dir).map_err(|_| format!("cannot inspect {}", escaped_path(dir)))?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be a directory owned by the caller and not writable by group or others",
            escaped_path(dir)
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| format!("cannot open {}", escaped_path(path)))?;
    check_file(&file, path, 0o022, false)?;
    Ok(file)
}
/// What a start asks before it sends a client's own capabilities: where they go, then the question.
const APPROVAL_PROMPT: &str = "They go to the host. Keys stay on the host and are never put in a sandbox.\nSend them? Only \"yes\" approves this list as it is now: ";

fn ask(prompt: &str, terminal: bool, reader: &mut impl std::io::BufRead) -> bool {
    if !terminal {
        return false;
    }
    eprint!("{prompt}");
    let _ = std::io::Write::flush(&mut std::io::stderr());
    let mut answer = String::new();
    reader.read_line(&mut answer).is_ok() && answer.trim_end_matches(['\r', '\n']) == "yes"
}

/// Whether `prior` (the trusted-capabilities file) has a well-formed line for `digest`: the
/// digest, a label, a date.
fn remembered(prior: &str, digest: &str) -> bool {
    prior.lines().any(|line| {
        let line = line.trim();
        let Some((first, rest)) = line.split_once(char::is_whitespace) else {
            return false;
        };
        let Some((label, last)) = rest.rsplit_once(char::is_whitespace) else {
            return false;
        };
        let last = last.trim();
        first == digest
            && !label.trim().is_empty()
            && first.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
            && last.len() == 10
            && last.as_bytes()[4] == b'-'
            && last.as_bytes()[7] == b'-'
            && last.bytes().enumerate().all(|(i, byte)| i == 4 || i == 7 || byte.is_ascii_digit())
    })
}

/// One list's approval (proposal 0016, `R-100`), by its digest: asked (or matched against
/// `--trust`) before anything is sent, and remembered in the trusted-capabilities file under
/// `label` once the host accepts a call carrying it (HS-199), and asked again for any other
/// digest. One approval is of one project (item 11): one line is written. The list itself is
/// the caller's to print before this.
pub struct Approval<'a> {
    pub label: &'a str,
    pub digest: &'a str,
}

/// An approval given by the caller (or `--trust`) that has not yet been written to the
/// trusted-capabilities file: call [`PendingApproval::remember`] once the host accepts a call
/// carrying this list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    label: String,
    digest: String,
    state: PathBuf,
}

impl PendingApproval {
    /// Writes this approval as one whole line under the file's lock, unless it is already there.
    pub fn remember(&self) -> Result<(), String> {
        let mut file = trust_file(&self.state)?;
        let date = today()?;
        use std::io::{Seek, Write};
        // One write of whole lines, under the file's lock, after a line feed where an earlier
        // write left a part line: two runs remembering at once neither interleave nor glue a
        // line onto another (which would forget both).
        file.lock().map_err(|_| "cannot lock trusted capabilities file".to_string())?;
        let mut prior = String::new();
        file.seek(std::io::SeekFrom::Start(0))
            .and_then(|_| file.read_to_string(&mut prior))
            .map_err(|_| "cannot read trusted capabilities file".to_string())?;
        if remembered(&prior, &self.digest) {
            return Ok(());
        }
        let mut lines = String::new();
        if !prior.is_empty() && !prior.ends_with('\n') {
            lines.push('\n');
        }
        lines.push_str(&format!("{} {} {date}\n", self.digest, escape_display(&self.label)));
        file.write_all(lines.as_bytes()).map_err(|_| "cannot remember trusted capabilities".to_string())
    }
}

impl Approval<'_> {
    /// Checks the trust file and asks (or takes `--trust`), returning a pending approval to
    /// remember once the host accepts the list, or `None` when it is already remembered.
    pub fn ask(&self, trust: Option<&str>) -> Result<Option<PendingApproval>, String> {
        use std::io::IsTerminal;
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        self.ask_with(trust, terminal, &mut std::io::stdin().lock(), None)
    }

    /// Whether this digest was approved before (a well-formed line of the trusted-capabilities
    /// file has it). Nothing is asked or written.
    pub fn remembered(&self) -> Result<bool, String> {
        self.remembered_in(None)
    }

    fn remembered_in(&self, state: Option<&Path>) -> Result<bool, String> {
        let state = match state {
            Some(path) => path.to_owned(),
            None => state_path()?,
        };
        let mut prior = String::new();
        trust_file(&state)?.read_to_string(&mut prior).map_err(|_| "cannot read trusted capabilities file".to_string())?;
        Ok(remembered(&prior, self.digest))
    }

    fn ask_with(&self, trust: Option<&str>, terminal: bool, reader: &mut impl std::io::BufRead, state: Option<&Path>) -> Result<Option<PendingApproval>, String> {
        let digest = self.digest;
        if trust.is_some_and(|t| t != digest) {
            return Err(format!("nothing was sent; this list's digest is now {digest}, not the one --trust gives"));
        }
        let state = match state {
            Some(path) => path.to_owned(),
            None => state_path()?,
        };
        let mut file = trust_file(&state)?;
        let mut prior = String::new();
        file.read_to_string(&mut prior).map_err(|_| "cannot read trusted capabilities file".to_string())?;
        if remembered(&prior, digest) {
            return Ok(None);
        }
        if trust.is_none() {
            if !terminal {
                return Err(format!("nothing was sent; approve this list with --trust {digest}"));
            }
            // The question says where "send" sends: a reader of the list alone took it for "into the
            // sandbox".
            if !ask(APPROVAL_PROMPT, true, reader) {
                return Err("nothing was sent".into());
            }
        }
        Ok(Some(PendingApproval {
            label: self.label.to_owned(),
            digest: digest.to_owned(),
            state,
        }))
    }
}

/// Today's UTC date, as the trusted-capabilities file writes it.
fn today() -> Result<String, String> {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "cannot determine UTC date".to_string())?
        .as_secs()
        / 86400;
    Ok(civil_date(days as i64))
}

/// The caller's own file (proposal 0016, `R-95`): `$XDG_CONFIG_HOME/hostside/capabilities.toml`,
/// or `~/.config/hostside/capabilities.toml`.
pub fn caller_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("hostside/capabilities.toml"))
}

fn config_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        Some(p) => Ok(PathBuf::from(p)),
        None => expand("~/.config"),
    }
}

/// The caller's own file, parsed (`R-95`, `R-99`): none when there is no such file. It is held to
/// the rule of `helpers.toml`: a regular file of the caller's, not writable by group or others.
/// Nothing of it is run: its keys are read only for what a start sends ([`Own::select`]).
pub fn load_caller() -> Result<Option<(Own, PathBuf)>, String> {
    let path = caller_path()?;
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("cannot read {}", escaped_path(&path))),
    };
    check_file(&file, &path, 0o022, false)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| format!("cannot read {}", escaped_path(&path)))?;
    Ok(Some((Own::parse(&path, &bytes)?, path)))
}

/// What one start sends at most (0013's limit of a part; proposal 0016, `R-98`).
pub const PART_MAX: usize = 8;

impl Own {
    /// The capability names the file defines, sorted.
    pub fn names(&self) -> Vec<String> {
        self.definitions["capabilities"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
    }

    pub fn has(&self, name: &str) -> bool {
        self.definitions["capabilities"].get(name).is_some()
    }

    /// These capabilities alone, with the upstreams they use and those upstreams' key sources
    /// (`R-98`): nothing else of the file is sent or run. More than a part holds is refused with
    /// the count. Every name must be one the file defines.
    pub fn select(&self, names: &[String]) -> Result<Own, String> {
        let chosen = self.select_unlimited(names)?;
        let (caps, upstreams) = (chosen.names().len(), chosen.upstream_names().len());
        if caps > PART_MAX || upstreams > PART_MAX {
            return Err(format!("this start would send {caps} capabilities on {upstreams} upstreams of your capabilities file; a sandbox holds at most {PART_MAX} of each"));
        }
        Ok(chosen)
    }

    /// As [`Own::select`], for a table a person reads: with no limit.
    pub fn select_unlimited(&self, names: &[String]) -> Result<Own, String> {
        let mut caps = serde_json::Map::new();
        let mut upstreams = serde_json::Map::new();
        let mut sources = BTreeMap::new();
        for n in names {
            let cap = self.definitions["capabilities"].get(n).ok_or_else(|| format!("your capabilities file has no capability {}", escape_display(n)))?;
            let up = cap["upstream"].as_str().unwrap_or_default().to_string();
            caps.insert(n.clone(), cap.clone());
            upstreams.insert(up.clone(), self.definitions["upstreams"][&up].clone());
            if let Some(s) = self.sources.get(&up) {
                sources.insert(up, s.clone());
            }
        }
        Ok(Own {
            definitions: serde_json::json!({"upstreams": upstreams, "capabilities": caps}),
            sources,
            helpers: RefCell::new(None),
        })
    }

    /// A capability as an approval's digest takes it (`R-100`): its upstream and its capability
    /// as they would be sent, and its key source (a helper's name and its command as
    /// `helpers.toml` has it, a variable's name, a file's path; never a key). `None` for a name
    /// the file does not define.
    pub fn entry(&self, name: &str) -> Result<Option<Value>, String> {
        let Some(cap) = self.definitions["capabilities"].get(name) else {
            return Ok(None);
        };
        let up = cap["upstream"].as_str().unwrap_or_default();
        let key = match self.sources.get(up) {
            None => Value::Null,
            Some(Source::Env(v)) => serde_json::json!({"env": v}),
            Some(Source::File(f)) => serde_json::json!({"file": f}),
            Some(Source::Helper(h)) => serde_json::json!({"helper": h, "command": helper_command(h, &self.helpers)?}),
        };
        Ok(Some(serde_json::json!({"upstream": self.definitions["upstreams"][up], "capability": cap, "key": key})))
    }

    /// A capability as `hostside capabilities review` compares it: its upstream, its capability
    /// and its key source as written (a helper by its name). `None` for a name not defined.
    pub fn written(&self, name: &str) -> Option<Value> {
        let cap = self.definitions["capabilities"].get(name)?;
        let up = cap["upstream"].as_str().unwrap_or_default();
        let key = self.sources.get(up).map(|s| s.description());
        Some(serde_json::json!({"upstream": self.definitions["upstreams"][up], "capability": cap, "key": key}))
    }

    /// The upstream names the file defines.
    pub fn upstream_names(&self) -> Vec<String> {
        self.definitions["upstreams"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
    }

    /// Every capability of the caller's file as `hostside capabilities --json` lists it: each
    /// field its definition writes, its upstream's, and its key source with a helper's command
    /// (null where `helpers.toml` does not give it). No key source is run and no key is read.
    pub fn listed(&self) -> Vec<Value> {
        self.names().iter().filter_map(|n| self.object(n, true)).collect()
    }

    /// One capability as an object: `name`, `capability` and `upstream` as the file writes them,
    /// and `key`, where its key comes from (null for none).
    fn object(&self, name: &str, commands: bool) -> Option<Value> {
        let cap = self.definitions["capabilities"].get(name)?;
        let up = cap["upstream"].as_str().unwrap_or_default();
        let key = match self.sources.get(up) {
            None => Value::Null,
            Some(Source::Env(v)) => serde_json::json!({"env": v}),
            Some(Source::File(f)) => serde_json::json!({"file": f}),
            Some(Source::Helper(h)) if commands => serde_json::json!({"helper": h, "command": helper_command(h, &self.helpers).ok()}),
            Some(Source::Helper(h)) => serde_json::json!({"helper": h}),
        };
        Some(serde_json::json!({"name": name, "capability": cap, "upstream": self.definitions["upstreams"][up], "key": key}))
    }

    /// The compact start view, including helper commands and all facts in the summary row.
    pub fn start_table(&self) -> Result<String, String> {
        self.report_compact()
    }

    /// The full view for the caller's file, with definition lines dimmed on a terminal.
    pub fn capabilities_table(&self, styled: bool) -> Result<String, String> {
        let text = self.report(true, true).or_else(|_| self.report(false, true))?;
        Ok(text.lines().map(|line| {
            let line = if line.starts_with("      ") { crate::style::dim(line, styled) } else { line.to_string() };
            format!("{line}\n")
        }).collect())
    }

    /// Every field of capability `name`'s definition, its upstream's included, as `(field,
    /// value)` in a fixed order: the capability's fields by name, then its upstream's as
    /// `upstream.FIELD`, a table's fields flattened as `a.b`. Only what the definition writes: a
    /// default is not listed. Both escaped for a terminal. The row is a summary of some of these,
    /// and padded cells can run together, so every field is here, those the row shows too: two
    /// definitions a digest tells apart never print the same lines. A key source is the row's,
    /// and a key is never in a definition.
    pub fn fields(&self, name: &str) -> Vec<(String, String)> {
        let Some(cap) = self.definitions["capabilities"].get(name).and_then(Value::as_object) else {
            return Vec::new();
        };
        let up_name = cap.get("upstream").and_then(Value::as_str).unwrap_or_default();
        let up = self.definitions["upstreams"].get(up_name).and_then(Value::as_object);
        let mut out = Vec::new();
        let mut keys: Vec<&String> = cap.keys().collect();
        keys.sort();
        for k in keys {
            flatten(&field_key(k), &cap[k], &mut out);
        }
        if let Some(u) = up {
            let mut keys: Vec<&String> = u.keys().collect();
            keys.sort();
            for k in keys {
                flatten(&format!("upstream.{}", field_key(k)), &u[k], &mut out);
            }
        }
        out.into_iter().map(|(k, v)| (escape_display(&k), escape_display(&v))).collect()
    }

    /// What `review` compares, line by line: [`Own::fields`] and the key source as written.
    fn compared(&self, name: &str) -> Vec<(String, String)> {
        let mut out = self.fields(name);
        let up = self.definitions["capabilities"][name]["upstream"].as_str().unwrap_or_default();
        if let Some(s) = self.sources.get(up) {
            // Not a name `field_key` writes bare: no field of a definition is taken for it.
            out.push(("key source".into(), escape_display(&s.description())));
        }
        out
    }
}

/// A string printed as it is: one no other value of a field prints as. Anything else is printed
/// as JSON, which such a string never is.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s.contains(',')
        && !s.starts_with(['"', '[', '{'])
        && serde_json::from_str::<Value>(s).is_err()
}

/// A field's name in a line: as it is, or quoted where it holds anything but letters, digits,
/// `_` and `-` (so that `a.b` is always a table's field).
fn field_key(k: &str) -> String {
    if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        k.to_string()
    } else {
        Value::String(k.to_string()).to_string()
    }
}

/// `v` as lines: a table's fields one by one under `prefix.`, a plain string as it is, a list of
/// plain strings as `[a, b]`, anything else as JSON.
fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            for k in keys {
                flatten(&format!("{prefix}.{}", field_key(k)), &o[k], out);
            }
        }
        Value::String(s) if plain(s) => out.push((prefix.to_string(), s.clone())),
        Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.as_str().is_some_and(plain)) => {
            out.push((prefix.to_string(), format!("[{}]", a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))))
        }
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

/// `value` with every object's keys sorted, as one line of JSON: the form a digest is over.
pub fn canonical(value: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort();
                let mut m = serde_json::Map::new();
                for k in keys {
                    m.insert(k.clone(), sorted(&o[k]));
                }
                Value::Object(m)
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    // serde_json writes a map in its own order; the keys are written here one by one.
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(o) => {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(k.clone()).to_string());
                    out.push(':');
                    write(&o[k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(&sorted(value), &mut out);
    out
}

/// `sha256:` and the hex digest of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// `hostside capabilities import FILE` (proposal 0016, `R-109`): FILE read by the grammar of the
/// caller's own file, printed, and asked about (or `--trust` FILE's digest); its tables added at
/// the end of the caller's file as they are, in one step, after the file as it would be is
/// checked. A name the caller's file has already is refused, and nothing is added.
pub fn import(file: &Path, trust: Option<&str>) -> Result<Vec<String>, String> {
    use std::io::IsTerminal;
    let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    import_with(file, trust, terminal, &mut std::io::stdin().lock())
}

/// A file whose capabilities an import would add: its bytes, what they define, and their digest,
/// which is what `--trust` approves.
struct Offer {
    bytes: Vec<u8>,
    own: Own,
    digest: String,
}

impl Offer {
    fn read(file: &Path) -> Result<Offer, String> {
        let bytes = fs::read(file).map_err(|_| format!("cannot read {}", escaped_path(file)))?;
        Ok(Offer { own: Own::parse(file, &bytes)?, digest: digest(&bytes), bytes })
    }

    /// Refuses a `--trust` that is not this file's digest.
    fn check_trust(&self, file: &Path, trust: Option<&str>) -> Result<(), String> {
        if trust.is_some_and(|t| t != self.digest) {
            return Err(format!("nothing was added; {} has other contents: its digest is now {}", escaped_path(file), self.digest));
        }
        Ok(())
    }

    /// Refuses a name the caller's file (`target`) has already.
    fn check_names(&self, target: &Path, mine: Option<&Own>) -> Result<(), String> {
        let Some(own) = mine else { return Ok(()) };
        for n in self.own.names() {
            if own.has(&n) {
                return Err(format!("nothing was added; {} has a capability {} already: edit it there, it is yours", escaped_path(target), escape_display(&n)));
            }
        }
        for n in self.own.upstream_names() {
            if own.upstream_names().contains(&n) {
                return Err(format!("nothing was added; {} has an upstream {} already: edit it there, it is yours", escaped_path(target), escape_display(&n)));
            }
        }
        Ok(())
    }

    fn unapproved(&self) -> String {
        format!("nothing was added; approve this file with --trust {}", self.digest)
    }

    /// Adds it to the caller's file. Only for one that both checks let through and that is
    /// approved.
    fn add(&self, file: &Path, target: &Path, mine: Option<&Own>) -> Result<(), String> {
        // The file as it would be: the caller's bytes, then FILE's, parsed and checked whole, and
        // holding exactly both files' tables (FILE's top-level keys would otherwise join the last
        // table of the caller's file).
        let mut after = match mine {
            Some(_) => fs::read(target).map_err(|_| format!("cannot read {}", escaped_path(target)))?,
            None => Vec::new(),
        };
        if !after.is_empty() && !after.ends_with(b"\n") {
            after.push(b'\n');
        }
        after.extend_from_slice(&self.bytes);
        let joined = Own::parse(target, &after)?;
        let mut expected = mine.map(|o| o.definitions.clone()).unwrap_or_else(|| serde_json::json!({"upstreams": {}, "capabilities": {}}));
        for part in ["upstreams", "capabilities"] {
            for (k, v) in self.own.definitions[part].as_object().into_iter().flatten() {
                expected[part][k] = v.clone();
            }
        }
        let mut sources = mine.map(|o| o.sources.clone()).unwrap_or_default();
        sources.extend(self.own.sources.clone());
        if joined.definitions != expected || format!("{:?}", joined.sources) != format!("{sources:?}") {
            return Err(format!(
                "nothing was added; {} cannot be added as it is: write it as [upstreams.NAME] and [capabilities.NAME] tables",
                escaped_path(file)
            ));
        }
        write_whole(target, &after)
    }

    /// Each capability as [`Own::object`], with `state` against the caller's file: `new`, `same`
    /// or `different`, as [`review`] says it, and `yours`, the caller's own, when it is different.
    fn compared(&self, mine: Option<&Own>) -> Vec<Value> {
        self.own
            .names()
            .iter()
            .filter_map(|n| {
                let mut o = self.own.object(n, false)?;
                let yours = mine.filter(|m| m.has(n));
                let same = yours.is_some_and(|m| m.written(n) == self.own.written(n));
                o["state"] = match yours {
                    None => "new",
                    Some(_) if same => "same",
                    Some(_) => "different",
                }
                .into();
                o["yours"] = yours.filter(|_| !same).and_then(|m| m.object(n, false)).unwrap_or(Value::Null);
                Some(o)
            })
            .collect()
    }
}

fn import_with(file: &Path, trust: Option<&str>, terminal: bool, reader: &mut impl std::io::BufRead) -> Result<Vec<String>, String> {
    let offer = Offer::read(file)?;
    offer.check_trust(file, trust)?;
    let target = caller_path()?;
    let mine = load_caller()?.map(|(own, _)| own);
    offer.check_names(&target, mine.as_ref())?;
    eprint!(
        "hostside: {} offers:\n{}These would be added to {}. A sandbox you grant them to can call\nthose hosts through these routes, with the keys named.\ndigest: {}\n",
        escaped_path(file),
        offer.own.report(false, true)?,
        escaped_path(&target),
        offer.digest
    );
    if trust.is_none() {
        if !terminal {
            return Err(offer.unapproved());
        }
        if !ask("Add them? Only \"yes\" adds them as they are now: ", true, reader) {
            return Err("nothing was added".into());
        }
    }
    offer.add(file, &target, mine.as_ref())?;
    Ok(offer.own.names())
}

/// `capabilities import FILE --json`: the object, and why nothing was added when nothing was.
/// It never asks, on a terminal either: only `--trust` with FILE's digest adds.
pub fn import_json(file: &Path, trust: Option<&str>) -> Result<(Value, Option<String>), String> {
    let offer = Offer::read(file)?;
    let target = caller_path()?;
    let mine = load_caller()?.map(|(own, _)| own);
    // Before anything is added: what FILE is against the caller's file as it was.
    let capabilities = offer.compared(mine.as_ref());
    let refused = offer
        .check_trust(file, trust)
        .and_then(|()| offer.check_names(&target, mine.as_ref()))
        .and_then(|()| match trust {
            Some(_) => offer.add(file, &target, mine.as_ref()),
            None => Err(offer.unapproved()),
        })
        .err();
    let object = serde_json::json!({
        "file": file.to_string_lossy(), "digest": offer.digest, "into": target.to_string_lossy(),
        "added": refused.is_none(), "capabilities": capabilities, "lines": refused.iter().collect::<Vec<_>>(),
    });
    Ok((object, refused))
}

/// `capabilities review FILE --json`: what [`review`] says, as an object. Nothing is changed.
pub fn review_json(file: &Path) -> Result<Value, String> {
    let offer = Offer::read(file)?;
    let mine = load_caller()?.map(|(own, _)| own);
    Ok(serde_json::json!({"file": file.to_string_lossy(), "digest": offer.digest, "capabilities": offer.compared(mine.as_ref())}))
}

/// Replaces `path` with `bytes` in one step: a file of the caller's (mode 0600) beside it,
/// renamed over it. Its directory is made (0700) when there is none.
pub(crate) fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().ok_or_else(|| format!("{} has no directory", escaped_path(path)))?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|_| format!("cannot create {}", escaped_path(dir)))?;
    let name = path.file_name().ok_or_else(|| format!("{} has no name", escaped_path(path)))?;
    let tmp = dir.join(format!(".{}.{}", name.to_string_lossy(), std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|_| format!("cannot write {}", escaped_path(&tmp)))?;
    let wrote = f.write_all(bytes).and_then(|()| hostside_client::cp::sync_file(&f));
    drop(f);
    if wrote.is_err() || fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}; it is as it was", escaped_path(path)));
    }
    Ok(())
}

/// `hostside capabilities review FILE` (`R-109`): FILE's table, and for each capability whether
/// the caller's own file has none of that name, the same one, or a different one (then both
/// rows). The same is the same upstream, capability and key source. Nothing is changed.
pub fn review(file: &Path) -> Result<String, String> {
    let bytes = fs::read(file).map_err(|_| format!("cannot read {}", escaped_path(file)))?;
    let offered = Own::parse(file, &bytes)?;
    let mine = load_caller()?;
    let mut out = format!("{} offers:\n{}", escaped_path(file), offered.report(false, true)?);
    for n in offered.names() {
        let shown = escape_display(&n);
        let theirs = offered.written(&n);
        match mine.as_ref().and_then(|(own, _)| own.written(&n)) {
            None => out.push_str(&format!("{shown}: yours has none of that name\n")),
            Some(m) if Some(&m) == theirs.as_ref() => out.push_str(&format!("{shown}: yours has the same\n")),
            Some(_) => {
                let (own, _) = mine.as_ref().expect("matched Some");
                out.push_str(&format!(
                    "{shown}: yours is different\n  in {}:\n{}  in yours:\n{}",
                    escaped_path(file),
                    offered.select_unlimited(std::slice::from_ref(&n))?.report(false, false)?,
                    own.select_unlimited(std::slice::from_ref(&n))?.report(false, false)?
                ));
                out.push_str(&field_changes(&own.compared(&n), &offered.compared(&n), &escaped_path(file)));
            }
        }
    }
    Ok(out)
}

/// The fields that differ between `yours` and `theirs` ([`Own::fields`]), one line each,
/// `field: YOURS -> THEIRS`, `(not written)` for a field one of them does not write; nothing
/// when every field is the same.
fn field_changes(yours: &[(String, String)], theirs: &[(String, String)], file: &str) -> String {
    let mine: BTreeMap<&str, &str> = yours.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let other: BTreeMap<&str, &str> = theirs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut keys: Vec<&str> = mine.keys().chain(other.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut out = String::new();
    for k in keys {
        let (a, b) = (mine.get(k), other.get(k));
        if a != b {
            out.push_str(&format!("    {k}: {} -> {}\n", a.unwrap_or(&"(not written)"), b.unwrap_or(&"(not written)")));
        }
    }
    if out.is_empty() {
        out
    } else {
        format!("  fields, yours -> {file}:\n{out}")
    }
}

impl Own {
    /// The table: a row for each capability; with `fields`, under each row every other field
    /// its definition writes ([`Own::fields`]), indented.
    fn report_compact(&self) -> Result<String, String> {
        self.report_inner(true, false, true)
    }

    fn report(&self, show_commands: bool, fields: bool) -> Result<String, String> {
        self.report_inner(show_commands, fields, false)
    }

    fn report_inner(&self, show_commands: bool, fields: bool, compact: bool) -> Result<String, String> {
        let mut rows = Vec::new();
        let mut raw_names = Vec::new();
        if let Some(caps) = self.definitions["capabilities"].as_object() {
            for (name, cap) in caps {
                raw_names.push(name.clone());
                let upstream = cap["upstream"].as_str().unwrap_or("");
                let u = &self.definitions["upstreams"][upstream];
                let git = cap["kind"] == "git_fetch" || cap["kind"] == "git_push";
                let methods = cap["methods"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let methods = if git {
                    if cap["kind"] == "git_fetch" {
                        "fetch".into()
                    } else {
                        "push".into()
                    }
                } else {
                    methods
                };
                let owners = u["installations"]
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .map(|o| {
                        let mut names = o.keys().map(String::as_str).collect::<Vec<_>>();
                        names.sort_unstable();
                        names.join(", ")
                    });
                let paths = if git {
                    let all = || {
                        owners
                            .as_ref()
                            .map(|o| format!("all repos of {o}"))
                            .unwrap_or_else(|| "(none given)".into())
                    };
                    let mut repos = if cap.get("repos").is_none() {
                        all()
                    } else if cap["repos"].as_array().is_some_and(Vec::is_empty) {
                        "(empty: the host refuses it)".into()
                    } else {
                        cap["repos"]
                            .as_array()
                            .filter(|a| !a.is_empty() && a.iter().all(Value::is_string))
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_else(|| "(none given)".into())
                    };
                    if cap["kind"] == "git_push" {
                        let prefix = cap["branch_prefix"].as_str().unwrap_or("");
                        if prefix.is_empty() {
                            repos.push_str(" branches (none given)");
                        } else {
                            repos.push_str(&format!(" branches {prefix}*"));
                        }
                        for (key, label) in [
                            ("allow_tags", "tags"),
                            ("allow_delete", "deletes"),
                            ("allow_update_existing", "updates"),
                        ] {
                            if cap[key] == true {
                                repos.push_str(&format!(", {label}"));
                            }
                        }
                    }
                    repos
                } else if cap["kind"] == "http_api" || cap["kind"] == "backend" {
                    cap["allow_prefixes"]
                        .as_array()
                        .filter(|a| !a.is_empty() && a.iter().all(Value::is_string))
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(|p| {
                                    if p == "/" {
                                        "(any path)".to_string()
                                    } else {
                                        format!("{p}*")
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_else(|| "(none given)".to_string())
                } else {
                    cap["path_template"].as_str().unwrap_or("").to_string()
                };
                let base = if u["kind"] == "github_app" {
                    let mut base = u["api_base"]
                        .as_str()
                        .unwrap_or("https://api.github.com")
                        .to_string();
                    if let Some(git) = u["git_base"].as_str() {
                        base.push_str(&format!(", git {git}"));
                    }
                    base
                } else if u["kind"] == "unix" {
                    format!(
                        "socket {} (a program of yours on this host)",
                        u["socket"].as_str().unwrap_or("")
                    )
                } else {
                    u["base"].as_str().unwrap_or("").to_string()
                };
                let source = match self.sources.get(upstream) {
                    Some(Source::Helper(name)) if show_commands => {
                        format!(
                            "key: helper {name} ({})",
                            helper_command(name, &self.helpers)?
                                .iter()
                                .map(|arg| quote_arg(arg))
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    }
                    Some(s) => format!("key: {}", s.description()),
                    None => "no key".into(),
                };
                let source = if u["kind"] == "github_app" {
                    let id = u["app_id"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".into());
                    format!(
                        "{source} (GitHub App {id}; installed for {})",
                        owners.as_deref().unwrap_or("(none given)")
                    )
                } else {
                    source
                };
                // Keep the original path boundaries; a template can itself contain punctuation.
                // A GitHub App upstream has two bases (the API's and git's): a path is never joined
                // onto that pair, since it belongs to the API's alone.
                let join_paths = if git || u["kind"] == "unix" || u["kind"] == "github_app" {
                    None
                } else if cap["kind"] == "http_api" || cap["kind"] == "backend" {
                    cap["allow_prefixes"].as_array().filter(|a| !a.is_empty() && a.iter().all(|p| p.as_str().is_some_and(|p| p != "/")))
                        .map(|a| a.iter().filter_map(Value::as_str).map(|p| escape_display(&format!("{p}*"))).collect::<Vec<_>>())
                } else if paths.starts_with('/') {
                    Some(vec![escape_display(&paths)])
                } else {
                    None
                };
                rows.push((
                    escape_display(name),
                    escape_display(&methods),
                    escape_display(&paths),
                    escape_display(&base),
                    escape_display(&source),
                    join_paths,
                ));
            }
        }
        if compact {
            let rows: Vec<Vec<String>> = rows.into_iter().map(|(name, methods, paths, base, source, join_paths)| {
                let location = if let Some(parts) = join_paths.filter(|parts| {
                    base.starts_with("https://") && !base.ends_with('/') && !base.contains(['?', '#']) && parts.iter().all(|p| p.starts_with('/'))
                }) {
                    let joined = parts.iter().map(|p| format!("{base}{p}")).collect::<Vec<_>>().join(", ");
                    if parts.len() > 1 || base["https://".len()..].contains('/') {
                        format!("{joined} (base: {base}; path: {paths})")
                    } else {
                        joined
                    }
                } else if paths.is_empty() { base } else { format!("{paths}  {base}") };
                vec![name, methods, location, source]
            }).collect();
            return Ok(crate::show::table(&rows));
        }
        let width = |column: usize| {
            rows.iter()
                .map(|r| match column {
                    0 => r.0.chars().count(),
                    1 => r.1.chars().count(),
                    2 => r.2.chars().count(),
                    _ => r.3.chars().count(),
                })
                .max()
                .unwrap_or(0)
        };
        let (name_width, method_width, path_width, base_width) =
            (width(0) + 2, width(1) + 2, width(2) + 2, width(3) + 2);
        let mut out = String::new();
        for ((name, methods, paths, base, source, _), raw) in rows.into_iter().zip(raw_names) {
            out.push_str(&format!(
                "  {name:<name_width$}{methods:<method_width$}{paths:<path_width$}{base:<base_width$}{source}\n"
            ));
            if fields {
                for (k, v) in self.fields(&raw) {
                    out.push_str(&format!("      {k}: {v}\n"));
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_rewrites_sources_and_rejects_invalid_definitions() {
        let path = Path::new("caps.toml");
        let input = b"[upstreams.a]\nauth = { kind = 'bearer', env = 'TOKEN' }\n[upstreams.b]\nauth = { kind = 'header', header = 'X-Key', file = '/tmp/key' }\n[upstreams.c]\n[capabilities.'own.a']\nupstream = 'a'\n[capabilities.'own.b']\nupstream = 'b'\n[capabilities.'own.c']\nupstream = 'c'\n";
        assert_eq!(Own::parse(path, b"[upstreams.hidden]\nbase='https://elsewhere.example'\nauth={kind='bearer',env='SOME_KEY'}").unwrap_err(), "caps.toml: upstream \"hidden\" is used by no capability");
        let own = Own::parse(path, input).unwrap();
        assert_eq!(
            own.definitions["upstreams"]["a"]["auth"],
            serde_json::json!({"kind":"bearer"})
        );
        assert_eq!(
            own.definitions["upstreams"]["b"]["auth"],
            serde_json::json!({"kind":"header", "header":"X-Key"})
        );
        assert!(own.definitions["upstreams"]["c"].get("auth").is_none());
        assert_eq!(
            Own::parse(path, b"x = [").unwrap_err(),
            "caps.toml: file is not TOML"
        );
        assert_eq!(
            Own::parse(path, b"x = 1").unwrap_err(),
            "caps.toml: top level may contain only upstreams and capabilities"
        );
        assert_eq!(
            Own::parse(path, b"[capabilities.x]\nupstream='a'").unwrap_err(),
            "caps.toml: [capabilities.x] upstream must name an upstream in this file",
            "an unprefixed name is a name like any other"
        );
        assert!(Own::parse(path, b"[upstreams.a]\n[capabilities.search]\nupstream='a'").is_ok());
        assert_eq!(
            Own::parse(path, b"[capabilities.'own.x']\nupstream='a'").unwrap_err(),
            "caps.toml: [capabilities.own.x] upstream must name an upstream in this file"
        );
        assert_eq!(Own::parse(path, b"[upstreams.a]\nauth={kind='bearer'}").unwrap_err(), "caps.toml: [upstreams.a] auth must have exactly one source and only kind, header, env, file or helper");
        assert_eq!(
            Own::parse(path, b"[upstreams.a]\nauth={kind='bearer',file='relative'}").unwrap_err(),
            "caps.toml: [upstreams.a] auth file path must be absolute or start with ~/"
        );
    }
    #[test]
    fn all_definition_refusals() {
        let p = Path::new("caps.toml");
        let err = |text: &str| Own::parse(p, text.as_bytes()).unwrap_err();
        assert_eq!(
            err("upstreams = 3"),
            "caps.toml: [upstreams] must be a table"
        );
        assert_eq!(
            err("capabilities = 3"),
            "caps.toml: [capabilities] must be a table"
        );
        assert_eq!(
            err("[upstreams]\na = 3"),
            "caps.toml: [upstreams.a] must be a table"
        );
        assert_eq!(
            err("[capabilities]\n'own.a' = 3"),
            "caps.toml: [capabilities.own.a] must be a table"
        );
        // A file has no limit of eight (proposal 0016, `R-98`): a start's part has. Nine
        // capabilities on nine upstreams read; selecting all of them is refused with the count.
        let many = (0..9)
            .map(|n| format!("[upstreams.u{n}]\nbase='https://u{n}.example.com'\n[capabilities.'c{n}']\nupstream='u{n}'\n"))
            .collect::<String>();
        let own = Own::parse(Path::new("caps.toml"), many.as_bytes()).unwrap();
        let names = own.names();
        assert_eq!(names.len(), 9);
        assert_eq!(
            own.select(&names).err().unwrap(),
            "this start would send 9 capabilities on 9 upstreams of your capabilities file; a sandbox holds at most 8 of each"
        );
        assert_eq!(own.select(&names[..8]).unwrap().names().len(), 8);
        assert_eq!(own.select(&["c9".into()]).err().unwrap(), "your capabilities file has no capability c9");
        let auth_error = "caps.toml: [upstreams.a] auth must have exactly one source and only kind, header, env, file or helper";
        for auth in [
            "{}",
            "{env='A',file='/a'}",
            "{env='A',other='x'}",
            "{env=3}",
            "42",
        ] {
            assert_eq!(err(&format!("[upstreams.a]\nauth={auth}")), auth_error);
        }
    }

    #[test]
    fn bad_key_values_are_refused_without_the_value() {
        let dir = std::env::temp_dir().join(format!("own-key-refusals-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        fs::write(&key, "").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let own = Own::parse(
            Path::new("caps.toml"),
            format!(
                "[upstreams.a]\nauth={{kind='bearer',file='{}'}}\n[capabilities.'own.a']\nupstream='a'\n",
                key.display()
            )
            .as_bytes(),
        )
        .unwrap();
        let expected = format!(
            "upstream a: file {} must supply 1 to 4096 bytes without control bytes",
            key.display()
        );
        fs::write(&key, vec![b'x'; 4096]).unwrap();
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap().0["keys"]["a"]
                .as_str()
                .unwrap()
                .len(),
            4096
        );
        fs::write(&key, b"value\n\n").unwrap();
        let mut raw = fs::read(&key).unwrap();
        trim_newline(&mut raw);
        assert_eq!(raw, b"value\n");
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap_err(),
            expected
        );
        for bad in [
            vec![],
            vec![b'x'; 4097],
            b"secret\rvalue".to_vec(),
            vec![255],
        ] {
            fs::write(&key, bad).unwrap();
            assert_eq!(
                own.resolve(false, Duration::from_secs(1)).unwrap_err(),
                expected
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn utc_dates() {
        for (days, expected) in [
            (0, "1970-01-01"),
            (11016, "2000-02-29"),
            (20805, "2026-12-18"),
            (47541, "2100-03-01"),
        ] {
            assert_eq!(civil_date(days), expected);
        }
    }
    #[test]
    fn helper_file_is_read_once() {
        let dir = std::env::temp_dir().join(format!("own-helper-cache-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("helpers.toml");
        fs::write(&path, "[helpers.test]\ncommand=['printf','first value']\n").unwrap();
        let cache = RefCell::new(None);
        let shown = helper_command_at("test", &cache, &path).unwrap();
        assert_eq!(
            shown
                .iter()
                .map(|a| quote_arg(a))
                .collect::<Vec<_>>()
                .join(" "),
            "printf 'first value'"
        );
        fs::write(&path, "[helpers.test]\ncommand=['printf','second']\n").unwrap();
        let run = helper_command_at("test", &cache, &path).unwrap();
        assert_eq!(
            run_command("test", &run, Duration::from_secs(1)).unwrap(),
            b"first value"
        );
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn an_approval_asks_once_and_is_remembered_with_its_label() {
        let dir = std::env::temp_dir().join(format!("own-approval-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let trust = dir.join("state/trusted-capabilities");
        let d = digest(b"a list");
        let approval = Approval { label: "/work/a project", digest: &d };
        assert_eq!(approval.ask_with(None, true, &mut &b"no\n"[..], Some(&trust)).unwrap_err(), "nothing was sent");
        assert_eq!(fs::read_to_string(&trust).unwrap(), "");
        assert_eq!(approval.ask_with(None, false, &mut &b""[..], Some(&trust)).unwrap_err(), format!("nothing was sent; approve this list with --trust {d}"));
        assert_eq!(approval.ask_with(Some("sha256:other"), false, &mut &b""[..], Some(&trust)).unwrap_err(), format!("nothing was sent; this list's digest is now {d}, not the one --trust gives"));
        let pending = approval.ask_with(None, true, &mut &b"yes\n"[..], Some(&trust)).unwrap().unwrap();
        assert_eq!(fs::read_to_string(&trust).unwrap(), "", "not written until remembered");
        pending.remember().unwrap();
        let remembered = fs::read_to_string(&trust).unwrap();
        assert_eq!(remembered.lines().count(), 1, "one yes, one project's line: {remembered}");
        assert!(remembered.lines().next().unwrap().contains(" /work/a project "), "{remembered}");
        // Remembered: asked no more, with no terminal and no --trust; and nothing written again.
        assert_eq!(approval.ask_with(None, false, &mut &b""[..], Some(&trust)).unwrap(), None);
        assert_eq!(approval.ask_with(Some(&d), false, &mut &b""[..], Some(&trust)).unwrap(), None);
        assert_eq!(fs::read_to_string(&trust).unwrap(), remembered);
        // --trust with this digest approves without asking, and is remembered once remember() runs.
        let other = digest(b"another list");
        let pending = Approval { label: "y", digest: &other }.ask_with(Some(&other), false, &mut &b""[..], Some(&trust)).unwrap().unwrap();
        assert_eq!(fs::read_to_string(&trust).unwrap(), remembered, "not written before remember()");
        pending.remember().unwrap();
        assert!(fs::read_to_string(&trust).unwrap().contains(&format!("{other} y ")));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn trust_lines_escape_newlines_and_accept_spaces_but_ignore_malformed_lines() {
        let dir = std::env::temp_dir().join(format!("own-trust-lines-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let trust = dir.join("state/trusted-capabilities");
        let d = digest(b"list");
        let label = "path\nsha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa x 2026-01-01";
        Approval { label, digest: &d }.ask_with(None, true, &mut &b"yes\n"[..], Some(&trust)).unwrap().unwrap().remember().unwrap();
        let remembered = fs::read_to_string(&trust).unwrap();
        assert_eq!(remembered.lines().count(), 1);
        assert!(remembered.contains(r"\nsha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa x 2026-01-01"));
        fs::write(&trust, format!("not a trust line\n{d} 2026-01-01\n{d} label with spaces 2026-01-01\n")).unwrap();
        assert_eq!(Approval { label: "z", digest: &d }.ask_with(None, false, &mut &b""[..], Some(&trust)).unwrap(), None);
        fs::write(&trust, format!("{d} 2026-01-01\n{d} label 2026-1-01\n")).unwrap();
        assert!(Approval { label: "z", digest: &d }.ask_with(None, false, &mut &b""[..], Some(&trust)).is_err(), "no label, or a malformed date: not remembered");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn a_part_line_left_by_an_earlier_write_does_not_swallow_the_next_approval() {
        let dir = std::env::temp_dir().join(format!("own-trust-part-{}", std::process::id()));
        fs::create_dir_all(dir.join("state")).unwrap();
        let trust = dir.join("state/trusted-capabilities");
        let (a, b) = (digest(b"one list"), digest(b"another"));
        // A write cut short: no line feed at the end.
        fs::write(&trust, format!("{a} first 2026-01-01\nsha256:0123")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&trust, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Approval { label: "second", digest: &b }.ask_with(Some(&b), false, &mut &b""[..], Some(&trust)).unwrap().unwrap().remember().unwrap();
        let text = fs::read_to_string(&trust).unwrap();
        assert!(text.ends_with('\n') && text.lines().any(|l| l.starts_with(&format!("{b} second "))), "{text}");
        // Both remembered, asked no more.
        for d in [&a, &b] {
            assert_eq!(Approval { label: "x", digest: d }.ask_with(None, false, &mut &b""[..], Some(&trust)).unwrap(), None);
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn a_huge_key_file_is_refused_by_its_size_without_being_read_whole() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("own-key-huge-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        // Sparse: 1 GiB that takes no disk; read whole it would take 1 GiB of memory.
        fs::File::create(&key).unwrap().set_len(1 << 30).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let text = format!("[upstreams.a]\nbase='https://a.example.com'\nauth={{kind='bearer',file='{}'}}\n[capabilities.c]\nupstream='a'\n", key.display());
        let own = Own::parse(Path::new("/x/capabilities.toml"), text.as_bytes()).unwrap();
        let started = Instant::now();
        let err = own.select(&["c".to_string()]).unwrap().resolve(false, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("must supply 1 to 4096 bytes"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "read whole: {:?}", started.elapsed());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn timed_out_helper_group_is_killed() {
        let dir = std::env::temp_dir().join(format!("own-helper-timeout-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let script = format!(
            "sleep 30 & echo $! > {}; wait",
            quote_arg(&pid_file.display().to_string())
        );
        let args = vec!["sh".into(), "-c".into(), script];
        assert_eq!(
            run_command("sleep", &args, Duration::from_secs(1)),
            Err("helper sleep timed out after 1s".into())
        );
        let pid: i32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let process = rustix::process::Pid::from_raw(pid).unwrap();
        let gone = (0..200).any(|_| {
            if rustix::process::test_kill_process(process).is_err() {
                true
            } else {
                std::thread::sleep(Duration::from_millis(10));
                false
            }
        });
        assert!(gone, "child {pid} is still running");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn helper_exit_does_not_wait_for_descendant_stdout() {
        for (exit_status, expected) in [(0, Some(b"the-key".as_slice())), (3, None)] {
            let dir = std::env::temp_dir().join(format!(
                "own-helper-exit-{}-{exit_status}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            let pid_file = dir.join("pid");
            let script = format!(
                "sleep 30 & echo $! > {}; echo the-key; exit {exit_status}",
                quote_arg(&pid_file.display().to_string())
            );
            let args = vec!["sh".into(), "-c".into(), script];
            let start = Instant::now();
            let result = run_command("test", &args, Duration::from_secs(10));
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "well inside the limit, and far short of the descendant's 30 s"
            );
            match expected {
                Some(expected) => assert_eq!(result.unwrap(), expected),
                None => assert_eq!(result.unwrap_err(), "helper test failed: exit status 3"),
            }
            let pid: u32 = fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(Command::new("kill")
                .arg(pid.to_string())
                .status()
                .unwrap()
                .success());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn helper_output_is_drained_after_exit_without_following_descendant() {
        for iteration in 0..20 {
            let dir = std::env::temp_dir().join(format!(
                "own-helper-parts-{}-{iteration}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            let pid_file = dir.join("pid");
            let script = format!(
                "sleep 30 & echo $! > {}; printf part1; sleep 0.3; printf part2",
                quote_arg(&pid_file.display().to_string())
            );
            let args = vec!["sh".into(), "-c".into(), script];
            let start = Instant::now();
            assert_eq!(
                run_command("test", &args, Duration::from_secs(10)).unwrap(),
                b"part1part2"
            );
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "well inside the limit, and far short of the descendant's 30 s"
            );
            let pid: u32 = fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(Command::new("kill")
                .arg(pid.to_string())
                .status()
                .unwrap()
                .success());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn helper_output_over_8_kib_is_refused() {
        let args = vec!["sh".into(), "-c".into(), "printf '%10000s' x".into()];
        assert_eq!(
            run_command("test", &args, Duration::from_secs(1)),
            Err("helper test failed: its output is over the 8192 bytes this read keeps, or could not be read".into())
        );
    }

    #[test]
    fn helper_with_closed_stdout_is_still_timed_out() {
        let args = vec!["sh".into(), "-c".into(), "exec 1>&-; sleep 30".into()];
        let start = Instant::now();
        assert_eq!(
            run_command("test", &args, Duration::from_secs(1)),
            Err("helper test timed out after 1s".into())
        );
        assert!(start.elapsed() >= Duration::from_millis(900));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn shell_arguments_are_unambiguous() {
        assert_eq!(quote_arg("abc-123"), "abc-123");
        assert_eq!(quote_arg("a b"), "'a b'");
        assert_eq!(quote_arg("a'b"), "'a'\\''b'");
        assert_eq!(quote_arg(""), "''");
    }
    #[test]
    fn prompt_exact_answers() {
        assert!(ask("", true, &mut &b"yes\n"[..]));
        for answer in ["no\n", "Yes\n", " yes\n", "yes \n", "\n"] {
            assert!(!ask("", true, &mut answer.as_bytes()));
        }
        assert!(!ask("", false, &mut &b"yes\n"[..]));
    }

    #[test]
    fn report_escapes_untrusted_cells_and_refusals() {
        // A name off the rule is refused when the file is read (finding S3-3), and escaped there.
        let bad = "[upstreams.\"g\\n h\"]\nkind = \"github_app\"\nprivate_key = { env = \"V\" }\n[capabilities.'own.x']\nkind = \"git_push\"\nupstream = \"g\\n h\"\n";
        assert!(Own::parse(Path::new("caps"), bad.as_bytes()).unwrap_err().starts_with("caps: [upstreams.g\\n h]: an upstream's name is"));
        let bad = "[upstreams.g]\nkind = \"github_app\"\nprivate_key = { env = \"V\" }\n[capabilities.\"own.repo\\nfetch\"]\nkind = \"git_push\"\nupstream = \"g\"\n";
        assert!(Own::parse(Path::new("caps"), bad.as_bytes()).unwrap_err().starts_with("caps: [capabilities.own.repo\\nfetch]: a capability's name is"));
        let input = r#"
[upstreams.g]
kind = "github_app"
api_base = "https://api\u001b.example"
private_key = { env = "VAR\nNAME" }
[capabilities."own.repo-fetch"]
kind = "git_push"
upstream = "g"
repos = ["org/re\npo", "org/\u202Erepo"]
branch_prefix = "bot/\r"
"#;
        let own = Own::parse(Path::new("caps"), input.as_bytes()).unwrap();
        let row = "  own.repo-fetch  push  org/re\\npo, org/\\u{202e}repo branches bot/\\r*  https://api\\x1B.example  key: env VAR\\nNAME (GitHub App ?; installed for (none given))\n";
        assert_eq!(own.report(false, false).unwrap(), row);
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap_err(),
            "upstream g: environment variable VAR\\nNAME is unset or empty"
        );
        let http = r#"
[upstreams.h]
base = "https://host\nrow"
auth = { kind = "bearer", file = "/tmp/key\nfile" }
[capabilities."own.http"]
kind = "http_route"
upstream = "h"
methods = ["GET\tBAD"]
path_template = "/a\nb"
"#;
        let own = Own::parse(Path::new("caps"), http.as_bytes()).unwrap();
        assert_eq!(
            own.report(false, false).unwrap(),
            "  own.http  GET\\tBAD  /a\\nb  https://host\\nrow  key: file /tmp/key\\nfile\n"
        );
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap_err(),
            "upstream h: cannot open key file /tmp/key\\nfile"
        );
        assert_eq!(
            Own::parse(Path::new("caps\nfile"), b"[upstreams.\"a\\nb\"]\n").unwrap_err(),
            "caps\\nfile: [upstreams.a\\nb]: an upstream's name is 1 to 64 of a-z, 0-9, _ and -, the first a letter or a digit"
        );
        assert_eq!(
            Own::parse(Path::new("caps"), b"[capabilities.\"bad\\nname\"]\n").unwrap_err(),
            "caps: [capabilities.bad\\nname]: a capability's name is 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"
        );
        assert_eq!(
            escape_display("\\\n\r\t\u{1b}\u{7f}\u{85}\u{200f}"),
            "\\\\\\n\\r\\t\\x1B\\x7F\\u{85}\\u{200f}"
        );
    }

    #[test]
    fn display_escapes_format_characters_and_ordinary_accented_letters() {
        assert_eq!(
            escape_display("\u{200b}\u{61c}\u{2028}é"),
            "\\u{200b}\\u{61c}\\u{2028}\\u{e9}"
        );
        assert_ne!(
            escape_display("API_TOKEN"),
            escape_display("API_TOKEN\u{200b}")
        );
    }

    #[test]
    fn invalid_byte_paths_are_distinct() {
        use std::os::unix::ffi::OsStringExt;
        let dir = std::env::temp_dir().join(format!("own-invalid-path-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsString::from_vec(b"caps\xff".to_vec()));
        let other = dir.join(std::ffi::OsString::from_vec(b"caps\xfe".to_vec()));
        assert_ne!(escaped_path(&path), escaped_path(&other));
        assert!(escaped_path(&path).ends_with("caps\\xFF"), "{}", escaped_path(&path));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn report_escapes_helper_names_commands_and_api_prefixes() {
        let input = r#"
[upstreams.a]
base = "https://a"
auth = {kind = "bearer", helper = "h\nname"}
[capabilities."own.api"]
kind = "http_api"
upstream = "a"
methods = ["GET"]
allow_prefixes = ["/x\ny"]
"#;
        let own = Own::parse(Path::new("caps"), input.as_bytes()).unwrap();
        *own.helpers.borrow_mut() = Some(
            toml::from_str("[helpers.\"h\\nname\"]\ncommand=['printf', \"x\\ty\"]\n").unwrap(),
        );
        assert_eq!(
            own.report(true, false).unwrap(),
            "  own.api  GET  /x\\ny*  https://a  key: helper h\\nname (printf 'x\\ty')\n"
        );
        assert_eq!(
            run_command_raw(
                "h\nname",
                &["/no-such-command".into()],
                Duration::from_secs(1),
                false
            )
            .unwrap_err(),
            "helper h\\nname could not be started: No such file or directory (os error 2)"
        );
    }

    #[test]
    fn app_sources_and_report() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("own-app-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.pem");
        let pem = format!(
            "-----BEGIN {}-----\nbody\n-----END {}-----\n",
            "TEST", "TEST"
        );
        fs::write(&key, &pem).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let input = format!("[upstreams.gh]\nkind='github_app'\napp_id=123456\ninstallations={{example=7}}\napi_base='https://api.example.com'\ngit_base='https://git.example.com'\nprivate_key={{file='{}'}}\n[capabilities.'own.repo.fetch']\nkind='git_fetch'\nupstream='gh'\nrepos=['example/repo']\n[capabilities.'own.repo.push']\nkind='git_push'\nupstream='gh'\nrepos=['example/repo']\nbranch_prefix='bot/'\nallow_tags=true\nallow_delete=true\nallow_update_existing=true\n", key.display());
        let own = Own::parse(Path::new("caps"), input.as_bytes()).unwrap();
        assert_eq!(own.report(false, false).unwrap(), format!("  own.repo.fetch  fetch  example/repo                                         https://api.example.com, git https://git.example.com  key: file {} (GitHub App 123456; installed for example)\n  own.repo.push   push   example/repo branches bot/*, tags, deletes, updates  https://api.example.com, git https://git.example.com  key: file {} (GitHub App 123456; installed for example)\n", key.display(), key.display()));
        let resolved = own.resolve(false, Duration::from_secs(1)).unwrap().0;
        assert_eq!(resolved["keys"]["gh"], pem);
        assert!(resolved["upstreams"]["gh"].get("private_key").is_none());
        for bad in [vec![b'x'; 8193], b"no key".to_vec(), b"bad\0key".to_vec()] {
            fs::write(&key, bad).unwrap();
            assert!(own.resolve(false, Duration::from_secs(1)).is_err());
        }
        fs::write(&key, &pem).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(own.resolve(false, Duration::from_secs(1)).is_err());
        assert_eq!(
            own.resolve(true, Duration::from_secs(1)).unwrap().0["keys"]["gh"],
            pem
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn app_report_distinguishes_missing_empty_and_invalid_repos() {
        let input = b"[upstreams.gh]\nkind='github_app'\napp_id=42\ninstallations={z=7,a=8}\nprivate_key={env='APP'}\n[capabilities.'own.repo.fetch']\nkind='git_fetch'\nupstream='gh'\n";
        let mut own = Own::parse(Path::new("caps"), input).unwrap();
        let expected = "  own.repo.fetch  fetch  all repos of a, z  https://api.github.com  key: env APP (GitHub App 42; installed for a, z)\n";
        assert_eq!(own.report(false, false).unwrap(), expected);
        own.definitions["capabilities"]["own.repo.fetch"]["repos"] = serde_json::json!([]);
        assert!(own
            .report(false, false)
            .unwrap()
            .contains("(empty: the host refuses it)"));
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("bad"),
            serde_json::json!(["a", 1]),
        ] {
            own.definitions["capabilities"]["own.repo.fetch"]["repos"] = invalid;
            assert!(own.report(false, false).unwrap().contains("(none given)"));
        }
        own.definitions["capabilities"]["own.repo.fetch"]["repos"] = serde_json::json!(["a/repo"]);
        assert_eq!(own.report(false, false).unwrap(), "  own.repo.fetch  fetch  a/repo  https://api.github.com  key: env APP (GitHub App 42; installed for a, z)\n");
        own.definitions["upstreams"]["gh"]["installations"] = serde_json::json!("bad");
        own.definitions["capabilities"]["own.repo.fetch"]
            .as_object_mut()
            .unwrap()
            .remove("repos");
        assert_eq!(own.report(false, false).unwrap(), "  own.repo.fetch  fetch  (none given)  https://api.github.com  key: env APP (GitHub App 42; installed for (none given))\n");
    }

    #[test]
    fn app_default_host_missing_scope_and_digest() {
        let dir = std::env::temp_dir().join(format!("own-app-digest-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("caps");
        let input = "[upstreams.gh]\nkind='github_app'\nprivate_key={env='UNUSED'}\n[capabilities.'own.push']\nkind='git_push'\nupstream='gh'\n";
        fs::write(&path, input).unwrap();
        let own = Own::parse(&path, input.as_bytes()).unwrap();
        assert_eq!(own.report(false, false).unwrap(), "  own.push  push  (none given) branches (none given)  https://api.github.com  key: env UNUSED (GitHub App ?; installed for (none given))\n");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn app_env_and_helper_preserve_newlines() {
        let pem = format!(
            "-----BEGIN {}-----\nbody\n-----END {}-----\n",
            "TEST", "TEST"
        );
        let var = format!("HOSTSIDE_APP_TEST_{}", std::process::id());
        std::env::set_var(&var, &pem);
        let file = |source: &str| {
            format!("[upstreams.gh]\nkind='github_app'\nprivate_key={{{source}}}\n[capabilities.'own.fetch']\nupstream='gh'\n")
        };
        let env = Own::parse(Path::new("caps"), file(&format!("env='{var}'")).as_bytes()).unwrap();
        assert_eq!(
            env.resolve(false, Duration::from_secs(1)).unwrap().0["keys"]["gh"],
            pem
        );
        std::env::remove_var(var);
        let helper = Own::parse(Path::new("caps"), file("helper='test'").as_bytes()).unwrap();
        *helper.helpers.borrow_mut() = Some(
            toml::from_str(&format!(
                "[helpers.test]\ncommand=['printf', '--', '{}']\n",
                pem.replace('\n', "\\n")
            ))
            .unwrap(),
        );
        assert_eq!(
            helper.resolve(false, Duration::from_secs(1)).unwrap().0["keys"]["gh"],
            pem
        );
        let no_begin = Own::parse(Path::new("caps"), file("helper='test'").as_bytes()).unwrap();
        *no_begin.helpers.borrow_mut() =
            Some(toml::from_str("[helpers.test]\ncommand=['printf','plain']\n").unwrap());
        assert_eq!(
            no_begin.resolve(false, Duration::from_secs(1)).unwrap_err(),
            "the key for upstream \"gh\" is not a PEM private key"
        );
    }

    #[test]
    fn app_source_refusals() {
        let err = |s: &str| Own::parse(Path::new("caps"), s.as_bytes()).unwrap_err();
        assert_eq!(
            err("[upstreams.gh]\nkind='github_app'"),
            "caps: [upstreams.gh] github_app requires private_key"
        );
        assert_eq!(
            err("[upstreams.gh]\nkind='github_app'\nprivate_key={env='A',helper='b'}"),
            "caps: [upstreams.gh] private_key must have exactly one of env, file or helper"
        );
        assert_eq!(
            err("[upstreams.gh]\nkind='github_app'\nauth={env='A'}"),
            "caps: [upstreams.gh] github_app cannot have auth"
        );
        assert_eq!(
            err("[upstreams.gh]\nkind='http'\nprivate_key={env='A'}"),
            "caps: [upstreams.gh] private_key is only for github_app"
        );
    }

    #[test]
    fn report_columns_fit_longest_values() {
        let input = b"[upstreams.a]\nbase='https://example.com/this/path/is/much/longer/than/thirty'\n[upstreams.b]\nbase='https://b'\n[capabilities.'own.long-name']\nupstream='a'\nmethods=['GET']\n[capabilities.'own.b']\nupstream='b'\nmethods=['POST','GET']\n";
        let own = Own::parse(Path::new("caps"), input).unwrap();
        assert_eq!(own.report(false, false).unwrap(), "  own.b          POST, GET    https://b                                                 no key\n  own.long-name  GET          https://example.com/this/path/is/much/longer/than/thirty  no key\n");
    }

    #[test]
    fn backend_report_and_definition() {
        let input = b"[upstreams.tool]\nkind='unix'\nsocket='notes.sock'\n[capabilities.'own.notes']\nkind='backend'\nupstream='tool'\nmethods=['GET','POST']\nallow_prefixes=['/','/v1']\n";
        let own = Own::parse(Path::new("caps"), input).unwrap();
        assert_eq!(own.definitions["upstreams"]["tool"]["socket"], "notes.sock");
        assert_eq!(
            own.definitions["capabilities"]["own.notes"]["kind"],
            "backend"
        );
        assert_eq!(own.report(false, false).unwrap(), "  own.notes  GET, POST  (any path), /v1*  socket notes.sock (a program of yours on this host)  no key\n");
        for extra in ["auth={kind='bearer',env='KEY'}", "private_key={env='KEY'}"] {
            let text = format!("[upstreams.tool]\nkind='unix'\n{extra}\n[capabilities.'own.notes']\nupstream='tool'\n");
            assert!(Own::parse(Path::new("caps"), text.as_bytes()).is_err());
        }
    }

    #[test]
    fn reports_api_prefixes_and_keeps_definition() {
        let input = b"[upstreams.a]\nbase='https://example.com'\n[capabilities.'own.api']\nkind='http_api'\nupstream='a'\nmethods=['GET']\nallow_prefixes=['/one','/two']\n[capabilities.'own.route']\nkind='http_route'\nupstream='a'\nmethods=['POST']\npath_template='/item/{id}'\n";
        let own = Own::parse(Path::new("caps"), input).unwrap();
        assert_eq!(
            own.definitions["capabilities"]["own.api"]["allow_prefixes"],
            serde_json::json!(["/one", "/two"])
        );
        assert_eq!(own.report(false, false).unwrap(), "  own.api    GET   /one*, /two*  https://example.com  no key\n  own.route  POST  /item/{id}    https://example.com  no key\n");
    }

    #[test]
    fn reports_root_and_missing_or_invalid_api_prefixes() {
        let input = b"[upstreams.a]\nbase='https://example.com'\n[capabilities.'own.api']\nkind='http_api'\nupstream='a'\nmethods=['GET']\nallow_prefixes=['/']\n";
        let mut own = Own::parse(Path::new("caps"), input).unwrap();
        assert_eq!(
            own.report(false, false).unwrap(),
            "  own.api  GET  (any path)  https://example.com  no key\n"
        );
        own.definitions["capabilities"]["own.api"]["allow_prefixes"] =
            serde_json::json!(["/", "/v1"]);
        assert_eq!(
            own.report(false, false).unwrap(),
            "  own.api  GET  (any path), /v1*  https://example.com  no key\n"
        );
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!("/v1"),
            serde_json::json!(["/v1", 1]),
        ] {
            own.definitions["capabilities"]["own.api"]["allow_prefixes"] = invalid;
            assert_eq!(
                own.report(false, false).unwrap(),
                "  own.api  GET  (none given)  https://example.com  no key\n"
            );
        }
    }

    #[test]
    fn broker_refusal_words() {
        for (word, rule) in [
            ("per_day", "per_day is not allowed on an own capability"),
            ("over_per_minute", "its definition asks for more calls a minute than this host allows a client's own capability"),
            ("over_concurrent", "its definition asks for more calls at once than this host allows a client's own capability"),
            ("over_body_max_bytes", "its definition asks for a larger request body than this host allows a client's own capability"),
            ("over_response_max_bytes", "its definition asks for a larger response than this host allows a client's own capability"),
            ("over_max_secs", "its definition asks for a longer call than this host allows a client's own capability"),
            ("not_allowed", "a definition contains a field that is not allowed"),
            ("address", "the upstream must use HTTPS and a public host name, unless the operator set [own] allow_private"),
            ("too_many", "at most 8 upstreams and 8 capabilities are allowed"),
            ("kind", "upstreams must be http, github_app or unix and capabilities http_route, http_api, git_fetch, git_push or backend"),
            ("key", "HTTP keys must be header values of 1 to 4096 bytes; GitHub App keys must be RSA PEMs of 1 to 8192 bytes"),
            ("no_key", "an authenticated upstream needs a key"),
            ("upstream", "the capability must name an upstream in this file"),
            ("future", "future"),
        ] {
            let body = format!(
                r#"{{"error":{{"code":"broker_own_refused","message":"refused","where":"capability own.a","word":"{word}"}}}}"#
            );
            let rendered = hostside_client::api::refusal(409, bytes::Bytes::from(body)).to_string();
            assert_eq!(rendered, format!("broker_own_refused: refused (where: capability own.a, word: {word}) [HTTP 409]\n  capability own.a: {word} ({rule})"));
        }
    }

    #[test]
    fn helper_success_failure_and_timeout() {
        let run = |script: &str| {
            run_command(
                "test",
                &["sh".into(), "-c".into(), script.into()],
                Duration::from_secs(1),
            )
        };
        assert_eq!(run("printf 'example-key\\n'").unwrap(), b"example-key");
        assert_eq!(run("exit 3").unwrap_err(), "helper test failed: exit status 3");
        assert_eq!(run("exit 0").unwrap(), b"");
        assert_eq!(
            run("sleep 3").unwrap_err(),
            "helper test timed out after 1s"
        );
    }

    #[test]
    fn file_permissions_and_prompt() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "hostside-own-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        fs::write(&path, b"test-secret\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        check_file(&File::open(&path).unwrap(), &path, 0o077, false).unwrap();
        let definition = format!(
            "[upstreams.a]\nauth={{kind='bearer',file='{}'}}\n[capabilities.'own.a']\nupstream='a'\n",
            path.display()
        );
        let own = Own::parse(Path::new("caps.toml"), definition.as_bytes()).unwrap();
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap().0["keys"]["a"],
            "test-secret"
        );
        assert_eq!(
            format!("{:?}", own.resolve(false, Duration::from_secs(1)).unwrap()),
            "[redacted]"
        );
        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        check_file(&File::open(&link).unwrap(), &link, 0o077, false).unwrap();
        let linked = Own::parse(
            Path::new("caps.toml"),
            format!(
                "[upstreams.a]\nauth={{kind='bearer',file='{}'}}\n[capabilities.'own.a']\nupstream='a'\n",
                link.display()
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            linked.resolve(false, Duration::from_secs(1)).unwrap().0["keys"]["a"],
            "test-secret"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            check_file(&File::open(&path).unwrap(), &path, 0o077, false).unwrap_err(),
            format!(
                "the key file {} can be read by group or others (mode 0640); run chmod 600 {}, or pass --allow-open-key-file for this one command",
                path.display(),
                path.display()
            )
        );
        check_file(&File::open(&path).unwrap(), &path, 0o077, true).unwrap();
        assert_eq!(
            own.resolve(true, Duration::from_secs(1)).unwrap().0["keys"]["a"],
            "test-secret"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(check_file(&File::open(&path).unwrap(), &path, 0o022, false).is_err());
        assert_eq!(check_file(&File::open(&dir).unwrap(), &dir, 0o077, true).unwrap_err(), format!("{} must be a regular file owned by the caller; fix its ownership and run chmod 600 {}", dir.display(), dir.display()));
        assert!(ask("", true, &mut &b"yes\n"[..]));
        assert!(!ask("", true, &mut &b"YES\n"[..]));
        assert!(!ask("", false, &mut &b"yes\n"[..]));
        fs::remove_dir_all(dir).unwrap();
    }

    /// Every field of a definition the approval's digest covers, by the keys the gateway takes
    /// (crates/cap-gateway/src/own.rs: a key added there fails here until a fixture has it), in
    /// a definition that writes them all, for each kind.
    fn gateway_keys(name: &str) -> Vec<String> {
        let src = include_str!("../../cap-gateway/src/own.rs");
        let line = src.lines().find(|l| l.starts_with(&format!("const {name}: "))).unwrap_or_else(|| panic!("the gateway has no {name}"));
        let list = &line[line.find("= [").unwrap() + 3..line.rfind(']').unwrap()];
        let mut keys: Vec<String> = list.split(',').map(|k| k.trim().trim_matches('"').to_string()).filter(|k| !k.is_empty()).collect();
        keys.sort();
        keys
    }

    fn full_fixtures() -> Vec<(&'static str, Value)> {
        let ceiling = serde_json::json!({"per_minute": 60, "concurrent": 4, "body_max_bytes": 1024, "response_max_bytes": 2048, "max_secs": 30});
        let mut push_ceiling = ceiling.clone();
        push_ceiling["pack_max_bytes"] = serde_json::json!(4096);
        let http = serde_json::json!({"kind": "http", "base": "https://api.example.com", "auth": {"kind": "header", "header": "X-Key"}, "timeout_secs": 30});
        let unix = serde_json::json!({"kind": "unix", "socket": "notes.sock", "timeout_secs": 30});
        let app = serde_json::json!({"kind": "github_app", "app_id": 42, "installations": {"example": 7}, "api_base": "https://api.example.com", "git_base": "https://git.example.com", "timeout_secs": 30});
        vec![
            ("CAPABILITY_KEYS", serde_json::json!({"upstreams": {"api": http}, "capabilities": {"issue.write": {"kind": "http_route", "description": "files an issue", "upstream": "api", "methods": ["POST"], "path_template": "/repos/{owner}/issues", "allow_headers": ["accept"], "allow_query_keys": ["q"], "ceiling": ceiling, "body_keys": ["title", "body"], "no_mentions": true, "body_values": {"state": ["open"]}, "body_require": ["title"]}}})),
            ("API_KEYS", serde_json::json!({"upstreams": {"api": http}, "capabilities": {"tracker.read": {"kind": "http_api", "description": "reads the tracker", "upstream": "api", "methods": ["GET"], "allow_prefixes": ["/v1"], "allow_query": {"page": ["1"]}, "allow_query_keys": ["q"], "allow_headers": ["accept"], "ceiling": ceiling}}})),
            ("BACKEND_KEYS", serde_json::json!({"upstreams": {"notes": unix}, "capabilities": {"notes.read": {"kind": "backend", "description": "reads notes", "upstream": "notes", "methods": ["GET"], "allow_prefixes": ["/"], "allow_query": {"page": ["1"]}, "allow_query_keys": ["q"], "ceiling": ceiling}}})),
            ("FETCH_KEYS", serde_json::json!({"upstreams": {"gh": app}, "capabilities": {"repo.fetch": {"kind": "git_fetch", "description": "fetches", "upstream": "gh", "permissions": {"contents": "read"}, "repos": ["example/repo"], "ceiling": ceiling}}})),
            ("PUSH_KEYS", serde_json::json!({"upstreams": {"gh": app}, "capabilities": {"repo.push": {"kind": "git_push", "description": "pushes", "upstream": "gh", "permissions": {"contents": "write", "pull_requests": "write"}, "repos": ["example/repo"], "branch_prefix": "bot/", "allow_tags": true, "tag_prefix": "v", "allow_delete": false, "allow_update_existing": true, "protected_refs": ["refs/heads/main"], "ceiling": push_ceiling}}})),
        ]
    }

    /// The approval says where "send" sends before it asks, and the question stays the last line.
    #[test]
    fn the_approval_says_where_the_capabilities_go_before_it_asks() {
        let (said, question) = APPROVAL_PROMPT.split_once('\n').unwrap();
        assert_eq!(said, "They go to the host. Keys stay on the host and are never put in a sandbox.");
        assert_eq!(question, "Send them? Only \"yes\" approves this list as it is now: ");
    }

    /// A GitHub App upstream has two bases. A route's path belongs to the API's: the start's row
    /// never joins it onto the pair (it would read as a path on git's host).
    #[test]
    fn a_github_app_route_is_not_joined_onto_its_two_bases() {
        let own = own_of(serde_json::json!({
            "upstreams": {"gh": {"kind": "github_app", "app_id": 1, "installations": {"example": 7}, "api_base": "https://api.example.com", "git_base": "https://git.example.com"}},
            "capabilities": {"gh.issue": {"kind": "http_route", "upstream": "gh", "methods": ["POST"], "path_template": "/repos/{owner}/{repo}/issues"}},
        }));
        let row = own.start_table().unwrap();
        assert!(!row.contains("git.example.com/repos"), "{row:?}");
        assert!(row.contains("/repos/{owner}/{repo}/issues  https://api.example.com, git https://git.example.com"), "{row:?}");
    }

    fn own_of(definitions: Value) -> Own {
        let mut sources = BTreeMap::new();
        for up in definitions["upstreams"].as_object().unwrap().keys() {
            sources.insert(up.clone(), Source::Env("OWN_KEY_VAR".into()));
        }
        Own { definitions, sources, helpers: RefCell::new(None) }
    }

    /// Every leaf of `v` (a table's fields by path), and every table on the way.
    fn paths(v: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        if let Value::Object(o) = v {
            for (k, x) in o {
                at.push(k.clone());
                out.push(at.clone());
                paths(x, at, out);
                at.pop();
            }
        }
    }

    fn changed(v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(format!("{s}x")),
            Value::Number(n) => serde_json::json!(n.as_u64().unwrap() + 1),
            Value::Bool(b) => Value::Bool(!b),
            Value::Array(a) => {
                let mut a = a.clone();
                a.push(serde_json::json!("extra"));
                Value::Array(a)
            }
            Value::Object(o) => {
                let mut o = o.clone();
                o.insert("extra".into(), serde_json::json!(1));
                Value::Object(o)
            }
            Value::Null => serde_json::json!(1),
        }
    }

    fn at_mut<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
        path.iter().fold(v, |v, k| &mut v[k])
    }

    #[test]
    fn the_fixtures_write_every_field_the_gateway_takes() {
        let fixtures = full_fixtures();
        for (consts, defs) in &fixtures {
            let (name, cap) = defs["capabilities"].as_object().unwrap().iter().next().unwrap();
            let mut keys: Vec<String> = cap.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, gateway_keys(consts), "{name} writes every key of {consts}");
            let up = &defs["upstreams"][cap["upstream"].as_str().unwrap()];
            let mut up_keys: Vec<String> = up.as_object().unwrap().keys().cloned().collect();
            up_keys.sort();
            let up_const = match up["kind"].as_str() { Some("github_app") => "APP_KEYS", Some("unix") => "UNIX_KEYS", _ => "UPSTREAM_KEYS" };
            assert_eq!(up_keys, gateway_keys(up_const), "{name}'s upstream writes every key of {up_const}");
            if let Some(auth) = up.get("auth") {
                let mut a: Vec<String> = auth.as_object().unwrap().keys().cloned().collect();
                a.sort();
                assert_eq!(a, gateway_keys("AUTH_KEYS"));
            }
        }
        let mut ceiling: Vec<String> = fixtures[4].1["capabilities"]["repo.push"]["ceiling"].as_object().unwrap().keys().cloned().collect();
        ceiling.sort();
        assert_eq!(ceiling, gateway_keys("CEILING_KEYS"));
    }

    /// Every field covered by the approval digest is visible in the full capabilities view;
    /// a changed, omitted or differently typed field changes the digest and review names it.
    #[test]
    fn every_field_the_digest_covers_is_printed() {
        for (consts, defs) in full_fixtures() {
            let base = own_of(defs.clone());
            let name = base.names()[0].clone();
            let up = defs["capabilities"][&name]["upstream"].as_str().unwrap().to_string();
            let mut all = Vec::new();
            let cap_root = vec!["capabilities".to_string(), name.clone()];
            let up_root = vec!["upstreams".to_string(), up.clone()];
            for root in [&cap_root, &up_root] {
                let mut found = Vec::new();
                paths(&defs[&root[0]][&root[1]], &mut Vec::new(), &mut found);
                all.extend(found.into_iter().map(|p| root.iter().cloned().chain(p).collect::<Vec<_>>()));
            }
            assert!(all.len() > 8, "{consts}: {all:?}");
            let shown = base.capabilities_table(false).unwrap();
            let digest_of = |o: &Own| canonical(&o.entry(&name).unwrap().unwrap());
            for path in &all {
                let mut variants = Vec::new();
                let mut c = defs.clone();
                let leaf = at_mut(&mut c, path);
                *leaf = changed(leaf);
                variants.push(("changed", c));
                let mut c = defs.clone();
                at_mut(&mut c, &path[..path.len() - 1]).as_object_mut().unwrap().remove(path.last().unwrap());
                variants.push(("left out", c));
                let mut c = defs.clone();
                let leaf = at_mut(&mut c, path);
                let other_type = match leaf.take() {
                    Value::Array(a) if a.len() == 1 => a[0].clone(),
                    Value::String(s) => Value::Array(vec![Value::String(s)]),
                    Value::Number(n) => Value::String(n.to_string()),
                    Value::Bool(b) => Value::String(b.to_string()),
                    other => serde_json::json!([other]),
                };
                *leaf = other_type;
                variants.push(("another type", c));
                for (how, c) in variants {
                    if path.len() == 3 && path[2] == "upstream" && how != "changed" {
                        continue; // the capability's upstream: not a definition the file can hold otherwise
                    }
                    let v = own_of(c);
                    assert_ne!(digest_of(&v), digest_of(&base), "{consts} {path:?} {how}: the digest covers it");
                    assert_ne!(v.capabilities_table(false).unwrap(), shown, "{consts} {path:?} {how}: the full view prints it");
                    let fields = field_changes(&base.compared(&name), &v.compared(&name), "FILE");
                    assert!(!fields.is_empty(), "{consts} {path:?} {how}: review names it");
                    assert_ne!(crate::supply::definition_digest(&v, &name), crate::supply::definition_digest(&base, &name), "{consts} {path:?} {how}: the plan digest changes");
                }
            }
        }
    }

    #[test]
    fn a_value_prints_as_no_other_value_of_its_field() {
        for (a, b) in [
            (serde_json::json!("GET"), serde_json::json!(["GET"])),
            (serde_json::json!("8"), serde_json::json!(8)),
            (serde_json::json!("true"), serde_json::json!(true)),
            (serde_json::json!("a, b"), serde_json::json!(["a", "b"])),
            (serde_json::json!(["a, b"]), serde_json::json!(["a", "b"])),
            (serde_json::json!("[a, b]"), serde_json::json!(["a", "b"])),
            (serde_json::json!(""), serde_json::json!([])),
            (serde_json::json!(" x"), serde_json::json!("x")),
            (serde_json::json!({}), serde_json::json!([])),
            (serde_json::json!({"a": {"b": 1}}), serde_json::json!({"a.b": 1})),
        ] {
            let (mut x, mut y) = (Vec::new(), Vec::new());
            flatten("f", &a, &mut x);
            flatten("f", &b, &mut y);
            assert_ne!(x, y, "{a} and {b}");
        }
    }

    #[test]
    fn the_start_summary_keeps_the_base_and_path_when_the_base_has_a_path() {
        let definition = |base: &str, path: &str| serde_json::json!({
            "upstreams": {"api": {"base": base}},
            "capabilities": {"r": {"kind": "http_route", "upstream": "api", "methods": ["GET"], "path_template": path}}
        });
        let with_prefix = own_of(definition("https://api.example.com/api", "/v1/chat")).start_table().unwrap();
        let without_prefix = own_of(definition("https://api.example.com", "/api/v1/chat")).start_table().unwrap();
        assert!(with_prefix.contains("https://api.example.com/api/v1/chat (base: https://api.example.com/api; path: /v1/chat)"), "{with_prefix}");
        assert_ne!(with_prefix, without_prefix);
        let api = serde_json::json!({"upstreams": {"u": {"base": "https://api.example.com"}},
            "capabilities": {"r": {"kind": "http_api", "upstream": "u", "methods": ["GET"], "allow_prefixes": ["/one", "/two"]}}});
        let shown = own_of(api).start_table().unwrap();
        assert!(shown.contains("https://api.example.com/one*, https://api.example.com/two*"), "{shown}");
        assert!(shown.contains("path: /one*, /two*"), "{shown}");
    }

    #[test]
    fn the_full_capabilities_view_dims_only_its_escaped_field_lines() {
        let own = own_of(full_fixtures().remove(1).1);
        let plain = own.capabilities_table(false).unwrap();
        let styled = own.capabilities_table(true).unwrap();
        assert!(!plain.contains('\x1b'));
        assert!(styled.contains("\x1b[2m      allow_headers: [accept]\x1b[0m"), "{styled:?}");
        assert!(styled.contains("tracker.read") && styled.contains("upstream.base: https://api.example.com"));
    }

    #[test]
    fn a_github_app_capability_prints_every_field_in_the_full_view() {
        let defs = full_fixtures().remove(4).1;
        assert_eq!(own_of(defs).capabilities_table(false).unwrap(), GOLDEN_APP);
    }

    #[test]
    fn an_http_api_capability_prints_every_field_in_the_full_view() {
        let defs = full_fixtures().remove(1).1;
        assert_eq!(own_of(defs).capabilities_table(false).unwrap(), GOLDEN_API);
    }

    #[test]
    fn review_names_each_field_that_differs_and_only_those() {
        let defs = full_fixtures().remove(1).1;
        let mut other = defs.clone();
        other["capabilities"]["tracker.read"]["allow_headers"] = serde_json::json!(["accept", "x-trace"]);
        other["capabilities"]["tracker.read"]["ceiling"]["concurrent"] = serde_json::json!(8);
        other["capabilities"]["tracker.read"]["methods"] = serde_json::json!(["POST"]);
        other["upstreams"]["api"]["base"] = serde_json::json!("https://b.example.com");
        other["upstreams"]["api"]["auth"].as_object_mut().unwrap().remove("header");
        let (a, mut b) = (own_of(defs), own_of(other));
        b.sources.insert("api".into(), Source::File("~/keys/api".into()));
        assert_eq!(
            field_changes(&a.compared("tracker.read"), &b.compared("tracker.read"), "team.toml"),
            "  fields, yours -> team.toml:\n    allow_headers: [accept] -> [accept, x-trace]\n    ceiling.concurrent: 4 -> 8\n    key source: env OWN_KEY_VAR -> file ~/keys/api\n    methods: [GET] -> [POST]\n    upstream.auth.header: X-Key -> (not written)\n    upstream.base: https://api.example.com -> https://b.example.com\n"
        );
        assert_eq!(field_changes(&b.compared("tracker.read"), &a.compared("tracker.read"), "team.toml").lines().nth(5), Some("    upstream.auth.header: (not written) -> X-Key"));
        assert_eq!(field_changes(&a.compared("tracker.read"), &a.compared("tracker.read"), "team.toml"), "");
    }

    /// Row cells are padded with spaces and summarise: values that run together there, or that
    /// print as a caption, still print differently under the row (an outside review's pairs).
    #[test]
    fn definitions_whose_rows_print_alike_differ_under_them() {
        let route = |methods: Value, path: &str| serde_json::json!({"upstreams": {"api": {"base": "https://api.example.com"}}, "capabilities": {"r": {"kind": "http_route", "upstream": "api", "methods": methods, "path_template": path}}});
        let push = |repos: Value, prefix: &str| serde_json::json!({"upstreams": {"gh": {"kind": "github_app", "app_id": 1, "installations": {"example": 7}}}, "capabilities": {"p": {"kind": "git_push", "upstream": "gh", "repos": repos, "branch_prefix": prefix}}});
        for (a, b) in [
            (route(serde_json::json!(["GET"]), "/x  /y"), route(serde_json::json!(["GET  /x"]), "/y")),
            (push(serde_json::json!(["x branches y"]), "z"), push(serde_json::json!(["x"]), "y branches z")),
            (push(serde_json::json!(["all repos of example"]), "b/"), {
                let mut d = push(serde_json::json!([]), "b/");
                d["capabilities"]["p"].as_object_mut().unwrap().remove("repos");
                d
            }),
        ] {
            let (x, y) = (own_of(a), own_of(b));
            let name = x.names()[0].clone();
            assert_ne!(canonical(&x.entry(&name).unwrap().unwrap()), canonical(&y.entry(&name).unwrap().unwrap()));
            assert_ne!(x.capabilities_table(false).unwrap(), y.capabilities_table(false).unwrap());
            assert_ne!(crate::supply::definition_digest(&x, &name), crate::supply::definition_digest(&y, &name));
            assert!(!field_changes(&x.compared(&name), &y.compared(&name), "FILE").is_empty());
        }
    }

    /// A definition's own field named `key` is not taken for the key source in review.
    #[test]
    fn a_field_named_key_is_compared_as_a_field() {
        let mut a = full_fixtures().remove(1).1;
        let mut b = a.clone();
        a["capabilities"]["tracker.read"]["key"] = serde_json::json!("a");
        b["capabilities"]["tracker.read"]["key"] = serde_json::json!("b");
        let (a, b) = (own_of(a), own_of(b));
        assert_eq!(field_changes(&a.compared("tracker.read"), &b.compared("tracker.read"), "FILE"), "  fields, yours -> FILE:\n    key: a -> b\n");
    }

    #[test]
    fn key_sources_print_and_compare_apart() {
        let defs = full_fixtures().remove(1).1;
        let (a, mut b, mut c) = (own_of(defs.clone()), own_of(defs.clone()), own_of(defs));
        b.sources.insert("api".into(), Source::Env("OTHER_VAR".into()));
        c.sources.insert("api".into(), Source::File("OWN_KEY_VAR".into()));
        for (x, y) in [(&a, &b), (&a, &c), (&b, &c)] {
            assert_ne!(x.capabilities_table(false).unwrap(), y.capabilities_table(false).unwrap());
            assert_ne!(crate::supply::definition_digest(x, "tracker.read"), crate::supply::definition_digest(y, "tracker.read"));
            assert_ne!(canonical(&x.entry("tracker.read").unwrap().unwrap()), canonical(&y.entry("tracker.read").unwrap().unwrap()));
            assert!(!field_changes(&x.compared("tracker.read"), &y.compared("tracker.read"), "FILE").is_empty());
        }
    }

    const GOLDEN_APP: &str = "  repo.push  push  example/repo branches bot/*, tags, updates  https://api.example.com, git https://git.example.com  key: env OWN_KEY_VAR (GitHub App 42; installed for example)\n      allow_delete: false\n      allow_tags: true\n      allow_update_existing: true\n      branch_prefix: bot/\n      ceiling.body_max_bytes: 1024\n      ceiling.concurrent: 4\n      ceiling.max_secs: 30\n      ceiling.pack_max_bytes: 4096\n      ceiling.per_minute: 60\n      ceiling.response_max_bytes: 2048\n      description: pushes\n      kind: git_push\n      permissions.contents: write\n      permissions.pull_requests: write\n      protected_refs: [refs/heads/main]\n      repos: [example/repo]\n      tag_prefix: v\n      upstream: gh\n      upstream.api_base: https://api.example.com\n      upstream.app_id: 42\n      upstream.git_base: https://git.example.com\n      upstream.installations.example: 7\n      upstream.kind: github_app\n      upstream.timeout_secs: 30\n";
    const GOLDEN_API: &str = "  tracker.read  GET  /v1*  https://api.example.com  key: env OWN_KEY_VAR\n      allow_headers: [accept]\n      allow_prefixes: [/v1]\n      allow_query.page: [\"1\"]\n      allow_query_keys: [q]\n      ceiling.body_max_bytes: 1024\n      ceiling.concurrent: 4\n      ceiling.max_secs: 30\n      ceiling.per_minute: 60\n      ceiling.response_max_bytes: 2048\n      description: reads the tracker\n      kind: http_api\n      methods: [GET]\n      upstream: api\n      upstream.auth.header: X-Key\n      upstream.auth.kind: header\n      upstream.base: https://api.example.com\n      upstream.kind: http\n      upstream.timeout_secs: 30\n";
}
