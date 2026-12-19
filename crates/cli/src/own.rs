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
pub struct Resolved(pub Value, Option<Pending>);
struct Pending {
    file: File,
    digest: String,
    path: PathBuf,
}
impl Resolved {
    pub fn remember(&mut self) -> Result<(), String> {
        if let Some(pending) = self.1.take() {
            pending.remember()?;
        }
        Ok(())
    }
}
impl Pending {
    fn remember(mut self) -> Result<(), String> {
        use std::io::Write;
        let days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "cannot determine UTC date".to_string())?
            .as_secs()
            / 86400;
        let date = civil_date(days as i64);
        writeln!(
            self.file,
            "{} {} {}",
            self.digest,
            escaped_path(&self.path),
            date
        )
        .map_err(|_| "cannot remember trusted capabilities".to_string())
    }
}
use hostside_client::display::escape_display;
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
            if table[name].as_table().unwrap().len() > 8 {
                return Err(format!("{file}: [{name}] may contain at most 8 tables"));
            }
        }
        let mut sources = BTreeMap::new();
        let upstreams = table.get_mut("upstreams").unwrap().as_table_mut().unwrap();
        for (name, val) in upstreams.iter_mut() {
            let shown_name = escape_display(name);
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
            // A name is any name (proposal 0016, `R-86`): no prefix says whose it is. The broker
            // judges it against the rule a grant's name keeps, before anything is made.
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
                    let mut b = Vec::new();
                    f.read_to_end(&mut b).map_err(|_| {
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
        Ok(Resolved(value, None))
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
fn uid() -> Result<u32, String> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|_| "cannot determine the caller's ownership".into())
}
fn check_file(f: &File, path: &Path, mask: u32, allow_open: bool) -> Result<(), String> {
    let m = f
        .metadata()
        .map_err(|_| format!("cannot inspect {}", escaped_path(path)))?;
    if !m.is_file() || m.uid() != uid()? {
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
    let shown_name = escape_display(name);
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| format!("helper {shown_name} could not start"))?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    if rustix::fs::fcntl_setfl(stdout.as_fd(), rustix::fs::OFlags::NONBLOCK).is_err() {
        end_helper(&mut child);
        return Err(format!("helper {shown_name} failed"));
    }
    let start = Instant::now();
    let mut output = Vec::new();
    let mut eof = false;
    loop {
        if !eof && read_available(&mut stdout, &mut output, &mut eof).is_err() {
            end_helper(&mut child);
            return Err(format!("helper {shown_name} failed"));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // The leader is reaped: its group id is no longer ours to signal.
                if !eof && read_available(&mut stdout, &mut output, &mut eof).is_err() {
                    return Err(format!("helper {shown_name} failed"));
                }
                if !status.success() {
                    return Err(format!("helper {shown_name} failed"));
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
                return Err(format!("helper {shown_name} timed out or failed"));
            }
            Err(_) => {
                // The wait itself failed: the helper may still run. End it as at the limit.
                end_helper(&mut child);
                return Err(format!("helper {shown_name} failed"));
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
    Ok(
        match std::env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => expand("~/.local/state")?,
        }
        .join("hostside/trusted-capabilities"),
    )
}
fn trust_file(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| format!("cannot create {}", escaped_path(dir)))?;
    let metadata =
        fs::metadata(dir).map_err(|_| format!("cannot inspect {}", escaped_path(dir)))?;
    if !metadata.is_dir() || metadata.uid() != uid()? || metadata.mode() & 0o022 != 0 {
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
fn ask(terminal: bool, reader: &mut impl std::io::BufRead) -> bool {
    if !terminal {
        return false;
    }
    eprint!("Send them? Only \"yes\" approves this file as it is now: ");
    let _ = std::io::Write::flush(&mut std::io::stderr());
    let mut answer = String::new();
    reader.read_line(&mut answer).is_ok() && answer.trim_end_matches(['\r', '\n']) == "yes"
}
impl Own {
    fn report(&self, show_commands: bool) -> Result<String, String> {
        let mut rows = Vec::new();
        if let Some(caps) = self.definitions["capabilities"].as_object() {
            for (name, cap) in caps {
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
                rows.push((
                    escape_display(name),
                    escape_display(&methods),
                    escape_display(&paths),
                    escape_display(&base),
                    escape_display(&source),
                ));
            }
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
        for (name, methods, paths, base, source) in rows {
            out.push_str(&format!(
                "  {name:<name_width$}{methods:<method_width$}{paths:<path_width$}{base:<base_width$}{source}\n"
            ));
        }
        Ok(out)
    }
    pub fn load(path: &Path, trust: Option<&str>, allow_open: bool) -> Result<Resolved, String> {
        use std::io::IsTerminal;
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        Self::load_with_reader(
            path,
            trust,
            allow_open,
            terminal,
            &mut std::io::stdin().lock(),
            None,
        )
    }
    pub fn load_for_renew(path: &Path, trust: Option<&str>, allow_open: bool) -> Result<Resolved, String> {
        use std::io::IsTerminal;
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        Self::load_with_context(path, trust, allow_open, terminal, &mut std::io::stdin().lock(), None, true)
    }
    fn load_with_reader(
        path: &Path,
        trust: Option<&str>,
        allow_open: bool,
        terminal: bool,
        reader: &mut impl std::io::BufRead,
        state: Option<&Path>,
    ) -> Result<Resolved, String> {
        Self::load_with_context(path, trust, allow_open, terminal, reader, state, false)
    }
    fn load_with_context(
        path: &Path,
        trust: Option<&str>,
        allow_open: bool,
        terminal: bool,
        reader: &mut impl std::io::BufRead,
        state: Option<&Path>,
        renew: bool,
    ) -> Result<Resolved, String> {
        use sha2::{Digest, Sha256};
        let bytes = fs::read(path).map_err(|_| format!("cannot read {}", escaped_path(path)))?;
        let own = Self::parse(path, &bytes)?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        let absolute =
            fs::canonicalize(path).map_err(|_| format!("cannot find {}", escaped_path(path)))?;
        if trust.is_some_and(|t| t != digest) {
            return Err(format!(
                "{} has other contents; its digest is now {digest}",
                escaped_path(path)
            ));
        }
        let state = match state {
            Some(path) => path.to_owned(),
            None => state_path()?,
        };
        let mut file = trust_file(&state)?;
        let mut prior = String::new();
        file.read_to_string(&mut prior)
            .map_err(|_| "cannot read trusted capabilities file".to_string())?;
        let known = prior.lines().any(|line| {
            let line = line.trim();
            let Some((first, rest)) = line.split_once(char::is_whitespace) else {
                return false;
            };
            let Some((path, last)) = rest.rsplit_once(char::is_whitespace) else {
                return false;
            };
            first == digest
                && !path.trim().is_empty()
                && first.strip_prefix("sha256:").is_some_and(|hex| {
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                })
                && last.trim().len() == 10
                && last.trim().as_bytes()[4] == b'-'
                && last.trim().as_bytes()[7] == b'-'
                && last
                    .trim()
                    .bytes()
                    .enumerate()
                    .all(|(i, byte)| i == 4 || i == 7 || byte.is_ascii_digit())
        });
        let mut pending = None;
        if !known {
            if trust.is_none() {
                eprintln!("hostside: {} asks for capabilities of this project's own:\n\n{}\nA sandbox made here can call those hosts through these routes, with the keys named. The keys are read\nfrom your environment and files, sent to this host's hostside for the sandbox's life, and stored nowhere.\nfile: {}\ndigest: {digest}", escaped_path(path), own.report(true)?, escaped_path(&absolute));
                if !terminal {
                    return Err(format!(
                        "nothing was sent; approve this file with --trust {digest}"
                    ));
                }
                if !ask(true, reader) {
                    return Err("nothing was sent".into());
                }
                Pending {
                    file,
                    digest,
                    path: absolute,
                }
                .remember()?;
            } else {
                pending = Some(Pending {
                    file,
                    digest,
                    path: absolute,
                });
            }
        }
        let mut resolved = own.resolve(allow_open, Duration::from_secs(30))?;
        resolved.1 = pending;
        let heading = if renew {
            "hostside: sending keys for a running sandbox; definitions are not sent. The keys go to the hosts the sandbox was started with:"
        } else {
            "hostside: sending this project's own capabilities:"
        };
        eprint!("{heading}\n{}", own.report(false)?);
        Ok(resolved)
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
        let many = (0..9)
            .map(|n| format!("[upstreams.u{n}]\n"))
            .collect::<String>();
        assert_eq!(
            err(&many),
            "caps.toml: [upstreams] may contain at most 8 tables"
        );
        let many = (0..9)
            .map(|n| format!("[capabilities.'own.c{n}']\n"))
            .collect::<String>();
        assert_eq!(
            err(&many),
            "caps.toml: [capabilities] may contain at most 8 tables"
        );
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
    fn load_approval_uses_injected_terminal_reader() {
        let dir = std::env::temp_dir().join(format!("own-prompt-load-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let caps = dir.join("caps");
        fs::write(
            &caps,
            "[upstreams.a]\n[capabilities.'own.a']\nupstream='a'\n",
        )
        .unwrap();
        let trust = dir.join("state/trusted-capabilities");
        let result =
            Own::load_with_reader(&caps, None, false, true, &mut &b"no\n"[..], Some(&trust));
        assert_eq!(result.unwrap_err(), "nothing was sent");
        assert_eq!(fs::read_to_string(&trust).unwrap(), "");
        let result =
            Own::load_with_reader(&caps, None, false, true, &mut &b"yes\n"[..], Some(&trust))
                .unwrap();
        assert!(result.0["keys"].as_object().unwrap().is_empty());
        assert!(fs::read_to_string(&trust).unwrap().starts_with("sha256:"));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn trust_lines_escape_newlines_and_accept_spaces_but_ignore_malformed_lines() {
        let dir = std::env::temp_dir().join(format!("own-trust-lines-{}", std::process::id()));
        let weird = dir.join("path\nsha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa x 2026-01-01");
        fs::create_dir_all(&weird).unwrap();
        let caps = weird.join("caps with spaces.toml");
        fs::write(
            &caps,
            "[upstreams.a]\n[capabilities.'own.a']\nupstream='a'\n",
        )
        .unwrap();
        let trust = dir.join("state/trusted-capabilities");
        let resolved =
            Own::load_with_reader(&caps, None, false, true, &mut &b"yes\n"[..], Some(&trust))
                .unwrap();
        assert!(resolved.0["keys"].as_object().unwrap().is_empty());
        let remembered = fs::read_to_string(&trust).unwrap();
        assert_eq!(remembered.lines().count(), 1);
        assert!(remembered.contains(r"\nsha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa x 2026-01-01"));

        let digest = remembered.split_whitespace().next().unwrap();
        fs::write(
            &trust,
            format!("not a trust line\n{digest} path with spaces 2026-01-01\n"),
        )
        .unwrap();
        let resolved =
            Own::load_with_reader(&caps, None, false, false, &mut &b""[..], Some(&trust)).unwrap();
        assert!(resolved.0["keys"].as_object().unwrap().is_empty());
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
            Err("helper sleep timed out or failed".into())
        );
        let pid: u32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gone = (0..200).any(|_| {
            if !Path::new("/proc").join(pid.to_string()).exists() {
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
                None => assert_eq!(result.unwrap_err(), "helper test failed"),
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
            Err("helper test failed".into())
        );
    }

    #[test]
    fn helper_with_closed_stdout_is_still_timed_out() {
        let args = vec!["sh".into(), "-c".into(), "exec 1>&-; sleep 30".into()];
        let start = Instant::now();
        assert_eq!(
            run_command("test", &args, Duration::from_secs(1)),
            Err("helper test timed out or failed".into())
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
        assert!(ask(true, &mut &b"yes\n"[..]));
        for answer in ["no\n", "Yes\n", " yes\n", "yes \n", "\n"] {
            assert!(!ask(true, &mut answer.as_bytes()));
        }
        assert!(!ask(false, &mut &b"yes\n"[..]));
    }

    #[test]
    fn report_escapes_untrusted_cells_and_refusals() {
        let input = r#"
[upstreams."g\n h"]
kind = "github_app"
api_base = "https://api\u001b.example"
private_key = { env = "VAR\nNAME" }
[capabilities."own.repo\nfetch"]
kind = "git_push"
upstream = "g\n h"
repos = ["org/re\npo", "org/\u202Erepo"]
branch_prefix = "bot/\r"
"#;
        let own = Own::parse(Path::new("caps"), input.as_bytes()).unwrap();
        let row = "  own.repo\\nfetch  push  org/re\\npo, org/\\u{202e}repo branches bot/\\r*  https://api\\x1B.example  key: env VAR\\nNAME (GitHub App ?; installed for (none given))\n";
        assert_eq!(own.report(false).unwrap(), row);
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap_err(),
            "upstream g\\n h: environment variable VAR\\nNAME is unset or empty"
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
            own.report(false).unwrap(),
            "  own.http  GET\\tBAD  /a\\nb  https://host\\nrow  key: file /tmp/key\\nfile\n"
        );
        assert_eq!(
            own.resolve(false, Duration::from_secs(1)).unwrap_err(),
            "upstream h: cannot open key file /tmp/key\\nfile"
        );
        assert_eq!(
            Own::parse(Path::new("caps\nfile"), b"[upstreams.\"a\\nb\"]\n").unwrap_err(),
            "caps\\nfile: upstream \"a\\nb\" is used by no capability"
        );
        assert_eq!(
            Own::parse(Path::new("caps"), b"[capabilities.\"bad\\nname\"]\n").unwrap_err(),
            "caps: [capabilities.bad\\nname] upstream must name an upstream in this file"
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
    fn invalid_byte_paths_are_distinct_and_trust_entry_is_readable() {
        use std::os::unix::ffi::OsStringExt;
        let dir = std::env::temp_dir().join(format!("own-invalid-path-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsString::from_vec(b"caps\xff".to_vec()));
        let other = dir.join(std::ffi::OsString::from_vec(b"caps\xfe".to_vec()));
        assert_ne!(escaped_path(&path), escaped_path(&other));
        fs::write(&path, b"[upstreams]\n[capabilities]\n").unwrap();
        let trust = dir.join("state/trusted-capabilities");
        Own::load_with_reader(&path, None, false, true, &mut &b"yes\n"[..], Some(&trust)).unwrap();
        assert!(fs::read_to_string(&trust).unwrap().contains("caps\\xFF "));
        Own::load_with_reader(&path, None, false, false, &mut &b""[..], Some(&trust)).unwrap();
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
            own.report(true).unwrap(),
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
            "helper h\\nname could not start"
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
        assert_eq!(own.report(false).unwrap(), format!("  own.repo.fetch  fetch  example/repo                                         https://api.example.com, git https://git.example.com  key: file {} (GitHub App 123456; installed for example)\n  own.repo.push   push   example/repo branches bot/*, tags, deletes, updates  https://api.example.com, git https://git.example.com  key: file {} (GitHub App 123456; installed for example)\n", key.display(), key.display()));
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
        assert_eq!(own.report(false).unwrap(), expected);
        own.definitions["capabilities"]["own.repo.fetch"]["repos"] = serde_json::json!([]);
        assert!(own
            .report(false)
            .unwrap()
            .contains("(empty: the host refuses it)"));
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("bad"),
            serde_json::json!(["a", 1]),
        ] {
            own.definitions["capabilities"]["own.repo.fetch"]["repos"] = invalid;
            assert!(own.report(false).unwrap().contains("(none given)"));
        }
        own.definitions["capabilities"]["own.repo.fetch"]["repos"] = serde_json::json!(["a/repo"]);
        assert_eq!(own.report(false).unwrap(), "  own.repo.fetch  fetch  a/repo  https://api.github.com  key: env APP (GitHub App 42; installed for a, z)\n");
        own.definitions["upstreams"]["gh"]["installations"] = serde_json::json!("bad");
        own.definitions["capabilities"]["own.repo.fetch"]
            .as_object_mut()
            .unwrap()
            .remove("repos");
        assert_eq!(own.report(false).unwrap(), "  own.repo.fetch  fetch  (none given)  https://api.github.com  key: env APP (GitHub App 42; installed for (none given))\n");
    }

    #[test]
    fn app_default_host_missing_scope_and_digest() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("own-app-digest-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("caps");
        let input = "[upstreams.gh]\nkind='github_app'\nprivate_key={env='UNUSED'}\n[capabilities.'own.push']\nkind='git_push'\nupstream='gh'\n";
        fs::write(&path, input).unwrap();
        let own = Own::parse(&path, input.as_bytes()).unwrap();
        assert_eq!(own.report(false).unwrap(), "  own.push  push  (none given) branches (none given)  https://api.github.com  key: env UNUSED (GitHub App ?; installed for (none given))\n");
        let digest = format!("sha256:{:x}", Sha256::digest(input.as_bytes()));
        let error = Own::load_with_reader(
            &path,
            Some("sha256:wrong"),
            false,
            false,
            &mut &b""[..],
            Some(&dir.join("state")),
        )
        .unwrap_err();
        assert_eq!(
            error,
            format!(
                "{} has other contents; its digest is now {digest}",
                path.display()
            )
        );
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
                "[helpers.test]\ncommand=['printf', '{}']\n",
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
        assert_eq!(own.report(false).unwrap(), "  own.b          POST, GET    https://b                                                 no key\n  own.long-name  GET          https://example.com/this/path/is/much/longer/than/thirty  no key\n");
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
        assert_eq!(own.report(false).unwrap(), "  own.notes  GET, POST  (any path), /v1*  socket notes.sock (a program of yours on this host)  no key\n");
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
        assert_eq!(own.report(false).unwrap(), "  own.api    GET   /one*, /two*  https://example.com  no key\n  own.route  POST  /item/{id}    https://example.com  no key\n");
    }

    #[test]
    fn reports_root_and_missing_or_invalid_api_prefixes() {
        let input = b"[upstreams.a]\nbase='https://example.com'\n[capabilities.'own.api']\nkind='http_api'\nupstream='a'\nmethods=['GET']\nallow_prefixes=['/']\n";
        let mut own = Own::parse(Path::new("caps"), input).unwrap();
        assert_eq!(
            own.report(false).unwrap(),
            "  own.api  GET  (any path)  https://example.com  no key\n"
        );
        own.definitions["capabilities"]["own.api"]["allow_prefixes"] =
            serde_json::json!(["/", "/v1"]);
        assert_eq!(
            own.report(false).unwrap(),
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
                own.report(false).unwrap(),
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
        assert_eq!(run("exit 3").unwrap_err(), "helper test failed");
        assert_eq!(run("exit 0").unwrap(), b"");
        assert_eq!(
            run("sleep 3").unwrap_err(),
            "helper test timed out or failed"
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
        assert!(ask(true, &mut &b"yes\n"[..]));
        assert!(!ask(true, &mut &b"YES\n"[..]));
        assert!(!ask(false, &mut &b"yes\n"[..]));
        fs::remove_dir_all(dir).unwrap();
    }
}
