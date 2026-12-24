//! The `hostside-gateway` binary (docs/cap.md, *Running it*).
//!
//! - `hostside-gateway --config PATH`: serve.
//! - `hostside-gateway --check-config PATH`: every rule of the config at once; exit 0
//!   if it holds, 1 with each problem on a line if not. Every credential
//!   file is read, as the start would read it. Binds nothing. Then, per
//!   capability, the ceiling in force and which of its keys came from its
//!   kind's default; and a warning for each old key the config used, which
//!   the start logs as well.
//! - `hostside-gateway audit --config PATH [--client A] [--sandbox S] [--hours N]
//!   [--limit N]`: the private audit's rows, oldest first. The config's
//!   warnings are said on stderr first, as `--check-config` says them.
//!
//! `SIGHUP` reads every credential file again and forgets every minted
//! token (a rotated key or secret, without ending the calls in flight),
//! and what the ownership rule had learned of any pull request.
//!
//! It never runs as root: it is the process that holds the tokens, and
//! nothing it does needs more than its own files and sockets.

use std::path::PathBuf;

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[path = "../../log_cap.rs"]
mod log_cap;

use hostside_gateway::config::Config;
use hostside_gateway::store;

const USAGE: &str = "usage: hostside-gateway --version | hostside-gateway --config PATH | --check-config PATH | audit --config PATH [--client A] [--sandbox S] [--hours N] [--limit N]";

fn main() {
    std::process::exit(run(std::env::args().skip(1).collect()));
}

fn load(path: &str) -> Result<Config, i32> {
    let cfg = Config::load(&PathBuf::from(path)).map_err(|problems| {
        for p in problems {
            eprintln!("hostside-gateway: {p}");
        }
        1
    })?;
    Ok(cfg)
}

fn run(args: Vec<String>) -> i32 {
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    match strs.as_slice() {
        ["--version"] | ["-V"] => {
            println!("{}", hostside_gateway::build_stamp::version_line("hostside-gateway"));
            0
        }
        ["--check-config", path] => match load(path) {
            Ok(cfg) => {
                for w in &cfg.warnings {
                    eprintln!("hostside-gateway: WARNING: {w}");
                }
                if let Err(problems) = hostside_gateway::net::Net::build(&cfg.upstreams) {
                    for p in problems {
                        eprintln!("hostside-gateway: {p}");
                    }
                    return 1;
                }
                for name in hostside_gateway::net::Net::private(&cfg.upstreams) {
                    eprintln!("hostside-gateway: WARNING: upstreams.{name} sets allow_private: it is reached without the address rule, and may be reached without TLS");
                }
                if cfg.own.allow_private {
                    eprintln!("hostside-gateway: WARNING: own.allow_private sets allow_private: every own upstream is reached without the address rule, and may be reached without TLS");
                }
                if let Some(dir) = &cfg.own.sockets {
                    println!("own.sockets: {}", dir.display());
                }
                println!("{}", cfg.own.ceiling.report());
                for name in cfg.pulls_without_head_key() {
                    eprintln!("hostside-gateway: WARNING: capabilities.{name} creates pull requests (POST .../pulls) without github_pull_head_key: a caller may open one from any branch of the repository");
                }
                for line in cfg.ceiling_report() {
                    println!("{line}");
                }
                println!("ok: {} capabilities, {} upstreams, {} host callers", cfg.capabilities.len(), cfg.upstreams.len(), cfg.host_callers.len());
                0
            }
            Err(code) => code,
        },
        ["--config", path] => match load(path) {
            Ok(cfg) => serve(cfg),
            Err(code) => code,
        },
        ["audit", rest @ ..] => audit(rest),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// How long the runtime's blocking threads are waited for at the end, before
/// the audit's queue is written without them (`Store::flush_after`).
const RUNTIME_END: std::time::Duration = std::time::Duration::from_secs(5);

/// A Mac's: the walls that the unit puts up on Linux, and the log's length, which nothing there cuts.
#[cfg(target_os = "macos")]
fn walled(mut cfg: Config) -> std::io::Result<Config> {
    cfg.settle_users().map_err(std::io::Error::other)?;
    hostside_gateway::walls::shut_in(&cfg)?;
    if let Err(e) = log_cap::start() {
        tracing::warn!(error = %e, "the log will not be cut as it grows");
    }
    Ok(cfg)
}

fn serve(cfg: Config) -> i32 {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("hostside-gateway: refusing to run as root");
        return 1;
    }
    let _ = tracing_subscriber::fmt().with_writer(std::io::stderr).without_time().with_target(false).with_ansi(false).compact().try_init();
    // Before anything is served, and before the runtime has a thread.
    #[cfg(target_os = "macos")]
    let cfg = match walled(cfg) {
        Ok(cfg) => cfg,
        Err(why) => {
            tracing::error!("its walls: {why}");
            return 1;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("hostside-gateway: {e}");
            return 1;
        }
    };
    let (code, store) = rt.block_on(async move {
        let running = match hostside_gateway::start(&cfg).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "could not start");
                return (1, None);
            }
        };
        let store = running.gateway.store.clone();
        tracing::info!(capabilities = cfg.capabilities.len(), host_callers = cfg.host_callers.len(), "serving");
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return (1, Some(store)),
        };
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(s) => s,
            Err(_) => return (1, Some(store)),
        };
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
                _ = hup.recv() => {
                    let gw = std::sync::Arc::clone(&running.gateway);
                    // Files are read off the runtime's threads.
                    let failed = tokio::task::spawn_blocking(move || gw.net.reload()).await.unwrap_or_default();
                    // What was learned with the old credentials is asked again with the new.
                    running.gateway.pulls.forget();
                    for upstream in &failed {
                        tracing::error!(upstream = upstream.as_str(), "reload: this upstream's credential file did not read; the one held is kept");
                    }
                    tracing::info!(failed = failed.len(), "reload: credentials read again; minted tokens and what was learned of pull requests forgotten");
                }
            }
        }
        (0, Some(store))
    });
    // The order of the end. The runtime goes first, and every call in flight
    // with it: each, as it is dropped, leaves its row in the store's queue
    // (a call that had taken its day's unit is a row however it ends). Only
    // then is the store waited for, by this thread, which is the last one
    // that can add to the queue: the process must not exit with rows unwritten.
    // The runtime's end is bounded (`RUNTIME_END`), so that a blocking thread
    // that never returns cannot stand between the rows and the disk.
    match store {
        Some(store) => store.flush_after(rt, RUNTIME_END),
        None => rt.shutdown_timeout(RUNTIME_END),
    }
    code
}

/// A field as a terminal may show it: control characters escaped.
fn shown(s: &str) -> String {
    s.chars().flat_map(|c| if c.is_control() { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect()
}

fn audit(args: &[&str]) -> i32 {
    let mut config = None;
    let mut q = store::Query { limit: 200, since_ms: store::now_ms() - 24 * 3_600_000, ..Default::default() };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(value) = it.next() else {
            eprintln!("{USAGE}");
            return 2;
        };
        match *flag {
            "--config" => config = Some(value.to_string()),
            "--client" => q.client = Some(value.to_string()),
            "--sandbox" => q.sandbox = Some(value.to_string()),
            "--hours" => match value.parse::<i64>() {
                Ok(h) if h > 0 => q.since_ms = store::now_ms() - h * 3_600_000,
                _ => return 2,
            },
            "--limit" => match value.parse::<u32>() {
                Ok(n) if n > 0 => q.limit = n,
                _ => return 2,
            },
            _ => {
                eprintln!("{USAGE}");
                return 2;
            }
        }
    }
    let Some(config) = config else {
        eprintln!("{USAGE}");
        return 2;
    };
    let cfg = match load(&config) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    // What `--check-config` would say of this config, said here too: an old key it used.
    for w in &cfg.warnings {
        eprintln!("hostside-gateway: WARNING: {w}");
    }
    match store::read(&cfg.db_path, &q) {
        Ok(rows) => {
            for r in rows {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{} {}\t{}\t{}\t{}\t{}ms\t{}>\t<{}\t{}",
                    r.ts_ms,
                    r.caller,
                    shown(&r.client),
                    shown(&r.sandbox),
                    shown(&r.session),
                    shown(&r.capability),
                    shown(&r.method),
                    shown(&r.target),
                    shown(&r.outcome),
                    r.end,
                    r.status,
                    r.duration_ms,
                    r.req_bytes,
                    r.resp_bytes,
                    // Who supplied the capability (proposal 0016, `R-104`), last so that every
                    // column before it stays where it was: `-` for a row with none (a call to no
                    // capability, or a row from before the column).
                    r.supplier.map(|s| s.word()).unwrap_or("-")
                );
            }
            0
        }
        Err(e) => {
            eprintln!("hostside-gateway: {}: {e}", cfg.db_path.display());
            1
        }
    }
}
