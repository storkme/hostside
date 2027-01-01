use hostsided::config::Config;
use tracing::warn;
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[path = "../../log_cap.rs"]
mod log_cap;

fn main() {
    // SIGHUP is a reload, never an end: ignored from here until the reload task catches it, so
    // that a HUP while the broker starts ends nothing (one before then is lost). Caught, its
    // handler is tokio's to the exit.
    hostsided::reload::ignore_hangup();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--reload") {
        reload(&args[1..]);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("the tokio runtime");
    runtime.block_on(run());
}

/// `hostsided --reload [--config PATH] [--pid PID]`: the file put in force in the running
/// broker, whole or not at all, and the answer said (`reload.rs`).
fn reload(args: &[String]) -> ! {
    let mut path = hostsided::config::DEFAULT_PATH.to_string();
    let mut pid = None;
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--config", Some(p)) => path = p.clone(),
            ("--pid", Some(p)) => pid = Some(p.parse::<u32>().unwrap_or_else(|_| usage_fail(&format!("--pid: {p:?} is not a pid")))),
            _ => usage_fail(USAGE),
        }
        i += 2;
    }
    let said = hostsided::reload::cli(std::path::Path::new(&path), pid, &hostsided::reload::Kill, hostsided::reload::ANSWER_WAIT);
    for line in said.out {
        println!("hostsided: {line}");
    }
    for line in said.err {
        eprintln!("hostsided: {line}");
    }
    std::process::exit(said.code);
}

const USAGE: &str = "usage: hostsided --version | hostsided [--config PATH] | hostsided --check-config [PATH] | hostsided --reload [--config PATH] [--pid PID] | hostsided audit [...] | hostsided ps [...] | hostsided control ls|revoke <sandbox> [--client CLIENT]|stop <sandbox> [--client CLIENT]|release <sandbox> [--client CLIENT]|unprotect <sandbox> [--client CLIENT]|rm-environment <client>/<name> [...]";

fn usage_fail(msg: &str) -> ! {
    eprintln!("hostsided: {msg}");
    std::process::exit(2);
}

async fn run() {
    // `--version` alone: the line, and nothing else (no log, no config).
    if let [flag] = std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        if hostsided::build_stamp::is_version_flag(flag) {
            println!("{}", hostsided::build_stamp::version_line("hostsided"));
            return;
        }
    }
    // The log is on stderr, as the runner's is. Under systemd it goes to
    // journald and on to Loki, which keep its bytes as they are: colour only
    // when a person is at a terminal.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    // The admin commands (SPEC.md, *The audit*): the database read-only,
    // beside a running broker; their output is the terminal's alone.
    match args.first().map(String::as_str) {
        Some("audit") => {
            match hostsided::admin::audit(&args[1..], hostsided::now_ms()) {
                Ok(out) => print!("{out}"),
                Err(e) => fail(&e),
            }
            return;
        }
        Some("ps") => {
            match hostsided::admin::ps(&args[1..], hostsided::now_ms()).await {
                Ok(out) => print!("{out}"),
                Err(e) => fail(&e),
            }
            return;
        }
        // The operator's client, over the control socket (SPEC.md, *Control
        // socket*): not the database's, the broker's own listener.
        Some("control") => {
            match hostsided::control::cli(&args[1..]).await {
                Ok(out) => print!("{out}"),
                Err(e) => fail(&e),
            }
            return;
        }
        _ => {}
    }
    // --check-config (2026-11-14, the egress fence's review, L11): the config
    // as the service would take it, and nothing else. A deploy
    // script can run it on the new binary and the new config before it installs either,
    // so a typo (or a key the broker no longer knows) stops the deploy rather
    // than putting the unit in a Restart= loop.
    let check = args.first().map(String::as_str) == Some("--check-config");
    let rest = if check { &args[1..] } else { &args[..] };
    let path = match rest {
        [] => hostsided::config::DEFAULT_PATH.to_string(),
        [flag, p] if flag == "--config" && !check => p.clone(),
        [p] if !p.starts_with('-') => p.clone(),
        _ => fail(USAGE),
    };
    let text = hostsided::config::read_text(&path).unwrap_or_else(|e| fail(&e));
    // What is in force is these bytes: the in-force file and the audit name them by it.
    let sha256 = hostsided::reload::sha256_hex(text.as_bytes());
    // Every problem, one per line, not the first alone.
    let cfg = Config::parse_all(&text).unwrap_or_else(|problems| fail(&hostsided::config::problem_lines(&path, &problems)));
    // An old key name (the renames of 2026-12-06) is taken, and said once:
    // here (a warning on stderr), and in the log at the start below. A named
    // scope no grant uses is a warning of `--check-config`'s alone: nothing is
    // wrong, and a start has no use for the line.
    let old_names = cfg.old_name_lines(&path);
    if check {
        // Every listener's uid resolves as it would at start (a name that does
        // not would stop the start just the same), and the control socket is on
        // no client's uid unless `share_client_uid` allows it (HS-38). Nothing is
        // bound, no database opened, nothing dialled.
        let problems = cfg.host_problems();
        if !problems.is_empty() {
            fail(&hostsided::config::problem_lines(&path, &problems));
        }
        // A warning on stderr, as hostside-gateway's are (`allow_private`), behind the
        // program's name: stdout is the report alone, so a script that takes
        // it as such, or `>/dev/null`s it, cannot lose the line. The old key
        // names, then what the config has to say of itself (the named scopes no
        // grant uses, the control socket's uid).
        for line in old_names.iter().chain(cfg.check_config_warnings(&path).iter()) {
            eprintln!("hostsided: WARNING: {line}");
        }
        println!("config OK: {path}: {} client(s), {} runner(s)", cfg.clients.len(), cfg.runners.len());
        for (name, r) in &cfg.runners {
            println!("runner {name}: {}", r.socket.display());
        }
        if let Some(c) = &cfg.control {
            println!("control: {}", c.listen.path.display());
        }
        // The long calls every client may hold, and their sum.
        let each: Vec<String> = cfg
            .clients
            .iter()
            .map(|(n, a)| {
                if a.trusted {
                    // Its limits are on a line of their own below.
                    format!("{n} {} (trusted, runner {})", a.long_calls_max, cfg.runner(n))
                } else {
                    format!("{n} {} ({} MiB mem, {} MiB disk, {} workspaces, runner {})", a.long_calls_max, a.mem_mib_max, a.disk_mib_max, cfg.workspaces_max(n), cfg.runner(n))
                }
            })
            .collect();
        let sum: usize = cfg.clients.values().map(|a| a.long_calls_max).sum();
        println!("clients: {}; {sum} long calls in all", each.join(", "));
        // Which grants each client has (each that takes a named scope says
        // so), and that none reaches a sandbox unless a create names it or
        // the client's default set gives it.
        for (name, a) in &cfg.clients {
            if let Some(line) = a.grants_line(name) {
                println!("{line}");
            }
        }
        // Each trusted client's limits and where each comes from.
        for name in cfg.clients.keys() {
            if let Some(line) = cfg.trusted_line(name) {
                println!("{line}");
            }
        }
        println!("audit: kept {} days", cfg.audit.retention_days);
        println!("logs: a sandbox's console kept {} s after it ends", cfg.logs.retention_secs);
        return;
    }
    for line in &old_names {
        warn!("{line}");
    }
    #[cfg(target_os = "macos")]
    if let Err(e) = log_cap::start() {
        warn!(error = %e, "the log will not be cut as it grows");
    }
    // Caught from here: a HUP while the broker starts waits for the reload task, which acts on
    // it once the broker serves and its in-force file is written.
    let hups = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).expect("SIGHUP can be caught");
    let running = match hostsided::start(cfg).await {
        Ok(r) => r,
        Err(e) => fail(&e),
    };
    hostsided::reload::note_start(&running.app, &sha256);
    hostsided::reload::start(running.app.clone(), std::path::PathBuf::from(&path), sha256, hups).await;
    std::future::pending::<()>().await;
}

fn fail(msg: &str) -> ! {
    eprintln!("hostsided: {msg}");
    std::process::exit(1);
}
