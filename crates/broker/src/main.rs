use sandbox_broker::config::Config;
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG: &str = "/etc/sandbox-broker/config.toml";

#[tokio::main]
async fn main() {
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
    const USAGE: &str = "usage: sandbox-broker [--config PATH] | sandbox-broker --check-config [PATH] | sandbox-broker audit [...] | sandbox-broker ps [...] | sandbox-broker control ls|revoke <sandbox>|stop <sandbox> [...]";
    // The admin commands (SPEC.md, *The audit*): the database read-only,
    // beside a running broker; their output is the terminal's alone.
    match args.first().map(String::as_str) {
        Some("audit") => {
            match sandbox_broker::admin::audit(&args[1..], sandbox_broker::now_ms()) {
                Ok(out) => print!("{out}"),
                Err(e) => fail(&e),
            }
            return;
        }
        Some("ps") => {
            match sandbox_broker::admin::ps(&args[1..], sandbox_broker::now_ms()).await {
                Ok(out) => print!("{out}"),
                Err(e) => fail(&e),
            }
            return;
        }
        // The operator's client, over the control socket (SPEC.md, *Control
        // socket*): not the database's, the broker's own listener.
        Some("control") => {
            match sandbox_broker::control::cli(&args[1..]).await {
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
        [] => DEFAULT_CONFIG.to_string(),
        [flag, p] if flag == "--config" && !check => p.clone(),
        [p] if !p.starts_with('-') => p.clone(),
        _ => fail(USAGE),
    };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    // Every problem, one per line, not the first alone.
    let cfg = Config::parse_all(&text).unwrap_or_else(|problems| fail(&sandbox_broker::config::problem_lines(&path, &problems)));
    if check {
        // Every listener's uid resolves as it would at start: a name that
        // does not would stop the start just the same. Nothing is bound, no
        // database opened, nothing dialled.
        let mut problems = Vec::new();
        for (name, a) in &cfg.agents {
            if let Err(e) = a.listen.uid.resolve() {
                problems.push(format!("agent {name}: {e}"));
            }
        }
        if let Some(c) = &cfg.control {
            if let Err(e) = c.listen.uid.resolve() {
                problems.push(format!("control: {e}"));
            }
        }
        if !problems.is_empty() {
            fail(&sandbox_broker::config::problem_lines(&path, &problems));
        }
        println!("config OK: {path}: {} agent(s), {} runner(s)", cfg.agents.len(), cfg.runners.len());
        for (name, r) in &cfg.runners {
            println!("runner {name}: {}", r.socket.display());
        }
        if let Some(c) = &cfg.control {
            println!("control: {}", c.listen.path.display());
        }
        // The long calls every agent may hold, and their sum.
        let each: Vec<String> = cfg
            .agents
            .iter()
            .map(|(n, a)| format!("{n} {} ({} MiB mem, {} MiB disk, {} workspaces, runner {})", a.long_calls_max, a.mem_mb_max, a.disk_mb_max, cfg.workspaces_max(n), cfg.runner(n)))
            .collect();
        let sum: usize = cfg.agents.values().map(|a| a.long_calls_max).sum();
        println!("agents: {}; {sum} long calls in all", each.join(", "));
        println!("audit: kept {} days", cfg.audit.retention_days);
        return;
    }
    if let Err(e) = sandbox_broker::start(cfg).await {
        fail(&e);
    }
    std::future::pending::<()>().await;
}

fn fail(msg: &str) -> ! {
    eprintln!("sandbox-broker: {msg}");
    std::process::exit(1);
}
