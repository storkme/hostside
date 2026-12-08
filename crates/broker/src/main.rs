use hostsided::config::Config;
use tracing::warn;
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;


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
    const USAGE: &str = "usage: hostsided [--config PATH] | hostsided --check-config [PATH] | hostsided audit [...] | hostsided ps [...] | hostsided control ls|revoke <sandbox>|stop <sandbox> [...]";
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
        [] => {
            let (path, warn) = hostsided::compat_hs36::default_config();
            if let Some(w) = warn {
                eprintln!("hostsided: WARNING: {w}");
            }
            path
        }
        [flag, p] if flag == "--config" && !check => p.clone(),
        [p] if !p.starts_with('-') => p.clone(),
        _ => fail(USAGE),
    };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    // Every problem, one per line, not the first alone.
    let cfg = Config::parse_all(&text).unwrap_or_else(|problems| fail(&hostsided::config::problem_lines(&path, &problems)));
    // An old key name (the renames of 2026-12-06) is taken, and said once:
    // here (a warning on stderr), and in the log at the start below.
    let mut old_names = cfg.old_name_lines(&path);
    // compat(HS-36): an old path or user name in the config.
    old_names.extend(hostsided::compat_hs36::old_names_in(&path, &text));
    // A named scope no grant uses is a warning of `--check-config`'s alone:
    // nothing is wrong, and a start has no use for the line.
    let unused_scopes = cfg.unused_scope_lines(&path);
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
        // The control socket on an agent's uid (HS-38): refused unless
        // `share_agent_uid` allows it, and then said.
        problems.extend(cfg.control_uid_problem());
        if !problems.is_empty() {
            fail(&hostsided::config::problem_lines(&path, &problems));
        }
        // A warning on stderr, as hostside-gateway's are (`allow_private`), behind the
        // program's name: stdout is the report alone, so a script that takes
        // it as such, or `>/dev/null`s it, cannot lose the line. The old key
        // names, then the named scopes no grant uses.
        for line in old_names.iter().chain(unused_scopes.iter()) {
            eprintln!("hostsided: WARNING: {line}");
        }
        if let (Some(uid), names) = cfg.agents_on_control_uid() {
            if !names.is_empty() {
                eprintln!(
                    "hostsided: WARNING: {path}: control: uid {uid} is also the uid of agent {} (share_agent_uid = true)",
                    names.join(", ")
                );
            } else if cfg.control.as_ref().is_some_and(|c| c.share_agent_uid) {
                // A key left from a shared machine would let a later agent on
                // the control's uid through without a refusal: say it is unused.
                eprintln!(
                    "hostsided: WARNING: {path}: control: share_agent_uid = true, but no agent has uid {uid}: the key is not needed"
                );
            }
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
            .map(|(n, a)| format!("{n} {} ({} MiB mem, {} MiB disk, {} workspaces, runner {})", a.long_calls_max, a.mem_mib_max, a.disk_mib_max, cfg.workspaces_max(n), cfg.runner(n)))
            .collect();
        let sum: usize = cfg.agents.values().map(|a| a.long_calls_max).sum();
        println!("agents: {}; {sum} long calls in all", each.join(", "));
        // Which grants each agent has (each that takes a named scope says
        // so), and that none reaches a sandbox unless a create names it or
        // the agent's default set gives it.
        for (name, a) in &cfg.agents {
            if let Some(line) = a.grants_line(name) {
                println!("{line}");
            }
        }
        println!("audit: kept {} days", cfg.audit.retention_days);
        return;
    }
    for line in &old_names {
        warn!("{line}");
    }
    if let Err(e) = hostsided::start(cfg).await {
        fail(&e);
    }
    std::future::pending::<()>().await;
}

fn fail(msg: &str) -> ! {
    eprintln!("hostsided: {msg}");
    std::process::exit(1);
}
