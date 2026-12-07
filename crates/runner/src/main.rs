//! `sb-runner`: the binary. `sb-runner --check-config [PATH]` validates the
//! configuration and starts nothing; `sb-runner [--config PATH]` is the
//! service (root; the path defaults to `/etc/sandbox-broker/runner.toml`).

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use sb_runner::api;
use sb_runner::config::Config;
use sb_runner::launcher::{Launcher, RealLauncher};
use sb_runner::runtime::Runtime;

const DEFAULT_PATH: &str = "/etc/sandbox-broker/runner.toml";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = PathBuf::from(DEFAULT_PATH);
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check-config" => {
                check = true;
                if let Some(p) = args.get(i + 1) {
                    if !p.starts_with("--") {
                        path = PathBuf::from(p);
                        i += 1;
                    }
                }
            }
            "--config" => {
                path = PathBuf::from(args.get(i + 1).unwrap_or_else(|| usage("--config needs a path")));
                i += 1;
            }
            "--help" | "-h" => {
                println!("sb-runner: the runner of sandbox-broker (docs/runner.md)\n  sb-runner [--config PATH]        the service, as root\n  sb-runner --check-config [PATH]  validate and start nothing");
                return;
            }
            other => usage(&format!("unknown argument {other:?}")),
        }
        i += 1;
    }
    let (cfg, report) = match Config::load_and_check(&path) {
        Ok(x) => x,
        Err(problems) => {
            for p in problems {
                eprintln!("sb-runner: {p}");
            }
            std::process::exit(1);
        }
    };
    if check {
        println!("sb-runner: {} is valid", path.display());
        for line in report {
            println!("  {line}");
        }
        return;
    }
    if !sb_runner::linux::is_root() {
        eprintln!("sb-runner: the runner is root's work (the jailer, the jail's files, the proxy's uid): refusing to start as uid {}", unsafe { libc::getuid() });
        std::process::exit(1);
    }
    // Under systemd the log goes to journald and on to Loki, which keep its
    // bytes as they are: colour only when a person is at a terminal.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("sb-runner").build().expect("the tokio runtime");
    runtime.block_on(serve(cfg));
}

fn usage(msg: &str) -> ! {
    eprintln!("sb-runner: {msg}\n  sb-runner [--config PATH] | sb-runner --check-config [PATH]");
    std::process::exit(2);
}

async fn serve(cfg: Config) {
    let cfg = Arc::new(cfg);
    let cg = match sb_runner::cgroup::Cgroups::setup() {
        Ok(cg) => Some(cg),
        Err(e) => {
            tracing::error!(error = %e, "the cgroup subtree could not be made");
            std::process::exit(1);
        }
    };
    let listener = match api::bind(&cfg).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "the API socket could not be bound");
            std::process::exit(1);
        }
    };
    let refused = listener.refused.clone();
    let (spawner, _spawner_thread) = sb_runner::spawner::Spawner::new();
    let launcher: Arc<dyn Launcher> = Arc::new(RealLauncher { cfg: cfg.clone(), cg: cg.clone().expect("cgroups"), spawner });
    let rt = Runtime::new(cfg.clone(), launcher, cg);
    rt.reconcile();
    let router = api::router(rt.clone());
    tracing::info!(version = sb_runner::runtime::VERSION, state_dir = %cfg.state_dir.display(), "sb-runner starts");
    for warning in cfg.warnings() {
        tracing::warn!("{warning}");
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM can be caught");
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).expect("SIGINT can be caught");
    let server = axum::serve(listener, router);
    tokio::select! {
        r = server => tracing::error!("the API server ended: {r:?}"),
        _ = term.recv() => tracing::info!("SIGTERM: stopping (the guests end with the runner's cgroup)"),
        _ = int.recv() => tracing::info!("SIGINT: stopping"),
    }
    tracing::info!(refused = refused.load(Ordering::Relaxed), "sb-runner stops");
}
