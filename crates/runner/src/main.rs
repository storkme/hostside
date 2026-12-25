//! `hostside-runner`: the binary. `hostside-runner --check-config [PATH]` validates the
//! configuration and starts nothing; `hostside-runner [--config PATH]` is the
//! service (root; the path defaults to `/etc/hostside/runner.toml`).

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use hostside_runner::api;
use hostside_runner::config::Config;
#[cfg(target_os = "linux")]
use hostside_runner::firecracker::RealLauncher;
#[cfg(target_os = "macos")]
use hostside_runner::helper::HelperLauncher;
use hostside_runner::launcher::Launcher;
use hostside_runner::runtime::{Runtime, STOP_BOUND};

#[cfg(target_os = "macos")]
#[path = "../../log_cap.rs"]
mod log_cap;


fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `--version` is taken as the sole argument only, and answered before anything is looked for.
    if let [flag] = args.as_slice() {
        if hostside_runner::build_stamp::is_version_flag(flag) {
            println!("{}", hostside_runner::build_stamp::version_line("hostside-runner"));
            return;
        }
    }
    let mut given: Option<PathBuf> = None;
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check-config" => {
                check = true;
                if let Some(p) = args.get(i + 1) {
                    if !p.starts_with("--") {
                        given = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
            }
            "--config" => {
                given = Some(PathBuf::from(args.get(i + 1).unwrap_or_else(|| usage("--config needs a path"))));
                i += 1;
            }
            "--help" | "-h" => {
                println!("hostside-runner: the runner of hostsided (docs/runner.md)\n  hostside-runner [--config PATH]        the service, as root\n  hostside-runner --check-config [PATH]  validate and start nothing\n  hostside-runner --version              say the version and the commit, and nothing else (alone)");
                return;
            }
            other => usage(&format!("unknown argument {other:?}")),
        }
        i += 1;
    }
    let path = given.unwrap_or_else(|| PathBuf::from(hostside_runner::config::DEFAULT_PATH));
    let (cfg, report) = match Config::load_and_check(&path) {
        Ok(x) => x,
        Err(problems) => {
            for p in problems {
                eprintln!("hostside-runner: {p}");
            }
            std::process::exit(1);
        }
    };
    if check {
        println!("hostside-runner: {} is valid", path.display());
        for line in report {
            println!("  {line}");
        }
        return;
    }
    if !hostside_runner::os::is_root() {
        eprintln!("hostside-runner: the runner is root's work (the jailer, the jail's files, the proxy's uid): refusing to start as uid {}", unsafe { libc::getuid() });
        std::process::exit(1);
    }
    // Under systemd the log goes to journald and on to Loki, which keep its
    // bytes as they are: colour only when a person is at a terminal.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    // The locks on the runner's ranges of uids, before anything: no thread, no registration, no
    // reconcile of what a dead runner left, and no guest, before they are held (docs/cap.md, *One
    // runner at a time*). First the capability uids in the gateway's directory (nothing with
    // capabilities off), then every range in the host's one file. Refused with a line when another
    // runner holds a uid of them, or a file cannot be written. `--check-config` never comes here.
    match hostside_runner::uids_lock::take(&cfg) {
        // Never released by the program: a shutdown still has threads at work after `serve` has
        // returned, so the range is let go by the process's end and by nothing before it.
        Ok(lock) => std::mem::forget(lock),
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    }
    match hostside_runner::uids_lock::take_slots(&cfg) {
        Ok(locks) => std::mem::forget(locks),
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    }
    // After the lock, for it starts a thread. launchd never cuts the file that it gives as stderr.
    #[cfg(target_os = "macos")]
    if let Err(e) = log_cap::start() {
        tracing::warn!(error = %e, "the log will not be cut as it grows");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("hostside-runner").build().expect("the tokio runtime");
    runtime.block_on(serve(cfg));
    // Not waited for without end: a blocking task still at work would hold the exit past the
    // unit's stop timeout.
    runtime.shutdown_timeout(Duration::from_secs(2));
}

fn usage(msg: &str) -> ! {
    eprintln!("hostside-runner: {msg}\n  hostside-runner [--config PATH] | hostside-runner --check-config [PATH] | hostside-runner --version");
    std::process::exit(2);
}

async fn serve(cfg: Config) {
    let cfg = Arc::new(cfg);
    #[cfg(target_os = "linux")]
    let cg = match hostside_runner::cgroup::Cgroups::setup() {
        Ok(cg) => cg,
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
    let (spawner, _spawner_thread) = hostside_runner::spawner::Spawner::new();
    #[cfg(target_os = "macos")]
    let launcher: Arc<dyn Launcher> = Arc::new(HelperLauncher::new(cfg.clone(), spawner));
    #[cfg(target_os = "linux")]
    let launcher: Arc<dyn Launcher> = Arc::new(RealLauncher { cfg: cfg.clone(), cg, spawner });
    let rt = Runtime::new(cfg.clone(), launcher);
    rt.reconcile();
    // The kept consoles' times run out whether or not anything is deleted or read.
    {
        let rt = rt.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                rt.trim_kept();
            }
        });
    }
    let router = api::router(rt.clone());
    tracing::info!(version = hostside_runner::runtime::VERSION, state_dir = %cfg.state_dir.display(), "hostside-runner starts");
    for warning in cfg.warnings() {
        tracing::warn!("{warning}");
    }
    if !hostside_runner::os::hypervisor_present() {
        tracing::warn!("/dev/kvm is not a character device: no sandbox can start until it is (see docs/install.md section 1)");
    }
    // Caught from here only: a SIGTERM while the runner is still starting (the image's hash,
    // the reconciliation) ends it at once, by the signal's default.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM can be caught");
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).expect("SIGINT can be caught");
    let server = axum::serve(listener, router);
    // The server, and its listening socket with it, goes with this `select`: a new call is
    // refused at the connect, as when the runner is down.
    let signalled = tokio::select! {
        r = server => {
            tracing::error!("the API server ended: {r:?}");
            false
        }
        _ = term.recv() => {
            tracing::info!("SIGTERM: stopping, the running guests are ended first");
            true
        }
        _ = int.recv() => {
            tracing::info!("SIGINT: stopping, the running guests are ended first");
            true
        }
    };
    if signalled {
        tokio::select! {
            left = rt.stop_all(STOP_BOUND) => {
                if !left.is_empty() {
                    tracing::warn!(guests = ?left, bound_secs = STOP_BOUND.as_secs(), "guests not ended in time: they end with the runner");
                }
            }
            _ = term.recv() => tracing::warn!("a second signal: exiting with guests still ending"),
            _ = int.recv() => tracing::warn!("a second signal: exiting with guests still ending"),
        }
    }
    tracing::info!(refused = refused.load(Ordering::Relaxed), "hostside-runner stops");
}
