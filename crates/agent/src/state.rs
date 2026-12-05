//! What every operation shares: the configuration, the workspace as the
//! agent has it, and the counter that names an upload's staging files.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::sync::RwLock;

use crate::cmd::Registry;
use crate::cmdline::Config;

/// The workspace, as the boot left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// Mounted read-write at `/work`: everything is offered.
    Rw,
    /// Mounted read-only (`e2fsck` could not repair it whole): commands
    /// run, uploads are refused.
    Ro,
    /// Not mounted: commands run on the image alone; files are refused.
    None,
}

impl Work {
    pub fn as_str(self) -> &'static str {
        match self {
            Work::Rw => "rw",
            Work::Ro => "ro",
            Work::None => "none",
        }
    }
}

pub struct State {
    pub cfg: Config,
    work: RwLock<Work>,
    counter: AtomicU32,
    /// When the agent started, for `pong`'s uptime.
    pub boot: std::time::Instant,
    /// The boot's length: the agent's start to the listener's readiness.
    pub boot_ms: u128,
    /// The detached commands the agent has: this boot's and the last boot's.
    pub cmds: Arc<Registry>,
}

impl State {
    pub fn new(cfg: Config, work: Work, boot: std::time::Instant, boot_ms: u128) -> State {
        State { cfg, work: RwLock::new(work), counter: AtomicU32::new(0), boot, boot_ms, cmds: Registry::new() }
    }

    pub fn uptime_ms(&self) -> u128 {
        self.boot.elapsed().as_millis()
    }

    pub fn work(&self) -> Work {
        *self.work.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn bridge_url(&self) -> Option<String> {
        self.cfg.bridge.map(|a: SocketAddr| a.to_string())
    }

    pub fn cap_sock(&self) -> Option<&'static str> {
        self.cfg.cap_port.map(|_| crate::cap::CAP_SOCK)
    }

    /// The next name for a staging file: `.sb/stage/<n>`.
    pub fn next_stage(&self) -> u32 {
        self.counter.fetch_add(1, Ordering::SeqCst)
    }
}
