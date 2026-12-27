//! hostside-runner: the runner of hostsided (docs/runner.md, *The runner*).
//! A root service that starts Firecracker guests through the jailer, owns
//! their workspace disks, enforces their deadlines, starts one proxy
//! process per guest (it links nothing of the proxy, nor any parser of a
//! guest's bytes: H-8), measures their usage, and serves the API on a Unix
//! socket to the broker alone (H-5). Nothing of a sandbox's content is ever
//! logged (G-9).
//!
//! Modules: [`config`] (the TOML and its checks), [`id`] (ids and names),
//! [`os`] (the system calls; [`linux`] what Linux alone has), [`cgroup`] (the subtree), [`jail`] and
//! [`vmconfig`] (what the jailer takes), [`agent`] (the ready probe and
//! `halt`), [`proxy`] (the proxy's process), [`console`] (the serial port),
//! [`kept`] (what a delete keeps: the console, for the broker's retention),
//! [`spawner`] (the one thread that forks), [`meta`] (the record),
//! [`launcher`] (what boots a guest, and the fake), [`firecracker`] (the real one; `helper` on a Mac), [`runtime`] (turns,
//! slots, deadlines, the end), [`error`] and [`api`] (the HTTP surface),
//! [`uids_lock`] (the ranges of uids, held from the start to the exit).

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
pub mod agent;
pub mod api;
pub mod cap;
#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod config;
pub mod console;
pub mod error;
#[cfg(target_os = "linux")]
pub mod firecracker;
#[cfg(target_os = "macos")]
pub mod helper;
pub mod id;
pub mod image;
pub mod jail;
pub mod kept;
pub mod launcher;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod os;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod meta;
pub mod proxy;
pub mod records;
pub mod reload;
pub mod runtime;
pub mod shared_image;
pub mod spawner;
pub mod uids_lock;
pub mod vmconfig;

pub use runtime::Runtime;
