#![allow(clippy::result_large_err)] // `Failed` is the CLI's user-facing error: it carries the lines a caller reads, and boxing it would touch every `?`

//! hostside's client library: what the `hostside` command and any other front (an MCP server,
//! a consumer's code in Rust) share. The transport to the broker, the copy of files, the
//! sizes and durations, and the steps of an environment build.

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;

/// The line a call that may be waiting for room prints on stderr after 2 s (with `hostside: `).
pub const WAITING_FOR_ROOM: &str = "this call may be waiting for room; hostside status shows it";

pub mod display;
pub mod api;
pub mod cp;
pub mod ndjson;
pub mod units;
pub mod recipe;
pub mod preflight;
pub mod build;
pub mod git;
pub mod ssh;
