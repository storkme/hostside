//! hostside's client library: what the `hostside` command and any other front (an MCP server,
//! a consumer's code in Rust) share. The transport to the broker, the copy of files, the
//! sizes and durations, and the steps of an environment build.

pub mod api;
pub mod cp;
pub mod ndjson;
pub mod units;
pub mod recipe;
pub mod preflight;
pub mod build;
