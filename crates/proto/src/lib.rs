//! `hostside-proto`: the protocol between the host and the guest agent of
//! hostsided, as docs/engine.md defines it: [`frame`] (the frame) and
//! [`proto`] (the types, their JSON bodies, the refusal words).
//!
//! This is the one definition of it. The agent (`crates/agent`) speaks it
//! over its vsock, synchronously; the broker over the runner's `open`; the
//! runner takes only `hostside-frame` (the header codec, the type numbers, the
//! version: re-exported here as part of [`frame`] and [`proto`]), never this
//! crate, so it links no parser of a guest's bytes (docs/runner.md, H-8). Nothing here does I/O of
//! its own beyond `std::io`, and nothing here is async: the agent is a static
//! binary on std threads, so the async readers are the broker's and the
//! runner's own, over [`frame::head`] and [`frame::length`].

pub mod frame;
pub mod proto;
