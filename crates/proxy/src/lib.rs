//! hostside-proxy: the checking SOCKS5 proxy, one process per guest, serving the
//! Unix socket Firecracker connects to for a guest's connections to host port
//! 1080 (`<uds_path>_1080`). docs/runner.md, *The proxy*, is its spec; the
//! binary (`src/main.rs`) is what the runner starts.
//!
//! A guest has no network device (proposal 0003, H-6): every connection it
//! makes comes here by name, the name is judged by the policy, every answer
//! of its lookup by the address rule (the `hostside-addr` crate), and the connection goes
//! to a judged address itself. The tunnel that follows is framed on the
//! guest's side (`tunnel`), as the guest's bridge frames it.
//!
//! Nothing of a sandbox's content is logged (G-9): words and counts, never
//! a name, an address or a byte. The names a guest asked for are counted
//! for the control channel's `counters` alone (`Counters::names`), which
//! the runner carries to the broker's private audit (ADR-0009). The address rule has **no switch** in any
//! build: the crate's own tests, alone, reach a local server past it
//! (`Proxy::bind_for_test`, `#[cfg(test)]`).
//!
//! The public API is what the runner codes against (`Policy`, `Rules`,
//! `Prefix`, `Proxy`, `Counters`, `NameCounters`, `interface_prefixes`); the control
//! protocol of the binary is in `src/main.rs`.

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
#[cfg(target_os = "macos")]
#[path = "../../dnssd.rs"]
mod dnssd;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz;
mod name;
mod proxy;
mod record;
mod refusal;
mod socks;
mod tls;
mod tunnel;
#[cfg(test)]
mod tests;

// The address rule is a crate of its own (`hostside-addr`), shared with the
// capability gateway; the runner and this crate's users find it here as before.
pub use hostside_addr::{AddressReason, Prefix, interface_prefixes, judge, judge_lookup};
pub use proxy::{CAP, Counters, NAMES_MAX, NameCounters, OTHERS, Policy, Proxy, Rules};
pub use record::Page;
pub use refusal::{REFUSAL_WORDS, Refusal};
pub use tls::TlsNameCheck;
