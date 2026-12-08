//! hostside-addr: the address rule, and the host's own prefixes it is judged
//! against (docs/runner.md, *The address rule*; proposal 0003, H-6).
//!
//! Two processes make connections on a guest's behalf: the proxy
//! (`hostside-proxy`, one per guest) and the capability gateway (`hostside-gateway`, which
//! holds credentials). Both judge every answer of a lookup here and connect
//! to a judged address itself. The rule is a crate of its own so that the
//! gateway links the rule and nothing of the proxy that parses a guest's
//! bytes (proposal 0005).
//!
//! The rule has **no switch** in any build.

mod address;
mod interfaces;

pub use address::{AddressReason, Prefix, judge, judge_lookup};
pub use interfaces::interface_prefixes;
