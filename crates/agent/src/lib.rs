//! Components shared by the guest agent and its helpers.
//!
//! The agent is a Linux program. The modules that read and write the bundle format alone
//! compile elsewhere too: the client's tests make bundles with them, on a Mac as well.

#[cfg(target_os = "linux")]
pub mod bundle_apply;
pub mod bundle_entry;
#[cfg(target_os = "linux")]
pub mod bundle_ns;
#[cfg(target_os = "linux")]
pub mod bundle_pack;
pub mod bundle_pax;
pub mod bundle_read;
#[cfg(target_os = "linux")]
pub mod bundle_unpack;
pub mod bundle_write;
