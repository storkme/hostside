//! `hostside git push` and `hostside git fetch`: a sandbox's repository at
//! `/work/sandbox` used as a git remote (HS-126). The contract is docs/cli.md's
//! section for the two commands.
//!
//! - `local`: the local repository, and git run there without the caller's
//!   configuration or hooks.
//! - `bundle`, `land`: a fetched bundle checked and landed as a branch.
//! - `sandbox`: git and files in the sandbox, behind a trait.
//! - `refspec`: git's refspecs, parsed and checked.
//! - `push`, `fetch`: the two commands.

pub mod bundle;
pub mod fetch;
pub mod land;
pub mod local;
pub mod push;
pub mod refspec;
pub mod sandbox;
