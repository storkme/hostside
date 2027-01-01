//! What a create and a resume share: the call they are an attempt of, and what a boot is asked.

use super::{runner_grants, Ctx};
use crate::config::{ClientCfg, Config, Profile};
use crate::runner::{self, RunnerError};
use crate::{narrow, sandbox_limits};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// What one attempt of a create or resume reads of its call: made again for each attempt.
pub(super) struct Call<'a> {
    pub ctx: &'a Ctx,
    /// The config the attempt reads, the whole of it, read when the attempt begins: after the
    /// queue's wait, never before. Its admission confirms it under the database guard
    /// ([`Call::still_in_force`]).
    pub cfg: Arc<Config>,
    /// The call's place in the order of every queue.
    pub arrival: u64,
    /// It sent `wait_ms`: a refusal for room is not its answer yet.
    pub waiting: bool,
    /// The client's own capabilities the call carried (proposal 0013), taken out of its body by
    /// [`crate::rules::take_own`] before the first attempt and held in memory alone: carried to
    /// the runner, and written nowhere but the audit row's list of names (H-56).
    pub own_part: Option<&'a runner::OwnBody>,
    /// Set by `still_in_force` when a swap came between the attempt's start and its admission.
    pub swapped: AtomicBool,
}

impl Call<'_> {
    /// The client's settings in the attempt's config.
    pub fn a(&self) -> &ClientCfg {
        self.cfg.client(&self.ctx.client)
    }

    /// Called under the database guard, before the attempt writes anything: whether the config
    /// it has judged by is still the one in force. When it is not, the attempt is to begin
    /// again on the new one, whole (`swapped`), so that what it admits and what it books are
    /// of the version in force where its write is ordered.
    pub fn still_in_force(&self) -> bool {
        let same = Arc::ptr_eq(&self.cfg, &self.ctx.app.cfg());
        if !same {
            self.swapped.store(true, Ordering::SeqCst);
        }
        same
    }

    /// The attempt ended for a swap (`still_in_force`), not for its answer.
    pub fn was_swapped(&self) -> bool {
        self.swapped.load(Ordering::SeqCst)
    }

    /// The runner had no room, and the call waits for some.
    pub fn waits_for_room(&self, e: &RunnerError) -> bool {
        self.waiting && matches!(e, RunnerError::Refused { code, .. } if code == "limit")
    }
}

/// A session the runner is asked to boot: whose it is, and what it is granted.
pub(super) struct Boot<'a> {
    pub client: &'a str,
    pub sandbox: &'a str,
    pub session: &'a str,
    pub cap_enabled: bool,
    pub grants: &'a [String],
    pub scopes: &'a narrow::Scopes,
    pub limits: &'a sandbox_limits::Limits,
    pub own_granted: &'a [String],
    /// Asked for, and this runner said it keeps the records (HS-111).
    pub audit_connections: bool,
    pub own_part: Option<&'a runner::OwnBody>,
    /// The client's `share_base_image`, to a runner whose health said it can.
    pub share_base_image: bool,
    /// The client's `guest_cache_keep_mib`, to a runner whose health said it can.
    pub guest_cache_keep_mib: Option<u32>,
    /// The guest is killed first: the client's `killed_first` in this attempt's config, or
    /// the sandbox's own create asked. To a runner whose health said it can.
    pub killed_first: bool,
}

impl Boot<'_> {
    pub fn opts<'c>(&self, a: &'c ClientCfg) -> runner::GuestOpts<'c> {
        runner::GuestOpts {
            daemon_entrypoint: a.daemon_entrypoint.as_deref(),
            bundle: a.bundle.as_deref(),
            cap_enabled: self.cap_enabled,
            principal: self.cap_enabled.then(|| {
                let mut p = json!({
                    "client": self.client,
                    "sandbox": self.sandbox,
                    "session": self.session,
                });
                if a.trusted {
                    p["trusted"] = json!(true);
                }
                p
            }),
            grants: self.cap_enabled.then(|| runner_grants(a, self.grants, self.scopes, self.limits)),
            own_grants: self.own_granted.to_vec(),
            audit_connections: self.audit_connections,
            own: self.own_part.cloned(),
            share_base_image: self.share_base_image.then(|| crate::hex(&crate::sha256(self.client.as_bytes()))),
            guest_cache_keep_mib: self.guest_cache_keep_mib,
            killed_first: self.killed_first,
        }
    }
}

/// How a tainted sandbox booted on this network, with these grants, can reach out, in the words
/// of the call that booted it; `None` when it cannot.
pub(super) fn opened(a: &ClientCfg, profile: &Profile, grants: &[String], off_deny_all: &'static str, with_grants: &'static str) -> Option<&'static str> {
    if *profile != Profile::DenyAll {
        Some(off_deny_all)
    } else {
        a.has_egress_grant(grants).then_some(with_grants)
    }
}
