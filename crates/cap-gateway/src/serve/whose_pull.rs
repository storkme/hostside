//! Whose pull request a call names (`R-22`, `crate::pull`): the one question the gateway asks of
//! an upstream on its own account, as a step of a call (`super::call`).

use std::time::Instant;

use hyper::Method;
use tokio::sync::watch;

use super::Gateway;
use crate::backend::Refusal;
use crate::net::Net;
use crate::plan::{self, Plan};
use crate::pull::{self, Pull};

/// Forgets what is remembered of a pull request when a lookup for it ends in
/// anything but "its own", including its future being dropped.
struct ForgetUnlessLearned<'a> {
    gw: &'a Gateway,
    pull: &'a pull::Pull,
    ticket: pull::Ticket,
    armed: bool,
}

impl Drop for ForgetUnlessLearned<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.gw.pulls.forget_at(self.pull, self.ticket);
        }
    }
}

/// Step 9. Whose pull request a call names, where its capability asks.
///
/// The question is part of the call and no call of its own: it has no row in
/// the audit and no count but the call's, and if it ends the call, the
/// call's own row says so (`refused:scope` for a pull request that is not
/// the caller's).
///
/// The head branch is a fact, asked once an hour for a read; a call that
/// writes always asks, and what it learns replaces what was remembered
/// (or is forgotten, if the pull request is no longer the repository's
/// own). Whether it is this caller's is judged every time, against this
/// grant's own prefix. A pull request another grant was admitted to is
/// not thereby this one's.
pub(super) async fn pull_admitted(gw: &Gateway, net: &Net, planned: &Plan, pull: &Pull, method: &Method, cancel: &mut watch::Receiver<bool>) -> Result<(), Refusal> {
    let writes = method != Method::GET && method != Method::HEAD;
    let remembered = if writes { None } else { gw.pulls.head(pull, Instant::now()) };
    let head = match remembered {
        Some(head) => head,
        None => {
            // The lookup that started last wins (`Memo`). Unless it ends in "its
            // own", whatever way it ends (not its own, unreadable, failed, timed
            // out, revoked: the guard is dropped with this future), what was
            // remembered of the pull request is forgotten.
            let ticket = gw.pulls.begin(Instant::now());
            let mut guard = ForgetUnlessLearned { gw, pull, ticket, armed: true };
            let head = plan::pull_head(net, planned, cancel).await?.ok_or(plan::NOT_OWN)?;
            gw.pulls.learn(pull, &head, ticket);
            guard.armed = false;
            head
        }
    };
    if !pull.admits(&head) {
        return Err(plan::NOT_OWN);
    }
    Ok(())
}
