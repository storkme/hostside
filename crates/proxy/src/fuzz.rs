//! The proxy's readers of a guest's bytes, for the fuzz targets alone (`fuzz/`, which builds
//! with `--cfg fuzzing`): no other build has this module. Nothing here judges anything; each
//! function hands its bytes to the reader the proxy itself uses.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};

use crate::record::{Attempt, Store};
use crate::socks::{self, Step};
use crate::tls::{self, Verdict};
use crate::tunnel;
use crate::Refusal;

/// The name check's word on the first bytes of a tunnel: `None` while they are not whole.
pub fn verdict(first: &[u8], name: &str) -> Option<Result<(), Refusal>> {
    match tls::verdict(first, name) {
        Verdict::More => None,
        Verdict::Pass => Some(Ok(())),
        Verdict::Fail(word) => Some(Err(word)),
    }
}

/// How many more bytes the check asks for.
pub fn wanted(first: &[u8]) -> usize {
    tls::wanted(first)
}

/// A name as the proxy takes one.
pub fn normalise(asked: &[u8]) -> Option<String> {
    crate::name::normalise(asked)
}

/// The greeting and the request: the name and the port asked for, or a word.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(guest: &mut S) -> Result<(Vec<u8>, u16), &'static str> {
    let word = |step| match step {
        Step::Closed => "closed",
        Step::Refused(refusal) => refusal.word(),
        Step::Malformed => "malformed",
    };
    socks::greeting(guest).await.map_err(word)?;
    let request = socks::request(guest).await.map_err(word)?;
    Ok((request.name, request.port))
}

/// The guest's side of a tunnel to the outside; `enforce` is `None` for no name check.
pub async fn uplink(guest: UnixStream, outside: TcpStream, enforce: Option<bool>, name: &str) -> (&'static str, u64) {
    let first = enforce.map(|enforce| tunnel::First {
        enforce,
        name: name.to_string(),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(3600),
    });
    tunnel::uplink_alone(guest, outside, first).await
}

/// A session's connection records, and the attempts still open.
#[derive(Default)]
pub struct Records {
    store: Arc<Store>,
    open: Vec<Attempt>,
}

impl Records {
    pub fn open(&self) -> usize {
        self.open.len()
    }

    pub fn begin(&mut self) {
        self.open.push(Attempt::begin(Some(&self.store)));
    }

    pub fn asked(&mut self, i: usize, host: Option<String>, port: Option<u16>) {
        self.open[i].asked(host, port);
    }

    pub fn granted(&mut self, i: usize, host: &str, port: u16) {
        self.open[i].granted(host, port);
    }

    /// Ends the attempt, with this many bytes each way.
    pub fn end(&mut self, i: usize, outcome: &'static str, egress: u64, ingress: u64) {
        let attempt = self.open.swap_remove(i);
        if let Some(tally) = &attempt.tally {
            tally.egress.store(egress, std::sync::atomic::Ordering::Relaxed);
            tally.ingress.store(ingress, std::sync::atomic::Ordering::Relaxed);
        }
        attempt.end(outcome);
    }

    pub fn finalize(&self) {
        self.store.finalize();
    }

    pub fn next_page(&self) -> crate::Page {
        self.store.page()
    }
}
