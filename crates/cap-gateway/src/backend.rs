//! One exchange with what is behind a capability, and the `backend` kind's
//! own rules: a call goes to a tool listening on a Unix socket of this host
//! (docs/cap.md, *Writing a tool*; proposal 0005, `R-18b`).
//!
//! The gateway has judged who is calling and what they may ask before any
//! of this runs. Here the call is rebuilt for the tool: the path from the
//! pieces that passed, the caller's own headers minus everything that claims
//! an identity or steers a connection, and the principal stamped on in
//! `Capability-*` headers that only the gateway can set (a guest's are
//! stripped by its front, and refused here if one arrives). The tool trusts
//! those headers because its socket admits the gateway's uid alone (`A-16`).
//!
//! No credential is attached: a tool holds its own.

use std::path::Path;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::outbound::BoxIo;
use crate::table::cancelled;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a call that was admitted did not reach an answer: the word it is
/// counted under, the status the caller gets, and what it is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub word: &'static str,
    pub status: StatusCode,
    /// Plain ASCII, one sentence or two. Built from the gateway's own words, the grant's own
    /// settings, and at most a capability name the caller asked for, or a query key it sent,
    /// when that is a plain name (`serve::not_granted`, `plan::query_refusal`: one rule,
    /// `path::plain_name`): never from any other byte the caller sent, and never a value.
    pub message: std::borrow::Cow<'static, str>,
}

pub const REVOKED: Refusal = Refusal { word: "revoked", status: StatusCode::FORBIDDEN, message: std::borrow::Cow::Borrowed("the grant was withdrawn while the call was in flight") };
pub const UPSTREAM_ERROR: Refusal = Refusal { word: "upstream_error", status: StatusCode::BAD_GATEWAY, message: std::borrow::Cow::Borrowed("the tool behind this capability failed") };
/// A capability's key could not be used: the GitHub App token that stands for it could not
/// be minted or signed, whichever way that failed (the code host refusing the ask, an
/// answer that cannot be read, a key that cannot sign). The way it failed is the gateway's
/// log's alone; the caller learns the word and this sentence, and only the key's holder
/// can mend it.
pub const KEY_FAILED: Refusal = Refusal { word: "key_failed", status: StatusCode::BAD_GATEWAY, message: std::borrow::Cow::Borrowed("the key behind this capability could not be used; whoever holds the key must fix it, and retrying will not help") };
pub const UPSTREAM_TIMEOUT: Refusal = Refusal { word: "upstream_timeout", status: StatusCode::GATEWAY_TIMEOUT, message: std::borrow::Cow::Borrowed("the tool behind this capability did not answer in time") };
pub const TOO_LARGE: Refusal = Refusal { word: "too_large", status: StatusCode::PAYLOAD_TOO_LARGE, message: std::borrow::Cow::Borrowed("the request body is over this capability's limit") };
pub const ANSWER_TOO_LARGE: Refusal = Refusal { word: "too_large", status: StatusCode::BAD_GATEWAY, message: std::borrow::Cow::Borrowed("the tool's answer is over this capability's limit") };

/// The connection task of one upstream exchange, ended with whoever holds this.
pub struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A caller's request body on its way to a tool: counted, and cut at the limit.
struct Limited {
    inner: Incoming,
    left: u64,
    sent: Arc<AtomicU64>,
    exceeded: Arc<AtomicBool>,
}

impl Body for Limited {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            match std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                None => return Poll::Ready(None),
                Some(Err(e)) => return Poll::Ready(Some(Err(e.into()))),
                Some(Ok(frame)) => {
                    // Trailers are not carried.
                    let Ok(data) = frame.into_data() else { continue };
                    if data.len() as u64 > self.left {
                        self.exceeded.store(true, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("request body over the limit".into())));
                    }
                    self.left -= data.len() as u64;
                    self.sent.fetch_add(data.len() as u64, Ordering::Relaxed);
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Whether a header's name claims to be the gateway's: `Capability-…`, with
/// `_` read as `-` (some stacks fold the two).
pub fn is_capability_header(name: &HeaderName) -> bool {
    let s = name.as_str();
    s.len() >= 11 && s.as_bytes()[..10].eq_ignore_ascii_case(b"capability") && matches!(s.as_bytes()[10], b'-' | b'_')
}

/// Whether a caller's header name has `capability` in it, in any position and with any
/// separator (ASCII case-insensitive): `Capability.Client`, `Capability2-Client` and
/// `X-Capability-Client` as much as `Capability-Client`. A tool whose stack folds `.` or
/// reads a prefix could take such a header for the gateway's own. Not passed to a tool.
pub fn names_capability(name: &HeaderName) -> bool {
    str_names_capability(name.as_str())
}

/// `names_capability` over a name still in text, as a config's `allow_headers`
/// holds it: the one rule for what a header may not be called.
pub fn str_names_capability(name: &str) -> bool {
    name.to_ascii_lowercase().contains("capability")
}

/// The headers `Connection` names, which go no further than one hop.
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for v in headers.get_all(CONNECTION) {
        if let Ok(s) = v.to_str() {
            out.extend(s.split(',').map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()));
        }
    }
    out
}

const HOP_BY_HOP: [&str; 8] = ["connection", "keep-alive", "te", "trailer", "upgrade", "transfer-encoding", "proxy-connection", "proxy-authenticate"];

/// A caller's header that does not go on to a tool: anything hop-by-hop,
/// anything that names a credential, a host or where the call came from,
/// anything that frames the body (the gateway writes the one
/// `Content-Length` a tool sees), and anything that claims to be the
/// gateway's or has `capability` in its name at all.
fn stripped_from_request(name: &HeaderName, tokens: &[String]) -> bool {
    let s = name.as_str();
    HOP_BY_HOP.contains(&s)
        || matches!(s, "authorization" | "host" | "cookie" | "forwarded" | "expect" | "content-length")
        || s.starts_with("proxy-")
        || s.starts_with("x-forwarded-")
        // A method override would let a tool's middleware run a method the
        // capability does not list; a rerouting header, a path or host it
        // does not name.
        || s.starts_with("x-http-method")
        || s == "x-method-override"
        || crate::config::REROUTING.contains(&s)
        || names_capability(name)
        || tokens.iter().any(|t| t == s)
}

/// A tool's header that does not go back to the caller: the hop-by-hop ones,
/// cookies, anything that names a capability, and the two that carry a
/// credential (`authorization`, `proxy-authorization`), which a tool that echoes
/// the request's headers would otherwise hand to the guest.
fn stripped_from_response(name: &HeaderName, tokens: &[String]) -> bool {
    let s = name.as_str();
    HOP_BY_HOP.contains(&s) || matches!(s, "set-cookie" | "set-cookie2" | "authorization" | "proxy-authorization")
        || names_capability(name)
        || tokens.iter().any(|t| t == s)
}

/// The response headers a caller is sent: the tool's, minus the above, and
/// minus the header the gateway's own credential went out under (`credential`),
/// whatever its name: an upstream that echoes its request would hand it back.
///
/// `Transfer-Encoding` is hop-by-hop and never goes on: the gateway writes
/// the framing of the body it relays. A `Content-Length` that came beside one
/// is not the length of that body as the gateway read it (chunks: the client
/// takes the encoding over the length), so it goes with the encoding: sent on
/// alone it would have the caller's client cut the body to it, a short answer
/// that reads as whole (`SEC-BOUND-03`). Such an answer is refused before it
/// gets here ([`crate::outbound::close_delimited`]); this is the second lock.
pub fn response_headers(from: &HeaderMap, credential: Option<&HeaderName>) -> HeaderMap {
    let tokens = connection_tokens(from);
    let was_encoded = from.contains_key(TRANSFER_ENCODING);
    let mut out = HeaderMap::with_capacity(from.len());
    for (name, value) in from {
        if stripped_from_response(name, &tokens) || credential == Some(name) || (was_encoded && name == CONTENT_LENGTH) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// What a relayed head counts toward its answer's `response_max_bytes`: the
/// bytes of each header's name and value. (The status line and the framing
/// the gateway writes itself are a few dozen bytes, and are not counted.)
pub fn head_bytes(headers: &HeaderMap) -> u64 {
    headers.iter().map(|(name, value)| (name.as_str().len() + value.len()) as u64).sum()
}

/// A tool's answer, its head read and its body still to come.
pub struct Forwarded {
    pub response: Response<Incoming>,
    pub conn: AbortOnDrop,
}

pub type ReqBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

/// A caller's request body of a declared length, passed on as it arrives:
/// counted, and cut if it runs past the limit.
pub fn limited(inner: Incoming, limit: u64, sent: Arc<AtomicU64>, exceeded: Arc<AtomicBool>) -> ReqBody {
    use http_body_util::BodyExt;
    Limited { inner, left: limit, sent, exceeded }.boxed()
}

/// One call as it leaves the gateway.
pub struct Outgoing {
    pub method: Method,
    /// Every header that goes on but `Host` and `Content-Length`, which
    /// are written here: built by the capability's kind, never the
    /// caller's as they came.
    pub headers: HeaderMap,
    pub host: HeaderValue,
    pub body: ReqBody,
    /// The body's length, known before a byte is sent: the gateway writes
    /// the one `Content-Length` an upstream sees, and no caller's.
    pub length: u64,
    /// What is asked for, built from pieces already judged.
    pub path_and_query: String,
    /// Set by [`limited`] if the body ran past its limit.
    pub exceeded: Arc<AtomicBool>,
}

/// What a tool is sent of a caller's headers: all of them but the ones
/// that claim an identity, steer a connection or frame a body; and then
/// the gateway's own stamps, which say who is calling.
pub fn tool_headers(caller: &HeaderMap, stamps: &[(&'static str, String)]) -> Result<HeaderMap, Refusal> {
    let tokens = connection_tokens(caller);
    let mut headers = HeaderMap::with_capacity(caller.len() + stamps.len());
    for (name, value) in caller {
        if !stripped_from_request(name, &tokens) {
            headers.append(name.clone(), value.clone());
        }
    }
    for (name, value) in stamps {
        let value = HeaderValue::from_str(value).map_err(|_| UPSTREAM_ERROR)?;
        headers.insert(HeaderName::from_static(name), value);
    }
    Ok(headers)
}

/// Connects to a tool's socket.
pub async fn connect_unix(socket: &Path, cancel: &mut watch::Receiver<bool>) -> Result<BoxIo, Refusal> {
    tokio::select! {
        biased;
        _ = cancelled(cancel) => Err(REVOKED),
        r = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(socket)) => match r {
            Ok(Ok(s)) => Ok(Box::new(s)),
            Ok(Err(_)) => Err(UPSTREAM_ERROR),
            Err(_) => Err(UPSTREAM_TIMEOUT),
        },
    }
}

/// Open a client's directory without following a link, and pin it while
/// connecting. The descriptor path avoids following a replacement made
/// between the directory check and connect. Nothing is sent before peer_cred.
pub async fn connect_own_unix(dir: &Path, gateway_uid: u32, socket: &Path, capability: &str, client: &str, sandbox: &str, cancel: &mut watch::Receiver<bool>) -> Result<BoxIo, Refusal> {
    let unavailable = || {
        tracing::warn!(%capability, %client, %sandbox, "own socket unavailable");
        UPSTREAM_ERROR
    };
    let pinned = crate::own::open_client_dir(dir, gateway_uid).map_err(|_| unavailable())?;
    let md = pinned.metadata().map_err(|_| unavailable())?;
    let (path, _socket_fd) = own_socket(&pinned, socket).map_err(|_| unavailable())?.ok_or_else(unavailable)?;
    let stream = tokio::select! {
        biased;
        _ = cancelled(cancel) => return Err(REVOKED),
        r = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&path)) => match r {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => return Err(unavailable()),
            Err(_) => {
                tracing::warn!(%capability, %client, %sandbox, "own socket connection timed out");
                return Err(UPSTREAM_TIMEOUT);
            }
        },
    };
    let peer = stream.peer_cred().map_err(|_| unavailable())?;
    if !same_uid(md.uid(), peer.uid()) {
        tracing::warn!(%capability, %client, %sandbox, directory_uid = md.uid(), peer_uid = peer.uid(), "own socket peer uid mismatch");
        return Err(UPSTREAM_ERROR);
    }
    Ok(Box::new(stream))
}

/// The name to connect to for `socket` in the pinned directory, and what must stay open while
/// it is used; None if a link or anything else but a socket is there.
#[cfg(target_os = "linux")]
fn own_socket(pinned: &std::fs::File, socket: &Path) -> std::io::Result<Option<(std::path::PathBuf, std::os::fd::OwnedFd)>> {
    let socket_fd = rustix::fs::openat(pinned, socket, rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty())?;
    let stat = rustix::fs::fstat(&socket_fd)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Socket { return Ok(None); }
    Ok(Some((std::path::PathBuf::from(format!("/proc/self/fd/{}", socket_fd.as_raw_fd())), socket_fd)))
}

/// macOS cannot open a socket's file, so it cannot pin one: the name is the pinned directory's
/// own path and the socket's. The client may put a link there after the look. The connection it
/// gets that way is closed unwritten, since the peer must have the directory's uid; what is lost
/// against Linux is that a socket of somebody else's sees a connection come and go.
#[cfg(not(target_os = "linux"))]
fn own_socket(pinned: &std::fs::File, socket: &Path) -> std::io::Result<Option<(std::path::PathBuf, ())>> {
    let stat = rustix::fs::statat(pinned, socket, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Socket { return Ok(None); }
    Ok(Some((crate::config::path_of(pinned)?.join(socket), ())))
}

fn same_uid(directory_uid: u32, peer_uid: u32) -> bool {
    directory_uid == peer_uid
}

/// Sends one call on a connection made for it and waits for the response's
/// head. One connection carries one exchange.
pub async fn exchange(io: BoxIo, head_timeout: Duration, call: Outgoing, cancel: &mut watch::Receiver<bool>) -> Result<Forwarded, Refusal> {
    let (mut sender, conn) = tokio::select! {
        biased;
        _ = cancelled(cancel) => return Err(REVOKED),
        r = tokio::time::timeout(CONNECT_TIMEOUT, hyper::client::conn::http1::handshake(TokioIo::new(io))) => match r {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) => return Err(UPSTREAM_ERROR),
            Err(_) => return Err(UPSTREAM_TIMEOUT),
        },
    };
    let conn = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let is_head = call.method == Method::HEAD;
    let mut headers = call.headers;
    headers.insert(HOST, call.host);
    headers.remove(TRANSFER_ENCODING);
    if call.length > 0 || matches!(call.method, Method::POST | Method::PUT | Method::PATCH) {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(call.length));
    } else {
        headers.remove(CONTENT_LENGTH);
    }
    let mut out = Request::new(call.body);
    *out.method_mut() = call.method;
    *out.uri_mut() = call.path_and_query.parse().map_err(|_| UPSTREAM_ERROR)?;
    *out.version_mut() = Version::HTTP_11;
    *out.headers_mut() = headers;

    let response = tokio::select! {
        biased;
        _ = cancelled(cancel) => return Err(REVOKED),
        r = tokio::time::timeout(head_timeout, sender.send_request(out)) => match r {
            Err(_) => return Err(UPSTREAM_TIMEOUT),
            Ok(Err(_)) if call.exceeded.load(Ordering::SeqCst) => return Err(TOO_LARGE),
            Ok(Err(_)) => return Err(UPSTREAM_ERROR),
            Ok(Ok(r)) => r,
        },
    };
    // An answer the gateway could not frame for its caller is no answer: a
    // 1.0 or close-delimited body ends when the connection does, so one cut
    // short would read as whole. And nothing here is ever upgraded.
    if response.version() != Version::HTTP_11 || response.status().is_informational() || crate::outbound::close_delimited(response.status(), response.headers(), is_head) {
        return Err(UPSTREAM_ERROR);
    }
    Ok(Forwarded { response, conn })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_socket_requires_the_directory_owners_uid() {
        assert!(same_uid(1000, 1000));
        assert!(!same_uid(1000, 1001));
        assert!(!same_uid(0, 1000));
    }

    fn name(s: &str) -> HeaderName {
        HeaderName::from_bytes(s.as_bytes()).unwrap()
    }

    #[test]
    fn a_claim_to_be_the_gateway_is_seen_in_either_spelling() {
        for yes in ["capability-client", "Capability-Agent", "Capability-Sandbox", "capability_scope", "CAPABILITY_X", "capability-"] {
            assert!(is_capability_header(&name(yes)), "{yes}");
        }
        for no in ["capability", "capabilityclient", "x-capability-client", "capabilities-client", "cap-client"] {
            assert!(!is_capability_header(&name(no)), "{no}");
        }
    }

    #[test]
    fn what_goes_on_and_what_does_not() {
        let tokens = vec!["x-hop".to_string()];
        for gone in [
            "authorization", "host", "cookie", "forwarded", "expect", "connection", "keep-alive", "te", "trailer", "upgrade",
            "transfer-encoding", "proxy-authorization", "proxy-connection", "proxy-anything", "x-forwarded-for", "x-forwarded-host",
            "capability-client", "capability-agent", "capability_sandbox", "x-hop",
            // Any name with the word in it, whatever stands around or between.
            "capability.client", "capability.sandbox", "capability2-client", "x-capability-client", "x-capability", "my-capability", "CAPABILITY", "xcapabilityx",
            "x-http-method-override", "x-http-method", "x-method-override",
            "x-original-url", "x-rewrite-url", "x-override-url", "x-original-host", "x-host", "x-forwarded", "via",
        ] {
            assert!(stripped_from_request(&name(gone), &tokens), "{gone}");
        }
        assert!(stripped_from_request(&name("content-length"), &tokens), "the gateway writes its own");
        assert!(!stripped_from_request(&name("capabilities-client"), &tokens), "only the word itself");
        for kept in ["content-type", "accept", "user-agent", "x-request-id", "if-none-match"] {
            assert!(!stripped_from_request(&name(kept), &tokens), "{kept}");
        }
        for gone in ["set-cookie", "set-cookie2", "connection", "transfer-encoding", "capability-refusal", "capability_client", "capability.refusal", "x-capability-refusal", "x-hop", "authorization", "proxy-authorization"] {
            assert!(stripped_from_response(&name(gone), &tokens), "{gone}");
        }
        for kept in ["content-type", "content-length", "etag", "www-authenticate", "retry-after"] {
            assert!(!stripped_from_response(&name(kept), &tokens), "{kept}");
        }
    }

    #[test]
    fn an_echoed_credential_does_not_go_back_to_the_caller() {
        let mut from = HeaderMap::new();
        from.insert("authorization", "Bearer secret".parse().unwrap());
        from.insert("proxy-authorization", "Basic secret".parse().unwrap());
        from.insert("content-type", "application/json".parse().unwrap());
        from.insert("x-api-key", "secret".parse().unwrap());
        let out = response_headers(&from, None);
        assert!(!out.contains_key("authorization") && !out.contains_key("proxy-authorization"));
        assert_eq!(out["content-type"], "application/json");
        assert!(out.contains_key("x-api-key"), "no credential header named: kept");
        let out = response_headers(&from, Some(&name("x-api-key")));
        assert!(!out.contains_key("x-api-key"), "the credential's own header, whatever its name");
        assert_eq!(out["content-type"], "application/json");
    }

    #[test]
    fn a_length_beside_an_encoding_does_not_go_back_to_the_caller() {
        let mut from = HeaderMap::new();
        from.insert("transfer-encoding", "chunked".parse().unwrap());
        from.insert("content-length", "2".parse().unwrap());
        from.insert("content-type", "text/plain".parse().unwrap());
        let out = response_headers(&from, None);
        // The gateway read the body as chunks; the length is not its, and sent on alone it would have
        // the caller's client cut the body to it (`SEC-BOUND-03`). The encoding is hop-by-hop.
        assert!(!out.contains_key("transfer-encoding") && !out.contains_key("content-length"), "{out:?}");
        assert_eq!(out["content-type"], "text/plain");
        // A length on its own is the body's, and goes on; a bodiless one does too, with nothing to cut.
        from.remove("transfer-encoding");
        assert_eq!(response_headers(&from, None)["content-length"], "2");
    }
}
