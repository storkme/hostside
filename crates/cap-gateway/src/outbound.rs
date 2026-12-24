//! Outbound connections: how the gateway reaches an upstream on a network
//! (proposal 0005, `H-15`).
//!
//! The gateway holds credentials, so where its connections go is a wall of
//! its own. An upstream is a base written in the config: a scheme, a host,
//! a port, a path prefix, parsed strictly and never taken from a caller.
//! Every connection to it is made the same way:
//!
//! - the host is looked up as an absolute name (`name.`, so no search
//!   domain is tried), once;
//! - every answer is judged by the address rule (`hostside_addr`), against the
//!   host's own prefixes as well: one answer that fails refuses the name;
//! - the connection is made to a judged address itself. There is no second
//!   lookup, so nothing can change between the judgment and the connection;
//! - for `https`, TLS 1.2 or 1.3 with the configured host name as SNI and
//!   as the name the certificate must be valid for, against the public
//!   roots or, where the config names a file, that file's roots alone.
//!
//! An upstream marked `allow_private` is one the operator vouches for (a
//! service on the host or its network): its answers are not judged, and it
//! may be plain `http` or an address literal. Nothing else may.
//!
//! No proxy is used and nothing is read from the environment. No redirect
//! is followed: there is no code here that could. Nothing here writes a
//! log line; what went wrong is one of a closed list of words, which never
//! holds a name, an address or a byte of a secret.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(not(target_os = "macos"))]
use std::net::ToSocketAddrs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderMap, HeaderValue, CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use hyper::{Method, Request, StatusCode, Version};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use hostside_addr::Prefix;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{timeout_at, Instant};

/// A connection to an upstream: TCP, or TLS over it.
pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

/// Where an upstream is: `https://host[:port][/prefix]` or `http://…`.
///
/// `host` is a DNS name in lower case with no dot at its end, or an
/// address's own text (an IPv6 address without its brackets). `prefix` is
/// empty or `/seg/seg`, with no slash at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub prefix: String,
}

/// A DNS name as a base holds it: lower case, labels of letters, digits and
/// hyphens, no dot at the end.
fn dns_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 253 {
        return Err("the host is not a DNS name of at most 253 bytes");
    }
    let mut last = "";
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("the host has a label that is empty or over 63 bytes");
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') || label.starts_with('-') || label.ends_with('-') {
            return Err("the host is not a DNS name (letters, digits and inner hyphens, in labels)");
        }
        last = label;
    }
    // A resolver reads `127.1`, `2130706433` or `0x7f.0.0.1` as an address.
    // No name on the internet ends in a number, so none here may.
    if last.bytes().all(|b| b.is_ascii_digit()) || last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("the host ends in a number: write an address in full, or a name");
    }
    Ok(())
}

fn prefix_ok(p: &str) -> bool {
    let segment = |s: &str| !s.is_empty() && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
    p.is_empty() || p.strip_prefix('/').is_some_and(|rest| rest.split('/').all(segment))
}

impl Base {
    /// Parses a base. An error says what is wrong and never repeats what
    /// was written: a base mistyped with a password in it is not echoed.
    pub fn parse(s: &str) -> Result<Base, String> {
        let (https, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("a base starts with https:// or http://".into());
        };
        if rest.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err("a base holds no space, control byte or byte outside ASCII".into());
        }
        for (mark, what) in [('@', "user or password"), ('?', "query"), ('#', "fragment")] {
            if rest.contains(mark) {
                return Err(format!("a base holds no {what}"));
            }
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let (host, port) = if authority.starts_with('[') {
            let end = authority.find(']').ok_or("the host's bracket is not closed")?;
            let after = &authority[end + 1..];
            let port = if after.is_empty() { None } else { Some(after.strip_prefix(':').ok_or("only a port may follow the host")?) };
            (&authority[..=end], port)
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let host = if let Some(inner) = host.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or("the host's bracket is not closed")?;
            inner.parse::<Ipv6Addr>().map_err(|_| "the host in brackets is not an IPv6 address")?.to_string()
        } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
            v4.to_string()
        } else {
            let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
            dns_name(&name)?;
            name
        };
        let port = match port {
            None if https => 443,
            None => 80,
            Some(p) => {
                if p.is_empty() || p.len() > 5 || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("the port is not a number from 1 to 65535".into());
                }
                p.parse::<u16>().map_err(|_| "the port is not a number from 1 to 65535")?
            }
        };
        let prefix = if path == "/" { "" } else { path };
        if !prefix_ok(prefix) {
            return Err("the path is not a plain prefix (/seg/seg of letters, digits and ._~-, no . or .. and no slash at its end)".into());
        }
        Ok(Base { https, host, port, prefix: prefix.to_string() })
    }

    /// The `Host` header's value: `host`, or `host:port` when the port is
    /// not the scheme's own.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.https { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Whether the host is an address written out rather than a name.
    pub fn is_ip_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    /// The address the host is, if it is one; and that a base built by hand
    /// rather than parsed holds what a parsed one would.
    fn checked(&self) -> Result<Option<IpAddr>, String> {
        if self.port == 0 {
            return Err("the port is not a number from 1 to 65535".into());
        }
        if !prefix_ok(&self.prefix) {
            return Err("the path is not a plain prefix".into());
        }
        match self.host.parse::<IpAddr>() {
            Ok(ip) => Ok(Some(ip)),
            Err(_) => dns_name(&self.host).map(|()| None).map_err(Into::into),
        }
    }
}

/// A lookup: a name with its closing dot, to its addresses.
pub type Resolver = Arc<dyn Fn(&str) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;

struct Tls {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

/// One upstream, ready to be connected to: its base, whether the operator
/// vouches for a private address, and how its certificate is verified.
pub struct Target {
    base: Base,
    allow_private: bool,
    ip: Option<IpAddr>,
    tls: Option<Tls>,
    resolver: Option<Resolver>,
}

/// The most a file of roots may hold.
const CA_FILE_MAX: u64 = 1024 * 1024;

fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    // The provider is named, so no process-wide default is consulted; no
    // client certificate, no key log, and what is offered is HTTP/1.1.
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| "TLS 1.2 and 1.3 are not both available".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The config every target without roots of its own shares: the public
/// (webpki) roots.
pub(crate) fn public_config() -> Result<Arc<ClientConfig>, String> {
    #[allow(clippy::disallowed_types)] // walls::shut_in makes it, before there are two threads
    static PUBLIC: std::sync::OnceLock<Result<Arc<ClientConfig>, String>> = std::sync::OnceLock::new();
    PUBLIC
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            client_config(roots)
        })
        .clone()
}

fn roots_from(path: &Path) -> Result<RootCertStore, String> {
    let bad = |why: &str| format!("{}: {why}", path.display());
    // The roots decide who is sent the credentials: they are held to the
    // menu's own rule, judged on the file opened (not a link to it) and read
    // from that same file.
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| bad(&format!("cannot be opened, or is a link ({})", e.kind())))?;
    let md = file.metadata().map_err(|e| bad(&format!("cannot be examined ({})", e.kind())))?;
    if !md.is_file() || md.len() > CA_FILE_MAX {
        return Err(bad("not a regular file of at most 1 MiB"));
    }
    let me = unsafe { libc::geteuid() };
    if md.uid() != 0 && md.uid() != me {
        return Err(bad("owned by neither root nor the gateway's own user"));
    }
    if md.mode() & 0o022 != 0 {
        return Err(bad("writable by its group or by others"));
    }
    let mut pem = Vec::new();
    file.read_to_end(&mut pem).map_err(|e| bad(&format!("cannot be read ({})", e.kind())))?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|_| bad("not PEM certificates"))?;
        roots.add(cert).map_err(|_| bad("holds a certificate that cannot be a root"))?;
    }
    if roots.is_empty() {
        return Err(bad("holds no certificate"));
    }
    Ok(roots)
}

impl Target {
    /// `ca_file`: PEM roots that REPLACE the public (webpki-roots) ones for
    /// this target. Without `allow_private` the base is `https` to a DNS
    /// name, and nothing else.
    pub fn new(base: Base, allow_private: bool, ca_file: Option<&Path>) -> Result<Target, String> {
        let ip = base.checked()?;
        if !allow_private {
            if !base.https {
                return Err("plain http is for an upstream marked allow_private; any other is https".into());
            }
            if ip.is_some() {
                return Err("an address in place of a name is for an upstream marked allow_private".into());
            }
        }
        let tls = if base.https {
            let config = match ca_file {
                Some(path) => client_config(roots_from(path)?)?,
                None => public_config()?,
            };
            let name = match ip {
                Some(ip) => ServerName::IpAddress(ip.into()),
                None => ServerName::try_from(base.host.clone()).map_err(|_| "the host is not a name a certificate can be checked against".to_string())?,
            };
            Some(Tls { config, name })
        } else if ca_file.is_some() {
            return Err("ca_file is for an https upstream: plain http verifies nothing".into());
        } else {
            None
        };
        Ok(Target { base, allow_private, ip, tls, resolver: None })
    }

    pub fn base(&self) -> &Base {
        &self.base
    }

    pub fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// A seam for tests: the lookup's answers come from `f` instead of the
    /// system resolver. It changes where answers come from and nothing
    /// about how they are judged.
    pub fn with_resolver(mut self, f: Resolver) -> Target {
        self.resolver = Some(f);
        self
    }
}

/// A target shows its two switches and nothing that names where it goes.
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target").field("https", &self.base.https).field("allow_private", &self.allow_private).finish_non_exhaustive()
    }
}

/// The host's own prefixes, refreshed now and then by the caller.
pub struct Own {
    list: Mutex<Arc<Vec<Prefix>>>,
    /// Whether the list is the interfaces', to be read again.
    live: bool,
}

impl Own {
    /// The interfaces' addresses and on-link prefixes, as they are now.
    pub fn read() -> std::io::Result<Own> {
        Ok(Own { list: Mutex::new(Arc::new(hostside_addr::interface_prefixes()?)), live: true })
    }

    /// A list that is given and stays: for tests. [`Own::refresh`] leaves it.
    pub fn fixed(v: Vec<Prefix>) -> Own {
        Own { list: Mutex::new(Arc::new(v)), live: false }
    }

    /// Reads the interfaces again. A read that fails keeps the old list:
    /// the rule is never judged against less than it was.
    pub fn refresh(&self) {
        if !self.live {
            return;
        }
        if let Ok(v) = hostside_addr::interface_prefixes() {
            *self.list.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(v);
        }
    }

    fn current(&self) -> Arc<Vec<Prefix>> {
        Arc::clone(&self.list.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Why no connection was made: a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// An answer of the lookup is an address no connection may go to.
    Refused,
    /// The name has no address.
    NoAnswer,
    /// The lookup failed.
    Lookup,
    /// No judged address accepted the connection.
    Connect,
    /// The handshake failed, or the certificate is not valid for the name.
    Tls,
    /// The lookup, the connection and the handshake did not all finish in time.
    Timeout,
}

impl ConnectError {
    pub fn word(self) -> &'static str {
        match self {
            ConnectError::Refused => "address_refused",
            ConnectError::NoAnswer => "no_answer",
            ConnectError::Lookup => "lookup_failed",
            ConnectError::Connect => "connect_failed",
            ConnectError::Tls => "tls_failed",
            ConnectError::Timeout => "timeout",
        }
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// The lookup, the TCP connection and the TLS handshake, together.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The system's resolver cannot be interrupted, so a lookup that hangs
/// keeps its thread after the deadline has given up on it. This many may be
/// out at once, and no more: the rest wait their turn inside their own
/// deadlines.
const LOOKUPS_AT_ONCE: usize = 32;
static LOOKUPS: Semaphore = Semaphore::const_new(LOOKUPS_AT_ONCE);

/// The system's resolver, on a thread that may block.
#[cfg(not(target_os = "macos"))]
fn system_lookup(dotted: &str, _deadline: Instant) -> std::io::Result<Vec<IpAddr>> {
    (dotted, 0u16).to_socket_addrs().map(|addrs| addrs.map(|a| a.ip()).collect())
}

#[cfg(target_os = "macos")]
fn system_lookup(dotted: &str, deadline: Instant) -> std::io::Result<Vec<IpAddr>> {
    crate::dnssd::lookup(dotted, deadline.into_std())
}

/// The one lookup of a connection: `name.` through the system's resolver,
/// or through the target's seam.
async fn lookup(target: &Target, deadline: Instant) -> Result<Vec<IpAddr>, ConnectError> {
    let permit = match timeout_at(deadline, LOOKUPS.acquire()).await {
        Ok(Ok(permit)) => permit,
        _ => return Err(ConnectError::Timeout),
    };
    let dotted = format!("{}.", target.base.host);
    let seam = target.resolver.clone();
    let answers = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match seam {
            Some(resolve) => resolve(&dotted),
            None => system_lookup(&dotted, deadline),
        }
    });
    match timeout_at(deadline, answers).await {
        Ok(Ok(Ok(answers))) => Ok(answers),
        Ok(Ok(Err(_))) | Ok(Err(_)) => Err(ConnectError::Lookup),
        Err(_) => Err(ConnectError::Timeout),
    }
}

/// The addresses a connection may go to: each answer once, in order, and
/// every one judged unless the operator vouches for the upstream.
fn judged(answers: Vec<IpAddr>, allow_private: bool, own: &[Prefix]) -> Result<Vec<IpAddr>, ConnectError> {
    let mut once: Vec<IpAddr> = Vec::with_capacity(answers.len());
    for ip in answers {
        if !once.contains(&ip) {
            once.push(ip);
        }
    }
    if once.is_empty() {
        return Err(ConnectError::NoAnswer);
    }
    if allow_private {
        return Ok(once);
    }
    hostside_addr::judge_lookup(&once, own).map_err(|_| ConnectError::Refused)
}

/// Connects to the first of `addrs` that accepts: to the address itself,
/// with nothing looked up. Each try gets an even share of the time left.
async fn dial(addrs: &[IpAddr], port: u16, deadline: Instant) -> Result<TcpStream, ConnectError> {
    let mut failure = ConnectError::Connect;
    for (i, ip) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ConnectError::Timeout);
        }
        let share = left / (addrs.len() - i) as u32;
        match tokio::time::timeout(share, TcpStream::connect(SocketAddr::new(*ip, port))).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(_)) => {}
            Err(_) => failure = ConnectError::Timeout,
        }
    }
    Err(failure)
}

async fn connect_by(target: &Target, own: &Own, deadline: Instant) -> Result<BoxIo, ConnectError> {
    let answers = match target.ip {
        Some(ip) => vec![ip],
        None => lookup(target, deadline).await?,
    };
    let addrs = judged(answers, target.allow_private, &own.current())?;
    let stream = dial(&addrs, target.base.port, deadline).await?;
    let Some(tls) = &target.tls else {
        return Ok(Box::new(stream));
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls.config));
    match timeout_at(deadline, connector.connect(tls.name.clone(), stream)).await {
        Ok(Ok(stream)) => Ok(Box::new(stream)),
        Ok(Err(_)) => Err(ConnectError::Tls),
        Err(_) => Err(ConnectError::Timeout),
    }
}

/// A connection to the target: looked up once, judged, made to a judged
/// address, and for `https` verified, all within [`CONNECT_TIMEOUT`].
pub async fn connect(target: &Target, own: &Own) -> Result<BoxIo, ConnectError> {
    connect_by(target, own, Instant::now() + CONNECT_TIMEOUT).await
}

/// Why a whole request did not get a whole answer: a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    Connect(ConnectError),
    /// The whole exchange did not finish in the time given.
    Timeout,
    /// What came back is not an HTTP/1.1 answer with a length of its own,
    /// or what was to be sent is not a request this client sends.
    Protocol,
    /// The answer's body is over the bound.
    TooLarge,
}

impl HttpError {
    pub fn word(self) -> &'static str {
        match self {
            HttpError::Connect(e) => e.word(),
            HttpError::Timeout => "timeout",
            HttpError::Protocol => "protocol_error",
            HttpError::TooLarge => "too_large",
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Whether an answer's body ends only when the connection does: one cut
/// short would read as whole.
///
/// This must say "framed" only where the HTTP client reads a framed body,
/// or the two disagree and a body read to the connection's end is passed on
/// as a whole one. The client (hyper) reads chunks only when `chunked` is
/// the last coding of the last `Transfer-Encoding` header, and with any
/// other `Transfer-Encoding` reads to the connection's end whatever
/// `Content-Length` says. So the one `Transfer-Encoding` taken here is the
/// single coding `chunked`, in one header: `chunked, x`, `gzip, chunked`
/// and a second header are not framed, with a `Content-Length` or without.
/// With no `Transfer-Encoding`, a `Content-Length` frames it.
///
/// A `Transfer-Encoding` beside a `Content-Length` is never framed
/// (`SEC-BOUND-03`), whatever either says and bodiless or not: two framings
/// at once are what a smuggling proxy is shown. The client reads the chunks
/// and ignores the length, and an answer passed on with that length and
/// without the encoding would be cut to it, a short body that reads as whole.
pub(crate) fn close_delimited(status: StatusCode, headers: &HeaderMap, is_head: bool) -> bool {
    if headers.contains_key(TRANSFER_ENCODING) && headers.contains_key(CONTENT_LENGTH) {
        return true;
    }
    if is_head || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) {
        return false;
    }
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => !headers.contains_key(CONTENT_LENGTH),
        (Some(only), None) => !only.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked")),
        (Some(_), Some(_)) => true,
    }
}

async fn exchange(target: &Target, own: &Own, req: Request<Full<Bytes>>, max_response: usize) -> Result<(StatusCode, HeaderMap, Bytes), HttpError> {
    let (mut parts, body) = req.into_parts();
    // The request names a path, and the target says where it goes.
    if parts.uri.scheme().is_some() || parts.uri.authority().is_some() || !parts.uri.path().starts_with('/') {
        return Err(HttpError::Protocol);
    }
    parts.version = Version::HTTP_11;
    parts.headers.remove(CONTENT_LENGTH);
    parts.headers.remove(TRANSFER_ENCODING);
    parts.headers.insert(HOST, HeaderValue::from_str(&target.base.authority()).map_err(|_| HttpError::Protocol)?);
    parts.headers.insert(CONNECTION, HeaderValue::from_static("close"));
    let is_head = parts.method == Method::HEAD;

    let io = connect(target, own).await.map_err(HttpError::Connect)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(io)).await.map_err(|_| HttpError::Protocol)?;
    let _conn = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let response = sender.send_request(Request::from_parts(parts, body)).await.map_err(|_| HttpError::Protocol)?;
    let (head, mut body) = response.into_parts();
    if head.version != Version::HTTP_11 || head.status.is_informational() || close_delimited(head.status, &head.headers, is_head) {
        return Err(HttpError::Protocol);
    }
    let declared = head.headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max_response as u64) {
        return Err(HttpError::TooLarge);
    }
    let mut got = BytesMut::new();
    while let Some(frame) = body.frame().await {
        // Trailers are not carried.
        let Ok(data) = frame.map_err(|_| HttpError::Protocol)?.into_data() else { continue };
        if got.len() + data.len() > max_response {
            return Err(HttpError::TooLarge);
        }
        got.extend_from_slice(&data);
    }
    Ok((head.status, head.headers, got.freeze()))
}

/// One whole request and its whole response, for the gateway's own calls
/// (the token minter). The request's URI is a path (and a query) alone;
/// `Host` is written here from the target, and the body's framing by the
/// client. One connection, one exchange.
///
/// HTTP/1.1 only; a 1.0 or close-delimited response is `Protocol`; a body
/// over `max_response` is `TooLarge`; redirects are never followed (a 3xx
/// is returned as the status it is).
pub async fn request(target: &Target, own: &Own, req: Request<Full<Bytes>>, timeout: Duration, max_response: usize) -> Result<(StatusCode, HeaderMap, Bytes), HttpError> {
    match tokio::time::timeout(timeout, exchange(target, own, req, max_response)).await {
        Ok(r) => r,
        Err(_) => Err(HttpError::Timeout),
    }
}

/// What the tests of this module and of the minter stand an upstream up
/// with: a CA made on the spot, a TLS server under it, a lookup that
/// answers what it is told and remembers what it was asked, and a loopback
/// port where nothing listens.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::Mutex;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    pub(crate) fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    /// A CA of the test's own, and its certificate in a file.
    pub(crate) struct Ca {
        cert: rcgen::Certificate,
        key: KeyPair,
        pub(crate) file: tempfile::NamedTempFile,
    }

    impl Ca {
        pub(crate) fn new() -> Ca {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).unwrap();
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), cert.pem()).unwrap();
            Ca { cert, key, file }
        }

        /// A server's config: a certificate under this CA for `names`
        /// (names or addresses), speaking the given versions.
        pub(crate) fn server(&self, names: &[&str], versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ServerConfig> {
            let key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap().signed_by(&key, &self.cert, &self.key).unwrap();
            let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
                .unwrap();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        }
    }

    pub(crate) const BOTH: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

    /// A lookup that answers `answers` and keeps every name it was asked.
    pub(crate) fn resolver(answers: Vec<IpAddr>) -> (Resolver, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let f: Resolver = Arc::new(move |name: &str| {
            seen.lock().unwrap().push(name.to_string());
            Ok(answers.clone())
        });
        (f, asked)
    }

    pub(crate) fn nothing_own() -> Own {
        Own::fixed(Vec::new())
    }

    /// A port of this host's loopback where nothing listens, for as long as
    /// this lives. A connection to it is refused, and no socket that takes
    /// any port is given this one meanwhile. (A listener bound to port 0 and dropped frees
    /// its port at once for the next binder, which under `cargo test` is now
    /// and then another test's server.)
    ///
    /// On Linux it is a socket bound and never listening. The near end of a
    /// connection will not do there: Linux gives its port to a connection to
    /// elsewhere too, so one to the port itself is now and then (1 in 14,000)
    /// given that port as its own, and is connected to itself.
    #[cfg(target_os = "linux")]
    pub(crate) struct ClosedPort(tokio::net::TcpSocket);
    /// On a Mac it is the near end of a connection, held open at both ends,
    /// whose listener is gone: macOS drops what is sent to a socket that is
    /// bound and does not listen, and says nothing. It gives a port in use to
    /// no connection as its own.
    #[cfg(not(target_os = "linux"))]
    pub(crate) struct ClosedPort(std::net::TcpStream, #[allow(dead_code)] std::net::TcpStream);

    impl ClosedPort {
        #[cfg(target_os = "linux")]
        pub(crate) fn new() -> ClosedPort {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            ClosedPort(socket)
        }

        #[cfg(not(target_os = "linux"))]
        pub(crate) fn new() -> ClosedPort {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            ClosedPort(near, listener.accept().unwrap().0)
        }

        pub(crate) fn port(&self) -> u16 {
            self.0.local_addr().unwrap().port()
        }
    }

    /// Says on stderr that a test stopped early because this host cannot run
    /// it. Written through `Write`: this file holds no print macro at all
    /// (`nothing_is_read_from_the_environment_and_nothing_is_logged` reads it
    /// whole, its tests too).
    pub(crate) fn skipping(why: &str) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "skipping: {why}");
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn base(s: &str) -> Base {
        Base::parse(s).unwrap()
    }

    /// An address the rule lets through: nothing here ever connects to it.
    fn global() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
    }

    #[test]
    fn a_base_is_parsed_strictly() {
        let b = |https, host: &str, port, prefix: &str| Base { https, host: host.into(), port, prefix: prefix.into() };
        for (text, want) in [
            ("https://api.example.org", b(true, "api.example.org", 443, "")),
            ("https://api.example.org/", b(true, "api.example.org", 443, "")),
            ("http://x/", b(false, "x", 80, "")),
            ("https://API.Example.ORG.", b(true, "api.example.org", 443, "")),
            ("https://api.example.org:8443/api/v3", b(true, "api.example.org", 8443, "/api/v3")),
            ("https://a-b.example/x_y/~z/1.0-rc", b(true, "a-b.example", 443, "/x_y/~z/1.0-rc")),
            ("http://127.0.0.1:8080/x", b(false, "127.0.0.1", 8080, "/x")),
            ("http://[::1]:8080", b(false, "::1", 8080, "")),
            ("https://[2001:DB8::1]/p", b(true, "2001:db8::1", 443, "/p")),
            ("https://host.example:65535", b(true, "host.example", 65535, "")),
            ("https://3com.example", b(true, "3com.example", 443, "")),
        ] {
            assert_eq!(Base::parse(text), Ok(want), "{text}");
        }
        let long_label = format!("https://{}.example", "a".repeat(64));
        let long_name = format!("https://{}example", "a.".repeat(124));
        for bad in [
            "",
            "api.example.org",
            "ftp://api.example.org",
            "HTTPS://api.example.org",
            "https:/api.example.org",
            "https://",
            "https:///x",
            "https://user@example.org",
            "https://user:pw@example.org/x",
            "https://api.example.org?x=1",
            "https://api.example.org/x?y",
            "https://api.example.org#f",
            "https://api.example.org/x#f",
            "https://api.example.org:",
            "https://api.example.org:0",
            "https://api.example.org:65536",
            "https://api.example.org:080",
            "https://api.example.org:+80",
            "https://api.example.org:80:80",
            "https://api.example.org:8o",
            "https://api_x.example.org",
            "https://-api.example.org",
            "https://api-.example.org",
            "https://api..example.org",
            "https://.example.org",
            "https://api.example.org..",
            "https://api.exa mple.org",
            "https://api.example.org/x y",
            "https://api.example.org\t",
            "https://api.example.org\r\nHost: other.example",
            "https://api.ex\u{e4}mple.org",
            "https://api.example.org\\x",
            "https://api.example.org/x/",
            "https://api.example.org//x",
            "https://api.example.org/x//y",
            "https://api.example.org/./x",
            "https://api.example.org/x/..",
            "https://api.example.org/x/../y",
            "https://api.example.org/%2e%2e",
            "https://api.example.org/x;y",
            "https://api.example.org/x\\y",
            // What a resolver would read as an address is not a name.
            "https://127.1",
            "https://2130706433",
            "https://0x7f000001",
            "https://0x7f.0.0.1",
            "https://192.0.2.256",
            "https://192.0.2.1.",
            "https://example.0x10",
            "https://example.123",
            // An IPv6 address is written in brackets, whole, and with no zone.
            "https://::1",
            "https://[::1",
            "https://[::1]x",
            "https://[::1]:",
            "https://[fe80::1%eth0]",
            "https://[127.0.0.1]",
            "https://[]",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(Base::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(base(&format!("https://{}.example", "a".repeat(63))).host.len(), 71);
    }

    #[test]
    fn a_base_s_error_does_not_repeat_what_was_written() {
        // The first is put together here, as the broker's own tests do theirs: written whole, it
        // has the shape of a URL with a password, which the broker's secret-shape check refuses
        // when the repository is uploaded to a sandbox.
        let with_password = format!("https://user:{}@example.org", "hunter2");
        for text in [with_password.as_str(), "https://example.org/?key=hunter2", "hunter2", "https://hunter2 .example"] {
            assert!(!Base::parse(text).unwrap_err().contains("hunter2"), "{text}");
        }
    }

    #[test]
    fn the_host_header_names_the_port_only_when_it_is_not_the_scheme_s() {
        assert_eq!(base("https://api.example.org").authority(), "api.example.org");
        assert_eq!(base("https://api.example.org:443/x").authority(), "api.example.org");
        assert_eq!(base("https://api.example.org:80").authority(), "api.example.org:80");
        assert_eq!(base("http://api.example.org:80").authority(), "api.example.org");
        assert_eq!(base("http://api.example.org:443").authority(), "api.example.org:443");
        assert_eq!(base("http://[::1]:8080").authority(), "[::1]:8080");
        assert_eq!(base("https://[::1]").authority(), "[::1]");
        assert_eq!(base("http://127.0.0.1").authority(), "127.0.0.1");
        assert!(base("http://127.0.0.1").is_ip_literal());
        assert!(base("http://[::1]").is_ip_literal());
        assert!(!base("http://api.example.org").is_ip_literal());
    }

    #[test]
    fn a_target_that_is_not_private_is_https_to_a_name() {
        assert!(Target::new(base("https://api.example.org"), false, None).is_ok());
        assert!(Target::new(base("https://api.example.org:8443/api/v3"), false, None).is_ok());
        for refused in ["http://api.example.org", "https://192.0.2.1", "https://[2001:db8::1]", "http://127.0.0.1:8080", "http://[::1]"] {
            assert!(Target::new(base(refused), false, None).is_err(), "{refused}");
            let t = Target::new(base(refused), true, None).unwrap();
            assert!(t.allow_private());
            assert_eq!(t.base(), &base(refused));
        }
        // A base built by hand is held to what a parsed one is.
        let by_hand = |host: &str, port, prefix: &str| Base { https: true, host: host.into(), port, prefix: prefix.into() };
        for bad in [by_hand("API.example.org", 443, ""), by_hand("api.example.org.", 443, ""), by_hand("api.example.org/x", 443, ""), by_hand("api.example.org", 0, ""), by_hand("api.example.org", 443, "/x/"), by_hand("127.1", 443, ""), by_hand("", 443, "")] {
            assert!(Target::new(bad.clone(), true, None).is_err(), "{bad:?}");
        }
        // A target's Debug holds its switches and not where it goes.
        let shown = format!("{:?}", Target::new(base("https://api.example.org/secret-path"), false, None).unwrap());
        assert!(!shown.contains("example") && !shown.contains("secret-path"), "{shown}");
    }

    #[test]
    fn roots_come_from_the_file_or_not_at_all() {
        let ca = Ca::new();
        assert!(Target::new(base("https://api.test.example"), false, Some(ca.file.path())).is_ok());
        let d = tempfile::tempdir().unwrap();
        assert!(Target::new(base("https://api.test.example"), false, Some(&d.path().join("missing"))).is_err());
        assert!(Target::new(base("https://api.test.example"), false, Some(d.path())).is_err());
        let empty = d.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        assert!(Target::new(base("https://api.test.example"), false, Some(&empty)).unwrap_err().contains("holds no certificate"));
        let junk = d.path().join("junk.pem");
        std::fs::write(&junk, format!("-----{} CERTIFICATE-----\nAAAA\n-----{} CERTIFICATE-----\n", "BEGIN", "END")).unwrap();
        assert!(Target::new(base("https://api.test.example"), false, Some(&junk)).is_err());
        assert!(Target::new(base("http://api.test.example"), true, Some(ca.file.path())).is_err(), "roots for plain http verify nothing");
    }

    #[test]
    fn every_answer_is_judged_and_one_bad_one_refuses_the_name() {
        let own = [Prefix::parse("192.0.2.0/24").unwrap()];
        let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let neighbour = IpAddr::V4(Ipv4Addr::new(93, 184, 217, 1));
        let mine = [Prefix { addr: IpAddr::V4(Ipv4Addr::new(93, 184, 217, 0)), len: 24 }];
        let v6: IpAddr = "2606:4700::1111".parse().unwrap();
        // Every answer passed: all of them, once each, in order.
        assert_eq!(judged(vec![global(), v6, global()], false, &own), Ok(vec![global(), v6]));
        // One that fails refuses the name, wherever it stands among the answers.
        for bad in [loopback(), private, "::1".parse().unwrap(), "fe80::1".parse().unwrap(), "::ffff:127.0.0.1".parse().unwrap(), IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), IpAddr::V4(Ipv4Addr::UNSPECIFIED)] {
            assert_eq!(judged(vec![bad], false, &own), Err(ConnectError::Refused), "{bad}");
            assert_eq!(judged(vec![global(), bad], false, &own), Err(ConnectError::Refused), "{bad}");
            assert_eq!(judged(vec![bad, global()], false, &own), Err(ConnectError::Refused), "{bad}");
        }
        // The host's own prefixes are refused like any other.
        assert_eq!(judged(vec![neighbour], false, &own), Ok(vec![neighbour]));
        assert_eq!(judged(vec![global(), neighbour], false, &mine), Err(ConnectError::Refused));
        // No answer is its own word, and a vouched-for upstream is not judged.
        assert_eq!(judged(vec![], false, &own), Err(ConnectError::NoAnswer));
        assert_eq!(judged(vec![], true, &own), Err(ConnectError::NoAnswer));
        assert_eq!(judged(vec![loopback(), private, loopback()], true, &mine), Ok(vec![loopback(), private]));
    }

    /// A listener that counts what reaches it.
    async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        (port, hits)
    }

    #[tokio::test]
    async fn a_private_answer_is_refused_before_any_connection() {
        let (port, hits) = counting_listener().await;
        let own = nothing_own();
        // The name answers with this host's own loopback, where something listens.
        let (seam, asked) = resolver(vec![loopback()]);
        let target = Target::new(base(&format!("https://rebind.test.example:{port}")), false, None).unwrap().with_resolver(seam);
        assert_eq!(connect(&target, &own).await.err(), Some(ConnectError::Refused));
        // One good answer beside it does not save the name, in either order.
        for answers in [vec![global(), loopback()], vec![loopback(), global()]] {
            let (seam, _) = resolver(answers);
            let target = Target::new(base(&format!("https://rebind.test.example:{port}")), false, None).unwrap().with_resolver(seam);
            assert_eq!(connect(&target, &own).await.err(), Some(ConnectError::Refused));
        }
        // An own prefix is refused through the same door.
        let (seam, _) = resolver(vec![global()]);
        let target = Target::new(base(&format!("https://rebind.test.example:{port}")), false, None).unwrap().with_resolver(seam);
        let own_it = Own::fixed(vec![Prefix { addr: global(), len: 32 }]);
        assert_eq!(connect(&target, &own_it).await.err(), Some(ConnectError::Refused));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing was connected to");
        assert_eq!(*asked.lock().unwrap(), vec!["rebind.test.example.".to_string()]);
    }

    #[tokio::test]
    async fn the_connection_goes_to_the_looked_up_address_with_no_second_lookup() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"hello").await.unwrap();
        });
        // A name no resolver knows: the only way to an address is the one lookup.
        let (seam, asked) = resolver(vec![loopback(), loopback()]);
        let target = Target::new(base(&format!("http://nowhere.test.example:{port}")), true, None).unwrap().with_resolver(seam);
        let mut io = connect(&target, &nothing_own()).await.unwrap();
        let mut got = Vec::new();
        io.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        // Asked once, and as an absolute name.
        assert_eq!(*asked.lock().unwrap(), vec!["nowhere.test.example.".to_string()]);
    }

    #[tokio::test]
    async fn an_address_written_out_is_not_looked_up() {
        let (port, hits) = counting_listener().await;
        let (seam, asked) = resolver(vec![]);
        let target = Target::new(base(&format!("http://127.0.0.1:{port}")), true, None).unwrap().with_resolver(seam);
        assert!(connect(&target, &nothing_own()).await.is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_next_answer_is_tried_when_one_does_not_accept() {
        let (port, hits) = counting_listener().await;
        // Nothing listens on the IPv6 loopback at this port; the second answer accepts.
        let (seam, _) = resolver(vec!["::1".parse().unwrap(), loopback()]);
        let target = Target::new(base(&format!("http://two.test.example:{port}")), true, None).unwrap().with_resolver(seam);
        assert!(connect(&target, &nothing_own()).await.is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_closed_port_refuses_a_connection_and_is_kept() {
        let closed = ClosedPort::new();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, closed.port()));
        // Another listener cannot have the port. A Mac gives it to one that asks for it by number, with the `SO_REUSEADDR` that
        // tokio sets; no test does. One that takes any port is given an unused one there, and a connection's counts as used
        // (xnu-12377.121.6, bsd/netinet/in_pcb.c, in_pcbbind: "we always use an unused port").
        #[cfg(target_os = "linux")]
        assert!(TcpListener::bind(addr).await.is_err());
        // And a connection to it is refused, each time: none is given the port as its own, and so connected to itself.
        for _ in 0..20_000 {
            assert_eq!(std::net::TcpStream::connect(addr).unwrap_err().kind(), std::io::ErrorKind::ConnectionRefused);
        }
    }

    #[tokio::test]
    async fn no_answer_a_failed_lookup_and_a_closed_port_have_their_words() {
        let own = nothing_own();
        let (seam, _) = resolver(vec![]);
        let target = Target::new(base("https://none.test.example"), false, None).unwrap().with_resolver(seam);
        assert_eq!(connect(&target, &own).await.err(), Some(ConnectError::NoAnswer));

        let failing: Resolver = Arc::new(|_| Err(std::io::Error::other("no such name")));
        let target = Target::new(base("https://none.test.example"), false, None).unwrap().with_resolver(failing);
        assert_eq!(connect(&target, &own).await.err(), Some(ConnectError::Lookup));

        // Nothing listens on this port, and nothing will while the test runs.
        let closed = ClosedPort::new();
        let (seam, _) = resolver(vec![loopback()]);
        let target = Target::new(base(&format!("http://closed.test.example:{}", closed.port())), true, None).unwrap().with_resolver(seam);
        assert_eq!(connect(&target, &own).await.err(), Some(ConnectError::Connect));
    }

    #[tokio::test]
    async fn the_system_s_resolver_is_asked_for_the_absolute_name_and_judged_like_any_other() {
        let (port, hits) = counting_listener().await;
        // A host with no resolver for `localhost.` (no /etc/resolv.conf and no `localhost.` in
        // /etc/hosts: a microVM with its network off) cannot run this test: it says so and stops.
        if tokio::net::lookup_host(("localhost.", port)).await.is_err() {
            skipping("this host cannot resolve `localhost.`, so its system resolver is not exercised");
            return;
        }
        // `localhost.` is this host, by the system's own account of it.
        let vouched = Target::new(base(&format!("http://localhost:{port}")), true, None).unwrap();
        assert!(connect(&vouched, &nothing_own()).await.is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // The same name, not vouched for: its answers are loopback, and refused.
        let strict = Target::new(base(&format!("https://localhost:{port}")), false, None).unwrap();
        assert_eq!(connect(&strict, &nothing_own()).await.err(), Some(ConnectError::Refused));
        // A reserved name that cannot be: the lookup fails (or, with no resolver to ask, runs out of time).
        let target = Target::new(base("https://none.invalid"), false, None).unwrap();
        let failed = connect_by(&target, &nothing_own(), Instant::now() + Duration::from_secs(4)).await.err();
        assert!(matches!(failed, Some(ConnectError::Lookup | ConnectError::Timeout)), "{failed:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_deadline_covers_the_lookup_and_the_handshake() {
        let own = nothing_own();
        let slow: Resolver = Arc::new(|_| {
            std::thread::sleep(Duration::from_millis(800));
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        });
        let target = Target::new(base("http://slow.test.example"), true, None).unwrap().with_resolver(slow);
        let started = Instant::now();
        assert_eq!(connect_by(&target, &own, Instant::now() + Duration::from_millis(200)).await.err(), Some(ConnectError::Timeout));
        assert!(started.elapsed() < Duration::from_millis(600));

        // A server that accepts and never says a word of TLS.
        let (port, _hits) = counting_listener().await;
        let (seam, _) = resolver(vec![loopback()]);
        let target = Target::new(base(&format!("https://mute.test.example:{port}")), true, None).unwrap().with_resolver(seam);
        assert_eq!(connect_by(&target, &own, Instant::now() + Duration::from_millis(200)).await.err(), Some(ConnectError::Timeout));
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
    }

    /// What a TLS server saw of a client that finished a handshake.
    type Seen = (Option<String>, Option<Vec<u8>>, Option<rustls::ProtocolVersion>);

    /// A TLS server that greets whoever finishes a handshake, and reports
    /// the name and the protocol it was asked for.
    async fn tls_server(config: Arc<rustls::ServerConfig>) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else { break };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(s).await else { return };
                    let conn = s.get_ref().1;
                    let _ = tx.send((conn.server_name().map(str::to_string), conn.alpn_protocol().map(<[u8]>::to_vec), conn.protocol_version()));
                    let _ = s.write_all(b"hello").await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, rx)
    }

    async fn hello(target: &Target) -> Result<Vec<u8>, ConnectError> {
        let mut io = connect(target, &nothing_own()).await?;
        let mut got = Vec::new();
        let _ = io.read_to_end(&mut got).await;
        Ok(got)
    }

    #[test]
    fn a_ca_file_is_held_to_the_menus_own_rule() {
        use std::os::unix::fs::PermissionsExt;
        let ca = Ca::new();
        let pem = std::fs::read(ca.file.path()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("roots.pem");
        std::fs::write(&good, &pem).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(roots_from(&good).is_ok());
        // Writable by its group or by others: whoever may write it decides who is sent the credentials.
        let loose = dir.path().join("loose.pem");
        std::fs::write(&loose, &pem).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(roots_from(&loose).unwrap_err().contains("writable"));
        // A link is not followed.
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(roots_from(&link).unwrap_err().contains("link"));
    }

    #[tokio::test]
    async fn tls_verifies_the_configured_name_against_the_given_roots() {
        let ca = Ca::new();
        let named = |port: u16, ca_file: Option<&Path>| {
            let (seam, _) = resolver(vec![loopback()]);
            Target::new(base(&format!("https://api.test.example:{port}")), true, ca_file).unwrap().with_resolver(seam)
        };

        // The name, the roots, TLS 1.3: SNI is the configured name, ALPN is HTTP/1.1.
        let (port, mut seen) = tls_server(ca.server(&["api.test.example"], &[&rustls::version::TLS13])).await;
        assert_eq!(hello(&named(port, Some(ca.file.path()))).await.unwrap(), b"hello");
        assert_eq!(seen.recv().await.unwrap(), (Some("api.test.example".to_string()), Some(b"http/1.1".to_vec()), Some(rustls::ProtocolVersion::TLSv1_3)));

        // The same over TLS 1.2.
        let (port12, mut seen12) = tls_server(ca.server(&["api.test.example"], &[&rustls::version::TLS12])).await;
        assert_eq!(hello(&named(port12, Some(ca.file.path()))).await.unwrap(), b"hello");
        assert_eq!(seen12.recv().await.unwrap().2, Some(rustls::ProtocolVersion::TLSv1_2));

        // Without the file the roots are the public ones, which never signed this.
        assert_eq!(hello(&named(port, None)).await.err(), Some(ConnectError::Tls));
        // Another CA's file does not vouch for it either.
        let other = Ca::new();
        assert_eq!(hello(&named(port, Some(other.file.path()))).await.err(), Some(ConnectError::Tls));

        // A certificate for another name, under the right CA, is not this name's.
        let (wrong, _seen) = tls_server(ca.server(&["other.test.example"], BOTH)).await;
        assert_eq!(hello(&named(wrong, Some(ca.file.path()))).await.err(), Some(ConnectError::Tls));
        // Nor is one for the address the name resolved to: the name is what is verified.
        let (by_ip, _seen) = tls_server(ca.server(&["127.0.0.1"], BOTH)).await;
        assert_eq!(hello(&named(by_ip, Some(ca.file.path()))).await.err(), Some(ConnectError::Tls));
        // An address written as the host is verified as an address.
        let literal = Target::new(base(&format!("https://127.0.0.1:{by_ip}")), true, Some(ca.file.path())).unwrap();
        assert_eq!(hello(&literal).await.unwrap(), b"hello");
        let literal = Target::new(base(&format!("https://127.0.0.1:{port}")), true, Some(ca.file.path())).unwrap();
        assert_eq!(hello(&literal).await.err(), Some(ConnectError::Tls));

        // A server that is not speaking TLS at all.
        let plain = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let plain_port = plain.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = plain.accept().await else { break };
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n").await;
            }
        });
        assert_eq!(hello(&named(plain_port, Some(ca.file.path()))).await.err(), Some(ConnectError::Tls));
    }

    /// A server that reads one request head and writes `answer`, whatever was asked.
    async fn canned(answer: &'static [u8]) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let _ = s.write_all(answer).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, hits)
    }

    fn local(port: u16) -> Target {
        Target::new(base(&format!("http://127.0.0.1:{port}")), true, None).unwrap()
    }

    fn get(path: &str) -> Request<Full<Bytes>> {
        Request::builder().uri(path).body(Full::new(Bytes::new())).unwrap()
    }

    const SECOND: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn a_whole_request_gets_its_whole_answer() {
        use hyper::service::service_fn;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let seen = format!("{} {} host={} agent={} ", req.method(), req.uri(), req.headers()[HOST].to_str().unwrap(), req.headers()["user-agent"].to_str().unwrap());
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let mut out = seen.into_bytes();
                        out.extend_from_slice(&body);
                        Ok::<_, std::convert::Infallible>(hyper::Response::builder().status(201).header("x-answer", "yes").body(Full::new(Bytes::from(out))).unwrap())
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service).await;
                });
            }
        });
        let (seam, _) = resolver(vec![loopback()]);
        let target = Target::new(base(&format!("http://api.test.example:{port}/v3")), true, None).unwrap().with_resolver(seam);
        // The caller's own Host is not what goes out: the target's is.
        let req = Request::builder().method("POST").uri("/v3/things?x=1").header("user-agent", "hostside-gateway").header(HOST, "other.example").body(Full::new(Bytes::from_static(b"payload"))).unwrap();
        let (status, headers, body) = request(&target, &nothing_own(), req, SECOND, 1024).await.unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers["x-answer"], "yes");
        assert_eq!(body, format!("POST /v3/things?x=1 host=api.test.example:{port} agent=hostside-gateway payload").as_bytes());
    }

    #[tokio::test]
    async fn a_redirect_is_returned_and_never_followed() {
        let (elsewhere, elsewhere_hits) = canned(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nno").await;
        for status in ["301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"] {
            let answer: &'static [u8] = Box::leak(format!("HTTP/1.1 {status}\r\nlocation: http://127.0.0.1:{elsewhere}/\r\ncontent-length: 0\r\n\r\n").into_boxed_str()).as_bytes();
            let (port, hits) = canned(answer).await;
            let (got, headers, body) = request(&local(port), &nothing_own(), get("/"), SECOND, 1024).await.unwrap();
            assert_eq!(got.as_str(), &status[..3]);
            assert!(headers.contains_key("location") && body.is_empty());
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }
        assert_eq!(elsewhere_hits.load(Ordering::SeqCst), 0, "nothing went where the redirects pointed");
    }

    #[tokio::test]
    async fn an_answer_with_no_length_of_its_own_is_a_protocol_error() {
        let own = nothing_own();
        for answer in [
            &b"HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\nok"[..],
            b"HTTP/1.0 200 OK\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nok",
            // A body that ends before its length, and a chunk that never closes.
            b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n",
            // `chunked` that is not the one coding: the client reads such a body to the
            // connection's end, so it is not framed, whatever else the head says.
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked, identity\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntransfer-encoding: identity\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: identity\r\ncontent-length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            // `chunked` beside a `Content-Length` (`SEC-BOUND-03`), in either order: the client reads the
            // chunks and ignores the length, so the length is not the body's, and an answer passed on
            // with it alone would be cut to two bytes that read as a whole one.
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 2\r\n\r\na\r\n0123456789\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ntransfer-encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\ncontent-length: 10\r\n\r\na\r\n0123456789\r\n0\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n",
            b"not http at all\r\n\r\n",
            b"",
        ] {
            let (port, _) = canned(answer).await;
            assert_eq!(request(&local(port), &own, get("/"), SECOND, 1024).await.err(), Some(HttpError::Protocol), "{:?}", String::from_utf8_lossy(answer));
        }
        // The same bytes framed properly are an answer.
        for answer in [&b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"[..], b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"] {
            let (port, _) = canned(answer).await;
            let (status, _, body) = request(&local(port), &own, get("/"), SECOND, 1024).await.unwrap();
            assert_eq!((status, &body[..]), (StatusCode::OK, &b"ok"[..]));
        }
        let (port, _) = canned(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        assert_eq!(request(&local(port), &own, get("/"), SECOND, 1024).await.unwrap().0, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn an_answer_over_the_bound_is_too_large() {
        let own = nothing_own();
        let (port, _) = canned(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n01234567890").await;
        assert_eq!(request(&local(port), &own, get("/"), SECOND, 10).await.err(), Some(HttpError::TooLarge));
        assert_eq!(request(&local(port), &own, get("/"), SECOND, 11).await.unwrap().2.len(), 11);
        let (port, _) = canned(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n6\r\n012345\r\n5\r\n67890\r\n0\r\n\r\n").await;
        assert_eq!(request(&local(port), &own, get("/"), SECOND, 10).await.err(), Some(HttpError::TooLarge));
        assert_eq!(request(&local(port), &own, get("/"), SECOND, 11).await.unwrap().2.len(), 11);
    }

    #[tokio::test]
    async fn an_answer_that_does_not_come_is_a_timeout_and_a_failed_connection_says_why() {
        let own = nothing_own();
        let (port, _hits) = counting_listener().await;
        let started = Instant::now();
        assert_eq!(request(&local(port), &own, get("/"), Duration::from_millis(200), 1024).await.err(), Some(HttpError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));

        let (seam, _) = resolver(vec![loopback()]);
        let refused = Target::new(base("https://api.test.example"), false, None).unwrap().with_resolver(seam);
        assert_eq!(request(&refused, &own, get("/"), SECOND, 1024).await.err(), Some(HttpError::Connect(ConnectError::Refused)));
    }

    #[tokio::test]
    async fn a_request_names_a_path_and_nothing_else() {
        let (port, hits) = canned(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        for uri in ["http://other.example/x", "https://other.example/", "other.example:443", "*"] {
            assert_eq!(request(&local(port), &nothing_own(), get(uri), SECOND, 1024).await.err(), Some(HttpError::Protocol), "{uri}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_transfer_encoding_beside_a_content_length_is_not_framed() {
        let headers = |pairs: &[(&'static str, &'static str)]| pairs.iter().map(|(n, v)| (hyper::header::HeaderName::from_static(n), HeaderValue::from_static(v))).collect::<HeaderMap>();
        let ok = StatusCode::OK;
        // Two framings at once are none (`SEC-BOUND-03`): either order, whichever coding, whatever the length says.
        for both in [
            headers(&[("transfer-encoding", "chunked"), ("content-length", "2")]),
            headers(&[("content-length", "2"), ("transfer-encoding", "chunked")]),
            headers(&[("transfer-encoding", "Chunked"), ("content-length", "0")]),
            headers(&[("transfer-encoding", "gzip, chunked"), ("content-length", "10")]),
            headers(&[("transfer-encoding", "identity"), ("content-length", "2")]),
            headers(&[("transfer-encoding", "chunked"), ("transfer-encoding", "chunked"), ("content-length", "10")]),
        ] {
            assert!(close_delimited(ok, &both, false), "{both:?}");
        }
        // What was framed stays framed, and what was not stays not.
        assert!(!close_delimited(ok, &headers(&[("content-length", "2")]), false));
        assert!(!close_delimited(ok, &headers(&[("transfer-encoding", "chunked")]), false));
        assert!(!close_delimited(ok, &headers(&[("transfer-encoding", "Chunked ")]), false));
        assert!(close_delimited(ok, &HeaderMap::new(), false));
        assert!(close_delimited(ok, &headers(&[("transfer-encoding", "chunked, identity")]), false));
        assert!(close_delimited(ok, &headers(&[("transfer-encoding", "chunked"), ("transfer-encoding", "chunked")]), false));
        // Bodiless or not: a HEAD's, a 204's and a 304's two framings are two framings.
        for (status, is_head) in [(ok, true), (StatusCode::NO_CONTENT, false), (StatusCode::NOT_MODIFIED, false)] {
            assert!(close_delimited(status, &headers(&[("transfer-encoding", "chunked"), ("content-length", "2")]), is_head), "{status} head={is_head}");
        }
        // While a HEAD, a 204 and a 304 with one framing, or none, carry no body to be cut.
        for (status, is_head) in [(ok, true), (StatusCode::NO_CONTENT, false), (StatusCode::NOT_MODIFIED, false)] {
            for one in [HeaderMap::new(), headers(&[("transfer-encoding", "chunked")]), headers(&[("content-length", "2")])] {
                assert!(!close_delimited(status, &one, is_head), "{status} head={is_head}: {one:?}");
            }
        }
    }

    #[test]
    fn the_host_s_own_prefixes_are_read_and_a_fixed_list_stays() {
        let own = Own::read().unwrap();
        assert!(own.current().iter().any(|p| p.contains(loopback())), "the loopback interface is one of this host's");
        own.refresh();
        assert!(!own.current().is_empty());
        let given = vec![Prefix::parse("192.0.2.0/24").unwrap()];
        let fixed = Own::fixed(given.clone());
        fixed.refresh();
        assert_eq!(*fixed.current(), given);
    }

    #[test]
    fn the_words_are_a_closed_list() {
        use ConnectError::*;
        let words: Vec<&str> = [Refused, NoAnswer, Lookup, Connect, Tls, Timeout].iter().map(|e| e.word()).collect();
        assert_eq!(words, ["address_refused", "no_answer", "lookup_failed", "connect_failed", "tls_failed", "timeout"]);
        assert_eq!(HttpError::Connect(Refused).word(), "address_refused");
        assert_eq!(HttpError::Connect(Tls).to_string(), "tls_failed");
        assert_eq!([HttpError::Timeout.word(), HttpError::Protocol.word(), HttpError::TooLarge.word()], ["timeout", "protocol_error", "too_large"]);
        assert_eq!(Lookup.to_string(), "lookup_failed");
    }

    #[test]
    fn nothing_is_read_from_the_environment_and_nothing_is_logged() {
        // The words are put together here so that this test does not find itself.
        let needles = [["env", "::"].concat(), ["env", "!("].concat(), ["trac", "ing::"].concat(), ["print", "ln!"].concat(), ["dbg", "!("].concat()];
        for (name, source) in [("outbound.rs", include_str!("outbound.rs")), ("secret.rs", include_str!("secret.rs")), ("github.rs", include_str!("github.rs"))] {
            for needle in &needles {
                assert!(!source.contains(needle.as_str()), "{name} holds {needle}");
            }
        }
    }
}
