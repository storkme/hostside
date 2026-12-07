//! The bridge on the guest's loopback: what every tool in the sandbox can
//! reach, since no tool speaks the vsock (proposal 0003, section 11; the
//! review's F-2).
//!
//! It listens on `127.0.0.1` alone and speaks two things a tool takes from
//! `HTTPS_PROXY` or `ALL_PROXY`:
//!
//! - **SOCKS5** (RFC 1928, method 0, `CONNECT` alone), and
//! - **HTTP `CONNECT`** (RFC 9110), which it answers itself, so that the
//!   host's proxy never sees an HTTP byte.
//!
//! Every connection is then forwarded **by name**: the bridge opens a
//! vsock connection to the host's proxy (CID 2, the port the kernel's
//! command line names) and makes a SOCKS5 `CONNECT` request with the name
//! as the tool gave it, a domain or an address written as one; the host
//! judges the name and the answers of its lookup, and connects or refuses.
//! A refusal reaches the tool in its own dialect: the proxy's reply code to
//! a SOCKS5 client, and to an HTTP one a status that says which kind it was
//! ([`http_refusal`]), so a build tool can tell "not allowed now" from "the
//! proxy fails".
//! After the proxy's reply the tunnel is **framed** in both directions
//! (`data`, `fin`, `rst`), so an end of one stream travels, which a
//! half-close of a vsock does not (section 5). Plain HTTP is not served:
//! `CONNECT` alone, every other method is a 405 (Q-23 stands).
//!
//! It holds at most [`CONNECTIONS`] at once and closes more as accepted.
//! It logs counts and the proxy's replies, never a name.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::vsock::{Stream, VMADDR_CID_HOST};

/// The most connections held at once.
pub const CONNECTIONS: usize = 64;
/// The most bytes of an HTTP request head read before its end is found.
pub const HEAD_MAX: usize = 16 << 10;
/// The longest name forwarded (RFC 1928's limit for a SOCKS5 name).
pub const NAME_MAX: usize = 253;

enum Way {
    Socks5,
    Http,
}

pub struct Bridge {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl Bridge {
    /// The bridge on `listen`, to the proxy at (`cid`, `proxy_port`).
    pub fn start(listen: SocketAddr, cid: u32, proxy_port: u32) -> io::Result<Bridge> {
        let listener = TcpListener::bind(listen)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        std::thread::Builder::new()
            .spawn(move || accept(listener, cid, proxy_port, stopped))
            .map_err(io::Error::other)?;
        Ok(Bridge { address, stop })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the accept, which then sees it is to stop.
        let _ = TcpStream::connect(self.address);
    }
}

fn accept(listener: TcpListener, cid: u32, proxy_port: u32, stop: Arc<AtomicBool>) {
    let live = Arc::new(AtomicUsize::new(0));
    let mut count = 0u64;
    for client in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(client) = client else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= CONNECTIONS {
            live.fetch_sub(1, Ordering::SeqCst);
            crate::log!("bridge: a connection closed at the cap ({CONNECTIONS})");
            continue;
        }
        count += 1;
        let held = Arc::clone(&live);
        let spawned = std::thread::Builder::new().spawn(move || {
            handle(client, cid, proxy_port, count);
            held.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Where a tool asked to go: a name as given, 1 to [`NAME_MAX`] bytes of
/// it, and a port. Never logged.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    name: Vec<u8>,
    port: u16,
}

/// The most a tool may take over its handshake, so an unfinished one cannot
/// hold a connection of the cap for long.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn handle(mut client: TcpStream, cid: u32, proxy_port: u32, n: u64) {
    let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let mut first = [0u8; 1];
    match client.peek(&mut first) {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }
    let mut reader = match client.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let (target, way) = if first[0] == 0x05 {
        match socks5_handshake(&mut reader) {
            Ok(t) => (t, Way::Socks5),
            Err(rep) => {
                let _ = client.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]);
                crate::log!("bridge: connection {n} (socks5) refused at its handshake, reply {rep}");
                return;
            }
        }
    } else {
        match http_connect_handshake(&mut reader) {
            Ok(t) => (t, Way::Http),
            Err(status) => {
                let _ = client.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                );
                let code = status.split(' ').next().unwrap_or("?");
                crate::log!("bridge: connection {n} (http) refused at its handshake, {code}");
                return;
            }
        }
    };
    drop(reader);
    let _ = client.set_read_timeout(None);
    let _ = client.set_nodelay(true);
    // By name, as a SOCKS5 CONNECT, to the host's proxy.
    let cid = if cid == 0 { VMADDR_CID_HOST } else { cid };
    let proxy = match proxy_connect(cid, proxy_port, &target) {
        Ok(stream) => stream,
        Err(rep) => {
            match way {
                Way::Socks5 => {
                    let _ = client.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]);
                }
                Way::Http => {
                    let _ = client.write_all(http_refusal(rep).as_bytes());
                }
            }
            crate::log!("bridge: connection {n} refused by the proxy, reply {rep}");
            return;
        }
    };
    // The tool's own success reply, in its own dialect, now that the proxy's
    // has come: nothing of the proxy's is forwarded (its reply tells an
    // address, which is the host's business).
    let written = match way {
        Way::Socks5 => client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        Way::Http => client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
    };
    if written.is_err() {
        crate::log!("bridge: connection {n} ended before its reply");
        return;
    }
    crate::log!("bridge: connection {n} connected");
    if let Ok((host_w, host_r)) = crate::conn::Conn::new(proxy) {
        crate::tunnel::relay(client, host_w, host_r);
    }
    crate::log!("bridge: connection {n} ended");
}

/// What a tool that asked by HTTP `CONNECT` is answered when the host's
/// proxy did not make the connection: a status by the proxy's SOCKS5 reply
/// code, and one line of text. The line says what the code says and no more:
/// no name, no address, no list, no profile's name.
///
/// - `02`, the proxy's own judgement (the name is not allowed, is no name
///   it takes, the port, the address rule, the policy changed): `403`, and
///   the line names every one of these causes and ends with a remedy,
///   since the code does not say which of them it was: whoever runs the
///   sandbox can change the profile (though no profile changes a refused
///   port, a bad name or the address rule);
/// - `04`, the outside did not answer (no answer to the lookup, or not in
///   time; unreachable; no handshake in time): `504`;
/// - `05`, the outside refused the connection: `502`;
/// - anything else (`01`, a proxy that cannot be reached or does not speak
///   SOCKS5 among them): `502`.
fn http_refusal(rep: u8) -> String {
    let (status, text) = match rep {
        0x02 => ("403 Forbidden", "sandbox: the sandbox's network profile does not allow this connection: the host or port is not on its list, the name or address is one no profile reaches, or the profile is deny-all or its window has closed; whoever runs the sandbox can change the profile"),
        0x04 => ("504 Gateway Timeout", "sandbox: the host could not be reached"),
        0x05 => ("502 Bad Gateway", "sandbox: the host refused the connection"),
        _ => ("502 Bad Gateway", "sandbox: the proxy could not make the connection"),
    };
    format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}\n", text.len() + 1)
}

/// SOCKS5, the server's side: greeting and request read, `CONNECT` to a
/// name taken; anything else is a reply code and the connection's end.
fn socks5_handshake(client: &mut TcpStream) -> Result<Target, u8> {
    let mut head = [0u8; 2];
    read_exact(client, &mut head).map_err(|_| 0xff)?;
    if head[0] != 0x05 {
        return Err(0xff);
    }
    let mut methods = vec![0u8; head[1] as usize];
    read_exact(client, &mut methods).map_err(|_| 0xff)?;
    if !methods.contains(&0) {
        return Err(0xff);
    }
    client.write_all(&[5, 0]).map_err(|_| 0xff)?;
    let mut req = [0u8; 4];
    read_exact(client, &mut req).map_err(|_| 0x01)?;
    if req[0] != 0x05 {
        return Err(0x01);
    }
    if req[1] != 0x01 {
        return Err(0x07);
    }
    if req[2] != 0 {
        return Err(0x01);
    }
    let name: Vec<u8> = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            read_exact(client, &mut a).map_err(|_| 0x01)?;
            Ipv4Addr::from(a).to_string().into_bytes()
        }
        3 => {
            let mut len = [0u8; 1];
            read_exact(client, &mut len).map_err(|_| 0x01)?;
            let n = len[0] as usize;
            if n == 0 || n > NAME_MAX {
                return Err(0x08);
            }
            let mut name = vec![0u8; n];
            read_exact(client, &mut name).map_err(|_| 0x01)?;
            name
        }
        4 => {
            let mut a = [0u8; 16];
            read_exact(client, &mut a).map_err(|_| 0x01)?;
            std::net::Ipv6Addr::from(a).to_string().into_bytes()
        }
        _ => return Err(0x08),
    };
    let mut port = [0u8; 2];
    read_exact(client, &mut port).map_err(|_| 0x01)?;
    let port = u16::from_be_bytes(port);
    if port == 0 || !name_is_forwardable(&name) {
        return Err(0x02);
    }
    Ok(Target { name, port })
}

/// HTTP `CONNECT`, the proxy's side: the request head read to its end and
/// dropped, the target taken from the request line; anything else is a
/// status and the connection's end.
fn http_connect_handshake(client: &mut TcpStream) -> Result<Target, &'static str> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        match client.read(&mut byte) {
            Ok(0) => return Err("400 Bad Request"),
            Ok(_) => {
                head.push(byte[0]);
                if head.len() > HEAD_MAX {
                    return Err("431 Request Header Fields Too Large");
                }
                if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("400 Bad Request"),
        }
    }
    let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[..line_end]);
    let line = line.trim_end_matches('\r');
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err("400 Bad Request");
    }
    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err("405 Method Not Allowed");
    }
    let (host, port) = parse_authority(target).ok_or("400 Bad Request")?;
    if port == 0 || host.is_empty() || host.len() > NAME_MAX || !name_is_forwardable(host.as_bytes()) {
        return Err("400 Bad Request");
    }
    Ok(Target { name: host.into_bytes(), port })
}

/// `host:port`, or `[v6]:port`.
fn parse_authority(target: &str) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let at = target.rfind(':')?;
    let host = &target[..at];
    let port = target[at + 1..].parse().ok()?;
    Some((host.to_string(), port))
}

/// A name the bridge forwards: printable ASCII, and none of the few bytes
/// a request line or a SOCKS5 field would be cut by. Whether it is allowed
/// is the host's judgement, by this name.
fn name_is_forwardable(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name.iter().all(|&b| b.is_ascii_graphic() && b != b'/' && b != b'\\' && b != b'@')
}

/// The client's side of SOCKS5, to the host's proxy: greeting, request by
/// name, reply. `Err(rep)` is the proxy's reply code, or 1 for a fault.
fn proxy_connect(cid: u32, proxy_port: u32, target: &Target) -> Result<Stream, u8> {
    let mut host = Stream::connect(cid, proxy_port).map_err(|_| 0x01)?;
    let fail = |_e| 0x01;
    host.write_all(&[5, 1, 0]).map_err(fail)?;
    let mut reply = [0u8; 2];
    read_exact(&mut host, &mut reply).map_err(fail)?;
    if reply != [5, 0] {
        return Err(0x01);
    }
    let mut request = Vec::with_capacity(7 + target.name.len());
    request.extend_from_slice(&[5, 1, 0, 3, target.name.len() as u8]);
    request.extend_from_slice(&target.name);
    request.extend_from_slice(&target.port.to_be_bytes());
    host.write_all(&request).map_err(fail)?;
    let mut head = [0u8; 4];
    read_exact(&mut host, &mut head).map_err(fail)?;
    if head[0] != 0x05 {
        return Err(0x01);
    }
    let rep = head[1];
    let skip = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            read_exact(&mut host, &mut len).map_err(fail)?;
            1 + len[0] as usize + 2
        }
        _ => return Err(0x01),
    };
    let mut rest = vec![0u8; skip];
    read_exact(&mut host, &mut rest).map_err(fail)?;
    if rep != 0 {
        return Err(rep);
    }
    Ok(host)
}

pub(crate) fn read_exact<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed")),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        assert_eq!(parse_authority("example.com:443"), Some(("example.com".into(), 443)));
        assert_eq!(parse_authority("[2001:db8::1]:443"), Some(("2001:db8::1".into(), 443)));
        assert_eq!(parse_authority("example.com"), None);
        assert_eq!(parse_authority("example.com:0"), Some(("example.com".into(), 0)));
        assert_eq!(parse_authority("a:b"), None);
        assert_eq!(parse_authority("1.2.3.4:80"), Some(("1.2.3.4".into(), 80)));
    }

    #[test]
    fn names_forwardable() {
        assert!(name_is_forwardable(b"crates.io"));
        assert!(name_is_forwardable(b"1.2.3.4"));
        assert!(!name_is_forwardable(b""));
        assert!(!name_is_forwardable(b"a b"));
        assert!(!name_is_forwardable(b"a/b"));
        assert!(!name_is_forwardable(b"a@b"));
        assert!(!name_is_forwardable(b"a\\b"));
        assert!(!name_is_forwardable(&[0xff]));
        assert!(!name_is_forwardable(&vec![b'a'; NAME_MAX + 1]));
        assert!(name_is_forwardable(&vec![b'a'; NAME_MAX]));
    }

    /// A proxy's refusal, as an HTTP client is told: the status by the reply
    /// code, a body of one line whose length is the one declared, and
    /// nothing after it.
    #[test]
    fn a_refusal_in_http_says_which_kind() {
        let cases = [
            (0x02, "403 Forbidden", "sandbox: the sandbox's network profile does not allow this connection: the host or port is not on its list, the name or address is one no profile reaches, or the profile is deny-all or its window has closed; whoever runs the sandbox can change the profile\n"),
            (0x04, "504 Gateway Timeout", "sandbox: the host could not be reached\n"),
            (0x05, "502 Bad Gateway", "sandbox: the host refused the connection\n"),
            (0x01, "502 Bad Gateway", "sandbox: the proxy could not make the connection\n"),
            (0x03, "502 Bad Gateway", "sandbox: the proxy could not make the connection\n"),
            (0xff, "502 Bad Gateway", "sandbox: the proxy could not make the connection\n"),
        ];
        for (rep, status, body) in cases {
            let answer = http_refusal(rep);
            let (head, got_body) = answer.split_once("\r\n\r\n").expect("a head and a body");
            let mut lines = head.split("\r\n");
            assert_eq!(lines.next(), Some(format!("HTTP/1.1 {status}").as_str()), "reply {rep:#04x}");
            let headers: Vec<&str> = lines.collect();
            assert_eq!(
                headers,
                ["Content-Type: text/plain", format!("Content-Length: {}", body.len()).as_str(), "Connection: close"],
                "reply {rep:#04x}"
            );
            assert_eq!(got_body, body, "reply {rep:#04x}");
            assert_eq!(body.lines().count(), 1);
        }
    }

    #[test]
    fn the_http_head_is_parsed() {
        let server = Arc::new(TcpListener::bind("127.0.0.1:0").unwrap());
        let addr = server.local_addr().unwrap();
        let cases: Vec<(&[u8], Result<Target, &str>)> = vec![
            (b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\nProxy-Connection: keep-alive\r\n\r\n".as_slice(),
             Ok(Target { name: b"crates.io".to_vec(), port: 443 })),
            (b"GET http://crates.io/ HTTP/1.1\r\nHost: crates.io\r\n\r\n".as_slice(), Err("405 Method Not Allowed")),
            (b"CONNECT crates.io HTTP/1.1\r\n\r\n".as_slice(), Err("400 Bad Request")),
            (b"connect [::1]:443 HTTP/1.0\r\n\r\n".as_slice(), Ok(Target { name: b"::1".to_vec(), port: 443 })),
        ];
        for (bytes, want) in cases {
            let s = Arc::clone(&server);
            let t = std::thread::spawn(move || {
                let (c, _) = s.accept().unwrap();
                http_connect_handshake(&mut c.try_clone().unwrap())
            });
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(bytes).unwrap();
            assert_eq!(t.join().unwrap(), want, "{:?}", String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn the_socks5_greeting_is_parsed() {
        let server = Arc::new(TcpListener::bind("127.0.0.1:0").unwrap());
        let addr = server.local_addr().unwrap();
        fn run<F: FnOnce(&mut TcpStream) + Send + 'static>(server: &Arc<TcpListener>, addr: SocketAddr, client: F) -> Result<Target, u8> {
            let s = Arc::clone(server);
            let t = std::thread::spawn(move || {
                let (c, _) = s.accept().unwrap();
                socks5_handshake(&mut c.try_clone().unwrap())
            });
            let mut c = TcpStream::connect(addr).unwrap();
            eprintln!("test: connected");
            client(&mut c);
            eprintln!("test: client done");
            let r = t.join().unwrap();
            eprintln!("test: server done {r:?}");
            r
        }
        let name = |c: &mut TcpStream| {
            let mut reply = [0u8; 2];
            c.write_all(&[5, 2, 0, 2]).unwrap();
            c.read_exact(&mut reply).unwrap();
            c.write_all(&[5, 1, 0, 3, b"crates.io".len() as u8]).unwrap();
            c.write_all(b"crates.io").unwrap();
            c.write_all(&443u16.to_be_bytes()).unwrap();
        };
        assert_eq!(run(&server, addr, name), Ok(Target { name: b"crates.io".to_vec(), port: 443 }));
        let udp = |c: &mut TcpStream| {
            let mut reply = [0u8; 2];
            c.write_all(&[5, 1, 0]).unwrap();
            c.read_exact(&mut reply).unwrap();
            c.write_all(&[5, 3, 0, 1, 1, 2, 3, 4, 0, 80]).unwrap();
        };
        assert_eq!(run(&server, addr, udp), Err(0x07));
        let v4 = |c: &mut TcpStream| {
            let mut reply = [0u8; 2];
            c.write_all(&[5, 1, 0]).unwrap();
            c.read_exact(&mut reply).unwrap();
            c.write_all(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80]).unwrap();
        };
        assert_eq!(run(&server, addr, v4), Ok(Target { name: b"1.2.3.4".to_vec(), port: 80 }));
        let nomethod = |c: &mut TcpStream| {
            c.write_all(&[5, 1, 1]).unwrap();
        };
        assert_eq!(run(&server, addr, nomethod), Err(0xff));
    }
}
