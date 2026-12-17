//! A fake capability socket for the tests: it records each request and answers what the test says.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// What the fake server read of one request.
#[derive(Debug, Clone)]
pub struct Captured {
    pub request_line: String,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Captured {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

pub struct Fake {
    pub sock: PathBuf,
    pub seen: Arc<Mutex<Vec<Captured>>>,
}

impl Fake {
    pub fn requests(&self) -> Vec<Captured> {
        self.seen.lock().unwrap().clone()
    }
}

pub fn temp_dir(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("cm-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A whole HTTP answer with a `Content-Length`.
pub fn answer(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn read_request(stream: &mut UnixStream) -> Option<Captured> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_string();
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let len: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Captured { request_line, headers, body })
}

/// Listens on a new socket; `handler` gives the raw bytes to answer each request with.
pub fn fake(handler: impl Fn(&Captured) -> Vec<u8> + Send + Sync + 'static) -> Fake {
    let dir = temp_dir("sock");
    let sock = dir.join("cap.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let log = Arc::clone(&log);
            let handler = Arc::clone(&handler);
            std::thread::spawn(move || {
                if let Some(req) = read_request(&mut stream) {
                    let resp = handler(&req);
                    log.lock().unwrap().push(req);
                    let _ = stream.write_all(&resp);
                }
            });
        }
    });
    Fake { sock, seen }
}

pub fn grants_fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../fixtures/grants.json")).unwrap()
}

/// A fake socket that answers `GET /_grants` with `grants` and every other request with `rest`.
pub fn with_grants(grants: serde_json::Value, rest: impl Fn(&Captured) -> Vec<u8> + Send + Sync + 'static) -> Fake {
    let body = grants.to_string().into_bytes();
    fake(move |req| {
        if req.request_line.starts_with("GET /_grants ") {
            answer(200, &[("content-type", "application/json")], &body)
        } else {
            rest(req)
        }
    })
}
