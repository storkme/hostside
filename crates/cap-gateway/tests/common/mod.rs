//! What the end-to-end tests share: a caller that speaks the bytes a
//! capability front would on a Unix socket, and (`hub`) a code host for the
//! kinds that carry a credential.
//!
//! Each test file is its own crate and uses a part of this, so what one
//! leaves unused is not dead.
#![allow(dead_code)]

pub mod hub;

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// A key made for tests alone (`openssl genrsa 2048`), the one `src/github.rs`
/// tests with: the base64 of its PKCS#1 form, the PEM around it put on below.
pub const KEY: &[&str] = &[
    "MIIEowIBAAKCAQEAp0uAJd9OZtLlbdhMa2JspGOx1uRetvxOSYNClftzgFHwJRBIH6kF+6UMMA3pLi1NLnkpkvydEfdpOrnFhDNR",
    "UZOn51P4h5AZUmaGPSHlTv3qk99tFkERP2RomPu9YFalMC4UfUVARZ3epjG1fc5LieVW0I7X7/CAggqjVsSRbMUzaXvLq9K4LGDi",
    "2m3LNIakGmbP4kqXy1cKIzauN9Dt9bUiNDOtDl+V6MS2ShYmj+SLVwBCocR9jff3OsB7OQq4ei4vcpwKhcgt8G/nCQk6T0rfTmvI",
    "UmzPteVAVdIGkwMYj5IAJ/3MRHElnMEEsuB63T1nqDlfqaD+GClC7NxLyQIDAQABAoIBAAHuWH8naklimw8aTjrplsEyUBlsk9rN",
    "g5sfeQXphX8B6YSWARnrdEQZttZGdm5bGI8mJLvISNX0bgPYl9rwXpqM7dg/czWTLSjZaEIdowU9ku1flXiw3TtgkNprAnfRldD+",
    "ISxEGVgyxXqHEmlOhHdZCdHfUKCgHS2f5FxSQvvEFkUqsnff7MI1mAIwFu++Lz4BODyfkoSUfFtJ8oM92SE64MroDRSp4x+XFmJv",
    "StdLD3jYIJk67cPozl3bcPLoDRQ2J97GGVIdEHBnPEeaMBgxGYES+MV7eHwfVA33JgaDY9rzJuFBktrEK9DdWRNC2rASXnaghJru",
    "jCsfHcVlzXECgYEA3WaS9UpQo4TJ0SYKaLgI5pLzbv6AC72tmJHfsxtcAyM3bn5pZDfZo3jYMk0M3sB6LnBT/eiavt86P3UCzquj",
    "CZlcOeOcORCCL6NFvF+nbNR1ycoDdzp4UFhOyqnw57pnteoDOiqfy4o2Nhtm7wc8R2aN992PSGaHtlgQcL1xY7ECgYEAwXBavk/7",
    "EYnESrU1obUgLtmSG+6tLzNrP4IgeIFB5yY+yJqTVtoJYc7EwJcoIowqBGeiJNelC/RWMFxmLyEa1bK9+2/b46BouNP6yUvY+bVp",
    "1ZMi88zwuhUWRvBY9IYUfPhZA92W0Yw9ZSRaB2LsdfPlNPXK9xIc2+AMVg0T55kCgYEAkW1XCpgN79rBVghOvgpkjk/oZvf008F7",
    "zcPD1Lob7lOrjYCraZDl/GLcX+4MjiSQHQDbquSnAMlQUW5isa48IYoC8mN3smQNn4z3uYx7RRkpZaq0LBTUArJ+ztBh1VSz2uIj",
    "zIlC/UeD5HaLXma6SYwrpKx7+Wqfqj6eTe+iE4ECgYBy9jgn5Na83JiZIcrm+QNQdKO+EAJDDBcQHmD33THykys7A4rPUjPDOiR6",
    "pRsINS7/gSu/I54GVccnZLKiDdWp7Vm1ZgxT4tB6EBl6qqYf+a4VbSWXqVPj84ZS0KK9aDYi82HLx1TL4sHWK12KCEOp8jJlYDKo",
    "1c3q6uPJ/Gm4+QKBgBtiRWz4UGm6SehSttUoqwXIub2Ox+mHj8phYm3R8sD8UBpIaK9yj9ZYOI72zPvaEZUAhYGyCOGG7nkxayYK",
    "kfnMnoDOUJUWLJwQlSt0WrMsrGtUPE+VHkwPWE1KALqfpV03gyS3zSRHeSCetD6PS41rxK0KBsI6n+RJaLBRa1ls",
];

/// The second of `src/github.rs`'s two, for an App that is not the first one's. Written down
/// and not made in the test: the `openssl` of macOS (LibreSSL) has other options.
const KEY_TWO: &[&str] = &[
    "MIIEowIBAAKCAQEAsqzzm/1KlLfOuy5Sd7Es6T/ivGL31uKojXmWASC2Mrp4y7c/Q7pEW3S9p7w1w8dNlkrza+G9IiAxtwIImsro",
    "TvJHpbvYjcsSWAOOBqUdaJFdZB/Fvfcj6daGzrRjKBPM7ewO3dh8LMEOS5N1S66Yeds0QbJOGaH7KtsvxG86jBosnG3VqN+svy6h",
    "D+xZMqPjbyC3lBGFuUn/LxwhEOmW9x8tA/WcF/aoAGuOTyjReLYiLq23x86ECArO22xQfr5cvbqK7M+1Ck+p27aBOs6xSAIxZsxq",
    "egRQYAOE0hOjJqwSvqlvYbVlAILsNc/y1/MSfYh19f89ZIg4S+iYhY9gtwIDAQABAoIBAAr8WlAdfz/smz/kBbsJQD8pJ+o4VY+3",
    "SPDF6ISyO7GbyICSCEhERB6xa1XMWyvp7anPeu8HpqbZ/uSHMfs+fZEZEXGtvo9dTIfv1AQxk8DRq0HUOEbJUsJ2Z7x+19fne8Kn",
    "MHTQcjYYOqZH7z7TgdmAMlLVwTqPPI+ygVndEub5PJ4Tf2nY8oR/O1CXZvdZJbPtTr3oGpXKzR0j7fk1sEii8DmJmFhMXib3Uif4",
    "ZwtvWjqPmmu/I5Dn6Tx3O85dwpvIQdjbCpuKUm9pvYYAsDRtdqnq2eyksHX0urqTMLITAkiseimVzltUViquj6idHkPTvves2NYG",
    "/V5peujDSKECgYEA6SfMthOMVtPYxa1Dfr76gWK3UwhfBLEx71+irQtbGorPWA6NAPlcj60s8FhYXgUyitZC8cdTSgfkstWHoLIv",
    "6ylsLF0R9jFdmKt9ChZajnxmp3OIWGLX9gHxqiTnRdW4OiR1aj0hFDlXWgsF/pU5RCW5MvWU0Dkm7SEVphsnt6ECgYEAxC6kZVnG",
    "DNyUiu8dJNztEpDfxdy90CqpjgT3FFWgsC46PXAJKEsPePeSBq1eQJKmpnCJtuQUOOLMfUQHa9BlVyXFGfjcbvuzpiea1NX6lknF",
    "Na7v1oe2Re7QZ7Jrd0CEQxnqptOUKQ/u5g8rhE6e0Bf1thgHif0sB3LxGp2ZWVcCgYEAsLFKwEl8N2kAhH5UAj+1FEy9ZZ2YdLPc",
    "he3SGJXcivbbP353eV+AuBmjTtmEzmvd672IqjZGdnoY5TZRPIUNL4gKxGwb6plqtwJvFi/unMDGAuzZTTJLO9IpVKn24sOeg+GR",
    "YdvFr8/s1P45or9v0KdN/MKD7nEBgP9rqqA1r0ECgYBvNPlfsloAJHHXp9/fa5S/t3wBzzWR8P0YUlw1HKzv8eR1uzKVsqbcrYoL",
    "Wu9Yr0jkhFqsX/HOpVHBmHSUexdXJUPrixR5nRijEURFbd6UntC5s6ak910tm0hr38nnWZ0f5GsNklYkSLHlm6fRYjfIQiy4wjpT",
    "0D3LIy7lJX0uFQKBgG9TUnLbVp7SwsfkSRKu6ehRy9+4yfQLDwk65DQ0/aMrY3OaWws21AgbD/poeWjht1Yuv3v35R89PvP76rVp",
    "1UcZz4H23FLisKS789337dqIwQ9etVX+jUIqtMUNJdqkmTn4miptCquSzq3r8eFsuUhHP/FB2XuANLlGE4Fxe0lh",
];

fn pem(key: &[&str]) -> String {
    let label = "RSA PRIVATE KEY";
    format!("-----{} {label}-----\n{}\n-----{} {label}-----\n", "BEGIN", key.join("\n"), "END")
}

/// The App's private key for a code host of the tests' own.
pub fn app_pem() -> String {
    pem(KEY)
}

pub fn second_app_pem() -> String {
    pem(KEY_TWO)
}

pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The body ended as its framing said it would: all of a `Content-Length`,
    /// or a chunked body's last chunk.
    pub whole: bool,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&self.body)))
    }

    pub fn refusal(&self) -> (u16, &str) {
        (self.status, self.header("capability-refusal").unwrap_or("-"))
    }

    /// Everything a caller was sent, as text: to look for what must not be in it.
    pub fn text(&self) -> String {
        let mut out = format!("{}\n", self.status);
        for (n, v) in &self.headers {
            out.push_str(&format!("{n}: {v}\n"));
        }
        out.push_str(&String::from_utf8_lossy(&self.body));
        out
    }
}

pub fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: cap\r\n");
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    if !body.is_empty() && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")) {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn parse(raw: &[u8]) -> Reply {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let rest = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let find = |name: &str| headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    let (body, whole) = if find("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let (mut body, mut at, mut whole) = (Vec::new(), 0usize, false);
        while let Some(end) = rest[at..].windows(2).position(|w| w == b"\r\n") {
            let Ok(size) = usize::from_str_radix(String::from_utf8_lossy(&rest[at..at + end]).trim(), 16) else { break };
            at += end + 2;
            if size == 0 {
                whole = true;
                break;
            }
            if at + size > rest.len() {
                body.extend_from_slice(&rest[at..]);
                break;
            }
            body.extend_from_slice(&rest[at..at + size]);
            at += size + 2;
            if at > rest.len() {
                break;
            }
        }
        (body, whole)
    } else if let Some(len) = find("content-length").and_then(|v| v.parse::<usize>().ok()) {
        (rest.to_vec(), rest.len() == len)
    } else {
        (rest.to_vec(), rest.is_empty())
    };
    Reply { status, headers, body, whole }
}

/// One request on a connection of its own, read to the connection's end. The gateway may refuse
/// from the head and close with the rest unread, and a write then fails with the answer already
/// there to read (always on macOS, whose socket buffers are small): so it is read, as the
/// front reads it.
pub async fn call(sock: &Path, request: &[u8]) -> Reply {
    let mut stream = UnixStream::connect(sock).await.unwrap();
    if let Err(e) = stream.write_all(request).await {
        assert!(matches!(e.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected), "{e}");
    }
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw)).await.expect("the gateway did not finish its answer");
    parse(&raw)
}

/// The bytes a connection answers with, to its end: none, for one closed unread.
pub async fn raw(sock: &Path, request: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(sock).await.unwrap();
    let _ = stream.write_all(request).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await.expect("the connection stayed open");
    out
}

pub async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(5), "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
