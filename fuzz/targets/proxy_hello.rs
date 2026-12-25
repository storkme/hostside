//! The name check of a tunnel's first record (crates/proxy, tls.rs).
//!
//! - The verdict is the same however the bytes come, and is not changed by what follows them.
//! - No more is held than the record's own 5 + 2^14 bytes.
//! - A hello that passes says the granted name to two other readers as well (rustls, which an
//!   edge may run, and tls-parser), and carries no ECH.
#![no_main]

use hostside_fuzz::Src;
use hostside_proxy::fuzz::{verdict, wanted};
use libfuzzer_sys::fuzz_target;

const NAME: &str = "api.example.com";

fn put16(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn extension(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut out = ty.to_be_bytes().to_vec();
    put16(&mut out, data);
    out
}

fn sni(kind: u8, host: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    put16(&mut out, host);
    out
}

/// A record whose lengths are right, its extensions from the choices.
fn record(s: &mut Src<'_>) -> Vec<u8> {
    let mut extensions = Vec::new();
    // What a server of TLS 1.2 or 1.3 needs before it looks at a name.
    for (ty, data) in [(0x000d, &[0, 2, 4, 3][..]), (0x000a, &[0, 2, 0, 29]), (0x002b, &[2, 3, 4]), (0x0033, &[0, 0])] {
        extensions.extend(extension(ty, data));
    }
    while !s.is_empty() && extensions.len() < 8000 {
        match s.u8() % 6 {
            0 | 1 => {
                let mut list = Vec::new();
                for _ in 0..1 + s.u8() % 2 {
                    let host = if s.u8() % 4 == 0 { s.bytes() } else { s.pick(&[NAME.as_bytes(), b"API.example.com", b"other.example.com", b"api.example.com.", b"api.example.com\0", b""]) };
                    list.extend(sni(s.pick(&[0, 0, 0, 1]), host));
                }
                let mut data = Vec::new();
                put16(&mut data, &list);
                extensions.extend(extension(0, &data));
            }
            2 => extensions.extend(extension(0xfe0d, s.bytes())),
            3 => extensions.extend(extension(0, s.bytes())),
            4 => extensions.extend(extension(s.u16(), s.bytes())),
            _ => extensions.extend_from_slice(s.bytes()),
        }
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(0);
    put16(&mut body, &[0x13, 1, 0xc0, 0x2b]);
    body.extend_from_slice(&[1, 0]);
    put16(&mut body, &extensions);
    let mut out = vec![0x16, 3, 1];
    out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    out.push(1);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend(body);
    out
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();
    let bytes = if how & 1 == 0 { s.0.to_vec() } else { record(&mut s) };

    // As the uplink takes them: no more than asked for, in pieces of the seed's sizes.
    let whole = verdict(&bytes, NAME);
    let step = 1 + usize::from(how >> 1);
    let mut seen: Vec<u8> = Vec::new();
    let mut said = None;
    while said.is_none() && seen.len() < bytes.len() {
        let n = wanted(&seen).min(bytes.len() - seen.len()).min(step);
        assert!(n > 0);
        seen.extend_from_slice(&bytes[seen.len()..seen.len() + n]);
        said = verdict(&seen, NAME);
        assert!(seen.len() <= 5 + (1 << 14), "held {}", seen.len());
    }
    assert_eq!(said, whole, "in pieces and whole");
    if said.is_some() {
        let more = [&seen[..], b"\x16\x03\x01\x00\x05more"].concat();
        assert_eq!(verdict(&more, NAME), said, "what follows changed it");
    }

    if whole == Some(Ok(())) {
        // tls-parser: every host name in every list is the granted one, and there is no ECH.
        let (_, record) = tls_parser::parse_tls_plaintext(&seen).expect("a passed record parses");
        for message in &record.msg {
            let tls_parser::TlsMessage::Handshake(tls_parser::TlsMessageHandshake::ClientHello(hello)) = message else { panic!("a passed record holds {message:?}") };
            let mut names = 0;
            let (rest, extensions) = tls_parser::parse_tls_extensions(hello.ext.expect("extensions")).expect("extensions");
            for extension in extensions {
                match extension {
                    tls_parser::TlsExtension::SNI(list) => {
                        for (kind, name) in list {
                            if kind.0 == 0 {
                                names += 1;
                                assert!(name.eq_ignore_ascii_case(NAME.as_bytes()), "another name passed");
                            }
                        }
                    }
                    tls_parser::TlsExtension::Unknown(ty, _) => assert_ne!(ty.0, 0xfe0d, "ECH passed"),
                    _ => {}
                }
            }
            // tls-parser stops at an extension whose inside it cannot read; the rest is then unsaid.
            assert!(names == 1 || (names == 0 && !rest.is_empty()));
        }
        // rustls, where it takes the hello at all.
        let mut acceptor = rustls::server::Acceptor::default();
        if acceptor.read_tls(&mut &seen[..]).is_ok() {
            if let Ok(Some(accepted)) = acceptor.accept() {
                let hello = accepted.client_hello();
                let name = hello.server_name().expect("rustls read no name");
                assert!(name.eq_ignore_ascii_case(NAME), "rustls read another name");
            }
        }
    }
});
