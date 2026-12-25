//! The frames a guest's agent sends, as the broker reads them (crates/broker, agent.rs) and as
//! `hostside_proto` does (crates/proto): two readers, one answer, in one piece and in many.
//! Then each body: what parses is written and read again the same, and what is shown of a
//! guest's words holds nothing a terminal or a log would act on.
#![no_main]

use bytes::BytesMut;
use hostside_fuzz::{block_on, Io, Src};
use hostside_proto::frame::{self, Found};
use hostside_proto::proto;
use hostsided::agent::{error_of, recv_frame, shown, word, AgentError};
use libfuzzer_sys::fuzz_target;
use serde::{de::DeserializeOwned, Serialize};

#[derive(Debug, PartialEq)]
enum End {
    Clean,
    Cut,
    Bad,
}

type Frames = Vec<(u8, Vec<u8>)>;

fn brokers(bytes: &[u8], seed: u8) -> (Frames, End) {
    let mut io = Io::new(bytes, seed);
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    loop {
        match block_on(recv_frame(&mut io, &mut buf)) {
            Ok(Some(f)) => out.push(f),
            Ok(None) => return (out, End::Clean),
            Err(AgentError::Gone) => return (out, End::Cut),
            Err(AgentError::Bad(_)) => return (out, End::Bad),
            Err(e) => panic!("{e:?}"),
        }
        assert!(buf.len() <= 4 + frame::FRAME_MAX);
    }
}

fn protos(mut bytes: &[u8]) -> (Frames, End) {
    let mut out = Vec::new();
    loop {
        match frame::read(&mut bytes) {
            Ok(Ok(Found::Frame(t, payload))) => out.push((t, payload)),
            Ok(Ok(Found::Closed)) => return (out, End::Clean),
            Ok(Err(_)) => return (out, End::Bad),
            Err(_) => return (out, End::Cut),
        }
    }
}

fn again<T: DeserializeOwned + Serialize>(payload: &[u8]) -> Option<T> {
    let v: T = proto::parse(payload)?;
    let text = proto::body(&v);
    assert!(!text.is_empty());
    let twice: T = proto::parse(&text).expect("what was written does not read");
    assert_eq!(proto::body(&twice), text, "written and read again it is another");
    Some(v)
}

fn framed(s: &mut Src<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    while !s.is_empty() && out.len() < 200_000 {
        let t = s.pick(&[1, 2, 0x11, 0x12, 0x13, 0x16, 0x19, 0x1b, 0x24, 0x27, 0x30, 0x31, 0x40, 0x40]);
        let n = usize::from(s.u16() % 1024);
        let payload = s.take(n);
        frame::write(&mut out, t, payload).expect("a frame in memory");
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, seed) = (s.u8(), s.u8());
    let bytes = if how & 1 == 0 { s.0.to_vec() } else { framed(&mut s) };
    let whole = brokers(&bytes, 0);
    assert_eq!(brokers(&bytes, seed), whole, "in pieces and whole");
    assert_eq!(protos(&bytes), whole, "the broker and the protocol's reader differ");

    let mut written = Vec::new();
    for (t, payload) in &whole.0 {
        assert!(payload.len() < frame::FRAME_MAX);
        frame::write(&mut written, *t, payload).expect("a frame that was read is written");
    }
    assert!(bytes.starts_with(&written));

    for payload in whole.0.iter().map(|(_, p)| &p[..]).chain([s.0]) {
        again::<proto::Ready>(payload);
        again::<proto::Pong>(payload);
        again::<proto::Ok>(payload);
        again::<proto::File>(payload);
        again::<proto::Attached>(payload);
        again::<proto::CmdList>(payload);
        if let Some(exit) = again::<proto::Exit>(payload) {
            let _ = exit.code();
        }
        // The agent's side of the same protocol: the host's requests.
        again::<proto::Exec>(payload);
        again::<proto::FilesPut>(payload);
        again::<proto::Attach>(payload);
        again::<proto::Connect>(payload);
        if let Some(e) = error_of(payload) {
            assert!(e.code.len() <= 64 && e.message.len() <= proto::MESSAGE_MAX, "a message of {}", e.message.len());
            assert!(!e.code.chars().chain(e.message.chars()).any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)));
            assert_eq!(shown(&e.message, proto::MESSAGE_MAX), e.message);
            assert!(word(&e.code).bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        }
    }
});
