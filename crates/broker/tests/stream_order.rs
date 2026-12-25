//! A `/stream`'s relay, frame by frame, with the test as the guest's agent (HS-312): what each
//! half says to the guest and to the client, in what order, and what it waits for before it does.

mod common;
use common::*;
use hostside_proto::frame::{self, Found};
use hostside_proto::proto::ty;
use serde_json::json;
use std::io::Write;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Longer than any wait below: a linger that must not be what ends a stream.
const LONG: Duration = Duration::from_secs(60);

/// The guest's side of one tunnel.
struct Guest {
    io: std::os::unix::net::UnixStream,
    _held: std::sync::mpsc::Sender<()>,
}

impl Guest {
    fn say(&mut self, t: u8, payload: &[u8]) {
        frame::write(&mut self.io, t, payload).unwrap();
    }

    /// The next frame from the broker; `None` once the connection ended, in a frame or between two.
    async fn hear(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut io = self.io.try_clone().unwrap();
        io.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tokio::task::spawn_blocking(move || match frame::read(&mut io) {
            Ok(Ok(Found::Frame(t, p))) => Some((t, p)),
            Ok(Ok(Found::Closed)) => None,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => None,
            other => panic!("the broker neither spoke nor left: {other:?}"),
        })
        .await
        .unwrap()
    }

    /// Every frame up to the connection's end: the types, and the data joined.
    async fn hear_all(&mut self) -> (Vec<u8>, Vec<u8>) {
        let (mut types, mut data) = (vec![], vec![]);
        while let Some((t, p)) = self.hear().await {
            if t == ty::TUNNEL_DATA {
                data.extend_from_slice(&p);
            } else {
                types.push(t);
            }
        }
        (types, data)
    }
}

/// A sandbox and one stream to it. `first` is written by the guest in one piece with its `ok`.
async fn open(linger: Duration, first: &[(u8, &[u8])]) -> (H, UnixStream, Guest) {
    let h = start_with(|s| s.replacen("extend_max_ms = 600000\n", "extend_max_ms = 600000\nlong_calls_max = 1\n", 1)).await;
    h.app.set_stream_linger(linger);
    let name = h.create("assistant", json!({})).await;
    let (tx, rx) = std::sync::mpsc::channel();
    h.fake.lock().unwrap().tunnel_to = Some(tx);
    let mut client = UnixStream::connect(h.sock("assistant")).await.unwrap();
    let ask = format!(
        "POST /v1/sandboxes/{name}/stream?port=8080 HTTP/1.1\r\nHost: broker\r\nConnection: upgrade\r\nUpgrade: hostside-stream\r\nContent-Length: 0\r\n\r\n"
    );
    client.write_all(ask.as_bytes()).await.unwrap();
    let (io, held) = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(10)).expect("no connect")).await.unwrap();
    let mut guest = Guest { io, _held: held };
    let mut whole = vec![];
    frame::write(&mut whole, ty::OK, b"{}").unwrap();
    for (t, p) in first {
        frame::write(&mut whole, *t, p).unwrap();
    }
    guest.io.write_all(&whole).unwrap();
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    (h, client, guest)
}

async fn read_to_end(client: &mut UnixStream) -> Vec<u8> {
    let mut got = vec![];
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut got)).await.expect("the client's stream did not end").unwrap();
    got
}

/// The stream is over: its slot is back, and its one event says how it opened and what crossed.
async fn over(h: &H, bytes_in: i64, bytes_out: i64) {
    h.until("the stream's event", |h| h.sql::<i64>("SELECT count(*) FROM events WHERE op = 'stream'") == 1).await;
    let said: String = h.sql("SELECT status || ' ' || bytes_in || ' ' || bytes_out FROM events WHERE op = 'stream'");
    assert_eq!(said, format!("101 {bytes_in} {bytes_out}"));
    let free = "hostside_long_calls{client=\"assistant\"} 0\n";
    for _ in 0..100 {
        if h.metrics().await.contains(free) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the stream's slot was not given back");
}

/// What the client sent before it closed its side comes first, whole, and then one `fin`, though
/// the guest took none of it until the client had closed. Both sides done, nothing is reset.
#[tokio::test]
async fn the_fin_comes_after_everything_read_ahead() {
    let (h, mut client, mut guest) = open(LONG, &[]).await;
    let sent: Vec<u8> = (0..960usize << 10).map(|i| (i / 7) as u8).collect();
    tokio::time::timeout(Duration::from_secs(10), client.write_all(&sent)).await.expect("not read ahead").unwrap();
    client.shutdown().await.unwrap();
    let mut data = vec![];
    loop {
        match guest.hear().await.expect("ended before the fin") {
            (ty::TUNNEL_DATA, p) => data.extend_from_slice(&p),
            (t, _) => {
                assert_eq!(t, ty::TUNNEL_FIN);
                break;
            }
        }
    }
    assert!(data == sent, "{} bytes of {}", data.len(), sent.len());
    guest.say(ty::TUNNEL_DATA, b"bye");
    guest.say(ty::TUNNEL_FIN, &[]);
    assert_eq!(read_to_end(&mut client).await, b"bye");
    assert_eq!(guest.hear_all().await, (vec![], vec![]), "a clean end resets nothing");
    over(&h, sent.len() as i64, 3).await;
}

/// A guest silent after the client's `fin` has the linger, then a `rst`; the client's stream ends.
#[tokio::test]
async fn a_silent_guest_is_reset_once_the_linger_has_passed() {
    let linger = Duration::from_millis(600);
    let (h, mut client, mut guest) = open(linger, &[]).await;
    client.shutdown().await.unwrap();
    let asked = Instant::now();
    assert_eq!(guest.hear().await.unwrap().0, ty::TUNNEL_FIN);
    assert!(asked.elapsed() < linger, "the fin waited for the linger");
    assert_eq!(guest.hear().await.unwrap().0, ty::TUNNEL_RST);
    assert!(asked.elapsed() >= linger, "reset after {:?}", asked.elapsed());
    assert!(guest.hear().await.is_none());
    assert_eq!(read_to_end(&mut client).await, b"");
    over(&h, 0, 0).await;
}

/// The guest closes first: the client reads its end and may send for as long as it likes, and
/// the stream is over with the client's own `fin`, at once and with no `rst`.
#[tokio::test]
async fn a_guest_that_closed_first_still_takes_what_the_client_sends() {
    let (h, mut client, mut guest) = open(Duration::from_millis(100), &[]).await;
    guest.say(ty::TUNNEL_DATA, b"hi");
    guest.say(ty::TUNNEL_FIN, &[]);
    assert_eq!(read_to_end(&mut client).await, b"hi");
    // Several lingers on: the linger is for a client that closed, not for a guest.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.write_all(b"late").await.unwrap();
    assert_eq!(guest.hear().await.unwrap(), (ty::TUNNEL_DATA, b"late".to_vec()));
    client.shutdown().await.unwrap();
    assert_eq!(guest.hear_all().await, (vec![ty::TUNNEL_FIN], vec![]));
    over(&h, 4, 2).await;
}

/// A guest that speaks after its own `fin` is reset at once, and the client gets none of it.
#[tokio::test]
async fn a_guest_that_speaks_after_its_fin_is_reset() {
    for (t, p) in [(ty::TUNNEL_DATA, &b"more"[..]), (ty::TUNNEL_FIN, &[][..])] {
        let (h, mut client, mut guest) = open(LONG, &[]).await;
        guest.say(ty::TUNNEL_DATA, b"all");
        guest.say(ty::TUNNEL_FIN, &[]);
        guest.say(t, p);
        assert_eq!(guest.hear_all().await, (vec![ty::TUNNEL_RST], vec![]), "after {}", ty::name(t));
        assert_eq!(read_to_end(&mut client).await, b"all");
        over(&h, 0, 3).await;
    }
}

/// A guest's `rst`, and its going, end the client's stream and are answered with nothing.
#[tokio::test]
async fn a_guest_that_resets_or_goes_is_told_nothing() {
    for goes in [false, true] {
        let (h, mut client, mut guest) = open(LONG, &[]).await;
        guest.say(ty::TUNNEL_DATA, b"last");
        if goes {
            guest.io.shutdown(std::net::Shutdown::Write).unwrap();
        } else {
            guest.say(ty::TUNNEL_RST, &[]);
        }
        assert_eq!(read_to_end(&mut client).await, b"last");
        assert_eq!(guest.hear_all().await, (vec![], vec![]), "goes: {goes}");
        over(&h, 0, 4).await;
    }
}

/// The client is gone and the guest still sends: the guest gets the client's `fin`, and a `rst`
/// as soon as its bytes have nowhere to go, not at the end of the linger.
#[tokio::test]
async fn a_guest_whose_client_went_is_reset_when_it_sends() {
    let (h, client, mut guest) = open(LONG, &[]).await;
    drop(client);
    assert_eq!(guest.hear().await.unwrap().0, ty::TUNNEL_FIN);
    guest.say(ty::TUNNEL_DATA, b"for nobody");
    assert_eq!(guest.hear_all().await, (vec![ty::TUNNEL_RST], vec![]));
    over(&h, 0, 10).await;
}

/// A stream ended by the guest while a frame toward it is half written: nothing is written into
/// the middle of that frame, no `fin` and no `rst`.
#[tokio::test]
async fn nothing_is_written_into_a_frame_the_guest_did_not_take() {
    let (h, mut client, mut guest) = open(LONG, &[]).await;
    let sent = vec![7u8; 960 << 10];
    tokio::time::timeout(Duration::from_secs(10), client.write_all(&sent)).await.expect("not read ahead").unwrap();
    // Every byte is with the broker, more than the way to the guest holds: a write is blocked.
    tokio::time::sleep(Duration::from_millis(300)).await;
    guest.say(ty::TUNNEL_RST, &[]);
    // The guest reads again a moment later: whatever the broker would still write gets through.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut io = guest.io.try_clone().unwrap();
    let raw = tokio::task::spawn_blocking(move || {
        let mut raw = vec![];
        io.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        std::io::Read::read_to_end(&mut io, &mut raw).unwrap();
        raw
    })
    .await
    .unwrap();
    let (mut left, mut data) = (&raw[..], 0);
    while left.len() >= 5 {
        let len = u32::from_be_bytes(left[..4].try_into().unwrap()) as usize;
        assert_eq!(left[4], ty::TUNNEL_DATA, "a frame after the one that was cut");
        let body = &left[5..left.len().min(4 + len)];
        assert!(body.iter().all(|b| *b == 7), "something was written into the frame that was cut");
        data += body.len();
        left = &left[5 + body.len()..];
    }
    assert!(data > 0 && data < sent.len(), "{data} bytes");
    assert_eq!(read_to_end(&mut client).await, b"");
    over(&h, sent.len() as i64, 0).await;
}

/// The guest's first frames, read by the broker in one piece with its `ok`, are the stream's.
#[tokio::test]
async fn frames_that_came_with_the_ok_are_relayed() {
    let (h, mut client, mut guest) = open(LONG, &[(ty::TUNNEL_DATA, b"early "), (ty::TUNNEL_DATA, b"bird"), (ty::TUNNEL_FIN, b"")]).await;
    assert_eq!(read_to_end(&mut client).await, b"early bird");
    client.shutdown().await.unwrap();
    assert_eq!(guest.hear_all().await, (vec![ty::TUNNEL_FIN], vec![]));
    over(&h, 0, 10).await;
}
