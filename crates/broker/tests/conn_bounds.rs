//! What one client can hold of the broker by connecting and saying little has bounds: a socket
//! serves so many connections at once (and another agent's socket does not wait on them), a
//! connection that sends no request is closed, and a request whose body does not come is
//! answered and let go.
//!
//! The waits are shortened for every test of this file (never set back: the tests share the
//! process), so a head or a body has 1.5 s to arrive.

mod common;
use common::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn short() {
    sandbox_broker::agent::shorten_waits_for_tests(1500);
}

#[tokio::test]
async fn a_sockets_connections_have_a_bound_that_is_its_own() {
    short();
    let h = start().await;
    // 256 connections that say nothing fill the assistant's socket.
    let mut held = vec![];
    for _ in 0..256 {
        held.push(UnixStream::connect(h.sock("assistant")).await.unwrap());
    }
    // One more connects (the kernel queues it) and is not served.
    let one_more = tokio::time::timeout(Duration::from_millis(600), h.call("assistant", "GET", "/v1/sandboxes", None)).await;
    assert!(one_more.is_err(), "a 257th connection was served: {}", one_more.unwrap().status);
    // Another agent's socket has its own places.
    let r = tokio::time::timeout(Duration::from_secs(2), h.call("chatbot-a", "GET", "/v1/sandboxes", None))
        .await
        .expect("another agent's socket waited on the assistant's connections");
    assert_eq!(r.status, 200);
    // A place comes back with a connection's end.
    drop(held);
    let r = tokio::time::timeout(Duration::from_secs(5), h.call("assistant", "GET", "/v1/sandboxes", None))
        .await
        .expect("the socket served nothing after its connections ended");
    assert_eq!(r.status, 200);
    // The metrics port, which any local process can reach, is bounded the same way.
    let mut held = vec![];
    for _ in 0..256 {
        held.push(tokio::net::TcpStream::connect(h.metrics).await.unwrap());
    }
    assert!(tokio::time::timeout(Duration::from_millis(600), h.metrics()).await.is_err(), "a 257th metrics connection was served");
    assert_eq!(h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.status, 200);
    drop(held);
    tokio::time::timeout(Duration::from_secs(5), h.metrics()).await.expect("the metrics port served nothing after its connections ended");
}

#[tokio::test]
async fn a_connection_that_sends_no_request_is_closed() {
    short();
    let h = start().await;
    let mut s = UnixStream::connect(h.sock("assistant")).await.unwrap();
    let mut said = vec![];
    // The broker ends it (whatever it says first): the read comes to its end.
    tokio::time::timeout(Duration::from_secs(6), s.read_to_end(&mut said))
        .await
        .expect("a connection that said nothing was kept")
        .unwrap();
    // And one that was used and then left idle, the same.
    let mut s = UnixStream::connect(h.sock("assistant")).await.unwrap();
    s.write_all(b"GET /v1/sandboxes HTTP/1.1\r\nhost: broker\r\n\r\n").await.unwrap();
    let mut said = vec![];
    tokio::time::timeout(Duration::from_secs(6), s.read_to_end(&mut said))
        .await
        .expect("an idle connection was kept")
        .unwrap();
    assert!(said.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&said));
}

#[tokio::test]
async fn a_request_whose_body_does_not_come_is_answered() {
    short();
    let h = start().await;
    let mut s = UnixStream::connect(h.sock("assistant")).await.unwrap();
    let head = "POST /v1/sandboxes HTTP/1.1\r\nhost: broker\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n";
    s.write_all(head.as_bytes()).await.unwrap();
    let mut said = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(6), s.read(&mut said))
        .await
        .expect("a request with no body was waited on")
        .unwrap();
    let said = String::from_utf8_lossy(&said[..n]).to_string();
    assert!(said.starts_with("HTTP/1.1 400"), "{said}");
    assert!(said.contains("broker_bad_request") && said.contains("did not arrive"), "{said}");
}
