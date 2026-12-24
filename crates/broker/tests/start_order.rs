//! A start opens every listener before it serves one: when one cannot be opened, the start's
//! error names it and no client has been served.

mod common;

use common::*;
use hostsided::config::Config;
use std::os::unix::fs::MetadataExt;

/// Starts a broker whose listener named in `says` cannot open, and asks each of `others`.
async fn refused(tag: &str, says: &str, others: &[&str], spoil: impl FnOnce(&std::path::Path, String) -> String) {
    let dir = std::env::temp_dir().join(format!("sbx-order-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_fake, socket) = start_fake().await;
    let text = base_config(socket.to_str().unwrap(), dir.to_str().unwrap(), dir.metadata().unwrap().uid());
    let cfg = Config::parse(&spoil(&dir, text)).unwrap();
    let err = match hostsided::start(cfg).await {
        Ok(_) => panic!("{tag}: started"),
        Err(e) => e,
    };
    assert!(err.contains(says), "{tag}: {err}");
    for client in others {
        let sock = dir.join(client).join("api.sock");
        // Opened (its file is there), and closed again with nobody served.
        assert!(sock.exists(), "{tag}: {client}'s socket was not opened before the one that fails");
        let e = tokio::net::UnixStream::connect(&sock).await.expect_err(&format!("{tag}: {client} is served"));
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{tag}: {client}: {e}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_client_whose_socket_cannot_open_keeps_every_client_from_being_served() {
    refused("client", "client chatbot-b: ", &["assistant", "chatbot-a"], |dir, text| {
        // A file that is no socket, where the last client's goes: it is never replaced.
        std::fs::create_dir_all(dir.join("chatbot-b")).unwrap();
        std::fs::write(dir.join("chatbot-b/api.sock"), "not a socket").unwrap();
        text
    })
    .await;
}

#[tokio::test]
async fn so_do_the_control_socket_and_the_metrics_port() {
    let all = ["assistant", "chatbot-a", "chatbot-b"];
    refused("control", "control: ", &all, |dir, text| {
        let path = dir.join("control.sock");
        std::fs::write(&path, "not a socket").unwrap();
        let uid = dir.metadata().unwrap().uid();
        format!("{text}\n[control]\nlisten = {{ path = \"{}\", uid = {uid} }}\nshare_client_uid = true\n", path.display())
    })
    .await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    refused("metrics", &format!("metrics {addr}: "), &all, |_, text| {
        text.replace("metrics_listen = \"127.0.0.1:0\"", &format!("metrics_listen = \"{addr}\""))
    })
    .await;
}
