//! A connect to a socket nobody accepts on leaves nothing behind. Alone in its file so that the
//! process holds no other test's threads.

use std::time::Duration;

use hostside_cap_mcp::http::{send, Request};

fn threads() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status.lines().find_map(|l| l.strip_prefix("Threads:")).unwrap().trim().parse().unwrap()
}

#[test]
fn connects_to_a_full_queue_fail_in_the_caller_and_leave_no_thread() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let path = std::env::temp_dir().join(format!("cmq-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    listener.bind(&SockAddr::unix(&path).unwrap()).unwrap();
    listener.listen(0).unwrap(); // and nobody accepts
    // Fill the queue with connects that do not wait, until one no longer goes through.
    let mut held = Vec::new();
    for _ in 0..4 {
        let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        s.set_nonblocking(true).unwrap();
        if s.connect(&SockAddr::unix(&path).unwrap()).is_err() {
            break;
        }
        held.push(s);
    }
    assert!(!held.is_empty());
    let before = threads();
    let req = Request { method: "GET", target: "/_grants", body: None };
    for _ in 0..20 {
        let e = send(&path, &req, 100, Duration::from_secs(30), Duration::from_secs(30)).unwrap_err();
        assert!(e.contains("cannot connect"), "{e}");
    }
    assert_eq!(threads(), before, "a timed-out connect left a thread");
    let _ = std::fs::remove_file(&path);
}
