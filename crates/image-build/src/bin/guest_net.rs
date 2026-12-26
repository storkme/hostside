//! In the builder guest: the agent's own bridge (127.0.0.1:1080 to the proxy on the host), without the agent.
//! guest-net CMD...: runs CMD with the bridge up, and ends as it does.
#![allow(dead_code)]
#[cfg(target_os = "linux")]
#[path = "../../../agent/src/bridge.rs"]
mod bridge;
#[cfg(target_os = "linux")]
#[path = "../../../agent/src/conn.rs"]
mod conn;
#[cfg(target_os = "linux")]
#[path = "../../../agent/src/log.rs"]
mod log;
#[cfg(target_os = "linux")]
#[path = "../../../agent/src/tunnel.rs"]
mod tunnel;
#[cfg(target_os = "linux")]
#[path = "../../../agent/src/vsock.rs"]
mod vsock;

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let _bridge = bridge::Bridge::start("127.0.0.1:1080".parse().unwrap(), 2, 1080).expect("the bridge");
    let status = std::process::Command::new(&args[0]).args(&args[1..]).status().expect("the command");
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("guest_net runs in the builder guest, which is Linux");
    std::process::exit(2);
}
