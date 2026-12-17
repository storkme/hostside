//! hostside-agent: the guest agent of hostsided, PID 1 of the sandbox image.
//! docs/engine.md is its spec: the boot, the protocol, the bridge, the
//! limits and the refusal words.
//!
//! Built static (musl) from this repository and copied into the image at
//! `/usr/local/bin/hostside-agent`; the kernel starts it as `init`. Run by hand
//! it only says so.

mod bridge;
mod cap;
mod cmdline;
mod cmd;
mod cmdlog;
mod conn;
mod connect;
mod exec;
mod files;
mod halt;
mod init;
mod log;
mod serve;
mod state;
mod relay;
mod tarput;
mod tunnel;
mod vsock;

/// The agent's build, as `image/build.sh` baked it in (`HOSTSIDE_AGENT_BUILD`, the source's
/// short commit with `+dirty` when the tree was not clean); `None` when cargo built the
/// agent without it, and then `ready` says nothing of one. Cargo rebuilds the agent when
/// the variable changes.
pub const BUILD: Option<&'static str> = match option_env!("HOSTSIDE_AGENT_BUILD") {
    Some(b) => Some(b),
    None => option_env!("SB_AGENT_BUILD"), // compat(HS-36): the old name of the stamp
};

fn main() {
    if std::process::id() != 1 {
        let build = BUILD.map(|b| format!(" ({b})")).unwrap_or_default();
        eprintln!("hostside-agent {}{build} is PID 1 of a sandbox image: the kernel starts it (init=/usr/local/bin/sb-agent). docs/engine.md", hostside_proto::proto::VERSION);
        std::process::exit(2);
    }
    init::boot()
}
