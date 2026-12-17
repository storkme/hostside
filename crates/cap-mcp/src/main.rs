//! `hostside-cap-mcp`: see the library's page. It takes no arguments: an agent CLI starts it as a
//! stdio MCP server, and `HOSTSIDE_CAP_SOCK` (set in every command of a guest that holds
//! capabilities) says which socket.

use std::io::{self, ErrorKind};
use std::process::ExitCode;

use hostside_cap_mcp::Server;

const USAGE: &str = "usage: hostside-cap-mcp\n\
  a stdio MCP server (newline-delimited JSON-RPC 2.0) that offers this sandbox's capabilities as\n\
  tools: it reads GET /_grants on $HOSTSIDE_CAP_SOCK and makes each tool call one request there.\n\
  It takes no arguments and holds no credential; the gateway judges every call.\n";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {}
        Some("-h" | "--help") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(_) => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    let sock = hostside_cap_mcp::resolve_sock(
        std::env::var("HOSTSIDE_CAP_SOCK").ok(),
        // compat(HS-36): the old name, read second, as the two other guest programs do.
        std::env::var("SB_CAP_SOCK").ok(),
        std::path::Path::new(hostside_cap_mcp::DEFAULT_SOCK),
    );
    let mut server = Server::new(sock, io::stderr());
    match server.serve(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        // The client went away: nothing is left to answer.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hostside-cap-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
