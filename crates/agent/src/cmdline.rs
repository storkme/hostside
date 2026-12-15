//! The kernel's command line, read for this agent's own keys (`sb.*`).
//!
//! The kernel takes `root`, `ro`, `console`, `reboot`, `panic` and `init`;
//! the agent takes what follows, every one of them optional:
//!
//! | key | default | meaning |
//! |---|---|---|
//! | `sb.work` | `/dev/vdb` | the workspace disk, a block device |
//! | `sb.port` | `2500` | the vsock port the agent listens on |
//! | `sb.proxy` | `1080` | the vsock port of the host's proxy, at CID `sb.cid` |
//! | `sb.cid` | `2` | the host's CID, the only peer the agent obeys |
//! | `sb.bridge` | `127.0.0.1:1080` | where the bridge listens, loopback only |
//! | `sb.no_bridge` | | the bridge is not started |
//! | `sb.new_workspace` | | bare word: the runner made a zero-filled workspace for this create |
//! | `sb.cap` | | optional vsock port of the host's capability front (`1081`) |
//! | `sb.bundle` | | optional read-only bundle block device mounted at `/opt/bundle` |
//! | `sb.daemon` | | optional daemon entrypoint launched at boot as the sandbox user (uid 1000) |
//!
//! There is no privilege boundary between the guest's users (ADR-0004): every
//! process in a guest can use that guest's capabilities.
//!
//! A value that does not parse stops the agent at boot, with the reason on
//! the console: a sandbox with a half-read configuration is not a sandbox.

use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub work_dev: String,
    pub new_workspace: bool,
    pub port: u32,
    pub proxy_port: u32,
    pub host_cid: u32,
    pub bridge: Option<SocketAddr>,
    pub cap_port: Option<u32>,
    pub bundle_dev: Option<String>,
    pub daemon_entrypoint: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            work_dev: "/dev/vdb".to_string(),
            new_workspace: false,
            port: 2500,
            proxy_port: 1080,
            host_cid: 2,
            bridge: Some(([127, 0, 0, 1], 1080).into()),
            cap_port: None,
            bundle_dev: None,
            daemon_entrypoint: None,
        }
    }
}

fn valid_abs_path(value: &str, max_len: usize) -> bool {
    value.starts_with('/')
        && value.len() <= max_len
        && value.bytes().all(|b| (0x21..0x7f).contains(&b))
        && !value.split('/').any(|s| s == "..")
}

/// Reads the keys out of a command line. Unknown keys are the kernel's.
pub fn parse(cmdline: &str) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut bridge_off = false;
    // compat(HS-36): `hostside.X` is the key; `sb.X` is its old name, taken when `hostside.X` is not given.
    // The runner of this release still passes the old names (so an old image boots); drop the old names with the compat.
    let words: Vec<String> = cmdline
        .split_whitespace()
        .filter_map(|w| {
            let key = w.split_once('=').map_or(w, |(k, _)| k);
            if let Some(rest) = key.strip_prefix("hostside.") {
                return Some(w.replacen("hostside.", "sb.", 1)).filter(|_| !rest.is_empty());
            }
            if let Some(rest) = key.strip_prefix("sb.") {
                let new = format!("hostside.{rest}");
                if cmdline.split_whitespace().any(|o| o == new || o.starts_with(&format!("{new}="))) {
                    return None;
                }
            }
            Some(w.to_string())
        })
        .collect();
    for word in words.iter().map(String::as_str) {
        if word == "sb.new_workspace" {
            cfg.new_workspace = true;
            continue;
        }
        if word == "sb.no_bridge" {
            bridge_off = true;
            continue;
        }
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        if !key.starts_with("sb.") {
            continue;
        }
        let bad = |what: &str| format!("{key}={value:?}: {what}");
        match key {
            "sb.no_bridge" => bridge_off = true,
            "sb.work" => {
                if !value.starts_with('/') || value.len() > 128 {
                    return Err(bad("a device path, absolute"));
                }
                cfg.work_dev = value.to_string();
            }
            "sb.port" => cfg.port = port(value).ok_or_else(|| bad("a port, 1 to 65535"))?,
            "sb.proxy" => cfg.proxy_port = port(value).ok_or_else(|| bad("a port, 1 to 65535"))?,
            "sb.cid" => {
                cfg.host_cid = value
                    .parse()
                    .map_err(|_| bad("a CID, 0 to 4294967294"))?
            }
            "sb.bridge" => {
                cfg.bridge = Some(
                    value
                        .parse()
                        .map_err(|_| bad("an address, 127.0.0.1:1080"))?,
                )
            }
            "sb.cap" => {
                cfg.cap_port = Some(port(value).ok_or_else(|| bad("a port, 1 to 65535"))?);
            }
            "sb.bundle" => {
                if !valid_abs_path(value, 128) {
                    return Err(bad("an absolute device path of at most 128 bytes without '..'"));
                }
                cfg.bundle_dev = Some(value.to_string());
            }
            "sb.daemon" => {
                if !valid_abs_path(value, 256) {
                    return Err(bad("an absolute path of at most 256 printable non-whitespace ASCII bytes without '..'"));
                }
                cfg.daemon_entrypoint = Some(value.to_string());
            }
            _ => return Err(format!("{key}: not a key of this agent")),
        }
    }
    if bridge_off {
        cfg.bridge = None;
    }
    if let Some(addr) = cfg.bridge {
        if !addr.ip().is_loopback() {
            return Err("sb.bridge: loopback alone".to_string());
        }
        if addr.port() == 0 {
            return Err("sb.bridge: port must be 1 to 65535".to_string());
        }
    }
    Ok(cfg)
}

fn port(value: &str) -> Option<u32> {
    value.parse::<u32>().ok().filter(|p| (1..=65535).contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_workspace_signal() {
        assert!(parse("sb.new_workspace").unwrap().new_workspace);
        assert!(!parse("").unwrap().new_workspace);
        assert!(parse("sb.new_workspace=1").is_err());
    }

    #[test]
    fn defaults_with_nothing_of_ours() {
        let cfg = parse("console=ttyS0 reboot=k panic=1").unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn every_key() {
        let cfg = parse(
            "root=/dev/vda ro sb.work=/dev/vdc sb.port=1 sb.proxy=65535 sb.cid=7 sb.bridge=127.0.0.1:9",
        )
        .unwrap();
        assert_eq!(cfg.work_dev, "/dev/vdc");
        assert_eq!(cfg.port, 1);
        assert_eq!(cfg.proxy_port, 65535);
        assert_eq!(cfg.host_cid, 7);
        assert_eq!(cfg.bridge, Some("127.0.0.1:9".parse().unwrap()));
    }

    #[test]
    fn no_bridge() {
        assert_eq!(parse("sb.no_bridge= sb.port=2").unwrap().bridge, None);
        assert_eq!(parse("sb.no_bridge").unwrap().bridge, None);
    }

    #[test]
    fn refusals() {
        assert!(parse("sb.port=0").is_err());
        assert!(parse("sb.port=65536").is_err());
        assert!(parse("sb.port=x").is_err());
        assert!(parse("sb.work=vdb").is_err());
        assert!(parse("sb.bridge=0.0.0.0:1080").is_err());
        assert!(parse("sb.bridge=127.0.0.1:0").is_err());
        assert!(parse("sb.bridge=127.0.0.1").is_err());
        assert!(parse("sb.other=1").is_err());
        assert!(parse("sb.cid=-1").is_err());
        // The in-guest user split was withdrawn (proposal 0004, H-14): its keys are no longer ours.
        assert!(parse("sb.untrusted_sudo=0").is_err());
        assert!(parse("sb.cap_uid=1001").is_err());
        assert!(parse("sb.bundle=vdc").is_err());
        assert!(parse("sb.bundle=/dev/../vdc").is_err());
        assert!(parse(&format!("sb.bundle=/{}", "a".repeat(128))).is_err());
        assert!(parse("sb.daemon=bot-daemon").is_err());
        assert!(parse("sb.daemon=/opt/../bin/bot").is_err());
        assert!(parse("sb.daemon=/opt/\x07bot").is_err());
        assert!(parse(&format!("sb.daemon=/{}", "a".repeat(256))).is_err());
        assert!(parse("sb.cap=0").is_err());
        assert!(parse("sb.cap=65536").is_err());
        assert!(parse("sb.cap=abc").is_err());
    }

    #[test]
    fn cap_keys() {
        let def = parse("").unwrap();
        assert_eq!(def.cap_port, None);

        let cfg = parse("sb.cap=1081").unwrap();
        assert_eq!(cfg.cap_port, Some(1081));

        let min = parse("sb.cap=1").unwrap();
        assert_eq!(min.cap_port, Some(1));
    }

    #[test]
    fn daemon_and_bundle_keys() {
        let def = parse("").unwrap();
        assert_eq!(def.bundle_dev, None);
        assert_eq!(def.daemon_entrypoint, None);

        let cfg = parse("sb.bundle=/dev/vdc sb.daemon=/opt/bundle/bot-daemon").unwrap();
        assert_eq!(cfg.bundle_dev.as_deref(), Some("/dev/vdc"));
        assert_eq!(cfg.daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));

        let max_bundle = format!("/{}", "b".repeat(127));
        assert_eq!(parse(&format!("sb.bundle={max_bundle}")).unwrap().bundle_dev.as_deref(), Some(max_bundle.as_str()));
        let max_daemon = format!("/{}", "d".repeat(255));
        assert_eq!(
            parse(&format!("sb.daemon={max_daemon}"))
                .unwrap()
                .daemon_entrypoint
                .as_deref(),
            Some(max_daemon.as_str())
        );
    }

    /// compat(HS-36): `hostside.X` and `sb.X` are one key; the new one wins when both are there.
    #[test]
    fn the_new_key_names_and_the_old() {
        let new = parse("hostside.work=/dev/vdb hostside.port=2501 hostside.cap=1081").unwrap();
        assert_eq!((new.work_dev.as_str(), new.port, new.cap_port), ("/dev/vdb", 2501, Some(1081)));
        let both = parse("sb.port=2500 hostside.port=2502 sb.proxy=1080").unwrap();
        assert_eq!((both.port, both.proxy_port), (2502, 1080));
        assert!(parse("hostside.no_bridge sb.bridge=127.0.0.1:1080").unwrap().bridge.is_none());
        assert!(parse("hostside.nope=1").is_err());
    }
}
