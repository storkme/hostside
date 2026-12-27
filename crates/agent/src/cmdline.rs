//! The kernel's command line, read for this agent's own keys (`hostside.*`).
//!
//! The kernel takes `root`, `ro`, `console`, `reboot`, `panic` and `init`;
//! the agent takes what follows, every one of them optional:
//!
//! | key | default | meaning |
//! |---|---|---|
//! | `hostside.work` | `/dev/vdb` | the workspace disk, a block device |
//! | `hostside.port` | `2500` | the vsock port the agent listens on |
//! | `hostside.proxy` | `1080` | the vsock port of the host's proxy, at CID `hostside.cid` |
//! | `hostside.cid` | `2` | the host's CID, the only peer the agent obeys |
//! | `hostside.bridge` | `127.0.0.1:1080` | where the bridge listens, loopback only |
//! | `hostside.no_bridge` | | the bridge is not started |
//! | `hostside.new_workspace` | | bare word: the runner made a zero-filled workspace for this create |
//! | `hostside.cap` | | optional vsock port of the host's capability front (`1081`) |
//! | `hostside.bundle` | | optional read-only bundle block device mounted at `/opt/bundle` |
//! | `hostside.daemon` | | optional daemon entrypoint launched at boot as the sandbox user (uid 1000) |
//! | `hostside.cache_keep_mib` | | optional: keep the guest's file cache near this many MiB, at least 64 (`cache.rs`) |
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
    pub cache_keep_mib: Option<u32>,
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
            cache_keep_mib: None,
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
    for word in cmdline.split_whitespace() {
        if word == "hostside.new_workspace" {
            cfg.new_workspace = true;
            continue;
        }
        if word == "hostside.no_bridge" {
            bridge_off = true;
            continue;
        }
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        if !key.starts_with("hostside.") {
            continue;
        }
        let bad = |what: &str| format!("{key}={value:?}: {what}");
        match key {
            "hostside.no_bridge" => bridge_off = true,
            "hostside.work" => {
                if !value.starts_with('/') || value.len() > 128 {
                    return Err(bad("a device path, absolute"));
                }
                cfg.work_dev = value.to_string();
            }
            "hostside.port" => cfg.port = port(value).ok_or_else(|| bad("a port, 1 to 65535"))?,
            "hostside.proxy" => cfg.proxy_port = port(value).ok_or_else(|| bad("a port, 1 to 65535"))?,
            "hostside.cid" => {
                cfg.host_cid = value
                    .parse()
                    .map_err(|_| bad("a CID, 0 to 4294967294"))?
            }
            "hostside.bridge" => {
                cfg.bridge = Some(
                    value
                        .parse()
                        .map_err(|_| bad("an address, 127.0.0.1:1080"))?,
                )
            }
            "hostside.cap" => {
                cfg.cap_port = Some(port(value).ok_or_else(|| bad("a port, 1 to 65535"))?);
            }
            "hostside.bundle" => {
                if !valid_abs_path(value, 128) {
                    return Err(bad("an absolute device path of at most 128 bytes without '..'"));
                }
                cfg.bundle_dev = Some(value.to_string());
            }
            "hostside.daemon" => {
                if !valid_abs_path(value, 256) {
                    return Err(bad("an absolute path of at most 256 printable non-whitespace ASCII bytes without '..'"));
                }
                cfg.daemon_entrypoint = Some(value.to_string());
            }
            "hostside.cache_keep_mib" => {
                let mib = value.parse::<u32>().ok().filter(|m| *m >= crate::cache::KEEP_MIN_MIB);
                cfg.cache_keep_mib = Some(mib.ok_or_else(|| bad("a number of MiB, at least 64"))?);
            }
            _ => return Err(format!("{key}: not a key of this agent")),
        }
    }
    if bridge_off {
        cfg.bridge = None;
    }
    if let Some(addr) = cfg.bridge {
        if !addr.ip().is_loopback() {
            return Err("hostside.bridge: loopback alone".to_string());
        }
        if addr.port() == 0 {
            return Err("hostside.bridge: port must be 1 to 65535".to_string());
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
        assert!(parse("hostside.new_workspace").unwrap().new_workspace);
        assert!(!parse("").unwrap().new_workspace);
        assert!(parse("hostside.new_workspace=1").is_err());
    }

    #[test]
    fn defaults_with_nothing_of_ours() {
        let cfg = parse("console=ttyS0 reboot=k panic=1").unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn every_key() {
        let cfg = parse(
            "root=/dev/vda ro hostside.work=/dev/vdc hostside.port=1 hostside.proxy=65535 hostside.cid=7 hostside.bridge=127.0.0.1:9",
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
        assert_eq!(parse("hostside.no_bridge= hostside.port=2").unwrap().bridge, None);
        assert_eq!(parse("hostside.no_bridge").unwrap().bridge, None);
    }

    #[test]
    fn refusals() {
        assert!(parse("hostside.port=0").is_err());
        assert!(parse("hostside.port=65536").is_err());
        assert!(parse("hostside.port=x").is_err());
        assert!(parse("hostside.work=vdb").is_err());
        assert!(parse("hostside.bridge=0.0.0.0:1080").is_err());
        assert!(parse("hostside.bridge=127.0.0.1:0").is_err());
        assert!(parse("hostside.bridge=127.0.0.1").is_err());
        assert!(parse("hostside.other=1").is_err());
        assert!(parse("hostside.cid=-1").is_err());
        // The in-guest user split was withdrawn (proposal 0004, H-14): its keys are no longer ours.
        assert!(parse("hostside.untrusted_sudo=0").is_err());
        assert!(parse("hostside.cap_uid=1001").is_err());
        assert!(parse("hostside.bundle=vdc").is_err());
        assert!(parse("hostside.bundle=/dev/../vdc").is_err());
        assert!(parse(&format!("hostside.bundle=/{}", "a".repeat(128))).is_err());
        assert!(parse("hostside.daemon=bot-daemon").is_err());
        assert!(parse("hostside.daemon=/opt/../bin/bot").is_err());
        assert!(parse("hostside.daemon=/opt/\x07bot").is_err());
        assert!(parse(&format!("hostside.daemon=/{}", "a".repeat(256))).is_err());
        assert!(parse("hostside.cap=0").is_err());
        assert!(parse("hostside.cap=65536").is_err());
        assert!(parse("hostside.cap=abc").is_err());
    }

    #[test]
    fn cap_keys() {
        let def = parse("").unwrap();
        assert_eq!(def.cap_port, None);

        let cfg = parse("hostside.cap=1081").unwrap();
        assert_eq!(cfg.cap_port, Some(1081));

        let min = parse("hostside.cap=1").unwrap();
        assert_eq!(min.cap_port, Some(1));
    }

    #[test]
    fn daemon_and_bundle_keys() {
        let def = parse("").unwrap();
        assert_eq!(def.bundle_dev, None);
        assert_eq!(def.daemon_entrypoint, None);

        let cfg = parse("hostside.bundle=/dev/vdc hostside.daemon=/opt/bundle/bot-daemon").unwrap();
        assert_eq!(cfg.bundle_dev.as_deref(), Some("/dev/vdc"));
        assert_eq!(cfg.daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));

        let max_bundle = format!("/{}", "b".repeat(127));
        assert_eq!(parse(&format!("hostside.bundle={max_bundle}")).unwrap().bundle_dev.as_deref(), Some(max_bundle.as_str()));
        let max_daemon = format!("/{}", "d".repeat(255));
        assert_eq!(
            parse(&format!("hostside.daemon={max_daemon}"))
                .unwrap()
                .daemon_entrypoint
                .as_deref(),
            Some(max_daemon.as_str())
        );
    }

    #[test]
    fn cache_keep_key() {
        assert_eq!(parse("").unwrap().cache_keep_mib, None);
        assert_eq!(parse("hostside.cache_keep_mib=64").unwrap().cache_keep_mib, Some(64));
        assert_eq!(parse("page_reporting.page_reporting_order=0 hostside.cache_keep_mib=1536").unwrap().cache_keep_mib, Some(1536));
        for bad in ["63", "0", "-1", "", "1.5", "1G", "4294967296"] {
            assert!(parse(&format!("hostside.cache_keep_mib={bad}")).is_err(), "{bad}");
        }
        // A bare word with no value is the kernel's, as for every key.
        assert_eq!(parse("hostside.cache_keep_mib").unwrap().cache_keep_mib, None);
    }

    /// The keys of before the rename are not this agent's: it reads them as it reads any
    /// other word of the kernel's. This catches the old prefix being taken again.
    #[test]
    fn the_old_prefix_is_not_read() {
        assert_eq!(parse("sb.port=1 sb.new_workspace sb.no_bridge sb.cap=1081").unwrap(), Config::default());
    }
}
