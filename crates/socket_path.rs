//! The path of a Unix socket as a config file gives it: one file, for the broker and the runner.

use std::path::Path;

/// The most bytes of a socket's path: `sockaddr_un`'s, less the NUL that ends it.
pub const MAX: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

/// Why `path` cannot be a listener's, or `None`. With one spelling for one path (absolute, no
/// `.`, `..` or empty part) two listeners on one file are found by comparing the text.
pub fn fault(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let Some(parts) = text.strip_prefix('/') else {
        return Some("must be an absolute path".into());
    };
    if parts.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Some(format!("must have no `.`, `..` or empty part, so that it is compared with the other sockets' paths as it is written ({text})"));
    }
    too_long(path)
}

/// Why no socket can be at `path`, for its length alone.
pub fn too_long(path: &Path) -> Option<String> {
    let bytes = path.as_os_str().len();
    (bytes > MAX).then(|| format!("is {bytes} bytes, and a socket's path is at most {MAX} ({})", path.display()))
}
