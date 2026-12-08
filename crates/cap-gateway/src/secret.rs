//! Secret files: what the gateway holds on a guest's behalf, read from disk
//! (proposal 0005, `H-15`, `R-17`).
//!
//! A secret is a file the operator wrote: a bearer token, an API key, a
//! `user:password`, or a private key in PEM. The gateway reads one at
//! startup and on a reload, and only if the file is what a secret should
//! be: a regular file (the path itself, never a link to one), owned by root
//! or by the gateway's own user, with no permission bit for group or other,
//! and small. A file that is wider than that has been readable by someone
//! it was not meant for, and the gateway refuses to start on it rather than
//! go on as if it were still secret.
//!
//! What is read lives in memory that is wiped when it is dropped. An error
//! names the path and the reason, and never a byte of the content.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use zeroize::Zeroizing;

/// The most a secret file may hold.
pub const MAX_BYTES: usize = 64 * 1024;

/// What the file is, as the kernel reports it for the descriptor that is
/// then read: so what is judged is what is read, whatever happens to the
/// path in between.
struct Facts {
    regular: bool,
    mode: u32,
    uid: u32,
    len: u64,
}

fn judge(f: &Facts, euid: u32) -> Result<(), &'static str> {
    if !f.regular {
        return Err("not a regular file");
    }
    if f.mode & 0o077 != 0 {
        return Err("readable or writable by group or other (its mode must be 0600 or 0400)");
    }
    if f.uid != 0 && f.uid != euid {
        return Err("owned by neither root nor the user this process runs as (check the config as the gateway's own user: sudo -u hostside-gateway hostside-gateway --check-config ...)");
    }
    if f.len > MAX_BYTES as u64 {
        return Err("larger than 64 KiB");
    }
    Ok(())
}

/// The file's bytes, if it is what a secret file should be.
fn load(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let bad = |why: &str| format!("{}: {why}", path.display());
    // No link is followed at the last step, and a FIFO put there does not
    // hold the open.
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => bad("a symbolic link, not a regular file"),
            _ => bad(&format!("cannot be opened ({})", e.kind())),
        })?;
    let md = file.metadata().map_err(|e| bad(&format!("cannot be examined ({})", e.kind())))?;
    // SAFETY: `geteuid` takes nothing and cannot fail.
    let euid = unsafe { libc::geteuid() };
    judge(&Facts { regular: md.file_type().is_file(), mode: md.mode(), uid: md.uid(), len: md.len() }, euid).map_err(bad)?;
    // One buffer of the full size, so that nothing read is ever left behind
    // in a buffer outgrown and freed unwiped.
    let mut buf = Zeroizing::new(vec![0u8; MAX_BYTES + 1]);
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(bad(&format!("cannot be read ({})", e.kind()))),
        }
    }
    if n > MAX_BYTES {
        return Err(bad("larger than 64 KiB"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    out.extend_from_slice(&buf[..n]);
    Ok(out)
}

/// A secret that goes into a header: a bearer token, an API key,
/// `user:password`. One line ending (`\n` or `\r\n`) at the end is not part
/// of it; what is left must be there, and must be printable ASCII, so that
/// it is a header's value and nothing that could end one.
pub fn read(path: &Path) -> Result<Zeroizing<String>, String> {
    let bad = |why: &str| format!("{}: {why}", path.display());
    let bytes = load(path)?;
    let mut body: &[u8] = &bytes;
    if let Some(rest) = body.strip_suffix(b"\n") {
        body = rest.strip_suffix(b"\r").unwrap_or(rest);
    }
    if body.is_empty() {
        return Err(bad("empty"));
    }
    if body.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        return Err(bad("holds a byte that is not printable ASCII (one line, one line ending at most)"));
    }
    let mut out = Zeroizing::new(String::with_capacity(body.len()));
    // Printable ASCII, so UTF-8.
    out.push_str(std::str::from_utf8(body).map_err(|_| bad("holds a byte that is not printable ASCII"))?);
    Ok(out)
}

/// A PEM file's bytes, as they are: a private key, for whoever parses it.
pub fn read_pem(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = load(path)?;
    if bytes.is_empty() {
        return Err(format!("{}: empty", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn file(dir: &tempfile::TempDir, name: &str, content: &[u8], mode: u32) -> PathBuf {
        let p = dir.path().join(name);
        // A name used before may be a file its owner can no longer write.
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn a_secret_is_read_less_its_one_line_ending() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read(&file(&d, "a", b"tok-1\n", 0o600)).unwrap().as_str(), "tok-1");
        assert_eq!(read(&file(&d, "b", b"tok-1\r\n", 0o600)).unwrap().as_str(), "tok-1");
        assert_eq!(read(&file(&d, "c", b"tok-1", 0o400)).unwrap().as_str(), "tok-1");
        assert_eq!(read(&file(&d, "d", b"user:pass word~\n", 0o600)).unwrap().as_str(), "user:pass word~");
        // Exactly one: a second line ending is a byte that is refused.
        assert!(read(&file(&d, "e", b"tok-1\n\n", 0o600)).is_err());
        assert!(read(&file(&d, "f", b"tok-1\r\n\r\n", 0o600)).is_err());
        assert!(read(&file(&d, "g", b"tok-1\r", 0o600)).is_err(), "a bare CR is not a line ending");
    }

    #[test]
    fn a_file_others_can_read_is_refused() {
        let d = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660, 0o606, 0o610, 0o601, 0o620, 0o602, 0o777] {
            let p = file(&d, "s", b"tok-1\n", mode);
            let e = read(&p).unwrap_err();
            assert!(e.contains("group or other"), "{mode:o}: {e}");
            assert!(read_pem(&p).unwrap_err().contains("group or other"), "{mode:o}");
        }
        for mode in [0o600, 0o400, 0o700, 0o500] {
            assert!(read(&file(&d, "s", b"tok-1\n", mode)).is_ok(), "{mode:o}");
        }
    }

    #[test]
    fn what_is_not_one_printable_line_is_refused() {
        let d = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("empty", &b""[..]),
            ("newline", b"\n"),
            ("crlf", b"\r\n"),
            ("two-lines", b"tok-1\ntok-2\n"),
            ("tab", b"tok\t1\n"),
            ("nul", b"tok\x001\n"),
            ("del", b"tok\x7f1\n"),
            ("high", b"tok\xc3\xa9\n"),
            ("cr-inside", b"tok\r1\n"),
        ] {
            assert!(read(&file(&d, name, content, 0o600)).is_err(), "{name}");
        }
        assert!(read_pem(&file(&d, "empty-pem", b"", 0o600)).is_err());
    }

    #[test]
    fn what_is_not_a_regular_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(read(d.path()).unwrap_err().contains("not a regular file"));
        assert!(read(&d.path().join("missing")).unwrap_err().contains("cannot be opened"));
        let real = file(&d, "real", b"tok-1\n", 0o600);
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read(&link).unwrap_err().contains("symbolic link"));
        assert!(read_pem(&link).unwrap_err().contains("symbolic link"));
        // A FIFO is refused, and the open does not wait for a writer.
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path, and a mode.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(read(&fifo).unwrap_err().contains("not a regular file"));
    }

    #[test]
    fn the_size_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read(&file(&d, "max", &vec![b'a'; MAX_BYTES], 0o600)).unwrap().len(), MAX_BYTES);
        assert!(read(&file(&d, "over", &vec![b'a'; MAX_BYTES + 1], 0o600)).unwrap_err().contains("64 KiB"));
        assert!(read_pem(&file(&d, "over-pem", &vec![b'a'; MAX_BYTES + 1], 0o600)).unwrap_err().contains("64 KiB"));
        assert_eq!(read_pem(&file(&d, "max-pem", &vec![b'a'; MAX_BYTES], 0o600)).unwrap().len(), MAX_BYTES);
    }

    #[test]
    fn the_owner_is_root_or_this_process() {
        let f = |uid, mode| Facts { regular: true, mode, uid, len: 10 };
        assert_eq!(judge(&f(1000, 0o100600), 1000), Ok(()));
        assert_eq!(judge(&f(0, 0o100400), 1000), Ok(()));
        assert!(judge(&f(1001, 0o100600), 1000).unwrap_err().contains("owned"));
        assert!(judge(&f(1000, 0o100600), 0).unwrap_err().contains("owned"), "root reads only root's");
        assert!(judge(&f(1000, 0o100640), 1000).unwrap_err().contains("group or other"));
        assert!(judge(&Facts { regular: false, mode: 0o600, uid: 0, len: 0 }, 0).unwrap_err().contains("regular"));
        assert!(judge(&Facts { regular: true, mode: 0o600, uid: 0, len: MAX_BYTES as u64 + 1 }, 0).unwrap_err().contains("64 KiB"));
        // What the system hands out to everyone is root's, and still refused for its mode.
        assert!(read(Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn an_error_names_the_path_and_never_the_content() {
        let d = tempfile::tempdir().unwrap();
        let secret = "tok-very-secret-1";
        let cases = [
            file(&d, "wide", format!("{secret}\n").as_bytes(), 0o644),
            file(&d, "ctl", format!("{secret}\t{secret}\n").as_bytes(), 0o600),
            file(&d, "two", format!("{secret}\n{secret}\n").as_bytes(), 0o600),
            file(&d, "big", secret.repeat(MAX_BYTES / secret.len() + 1).as_bytes(), 0o600),
        ];
        for p in &cases {
            let e = read(p).unwrap_err();
            assert!(e.starts_with(&p.display().to_string()), "{e}");
            assert!(!e.contains("secret-1") && !e.contains("tok-very"), "{e}");
        }
        for p in &cases[..1] {
            let e = read_pem(p).unwrap_err();
            assert!(e.starts_with(&p.display().to_string()) && !e.contains("secret-1"), "{e}");
        }
    }
}
