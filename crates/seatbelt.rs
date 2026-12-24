//! macOS: the walls a program puts round itself, for good, before it reads a guest's first byte:
//! limits, and a Seatbelt profile built into it. One file for the VM helper, the proxy and the
//! gateway front, which each include it by `#[path]`. (On Linux the runner puts them there.)

use std::ffi::{c_char, c_int, CStr, CString};
use std::io;
use std::path::Path;

/// No core file (it would hold a guest's bytes), no file longer than `file_size`, a bound on
/// descriptors. The profile cannot say these.
pub fn limits(file_size: u64) -> io::Result<()> {
    for (what, to) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_FSIZE, file_size), (libc::RLIMIT_NOFILE, 1024)] {
        let l = libc::rlimit { rlim_cur: to, rlim_max: to };
        // SAFETY: a number and this frame's struct.
        if unsafe { libc::setrlimit(what, &l) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: neither touches memory. Past the length the write fails, and nothing dies of it.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        libc::umask(0o077);
    }
    Ok(())
}

/// `profile` with each `%WORD%` replaced by the path given for it: a real one, as the kernel
/// compares them. In one pass: a path that holds one of the words is not read again.
fn fill(profile: &str, paths: &[(&str, &Path)]) -> io::Result<String> {
    let mut text = String::new();
    for (i, part) in profile.split('%').enumerate() {
        if i % 2 == 0 {
            text += part;
            continue;
        }
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("{part}: {why}"));
        let (_, path) = paths.iter().find(|(word, _)| *word == part).ok_or_else(|| bad("a word nothing fills"))?;
        text += path.to_str().filter(|p| !p.contains(['"', '\\'])).ok_or_else(|| bad("a path a profile cannot hold"))?;
    }
    Ok(text)
}

/// Shuts this process in the profile. After an error there is nothing to do but to end.
pub fn shut_in(profile: &str, paths: &[(&str, &Path)]) -> io::Result<()> {
    // SAFETY: as <sandbox.h> declares it (deprecated, and still the only way); flags 0 says that
    // `profile` is the text.
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    }
    let text = CString::new(fill(profile, paths)?)?;
    let mut why = std::ptr::null_mut();
    // SAFETY: a C string that outlives the call, and this frame's pointer for its words.
    if unsafe { sandbox_init(text.as_ptr(), 0, &mut why) } == 0 {
        return Ok(());
    }
    // SAFETY: not null, it is a C string of the library's, which nobody frees.
    let why = (!why.is_null()).then(|| unsafe { CStr::from_ptr(why) }.to_string_lossy().into_owned());
    Err(io::Error::other(why.unwrap_or("no reason given".into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_put_in_once_and_never_read_as_a_word() {
        let p = Path::new;
        assert_eq!(fill("(a \"%DIR%\") (b \"%F%\")", &[("DIR", p("/x/%F%")), ("F", p("/f"))]).unwrap(), "(a \"/x/%F%\") (b \"/f\")");
        assert!(fill("%NOBODY%", &[("DIR", p("/x"))]).is_err());
        assert!(fill("%DIR%", &[("DIR", p("/x\"y"))]).is_err());
    }
}
