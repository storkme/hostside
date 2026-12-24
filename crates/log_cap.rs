// A service's log on a Mac is a file that launchd opened as its stderr, and nothing there cuts it: launchd does
// not open it again for a rotation. So the service does, by the descriptor: no path, no setting. Shared by the
// broker and the runner through `#[path]`, as `build_stamp.rs` is.
//
// Lines written while the file is cut may be lost, and all of it if the disk fails or fills between the cut and
// the write of what is kept: accepted, for a log. launchd opens it to read and to append.

use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;

const MOST: u64 = 64 << 20;
const KEEP: u64 = 16 << 20;

/// Looks once a minute, on a thread of its own, if launchd started this process and its stderr is a regular
/// file. A person's own `2> file` is theirs, and is left alone: a program whose shell has ended has launchd for its
/// parent too, but no service's name from it (a login session's is "0"). What a service starts has its name as well: one that
/// outlives it and starts this program with a log of its own has that log cut. Known, and left.
pub fn start() -> io::Result<()> {
    let log = File::from(io::stderr().as_fd().try_clone_to_owned()?);
    let service = std::env::var("XPC_SERVICE_NAME").is_ok_and(|name| !name.is_empty() && name != "0");
    if std::os::unix::process::parent_id() != 1 || !service || !log.metadata()?.is_file() {
        return Ok(());
    }
    std::thread::Builder::new().name("log-cap".into()).spawn(move || loop {
        if let Err(e) = cut(&log, MOST, KEEP) {
            tracing::warn!(error = %e, "the log could not be cut");
        }
        // No `sleep`: std's asks nanosleep for the time left, which Apple's reads by a Mach message. Behind the gateway's walls
        // that fails, and this thread would end by a panic, the log uncut from then on.
        let minute = std::time::Duration::from_secs(60);
        drop(std::sync::Condvar::new().wait_timeout(std::sync::Mutex::new(()).lock().unwrap(), minute));
    })?;
    Ok(())
}

/// A log over `most` bytes keeps its last `keep`, from a line's start on.
fn cut(log: &File, most: u64, keep: u64) -> io::Result<()> {
    let len = log.metadata()?.len();
    if len <= most {
        return Ok(());
    }
    // And the byte before it: a line that starts just there is whole.
    let mut tail = vec![0; keep as usize + 1];
    log.read_exact_at(&mut tail, len - keep - 1)?;
    let from = tail.iter().position(|b| *b == b'\n').map_or(0, |n| n + 1);
    log.set_len(0)?;
    (&*log).seek(io::SeekFrom::Start(0))?; // for a descriptor that does not append
    (&*log).write_all(&tail[from..])
}

#[cfg(test)]
mod log_cap_tests {
    #[test]
    fn a_long_log_keeps_its_last_lines_and_goes_on() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("hostside-log-cap-{}", std::process::id()));
        let mut log = std::fs::OpenOptions::new().read(true).append(true).create_new(true).open(&path).unwrap();
        for n in 0..100 {
            writeln!(log, "line {n:03}").unwrap();
        }
        super::cut(&log, 900, 30).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), 900, "at the bound nothing is cut");
        super::cut(&log, 899, 27).unwrap();
        writeln!(log, "after").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "line 097\nline 098\nline 099\nafter\n");
        // One that does not append goes on at the new end too, with no hole before it.
        let mut log = std::fs::OpenOptions::new().read(true).write(true).truncate(true).open(&path).unwrap();
        log.write_all(b"one\ntwo\nthree\n").unwrap();
        super::cut(&log, 10, 8).unwrap();
        log.write_all(b"after\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "three\nafter\n");
        std::fs::remove_file(&path).unwrap();
    }
}
