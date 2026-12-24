//! Children are forked from one thread that never exits. `PR_SET_PDEATHSIG`
//! watches the *thread* that forked the child, not the process: a worker of
//! tokio's blocking pool, which exits after ten idle seconds, would take
//! every proxy and guest it forked with it. So every jailer and every proxy
//! is spawned from this one thread, which lives as long as the runner.

use std::io;
use std::sync::mpsc;
use std::thread::JoinHandle;

use tokio::sync::oneshot;

#[derive(Clone)]
pub struct Spawner {
    tx: mpsc::Sender<Box<dyn FnOnce() + Send>>,
    parent_pid: libc::pid_t,
}

impl Spawner {
    pub fn new() -> (Spawner, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let handle = std::thread::Builder::new()
            .name("hostside-runner-spawner".into())
            .spawn(move || {
                for job in rx {
                    job();
                }
            })
            .expect("the spawner thread starts");
        (Spawner { tx, parent_pid: std::process::id() as libc::pid_t }, handle)
    }

    /// The pid the children must still see as their parent after the fork.
    pub fn parent_pid(&self) -> libc::pid_t {
        self.parent_pid
    }

    /// Runs the spawn on the spawner thread and answers its result.
    pub async fn spawn(&self, mut cmd: std::process::Command) -> io::Result<std::process::Child> {
        let (tx, rx) = oneshot::channel();
        let job: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = tx.send(cmd.spawn());
        });
        self.tx.send(job).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the spawner thread is gone"))?;
        match rx.await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "the spawner thread is gone")),
        }
    }
}

/// A child's end as its waiter thread says it: None while it runs, `Some(status)` once it is
/// reaped (`None` inside when the wait gave no status).
pub type ExitWatch = tokio::sync::watch::Receiver<Option<Option<std::process::ExitStatus>>>;

/// How long a child given up on is waited for after its SIGKILL.
pub const KILL_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long to poll `cgroup.events` (`populated 0`) after writing `cgroup.kill`.
pub const CGROUP_KILL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// The same for `guests/<id>`: as long as a guest's process is waited for after its SIGKILL.
pub const GUEST_KILL_WAIT: std::time::Duration = KILL_WAIT;

/// A child given up on before anything waited for it (so its pid is still its own and `kill`
/// by pid is safe): SIGKILL, then reaped, [`KILL_WAIT`] at most. False when it is still there
/// (it survived SIGKILL: uninterruptible, in the kernel).
pub fn kill_and_reap(child: &mut std::process::Child) -> bool {
    let _ = child.kill();
    let t0 = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return true,
            Ok(None) if t0.elapsed() >= KILL_WAIT => return false,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// Hands `child` to a thread of its own that waits for it, and answers the watch of its end.
/// The thread is started before it is given the child, so a thread that cannot be started
/// leaves the child here: it is killed and reaped ([`kill_and_reap`]), and the error comes back
/// with whether it ended.
pub fn wait_in_thread(name: String, mut child: std::process::Child) -> Result<ExitWatch, (io::Error, bool)> {
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (give, take) = mpsc::sync_channel::<std::process::Child>(1);
    let started = std::thread::Builder::new().name(name).spawn(move || {
        if let Ok(mut child) = take.recv() {
            let _ = tx.send(Some(child.wait().ok()));
        }
    });
    if let Err(e) = started {
        let ended = kill_and_reap(&mut child);
        return Err((e, ended));
    }
    match give.send(child) {
        Ok(()) => Ok(rx),
        Err(mpsc::SendError(mut child)) => {
            let ended = kill_and_reap(&mut child);
            Err((io::Error::other("the waiter thread ended before it was given its child"), ended))
        }
    }
}
