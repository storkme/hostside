//! The runner's cgroup subtree (cgroup v2). At start the runner reads its
//! own cgroup, moves itself into a leaf `…/supervisor` (a cgroup whose
//! controllers are enabled for its children may hold no processes), enables
//! `cpu memory pids` in the subtree, and makes `…/guests` (the jailer's
//! `--parent-cgroup`, given relative to the cgroup root, as the jailer
//! requires) and `…/proxies`. A guest's CPU time is read from its cgroup's
//! `cpu.stat`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::linux;
use crate::spawner::{CGROUP_KILL_WAIT, GUEST_KILL_WAIT};

pub const ROOT: &str = "/sys/fs/cgroup";
const CONTROLLERS: &str = "+cpu +memory +pids";
/// A proxy's `pids.max`, as docs/runner.md gives it; its `memory.max` is `limits.proxy_mem_mib`.
pub const PROXY_PIDS_MAX: u64 = 32;
/// A capability front's `pids.max`; its `memory.max` is `limits.cap_front_mem_mib`.
pub const CAP_FRONT_PIDS_MAX: u64 = 16;

#[derive(Clone, Debug)]
pub struct Cgroups {
    /// The runner's cgroup, relative to the cgroup root (`system.slice/hostside-runner.service`, or empty).
    rel: String,
    /// `root/rel`: the cgroup systemd (or the container) gave the runner.
    own: PathBuf,
}

impl Cgroups {
    /// Reads `/proc/self/cgroup`, moves the process into `…/supervisor`, enables the controllers,
    /// and makes `guests` and `proxies`. Every failure says what is missing (usually
    /// `Delegate=yes`, or a cgroup that still holds a process).
    pub fn setup() -> io::Result<Cgroups> {
        let root = Path::new(ROOT);
        let magic = linux::statfs_magic(root)?;
        if magic != linux::CGROUP2_SUPER_MAGIC {
            return Err(io::Error::other(format!("{ROOT} is not a cgroup2 filesystem (magic {magic:#x})")));
        }
        let rel = linux::own_cgroup()?;
        let own = root.join(&rel);
        if !own.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{}: the runner's own cgroup is not there", own.display())));
        }
        let supervisor = own.join("supervisor");
        fs::create_dir_all(&supervisor)?;
        let pid = std::process::id();
        write(&supervisor.join("cgroup.procs"), &format!("{pid}\n"))?;
        write(&own.join("cgroup.subtree_control"), CONTROLLERS).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "{}: cannot enable cpu, memory and pids for the children ({e}); the cgroup must hold no process of its own, and its parent must delegate the controllers (Delegate=yes)",
                    own.display()
                ),
            )
        })?;
        // The controllers once more, one level down: a guest's cgroup (made by the jailer) and a
        // proxy's (made here) have `memory.max` and `pids.max` only when their parents enable
        // the controllers for them.
        let guests = own.join("guests");
        let proxies = own.join("proxies");
        let cap_fronts = own.join("cap_fronts");
        fs::create_dir_all(&guests)?;
        fs::create_dir_all(&proxies)?;
        fs::create_dir_all(&cap_fronts)?;
        write(&guests.join("cgroup.subtree_control"), CONTROLLERS).map_err(|e| {
            io::Error::new(e.kind(), format!("{}: cannot enable cpu, memory and pids for the guests ({e})", guests.display()))
        })?;
        write(&proxies.join("cgroup.subtree_control"), "+memory +pids").map_err(|e| {
            io::Error::new(e.kind(), format!("{}: cannot enable memory and pids for the proxies ({e})", proxies.display()))
        })?;
        write(&cap_fronts.join("cgroup.subtree_control"), "+memory +pids").map_err(|e| {
            io::Error::new(e.kind(), format!("{}: cannot enable memory and pids for cap_fronts ({e})", cap_fronts.display()))
        })?;
        Ok(Cgroups { rel, own })
    }

    /// The runner's own cgroup (`…/supervisor`).
    pub fn own(&self) -> &Path {
        &self.own
    }

    /// What the jailer is given as `--parent-cgroup`: relative to the cgroup root.
    pub fn parent_cgroup(&self) -> String {
        if self.rel.is_empty() {
            "guests".to_string()
        } else {
            format!("{}/guests", self.rel)
        }
    }

    pub fn guest_dir(&self, id: &str) -> PathBuf {
        self.own.join("guests").join(id)
    }

    pub fn proxies_dir(&self) -> PathBuf {
        self.own.join("proxies")
    }

    pub fn cap_fronts_dir(&self) -> PathBuf {
        self.own.join("cap_fronts")
    }

    /// Makes `proxies/<id>` with its bounds; returns the path of its `cgroup.procs`, which the
    /// proxy joins before its exec.
    pub fn make_proxy_cgroup(&self, id: &str, mem_max: u64) -> io::Result<PathBuf> {
        let dir = self.proxies_dir().join(id);
        fs::create_dir(&dir)?;
        write(&dir.join("memory.max"), &format!("{mem_max}\n"))?;
        write(&dir.join("pids.max"), &format!("{PROXY_PIDS_MAX}\n"))?;
        Ok(dir.join("cgroup.procs"))
    }

    /// Makes `cap_fronts/<id>` with its bounds; returns the path of its `cgroup.procs`.
    pub fn make_cap_front_cgroup(&self, id: &str, mem_max: u64) -> io::Result<PathBuf> {
        let dir = self.cap_fronts_dir().join(id);
        fs::create_dir(&dir)?;
        write(&dir.join("memory.max"), &format!("{mem_max}\n"))?;
        write(&dir.join("pids.max"), &format!("{CAP_FRONT_PIDS_MAX}\n"))?;
        Ok(dir.join("cgroup.procs"))
    }

    /// `usage_usec` of the guest's cgroup, or None when the cgroup is gone.
    pub fn cpu_usec(&self, id: &str) -> Option<u64> {
        let text = fs::read_to_string(self.guest_dir(id).join("cpu.stat")).ok()?;
        parse_usage_usec(&text)
    }

    /// How long the guest's threads waited for a core, in microseconds: the `some` total of its
    /// cgroup's `cpu.pressure`. None when the cgroup is gone, and where the kernel keeps no PSI:
    /// the file is not there, or reading it is `EOPNOTSUPP`.
    pub fn cpu_wait_usec(&self, id: &str) -> Option<u64> {
        let text = fs::read_to_string(self.guest_dir(id).join("cpu.pressure")).ok()?;
        linux::pressure_some(&text, "total")
    }

    /// `oom_kill` of the guest's cgroup's `memory.events`: how many of its processes an OOM
    /// killer of the host killed. The file is hierarchical, so a cgroup the jailer made below
    /// counts too, and so does a kill for the service's own `MemoryMax`. None when the cgroup
    /// is gone or the file says nothing that can be read. Read before the cgroup is removed.
    pub fn oom_kills(&self, id: &str) -> Option<u64> {
        let text = fs::read_to_string(self.guest_dir(id).join("memory.events")).ok()?;
        parse_oom_kill(&text)
    }

    /// Writes `cgroup.kill` to `cap_fronts/<id>` if populated and waits bounded for `populated 0`.
    /// Returns `true` when the cgroup is empty or absent, `false` if it remains populated.
    pub async fn kill_cap_front(&self, id: &str) -> bool {
        kill_and_wait_dir(&self.cap_fronts_dir().join(id), CGROUP_KILL_WAIT).await
    }

    /// Writes `cgroup.kill` to `proxies/<id>` if populated and waits bounded for `populated 0`.
    /// Returns `true` when the cgroup is empty or absent, `false` if it remains populated.
    pub async fn kill_proxy(&self, id: &str) -> bool {
        kill_and_wait_dir(&self.proxies_dir().join(id), CGROUP_KILL_WAIT).await
    }

    /// Writes `cgroup.kill` to `guests/<id>` if populated and waits bounded for `populated 0`.
    /// Returns `true` when the cgroup is empty or absent, `false` if it remains populated.
    /// For a guest whose process has ended (or whose boot never finished): what is left in
    /// its cgroup is not the guest. A slot is kept on this answer, so the wait is the one a
    /// SIGKILLed guest process and a restart's stale cgroup get (5 s), not the sides' 2 s.
    pub async fn kill_guest(&self, id: &str) -> bool {
        kill_and_wait_dir(&self.guest_dir(id), GUEST_KILL_WAIT).await
    }

    /// Whether a process is still in the guest's cgroup, its proxy's, or its cap_front's
    /// (`cgroup.events` says `populated 1`). Fail closed.
    pub fn populated(&self, id: &str) -> bool {
        [
            self.guest_dir(id),
            self.proxies_dir().join(id),
            self.cap_fronts_dir().join(id),
        ]
        .iter()
        .any(|dir| dir_populated(dir))
    }

    /// Removes a guest's cgroup, its proxy's, and its cap_front's: `rmdir`, which fails if a process is still inside.
    pub fn remove(&self, id: &str) -> io::Result<()> {
        let mut first: Option<io::Error> = None;
        for dir in [
            self.guest_dir(id),
            self.proxies_dir().join(id),
            self.cap_fronts_dir().join(id),
        ] {
            if dir.exists() {
                if let Err(e) = fs::remove_dir(&dir) {
                    tracing::warn!(id, dir = %dir.display(), error = %e, "cgroup not removed");
                    first.get_or_insert(e);
                }
            }
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// At a start: every guest's, proxy's, and cap_front's cgroup that the last runner left goes. Whatever
    /// still runs in one is killed through it first (`cgroup.kill`): a guest's parent-death
    /// signal does not survive the jailer's own `setuid`, so a runner killed outright (where
    /// no systemd unit is there to end its cgroup) leaves its guests running, and
    /// this is what ends them. Returns how many cgroups went, and for every one that would not
    /// empty, its guest's id and the pids still in it (a process that survived SIGKILL holds
    /// its slot's uid: the caller keeps that slot taken).
    pub fn reconcile(&self) -> (usize, Vec<(String, Vec<u32>)>) {
        let mut n = 0;
        let mut left = Vec::new();
        for parent in [self.own.join("guests"), self.proxies_dir(), self.cap_fronts_dir()] {
            let Ok(entries) = fs::read_dir(&parent) else { continue };
            for entry in entries.flatten() {
                // A cgroup is a directory with a guest's id; the rest of what lies there are the controllers' files.
                let is_cgroup = entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                    && entry.file_name().to_str().map(crate::id::valid_id).unwrap_or(false);
                if !is_cgroup {
                    continue;
                }
                let dir = entry.path();
                let procs: Vec<String> = fs::read_to_string(dir.join("cgroup.procs"))
                    .map(|t| t.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect())
                    .unwrap_or_default();
                if !procs.is_empty() {
                    tracing::warn!(dir = %dir.display(), processes = procs.len(), "a cgroup the last runner left still holds processes: killed through it");
                    if fs::write(dir.join("cgroup.kill"), b"1").is_err() {
                        tracing::error!(dir = %dir.display(), "cgroup.kill failed");
                    }
                    let events = dir.join("cgroup.events");
                    let t0 = std::time::Instant::now();
                    while std::time::Instant::now() < t0 + std::time::Duration::from_secs(5)
                        && fs::read_to_string(&events).map(|e| e.contains("populated 1")).unwrap_or(false)
                    {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
                if fs::remove_dir(&dir).is_ok() {
                    n += 1;
                } else {
                    // Still populated: a process that survived SIGKILL. Its pids are the caller's
                    // to quarantine (the slot's uid is busy).
                    let left_here: Vec<u32> = fs::read_to_string(dir.join("cgroup.procs"))
                        .map(|t| t.lines().filter_map(|l| l.trim().parse().ok()).collect())
                        .unwrap_or_default();
                    tracing::warn!(dir = %dir.display(), processes = left_here.len(), "a stale cgroup is not empty: left in place");
                    left.push((entry.file_name().to_string_lossy().into_owned(), left_here));
                }
            }
        }
        (n, left)
    }

    /// The service cgroup's `memory.max` (the unit's `MemoryMax`), when one is set: `max` is none.
    pub fn memory_max(&self) -> Option<u64> {
        fs::read_to_string(self.own.join("memory.max")).ok()?.trim().parse().ok()
    }

    /// What the runner's subtree may still allocate: the service cgroup's `memory.max` less its
    /// `memory.current`, when a maximum is set (the unit's `MemoryMax`).
    pub fn memory_available(&self) -> Option<u64> {
        let max = fs::read_to_string(self.own.join("memory.max")).ok()?;
        let max: u64 = max.trim().parse().ok()?;
        let current: u64 = fs::read_to_string(self.own.join("memory.current")).ok()?.trim().parse().ok()?;
        Some(max.saturating_sub(current))
    }
}

fn dir_populated(dir: &Path) -> bool {
    if fs::symlink_metadata(dir).is_err() {
        return false;
    }
    fs::read_to_string(dir.join("cgroup.events"))
        .map(|e| e.lines().any(|l| l.trim() == "populated 1"))
        .unwrap_or(true)
}

async fn kill_and_wait_dir(dir: &Path, wait: Duration) -> bool {
    if !dir_populated(dir) {
        return true;
    }
    tracing::warn!(dir = %dir.display(), "cgroup still populated after shutdown: writing cgroup.kill");
    if let Err(e) = fs::write(dir.join("cgroup.kill"), b"1") {
        tracing::error!(dir = %dir.display(), error = %e, "cgroup.kill failed");
    }
    let deadline = tokio::time::Instant::now() + wait;
    while dir_populated(dir) {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    fs::write(path, text.as_bytes())
}

pub fn parse_usage_usec(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("usage_usec ") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// The `oom_kill` line of a `memory.events`. None when there is no such line, or its number
/// does not read: then nothing is known, and the end stays `crash`.
pub fn parse_oom_kill(text: &str) -> Option<u64> {
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("oom_kill") {
            let n = words.next()?.parse().ok()?;
            return words.next().is_none().then_some(n);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oom_kill_is_read_from_memory_events() {
        let one = "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\noom_group_kill 0\n";
        assert_eq!(parse_oom_kill(one), Some(1));
        let zero = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n";
        assert_eq!(parse_oom_kill(zero), Some(0));
        // `oom_group_kill` is another counter, not this one.
        assert_eq!(parse_oom_kill("oom_group_kill 3\n"), None);
        // No line, and lines that do not read: nothing known.
        for text in ["", "low 0\nhigh 0\n", "oom_kill\n", "oom_kill x\n", "oom_kill -1\n", "oom_kill 1 2\n"] {
            assert_eq!(parse_oom_kill(text), None, "{text:?}");
        }
    }

    #[test]
    fn oom_kills_reads_the_guests_cgroup_and_none_when_it_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let cg = Cgroups { rel: String::new(), own: dir.path().to_path_buf() };
        assert_eq!(cg.oom_kills("g-1"), None, "no cgroup");
        fs::create_dir_all(cg.guest_dir("g-1")).unwrap();
        assert_eq!(cg.oom_kills("g-1"), None, "no memory.events");
        fs::write(cg.guest_dir("g-1").join("memory.events"), "oom 0\noom_kill 0\n").unwrap();
        assert_eq!(cg.oom_kills("g-1"), Some(0));
        fs::write(cg.guest_dir("g-1").join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
        assert_eq!(cg.oom_kills("g-1"), Some(1));
        fs::write(cg.guest_dir("g-1").join("memory.events"), "garbage").unwrap();
        assert_eq!(cg.oom_kills("g-1"), None, "malformed");
    }

    #[test]
    fn the_wait_is_the_some_total_of_the_guests_cpu_pressure() {
        let dir = tempfile::tempdir().unwrap();
        let cg = Cgroups { rel: String::new(), own: dir.path().to_path_buf() };
        assert_eq!(cg.cpu_wait_usec("g-1"), None, "no cgroup");
        fs::create_dir_all(cg.guest_dir("g-1")).unwrap();
        assert_eq!(cg.cpu_wait_usec("g-1"), None, "no PSI: no file");
        let file = cg.guest_dir("g-1").join("cpu.pressure");
        fs::write(&file, "some avg10=1.53 avg60=0.40 avg300=0.09 total=6612345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=17\n").unwrap();
        assert_eq!(cg.cpu_wait_usec("g-1"), Some(6_612_345));
        // A file that opens and cannot be read, as with PSI off at boot (`EOPNOTSUPP`).
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert_eq!(cg.cpu_wait_usec("g-1"), None);
    }

    #[test]
    fn a_pressure_file_reads_by_its_some_line_or_not_at_all() {
        let text = "full avg60=9.00 total=9\nsome avg10=1.53 avg60=0.40 avg300=0.09 total=6612345\n";
        assert_eq!(linux::pressure_some::<u64>(text, "total"), Some(6_612_345));
        assert_eq!(linux::pressure_some::<f64>(text, "avg60"), Some(0.4));
        assert_eq!(linux::pressure_some::<f64>(text, "avg6"), None, "a whole key");
        for text in ["", "full total=1\n", "some avg60=1.00\n", "some total=\n", "some total=x\n", "some total=-1\n", "sometotal=1\n"] {
            assert_eq!(linux::pressure_some::<u64>(text, "total"), None, "{text:?}");
        }
    }

    #[test]
    fn usage_usec_is_read_from_cpu_stat() {
        let text = "usage_usec 473316\nuser_usec 337001\nsystem_usec 136315\nnr_periods 0\n";
        assert_eq!(parse_usage_usec(text), Some(473316));
        assert_eq!(parse_usage_usec("user_usec 1\n"), None);
    }

    #[test]
    fn own_cgroup_is_the_path_after_the_unified_line() {
        // cgroup v2 alone: the one line, and the path relative to the cgroup root.
        assert_eq!(linux::parse_own_cgroup("0::/system.slice/hostside-runner.service\n").unwrap(), "system.slice/hostside-runner.service");
        // The root cgroup (a container's) is the empty string.
        assert_eq!(linux::parse_own_cgroup("0::/\n").unwrap(), "");
        // The hybrid layout: the legacy hierarchies' lines, then the unified one, which is found among them.
        assert_eq!(
            linux::parse_own_cgroup("12:pids:/system.slice/hostside-runner.service\n11:memory:/system.slice/hostside-runner.service\n0::/system.slice/hostside-runner.service\n").unwrap(),
            "system.slice/hostside-runner.service"
        );
    }

    #[test]
    fn own_cgroup_is_not_had_without_a_unified_line() {
        // The legacy hierarchy alone (cgroup v1): a line per controller, none `0::`. And no line at all.
        for text in [
            "12:pids:/system.slice/hostside-runner.service\n11:memory:/system.slice/hostside-runner.service\n10:cpu,cpuacct:/system.slice/hostside-runner.service\n1:name=systemd:/system.slice/hostside-runner.service\n",
            "",
        ] {
            let err = linux::parse_own_cgroup(text).unwrap_err();
            assert_eq!(
                (err.kind(), err.to_string().as_str()),
                (io::ErrorKind::NotFound, "no 0:: line in /proc/self/cgroup: the unified hierarchy is not in use"),
                "{text:?}"
            );
        }
    }

    #[test]
    fn own_cgroup_reads_the_unified_line() {
        // The real file: only the shape is checked here; the value is the test runner's. A host on
        // the legacy hierarchy has no `0::` line, and the runner does not start there (`setup`
        // needs the unified one): said, and skipped. The parsing itself is tested on texts above.
        let text = fs::read_to_string("/proc/self/cgroup").unwrap();
        if !text.lines().any(|l| l.starts_with("0::")) {
            eprintln!("skipping: /proc/self/cgroup has no `0::` line on this host: the unified hierarchy is not in use, and the runner does not start here");
            return;
        }
        let cgroup = linux::own_cgroup().unwrap();
        assert!(!cgroup.starts_with('/'));
    }

    #[test]
    fn parent_cgroup_is_relative() {
        let cg = Cgroups { rel: "system.slice/hostside-runner.service".into(), own: PathBuf::new() };
        assert_eq!(cg.parent_cgroup(), "system.slice/hostside-runner.service/guests");
        let cg = Cgroups { rel: String::new(), own: PathBuf::new() };
        assert_eq!(cg.parent_cgroup(), "guests");
    }

    #[tokio::test]
    async fn kill_cgroup_writes_kill_and_waits_for_populated_zero() {
        let dir = tempfile::tempdir().unwrap();
        let cg = Cgroups { rel: String::new(), own: dir.path().to_path_buf() };
        let cf_dir = cg.cap_fronts_dir().join("g-1");
        let px_dir = cg.proxies_dir().join("g-1");
        let guest_dir = cg.guest_dir("g-1");
        fs::create_dir_all(&cf_dir).unwrap();
        fs::create_dir_all(&px_dir).unwrap();
        fs::create_dir_all(&guest_dir).unwrap();

        // The guest's own cgroup: empty is left alone; populated gets `cgroup.kill`.
        fs::write(guest_dir.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert!(cg.kill_guest("g-1").await);
        assert!(!guest_dir.join("cgroup.kill").exists(), "an empty cgroup is not written to");
        fs::write(guest_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let guest_events = guest_dir.join("cgroup.events");
        let guest_flipper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            fs::write(guest_events, "populated 0\nfrozen 0\n").unwrap();
        });
        assert!(cg.kill_guest("g-1").await);
        guest_flipper.await.unwrap();
        assert_eq!(fs::read_to_string(guest_dir.join("cgroup.kill")).unwrap(), "1");
        assert!(cg.kill_guest("missing").await);

        // Missing cgroup counts as empty immediately.
        assert!(cg.kill_cap_front("missing").await);

        // Populated cgroup receives `cgroup.kill = 1` and succeeds once `populated 0`.
        fs::write(cf_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let cf_events = cf_dir.join("cgroup.events");
        let flipper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            fs::write(cf_events, "populated 0\nfrozen 0\n").unwrap();
        });
        assert!(cg.kill_cap_front("g-1").await);
        flipper.await.unwrap();
        assert_eq!(fs::read_to_string(cf_dir.join("cgroup.kill")).unwrap(), "1");

        // A cgroup that stays populated times out bounded and returns false (fail closed).
        fs::write(px_dir.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(!kill_and_wait_dir(&px_dir, Duration::from_millis(80)).await);
        assert_eq!(fs::read_to_string(px_dir.join("cgroup.kill")).unwrap(), "1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_guest_cgroup_that_empties_after_three_seconds_is_empty() {
        // The slot is kept for good on a `false` here, so what is left in `guests/<id>` gets the
        // 5 s a SIGKILLed guest process gets, not the sides' 2 s. On tokio's paused clock (the
        // wait polls with tokio's timers): the 3 s pass at once and no machine's load moves them.
        let dir = tempfile::tempdir().unwrap();
        let cg = Cgroups { rel: String::new(), own: dir.path().to_path_buf() };
        let guest_dir = cg.guest_dir("g-1");
        fs::create_dir_all(&guest_dir).unwrap();
        fs::write(guest_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let events = guest_dir.join("cgroup.events");
        let flipper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            fs::write(events, "populated 0\nfrozen 0\n").unwrap();
        });
        assert!(cg.kill_guest("g-1").await, "gone at 3 s: within the wait");
        flipper.await.unwrap();
        assert_eq!(GUEST_KILL_WAIT, crate::spawner::KILL_WAIT);
    }
}
