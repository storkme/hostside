//! The guest's record, `<state_dir>/vms/<id>/meta.json`: sizes, times, the
//! last end and its usage. The same fields, with `disk_used_bytes`, are the
//! API's guest object. The runner's clock for durations and deadlines is the
//! monotonic one; what is written here is the wall clock, for the broker
//! and for a restart.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Starting,
    Running,
    Stopping,
    Stopped,
}

pub const REASON_HALT: &str = "halt";
pub const REASON_DEADLINE: &str = "deadline";
pub const REASON_CRASH: &str = "crash";
/// The host kernel's OOM killer killed the guest's Firecracker: what would be `crash` when the
/// guest's cgroup counts a kill (`memory.events`, `oom_kill`). The guest's own cgroup limit
/// and the runner service's limit both count. Never a guess: a count that cannot be read is
/// `crash`.
pub const REASON_OUT_OF_MEMORY: &str = "out_of_memory";
pub const REASON_KILLED: &str = "killed";
pub const REASON_RESTART: &str = "runner_restart";

/// A session's deadline: milliseconds since the Unix epoch, or none (`max_lifetime_secs =
/// "none"` alone allows it). `"none"` on the wire and in the record, a string, so a runner from
/// before it (whose `deadline_ms` was a number) refuses the call and cannot read the record,
/// and a field left out is never read as none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deadline {
    At(i64),
    NoEnd,
}

/// The word for [`Deadline::NoEnd`].
pub const NO_END: &str = "none";

impl Serialize for Deadline {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Deadline::At(ms) => s.serialize_i64(*ms),
            Deadline::NoEnd => s.serialize_str(NO_END),
        }
    }
}

impl<'de> Deserialize<'de> for Deadline {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            At(i64),
            Word(String),
        }
        match Wire::deserialize(d) {
            Ok(Wire::At(ms)) => Ok(Deadline::At(ms)),
            Ok(Wire::Word(w)) if w == NO_END => Ok(Deadline::NoEnd),
            _ => Err(serde::de::Error::custom("a deadline is milliseconds since the Unix epoch, or \"none\"")),
        }
    }
}

/// The usage of one session: CPU from the guest's cgroup, the duration from the runner's
/// monotonic clock, the bytes and the names from the proxy's last counters.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Usage {
    /// `None` (`null` in the answer and the record) when the cgroup was never read in the
    /// session (HS-253): not known, never a 0.
    pub cpu_usec: Option<u64>,
    /// How long the guest's threads waited for a core of the host, from its cgroup's
    /// `cpu.pressure`: wall time in which one was ready to run and had none, as the kernel
    /// averages it over the cores they used (of two threads each on its own core, one that waits 3 s is some
    /// 1.5 s). To read beside `cpu_usec`, and nothing is judged by it. `None` when it was never
    /// read: a kernel without PSI, a Mac, a record from before it.
    #[serde(default)]
    pub cpu_wait_usec: Option<u64>,
    /// The most memory the guest needed at once, as its agent said when it was halted: the
    /// guest's word, for choosing a size and for nothing that is enforced. `None` when the
    /// agent did not say (a crash, a kill, an end taken up, an older image).
    #[serde(default)]
    pub mem_peak_bytes: Option<u64>,
    pub duration_ms: u64,
    pub egress_bytes: u64,
    pub ingress_bytes: u64,
    /// The hostnames the guest's proxy counted, as its last counters gave them (ADR-0009):
    /// for the broker's private audit. Here and in the record alone: never logged.
    #[serde(default)]
    pub names: BTreeMap<String, NameCounts>,
    /// Per-capability `{granted, refused}` counters returned by the capability service on
    /// `clear(slot)` (`R-9`, `R-11`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub caps: BTreeMap<String, CapCounts>,
    /// The session's counts were not all read: a runner that restarted under the session
    /// lost its names and caps, a proxy that never gave its counters (or an end that took up
    /// one which had taken them) its names, and a slot's `clear` the gateway never acked its
    /// caps.
    /// What is empty is then so because nothing was read, not because nothing was asked,
    /// and the broker keeps and serves none of them (HS-59).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub counts_lost: bool,
}

/// One hostname's counts, as the proxy gives them: its grants, and its refusals by word.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct NameCounts {
    #[serde(default)]
    pub granted: u64,
    #[serde(default)]
    pub refused: BTreeMap<String, u64>,
    /// What the name check (`tls_name_check = "log"`) would have refused, by word; left out
    /// when there is none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warned: BTreeMap<String, u64>,
}

/// One capability's counts, as the capability service returns them on `clear(slot)`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct CapCounts {
    #[serde(default)]
    pub granted: u64,
    #[serde(default)]
    pub refused: BTreeMap<String, u64>,
    /// Who supplied the capability, `host` or `client` (proposal 0016, `R-104`), as the gateway
    /// says it; none for `(others)`, and from a gateway or a record from before it was said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LastEnd {
    pub reason: String,
    pub at_ms: i64,
    pub usage: Usage,
    /// The number of the session this end ended (`Meta::session`): what tells an end written
    /// for the session under way from an earlier session's, exactly and whatever the clock
    /// did. None in a record from before HS-59. The record's alone: never in the API's guest
    /// object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub id: String,
    pub state: State,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_size_bytes: u64,
    /// When the current session was started, at a create or at a start (every start that
    /// succeeds sets it anew): no deadline may be further than `max_lifetime_secs` from it, so
    /// that is the most one session lasts, extends included.
    pub session_start_ms: i64,
    /// When the current (or last) session was booted (its guest said `ready`).
    #[serde(default)]
    pub started_ms: Option<i64>,
    /// The current session's deadline: `"none"` for a session with no end, which goes back to
    /// null at its end, so a runner from before can read a stopped guest's record. A stopped
    /// guest otherwise keeps its last session's.
    #[serde(default)]
    pub deadline_ms: Option<Deadline>,
    #[serde(default)]
    pub boot_ms: Option<u64>,
    /// The workspace's outcome at the last boot: `rw`, `ro` or `none`.
    #[serde(default)]
    pub work: Option<String>,
    #[serde(default)]
    pub last_end: Option<LastEnd>,
    /// The last CPU reading of the running session, every 5 s: what a restart has left. In the
    /// API's guest object only while the guest is `running` or `stopping`, the session's CPU so
    /// far for the broker's ledger; left out when none was read yet, and in every other state,
    /// where the record may still hold the session before's (`Guest::view`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cpu_usec: Option<u64>,
    /// The last reading of its wait for a core, taken with it.
    #[serde(default)]
    pub last_cpu_wait_usec: Option<u64>,
    /// The slot the guest holds while it starts or runs (and while a process of it that
    /// survived SIGKILL holds it): what a restart keeps taken for a stale process whose uid
    /// `/proc` will not show. The record's alone: never in the API's guest object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u16>,
    /// The current (or last) session's number, one more at each boot (None before the first
    /// boot since HS-59): an end's record carries it (`LastEnd::session`). The record's alone:
    /// never in the API's guest object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
    /// The hash of the image file the last boot's jail linked (docs/runner.md, *The image*);
    /// null before HS-88, and for a boot whose image could not be hashed.
    #[serde(default)]
    pub image: Option<String>,
    /// The guest's disk is an environment's starting point: it never boots again (docs/runner.md,
    /// *Sealed guests*). Left out when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sealed: bool,
    /// The current (or last) session keeps connection records (HS-111): the setting as the
    /// boot came out, true when the create or start asked for it and the proxy said it keeps
    /// them. In the API's guest object when true; the records themselves never are
    /// (`GET /v1/vms/{id}/connections` alone has them).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub audit_connections: bool,
}

/// The API's guest object: the record and what the disk holds.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GuestView {
    #[serde(flatten)]
    pub meta: Meta,
    pub disk_used_bytes: u64,
}

/// Now, as milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

impl Meta {
    pub fn new(id: &str, vcpus: u32, mem_mib: u32, disk_size_bytes: u64) -> Meta {
        Meta {
            id: id.to_string(),
            state: State::Stopped,
            vcpus,
            mem_mib,
            disk_size_bytes,
            session_start_ms: now_ms(),
            started_ms: None,
            deadline_ms: None,
            boot_ms: None,
            work: None,
            last_end: None,
            last_cpu_usec: None,
            last_cpu_wait_usec: None,
            slot: None,
            session: None,
            image: None,
            sealed: false,
            audit_connections: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guest_object_is_as_docs_runner_md_writes_it() {
        let text = r#"{"id":"v-12","state":"running","vcpus":1,"mem_mib":1024,"disk_size_bytes":4294967296,"session_start_ms":1764417600000,"started_ms":1764417600000,"deadline_ms":1764419400000,"boot_ms":1060,"work":"rw","last_end":{"reason":"halt","at_ms":1764417000000,"usage":{"cpu_usec":3260000,"duration_ms":600000,"egress_bytes":1200,"ingress_bytes":88000}}}"#;
        let meta: Meta = serde_json::from_str(text).unwrap();
        assert_eq!(meta.state, State::Running);
        let v: serde_json::Value = serde_json::to_value(&meta).unwrap();
        assert_eq!(v["last_end"]["usage"]["cpu_usec"], 3260000);
        assert_eq!(v["last_end"]["usage"]["cpu_wait_usec"], serde_json::Value::Null, "a record from before the wait reads as not known");
        assert_eq!(v["last_end"]["usage"]["names"], serde_json::json!({}), "a record from before the names reads with none");
        assert_eq!(v["state"], "running");
        let meta2 = Meta::new("v-1", 1, 1024, 1 << 30);
        let v2 = serde_json::to_value(&meta2).unwrap();
        assert_eq!(v2["last_end"], serde_json::Value::Null);
        assert_eq!(v2["state"], "stopped");
        assert_eq!(v2["deadline_ms"], serde_json::Value::Null);
    }

    #[test]
    fn a_deadline_is_a_number_or_none_and_nothing_else() {
        let read = |t: &str| serde_json::from_str::<Deadline>(t).map_err(|e| e.to_string());
        assert_eq!(read("1764419400000"), Ok(Deadline::At(1764419400000)));
        assert_eq!(read(r#""none""#), Ok(Deadline::NoEnd));
        for t in [r#""None""#, r#""never""#, "null", "1.5", "true", r#""""#] {
            assert_eq!(read(t), Err("a deadline is milliseconds since the Unix epoch, or \"none\"".into()), "{t}");
        }
        assert_eq!(serde_json::to_value(Deadline::NoEnd).unwrap(), serde_json::json!("none"));
        assert_eq!(serde_json::to_value(Deadline::At(5)).unwrap(), serde_json::json!(5));
        // In the record: null is none known, never no end.
        let rec = r#"{"id":"v-1","state":"running","vcpus":1,"mem_mib":1024,"disk_size_bytes":1,"session_start_ms":1,"deadline_ms":null}"#;
        assert_eq!(serde_json::from_str::<Meta>(rec).unwrap().deadline_ms, None);
        let rec = rec.replace("null", r#""none""#);
        assert_eq!(serde_json::from_str::<Meta>(&rec).unwrap().deadline_ms, Some(Deadline::NoEnd));
    }

    #[test]
    fn the_body_before_refuses_none() {
        // Every runner before took `deadline_ms` as a required `i64` (CreateBody, StartBody,
        // DeadlineBody): a broker's "none" is refused by it, `bad_request`, never booted with
        // something else; and so is the record a session with no end writes while it runs.
        #[derive(Deserialize, Debug)]
        #[allow(dead_code)] // the field is read by serde alone
        struct Before {
            deadline_ms: i64,
        }
        assert!(serde_json::from_str::<Before>(r#"{"deadline_ms":"none"}"#).is_err());
        assert!(serde_json::from_str::<Before>(r#"{}"#).is_err());
        #[derive(Deserialize, Debug)]
        #[allow(dead_code)]
        struct RecordBefore {
            #[serde(default)]
            deadline_ms: Option<i64>,
        }
        assert!(serde_json::from_str::<RecordBefore>(r#"{"deadline_ms":"none"}"#).is_err());
        assert!(serde_json::from_str::<RecordBefore>(r#"{"deadline_ms":null}"#).is_ok());
    }
}
