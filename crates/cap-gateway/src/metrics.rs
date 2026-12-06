//! Counts for Prometheus, served as text on loopback (proposal 0005, `R-20`).
//!
//! Every label is the operator's own word: an agent's name, a capability
//! of the menu or `(others)`, a closed outcome. Nothing a caller sent is a
//! label, so a caller cannot grow the series.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Default)]
pub struct Metrics {
    /// `(agent, capability, outcome)`: outcome is `granted` or a refusal word.
    requests: Mutex<BTreeMap<(String, String, &'static str), u64>>,
    /// Calls from a uid no slot has: nobody's, so no agent to count them under.
    pub unknown_callers: AtomicU64,
    pub sync_rejected: AtomicU64,
    pub register_connections: AtomicU64,
}

impl Metrics {
    pub fn count(&self, agent: &str, capability: &str, outcome: &'static str) {
        *self.requests.lock().unwrap().entry((agent.to_string(), capability.to_string(), outcome)).or_default() += 1;
    }

    /// `mints`: those that succeeded and those that failed. `new_token_retries`:
    /// calls made again because a token minted a moment ago was refused.
    pub fn render(&self, active_slots: usize, inflight: u64, mints: (u64, u64), new_token_retries: u64) -> String {
        let mut out = String::new();
        out.push_str("# TYPE sb_cap_requests_total counter\n");
        let mut refusals: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        let requests = self.requests.lock().unwrap();
        for ((agent, cap, outcome), n) in requests.iter() {
            let _ = writeln!(out, "sb_cap_requests_total{{agent=\"{}\",capability=\"{}\",outcome=\"{outcome}\"}} {n}", esc(agent), esc(cap));
            if *outcome != "granted" {
                *refusals.entry((agent.as_str(), outcome)).or_default() += n;
            }
        }
        out.push_str("# TYPE sb_cap_refusals_total counter\n");
        for ((agent, word), n) in &refusals {
            let _ = writeln!(out, "sb_cap_refusals_total{{agent=\"{}\",word=\"{word}\"}} {n}", esc(agent));
        }
        let _ = writeln!(out, "# TYPE sb_cap_unknown_callers_total counter\nsb_cap_unknown_callers_total {}", self.unknown_callers.load(Ordering::Relaxed));
        let _ = writeln!(out, "# TYPE sb_cap_sync_rejected_total counter\nsb_cap_sync_rejected_total {}", self.sync_rejected.load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "# TYPE sb_cap_github_token_mints_total counter\nsb_cap_github_token_mints_total{{outcome=\"ok\"}} {}\nsb_cap_github_token_mints_total{{outcome=\"failed\"}} {}",
            mints.0, mints.1
        );
        let _ = writeln!(out, "# TYPE sb_cap_github_new_token_retries_total counter\nsb_cap_github_new_token_retries_total {new_token_retries}");
        let _ = writeln!(out, "# TYPE sb_cap_active_slots gauge\nsb_cap_active_slots {active_slots}");
        let _ = writeln!(out, "# TYPE sb_cap_inflight_requests gauge\nsb_cap_inflight_requests {inflight}");
        let _ = writeln!(
            out,
            "# TYPE sb_cap_register_connected gauge\nsb_cap_register_connected {}",
            u64::from(self.register_connections.load(Ordering::Relaxed) > 0)
        );
        out
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counts_and_sums_refusals_by_word() {
        let m = Metrics::default();
        m.count("agent-a", "a.read", "granted");
        m.count("agent-a", "a.read", "granted");
        m.count("agent-a", "a.read", "quota");
        m.count("agent-a", "(others)", "quota");
        m.sync_rejected.fetch_add(3, Ordering::Relaxed);
        let text = m.render(2, 1, (3, 0), 4);
        assert!(text.contains("sb_cap_requests_total{agent=\"agent-a\",capability=\"a.read\",outcome=\"granted\"} 2"));
        assert!(text.contains("sb_cap_refusals_total{agent=\"agent-a\",word=\"quota\"} 2"));
        assert!(text.contains("sb_cap_sync_rejected_total 3"));
        assert!(text.contains("sb_cap_active_slots 2"));
        assert!(text.contains("sb_cap_inflight_requests 1"));
        assert!(text.contains("sb_cap_register_connected 0"));
        assert!(text.contains("sb_cap_github_token_mints_total{outcome=\"ok\"} 3"));
        assert!(text.contains("# TYPE sb_cap_github_new_token_retries_total counter\nsb_cap_github_new_token_retries_total 4\n"));
    }
}
