//! Counts for Prometheus, served as text on loopback (proposal 0005, `R-20`).
//!
//! Every label is the operator's own word: a client's name, a capability
//! of the menu or `(others)`, a closed outcome. Nothing a caller sent is a
//! label, so a caller cannot grow the series. A trusted client's own
//! capabilities (proposal 0013) are a client's own names, unbounded in number,
//! so every one of them is one label, [`OWN_LABEL`]: told by who supplied the
//! capability, never by its name, which may be a menu's too (proposal 0016,
//! `R-103`).

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The capability label of every capability a client supplied (proposal 0013): a client's own
/// names are not the operator's words, so none of them is a label.
pub const OWN_LABEL: &str = "own.*";

#[derive(Default)]
pub struct Metrics {
    /// `(client, capability, outcome)`: outcome is `granted` or a refusal word.
    requests: Mutex<BTreeMap<(String, String, &'static str), u64>>,
    /// Calls from a uid no slot has: nobody's, so no client to count them under.
    pub unknown_callers: AtomicU64,
    pub register_connections: AtomicU64,
}

impl Metrics {
    /// One call of `capability`, supplied by `supplier` (none for `(others)`).
    pub fn count(&self, client: &str, capability: &str, supplier: Option<crate::own::Supplier>, outcome: &'static str) {
        let capability = if supplier == Some(crate::own::Supplier::Client) { OWN_LABEL } else { capability };
        *self.requests.lock().unwrap().entry((client.to_string(), capability.to_string(), outcome)).or_default() += 1;
    }

    /// `mints`: those that succeeded and those that failed. `new_token_retries`:
    /// calls made again because a token minted a moment ago was refused.
    pub fn render(&self, active_slots: usize, inflight: u64, mints: (u64, u64), new_token_retries: u64) -> String {
        let new = self.render_new(active_slots, inflight, mints, new_token_retries);
        // compat(HS-36): the old `sb_cap_*` names, for dashboards that have not moved; remove in the next release.
        let twin = legacy_twin(&new, "hostside_gateway_", "sb_cap_");
        new + &twin
    }

    fn render_new(&self, active_slots: usize, inflight: u64, mints: (u64, u64), new_token_retries: u64) -> String {
        let mut out = String::new();
        out.push_str("# TYPE hostside_gateway_requests_total counter\n");
        let mut refusals: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        let requests = self.requests.lock().unwrap();
        for ((client, cap, outcome), n) in requests.iter() {
            let _ = writeln!(out, "hostside_gateway_requests_total{{client=\"{}\",capability=\"{}\",outcome=\"{outcome}\"}} {n}", esc(client), esc(cap));
            if *outcome != "granted" {
                *refusals.entry((client.as_str(), outcome)).or_default() += n;
            }
        }
        out.push_str("# TYPE hostside_gateway_refusals_total counter\n");
        for ((client, word), n) in &refusals {
            let _ = writeln!(out, "hostside_gateway_refusals_total{{client=\"{}\",word=\"{word}\"}} {n}", esc(client));
        }
        let _ = writeln!(out, "# TYPE hostside_gateway_unknown_callers_total counter\nhostside_gateway_unknown_callers_total {}", self.unknown_callers.load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "# TYPE hostside_gateway_github_token_mints_total counter\nhostside_gateway_github_token_mints_total{{outcome=\"ok\"}} {}\nhostside_gateway_github_token_mints_total{{outcome=\"failed\"}} {}",
            mints.0, mints.1
        );
        let _ = writeln!(out, "# TYPE hostside_gateway_github_new_token_retries_total counter\nhostside_gateway_github_new_token_retries_total {new_token_retries}");
        let _ = writeln!(out, "# TYPE hostside_gateway_active_slots gauge\nhostside_gateway_active_slots {active_slots}");
        let _ = writeln!(out, "# TYPE hostside_gateway_inflight_requests gauge\nhostside_gateway_inflight_requests {inflight}");
        let _ = writeln!(
            out,
            "# TYPE hostside_gateway_register_connected gauge\nhostside_gateway_register_connected {}",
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
    use crate::own::Supplier;

    /// A client's capability is one label whatever its name, a menu's name included; the menu's
    /// of that name keeps its own (proposal 0016, `R-103`).
    #[test]
    fn a_clients_capability_is_one_label_by_its_supplier_not_its_name() {
        let m = Metrics::default();
        m.count("agent-a", "git.fetch", Some(Supplier::Client), "granted");
        m.count("agent-a", "tracker.read", Some(Supplier::Client), "granted");
        m.count("agent-a", "git.fetch", Some(Supplier::Host), "granted");
        m.count("agent-a", "own.notes", Some(Supplier::Host), "granted");
        let text = m.render(0, 0, (0, 0), 0);
        assert!(text.contains(&format!("hostside_gateway_requests_total{{client=\"agent-a\",capability=\"{OWN_LABEL}\",outcome=\"granted\"}} 2")), "{text}");
        assert!(text.contains("hostside_gateway_requests_total{client=\"agent-a\",capability=\"git.fetch\",outcome=\"granted\"} 1"), "{text}");
        assert!(text.contains("hostside_gateway_requests_total{client=\"agent-a\",capability=\"own.notes\",outcome=\"granted\"} 1"), "{text}");
        assert!(!text.contains("tracker.read"), "{text}");
    }

    #[test]
    fn renders_counts_and_sums_refusals_by_word() {
        let m = Metrics::default();
        m.count("agent-a", "a.read", Some(Supplier::Host), "granted");
        m.count("agent-a", "a.read", Some(Supplier::Host), "granted");
        m.count("agent-a", "a.read", Some(Supplier::Host), "quota");
        m.count("agent-a", "(others)", None, "quota");
        let text = m.render(2, 1, (3, 0), 4);
        assert!(text.contains("hostside_gateway_requests_total{client=\"agent-a\",capability=\"a.read\",outcome=\"granted\"} 2"));
        assert!(text.contains("hostside_gateway_refusals_total{client=\"agent-a\",word=\"quota\"} 2"));
        assert!(text.contains("hostside_gateway_active_slots 2"));
        assert!(text.contains("hostside_gateway_inflight_requests 1"));
        assert!(text.contains("hostside_gateway_register_connected 0"));
        assert!(text.contains("hostside_gateway_github_token_mints_total{outcome=\"ok\"} 3"));
        assert!(text.contains("# TYPE hostside_gateway_github_new_token_retries_total counter\nhostside_gateway_github_new_token_retries_total 4\n"));
    }
}

/// compat(HS-36): every line of `text` that starts with `from` (a sample or a `# TYPE` line), again with `to`.
fn legacy_twin(text: &str, from: &str, to: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(from) {
            out.push_str(&format!("{to}{rest}\n"));
        } else if let Some(rest) = line.strip_prefix("# TYPE ").and_then(|r| r.strip_prefix(from)) {
            out.push_str(&format!("# TYPE {to}{rest}\n"));
        }
    }
    out
}

#[cfg(test)]
mod twin_tests {
    #[test]
    fn every_family_is_also_there_under_the_old_name() {
        let m = super::Metrics::default();
        m.count("a", "c", Some(crate::own::Supplier::Host), "granted");
        let t = m.render(1, 2, (3, 4), 5);
        for (new, old) in [
            ("# TYPE hostside_gateway_requests_total counter", "# TYPE sb_cap_requests_total counter"),
            ("hostside_gateway_active_slots 1", "sb_cap_active_slots 1"),
            ("hostside_gateway_github_token_mints_total{outcome=\"failed\"} 4", "sb_cap_github_token_mints_total{outcome=\"failed\"} 4"),
        ] {
            assert_eq!(t.lines().filter(|l| *l == new).count(), 1, "{new}");
            assert_eq!(t.lines().filter(|l| *l == old).count(), 1, "{old}");
        }
    }
}
