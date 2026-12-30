//! Prometheus text, hand-rolled: a handful of counters and gauges, and
//! fixed-bucket histograms (`_bucket{le=…}`, `_sum`, `_count`).

use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct Metrics {
    /// (family, rendered labels) -> (is_gauge, value)
    m: Mutex<BTreeMap<(String, String), (bool, i64)>>,
    /// (family, the labels as given) -> its buckets and their counts
    h: Mutex<BTreeMap<Series, Histogram>>,
}

/// A histogram's family and its labels, as given.
type Series = (String, Vec<(String, String)>);

/// One histogram series: its upper bounds (`+Inf` is implied), the count of
/// observations at or under each, their sum and their count.
struct Histogram {
    bounds: Vec<f64>,
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

fn labels(l: &[(&str, &str)]) -> String {
    if l.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = l
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}=\"{}\"",
                v.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

impl Metrics {
    pub fn add(&self, family: &str, l: &[(&str, &str)], n: i64) {
        let mut m = self.m.lock().unwrap();
        m.entry((family.into(), labels(l))).or_insert((false, 0)).1 += n;
    }

    pub fn inc(&self, family: &str, l: &[(&str, &str)]) {
        self.add(family, l, 1)
    }

    pub fn set(&self, family: &str, l: &[(&str, &str)], v: i64) {
        self.m
            .lock()
            .unwrap()
            .insert((family.into(), labels(l)), (true, v));
    }

    /// A series gone: it is not rendered until it is set again.
    pub fn remove(&self, family: &str, l: &[(&str, &str)]) {
        self.m.lock().unwrap().remove(&(family.into(), labels(l)));
    }

    /// A histogram series with these upper bounds (ascending; `+Inf` is
    /// added), rendered from now on with no observations. A series that is
    /// there already is left as it is.
    pub fn histogram(&self, family: &str, l: &[(&str, &str)], bounds: &[f64]) {
        let key = (family.to_string(), l.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        self.h.lock().unwrap().entry(key).or_insert_with(|| Histogram {
            bounds: bounds.to_vec(),
            counts: vec![0; bounds.len()],
            sum: 0.0,
            count: 0,
        });
    }

    /// One observation into a series made by `histogram` (one that was not
    /// made is not counted: its buckets are the family's to say).
    pub fn observe(&self, family: &str, l: &[(&str, &str)], v: f64) {
        let key = (family.to_string(), l.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>());
        let mut h = self.h.lock().unwrap();
        let Some(s) = h.get_mut(&key) else { return };
        for (bound, n) in s.bounds.iter().zip(s.counts.iter_mut()) {
            if v <= *bound {
                *n += 1;
            }
        }
        s.sum += v;
        s.count += 1;
    }

    /// One observation into a series that is made, with these bounds, if it
    /// is not there yet: for a family whose label values are the code's to
    /// say as it runs (an op's steps), so its series appear with their first
    /// observation.
    pub fn observe_new(&self, family: &str, l: &[(&str, &str)], bounds: &[f64], v: f64) {
        self.histogram(family, l, bounds);
        self.observe(family, l, v);
    }

    /// The text of `/metrics`.
    pub fn render(&self) -> String {
        let m = self.m.lock().unwrap();
        let mut out = String::new();
        let mut last = "";
        for ((fam, l), (gauge, v)) in m.iter() {
            if fam != last {
                if let Some(help) = help(fam) {
                    out += &format!("# HELP {fam} {help}\n");
                }
                out += &format!(
                    "# TYPE {fam} {}\n",
                    if *gauge { "gauge" } else { "counter" }
                );
                last = fam;
            }
            out += &format!("{fam}{l} {v}\n");
        }
        let h = self.h.lock().unwrap();
        let mut last = "";
        for ((fam, l), s) in h.iter() {
            if fam != last {
                out += &format!("# TYPE {fam} histogram\n");
                last = fam;
            }
            let given: Vec<(&str, &str)> = l.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            for (bound, n) in s.bounds.iter().zip(&s.counts) {
                let le = bound.to_string();
                let with_le: Vec<(&str, &str)> = given.iter().copied().chain([("le", le.as_str())]).collect();
                out += &format!("{fam}_bucket{} {n}\n", labels(&with_le));
            }
            let inf: Vec<(&str, &str)> = given.iter().copied().chain([("le", "+Inf")]).collect();
            out += &format!("{fam}_bucket{} {}\n", labels(&inf), s.count);
            out += &format!("{fam}_sum{} {}\n", labels(&given), s.sum);
            out += &format!("{fam}_count{} {}\n", labels(&given), s.count);
        }
        out
    }
}

/// What a family's `# HELP` line says, where it has one. The runner's gauges have one each:
/// they come from the broker's sweep, never from a scrape, so they can be one sweep old. So do
/// the two that say what the CPU ledger holds and what it lacks.
fn help(family: &str) -> Option<&'static str> {
    Some(match family {
        "hostside_cpu_ms_month" => "The client's active CPU ms this UTC month in the ledger: its ended sessions, and its running ones up to the sweep's last charge. From the last sweep: up to one sweep old.",
        "hostside_usage_lost_total" => "Sessions whose end gave no CPU figure (or whose guest the runner no longer had): what each used after the sweep's last charge of it, all of it when none, is not in the ledger.",
        "hostside_runner_up" => "1 when the runner answered the last sweep's health and list, else 0. From the last sweep: up to one sweep old.",
        "hostside_runner_slots_free" => "The runner's slots_free at the last sweep: guests it could start then. Up to one sweep old.",
        "hostside_runner_guests_running" => "The guests the runner's list showed not stopped at the last sweep. Up to one sweep old.",
        "hostside_runner_state_free_bytes" => "Room on the runner's state filesystem at the last sweep. Up to one sweep old.",
        "hostside_runner_disks_bytes" => "Every guest's disk size, summed, at the last sweep. Up to one sweep old.",
        "hostside_runner_mem_available_bytes" => "The lesser of the host's and the runner's cgroup's available memory at the last sweep. Up to one sweep old.",
        "hostside_runner_mem_budget_free_bytes" => "What of the runner's memory budget no guest held at the last sweep. Up to one sweep old.",
        "hostside_runner_kvm" => "1 when the runner's /dev/kvm was a character device at the last sweep, else 0. Up to one sweep old.",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runners_gauges_say_they_are_the_last_sweeps() {
        let m = Metrics::default();
        m.set("hostside_runner_slots_free", &[("runner", "main")], 3);
        m.set("hostside_waiting_calls", &[], 0);
        assert_eq!(
            m.render(),
            "# HELP hostside_runner_slots_free The runner's slots_free at the last sweep: guests it could start then. Up to one sweep old.\n\
             # TYPE hostside_runner_slots_free gauge\n\
             hostside_runner_slots_free{runner=\"main\"} 3\n\
             # TYPE hostside_waiting_calls gauge\n\
             hostside_waiting_calls 0\n"
        );
    }

    #[test]
    fn the_cpu_ledgers_gauge_and_its_lost_usage_say_what_they_count() {
        let m = Metrics::default();
        m.set("hostside_cpu_ms_month", &[("client", "a")], 1);
        m.add("hostside_usage_lost_total", &[], 0);
        let text = m.render();
        assert!(text.contains("# HELP hostside_cpu_ms_month The client's active CPU ms this UTC month in the ledger: its ended sessions, and its running ones up to the sweep's last charge."), "{text}");
        assert!(text.contains("# HELP hostside_usage_lost_total Sessions whose end gave no CPU figure"), "{text}");
    }

    #[test]
    fn a_histogram_in_prometheus_text() {
        let m = Metrics::default();
        m.histogram("x_seconds", &[("client", "assistant")], &[1.0, 2.5, 10.0]);
        m.observe("x_seconds", &[("client", "assistant")], 0.5);
        m.observe("x_seconds", &[("client", "assistant")], 2.5);
        m.observe("x_seconds", &[("client", "assistant")], 99.0);
        m.observe("x_seconds", &[("client", "bot")], 1.0); // no series: not counted
        m.histogram("x_seconds", &[("client", "assistant")], &[5.0]); // there already: left
        assert_eq!(
            m.render(),
            "# TYPE x_seconds histogram\n\
             x_seconds_bucket{client=\"assistant\",le=\"1\"} 1\n\
             x_seconds_bucket{client=\"assistant\",le=\"2.5\"} 2\n\
             x_seconds_bucket{client=\"assistant\",le=\"10\"} 2\n\
             x_seconds_bucket{client=\"assistant\",le=\"+Inf\"} 3\n\
             x_seconds_sum{client=\"assistant\"} 102\n\
             x_seconds_count{client=\"assistant\"} 3\n"
        );
    }
}
