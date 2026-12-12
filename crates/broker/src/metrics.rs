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

    /// The text of `/metrics`: every family under its name, then again under the old name
    /// (`legacy_twin`), so dashboards and alerts on `sandbox_broker_*` keep working while they move.
    pub fn render(&self) -> String {
        let new = self.render_new();
        let twin = legacy_twin(&new, "hostside_", "sandbox_broker_");
        new + &twin
    }

    fn render_new(&self) -> String {
        let m = self.m.lock().unwrap();
        let mut out = String::new();
        let mut last = "";
        for ((fam, l), (gauge, v)) in m.iter() {
            if fam != last {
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

/// compat(HS-36): remove with the old metric names, in the release after the rename.
/// Every line of `text` that starts with `from` (a sample, or a `# TYPE` line), again, starting with `to`.
pub fn legacy_twin(text: &str, from: &str, to: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(from) {
            out.push_str(to);
            out.push_str(rest);
            out.push('\n');
        } else if let Some(rest) = line.strip_prefix("# TYPE ").and_then(|r| r.strip_prefix(from)) {
            out.push_str("# TYPE ");
            out.push_str(to);
            out.push_str(rest);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn every_family_is_also_there_under_the_old_name() {
        let m = Metrics::default();
        m.inc("hostside_commands_total", &[("client", "a")]);
        m.histogram("hostside_step_seconds", &[], &[1.0]);
        m.observe("hostside_step_seconds", &[], 0.5);
        let t = m.render();
        for (new, old) in [
            ("# TYPE hostside_commands_total counter", "# TYPE sandbox_broker_commands_total counter"),
            ("hostside_commands_total{client=\"a\"} 1", "sandbox_broker_commands_total{client=\"a\"} 1"),
            ("hostside_step_seconds_bucket{le=\"1\"} 1", "sandbox_broker_step_seconds_bucket{le=\"1\"} 1"),
            ("hostside_step_seconds_count 1", "sandbox_broker_step_seconds_count 1"),
        ] {
            assert_eq!(t.lines().filter(|l| *l == new).count(), 1, "{new}");
            assert_eq!(t.lines().filter(|l| *l == old).count(), 1, "{old}");
        }
    }
}
