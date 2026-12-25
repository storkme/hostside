//! A session's connection records (crates/proxy, record.rs), under any order of attempts,
//! grants, ends and pages.
//!
//! - Every attempt ended is in a record or in the total, once; no byte is lost or counted twice.
//! - The bounds hold: 4096 records, 512 of them refused.
//! - A page's line stays under the runner's limit of 256 KiB, and pages come to an end.
#![no_main]

use std::collections::BTreeMap;

use hostside_fuzz::Src;
use hostside_proxy::fuzz::Records;
use hostside_proxy::Page;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const LINE_MAX: usize = 256 * 1024;

#[derive(Default)]
struct Reader {
    /// By `seq`: the outcome as last told, and its egress.
    rows: BTreeMap<u64, (Option<String>, u64)>,
    total: Option<Value>,
}

impl Reader {
    fn take(&mut self, page: &Page) {
        let line = page.json().to_string();
        assert!(line.len() + 256 < LINE_MAX, "a page of {} bytes", line.len());
        assert!(!line.contains('\n'));
        for seq in &page.dropped {
            assert!(self.rows.remove(seq).is_some(), "dropped, and never told");
        }
        for row in &page.connections {
            let seq = row["seq"].as_u64().unwrap();
            let outcome = row["outcome"].as_str().map(String::from);
            let before = self.rows.insert(seq, (outcome, row["egress_bytes"].as_u64().unwrap()));
            assert!(before.is_none_or(|(outcome, _)| outcome.is_none()), "a final record told twice");
        }
        assert!(self.rows.len() <= 4096);
        self.total = page.total.clone();
    }
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let mut records = Records::default();
    let mut reader = Reader::default();
    let (mut begun, mut ended, mut egress) = (0u64, 0u64, 0u64);
    let mut work = 0;
    let long = "h".repeat(63);
    let long = [long.as_str(); 3].join(".");
    let end = |records: &mut Records, i: usize, ended: &mut u64, egress: &mut u64| {
        *ended += 1;
        *egress += *ended;
        records.end(i, "closed", *ended, 1);
    };
    while !s.is_empty() && work < 5500 {
        let op = s.u8();
        // Many at once, or the bounds are never met.
        let times = [1, 1, 3, 40, 600, 4100][usize::from(s.u8()) % 6];
        for _ in 0..times {
            work += 1;
            let open = records.open();
            let at = if open == 0 { 0 } else { usize::from(op >> 3) * 131 % open };
            match op % 8 {
                0 | 1 => {
                    records.begin();
                    begun += 1;
                }
                2 if open > 0 => records.asked(at, Some(long.clone()), Some(443)),
                3 | 4 if open > 0 => records.granted(at, &long, 443),
                5 | 6 if open > 0 => end(&mut records, at, &mut ended, &mut egress),
                7 => {
                    reader.take(&records.next_page());
                    break;
                }
                _ => break,
            }
        }
    }
    while records.open() > 0 {
        end(&mut records, 0, &mut ended, &mut egress);
    }
    records.finalize();
    let mut pages = 0;
    loop {
        let page = records.next_page();
        reader.take(&page);
        pages += 1;
        assert!(pages < 64, "the pages do not end");
        if !page.more {
            break;
        }
    }
    assert!(records.next_page().connections.is_empty(), "told again after the last page");
    let total = reader.total.expect("a total once final");
    let kept = reader.rows.len() as u64;
    assert!(reader.rows.values().all(|(outcome, _)| outcome.is_some()), "a record left open");
    assert_eq!(kept + total["count"].as_u64().unwrap(), begun);
    assert_eq!(ended, begun);
    assert_eq!(reader.rows.values().map(|(_, n)| n).sum::<u64>() + total["egress_bytes"].as_u64().unwrap(), egress);
});
