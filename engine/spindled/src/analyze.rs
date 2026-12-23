//! Trace summaries: where the disk time went and how seeky it was.

use std::collections::HashMap;

use serde::Serialize;
use spindle_common::{EV_BIO, EV_EXEC, EV_FORK, EV_PAGE, Event, OP_READ, OP_WRITE};

use crate::trace::{Trace, name_str};

#[derive(Debug, Default, Serialize)]
pub struct BioSummary {
    pub reads: u64,
    pub writes: u64,
    pub other: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    /// Read requests that started exactly where the previous request
    /// (by issue time) ended.
    pub sequential_reads: u64,
    pub read_latency_ms_p50: f64,
    pub read_latency_ms_p95: f64,
    pub read_latency_ms_p99: f64,
    pub read_busy_ms: f64,
    /// Total head travel between consecutive requests, GiB.
    pub travel_gib: f64,
    pub long_seeks_over_1gib: u64,
    pub errors: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub seconds: f64,
    pub events: usize,
    pub page_events: u64,
    pub page_bytes: u64,
    pub execs: u64,
    pub forks: u64,
    pub ring_full: u64,
    pub bio: BioSummary,
    pub top_readers: Vec<(String, u64)>,
    pub top_files: Vec<(String, u64)>,
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i]
}

pub fn bio_summary<'a>(events: impl Iterator<Item = &'a Event>) -> BioSummary {
    let mut b = BioSummary::default();
    let mut reqs: Vec<(u64, u64, u64, u64, f64)> = Vec::new(); // issue, sector, nr, op, latency
    for e in events.filter(|e| e.kind == EV_BIO) {
        let nr = e.b & 0xffff_ffff;
        let op = e.b >> 32;
        if op & (1 << 31) != 0 {
            b.errors += 1;
        }
        let issue = e.ts_ns.saturating_sub(e.c);
        reqs.push((issue, e.a, nr, op & 7, e.c as f64 / 1e6));
    }
    reqs.sort_by_key(|r| r.0);
    let mut lat = Vec::new();
    let mut prev_end: Option<u64> = None;
    let mut travel = 0u64;
    // Busy time as the union of [issue, complete] intervals of reads.
    let mut busy = 0.0;
    let mut cur: Option<(u64, u64)> = None;
    for &(issue, sector, nr, op, l) in &reqs {
        match op {
            OP_READ => {
                b.reads += 1;
                b.read_bytes += nr * 512;
                lat.push(l);
                if prev_end == Some(sector) {
                    b.sequential_reads += 1;
                }
                let done = issue + (l * 1e6) as u64;
                cur = match cur {
                    Some((s, e)) if issue <= e => Some((s, e.max(done))),
                    Some((s, e)) => {
                        busy += (e - s) as f64 / 1e6;
                        Some((issue, done))
                    }
                    None => Some((issue, done)),
                };
            }
            OP_WRITE => {
                b.writes += 1;
                b.write_bytes += nr * 512;
            }
            _ => b.other += 1,
        }
        if nr > 0 {
            if let Some(p) = prev_end {
                let d = p.abs_diff(sector) * 512;
                travel += d;
                if d > 1 << 30 {
                    b.long_seeks_over_1gib += 1;
                }
            }
            prev_end = Some(sector + nr);
        }
    }
    if let Some((s, e)) = cur {
        busy += (e - s) as f64 / 1e6;
    }
    lat.sort_by(f64::total_cmp);
    b.read_latency_ms_p50 = pct(&lat, 0.5);
    b.read_latency_ms_p95 = pct(&lat, 0.95);
    b.read_latency_ms_p99 = pct(&lat, 0.99);
    b.read_busy_ms = busy;
    b.travel_gib = travel as f64 / (1u64 << 30) as f64;
    b
}

pub fn summarize(t: &Trace) -> Summary {
    let mut s = Summary { events: t.events.len(), ..Default::default() };
    // One pass. Readers are keyed by the fixed 16-byte comm, not a `String`
    // per event: a million page events cost a million allocations before.
    let mut readers: HashMap<[u8; 16], u64> = HashMap::new();
    let mut files: HashMap<u64, u64> = HashMap::new();
    let (mut first, mut last) = (u64::MAX, 0u64);
    for e in &t.events {
        first = first.min(e.ts_ns);
        last = last.max(e.ts_ns);
        match e.kind {
            EV_PAGE => {
                let bytes = 4096u64 << e.c.min(12);
                s.page_events += 1;
                s.page_bytes += bytes;
                let mut key = [0u8; 16];
                for (k, &c) in key.iter_mut().zip(&e.name[..16]) {
                    if c == 0 {
                        break;
                    }
                    *k = c;
                }
                *readers.entry(key).or_default() += bytes;
                *files.entry(e.a).or_default() += bytes;
            }
            EV_EXEC => s.execs += 1,
            EV_FORK => s.forks += 1,
            _ => {}
        }
    }
    if first <= last && !t.events.is_empty() {
        s.seconds = (last - first) as f64 / 1e9;
    }
    s.ring_full = t.footer.as_ref().map(|f| f.ring_full).unwrap_or(0);
    s.bio = bio_summary(t.events.iter());
    let mut r: Vec<_> = readers.into_iter().map(|(k, v)| (name_str(&k), v)).collect();
    r.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    r.truncate(10);
    s.top_readers = r;
    let mut f: Vec<(String, u64)> = files
        .into_iter()
        .map(|(ino, b)| (t.path_of(ino).map(str::to_string).unwrap_or_else(|| format!("inode {ino}")), b))
        .collect();
    f.sort_by(|a, b| b.1.cmp(&a.1));
    f.truncate(15);
    s.top_files = f;
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bio(issue_ms: u64, lat_ms: u64, sector: u64, nr: u64, op: u64) -> Event {
        let mut e = Event::zeroed();
        e.kind = EV_BIO;
        e.ts_ns = (issue_ms + lat_ms) * 1_000_000;
        e.c = lat_ms * 1_000_000;
        e.a = sector;
        e.b = nr | (op << 32);
        e
    }

    #[test]
    fn sequential_and_travel() {
        let evs = vec![
            bio(0, 10, 1000, 8, OP_READ),
            bio(10, 2, 1008, 8, OP_READ), // sequential
            bio(20, 12, 1000 + (3 << 30) / 512, 8, OP_READ), // 3 GiB away
            bio(40, 1, 50, 8, OP_WRITE),
        ];
        let b = bio_summary(evs.iter());
        assert_eq!(b.reads, 3);
        assert_eq!(b.writes, 1);
        assert_eq!(b.sequential_reads, 1);
        assert_eq!(b.long_seeks_over_1gib, 2);
        assert!((b.read_busy_ms - 24.0).abs() < 1e-6, "{}", b.read_busy_ms);
        assert_eq!(b.read_latency_ms_p50, 10.0);
    }
    #[test]
    fn summarize_groups_readers_by_comm_and_spans_time() {
        let page = |ts_ms: u64, ino: u64, order: u64, comm: &[u8]| {
            let mut e = Event::zeroed();
            e.kind = EV_PAGE;
            e.ts_ns = ts_ms * 1_000_000;
            e.a = ino;
            e.c = order;
            e.name[..comm.len()].copy_from_slice(comm);
            e
        };
        let mut junk = page(30, 1, 0, b"xed");
        junk.name[10] = b'!'; // stale bytes after the NUL must not split the group
        let t = Trace {
            header: crate::trace::test_header(),
            footer: None,
            events: vec![page(10, 1, 0, b"xed"), page(20, 2, 2, b"gcc"), junk, bio(40, 5, 100, 8, OP_READ)],
        };
        let s = summarize(&t);
        assert_eq!(s.page_events, 3);
        assert_eq!(s.top_readers, vec![("gcc".to_string(), 16384), ("xed".to_string(), 8192)]);
        assert!((s.seconds - 0.035).abs() < 1e-9, "{}", s.seconds);
    }
}
