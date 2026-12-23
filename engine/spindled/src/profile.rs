//! Launch profiles: which file pages an application pulled from disk while
//! starting, in first-touch order.
//!
//! A profile stores logical file ranges and paths, never physical addresses:
//! extents move (defragmentation, package updates), so physical placement is
//! looked up fresh every time a plan is built.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use spindle_common::{EV_EXEC, EV_FORK, EV_PAGE, Event};

use crate::trace::{Trace, name_str};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Profile {
    pub version: u32,
    pub app: String,
    pub root_pid: u32,
    pub kernel: String,
    pub window_ms: f64,
    pub files: Vec<FileRanges>,
    pub total_pages: u64,
    /// Inodes seen in the trace but without a resolvable path (deleted files,
    /// special inodes). Counted so coverage is honest.
    pub unresolved_pages: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct FileRanges {
    pub path: String,
    pub ino: u64,
    /// (first page index, page count), sorted, non-overlapping.
    pub ranges: Vec<(u64, u64)>,
    /// Milliseconds after the root exec at which the first page was read.
    pub first_touch_ms: f64,
}

impl FileRanges {
    pub fn pages(&self) -> u64 {
        self.ranges.iter().fold(0u64, |a, r| a.saturating_add(r.1))
    }
}

pub struct Options {
    /// Hard cap on the window after the root exec.
    pub max_window_ms: f64,
    /// Stop once the process tree has been quiet (no page reads) this long.
    pub idle_ms: f64,
}

impl Default for Options {
    fn default() -> Self {
        Self { max_window_ms: 30_000.0, idle_ms: 2_000.0 }
    }
}

/// Find the root process: an explicit pid, or the first exec whose filename
/// or comm matches `app`.
pub fn find_root(trace: &Trace, app: Option<&str>, pid: Option<u32>) -> Result<(u32, u64)> {
    if let Some(pid) = pid {
        if let Some(e) = trace.events.iter().find(|e| e.kind == EV_EXEC && e.pid == pid) {
            return Ok((pid, e.ts_ns));
        }
        if let Some(l) = trace.launched().filter(|l| l.pid == pid) {
            return Ok((pid, l.mono_ns));
        }
        bail!("no exec for pid {pid} in trace");
    }
    if let Some(app) = app {
        let base = |s: &str| s.rsplit('/').next().unwrap_or(s).to_string();
        let want = base(app);
        let e = trace
            .events
            .iter()
            .find(|e| e.kind == EV_EXEC && base(&name_str(&e.name)) == want)
            .with_context(|| format!("no exec of {app} in trace"))?;
        return Ok((e.pid, e.ts_ns));
    }
    if let Some(l) = trace.launched() {
        return Ok((l.pid, l.mono_ns));
    }
    bail!("give --app or --pid (trace has no launched command)")
}

/// Merge sorted page indexes (with folio orders) into ranges.
pub fn coalesce(mut pages: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    pages.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (start, n) in pages {
        match out.last_mut() {
            Some(last) if start <= last.0.saturating_add(last.1) => {
                let end = start.saturating_add(n).max(last.0.saturating_add(last.1));
                last.1 = end - last.0;
            }
            _ => out.push((start, n)),
        }
    }
    out
}

pub fn build(trace: &Trace, app: &str, root: u32, root_ts: u64, opt: &Options) -> Profile {
    let mut tree: HashSet<u32> = HashSet::from([root]);
    let max_ts = root_ts.saturating_add((opt.max_window_ms * 1e6) as u64);
    let idle_ns = (opt.idle_ms * 1e6) as u64;
    let mut last_activity = root_ts;
    let mut per_ino: HashMap<u64, (Vec<(u64, u64)>, u64)> = HashMap::new();
    let mut order: Vec<u64> = Vec::new();
    let mut end_ts = root_ts;

    // Only forks and page reads inside the window matter. Block requests are
    // usually the bulk of a trace, and everything past the window is cut off
    // below anyway, so drop both before sorting.
    let evs: Vec<&Event> = {
        let mut v: Vec<&Event> = trace
            .events
            .iter()
            .filter(|e| (e.kind == EV_PAGE || e.kind == EV_FORK) && e.ts_ns >= root_ts && e.ts_ns <= max_ts)
            .collect();
        // Producers on different CPUs stamp times just outside commit order,
        // so a trace is almost sorted; check first and skip the O(n log n)
        // stable sort when it already is.
        if !v.is_sorted_by_key(|e| e.ts_ns) {
            v.sort_by_key(|e| e.ts_ns);
        }
        v
    };
    for e in evs {
        if e.ts_ns > max_ts || e.ts_ns > last_activity.saturating_add(idle_ns) {
            break;
        }
        match e.kind {
            EV_FORK if tree.contains(&e.pid) => {
                tree.insert(e.a as u32);
            }
            EV_PAGE if tree.contains(&e.pid) => {
                let n = 1u64 << e.c.min(12);
                let entry = per_ino.entry(e.a).or_insert_with(|| {
                    order.push(e.a);
                    (Vec::new(), e.ts_ns)
                });
                entry.0.push((e.b, n));
                last_activity = e.ts_ns;
                end_ts = e.ts_ns;
            }
            _ => {}
        }
    }

    let mut files = Vec::new();
    let mut unresolved = 0u64;
    for ino in order {
        let (pages, first) = per_ino.remove(&ino).unwrap();
        let ranges = coalesce(pages);
        let count: u64 = ranges.iter().fold(0u64, |a, r| a.saturating_add(r.1));
        match trace.path_of(ino) {
            Some(path) if !path.ends_with(" (deleted)") => files.push(FileRanges {
                path: path.to_string(),
                ino,
                ranges,
                first_touch_ms: (first - root_ts) as f64 / 1e6,
            }),
            _ => unresolved = unresolved.saturating_add(count),
        }
    }
    let total_pages = files.iter().map(FileRanges::pages).fold(0u64, u64::saturating_add);
    Profile {
        version: 1,
        app: app.to_string(),
        root_pid: root,
        kernel: trace.header.kernel.clone(),
        window_ms: (end_ts - root_ts) as f64 / 1e6,
        files,
        total_pages,
        unresolved_pages: unresolved,
    }
}

/// Union of two profiles of the same app (pages from either), files kept in
/// earliest first-touch order.
pub fn union(a: &Profile, b: &Profile) -> Profile {
    let mut by_path: HashMap<String, FileRanges> = HashMap::new();
    for f in a.files.iter().chain(&b.files) {
        by_path
            .entry(f.path.clone())
            .and_modify(|e| {
                let mut pages = std::mem::take(&mut e.ranges);
                pages.extend_from_slice(&f.ranges);
                e.ranges = coalesce(pages);
                e.first_touch_ms = e.first_touch_ms.min(f.first_touch_ms);
            })
            .or_insert_with(|| f.clone());
    }
    let mut files: Vec<FileRanges> = by_path.into_values().collect();
    files.sort_by(|x, y| x.first_touch_ms.total_cmp(&y.first_touch_ms).then_with(|| x.path.cmp(&y.path)));
    let total_pages = files.iter().map(FileRanges::pages).fold(0u64, u64::saturating_add);
    Profile {
        version: 1,
        app: a.app.clone(),
        root_pid: b.root_pid,
        kernel: b.kernel.clone(),
        window_ms: a.window_ms.max(b.window_ms),
        files,
        total_pages,
        unresolved_pages: a.unresolved_pages.max(b.unresolved_pages),
    }
}

/// Per-file page counts for a quick human summary, largest first.
pub fn top_files(p: &Profile, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = p.files.iter().map(|f| (f.path.clone(), f.pages())).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v.truncate(n);
    v
}

#[allow(dead_code)]
pub fn by_dir(p: &Profile) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for f in &p.files {
        let dir = f.path.rsplit_once('/').map(|x| x.0).unwrap_or("").to_string();
        *m.entry(dir).or_default() += f.pages();
    }
    m
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use spindle_common::Event;

    use super::*;
    use crate::trace::{Footer, test_header};

    fn e(kind: u32, pid: u32, ts_ms: u64, a: u64, b: u64, c: u64, name: &str) -> Event {
        let mut ev = Event::zeroed();
        ev.kind = kind;
        ev.pid = pid;
        ev.ts_ns = ts_ms * 1_000_000;
        ev.a = a;
        ev.b = b;
        ev.c = c;
        ev.name[..name.len()].copy_from_slice(name.as_bytes());
        ev
    }

    fn trace(events: Vec<Event>) -> Trace {
        let mut f = Footer::default();
        f.paths.insert(10, "/usr/bin/xed".into());
        f.paths.insert(11, "/usr/lib/libgtk.so".into());
        f.paths.insert(12, "/home/u/.cache/x (deleted)".into());
        Trace { header: test_header(), footer: Some(f), events }
    }

    #[test]
    fn follows_process_tree_and_stops_when_idle() {
        let t = trace(vec![
            e(EV_PAGE, 50, 5, 10, 0, 0, "other"),   // before exec: ignored
            e(EV_EXEC, 100, 10, 0, 0, 0, "/usr/bin/xed"),
            e(EV_PAGE, 100, 11, 10, 0, 0, "xed"),
            e(EV_PAGE, 100, 12, 10, 1, 0, "xed"),
            e(EV_PAGE, 999, 12, 11, 50, 0, "unrelated"), // not in tree
            e(EV_FORK, 100, 13, 101, 0, 0, "xed"),
            e(EV_PAGE, 101, 14, 11, 4, 2, "helper"),   // child, order-2 folio
            e(EV_PAGE, 101, 15, 12, 0, 0, "helper"),   // deleted file
            e(EV_PAGE, 100, 5000, 10, 9, 0, "xed"),    // after 2 s idle: cut
        ]);
        let (root, ts) = find_root(&t, Some("xed"), None).unwrap();
        assert_eq!(root, 100);
        let p = build(&t, "xed", root, ts, &Options::default());
        assert_eq!(p.files.len(), 2);
        assert_eq!(p.files[0].path, "/usr/bin/xed");
        assert_eq!(p.files[0].ranges, vec![(0, 2)]);
        assert_eq!(p.files[1].ranges, vec![(4, 4)]);
        assert_eq!(p.total_pages, 6);
        assert_eq!(p.unresolved_pages, 1);
        assert!((p.window_ms - 5.0).abs() < 1e-9);
    }

    #[test]
    fn union_merges_ranges_and_keeps_earliest_touch() {
        let f = |path: &str, ranges: Vec<(u64, u64)>, t: f64| FileRanges { path: path.into(), ino: 1, ranges, first_touch_ms: t };
        let p = |files: Vec<FileRanges>| Profile {
            version: 1, app: "a".into(), root_pid: 1, kernel: String::new(), window_ms: 1.0,
            total_pages: 0, files, unresolved_pages: 0,
        };
        let u = union(&p(vec![f("/x", vec![(0, 4)], 5.0), f("/y", vec![(0, 1)], 1.0)]),
                      &p(vec![f("/x", vec![(4, 4), (20, 1)], 2.0), f("/z", vec![(9, 1)], 9.0)]));
        let paths: Vec<_> = u.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["/y", "/x", "/z"]);
        assert_eq!(u.files[1].ranges, vec![(0, 8), (20, 1)]);
        assert_eq!(u.total_pages, 11);
    }

    /// Block requests, events past the window and shuffled input order must
    /// not change the result.
    #[test]
    fn ignores_bio_and_shuffled_order() {
        let evs = vec![
            e(EV_PAGE, 100, 10, 10, 100, 0, "app"),
            e(EV_FORK, 100, 20, 101, 0, 0, "app"),
            e(EV_PAGE, 101, 30, 10, 104, 0, "app"),
            e(EV_PAGE, 101, 40, 11, 5, 0, "app"),
            e(4, 100, 50, 999, 0, 0, "app"), // EV_BIO
            e(EV_PAGE, 100, 500_000, 10, 1, 0, "app"), // far past the window
        ];
        let mut shuffled = evs.clone();
        shuffled.reverse();
        let o = Options::default();
        let a = build(&trace(evs), "app", 100, 0, &o);
        let b = build(&trace(shuffled), "app", 100, 0, &o);
        assert_eq!(a, b);
        assert_eq!(a.total_pages, 3);
        assert_eq!(a.files.len(), 2);
    }

    proptest! {
        #[test]
        fn coalesce_is_exact_cover(pages in prop::collection::vec((0u64..500, 1u64..9), 0..200)) {
            let mut want = std::collections::BTreeSet::new();
            for (s, n) in &pages { for p in *s..s + n { want.insert(p); } }
            let out = coalesce(pages);
            let mut got = std::collections::BTreeSet::new();
            for w in out.windows(2) { prop_assert!(w[0].0 + w[0].1 < w[1].0, "ranges must be disjoint and non-adjacent"); }
            for (s, n) in &out { prop_assert!(*n > 0); for p in *s..s + n { got.insert(p); } }
            prop_assert_eq!(want, got);
        }
    }
}
