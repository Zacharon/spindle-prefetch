//! Physical-order prefetch planning.
//!
//! A profile lists logical page ranges. FIEMAP turns each into physical
//! segments; segments of one file that sit close together on the platter are
//! merged when reading through the gap costs less than a seek; then every
//! segment is issued in ascending physical order, one sweep of the head.
//!
//! The cost model is Spindle's own measured seek calibration
//! (`calibration.json`, fitted from timed reads on the author's drive): median service
//! time by distance bin × direction × file change, plus transfer time.

use std::{os::unix::fs::MetadataExt, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::{
    profile::Profile,
    sys::{self, Extent, PAGE},
};

/// Seek-time model: `ms[bin][backwards][file_change]`.
#[derive(Clone, Debug)]
pub struct CostModel {
    pub bounds: Vec<u64>,
    pub ms: Vec<[[f64; 2]; 2]>,
    /// Sequential transfer rate, bytes per ms.
    pub bytes_per_ms: f64,
}

#[derive(Deserialize)]
struct CalibrationFile {
    bounds_bytes: Vec<u64>,
    median_ms: f64,
    cells: std::collections::BTreeMap<String, Cell>,
}

#[derive(Deserialize)]
struct Cell {
    ms: f64,
}

impl CostModel {
    /// Generic 5400 rpm laptop drive: ~5.6 ms half rotation plus distance-
    /// dependent seek, 80 MB/s media rate.
    pub fn default_hdd() -> Self {
        let bounds = vec![8 << 20, 64 << 20, 256 << 20, 1 << 30, 8 << 30, 64 << 30];
        let base = [6.0, 8.5, 12.0, 13.0, 15.0, 16.0, 18.0];
        let ms = base.iter().map(|&b| [[b, b + 0.5], [b + 0.5, b + 1.0]]).collect();
        Self { bounds, ms, bytes_per_ms: 80_000.0 }
    }

    pub fn from_calibration(path: &Path, bytes_per_ms: f64) -> Result<Self> {
        let raw: CalibrationFile = serde_json::from_slice(
            &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
        )
        .context("calibration JSON")?;
        let bins = raw.bounds_bytes.len() + 1;
        let mut ms = vec![[[raw.median_ms; 2]; 2]; bins];
        for (key, cell) in raw.cells {
            let parts: Vec<usize> = key.split('/').filter_map(|p| p.parse().ok()).collect();
            if let [g, b, c] = parts[..] {
                if g < bins && b < 2 && c < 2 && cell.ms.is_finite() && cell.ms >= 0.0 {
                    ms[g][b][c] = cell.ms;
                }
            }
        }
        Ok(Self { bounds: raw.bounds_bytes, ms, bytes_per_ms })
    }

    /// Positioning cost (ms) of moving from the end of one request to the
    /// start of the next. Zero for exactly sequential.
    pub fn seek_ms(&self, from_end: u64, to_start: u64, file_change: bool) -> f64 {
        if from_end == to_start {
            return 0.0;
        }
        let dist = from_end.abs_diff(to_start);
        let bin = self.bounds.partition_point(|&b| b <= dist);
        self.ms[bin][(to_start < from_end) as usize][file_change as usize]
    }

    pub fn transfer_ms(&self, bytes: u64) -> f64 {
        bytes as f64 / self.bytes_per_ms
    }

    /// Largest same-file gap worth reading through instead of seeking.
    pub fn merge_gap_bytes(&self) -> u64 {
        (self.ms[0][0][0] * self.bytes_per_ms) as u64
    }
}

/// One readahead call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Segment {
    pub file: usize,
    /// Logical byte offset within the file.
    pub offset: u64,
    pub len: u64,
    /// Physical byte offset on the filesystem device (in memory only).
    #[serde(skip)]
    pub physical: u64,
    /// Bytes inside this segment the profile asked for (rest is merged gap).
    pub wanted: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Plan {
    pub paths: Vec<String>,
    pub segments: Vec<Segment>,
    pub stats: PlanStats,
}

impl Plan {
    /// Each file's partial final page occupies a whole cache page.
    pub fn pages(&self) -> u64 {
        self.segments.iter().map(|s| s.len.div_ceil(PAGE)).sum()
    }
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct PlanStats {
    pub files: usize,
    pub missing_files: usize,
    /// Paths that resolve to a different inode than at recording time.
    pub changed_inodes: usize,
    /// Files with at least one recorded page beyond the current EOF.
    pub shortened_files: usize,
    pub wanted_bytes: u64,
    pub read_bytes: u64,
    pub no_io_bytes: u64,
    pub segments_before_merge: usize,
    pub segments: usize,
    pub merge_gap_bytes: u64,
    /// Modelled cost of reading the segments in first-touch order.
    pub est_profile_order_ms: f64,
    pub est_profile_order_seeks: usize,
    /// Modelled cost of the planned physical sweep.
    pub est_planned_ms: f64,
    pub est_planned_seeks: usize,
}

/// Map a logical byte range onto extents. Holes produce nothing; extents
/// with no steerable I/O are reported separately.
pub fn map_range(extents: &[Extent], off: u64, len: u64) -> (Vec<(u64, u64, u64)>, u64) {
    let end = off.saturating_add(len);
    let mut out = Vec::new();
    let mut no_io = 0;
    let first = extents.partition_point(|e| e.logical.saturating_add(e.length) <= off);
    for e in &extents[first..] {
        if e.logical >= end {
            break;
        }
        let s = off.max(e.logical);
        let t = end.min(e.logical.saturating_add(e.length));
        if s >= t {
            continue;
        }
        if e.no_io {
            no_io += t - s;
        } else {
            out.push((s, t - s, e.physical + (s - e.logical)));
        }
    }
    (out, no_io)
}

/// Merge adjacent segments of the same file when the gap between them is
/// physically contiguous file data no larger than `max_gap`.
pub fn merge_file_segments(mut segs: Vec<Segment>, max_gap: u64) -> Vec<Segment> {
    segs.sort_by_key(|s| (s.file, s.offset));
    let mut out: Vec<Segment> = Vec::with_capacity(segs.len());
    for s in segs {
        if let Some(last) = out.last_mut() {
            let lend = last.offset.saturating_add(last.len);
            let pend = last.physical.saturating_add(last.len);
            if last.file == s.file && s.offset >= lend {
                let gap = s.offset - lend;
                // Reading through the gap only helps if it is the same bytes
                // on disk: logical and physical distances must agree.
                if gap <= max_gap && pend.checked_add(gap) == Some(s.physical) {
                    last.len = s.offset.saturating_add(s.len) - last.offset;
                    last.wanted += s.wanted;
                    continue;
                }
            }
        }
        out.push(s);
    }
    out
}

pub fn estimate(model: &CostModel, order: &[&Segment]) -> (f64, usize) {
    let mut ms = 0.0;
    let mut seeks = 0;
    let mut prev: Option<&Segment> = None;
    for s in order {
        if let Some(p) = prev {
            let c = model.seek_ms(p.physical + p.len, s.physical, p.file != s.file);
            if c > 0.0 {
                seeks += 1;
            }
            ms += c;
        } else {
            ms += model.ms[model.ms.len() / 2][0][1]; // initial positioning, unknown head
            seeks += 1;
        }
        ms += model.transfer_ms(s.len);
        prev = Some(s);
    }
    (ms, seeks)
}

/// Live size and extent map of one profiled file.
struct FileMap {
    ino: u64,
    size: u64,
    extents: Vec<Extent>,
}

/// Open, stat and FIEMAP every profiled file, indexed like `profile.files`
/// (`None` = missing or unmappable).
///
/// On a cold boot none of this metadata is cached, so every `open` and the
/// FIEMAP extent-tree walk can each cost a seek. Two things cut that:
/// files are visited in inode-number order (ext4 lays inode tables out in
/// inode order, so ascending inodes are close to a sweep of the table), and
/// a few threads keep several requests queued so the I/O scheduler can sort
/// them. Results are placed by profile index, so the plan is identical to a
/// serial pass.
fn load_maps(profile: &Profile) -> Vec<Option<FileMap>> {
    const WORKERS: usize = 4;
    let n = profile.files.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| profile.files[i].ino);
    let load = |i: usize| -> Option<FileMap> {
        let file = sys::open_quiet(Path::new(&profile.files[i].path)).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let extents = sys::fiemap(&file).ok()?;
        Some(FileMap { ino: meta.ino(), size: meta.len(), extents })
    };
    let mut out: Vec<Option<FileMap>> = (0..n).map(|_| None).collect();
    if n < 8 {
        for &i in &order {
            out[i] = load(i);
        }
        return out;
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done: Vec<Vec<(usize, Option<FileMap>)>> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..WORKERS.min(n))
            .map(|_| {
                sc.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&i) = order.get(k) else { break };
                        mine.push((i, load(i)));
                    }
                    mine
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    for (i, m) in done.into_iter().flatten() {
        out[i] = m;
    }
    out
}

/// Build a plan from a profile using live FIEMAP data.
pub fn build(profile: &Profile, model: &CostModel) -> Result<Plan> {
    let mut paths = Vec::new();
    let mut raw: Vec<Segment> = Vec::new();
    let mut st = PlanStats::default();
    for (f, map) in profile.files.iter().zip(load_maps(profile)) {
        let Some(FileMap { ino, size, extents }) = map else {
            st.missing_files += 1;
            continue;
        };
        // Replacements are common for application settings. Keep planning
        // against live extents, but expose drift without another stat pass.
        st.changed_inodes += usize::from(f.ino != 0 && f.ino != ino);
        let pages = size.div_ceil(PAGE);
        st.shortened_files += usize::from(f.ranges.iter().any(|&(page, n)| n > 0 && page.saturating_add(n) > pages));
        let idx = paths.len();
        paths.push(f.path.clone());
        for &(page, n) in &f.ranges {
            // Hostile or corrupt profiles: an index past 2^52 must not wrap
            // to a small offset and prefetch the wrong pages.
            let Some(off) = page.checked_mul(PAGE) else { continue };
            if off >= size {
                continue; // file shrank since recording
            }
            let len = n.saturating_mul(PAGE).min(size - off);
            let (parts, no_io) = map_range(&extents, off, len);
            st.no_io_bytes += no_io;
            for (o, l, p) in parts {
                st.wanted_bytes += l;
                raw.push(Segment { file: idx, offset: o, len: l, physical: p, wanted: l });
            }
        }
    }
    st.files = paths.len();
    st.segments_before_merge = raw.len();
    // Profile order = first-touch file order, ascending offsets within a file.
    let profile_order: Vec<&Segment> = raw.iter().collect();
    (st.est_profile_order_ms, st.est_profile_order_seeks) = estimate(model, &profile_order);

    st.merge_gap_bytes = model.merge_gap_bytes();
    let mut segs = merge_file_segments(raw, st.merge_gap_bytes);
    segs.sort_by_key(|s| s.physical);
    st.segments = segs.len();
    st.read_bytes = segs.iter().map(|s| s.len).sum();
    let planned: Vec<&Segment> = segs.iter().collect();
    (st.est_planned_ms, st.est_planned_seeks) = estimate(model, &planned);
    Ok(Plan { paths, segments: segs, stats: st })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ext(logical: u64, physical: u64, length: u64) -> Extent {
        Extent { logical, physical, length, no_io: false }
    }

    #[test]
    fn map_range_splits_across_extents_and_skips_holes() {
        // [0,8K) at 100K, hole [8K,16K), [16K,32K) at 900K
        let e = vec![ext(0, 100 << 10, 8 << 10), ext(16 << 10, 900 << 10, 16 << 10)];
        let (parts, no_io) = map_range(&e, 4 << 10, 20 << 10);
        assert_eq!(no_io, 0);
        assert_eq!(parts, vec![(4 << 10, 4 << 10, 104 << 10), (16 << 10, 8 << 10, 900 << 10)]);
    }

    #[test]
    fn merge_requires_physical_contiguity() {
        let s = |file, offset, physical| Segment { file, offset, len: 4096, physical, wanted: 4096 };
        let merged = merge_file_segments(
            vec![
                s(0, 0, 1_000_000),
                s(0, 8192, 1_008_192), // gap of one page, contiguous: merge
                s(0, 16384, 5_000_000), // logically near, physically far: keep
                s(1, 20480, 5_008_192), // other file: keep
            ],
            64 << 10,
        );
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].len, 12288);
        assert_eq!(merged[0].wanted, 8192);
    }

    #[test]
    fn sweep_beats_scattered_order() {
        let m = CostModel::default_hdd();
        let s = |file, physical| Segment { file, offset: 0, len: 65536, physical, wanted: 65536 };
        let scattered = [s(0, 900 << 30), s(1, 1 << 30), s(2, 500 << 30), s(3, 2 << 30)];
        let mut sorted = scattered.clone();
        sorted.sort_by_key(|x| x.physical);
        let a = estimate(&m, &scattered.iter().collect::<Vec<_>>());
        let b = estimate(&m, &sorted.iter().collect::<Vec<_>>());
        assert!(b.0 < a.0, "{b:?} !< {a:?}");
        assert_eq!(m.seek_ms(10, 10, true), 0.0);
    }

    #[test]
    fn calibration_file_loads() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../calibration.json");
        if !p.exists() {
            return;
        }
        let m = CostModel::from_calibration(&p, 80_000.0).unwrap();
        assert_eq!(m.ms.len(), m.bounds.len() + 1);
        assert!(m.ms[0][0][0] > 1.0 && m.ms[0][0][0] < 30.0);
        let g = m.merge_gap_bytes();
        assert!(g > 64 << 10 && g < 8 << 20, "{g}");
    }

    #[test]
    fn detects_profile_drift_without_counting_partial_pages_as_lost() {
        let path = std::env::current_exe().unwrap();
        let meta = path.metadata().unwrap();
        let mut p = Profile {
            version: 1, app: "test".into(), root_pid: 0, kernel: String::new(),
            window_ms: 0.0, total_pages: 1, unresolved_pages: 0,
            files: vec![crate::profile::FileRanges {
                path: path.to_string_lossy().into_owned(), ino: meta.ino(),
                ranges: vec![(meta.len().div_ceil(PAGE) - 1, 1)], first_touch_ms: 0.0,
            }],
        };
        let stats = build(&p, &CostModel::default_hdd()).unwrap().stats;
        assert_eq!((stats.missing_files, stats.changed_inodes, stats.shortened_files), (0, 0, 0));
        p.files[0].ino = meta.ino().wrapping_add(1);
        p.files[0].ranges[0].1 = 2;
        let stats = build(&p, &CostModel::default_hdd()).unwrap().stats;
        assert_eq!((stats.changed_inodes, stats.shortened_files), (1, 1));
    }

    /// Many files (threaded metadata pass), inode numbers in reverse order,
    /// some missing: the plan must match a serial pass in profile order.
    #[test]
    fn many_files_plan_keeps_profile_order_and_counts_missing() {
        use std::io::Write;
        let dir = std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(format!(".cache/spindled-test/pl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut files = Vec::new();
        for i in 0..14u64 {
            let path = dir.join(format!("f{i}"));
            if i % 5 != 4 {
                let mut f = std::fs::File::create(&path).unwrap();
                f.write_all(&vec![i as u8; 64 << 10]).unwrap();
                f.sync_all().unwrap();
            }
            files.push(crate::profile::FileRanges {
                path: path.to_string_lossy().into_owned(),
                ino: 1000 - i,
                ranges: vec![(0, 4)],
                first_touch_ms: i as f64,
            });
        }
        let profile = Profile {
            version: 1,
            app: "t".into(),
            root_pid: 1,
            kernel: String::new(),
            window_ms: 0.0,
            total_pages: 14 * 4,
            files,
            unresolved_pages: 0,
        };
        let plan = build(&profile, &CostModel::default_hdd()).unwrap();
        let expect: Vec<String> = profile
            .files
            .iter()
            .filter(|f| Path::new(&f.path).exists())
            .map(|f| f.path.clone())
            .collect();
        assert_eq!(plan.paths, expect);
        assert_eq!(plan.stats.missing_files, 14 - expect.len());
        assert_eq!(plan.stats.wanted_bytes, expect.len() as u64 * 4 * PAGE);
        assert!(plan.segments.windows(2).all(|w| w[0].physical <= w[1].physical));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    proptest! {
        /// Every wanted byte stays covered after merging, nothing overlaps,
        /// and merged gaps never exceed the limit.
        #[test]
        fn merge_preserves_coverage(
            raw in prop::collection::vec((0usize..3, 0u64..64, 1u64..4, any::<bool>()), 1..60),
            gap_pages in 0u64..8,
        ) {
            let mut segs = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for (file, page, n, far) in raw {
                if (page..page + n).any(|p| !seen.insert((file, p))) { continue; }
                let physical = (file as u64) << 40 | (page * 4096) | if far { 1 << 30 } else { 0 };
                segs.push(Segment { file, offset: page * 4096, len: n * 4096, physical, wanted: n * 4096 });
            }
            let want: u64 = segs.iter().map(|s| s.wanted).sum();
            let input = segs.clone();
            let out = merge_file_segments(segs, gap_pages * 4096);
            prop_assert_eq!(out.iter().map(|s| s.wanted).sum::<u64>(), want);
            for s in &input {
                prop_assert!(out.iter().any(|o| o.file == s.file && o.offset <= s.offset && s.offset + s.len <= o.offset + o.len));
            }
            for w in out.windows(2) {
                if w[0].file == w[1].file { prop_assert!(w[0].offset + w[0].len <= w[1].offset); }
            }
            for o in &out {
                prop_assert!(o.len - o.wanted <= o.len);
            }
        }
    }
}
