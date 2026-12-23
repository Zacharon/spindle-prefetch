//! Hostile-input tests for profile/plan arithmetic.
//!
//! Profiles are JSON read from disk, so every number in them is attacker (or
//! bit-rot) controlled. The workspace builds tests in `--release`, where
//! integer overflow wraps silently instead of panicking, so these tests use a
//! u128 oracle to detect wrapping rather than waiting for a panic. In a debug
//! build every wrap listed below is a panic.
//!
//! The overflow cases these tests found were fixed on 2026-12-14; every test
//! now runs by default and guards against regressions in
//! the parts that are already safe.

use std::{io::Write, path::PathBuf};

use proptest::prelude::*;

use crate::{
    plan::{self, CostModel, Segment, map_range, merge_file_segments},
    profile::{FileRanges, Profile, coalesce, union},
    sys::{Extent, PAGE},
};

fn profile(files: Vec<FileRanges>) -> Profile {
    Profile {
        version: 1,
        app: "hostile".into(),
        root_pid: 1,
        kernel: String::new(),
        window_ms: 0.0,
        total_pages: 0,
        files,
        unresolved_pages: 0,
    }
}

fn fr(path: &str, ranges: Vec<(u64, u64)>) -> FileRanges {
    FileRanges { path: path.into(), ino: u64::MAX, ranges, first_touch_ms: 0.0 }
}

/// 64 KiB real file on the home filesystem (FIEMAP does not work on tmpfs).
fn fixture(tag: &str) -> (PathBuf, PathBuf) {
    let dir = PathBuf::from(std::env::var_os("HOME").unwrap())
        .join(format!(".cache/spindled-test/hostile-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f");
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(&vec![1u8; 64 << 10]).unwrap();
    f.sync_all().unwrap();
    (dir, p)
}

const U64_RANGES: [u64; 9] = [0, 1, 4095, 4096, 1 << 51, 1 << 52, (1 << 52) + 1, u64::MAX / 2, u64::MAX];

// ---------------------------------------------------------------- plan::build

/// Passing: hostile profiles (empty path, NUL bytes, directory, u64::MAX
/// indexes, huge counts, unsorted/overlapping ranges) never panic, and every
/// planned segment lies inside the real file.
#[test]
fn build_survives_hostile_profile() {
    let (dir, p) = fixture("build");
    let real = p.to_string_lossy().into_owned();
    let mut files = vec![
        fr("", vec![(0, 1)]),
        fr("\0", vec![(0, 1)]),
        fr(&format!("{real}\0evil"), vec![(0, 1)]),
        fr(dir.to_str().unwrap(), vec![(0, 1)]), // a directory
        fr("/proc/self/mem", vec![(0, 1)]),
        fr("/dev/null", vec![(u64::MAX, u64::MAX)]),
    ];
    let mut ranges = Vec::new();
    for &a in &U64_RANGES {
        for &b in &U64_RANGES {
            ranges.push((a, b));
        }
    }
    ranges.push((3, 2));
    ranges.push((0, 16));
    ranges.push((1, 1)); // overlaps, unsorted
    files.push(fr(&real, ranges));
    files.push(fr(&real, vec![])); // duplicate path, no ranges
    let plan = plan::build(&profile(files), &CostModel::default_hdd()).unwrap();
    for s in &plan.segments {
        assert!(s.offset.checked_add(s.len).is_some_and(|e| e <= 64 << 10), "{s:?} outside file");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// BUG plan.rs:231/235 (`page * PAGE`, `n * PAGE`): a page index >= 2^52
/// wraps to a small byte offset, so a range that lies far past EOF is planned
/// as if it were inside the file (here page 2^52 becomes offset 0 and the
/// prefetcher reads the first pages of the file the profile never asked for).
/// Fix: `let Some(off) = page.checked_mul(PAGE) else { continue }` and
/// `n.saturating_mul(PAGE)`.
#[test]
fn build_skips_ranges_whose_byte_offset_overflows() {
    let (dir, p) = fixture("wrap");
    let prof = profile(vec![fr(p.to_str().unwrap(), vec![(1 << 52, 1), (u64::MAX, 1), ((1 << 52) + 1, 1)])]);
    let plan = plan::build(&prof, &CostModel::default_hdd()).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(plan.stats.wanted_bytes, 0, "wrapped ranges were planned: {:?}", plan.segments);
}

/// BUG plan.rs:235: `n * PAGE` wraps to 0 for n = 2^52, which silently drops
/// a range that should have been clamped to the file (and, in prefetch.rs:216,
/// turns into cachestat len == 0, which the kernel reads as "to end of file").
#[test]
fn build_clamps_huge_range_counts() {
    let (dir, p) = fixture("count");
    let prof = profile(vec![fr(p.to_str().unwrap(), vec![(0, 1 << 52)])]);
    let plan = plan::build(&prof, &CostModel::default_hdd()).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(plan.stats.wanted_bytes, 64 << 10, "count 2^52 should clamp to the 64 KiB file");
}

// ---------------------------------------------------------------- map_range

fn ext(logical: u64, physical: u64, length: u64) -> Extent {
    Extent { logical, physical, length, no_io: false }
}

/// BUG plan.rs:134 (`off + len`) in a pub fn: callers that pass an unclamped
/// range (plan::build clamps today) get a wrapped `end`. With off near
/// u64::MAX the range [off, off+len) is mapped as empty instead of clamped.
#[test]
fn map_range_handles_end_overflow() {
    let e = vec![ext(u64::MAX - 8192, 1 << 20, 8192)];
    let (parts, _) = map_range(&e, u64::MAX - 4096, 8192);
    assert_eq!(parts.len(), 1, "range overlapping the last extent was dropped");
}

proptest! {
    /// Within the domain build() can produce (everything < 2^62), map_range
    /// agrees with a byte-by-byte oracle on coverage and physical placement.
    #[test]
    fn map_range_matches_oracle(
        raw in prop::collection::vec((0u64..64, 1u64..16, 0u64..1000), 0..8),
        off in 0u64..1024,
        len in 0u64..1024,
    ) {
        // Build sorted, non-overlapping extents on a 16-byte grid.
        let mut extents = Vec::new();
        let mut cursor = 0;
        for (gap, length, phys) in raw {
            let logical = cursor + gap;
            extents.push(ext(logical, phys * 4096, length));
            cursor = logical + length;
        }
        let (parts, no_io) = map_range(&extents, off, len);
        prop_assert_eq!(no_io, 0);
        let mut covered = 0;
        for (o, l, p) in &parts {
            prop_assert!(*o >= off && o + l <= off + len);
            let e = extents.iter().find(|e| e.logical <= *o && *o < e.logical + e.length).unwrap();
            prop_assert!(o + l <= e.logical + e.length);
            prop_assert_eq!(*p, e.physical + (o - e.logical));
            covered += l;
        }
        let expect: u64 = (off..off + len).filter(|b| extents.iter().any(|e| e.logical <= *b && *b < e.logical + e.length)).count() as u64;
        prop_assert_eq!(covered, expect);
    }

    /// merge_file_segments on bounded (build-reachable) inputs never loses
    /// wanted bytes and never panics, with extreme gap limits.
    #[test]
    fn merge_survives_extreme_gap_limits(
        raw in prop::collection::vec((0usize..3, 0u64..1 << 40, 1u64..1 << 20, 0u64..1 << 40), 0..40),
        gap in prop::sample::select(vec![0u64, 1, 1 << 20, u64::MAX / 4, u64::MAX]),
    ) {
        let segs: Vec<Segment> = raw.iter().map(|&(file, offset, len, physical)| Segment { file, offset, len, physical, wanted: len }).collect();
        let want: u64 = segs.iter().map(|s| s.wanted).sum();
        let out = merge_file_segments(segs, gap);
        prop_assert_eq!(out.iter().map(|s| s.wanted).sum::<u64>(), want);
    }
}

/// BUG plan.rs:163/164/170 (`last.offset + last.len`, `last.physical +
/// last.len`, `pend + gap`, `s.offset + s.len - last.offset`): wrap on
/// segments near u64::MAX. Not reachable from build() (offsets are clamped to
/// the file size, physical comes from FIEMAP) but the fn is pub.
#[test]
fn merge_does_not_wrap_near_u64_max() {
    // True end of the first segment is 2^64 + 89, past the second one's
    // start, so they overlap and must not be treated as a mergeable gap; the
    // wrapped end (89) makes them look like a 2^64-byte gap that "agrees"
    // with the physical distance.
    let a = Segment { file: 0, offset: u64::MAX - 10, len: 100, physical: 0, wanted: 100 };
    let b = Segment { file: 0, offset: u64::MAX - 5, len: 10, physical: 5, wanted: 10 };
    let out = merge_file_segments(vec![a, b], u64::MAX);
    assert_eq!(out.len(), 2, "{out:?}");
}

// ------------------------------------------------------------------ coalesce

/// BUG profile.rs:93/94 (`last.0 + last.1`, `start + n`): a range at the top
/// of the u64 space wraps its end to a tiny number, so the next range merges
/// into it with a bogus length (and in debug builds this panics). Reachable
/// from `union` (profile merge) with a hostile or corrupted profile.
#[test]
fn coalesce_handles_ranges_at_u64_max() {
    // (MAX-1, 5) ends at 2^64+3; its wrapped end is 3, so (MAX, 1) is not
    // seen as overlapping and both are emitted: overlapping output ranges.
    let out = coalesce(vec![(u64::MAX - 1, 5), (u64::MAX, 1)]);
    for w in out.windows(2) {
        assert!(w[0].0 as u128 + w[0].1 as u128 <= w[1].0 as u128, "overlapping output {out:?}");
    }
}

proptest! {
    /// In the sane domain (< 2^62) coalesce is an exact sorted cover.
    #[test]
    fn coalesce_exact_cover_bounded(pages in prop::collection::vec((0u64..1 << 40, 0u64..1 << 20), 0..50)) {
        let out = coalesce(pages.clone());
        for w in out.windows(2) {
            prop_assert!(w[0].0 + w[0].1 < w[1].0, "touching/overlapping ranges left unmerged");
        }
        for (s, n) in pages.iter().filter(|p| p.1 > 0) {
            prop_assert!(out.iter().any(|(os, on)| *os <= *s && s + n <= os + on));
        }
    }
}

// ------------------------------------------------------------ pages / union

/// BUG profile.rs:42 (`ranges.iter().map(|r| r.1).sum()`), 155, 185 (total
/// pages sum), main.rs:239/243/322/327 (`pages * 4096`): u64 sums/products of
/// hostile counts wrap (panic in debug). `FileRanges::pages` should
/// `saturating_add`, and the MiB conversions should use `saturating_mul`.
#[test]
fn pages_sum_does_not_wrap() {
    let f = fr("/x", vec![(0, u64::MAX), (u64::MAX, u64::MAX), (0, 2)]);
    assert!(f.pages() >= u64::MAX / 2, "pages() wrapped to {}", f.pages());
}

#[test]
fn union_total_pages_does_not_wrap() {
    let a = profile(vec![fr("/a", vec![(0, 1 << 63)]), fr("/b", vec![(0, 1 << 63)])]);
    let u = union(&a, &a);
    assert!(u.total_pages >= 1 << 63, "total_pages wrapped to {}", u.total_pages);
}

/// Passing: union of benign-but-weird profiles (empty paths, NULs, duplicate
/// paths, NaN first_touch) neither panics nor loses files.
#[test]
fn union_handles_weird_paths_and_nan() {
    let mut a = profile(vec![fr("", vec![(0, 1)]), fr("\0", vec![(0, 1)]), fr("/dup", vec![(0, 4)])]);
    a.files[0].first_touch_ms = f64::NAN;
    let mut b = profile(vec![fr("/dup", vec![(2, 8)]), fr("", vec![(5, 5)])]);
    b.files[0].first_touch_ms = f64::INFINITY;
    let u = union(&a, &b);
    assert_eq!(u.files.len(), 3);
    let dup = u.files.iter().find(|f| f.path == "/dup").unwrap();
    assert_eq!(dup.ranges, vec![(0, 10)]);
}

/// Passing: hostile JSON is rejected or accepted cleanly by serde (no panic),
/// including u64::MAX numbers and NUL escapes.
#[test]
fn profile_json_extremes_parse_without_panic() {
    let docs = [
        r#"{"version":1,"app":"a\u0000b","root_pid":4294967295,"kernel":"","window_ms":1e999,"files":[{"path":"","ino":18446744073709551615,"ranges":[[18446744073709551615,18446744073709551615]],"first_touch_ms":-0.0}],"total_pages":18446744073709551615,"unresolved_pages":18446744073709551615}"#,
        r#"{"version":-1}"#,
        r#"{"files":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]}"#,
        "",
        "null",
    ];
    for d in docs {
        let _ = serde_json::from_str::<Profile>(d);
    }
    let _ = PAGE;
}
