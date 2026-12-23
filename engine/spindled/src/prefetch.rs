//! Executing plans: admission control, physical-order readahead, residency
//! measurement and targeted eviction (for honest cold-start benchmarks).

use std::{
    fs::File,
    os::fd::AsRawFd,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use serde::Serialize;

use crate::{
    plan::Plan,
    profile::Profile,
    sys::{self, Cachestat, IoClass, PAGE},
};

#[derive(Clone, Debug)]
pub struct Admission {
    /// Refuse to start while IO PSI `some avg10` is above this (percent).
    pub max_io_pressure: f64,
    /// Never prefetch more than this many bytes.
    pub max_bytes: u64,
    /// Require MemAvailable ≥ factor × bytes to read, so prefetching cannot
    /// push out more useful cache than it brings in.
    pub mem_factor: u64,
    /// How long to wait for pressure to drop before giving up.
    pub wait: Duration,
}

impl Default for Admission {
    fn default() -> Self {
        Self { max_io_pressure: 10.0, max_bytes: 512 << 20, mem_factor: 4, wait: Duration::from_secs(30) }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub segments: usize,
    pub skipped_resident: usize,
    pub issued_bytes: u64,
    pub resident_before_pages: u64,
    pub resident_after_pages: u64,
    pub wanted_pages: u64,
    pub issue_ms: f64,
    /// Time from first readahead until every planned page was resident.
    pub warm_ms: Option<f64>,
    pub io_pressure_at_start: f64,
    /// Segments whose residency cachestat would not report (not owner).
    pub residency_unknown: usize,
    pub errors: usize,
}

/// The hard size cap. Applies even with `--force`, which only skips waiting.
pub fn check_cap(read_bytes: u64, max_bytes: u64) -> Result<()> {
    if read_bytes > max_bytes {
        bail!("plan reads {} MiB, above the {} MiB cap", read_bytes >> 20, max_bytes >> 20);
    }
    Ok(())
}

pub fn admit(plan: &Plan, adm: &Admission) -> Result<f64> {
    check_cap(plan.stats.read_bytes, adm.max_bytes)?;
    let deadline = Instant::now() + adm.wait;
    loop {
        let avail = sys::mem_available_bytes()?;
        if avail < adm.mem_factor.saturating_mul(plan.stats.read_bytes) {
            bail!(
                "MemAvailable {} MiB < {}× plan size {} MiB; skipping to protect the existing cache",
                avail >> 20,
                adm.mem_factor,
                plan.stats.read_bytes >> 20
            );
        }
        let psi = sys::io_pressure_avg10()?;
        if psi <= adm.max_io_pressure {
            return Ok(psi);
        }
        if Instant::now() >= deadline {
            bail!("IO pressure {psi:.1}% stayed above {:.1}%", adm.max_io_pressure);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn open_all(plan: &Plan) -> Vec<Option<File>> {
    plan.paths.iter().map(|p| sys::open_quiet(Path::new(p)).ok()).collect()
}

/// Sum residency over the plan's segments.
/// Residency of the plan's segments. Since Linux 6.14 cachestat (like
/// mincore) only answers for files the caller owns or may write, so
/// segments of system files come back as `unknown` for unprivileged users.
pub fn residency(plan: &Plan) -> (Cachestat, usize) {
    let files = open_all(plan);
    let mut total = Cachestat::default();
    let mut unknown = 0;
    for s in &plan.segments {
        match files[s.file].as_ref().map(|f| sys::cachestat(f.as_raw_fd(), s.offset, s.len)) {
            Some(Ok(cs)) => total += cs,
            _ => unknown += 1,
        }
    }
    (total, unknown)
}

/// readahead(2) silently truncates each call to max(read_ahead_kb,
/// max_sectors_kb) worth of pages, so long segments are issued in chunks.
/// 2 MiB is the most worth issuing per call; the actual chunk is clamped to
/// what the file's block device accepts (see [`readahead_chunk`]).
const RA_CHUNK: u64 = 2 << 20;
/// Chunk when the device's queue limits cannot be read (stacked devices,
/// non-block filesystems). Below the 1280 KiB default of `max_sectors_kb`.
const RA_CHUNK_FALLBACK: u64 = 1 << 20;
/// Buffer for the blocking `--wait` pass. Small enough to stay in the L2
/// cache instead of evicting the launching application's working set.
const READ_BUF: usize = 256 << 10;

/// Split a Linux `st_dev` into (major, minor).
fn split_dev(dev: u64) -> (u64, u64) {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000), (dev & 0xff) | ((dev >> 12) & 0xffff_ff00))
}

/// Largest readahead(2) call that is honoured in full for files on `st_dev`:
/// `max(read_ahead_kb, max_sectors_kb)` from the device's queue, clamped to
/// [128 KiB, 2 MiB]. A fixed 2 MiB silently dropped the tail of every chunk
/// on machines where that maximum is smaller (e.g. 128 KiB read-ahead with
/// the common 1280 KiB `max_sectors_kb`).
fn readahead_chunk(st_dev: u64) -> u64 {
    let (maj, min) = split_dev(st_dev);
    for base in [format!("/sys/dev/block/{maj}:{min}"), format!("/sys/dev/block/{maj}:{min}/..")] {
        let get = |n: &str| {
            std::fs::read_to_string(format!("{base}/queue/{n}"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
        };
        if let (Some(ra), Some(ms)) = (get("read_ahead_kb"), get("max_sectors_kb")) {
            return (ra.max(ms) << 10).clamp(128 << 10, RA_CHUNK) & !(PAGE - 1);
        }
    }
    RA_CHUNK_FALLBACK
}

/// Per-file facts looked up once per `run`.
struct Opened {
    file: File,
    chunk: u64,
    /// cachestat refused this file (Linux 6.14+: not owner/writable), so
    /// asking again for its other segments would only burn syscalls.
    no_cachestat: std::cell::Cell<bool>,
}

fn open_plan(plan: &Plan) -> Vec<Option<Opened>> {
    use std::os::unix::fs::MetadataExt;
    let mut chunks: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    plan.paths
        .iter()
        .map(|p| {
            let file = sys::open_quiet(Path::new(p)).ok()?;
            let dev = file.metadata().ok()?.dev();
            let chunk = *chunks.entry(dev).or_insert_with(|| readahead_chunk(dev));
            Some(Opened { file, chunk, no_cachestat: std::cell::Cell::new(false) })
        })
        .collect()
}

pub fn run(plan: &Plan, class: IoClass, wait_warm: Option<Duration>, psi: f64) -> Result<Report> {
    if let Err(e) = sys::set_ioprio(class) {
        eprintln!("warning: ioprio_set failed: {e}");
    }
    let files = open_plan(plan);
    let mut r = Report {
        segments: plan.segments.len(),
        wanted_pages: plan.pages(),
        io_pressure_at_start: psi,
        ..Default::default()
    };
    let start = Instant::now();
    for s in &plan.segments {
        let Some(o) = &files[s.file] else {
            r.errors += 1;
            continue;
        };
        let fd = o.file.as_raw_fd();
        let pages = s.len.div_ceil(PAGE);
        if o.no_cachestat.get() {
            r.residency_unknown += 1;
        } else {
            match sys::cachestat(fd, s.offset, s.len) {
                Ok(cs) => {
                    r.resident_before_pages += cs.nr_cache.min(pages);
                    if cs.nr_cache >= pages {
                        r.skipped_resident += 1;
                        continue;
                    }
                }
                Err(_) => {
                    o.no_cachestat.set(true);
                    r.residency_unknown += 1;
                }
            }
        }
        let mut off = s.offset;
        let end = s.offset + s.len;
        while off < end {
            let len = (end - off).min(o.chunk);
            match sys::readahead(fd, off, len) {
                Ok(()) => r.issued_bytes += len,
                Err(_) => r.errors += 1,
            }
            off += len;
        }
    }
    r.issue_ms = start.elapsed().as_secs_f64() * 1e3;
    if let Some(limit) = wait_warm {
        // Completion without privileges: a blocking read of every segment,
        // in the same physical order, returns once its pages are cached.
        // Pages already read ahead cost a memcpy; anything readahead dropped
        // (memory pressure, congestion) is read here instead.
        let deadline = start + limit;
        let mut buf = vec![0u8; READ_BUF];
        let mut complete = true;
        'outer: for s in &plan.segments {
            let Some(o) = &files[s.file] else { continue };
            let f = &o.file;
            let mut off = s.offset;
            let end = s.offset + s.len;
            while off < end {
                if Instant::now() >= deadline {
                    complete = false;
                    break 'outer;
                }
                let want = (end - off).min(READ_BUF as u64) as usize;
                let n = unsafe { libc::pread(f.as_raw_fd(), buf.as_mut_ptr().cast(), want, off as i64) };
                if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if n <= 0 {
                    r.errors += 1;
                    break;
                }
                off += n as u64;
            }
        }
        if complete && r.errors == 0 && !plan.segments.is_empty() && Instant::now() < deadline {
            r.warm_ms = Some(start.elapsed().as_secs_f64() * 1e3);
        }
    }
    r.resident_after_pages = residency_pages(plan, &files);
    Ok(r)
}

fn residency_pages(plan: &Plan, files: &[Option<Opened>]) -> u64 {
    plan.segments
        .iter()
        .filter_map(|s| {
            let o = files[s.file].as_ref()?;
            if o.no_cachestat.get() {
                return None;
            }
            let cs = sys::cachestat(o.file.as_raw_fd(), s.offset, s.len).ok()?;
            Some(cs.nr_cache.min(s.len.div_ceil(PAGE)))
        })
        .sum()
}

#[derive(Debug, Default, Serialize)]
pub struct EvictReport {
    pub files: usize,
    pub resident_before_pages: u64,
    pub resident_after_pages: u64,
    pub errors: usize,
}

/// Drop a profile's files from the page cache (clean, unmapped pages
/// only; pages in use by running processes stay). Unprivileged, and far more
/// targeted than `echo 3 > /proc/sys/vm/drop_caches`.
pub fn evict(profile: &Profile) -> EvictReport {
    let mut r = EvictReport::default();
    for f in &profile.files {
        let Ok(file) = sys::open_quiet(Path::new(&f.path)) else {
            r.errors += 1;
            continue;
        };
        r.files += 1;
        let fd = file.as_raw_fd();
        let resident = |fd| -> u64 {
            f.ranges
                .iter()
                .filter_map(|&(page, n)| Some((page.checked_mul(PAGE)?, n.saturating_mul(PAGE))))
                .filter(|&(_, len)| len > 0)
                .filter_map(|(off, len)| sys::cachestat(fd, off, len).ok())
                .map(|cs| cs.nr_cache)
                .sum()
        };
        r.resident_before_pages += resident(fd);
        // Whole file, not just the profiled ranges: with large folios
        // (ext4 since 6.x) a partial-range DONTNEED skips any folio that
        // extends past the range, leaving the "cold" test half warm.
        if sys::fadvise_dontneed(fd, 0, 0).is_err() {
            r.errors += 1;
        }
        r.resident_after_pages += resident(fd);
    }
    r
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::{
        plan::{self, CostModel},
        profile::FileRanges,
    };

    #[test]
    fn dev_split_and_chunk_bounds() {
        assert_eq!(split_dev(0x802), (8, 2));
        assert_eq!(split_dev(0x10300), (259, 0));
        // glibc makedev(0x1234, 0x56789): major high bits above bit 32, minor above bit 8.
        let dev = ((0x1234u64 & 0xfff) << 8) | ((0x1234u64 & !0xfff) << 32) | (0x56789 & 0xff) | ((0x56789u64 & !0xff) << 12);
        assert_eq!(split_dev(dev), (0x1234, 0x56789));
        let home = std::env::var_os("HOME").unwrap();
        use std::os::unix::fs::MetadataExt;
        let c = readahead_chunk(std::fs::metadata(home).unwrap().dev());
        assert!((128 << 10..=RA_CHUNK).contains(&c) || c == RA_CHUNK_FALLBACK, "{c}");
        assert_eq!(c % PAGE, 0);
        assert_eq!(readahead_chunk(u64::MAX), RA_CHUNK_FALLBACK);
    }

    #[test]
    fn partial_pages_count_per_file() {
        let mut plan = Plan::default();
        for file in 0..2 {
            plan.segments.push(plan::Segment { file, offset: 0, len: 17, physical: 0, wanted: 17 });
        }
        assert_eq!(plan.pages(), 2);
    }

    #[test]
    fn incomplete_reads_never_report_a_warm_plan() {
        let dir = std::env::temp_dir().join(format!("spindle-short-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("partial");
        let plan = Plan {
            paths: vec![path.to_string_lossy().into_owned()],
            segments: vec![plan::Segment { file: 0, offset: 0, len: PAGE, physical: 0, wanted: PAGE }],
            ..Default::default()
        };
        let check = || {
            let r = run(&plan, IoClass::Be, Some(Duration::from_secs(1)), 0.0).unwrap();
            assert!(r.errors > 0 && r.warm_ms.is_none(), "{r:?}");
        };
        check();
        std::fs::write(&path, b"short").unwrap();
        check();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// End to end without privileges: write files, build a profile by hand,
    /// evict, plan with real FIEMAP data, prefetch, verify residency.
    #[test]
    fn evict_plan_prefetch_round_trip() {
        let dir = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap()
            .join(format!(".cache/spindled-test/rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut files = Vec::new();
        for i in 0..4u64 {
            let p = dir.join(format!("f{i}"));
            let mut f = File::create(&p).unwrap();
            f.write_all(&vec![i as u8; 1 << 20]).unwrap();
            f.sync_all().unwrap();
            files.push(FileRanges {
                path: p.to_string_lossy().into_owned(),
                ino: 0,
                ranges: vec![(0, 16), (100, 8), (200, 56)],
                first_touch_ms: i as f64,
            });
        }
        // Regression: one 12 MiB range, above readahead(2)'s per-call cap.
        let big = dir.join("big");
        {
            let mut f = File::create(&big).unwrap();
            f.write_all(&vec![7u8; 12 << 20]).unwrap();
            f.sync_all().unwrap();
        }
        files.push(FileRanges {
            path: big.to_string_lossy().into_owned(),
            ino: 0,
            ranges: vec![(0, 3072)],
            first_touch_ms: 9.0,
        });
        let profile = Profile {
            version: 1,
            app: "test".into(),
            root_pid: 1,
            kernel: String::new(),
            window_ms: 0.0,
            total_pages: 4 * 80 + 3072,
            files,
            unresolved_pages: 0,
        };
        let ev = evict(&profile);
        assert_eq!(ev.errors, 0);
        assert_eq!(ev.resident_after_pages, 0, "{ev:?}");
        let plan = plan::build(&profile, &CostModel::default_hdd()).unwrap();
        assert_eq!(plan.stats.files, 5);
        assert_eq!(plan.stats.wanted_bytes, (4 * 80 + 3072) * 4096);
        assert!(plan.segments.windows(2).all(|w| w[0].physical <= w[1].physical));
        // Without waiting: readahead alone must bring every page in,
        // including the 12 MiB segment (chunked issue).
        let rep = run(&plan, IoClass::Be, None, 0.0).unwrap();
        assert_eq!(rep.errors, 0);
        assert_eq!(rep.residency_unknown, 0);
        let deadline = Instant::now() + Duration::from_secs(20);
        while residency(&plan).0.nr_cache < rep.wanted_pages && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(residency(&plan).0.nr_cache, rep.wanted_pages);
        // With waiting, from cold again.
        evict(&profile);
        let rep = run(&plan, IoClass::Be, Some(Duration::from_secs(20)), 0.0).unwrap();
        assert!(rep.warm_ms.is_some(), "{rep:?}");
        assert_eq!(rep.resident_after_pages, rep.wanted_pages);
        // Second run finds everything resident and issues nothing.
        let again = run(&plan, IoClass::Be, None, 0.0).unwrap();
        assert_eq!(again.issued_bytes, 0);
        assert_eq!(again.skipped_resident, plan.segments.len());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod cap_tests {
    use super::check_cap;

    #[test]
    fn cap_is_inclusive_and_rejects_over() {
        assert!(check_cap(64 << 20, 64 << 20).is_ok());
        assert!(check_cap((64 << 20) + 1, 64 << 20).is_err());
    }
}
