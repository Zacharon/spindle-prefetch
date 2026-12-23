//! Exec-triggered prefetch daemon (root).
//!
//! Only the process tracepoints are enabled, so the kernel side costs a few
//! events per second. When a profiled executable starts, the cached plan for
//! it is replayed in physical order while the app is still initialising.
//! Plans are built ahead of time: building one at exec time would itself
//! cost seeks (FIEMAP reads cold extent trees), which is exactly what the
//! daemon exists to avoid.

use std::{
    collections::HashMap,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result};
use spindle_common::{CFG_PROC, EV_EXEC};

use crate::{
    plan::{self, CostModel, Plan},
    prefetch,
    profile::{FileRanges, Profile},
    record::{Recorder, install_signal_handlers, stop_requested},
    sys::{self, IoClass},
    trace::name_str,
};

pub struct ServeOptions {
    pub profiles: PathBuf,
    pub model: CostModel,
    pub ioprio: IoClass,
    /// Skip when this fraction of the plan is already resident.
    pub warm_fraction: f64,
    /// Ignore repeat launches of the same app within this window.
    pub cooldown: Duration,
    /// Rebuild cached plans this often (extents move rarely).
    pub replan: Duration,
}

/// Which profile files the root daemon is willing to act on.
///
/// `serve` runs as root with CAP_DAC_READ_SEARCH and prefetches whatever
/// paths a profile lists, so by default it only trusts profiles that nobody
/// but root could have written: regular files owned by root, not writable by
/// group or others, in a directory chain that is likewise root-only.
/// `allow_user_profiles` relaxes that to "any owner" for development
/// (bench/serve_test.sh), but even then only world-readable regular files
/// are ever prefetched, so a user-controlled profile cannot make root warm
/// (or probe the residency of) files the user could not read themselves.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfilePolicy {
    pub allow_user_profiles: bool,
}


// Limits on what a profile may make the daemon do. The shipped xed profile
// is 30 KB / 133 files / 20 MiB.
const MAX_PROFILE_BYTES: u64 = 4 << 20;
const MAX_DIR_ENTRIES: usize = 4096;
const MAX_PROFILES: usize = 256;
const MAX_FILES_PER_PROFILE: usize = 4096;
const MAX_RANGES_PER_PROFILE: usize = 200_000;
const MAX_PAGES_PER_PROFILE: u64 = (512 << 20) / sys::PAGE;
/// Same cap as `prefetch::Admission::default().max_bytes`; the unit's
/// MemoryMax must stay above it because page cache is charged to the
/// service's cgroup.
const MAX_PLAN_BYTES: u64 = 512 << 20;
const MAX_PATH_BYTES: usize = 4096;

struct Entry {
    profile: Profile,
    plan: Option<Arc<Plan>>,
    /// Last build failed or was refused; retry only after the replan interval.
    plan_failed: bool,
    planned_at: Instant,
    last_run: Option<Instant>,
    busy: Arc<AtomicBool>,
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

/// Mode check for "only root can have written this": owned by root and not
/// writable by group or others.
fn root_only(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// Every directory from `/` down to `dir` must be root-only, otherwise a
/// user could rename or replace a directory above it.
fn check_dir_trusted(dir: &Path) -> Result<()> {
    let canon = std::fs::canonicalize(dir).with_context(|| format!("resolving {}", dir.display()))?;
    for d in canon.ancestors() {
        let m = std::fs::metadata(d).with_context(|| format!("stat {}", d.display()))?;
        anyhow::ensure!(
            m.is_dir() && root_only(m.uid(), m.mode()),
            "{} is not root-owned and root-only writable (uid {}, mode {:o}); refusing to load profiles from it \
             (use a root-owned directory, or opt in to user-controlled profiles with --allow-user-profiles)",
            d.display(),
            m.uid(),
            m.mode() & 0o7777
        );
    }
    Ok(())
}

/// Reject profiles that would make the daemon do unbounded work or index out
/// of range: counts, sizes, path shape and page-index overflow.
fn validate_limits(p: &Profile) -> Result<()> {
    anyhow::ensure!(!p.app.is_empty() && p.app.len() <= 255 && !p.app.contains(['/', '\0']), "bad app name");
    anyhow::ensure!(p.files.len() <= MAX_FILES_PER_PROFILE, "{} files exceeds {MAX_FILES_PER_PROFILE}", p.files.len());
    let mut ranges = 0usize;
    let mut pages = 0u64;
    for f in &p.files {
        anyhow::ensure!(
            f.path.starts_with('/') && f.path.len() <= MAX_PATH_BYTES && !f.path.contains('\0'),
            "bad path {:?}",
            f.path.chars().take(64).collect::<String>()
        );
        ranges += f.ranges.len();
        anyhow::ensure!(ranges <= MAX_RANGES_PER_PROFILE, "more than {MAX_RANGES_PER_PROFILE} ranges");
        for &(page, n) in &f.ranges {
            // 2^40 pages = 4 PiB of file: far beyond any real file, and small
            // enough that page * 4096 cannot overflow later in plan::build.
            anyhow::ensure!(n > 0 && page.checked_add(n).is_some_and(|e| e <= 1 << 40), "bad range ({page}, {n})");
            pages = pages.saturating_add(n);
        }
    }
    anyhow::ensure!(pages <= MAX_PAGES_PER_PROFILE, "{} MiB of pages exceeds the {} MiB cap", pages * sys::PAGE >> 20, MAX_PAGES_PER_PROFILE * sys::PAGE >> 20);
    Ok(())
}

/// A regular file anyone can read through a path anyone can traverse. Only
/// such files may be prefetched on behalf of a profile root did not author.
fn world_readable_regular(path: &Path) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else { return false };
    let Ok(m) = std::fs::metadata(&canon) else { return false };
    if !m.is_file() || m.mode() & 0o004 == 0 {
        return false;
    }
    canon
        .ancestors()
        .skip(1)
        .all(|d| std::fs::metadata(d).is_ok_and(|m| m.is_dir() && m.mode() & 0o001 != 0))
}

/// Keep only world-readable files; returns how many were dropped. Paths are
/// replaced by their canonical form so a symlink swapped in later does not
/// redirect root (a narrow window remains for directories the profile's
/// author controls; that is why the strict policy is the default).
fn restrict_to_world_readable(p: &mut Profile) -> usize {
    let before = p.files.len();
    let kept: Vec<FileRanges> = std::mem::take(&mut p.files)
        .into_iter()
        .filter_map(|mut f| {
            if !world_readable_regular(Path::new(&f.path)) {
                return None;
            }
            f.path = std::fs::canonicalize(&f.path).ok()?.to_string_lossy().into_owned();
            Some(f)
        })
        .collect();
    p.files = kept;
    before - p.files.len()
}

/// Read one profile without following symlinks or blocking on special files,
/// bounded in size, and (unless user profiles are allowed) only if root-only.
fn read_profile(path: &Path, policy: ProfilePolicy) -> Result<Profile> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .context("open (symlinks are refused)")?;
    let m = f.metadata()?;
    anyhow::ensure!(m.is_file(), "not a regular file");
    anyhow::ensure!(m.len() <= MAX_PROFILE_BYTES, "{} bytes exceeds the {MAX_PROFILE_BYTES} byte cap", m.len());
    if !policy.allow_user_profiles {
        anyhow::ensure!(
            root_only(m.uid(), m.mode()),
            "owned by uid {} with mode {:o}; only root-owned, non-group/world-writable profiles are trusted",
            m.uid(),
            m.mode() & 0o7777
        );
    }
    let mut buf = Vec::new();
    f.take(MAX_PROFILE_BYTES + 1).read_to_end(&mut buf)?;
    anyhow::ensure!(buf.len() as u64 <= MAX_PROFILE_BYTES, "grew past the size cap while reading");
    let mut p: Profile = serde_json::from_slice(&buf)?;
    validate_limits(&p)?;
    if policy.allow_user_profiles && m.uid() != 0 {
        let dropped = restrict_to_world_readable(&mut p);
        if dropped > 0 {
            eprintln!("{}: ignoring {dropped} file(s) that are not world-readable regular files", path.display());
        }
    }
    Ok(p)
}

fn load_profiles(dir: &Path, policy: ProfilePolicy) -> Result<HashMap<String, Profile>> {
    if !policy.allow_user_profiles {
        check_dir_trusted(dir)?;
    }
    let mut paths = Vec::new();
    for (i, e) in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?.enumerate() {
        if i >= MAX_DIR_ENTRIES {
            eprintln!("{}: more than {MAX_DIR_ENTRIES} entries; ignoring the rest", dir.display());
            break;
        }
        let path = e?.path();
        if path.extension().is_some_and(|x| x == "json") {
            paths.push(path);
        }
    }
    paths.sort(); // deterministic: the first file claiming an app name wins
    if paths.len() > MAX_PROFILES {
        eprintln!("{}: {} profiles; loading the first {MAX_PROFILES}", dir.display(), paths.len());
        paths.truncate(MAX_PROFILES);
    }
    let mut out = HashMap::new();
    for path in paths {
        match read_profile(&path, policy) {
            Ok(p) if out.contains_key(&p.app) => {
                eprintln!("skipping {}: app {:?} already defined by an earlier file", path.display(), p.app)
            }
            Ok(p) => {
                out.insert(p.app.clone(), p);
            }
            Err(err) => eprintln!("skipping {}: {err:#}", path.display()),
        }
    }
    Ok(out)
}

fn dir_mtime(dir: &Path) -> Option<SystemTime> {
    std::fs::metadata(dir).and_then(|m| m.modified()).ok()
}

fn log(v: serde_json::Value) {
    println!("{v}");
}



pub fn serve_with(o: ServeOptions, policy: ProfilePolicy) -> Result<()> {
    install_signal_handlers();
    if !policy.allow_user_profiles {
        // Fail at startup, loudly, rather than run with nothing loaded.
        check_dir_trusted(&o.profiles)?;
    }
    let mut entries: HashMap<String, Entry> = HashMap::new();
    let mut seen_mtime = None;
    // Only process events are enabled and nothing is written to disk.
    let mut rec = Recorder::start_live(Path::new("/"), CFG_PROC)?;
    let model = Arc::new(o.model.clone());
    let log_lock = Arc::new(Mutex::new(()));
    log(serde_json::json!({
        "event": "start", "profiles": o.profiles, "allow_user_profiles": policy.allow_user_profiles
    }));

    let mut next_check = Instant::now();
    while !stop_requested() {
        if Instant::now() >= next_check {
            next_check = Instant::now() + Duration::from_secs(5);
            let m = dir_mtime(&o.profiles);
            if m != seen_mtime {
                seen_mtime = m;
                // A directory that stops being trustworthy at runtime must not
                // kill the daemon, but must not be believed either.
                let loaded = match load_profiles(&o.profiles, policy) {
                    Ok(l) => l,
                    Err(err) => {
                        log(serde_json::json!({"event": "profiles_error", "error": format!("{err:#}")}));
                        HashMap::new()
                    }
                };
                entries.retain(|k, _| loaded.contains_key(k));
                for (app, p) in loaded {
                    let changed = entries.get(&app).is_none_or(|e| e.profile != p);
                    if changed {
                        entries.insert(app.clone(), Entry {
                            profile: p,
                            plan: None,
                            plan_failed: false,
                            planned_at: Instant::now(),
                            last_run: None,
                            busy: Arc::new(AtomicBool::new(false)),
                        });
                    }
                }
                log(serde_json::json!({"event": "profiles", "apps": entries.keys().collect::<Vec<_>>()}));
            }
            // (Re)build plans while nothing is launching. Plans are small.
            for (app, e) in entries.iter_mut() {
                if (e.plan.is_none() && !e.plan_failed) || e.planned_at.elapsed() > o.replan {
                    e.planned_at = Instant::now();
                    match plan::build(&e.profile, &model)
                        .and_then(|p| check_plan_size(p))
                    {
                        Ok(p) => {
                            e.plan = Some(Arc::new(p));
                            e.plan_failed = false;
                        }
                        Err(err) => {
                            e.plan = None;
                            e.plan_failed = true; // back off until the next replan interval
                            log(serde_json::json!({"event": "plan_error", "app": app, "error": format!("{err:#}")}))
                        }
                    }
                }
            }
        }

        for ev in rec.drain_events(Duration::from_millis(200))? {
            if ev.kind != EV_EXEC {
                continue;
            }
            let name = name_str(&ev.name);
            let mut app = basename(&name).to_string();
            if !entries.contains_key(&app) {
                // Filenames longer than the event buffer are truncated; the
                // process's own exe link has the full path.
                if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", ev.pid)) {
                    app = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                }
            }
            let Some(e) = entries.get_mut(&app) else { continue };
            if e.last_run.is_some_and(|t| t.elapsed() < o.cooldown) || e.busy.load(Ordering::SeqCst) {
                continue;
            }
            let Some(plan) = e.plan.clone() else { continue };
            e.last_run = Some(Instant::now());
            let busy = e.busy.clone();
            busy.store(true, Ordering::SeqCst);
            let (class, warm_fraction, pid) = (o.ioprio, o.warm_fraction, ev.pid);
            let lock = log_lock.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                let res = run_one(&plan, class, warm_fraction);
                let _g = lock.lock();
                match res {
                    Ok(Some(r)) => log(serde_json::json!({
                        "event": "prefetch", "app": app, "pid": pid,
                        "resident_before": r.resident_before_pages, "wanted": r.wanted_pages,
                        "issued_mib": r.issued_bytes as f64 / 1048576.0,
                        "issue_ms": r.issue_ms, "total_ms": started.elapsed().as_secs_f64() * 1e3,
                    })),
                    Ok(None) => log(serde_json::json!({"event": "skip_warm", "app": app, "pid": pid})),
                    Err(err) => log(serde_json::json!({"event": "error", "app": app, "error": format!("{err:#}")})),
                }
                busy.store(false, Ordering::SeqCst);
            });
        }
    }
    drop(rec);
    log(serde_json::json!({"event": "stop"}));
    Ok(())
}

fn check_plan_size(p: Plan) -> Result<Plan> {
    anyhow::ensure!(
        p.stats.read_bytes <= MAX_PLAN_BYTES,
        "plan reads {} MiB, above the {} MiB cap",
        p.stats.read_bytes >> 20,
        MAX_PLAN_BYTES >> 20
    );
    Ok(p)
}

/// Prefetch unless the app is already mostly warm or memory is short.
fn run_one(plan: &Plan, class: IoClass, warm_fraction: f64) -> Result<Option<prefetch::Report>> {
    let (cs, unknown) = prefetch::residency(plan);
    let pages = plan.pages().max(1);
    if unknown == 0 && cs.nr_cache as f64 >= warm_fraction * pages as f64 {
        return Ok(None);
    }
    // An exec-triggered read is only useful immediately. Skip under pressure.
    let admission = prefetch::Admission { wait: Duration::ZERO, max_bytes: MAX_PLAN_BYTES, ..Default::default() };
    let psi = prefetch::admit(plan, &admission)?;
    let report = prefetch::run(plan, class, None, psi)?;
    anyhow::ensure!(report.errors == 0, "prefetch had {} errors", report.errors);
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn profile(app: &str, files: Vec<FileRanges>) -> Profile {
        Profile {
            version: 1,
            app: app.into(),
            root_pid: 1,
            kernel: String::new(),
            window_ms: 0.0,
            files,
            total_pages: 0,
            unresolved_pages: 0,
        }
    }

    fn file(path: &str, ranges: Vec<(u64, u64)>) -> FileRanges {
        FileRanges { path: path.into(), ino: 1, ranges, first_touch_ms: 0.0 }
    }

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("spindled-serve-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const USER: ProfilePolicy = ProfilePolicy { allow_user_profiles: true };
    const STRICT: ProfilePolicy = ProfilePolicy { allow_user_profiles: false };

    fn am_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn default_policy_is_strict() {
        assert!(!ProfilePolicy::default().allow_user_profiles);
    }

    #[test]
    fn root_only_modes() {
        assert!(root_only(0, 0o644));
        assert!(root_only(0, 0o600));
        assert!(!root_only(0, 0o664)); // group-writable
        assert!(!root_only(0, 0o646)); // world-writable
        assert!(!root_only(1000, 0o644)); // not root's
    }

    #[test]
    fn limits_accept_the_shipped_profile_and_reject_abuse() {
        let ok = profile("xed", vec![file("/usr/lib/x.so", vec![(0, 10), (100, 5)])]);
        validate_limits(&ok).unwrap();
        let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles/xed.json");
        if let Ok(b) = std::fs::read(shipped) {
            validate_limits(&serde_json::from_slice(&b).unwrap()).unwrap();
        }
        assert!(validate_limits(&profile("", vec![])).is_err());
        assert!(validate_limits(&profile("a/b", vec![])).is_err());
        assert!(validate_limits(&profile("x", vec![file("relative", vec![(0, 1)])])).is_err());
        assert!(validate_limits(&profile("x", vec![file("/a\0b", vec![(0, 1)])])).is_err());
        // zero-length and overflowing ranges
        assert!(validate_limits(&profile("x", vec![file("/a", vec![(0, 0)])])).is_err());
        assert!(validate_limits(&profile("x", vec![file("/a", vec![(u64::MAX - 1, 5)])])).is_err());
        assert!(validate_limits(&profile("x", vec![file("/a", vec![(1 << 41, 1)])])).is_err());
        // too many pages in total, too many files, too many ranges
        let big = MAX_PAGES_PER_PROFILE + 1;
        assert!(validate_limits(&profile("x", vec![file("/a", vec![(0, big)])])).is_err());
        let many_files = (0..=MAX_FILES_PER_PROFILE).map(|i| file(&format!("/f{i}"), vec![(0, 1)])).collect();
        assert!(validate_limits(&profile("x", many_files)).is_err());
        let many_ranges: Vec<(u64, u64)> = (0..=MAX_RANGES_PER_PROFILE as u64).map(|i| (i * 2, 1)).collect();
        assert!(validate_limits(&profile("x", vec![file("/a", many_ranges)])).is_err());
    }

    #[test]
    fn world_readable_filter_drops_private_and_special_files() {
        let t = Tmp::new("wr");
        let open = t.0.join("open");
        let closed = t.0.join("closed");
        std::fs::write(&open, b"x").unwrap();
        std::fs::write(&closed, b"x").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o600)).unwrap();
        let private_dir = t.0.join("private");
        std::fs::create_dir(&private_dir).unwrap();
        std::fs::write(private_dir.join("f"), b"x").unwrap();
        std::fs::set_permissions(private_dir.join("f"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = t.0.join("link");
        std::os::unix::fs::symlink(&closed, &link).unwrap();

        assert!(world_readable_regular(&open));
        assert!(!world_readable_regular(&closed));
        assert!(!world_readable_regular(&private_dir.join("f")), "parent dir is not world-searchable");
        assert!(!world_readable_regular(&link), "symlink to a private file");
        assert!(!world_readable_regular(&t.0), "directories are not files");
        assert!(!world_readable_regular(Path::new("/dev/null")));
        assert!(!world_readable_regular(Path::new("/nonexistent/x")));
        std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut p = profile(
            "x",
            vec![
                file(open.to_str().unwrap(), vec![(0, 1)]),
                file(closed.to_str().unwrap(), vec![(0, 1)]),
                file(link.to_str().unwrap(), vec![(0, 1)]),
            ],
        );
        assert_eq!(restrict_to_world_readable(&mut p), 2);
        assert_eq!(p.files.len(), 1);
        assert!(p.files[0].path.ends_with("/open"));
    }

    #[test]
    fn read_profile_enforces_ownership_size_and_file_type() {
        let t = Tmp::new("rp");
        let good = serde_json::to_vec(&profile("x", vec![file("/usr/bin/true", vec![(0, 1)])])).unwrap();
        let p = t.0.join("x.json");
        std::fs::write(&p, &good).unwrap();

        // User-owned profile: refused by default (unless this test runs as root).
        if !am_root() {
            let err = read_profile(&p, STRICT).unwrap_err().to_string();
            assert!(err.contains("only root-owned"), "{err}");
        }
        assert_eq!(read_profile(&p, USER).unwrap().app, "x");

        // Oversized.
        let big = t.0.join("big.json");
        std::fs::write(&big, vec![b' '; MAX_PROFILE_BYTES as usize + 1]).unwrap();
        assert!(read_profile(&big, USER).unwrap_err().to_string().contains("cap"));

        // Malformed JSON and a profile that violates the limits.
        let bad = t.0.join("bad.json");
        std::fs::write(&bad, b"{not json").unwrap();
        assert!(read_profile(&bad, USER).is_err());
        let evil = t.0.join("evil.json");
        std::fs::write(&evil, serde_json::to_vec(&profile("x", vec![file("/a", vec![(0, u64::MAX)])])).unwrap()).unwrap();
        assert!(read_profile(&evil, USER).is_err());

        // Symlinks are not followed, even to a valid profile.
        let link = t.0.join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_profile(&link, USER).is_err());

        // A FIFO neither blocks nor loads.
        use std::os::unix::ffi::OsStrExt;
        let fifo = t.0.join("fifo.json");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert!(read_profile(&fifo, USER).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn load_profiles_is_bounded_deterministic_and_trust_checked() {
        let t = Tmp::new("lp");
        let mk = |name: &str, app: &str, path: &str| {
            std::fs::write(
                t.0.join(name),
                serde_json::to_vec(&profile(app, vec![file(path, vec![(0, 1)])])).unwrap(),
            )
            .unwrap();
        };
        mk("b.json", "dup", "/usr/bin/env");
        mk("a.json", "dup", "/usr/bin/true"); // sorts first, so it wins
        mk("c.json", "other", "/usr/bin/ls");
        std::fs::write(t.0.join("junk.json"), b"[]").unwrap();
        std::fs::write(t.0.join("notes.txt"), b"ignored").unwrap();
        let m = load_profiles(&t.0, USER).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(Path::new(&m["dup"].files[0].path), std::fs::canonicalize("/usr/bin/true").unwrap());

        // The temp dir is user-owned: the default policy refuses the directory.
        if !am_root() {
            let err = load_profiles(&t.0, STRICT).unwrap_err().to_string();
            assert!(err.contains("refusing to load profiles"), "{err}");
            assert!(err.contains("--allow-user-profiles"), "{err}");
        }
    }

    #[test]
    fn plan_size_cap() {
        let mut p = Plan { paths: vec![], segments: vec![], stats: Default::default() };
        p.stats.read_bytes = MAX_PLAN_BYTES;
        assert!(check_plan_size(p).is_ok());
        let mut p = Plan { paths: vec![], segments: vec![], stats: Default::default() };
        p.stats.read_bytes = MAX_PLAN_BYTES + 1;
        assert!(check_plan_size(p).is_err());
    }
}
