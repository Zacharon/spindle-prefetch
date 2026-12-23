//! Loading the eBPF object, attaching tracepoints and streaming the ring
//! buffer into a trace file. Needs root (CAP_BPF + CAP_PERFMON to load,
//! CAP_DAC_READ_SEARCH to resolve inode numbers to paths afterwards).

use std::{
    collections::HashSet,
    ffi::CString,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use aya::{
    Ebpf, EbpfLoader,
    maps::{MapData, PerCpuArray, RingBuf},
    programs::TracePoint,
};
use spindle_common::{
    CFG_BIO, CFG_PAGES, CFG_PROC, Config, EV_BIO, EV_PAGE, Event, STAT_BIO_TABLE_FULL,
    STAT_BIO_UNMATCHED, STAT_RING_FULL, kdev,
};

use crate::{
    btf::{Btf, resolve_offsets},
    sys,
    trace::{Footer, Header, Launched, OffsetsJson, Writer, event_from},
};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/spindle"));

const PROGRAMS: [(&str, &str, &str); 6] = [
    ("page_add", "filemap", "mm_filemap_add_to_page_cache"),
    ("exec", "sched", "sched_process_exec"),
    ("fork", "sched", "sched_process_fork"),
    ("exit", "sched", "sched_process_exit"),
    ("rq_issue", "block", "block_rq_issue"),
    ("rq_complete", "block", "block_rq_complete"),
];

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as usize);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as usize);
    }
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub fn mono_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

pub fn require_root(what: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("{what} loads eBPF programs and needs root: run it with sudo");
    }
    Ok(())
}

#[derive(Default, Debug, Clone, Copy, serde::Serialize)]
pub struct Counts {
    pub events: u64,
    pub pages: u64,
    pub bios: u64,
}

static SAVED_MEMLOCK: OnceLock<libc::rlimit> = OnceLock::new();

pub struct Recorder {
    ebpf: Ebpf,
    ring: RingBuf<MapData>,
    writer: Option<Writer>,
    inos: HashSet<u64>,
    fs_path: PathBuf,
    /// The trace file belongs to the invoker, so unreachable paths are not
    /// written into it (a root-private trace keeps every path).
    user_trace: bool,
    pub counts: Counts,
    pub out: PathBuf,
}

impl Recorder {
    /// Record to a user-supplied path. The file is created with the sudo
    /// invoker's filesystem identity, so root never creates, truncates or
    /// follows a symlink at a path the invoker could not write themselves.
    pub fn start(out: &Path, fs_path: &Path, flags: u32) -> Result<Self> {
        Self::open(Some((out, true)), fs_path, flags)
    }

    /// Record to a path inside a directory only root can enter (see
    /// [`sys::PrivateDir`]). The file is created as root.
    pub fn start_private(out: &Path, fs_path: &Path, flags: u32) -> Result<Self> {
        Self::open(Some((out, false)), fs_path, flags)
    }

    /// Probes without a trace file; read events with [`Self::drain_events`].
    pub fn start_live(fs_path: &Path, flags: u32) -> Result<Self> {
        Self::open(None, fs_path, flags)
    }

    fn open(out: Option<(&Path, bool)>, fs_path: &Path, flags: u32) -> Result<Self> {
        require_root("recording")?;
        let btf = Btf::from_sys_fs()?;
        let offsets = resolve_offsets(&btf).context("resolving tracepoint layouts from kernel BTF")?;
        let dev = sys::dev_info(fs_path)?;
        let cfg = Config {
            fs_dev: kdev(dev.fs_major, dev.fs_minor),
            disk_dev: kdev(dev.disk_major, dev.disk_minor),
            self_tgid: std::process::id(),
            flags,
        };
        // Remember the limit we inherited so commands we launch for the
        // invoker get it back instead of an unlimited RLIMIT_MEMLOCK.
        SAVED_MEMLOCK.get_or_init(|| {
            let mut cur = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut cur) };
            cur
        });
        let rlim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };

        let mut ebpf = EbpfLoader::new()
            .override_global("OFFSETS", &offsets, true)
            .override_global("CONFIG", &cfg, true)
            .load(OBJECT)
            .context("loading eBPF object")?;
        for (prog, category, name) in PROGRAMS {
            let p: &mut TracePoint = ebpf.program_mut(prog).context(prog)?.try_into()?;
            p.load().with_context(|| format!("verifier rejected {prog}"))?;
            p.attach(category, name).with_context(|| format!("attaching {category}:{name}"))?;
        }
        let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
        let header = Header {
            kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")?.trim().to_string(),
            boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_string(),
            dev,
            start_mono_ns: mono_ns(),
            start_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis() as u64,
            offsets: OffsetsJson::from(&offsets),
        };
        let writer = out
            .map(|(o, as_user)| {
                if as_user { as_invoker_fs(|| Writer::create(o, &header)) } else { Writer::create(o, &header) }
            })
            .transpose()?;
        Ok(Self {
            ebpf,
            ring,
            writer,
            inos: HashSet::new(),
            fs_path: fs_path.to_path_buf(),
            user_trace: out.is_some_and(|(_, as_user)| as_user),
            counts: Counts::default(),
            out: out.map(|(o, _)| o.to_path_buf()).unwrap_or_default(),
        })
    }

    /// Wait up to `timeout` for events and write everything available.
    pub fn drain(&mut self, timeout: Duration) -> Result<usize> {
        self.drain_with(timeout, |_| {})
    }

    pub fn drain_events(&mut self, timeout: Duration) -> Result<Vec<Event>> {
        let mut v = Vec::new();
        self.drain_with(timeout, |e| v.push(e))?;
        Ok(v)
    }

    fn drain_with(&mut self, timeout: Duration, mut sink: impl FnMut(Event)) -> Result<usize> {
        let mut pfd = libc::pollfd { fd: self.ring.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as i32) };
        let mut n = 0;
        while let Some(item) = self.ring.next() {
            let ev: Event = event_from(&item);
            if let Some(w) = self.writer.as_mut() {
                w.raw(&item)?;
            }
            sink(ev);
            match ev.kind {
                EV_PAGE => {
                    self.counts.pages += 1;
                    self.inos.insert(ev.a);
                }
                EV_BIO => self.counts.bios += 1,
                _ => {}
            }
            n += 1;
        }
        self.counts.events += n as u64;
        Ok(n)
    }

    fn stat(&self, index: u32) -> u64 {
        let Some(map) = self.ebpf.map("STATS") else { return 0 };
        let Ok(arr) = PerCpuArray::<_, u64>::try_from(map) else { return 0 };
        arr.get(&index, 0).map(|v| v.iter().sum()).unwrap_or(0)
    }

    pub fn finish(mut self, launched: Option<Launched>) -> Result<(PathBuf, Counts, Footer)> {
        // Detach first so nothing new arrives, then drain what is left.
        let ring_full = self.stat(STAT_RING_FULL);
        let unmatched = self.stat(STAT_BIO_UNMATCHED);
        let table_full = self.stat(STAT_BIO_TABLE_FULL);
        for (prog, _, _) in PROGRAMS {
            if let Some(p) = self.ebpf.program_mut(prog) {
                let p: Result<&mut TracePoint, _> = p.try_into();
                if let Ok(p) = p {
                    let _ = p.unload();
                }
            }
        }
        self.drain(Duration::from_millis(0))?;

        let mut footer = Footer {
            end_mono_ns: mono_ns(),
            ring_full,
            bio_unmatched: unmatched,
            bio_table_full: table_full,
            launched,
            ..Default::default()
        };
        let mount = std::fs::File::open(&self.fs_path)?;
        // Inodes come from every process on the filesystem, and the trace is
        // handed to the invoker. Resolve them with root's CAP_DAC_READ_SEARCH
        // but only publish paths the invoker could reach themselves, so a
        // trace does not leak the names of other users' private files.
        let visible = if self.user_trace { VisibilityCheck::new() } else { VisibilityCheck { ids: None } };
        for ino in &self.inos {
            let p = sys::path_of_inode(mount.as_raw_fd(), *ino)
                .ok()
                .filter(|p| visible.allows(p))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            footer.paths.insert(*ino, p);
        }
        let counts = self.counts;
        let out = self.out.clone();
        // The file was created as the invoker, so no chown by path is needed.
        self.writer.take().context("finish on a live recorder")?.finish(footer.clone())?;
        Ok((out, counts, footer))
    }
}

/// The account that ran sudo, if any. The ids come from sudo's own
/// environment (sudo overwrites any SUDO_* a caller supplies); the name is
/// only a hint and is re-derived from the passwd database before use.
pub fn invoker() -> Option<(u32, u32, String)> {
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    let user = std::env::var("SUDO_USER").ok()?;
    Some((uid, gid, user))
}

/// Fix the owner of a file root just wrote to the invoker. Never follows a
/// symlink in the final component, and only touches a root-owned regular
/// file with a single link (so a planted symlink or hard link cannot make
/// root chown something else). Prefer creating files with
/// [`as_invoker_fs`], which makes this unnecessary.
pub fn chown_to_invoker(path: &Path) {
    let Some((uid, gid, _)) = invoker() else { return };
    let Ok(c) = CString::new(path.as_os_str().as_encoded_bytes()) else { return };
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && st.st_nlink == 1
            && st.st_uid == 0
        {
            libc::fchownat(fd, c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH);
        }
        libc::close(fd);
    }
}

/// Run `f` with the filesystem identity (fsuid/fsgid) of the sudo invoker, so
/// every path lookup, create and write inside it is permission-checked as
/// the invoker. Root keeps its other privileges but cannot be tricked into
/// creating or truncating a file through a symlink the invoker could not
/// have written themselves. Without a sudo invoker (plain root login) or
/// when the invoker is root, `f` just runs.
///
/// Limitation: supplementary groups stay root's (none), so a directory that
/// is writable only through the invoker's secondary group is refused.
pub fn as_invoker_fs<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let Some((uid, gid, _)) = invoker() else { return f() };
    if uid == 0 || unsafe { libc::geteuid() } != 0 {
        return f();
    }
    let _guard = FsIdentity::switch_to(uid, gid)?;
    f()
}

struct FsIdentity {
    prev_uid: libc::uid_t,
    prev_gid: libc::gid_t,
}

impl FsIdentity {
    fn switch_to(uid: u32, gid: u32) -> Result<Self> {
        // setfsuid/setfsgid return the previous id and report failure only by
        // leaving the id unchanged, so read it back with the (uid_t)-1 probe.
        let prev_gid = unsafe { libc::setfsgid(gid) } as libc::gid_t;
        let prev_uid = unsafe { libc::setfsuid(uid) } as libc::uid_t;
        let guard = Self { prev_uid, prev_gid };
        let (now_uid, now_gid) =
            unsafe { (libc::setfsuid(u32::MAX) as libc::uid_t, libc::setfsgid(u32::MAX) as libc::gid_t) };
        if now_uid != uid || now_gid != gid {
            drop(guard);
            bail!("could not switch filesystem identity to {uid}:{gid}");
        }
        Ok(guard)
    }
}

impl Drop for FsIdentity {
    fn drop(&mut self) {
        unsafe {
            libc::setfsuid(self.prev_uid);
            libc::setfsgid(self.prev_gid);
        }
    }
}

/// Decides whether a path may be written into a trace handed to the invoker:
/// it must be reachable (directory search + lstat) under the invoker's
/// filesystem identity. Without a sudo invoker everything is allowed.
struct VisibilityCheck {
    ids: Option<(u32, u32)>,
}

impl VisibilityCheck {
    fn new() -> Self {
        let ids = invoker()
            .filter(|(uid, _, _)| *uid != 0 && unsafe { libc::geteuid() } == 0)
            .map(|(u, g, _)| (u, g));
        Self { ids }
    }

    fn allows(&self, path: &Path) -> bool {
        match self.ids {
            None => true,
            Some((uid, gid)) => FsIdentity::switch_to(uid, gid)
                .map(|_g| std::fs::symlink_metadata(path).is_ok())
                .unwrap_or(false),
        }
    }
}

struct UserInfo {
    name: String,
    home: String,
    groups: Vec<libc::gid_t>,
}

/// Passwd entry and group list for `uid`, from the account database rather
/// than from environment variables.
fn lookup_user(uid: u32, gid: u32) -> Result<UserInfo> {
    let mut buf = vec![0u8; 1 << 14];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut res) };
        if rc == libc::ERANGE && buf.len() < (1 << 20) {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || res.is_null() {
            bail!("no passwd entry for uid {uid}");
        }
        break;
    }
    let cstr = |p: *const libc::c_char| unsafe { std::ffi::CStr::from_ptr(p) }.to_owned();
    let name = cstr(pw.pw_name);
    let home = cstr(pw.pw_dir).to_string_lossy().into_owned();
    let mut n: libc::c_int = 64;
    let mut groups: Vec<libc::gid_t> = vec![0; n as usize];
    loop {
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut n) };
        if rc >= 0 {
            groups.truncate(n as usize);
            break;
        }
        if n as usize <= groups.len() || n > 4096 {
            bail!("cannot enumerate groups of {}", name.to_string_lossy());
        }
        groups.resize(n as usize, 0);
    }
    Ok(UserInfo { name: name.to_string_lossy().into_owned(), home, groups })
}

/// Environment names that must not reach a command started on the invoker's
/// behalf from root's environment: sudo bookkeeping and dynamic-loader knobs.
fn scrub_env_key(key: &str) -> bool {
    key.starts_with("SUDO_")
        || key.starts_with("LD_")
        || matches!(key, "GCONV_PATH" | "LOCPATH" | "NLSPATH" | "HOSTALIASES" | "RES_OPTIONS" | "MAIL")
}

/// Mark every descriptor above stderr close-on-exec. BPF map, program and
/// perf-event fds are created without O_CLOEXEC and would otherwise be
/// inherited by the unprivileged child (a map fd is a capability: it can be
/// read or written without CAP_BPF). Async-signal-safe.
unsafe fn cloexec_all_fds() {
    const CLOSE_RANGE_CLOEXEC: libc::c_long = 4;
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3 as libc::c_long, u32::MAX as libc::c_long, CLOSE_RANGE_CLOEXEC) };
    if rc != 0 {
        for fd in 3..4096 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
}

/// Start a command as the sudo invoker (never as root), with the session
/// variables a desktop app needs filled in when sudo stripped them.
///
/// Fails closed: if the privilege drop does not fully succeed in the forked
/// child, `exec` is never reached and the spawn returns an error. With no
/// sudo environment at all (a plain root login) the command runs as that
/// user, unchanged.
pub fn spawn_as_invoker(argv: &[String], env: &[(String, String)]) -> Result<Child> {
    let (prog, args) = argv.split_first().context("empty command")?;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let apply_env = |cmd: &mut Command| {
        for (k, v) in env {
            cmd.env(k, v);
        }
    };
    let Some((uid, gid, hint)) = invoker() else {
        apply_env(&mut cmd);
        return cmd.spawn().with_context(|| format!("starting {prog}"));
    };
    {
        let info = lookup_user(uid, gid)?;
        if info.name != hint {
            bail!("SUDO_USER={hint} does not match uid {uid} ({}); refusing to start the command", info.name);
        }
        for (k, _) in std::env::vars_os() {
            if k.to_str().is_none_or(scrub_env_key) {
                cmd.env_remove(&k);
            }
        }
        apply_env(&mut cmd);
        let runtime = format!("/run/user/{uid}");
        cmd.env("HOME", &info.home).env("USER", &info.name).env("LOGNAME", &info.name);
        for (k, v) in [
            ("XDG_RUNTIME_DIR", runtime.clone()),
            ("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={runtime}/bus")),
            ("DISPLAY", ":0".to_string()),
        ] {
            if std::env::var_os(k).is_none() && !env.iter().any(|(e, _)| e == k) {
                cmd.env(k, v);
            }
        }
        let groups = info.groups;
        let memlock = SAVED_MEMLOCK.get().copied();
        unsafe {
            cmd.pre_exec(move || {
                // Only async-signal-safe calls from here: this runs between
                // fork and exec.
                if let Some(m) = &memlock {
                    libc::setrlimit(libc::RLIMIT_MEMLOCK, m);
                }
                cloexec_all_fds();
                if uid == 0 {
                    return Ok(());
                }
                // Order matters: supplementary groups and gid must be set
                // while still privileged, uid last.
                if libc::setgroups(groups.len(), groups.as_ptr()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                // Verify the drop was total and cannot be undone.
                let (mut r, mut e, mut s) = (0, 0, 0);
                if libc::getresuid(&mut r, &mut e, &mut s) != 0 || r != uid || e != uid || s != uid {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                if libc::getresgid(&mut r, &mut e, &mut s) != 0 || r != gid || e != gid || s != gid {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                if libc::setuid(0) == 0 || libc::setgid(0) == 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            });
        }
    }
    cmd.spawn().with_context(|| format!("starting {prog}"))
}

pub struct RecordOptions {
    pub out: PathBuf,
    pub fs_path: PathBuf,
    pub seconds: f64,
    pub launch: Vec<String>,
    pub kill_after: bool,
    pub flags: u32,
    pub env: Vec<(String, String)>,
}

pub fn record(o: &RecordOptions) -> Result<(PathBuf, Counts, Footer)> {
    install_signal_handlers();
    let mut rec = Recorder::start(&o.out, &o.fs_path, o.flags)?;
    eprintln!("recording to {} (Ctrl-C to stop early)", o.out.display());
    let mut child = None;
    let mut launched = None;
    if !o.launch.is_empty() {
        let ts = mono_ns();
        let c = spawn_as_invoker(&o.launch, &o.env)?;
        launched = Some(Launched { argv: o.launch.clone(), pid: c.id(), mono_ns: ts });
        eprintln!("launched pid {}", c.id());
        child = Some(c);
    }
    let start = Instant::now();
    while !stop_requested() && start.elapsed().as_secs_f64() < o.seconds {
        rec.drain(Duration::from_millis(100))?;
    }
    if let (Some(c), true) = (child.as_mut(), o.kill_after) {
        terminate(c);
    }
    rec.finish(launched)
}

/// SIGTERM, then SIGKILL after two seconds.
pub fn terminate(c: &mut Child) {
    unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if matches!(c.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = c.kill();
    let _ = c.wait();
}

pub const DEFAULT_FLAGS: u32 = CFG_PAGES | CFG_BIO | CFG_PROC;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_scrub_drops_sudo_and_loader_variables_only() {
        for k in ["SUDO_USER", "SUDO_COMMAND", "LD_PRELOAD", "LD_LIBRARY_PATH", "GCONV_PATH"] {
            assert!(scrub_env_key(k), "{k}");
        }
        for k in ["PATH", "LANG", "DISPLAY", "XAUTHORITY", "HOME", "LDFLAGS_NOT_LOADER"] {
            assert!(!scrub_env_key(k), "{k}");
        }
    }

    #[test]
    fn user_lookup_uses_the_passwd_database() {
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let u = lookup_user(uid, gid).unwrap();
        assert!(!u.name.is_empty());
        assert!(u.home.starts_with('/'), "{}", u.home);
        assert!(u.groups.contains(&gid), "primary group missing from {:?}", u.groups);
        assert!(lookup_user(4_000_000_000, 0).is_err());
    }

    #[test]
    fn fs_identity_switch_verifies_and_restores() {
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let before = unsafe { (libc::setfsuid(u32::MAX), libc::setfsgid(u32::MAX)) };
        {
            let _g = FsIdentity::switch_to(uid, gid).unwrap(); // switching to oneself works
        }
        if uid != 0 {
            // An unprivileged process cannot become someone else; the read-back
            // probe must notice instead of pretending it worked.
            assert!(FsIdentity::switch_to(uid + 1, gid).is_err());
        }
        let after = unsafe { (libc::setfsuid(u32::MAX), libc::setfsgid(u32::MAX)) };
        assert_eq!((before.0 as u32, before.1 as u32), (after.0 as u32, after.1 as u32));
    }

    #[test]
    fn as_invoker_fs_is_transparent_without_sudo_env() {
        // Not running under sudo here: the closure runs and its result passes through.
        if invoker().is_none() {
            assert_eq!(as_invoker_fs(|| Ok(7)).unwrap(), 7);
            assert!(as_invoker_fs(|| -> Result<()> { bail!("boom") }).is_err());
        }
    }

    /// The embedded object carries every program, map and patchable global
    /// the loader expects (checked without privileges).
    #[test]
    fn embedded_object_is_complete() {
        let obj = aya_obj::Object::parse(OBJECT).expect("parse eBPF ELF");
        for (prog, category, name) in PROGRAMS {
            let p = obj.programs.get(prog).unwrap_or_else(|| panic!("program {prog} missing"));
            assert!(
                format!("{:?}", p.section).contains(&format!("{category}/{name}"))
                    || format!("{:?}", p.section).contains("TracePoint"),
                "{prog}: {:?}",
                p.section
            );
        }
        for m in ["EVENTS", "INFLIGHT", "STATS"] {
            assert!(obj.maps.contains_key(m), "map {m} missing");
        }
        assert!(obj.btf.is_some(), "object must carry BTF");
        assert!(obj.maps.keys().any(|k| k.contains("rodata")), "globals section missing");
        for sym in [&b"OFFSETS\0"[..], b"CONFIG\0"] {
            assert!(OBJECT.windows(sym.len()).any(|w| w == sym), "symbol missing");
        }
        assert_eq!(obj.license.to_str().unwrap(), "Dual MIT/GPL");
    }
}
