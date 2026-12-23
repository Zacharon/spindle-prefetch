//! Thin, checked wrappers over the Linux interfaces Spindle needs:
//! FIEMAP (logical → physical extents), cachestat (page-cache residency),
//! readahead, fadvise, ioprio, PSI and open_by_handle_at.

use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, RawFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};

pub const PAGE: u64 = 4096;

// ------------------------------------------------------------------- FIEMAP

const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B; // _IOWR('f', 11, struct fiemap)
const FIEMAP_EXTENT_LAST: u32 = 0x1;
const FIEMAP_EXTENT_UNKNOWN: u32 = 0x2;
const FIEMAP_EXTENT_DELALLOC: u32 = 0x4;
const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x200;
const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x800;

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct RawExtent {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

#[repr(C)]
struct RawFiemap<const N: usize> {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
    fm_extents: [RawExtent; N],
}

/// One mapped extent. Physical offsets are bytes from the start of the
/// filesystem's block device (the partition), not the whole disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Extent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    /// True when reading this range causes no disk I/O we can steer:
    /// holes are absent entirely; this marks unwritten/delalloc/inline data.
    pub no_io: bool,
}

/// All extents of an open file, in logical order. Never passes
/// FIEMAP_FLAG_SYNC: mapping must not force writeback of dirty data.
pub fn fiemap(file: &File) -> Result<Vec<Extent>> {
    const BATCH: usize = 64;
    /// A real file never has this many extents; a filesystem that keeps
    /// answering forever (FUSE, corrupt image) must not grow memory without
    /// bound inside a root daemon.
    const MAX_EXTENTS: usize = 1 << 20;
    let mut out = Vec::new();
    let mut start = 0u64;
    loop {
        let mut req = RawFiemap::<BATCH> {
            fm_start: start,
            fm_length: u64::MAX - start,
            fm_flags: 0,
            fm_mapped_extents: 0,
            fm_extent_count: BATCH as u32,
            fm_reserved: 0,
            fm_extents: [RawExtent::default(); BATCH],
        };
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut req) };
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("FS_IOC_FIEMAP");
        }
        // The kernel never returns more than fm_extent_count; clamp anyway so
        // a misbehaving driver cannot make the slice below panic.
        let n = (req.fm_mapped_extents as usize).min(BATCH);
        if n == 0 {
            break;
        }
        let mut last = false;
        for e in &req.fm_extents[..n] {
            let no_io = e.fe_flags
                & (FIEMAP_EXTENT_UNKNOWN
                    | FIEMAP_EXTENT_DELALLOC
                    | FIEMAP_EXTENT_DATA_INLINE
                    | FIEMAP_EXTENT_UNWRITTEN)
                != 0;
            out.push(Extent { logical: e.fe_logical, physical: e.fe_physical, length: e.fe_length, no_io });
            last |= e.fe_flags & FIEMAP_EXTENT_LAST != 0;
        }
        let tail = &req.fm_extents[n - 1];
        let next = tail.fe_logical.saturating_add(tail.fe_length);
        if last || n < BATCH || next <= start || out.len() >= MAX_EXTENTS {
            // `next <= start` means no forward progress: stop instead of
            // looping forever on the same window.
            break;
        }
        start = next;
    }
    Ok(out)
}

// ---------------------------------------------------------------- cachestat

const SYS_CACHESTAT: libc::c_long = 451;

#[repr(C)]
struct CachestatRange {
    off: u64,
    len: u64,
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct Cachestat {
    pub nr_cache: u64,
    pub nr_dirty: u64,
    pub nr_writeback: u64,
    pub nr_evicted: u64,
    pub nr_recently_evicted: u64,
}

impl std::ops::AddAssign for Cachestat {
    fn add_assign(&mut self, o: Self) {
        self.nr_cache += o.nr_cache;
        self.nr_dirty += o.nr_dirty;
        self.nr_writeback += o.nr_writeback;
        self.nr_evicted += o.nr_evicted;
        self.nr_recently_evicted += o.nr_recently_evicted;
    }
}

/// Page-cache residency of a byte range (Linux 6.5+, unprivileged).
pub fn cachestat(fd: RawFd, off: u64, len: u64) -> io::Result<Cachestat> {
    let range = CachestatRange { off, len };
    let mut cs = Cachestat::default();
    let rc = unsafe { libc::syscall(SYS_CACHESTAT, fd as libc::c_long, &range, &mut cs, 0 as libc::c_long) };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(cs) }
}

// -------------------------------------------------------- readahead/fadvise

pub fn readahead(fd: RawFd, off: u64, len: u64) -> io::Result<()> {
    let rc = unsafe { libc::readahead(fd, off as i64, len as usize) };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn fadvise_dontneed(fd: RawFd, off: u64, len: u64) -> io::Result<()> {
    let rc = unsafe { libc::posix_fadvise(fd, off as i64, len as i64, libc::POSIX_FADV_DONTNEED) };
    if rc != 0 { Err(io::Error::from_raw_os_error(rc)) } else { Ok(()) }
}

/// Open a regular file read-only without updating atime when permitted
/// (owner or CAP_FOWNER); falls back to a plain open otherwise.
///
/// Callers include the root daemon opening paths taken from profile files,
/// so the open must never block or have side effects: O_NONBLOCK keeps a
/// FIFO from hanging the daemon forever, O_NOCTTY keeps a tty device from
/// becoming its controlling terminal, and anything that is not a regular
/// file (device, FIFO, socket, directory) is rejected after the fact using
/// the open descriptor, so a path swapped between check and use is harmless.
pub fn open_quiet(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(flags | libc::O_NOATIME).open(path) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path)?
        }
        r => r?,
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(f)
}

// ------------------------------------------------------------------ ioprio

#[derive(Copy, Clone, Debug, clap::ValueEnum)]
pub enum IoClass {
    /// Best effort, lowest level within the class.
    Be,
    /// Only when the disk is otherwise idle (honoured by BFQ).
    Idle,
}

pub fn set_ioprio(class: IoClass) -> io::Result<()> {
    const IOPRIO_WHO_PROCESS: i32 = 1;
    let value = match class {
        IoClass::Be => (2 << 13) | 7,
        IoClass::Idle => 3 << 13,
    };
    let rc = unsafe { libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS as libc::c_long, 0 as libc::c_long, value as libc::c_long) };
    if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// --------------------------------------------------------------- pressure

/// `some avg10` from /proc/pressure/io, in percent.
pub fn io_pressure_avg10() -> Result<f64> {
    let s = std::fs::read_to_string("/proc/pressure/io").context("/proc/pressure/io")?;
    parse_psi_some_avg10(&s).context("unexpected /proc/pressure/io format")
}

pub fn parse_psi_some_avg10(s: &str) -> Option<f64> {
    let line = s.lines().find(|l| l.starts_with("some "))?;
    let field = line.split_whitespace().find_map(|f| f.strip_prefix("avg10="))?;
    field.parse().ok()
}

pub fn mem_available_bytes() -> Result<u64> {
    let s = std::fs::read_to_string("/proc/meminfo")?;
    let kb: u64 = s
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|v| v.split_whitespace().next())
        .context("MemAvailable missing")?
        .parse()?;
    Ok(kb * 1024)
}

// ------------------------------------------------------------ device info

/// The block devices behind a path's filesystem.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DevInfo {
    pub fs_major: u32,
    pub fs_minor: u32,
    pub disk_major: u32,
    pub disk_minor: u32,
    /// Partition start in 512-byte sectors (0 when the fs is on the whole disk).
    pub part_start_sector: u64,
    pub disk_name: String,
}

pub fn dev_info(path: &Path) -> Result<DevInfo> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?.dev();
    let (ma, mi) = (libc::major(dev), libc::minor(dev));
    let sys = PathBuf::from(format!("/sys/dev/block/{ma}:{mi}"));
    let real = std::fs::canonicalize(&sys).with_context(|| format!("{} (not a block device fs?)", sys.display()))?;
    let is_part = real.join("partition").exists();
    let (disk_dir, start) = if is_part {
        let start: u64 = std::fs::read_to_string(real.join("start"))?.trim().parse()?;
        (real.parent().context("partition without parent")?.to_path_buf(), start)
    } else {
        (real.clone(), 0)
    };
    let devno = std::fs::read_to_string(disk_dir.join("dev"))?;
    let (dma, dmi) = devno.trim().split_once(':').context("bad dev file")?;
    Ok(DevInfo {
        fs_major: ma,
        fs_minor: mi,
        disk_major: dma.parse()?,
        disk_minor: dmi.parse()?,
        part_start_sector: start,
        disk_name: disk_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
    })
}

// ------------------------------------------------------------ scratch dirs

/// A fresh directory that only root can enter, removed on drop. Created with
/// mkdtemp(3) (O_EXCL semantics, random suffix, mode 0700), so a local user
/// cannot pre-create, guess or symlink-swap it the way they could a
/// predictable `/var/tmp/name-<pid>`.
pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    pub fn new(prefix: &str) -> io::Result<Self> {
        Self::new_in(Path::new("/var/tmp"), prefix)
    }

    pub fn new_in(base: &Path, prefix: &str) -> io::Result<Self> {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let mut tmpl = base.join(format!("{prefix}-XXXXXX")).into_os_string().into_vec();
        tmpl.push(0);
        let rc = unsafe { libc::mkdtemp(tmpl.as_mut_ptr().cast()) };
        if rc.is_null() {
            return Err(io::Error::last_os_error());
        }
        tmpl.pop();
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(&tmpl));
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // remove_dir_all uses openat/unlinkat and does not follow symlinks.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// -------------------------------------------------------- open_by_handle

/// Open an ext4 inode by number (needs CAP_DAC_READ_SEARCH). ext4 skips the
/// generation check when the handle's generation is zero, so the inode
/// number from a tracepoint is enough. Returns the current path.
pub fn path_of_inode(mount_fd: RawFd, ino: u64) -> Result<PathBuf> {
    #[repr(C)]
    struct Handle {
        handle_bytes: u32,
        handle_type: i32,
        f_handle: [u32; 2],
    }
    const FILEID_INO32_GEN: i32 = 1;
    let Ok(ino32) = u32::try_from(ino) else { bail!("inode {ino} exceeds 32 bits") };
    let mut h = Handle { handle_bytes: 8, handle_type: FILEID_INO32_GEN, f_handle: [ino32, 0] };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount_fd as libc::c_long,
            &mut h as *mut Handle,
            (libc::O_PATH | libc::O_CLOEXEC) as libc::c_long,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("open_by_handle_at(ino {ino})"));
    }
    let Ok(fd) = RawFd::try_from(fd) else { bail!("open_by_handle_at returned fd {fd}") };
    let f = unsafe { File::from_raw_fd(fd) };
    // Directory pages can enter the trace, but FIEMAP, eviction and
    // prefetch all require regular files. Leave those events unresolved.
    if !f.metadata()?.is_file() {
        bail!("inode {ino} is not a regular file");
    }
    let p = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn scratch() -> PathBuf {
        // On the HDD-backed home so FIEMAP returns real extents.
        let d = std::env::var_os("HOME").map(PathBuf::from).unwrap().join(".cache/spindled-test");
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn psi_parse() {
        let s = "some avg10=1.25 avg60=0.50 avg300=0.10 total=123\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n";
        assert_eq!(parse_psi_some_avg10(s), Some(1.25));
        assert_eq!(parse_psi_some_avg10("garbage"), None);
        assert!(io_pressure_avg10().unwrap() >= 0.0);
    }

    #[test]
    fn fiemap_covers_written_file_and_cachestat_sees_it() {
        let path = scratch().join(format!("fiemap-{}", std::process::id()));
        let data = vec![0xa5u8; 3 << 20];
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(&data).unwrap();
            f.sync_all().unwrap(); // allocate real extents (no delalloc)
        }
        let f = File::open(&path).unwrap();
        let ext = fiemap(&f).unwrap();
        assert!(!ext.is_empty());
        let covered: u64 = ext.iter().map(|e| e.length).sum();
        assert!(covered >= data.len() as u64, "covered {covered}");
        assert!(ext.iter().all(|e| !e.no_io && e.physical > 0));
        for w in ext.windows(2) {
            assert!(w[0].logical + w[0].length <= w[1].logical);
        }
        // Evict, verify cold, prefetch, verify warm.
        fadvise_dontneed(f.as_raw_fd(), 0, 0).unwrap();
        let cold = cachestat(f.as_raw_fd(), 0, data.len() as u64).unwrap();
        readahead(f.as_raw_fd(), 0, data.len() as u64).unwrap();
        let mut warm = cachestat(f.as_raw_fd(), 0, data.len() as u64).unwrap();
        for _ in 0..200 {
            if warm.nr_cache == 768 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            warm = cachestat(f.as_raw_fd(), 0, data.len() as u64).unwrap();
        }
        assert!(cold.nr_cache < 768, "eviction failed: {cold:?}");
        assert_eq!(warm.nr_cache, 768, "{warm:?}");
        std::fs::remove_file(&path).unwrap();
    }


    #[test]
    fn open_quiet_rejects_fifo_dir_and_device_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let d = std::env::temp_dir().join(format!("spindled-openq-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = std::time::Instant::now();
        assert!(open_quiet(&fifo).is_err(), "FIFO must be refused");
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "open blocked on a FIFO");
        assert!(open_quiet(&d).is_err(), "directory must be refused");
        assert!(open_quiet(Path::new("/dev/null")).is_err(), "device must be refused");
        let reg = d.join("reg");
        std::fs::write(&reg, b"x").unwrap();
        assert!(open_quiet(&reg).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn private_dir_is_0700_unique_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let a = PrivateDir::new_in(&std::env::temp_dir(), "spindled-test").unwrap();
        let b = PrivateDir::new_in(&std::env::temp_dir(), "spindled-test").unwrap();
        assert_ne!(a.path(), b.path());
        assert_eq!(std::fs::metadata(a.path()).unwrap().permissions().mode() & 0o7777, 0o700);
        std::fs::write(a.path().join("f"), b"x").unwrap();
        let p = a.path().to_path_buf();
        drop(a);
        assert!(!p.exists());
    }

    #[test]
    fn root_fs_devices() {
        let d = dev_info(Path::new("/")).unwrap();
        assert!(d.disk_major > 0 || d.disk_minor > 0);
        if d.fs_minor != d.disk_minor {
            assert!(d.part_start_sector > 0);
        }
    }
}
