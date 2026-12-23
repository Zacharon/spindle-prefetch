//! Types shared between the kernel-side eBPF programs and `spindled`.
//!
//! Every record that crosses the ring buffer is one fixed-size [`Event`].
//! The layout is `repr(C)` with explicit padding so the byte image is identical
//! on both sides and can be written to trace files verbatim.
#![no_std]

/// A page (or large folio) entered the page cache: a real read from storage
/// or readahead. `a` = inode, `b` = page index, `c` = folio order.
pub const EV_PAGE: u32 = 1;
/// A task called execve. `a` = old pid. `name` holds the filename prefix.
pub const EV_EXEC: u32 = 2;
/// A process forked. `a` = child pid. `pid` is the parent.
pub const EV_FORK: u32 = 3;
/// A block request finished. `a` = start sector, `b` = sectors | op << 32,
/// `c` = issue-to-complete latency in ns. `pid`/`name` belong to the issuer.
pub const EV_BIO: u32 = 4;
/// A process exited. `pid` is the tgid.
pub const EV_EXIT: u32 = 5;

/// Request operation codes packed into the top half of `Event::b` for `EV_BIO`.
pub const OP_READ: u64 = 0;
pub const OP_WRITE: u64 = 1;
pub const OP_FLUSH: u64 = 2;
pub const OP_DISCARD: u64 = 3;
pub const OP_OTHER: u64 = 4;
/// Bit set in the op field when the request carried REQ_META.
pub const OP_META: u64 = 8;

pub const NAME_LEN: usize = 32;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: u32,
    /// Thread-group id of the task that caused the event.
    pub pid: u32,
    /// Thread id.
    pub tid: u32,
    /// Kernel-internal dev_t (major << 20 | minor).
    pub dev: u32,
    /// CLOCK_MONOTONIC nanoseconds (bpf_ktime_get_ns).
    pub ts_ns: u64,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    /// comm for most events; filename prefix for EV_EXEC. NUL padded.
    pub name: [u8; NAME_LEN],
}

pub const EVENT_SIZE: usize = core::mem::size_of::<Event>();
const _: () = assert!(EVENT_SIZE == 80);

impl Event {
    pub const fn zeroed() -> Self {
        Self { kind: 0, pid: 0, tid: 0, dev: 0, ts_ns: 0, a: 0, b: 0, c: 0, name: [0; NAME_LEN] }
    }
}

/// Byte offsets of tracepoint record fields, resolved by `spindled` from the
/// running kernel's BTF and written into the eBPF object before load.
/// A zero `valid` field makes every program a no-op, so an unconfigured
/// object can never read garbage.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Offsets {
    pub valid: u32,
    // filemap:mm_filemap_add_to_page_cache
    pub pc_ino: u32,
    pub pc_index: u32,
    pub pc_dev: u32,
    pub pc_order: u32,
    // sched:sched_process_exec
    pub ex_filename_loc: u32,
    pub ex_old_pid: u32,
    // sched:sched_process_fork
    pub fk_parent: u32,
    pub fk_child: u32,
    // block:block_rq_issue (trace_event_raw_block_rq)
    pub rq_dev: u32,
    pub rq_sector: u32,
    pub rq_nr_sector: u32,
    pub rq_rwbs: u32,
    // block:block_rq_complete (trace_event_raw_block_rq_completion)
    pub rc_dev: u32,
    pub rc_sector: u32,
    pub rc_nr_sector: u32,
    pub rc_error: u32,
}

/// Runtime switches written into the object before load.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Filesystem device whose page-cache insertions are recorded (kernel dev_t).
    pub fs_dev: u32,
    /// Whole-disk device whose block requests are recorded (kernel dev_t).
    pub disk_dev: u32,
    /// tgid of spindled itself; its own reads are never recorded.
    pub self_tgid: u32,
    /// Bit 0: page events, bit 1: block events, bit 2: process events.
    pub flags: u32,
}

pub const CFG_PAGES: u32 = 1;
pub const CFG_BIO: u32 = 2;
pub const CFG_PROC: u32 = 4;

/// Key for in-flight block requests.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BioKey {
    pub dev: u32,
    pub _pad: u32,
    pub sector: u64,
}

/// Issue-side state for an in-flight block request.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct BioStart {
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub op: u64,
    pub name: [u8; NAME_LEN],
}

/// Indexes into the per-CPU statistics array.
pub const STAT_RING_FULL: u32 = 0;
pub const STAT_BIO_UNMATCHED: u32 = 1;
pub const STAT_BIO_TABLE_FULL: u32 = 2;
pub const STAT_EVENTS: u32 = 3;
pub const STAT_COUNT: u32 = 4;

/// Kernel dev_t helpers (include/linux/kdev_t.h: MINORBITS = 20).
pub const fn kdev(major: u32, minor: u32) -> u32 {
    (major << 20) | minor
}
pub const fn kdev_major(dev: u32) -> u32 {
    dev >> 20
}
pub const fn kdev_minor(dev: u32) -> u32 {
    dev & ((1 << 20) - 1)
}

#[cfg(feature = "user")]
mod pod {
    unsafe impl aya::Pod for super::Event {}
    unsafe impl aya::Pod for super::Offsets {}
    unsafe impl aya::Pod for super::Config {}
}
