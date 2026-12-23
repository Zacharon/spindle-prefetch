//! Kernel side of Spindle: classic tracepoints feeding one ring buffer.
//!
//! Field offsets are not compiled in. `spindled` resolves them from the
//! running kernel's BTF and patches `OFFSETS` before load, so one object works
//! across kernel updates that move tracepoint fields. Until patched, every
//! program returns immediately.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, generated},
    macros::{map, tracepoint},
    maps::{LruHashMap, PerCpuArray, RingBuf, ring_buf::RingBufEntry},
    programs::TracePointContext,
};
use spindle_common::{
    BioKey, BioStart, CFG_BIO, CFG_PAGES, CFG_PROC, Config, EV_BIO, EV_EXEC, EV_EXIT, EV_FORK,
    EV_PAGE, Event, NAME_LEN, OP_DISCARD, OP_FLUSH, OP_META, OP_OTHER, OP_READ, OP_WRITE, Offsets,
    STAT_BIO_TABLE_FULL, STAT_BIO_UNMATCHED, STAT_COUNT, STAT_EVENTS, STAT_RING_FULL,
};

/// Readahead flag in the op field (rwbs 'A').
const OP_RAHEAD: u64 = 16;

#[unsafe(no_mangle)]
static OFFSETS: Offsets = Offsets {
    valid: 0,
    pc_ino: 0,
    pc_index: 0,
    pc_dev: 0,
    pc_order: 0,
    ex_filename_loc: 0,
    ex_old_pid: 0,
    fk_parent: 0,
    fk_child: 0,
    rq_dev: 0,
    rq_sector: 0,
    rq_nr_sector: 0,
    rq_rwbs: 0,
    rc_dev: 0,
    rc_sector: 0,
    rc_nr_sector: 0,
    rc_error: 0,
};

#[unsafe(no_mangle)]
static CONFIG: Config = Config { fs_dev: 0, disk_dev: 0, self_tgid: 0, flags: 0 };

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

#[map]
// LRU: requests that never complete (or complete under another key) age out
// instead of filling the table and silently disabling block tracing.
static INFLIGHT: LruHashMap<BioKey, BioStart> = LruHashMap::with_max_entries(8192, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT, 0);

/// Read one field of a patched global. Volatile so the compiler cannot fold
/// the zero initialiser into the code, and per field so only what a path
/// needs is loaded (a whole-struct copy loaded all 17 words on every event).
#[inline(always)]
fn rd(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}

macro_rules! off {
    ($f:ident) => {
        rd(core::ptr::addr_of!(OFFSETS.$f)) as usize
    };
}

macro_rules! cfg {
    ($f:ident) => {
        rd(core::ptr::addr_of!(CONFIG.$f))
    };
}

#[inline(always)]
fn bump(index: u32) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        unsafe { *slot += 1 };
    }
}

/// `bpf_get_current_comm` length; the rest of `Event::name` is zeroed.
const COMM_LEN: usize = 16;

const BPF_RB_AVAIL_DATA: u64 = 0;
const BPF_RB_NO_WAKEUP: u64 = 1;
const BPF_RB_FORCE_WAKEUP: u64 = 2;
/// Unread bytes in the ring above which producers force a consumer wakeup.
const WAKE_BACKLOG: u64 = 2 << 20;

/// Wakeup policy for bulk events. Userspace polls with 50-200 ms timeouts and
/// `poll` returns at once whenever unread data exists, so a sleeping consumer
/// only needs a kick when the backlog gets large. Without this every event
/// that finds the consumer caught up queues an irq_work wakeup.
#[inline(always)]
fn bulk_wake() -> u64 {
    if EVENTS.query(BPF_RB_AVAIL_DATA) >= WAKE_BACKLOG {
        BPF_RB_FORCE_WAKEUP
    } else {
        BPF_RB_NO_WAKEUP
    }
}

/// Reserve a record. `None` counts a ring-full drop.
#[inline(always)]
fn begin() -> Option<RingBufEntry<Event>> {
    let slot = EVENTS.reserve::<Event>(0);
    if slot.is_none() {
        bump(STAT_RING_FULL);
    }
    slot
}

/// Write every fixed field straight into the reserved record (no 80-byte
/// stack image and copy). Volatile so LLVM cannot merge constant-zero stores
/// into a `memset` call.
#[inline(always)]
unsafe fn fill(p: *mut Event, kind: u32, pid: u32, tid: u32, dev: u32, ts: u64, a: u64, b: u64, c: u64) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).kind), kind);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).pid), pid);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).tid), tid);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).dev), dev);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).ts_ns), ts);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).a), a);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).b), b);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).c), c);
    }
}

#[inline(always)]
unsafe fn name_ptr(p: *mut Event) -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!((*p).name).cast::<u8>() }
}

/// Zero 16 or 32 bytes at `dst` with explicit stores. A zero-fill loop (or
/// array initialiser) is turned by LLVM into a call to `memset`, which BPF
/// would need linked in as a looping subprogram. Volatile stops that merge.
#[inline(always)]
unsafe fn zero16(dst: *mut u8) {
    let d = dst.cast::<u64>();
    unsafe {
        core::ptr::write_volatile(d, 0);
        core::ptr::write_volatile(d.add(1), 0);
    }
}

#[inline(always)]
unsafe fn zero32(dst: *mut u8) {
    unsafe {
        zero16(dst);
        zero16(dst.add(16));
    }
}

/// comm of the current task into `name`, remainder zeroed. The helper zeroes
/// the buffer itself on failure.
#[inline(always)]
unsafe fn name_from_comm(name: *mut u8) {
    unsafe {
        let _ = generated::bpf_get_current_comm(name.cast(), COMM_LEN as u32);
        zero16(name.add(COMM_LEN));
    }
}

#[inline(always)]
fn done(slot: RingBufEntry<Event>, wake: u64) {
    slot.submit(wake);
    bump(STAT_EVENTS);
}

#[inline(always)]
fn ids() -> (u32, u32) {
    let id = bpf_get_current_pid_tgid();
    ((id >> 32) as u32, id as u32)
}

// ---------------------------------------------------------------- page cache

#[tracepoint(category = "filemap", name = "mm_filemap_add_to_page_cache")]
pub fn page_add(ctx: TracePointContext) -> u32 {
    let _ = try_page_add(&ctx);
    0
}

fn try_page_add(ctx: &TracePointContext) -> Result<(), i32> {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_PAGES == 0 {
        return Ok(());
    }
    // s_dev and the folio order are adjacent (u32 + u8) on current kernels:
    // one 8-byte read serves both. The record is padded and sits inside the
    // per-CPU trace buffer, so the extra bytes are always readable.
    let dev_at = off!(pc_dev);
    let dv: u64 = unsafe { ctx.read_at(dev_at)? };
    let dev = dv as u32;
    if dev != cfg!(fs_dev) {
        return Ok(());
    }
    let (tgid, tid) = ids();
    if tgid == cfg!(self_tgid) {
        return Ok(());
    }
    let order_at = off!(pc_order);
    let order: u8 = if order_at == dev_at + 4 {
        (dv >> 32) as u8
    } else {
        unsafe { ctx.read_at(order_at)? }
    };
    // Likewise i_ino and index are adjacent u64s.
    let ino_at = off!(pc_ino);
    let index_at = off!(pc_index);
    let (ino, index): (u64, u64) = if index_at == ino_at + 8 {
        let pair: [u64; 2] = unsafe { ctx.read_at(ino_at)? };
        (pair[0], pair[1])
    } else {
        unsafe { (ctx.read_at(ino_at)?, ctx.read_at(index_at)?) }
    };
    let Some(mut slot) = begin() else { return Ok(()) };
    let p = slot.as_mut_ptr();
    unsafe {
        fill(p, EV_PAGE, tgid, tid, dev, bpf_ktime_get_ns(), ino, index, order as u64);
        name_from_comm(name_ptr(p));
    }
    done(slot, bulk_wake());
    Ok(())
}

// ------------------------------------------------------------------ processes

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn exec(ctx: TracePointContext) -> u32 {
    let _ = try_exec(&ctx);
    0
}

fn try_exec(ctx: &TracePointContext) -> Result<(), i32> {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_PROC == 0 {
        return Ok(());
    }
    let (tgid, tid) = ids();
    let loc: u32 = unsafe { ctx.read_at(off!(ex_filename_loc))? };
    let old_pid: i32 = unsafe { ctx.read_at(off!(ex_old_pid))? };
    let src = unsafe { (ctx.as_ptr_u8()).add((loc & 0xffff) as usize) };
    let Some(mut slot) = begin() else { return Ok(()) };
    let p = slot.as_mut_ptr();
    unsafe {
        fill(p, EV_EXEC, tgid, tid, 0, bpf_ktime_get_ns(), old_pid as u32 as u64, 0, 0);
        let name = name_ptr(p);
        zero32(name);
        let _ = generated::bpf_probe_read_kernel_str(name.cast(), NAME_LEN as u32, src.cast());
    }
    // `serve` starts prefetching on exec: always wake the consumer, which may
    // be asleep behind earlier bulk events that did not.
    done(slot, BPF_RB_FORCE_WAKEUP);
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_fork")]
pub fn fork(ctx: TracePointContext) -> u32 {
    let _ = try_fork(&ctx);
    0
}

fn try_fork(ctx: &TracePointContext) -> Result<(), i32> {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_PROC == 0 {
        return Ok(());
    }
    let parent: i32 = unsafe { ctx.read_at(off!(fk_parent))? };
    let child: i32 = unsafe { ctx.read_at(off!(fk_child))? };
    let (tgid, _) = ids();
    // Threads share the parent's tgid; only new processes matter for profiles,
    // but userspace cannot tell a thread from a process here, so send both and
    // let it ignore children it later sees as threads (tid != tgid in events).
    let Some(mut slot) = begin() else { return Ok(()) };
    let p = slot.as_mut_ptr();
    unsafe {
        fill(p, EV_FORK, tgid, parent as u32, 0, bpf_ktime_get_ns(), child as u32 as u64, 0, 0);
        name_from_comm(name_ptr(p));
    }
    done(slot, bulk_wake());
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn exit(_ctx: TracePointContext) -> u32 {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_PROC == 0 {
        return 0;
    }
    let (tgid, tid) = ids();
    if tgid != tid {
        return 0; // a thread, not the process
    }
    let Some(mut slot) = begin() else { return 0 };
    let p = slot.as_mut_ptr();
    unsafe {
        fill(p, EV_EXIT, tgid, tid, 0, bpf_ktime_get_ns(), 0, 0, 0);
        name_from_comm(name_ptr(p));
    }
    done(slot, bulk_wake());
    0
}

// --------------------------------------------------------------- block layer

#[inline(always)]
fn classify(rwbs: [u8; 8]) -> u64 {
    let mut i = 0;
    let mut op = OP_OTHER;
    if rwbs[0] == b'F' {
        op = OP_FLUSH; // preflush, possibly followed by the real op
        i = 1;
    }
    match rwbs[i] {
        b'R' => op = OP_READ,
        b'W' => op = OP_WRITE,
        b'D' => op = OP_DISCARD,
        b'F' => op = OP_FLUSH,
        _ => {}
    }
    let mut j = 1;
    while j < 8 {
        match rwbs[j] {
            b'M' => op |= OP_META,
            b'A' => op |= OP_RAHEAD,
            _ => {}
        }
        j += 1;
    }
    op
}

#[tracepoint(category = "block", name = "block_rq_issue")]
pub fn rq_issue(ctx: TracePointContext) -> u32 {
    let _ = try_rq_issue(&ctx);
    0
}

fn try_rq_issue(ctx: &TracePointContext) -> Result<(), i32> {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_BIO == 0 {
        return Ok(());
    }
    let dev: u32 = unsafe { ctx.read_at(off!(rq_dev))? };
    if dev != cfg!(disk_dev) {
        return Ok(());
    }
    let sector: u64 = unsafe { ctx.read_at(off!(rq_sector))? };
    let rwbs: [u8; 8] = unsafe { ctx.read_at(off!(rq_rwbs))? };
    let (tgid, tid) = ids();
    // Built field by field so the whole 56-byte value is initialised without
    // a memset call; passed to the map from the stack.
    let mut start = core::mem::MaybeUninit::<BioStart>::uninit();
    let sp = start.as_mut_ptr();
    let start = unsafe {
        core::ptr::addr_of_mut!((*sp).ts_ns).write(bpf_ktime_get_ns());
        core::ptr::addr_of_mut!((*sp).pid).write(tgid);
        core::ptr::addr_of_mut!((*sp).tid).write(tid);
        core::ptr::addr_of_mut!((*sp).op).write(classify(rwbs));
        name_from_comm(core::ptr::addr_of_mut!((*sp).name).cast::<u8>());
        start.assume_init_ref()
    };
    if INFLIGHT.insert(&BioKey { dev, _pad: 0, sector }, start, 0).is_err() {
        bump(STAT_BIO_TABLE_FULL);
    }
    Ok(())
}

#[tracepoint(category = "block", name = "block_rq_complete")]
pub fn rq_complete(ctx: TracePointContext) -> u32 {
    let _ = try_rq_complete(&ctx);
    0
}

fn try_rq_complete(ctx: &TracePointContext) -> Result<(), i32> {
    if rd(core::ptr::addr_of!(OFFSETS.valid)) == 0 || cfg!(flags) & CFG_BIO == 0 {
        return Ok(());
    }
    let dev: u32 = unsafe { ctx.read_at(off!(rc_dev))? };
    if dev != cfg!(disk_dev) {
        return Ok(());
    }
    let sector: u64 = unsafe { ctx.read_at(off!(rc_sector))? };
    let nr: u32 = unsafe { ctx.read_at(off!(rc_nr_sector))? };
    let error: i32 = unsafe { ctx.read_at(off!(rc_error))? };
    let key = BioKey { dev, _pad: 0, sector };
    let Some(start) = (unsafe { INFLIGHT.get(&key) }) else {
        bump(STAT_BIO_UNMATCHED);
        return Ok(());
    };
    // Use the map value in place (no 56-byte copy); remove it afterwards.
    let (s_ts, s_pid, s_tid, s_op) = (start.ts_ns, start.pid, start.tid, start.op);
    if let Some(mut slot) = begin() {
        let p = slot.as_mut_ptr();
        let now = unsafe { bpf_ktime_get_ns() };
        let mut op = s_op;
        if error != 0 {
            op |= 1 << 31;
        }
        unsafe {
            fill(p, EV_BIO, s_pid, s_tid, dev, now, sector, (nr as u64) | (op << 32), now.wrapping_sub(s_ts));
            let name = name_ptr(p).cast::<u64>();
            let src = start.name.as_ptr().cast::<u64>();
            name.write(src.read_unaligned());
            name.add(1).write(src.add(1).read_unaligned());
            name.add(2).write(src.add(2).read_unaligned());
            name.add(3).write(src.add(3).read_unaligned());
        }
        done(slot, bulk_wake());
    }
    let _ = INFLIGHT.remove(&key);
    Ok(())
}

trait CtxBytes {
    fn as_ptr_u8(&self) -> *const u8;
}

impl CtxBytes for TracePointContext {
    fn as_ptr_u8(&self) -> *const u8 {
        use aya_ebpf::EbpfContext;
        self.as_ptr() as *const u8
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
