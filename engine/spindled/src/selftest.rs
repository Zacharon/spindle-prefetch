//! End-to-end check on the real kernel (root): generate known I/O and prove
//! every layer saw it correctly — exec/fork/exit attribution, page-cache
//! events for the right inode, block requests landing inside the file's
//! FIEMAP extents (partition offset included), and inode → path resolution.

use std::{
    io::Write,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result};
use spindle_common::{EV_BIO, EV_EXEC, EV_EXIT, EV_FORK, EV_PAGE, OP_READ};

use crate::{
    record::{DEFAULT_FLAGS, Recorder, mono_ns},
    sys,
    trace::{Launched, Trace, name_str},
};

const FILE_MB: u64 = 16;

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

pub fn run() -> Result<Vec<Check>> {
    // mkdtemp(0700): random name, created exclusively, enterable only by root,
    // so no local user can pre-create or swap the directory root writes into.
    let dir = sys::PrivateDir::new("spindled-selftest")?;
    let data = dir.path().join("payload");
    let out = dir.path().join("selftest.spt");
    run_in(dir.path(), &data, &out)
}

fn run_in(_dir: &Path, data: &Path, out: &Path) -> Result<Vec<Check>> {
    // Known payload, written and synced so it has real extents, then evicted.
    {
        // create_new: never reuse or follow anything that already exists.
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(data)?;
        let mut block = vec![0u8; 1 << 20];
        for i in 0..FILE_MB {
            block.iter_mut().enumerate().for_each(|(j, b)| *b = (i as usize * 31 + j) as u8);
            f.write_all(&block)?;
        }
        f.sync_all()?;
    }
    let file = std::fs::File::open(data)?;
    let ino = file.metadata()?.ino();
    let extents = sys::fiemap(&file)?;
    sys::fadvise_dontneed(file.as_raw_fd(), 0, 0)?;
    let cold = sys::cachestat(file.as_raw_fd(), 0, FILE_MB << 20)?;

    let mut rec = Recorder::start_private(out, Path::new("/"), DEFAULT_FLAGS)?;
    rec.drain(Duration::from_millis(50))?;
    let ts = mono_ns();
    let mut child = Command::new("/usr/bin/cat")
        .arg(data)
        .stdout(Stdio::null())
        .spawn()
        .context("spawning cat")?;
    let pid = child.id();
    let launched = Launched { argv: vec!["cat".into()], pid, mono_ns: ts };
    while child.try_wait()?.is_none() {
        rec.drain(Duration::from_millis(20))?;
    }
    for _ in 0..10 {
        rec.drain(Duration::from_millis(50))?;
    }
    let dev = sys::dev_info(Path::new("/"))?;
    rec.finish(Some(launched))?;
    let t = Trace::open(out)?;

    let me = std::process::id();
    let mut checks = Vec::new();
    let mut check = |name, ok, detail: String| checks.push(Check { name, ok, detail });

    check(
        "payload evicted before test",
        cold.nr_cache < 64,
        format!("{} of {} pages resident", cold.nr_cache, FILE_MB * 256),
    );
    let exec = t.events.iter().find(|e| e.kind == EV_EXEC && e.pid == pid);
    check(
        "exec event for child",
        exec.is_some_and(|e| name_str(&e.name).ends_with("cat")),
        exec.map(|e| name_str(&e.name)).unwrap_or_else(|| "missing".into()),
    );
    check(
        "fork event parent → child",
        t.events.iter().any(|e| e.kind == EV_FORK && e.pid == me && e.a == pid as u64),
        format!("parent {me}, child {pid}"),
    );
    check("exit event for child", t.events.iter().any(|e| e.kind == EV_EXIT && e.pid == pid), String::new());

    let mut pages = std::collections::BTreeSet::new();
    let mut wrong_pid = 0;
    for e in t.events.iter().filter(|e| e.kind == EV_PAGE && e.a == ino) {
        if e.pid != pid {
            wrong_pid += 1;
        }
        for p in e.b..e.b + (1 << e.c.min(12)) {
            pages.insert(p);
        }
    }
    let want = FILE_MB * 256;
    check(
        "page-cache events cover the file",
        pages.len() as u64 >= want * 95 / 100,
        format!("{} of {want} pages, {wrong_pid} attributed to other pids", pages.len()),
    );
    check("page events attributed to child", wrong_pid == 0, format!("{wrong_pid} misattributed"));
    check(
        "own reads excluded",
        !t.events.iter().any(|e| e.kind == EV_PAGE && e.pid == me),
        String::new(),
    );

    // Disk sectors of the payload, from FIEMAP + partition start.
    let ranges: Vec<(u64, u64)> = extents
        .iter()
        .map(|x| {
            let s = dev.part_start_sector + x.physical / 512;
            (s, s + x.length / 512)
        })
        .collect();
    let mut inside = 0u64;
    let mut read_sectors = 0u64;
    for e in t.events.iter().filter(|e| e.kind == EV_BIO && (e.b >> 32) & 7 == OP_READ) {
        let (s, n) = (e.a, e.b & 0xffff_ffff);
        if ranges.iter().any(|&(a, b)| s >= a && s + n <= b) {
            inside += n;
        }
        read_sectors += n;
    }
    let file_sectors = FILE_MB << 11;
    check(
        "block reads land inside FIEMAP extents",
        inside >= file_sectors * 95 / 100,
        format!(
            "{} MiB of {FILE_MB} MiB matched ({} MiB read in total)",
            inside / 2048,
            read_sectors / 2048
        ),
    );
    let foot = t.footer.as_ref();
    check(
        "inode resolved to path",
        t.path_of(ino) == data.to_str(),
        t.path_of(ino).unwrap_or("unresolved").to_string(),
    );
    check(
        "no events lost",
        foot.is_some_and(|f| f.ring_full == 0),
        format!("ring_full = {}", foot.map(|f| f.ring_full).unwrap_or(u64::MAX)),
    );
    Ok(checks)
}
