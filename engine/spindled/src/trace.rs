//! On-disk trace format.
//!
//! ```text
//! "SPNDTRC1" | u32 header_len | header JSON | Event × n (80 bytes each, native LE)
//! | "SPNDFOOT" | footer JSON | u64 footer_len | "SPNDEND1"
//! ```
//! A trace cut short (crash, power loss) has no footer; the reader then
//! keeps every whole event and reports the footer as missing.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spindle_common::{EVENT_SIZE, Event, Offsets};

use crate::sys::DevInfo;

const MAGIC: &[u8; 8] = b"SPNDTRC1";
const FOOT: &[u8; 8] = b"SPNDFOOT";
const END: &[u8; 8] = b"SPNDEND1";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header {
    pub kernel: String,
    pub boot_id: String,
    pub dev: DevInfo,
    /// CLOCK_MONOTONIC ns when recording started (same clock as events).
    pub start_mono_ns: u64,
    pub start_unix_ms: u64,
    pub offsets: OffsetsJson,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Launched {
    pub argv: Vec<String>,
    pub pid: u32,
    pub mono_ns: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Footer {
    pub end_mono_ns: u64,
    pub events: u64,
    pub ring_full: u64,
    pub bio_unmatched: u64,
    pub bio_table_full: u64,
    /// Command started by `record --launch` after the probes were attached.
    pub launched: Option<Launched>,
    /// Inode → path at the end of recording ("" when unresolved).
    pub paths: BTreeMap<u64, String>,
}

/// JSON mirror of [`Offsets`] for the header (documentation and checks).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OffsetsJson(pub BTreeMap<String, u32>);

impl From<&Offsets> for OffsetsJson {
    fn from(o: &Offsets) -> Self {
        let mut m = BTreeMap::new();
        for (k, v) in [
            ("pc_ino", o.pc_ino),
            ("pc_index", o.pc_index),
            ("pc_dev", o.pc_dev),
            ("pc_order", o.pc_order),
            ("ex_filename_loc", o.ex_filename_loc),
            ("ex_old_pid", o.ex_old_pid),
            ("fk_parent", o.fk_parent),
            ("fk_child", o.fk_child),
            ("rq_dev", o.rq_dev),
            ("rq_sector", o.rq_sector),
            ("rq_nr_sector", o.rq_nr_sector),
            ("rq_rwbs", o.rq_rwbs),
            ("rc_dev", o.rc_dev),
            ("rc_sector", o.rc_sector),
            ("rc_nr_sector", o.rc_nr_sector),
            ("rc_error", o.rc_error),
        ] {
            m.insert(k.to_string(), v);
        }
        OffsetsJson(m)
    }
}

pub struct Writer {
    out: BufWriter<File>,
    events: u64,
}

impl Writer {
    pub fn create(path: &Path, header: &Header) -> Result<Self> {
        let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
        let mut out = BufWriter::with_capacity(1 << 20, file);
        let h = serde_json::to_vec(header)?;
        out.write_all(MAGIC)?;
        out.write_all(&(h.len() as u32).to_le_bytes())?;
        out.write_all(&h)?;
        Ok(Self { out, events: 0 })
    }

    pub fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() == EVENT_SIZE, "ring record of {} bytes", bytes.len());
        self.out.write_all(bytes)?;
        self.events += 1;
        Ok(())
    }

    #[cfg(test)]
    pub fn event(&mut self, ev: &Event) -> Result<()> {
        self.raw(event_bytes(ev))
    }

    #[allow(dead_code)]
    pub fn events(&self) -> u64 {
        self.events
    }

    pub fn finish(mut self, mut footer: Footer) -> Result<()> {
        footer.events = self.events;
        let f = serde_json::to_vec(&footer)?;
        self.out.write_all(FOOT)?;
        self.out.write_all(&f)?;
        self.out.write_all(&(f.len() as u64).to_le_bytes())?;
        self.out.write_all(END)?;
        let file = self.out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
pub fn event_bytes(ev: &Event) -> &[u8] {
    unsafe { std::slice::from_raw_parts((ev as *const Event).cast::<u8>(), EVENT_SIZE) }
}

pub fn event_from(bytes: &[u8]) -> Event {
    assert_eq!(bytes.len(), EVENT_SIZE);
    unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Event>()) }
}

pub struct Trace {
    pub header: Header,
    pub footer: Option<Footer>,
    pub events: Vec<Event>,
}

/// Largest header JSON accepted.
const MAX_HEADER: u64 = 1 << 20;
/// Largest footer JSON accepted (inode -> path map; ~100 B per file).
const MAX_FOOTER: u64 = 1 << 28;
/// Most events held in memory: 2^25 x 80 B = 2.5 GiB. A recording this large
/// has dropped events long before; refusing beats an OOM-kill of the daemon.
pub const MAX_EVENTS: u64 = 1 << 25;

impl Trace {
    pub fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let len = f.metadata()?.len();
        Self::from_reader(&mut f, len).with_context(|| format!("reading {}", path.display()))
    }

    /// Parse a trace from memory (used by fuzzing and tests).
    #[allow(dead_code)]
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::from_reader(std::io::Cursor::new(bytes), bytes.len() as u64)
    }

    /// Parse a trace of `len` bytes. Every length field is checked against
    /// `len` (with checked arithmetic) before anything is allocated.
    pub fn from_reader<R: Read + Seek>(mut f: R, len: u64) -> Result<Self> {
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic).context("truncated trace header")?;
        ensure!(&magic == MAGIC, "not a spindled trace");
        let mut n = [0u8; 4];
        f.read_exact(&mut n).context("truncated trace header")?;
        let hlen = u32::from_le_bytes(n) as u64;
        ensure!(hlen < MAX_HEADER && 12 + hlen <= len, "corrupt header length");
        let mut h = vec![0u8; hlen as usize];
        f.read_exact(&mut h)?;
        let header: Header = serde_json::from_slice(&h).context("header JSON")?;
        let body_start = 12 + hlen;

        // Footer, if the recording finished cleanly.
        let mut footer = None;
        let mut body_end = len;
        if len >= body_start + 24 {
            let mut tail = [0u8; 16];
            f.seek(SeekFrom::Start(len - 16))?;
            f.read_exact(&mut tail)?;
            if &tail[8..] == END {
                let flen = u64::from_le_bytes(tail[..8].try_into()?);
                ensure!(flen <= MAX_FOOTER, "corrupt footer length {flen}");
                // footer = FOOT(8) + json(flen) + u64 len(8) + END(8)
                let foot_at = flen
                    .checked_add(24)
                    .and_then(|total| len.checked_sub(total))
                    .context("corrupt footer length")?;
                ensure!(foot_at >= body_start, "corrupt footer length");
                f.seek(SeekFrom::Start(foot_at))?;
                let mut m = [0u8; 8];
                f.read_exact(&mut m)?;
                ensure!(&m == FOOT, "footer marker missing");
                let mut fj = vec![0u8; flen as usize];
                f.read_exact(&mut fj)?;
                footer = Some(serde_json::from_slice(&fj).context("footer JSON")?);
                body_end = foot_at;
            }
        }
        let n_events = (body_end - body_start) / EVENT_SIZE as u64;
        ensure!(n_events <= MAX_EVENTS, "trace holds {n_events} events (limit {MAX_EVENTS})");
        let whole = n_events * EVENT_SIZE as u64;
        f.seek(SeekFrom::Start(body_start))?;
        let mut body = vec![0u8; whole as usize];
        f.read_exact(&mut body)?;
        let events = body.chunks_exact(EVENT_SIZE).map(event_from).collect();
        Ok(Self { header, footer, events })
    }

    pub fn launched(&self) -> Option<&Launched> {
        self.footer.as_ref()?.launched.as_ref()
    }

    pub fn path_of(&self, ino: u64) -> Option<&str> {
        self.footer.as_ref()?.paths.get(&ino).map(String::as_str).filter(|p| !p.is_empty())
    }
}

pub fn name_str(name: &[u8]) -> String {
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

#[cfg(test)]
pub(crate) fn test_header() -> Header {
    Header {
        kernel: "test".into(),
        boot_id: "b".into(),
        dev: DevInfo {
            fs_major: 8,
            fs_minor: 2,
            disk_major: 8,
            disk_minor: 0,
            part_start_sector: 2048,
            disk_name: "sda".into(),
        },
        start_mono_ns: 0,
        start_unix_ms: 0,
        offsets: OffsetsJson(BTreeMap::new()),
    }
}

#[cfg(test)]
mod tests {
    use spindle_common::EV_PAGE;

    use super::*;

    fn ev(i: u64) -> Event {
        let mut e = Event::zeroed();
        e.kind = EV_PAGE;
        e.pid = 7;
        e.a = 100 + i;
        e.b = i;
        e.ts_ns = i * 1000;
        e.name[..3].copy_from_slice(b"xed");
        e
    }

    #[test]
    fn round_trip_with_footer() {
        let dir = std::env::temp_dir().join(format!("spt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.spt");
        let mut w = Writer::create(&p, &test_header()).unwrap();
        for i in 0..1000 {
            w.event(&ev(i)).unwrap();
        }
        let mut foot = Footer::default();
        foot.paths.insert(100, "/usr/bin/xed".into());
        w.finish(foot).unwrap();
        let t = Trace::open(&p).unwrap();
        assert_eq!(t.events.len(), 1000);
        assert_eq!(t.events[999], ev(999));
        assert_eq!(t.footer.as_ref().unwrap().events, 1000);
        assert_eq!(t.path_of(100), Some("/usr/bin/xed"));
        assert_eq!(name_str(&t.events[0].name), "xed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn truncated_trace_keeps_whole_events() {
        let dir = std::env::temp_dir().join(format!("spt-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("b.spt");
        let mut w = Writer::create(&p, &test_header()).unwrap();
        for i in 0..10 {
            w.event(&ev(i)).unwrap();
        }
        w.finish(Footer::default()).unwrap();
        // Chop off the footer and half an event, as a crash would.
        let len = std::fs::metadata(&p).unwrap().len();
        let foot_len = 8 + serde_json::to_vec(&Footer { events: 10, ..Default::default() }).unwrap().len() + 16;
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(len - foot_len as u64 - 40).unwrap();
        let t = Trace::open(&p).unwrap();
        assert!(t.footer.is_none());
        assert_eq!(t.events.len(), 9);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Header + `body` + arbitrary tail, hand-assembled.
    fn raw_trace(body: &[u8], tail: &[u8]) -> Vec<u8> {
        let h = serde_json::to_vec(&test_header()).unwrap();
        let mut v = b"SPNDTRC1".to_vec();
        v.extend((h.len() as u32).to_le_bytes());
        v.extend(h);
        v.extend(body);
        v.extend(tail);
        v
    }

    /// Regression: footer_len = 2^63 / u64::MAX made `16 + flen + 8` wrap
    /// (release) or panic (debug), and sizes up to the file length were
    /// allocated unchecked.
    #[test]
    fn hostile_footer_length_is_error() {
        for flen in [u64::MAX, u64::MAX - 23, u64::MAX - 24, 1 << 63, (1 << 28) + 1, 1 << 40, 100, 0] {
            let mut tail = flen.to_le_bytes().to_vec();
            tail.extend(b"SPNDEND1");
            let bytes = raw_trace(&[0u8; 80 * 3], &tail);
            let r = Trace::parse(&bytes);
            // flen = 0 reaches the marker check; every other value must be rejected.
            assert!(r.is_err(), "flen {flen:#x} accepted");
        }
    }

    /// Regression: header_len near u32::MAX.
    #[test]
    fn hostile_header_length_is_error() {
        for hlen in [u32::MAX, u32::MAX - 11, 1 << 20, (1 << 20) - 1, 5] {
            let mut v = b"SPNDTRC1".to_vec();
            v.extend(hlen.to_le_bytes());
            v.extend(vec![b' '; 64]);
            assert!(Trace::parse(&v).is_err(), "hlen {hlen}");
        }
    }

    #[test]
    fn short_and_garbage_inputs_are_errors() {
        assert!(Trace::parse(b"").is_err());
        assert!(Trace::parse(b"SPNDTRC").is_err());
        assert!(Trace::parse(b"SPNDTRC1").is_err());
        assert!(Trace::parse(b"SPNDTRC1\0\0\0").is_err());
        assert!(Trace::parse(&[0xff; 500]).is_err());
        let good = raw_trace(&[0u8; 160], b"");
        assert_eq!(Trace::parse(&good).unwrap().events.len(), 2);
        // every prefix of a valid file either parses or errors, never panics
        for cut in 0..good.len() {
            let _ = Trace::parse(&good[..cut]);
        }
    }

    #[test]
    fn event_count_limit_is_enforced() {
        // Cheap check of the guard arithmetic without allocating 2.5 GiB.
        let h = serde_json::to_vec(&test_header()).unwrap();
        let mut v = b"SPNDTRC1".to_vec();
        v.extend((h.len() as u32).to_le_bytes());
        v.extend(&h);
        let len = 12 + h.len() as u64 + (MAX_EVENTS + 1) * EVENT_SIZE as u64;
        let r = Trace::from_reader(std::io::Cursor::new(v), len);
        assert!(r.is_err());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(3000))]

        /// Valid-ish traces with mutated bytes and arbitrary tails never panic.
        #[test]
        fn mutated_trace_never_panics(
            n_events in 0usize..4,
            pos in 0usize..2000,
            val in proptest::prelude::any::<u8>(),
            tail in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            flen in proptest::prelude::any::<u64>(),
            with_end in proptest::prelude::any::<bool>(),
        ) {
            let mut t = tail.clone();
            if with_end {
                t.extend(flen.to_le_bytes());
                t.extend(b"SPNDEND1");
            }
            let mut b = raw_trace(&vec![7u8; n_events * 80], &t);
            let i = pos % b.len();
            b[i] = val;
            let _ = Trace::parse(&b);
        }
    }
}
