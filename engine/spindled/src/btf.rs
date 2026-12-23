//! Minimal BPF Type Format reader.
//!
//! Only what is needed to locate struct members: the kernel publishes its
//! own type information at /sys/kernel/btf/vmlinux (world-readable), and the
//! tracepoint record layouts live there as `struct trace_event_raw_*`.
//! Resolving offsets at runtime instead of compiling them in is what lets one
//! eBPF object survive kernel updates; a mismatch is a hard error rather
//! than silently reading the wrong bytes.
//!
//! Format reference: Documentation/bpf/btf.rst.

use std::collections::HashMap;

use anyhow::{Context, Result, bail, ensure};
use spindle_common::Offsets;

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub type_id: u32,
    /// Offset in bits from the start of the struct.
    pub bit_offset: u32,
    /// Non-zero for bitfields.
    pub bitfield_size: u32,
}

#[derive(Debug, Clone)]
enum Type {
    /// Kinds that carry a byte size directly (INT, ENUM, ENUM64, FLOAT).
    Sized { size: u32 },
    Ptr,
    Array { elem: u32, nelems: u32 },
    Composite {
        #[cfg_attr(not(test), allow(dead_code))]
        name: String, size: u32, members: Vec<Member>, union: bool },
    /// TYPEDEF, CONST, VOLATILE, RESTRICT, TYPE_TAG: resolve through `to`.
    Alias { to: u32 },
    Other,
}

pub struct Btf {
    types: Vec<Type>, // index = type id; id 0 is void
    structs: HashMap<String, u32>,
}

/// Longest identifier accepted. Kernel names are < 128 bytes; the cap stops a
/// hostile string table from making every member copy a megabyte.
const MAX_NAME: usize = 1024;
/// Hard cap on aliases/arrays followed while sizing one type.
const MAX_DEPTH: u32 = 32;

fn slice_at(b: &[u8], o: usize, n: usize) -> Result<&[u8]> {
    let end = o.checked_add(n).context("truncated BTF")?;
    b.get(o..end).context("truncated BTF")
}
fn u16_at(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(slice_at(b, o, 2)?.try_into()?))
}
fn u32_at(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice_at(b, o, 4)?.try_into()?))
}
/// Advance a cursor by `count * each` bytes without overflowing.
fn skip(p: usize, count: usize, each: usize) -> Result<usize> {
    count.checked_mul(each).and_then(|n| p.checked_add(n)).context("BTF record overflows")
}

impl Btf {
    pub fn from_sys_fs() -> Result<Self> {
        let path = "/sys/kernel/btf/vmlinux";
        let data = std::fs::read(path).with_context(|| format!("reading {path}"))?;
        Self::parse(&data)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        ensure!(u16_at(data, 0)? == MAGIC, "not little-endian BTF (bad magic)");
        let hdr_len = u32_at(data, 4)? as usize;
        let type_off = u32_at(data, 8)? as usize;
        let type_len = u32_at(data, 12)? as usize;
        let str_off = u32_at(data, 16)? as usize;
        let str_len = u32_at(data, 20)? as usize;
        ensure!(hdr_len >= 24, "BTF header length {hdr_len} too short");
        let section = |off: usize, len: usize, what: &str| -> Result<&[u8]> {
            let start = hdr_len.checked_add(off).with_context(|| format!("{what} section out of bounds"))?;
            slice_at(data, start, len).with_context(|| format!("{what} section out of bounds"))
        };
        let types_raw = section(type_off, type_len, "type")?;
        let strings = section(str_off, str_len, "string")?;
        let name = |off: u32| -> Result<String> {
            let s = strings.get(off as usize..).context("string offset out of bounds")?;
            let end = s.iter().take(MAX_NAME + 1).position(|&c| c == 0).context("unterminated or oversized string")?;
            Ok(String::from_utf8_lossy(&s[..end]).into_owned())
        };

        let mut types = vec![Type::Other];
        let mut structs = HashMap::new();
        let mut p = 0usize;
        while p < types_raw.len() {
            let name_off = u32_at(types_raw, p)?;
            let info = u32_at(types_raw, p.saturating_add(4))?;
            let size_or_type = u32_at(types_raw, p.saturating_add(8))?;
            p += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let kflag = info >> 31;
            let ty = match kind {
                KIND_INT => {
                    p = skip(p, 1, 4)?;
                    Type::Sized { size: size_or_type }
                }
                KIND_FLOAT => Type::Sized { size: size_or_type },
                KIND_ENUM => {
                    p = skip(p, vlen, 8)?;
                    Type::Sized { size: size_or_type }
                }
                KIND_ENUM64 => {
                    p = skip(p, vlen, 12)?;
                    Type::Sized { size: size_or_type }
                }
                KIND_PTR => Type::Ptr,
                KIND_ARRAY => {
                    let elem = u32_at(types_raw, p)?;
                    let nelems = u32_at(types_raw, skip(p, 1, 8)?)?;
                    p += 12;
                    Type::Array { elem, nelems }
                }
                KIND_STRUCT | KIND_UNION => {
                    // Never trust vlen for the allocation: the data must exist.
                    let remaining = types_raw.len().saturating_sub(p);
                    let mut members = Vec::with_capacity(vlen.min(remaining / 12));
                    for _ in 0..vlen {
                        let m_name = u32_at(types_raw, p)?;
                        let m_type = u32_at(types_raw, p.saturating_add(4))?;
                        let m_off = u32_at(types_raw, p.saturating_add(8))?;
                        p += 12;
                        let (bit_offset, bitfield_size) =
                            if kflag == 1 { (m_off & 0xff_ffff, m_off >> 24) } else { (m_off, 0) };
                        members.push(Member {
                            name: name(m_name)?,
                            type_id: m_type,
                            bit_offset,
                            bitfield_size,
                        });
                    }
                    let n = name(name_off)?;
                    if kind == KIND_STRUCT && !n.is_empty() {
                        structs.entry(n.clone()).or_insert(types.len() as u32);
                    }
                    Type::Composite { name: n, size: size_or_type, members, union: kind == KIND_UNION }
                }
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    Type::Alias { to: size_or_type }
                }
                KIND_FWD | KIND_FUNC => Type::Other,
                KIND_FUNC_PROTO => {
                    p = skip(p, vlen, 8)?;
                    Type::Other
                }
                KIND_VAR => {
                    p = skip(p, 1, 4)?;
                    Type::Other
                }
                KIND_DATASEC => {
                    p = skip(p, vlen, 12)?;
                    Type::Other
                }
                KIND_DECL_TAG => {
                    p = skip(p, 1, 4)?;
                    Type::Other
                }
                k => bail!("unknown BTF kind {k} at type {}", types.len()),
            };
            types.push(ty);
        }
        ensure!(p == types_raw.len(), "type section has trailing bytes");
        Ok(Self { types, structs })
    }

    pub fn type_count(&self) -> usize {
        self.types.len() - 1
    }

    /// Byte size of a type, resolving aliases. None for void/functions, for
    /// cycles, for chains deeper than `MAX_DEPTH`, and on arithmetic overflow.
    pub fn size_of(&self, id: u32) -> Option<u32> {
        self.size_of_depth(id, 0)
    }

    fn size_of_depth(&self, mut id: u32, depth: u32) -> Option<u32> {
        // Aliases loop in place; arrays recurse. Both consume the same budget
        // so no cycle (alias->alias, array->array->...) can run away.
        let mut budget = depth;
        loop {
            budget += 1;
            if budget > MAX_DEPTH {
                return None;
            }
            match self.types.get(id as usize)? {
                Type::Sized { size } => return Some(*size),
                Type::Ptr => return Some(8),
                Type::Composite { size, .. } => return Some(*size),
                Type::Array { elem, nelems } => {
                    return self.size_of_depth(*elem, budget)?.checked_mul(*nelems);
                }
                Type::Alias { to } => id = *to,
                Type::Other => return None,
            }
        }
    }

    pub fn members(&self, struct_name: &str) -> Result<&[Member]> {
        let id = *self.structs.get(struct_name).with_context(|| format!("struct {struct_name} not in BTF"))?;
        match &self.types[id as usize] {
            Type::Composite { members, union: false, .. } => Ok(members),
            _ => bail!("{struct_name} is not a struct"),
        }
    }

    /// Byte offset of a non-bitfield member, verifying its size.
    /// `size` of None accepts any size of at least `min_size`.
    pub fn field(&self, struct_name: &str, member: &str, size: FieldSize) -> Result<u32> {
        let m = self
            .members(struct_name)?
            .iter()
            .find(|m| m.name == member)
            .with_context(|| format!("{struct_name}.{member} not found"))?;
        ensure!(m.bitfield_size == 0 && m.bit_offset % 8 == 0, "{struct_name}.{member} is a bitfield");
        let actual = self.size_of(m.type_id).with_context(|| format!("{struct_name}.{member} has no size"))?;
        match size {
            FieldSize::Exact(n) => ensure!(
                actual == n,
                "{struct_name}.{member} is {actual} bytes, expected {n}: kernel layout changed"
            ),
            FieldSize::AtLeast(n) => ensure!(
                actual >= n,
                "{struct_name}.{member} is {actual} bytes, need at least {n}"
            ),
        }
        Ok(m.bit_offset / 8)
    }

    #[cfg(test)]
    fn struct_name(&self, id: u32) -> Option<&str> {
        match &self.types[id as usize] {
            Type::Composite { name, .. } => Some(name),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub enum FieldSize {
    Exact(u32),
    AtLeast(u32),
}

const PAGE: &str = "trace_event_raw_mm_filemap_op_page_cache";
const EXEC: &str = "trace_event_raw_sched_process_exec";
const FORK: &str = "trace_event_raw_sched_process_fork";
const RQ: &str = "trace_event_raw_block_rq";
const RQC: &str = "trace_event_raw_block_rq_completion";

/// Resolve every tracepoint field the eBPF programs read.
pub fn resolve_offsets(btf: &Btf) -> Result<Offsets> {
    use FieldSize::{AtLeast, Exact};
    Ok(Offsets {
        valid: 1,
        pc_ino: btf.field(PAGE, "i_ino", Exact(8))?,
        pc_index: btf.field(PAGE, "index", Exact(8))?,
        pc_dev: btf.field(PAGE, "s_dev", Exact(4))?,
        pc_order: btf.field(PAGE, "order", Exact(1))?,
        ex_filename_loc: btf.field(EXEC, "__data_loc_filename", Exact(4))?,
        ex_old_pid: btf.field(EXEC, "old_pid", Exact(4))?,
        fk_parent: btf.field(FORK, "parent_pid", Exact(4))?,
        fk_child: btf.field(FORK, "child_pid", Exact(4))?,
        rq_dev: btf.field(RQ, "dev", Exact(4))?,
        rq_sector: btf.field(RQ, "sector", Exact(8))?,
        rq_nr_sector: btf.field(RQ, "nr_sector", Exact(4))?,
        rq_rwbs: btf.field(RQ, "rwbs", AtLeast(8))?,
        rc_dev: btf.field(RQC, "dev", Exact(4))?,
        rc_sector: btf.field(RQC, "sector", Exact(8))?,
        rc_nr_sector: btf.field(RQC, "nr_sector", Exact(4))?,
        rc_error: btf.field(RQC, "error", Exact(4))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny BTF blob: int (4 bytes), long (8), char[10] array and a struct.
    fn synthetic() -> Vec<u8> {
        let mut strings = b"\0int\0long\0s\0a\0b\0c\0".to_vec();
        let off = |s: &str, strings: &[u8]| -> u32 {
            let needle = [s.as_bytes(), b"\0"].concat();
            strings.windows(needle.len()).position(|w| w == needle.as_slice()).unwrap() as u32
        };
        let (int, long, s, a, b, c) = (
            off("int", &strings),
            off("long", &strings),
            off("s", &strings),
            off("a", &strings),
            off("b", &strings),
            off("c", &strings),
        );
        let mut t = Vec::new();
        let push = |t: &mut Vec<u8>, v: u32| t.extend_from_slice(&v.to_le_bytes());
        // 1: int, 4 bytes
        push(&mut t, int);
        push(&mut t, KIND_INT << 24);
        push(&mut t, 4);
        push(&mut t, 32);
        // 2: long, 8 bytes
        push(&mut t, long);
        push(&mut t, KIND_INT << 24);
        push(&mut t, 8);
        push(&mut t, 64);
        // 3: typedef -> 1
        push(&mut t, 0);
        push(&mut t, KIND_TYPEDEF << 24);
        push(&mut t, 1);
        // 4: char-ish array of 10 x int(1)? use int elem, 10 elems
        push(&mut t, 0);
        push(&mut t, KIND_ARRAY << 24);
        push(&mut t, 0);
        push(&mut t, 1);
        push(&mut t, 1);
        push(&mut t, 10);
        // 5: struct s { typedef a @0; long b @64; int c[10] @128 }
        push(&mut t, s);
        push(&mut t, (KIND_STRUCT << 24) | 3);
        push(&mut t, 56);
        for (n, ty, bits) in [(a, 3, 0), (b, 2, 64), (c, 4, 128)] {
            push(&mut t, n);
            push(&mut t, ty);
            push(&mut t, bits);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.push(1);
        out.push(0);
        push(&mut out, 24);
        push(&mut out, 0);
        push(&mut out, t.len() as u32);
        push(&mut out, t.len() as u32);
        push(&mut out, strings.len() as u32);
        out.extend_from_slice(&t);
        out.append(&mut strings);
        out
    }

    #[test]
    fn parses_synthetic_struct() {
        let btf = Btf::parse(&synthetic()).unwrap();
        assert_eq!(btf.type_count(), 5);
        assert_eq!(btf.struct_name(5), Some("s"));
        assert_eq!(btf.field("s", "a", FieldSize::Exact(4)).unwrap(), 0);
        assert_eq!(btf.field("s", "b", FieldSize::Exact(8)).unwrap(), 8);
        assert_eq!(btf.field("s", "c", FieldSize::AtLeast(8)).unwrap(), 16);
        assert_eq!(btf.size_of(4), Some(40));
    }

    #[test]
    fn size_mismatch_is_an_error() {
        let btf = Btf::parse(&synthetic()).unwrap();
        let err = btf.field("s", "b", FieldSize::Exact(4)).unwrap_err().to_string();
        assert!(err.contains("layout changed"), "{err}");
        assert!(btf.field("s", "zz", FieldSize::Exact(4)).is_err());
        assert!(btf.field("nope", "a", FieldSize::Exact(4)).is_err());
    }

    #[test]
    fn truncated_input_is_rejected() {
        let blob = synthetic();
        for cut in [0, 3, 10, 30, blob.len() - 3] {
            assert!(Btf::parse(&blob[..cut]).is_err(), "cut at {cut}");
        }
    }

    /// Assemble a BTF blob from raw type records and a string table.
    fn blob(types: &[u32], strings: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        for v in types {
            t.extend_from_slice(&v.to_le_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&[1, 0]);
        for v in [24u32, 0, t.len() as u32, t.len() as u32, strings.len() as u32] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&t);
        out.extend_from_slice(strings);
        out
    }

    const INT4: [u32; 4] = [0, KIND_INT << 24, 4, 32];

    /// Regression: an array whose element is itself recursed without bound
    /// (stack overflow, SIGSEGV).
    #[test]
    fn self_referential_array_does_not_recurse() {
        let mut t = vec![0, KIND_ARRAY << 24, 0, 1, 1, 4]; // type 1: array of type 1
        let b = Btf::parse(&blob(&t, b"\0")).unwrap();
        assert_eq!(b.size_of(1), None);
        // two-array cycle plus an alias cycle
        t = vec![0, KIND_ARRAY << 24, 0, 2, 2, 4, 0, KIND_ARRAY << 24, 0, 1, 1, 4, 0, KIND_TYPEDEF << 24, 4, 0, KIND_TYPEDEF << 24, 3];
        let b = Btf::parse(&blob(&t, b"\0")).unwrap();
        for id in 0..8 {
            assert_eq!(b.size_of(id), None, "id {id}");
        }
    }

    /// Regression: u32 `size * nelems` wrapped silently in release builds
    /// (and panicked in debug), yielding a bogus small size.
    #[test]
    fn array_size_overflow_is_none() {
        let mut t = INT4.to_vec();
        t.extend([0, KIND_ARRAY << 24, 0, 1, 1, 0x4000_0000]); // 4 * 2^30 = 2^32
        let b = Btf::parse(&blob(&t, b"\0")).unwrap();
        assert_eq!(b.size_of(2), None);
        let mut t = INT4.to_vec();
        t.extend([0, KIND_ARRAY << 24, 0, 1, 1, 0x3fff_ffff]);
        assert_eq!(Btf::parse(&blob(&t, b"\0")).unwrap().size_of(2), Some(0xffff_fffc));
    }

    /// Regression: vlen = 65535 with no member data must fail cheaply
    /// (capacity is bounded by the bytes that exist) and never panic.
    #[test]
    fn huge_vlen_without_data_is_error() {
        for kind in [KIND_STRUCT, KIND_UNION, KIND_ENUM, KIND_ENUM64, KIND_FUNC_PROTO, KIND_DATASEC] {
            let t = [0, (kind << 24) | 0xffff, 8];
            assert!(Btf::parse(&blob(&t, b"\0")).is_err(), "kind {kind}");
        }
    }

    /// Regression: header offsets near u32::MAX / usize overflow.
    #[test]
    fn hostile_header_offsets_are_errors() {
        let good = synthetic();
        for (field_off, val) in [(4usize, u32::MAX), (8, u32::MAX), (12, u32::MAX), (16, u32::MAX), (20, u32::MAX), (4, 0), (4, 23)] {
            let mut b = good.clone();
            b[field_off..field_off + 4].copy_from_slice(&val.to_le_bytes());
            assert!(Btf::parse(&b).is_err(), "field {field_off} = {val:#x}");
        }
    }

    /// Regression: member names pointing into an unterminated multi-megabyte
    /// string were each copied whole (allocation amplification).
    #[test]
    fn oversized_or_unterminated_names_are_errors() {
        let strings = vec![b'a'; 4 << 20];
        let mut t = vec![0, (KIND_STRUCT << 24) | 2, 8];
        t.extend([0, 0, 0, 0, 0, 32]);
        assert!(Btf::parse(&blob(&t, &strings)).is_err());
        let mut long = vec![0u8];
        long.extend(vec![b'a'; MAX_NAME + 1]);
        long.push(0);
        assert!(Btf::parse(&blob(&[1, (KIND_STRUCT << 24), 8], &long)).is_err());
        let mut ok = vec![0u8];
        ok.extend(vec![b'a'; MAX_NAME]);
        ok.push(0);
        assert!(Btf::parse(&blob(&[1, (KIND_STRUCT << 24), 8], &ok)).is_ok());
    }

    #[test]
    fn dangling_ids_and_names_are_errors_not_panics() {
        // member type id out of range: parse ok, size_of None
        let t = [0, (KIND_STRUCT << 24) | 1, 8, 0, 999, 0];
        let b = Btf::parse(&blob(&t, b"\0")).unwrap();
        assert_eq!(b.size_of(999), None);
        // string offset out of range
        assert!(Btf::parse(&blob(&[500, (KIND_STRUCT << 24), 8], b"\0")).is_err());
        // unknown kind
        assert!(Btf::parse(&blob(&[0, 20 << 24, 0], b"\0")).is_err());
        // int with its extra word missing
        assert!(Btf::parse(&blob(&[0, KIND_INT << 24, 4], b"\0")).is_err());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// Arbitrary bytes after a plausible header never panic.
        #[test]
        fn random_bytes_never_panic(body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400)) {
            let mut b = synthetic();
            b.truncate(24);
            b.extend(body);
            let _ = Btf::parse(&b);
            let _ = Btf::parse(&b[b.len().min(24)..]);
        }

        /// Single-byte mutations of a valid blob never panic, and any blob
        /// that still parses can be walked through size_of/field safely.
        #[test]
        fn mutated_blob_never_panics(pos in 0usize..200, val in proptest::prelude::any::<u8>(), pos2 in 0usize..200, val2 in proptest::prelude::any::<u8>()) {
            let mut b = synthetic();
            let n = b.len();
            b[pos % n] = val;
            b[pos2 % n] = val2;
            if let Ok(btf) = Btf::parse(&b) {
                for id in 0..btf.types.len() as u32 + 2 {
                    let _ = btf.size_of(id);
                }
                let _ = btf.field("s", "a", FieldSize::Exact(4));
                let _ = btf.members("s");
                let _ = resolve_offsets(&btf);
            }
        }
    }

    /// Against the running kernel. Offsets cross-checked by hand with
    /// `bpftool btf dump file /sys/kernel/btf/vmlinux format c` on 7.0.
    #[test]
    fn running_kernel_layout() {
        let Ok(btf) = Btf::from_sys_fs() else {
            eprintln!("no /sys/kernel/btf/vmlinux; skipping");
            return;
        };
        assert!(btf.type_count() > 10_000);
        let o = resolve_offsets(&btf).unwrap();
        // trace_entry is 8 bytes on every kernel since 4.x
        assert_eq!(o.pc_ino, 16);
        assert_eq!(o.pc_dev, 32);
        assert!(o.ex_filename_loc >= 8 && o.fk_parent >= 8);
        assert_eq!(o.rq_dev, 8);
        assert_eq!(o.rq_sector, 16);
        assert!(o.rq_rwbs > o.rq_nr_sector);
    }
}
