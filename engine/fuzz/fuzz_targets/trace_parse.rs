#![no_main]
include!("../src_mods.rs");
use libfuzzer_sys::fuzz_target;

// In-memory parse. Prefixing the real magic lets the fuzzer reach the
// length/footer logic quickly; raw input is tried too.
fuzz_target!(|data: &[u8]| {
    let _ = trace::Trace::parse(data);
    let mut v = b"SPNDTRC1".to_vec();
    v.extend_from_slice(data);
    let _ = trace::Trace::parse(&v);
});
