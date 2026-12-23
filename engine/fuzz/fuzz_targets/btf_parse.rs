#![no_main]
include!("../src_mods.rs");
use libfuzzer_sys::fuzz_target;

// Parse arbitrary bytes; if they parse, exercise every accessor too.
fuzz_target!(|data: &[u8]| {
    if let Ok(b) = btf::Btf::parse(data) {
        let n = (b.type_count() as u32).min(4096);
        for id in 0..=n + 1 {
            let _ = b.size_of(id);
        }
        let _ = btf::resolve_offsets(&b);
    }
});
