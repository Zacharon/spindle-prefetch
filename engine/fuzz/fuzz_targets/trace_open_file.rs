#![no_main]
include!("../src_mods.rs");
use libfuzzer_sys::fuzz_target;

// Exercises the public `Trace::open(&Path)` path through a real file.
fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir();
    let p = dir.join(format!("spindled-fuzz-{}.spt", std::process::id()));
    if std::fs::write(&p, data).is_ok() {
        let _ = trace::Trace::open(&p);
    }
});
