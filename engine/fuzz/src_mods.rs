// Shared by every target via `include!`: compiles the parser modules of the
// spindled binary crate directly from source (paths resolve from the including
// file's directory + the include path, hence one `..`).
#[allow(dead_code, unused_imports)]
#[path = "../spindled/src/sys.rs"]
mod sys;
#[allow(dead_code, unused_imports)]
#[path = "../spindled/src/trace.rs"]
mod trace;
#[allow(dead_code, unused_imports)]
#[path = "../spindled/src/btf.rs"]
mod btf;
