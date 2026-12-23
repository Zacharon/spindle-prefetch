//! spindled: eBPF launch tracer and physical-order prefetcher for spinning
//! disks. See ../README.md.

mod analyze;
#[cfg(test)]
mod hostile_tests;
mod btf;
mod learn;
mod plan;
mod prefetch;
mod profile;
mod record;
mod selftest;
mod serve;
mod sys;
mod trace;

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show tracepoint field offsets resolved from the running kernel's BTF.
    Btf,
    /// Record page-cache, block and process events (root).
    Record {
        #[arg(short, long)]
        out: PathBuf,
        /// Stop after this many seconds.
        #[arg(short, long, default_value_t = 20.0)]
        seconds: f64,
        /// Filesystem to watch (any path on it).
        #[arg(long, default_value = "/")]
        fs: PathBuf,
        /// SIGTERM the launched command when recording stops.
        #[arg(long)]
        kill: bool,
        /// Extra environment for the launched command (KEY=VALUE).
        #[arg(long = "env", value_parser = parse_env)]
        env: Vec<(String, String)>,
        /// Command to start (as the sudo user) once probes are attached.
        #[arg(last = true)]
        launch: Vec<String>,
    },
    /// Learn a launch profile over several evict-record rounds (root).
    Learn {
        #[arg(short, long)]
        out: PathBuf,
        /// Name stored in the profile (default: the command's basename).
        #[arg(long)]
        app: Option<String>,
        #[arg(long, default_value_t = 4)]
        rounds: u32,
        /// Seconds to record each launch before closing the app.
        #[arg(short, long, default_value_t = 12.0)]
        seconds: f64,
        #[arg(long, default_value = "/")]
        fs: PathBuf,
        #[arg(long = "env", value_parser = parse_env)]
        env: Vec<(String, String)>,
        /// Keep each round's trace in this directory.
        #[arg(long)]
        keep_traces: Option<PathBuf>,
        /// Drop the whole page cache before round 1 (complete capture, but
        /// every other program on the machine starts cold too).
        #[arg(long)]
        drop_caches: bool,
        #[arg(last = true, required = true)]
        launch: Vec<String>,
    },
    /// Summarise a trace.
    Analyze { trace: PathBuf },
    /// Build a launch profile from a trace.
    Profile {
        trace: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// Root process by executable name (default: the launched command).
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 30_000.0)]
        max_window_ms: f64,
        #[arg(long, default_value_t = 2_000.0)]
        idle_ms: f64,
    },
    /// Map a profile onto the disk and show the physical sweep plan.
    Plan {
        profile: PathBuf,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// Prefetch a profile's pages in physical order.
    Prefetch {
        profile: PathBuf,
        #[command(flatten)]
        model: ModelArgs,
        #[arg(long, value_enum, default_value = "be")]
        ioprio: sys::IoClass,
        /// Wait until every page is resident and report the time.
        #[arg(long)]
        wait: bool,
        /// Start only while IO pressure (PSI some avg10, %) is at most this.
        #[arg(long, default_value_t = 10.0)]
        max_io_pressure: f64,
        #[arg(long, default_value_t = 512)]
        max_mib: u64,
        /// Skip admission control (benchmarks only).
        #[arg(long)]
        force: bool,
    },
    /// Drop a profile's pages from the page cache (for cold-start tests).
    Evict { profile: PathBuf },
    /// Page-cache residency of a profile.
    Residency {
        profile: PathBuf,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// End-to-end check of the kernel probes (root).
    Selftest,
    /// Daemon: prefetch a profile whenever its app is exec'd (root).
    Serve {
        /// Directory of profile JSON files (reloaded when it changes).
        #[arg(long)]
        profiles: PathBuf,
        #[command(flatten)]
        model: ModelArgs,
        #[arg(long, value_enum, default_value = "be")]
        ioprio: sys::IoClass,
        /// Skip prefetching when at least this fraction is already cached.
        #[arg(long, default_value_t = 0.9)]
        warm_fraction: f64,
        #[arg(long, default_value_t = 30)]
        cooldown_s: u64,
        /// Trust profiles not owned by root (development and tests only).
        #[arg(long)]
        allow_user_profiles: bool,
    },
}

#[derive(clap::Args)]
struct ModelArgs {
    /// Seek calibration file (default: ../calibration.json if present).
    #[arg(long)]
    calibration: Option<PathBuf>,
    /// Sequential media rate in MB/s for the cost model.
    #[arg(long, default_value_t = 80.0)]
    mbps: f64,
}

impl ModelArgs {
    fn model(&self) -> Result<plan::CostModel> {
        let rate = self.mbps * 1000.0;
        let path = self.calibration.clone().or_else(|| {
            // As root, never pick up a cost model from a user-writable tree
            // next to the binary; root must name it explicitly.
            if unsafe { libc::geteuid() } == 0 {
                return None;
            }
            let exe = std::env::current_exe().ok()?;
            exe.ancestors()
                .map(|a| a.join("calibration.json"))
                .find(|p| p.exists())
        });
        match path {
            Some(p) => plan::CostModel::from_calibration(&p, rate),
            None => {
                let mut m = plan::CostModel::default_hdd();
                m.bytes_per_ms = rate;
                Ok(m)
            }
        }
    }
}

fn parse_env(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected KEY=VALUE, got {s}"))
}

fn load_profile(p: &PathBuf) -> Result<profile::Profile> {
    serde_json::from_slice(&std::fs::read(p).with_context(|| format!("reading {}", p.display()))?)
        .context("profile JSON")
}

fn print<T: serde::Serialize>(json: bool, v: &T, human: impl FnOnce()) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(v)?);
    } else {
        human();
    }
    Ok(())
}

fn mib(b: u64) -> f64 {
    b as f64 / (1 << 20) as f64
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let json = cli.json;
    match cli.cmd {
        Cmd::Btf => {
            let b = btf::Btf::from_sys_fs()?;
            let o = btf::resolve_offsets(&b)?;
            let j = trace::OffsetsJson::from(&o);
            print(json, &j, || {
                println!("{} BTF types; tracepoint fields resolved:", b.type_count());
                for (k, v) in &j.0 {
                    println!("  {k:<16} {v:>3}");
                }
            })?;
        }
        Cmd::Learn { out, app, rounds, seconds, fs, env, keep_traces, drop_caches, launch } => {
            let app = app.unwrap_or_else(|| {
                launch[0].rsplit('/').next().unwrap_or(&launch[0]).to_string()
            });
            let (p, r) = learn::learn(&learn::LearnOptions {
                out: out.clone(),
                fs_path: fs,
                rounds,
                seconds,
                env,
                launch,
                app,
                keep_traces,
                drop_caches,
            })?;
            print(json, &r, || {
                println!(
                    "{}: {} files, {:.1} MiB after {} rounds",
                    out.display(),
                    p.files.len(),
                    mib(p.total_pages.saturating_mul(4096)),
                    r.len()
                );
                for (path, pages) in profile::top_files(&p, 10) {
                    println!("  {:>7.2} MiB  {path}", mib(pages.saturating_mul(4096)));
                }
            })?;
        }
        Cmd::Record { out, seconds, fs, kill, env, launch } => {
            let opts = record::RecordOptions {
                out,
                fs_path: fs,
                seconds,
                launch,
                kill_after: kill,
                flags: record::DEFAULT_FLAGS,
                env,
            };
            let (out, counts, foot) = record::record(&opts)?;
            print(json, &counts, || {
                println!(
                    "{}: {} events ({} page, {} block), {} dropped, {} paths",
                    out.display(),
                    counts.events,
                    counts.pages,
                    counts.bios,
                    foot.ring_full,
                    foot.paths.len()
                );
            })?;
        }
        Cmd::Analyze { trace } => {
            let t = trace::Trace::open(&trace)?;
            let s = analyze::summarize(&t);
            print(json, &s, || {
                let b = &s.bio;
                println!("{:.1} s, {} events, {} lost", s.seconds, s.events, s.ring_full);
                println!(
                    "page cache: {:.1} MiB read into cache ({} insertions)",
                    mib(s.page_bytes),
                    s.page_events
                );
                println!(
                    "disk: {} reads / {:.1} MiB, {} writes / {:.1} MiB",
                    b.reads,
                    mib(b.read_bytes),
                    b.writes,
                    mib(b.write_bytes)
                );
                println!(
                    "      {:.0}% sequential reads, head travel {:.1} GiB, {} seeks > 1 GiB",
                    100.0 * b.sequential_reads as f64 / b.reads.max(1) as f64,
                    b.travel_gib,
                    b.long_seeks_over_1gib
                );
                println!(
                    "      read latency p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms; busy {:.0} ms",
                    b.read_latency_ms_p50, b.read_latency_ms_p95, b.read_latency_ms_p99, b.read_busy_ms
                );
                println!("top readers:");
                for (n, by) in &s.top_readers {
                    println!("  {:>8.1} MiB  {n}", mib(*by));
                }
                println!("top files:");
                for (n, by) in &s.top_files {
                    println!("  {:>8.1} MiB  {n}", mib(*by));
                }
            })?;
        }
        Cmd::Profile { trace, out, app, pid, max_window_ms, idle_ms } => {
            let t = trace::Trace::open(&trace)?;
            let (root, ts) = profile::find_root(&t, app.as_deref(), pid)?;
            let name = app
                .or_else(|| t.launched().and_then(|l| l.argv.first().cloned()))
                .unwrap_or_else(|| format!("pid-{root}"));
            let p = profile::build(&t, &name, root, ts, &profile::Options { max_window_ms, idle_ms });
            let bytes = serde_json::to_vec_pretty(&p)?;
            // Write with the invoker's file permissions so a sudo run cannot
            // be pointed at a symlink to a root-owned file.
            record::as_invoker_fs(|| Ok(std::fs::write(&out, &bytes)?))?;
            record::chown_to_invoker(&out);
            print(json, &p, || {
                println!(
                    "{}: {} files, {:.1} MiB over {:.0} ms ({} pages unresolved)",
                    out.display(),
                    p.files.len(),
                    mib(p.total_pages.saturating_mul(4096)),
                    p.window_ms,
                    p.unresolved_pages
                );
                for (path, pages) in profile::top_files(&p, 10) {
                    println!("  {:>7.2} MiB  {path}", mib(pages.saturating_mul(4096)));
                }
            })?;
        }
        Cmd::Plan { profile, model } => {
            let p = load_profile(&profile)?;
            let m = model.model()?;
            let plan = plan::build(&p, &m)?;
            print(json, &plan.stats, || {
                let s = &plan.stats;
                println!(
                    "{} files ({} missing), {:.1} MiB wanted, {:.1} MiB read, {:.1} MiB needs no I/O",
                    s.files,
                    s.missing_files,
                    mib(s.wanted_bytes),
                    mib(s.read_bytes),
                    mib(s.no_io_bytes)
                );
                if s.changed_inodes != 0 || s.shortened_files != 0 {
                    println!("profile drift: {} changed inodes, {} files with pages past EOF", s.changed_inodes, s.shortened_files);
                }
                println!(
                    "{} segments → {} after merging gaps ≤ {} KiB",
                    s.segments_before_merge,
                    s.segments,
                    s.merge_gap_bytes >> 10
                );
                println!(
                    "modelled: first-touch order {:.0} ms ({} seeks) → physical sweep {:.0} ms ({} seeks)",
                    s.est_profile_order_ms, s.est_profile_order_seeks, s.est_planned_ms, s.est_planned_seeks
                );
            })?;
        }
        Cmd::Prefetch { profile, model, ioprio, wait, max_io_pressure, max_mib, force } => {
            let p = load_profile(&profile)?;
            let plan = plan::build(&p, &model.model()?)?;
            let adm = prefetch::Admission { max_io_pressure, max_bytes: max_mib << 20, ..Default::default() };
            let psi = if force {
                // --force skips the pressure and memory waits, never the size cap.
                prefetch::check_cap(plan.stats.read_bytes, adm.max_bytes)?;
                sys::io_pressure_avg10().unwrap_or(0.0)
            } else {
                prefetch::admit(&plan, &adm)?
            };
            let r = prefetch::run(&plan, ioprio, wait.then_some(Duration::from_secs(120)), psi)?;
            print(json, &r, || {
                println!(
                    "{} segments, {} already resident, issued {:.1} MiB in {:.0} ms",
                    r.segments,
                    r.skipped_resident,
                    mib(r.issued_bytes),
                    r.issue_ms
                );
                println!(
                    "resident {} → {} of {} pages (residency unknown for {} segments){}",
                    r.resident_before_pages,
                    r.resident_after_pages,
                    r.wanted_pages,
                    r.residency_unknown,
                    match r.warm_ms {
                        Some(w) => format!(", read completed after {w:.0} ms"),
                        None if wait => format!(", incomplete ({} errors)", r.errors),
                        None => format!(", {} errors", r.errors),
                    }
                );
            })?;
        }
        Cmd::Evict { profile } => {
            let p = load_profile(&profile)?;
            let r = prefetch::evict(&p);
            print(json, &r, || {
                println!(
                    "{} files: resident {} → {} pages ({} errors)",
                    r.files, r.resident_before_pages, r.resident_after_pages, r.errors
                );
            })?;
        }
        Cmd::Residency { profile, model } => {
            let p = load_profile(&profile)?;
            let plan = plan::build(&p, &model.model()?)?;
            let (cs, unknown) = prefetch::residency(&plan);
            let pages = plan.pages();
            let v = serde_json::json!({
                "resident_pages": cs.nr_cache, "planned_pages": pages,
                "recently_evicted": cs.nr_recently_evicted, "unknown_segments": unknown,
            });
            print(json, &v, || {
                println!(
                    "{} of {} planned pages resident ({} recently evicted)",
                    cs.nr_cache, pages, cs.nr_recently_evicted
                );
                if unknown > 0 {
                    println!(
                        "{unknown} of {} segments unknown: cachestat only reports files you own (Linux 6.14+); run as root for a full answer",
                        plan.segments.len()
                    );
                }
            })?;
        }
        Cmd::Serve { profiles, model, ioprio, warm_fraction, cooldown_s, allow_user_profiles } => {
            record::require_root("serve")?;
            serve::serve_with(serve::ServeOptions {
                profiles,
                model: model.model()?,
                ioprio,
                warm_fraction,
                cooldown: Duration::from_secs(cooldown_s),
                replan: Duration::from_secs(600),
            }, serve::ProfilePolicy { allow_user_profiles })?;
        }
        Cmd::Selftest => {
            let checks = selftest::run()?;
            let ok = checks.iter().all(|c| c.ok);
            let v: Vec<_> = checks
                .iter()
                .map(|c| serde_json::json!({"check": c.name, "ok": c.ok, "detail": c.detail}))
                .collect();
            print(json, &v, || {
                for c in &checks {
                    println!("{} {:<40} {}", if c.ok { "PASS" } else { "FAIL" }, c.name, c.detail);
                }
            })?;
            if !ok {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}
