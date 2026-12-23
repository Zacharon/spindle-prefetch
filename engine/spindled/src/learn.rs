//! Learning a launch profile (root).
//!
//! Page-cache insertion tracing only sees pages that actually came from disk,
//! so a launch with a warm cache teaches nothing. `learn` therefore iterates:
//! evict everything the app is known to touch, record a launch, merge, and
//! repeat until a round adds under 1% new pages. "Known to touch" grows from
//! two sources: pages seen in earlier traces, and files the process tree
//! had mapped or open (sampled from /proc while it runs), which catches
//! libraries and caches that happened to be warm in round one.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{
    profile::{self, Profile},
    record::{self, DEFAULT_FLAGS, Recorder, mono_ns, stop_requested},
    sys,
    trace::{Launched, Trace},
};

pub struct LearnOptions {
    pub out: PathBuf,
    pub fs_path: PathBuf,
    pub rounds: u32,
    pub seconds: f64,
    pub env: Vec<(String, String)>,
    pub launch: Vec<String>,
    pub app: String,
    pub keep_traces: Option<PathBuf>,
    pub drop_caches: bool,
}

#[derive(Serialize, Debug)]
pub struct Round {
    pub round: u32,
    pub evicted_files: usize,
    pub trace_pages: u64,
    pub profile_pages: u64,
    pub new_pages: u64,
    pub sampled_files: usize,
    pub lost_events: u64,
}

/// Bounds on what an unprivileged process tree can make root track.
const MAX_TREE_PIDS: usize = 4096;
const MAX_SAMPLED_FILES: usize = 100_000;

/// Every pid in the tree rooted at `root`, via /proc/<pid>/task/*/children.
fn tree(root: u32) -> Vec<u32> {
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() && out.len() < MAX_TREE_PIDS {
        let pid = out[i];
        if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for t in tasks.flatten() {
                if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
                    out.extend(s.split_whitespace().filter_map(|c| c.parse::<u32>().ok()));
                }
            }
        }
        i += 1;
    }
    out
}

/// Regular files a process has mapped or open on the watched filesystem.
fn touched_files(pid: u32, fs_dev: u64, into: &mut BTreeSet<PathBuf>) {
    use std::os::unix::fs::MetadataExt;
    let mut consider = |p: PathBuf| {
        if p.as_os_str().to_string_lossy().ends_with(" (deleted)") {
            return;
        }
        if into.len() >= MAX_SAMPLED_FILES {
            return;
        }
        if let Ok(m) = std::fs::metadata(&p) {
            if m.is_file() && m.dev() == fs_dev {
                into.insert(p);
            }
        }
    };
    if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
        for line in maps.lines() {
            if let Some(i) = line.find(" /") {
                consider(PathBuf::from(&line[i + 1..]));
            }
        }
    }
    if let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                if target.is_absolute() {
                    consider(target);
                }
            }
        }
    }
}

fn evict_paths(paths: &BTreeSet<PathBuf>) -> usize {
    use std::os::fd::AsRawFd;
    let mut n = 0;
    for p in paths {
        if let Ok(f) = sys::open_quiet(p) {
            if sys::fadvise_dontneed(f.as_raw_fd(), 0, 0).is_ok() {
                n += 1;
            }
        }
    }
    n
}

pub fn learn(o: &LearnOptions) -> Result<(Profile, Vec<Round>)> {
    use std::os::unix::fs::MetadataExt;
    record::install_signal_handlers();
    let fs_dev = std::fs::metadata(&o.fs_path)?.dev();
    // Default scratch: a fresh mkdtemp(0700) directory only root can enter,
    // removed on drop. A user-chosen --keep-traces directory is created and
    // written with the invoker's filesystem identity instead, so a symlink or
    // directory the invoker controls cannot steer root's writes.
    let private = match &o.keep_traces {
        Some(_) => None,
        None => Some(sys::PrivateDir::new("spindled-learn")?),
    };
    let scratch = match (&o.keep_traces, &private) {
        (Some(d), _) => d.clone(),
        (None, Some(p)) => p.path().to_path_buf(),
        (None, None) => unreachable!(),
    };
    let user_scratch = private.is_none();
    if user_scratch {
        record::as_invoker_fs(|| Ok(std::fs::create_dir_all(&scratch)?))?;
    }
    let mut merged: Option<Profile> = None;
    let mut sampled: BTreeSet<PathBuf> = BTreeSet::new();
    let mut rounds = Vec::new();

    for round in 1..=o.rounds {
        if stop_requested() {
            break;
        }
        // Make everything we know about cold again.
        let mut evict_set = sampled.clone();
        if let Some(p) = &merged {
            evict_set.extend(p.files.iter().map(|f| PathBuf::from(&f.path)));
        }
        let evicted = evict_paths(&evict_set);
        if round == 1 && o.drop_caches {
            std::fs::write("/proc/sys/vm/drop_caches", "1").context("drop_caches")?;
        }

        // `app` is free text from the command line; keep it a single path
        // component so it cannot steer root's file creation out of scratch.
        let safe_app: String = o.app.chars().map(|c| if c == '/' || c == '\0' { '_' } else { c }).collect();
        let trace_path = scratch.join(format!("{safe_app}-round{round}.spt"));
        let mut rec = if user_scratch {
            Recorder::start(&trace_path, &o.fs_path, DEFAULT_FLAGS)?
        } else {
            Recorder::start_private(&trace_path, &o.fs_path, DEFAULT_FLAGS)?
        };
        rec.drain(Duration::from_millis(50))?;
        let ts = mono_ns();
        let mut child = record::spawn_as_invoker(&o.launch, &o.env)?;
        let launched = Launched { argv: o.launch.clone(), pid: child.id(), mono_ns: ts };
        let start = Instant::now();
        let mut next_sample = Instant::now();
        let before = sampled.len();
        while start.elapsed().as_secs_f64() < o.seconds && !stop_requested() {
            rec.drain(Duration::from_millis(50))?;
            if Instant::now() >= next_sample {
                for pid in tree(child.id()) {
                    touched_files(pid, fs_dev, &mut sampled);
                }
                next_sample = Instant::now() + Duration::from_millis(250);
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                // App exited on its own (single-instance handoff, crash):
                // keep draining briefly for its last reads.
                for _ in 0..10 {
                    rec.drain(Duration::from_millis(50))?;
                }
                break;
            }
        }
        record::terminate(&mut child);
        let (_, counts, footer) = rec.finish(Some(launched.clone()))?;
        let trace = if user_scratch {
            record::as_invoker_fs(|| Trace::open(&trace_path))?
        } else {
            Trace::open(&trace_path)?
        };
        let p = profile::build(&trace, &o.app, launched.pid, ts, &profile::Options::default());
        let prev = merged.as_ref().map(|m| m.total_pages).unwrap_or(0);
        let next = match &merged {
            Some(m) => profile::union(m, &p),
            None => p,
        };
        let new_pages = next.total_pages.saturating_sub(prev);
        rounds.push(Round {
            round,
            evicted_files: evicted,
            trace_pages: counts.pages,
            profile_pages: next.total_pages,
            new_pages,
            sampled_files: sampled.len() - before,
            lost_events: footer.ring_full,
        });
        eprintln!(
            "round {round}: evicted {evicted} files, profile {} pages (+{new_pages}), {} files sampled",
            next.total_pages,
            sampled.len()
        );
        let converged = round > 1 && new_pages * 100 < next.total_pages.max(1);
        merged = Some(next);
        if !user_scratch {
            let _ = std::fs::remove_file(&trace_path);
        }
        if converged {
            break;
        }
    }
    drop(private);
    let profile = merged.context("no rounds completed")?;
    let json = serde_json::to_vec_pretty(&profile)?;
    // Created as the invoker (never follows a symlink root alone could write).
    record::as_invoker_fs(|| Ok(std::fs::write(&o.out, &json)?))?;
    Ok((profile, rounds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_includes_self_and_children() {
        let mut c = std::process::Command::new("sleep").arg("2").spawn().unwrap();
        let t = tree(std::process::id());
        assert!(t.contains(&std::process::id()));
        assert!(t.contains(&c.id()), "{t:?}");
        c.kill().unwrap();
        c.wait().unwrap();
    }

    #[test]
    fn touched_files_sees_own_mapped_binary() {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe().unwrap();
        let dev = std::fs::metadata(&exe).unwrap().dev();
        let mut set = BTreeSet::new();
        touched_files(std::process::id(), dev, &mut set);
        assert!(set.contains(&exe), "{set:?}");
    }
}
