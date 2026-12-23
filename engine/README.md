# spindled: eBPF launch tracing and physical-order prefetch for spinning disks

When a desktop app starts on a 5400 rpm laptop drive, time goes on head movement more than on data transfer. A cold Xed launch reads a few megabytes scattered across hundreds of places on the platter, and each seek costs 6–16 ms. `spindled` records exactly which file pages an app pulls from disk while it starts. Before the next launch it reads them back in one ascending sweep across the disk.

Windows Prefetcher/SuperFetch and macOS BootCache do something similar. Linux once had `ureadahead` (boot-only, since abandoned) and `preload` (whole files, Markov guesses). This version is page-precise, works per app, and is built on current kernel interfaces.

## Stack

| Job | Tool | Why |
|---|---|---|
| Kernel instrumentation | eBPF tracepoints, written in Rust with [aya](https://aya-rs.dev) | Runs in the kernel at very low overhead. The kernel's verifier checks the code before it can load. No kernel module, and no C toolchain or libbpf. |
| Portability across kernels | A BPF Type Format (BTF) reader written for this project (`btf.rs`) | Tracepoint field offsets come from `/sys/kernel/btf/vmlinux` at load time and are patched into the object, giving CO-RE-style portability without CO-RE. If a layout changes, loading fails with a clear error instead of reading wrong fields. |
| Daemon and tooling | Rust | Runs as root, so memory safety matters. Single static binary, and no garbage-collector pauses while timing I/O. |
| Logical → physical mapping | `FS_IOC_FIEMAP` | Gives the disk position of every byte of the profile. Never uses `FIEMAP_FLAG_SYNC`, so it never forces writeback. |
| Residency | `cachestat(2)` (Linux 6.5+) | Exact page-cache residency per range. Since 6.14 it only answers for files you own or may write, so prefetch completion uses a blocking read pass instead, which needs no privileges. |
| Cost model | This drive's own seek calibration (`../calibration.json`, fitted from timed reads) | Gap-merge threshold and plan estimates come from measured service times on this WD10SPZX, not datasheet numbers. |
| Benchmarks and statistics | Python | Private Xvfb plus a D-Bus session per run, randomized blocks, paired bootstrap CIs. Python is the better tool for this part. |

## How it works

1. **Trace** (`record`, `learn`; root). Six tracepoints feed one 8 MiB ring buffer:
   - `filemap:mm_filemap_add_to_page_cache`: (inode, page index, folio order, pid). Only pages that really came from storage.
   - `sched:sched_process_exec/fork/exit`: the process tree.
   - `block:block_rq_issue/complete`: sector, size, op, latency, issuing pid. An in-kernel hash pairs issue with completion.

   Its own pid is excluded, so prefetch reads never pollute recordings. Drops are counted per CPU and reported. After recording, inode numbers are resolved to paths with `open_by_handle_at`, using a generation-0 ext4 file handle.
2. **Profile.** Starting from the root exec, page events from the process tree are kept until the tree has been quiet for 2 s, then merged into per-file page ranges in first-touch order. Profiles store paths and logical ranges, never physical addresses, which go stale after defragmentation or package updates.
3. **Learn.** A warm launch reads nothing from disk, so `learn` repeats the cycle evict → record → merge until a round adds under 1% new pages. Files the process tree had mapped or open are sampled from `/proc` and evicted too. That catches libraries that were warm in round one.
4. **Plan.** Live `FIEMAP` maps each range to physical extents. Same-file segments are merged when the on-disk gap is contiguous file data cheaper to read through than to seek over (about 450 KiB on this drive). Everything is then sorted into one ascending sweep. The cost model estimates both orders.
5. **Prefetch** (unprivileged for readable files). Before starting, three checks must pass: IO pressure (PSI) below the limit, MemAvailable at least 4× the plan size, and a size cap. It then sets the I/O priority class (best-effort or idle), skips ranges already resident (checked with `cachestat`), and issues `readahead(2)` in physical order. With `--wait` it times a blocking read of the planned ranges. A completed read cannot guarantee continued residency.

## Commands

```bash
cargo build --release                        # builds the eBPF object and embeds it
./target/release/spindled btf                # offsets resolved from this kernel (no root)
sudo ./target/release/spindled selftest      # end-to-end proof on the real kernel
sudo bench/learn.sh /usr/bin/xed             # learn a profile on a private display
./target/release/spindled plan profiles/xed.json
./target/release/spindled evict profiles/xed.json      # targeted cold cache, no root
./target/release/spindled prefetch profiles/xed.json --wait
sudo ./target/release/spindled record -o t.spt -s 20 -- /usr/bin/xed
./target/release/spindled analyze t.spt      # seekiness, latency percentiles, top readers
python3 -B bench/coldstart.py profiles/xed.json --blocks 8   # the benchmark, no root
```

## Verification

- `cargo test --release`: 69 tests, no root needed. They include hostile-profile overflow tests (page indexes near 2^52, ranges that sum past u64). They include property tests (proptest) for exact range coverage and segment merging, the BTF parser on synthetic and live kernel data, FIEMAP and cachestat on real files on this HDD, a full evict → plan → prefetch → resident round trip, trace-format crash recovery, and a check that the embedded eBPF object contains every program, map and patchable global.
- `selftest` (root): writes a 16 MiB file, evicts it and reads it with a child `cat`. It then checks the following:
  - exec, fork and exit events are attributed correctly
  - at least 95% of the file's pages appear as page-cache events from the right pid
  - none of spindled's own reads are recorded
  - the block reads fall inside the file's FIEMAP extents, with the partition offset applied
  - the inode resolves back to the path
  - no ring-buffer drops

  **Passed on Linux 7.0.0-44 (2026-12-14).**

## Results: Xed cold start (2026-12-14)

Ten randomized blocks with one run of each arm per block, on a private Xvfb display and D-Bus session. Before every trial, the drive's own cache was scrubbed (see below). Time is from launch to first visible window. Raw data: `../results/coldstart-xed.json`.

| Arm | Median | vs cold (paired median, 95% bootstrap CI) | Faster than cold |
|---|---:|---:|---:|
| cold (profile files evicted) | 3,314 ms | | |
| sweep: prefetch in physical order, then launch (time includes the prefetch) | 2,164 ms | **−1,099 ms** (−1,605 to −913) | 10 / 10 |
| overlap: prefetch and launch together, as `serve` does on exec | 2,304 ms | **−1,016 ms** (−1,295 to −891) | 10 / 10 |
| warm (floor) | 730 ms | −2,603 ms | 10 / 10 |

Cold minus warm is about 2.6 s of disk wait. The physical-order sweep removes about 40% of it, even with the prefetch time counted. The whole 19.8 MiB profile reaches the page cache in about 1.07 s (model predicted 1.6 s). Xed then needs about 1.1 s more, for disk reads outside the profile plus normal startup work.

### Five apps (2026-12-14, after the security and performance merge)

Same method: randomized blocks, drive cache scrubbed before every non-warm trial, paired differences with 95% bootstrap CIs. Profiles were learned with `bench/learn_all.sh`. "Share" is the fraction of disk wait (cold − warm) that the sweep removes.

| App | Profile MiB | Cold | Sweep | Sweep vs cold | Overlap vs cold | Warm | Share of disk wait removed | Blocks faster (sweep, overlap) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Xed | 19.5 | 3,314 | 2,164 | **−1,099** (−1,605 to −913) | −1,016 (−1,295 to −891) | 730 | 43% | 10/10, 10/10 |
| MATE Terminal | 5.9 | 1,820 | 1,097 | **−744** (−939 to −602) | −451 (−730 to −366) | 285 | 48% | 8/8, 7/8 |
| Calculator | 11.5 | 2,481 | 1,453 | **−965** (−1,228 to −880) | −938 (−1,235 to −636) | 505 | 49% | 8/8, 8/8 |
| Caja | 15.3 | 3,827 | 2,469 | **−1,440** (−1,535 to −1,173) | −1,244 (−1,509 to −946) | 908 | 49% | 8/8, 8/8 |
| LibreOffice Writer | 137.6 | 9,342 | 7,530 | **−2,075** (−2,930 to −1,090) | −613 (−2,706 to −264) | 2,944 | 32% | 8/8, 7/8 |

All times are medians in ms. Results: `../results/`.

What the data says:
- **The sweep wins for every app, in 42 of 42 blocks.** It removes 32–49% of the time spent waiting on the disk, even with the prefetch time counted.
- **Overlap, as `serve` does it, is nearly as good for small profiles.** For LibreOffice (138 MiB) it falls to −0.6 s: the app's own reads and the prefetch fight over the head. Large apps need prediction, starting the sweep before the user clicks (at login or on idle) rather than at exec. That is the next feature to build.

### The drive-cache trap

Evicting the page cache does not empty the drive's own RAM cache (about 128 MB on the WD10SPZX). Re-reading the 19.8 MiB profile right after it was read takes **48–68 ms from drive RAM, vs about 1,050 ms from the platters.** An earlier run of this benchmark without a scrub showed a "cold" launch faster than a prefetched one. `coldstart.py` now does 384 random 1 MiB `O_DIRECT` reads of an unrelated file before every non-warm trial. Treat any HDD "cold cache" result that only drops the page cache with suspicion.

## Security model

- **Root writes as the invoking user.** Root-run commands create user-named outputs (traces, profiles) under the sudo user's filesystem identity (fsuid/fsgid), so a symlink can't turn them into writes to root-owned files. Scratch directories are `mkdtemp` 0700.
- **Launched apps never run as root.** They get supplementary groups from passwd, and the id drop is verified (`setuid(0)` must fail afterwards). BPF file descriptors are close-on-exec, the memlock limit is restored, and `LD_*` and `SUDO_*` variables are scrubbed.
- **`serve` trusts only root-owned profiles by default.** The profiles directory chain must also be root-only. `--allow-user-profiles` (used by `bench/serve_test.sh`) still prefetches only world-readable regular files. Profiles are capped (4 MiB of JSON, 4096 files, 512 MiB per plan). Files are opened `O_NOFOLLOW|O_NONBLOCK`, so a FIFO can't hang the daemon.
- **Trace footers list only paths the invoker could `lstat`.** A sudo trace doesn't leak other users' file names.
- **The kernel's in-flight request table is an LRU hash.** Requests that never complete age out instead of silently disabling block tracing.
- **`packaging/spindled.service`** runs with a five-capability bounding set and a syscall allow-list. It has no network, private devices, and a read-only system. `systemd-analyze security --offline` gives exposure 1.7.
- **Fuzzing:** the BTF and trace parsers ran about 4.8 M libFuzzer executions under AddressSanitizer with overflow checks on (`fuzz/`). The run found recursion, overflow and allocation bugs, all fixed, with regression tests. Proptest covers the same parsers in the normal test run.

## Limits, stated plainly

- Pages a launch never reads from disk are invisible to tracing. `learn` works around this by evicting and sampling. `--drop-caches` gives a complete capture at the cost of cooling the whole machine.
- `evict` drops whole files, because ext4 now uses large folios and a partial-range `POSIX_FADV_DONTNEED` skips any folio that crosses the range boundary. Pages mapped by running processes stay resident.
- Block-request pids are whoever dispatched the request, which is sometimes a kworker. Page-cache events are attributed reliably.
- `readahead(2)` silently caps each call at max(read_ahead_kb, max_sectors_kb), so segments are issued in 2 MiB chunks. A regression test covers a 12 MiB range.
- Prefetch competes with everything else for memory. Admission refuses when memory is short, and the default cap is 512 MiB.


## Validation before a new run

From the engine directory, run `target/release/spindled --json plan profiles/xed.json`.
The planner reads metadata and extent maps. It reports missing or unmappable files,
changed inode numbers, and files whose recorded pages extend past EOF. A changed
inode can reflect a routine settings save. In-place writes of the same size can
escape detection. Check changes to executables and libraries before relearning.

The daemon checks available memory and I/O pressure before issuing reads.
It skips a busy launch immediately at more than 10% PSI some avg10 or when PSI
is unavailable. The ordinary CLI can wait and rechecks memory while waiting.
The benchmark uses its own quiet gate and explicitly forces prefetch.

The benchmark snapshots the profile in a temporary directory. Older traces
could include directories, including the LibreOffice autocorr directory.
The benchmark lists these in `excluded_directories`. Missing or unmappable
files still stop the run. A new trace leaves nonregular files unresolved.

Check `skipped` before interpreting results. Failed eviction, incomplete sweep,
failed overlap, and missed windows do not contribute timings. The arm median
uses all successful trials for that arm. Paired differences use only blocks
with both that arm and cold. Confidence intervals require at least three
pairs. If every trial is skipped the tool saves the diagnostic report and
exits unsuccessfully. A visible window does not establish input readiness.

The December 14 offline review replayed all five saved summaries and verified
each original field. It also planned all five temporary profiles without
launching apps or changing the recorded files. The next validation is a
quiet, isolated launch run with a separate input-readiness measurement.
