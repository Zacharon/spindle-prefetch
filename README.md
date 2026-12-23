# Spindle: apps open faster on a slow hard drive

On an old laptop hard drive, most of an app's opening time is spent waiting while the drive's arm moves between hundreds of small pieces of files. Spindle records which pieces an app needs, then reads them in the order they sit on the disk, so the arm makes one sweep instead of jumping back and forth.

**Result: five apps opened 0.7 to 2.1 seconds sooner, and faster in all 42 test rounds.** The time Spindle spends reading ahead is included.

![Before and after times for five apps](docs/five-apps.svg)

| App | Before | With Spindle | Typical time saved | Faster in |
|---|---:|---:|---:|---:|
| Text editor (Xed) | 3.3 s | 2.2 s | 1.1 s | 10 of 10 |
| Terminal | 1.8 s | 1.1 s | 0.7 s | 8 of 8 |
| Calculator | 2.5 s | 1.5 s | 1.0 s | 8 of 8 |
| File manager (Caja) | 3.8 s | 2.5 s | 1.4 s | 8 of 8 |
| LibreOffice Writer | 9.3 s | 7.5 s | 2.1 s | 8 of 8 |

Before and after are medians. Time saved is the median difference within each round, so it can differ slightly from subtracting the two columns.

## How it was tested

- Each round opened the app four ways in random order, on a private screen, and timed how long the first window took to appear.
- "Before" means the app's files were cleared from memory first, like opening it for the first time in a while.
- The raw timings are in [`results/`](results/).

**The mistake that nearly fooled the test.** Clearing the computer's memory isn't enough, because the drive has its own memory. An early run showed a "cold" launch beating a prepared one for that reason. The benchmark now fills the drive's memory with unrelated data before every cold launch.

## What it doesn't show

- It was measured on one laptop with one 5400 rpm hard drive. Results elsewhere will differ, and an SSD has no arm to move, so don't expect a gain there.
- The test stops when a window appears, which isn't the same as the app being ready to use.
- An app you opened recently is already in memory, so Spindle has nothing to add.
- An app has to be recorded once, with admin rights, before Spindle can help it.

## How it works

1. **Record.** Small eBPF programs in the Linux kernel note exactly which file pages an app reads from disk while it starts.
2. **Plan.** Spindle asks the file system where each page sits on the disk and sorts them into one pass.
3. **Read ahead.** It reads those pages just before launch, but only if the disk isn't busy and there's enough free memory.

It's written in Rust. The [technical notes](engine/README.md) cover the design, the security limits and every number above.

## Try it

You need Linux on a hard drive, a recent kernel (tested on 7.0), Rust, `xvfb` and Python's `Xlib`.

```bash
cd engine
cargo build --release
sudo ./target/release/spindled selftest      # checks that recording works on your kernel
sudo bench/learn.sh /usr/bin/xed             # record one app
python3 -B bench/coldstart.py profiles/xed.json --blocks 8   # run the test, no admin rights
```

## Who made this

AI coding agents (Claude Code and Codex) wrote the code and these documents. Zachary Hatch chose the problem, set the requirements and approved what was kept.

Licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), whichever you prefer.
