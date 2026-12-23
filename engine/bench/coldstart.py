#!/usr/bin/env python3
"""Cold-start benchmark for spindled profiles. No root needed.

    python3 -B engine/bench/coldstart.py engine/profiles/xed.json --blocks 8

Each block runs every arm once, in a seeded random order, on a private Xvfb
display with its own session bus:

  cold      evict the profile's files, launch, time to first visible window
  sweep     evict, prefetch in physical order and wait, then launch
            (time counts both: the cost of prefetching on demand)
  overlap   evict, start the prefetch and the app together; what an
            exec-triggered daemon would do
  warm      launch with everything cached: the floor

The comparison that matters is paired, within block: arm minus cold. The
summary reports medians and percentile-bootstrap 95% CIs of those paired
differences. "Cold" means cold for the profiled files only; anything the
app reads outside its profile is equally warm or cold in every arm.
"""
import argparse, json, os, random, statistics, subprocess, sys, time
from pathlib import Path
from tempfile import TemporaryDirectory

ENGINE = Path(__file__).resolve().parent.parent
SPINDLE = ENGINE.parent
BIN = ENGINE / 'target/release/spindled'
STAGE = Path(os.environ.get('XVFB_BIN', '/usr/bin'))  # where xvfb-run lives
ARMS = ('cold', 'sweep', 'overlap', 'warm')
TIMEOUT = 25.0
SCRUB = Path.home() / '.cache/spindled-bench/drive-cache-scrub'
SCRUB_MB = 384


def scrub_drive_cache(seed):
    """Push recently read data out of the drive's own RAM cache.

    Evicting the page cache does not touch the ~128 MB cache on the drive,
    so a "cold" launch right after a prefetch arm would be served from
    drive RAM with no seeks. Random 1 MiB O_DIRECT reads across an
    unrelated file 3x that size fill every cache segment with other data.
    """
    import mmap
    if not SCRUB.exists() or SCRUB.stat().st_size != SCRUB_MB << 20:
        SCRUB.parent.mkdir(parents=True, exist_ok=True)
        with SCRUB.open('wb') as f:
            block = os.urandom(1 << 20)
            for _ in range(SCRUB_MB):
                f.write(block)
            f.flush()
            os.fsync(f.fileno())
    buf = mmap.mmap(-1, 1 << 20)
    fd = os.open(SCRUB, os.O_RDONLY | os.O_DIRECT)
    try:
        chunks = list(range(SCRUB_MB))
        random.Random(seed).shuffle(chunks)
        for c in chunks:
            if os.preadv(fd, [buf], c << 20) != len(buf):
                raise RuntimeError('short drive-cache scrub read')
    finally:
        os.close(fd)
        buf.close()


def psi_io():
    for line in Path('/proc/pressure/io').read_text().splitlines():
        if line.startswith('some '):
            return float(line.split()[1].split('=')[1])
    raise RuntimeError("missing IO pressure data")


def disk_stat(disk):
    f = Path(f'/sys/block/{disk}/stat').read_text().split()
    return {'read_ios': int(f[0]), 'read_sectors': int(f[2]), 'read_ms': int(f[3]),
            'inflight': int(f[8]), 'io_ms': int(f[9])}


def quiet(disk, max_psi, timeout=90.0):
    """Wait for the disk to settle so arms do not inherit each other's I/O."""
    end = time.monotonic() + timeout
    calm = 0
    while time.monotonic() < end:
        s1 = disk_stat(disk)
        time.sleep(0.5)
        s2 = disk_stat(disk)
        busy = s2['io_ms'] - s1['io_ms']
        calm = calm + 1 if busy < 100 and psi_io() <= max_psi else 0
        if calm >= 3:
            return True
    return False


def spindled(*args):
    out = subprocess.run([str(BIN), '--json', *args], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def tree(pid):
    """pid and all its descendants (wrappers like soffice fork the real app)."""
    out, i = [pid], 0
    while i < len(out):
        for task in Path(f'/proc/{out[i]}/task').glob('*'):
            try:
                out += [int(c) for c in (task / 'children').read_text().split()]
            except OSError:
                pass
        i += 1
    return set(out)


def visible(d, pids):
    """A mapped window of reasonable size owned by any pid in `pids`."""
    from Xlib import X, error
    atom = d.intern_atom('_NET_WM_PID')
    stack = list(d.screen().root.query_tree().children)
    while stack:
        w = stack.pop()
        try:
            if w.get_attributes().map_state == X.IsViewable:
                g = w.get_geometry()
                if g.width >= 150 and g.height >= 100:
                    prop = w.get_full_property(atom, X.AnyPropertyType)
                    if prop and prop.value[0] in pids:
                        return True
            stack.extend(w.query_tree().children)
        except error.BadWindow:
            pass
    return False


def stop(p, extra=()):
    """Terminate the launched process and every descendant seen."""
    pids = tree(p.pid) | set(extra)
    for pid in pids:
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass
    try:
        p.wait(3)
    except subprocess.TimeoutExpired:
        pass
    time.sleep(0.2)
    for pid in pids:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
    if p.poll() is None:
        p.wait()


def launch(d, app, settle):
    started = time.monotonic()
    p = subprocess.Popen(app, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seen = {p.pid}
    try:
        while True:
            # Wrappers may exit after forking the real app; keep every pid
            # ever seen in the tree and follow their children too.
            for x in list(seen):
                if Path(f'/proc/{x}').exists():
                    seen |= tree(x)
            if visible(d, seen):
                break
            p.poll()  # reap exited wrappers before checking /proc
            if not any(Path(f'/proc/{x}').exists() for x in seen):
                raise RuntimeError(f'{app} exited before showing a window')
            if time.monotonic() - started > TIMEOUT:
                raise RuntimeError(f'no window within {TIMEOUT}s')
            time.sleep(0.005)
        visible_at = time.monotonic()
        time.sleep(settle)
        return started, visible_at
    finally:
        stop(p, seen)


def trial(d, arm, profile, app, disk, seed=0):
    if arm == 'warm':
        launch(d, app, 1.0)
    else:
        scrub_drive_cache(seed)
        ev = spindled('evict', str(profile))
        if ev['errors'] or not ev['files']:
            raise RuntimeError(f'failed eviction: {ev}')
    before = disk_stat(disk)
    t0 = time.monotonic()
    pre = None
    prefetch_ms = None
    if arm == 'sweep':
        r = spindled('prefetch', str(profile), '--force', '--wait')
        if r['errors'] or r['warm_ms'] is None:
            raise RuntimeError(f'incomplete sweep: {r}')
        prefetch_ms = (time.monotonic() - t0) * 1e3
    elif arm == 'overlap':
        pre = subprocess.Popen([str(BIN), '--json', 'prefetch', str(profile), '--force'],
                               stdout=subprocess.PIPE, text=True)
    try:
        t_app, t1 = launch(d, app, 1.5)
    finally:
        if pre is not None:
            try:
                output, _ = pre.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                pre.kill()
                pre.communicate()
                raise
    if pre is not None and (pre.returncode or json.loads(output)['errors']):
        raise RuntimeError('overlap prefetch failed')
    after = disk_stat(disk)
    return {
        'arm': arm,
        'ms': (t1 - t0) * 1e3,
        'app_ms': (t1 - t_app) * 1e3,
        'prefetch_ms': prefetch_ms,
        'read_ios': after['read_ios'] - before['read_ios'],
        'read_mib': (after['read_sectors'] - before['read_sectors']) / 2048,
        'disk_busy_ms': after['io_ms'] - before['io_ms'],
    }


def bootstrap_ci(xs, n=10000, seed=1):
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n)]


def summarize(trials, arms):
    by_block = {}
    for t in trials:
        by_block.setdefault(t['block'], {})[t['arm']] = t
    out = {}
    for arm in arms:
        ms = [b[arm]['ms'] for b in by_block.values() if arm in b]
        entry = {'n': len(ms), 'median_ms': statistics.median(ms) if ms else None,
                 'median_read_ios': statistics.median(b[arm]['read_ios'] for b in by_block.values() if arm in b) if ms else None}
        if arm != 'cold':
            diffs = [b[arm]['ms'] - b['cold']['ms'] for b in by_block.values() if arm in b and 'cold' in b]
            entry.update(blocks=len(diffs), faster_blocks=sum(d < 0 for d in diffs),
                         vs_cold_median_ms=statistics.median(diffs) if diffs else None)
            if len(diffs) >= 3:
                entry['vs_cold_ci95'] = list(bootstrap_ci(diffs))
        out[arm] = entry
    return out


def prepare_profile(source, directory):
    """Older recordings included directory pages, which cannot be prefetched."""
    meta = json.loads(source.read_text())
    files = []
    excluded = []
    for f in meta['files']:
        if Path(f['path']).is_dir():
            excluded.append(f['path'])
            meta['unresolved_pages'] += sum(n for _, n in f['ranges'])
        else:
            files.append(f)
    meta['files'] = files
    meta['total_pages'] = sum(n for f in files for _, n in f['ranges'])
    snapshot = directory / 'profile.json'
    snapshot.write_text(json.dumps(meta))
    return snapshot, meta, excluded


def inner(a):
    from Xlib import display
    with TemporaryDirectory() as scratch:
        profile, meta, excluded = prepare_profile(Path(a.profile), Path(scratch))
        d = display.Display()
        try:
            run_trials(a, d, profile, meta, excluded)
        finally:
            d.close()


def run_trials(a, d, profile, meta, excluded):
    import shlex
    app = shlex.split(a.cmd) if a.cmd else [a.app or next(f['path'] for f in meta['files'] if os.access(f['path'], os.X_OK)
                        and Path(f['path']).name == meta['app'])]
    plan = spindled('plan', str(profile))
    if not plan['segments'] or plan['missing_files']:
        raise RuntimeError(f'empty or incomplete plan: {plan}')
    rng = random.Random(a.seed)
    arms = [x for x in ARMS if x in a.arms.split(',')]
    trials, skipped = [], []
    # One discarded launch first: a fresh session bus activates helper
    # services (gvfs, portals, goa) on first use; no arm should pay for that.
    if not quiet(a.disk, a.max_psi):
        raise RuntimeError('disk never went quiet before warm-up')
    launch(d, app, 1.5)
    for block in range(a.blocks):
        order = arms[:]
        rng.shuffle(order)
        for arm in order:
            if not quiet(a.disk, a.max_psi):
                skipped.append(dict(block=block, arm=arm, reason='disk pressure'))
                print(f'block {block} {arm}: disk never went quiet, skipping', file=sys.stderr)
                continue
            try:
                t = trial(d, arm, profile, app, a.disk, seed=block * 10 + order.index(arm))
            except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as exc:
                skipped.append(dict(block=block, arm=arm, reason=str(exc)))
                print(f'block {block} {arm}: {exc}', file=sys.stderr)
                continue
            t['block'] = block
            t['position'] = order.index(arm)
            trials.append(t)
            print(f"block {block} {arm:8s} {t['ms']:7.0f} ms  {t['read_ios']:5d} reads "
                  f"{t['read_mib']:6.1f} MiB", file=sys.stderr, flush=True)
    result = {'app': app, 'profile': str(Path(a.profile).resolve()), 'excluded_directories': excluded,
              'seed': a.seed, 'blocks': a.blocks,
              'plan': plan, 'kernel': os.uname().release, 'trials': trials, 'skipped': skipped,
              'summary': summarize(trials, arms)}
    path = SPINDLE / 'results' / f"coldstart-{meta['app']}-{time.time_ns()}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2))
    print(json.dumps({'results': str(path), 'skipped': len(skipped), 'summary': result['summary']}, indent=2))
    if not trials:
        raise SystemExit('no valid trials, see skipped entries in the result file')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('profile')
    ap.add_argument('--app', help='executable (default: from the profile)')
    ap.add_argument('--cmd', help='full command line, e.g. "/usr/bin/caja --no-desktop --browser"')
    ap.add_argument('--blocks', type=int, default=8)
    ap.add_argument('--seed', type=int, default=20261214)
    ap.add_argument('--arms', default=','.join(ARMS))
    ap.add_argument('--disk', default='sda')
    ap.add_argument('--max-psi', type=float, default=15.0)
    ap.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    a = ap.parse_args()
    arms = a.arms.split(',')
    if a.blocks < 1 or len(set(arms)) != len(arms) or not set(arms) <= set(ARMS):
        ap.error('use positive --blocks and a comma-separated list of distinct known arms')
    if not 0 <= a.max_psi <= 100:
        ap.error('--max-psi must be in [0, 100]')
    if a.inner:
        return inner(a)
    if not BIN.exists():
        sys.exit('build spindled first: (cd engine && cargo build --release)')
    env = dict(os.environ, PATH=f'{STAGE}:/usr/bin:/bin', NO_AT_BRIDGE='1')
    env.pop('DBUS_SESSION_BUS_ADDRESS', None)
    cmd = [str(STAGE / 'xvfb-run'), '-a', '-s', '-screen 0 1366x768x24 -nolisten tcp',
           'dbus-run-session', '--', sys.executable, '-B', __file__, '--inner', *sys.argv[1:]]
    sys.exit(subprocess.call(cmd, env=env))


if __name__ == '__main__':
    main()
