# lavd-dashboard

A small terminal dashboard for the
[`scx_lavd`](https://github.com/sched-ext/scx/tree/main/scheds/rust/scx_lavd)
scheduler. It reads `scx_lavd`'s `.bss` and `.rodata` BPF maps via `bpftool`
and renders system-wide and per-compute-domain state in real time.

It is especially useful when **monitoring the load balancer**: at a glance
you can see how load is distributed across compute domains, which domains
are acting as stealers vs. stealees, whether the cross-domain imbalance is
growing, and whether the load-balancer's low-utilization threshold is
currently armed (which causes `scx_lavd` to widen its migration delta).
Nothing here modifies kernel state; it is read-only introspection.

## Requirements

- A Linux kernel with `sched_ext` support (>= 6.12) and `scx_lavd` currently
  loaded.
- `bpftool` matching the running kernel. On Ubuntu HWE kernels the binary
  lives under `/usr/lib/linux-hwe-*-tools-*/bpftool`; the script
  auto-detects this. Override with `--bpftool` if needed.
- `python3` (no third-party packages).
- Root, since dumping BPF maps requires `CAP_SYS_ADMIN`.

## Usage

```
sudo python3 lavd_dashboard.py              # one-shot snapshot
sudo python3 lavd_dashboard.py -w 2         # refresh every 2 seconds
sudo python3 lavd_dashboard.py --bpftool /usr/lib/linux-tools/$(uname -r)/bpftool
```

`-w/--watch` clears the screen between frames and shows deltas for
`nr_sched`, `nr_x_migration`, and `nr_preempt` against the previous tick.

## What it shows

The top panel summarises the values pulled from `sys_stat` in the `.bss` map:

- `avg_util_wall` as a percentage of `LAVD_SCALE` (1 << 10), with a bar.
- Active CPU count, number of valid compute domains, and stealee count.
- Queued task total, current `slice_wall`, cumulative `nr_sched`,
  `nr_x_migration`, `nr_preempt`.
- The load-balancer low-utilization threshold (`lb_low_util_wall` from
  `.rodata`) and whether the system is currently below it — when it is,
  `scx_lavd` widens the migration delta.

The lower panel iterates over `cpdom_ctxs[]` and prints one row per valid
compute domain: relative load bar, `load_invr`, `qload_invr`, per-domain
wall-clock utilisation, queue depth, active CPUs, and stealer/stealee
flags. A summary line gives the cross-domain load imbalance
(`stddev / mean`).

## Example

```
╔══════════════════════════════════════════════════════════════╗
║                   LAVD Scheduler Dashboard                  ║
╠══════════════════════════════════════════════════════════════╣
║  Avg Util (wall):  42.7%  [████████░░░░░░░░░░░░]  (437/1024)     ║
║  Active CPUs:   16   Active Domains:   4/  4   Stealees:  1  ║
║  Queued Tasks:    23   Slice: 3000us                               ║
║  Schedules:       184213 (+412)                              ║
║  X-Migrations:      9871 (+18)                               ║
║  Preemptions:      32104 (+57)                               ║
║  LB Low Util Threshold: 40.0%  Below: no                         ║
╠══════════════════════════════════════════════════════════════╣
║  Per-Domain Load Distribution                               ║
╠══════════════════════════════════════════════════════════════╣
║ D 0 [█████████████████████████] load=  4096 qload=  128 util= 71.2% q=  8 cpu= 4 →STEALER ║
║ D 1 [██████████░░░░░░░░░░░░░░░] load=  1700 qload=   42 util= 31.5% q=  3 cpu= 4           ║
║ D 2 [███████░░░░░░░░░░░░░░░░░░] load=  1180 qload=   18 util= 22.0% q=  1 cpu= 4 ←STEALEE  ║
║ D 3 [█████████████████░░░░░░░░] load=  2790 qload=   71 util= 48.9% q= 11 cpu= 4           ║
╚══════════════════════════════════════════════════════════════╝
```

The numbers above are illustrative; the real ones depend on what the
scheduler is doing on your box.

## Notes

- If you see `could not read .bss map`, `scx_lavd` is most likely not
  loaded. Start it (e.g. `sudo scx_lavd`) and try again.
