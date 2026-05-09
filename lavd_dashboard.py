#!/usr/bin/env python3
"""Real-time LAVD scheduler dashboard via bpftool map introspection.

Reads BPF BSS and rodata maps to display:
  - System-wide utilization and migration stats
  - Per-domain load distribution with bar chart
  - Stealer/stealee status
  - Migration delta and threshold values

Usage:
  sudo python3 lavd_dashboard.py              # one-shot
  sudo python3 lavd_dashboard.py -w 2         # refresh every 2s
  sudo python3 lavd_dashboard.py --compact    # compact per-domain view
"""

import argparse
import glob
import json
import os
import subprocess
import sys
import time

LAVD_SHIFT = 10
LAVD_SCALE = 1 << LAVD_SHIFT

# Resolved bpftool path (set during init)
_bpftool_path = "bpftool"


def find_bpftool():
    """Find a working bpftool binary, handling HWE kernel installs."""
    uname = os.uname().release
    # Standard path (what the wrapper checks)
    candidates = [f"/usr/lib/linux-tools/{uname}/bpftool"]
    # HWE kernel paths (e.g., /usr/lib/linux-hwe-6.17-tools-6.17.0-14/bpftool)
    candidates += sorted(glob.glob("/usr/lib/linux-hwe-*-tools-*/bpftool"), reverse=True)
    # Generic fallback paths
    candidates += sorted(glob.glob(f"/usr/lib/linux-tools/*/bpftool"), reverse=True)
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    # Last resort: hope PATH has a working one
    return "bpftool"


def find_map_id(suffix):
    """Find BPF map ID by name suffix (e.g., '.bss', '.rodata')."""
    try:
        result = subprocess.run(
            [_bpftool_path, "map", "list", "-j"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            return None
        maps = json.loads(result.stdout)
        for m in maps:
            name = m.get("name", "")
            if name.endswith(suffix):
                return m.get("id")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        pass
    return None


def run_bpftool(map_id):
    """Dump a BPF map by ID and return parsed JSON."""
    try:
        result = subprocess.run(
            [_bpftool_path, "map", "dump", "id", str(map_id), "-j"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return None


# Cache map IDs across calls
_map_ids = {}


def get_map_id(suffix):
    """Get map ID with caching; retries if previously unresolved."""
    if _map_ids.get(suffix) is None:
        _map_ids[suffix] = find_map_id(suffix)
    return _map_ids[suffix]


def parse_bss_list(raw):
    """Parse BSS format: list of single-key dicts into one flat dict."""
    # BSS JSON: [{"key":..., "value":..., "formatted":{"value":{".bss":[{"var1":...}, {"var2":...}]}}}]
    if not raw or not isinstance(raw, list):
        return None
    entry = raw[0]
    fmt = entry.get("formatted", {})
    fval = fmt.get("value", {})
    # Find the .bss or .rodata key
    bss_list = None
    for k, v in fval.items():
        if isinstance(v, list):
            bss_list = v
            break
    if not bss_list:
        # Try direct value dict format (older bpftool)
        val = entry.get("value", {})
        if isinstance(val, dict):
            return val
        return None
    # Merge list of single-key dicts into one dict
    result = {}
    for item in bss_list:
        if isinstance(item, dict):
            result.update(item)
    return result


def get_bss_data():
    """Get BSS map data (sys_stat, cpdom_ctxs, etc.)."""
    mid = get_map_id(".bss")
    if mid is None:
        return None
    data = run_bpftool(mid)
    if not data:
        # Map ID is stale (LAVD restarted); drop from cache so next call re-discovers
        _map_ids.pop(".bss", None)
        return None
    return parse_bss_list(data)


def get_rodata():
    """Get rodata map (constants like nr_cpdom_ctxs, lb_low_util_wall)."""
    mid = get_map_id(".rodata")
    if mid is None:
        return None
    data = run_bpftool(mid)
    if not data:
        _map_ids.pop(".rodata", None)
        return None
    return parse_bss_list(data)


def scale_to_pct(val):
    """Convert LAVD_SCALE value to percentage."""
    return (val * 100) >> LAVD_SHIFT if val else 0.0


def fmt_bar(value, max_val, width=40, fill="█", empty="░"):
    """Create a horizontal bar chart string."""
    if max_val == 0:
        ratio = 0
    else:
        ratio = min(value / max_val, 1.0)
    filled = int(ratio * width)
    return fill * filled + empty * (width - filled)


def clear_screen():
    """Clear terminal screen."""
    os.system("clear" if os.name != "nt" else "cls")


def display_dashboard(bss, rodata=None, prev_bss=None):
    """Format and print the dashboard."""
    ss = bss.get("sys_stat", {})
    cpdom_ctxs = bss.get("cpdom_ctxs", [])

    # --- System-wide stats ---
    avg_util_wall = ss.get("avg_util_wall", 0)
    avg_util_pct = scale_to_pct(avg_util_wall)
    nr_active = ss.get("nr_active", 0)
    nr_active_cpdoms = ss.get("nr_active_cpdoms", 0)
    nr_stealee = ss.get("nr_stealee", 0)
    nr_queued = ss.get("nr_queued_task", 0)
    nr_sched = ss.get("nr_sched", 0)
    nr_x_mig = ss.get("nr_x_migration", 0)
    nr_preempt = ss.get("nr_preempt", 0)
    slice_wall = ss.get("slice_wall", 0)

    # Delta stats if previous snapshot available
    d_sched = d_xmig = d_preempt = ""
    if prev_bss:
        pss = prev_bss.get("sys_stat", {})
        ds = nr_sched - pss.get("nr_sched", 0)
        dx = nr_x_mig - pss.get("nr_x_migration", 0)
        dp = nr_preempt - pss.get("nr_preempt", 0)
        d_sched = f" (+{ds})"
        d_xmig = f" (+{dx})"
        d_preempt = f" (+{dp})"

    # Rodata constants
    lb_low_util = nr_cpdoms_cfg = 0
    if rodata:
        lb_low_util = rodata.get("lb_low_util_wall", 0)
        nr_cpdoms_cfg = rodata.get("nr_cpdom_ctxs", 0)

    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                   LAVD Scheduler Dashboard                  ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║  Avg Util (wall): {avg_util_pct:5.1f}%  "
          f"[{fmt_bar(avg_util_pct, 100, 20)}]  "
          f"({avg_util_wall}/{LAVD_SCALE})     ║")
    print(f"║  Active CPUs: {nr_active:4d}   Active Domains: {nr_active_cpdoms:3d}/{nr_cpdoms_cfg or '?':>3}   "
          f"Stealees: {nr_stealee:2d}  ║")
    print(f"║  Queued Tasks: {nr_queued:5d}   "
          f"Slice: {slice_wall/1000:.0f}us                               ║")
    print(f"║  Schedules: {nr_sched:>12d}{d_sched:<12s}                       ║")
    print(f"║  X-Migrations: {nr_x_mig:>9d}{d_xmig:<12s}                       ║")
    print(f"║  Preemptions: {nr_preempt:>10d}{d_preempt:<12s}                       ║")
    if lb_low_util:
        lb_pct = scale_to_pct(lb_low_util)
        below = "YES ← delta widened" if avg_util_wall < lb_low_util else "no"
        print(f"║  LB Low Util Threshold: {lb_pct:.1f}%  Below: {below:<23s}    ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║  Per-Domain Load Distribution                               ║")
    print("╠══════════════════════════════════════════════════════════════╣")

    # Collect active domain data
    domains = []
    for i, cpdc in enumerate(cpdom_ctxs):
        if not isinstance(cpdc, dict):
            continue
        if not cpdc.get("is_valid", 0):
            continue
        domains.append({
            "id": cpdc.get("id", i),
            "load_invr": cpdc.get("load_invr", 0),
            "qload_invr": cpdc.get("qload_invr", 0),
            "avg_util_invr_sum": cpdc.get("avg_util_invr_sum", 0),
            "nr_active_cpus": cpdc.get("nr_active_cpus", 0),
            "nr_queued_task": cpdc.get("nr_queued_task", 0),
            "avg_util_wall_sum": cpdc.get("avg_util_wall_sum", 0),
            "is_stealer": cpdc.get("is_stealer", 0),
            "is_stealee": cpdc.get("is_stealee", 0),
            "dsq_consume_lat": cpdc.get("dsq_consume_lat", 0),
        })

    if not domains:
        print("║  (no active domains found - is LAVD running?)              ║")
        print("╚══════════════════════════════════════════════════════════════╝")
        return

    max_load = max(d["load_invr"] for d in domains) or 1

    for d in domains:
        lid = d["load_invr"]
        qload = d["qload_invr"]
        flags = ""
        if d["is_stealee"]:
            flags += "←STEALEE"
        if d["is_stealer"]:
            flags += "→STEALER"

        # Per-domain wall-clock CPU util: avg_util_wall_sum / (nr_active_cpus * LAVD_SCALE)
        ncpu = d["nr_active_cpus"] or 1
        util_pct = d["avg_util_wall_sum"] * 100 / (ncpu * LAVD_SCALE) if ncpu else 0

        bar = fmt_bar(lid, max_load, 25)
        print(f"║ D{d['id']:>2d} [{bar}] "
              f"load={lid:>6d} qload={qload:>5d} "
              f"util={util_pct:5.1f}% q={d['nr_queued_task']:>3d} "
              f"cpu={d['nr_active_cpus']:>2d} "
              f"{flags:<10s}║")

    print("╠══════════════════════════════════════════════════════════════╣")

    # Summary stats
    total_load = sum(d["load_invr"] for d in domains)
    total_qload = sum(d["qload_invr"] for d in domains)
    avg_load = total_load // len(domains) if domains else 0
    total_queued = sum(d["nr_queued_task"] for d in domains)
    n_stealee = sum(1 for d in domains if d["is_stealee"])
    n_stealer = sum(1 for d in domains if d["is_stealer"])

    # Load imbalance metric: std dev / mean
    if avg_load > 0:
        variance = sum((d["load_invr"] - avg_load) ** 2 for d in domains) / len(domains)
        std_dev = variance ** 0.5
        imbalance = std_dev / avg_load * 100
    else:
        imbalance = 0.0

    print(f"║  Avg Load: {avg_load:>5d}  Max Load: {max_load:>5d}  "
          f"Total qload: {total_qload:>6d}  Imbalance: {imbalance:5.1f}%   ║")
    print(f"║  Total Queued: {total_queued:>4d}   "
          f"Stealees: {n_stealee:>2d}  Stealers: {n_stealer:>2d}            ║")
    print("╚══════════════════════════════════════════════════════════════╝")


def main():
    parser = argparse.ArgumentParser(description="LAVD scheduler dashboard")
    parser.add_argument("-w", "--watch", type=float, default=0,
                        help="Refresh interval in seconds (0 = one-shot)")
    parser.add_argument("--compact", action="store_true",
                        help="Compact per-domain display")
    parser.add_argument("--bpftool", type=str, default=None,
                        help="Path to bpftool binary (auto-detected if omitted)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Error: must run as root (bpftool requires CAP_SYS_ADMIN)")
        sys.exit(1)

    global _bpftool_path
    _bpftool_path = args.bpftool or find_bpftool()

    rodata = get_rodata()
    prev_bss = None
    lavd_was_gone = False

    while True:
        bss = get_bss_data()
        if bss is None:
            if not args.watch:
                print("Error: could not read .bss map. Is LAVD running?")
                sys.exit(1)
            # Watch mode: show a single waiting screen instead of printing error lines
            lavd_was_gone = True
            clear_screen()
            print("  Waiting for LAVD... (Ctrl+C to stop)")
            time.sleep(args.watch)
            continue

        if lavd_was_gone:
            # LAVD restarted with new map IDs; refresh rodata and reset delta baseline
            rodata = get_rodata()
            prev_bss = None
            lavd_was_gone = False

        if args.watch:
            clear_screen()
            print(f"  [Refreshing every {args.watch}s — Ctrl+C to stop]")

        display_dashboard(bss, rodata, prev_bss)
        prev_bss = bss

        if args.watch <= 0:
            break
        time.sleep(args.watch)


if __name__ == "__main__":
    main()
