#!/usr/bin/env python3
"""RQ3 lab test: does a Linux host fall back to a global IP-ID counter when it has
to keep per-destination counters for many destinations at once?

Runs only inside the two network namespaces made by rq3_testbed.sh, so nothing
leaves the machine (the instructor asked for this test to stay in a lab).

  sudo scripts/lab/rq3_testbed.sh up
  sudo ip netns exec rq3-scan .venv/bin/python3 scripts/lab/rq3_fallback.py
  sudo scripts/lab/rq3_testbed.sh down

For each N in --steps:
  1. touch:     one ICMP echo from each of N distinct source addresses, so the
                target has to keep (or share) a counter for each of them;
  2. observers: 10 echoes alternating between observers A and B, classified the
                same way as the main scan (global / per_dest / constant / random);
  3. sharing:   for S sample sources s, send A, s, A back to back. If s uses the
                same counter as A (a hash collision, or a global counter), A's
                second IP-ID is 2 above its first instead of 1.
                Interleaved control triples A, x, A use a middle packet the target
                ignores (an echo *reply*), to measure how often A steps by 2 from
                timing alone (Linux adds a small time-based increment).

A host that falls back to a global counter shows ~100% "step 2" with a sample
source and ~0% extra in the control; a per-destination (hashed) host shows the same
small rate in both. Replies are captured with tcpdump (scapy's sniffer drops
packets at these rates).
Output: results/rq3/rq3_results.csv and results/rq3/summary.md.
"""
import argparse
import csv
import ipaddress
import json
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

from scapy.all import PcapReader, conf
from scapy.layers.inet import ICMP, IP

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ipid.runutil import chown_to_sudo_user, now_iso  # noqa: E402

TARGET = "10.98.0.2"
IFACE = "s1"
TOUCH_BASE = int(ipaddress.ip_address("10.200.0.0"))   # 10.200.0.0/14, up to 262,144
OBS = {"A": "10.204.0.1", "B": "10.204.0.2"}
SAMPLE_BASE = int(ipaddress.ip_address("10.204.1.0"))  # up to ~65,000 samples
BPF = "icmp and icmp[0] == 0 and dst net 10.204.0.0/16"


def addr(base, i):
    return str(ipaddress.ip_address(base + i))


class Sender:
    """Paced raw sender: at most `pps` packets per second, checked every 50 packets."""

    def __init__(self, iface, pps):
        self.sock = conf.L3socket(iface=iface)
        self.pps = pps
        self.n = 0
        self.t0 = time.perf_counter()

    def send(self, src, icmp_id, seq, icmp_type=8):
        self.sock.send(IP(src=src, dst=TARGET) / ICMP(type=icmp_type, id=icmp_id & 0xFFFF, seq=seq & 0xFFFF))
        self.n += 1
        if self.n % 50 == 0:
            ahead = self.n / self.pps - (time.perf_counter() - self.t0)
            if ahead > 0:
                time.sleep(ahead)

    def reset_clock(self):
        self.n, self.t0 = 0, time.perf_counter()


def small(x, y, T):
    return 0 < (y - x) % 65536 <= T


def classify(seq, T):
    """seq: [(label, ipid or None)] in send order -> category, as in the main scan."""
    vals = [(lab, v) for lab, v in seq if v is not None]
    a = [v for lab, v in vals if lab == "A"]
    b = [v for lab, v in vals if lab == "B"]
    if len(a) < 3 or len(b) < 3:
        return "unknown"
    if len({v for _, v in vals}) == 1:
        return "constant"
    if all(small(vals[i][1], vals[i + 1][1], T) for i in range(len(vals) - 1)):
        return "global"
    if all(small(a[i], a[i + 1], T) for i in range(len(a) - 1)) and \
       all(small(b[i], b[i + 1], T) for i in range(len(b) - 1)):
        return "per_dest"
    return "random"


def run_round(snd, n_touch, n_sample, tag, T, settle, positive=False):
    row = {"N": n_touch, "round": "positive control" if positive else "test"}
    # 1. touch N sources (their replies are not captured)
    snd.reset_clock()
    t0 = time.perf_counter()
    for i in range(n_touch):
        snd.send(addr(TOUCH_BASE, i), tag, i)
    row["touch_s"] = round(time.perf_counter() - t0, 1)

    pcap = Path(f"/tmp/rq3_{tag:x}.pcap")
    cap = subprocess.Popen(["tcpdump", "-i", IFACE, "-n", "-U", "-B", "32768", "-w", str(pcap), BPF],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)

    # 2. observers A/B, 20 ms apart
    obs_id = tag + 1
    labels = ["A" if k % 2 == 0 else "B" for k in range(10)]
    for k, lab in enumerate(labels):
        snd.send(OBS[lab], obs_id, k)
        time.sleep(0.02)

    # 3. sharing: A, s, A for each sample source, with an interleaved control
    #    triple A, x, A whose middle packet (an echo reply) the target ignores
    a1, a2, sid = tag + 2, tag + 3, tag + 4
    c1, c2 = tag + 5, tag + 6
    snd.reset_clock()
    for i in range(n_sample):
        snd.send(OBS["A"], a1, i)
        snd.send(OBS["A"] if positive else addr(SAMPLE_BASE, i), sid, i)
        snd.send(OBS["A"], a2, i)
        snd.send(OBS["A"], c1, i)
        snd.send(OBS["B"], tag + 7, i, icmp_type=0)   # ignored by the target
        snd.send(OBS["A"], c2, i)

    time.sleep(settle)
    cap.send_signal(signal.SIGINT)
    cap.wait(timeout=30)

    got = {}
    with PcapReader(str(pcap)) as rd:
        for p in rd:
            if IP in p and ICMP in p and p[ICMP].type == 0:
                got[(p[IP].dst, p[ICMP].id, p[ICMP].seq)] = p[IP].id
    pcap.unlink(missing_ok=True)

    obs = [(lab, got.get((OBS[lab], obs_id & 0xFFFF, k))) for k, lab in enumerate(labels)]
    row["observer_class"] = classify(obs, T)
    row["A_ipids"] = " ".join(str(v) for lab, v in obs if lab == "A")
    row["B_ipids"] = " ".join(str(v) for lab, v in obs if lab == "B")

    def step2_rate(id1, id2):
        complete = two = one = 0
        for i in range(n_sample):
            x = got.get((OBS["A"], id1 & 0xFFFF, i & 0xFFFF))
            y = got.get((OBS["A"], id2 & 0xFFFF, i & 0xFFFF))
            if x is None or y is None:
                continue
            complete += 1
            d = (y - x) % 65536
            two += d == 2
            one += d == 1
        return complete, two, one

    n, two, one = step2_rate(a1, a2)
    cn, ctwo, cone = step2_rate(c1, c2)
    pct = lambda a, b: round(100 * a / b, 3) if b else None
    row.update({
        "samples": n_sample,
        "complete": n, "step2": two, "step1": one, "step2_pct": pct(two, n),
        "control_complete": cn, "control_step2": ctwo, "control_step2_pct": pct(ctwo, cn),
        "extra_pct": round(pct(two, n) - pct(ctwo, cn), 3) if n and cn else None,
        "replies_captured": len(got),
    })
    return row


def kernel_info():
    info = {"kernel": platform.release()}
    try:
        out = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10).stdout
        line = next((ln for ln in out.splitlines() if "IP idents" in ln), "")
        info["dmesg_ip_idents"] = line.split("]", 1)[-1].strip() if line else "not found"
    except Exception as e:  # dmesg may be restricted
        info["dmesg_ip_idents"] = f"unavailable ({e.__class__.__name__})"
    return info


def write_summary(out, meta, rows, pc):
    md = ["# RQ3 lab test: per-destination counters under load", "",
          f"Run {meta['started']} on Linux {meta['kernel']} (target namespace).",
          f"Kernel boot log: `{meta['dmesg_ip_idents']}`", "",
          "| Touched sources (N) | Observers A/B | Triples with a sample source | A stepped by 2 | Control triples | A stepped by 2 (control) | Extra from sharing |",
          "|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['N']:,} | {r['observer_class']} | {r['complete']:,} | {r['step2_pct']}% | "
                  f"{r['control_complete']:,} | {r['control_step2_pct']}% | {r['extra_pct']} pts |")
    md += ["", "A global counter would make A step by 2 in almost every triple with a sample source "
           "(extra near 100 points). A per-destination (hashed) counter gives the same small rate "
           "with and without a sample source (extra near 0), whatever N is.", "",
           f"Positive control (middle packet sent from A itself, so the counter is shared by "
           f"definition): A stepped by 2 in {pc['step2_pct']}% of {pc['complete']:,} triples, "
           f"against {pc['control_step2_pct']}% in the control.", ""]
    (out / "summary.md").write_text("\n".join(md))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--steps", default="10,100,1000,10000,100000",
                    help="numbers of touched sources, comma-separated (max 262144)")
    ap.add_argument("--samples", type=int, default=5000, help="sample sources per round (max 65000)")
    ap.add_argument("--pps", type=int, default=2000, help="packets per second inside the lab")
    ap.add_argument("--T", type=int, default=1000, help="small-step threshold for the observer test")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to wait for the last replies")
    ap.add_argument("--out", default=str(ROOT / "results" / "rq3"))
    args = ap.parse_args()

    steps = [int(s) for s in args.steps.split(",")]
    if max(steps) > 262144 or args.samples > 65000:
        sys.exit("too many sources for the address ranges")
    if subprocess.run(["which", "tcpdump"], capture_output=True).returncode != 0:
        sys.exit("tcpdump not found: sudo apt install -y tcpdump")
    if not os.path.exists(f"/sys/class/net/{IFACE}"):
        sys.exit("interface s1 not found: run inside the rq3-scan namespace "
                 "(sudo ip netns exec rq3-scan ...) after rq3_testbed.sh up")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"started": now_iso(), **kernel_info(), "steps": steps, "samples": args.samples,
            "pps": args.pps, "T": args.T, "target": TARGET, "observers": OBS}
    print(f"Linux {meta['kernel']}; {meta['dmesg_ip_idents']}")
    print(f"steps {steps}, {args.samples} samples per step, {args.pps} pps (lab only)")

    snd = Sender(IFACE, args.pps)
    # warm up ARP and the observers' counters
    for lab in ("A", "B"):
        snd.send(OBS[lab], 1, 0)
    time.sleep(1)

    rows = []
    # positive control: the middle packet comes from A itself, so A always "shares"
    # its counter; this checks that the method detects a shared counter
    pc = run_round(snd, 0, min(args.samples, 1000), tag=0x4000, T=args.T, settle=args.settle, positive=True)
    print(f"  positive control (middle packet from A): step2 {pc['step2_pct']}% "
          f"vs control {pc['control_step2_pct']}%  (should be near 100% vs near 0%)")
    for j, n in enumerate(steps):
        row = run_round(snd, n, args.samples, tag=0x5000 + 16 * j, T=args.T, settle=args.settle)
        rows.append(row)
        print(f"  N={n:>7,}: observers {row['observer_class']:<9} "
              f"step2 {row['step2_pct']}% of {row['complete']}  control {row['control_step2_pct']}% "
              f"of {row['control_complete']}  extra {row['extra_pct']} pts  touch {row['touch_s']} s")

    with open(out / "rq3_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows([pc] + rows)
    (out / "rq3_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    write_summary(out, meta, rows, pc)
    chown_to_sudo_user(out)
    print(f"Results in {out}/ (rq3_results.csv, summary.md, rq3_meta.json)")


if __name__ == "__main__":
    main()
