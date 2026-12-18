# ipid-scan

Measures how Internet hosts set the IPv4 IP-ID field (zero/constant, global,
per-destination or random) by probing each host from two source IPs.
CSE 4402 Network Security, Fall 2026, DoS/Scanning project #2.

## Start here

*** Project report: *** [docs/IPID_Scan_Report_Saanvi_Mammai.pdf](docs/IPID_Scan_Report_Saanvi_Mammai.pdf) 

| If you want to… | Do this |
|---|---|
| Read the results | `results/full/summary.md` (scan and lifetime tables, charts in the same folder) and `results/rq3/summary.md` (RQ3 lab test) |
| Check the code without any network traffic | The unit tests and the local testbed in *Quick start* below |
| Preview the analysis on made-up data | `python3 scripts/lab/fake_runs.py`, then the command in *Analysis* |
| Repeat the scan | [docs/SETUP.md](docs/SETUP.md): Azure VM with two public IPs, then the run order |

Requirements: Linux (Ubuntu 24.04 was used) with root access for anything that sends
packets; the analysis needs no root. Raw scan data is not in the repository because it
holds real IP addresses, so the real-data analysis can only be re-run after a new scan.
`config.toml` holds the settings used for the scan in the report (Azure private source
addresses 172.16.0.4/5): change `sources.A`, `sources.B` and `iface` for your machine.

## Layout

| Path | What it does |
|---|---|
| `config.toml` | Source IPs, rate limits, probe counts. Every rate limit lives here. |
| `ipid/probes.py` | Builds ICMP echo, TCP SYN and unsolicited SYN/ACK probes; matches replies to probes |
| `ipid/prober.py` | Rate-limited sender plus a separate sniffer; writes `sent.csv` and `replies.csv` |
| `scripts/probe_one.py` | Probes one target and prints its IP-ID sequences |
| `scripts/lab/netns_testbed.sh` | Local two-namespace testbed (scanner with IPs A and B, Linux target) |
| `ipid/lifetime.py` | Counter lifetime logic (RQ2): gap schedule, survived/reset judgment, per-host summary |
| `scripts/lifetime.py` | Re-probes per-destination hosts from source A after 1, 2, 4 … 64 (then 128, 256) minutes idle |
| `ipid/analysis.py`, `ipid/charts.py` | Result tables (response rates, categories, combinations, lifetime, jumps) and PNG charts |
| `scripts/analyze.py` | Builds `results/<name>/`: `summary.md`, CSV tables and charts from scan and lifetime runs |
| `scripts/lab/rq3_testbed.sh`, `scripts/lab/rq3_fallback.py` | RQ3 lab test: does Linux fall back to a global counter under many destinations? |
| `results/full/`, `results/rq3/` | Aggregate results used in the report (no IP addresses) |
| `scripts/lab/fake_runs.py` | Simulated runs (made-up mix, reserved 198.18.0.0/15 addresses) to preview the analysis |
| `tests/` | Unit tests for probe encoding and reply matching, classifier, scheduler, targets, lifetime |
| `docs/SETUP.md` | Setting up the Azure scanner, a test target, and running the study |


## How replies are matched

Each run picks a random 16-bit run tag. Each probe carries the tag and a probe number:

| Probe | Where the tag goes | Reply | Where it comes back |
|---|---|---|---|
| ICMP echo | id = tag, seq = num | echo reply | id, seq copied |
| TCP SYN | seq = tag:num | SYN/ACK or RST/ACK | ack − 1 |
| TCP SYN/ACK | ack = tag:num | RST | seq |

## Quick start

```bash
sudo apt install -y python3-pip python3-venv libpcap0.8 iproute2 tcpdump
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m pytest -q tests

# local test, nothing leaves the machine (the testbed has its own source addresses)
sudo scripts/lab/netns_testbed.sh up
sudo ip netns exec ipid-scanner .venv/bin/python3 scripts/probe_one.py 10.99.0.10 \
     --iface s0 --src-a 10.99.0.2 --src-b 10.99.0.3
sudo scripts/lab/netns_testbed.sh down

# a real target you own (set sources.A, sources.B and iface in config.toml first)
sudo .venv/bin/python3 scripts/probe_one.py <your-test-vm-ip>
```

## Output

`data/raw/<run_id>/sent.csv` has one row per probe: target, probe type, probe number,
position k, source label and IP, and send time. `replies.csv` has one row per matched
reply: target, probe type, probe number, receive time, IP-ID, TTL, DF bit and flags.
Join the two on (target, ptype, num). `data/` is git-ignored because it holds real addresses.

## Counter lifetime (RQ2)

Run after the full scan, inside `tmux` (about 2 hours, up to ~8.5 if some counters never reset):

```bash
sudo .venv/bin/python3 scripts/lifetime.py data/raw/<random_run> data/raw/<tranco_run>
```

It samples up to 300 per-destination hosts per group (seed 4402), takes a baseline
IP-ID from source A, then re-probes from A only after each gap, measured from the
previous probe. A jump of 1..T means the counter survived the gap; a larger jump
means a reset (or a large time-based increment, as Linux adds). Output in
`data/raw/<run_id>-lifetime/`: `lifetime_steps.csv` (every re-probe: gap, jump,
outcome) and `lifetime_summary.csv` (lifetime range per host and probe type, e.g.
`4-8` minutes, `<1`, `>256`, with how the track ended: finished, gone, interrupted).

Defaults can be changed in an optional `[lifetime]` section of `config.toml`:
`per_group`, `gaps_min`, `extend_min`, `T`, `retries`, `retry_s`, `max_misses`.

## RQ3 lab test: fallback to a global counter

Optional test from the design doc, run only in a lab (two network namespaces on one
machine; nothing leaves it). It checks whether a Linux host falls back to a global
IP-ID counter when it has to keep per-destination counters for many destinations:

```bash
sudo scripts/lab/rq3_testbed.sh up
sudo ip netns exec rq3-scan .venv/bin/python3 scripts/lab/rq3_fallback.py
sudo scripts/lab/rq3_testbed.sh down
```

For N = 10, 100, 1,000, 10,000 and 100,000 touched source addresses, it classifies two
observers (A/B, as in the main scan) and sends A, s, A for 5,000 sample sources s: a
shared or global counter makes A step by 2. Interleaved control triples (middle packet
ignored by the target) measure timing noise, and a positive control (middle packet
from A itself) checks that sharing is detected. Needs tcpdump. Output in
`results/rq3/`: `summary.md`, `rq3_results.csv`, `rq3_meta.json` (kernel version and
the kernel's IP-ID hash table size from the boot log).

## Analysis

No root needed; run it on the scanner or copy `data/raw/` runs to your laptop:

```bash
python3 scripts/analyze.py --scan data/raw/<random_run> data/raw/<tranco_run> \
        --lifetime data/raw/<run_id>-lifetime --out results/full
```

`results/full/summary.md` has every table in markdown for the report, plus CSVs and
`fig_categories.png`, `fig_lifetime.png`, `fig_jumps.png`. Percentages are out of
hosts that replied to that probe type. Results hold totals only, no addresses, so
they can be committed. If you list a pilot and the full scan of the same group,
the run listed last wins for targets in both.

Preview with simulated data: `python3 scripts/lab/fake_runs.py`, then
`python3 scripts/analyze.py --scan data/fake/fake-random data/fake/fake-tranco --lifetime data/fake/fake-lifetime --out results/fake`.

## Ethics

Only probe hosts you own until the full scan is approved. The scan caps total
sending at `rates.max_pps` (500), each host gets about 33 packets, nothing is spoofed,
and the scanner IPs' reverse DNS points to a project page with an opt-out.
See design doc §6.
