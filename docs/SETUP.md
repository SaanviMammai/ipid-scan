# Setup: scanner on Azure, test target, and running the scan

This is how the scan in the report was set up and run (December 2026): one Azure VM with
two public IPv4 addresses (sources A and B), Ubuntu 24.04, scanning with ICMP echo and
TCP SYN probes.

## 0. Where to scan from

You need **one Linux machine with root access that owns two public IPv4 addresses** (no
NAT). This project used **Azure for Students** (no credit card needed; sign up with a
university email).

Before scanning other people's hosts from any cloud, check the provider's acceptable-use
policy and network-scanning guidelines, and get your instructor's approval. Follow the
safeguards in the README's Ethics section (rate cap, reverse DNS, opt-out page).

Two things to know about Azure for this project:

- **Unsolicited SYN/ACKs are dropped.** Tests against targets on Azure and on Google
  Cloud showed that SYN/ACK probes from an Azure VM never arrive, so the scan uses
  `types = ["icmp", "syn"]` (approved by the instructor). A target VM's tcpdump shows
  this quickly (section 3).
- **Student subscriptions are limited to a few regions and sizes.** Check them first
  (section 1, step 1).

## 1. Azure: one VM with two public IPs

1. **Find an allowed region and size.** In the Azure portal open Cloud Shell (`>_`,
   Bash) and run:

   ```bash
   az policy assignment list --query "[].{name:displayName, regions:parameters}" -o json
   az vm list-skus -l canadacentral --resource-type virtualMachines \
     --query '[?length(restrictions)==`0`].name' -o tsv | grep Standard_B
   ```

   The first lists the regions your subscription allows (this project's: Canada Central,
   France Central, Germany West Central, Norway East, Belgium Central). The second lists
   the small sizes you can actually use in a region. Here only ARM sizes were available
   in Canada Central, so the scanner was a **Standard_B2pts_v2** (2 vCPU, Arm64, 1 GiB).

2. **Create the VM.** Virtual machines → Create → Virtual machine:
   - Resource group: new, e.g. `ipid-project-ca`; name `ipid-scanner`
   - Region: an allowed one; Availability: *No infrastructure redundancy required*
   - Image: Ubuntu Server 24.04 LTS (**Arm64** for an ARM size, x64 otherwise)
   - Size: from step 1; Authentication: SSH key (save the `.pem`); inbound port 22
   - Networking: defaults (this creates public IP #1)

3. **Add public IP #2.** VM → Networking → Network settings → the network interface →
   IP configurations → **+ Add**: name `ipconfig2`, private IP dynamic, *Associate public
   IP address* → create new (static). Then **restart the VM**.

4. **Check both addresses on the VM:**

   ```bash
   ip -4 addr show eth0                                     # both private IPs listed?
   sudo ip addr add <SECOND_PRIVATE_IP>/24 dev eth0         # only if one is missing
   curl --interface <PRIVATE_IP_A> https://ifconfig.me; echo   # -> public IP A
   curl --interface <PRIVATE_IP_B> https://ifconfig.me; echo   # -> public IP B
   ```

   Azure maps each private address one-to-one to its public address, so `config.toml`
   uses the **private** addresses (here 172.16.0.4 and 172.16.0.5).

## 2. Install and configure

```bash
sudo apt update && sudo apt install -y python3-pip python3.12-venv libpcap0.8 git tcpdump
git clone https://github.com/SaanviMammai/ipid-scan.git && cd ipid-scan
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m pytest -q tests
```

In `config.toml` set:

```toml
A = "<private IP A>"      # e.g. 172.16.0.4
B = "<private IP B>"      # e.g. 172.16.0.5
iface = "eth0"
probe_gap_ms = 1000       # about one probe per second per host (cloud scanning guidance)
types = ["icmp", "syn"]   # Azure drops unsolicited SYN/ACKs
```

Check raw sockets: `sudo .venv/bin/python3 -c "from scapy.all import conf; conf.L3socket(iface='eth0'); print('raw socket OK')"`.
Run probes with `sudo .venv/bin/python3 ...`, since raw sockets need root. If a run under
`sudo` leaves `data/` owned by root, fix it with `sudo chown -R $USER:$USER data`.

## 3. Test before scanning (machines you own only)

1. **Local testbed** (nothing leaves the VM). The testbed uses its own addresses, so
   override the config:

   ```bash
   sudo scripts/lab/netns_testbed.sh up
   sudo ip netns exec ipid-scanner .venv/bin/python3 scripts/probe_one.py 10.99.0.10 \
        --iface s0 --src-a 10.99.0.2 --src-b 10.99.0.3
   sudo scripts/lab/netns_testbed.sh down
   ```

2. **A real target VM.** Create a second small VM (same resource group and region). In
   its inbound rules allow **TCP 80** and **ICMPv4** from the scanner's two public IPs
   only. On the target: `sudo python3 -m http.server 80`. On the scanner:
   `sudo .venv/bin/python3 scripts/probe_one.py <TARGET_PUBLIC_IP>`.
   To see what arrives, stop the web server and run
   `sudo tcpdump -ni eth0 'tcp port 80 or icmp'` on the target while probing.

3. Stop or delete the target VM when done.

## 4. What a working run looks like

From the local testbed (Linux target); a Linux target VM over the network looks the
same for ICMP and SYN:

```
icmp: 10/10 replies          <- per-destination: A and B each step up by small
  k src  ipid  step(all) step(same src)   random amounts; A and B are far apart
  0  A  40317
  1  B  31623     56842
  2  A  40350      8727       33
  ...
syn: 10/10 replies           <- DF set, IP-ID always 0: zero/constant
synack: 10/10 replies        <- local testbed only; from Azure: 0/10 (dropped)
```

## 5. Opt-out page and reverse DNS (before any Internet scan)

```bash
sudo apt install -y nginx
sudo cp index.html /var/www/html/index.html      # your project / opt-out page
sudo systemctl enable --now nginx
```

Allow inbound **TCP 80 from Any** on the scanner (Networking → Create port rule). Then
give both public IPs a reverse DNS name in Cloud Shell (one line each; names must be
unique):

```bash
az network public-ip update -g ipid-project-ca -n <public-ip-1-name> --dns-name ipid-scan-uconn-a --reverse-fqdn ipid-scan-uconn-a.canadacentral.cloudapp.azure.com
az network public-ip update -g ipid-project-ca -n <public-ip-2-name> --dns-name ipid-scan-uconn-b --reverse-fqdn ipid-scan-uconn-b.canadacentral.cloudapp.azure.com
```

Check from anywhere with `dig -x <public IP> +short`. Opt-out requests go in
`data/exclude.txt` (one IP or CIDR per line); it is checked when target lists are built
and again at scan time.

## 6. Running the study

Run long steps inside `tmux new -s scan` (detach: Ctrl+B then D; back: `tmux attach -t scan`).

```bash
python3 scripts/targets.py random --n 100000 --seed 4402
python3 scripts/targets.py tranco --top 10000                 # this study: list 648YX
sudo .venv/bin/python3 scripts/scan.py random data/targets/random_n100000_seed4402.csv --limit 1000   # pilot
sudo .venv/bin/python3 scripts/scan.py tranco data/targets/tranco_<ID>_top10000_domains.csv --top 500  # pilot
sudo .venv/bin/python3 scripts/scan.py random data/targets/random_n100000_seed4402.csv              # full
sudo .venv/bin/python3 scripts/scan.py tranco data/targets/tranco_<ID>_top10000_domains.csv --top 10000
sudo .venv/bin/python3 scripts/lifetime.py data/raw/<random_run> data/raw/<tranco_run>             # 2-8.5 h
python3 scripts/analyze.py --scan data/raw/<random_run> data/raw/<tranco_run> \
        --lifetime data/raw/<lifetime_run> --out results/full
```

The RQ3 lab test (no Internet traffic) is described in the README.

## 7. Clean up

Delete raw `data/` when the project ends (it holds real addresses), then delete the
Azure resource group so nothing keeps running or using credit.
