#!/usr/bin/env bash
# RQ3 lab testbed: a "scanner" namespace and a Linux "target" namespace joined by a
# veth pair. The target routes 10.200.0.0/14 and 10.204.0.0/16 back to the scanner,
# so the scanner can probe from up to ~300,000 source addresses that exist nowhere
# else. Nothing leaves the machine.
#
#   sudo scripts/lab/rq3_testbed.sh up
#   sudo ip netns exec rq3-scan .venv/bin/python3 scripts/lab/rq3_fallback.py
#   sudo scripts/lab/rq3_testbed.sh down
set -euo pipefail

SCAN=rq3-scan
TGT=rq3-tgt

up() {
  ip netns add $SCAN
  ip netns add $TGT
  ip link add s1 type veth peer name t1
  ip link set s1 netns $SCAN
  ip link set t1 netns $TGT
  ip -n $SCAN addr add 10.98.0.1/24 dev s1
  ip -n $TGT  addr add 10.98.0.2/24 dev t1
  for ns in $SCAN $TGT; do
    ip -n $ns link set lo up
  done
  ip -n $SCAN link set s1 up
  ip -n $TGT  link set t1 up
  # replies to the many source addresses go back to the scanner
  ip -n $TGT route add 10.200.0.0/14 via 10.98.0.1
  ip -n $TGT route add 10.204.0.0/16 via 10.98.0.1
  # echo replies are normally exempt from ICMP rate limiting; make sure of it
  ip netns exec $TGT sysctl -qw net.ipv4.icmp_ratelimit=0 2>/dev/null || true
  ip netns exec $TGT sysctl -qw net.ipv4.icmp_msgs_per_sec=1000000 2>/dev/null || true
  ip netns exec $TGT sysctl -qw net.ipv4.icmp_echo_ignore_all=0 2>/dev/null || true
  echo "RQ3 testbed up: scanner $SCAN (s1 10.98.0.1), target $TGT (t1 10.98.0.2), kernel $(uname -r)"
}

down() {
  ip netns del $SCAN 2>/dev/null || true
  ip netns del $TGT 2>/dev/null || true
  echo "RQ3 testbed removed"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
