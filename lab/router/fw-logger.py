#!/usr/bin/env python3
"""fw-logger.py - derive a firewall log from conntrack NEW events (NFLOG is unreliable under WSL2).
Emits standard iptables-LOG-format lines (parsed by Wazuh's built-in netfilter decoder):
  FW-ACCEPT if the destination port is an allowed service (22/80) on the DMZ server,
  FW-DROP   otherwise. Only forwarded WAN->DMZ traffic is logged (localhost/DNS noise ignored)."""
import subprocess, re, time, sys
DMZ = "10.20.20."; ALLOWED = {22, 80}; OUT = "/var/log/fw/firewall.log"
p = subprocess.Popen(["conntrack", "-E", "-e", "NEW"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
f = open(OUT, "a", buffering=1)
for line in p.stdout:
    m = re.search(r"(tcp|udp)\s+\d+\s+\d+\s+src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)", line)
    if not m: continue
    proto, src, dst, spt, dpt = m.group(1).upper(), m.group(2), m.group(3), int(m.group(4)), int(m.group(5))
    if not dst.startswith(DMZ): continue          # only forwarded traffic to the DMZ server
    if src.startswith("127.") or src.startswith(DMZ): continue
    action = "FW-ACCEPT" if dpt in ALLOWED else "FW-DROP"
    ts = time.strftime("%b %e %H:%M:%S")
    f.write(f"{ts} edge-fw01 kernel: {action} IN=eth0 OUT=eth1 SRC={src} DST={dst} LEN=60 PROTO={proto} SPT={spt} DPT={dpt} SYN\n")
