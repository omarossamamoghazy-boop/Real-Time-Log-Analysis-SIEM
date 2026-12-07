#!/usr/bin/env python3
"""Incident 2 - Network service scan (MITRE T1046).
Plain TCP connect() across common ports -> the firewall logs a burst of FW-DROP /
new connections from one source to many ports, which Wazuh rule 100310 flags."""
import socket, sys, time
TARGET = sys.argv[1] if len(sys.argv) > 1 else "10.20.20.10"
PORTS = [21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200]
print(f"[*] Incident 2: TCP connect scan of {TARGET} ({len(PORTS)} ports)")
openp = []
for p in PORTS:
    s = socket.socket(); s.settimeout(1.5)
    try:
        if s.connect_ex((TARGET, p)) == 0:
            openp.append(p); print(f"  {p:5d}/tcp open", flush=True)
    except Exception: pass
    finally: s.close()
    time.sleep(0.15)
print(f"[+] Open ports: {openp}\n[*] Incident 2 complete")
