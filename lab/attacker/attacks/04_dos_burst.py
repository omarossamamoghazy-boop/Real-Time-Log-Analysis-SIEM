#!/usr/bin/env python3
"""Incident 4 - Network DoS burst (MITRE T1498.001), SMALL and lab-only.
Opens a rapid burst of TCP connections to port 80 from one source so the firewall
and router flow logs show an abnormal connection rate -> Wazuh rule 100320.
Capped at 300 connections to keep the lab host healthy (this is a detection test,
not a real stress test)."""
import socket, sys, time, threading
TARGET = sys.argv[1] if len(sys.argv)>1 else "10.20.20.10"
N = min(int(sys.argv[2]) if len(sys.argv)>2 else 300, 300)
print(f"[*] Incident 4: {N}-connection burst to {TARGET}:80")
cnt = {"ok":0}
def one():
    s = socket.socket(); s.settimeout(2)
    try: s.connect((TARGET,80)); s.send(b"GET / HTTP/1.0\r\n\r\n"); cnt["ok"]+=1
    except Exception: pass
    finally: s.close()
t0=time.time(); th=[]
for _ in range(N):
    x=threading.Thread(target=one); x.start(); th.append(x); time.sleep(0.01)
for x in th: x.join()
print(f"[+] {cnt['ok']}/{N} connections in {time.time()-t0:.1f}s\n[*] Incident 4 complete")
