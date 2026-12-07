# Project 3 — Real-Time Log Analysis & Threat Detection with a SIEM

**Student:** Omar Osama Moghazi · **Instructor:** Abdelrahman Raslan · **Code:** SOC-WE-EV-2026

A real-time SIEM detection lab: log sources (web/SSH server, edge firewall/router) feed a
**SIEM**, custom detection rules fire on simulated attacks, and each incident is investigated
and mapped to **MITRE ATT&CK**.

> **SIEM choice (documented substitution):** the brief names *IBM QRadar (or an alternative
> SIEM if QRadar is unavailable)*. QRadar needs 24 GB+ RAM and an IBM entitlement, so this lab
> uses **Wazuh 4.12** — a free, production-grade SIEM — as the alternative. All QRadar concepts
> map directly: log sources → agents/decoders, custom rules → Wazuh rules, offenses → alerts,
> reference sets → CDB lists, the ATT&CK mapping is native to Wazuh.

---

## Architecture

```
  WAN 10.10.10.0/24         LAN / DMZ 10.20.20.0/24          soc_mgmt
 ┌───────────┐   scan/brute  ┌───────────┐   agent    ┌──────────────────────────┐
 │ attacker  │──────────────▶│ edge-fw01 │──────────▶ │ wazuh.manager (rules)    │
 │ 10.10.10.66│  DoS/web/mal  │ (nftables │  events    │ wazuh.indexer (storage)  │
 └───────────┘   ┌──────────▶│  +router) │──────────▶ │ wazuh.dashboard (UI)     │
                 │           └─────┬─────┘            └──────────────────────────┘
          ┌──────┴─────┐          │ forwards to srv
          │ srv-web01  │◀─────────┘   (nginx + sshd + Wazuh agent + FIM)
          │ 10.20.20.10│
          └────────────┘
```

**Log sources (as the brief requires — servers, routers, firewalls):**
- `srv-web01` — Ubuntu web/SSH server: `auth.log` (SSH), nginx access/error logs, File-Integrity Monitoring on upload/download dirs.
- `edge-fw01` — nftables firewall (NFLOG→ulogd, iptables LOG format) + conntrack flow log (NetFlow-style router log).

## Custom detection rules (`wazuh/rules/local_rules.xml`, ids 100200–100460)

| Rule | Incident | MITRE | Trigger |
|---|---|---|---|
| 100210 | SSH brute force | T1110.001 | 8 failed logins / 60 s / IP |
| 100211 | Brute force succeeded | T1110.001, T1078 | success right after a burst |
| 100310 | Port scan | T1046, T1595.001 | 15 firewall drops / 30 s / IP |
| 100320 | DoS / flood | T1498.001 | 60 new HTTP conns / 20 s / IP |
| 100401/100410 | Web application attack | T1190 | traversal/SQLi/webshell/scanner |
| 100420 | Malware delivery | T1105, T1505.003 | bad file in FIM dir (EICAR test file) |
| 100450 | Threat-intel hit | T1071 | source IP on the bad-IP CDB list |
| 100460 | **Attack kill-chain** | T1595,T1190,T1078 | recon → exploitation, same IP |

## Simulated incidents (`lab/attacker/attacks/`)

All run from the attacker container **only** on the lab WAN; each is a small purpose-built
script that reproduces the attack's log signature (no general offensive toolkit is installed):

1. `01_ssh_bruteforce.py` — SSH brute force (T1110.001)
2. `02_port_scan.py` — TCP service scan (T1046)
3. `03_web_attack.py` — traversal / SQLi / scanner probes (T1190)
4. `04_dos_burst.py` — capped connection flood (T1498.001)
5. `05_malware_download.sh` — EICAR test file into a FIM-monitored dir (T1105)

## Run it

```powershell
cd lab
# 1) generate TLS certs (once)
docker run --rm -v "${PWD}/certs:/certificates" -v "${PWD}/certs.yml:/config/certs.yml" wazuh/wazuh-certs-generator:0.0.2
# 2) start the SIEM core + lab
docker compose up -d
#    Dashboard: https://localhost:8443  (admin / SecretPassword)
# 3) run the attacks from the attacker container
docker exec siem-lab-attacker-1 python3 /opt/attacks/01_ssh_bruteforce.py 10.20.20.10
docker exec siem-lab-attacker-1 python3 /opt/attacks/02_port_scan.py     10.20.20.10
docker exec siem-lab-attacker-1 python3 /opt/attacks/03_web_attack.py    10.20.20.10
docker exec siem-lab-attacker-1 python3 /opt/attacks/04_dos_burst.py     10.20.20.10
# 4) review alerts in the dashboard (Threat Hunting / Security events), filtered by rule.id 100xxx
```

See `docs/TECHNICAL_REPORT.md` for the incident investigations and `screenshots/` for evidence.

## Integration with Project 2
The MISP threat-intel export (`threat_intel.csv`) populates the `suspicious-ips` CDB list used
by rule 100450 — demonstrating the TIP→SIEM loop across projects.
