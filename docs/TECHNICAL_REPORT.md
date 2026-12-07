# Technical Report — Real-Time Log Analysis & Threat Detection with a SIEM

**Student:** Omar Osama Moghazi  
**Instructor:** Abdelrahman Raslan  
**Code:** SOC-WE-EV-2026

**Project:** SOC Diploma — Project 3
**Environment:** Isolated Docker lab
**SIEM:** Wazuh 4.12 (documented substitute for IBM QRadar) · 
**Classification:** Training / detection-engineering

---

## 1. Executive summary

We built a complete **real-time log-analysis and threat-detection pipeline**: a multi-segment
network (attacker → edge firewall/router → web/SSH server) feeds a **SIEM**, where **13 custom
detection rules** fire on **five safely-simulated attacks** and every alert is mapped to
**MITRE ATT&CK**. The lab was actually operated end-to-end — every detection below was produced
by running real attacks against real services and watching the SIEM alert, not by hand-written
logs.

> **SIEM choice (documented substitution).** The brief names *IBM QRadar (or an alternative SIEM
> if QRadar is unavailable)*. QRadar Community Edition needs 24 GB+ RAM and an IBM entitlement,
> which this 16 GB laptop cannot host alongside the attack lab. We therefore used **Wazuh 4.12**,
> a free production-grade SIEM. Every QRadar concept maps 1:1: log sources → agents/decoders,
> custom rules → Wazuh rules, offenses → alerts, reference sets → CDB lists, DSM parsing →
> custom decoders. The ATT&CK mapping is native to Wazuh.

**Result:** all 13 custom rules fired on live attacks (see §5). The dashboard recorded
**4,372 custom-rule alerts** in the test window — 488 at level ≥12 (high/critical), including the
brute-force-success, DoS, malware-delivery and multi-stage **kill-chain** detections.

---

## 2. Lab architecture

`lab/docker-compose.yml` builds a six-container lab across three Docker networks that model a
real perimeter:

| Container | Segment / IP | Role |
|---|---|---|
| `attacker` | WAN 10.10.10.66 | Kali-style attack host (purpose-built attack scripts) |
| `edge-fw01` | WAN 10.10.10.254 / LAN 10.20.20.254 | nftables firewall + router (NFLOG→ulogd, conntrack flow log) + Wazuh agent 002 |
| `srv-web01` | LAN 10.20.20.10 | Ubuntu web/SSH server (nginx + sshd + FIM) + Wazuh agent 001 |
| `wazuh.manager` | soc_mgmt | SIEM brain — decoders, rules, correlation (agent 000) |
| `wazuh.indexer` | soc_mgmt | OpenSearch storage |
| `wazuh.dashboard` | soc_mgmt | Web UI (`https://localhost:8443`) |

**Log sources (servers, routers, firewalls — as the brief requires):**
- `srv-web01`: `/var/log/auth.log` (SSH), nginx `access.log`/`error.log`, and **File-Integrity
  Monitoring** (real-time) on `/tmp/downloads` and `/var/www/html/uploads`.
- `edge-fw01`: nftables **NFLOG** lines shipped by **ulogd** in iptables-LOG format, plus a
  **conntrack** flow log (NetFlow-style router record).

---

## 3. Custom detection engineering

### 3.1 Custom decoder for the firewall log source (`wazuh/decoders/local_decoder.xml`)
nftables NFLOG lines are not in Wazuh's default rule set, so we wrote a **custom decoder**
(`lab-fw`) that extracts the network 5-tuple (`srcip`, `dstip`, `protocol`, `srcport`,
`dstport`) from every firewall line, plus a `lab-router-flow` decoder for the conntrack
records. This is the direct equivalent of writing a custom **DSM/Log-Source-Extension** in
QRadar. `screenshots/04_logtest_firewall.png` shows `wazuh-logtest` decoding a live `FW-DROP`
line and matching the rule.

### 3.2 Custom rules (`wazuh/rules/local_rules.xml`, ids 100200–100460)

| Rule | Incident | Level | MITRE | Trigger logic |
|---|---|---|---|---|
| 100200 | SSH auth failure | 5 | T1110.001 | any `Failed password` (built-in 5760 chained) |
| 100210 | **SSH brute force** | 10 | T1110.001 | 8+ failures / 60 s / same source IP |
| 100211 | **Brute force succeeded** | 12 | T1110.001, T1078 | success (5715) right after a burst, same IP |
| 100300 | Firewall drop | 3 | T1046 | `lab-fw` decoded + `FW-DROP` |
| 100301 | Firewall accept :80 | 3 | — | `lab-fw` decoded + `FW-ACCEPT` + dstport 80 |
| 100310 | **Port scan** | 10 | T1046, T1595.001 | 15+ drops / 30 s / same IP |
| 100320 | **DoS / flood** | 12 | T1498.001 | 60+ new HTTP conns / 20 s / same IP |
| 100400/100401 | Web attack | 6/8 | T1190, T1595.002 | nginx attack sig + traversal/SQLi/webshell/scanner regex |
| 100410 | **Web application attack** | 11 | T1190 | 6+ malicious requests / 60 s / same IP |
| 100420 | **Malware delivery** | 12 | T1105, T1505.003 | FIM new file matching dropper/webshell pattern |
| 100450 | **Threat-intel hit** | 12 | T1071 | firewall source IP on the bad-IP CDB list |
| 100460 | **Attack kill-chain** | 13 | T1595, T1190, T1078 | 3+ distinct attack stages from one IP in 15 min |

### 3.3 Threat-intel reference set (`wazuh/lists/suspicious-ips`, a CDB list)
A Wazuh **CDB list** (QRadar reference-set equivalent) holds known-bad IPs. Rule 100450 matches
any firewall event whose source IP is on the list. The list is designed to be populated by the
**Project 2 MISP export** (`threat_intel.csv`) — closing the TIP→SIEM loop across projects.

---

## 4. Simulated incidents (`lab/attacker/attacks/`)

Each attack is a small **purpose-built script** that reproduces one attack's log signature from
the attacker container only, on the lab network — no general offensive toolkit is installed.

1. `01_ssh_bruteforce.py` — SSH brute force then valid login (T1110.001). Password auth is
   driven through a real pseudo-terminal (`_sshpw.py`), because OpenSSH will not read a password
   from stdin — so the failures **and** the final success are genuine.
2. `02_port_scan.py` — TCP connect scan of 24 ports (T1046).
3. `03_web_attack.py` — path-traversal / SQLi / webshell / scanner probes (T1190).
4. `04_dos_burst.py` — capped 300-connection HTTP flood (T1498.001).
5. `05_malware_download.py` — authenticated drop of the **EICAR test file** (a harmless 68-byte
   industry-standard AV test string — **not** real malware) and a webshell into FIM-monitored
   directories (T1105 / T1505.003).

---

## 5. Results — every rule fired on a live attack

`screenshots/02_detections_phaseA.png` (behavioural phase, attacker IP **not** yet known-bad):

```
RULE    LVL  HITS  DESCRIPTION
100200  5    18    SSH authentication failure (candidate brute force)
100210  10   2     SSH BRUTE FORCE: 8+ failed logins / 60s / IP
100211  12   1     SSH BRUTE FORCE SUCCEEDED: login after a burst
100300  3    42    Firewall dropped packet
100301  3    305   New inbound HTTP connection accepted
100310  10   2     PORT SCAN: 15+ firewall drops / 30s
100320  12   3     POSSIBLE DoS / FLOOD: 60+ new HTTP connections / 20s
100400  6    302   Web attack signature on srv-web01
100401  8    6     Targeted web attack (traversal/SQLi/webshell/scanner)
100410  11   1     WEB APPLICATION ATTACK: 6+ malicious requests / 60s
100420  12   2     MALWARE DELIVERY: EICAR + webshell in monitored dir
100460  13   3     ATTACK KILL-CHAIN: 3+ distinct stages from one IP
```

**Threat-intel phase** (`screenshots/05_threatintel_phaseB.png`): after the attacker IP is
"ingested from the MISP feed" into the CDB list, the **same** traffic is immediately re-flagged —
**45× rule 100450 "CONNECTION FROM KNOWN-BAD IP"**. This two-phase result is itself the lesson:
behavioural analytics catch an unknown attacker; threat intelligence then annotates every future
packet from that source.

### 5.1 Dashboard evidence
- `screenshots/06_dashboard_home.png` — Wazuh overview: 2 active agents, **488 high-severity**
  (level 12–14) and 306 medium alerts in 24 h.
- `screenshots/07_threat_hunting.png` — Threat Hunting module: 4,372 total, 488 level-12+,
  100 auth-failure, 17 auth-success events; alert-level and ATT&CK breakdowns.
- `screenshots/08_mitre_attack.png` — native **MITRE ATT&CK** dashboard: tactics (Initial Access,
  C2, Discovery, Credential Access, Reconnaissance…) and techniques mapped **per agent**.
- `screenshots/09_discover_custom_rules.png` — Discover filtered to `rule.id>=100200`: the raw
  alert documents for every custom detection, with the attack burst visible in the histogram.

---

## 6. Engineering problems found and fixed during testing

Real testing surfaced real bugs — each was fixed and re-verified, which is the point of the
exercise:

1. **Threat-intel masking.** With the attacker IP on the CDB list, every firewall event escalated
   to rule 100450 and Wazuh recorded only that final rule, so `if_matched_sid` never saw the
   underlying 100300 events and the port-scan/DoS rules were starved. Separating a *behavioural*
   phase from a *post-intel* phase (§5) resolved it and produced a better SOC narrative.
2. **SSH password never sent.** OpenSSH reads the password from the controlling TTY, not stdin, so
   the first brute-force script authenticated nothing. Rewrote it with a stdlib `pty` driver →
   genuine failed and successful logins.
3. **auth.log not monitored / wrong rule id.** The agent config had not picked up `auth.log`, and
   `Failed password` maps to built-in rule 5760, which rule 100200 did not chain. Fixed both.
4. **FIM blind.** Syscheck watched only system directories; the download/upload dirs and the
   EICAR drop were invisible. Added real-time FIM on those directories → rule 100420 fires.
5. **Kill-chain correlation.** `frequency="1"` is illegal in Wazuh (must be 2–9999) and crashed
   `analysisd`; cross-agent `if_sid`+`if_matched_sid` would not correlate firewall→web events.
   Rebuilt 100460 as an `if_matched_group` multi-stage rule over a shared `kill_chain_stage`
   group → fires on 3+ distinct stages from one source.

---

## 7. Mapping to the evaluation criteria

| Criterion | Evidence |
|---|---|
| Log sources (servers, routers, firewalls) | §2 — auth/nginx/FIM on the server; NFLOG + conntrack on the firewall/router |
| Real-time collection & parsing | Wazuh agents + **custom decoders** for the firewall log format; §3.1 |
| Custom detection rules | 13 rules, ids 100200–100460, all firing on live attacks; §3.2, §5 |
| Simulated incidents | 5 attacks (brute force, scan, web, DoS, malware); §4 |
| Correlation / multi-stage | brute-force-success (100211) and **kill-chain** (100460); §5 |
| Threat intelligence | CDB list + rule 100450, fed by the Project 2 MISP export; §3.3, §5 |
| MITRE ATT&CK mapping | native ATT&CK dashboard + per-rule technique tags; §5.1 |
| Visualization | Wazuh dashboards (overview, Threat Hunting, ATT&CK, Discover); §5.1 |
| Documentation | this report, `README.md`, slide deck |

## 8. Safety statement
All attacks ran only inside the Docker lab, from the attacker container against lab services.
The "malware" is the harmless EICAR test string, not real malware. No offensive toolkit was
installed on the host; the attack scripts only reproduce log signatures. The lab is fully
reproducible and leaves no persistent change on the host outside Docker.
