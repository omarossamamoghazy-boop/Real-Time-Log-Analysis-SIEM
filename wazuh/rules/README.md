# Custom SIEM rules (Project 3)

| Rule ID | Level | Incident | MITRE | Trigger |
|---|---|---|---|---|
| 100200 | 5 | SSH auth failure | T1110.001 | single failed SSH login |
| 100210 | 10 | **SSH brute force** | T1110.001 | 8 failures / 60 s / same IP |
| 100211 | 12 | **Brute force succeeded** | T1110.001, T1078 | success right after a burst |
| 100300 | 3 | Firewall drop | T1046 | one dropped packet |
| 100310 | 10 | **Port scan** | T1046, T1595.001 | 15 drops / 30 s / same IP |
| 100301 | 3 | New HTTP conn | - | accepted inbound :80 |
| 100320 | 12 | **DoS / flood** | T1498.001 | 60 new conns / 20 s / same IP |
| 100400 | 6 | Web attack sig | T1190 | built-in web rule hit |
| 100401 | 8 | Traversal/SQLi/shell | T1190, T1595.002 | malicious URL pattern |
| 100410 | 11 | **Web app attack** | T1190 | 6 malicious reqs / 60 s |
| 100420 | 12 | **Malware delivery** | T1105, T1505.003 | bad file in FIM dir |
| 100450 | 12 | **Threat-intel hit** | T1071 | src in CDB bad-IP list |
| 100460 | 13 | **Kill-chain** | T1595,T1190,T1078 | recon → exploitation, same IP |
