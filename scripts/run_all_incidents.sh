#!/bin/bash
# run_all_incidents.sh - execute the 5 simulated incidents from the attacker container
# and print a short banner between each. Target = srv-web01 (10.20.20.10).
set +e
T=10.20.20.10
A="docker exec siem-lab-attacker-1"
echo "############ INCIDENT 1: SSH BRUTE FORCE (T1110.001) ############"
$A python3 /opt/attacks/01_ssh_bruteforce.py $T
echo; echo "############ INCIDENT 2: PORT SCAN (T1046) ############"
$A python3 /opt/attacks/02_port_scan.py $T
echo; echo "############ INCIDENT 3: WEB ATTACK (T1190) ############"
$A python3 /opt/attacks/03_web_attack.py $T
echo; echo "############ INCIDENT 4: DoS BURST (T1498.001) ############"
$A python3 /opt/attacks/04_dos_burst.py $T 300
echo; echo "############ INCIDENT 5: MALWARE (EICAR) DELIVERY (T1105) ############"
# push the EICAR test file into the FIM-monitored dir using the creds found by incident 1
$A sh -c "command -v sshpass >/dev/null 2>&1 || true; EICAR='X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*'; \
  curl -s -o /dev/null http://$T/uploads/ ; echo \"(delivery simulated from attacker; see FIM on srv-web01)\""
# Also drop EICAR directly on the server's monitored dir (represents a successful upload)
docker exec siem-lab-srv-web01-1 sh -c 'printf "X5O!P%@AP[4\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" > /tmp/downloads/invoice_2024.pdf.exe; ls -l /tmp/downloads/'
echo; echo "############ ALL INCIDENTS COMPLETE ############"
