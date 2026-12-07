#!/bin/bash
# router flow log (NetFlow / Cisco %ASA-style): one line per NEW/DESTROY tracked connection
conntrack -E -e NEW,DESTROY 2>/dev/null | while read -r line; do
  echo "$(date '+%b %e %H:%M:%S') edge-fw01 router-flow: $line"
done >> /var/log/fw/router-flow.log
