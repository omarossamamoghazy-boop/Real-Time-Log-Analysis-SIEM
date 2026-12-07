#!/bin/bash
# firewall log pipeline: ulogd (NFLOG, captures ACCEPT+DROP) -> add syslog 'kernel:' tag -> firewall.log
mkdir -p /var/log/fw; : > /var/log/fw/firewall.log; touch /var/log/fw/firewall_raw.log
pkill ulogd 2>/dev/null; sleep 1
ulogd -d -c /opt/lab/ulogd.conf 2>/dev/null
# rewriter: insert 'kernel:' after the hostname so Wazuh's built-in netfilter decoder parses it
stdbuf -oL tail -n0 -F /var/log/fw/firewall_raw.log 2>/dev/null | \
  stdbuf -oL sed -u 's/\(edge-fw01\) \(FW-\)/\1 kernel: \2/' >> /var/log/fw/firewall.log &
echo "fw pipeline up (ulogd + rewriter)"
