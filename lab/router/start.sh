#!/bin/bash
mkdir -p /var/log/fw && touch /var/log/fw/firewall.log /var/log/fw/router-flow.log
# nftables uses NFLOG group 0 -> ulogd; load policy (fall back to iptables LOG if nft unavailable)
nft -f /opt/lab/nftables.conf 2>/tmp/nft.err || echo "nft load issue: $(cat /tmp/nft.err)"
ulogd -d -c /opt/lab/ulogd.conf 2>/dev/null || echo "ulogd issue"
/opt/lab/conntrack-logger.sh &
rsyslogd 2>/dev/null
# tell the agent to read the firewall + flow logs
cat >> /var/ossec/etc/ossec.conf <<'X'
<ossec_config>
  <localfile><log_format>syslog</log_format><location>/var/log/fw/firewall.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/fw/router-flow.log</location></localfile>
</ossec_config>
X
sed -i "s#<address>.*</address>#<address>wazuh.manager</address>#" /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-control start
echo "edge-fw01 up"; tail -F /var/log/fw/firewall.log
