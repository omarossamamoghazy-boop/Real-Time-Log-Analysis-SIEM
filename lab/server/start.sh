#!/bin/bash
# route to the attacker/WAN segment goes through the edge router/firewall
ip route add 10.10.10.0/24 via 10.20.20.254 2>/dev/null
mkdir -p /tmp/downloads && chmod 1777 /tmp/downloads
rsyslogd
/usr/sbin/sshd
nginx
grep -q "auth.log" /var/ossec/etc/ossec.conf || cat /opt/lab/ossec-agent-extra.xml >> /var/ossec/etc/ossec.conf
sed -i "s#<address>.*</address>#<address>wazuh.manager</address>#" /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-control start
echo "srv-web01 up"; tail -F /var/ossec/logs/ossec.log
