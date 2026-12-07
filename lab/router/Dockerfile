# edge-fw01 - Linux edge router + stateful firewall (nftables) with Wazuh agent
# log sources: "firewall" (nftables NFLOG via ulogd) + "router" (conntrack flow)
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends nftables ulogd2 conntrack rsyslog iproute2 curl gnupg ca-certificates kmod procps iptables \
 && curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=edge-fw01 apt-get install -y wazuh-agent=4.12.0-1 \
 && rm -rf /var/lib/apt/lists/*
COPY nftables.conf ulogd.conf start.sh conntrack-logger.sh /opt/lab/
RUN chmod +x /opt/lab/*.sh
CMD ["/opt/lab/start.sh"]
