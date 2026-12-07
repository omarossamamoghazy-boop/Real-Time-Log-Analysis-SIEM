# srv-web01 - Ubuntu web/SSH server with Wazuh agent (log source: "server")
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server nginx rsyslog sudo iproute2 curl gnupg ca-certificates lsb-release procps \
 && curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=srv-web01 WAZUH_AGENT_GROUP=default apt-get install -y wazuh-agent=4.12.0-1 \
 && rm -rf /var/lib/apt/lists/*
# lab accounts (test credentials for the brute-force simulation only)
ARG WEBADMIN_PASS=Summer2024!
RUN useradd -m -s /bin/bash webadmin && echo "webadmin:${WEBADMIN_PASS}" | chpasswd \
 && useradd -m -s /bin/bash finance && echo "finance:Fin@nce#Lab!77" | chpasswd \
 && mkdir -p /run/sshd /var/www/html/uploads /var/www/html/admin && chown webadmin /var/www/html/uploads \
 && echo "<h1>srv-web01 - ACME intranet</h1>" > /var/www/html/index.html \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/; s/^#\?PermitRootLogin.*/PermitRootLogin no/; s/^#\?MaxAuthTries.*/MaxAuthTries 10/' /etc/ssh/sshd_config
COPY nginx-site.conf /etc/nginx/sites-available/default
COPY ossec-agent-extra.xml start.sh /opt/lab/
RUN chmod +x /opt/lab/start.sh && printf 'admin:$apr1$lab$y6R3y1o0QY0aB5dV5u4wP/\n' > /etc/nginx/.htpasswd
CMD ["/opt/lab/start.sh"]
