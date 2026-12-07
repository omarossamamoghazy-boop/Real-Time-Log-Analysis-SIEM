# attacker - simulated external client on the lab WAN network (10.10.10.0/24) ONLY.
# No offensive toolkit is installed; the "attacks" are small Python/shell scripts that
# reproduce the LOG SIGNATURES of each incident so the SOC (Wazuh) can detect them.
FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client curl iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY attacks/ /opt/attacks/
RUN chmod +x /opt/attacks/*.sh 2>/dev/null; true
CMD ["bash","-lc","ip route add 10.20.20.0/24 via 10.10.10.254 2>/dev/null; echo attacker ready; tail -f /dev/null"]
