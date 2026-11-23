#!/usr/bin/env bash
# Fase 1 - Instalacao do agente Wazuh nos servidores Linux
# Uso:
#   srv-app01: sudo ./03-agente-wazuh.sh <VERSAO> srv-app01 linux-servers
#   srv-web01: sudo ./03-agente-wazuh.sh <VERSAO> srv-web01 linux-servers,web-servers
# <VERSAO> = versao exata do manager (wazuh-control info), ex.: 4.14.9
set -euo pipefail

VERSAO="${1:?versao do manager}"
NOME="${2:?nome do agente}"
GRUPOS="${3:?grupo(s)}"

rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
cat > /etc/yum.repos.d/wazuh.repo << 'EOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
EOF

WAZUH_MANAGER="10.10.10.10" WAZUH_AGENT_NAME="$NOME" WAZUH_AGENT_GROUP="$GRUPOS" \
  dnf install -y "wazuh-agent-${VERSAO}"

systemctl daemon-reload
systemctl enable --now wazuh-agent

# Evita que um 'dnf update' futuro atualize o agente alem da versao do manager
sed -i "s/^enabled=1/enabled=0/" /etc/yum.repos.d/wazuh.repo

tail -n 20 /var/ossec/logs/ossec.log
