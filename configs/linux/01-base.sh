#!/usr/bin/env bash
# Fase 0 - Configuracao base dos servidores Rocky Linux (instalacao minima)
# Uso: sudo ./01-base.sh <hostname> <ip/prefixo> <conexao>
# Ex.: sudo ./01-base.sh srv-app01 10.10.10.30/24 enp0s3
set -euo pipefail

HOST="${1:?hostname}"
IP="${2:?ip/prefixo}"
CON="${3:-enp0s3}"

# Rede
nmcli con mod "$CON" ipv4.method manual ipv4.addresses "$IP" ipv4.gateway 10.10.10.1 \
  ipv4.dns "1.1.1.1 8.8.8.8" connection.autoconnect yes
nmcli con up "$CON"

# Nome e fuso
hostnamectl set-hostname "$HOST"
timedatectl set-timezone America/Sao_Paulo

# Pacotes que a instalacao minima nao traz
dnf update -y
dnf install -y vim curl wget tar bash-completion chrony audit rsyslog \
  policycoreutils-python-utils net-tools bind-utils nmap-ncat

# Horario: cliente do NTP interno (wazuh-server)
sed -i 's/^pool /#pool /' /etc/chrony.conf
grep -q '^server 10.10.10.10' /etc/chrony.conf || echo 'server 10.10.10.10 iburst' >> /etc/chrony.conf

systemctl enable --now chronyd auditd rsyslog sshd firewalld

# Resolucao de nomes do laboratorio
cat >> /etc/hosts << 'EOF'
10.10.10.10  wazuh-server
10.10.10.20  ws-financeiro01
10.10.10.30  srv-app01
10.10.10.40  srv-web01
10.10.10.50  atacante
EOF

# Usuario administrativo (a senha e definida depois com: passwd fabio.adm)
id fabio.adm &>/dev/null || useradd -m -G wheel fabio.adm

echo "Concluido. Defina a senha com 'passwd fabio.adm' e reinicie."
