#!/usr/bin/env bash
# Fase 2 - Hardening dos servidores Rocky Linux (controles CIS escolhidos)
# Registrar a pontuacao do SCA antes e depois em reports/sca.md.
set -euo pipefail

# SSH: no Rocky 9 vale o primeiro valor lido em sshd_config.d, por isso o prefixo 00-
cat > /etc/ssh/sshd_config.d/00-novatech.conf << 'EOF'
PermitRootLogin no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
PermitEmptyPasswords no
X11Forwarding no
Banner /etc/issue.net
EOF
echo "Acesso restrito a usuarios autorizados da NovaTech." > /etc/issue.net
sshd -t && systemctl reload sshd

# Politica de senhas
sed -i 's/^#\? *minlen.*/minlen = 14/' /etc/security/pwquality.conf

# Modulos de sistemas de arquivos nao usados
printf 'install cramfs /bin/false\nblacklist cramfs\ninstall squashfs /bin/false\nblacklist squashfs\n' \
  > /etc/modprobe.d/novatech-cis.conf

# Permissao do crontab (CIS)
chmod 600 /etc/crontab
