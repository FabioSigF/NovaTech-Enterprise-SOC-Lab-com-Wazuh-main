#!/usr/bin/env bash
# =============================================================================
# Fase 2b - Hardening CIS adicional para Rocky Linux 10 (srv-app01 / srv-web01)
# Politica Wazuh: cis_rocky_linux_10
#
# Uso:  sudo ./05-hardening-cis-rocky10.sh            (aplica tudo, inclusive faillock)
#       sudo ./05-hardening-cis-rocky10.sh sem-faillock
#
# ANTES DE RODAR:
#   1. Snapshot da VM.
#   2. Mantenha uma sessao de root aberta no console ate testar um novo login
#      (as secoes de SSH, su e faillock mexem em autenticacao).
#   3. Reinicie a VM ao final (parametros de kernel do auditd).
# =============================================================================
set -euo pipefail
MODO="${1:-completo}"
TS=$(date +%Y%m%d-%H%M%S)
BKP="/root/backup-hardening-$TS"
mkdir -p "$BKP"
cp -a /etc/ssh/sshd_config /etc/sudoers /etc/pam.d/su /etc/login.defs \
      /etc/audit/auditd.conf /etc/rsyslog.conf /etc/issue /etc/sysconfig/chronyd "$BKP"/ 2>/dev/null || true
echo "[i] Backup em $BKP"

# -----------------------------------------------------------------------------
# 0. MEDICAO: o agente do Wazuh deve executar os comandos do SCA em ingles.
#    Com o sistema em pt_BR, saidas como "package X is not installed" e
#    "Access: (0644/...)" chegam traduzidas e os checks falham mesmo com o
#    servidor em conformidade. Afeta apenas o servico do agente.
# -----------------------------------------------------------------------------
mkdir -p /etc/systemd/system/wazuh-agent.service.d
cat > /etc/systemd/system/wazuh-agent.service.d/locale.conf << 'EOF'
[Service]
Environment=LANG=C
Environment=LC_ALL=C
EOF
systemctl daemon-reload
echo "[ok] Agente do Wazuh com locale C"

# -----------------------------------------------------------------------------
# 1. CHRONY rodando como usuario sem privilegio (CIS 2.1.2 / check 40054)
# -----------------------------------------------------------------------------
if grep -q '^OPTIONS=' /etc/sysconfig/chronyd; then
  sed -i '/^OPTIONS=/{/-u chrony/!s/^OPTIONS="/OPTIONS="-u chrony /}' /etc/sysconfig/chronyd
else
  echo 'OPTIONS="-u chrony"' >> /etc/sysconfig/chronyd
fi
systemctl restart chronyd
echo "[ok] chrony"

# -----------------------------------------------------------------------------
# 2. BANNER sem informacoes do sistema (CIS 1.7.2 / check 40044)
# -----------------------------------------------------------------------------
echo "Acesso restrito a usuarios autorizados da NovaTech. Atividades sao monitoradas." > /etc/issue
chmod 644 /etc/issue
echo "[ok] banner"

# -----------------------------------------------------------------------------
# 3. MODULO TIPC desativado (CIS 3.1.3 / check 40077)
#    /dev/shm com noexec (CIS 1.1.8.3 / check 40026)
# -----------------------------------------------------------------------------
printf 'install tipc /bin/false\nblacklist tipc\n' > /etc/modprobe.d/novatech-tipc.conf
grep -q '[[:space:]]/dev/shm[[:space:]]' /etc/fstab || \
  echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >> /etc/fstab
mount -o remount,nodev,nosuid,noexec /dev/shm
echo "[ok] tipc e /dev/shm"

# -----------------------------------------------------------------------------
# 4. SSH: acesso so para o grupo sshusers e limite de conexoes simultaneas
#    (CIS 5.2.4 e 5.2.17 / checks 40120 e 40133)
#    ATENCAO: so quem estiver no grupo sshusers consegue entrar por SSH.
# -----------------------------------------------------------------------------
groupadd -f sshusers
usermod -aG sshusers fabio.adm
grep -q '^MaxStartups' /etc/ssh/sshd_config || echo 'MaxStartups 10:30:60' >> /etc/ssh/sshd_config
grep -q '^AllowGroups' /etc/ssh/sshd_config || echo 'AllowGroups sshusers' >> /etc/ssh/sshd_config
sshd -t && systemctl reload sshd
echo "[ok] ssh (grupo sshusers: $(getent group sshusers | cut -d: -f4))"

# -----------------------------------------------------------------------------
# 5. SUDO: pseudo-terminal e log proprio (CIS 5.3.2 e 5.3.3 / checks 40138 e 40139)
#    Vai no /etc/sudoers porque o sudo ignora arquivos com ponto no nome em
#    /etc/sudoers.d, e a politica so procura arquivos com ponto la.
# -----------------------------------------------------------------------------
cp -a /etc/sudoers /root/sudoers.tmp-bkp
grep -q '^Defaults[[:space:]]\+use_pty' /etc/sudoers || echo 'Defaults use_pty' >> /etc/sudoers
grep -q '^Defaults logfile=' /etc/sudoers || echo 'Defaults logfile="/var/log/sudo.log"' >> /etc/sudoers
if ! visudo -c >/dev/null; then
  cp -a /root/sudoers.tmp-bkp /etc/sudoers
  echo "[ERRO] sudoers invalido, revertido"; exit 1
fi
echo "[ok] sudo"

# -----------------------------------------------------------------------------
# 6. SU restrito a um grupo vazio (CIS 5.3.7 / check 40143)
#    Ninguem alem do root usa su; a administracao e feita com sudo (auditado).
# -----------------------------------------------------------------------------
groupadd -f sugroup
# Inserido logo depois do pam_rootok, para o root continuar usando su normalmente
grep -q '^auth[[:space:]]\+required[[:space:]]\+pam_wheel.so[[:space:]]\+use_uid' /etc/pam.d/su || \
  sed -i '/^auth[[:space:]]\+sufficient[[:space:]]\+pam_rootok.so/a auth            required        pam_wheel.so use_uid group=sugroup' /etc/pam.d/su
grep -q '^auth[[:space:]]\+required[[:space:]]\+pam_wheel.so' /etc/pam.d/su || { echo "[ERRO] pam_wheel nao inserido no su"; exit 1; }
echo "[ok] su"

# -----------------------------------------------------------------------------
# 7. AUDITD (CIS 4.1.1.2, 4.1.1.3, 4.1.2.2, 4.1.4.5 / checks 40084, 40085, 40088, 40093)
#    - auditoria desde o boot e fila maior (exige reiniciar a VM)
#    - logs de auditoria nunca apagados automaticamente
#    - arquivos de configuracao com permissao 640
# -----------------------------------------------------------------------------
grubby --update-kernel ALL --args 'audit=1 audit_backlog_limit=8192'
sed -i 's/^max_log_file_action.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
find /etc/audit -type f \( -name '*.conf' -o -name '*.rules' \) -exec chmod 640 {} +
service auditd restart
echo "[ok] auditd (reinicie a VM para os parametros de kernel)"

# -----------------------------------------------------------------------------
# 8. RSYSLOG cria arquivos com permissao 640 (CIS 4.2.1.4 / check 40102)
# -----------------------------------------------------------------------------
grep -q '^\$FileCreateMode' /etc/rsyslog.conf || sed -i '1i $FileCreateMode 0640' /etc/rsyslog.conf
systemctl restart rsyslog
echo "[ok] rsyslog"

# -----------------------------------------------------------------------------
# 9. ENVELHECIMENTO DE SENHAS (CIS 5.6.1.1, 5.6.1.3, 5.6.1.4 / checks 40150, 40152, 40153)
#    Aplica nos padroes e nas contas que ja tem senha.
# -----------------------------------------------------------------------------
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/;s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/;s/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
useradd -D -f 30
for u in $(awk -F: '$2 ~ /^\$/ {print $1}' /etc/shadow); do
  chage --maxdays 365 --mindays 1 --warndays 7 --inactive 30 "$u"
done
echo "[ok] envelhecimento de senhas"

# -----------------------------------------------------------------------------
# 10. FAILLOCK: bloqueio apos 5 falhas por 15 minutos
#     (CIS 5.4.1, 5.4.2, 5.5.2 / checks 40144, 40145, 40147)
#     ATENCAO: com isto, o brute force da Fase 4/6 contra esta maquina nao
#     consegue mais acertar a senha (a conta trava antes). Rode com
#     "sem-faillock" na maquina que sera alvo do ataque, se quiser manter o cenario.
# -----------------------------------------------------------------------------
if [[ "$MODO" != "sem-faillock" ]]; then
  ATUAL=$(authselect current -r 2>/dev/null || echo "local")
  BASE=$(awk '{print $1}' <<< "$ATUAL")
  FEATS=$(cut -s -d' ' -f2- <<< "$ATUAL" | sed 's/with-faillock//g')
  if [[ "$BASE" != custom/* ]]; then
    authselect create-profile novatech -b "$BASE"
    BASE="custom/novatech"
  fi
  # shellcheck disable=SC2086
  authselect select "$BASE" $FEATS with-faillock --force
  sed -i 's/^#\? *deny *=.*/deny = 5/;s/^#\? *unlock_time *=.*/unlock_time = 900/' /etc/security/faillock.conf
  echo "[ok] faillock ($BASE)"
else
  echo "[i] faillock nao aplicado (modo sem-faillock)"
fi

# -----------------------------------------------------------------------------
systemctl restart wazuh-agent
echo
echo "Concluido. Agora:"
echo "  1. Em OUTRO terminal, teste: ssh fabio.adm@$(hostname -I | awk '{print $1}') e sudo -v"
echo "  2. Reinicie a VM (reboot) para ativar audit=1 e audit_backlog_limit"
echo "  3. Aguarde a nova avaliacao do SCA e compare no dashboard"
