#!/bin/bash
# NovaTech - Active Response de coleta de evidencias (Fase 5)
# Destino no agente: /var/ossec/active-response/bin/coletar-evidencias.sh
# Dono/modo: chown root:wazuh ; chmod 750
# Gatilho (ossec.conf do manager): rules_id 100101,100600
# Roda como root (igual ao firewall-drop), entao o mkdir em /var/ossec funciona.
read INPUT_JSON
echo "$INPUT_JSON" | grep -q '"command":"add"' || exit 0
LOG="/var/ossec/logs/active-responses.log"
DIR="/var/ossec/evidencias/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$DIR"
ps aux       > "$DIR/ps.txt"
ss -tunap    > "$DIR/conexoes.txt"
last -n 50   > "$DIR/last.txt"
who          > "$DIR/who.txt"
echo "$INPUT_JSON" > "$DIR/alerta.json"
echo "$(date -Is) coleta de evidencias em $DIR" >> "$LOG"
exit 0
