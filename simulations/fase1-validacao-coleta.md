# Fase 1 — Validação da coleta de eventos

**Data:** 19/11/2026 · **Objetivo:** confirmar que cada fonte de telemetria chega ao wazuh-server antes de construir detecções.

Os eventos que geram alerta foram conferidos em **Threat Hunting**; os demais, em **Discover** com o index pattern `wazuh-archives-*`.

| # | Teste | Como foi gerado | Onde | Consulta | Resultado |
| --- | --- | --- | --- | --- | --- |
| 1 | Logon falho no Windows | Senha errada da maria.silva 3 vezes | Threat Hunting | `agent.name:ws-financeiro01 and data.win.system.eventID:4625` | ✅ |
| 2 | Processo criado (Sysmon) | Abrir `notepad.exe` | Archives | `data.win.system.eventID:1 and data.win.eventdata.image:*notepad*` | ✅ |
| 3 | Processo criado (4688) | Abrir `notepad.exe` | Archives | `data.win.system.eventID:4688` | ✅ |
| 4 | Script do PowerShell | `Get-Process \| Select-Object -First 1` | Archives | `data.win.system.eventID:4104` | ✅ |
| 5 | Usuário criado | `net user teste.fase1 ... /add` e `/delete` | Threat Hunting | `data.win.system.eventID:4720` | ✅ |
| 6 | SSH falho | `ssh naoexiste@10.10.10.30` | Threat Hunting | `agent.name:srv-app01 and rule.groups:authentication_failed` | ✅ |
| 7 | Uso de sudo | `sudo -i` com `fabio.adm` | Threat Hunting | `agent.name:srv-app01 and rule.description:*sudo*` | ✅ |
| 8 | Leitura do shadow | `sudo cat /etc/shadow` | Threat Hunting | `data.audit.key:audit-wazuh-r` | ✅ |
| 9 | Acesso web | `curl http://10.10.10.40/naoexiste` | Archives | `agent.name:srv-web01 and location:"/var/log/nginx/access.log"` | ✅ |

**Evidências:** prints em `docs/img/fase1/` (um por teste).

## Roteiro de diagnóstico usado quando um evento não aparece

1. O evento existe na origem? (Visualizador de Eventos; `ausearch -k <chave>`; arquivo de log.)
2. O agente está lendo a fonte? (nome do canal/arquivo no `ossec.log` do agente.)
3. O evento chegou ao manager? (`grep <agente> /var/ossec/logs/archives/archives.json`.)
4. Chegou ao manager mas não ao dashboard? (Filebeat e index pattern.)
