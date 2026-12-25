# Runbook de resposta a incidentes — NovaTech SOC

Procedimentos de resposta acionados pelas detecções do Wazuh, divididos entre respostas **automáticas** (Active Response) e **manuais** (executadas pelo analista). Fases do ciclo conforme NIST SP 800-61.

## Respostas automáticas (Active Response)

| Resposta | Gatilho | Ação | Exceções | Duração | Como reverter |
| --- | --- | --- | --- | --- | --- |
| Bloqueio de IP | DET-001a (100100) | `firewall-drop` cria um DROP no `iptables` do alvo | IPs de gestão na `white_list` | 600 s | Automático no timeout, ou `iptables -D` manual |
| Coleta de evidências | DET-001 (100101), DET-006 (100600) | Salva `ps`/`ss`/`last`/`who` em `/var/ossec/evidencias/<data-hora>` | — | Pontual | Não se aplica |
| Notificação | Qualquer alerta nível ≥ 12 | Integração Slack posta no canal | — | Pontual | Não se aplica |

## Respostas manuais

| Resposta | Gatilho | Por que é manual |
| --- | --- | --- |
| Desativar conta no Windows | DET-002 (100201) | Ação agressiva (desativar conta de usuário); mantida como decisão aprovada por analista. Comando validado: `net user <conta> /active:no` |

## Playbook por detecção

### DET-001 — Brute force SSH (100100 / 100101)
1. **Identificar** — confirme `srcip` e `dstuser` no alerta; o IP é interno conhecido ou externo?
2. **Conter** — o `firewall-drop` já bloqueou o IP por 10 min. Se a 100101 disparou (login após as falhas), isole a sessão.
3. **Erradicar** — troque a senha da conta atacada; revise `/var/log/secure` e o histórico do usuário.
4. **Recuperar** — se o IP for malicioso, mova para bloqueio permanente e registre o IOC. A pasta de evidências correspondente está em `/var/ossec/evidencias/`.

### DET-002 — Conta adicionada a Administradores, Windows (100200–100202)
1. **Identificar** — veja a conta criada e quem a criou (`SubjectUserName`).
2. **Conter** — desative a conta: `net user <conta> /active:no` (ação manual).
3. **Erradicar** — se não autorizada, exclua a conta e revise o que a sessão do criador executou.
4. **Recuperar** — se legítima, reative (`net user <conta> /active:yes`) e inclua na lista de administradores aprovados.

### DET-006 — Usuário adicionado ao grupo wheel, Linux (100600)
1. **Identificar** — converta o `auid` em usuário (`getent passwd <auid>`) e verifique se a mudança foi autorizada.
2. **Conter** — se não autorizada, remova do grupo: `sudo gpasswd -d <conta> wheel`.
3. **Erradicar** — revise `/var/log/sudo.log` e os logons do `auid`; a pasta de evidências já foi coletada automaticamente.
4. **Recuperar** — confirme que nenhuma outra conta foi elevada; documente.

### DET-003 / DET-004 / DET-005 — Windows (persistência, evasão de Defender, PowerShell)
1. **Identificar** — host, usuário e comando no alerta (Sysmon / PowerShell).
2. **Conter** — isole o host da rede se a atividade for confirmada maliciosa.
3. **Erradicar** — remova a persistência (chave Run, tarefa), reative o Defender, encerre o processo.
4. **Recuperar** — rode um scan completo; restaure a partir de um snapshot limpo se necessário.

## Pré-requisitos operacionais

- `white_list` no `ossec.conf` com os IPs de gestão **antes** de qualquer teste de bloqueio (senão o AR pode trancar o próprio administrador).
- Saída para `hooks.slack.com:443` no servidor Wazuh para a notificação funcionar.
- Scripts de AR em `/var/ossec/active-response/bin/` com dono `root:wazuh`, modo 750.
