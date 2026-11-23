# Active Response

Status: **Fase 5, ainda não iniciada.**

Respostas planejadas:

| Resposta | Gatilho | Exceções | Duração | Reversão |
| --- | --- | --- | --- | --- |
| Bloqueio de IP (`firewall-drop`) | DET-001 | IPs de gestão em `<white_list>` | 10 min | Automática pelo timeout |
| Desativar conta no Windows | DET-002 | Lista de administradores aprovados | Até análise | `net user <conta> /active:yes` |
| Coleta de evidências no Linux | Nível ≥ 12 | — | Pontual | — |
| Notificação | Nível ≥ 12 | — | Pontual | — |

Os scripts e o `RUNBOOK.md` entram nesta pasta durante a Fase 5.
