# Fase 4 — Matriz de cobertura de detecção

**Ambiente:** ws-financeiro01 (Windows), srv-app01 (Linux), atacante (Kali) · **Ferramenta:** Atomic Red Team e testes manuais · **Data dos testes:** Windows 12/12/2026, Linux 13/12/2026

A matriz classifica cada técnica em uma de seis situações:

- ✅ **Detectado (própria):** uma regra NovaTech (DET) disparou.
- ✅ **Detectado (nativa):** só regras nativas do Wazuh dispararam, com nível relevante.
- 🛡️ **Prevenido:** o Defender, o SmartScreen ou o hardening bloqueou o teste.
- ⚠️ **Visível, sem alerta útil:** o evento existe, mas só uma regra genérica de baixo nível, ou nenhuma, disparou.
- ❌ **Não detectado:** nem alerta nem evento útil.
- ⛔ **Falha do teste:** o teste não executou.

## Windows (ws-financeiro01)

| # | Técnica | Teste | Regra | Nível | Resultado | Evidência |
| --- | --- | --- | --- | --- | --- | --- |
| W1 | T1547.001 Run Keys | New-ItemProperty em HKLM\...\Run | DET-003 / 100300 | 12 | ✅ Detectado (própria) | [img](../docs/img/fase4-w1-det003.png) |
| W2 | T1053.005 Scheduled Task | Atomic T1053.005-1 | nativa 60228 | 4 | ✅ Detectado (nativa), nível baixo | [img](../docs/img/fase4-w2-t1053.png) |
| W3 | T1562.001 Disable Defender | powershell.exe -Command "Set-MpPreference ..." | DET-004 / 100401 | 12 | ✅ Detectado (própria) | [img](../docs/img/fase4-w3-det004.png) |
| W4 | T1059.001 PowerShell | EncodedCommand + download em memória | DET-005 / 100500, 100501 | 12 | ✅ Detectado (própria) | [img](../docs/img/fase4-w4-det005.png) |
| W5 | T1136.001 Local Account | Atomic T1136.001-5 (New-LocalUser) | DET-002 / 100202 | 8 | ✅ Detectado (própria) | [img](../docs/img/fase4-w5-det002.png) |
| W6 | T1218.010 Regsvr32 | Atomic T1218.010-1 (scriptlet COM) | nativa 101101 (criação de processo) | 5 | 🛡️ Prevenido (exit 5) + ⚠️ visível sem alerta útil | [img](../docs/img/fase4-w6-regsvr32.png) |
| W7 | T1518.001 Security Software Discovery | Atomic | — | — | a registrar | — |
| W8 | T1087.001 Account Discovery | Atomic | — | — | a registrar | — |
| W9 | T1082 System Information Discovery | Atomic | — | — | a registrar | — |
| W10 | T1105 Ingress Tool Transfer | certutil download | nativa 92213 e 92205 | 15 / 9 | ✅ Detectado (nativa) | [img](../docs/img/fase4-w10-t1105.png) |

## Linux (srv-app01 e Kali)

| # | Técnica | Teste | Regra | Nível | Resultado | Evidência |
| --- | --- | --- | --- | --- | --- | --- |
| L1 | T1110.001 Brute Force SSH | sshpass do Kali (10.10.10.50): 8 falhas + login | DET-001 / 100100, 100101 | 10 / 13 | ✅ Detectado (própria) | [img](../docs/img/fase4-l1-det001.png) |
| L2 | T1098 Account Manipulation (wheel) | `usermod -aG wheel` (e `gpasswd`) | DET-006 / 100600 | 12 | ✅ Detectado (própria) | [img](../docs/img/fase4-l2-det006.png) |

## Resumo

Das 7 técnicas de Windows já testadas, todas terminaram em detecção ou prevenção:

- **5 por regra própria** (DET-002, DET-003, DET-004, DET-005 e a chave Run da DET-003)
- **2 por regra nativa** (T1053.005 e T1105)
- **1 prevenida** com detecção genérica a melhorar (T1218.010)

No Linux, as duas detecções próprias — DET-001 (brute force SSH, nível 13) e DET-006 (escalada via grupo wheel, nível 12) — dispararam.

As três técnicas de reconhecimento (W7, W8, W9) ainda precisam ser registradas.

## Lacunas e decisões

| Lacuna | Decisão |
| --- | --- |
| T1053.005 detectado só a nível 4 (regra nativa 60228) | Candidato a uma DET própria que eleve o nível da criação de tarefa agendada |
| T1218.010 (regsvr32) só gera a regra genérica 101101, nível 5, sem contexto MITRE | Candidato a uma DET própria para `regsvr32` executando scriptlet |
| Reconhecimento (T1518.001, T1087.001, T1082) | A testar; provável decisão de não criar regra por comando isolado, e sim uma regra de correlação de vários comandos de descoberta |

## Achados técnicos da fase

- **A DET-004 só pega o comportamento de script, não a digitação interativa.** `Set-MpPreference` digitado numa janela já aberta não cria processo novo, então não gera Sysmon evento 1; a regra dispara quando o comando roda via `powershell.exe -Command` (processo novo). Documentado na ficha DET-004.
- **O W5 do Atomic funcionou** porque o teste cria o usuário sem adicioná-lo ao grupo Administradores, então dispara só a 100202. A cadeia completa (100200 e 100201) foi validada na Fase 3 com o teste manual.
- **Incidente de infraestrutura:** durante os testes, uma restauração de snapshot do servidor reverteu o `agent.conf` do grupo e os archives, fazendo as regras baseadas em Sysmon e PowerShell pararem de disparar por falta de evento, não por erro de regra. Restaurado a partir da configuração versionada no Git.
- **O mesmo incidente atingiu o grupo Linux (13/12).** A DET-006 não disparava mesmo com o auditd capturando o `usermod` na origem: o `agent.conf` do grupo `linux-servers` também tinha sido zerado pelo snapshot, então o agente parou de ler o `/var/log/audit/audit.log` e nenhum evento de auditoria chegava ao manager. Restaurado do Git, a 100600 voltou. Dois grupos de agentes cegados pelo mesmo snapshot, em dias diferentes, os dois recuperados da config versionada.
