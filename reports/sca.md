# Relatório de Security Configuration Assessment — NovaTech

**Status:** concluído (Fase 2) · Últimas avaliações: srv-app01 em 24/11/2026, ws-financeiro01 em 28/11/2026

## 1. Resultado

| Ativo | Política CIS | Antes | Depois | Aprovados | Reprovados |
| --- | --- | --- | --- | --- | --- |
| ws-financeiro01 | CIS Microsoft Windows 10 Enterprise Benchmark v4.0.0 | 25% | **56%** | 107 → 236 | 311 → 182 |
| srv-app01 | CIS Rocky Linux 10 Benchmark v1.0.0 | 34% | **67%** | 55 → 108 | 104 → 51 |
| srv-web01 | CIS Rocky Linux 10 Benchmark v1.0.0 | 34% | **67%** | 55 → 108 | 104 → 51 |

A nota do SCA é aprovados ÷ (aprovados + reprovados); os checks não aplicáveis ficam fora da conta. O srv-web01 foi criado a partir da mesma instalação do srv-app01 e recebeu os mesmos scripts, com o mesmo resultado.

| srv-app01 — antes | srv-app01 — depois |
| --- | --- |
| ![SCA srv-app01 antes](../docs/img/sca-srv-app01-antes.png) | ![SCA srv-app01 depois](../docs/img/sca-srv-app01-depois.png) |

| ws-financeiro01 — antes | ws-financeiro01 — depois |
| --- | --- |
| ![SCA ws-financeiro01 antes](../docs/img/sca-ws-financeiro01-antes.png) | ![SCA ws-financeiro01 depois](../docs/img/sca-ws-financeiro01-depois.png) |

### Evolução

| Data | Ativo | Nota | Aprovados / reprovados | O que mudou |
| --- | --- | --- | --- | --- |
| 22/11 | srv-app01 | 34% | 55 / 104 | Linha de base |
| 23/11 | srv-app01 | 37,7% | 60 / 99 | [`04-hardening.sh`](../configs/linux/04-hardening.sh): SSH, senhas, módulos, crontab |
| 24/11 | srv-app01 | **67%** | 108 / 51 | [`05-hardening-cis-rocky10.sh`](../configs/linux/05-hardening-cis-rocky10.sh) + correção do idioma do agente |
| 22/11 | ws-financeiro01 | 25% | 107 / 311 | Linha de base |
| 24/11 | ws-financeiro01 | 26,4% | 110 / 307 | [`04-hardening.ps1`](../configs/windows/04-hardening.ps1): senhas, SMBv1, firewall, Convidado |
| 28/11 | ws-financeiro01 | **56%** | 236 / 182 | [`06-hardening-cis-windows.ps1`](../configs/windows/06-hardening-cis-windows.ps1), blocos A, B, C, D, E, X e H |

## 2. Achados sobre a própria medição

Antes de corrigir os servidores, foi preciso confirmar se a ferramenta estava medindo certo.

### 2.1 Falsos negativos por causa do idioma (pt-BR)

Vários checks procuram textos em inglês na saída de comandos do sistema. Com o sistema em português, a resposta vem traduzida e o check falha mesmo com o servidor em conformidade.

| Sistema | Checks afetados | Exemplo | Tratamento |
| --- | --- | --- | --- |
| Rocky Linux 10 | Cerca de 37: pacotes "não instalados" (`rpm -q`) e permissões de arquivos (`stat`) | `package cups is not installed` vira "o pacote cups não está instalado"; `Access:` vira "Acesso:" | Override do serviço `wazuh-agent` com `LANG=C` e `LC_ALL=C` (seção 0 do script 05). Só o agente passa a responder em inglês |
| Windows | 27 da seção 17 (políticas de auditoria via `auditpol`) | `auditpol /get /subcategory:"Logon"` não reconhece o nome em inglês, e a resposta "Êxito e Falha" não bate com "Success and Failure" | **Pendente:** trocar o idioma das contas de sistema para inglês. As políticas já foram configuradas pelo bloco H, por GUID |

No srv-app01, os aprovados subiram de 60 para 108 (+48), bem mais do que as 18 correções reais do script 05. A diferença é consistente com os checks que deixaram de falhar só por causa do idioma.

No Windows, o check 15500 (histórico de senhas) aparece como não aplicável porque o comando `secedit` excedeu o tempo limite do SCA, e não por falta de configuração.

### 2.2 Erros na própria política (Rocky Linux 10)

| Check | Problema | Consequência |
| --- | --- | --- |
| 40151 — idade mínima de senha | A regex tem um `^` no meio (`PASS_MIN_DAYS^\s*`) | Não passa nunca, mesmo configurado |
| 40163 — senhas sombreadas | Usa `\w+` para o nome do usuário, que não aceita ponto | Usuários como `fabio.adm` são contados como violação |
| 40149 — algoritmo de hash | O título aceita yescrypt, mas a regra exige SHA-512 | O padrão do Rocky 10 (yescrypt, mais forte) é reprovado |

## 3. Controles corrigidos

### 3.1 Primeira rodada (scripts 04)

| Ativo | Controle | Correção aplicada |
| --- | --- | --- |
| srv-app01 / srv-web01 | SSH: `PermitRootLogin no`, `MaxAuthTries 4` | `sshd_config.d/00-novatech.conf` |
| srv-app01 / srv-web01 | Senha mínima de 14 caracteres | `pwquality.conf` |
| srv-app01 / srv-web01 | Módulos cramfs e squashfs desativados | `modprobe.d/novatech-cis.conf` |
| srv-app01 / srv-web01 | Permissão 600 em `/etc/crontab` | `chmod 600` |
| ws-financeiro01 | Senha mínima de 14 caracteres e idade mínima de 1 dia | `net accounts` |
| ws-financeiro01 | Bloqueio de conta após 10 tentativas | `net accounts` |
| ws-financeiro01 | SMBv1 desativado | `Disable-WindowsOptionalFeature` |
| ws-financeiro01 | Firewall ativo em todos os perfis | `Set-NetFirewallProfile` |
| ws-financeiro01 | Conta Convidado desativada | `Disable-LocalUser` |

### 3.2 Segunda rodada — Linux ([`05-hardening-cis-rocky10.sh`](../configs/linux/05-hardening-cis-rocky10.sh))

| Área | Mudança | Checks |
| --- | --- | --- |
| Autenticação | faillock: bloqueio após 5 falhas por 15 minutos (só no srv-web01; ver riscos aceitos) | 40144, 40145, 40147 |
| SSH | `AllowGroups sshusers` e `MaxStartups 10:30:60` | 40120, 40133 |
| Privilégios | `sudo` com `use_pty` e log próprio; `su` restrito ao grupo vazio `sugroup` | 40138, 40139, 40143 |
| Auditoria | `audit=1`, `audit_backlog_limit=8192`, `keep_logs`, configuração em 640 | 40084, 40085, 40088, 40093 |
| Senhas | Validade de 365 dias, aviso com 7 dias, inativação após 30 dias | 40150, 40152, 40153 |
| Sistema | Banner sem versão do SO, TIPC desativado, `/dev/shm` com `noexec`, chrony sem root, rsyslog em 640 | 40044, 40077, 40026, 40054, 40102 |

### 3.3 Segunda rodada — Windows ([`06-hardening-cis-windows.ps1`](../configs/windows/06-hardening-cis-windows.ps1))

O script foi gerado a partir das próprias regras do export do SCA, então cada valor é exatamente o que o Wazuh confere. Cada linha do script cita o ID do check.

| Bloco | Conteúdo | Checks |
| --- | --- | --- |
| A | Contas e autenticação: NTLMv2, UAC, sem enumeração anônima, sem DLLs de terceiros no LSASS | 26 |
| B | Rede: assinatura SMB obrigatória, LLMNR e NetBIOS desativados, redirecionamento ICMP desligado | 22 |
| C | Visibilidade: logs do firewall nos 3 perfis, logs de eventos maiores (Segurança com 192 MB), transcrição do PowerShell | 22 |
| D | Exploração e malware: SmartScreen, detecção de PUA, Autorun desligado, spooler endurecido, WinRM restrito | 38 |
| E | RDP endurecido sem desligar o serviço: TLS, sem salvar senha, sem redirecionar unidades | 14 |
| X | Idade mínima de senha e aviso antes do logon | 3 |
| H | 27 políticas de auditoria da seção 17 (contam só após a troca de idioma) | 27 |

Os blocos F (serviços desnecessários) e G (privacidade) não foram aplicados.

## 4. Riscos aceitos

| Controle | Decisão | Justificativa / controle compensatório |
| --- | --- | --- |
| Partições separadas (`/tmp`, `/var`, `/home`...), 22 checks | Aceitar | Exigiria reinstalar o sistema; o FIM monitora `/tmp` em tempo real |
| AIDE instalado | Aceitar | Função já coberta pelo FIM do Wazuh |
| Senha no GRUB | Aceitar | Acesso físico às VMs restrito ao administrador do laboratório |
| Envio remoto de logs (40103) | Aceitar | O agente do Wazuh já centraliza os logs |
| Desligar o sistema quando o disco de auditoria encher (40089) | Aceitar | Risco de disponibilidade maior que o benefício no laboratório |
| Servidor web instalado no srv-web01 (40062) | Aceitar | É a função da máquina |
| Hash de senha SHA-512 (40149) | Aceitar | O yescrypt, padrão do Rocky 10, é mais forte |
| faillock no srv-app01 (40144, 40145, 40147) | Aceitar até a Fase 6 | O srv-app01 é o alvo do brute force das Fases 4 e 6; com o faillock, a conta travaria antes de a senha ser descoberta. Script executado com `sem-faillock` |
| Bloqueio de conta em 10 tentativas no Windows (CIS pede 5) | Aceitar até a Fase 6 | Equilíbrio entre proteção e o cenário de brute force |
| Serviços de RDP e SMB no Windows | Aceitar | Vetores dos cenários de ataque das Fases 4 e 6 |
| BitLocker, LAPS, Application Guard, Windows Update (cerca de 36 checks) | Aceitar | Dependem de TPM, Active Directory ou recursos ausentes na VM |

## 5. Controles adiados para depois da Fase 6

Estes controles bloqueariam os ataques simulados antes de as detecções serem testadas. O plano é aplicá-los depois da Fase 6 e repetir os testes do Atomic Red Team, para mostrar a prevenção funcionando.

- Bloqueio de conta em 5 tentativas no Windows e faillock no srv-app01
- LSASS como processo protegido (RunAsPPL)
- Regras ASR (Attack Surface Reduction) do Defender
- Network Protection do Defender
- Credential Guard e segurança baseada em virtualização (VBS)

## 6. Pendências

- [ ] Trocar o idioma das contas de sistema do Windows para inglês e registrar a nova nota (expectativa: cerca de 63%)
