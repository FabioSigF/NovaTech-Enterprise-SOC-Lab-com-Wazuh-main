# Relatório de Security Configuration Assessment — NovaTech

**Status:** em andamento (Fase 2)

## 1. Resultado

| Ativo | Política CIS | Antes | Depois | Controles corrigidos | Riscos aceitos |
| --- | --- | --- | --- | --- | --- |
| ws-financeiro01 | | | | | |
| srv-app01 | | | | | |
| srv-web01 | | | | | |

Exportações dos controles reprovados: `sca-antes/` e `sca-depois/`.

## 2. Controles corrigidos

Scripts aplicados: [`configs/linux/04-hardening.sh`](../configs/linux/04-hardening.sh) e [`configs/windows/04-hardening.ps1`](../configs/windows/04-hardening.ps1).

| Ativo | ID do check | Controle | Correção aplicada |
| --- | --- | --- | --- |
| srv-app01 / srv-web01 | | SSH: `PermitRootLogin no` | `sshd_config.d/00-novatech.conf` |
| srv-app01 / srv-web01 | | SSH: `MaxAuthTries 4` | `sshd_config.d/00-novatech.conf` |
| srv-app01 / srv-web01 | | Senha mínima de 14 caracteres | `pwquality.conf` |
| srv-app01 / srv-web01 | | Módulos cramfs e squashfs desativados | `modprobe.d/novatech-cis.conf` |
| srv-app01 / srv-web01 | | Permissão 600 em `/etc/crontab` | `chmod 600` |
| ws-financeiro01 | | Senha mínima de 14 caracteres | `net accounts` |
| ws-financeiro01 | | Bloqueio de conta após tentativas | `net accounts` (limite 10) |
| ws-financeiro01 | | SMBv1 desativado | `Disable-WindowsOptionalFeature` |
| ws-financeiro01 | | Firewall ativo em todos os perfis | `Set-NetFirewallProfile` |
| ws-financeiro01 | | Conta Convidado desativada | `Disable-LocalUser` |

## 3. Riscos aceitos

| Controle | Decisão | Justificativa / controle compensatório |
| --- | --- | --- |
| `/tmp` em partição separada | Aceitar | Exigiria reparticionar o disco; o FIM monitora `/tmp` em tempo real |
| AIDE instalado | Aceitar | Função já coberta pelo FIM do Wazuh |
| Senha no GRUB | Aceitar | Acesso físico às VMs restrito ao administrador do laboratório |
| Bloqueio de conta em 10 tentativas (CIS sugere menos) | Aceitar | Equilíbrio entre proteção e o cenário de brute force da Fase 6 |
