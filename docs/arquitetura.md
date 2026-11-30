# Arquitetura do laboratório

## Visão geral

O laboratório simula a infraestrutura da NovaTech Ltda.: uma estação de trabalho do setor Financeiro, um servidor de aplicação e um servidor web, monitorados por um servidor Wazuh central. Uma VM Kali, usada a partir da Fase 4, simula o atacante.

```mermaid
flowchart TB
    subgraph LAB["Rede do laboratório · Host-Only VirtualBox + VMnet3 · 10.10.10.0/24"]
        direction TB
        K["atacante (Kali)<br/>10.10.10.50"]
        S["wazuh-server · 10.10.10.10<br/>Manager · Indexer · Dashboard · NTP"]
        W["ws-financeiro01 · 10.10.10.20<br/>Wazuh Agent + Sysmon"]
        A["srv-app01 · 10.10.10.30<br/>Wazuh Agent + auditd"]
        N["srv-web01 · 10.10.10.40<br/>Wazuh Agent + Nginx"]
    end
    AN["Analista SOC"] -->|"443/TCP (adaptador 1)"| S
    W -->|"1514/TCP"| S
    A -->|"1514/TCP"| S
    N -->|"1514/TCP"| S
    K -. "ataques simulados" .-> W
    K -. "ataques simulados" .-> A
```

## Inventário de ativos

| Hostname | Função | Sistema | IP | vCPU | RAM | Grupos Wazuh |
| --- | --- | --- | --- | --- | --- | --- |
| wazuh-server | SIEM/XDR e NTP interno | Rocky Linux | 10.10.10.10 (adaptador 2) | 4 | 8 GB | — |
| ws-financeiro01 | Estação de trabalho | Windows 11 | 10.10.10.20 | 2 | 4 GB | windows-workstations |
| srv-app01 | Servidor de aplicação | Rocky Linux 10 (mínimo) | 10.10.10.30 | 1–2 | 2 GB | linux-servers |
| srv-web01 | Servidor web | Rocky Linux 10 (mínimo) + Nginx | 10.10.10.40 | 1 | 2 GB | linux-servers, web-servers |
| atacante | Simulação de ameaças | Kali Linux | 10.10.10.50 | 2 | 2–4 GB | — (não monitorado) |

## Rede

- **Hipervisores:** VirtualBox 7.x para o wazuh-server, os servidores Linux e o Kali; VMware Workstation para a estação Windows.
- **Rede do laboratório (`10.10.10.0/24`):** rede Host-Only do VirtualBox, com o host físico em `10.10.10.1`. A VM Windows entra nela pela `VMnet3` (bridged sobre o adaptador Host-Only). IPs fixos, sem gateway e sem DNS nesta interface.
- **Internet:** cada VM tem um segundo adaptador em NAT, com DHCP, usado só para atualizações.
- **wazuh-server com dois adaptadores:** o adaptador 1 mantém o IP original da instalação (os certificados do indexer e do dashboard dependem dele) e é usado para acessar o dashboard. O adaptador 2 está na rede do laboratório, com IP fixo, e recebe os agentes.
- **Resolução de nomes:** arquivo `hosts` idêntico em todas as VMs (não há servidor DNS no laboratório).

```
10.10.10.10  wazuh-server
10.10.10.20  ws-financeiro01
10.10.10.30  srv-app01
10.10.10.40  srv-web01
10.10.10.50  atacante
```

### Portas

| Porta | Protocolo | Origem → destino | Uso |
| --- | --- | --- | --- |
| 1514 | TCP | Agentes → wazuh-server | Envio de eventos |
| 1515 | TCP | Agentes → wazuh-server | Registro de agentes |
| 55000 | TCP | Dashboard → wazuh-server | API do Wazuh |
| 443 | TCP | Analista → wazuh-server | Dashboard |
| 9200 | TCP | Local no wazuh-server | Indexer (OpenSearch) |
| 123 | UDP | VMs → wazuh-server | NTP |

## Horário

O `wazuh-server` sincroniza com `a.ntp.br` e `b.ntp.br` (chrony) e atende as demais VMs (`allow 10.10.10.0/24`). Os Linux usam chrony com `server 10.10.10.10 iburst`; o Windows usa `w32tm` com `10.10.10.10,0x8`. Após restaurar um snapshot, o relógio é corrigido com `chronyc makestep` ou `w32tm /resync /force`.

## Configuração centralizada

Nenhum agente é configurado manualmente. Cada grupo tem um `agent.conf` no manager (`/var/ossec/etc/shared/<grupo>/agent.conf`), que é enviado automaticamente aos agentes. Os arquivos estão em [`configs/manager/shared/`](../configs/manager/shared/).

| Grupo | Telemetria | FIM | Outros |
| --- | --- | --- | --- |
| windows-workstations | Sysmon, PowerShell Operational, Defender (+ Security/System/Application padrão) | `hosts`, pastas Startup, chaves Run/RunOnce, políticas do Defender | Syscollector 10 min, SCA 1 h |
| linux-servers | auditd, `/var/log/secure` | Identidade, sudoers, SSH, cron, binários, `/tmp` | Syscollector 10 min, SCA 1 h |
| web-servers | Logs de acesso e erro do Nginx | Conteúdo do site e configuração do Nginx | SCA 1 h |

## Retenção de dados

Os índices `wazuh-alerts-*` e `wazuh-archives-*` são apagados após 30 dias pela política ISM [`configs/manager/ism-retencao-30d.json`](../configs/manager/ism-retencao-30d.json). Os eventos brutos (archives) ficam indexados para apoiar o desenvolvimento de detecções.

## Snapshots

| Snapshot | Momento |
| --- | --- |
| `00-baseline` | Fim da Fase 0: rede, hostnames, NTP e pacotes base |
| `01-fase1-agentes` | Fim da Fase 1: agentes ativos e telemetria validada |
| `02-fase2-monitoramento` | FIM e gestão de vulnerabilidades concluídos (22/11) |

## Decisões de arquitetura

| Decisão | Alternativa descartada | Motivo |
| --- | --- | --- |
| Wazuh 4.14.x | Wazuh 5.0 | O 5.0 ainda está em beta; o projeto precisa ser reproduzível |
| Rede Host-Only (+ NAT para internet) | Bridge | Ativos vulneráveis e ataques simulados não podem alcançar a rede doméstica |
| Windows no VMware, integrado pela `VMnet3` | Migrar o Windows para o VirtualBox | Preservar o ambiente Windows existente; a ponte entre a VMnet3 e a Host-Only resolve a comunicação |
| Segundo adaptador no wazuh-server | Trocar o IP do servidor | Os certificados do indexer e do dashboard dependem do IP original |
| NTP interno | Cada VM com sua própria fonte | Uma única referência de horário para a linha do tempo dos incidentes |
| Archives indexados | Apenas alertas | Detecções novas exigem ver eventos que nenhuma regra pega |
