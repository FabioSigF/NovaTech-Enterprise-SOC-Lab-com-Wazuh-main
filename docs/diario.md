# Diário de execução

Registro do que foi feito em cada sessão de trabalho, dos impasses encontrados e de como foram resolvidos.

**Legenda:** 🧱 avanço · ⚠️ impasse · ✅ solução · 💡 aprendizado

---

## Semana 1 — Planejamento e Fase 0

### Sábado, 14/11/2026 — Planejamento e criação das VMs

🧱 Defini o escopo do projeto: um SOC para a empresa fictícia NovaTech Ltda., com seis frentes (arquitetura, detecção, vulnerabilidades, FIM, resposta e postura de segurança) e um incidente completo no final. Cada fase tem um critério de conclusão.

🧱 Criei o repositório com a estrutura de pastas e as cinco VMs: `wazuh-server`, `ws-financeiro01`, `srv-app01`, `srv-web01` e `atacante`.

⚠️ **Impasse: Wazuh 4.14 ou Wazuh 5.0?** O Wazuh 5.0 traz novidades (regras Sigma, novo modelo de dados), mas ainda está em beta.
✅ Fiquei na linha 4.14.x, que é a estável. Além disso, a documentação e a comunidade da 4.x são muito mais maduras.

⚠️ **Impasse: rede em modo Bridge ou rede isolada?** O Bridge parecia mais simples, porque as VMs ganhariam IP do roteador de casa.
✅ Optei por uma NAT Network isolada (`10.10.10.0/24`). O laboratório vai ter ativos propositalmente vulneráveis e ataques simulados; em Bridge, tudo isso ficaria exposto à rede de casa (ou à rede de qualquer lugar onde o notebook estivesse). Além disso, a faixa de IP mudaria a cada rede Wi-Fi e quebraria a configuração dos agentes.

💡 Isolar o ambiente de testes é uma decisão de segurança, não só de infraestrutura.

---

### Domingo, 15/11/2026 — Fase 0 concluída

🧱 Criei a NAT Network `LabNovaTech` sem DHCP e configurei IP fixo, hostname e fuso horário em todas as VMs. Instalei os pacotes básicos que faltavam nas instalações mínimas do Rocky, criei o usuário administrativo `fabio.adm` nos servidores Linux e as contas `adm.local` e `maria.silva` no Windows.

🧱 Instalei o Nginx no `srv-web01` com uma página da NovaTech, que será alvo do FIM na Fase 2.

⚠️ **Impasse: a VM Windows não conseguia alcançar os servidores Linux.**

As VMs Linux estavam hospedadas no VirtualBox, enquanto a VM Windows 11 permanecia no VMware Workstation. Como a NAT Network do VirtualBox é uma rede interna ao hipervisor, a VM Windows não conseguia acessá-la diretamente.

✅ **Solução: integração das redes VMware e VirtualBox.**

Mantivemos o Windows 11 no VMware e configuramos uma interface de rede adicional para comunicação com o laboratório no VirtualBox. Para isso, criamos a rede virtual `VMnet3` no VMware, configurada em modo **Bridged**, vinculada ao adaptador Host-Only do VirtualBox.

A VM Windows passou a utilizar dois adaptadores de rede:

- **Adaptador 1 – NAT:** responsável pelo acesso à internet, recebendo configurações de rede automaticamente (DHCP).
- **Adaptador 2 – VMnet3:** responsável pela comunicação com as VMs Linux do laboratório, utilizando IP estático `10.10.10.20/24`, sem gateway ou DNS configurados.

A rede Host-Only do VirtualBox foi configurada na faixa `10.10.10.0/24`, permitindo a comunicação entre as máquinas:

| Máquina | Endereço IP |
|---|---|
| Host físico (VirtualBox Host-Only) | `10.10.10.1` |
| Wazuh Server | `10.10.10.10` |
| Windows 11 (VMware) | `10.10.10.20` |
| Linux Server | `10.10.10.30` |
| Web Server | `10.10.10.40` |
| Atacante | `10.10.10.50` |

Com essa configuração, preservamos o ambiente Windows no VMware, mantivemos os servidores Linux no VirtualBox e estabelecemos a comunicação entre as máquinas sem comprometer o acesso à internet.

⚠️ **Impasse: sincronização de horário.** Não conhecia bem o NTP (Network Time Protocol) e não sabia como configurar em sistemas diferentes. Caso você não conheça também, é um protocolo de rede utilizado para sincronizar os relógios dos computadores, evitando divergências entre os relógios. Para um SIEM, isso é extremamente importante, para que seja possível analisar a ordem correta dos ocorridos.

✅ Transformei o `wazuh-server` em servidor NTP interno (chrony, com `allow 10.10.10.0/24`), sincronizando com o NTP.br. Os Linux usam chrony apontando para ele e o Windows usa o `w32tm`.

💡 Sem horário sincronizado, a linha do tempo de um incidente fica errada. Também aprendi que, ao restaurar um snapshot, o relógio volta para a data do snapshot e precisa ser corrigido à mão (`chronyc makestep` / `w32tm /resync /force`).

🧱 Validei a comunicação por nome entre todas as VMs (via arquivo `hosts`) e tirei o snapshot `00-baseline` de cada uma.

---

## Semana 2 — Fase 1 e início da Fase 2

### Segunda-feira, 16/11/2026 — README

🧱 Escrevi a primeira versão do README, com o cenário, a arquitetura, o roadmap e a tabela de resultados (a ser preenchida ao fim de cada fase).

---

### Terça-feira, 17/11/2026 — Servidor e grupos

🧱 Conferi a saúde do `wazuh-server` (serviços, cluster do indexer, Filebeat e disco) e criei a política de retenção de 30 dias para os índices `wazuh-alerts-*` e `wazuh-archives-*`. Porém, por questões de memória, decidi diminuir essa retenção para apenas 3 dias.

🧱 Ativei o armazenamento dos eventos brutos (archives) para poder ver, na Fase 3, eventos que não geram alerta.

🧱 Criei os grupos `windows-workstations`, `linux-servers` e `web-servers`, com um `agent.conf` para cada.

💡 Importândia dos grupos `agent.conf`: Em vez de configurar individualmente cada agente, organizei as máquinas em grupos de acordo com seu sistema operacional e sua função na infraestrutura. Dessa forma, aplicamos configurações específicas para cada categoria de equipamento, tendo assim, um gerenciamento centralizado de agentes por grupos.

O arquivo `agent.conf` contém configurações centralizadas que o Wazuh Manager distribui aos agentes pertencentes a determinado grupo.

---

### Quarta-feira, 18/11/2026 — Agentes

🧱 Instalei os agentes no `srv-app01` e no `srv-web01` (este em dois grupos) e configurei as regras do auditd com as chaves `audit-wazuh-*`, que o ruleset padrão do Wazuh já reconhece.

🧱 O Windows já possui mecanismos nativos de auditoria, mas eles não oferecem, por padrão, toda a visibilidade necessária para uma investigação de segurança. É por isso que decidi adicionar o Sysmon, que monitora e registra atividades de baixo nível do sistema operacional diretamente no Visualizador de Eventos (Event Viewer). Além disso, o Sysmon permite personalizar o que será monitorado por meio de um arquivo de configuração XML. A configuração `sysmon-modular`, mantida pela comunidade, reúne regras organizadas em módulos para monitorar diferentes comportamentos.

![alt text](sysmon-test.png)

🧱 No Windows, habilitei o PowerShell Script Block Logging e configuramos as políticas de auditoria. Quando habilitado, ele registra o conteúdo dos blocos de script processados pelo PowerShell. 

🧱 Também ativei as políticas de auditoria e a linha de comando no evento 4688. O evento 4688 pertence ao Security Log e registra a criação de um novo processo. Depois instalei o agente. 

💡 O auditd (Linux Audit Daemon) é o serviço responsável por registrar eventos de auditoria no Linux, permitindo acompanhar atividades realizadas no sistema operacional, principalmente aquelas relacionadas à segurança, autenticação, permissões e alterações em arquivos críticos. Pode pensar nele como a versão do Event Viewer (Windows), para Linux (sem interface, é claro).

💡 Usei os GUIDs das subcategorias do `auditpol` em vez dos nomes, porque os nomes mudam conforme o idioma do Windows.

💡 Desativei o repositório do Wazuh nos Linux após instalar o agente, para um `dnf update` não atualizar o agente para uma versão maior que a do manager.

---

### Quinta-feira, 19/11/2026 — Validação da coleta e planejamento da Fase 2

🧱 Executei os testes de validação da Fase 1 (logon falho, Sysmon, 4688, 4104, criação de usuário, SSH falho, sudo, leitura do shadow e acesso web) e conferi cada evento no Threat Hunting ou nos archives. Resultado em [`simulations/fase1-validacao-coleta.md`](../simulations/fase1-validacao-coleta.md).

🧱 Snapshot `01-fase1-agentes` de todas as VMs. Planejei a Fase 2: FIM, gestão de vulnerabilidades e SCA.

---

### Sexta-feira, 20/11/2026 — FIM no Linux

🧱 Configurei o FIM em tempo real com *who-data* e *report_changes* nos arquivos críticos do Linux e no diretório do site.

![alt text](fimapp.png)

---

### Sábado, 21/11/2026 — Cenários de FIM no Linux

🧱 Executei os seis cenários de FIM no `srv-app01` e no `srv-web01` (alteração do `sshd_config`, persistência via cron, ferramenta em `/tmp`, permissão perigosa, exclusão e defacement do site), documentei os alertas e reverti cada alteração.

![alt text](srv-cenarios-2.1.4.png)
![alt text](srv-web01-2.1.4.png)

💡 Os alertas com *who-data* respondem as quatro perguntas de uma investigação: o que mudou, quando, quem mudou e com qual processo. As próprias reversões também geram alertas, o que mostra que mudanças legítimas ficam registradas.

---

### Domingo, 22/11/2026 — FIM no Windows, gestão de vulnerabilidades e SCA (Fase 2 concluída)

🧱 Configurei o FIM no Windows (arquivo `hosts`, pastas de inicialização e chaves `Run`/`RunOnce`) e executei os cenários, com a reversão de cada um.

💡 No Windows, o registro só é verificado em varreduras agendadas. Reduzi a frequência para 10 minutos no laboratório. O Sysmon (evento 13) vê a mesma alteração na hora, o que vai ser a base da regra DET-003.

🧱 Montei um cenário de teste com o 7-Zip desatualizado para validar o monitoramento da CVE-2025-0411 (contorno do Mark-of-the-Web, corrigida na versão 24.09). Em cerca de 10 minutos, o 7-Zip 24.08 apareceu no inventário e, em seguida, as CVEs associadas apareceram no módulo de vulnerabilidades, com alerta em Threat Hunting (`rule.groups:vulnerability-detector and agent.name:ws-financeiro01`).

![CVE-2025-0411 detectada no ws-financeiro01](img/ws-financeiro-cve.png)

🧱 Classifiquei a CVE como prioridade P1: apesar do CVSS 7.0 (severidade "alta", e não crítica), ela consta no catálogo KEV da CISA, ou seja, tem exploração confirmada. Atualizei o 7-Zip, aguardei o inventário seguinte e confirmei que a CVE saiu da lista do agente. Detalhes em [`reports/vulnerabilidades.md`](../reports/vulnerabilidades.md).

💡 Priorizar só pelo CVSS esconde o que está sendo explorado de verdade. A exploração ativa pesa mais que a nota.

🧱 Registrei a linha de base do SCA (estação Windows em 25%, política CIS Microsoft Windows 10 Enterprise v4.0.0), apliquei os scripts de hardening no Windows e nos Linux e documentei os riscos aceitos com seus controles compensatórios.

⚠️ **Impasse: a nota CIS do Windows não mudava depois do hardening.** Mesmo após aplicar o script e reiniciar a VM, o dashboard continuava em 25%.
✅ Dois motivos. Primeiro, a conta: a nota é aprovados ÷ (aprovados + reprovados), e com 107 aprovados e 311 reprovados cada controle corrigido soma só cerca de 0,24 ponto. Segundo, a avaliação exibida era anterior ao hardening. Conferi a configuração com o mesmo comando que o SCA executa (`secedit /export` + `Select-String`), forcei uma nova avaliação reiniciando o agente e acompanhei o campo **End scan**. Também acrescentei ao script a idade mínima de senha (`/minpwage:1`), que estava faltando. Resultado final: de 25% para 28%.

💡 Em um benchmark com centenas de controles, a nota geral é uma métrica ruim para mostrar uma correção pontual. Passei a acompanhar o status de cada controle escolhido, pelo ID, e a registrar antes e depois.

🧱 Snapshot `02-fase2-monitoramento` de todas as VMs. FIM e gestão de vulnerabilidades concluídos; o hardening CIS continuou nas sessões seguintes.

---

## Semana 3 — Hardening CIS e fechamento da Fase 2

### Segunda-feira, 23/11/2026 — Diagnóstico do SCA no Linux

🧱 Exportei os checks do SCA do `srv-app01` (37,7%: 60 aprovados e 99 reprovados, depois do primeiro script de hardening) e analisei cada falha para escolher o que corrigir.

⚠️ **Impasse: checks que não faziam sentido.** Cerca de 37 checks falhavam numa instalação mínima: pacotes que nem estavam instalados (CUPS, telnet, Samba) e permissões que já vinham corretas de fábrica (`/etc/passwd`, `/etc/shadow`).
✅ Esses checks procuram textos em inglês, como `package cups is not installed` e `Access: (0644/...)`. Com o sistema em português, a resposta vinha traduzida e o check falhava mesmo com o servidor em conformidade. Criei um override do serviço `wazuh-agent` com `LANG=C`, para que só o agente rode os comandos em inglês, sem mudar o idioma do sistema.

💡 Antes de confiar no número de uma ferramenta, vale conferir se ela está medindo certo. Na mesma análise encontrei três erros na própria política do Rocky Linux 10 (checks 40151, 40163 e 40149), documentados em [`reports/sca.md`](../reports/sca.md).

🧱 Montei o [`05-hardening-cis-rocky10.sh`](../configs/linux/05-hardening-cis-rocky10.sh) com 18 controles de maior valor: faillock, SSH restrito ao grupo `sshusers`, `sudo` com log próprio, `su` restrito, auditd desde o boot, envelhecimento de senhas e ajustes de sistema.

---

### Terça-feira, 24/11/2026 — Hardening do Linux e diagnóstico do Windows

🧱 Executei o script 05 nos dois servidores Linux. No `srv-app01` usei o parâmetro `sem-faillock`, porque ele é o alvo do brute force das Fases 4 e 6 e a conta travaria antes de a senha ser descoberta. Resultado nos dois: **34% → 67%** (55 → 108 aprovados).

| Antes | Depois |
| --- | --- |
| ![SCA srv-app01 antes](img/sca-srv-app01-antes.png) | ![SCA srv-app01 depois](img/sca-srv-app01-depois.png) |

💡 Os aprovados subiram 48, bem mais do que as 18 correções do script. A diferença veio dos checks que deixaram de falhar só por causa do idioma.

🧱 Exportei os checks do Windows (26,4%: 110 aprovados e 307 reprovados) e gerei o [`06-hardening-cis-windows.ps1`](../configs/windows/06-hardening-cis-windows.ps1) a partir das próprias regras do export, em blocos temáticos. Assim cada valor é exatamente o que o Wazuh confere.

⚠️ **Impasse: o mesmo problema de idioma no Windows, sem a mesma solução.** Os 27 checks de auditoria (seção 17) usam `auditpol` com nomes de subcategoria em inglês, que o Windows em português não reconhece. No Windows não há como mudar o idioma só do agente.
✅ Configurei as 27 políticas por GUID, que funciona em qualquer idioma (bloco H). Para que elas contem na nota, falta trocar o idioma das contas de sistema para inglês. Ficou como pendência.

---

### Sábado, 28/11/2026 — Hardening do Windows e fechamento da Fase 2

⚠️ **Impasse: "a execução de scripts foi desabilitada neste sistema".** O PowerShell bloqueou o script de hardening.
✅ Usei `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, que libera scripts só na janela atual, e `Unblock-File`, que remove a marca de arquivo baixado da internet (o mesmo Mark-of-the-Web da CVE do 7-Zip). Evitei mudar a política da máquina inteira, o que deixaria o Windows permanentemente mais fraco.

🧱 Apliquei os blocos A, B, C, D, E, X e H: autenticação, rede, logs de firewall e de eventos, proteção contra malware, RDP endurecido e políticas de auditoria. Resultado: **25% → 56%** (107 → 236 aprovados).

| Antes | Depois |
| --- | --- |
| ![SCA ws-financeiro01 antes](img/sca-ws-financeiro01-antes.png) | ![SCA ws-financeiro01 depois](img/sca-ws-financeiro01-depois.png) |

💡 Deixei de propósito para depois da Fase 6 os controles que bloqueariam os ataques simulados (bloqueio de conta em 5 tentativas, LSASS protegido, regras ASR, Network Protection e Credential Guard). Primeiro preciso testar as detecções; depois aplico a prevenção e repito os ataques para mostrar a diferença.

🧱 **Fase 2 concluída.** Detalhes de controles, riscos aceitos e pendências em [`reports/sca.md`](../reports/sca.md).

---

## Semana 4 — Fase 3: Detection Engineering

### Quarta-feira, 02/12/2026 — Atomic Red Team e o contorno do UAC

🧱 Reorganizei o `local_rules.xml` por sistema e por detecção, com um índice no topo, e atualizei os IDs MITRE obsoletos das regras do sysmon-modular (por exemplo, T1073 → T1574.002 e T1088 → T1548.002).

🧱 Executei os testes de T1548.002 (contorno do UAC com `fodhelper.exe` e `ComputerDefaults.exe`). O Wazuh detectou tudo com **regras nativas**: 92056 (nível 14), 92046, 92305 e 92306 (alteração de registro usada no contorno) e 92213 (nível 15, executável gravado numa pasta comum de malware).

![T1548.002 no ws-financeiro01](img/ws-financeiro-mitre1548.png)

💡 Antes de escrever uma regra, vale ver o que o Wazuh já pega sozinho. Neste caso, a cobertura nativa era completa.

---

### Quinta-feira, 03/12/2026 — DET-006 no Linux

🧱 Validei a DET-006 no `srv-app01`: a regra 100600 disparou duas vezes ao adicionar e remover um usuário do grupo `wheel` com `gpasswd`. O alerta traz o `auid 1001`, que identifica quem fez login mesmo com o comando rodando via `sudo`.

![DET-006 no srv-app01](img/srv-app-mitre1098.png)

💡 Junto com a DET-006 aparecem alertas "Audit: Deleted: /etc/." (regra 80791). Não é ataque: o `gpasswd` apaga um arquivo temporário ao reescrever o `/etc/group`. Registrei como ruído conhecido na ficha.

---

### Sexta-feira, 04/12/2026 — DET-002, DET-003 e DET-005 no Windows

🧱 **DET-002:** criei a conta e a coloquei no grupo Administradores. Dispararam a 100202 (conta criada) e a correlação 100201 (nível 14), que só existe porque a 100200 detectou a inclusão no grupo. No evento 4732, o grupo veio como `Administradores`, em português, o que confirmou a escolha de usar o SID `S-1-5-32-544` na regra.

![DET-002 no ws-financeiro01](img/ws-financeiro01-mitre1136.png)

🧱 **DET-003:** criei o valor `Updater` na chave `Run`. A 100300 disparou no mesmo segundo, com o processo e o executável no alerta.

![DET-003 no ws-financeiro01](img/ws-financeiro01-mitre1547.png)

💡 O evento bruto mostrou duas coisas. Os caminhos chegam com a barra invertida duplicada, o que justifica o `\\+` na regex. E o `ruleName` do sysmon-modular vem como `T1060,RunKey`, um formato diferente do que as regras 115001 a 115005 procuram. Isso explica por que a 115005 não disparou no teste do UAC.

💡 No terminal, o `grep` avisou "arquivo binário coincide com o padrão" no `archives.json`. Isso acontece quando o arquivo tem algum caractere fora do texto comum; o `grep -a` força a leitura como texto.

🧱 **DET-005:** o PowerShell com `-EncodedCommand` disparou a 100500 (nível 12). O teste de download em memória falhou porque o `srv-web01` não respondeu na porta 80; a confirmação da 100501 ficou pendente.

![DET-005 no ws-financeiro01](img/ws-financeiro01-mitre1059.png)

🧱 **Fase 3 concluída**, com DET-002, DET-003, DET-005 e DET-006 validadas e fichas em [`detections/`](../detections/). DET-001 e DET-004 ficaram para depois.

---

## Semana 5 — Fase 4: Simulação de ataques

### Sexta e sábado, 11-12/12/2026 — Atomic Red Team e a bateria de testes no Windows

🧱 Instalei o Invoke-AtomicRedTeam no ws-financeiro01 e executei as técnicas do plano, comparando o que as minhas regras pegam, o que as regras nativas pegam e o que escapa. Matriz completa em [`simulations/fase4-cobertura.md`](../simulations/fase4-cobertura.md).

**Resultado:** das 7 técnicas de Windows testadas, todas terminaram em detecção ou prevenção — 5 por regra própria, 2 por regra nativa, 1 prevenida com detecção genérica a melhorar.

⚠️ **Impasse: os atomics baixavam incompletos.** A pasta vinha com 354 técnicas e sem o T1562.001. Testei caminho curto, reinstalei, e no fim descobri que essa técnica simplesmente não existe nesta versão do Atomic Red Team (a lista vai de T1001 a T1690, sem o T1562).
✅ Validei a DET-004 sem o Atomic, com o comando que a regra procura (`Set-MpPreference`). Lição: não depender de uma única ferramenta; saber qual comportamento a regra detecta permite testar de outro jeito.

💡 **A DET-004 só pega o comportamento de script, não a digitação interativa.** Um `Set-MpPreference` digitado numa janela já aberta não cria processo novo, então não gera Sysmon evento 1 e a regra não dispara. Rodando como processo (`powershell.exe -Command "..."`), a 100401 pegou. Documentei a limitação na ficha DET-004.

### Sábado, 12/12/2026 — Incidente de infraestrutura no meio dos testes

⚠️ **Impasse grave: as regras de Sysmon e PowerShell pararam de disparar.** A DET-004 e a DET-005, que tinham funcionado na Fase 3, ficaram mudas. Os eventos existiam na VM (Sysmon e 4104 recentes), mas não chegavam ao Wazuh. As regras nativas de Security (tarefa agendada, evento 4698) continuavam funcionando.
✅ O `agent.conf` do grupo estava vazio no servidor (`<agent_config></agent_config>`), e os archives também estavam desligados. Uma restauração de snapshot do servidor reverteu a configuração. Restaurei o `agent.conf` e os archives a partir da configuração versionada no Git, reiniciei o agente, e as regras voltaram a disparar.

💡 Esse foi o episódio mais instrutivo da fase. Um "não detectado" pode ser falha de **regra** ou de **coleta**, e só dá para distinguir confirmando que o evento chega. E a configuração versionada no Git foi o que permitiu restaurar tudo rápido — o argumento vivo de "infraestrutura como código". Passei a confirmar cada detecção com `rule.id:...` logo após o teste, em vez de assumir que funciona.

### Detecções validadas na fase

| Técnica | Regra | Resultado |
| --- | --- | --- |
| T1547.001 (chave Run) | DET-003 / 100300 | Detectado (própria) |
| T1053.005 (tarefa agendada) | nativa 60228 | Detectado (nativa, nível 4) |
| T1562.001 (desativar Defender) | DET-004 / 100401 | Detectado (própria) |
| T1059.001 (PowerShell) | DET-005 / 100500, 100501 | Detectado (própria) |
| T1136.001 (conta local) | DET-002 / 100202 | Detectado (própria) |
| T1218.010 (regsvr32) | nativa 101101 | Prevenido (exit 5) + visível sem alerta útil |
| T1105 (certutil) | nativa 92213, 92205 | Detectado (nativa) |
| T1110.001 (brute force SSH) | DET-001 / 100101 | Detectado (própria) |
| T1098 (usermod → wheel) | DET-006 / 100600 | Detectado (própria) |


### Domingo, 13/12/2026 — Testes no Linux: brute force e escalada, e o snapshot de novo

🧱 Fechei as duas detecções próprias de Linux que faltavam, a partir do Kali e do srv-app01:

- **DET-001 (brute force SSH):** do Kali (10.10.10.50), 8 tentativas com senha errada via `sshpass` e depois um login válido. A 100101 (nível 13) disparou com `srcip` 10.10.10.50 — é a regra que marca "sucesso depois das falhas", o sinal de brute force que deu certo.
- **DET-006 (escalada via wheel):** confirmei que o `usermod -aG wheel` dispara a 100600, não só o `gpasswd` da Fase 3.

Com isso são **6 de 6 detecções próprias validadas**.

⚠️ **Impasse: a DET-006 não disparava, mesmo com o auditd capturando o `usermod` na origem.** No srv-app01 o `ausearch` mostrava o evento com a chave `audit-wazuh-c` e a palavra `wheel` — tudo que a regra pede. Mas no manager o archives não tinha nenhum evento de auditoria do srv-app01.
✅ Era o mesmo snapshot outra vez: o `agent.conf` do grupo `linux-servers` também tinha sido zerado, então o agente não lia mais o `/var/log/audit/audit.log`. Restaurei o arquivo da config versionada no Git, reiniciei o manager, e a 100600 voltou.

💡 O incidente do snapshot cegou **dois** grupos de agentes — o Windows e o Linux — em dias diferentes, e os dois foram recuperados da mesma pasta de configuração no Git. É o argumento de "infraestrutura como código" aparecendo duas vezes na mesma fase. Reforçou o hábito: depois de restaurar qualquer coisa, confirmar que o evento chega ao manager (`archives.json`) antes de culpar a regra.

---

### Quarta, 24/12/2026 — Fase 5: resposta automática e a caça ao gatilho fantasma

🧱 Liguei o Active Response. A vitrine é o `firewall-drop` no Linux: quando a DET-001 detecta brute force SSH, o Wazuh cria uma regra de `iptables` que derruba o IP do atacante por 10 minutos e a remove sozinho depois. Testado do Kali: as tentativas travaram no meio da rajada e o `active-responses.log` registrou o `add` e, após o timeout, o `delete`. Bloqueou **e** reverteu.

⚠️ **Impasse longo: o AR não agia, parecia quebrado.** A contenção de conta no Windows e o `firewall-drop` no Linux ficavam mudos, mesmo com as regras configuradas e os comandos no `ar.conf`. Passei por várias hipóteses — script, config do agente, `.cmd`, regra de correlação.

💡 **A causa real era um gatilho que nunca disparava.** O `firewall-drop` estava amarrado à DET-001a (regra 100100), e a 100100 encadeava `<if_sid>40111</if_sid>` — um pai que **não dispara neste ruleset**. O ataque estava sendo detectado o tempo todo, mas por outras regras (a 5551 do PAM, nível 10). Reapontei a DET-001a para a regra nativa de brute force do sshd (5712) e o bloqueio passou a agir na hora. Lição: um AR silencioso pode ser um gatilho que nunca chega, não o AR em si — confira qual regra realmente dispara antes de culpar a resposta.

⚠️ **Dois achados de caminho:**

- O Rocky Linux 10 traz o OpenSSH com `PerSourcePenalties` ligado por padrão (proteção de brute force embutida no próprio sshd). Ele bloqueava o Kali antes de o Wazuh ver falhas suficientes — desliguei no laboratório para o Wazuh ser quem responde.
- O Active Response de conta no Windows (`execd` com script `.cmd`) não despachou de forma confiável. Decisão madura: deixei a contenção de conta como **passo de runbook manual** (o comando foi validado na mão) e mantive o `firewall-drop` do Linux como a resposta automática. Automatizar ação agressiva no Windows nem sempre vale o risco.

✅ **Notificação no Slack validada.** Liguei a integração nativa do Wazuh com o Slack (`<integration>`, nível ≥ 12). O primeiro envio falhou por webhook errado; corrigido, o alerta chega no canal com regra, nível, agente e técnica MITRE. O `hook_url` é segredo e fica fora do Git — placeholder no `ossec.conf.trechos.xml`, URL real só no `ossec.conf` do servidor.

✅ **Coleta de evidências validada.** Um AR dispara em alertas graves de Linux (DET-001/100101 e DET-006/100600) e salva `ps`/`ss`/`last`/`who` em `/var/ossec/evidencias/<data-hora>`. Pegadinha: a primeira versão do script dependia do `jq` e falhava **em silêncio** quando ele não estava instalado (saía antes do `mkdir`). Reescrevi sem `jq` (checo o `command` com `grep`). Script versionado em [`active-response/coletar-evidencias.sh`](../active-response/coletar-evidencias.sh).

🧭 **Pendente da fase:** o `active-response/RUNBOOK.md` (5.4) e a Publicação 5.
