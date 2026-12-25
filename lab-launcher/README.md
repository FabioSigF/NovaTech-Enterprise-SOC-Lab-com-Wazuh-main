# Lab Launcher

Liga as VMs do laboratório Wazuh, abre os terminais SSH e o dashboard.

## Requisitos
- Windows 10 ou 11 com Python 3.10 ou mais novo
- VirtualBox, VMware Workstation e o Cliente OpenSSH do Windows

## Instalação
Dê dois cliques em `instalar.bat`. Ele cria um ambiente isolado em `.venv`, instala as
dependências e cria dois atalhos na Área de Trabalho: uso normal e simulação.

Os comandos abaixo são a alternativa manual.

## Simulação (não toca em nenhuma VM)
Na pasta do programa:

    pip install -r requirements.txt
    python lab_launcher.py --demo

## Uso normal
    python lab_launcher.py

Na primeira vez, a tela Configurar pede:
1. o nome de cada VM no VirtualBox;
2. o arquivo `.vmx` do Windows;
3. o usuário e a senha das três Rocky.

Comece com só o `wazuh-server` marcado. Depois teste um perfil completo.

## Onde ficam os dados
- **Senhas:** Gerenciador de Credenciais do Windows, com o nome `LabLauncher`.
- **Configuração e chave SSH:** `%LOCALAPPDATA%\LabLauncher`. A chave não tem senha própria:
  quem tiver acesso à sua conta do Windows consegue entrar nas Rocky.

## Observações
- Se você trocar o usuário do `wazuh-server` em Configurar, ele precisa de `sudo` para a conferência dos agentes.
- O nome de cada agente no Wazuh deve ser igual ao nome da VM. Se não for, feche o programa e
  altere o campo `agente` em `config.json`.
- RAM reduzida pelo programa volta ao valor original na próxima vez que ele ligar a VM.
- As Rocky rodam em modo oculto, e cada uma abre um CMD já conectado por SSH.
- Ao ligar o `wazuh-server`, o programa acompanha indexer, manager e dashboard até responderem. Se um deles
  cair, reinicia o serviço uma vez; se não voltar, mostra as últimas linhas do registro dele.
- O dashboard abre já autenticado, em uma janela do Edge (ou Chrome) com perfil próprio, em
  `%LOCALAPPDATA%\LabLauncher\navegador`. O botão Reautenticar, no canto da página, funciona com o Lab Launcher
  aberto. Usuário e senha ficam em Configurar, e a senha é guardada no Gerenciador de Credenciais. Essa janela
  aceita controle por programas da sua própria conta do Windows, então use-a só para o Wazuh.
- No `wazuh-server`, o SSH entra como `root`, por chave. Na primeira vez, a chave é instalada pela conta admin
  (`usuario_admin` em `config.json`), sem mudar o `sshd_config`. Se a VM proibir root no SSH, o CMD abre com a
  conta admin já em `sudo -i`.
- Cada VM ligada tem os botões Reiniciar e Desligar. Os dois perguntam antes e oferecem fazer à força, para VMs
  travadas. Reiniciar refaz as conferências daquela VM e abre um CMD novo.
- Encerrar desliga todas as VMs, com o Wazuh por último. Se alguma não responder, força o desligamento.
- No primeiro uso, o programa pede para tirar o VirtualBox da economia de energia do Windows. Sem isso,
  Rocky em modo oculto pode travar ao iniciar (https://www.virtualbox.org/ticket/21985). O ajuste vale para
  `VBoxHeadless`, `VirtualBoxVM`, `VirtualBox`, `VBoxSVC`, `VBoxNetDHCP` e `VBoxNetNAT`. Para desfazer, em um CMD
  de administrador, repita para cada um:
  `powercfg /powerthrottling reset /path "C:\Program Files\Oracle\VirtualBox\VBoxHeadless.exe"`
- A VM Windows criptografada pede a senha do VMware ao encerrar. Ela fica no Gerenciador de Credenciais e é
  passada ao `vmrun` na linha de comando, visível por instantes a outros programas da sua conta.

## Testes
    pip install pytest
    python -m pytest

## Se algo falhar
A pasta `diagnostico` guarda `lab-launcher.log` e as imagens de tela das VMs. Ela não vai para o Git.
