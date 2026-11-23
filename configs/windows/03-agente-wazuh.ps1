<#
  Fase 1 - Instalacao do agente Wazuh no ws-financeiro01
  Troque <VERSAO> pela versao exata do manager (wazuh-control info).
#>

$versao = "<VERSAO>"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$versao-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"

msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q `
  WAZUH_MANAGER="10.10.10.10" `
  WAZUH_AGENT_NAME="ws-financeiro01" `
  WAZUH_AGENT_GROUP="windows-workstations"

Start-Sleep -Seconds 15
Start-Service WazuhSvc
Get-Service WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
