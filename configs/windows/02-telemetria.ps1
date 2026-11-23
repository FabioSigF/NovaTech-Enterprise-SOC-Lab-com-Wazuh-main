<#
  Fase 1 - Telemetria do ws-financeiro01
  Sysmon, PowerShell Script Block Logging e politicas de auditoria.
  Executar no PowerShell como Administrador, ANTES de instalar o agente Wazuh.
#>

# 1. Sysmon com a configuracao sysmon-modular (Olaf Hartong)
New-Item -ItemType Directory -Path C:\Tools\Sysmon -Force | Out-Null
Set-Location C:\Tools\Sysmon
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath . -Force
Invoke-WebRequest -Uri https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml -OutFile sysmonconfig.xml
.\Sysmon64.exe -accepteula -i sysmonconfig.xml

# 2. PowerShell Script Block Logging (evento 4104)
$k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord

# 3. Politicas de auditoria (GUIDs funcionam em qualquer idioma)
$subcategorias = @(
  "{0CCE9215-69AE-11D9-BED3-505054503030}",  # Logon
  "{0CCE9216-69AE-11D9-BED3-505054503030}",  # Logoff
  "{0CCE9217-69AE-11D9-BED3-505054503030}",  # Bloqueio de conta
  "{0CCE921B-69AE-11D9-BED3-505054503030}",  # Logon especial
  "{0CCE923F-69AE-11D9-BED3-505054503030}",  # Validacao de credenciais
  "{0CCE9235-69AE-11D9-BED3-505054503030}",  # Gerenciamento de contas de usuario
  "{0CCE9237-69AE-11D9-BED3-505054503030}",  # Gerenciamento de grupos de seguranca
  "{0CCE922B-69AE-11D9-BED3-505054503030}",  # Criacao de processos
  "{0CCE9227-69AE-11D9-BED3-505054503030}"   # Outros eventos de acesso a objetos (tarefas agendadas)
)
foreach ($s in $subcategorias) { auditpol /set /subcategory:$s /success:enable /failure:enable }

# Linha de comando no evento 4688
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Conferencia
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3
auditpol /get /category:*
