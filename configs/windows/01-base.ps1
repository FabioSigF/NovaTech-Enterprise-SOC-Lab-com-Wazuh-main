<#
  Fase 0 - Configuracao base do ws-financeiro01
  Executar no PowerShell como Administrador.
  As senhas sao pedidas interativamente e nunca ficam no script.
#>

# Rede (confira o nome do adaptador com Get-NetAdapter)
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.10.10.20 -PrefixLength 24 -DefaultGateway 10.10.10.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 1.1.1.1,8.8.8.8
Set-NetConnectionProfile -InterfaceAlias "Ethernet" -NetworkCategory Private

# Fuso horario e sincronizacao com o NTP interno (wazuh-server)
Set-TimeZone -Id "E. South America Standard Time"
w32tm /config /manualpeerlist:"10.10.10.10,0x8" /syncfromflags:manual /reliable:no /update
Restart-Service w32time
w32tm /resync /force

# Contas da NovaTech (SIDs funcionam em qualquer idioma do Windows)
$senhaAdm = Read-Host "Senha do adm.local" -AsSecureString
New-LocalUser -Name "adm.local" -Password $senhaAdm -FullName "Administrador local"
Add-LocalGroupMember -SID "S-1-5-32-544" -Member "adm.local"

$senhaUser = Read-Host "Senha da maria.silva" -AsSecureString
New-LocalUser -Name "maria.silva" -Password $senhaUser -FullName "Maria Silva - Financeiro"
Add-LocalGroupMember -SID "S-1-5-32-545" -Member "maria.silva"

# Ping de entrada e sem suspensao
netsh advfirewall firewall add rule name="Lab ICMPv4 In" protocol=icmpv4:8,any dir=in action=allow
powercfg /change standby-timeout-ac 0

# Resolucao de nomes do laboratorio
Add-Content -Path C:\Windows\System32\drivers\etc\hosts -Value @"
10.10.10.10  wazuh-server
10.10.10.20  ws-financeiro01
10.10.10.30  srv-app01
10.10.10.40  srv-web01
10.10.10.50  atacante
"@

# Nome da maquina (reinicia)
Rename-Computer -NewName "ws-financeiro01" -Restart
