<#
================================================================================
 Fase 2b - Hardening CIS do ws-financeiro01 (politica Wazuh: cis_win10_enterprise)
 Gerado a partir do export do SCA (checks_4.csv): cada linha cita o ID do check.

 Uso (PowerShell como Administrador):
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\06-hardening-cis-windows.ps1                       # blocos recomendados A,B,C,D,E + X + H
   .\06-hardening-cis-windows.ps1 -Blocos A,B,C,D,E,F,G,X,H   # tudo

 Blocos:
   A  Contas, senhas e autenticacao            (26 checks)
   B  Rede e protocolos legados                (22 checks)
   C  Visibilidade: logs de firewall/eventos   (22 checks)
   D  Exploracao, malware e execucao           (38 checks)
   E  Remote Desktop endurecido                (14 checks)
   F  Servicos desnecessarios                  (26 checks)  opcional
   G  Superficie de ataque e privacidade       (64 checks)  opcional
   X  Ajustes fora do registro: idade minima de senha e aviso de logon (3 checks)
   H  Politicas de auditoria completas (27 checks; so contam depois de trocar o
      idioma das contas de sistema para ingles, ver o guia)

 NAO aplicados de proposito (documentar como risco aceito ou adiado):
   - Servicos de RDP (TermService, SessionEnv, UmRdpService): vetor da Fase 6
   - LanmanServer (SMB): usado nos cenarios de ataque
   - Bloqueio de conta em 5 tentativas, LSASS protegido (RunAsPPL), regras ASR,
     Network Protection, Credential Guard/VBS: bloqueariam os testes das
     Fases 4 e 6. Aplicar DEPOIS da Fase 6 e repetir os testes (prevencao).
   - BitLocker, LAPS, Application Guard, Windows Update: dependem de TPM,
     Active Directory ou recursos ausentes na VM.

 ANTES: snapshot da VM. DEPOIS: reiniciar a VM.
================================================================================
#>
param([string[]]$Blocos = @('A','B','C','D','E','X','H'))

$ErrorActionPreference = 'Stop'
$ts  = Get-Date -Format 'yyyyMMdd-HHmmss'
$bkp = "C:\NovaTech\hardening-$ts"
New-Item -ItemType Directory -Path $bkp -Force | Out-Null
Start-Transcript -Path "$bkp\execucao.log" | Out-Null

# --- Backup do registro e dos servicos ---------------------------------------
$chaves = @(
  'HKLM\SOFTWARE\Policies',
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies',
  'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKLM\SYSTEM\CurrentControlSet\Control\Lsa',
  'HKLM\SYSTEM\CurrentControlSet\Control\SAM',
  'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters',
  'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters',
  'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',
  'HKLM\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters',
  'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
)
$n = 0
foreach ($c in $chaves) { $n++; reg export $c "$bkp\reg-$n.reg" /y 2>$null | Out-Null }
Get-Service | Select-Object Name, StartType, Status | Export-Csv "$bkp\servicos.csv" -NoTypeInformation
Write-Host "[i] Backup em $bkp" -ForegroundColor Yellow

# --- Funcoes auxiliares --------------------------------------------------------
$script:ok = 0; $script:erro = 0
function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type) {
  try {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    $script:ok++
  } catch { $script:erro++; Write-Warning "Falhou: $Path\$Name -> $($_.Exception.Message)" }
}
function Desativar-Servico([string]$Nome) {
  $s = Get-Service -Name $Nome -ErrorAction SilentlyContinue
  if ($null -eq $s) { Write-Host "    (servico $Nome nao existe nesta edicao, ignorado)"; return }
  try {
    if ($s.Status -eq 'Running') { Stop-Service -Name $Nome -Force -ErrorAction SilentlyContinue }
    Set-Service -Name $Nome -StartupType Disabled
    $script:ok++
  } catch { $script:erro++; Write-Warning "Falhou ao desativar $Nome -> $($_.Exception.Message)" }
}

function Bloco-A {
    Write-Host '== Bloco A: Contas, senhas e autenticacao' -ForegroundColor Cyan
    # [15505] CIS 1.1.6 - Ensure Relax minimum password length limits is set to Enabled.
    Set-Reg 'HKLM:\System\CurrentControlSet\Control\SAM' 'RelaxMinimumPasswordLengthLimits' 1 DWord
    # [15510] CIS 2.3.1.1 - Ensure Accounts: Block Microsoft accounts is set to Users cant add or log on with Microsoft acc
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'NoConnectedUser' 3 DWord
    # [15525] CIS 2.3.7.1 - Ensure Interactive logon: Do not require CTRL+ALT+DEL is set to Disabled.
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableCAD' 0 DWord
    # [15526] CIS 2.3.7.2 - Ensure Interactive logon: Dont display last signed-in is set to Enabled.
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'DontDisplayLastUserName' 1 DWord
    # [15527] CIS 2.3.7.3 - Ensure Interactive logon: Machine account lockout threshold is set to 10 or fewer invalid logon
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'MaxDevicePasswordFailedAttempts' 10 DWord
    # [15528] CIS 2.3.7.4 - Ensure Interactive logon: Machine inactivity limit is set to 900 or fewer second(s), but not 0.
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 900 DWord
    # [15531] CIS 2.3.7.7 - Ensure Interactive logon: Number of previous logons to cache (in case domain controller is not 
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount' '4' String
    # [15533] CIS 2.3.7.9 - Ensure Interactive logon: Smart card removal behavior is set to Lock Workstation or higher.
    Set-Reg 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'ScRemoveOption' '1' String
    # [15544] CIS 2.3.10.3 - Ensure Network access: Do not allow anonymous enumeration of SAM accounts and shares is set to 
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous' 1 DWord
    # [15545] CIS 2.3.10.4 - Ensure Network access: Do not allow storage of passwords and credentials for network authentica
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'DisableDomainCreds' 1 DWord
    # [15554] CIS 2.3.11.1 - Ensure Network security: Allow Local System to use computer identity for NTLM is set to Enabled
    Set-Reg 'HKLM:\System\CurrentControlSet\Control\Lsa' 'UseMachineId' 1 DWord
    # [15560] CIS 2.3.11.7 - Ensure Network security: LAN Manager authentication level is set to Send NTLMv2 response only. 
    Set-Reg 'HKLM:\System\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel' 5 DWord
    # [15567] CIS 2.3.17.1 - Ensure User Account Control: Admin Approval Mode for the Built-in Administrator account is set 
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'FilterAdministratorToken' 1 DWord
    # [15569] CIS 2.3.17.3 - Ensure User Account Control: Behavior of the elevation prompt for standard users is set to Auto
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorUser' 0 DWord
    # [15573] CIS 2.3.17.7 - Ensure User Account Control: Switch to the secure desktop when prompting for elevation is set t
    Set-Reg 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'PromptOnSecureDesktop' 1 DWord
    # [15724] CIS 18.9.4.1 - Ensure Encryption Oracle Remediation is set to Enabled: Force Updated Clients.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' 'AllowEncryptionOracle' 0 DWord
    # [15915] CIS 18.9.4.2 - Ensure Remote host allows delegation of non- exportable credentials is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1 DWord
    # [15927] CIS 18.9.26.1 - Ensure Allow Custom SSPs and APs to be loaded into LSASS is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowCustomSSPsAPs' 0 DWord
    # [15896] CIS 2.3.11.11 - Ensure Network security: Restrict NTLM: Audit Incoming NTLM Traffic is set to Enable auditing f
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'AuditReceivingNTLMTraffic' 2 DWord
    # [15791] CIS 18.10.15.1 - Ensure Do not display the password reveal button is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI' 'DisablePasswordReveal' 1 DWord
    # [15793] CIS 18.10.15.3 - Ensure Prevent the use of security questions for local accounts is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'NoLocalPasswordResetQuestions' 1 DWord
    # [15755] CIS 18.9.28.1 - Ensure Block user from showing account details on sign-in is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'BlockUserFromShowingAccountDetailsOnSignin' 1 DWord
    # [15760] CIS 18.9.28.6 - Ensure Turn off picture password sign-in is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'BlockDomainPicturePassword' 1 DWord
    # [15874] CIS 18.10.82.2 - Ensure Sign-in and lock last interactive user automatically after a restart is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableAutomaticRestartSignOn' 1 DWord
    # [15780] CIS 18.10.6.1 - Ensure Allow Microsoft accounts to be optional is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'MSAOptional' 1 DWord
    # [15754] CIS 18.9.27.1 - Ensure Disallow copying of user input methods to the system account for sign-in is set to Enabl
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Control Panel\International' 'BlockUserInputMethodsForSignIn' 1 DWord
}

function Bloco-B {
    Write-Host '== Bloco B: Rede e protocolos legados' -ForegroundColor Cyan
    # [15534] CIS 2.3.8.1 - Ensure Microsoft network client: Digitally sign communications (always) is set to Enabled.
    Set-Reg 'HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature' 1 DWord
    # [15538] CIS 2.3.9.2 - Ensure Microsoft network server: Digitally sign communications (always) is set to Enabled.
    Set-Reg 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' 'RequireSecuritySignature' 1 DWord
    # [15539] CIS 2.3.9.3 - Ensure Microsoft network server: Digitally sign communications (if client agrees) is set to Ena
    Set-Reg 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' 'EnableSecuritySignature' 1 DWord
    # [15541] CIS 2.3.9.5 - Ensure Microsoft network server: Server SPN target name validation level is set to Accept if pr
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'SMBServerNameHardeningLevel' 1 DWord
    # [15693] CIS 18.5.5 - Ensure MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes is set 
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0 DWord
    # [15699] CIS 18.5.11 - Ensure MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitte
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters' 'TcpMaxDataRetransmissions' 3 DWord
    # [15700] CIS 18.5.12 - Ensure MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted is 
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'TcpMaxDataRetransmissions' 3 DWord
    # [15703] CIS 18.6.4.4 - Ensure Turn off multicast name resolution is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 DWord
    # [15705] CIS 18.6.8.1 - Ensure Enable insecure guest logons is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0 DWord
    # [15708] CIS 18.6.10.2 - Ensure Turn off Microsoft Peer-to-Peer Networking Services is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Peernet' 'Disabled' 1 DWord
    # [15709] CIS 18.6.11.2 - Ensure Prohibit installation and configuration of Network Bridge on your DNS domain network is 
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_AllowNetBridge_NLA' 0 DWord
    # [15710] CIS 18.6.11.3 - Ensure Prohibit use of Internet Connection Sharing on your DNS domain network is set to Enabled
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_ShowSharedAccessUI' 0 DWord
    # [15711] CIS 18.6.11.4 - Ensure Require domain users to elevate when setting a networks location is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_StdDomainUserSetLocation' 1 DWord
    # [15714] CIS 18.6.20.1 - Ensure Configuration of wireless settings using Windows Connect Now is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'DisableFlashConfigRegistrar' 0 DWord
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'DisableInBand802DOT11Registrar' 0 DWord
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'DisableUPnPRegistrar' 0 DWord
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'DisableWPDRegistrar' 0 DWord
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'EnableRegistrars' 0 DWord
    # [15715] CIS 18.6.20.2 - Ensure Prohibit access of the Windows Connect Now wizards is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI' 'DisableWcnUi' 1 DWord
    # [15717] CIS 18.6.21.2 - Ensure Prohibit connection to non-domain networks when connected to domain authenticated networ
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' 'fBlockNonDomain' 1 DWord
    # [15770] CIS 18.9.36.1 - Ensure Enable RPC Endpoint Mapper Client Authentication is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' 'EnableAuthEpResolution' 1 DWord
    # [15902] CIS 18.4.7 - Ensure NetBT NodeType configuration is set to Enabled: P-node (recommended).
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' 2 DWord
    # [15904] CIS 18.5.6 - Ensure MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds is set to Ena
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'KeepAliveTime' 300000 DWord
    # [15905] CIS 18.5.8 - Ensure MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway address
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'PerformRouterDiscovery' 0 DWord
    # [15756] CIS 18.9.28.2 - Ensure Do not display network selection UI is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontDisplayNetworkSelectionUI' 1 DWord
    # [15757] CIS 18.9.28.3 - Ensure Do not enumerate connected users on domain-joined computers is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontEnumerateConnectedUsers' 1 DWord
}

function Bloco-C {
    Write-Host '== Bloco C: Visibilidade: logs de firewall, eventos e PowerShell' -ForegroundColor Cyan
    # [15622] CIS 9.1.3 - Ensure Windows Firewall: Domain: Settings: Display a notification is set to No.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'DisableNotifications' 1 DWord
    # [15623] CIS 9.1.4 - Ensure Windows Firewall: Domain: Logging: Name is set to %SystemRoot%\System32\logfiles\firewal
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' 'LogFilePath' '%SystemRoot%\System32\logfiles\firewall\domainfw.log' String
    # [15624] CIS 9.1.5 - Ensure Windows Firewall: Domain: Logging: Size limit (KB) is set to 16,384 KB or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' 'LogFileSize' 16384 DWord
    # [15625] CIS 9.1.6 - Ensure Windows Firewall: Domain: Logging: Log dropped packets is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' 'LogDroppedPackets' 1 DWord
    # [15626] CIS 9.1.7 - Ensure Windows Firewall: Domain: Logging: Log successful connections is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' 'LogSuccessfulConnections' 1 DWord
    # [15630] CIS 9.2.3 - Ensure Windows Firewall: Private: Settings: Display a notification is set to No.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile' 'DisableNotifications' 1 DWord
    # [15631] CIS 9.2.4 - Ensure Windows Firewall: Private: Logging: Name is set to %SystemRoot%\System32\logfiles\firewa
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' 'LogFilePath' '%SystemRoot%\System32\logfiles\firewall\privatefw.log' String
    # [15632] CIS 9.2.5 - Ensure Windows Firewall: Private: Logging: Size limit (KB) is set to 16,384 KB or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' 'LogFileSize' 16384 DWord
    # [15633] CIS 9.2.6 - Ensure Windows Firewall: Private: Logging: Log dropped packets is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' 'LogDroppedPackets' 1 DWord
    # [15634] CIS 9.2.7 - Ensure Windows Firewall: Private: Logging: Log successful connections is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' 'LogSuccessfulConnections' 1 DWord
    # [15638] CIS 9.3.3 - Ensure Windows Firewall: Public: Settings: Display a notification is set to No.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' 'DisableNotifications' 1 DWord
    # [15639] CIS 9.3.4 - Ensure Windows Firewall: Public: Settings: Apply local firewall rules is set to No.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' 'AllowLocalPolicyMerge' 0 DWord
    # [15640] CIS 9.3.5 - Ensure Windows Firewall: Public: Settings: Apply local connection security rules is set to No.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' 'AllowLocalIPsecPolicyMerge' 0 DWord
    # [15641] CIS 9.3.6 - Ensure Windows Firewall: Public: Logging: Name is set to %SystemRoot%\System32\logfiles\firewal
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' 'LogFilePath' '%SystemRoot%\System32\logfiles\firewall\publicfw.log' String
    # [15642] CIS 9.3.7 - Ensure Windows Firewall: Public: Logging: Size limit (KB) is set to 16,384 KB or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' 'LogFileSize' 16384 DWord
    # [15643] CIS 9.3.8 - Ensure Windows Firewall: Public: Logging: Log dropped packets is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' 'LogDroppedPackets' 1 DWord
    # [15644] CIS 9.3.9 - Ensure Windows Firewall: Public: Logging: Log successful connections is set to Yes.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' 'LogSuccessfulConnections' 1 DWord
    # [15804] CIS 18.10.26.1.2 - Ensure Application: Specify the maximum log file size (KB) is set to Enabled: 32,768 or greater
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' 'MaxSize' 32768 DWord
    # [15806] CIS 18.10.26.2.2 - Ensure Security: Specify the maximum log file size (KB) is set to Enabled: 196,608 or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' 196608 DWord
    # [15808] CIS 18.10.26.3.2 - Ensure Setup: Specify the maximum log file size (KB) is set to Enabled: 32,768 or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' 'MaxSize' 32768 DWord
    # [15810] CIS 18.10.26.4.2 - Ensure System: Specify the maximum log file size (KB) is set to Enabled: 32,768 or greater.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' 'MaxSize' 32768 DWord
    # [15970] CIS 18.10.87.2 - Ensure Turn on PowerShell Transcription is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscripting' 1 DWord
}

function Bloco-D {
    Write-Host '== Bloco D: Exploracao, malware e execucao' -ForegroundColor Cyan
    # [15685] CIS 18.4.5 - Ensure Enable Structured Exception Handling Overwrite Protection (SEHOP) is set to Enabled.
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0 DWord
    # [15901] CIS 18.4.4 - Ensure Enable Certificate Padding is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' 1 DWord
    # [15733] CIS 18.9.13.1 - Ensure Boot-Start Driver Initialization Policy is set to Enabled: Good, unknown and bad but cri
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3 DWord
    # [15782] CIS 18.10.8.1 - Ensure Disallow Autoplay for non-volume devices is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1 DWord
    # [15783] CIS 18.10.8.2 - Ensure Set the default behavior for AutoRun is set to Enabled: Do not execute any autorun comma
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1 DWord
    # [15784] CIS 18.10.8.3 - Ensure Turn off Autoplay is set to Enabled: All drives.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 DWord
    # [15865] CIS 18.10.76.2.1 - Ensure Configure Windows Defender SmartScreen is set to Enabled: Warn and prevent bypass.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1 DWord
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' String
    # [15823] CIS 18.10.43.7.1 - Ensure Enable file hash computation feature is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine' 'EnableFileHashComputation' 1 DWord
    # [15828] CIS 18.10.43.12.1 - Ensure Configure Watson events is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Reporting' 'DisableGenericRePorts' 1 DWord
    # [15829] CIS 18.10.43.13.3 - Ensure Scan removable drives is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' 'DisableRemovableDriveScanning' 0 DWord
    # [15830] CIS 18.10.43.13.5 - Ensure Turn on e-mail scanning is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' 'DisableEmailScanning' 0 DWord
    # [15831] CIS 18.10.43.16 - Ensure Configure detection for potentially unwanted applications is set to Enabled: Block.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'PUAProtection' 1 DWord
    # [15887] CIS 18.10.92.2.1 - Ensure Prevent users from modifying settings is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection' 'DisallowExploitProtectionOverride' 1 DWord
    # [15879] CIS 18.10.89.1.3 - Ensure Disallow Digest authentication is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0 DWord
    # [15883] CIS 18.10.89.2.4 - Ensure Disallow WinRM from storing RunAs credentials is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'DisableRunAs' 1 DWord
    # [15884] CIS 18.10.90.1 - Ensure Allow Remote Shell Access is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS' 'AllowRemoteShellAccess' 0 DWord
    # [15719] CIS 18.7.1 - Ensure Allow Print Spooler to accept client connections is set to Disabled.
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 2 DWord
    # [15721] CIS 18.7.12 - Ensure Point and Print Restrictions: When updating drivers for an existing connection is set to
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings' 0 DWord
    # [15739] CIS 18.9.20.1.2 - Ensure Turn off downloading of print drivers over HTTP is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1 DWord
    # [15744] CIS 18.9.20.1.7 - Ensure Turn off printing over HTTP is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1 DWord
    # [15908] CIS 18.7.2 - Ensure Configure Redirection Guard is set to Enabled: Redirection Guard Enabled.
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RedirectionguardPolicy' 1 DWord
    # [15909] CIS 18.7.3 - Ensure Configure RPC connection settings: Protocol to use for outgoing RPC connections is set t
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RpcUseNamedPipeProtocol' 1 DWord
    # [15910] CIS 18.7.4 - Ensure Configure RPC connection settings: Use authentication for outgoing RPC connections is se
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RpcAuthentication' 0 DWord
    # [15911] CIS 18.7.5 - Ensure Configure RPC listener settings: Protocols to allow for incoming RPC connections is set 
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RpcProtocols' 7 DWord
    # [15912] CIS 18.7.7 - Ensure Configure RPC over TCP port is set to Enabled: 0.
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'RpcTcpPort' 0 DWord
    # [15914] CIS 18.7.10 - Ensure Manage processing of Queue-specific files is set to Enabled: Limit Queue-specific files 
    Set-Reg 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers' 'CopyFilesPolicy' 1 DWord
    # [15778] CIS 18.10.4.3 - Ensure Prevent non-admin users from installing packaged Windows apps is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx' 'BlockNonAdminUserInstall' 1 DWord
    # [15781] CIS 18.10.6.2 - Ensure Block launching Universal Windows apps with Windows Runtime API access from hosted conte
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'BlockHostedAppAccessWinRT' 1 DWord
    # [15957] CIS 18.10.18.1 - Ensure Enable App Installer is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableAppInstaller' 0 DWord
    # [15958] CIS 18.10.18.2 - Ensure Enable App Installer Experimental Features is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableExperimentalFeatures' 0 DWord
    # [15959] CIS 18.10.18.3 - Ensure Enable App Installer Hash Override is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableHashOverride' 0 DWord
    # [15960] CIS 18.10.18.6 - Ensure Enable App Installer ms-appinstaller protocol is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' 'EnableMSAppInstallerProtocol' 0 DWord
    # [15753] CIS 18.9.24.1 - Ensure Enumeration policy for external devices incompatible with Kernel DMA Protection is set t
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' 'DeviceEnumerationPolicy' 0 DWord
    # [15885] CIS 18.10.91.1 - Ensure Allow clipboard sharing with Windows Sandbox is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Sandbox' 'AllowClipboardRedirection' 0 DWord
    # [15886] CIS 18.10.91.2 - Ensure Allow networking in Windows Sandbox is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Sandbox' 'AllowNetworking' 0 DWord
    # [15786] CIS 18.10.11.1 - Ensure Allow Use of Camera is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Camera' 'AllowCamera' 0 DWord
    # [15790] CIS 18.10.14.1 - Ensure Require pin for pairing is set to Enabled: First Time OR Enabled: Always.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Connect' 'RequirePinForPairing' 1 DWord
    # [15785] CIS 18.10.9.1.1 - Ensure Configure enhanced anti-spoofing is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures' 'EnhancedAntiSpoofing' 1 DWord
}

function Bloco-E {
    Write-Host '== Bloco E: Remote Desktop endurecido (o RDP continua funcionando)' -ForegroundColor Cyan
    # [15836] CIS 18.10.57.2.2 - Ensure Do not allow passwords to be saved is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'DisablePasswordSaving' 1 DWord
    # [15838] CIS 18.10.57.3.3.1 - Ensure Allow UI Automation redirection is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'EnableUiaRedirection' 0 DWord
    # [15839] CIS 18.10.57.3.3.2 - Ensure Do not allow COM port redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableCcm' 1 DWord
    # [15840] CIS 18.10.57.3.3.3 - Ensure Do not allow drive redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableCdm' 1 DWord
    # [15841] CIS 18.10.57.3.3.4 - Ensure Do not allow location redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableLocationRedir' 1 DWord
    # [15842] CIS 18.10.57.3.3.5 - Ensure Do not allow LPT port redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableLPT' 1 DWord
    # [15843] CIS 18.10.57.3.3.6 - Ensure Do not allow supported Plug and Play device redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisablePNPRedir' 1 DWord
    # [15844] CIS 18.10.57.3.9.1 - Ensure Always prompt for password upon connection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fPromptForPassword' 1 DWord
    # [15845] CIS 18.10.57.3.9.2 - Ensure Require secure RPC communication is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fEncryptRPCTraffic' 1 DWord
    # [15846] CIS 18.10.57.3.9.3 - Ensure Require use of specific security layer for remote (RDP) connections is set to Enabled: S
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'SecurityLayer' 2 DWord
    # [15849] CIS 18.10.57.3.10.1 - Ensure Set time limit for active but idle Remote Desktop Services sessions is set to Enabled: 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'MaxIdleTime' 900000 DWord
    # [15850] CIS 18.10.57.3.10.2 - Ensure Set time limit for disconnected sessions is set to Enabled: 1 minute.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'MaxDisconnectionTime' 60000 DWord
    # [15967] CIS 18.10.57.3.3.7 - Ensure Do not allow WebAuthn redirection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableWebAuthn' 1 DWord
    # [15769] CIS 18.9.35.2 - Ensure Configure Solicited Remote Assistance is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0 DWord
}

function Bloco-F {
    Write-Host '== Bloco F: Servicos desnecessarios' -ForegroundColor Cyan
    # [15575] CIS 5.1 - Ensure Bluetooth Audio Gateway Service (BTAGService) is set to Disabled.
    Desativar-Servico 'BTAGService'
    # [15576] CIS 5.2 - Ensure Bluetooth Support Service (bthserv) is set to Disabled.
    Desativar-Servico 'bthserv'
    # [15577] CIS 5.4 - Ensure Downloaded Maps Manager (MapsBroker) is set to Disabled.
    Desativar-Servico 'MapsBroker'
    # [15578] CIS 5.6 - Ensure Geolocation Service (lfsvc) is set to Disabled.
    Desativar-Servico 'lfsvc'
    # [15582] CIS 5.10 - Ensure Link-Layer Topology Discovery Mapper (lltdsvc) is set to Disabled.
    Desativar-Servico 'lltdsvc'
    # [15585] CIS 5.13 - Ensure Microsoft iSCSI Initiator Service (MSiSCSI) is set to Disabled.
    Desativar-Servico 'MSiSCSI'
    # [15587] CIS 5.15 - Ensure Peer Name Resolution Protocol (PNRPsvc) is set to Disabled.
    Desativar-Servico 'PNRPsvc'
    # [15588] CIS 5.16 - Ensure Peer Networking Grouping (p2psvc) is set to Disabled.
    Desativar-Servico 'p2psvc'
    # [15589] CIS 5.17 - Ensure Peer Networking Identity Manager (p2pimsvc) is set to Disabled.
    Desativar-Servico 'p2pimsvc'
    # [15590] CIS 5.18 - Ensure PNRP Machine Name Publication Service (PNRPAutoReg) is set to Disabled.
    Desativar-Servico 'PNRPAutoReg'
    # [15591] CIS 5.19 - Ensure Print Spooler (Spooler) is set to Disabled.
    Desativar-Servico 'Spooler'
    # [15592] CIS 5.20 - Ensure Problem Reports and Solutions Control Panel Support (wercplsupport) is set to Disabled.
    Desativar-Servico 'wercplsupport'
    # [15593] CIS 5.21 - Ensure Remote Access Auto Connection Manager (RasAuto) is set to Disabled.
    Desativar-Servico 'RasAuto'
    # [15597] CIS 5.25 - Ensure Remote Procedure Call (RPC) Locator (RpcLocator) is set to Disabled.
    Desativar-Servico 'RpcLocator'
    # [15604] CIS 5.32 - Ensure SSDP Discovery (SSDPSRV) is set to Disabled.
    Desativar-Servico 'SSDPSRV'
    # [15605] CIS 5.33 - Ensure UPnP Device Host (upnphost) is set to Disabled.
    Desativar-Servico 'upnphost'
    # [15607] CIS 5.35 - Ensure Windows Error Reporting Service (WerSvc) is set to Disabled.
    Desativar-Servico 'WerSvc'
    # [15608] CIS 5.36 - Ensure Windows Event Collector (Wecsvc) is set to Disabled.
    Desativar-Servico 'Wecsvc'
    # [15609] CIS 5.37 - Ensure Windows Media Player Network Sharing Service (WMPNetworkSvc) is set to Disabled or Not I
    Desativar-Servico 'WMPNetworkSvc'
    # [15610] CIS 5.38 - Ensure Windows Mobile Hotspot Service (icssvc) is set to Disabled.
    Desativar-Servico 'icssvc'
    # [15612] CIS 5.40 - Ensure Windows PushToInstall Service (PushToInstall) is set to Disabled.
    Desativar-Servico 'PushToInstall'
    # [15615] CIS 5.44 - Ensure Xbox Accessory Management Service (XboxGipSvc) is set to Disabled.
    Desativar-Servico 'XboxGipSvc'
    # [15616] CIS 5.45 - Ensure Xbox Live Auth Manager (XblAuthManager) is set to Disabled.
    Desativar-Servico 'XblAuthManager'
    # [15617] CIS 5.46 - Ensure Xbox Live Game Save (XblGameSave) is set to Disabled.
    Desativar-Servico 'XblGameSave'
    # [15618] CIS 5.47 - Ensure Xbox Live Networking Service (XboxNetApiSvc) is set to Disabled.
    Desativar-Servico 'XboxNetApiSvc'
    # [15899] CIS 5.41 - Ensure Windows Remote Management (WS- Management) (WinRM) is set to Disabled.
    Desativar-Servico 'WinRM'
}

function Bloco-G {
    Write-Host '== Bloco G: Superficie de ataque e privacidade' -ForegroundColor Cyan
    # [15518] CIS 2.3.4.1 - Ensure Devices: Prevent users from installing printer drivers is set to Enabled.
    Set-Reg 'HKLM:\System\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1 DWord
    # [15672] CIS 18.1.1.1 - Ensure Prevent enabling lock screen camera is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenCamera' 1 DWord
    # [15673] CIS 18.1.1.2 - Ensure Prevent enabling lock screen slide show is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenSlideshow' 1 DWord
    # [15674] CIS 18.1.2.2 - Ensure Allow users to enable online speech recognition services is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' 'AllowInputPersonalization' 0 DWord
    # [15675] CIS 18.1.3 - Ensure Allow Online Tips is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'AllowOnlineTips' 0 DWord
    # [15704] CIS 18.6.5.1 - Ensure Enable Font Providers is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableFontProviders' 0 DWord
    # [15722] CIS 18.8.1.1 - Ensure Turn off notifications network usage is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' 'NoCloudApplicationNotification' 1 DWord
    # [15732] CIS 18.9.7.2 - Ensure Prevent device metadata retrieval from the Internet is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata' 'PreventDeviceMetadataFromNetwork' 1 DWord
    # [15734] CIS 18.9.19.2 - Ensure Configure registry policy processing: Do not apply during periodic background processing
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' 'NoBackgroundPolicy' 0 DWord
    # [15735] CIS 18.9.19.3 - Ensure Configure registry policy processing: Process even if the Group Policy objects have not 
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' 'NoGPOListChanges' 0 DWord
    # [15919] CIS 18.9.19.4 - Ensure Configure security policy processing: Do not apply during periodic background processing
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' 'NoBackgroundPolicy' 0 DWord
    # [15920] CIS 18.9.19.5 - Ensure Configure security policy processing: Process even if the Group Policy objects have not 
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' 'NoGPOListChanges' 0 DWord
    # [15736] CIS 18.9.19.6 - Ensure Continue experiences on this device is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableCdp' 0 DWord
    # [15738] CIS 18.9.20.1.1 - Ensure Turn off access to the Store is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoUseStoreOpenWith' 1 DWord
    # [15740] CIS 18.9.20.1.3 - Ensure Turn off handwriting personalization data sharing is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TabletPC' 'PreventHandwritingDataSharing' 1 DWord
    # [15741] CIS 18.9.20.1.4 - Ensure Turn off handwriting recognition error reporting is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports' 'PreventHandwritingErrorReports' 1 DWord
    # [15742] CIS 18.9.20.1.5 - Ensure Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com is s
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Internet Connection Wizard' 'ExitOnMSICW' 1 DWord
    # [15743] CIS 18.9.20.1.6 - Ensure Turn off Internet download for Web publishing and online ordering wizards is set to Enab
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoWebServices' 1 DWord
    # [15745] CIS 18.9.20.1.8 - Ensure Turn off Registration if URL connection is referring to Microsoft.com is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Registration Wizard Control' 'NoRegistration' 1 DWord
    # [15746] CIS 18.9.20.1.9 - Ensure Turn off Search Companion content file updates is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\SearchCompanion' 'DisableContentFileUpdates' 1 DWord
    # [15749] CIS 18.9.20.1.12 - Ensure Turn off the Windows Messenger Customer Experience Improvement Program is set to Enabled
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' 'CEIP' 2 DWord
    # [15750] CIS 18.9.20.1.13 - Ensure Turn off Windows Customer Experience Improvement Program is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows' 'CEIPEnable' 0 DWord
    # [15751] CIS 18.9.20.1.14 - Ensure Turn off Windows Error Reporting is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting' 'Disabled' 1 DWord
    # [15759] CIS 18.9.28.5 - Ensure Turn off app notifications on the lock screen is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DisableLockScreenAppNotifications' 1 DWord
    # [15762] CIS 18.9.31.1 - Ensure Allow Clipboard synchronization across devices is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowCrossDeviceClipboard' 0 DWord
    # [15763] CIS 18.9.31.2 - Ensure Allow upload of User Activities is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'UploadUserActivities' 0 DWord
    # [15764] CIS 18.9.33.6.1 - Ensure Allow network connectivity during connected-standby (on battery) is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9' 'DCSettingIndex' 0 DWord
    # [15765] CIS 18.9.33.6.2 - Ensure Allow network connectivity during connected-standby (plugged in) is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9' 'ACSettingIndex' 0 DWord
    # [15929] CIS 18.9.33.6.3 - Ensure Allow standby states (S1-S3) when sleeping (on battery) is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\abfc2519-3608-4c2a-94ea-171b0ed546ab' 'DCSettingIndex' 0 DWord
    # [15930] CIS 18.9.33.6.4 - Ensure Allow standby states (S1-S3) when sleeping (plugged in) is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\abfc2519-3608-4c2a-94ea-171b0ed546ab' 'ACSettingIndex' 0 DWord
    # [15772] CIS 18.9.47.5.1 - Ensure Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support p
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy' 'DisableQueryRemoteServer' 0 DWord
    # [15773] CIS 18.9.47.11.1 - Ensure Enable/Disable PerfTrack is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WDI\{9c5a40da-b965-4fc3-8781-88dd50a6299d}' 'ScenarioExecutionEnabled' 0 DWord
    # [15774] CIS 18.9.49.1 - Ensure Turn off the advertising ID is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo' 'DisabledByGroupPolicy' 1 DWord
    # [15775] CIS 18.9.51.1.1 - Ensure Enable Windows NTP Client is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient' 'Enabled' 1 DWord
    # [15779] CIS 18.10.5.1 - Ensure Let Windows apps activate with voice while the system is locked is set to Enabled: Force
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsActivateWithVoiceAboveLock' 2 DWord
    # [15787] CIS 18.10.13.1 - Ensure Turn off cloud consumer account state content is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableConsumerAccountStateContent' 1 DWord
    # [15788] CIS 18.10.13.2 - Ensure Turn off cloud optimized content is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableCloudOptimizedContent' 1 DWord
    # [15789] CIS 18.10.13.3 - Ensure Turn off Microsoft consumer experiences is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsConsumerFeatures' 1 DWord
    # [15794] CIS 18.10.16.1 - Ensure Allow Diagnostic Data is set to Enabled: Diagnostic data off (not recommended) or Enable
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0 DWord
    # [15796] CIS 18.10.16.3 - Ensure Disable OneSettings Downloads is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'DisableOneSettingsDownloads' 1 DWord
    # [15797] CIS 18.10.16.4 - Ensure Do not show feedback notifications is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'DoNotShowFeedbackNotifications' 1 DWord
    # [15798] CIS 18.10.16.5 - Ensure Enable OneSettings Auditing is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'EnableOneSettingsAuditing' 1 DWord
    # [15799] CIS 18.10.16.6 - Ensure Limit Diagnostic Log Collection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'LimitDiagnosticLogCollection' 1 DWord
    # [15800] CIS 18.10.16.7 - Ensure Limit Dump Collection is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'LimitDumpCollection' 1 DWord
    # [15801] CIS 18.10.16.8 - Ensure Toggle user control over Insider builds is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds' 'AllowBuildPreview' 0 DWord
    # [15815] CIS 18.10.37.1 - Ensure Turn off location is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' 'DisableLocation' 1 DWord
    # [15816] CIS 18.10.41.1 - Ensure Allow Message Service Cloud Sync is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Messaging' 'AllowMessageSync' 0 DWord
    # [15833] CIS 18.10.50.1 - Ensure Enable news and interests on the taskbar is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds' 'EnableFeeds' 0 DWord
    # [15834] CIS 18.10.51.1 - Ensure Prevent the usage of OneDrive for file storage is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' 'DisableFileSyncNGSC' 1 DWord
    # [15835] CIS 18.10.56.1 - Ensure Turn off Push To Install service is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\PushToInstall' 'DisablePushToInstall' 1 DWord
    # [15852] CIS 18.10.58.1 - Ensure Prevent downloading of enclosures is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds' 'DisableEnclosureDownload' 1 DWord
    # [15853] CIS 18.10.59.2 - Ensure Allow Cloud Search is set to Enabled: Disable Cloud Search.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCloudSearch' 0 DWord
    # [15854] CIS 18.10.59.3 - Ensure Allow Cortana is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortana' 0 DWord
    # [15855] CIS 18.10.59.4 - Ensure Allow Cortana above lock screen is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortanaAboveLock' 0 DWord
    # [15857] CIS 18.10.59.6 - Ensure Allow search and Cortana to use location is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowSearchToUseLocation' 0 DWord
    # [15858] CIS 18.10.63.1 - Ensure Turn off KMS Client Online AVS Validation is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform' 'NoGenTicket' 1 DWord
    # [15862] CIS 18.10.66.3 - Ensure Turn off the offer to update to the latest version of Windows is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'DisableOSUpgrade' 1 DWord
    # [15864] CIS 18.10.72.1 - Ensure Allow widgets is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' 'AllowNewsAndInterests' 0 DWord
    # [15868] CIS 18.10.78.1 - Ensure Enables or disables Windows Game Recording and Broadcasting is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' 'AllowGameDVR' 0 DWord
    # [15869] CIS 18.10.80.1 - Ensure Allow suggested apps in Windows Ink Workspace is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace' 'AllowSuggestedAppsInWindowsInkWorkspace' 0 DWord
    # [15921] CIS 18.9.20.1.10 - Ensure Turn off the Order Prints picture task is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoOnlinePrintsWizard' 1 DWord
    # [15922] CIS 18.9.20.1.11 - Ensure Turn off the Publish to Web task for files and folders is set to Enabled.
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoPublishingWizard' 1 DWord
    # [15968] CIS 18.10.59.7 - Ensure Allow search highlights is set to Disabled.
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'EnableDynamicContentInWSB' 0 DWord
    # [15969] CIS 18.10.80.2 - Ensure Allow Windows Ink Workspace is set to Enabled: On, but disallow access above lock OR Ena
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace' 'AllowWindowsInkWorkspace' 0 DWord
}

function Bloco-X {
    Write-Host '== Bloco X: ajustes fora do registro' -ForegroundColor Cyan
    # [15502] CIS 1.1.3 - Idade minima de senha de 1 dia
    net accounts /minpwage:1 | Out-Null; $script:ok++
    # [15529] [15530] CIS 2.3.7.5 / 2.3.7.6 - Aviso exibido antes do logon
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LegalNoticeCaption' 'NovaTech Ltda. - Acesso restrito' String
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LegalNoticeText' 'Este sistema e de uso exclusivo de usuarios autorizados da NovaTech. Todas as atividades sao monitoradas e registradas.' String
    # Complemento do [15970]: pasta e cabecalho das transcricoes do PowerShell
    New-Item -ItemType Directory -Path 'C:\ProgramData\PSTranscripts' -Force | Out-Null
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'OutputDirectory' 'C:\ProgramData\PSTranscripts' String
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableInvocationHeader' 1 DWord
}

function Bloco-H {
    Write-Host '== Bloco H: politicas de auditoria CIS (secao 17), por GUID' -ForegroundColor Cyan
    $g = @{
      'Credential Validation'          = '{0CCE923F-69AE-11D9-BED3-505054503030}'
      'Application Group Management'   = '{0CCE9239-69AE-11D9-BED3-505054503030}'
      'Security Group Management'      = '{0CCE9237-69AE-11D9-BED3-505054503030}'
      'User Account Management'        = '{0CCE9235-69AE-11D9-BED3-505054503030}'
      'PNP Activity'                   = '{0CCE9248-69AE-11D9-BED3-505054503030}'
      'Process Creation'               = '{0CCE922B-69AE-11D9-BED3-505054503030}'
      'Account Lockout'                = '{0CCE9217-69AE-11D9-BED3-505054503030}'
      'Group Membership'               = '{0CCE9249-69AE-11D9-BED3-505054503030}'
      'Logoff'                         = '{0CCE9216-69AE-11D9-BED3-505054503030}'
      'Logon'                          = '{0CCE9215-69AE-11D9-BED3-505054503030}'
      'Other Logon/Logoff Events'      = '{0CCE921C-69AE-11D9-BED3-505054503030}'
      'Special Logon'                  = '{0CCE921B-69AE-11D9-BED3-505054503030}'
      'Detailed File Share'            = '{0CCE9244-69AE-11D9-BED3-505054503030}'
      'File Share'                     = '{0CCE9224-69AE-11D9-BED3-505054503030}'
      'Other Object Access Events'     = '{0CCE9227-69AE-11D9-BED3-505054503030}'
      'Removable Storage'              = '{0CCE9245-69AE-11D9-BED3-505054503030}'
      'Audit Policy Change'            = '{0CCE922F-69AE-11D9-BED3-505054503030}'
      'Authentication Policy Change'   = '{0CCE9230-69AE-11D9-BED3-505054503030}'
      'Authorization Policy Change'    = '{0CCE9231-69AE-11D9-BED3-505054503030}'
      'MPSSVC Rule-Level Policy Change'= '{0CCE9232-69AE-11D9-BED3-505054503030}'
      'Other Policy Change Events'     = '{0CCE9234-69AE-11D9-BED3-505054503030}'
      'Sensitive Privilege Use'        = '{0CCE9228-69AE-11D9-BED3-505054503030}'
      'IPsec Driver'                   = '{0CCE9213-69AE-11D9-BED3-505054503030}'
      'Other System Events'            = '{0CCE9214-69AE-11D9-BED3-505054503030}'
      'Security State Change'          = '{0CCE9210-69AE-11D9-BED3-505054503030}'
      'Security System Extension'      = '{0CCE9211-69AE-11D9-BED3-505054503030}'
      'System Integrity'               = '{0CCE9212-69AE-11D9-BED3-505054503030}'
    }
    foreach ($k in $g.Keys) {
      auditpol /set /subcategory:"$($g[$k])" /success:enable /failure:enable | Out-Null
      if ($LASTEXITCODE -eq 0) { $script:ok++ } else { $script:erro++; Write-Warning "auditpol falhou: $k" }
    }
    # Garante que as subcategorias prevalecam sobre as categorias antigas
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1 DWord
}

# --- Execucao -------------------------------------------------------------------
foreach ($b in $Blocos) {
  $f = "Bloco-$($b.ToUpper())"
  if (Get-Command $f -ErrorAction SilentlyContinue) { & $f } else { Write-Warning "Bloco desconhecido: $b" }
}

Write-Host ""
Write-Host "Alteracoes aplicadas: $script:ok  |  Falhas: $script:erro" -ForegroundColor Green
Restart-Service WazuhSvc
Write-Host "Agente do Wazuh reiniciado. Reinicie a VM (Restart-Computer) para aplicar tudo." -ForegroundColor Yellow
Write-Host "Backup e log: $bkp"
Stop-Transcript | Out-Null
