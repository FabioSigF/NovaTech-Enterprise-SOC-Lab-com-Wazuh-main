<#
  Fase 2 - Hardening do ws-financeiro01 (controles CIS escolhidos)
  Executar no PowerShell como Administrador.
  Registrar a pontuacao do SCA antes e depois em reports/sca.md.
#>

# Politica de senhas e bloqueio de conta
# Limite de 10 tentativas: equilibrio entre protecao e o cenario de brute force da Fase 6
net accounts /minpwlen:14 /maxpwage:90 /uniquepw:24 /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15

# Desativar SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

# Firewall ativo em todos os perfis
Set-NetFirewallProfile -All -Enabled True

# Desativar a conta Convidado (SID terminado em -501)
Get-LocalUser | Where-Object { $_.SID -like "*-501" } | Disable-LocalUser
