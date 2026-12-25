$ErrorActionPreference = 'Stop'
$sh = New-Object -ComObject WScript.Shell
$mesa = [Environment]::GetFolderPath('Desktop')
foreach ($a in @(@('Lab Launcher', ''), @('Lab Launcher (simulacao)', ' --demo'))) {
    $l = $sh.CreateShortcut((Join-Path $mesa ($a[0] + '.lnk')))
    $l.TargetPath = Join-Path $PSScriptRoot '.venv\Scripts\pythonw.exe'
    $l.Arguments = '"' + (Join-Path $PSScriptRoot 'lab_launcher.py') + '"' + $a[1]
    $l.WorkingDirectory = $PSScriptRoot
    $l.Save()
}
