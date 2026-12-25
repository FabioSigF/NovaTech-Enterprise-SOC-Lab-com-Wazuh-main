@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
echo === Instalacao do Lab Launcher ===

set "PY="
py -3 -c "import sys,tkinter;sys.exit(sys.version_info<(3,10))" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys,tkinter;sys.exit(sys.version_info<(3,10))" >nul 2>&1 && set "PY=python"
if not defined PY goto sem_python

if not exist ".venv\Scripts\python.exe" (
  echo Criando ambiente isolado...
  %PY% -m venv .venv || goto erro
)
echo Instalando dependencias...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt || goto erro
".venv\Scripts\python.exe" -c "import sistema, motor, demo, lab_launcher" || goto erro

echo Criando atalhos na Area de Trabalho...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0atalhos.ps1" || goto erro

where ssh >nul 2>&1 || echo AVISO: Cliente OpenSSH nao encontrado. Ative em Configuracoes, Recursos opcionais.
echo.
echo Pronto. Abra "Lab Launcher (simulacao)" na Area de Trabalho para testar primeiro.
pause
exit /b 0

:sem_python
echo Python 3.10 ou mais novo com tkinter nao foi encontrado.
echo Instale em https://www.python.org/downloads/ e rode este arquivo de novo.
pause
exit /b 1

:erro
echo.
echo A instalacao falhou. Copie as mensagens acima e envie na conversa.
pause
exit /b 1
