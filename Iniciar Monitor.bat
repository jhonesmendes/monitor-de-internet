@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "PYEXE="

rem 1) Instalacoes conhecidas
if exist "%LocalAppData%\Programs\Python\RateioPython314\python.exe" set "PYEXE=%LocalAppData%\Programs\Python\RateioPython314\python.exe"
if not defined PYEXE if exist "%LocalAppData%\Programs\Python\Python314\python.exe" set "PYEXE=%LocalAppData%\Programs\Python\Python314\python.exe"

rem 2) Lancador "py": descobre o caminho real do python.exe
if not defined PYEXE (
  for /f "usebackq delims=" %%i in (`py -3 -c "import sys;print(sys.executable)" 2^>nul`) do set "PYEXE=%%i"
)

rem 3) python no PATH (o atalho da Microsoft Store nao imprime nada e e ignorado)
if not defined PYEXE (
  for /f "usebackq delims=" %%i in (`python -c "import sys;print(sys.executable)" 2^>nul`) do set "PYEXE=%%i"
)

if not defined PYEXE (
  echo Python nao encontrado. Instale Python 3.10 ou superior marcando "Add Python to PATH".
  pause
  exit /b 1
)

echo Usando Python: %PYEXE%
"%PYEXE%" --version
if errorlevel 1 (echo Falha ao executar Python.& pause& exit /b 1)

"%PYEXE%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 echo Aviso: dependencia opcional nao instalada; senhas ficarao no config.json.

rem pythonw.exe roda sem janela de console
set "PYWEXE=%PYEXE:python.exe=pythonw.exe%"
if not exist "%PYWEXE%" set "PYWEXE=%PYEXE%"

rem Speedtest oficial da Ookla (recomendado): mede contra servidores no Brasil e nao sofre o bloqueio 429 da Cloudflare
set "OOKLA="
if exist "%~dp0speedtest.exe" set "OOKLA=1"
if exist "%LocalAppData%\Microsoft\WinGet\Links\speedtest.exe" set "OOKLA=1"
if not defined OOKLA (
  where winget >nul 2>nul
  if errorlevel 1 (
    echo Speedtest da Ookla opcional: baixe em https://www.speedtest.net/apps/cli e coloque o speedtest.exe nesta pasta.
  ) else (
    echo.
    echo Teste de velocidade: o Speedtest oficial da Ookla e mais preciso e nao e bloqueado.
    choice /C SN /N /M "Instalar o Speedtest da Ookla? [S/N] "
    if not errorlevel 2 winget install --id Ookla.Speedtest.CLI -e --silent --accept-source-agreements --accept-package-agreements
  )
)

rem Acesso remoto (opcional): cloudflared, da Cloudflare, instalado pelo winget (fonte oficial)
set "CFD="
if exist "%~dp0cloudflared.exe" set "CFD=1"
if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" set "CFD=1"
if exist "%ProgramFiles%\cloudflared\cloudflared.exe" set "CFD=1"
where cloudflared >nul 2>nul && set "CFD=1"
if not defined CFD (
  where winget >nul 2>nul
  if errorlevel 1 (
    echo Acesso remoto opcional: baixe o cloudflared em https://github.com/cloudflare/cloudflared/releases
    echo e coloque o cloudflared.exe nesta pasta.
  ) else (
    echo.
    echo Acesso remoto: permite abrir o painel pelo celular de qualquer lugar, com senha.
    choice /C SN /N /M "Instalar o cloudflared da Cloudflare para isso? [S/N] "
    if not errorlevel 2 winget install --id Cloudflare.cloudflared -e --silent --accept-source-agreements --accept-package-agreements
  )
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; Stop-ScheduledTask -TaskName 'Monitor de Internet' -ErrorAction SilentlyContinue; $py='%PYWEXE%'; $script=Join-Path '%~dp0' 'monitor_link.py'; $action=New-ScheduledTaskAction -Execute $py -Argument ('\"'+$script+'\" --background') -WorkingDirectory '%~dp0'; $trigger=New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName 'Monitor de Internet' -Action $action -Trigger $trigger -Settings $settings -Description 'Monitora o link de internet em segundo plano' -Force | Out-Null; Start-Sleep -Seconds 2; Start-ScheduledTask -TaskName 'Monitor de Internet'"
if errorlevel 1 (echo Nao foi possivel registrar a inicializacao automatica.& pause& exit /b 1)

rem Icone do programa + atalhos na Area de Trabalho e no menu Iniciar (abrem o painel)
set "ICO=%USERPROFILE%\.monitor_link\monitor.ico"
if defined LINKMON_HOME set "ICO=%LINKMON_HOME%\monitor.ico"
"%PYEXE%" "%~dp0monitor_link.py" --write-icon >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "$nl=[Environment]::NewLine; $ico='%ICO%'; $url='[InternetShortcut]'+$nl+'URL=http://127.0.0.1:8765/'+$nl; if($ico -and (Test-Path $ico)){$url+='IconFile='+$ico+$nl+'IconIndex=0'+$nl}; $dirs=@([Environment]::GetFolderPath('Desktop'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')); foreach($d in $dirs){ if($d -and (Test-Path $d)){ Remove-Item (Join-Path $d 'Monitor de Internet.lnk') -ErrorAction SilentlyContinue; Set-Content -LiteralPath (Join-Path $d 'Monitor de Internet.url') -Value $url -Encoding Default } }"
if errorlevel 1 (echo Aviso: nao foi possivel criar os atalhos.) else (echo Atalho "Monitor de Internet" criado na Area de Trabalho e no menu Iniciar.)

echo Monitor configurado para iniciar com o Windows, em segundo plano.
timeout /t 4 >nul
start "" "http://127.0.0.1:8765"
exit /b 0
