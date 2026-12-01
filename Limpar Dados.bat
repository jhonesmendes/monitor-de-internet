@echo off
setlocal EnableExtensions
rem Zera o historico do monitor (medicoes, ocorrencias, speed tests, UniFi, fila de avisos e log)
rem para comecar a monitorar do zero. As CONFIGURACOES sao mantidas.
rem Os dados antigos NAO sao apagados: vao para uma pasta de backup com data e hora.

set "DATA=%USERPROFILE%\.monitor_link"
if defined LINKMON_HOME set "DATA=%LINKMON_HOME%"

if not exist "%DATA%\monitor.db" if not exist "%DATA%\monitor.log" (
  echo Nenhum dado encontrado em "%DATA%". Nada para limpar.
  pause
  exit /b 0
)

echo.
echo  ===============================================================
echo   LIMPAR DADOS DO MONITOR
echo  ===============================================================
echo   Sera zerado: medicoes, ocorrencias, testes de velocidade,
echo   historico UniFi, avisos pendentes e o arquivo de log.
echo.
echo   Sera mantido: todas as configuracoes (provedor, destinos,
echo   e-mail/Telegram/ntfy, UniFi, acesso remoto e senhas).
echo.
echo   Os dados atuais vao para uma pasta de backup (nao sao apagados).
echo  ===============================================================
echo.
choice /C SN /N /M "Confirmar limpeza? [S/N] "
if errorlevel 2 (
  echo Cancelado. Nada foi alterado.
  timeout /t 3 >nul
  exit /b 0
)

echo.
echo Parando o monitor...
schtasks /End /TN "Monitor de Internet" >nul 2>&1

rem Encerra o tunel de acesso remoto aberto pelo monitor (somente o dele)
if exist "%DATA%\cloudflared.pid" (
  set /p CFPID=<"%DATA%\cloudflared.pid"
  call taskkill /F /FI "PID eq %%CFPID%%" /FI "IMAGENAME eq cloudflared.exe" >nul 2>&1
  del "%DATA%\cloudflared.pid" >nul 2>&1
)

rem Espera o Windows liberar os arquivos do banco
timeout /t 4 >nul

for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd_HH-mm-ss"`) do set "TS=%%i"
if not defined TS set "TS=backup"
set "BK=%DATA%\backup\%TS%"
mkdir "%BK%" >nul 2>&1

set "FALHOU="
for %%f in (monitor.db monitor.db-wal monitor.db-shm monitor.log monitor.log.1 monitor.log.2 monitor.log.3) do (
  if exist "%DATA%\%%f" (
    move /Y "%DATA%\%%f" "%BK%\" >nul 2>&1
    if exist "%DATA%\%%f" set "FALHOU=1"
  )
)

if defined FALHOU (
  echo.
  echo ERRO: alguns arquivos ainda estao em uso e nao foram limpos.
  echo Se voce abriu o monitor manualmente ^(janela do Python^), feche-a e rode este arquivo de novo.
  echo O monitor sera iniciado novamente com os dados como estavam.
  schtasks /Run /TN "Monitor de Internet" >nul 2>&1
  pause
  exit /b 1
)

echo Iniciando o monitor com os dados zerados...
schtasks /Run /TN "Monitor de Internet" >nul 2>&1
if errorlevel 1 echo Aviso: nao consegui iniciar a tarefa. Rode o "Iniciar Monitor.bat".

echo.
echo Pronto! O monitoramento recomecou do zero.
echo Backup dos dados antigos: "%BK%"
echo Para liberar espaco, voce pode apagar a pasta "%DATA%\backup" quando quiser.
timeout /t 3 >nul
start "" "http://127.0.0.1:8765"
exit /b 0
