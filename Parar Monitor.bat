@echo off
rem Para o monitor agora. Ele volta a iniciar no proximo logon do Windows.
rem Para desativar de vez:  schtasks /Change /TN "Monitor de Internet" /DISABLE
schtasks /End /TN "Monitor de Internet"

rem Encerra o tunel de acesso remoto aberto pelo monitor (somente o dele)
set "PIDFILE=%USERPROFILE%\.monitor_link\cloudflared.pid"
if defined LINKMON_HOME set "PIDFILE=%LINKMON_HOME%\cloudflared.pid"
if exist "%PIDFILE%" (
  set /p CFPID=<"%PIDFILE%"
  call taskkill /F /FI "PID eq %%CFPID%%" /FI "IMAGENAME eq cloudflared.exe" >nul 2>&1
  del "%PIDFILE%" >nul 2>&1
)

echo Monitor parado.
timeout /t 3 >nul
