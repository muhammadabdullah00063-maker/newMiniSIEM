@echo off
net session >nul 2>&1
if %errorlevel%==0 goto admin
echo Requesting Administrator rights - needed to read the Windows Security log...
if "%~1"=="" powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
if not "%~1"=="" powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
exit /b

:admin
cd /d "%~dp0"

set /p "TOKEN=Enter shared token for connected devices: "
if not defined TOKEN (
    echo ERROR: A shared token is required.
    pause
    exit /b 1
)

if not exist siem.exe echo ERROR: siem.exe not found - build it first & pause & exit /b 1
if not exist minisiem.exe echo ERROR: minisiem.exe not found - build it first & pause & exit /b 1

rem "start_live.bat clean" wipes old live data first
if /i "%~1"=="clean" del live_events.csv blocklist.txt 2>nul
if not exist live_events.csv type nul > live_events.csv

rem answers typed into the console live monitor: 2 -> rules.txt, 10 -> live_events.csv
(echo 2& echo rules.txt& echo 10& echo live_events.csv) > live_input.tmp

echo Starting receiver, local collector, console live monitor and web GUI...
start "MiniSIEM Receiver" cmd /k python receiver.py --token %TOKEN%
timeout /t 2 /nobreak >nul
start "MiniSIEM Local Collector" cmd /k python collector.py --server http://127.0.0.1:8765 --token %TOKEN% --name %COMPUTERNAME%
start "MiniSIEM Live Monitor" cmd /k "minisiem.exe < live_input.tmp"
start "MiniSIEM GUI" cmd /k python gui_server.py --live
echo.
echo Receiver : port 8765
echo This PC  : collected as %COMPUTERNAME% (sent to the receiver on localhost)
echo GUI      : http://127.0.0.1:8080 (opens by itself)
echo Close the four windows to stop everything.
timeout /t 5 >nul