@echo off
:: Starts the AC3 Animus Synching server. Needs admin rights for WinDivert.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"

:: firewall: config (TCP 80), game servers (UDP 21005-21006), DNS for --dns-server (UDP 53)
netsh advfirewall firewall show rule name="AC3 Animus Synching HTTP" >nul 2>&1 || netsh advfirewall firewall add rule name="AC3 Animus Synching HTTP" dir=in action=allow protocol=TCP localport=80 remoteip=localsubnet >nul
netsh advfirewall firewall show rule name="AC3 Animus Synching UDP" >nul 2>&1 || netsh advfirewall firewall add rule name="AC3 Animus Synching UDP" dir=in action=allow protocol=UDP localport=21005-21006 remoteip=localsubnet >nul

netsh advfirewall firewall show rule name="AC3 Animus Synching DNS" >nul 2>&1 || netsh advfirewall firewall add rule name="AC3 Animus Synching DNS" dir=in action=allow protocol=UDP localport=53 remoteip=localsubnet >nul

title AC3 Animus Synching
python server\pivots.py %*
pause
