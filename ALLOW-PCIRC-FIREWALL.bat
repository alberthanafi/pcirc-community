REM Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
REM PCIRC - Property & Configuration Inventory Resource Center

@echo off
setlocal

title Allow PCIRC Windows Firewall
color 0B

echo ======================================================
echo          Allow PCIRC Through Windows Firewall
echo ======================================================
echo.
echo This adds a Windows Firewall rule for TCP port 5000.
echo Run this file as Administrator.
echo.

netsh advfirewall firewall add rule name="PCIRC Flask Server Port 5000" dir=in action=allow protocol=TCP localport=5000 profile=private

if errorlevel 1 (
    echo.
    echo [ERROR] Firewall rule could not be added.
    echo Right-click this BAT file and choose: Run as administrator
    pause
    exit /b 1
)

echo.
echo [OK] Firewall rule added for Private network, TCP port 5000.
echo Other devices can access:
echo   http://192.168.0.10:5000
pause
