REM Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
REM PCIRC - Property & Configuration Inventory Resource Center

@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ================================================================
REM  PCIRC v1.4.0 Community Edition
REM  One-Click Network Launcher for Windows
REM
REM  Purpose:
REM    - Start PCIRC safely on the local network.
REM    - Prepare Python virtual environment and dependencies.
REM    - Preserve the existing database and create a startup backup.
REM    - Write startup/runtime logs for troubleshooting.
REM    - Auto-detect LAN IP address instead of using a fixed IP.
REM ================================================================

cd /d "%~dp0"
title PCIRC v1.4.0 Community Edition - Network Launcher
color 0A

REM =========================
REM User-adjustable settings
REM =========================
set "PCIRC_VERSION=PCIRC v1.4.0 Community Edition"
set "PORT=5000"
set "APP_FILE=app.py"
set "LOG_DIR=logs"
set "BACKUP_DIR=backups"
set "INSTANCE_DIR=instance"
set "DB_FILE=%INSTANCE_DIR%\pcirc.db"
set "ROOT_DB_FILE=pcirc.db"
set "LOG_FILE=%LOG_DIR%\pcirc-server.log"
set "STARTUP_LOG=%LOG_DIR%\pcirc-startup.log"
set "RESTART_ON_CRASH=1"
set "AUTO_BACKUP_DB=1"
set "OPEN_BROWSER=1"
set "OPEN_FIREWALL=0"
set "MAX_LOG_SIZE_BYTES=5242880"
set "HEALTHCHECK_SECONDS=20"

REM =========================
REM Folder preparation
REM =========================
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%"
if not exist "%INSTANCE_DIR%" mkdir "%INSTANCE_DIR%"

REM =========================
REM Timestamp generation
REM =========================
for /f %%I in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%I"

REM =========================
REM Rotate large server log
REM =========================
if exist "%LOG_FILE%" (
    for %%A in ("%LOG_FILE%") do set "LOG_SIZE=%%~zA"
    if defined LOG_SIZE (
        if !LOG_SIZE! GEQ %MAX_LOG_SIZE_BYTES% (
            move /Y "%LOG_FILE%" "%LOG_DIR%\pcirc-server-%STAMP%.log" >nul
        )
    )
)

REM =========================
REM Detect active LAN IPv4
REM =========================
set "HOST_IP="
for /f "usebackq delims=" %%I in (`powershell -NoProfile -Command "$ip=(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address } | Select-Object -First 1 -ExpandProperty IPv4Address | Select-Object -First 1 -ExpandProperty IPAddress); if(-not $ip){$ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' } | Select-Object -First 1 -ExpandProperty IPAddress)}; Write-Output $ip"`) do set "HOST_IP=%%I"

if "%HOST_IP%"=="" set "HOST_IP=127.0.0.1"
set "LOCAL_URL=http://127.0.0.1:%PORT%"
set "LAN_URL=http://%HOST_IP%:%PORT%"

REM =========================
REM Write startup header
REM =========================
>> "%STARTUP_LOG%" echo ================================================================
>> "%STARTUP_LOG%" echo [%DATE% %TIME%] Starting %PCIRC_VERSION%
>> "%STARTUP_LOG%" echo Working directory: %CD%
>> "%STARTUP_LOG%" echo PC Name: %COMPUTERNAME%
>> "%STARTUP_LOG%" echo Windows User: %USERNAME%
>> "%STARTUP_LOG%" echo LAN URL: %LAN_URL%
>> "%STARTUP_LOG%" echo Local URL: %LOCAL_URL%

REM =========================
REM Validate required app file
REM =========================
if not exist "%APP_FILE%" (
    echo [ERROR] %APP_FILE% not found in this folder.
    echo [FIX] Put this launcher inside the main PCIRC folder, beside %APP_FILE%.
    >> "%STARTUP_LOG%" echo [ERROR] Missing %APP_FILE%.
    pause
    exit /b 1
)

REM =========================
REM Validate Python availability
REM =========================
where py >nul 2>&1
if errorlevel 1 (
    where python >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Python not found.
        echo [FIX] Install Python 3, then tick "Add Python to PATH" during installation.
        >> "%STARTUP_LOG%" echo [ERROR] Python executable not found.
        pause
        exit /b 1
    ) else (
        set "PYTHON_BOOTSTRAP=python"
    )
) else (
    set "PYTHON_BOOTSTRAP=py"
)

REM =========================
REM Block launch when port is already used
REM =========================
powershell -NoProfile -Command "if(Get-NetTCPConnection -LocalPort %PORT% -ErrorAction SilentlyContinue){exit 1}else{exit 0}" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Port %PORT% is already in use.
    echo [FIX] Close the other PCIRC/server window, or change PORT inside this BAT file.
    >> "%STARTUP_LOG%" echo [ERROR] Port %PORT% already in use.
    pause
    exit /b 1
)

REM =========================
REM Create virtual environment if missing
REM =========================
if not exist ".venv\Scripts\activate.bat" (
    echo [SETUP] Creating Python virtual environment...
    %PYTHON_BOOTSTRAP% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Could not create Python virtual environment.
        >> "%STARTUP_LOG%" echo [ERROR] Virtual environment creation failed.
        pause
        exit /b 1
    )
)

call ".venv\Scripts\activate.bat"

REM =========================
REM Show Python version
REM =========================
for /f "delims=" %%I in ('python --version 2^>^&1') do set "PYTHON_VERSION=%%I"
>> "%STARTUP_LOG%" echo Python: %PYTHON_VERSION%

REM =========================
REM Upgrade pip and install dependencies
REM =========================
echo [SETUP] Updating pip...
python -m pip install --upgrade pip >> "%STARTUP_LOG%" 2>&1
if errorlevel 1 (
    echo [WARNING] Pip upgrade failed. Continuing with existing pip.
    >> "%STARTUP_LOG%" echo [WARNING] Pip upgrade failed.
)

if exist "requirements.txt" (
    echo [SETUP] Installing/checking requirements.txt...
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Could not install requirements.txt.
        >> "%STARTUP_LOG%" echo [ERROR] Requirements installation failed.
        pause
        exit /b 1
    )
) else (
    echo [WARNING] requirements.txt not found. Skipping dependency installation.
    >> "%STARTUP_LOG%" echo [WARNING] requirements.txt not found.
)

REM =========================
REM Safe database handling
REM =========================
if not exist "%DB_FILE%" (
    if exist "%ROOT_DB_FILE%" (
        echo [SETUP] First run detected. Copying %ROOT_DB_FILE% to %DB_FILE%...
        copy /Y "%ROOT_DB_FILE%" "%DB_FILE%" >nul
        >> "%STARTUP_LOG%" echo Copied %ROOT_DB_FILE% to %DB_FILE%.
    ) else (
        echo [WARNING] No %DB_FILE% or %ROOT_DB_FILE% found.
        echo [WARNING] PCIRC may create a fresh database depending on app.py.
        >> "%STARTUP_LOG%" echo [WARNING] No database found before launch.
    )
) else (
    echo [OK] Existing database found: %DB_FILE%
)

REM =========================
REM Backup database before startup
REM =========================
if "%AUTO_BACKUP_DB%"=="1" (
    if exist "%DB_FILE%" (
        copy /Y "%DB_FILE%" "%BACKUP_DIR%\pcirc-%STAMP%.db" >nul
        echo [BACKUP] Database backup created: %BACKUP_DIR%\pcirc-%STAMP%.db
        >> "%STARTUP_LOG%" echo Database backup: %BACKUP_DIR%\pcirc-%STAMP%.db
    )
)

REM =========================
REM Database size display
REM =========================
set "DB_SIZE=0"
if exist "%DB_FILE%" (
    for %%A in ("%DB_FILE%") do set "DB_SIZE=%%~zA"
)

REM =========================
REM Optional firewall rule
REM =========================
if "%OPEN_FIREWALL%"=="1" (
    net session >nul 2>&1
    if errorlevel 1 (
        echo [WARNING] Firewall rule skipped. Run as Administrator to enable automatically.
        >> "%STARTUP_LOG%" echo [WARNING] Firewall rule skipped, no administrator rights.
    ) else (
        netsh advfirewall firewall add rule name="PCIRC Flask Port %PORT%" dir=in action=allow protocol=TCP localport=%PORT% >nul 2>&1
        echo [OK] Windows Firewall rule checked/added for port %PORT%.
        >> "%STARTUP_LOG%" echo Firewall rule checked/added for port %PORT%.
    )
)

REM =========================
REM Flask environment
REM =========================
set "FLASK_APP=%APP_FILE%"
set "FLASK_ENV=production"
set "DATABASE_URL="

cls
echo ================================================================
echo        %PCIRC_VERSION%
echo ================================================================
echo PC Name      : %COMPUTERNAME%
echo Windows User : %USERNAME%
echo Python       : %PYTHON_VERSION%
echo Database     : %CD%\%DB_FILE%
echo DB Size      : %DB_SIZE% bytes
echo Local URL    : %LOCAL_URL%
echo LAN URL      : %LAN_URL%
echo Log File     : %CD%\%LOG_FILE%
echo ================================================================
echo Login:
echo   admin / admin123
echo.
echo Press CTRL+C to stop PCIRC.
echo ================================================================
echo.

REM =========================
REM Browser launcher with health check
REM =========================
if "%OPEN_BROWSER%"=="1" (
    start "" powershell -NoProfile -WindowStyle Hidden -Command "$local='%LOCAL_URL%'; $lan='%LAN_URL%'; for($i=1; $i -le %HEALTHCHECK_SECONDS%; $i++){try{[void](Invoke-WebRequest -Uri $local -UseBasicParsing -TimeoutSec 2); Start-Process $lan; break}catch{Start-Sleep -Seconds 1}}"
)

:START_SERVER
echo [%DATE% %TIME%] Starting PCIRC on %LAN_URL% >> "%LOG_FILE%"
echo [RUNNING] PCIRC is starting on %LAN_URL%
echo.

python -m flask --app "%APP_FILE%" run --host=0.0.0.0 --port=%PORT% >> "%LOG_FILE%" 2>&1

set "EXIT_CODE=%ERRORLEVEL%"
echo [%DATE% %TIME%] PCIRC stopped with exit code %EXIT_CODE% >> "%LOG_FILE%"
echo [%DATE% %TIME%] PCIRC stopped with exit code %EXIT_CODE% >> "%STARTUP_LOG%"

echo.
echo [STOPPED] PCIRC stopped. Exit code: %EXIT_CODE%

if "%RESTART_ON_CRASH%"=="1" (
    echo [RESTART] Restarting PCIRC in 5 seconds...
    timeout /t 5 /nobreak >nul
    goto START_SERVER
)

pause
exit /b %EXIT_CODE%
