REM Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
REM PCIRC - Property & Configuration Inventory Resource Center

@echo off
REM ================================================================
REM PCIRC v1.3.1b - Telegram Photo Intake Bot Launcher
REM ================================================================
REM This file starts the Telegram bot that receives photo intake uploads.
REM Make sure .env contains TELEGRAM_BOT_TOKEN before running this file.

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating Python virtual environment...
    py -m venv .venv
)

echo Installing required Python packages...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt

echo.
echo Starting PCIRC Telegram Photo Intake Bot...
echo Press CTRL+C to stop the bot.
echo.
".venv\Scripts\python.exe" telegram_bot.py

pause
