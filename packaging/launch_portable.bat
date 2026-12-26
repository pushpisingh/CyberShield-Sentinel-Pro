@echo off
title CyberShield Sentinel Pro v1.2.0 - Portable Audit Edition
setlocal
set "PORTABLE_DATA=%~dp0portable_data"
if not exist "%PORTABLE_DATA%" mkdir "%PORTABLE_DATA%"
set "CYBERSHIELD_DATA_DIR=%PORTABLE_DATA%"
cd /d "%~dp0.."
echo Starting CyberShield Sentinel Pro Portable Audit Edition (read-only, no service installed)
echo Local data directory: %CYBERSHIELD_DATA_DIR%
if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" main.py
) else (
    python main.py
)
endlocal
