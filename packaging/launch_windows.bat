@echo off
title CyberShield Sentinel Pro - Centorion Consultancies
setlocal
cd /d "%~dp0"
if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" main.py
) else (
    python main.py
)
endlocal
