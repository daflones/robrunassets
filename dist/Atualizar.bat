@echo off
title C4pt0r ROB RUN - Atualizador
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0updater.ps1"
