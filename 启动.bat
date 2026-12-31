@echo off
title RevBin
cd /d "%~dp0"

set "EXE=%~dp0node_modules\electron\dist\electron.exe"

if exist "%EXE%" goto :run

echo ============================================================
echo  [ERROR] Electron runtime not found:
echo          %EXE%
echo.
echo  Run this once in this folder:
echo      npm install
echo ============================================================
pause
exit /b 1

:run
echo Starting RevBin ...
start "" "%EXE%" "%~dp0."
exit /b 0
