@echo off
REM Prefer PowerShell 7 (pwsh); fall back to Windows PowerShell 5.1 if it is not installed.
set "PS=powershell"
where pwsh >nul 2>&1 && set "PS=pwsh"
REM Build and start Tessera, then publish it on http://localhost:8088 through the jari-stack edge proxy.
REM The edge-proxy step recreates one container, so it asks for the secret-store password once.
cd /d C:\dev\tessera
if not exist .env copy .env.example .env >nul
docker compose up -d --build
if errorlevel 1 (echo START FAILED & pause & exit /b 1)
%PS% -NoProfile -ExecutionPolicy Bypass -File "%USERPROFILE%\Scripts\jari-stack\scripts\stack.ps1" -Compose "up -d edge-proxy"
timeout /t 6 /nobreak >nul
docker compose ps
echo.
echo Tessera: http://localhost:8088
start "" http://localhost:8088
pause
