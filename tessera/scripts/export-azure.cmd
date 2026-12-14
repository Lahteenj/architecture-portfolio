@echo off
REM Prefer PowerShell 7 (pwsh); fall back to Windows PowerShell 5.1 if it is not installed.
set "PS=powershell"
where pwsh >nul 2>&1 && set "PS=pwsh"
REM Export Azure workloads (read-only, your az login) for Tessera onboarding.
%PS% -NoProfile -ExecutionPolicy Bypass -File "%~dp0export-azure.ps1"
pause
