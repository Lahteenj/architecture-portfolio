@echo off
REM Prefer PowerShell 7 (pwsh); fall back to Windows PowerShell 5.1 if it is not installed.
set "PS=powershell"
where pwsh >nul 2>&1 && set "PS=pwsh"
REM Scan running container images for CVEs (Trivy). Reports go to C:\dev\tessera\scans for Tessera.
%PS% -NoProfile -ExecutionPolicy Bypass -File "%~dp0scan-images.ps1"
pause
