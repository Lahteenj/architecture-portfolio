<#
Installs the Tessera path probe in WSL and runs it in the background at every logon.

  .\probe\install-probe.ps1               install (or update) and start
  .\probe\install-probe.ps1 -Uninstall    stop and remove the scheduled task

The probe is plain Python in the WSL distro (no extra packages beyond traceroute). It is started
by a per-user scheduled task through 'conhost --headless', so no window opens, and the task restarts it if it
stops. Output: C:\dev\tessera\traces\latest.json, read by Tessera (mounted read-only).
#>
param([string]$Distro = 'Ubuntu', [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$TaskName = 'Tessera path probe'
$Root = Split-Path -Parent $PSScriptRoot                         # C:\dev\tessera
$WslRoot = '/mnt/' + $Root.Substring(0, 1).ToLower() + ($Root.Substring(2) -replace '\\', '/')
$Probe = "$WslRoot/probe/tessera_probe.py"

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    wsl.exe -d $Distro -u root -- pkill -f tessera_probe.py 2>$null
    Write-Host "Removed '$TaskName'." -ForegroundColor Green
    return
}

Write-Host "1/3 traceroute in WSL '$Distro'..." -ForegroundColor Cyan
wsl.exe -d $Distro -u root -- bash -c 'command -v traceroute >/dev/null || (apt-get update -qq && apt-get install -y -qq traceroute)'
if ($LASTEXITCODE -ne 0) { throw "Could not install traceroute in '$Distro'." }

Write-Host "2/3 one test round (about a minute: every target gets a full trace)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'traces') | Out-Null
wsl.exe -d $Distro -u root -- python3 $Probe --once
if ($LASTEXITCODE -ne 0) { throw "Test round failed." }
$latest = Get-Content (Join-Path $Root 'traces\latest.json') -Raw | ConvertFrom-Json
$latest.targets | ForEach-Object {
    $hops = @($_.path.hops).Count
    '{0,-16} {1,-5} {2,7} ms  {3,2} hops' -f $_.name, $(if ($_.up) { 'up' } else { 'DOWN' }), $_.rtt_ms, $hops
}

Write-Host "3/3 scheduled task '$TaskName' (at logon, hidden, restarts if it stops)..." -ForegroundColor Cyan
$action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\conhost.exe" `
    -Argument "--headless $env:WINDIR\System32\wsl.exe -d $Distro -u root -- python3 $Probe"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description 'Tessera: TCP check every minute, TCP route trace every 30 min, from WSL. Writes C:\dev\tessera\traces.' -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep 3
Write-Host "Running: $((Get-ScheduledTask -TaskName $TaskName).State). Open Tessera > Paths. Targets: probe\targets.json (edit any time)." -ForegroundColor Green
