<#
  Kill switch for ALL agents (manager, specialists, Telegram and Signal bridges).
  .\scripts\agents-kill.ps1            # engage: agents stop before their next step, bridge stops
  .\scripts\agents-kill.ps1 -Resume    # release
  Same switch as sending /stop or /resume in Telegram or Signal.
#>
param([switch]$Resume)
$kill = Join-Path $env:USERPROFILE 'mcp-audit\KILL'
if ($Resume) {
    Remove-Item $kill -ErrorAction SilentlyContinue
    docker start telegram-bridge signal-bridge 2>$null | Out-Null   # plain docker: no secrets needed
    Write-Host "Kill switch OFF - agents may run again." -ForegroundColor Green
} else {
    New-Item -ItemType File -Force -Path $kill | Out-Null
    docker stop telegram-bridge signal-bridge 2>$null | Out-Null    # plain docker: works even if the vault is locked
    Write-Host "Kill switch ON - every agent stops before its next step; chat bridges stopped." -ForegroundColor Red
    Write-Host "Running one-off agents: docker ps --filter ancestor=jari-mcp:latest   (stop with docker stop <id>)"
}
