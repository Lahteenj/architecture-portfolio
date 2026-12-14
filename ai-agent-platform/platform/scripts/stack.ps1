<#
  The only way to create or recreate jari-stack containers. Reads the secrets from the vault into
  this process's memory, runs docker compose, then removes them. Nothing is written to disk.

  .\scripts\stack.ps1                                                       # = up -d
  .\scripts\stack.ps1 -With telegram -Compose "up -d --force-recreate telegram-bridge"
  .\scripts\stack.ps1 -Compose "config --quiet"                             # validate
  (-With takes compose profiles, comma-separated: -With telegram,signal)

  Plain start/stop/restart/logs of existing containers do not need secrets: use docker directly.
#>
param([string[]]$With = @(), [string]$Compose = 'up -d')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
function Initialize-SecretModules {
    # PowerShell 7 and Windows PowerShell 5.1 keep CurrentUser modules in different folders.
    # The vault itself is shared, so installing the modules for the running edition is all that is needed.
    foreach ($m in 'Microsoft.PowerShell.SecretManagement', 'Microsoft.PowerShell.SecretStore') {
        if (-not (Get-Module -ListAvailable -Name $m)) {
            Write-Host "Installing $m for PowerShell $($PSVersionTable.PSVersion.Major) (one time)" -ForegroundColor Cyan
            Install-Module $m -Scope CurrentUser -Repository PSGallery -Force
        }
    }
    Import-Module Microsoft.PowerShell.SecretManagement
}
Initialize-SecretModules
$required = 'WEBUI_SECRET_KEY', 'MCP_GATEWAY_AUTH_TOKEN'
$optional = 'TELEGRAM_BOT_TOKEN', 'TOOL_GATEWAY_TOKEN_TELEGRAM'
$code = 1
try {
    foreach ($n in $required + $optional) {
        $v = Get-Secret -Vault jari-stack -Name $n -AsPlainText -ErrorAction SilentlyContinue
        if ($v) { Set-Item -Path "env:$n" -Value $v }
        elseif ($required -contains $n) { throw "Secret $n missing or vault locked. Run: .\scripts\secrets.ps1 ensure" }
    }
    $parts = @()
    foreach ($p in $With) { $parts += '--profile', $p }
    $parts += $Compose -split '\s+' | Where-Object { $_ }
    docker compose @parts
    $code = $LASTEXITCODE
}
finally {
    foreach ($n in $required + $optional) { Remove-Item -Path "env:$n" -ErrorAction SilentlyContinue }
}
exit $code
