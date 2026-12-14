<#
  Secrets for jari-stack live in the local PowerShell SecretStore: encrypted on disk, tied to your
  Windows account, unlocked with a password. Nothing secret stays in .env.

  .\scripts\secrets.ps1 init                       # once: install modules, create vault, move secrets out of .env
  .\scripts\secrets.ps1 set TELEGRAM_BOT_TOKEN     # set / rotate one secret (hidden prompt)
  .\scripts\secrets.ps1 list                       # names only, never values
  .\scripts\secrets.ps1 ensure                     # create missing random secrets (preflight calls this)
  .\scripts\secrets.ps1 gateway-token telegram     # new tool-gateway token for a runtime (telegram|local|eval):
                                                   # token into the vault, only its SHA-256 into policy\tool-policy.yaml
  (get TOOL_GATEWAY_TOKEN_<RUNTIME> is used by the .cmd launchers; it only answers into a pipe, never the screen)

  Then start or recreate the stack only through .\scripts\stack.ps1 (it loads the secrets in memory).
#>
param(
    [Parameter(Mandatory)][ValidateSet('init', 'set', 'list', 'ensure', 'gateway-token', 'get')][string]$Action,
    [string]$Name
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$Vault = 'jari-stack'
$Secrets = 'WEBUI_SECRET_KEY', 'MCP_GATEWAY_AUTH_TOKEN', 'TELEGRAM_BOT_TOKEN'
$Runtimes = 'telegram', 'local', 'eval'                     # tool-gateway runtimes (policy\tool-policy.yaml)
$Generated = 'WEBUI_SECRET_KEY', 'MCP_GATEWAY_AUTH_TOKEN'      # random; the Telegram token comes from @BotFather

function Ok($m)   { Write-Host "  [ok]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [warn] $m" -ForegroundColor Yellow }
function New-RandomSecret {
    $b = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    [Convert]::ToBase64String($b) -replace '[+/=]', ''
}
function Test-Secret($n) { [bool](Get-SecretInfo -Vault $Vault -Name $n -ErrorAction SilentlyContinue) }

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

function Initialize-Vault {
    foreach ($m in 'Microsoft.PowerShell.SecretManagement', 'Microsoft.PowerShell.SecretStore') {
        if (-not (Get-Module -ListAvailable -Name $m)) {
            Install-Module $m -Scope CurrentUser -Repository PSGallery -Force
            Ok "installed module $m"
        }
    }
    Import-Module Microsoft.PowerShell.SecretManagement
    if (-not (Get-SecretVault -Name $Vault -ErrorAction SilentlyContinue)) {
        Register-SecretVault -Name $Vault -ModuleName Microsoft.PowerShell.SecretStore
        Write-Host "`nChoose a password for the secret store. You type it when the stack is created or recreated."
        Write-Host "Save it in your password manager: without it the secrets must be set again.`n" -ForegroundColor Yellow
        Set-SecretStoreConfiguration -Scope CurrentUser -Authentication Password -PasswordTimeout 900 -Interaction Prompt -Confirm:$false
        Ok "created vault '$Vault' (password, unlock lasts 15 min)"
    } else { Ok "vault '$Vault' exists" }
}

function Move-EnvSecrets {
    $envPath = Join-Path $root '.env'
    if (-not (Test-Path $envPath)) { return }
    $out = foreach ($line in [IO.File]::ReadAllLines($envPath)) {
        if ($line -match '^([A-Z_]+)=(.*)$' -and $Secrets -contains $Matches[1]) {
            $k = $Matches[1]; $v = $Matches[2].Trim()
            if ($v) { Set-Secret -Vault $Vault -Name $k -Secret $v; Ok "moved $k from .env into the vault" }
            "# $k is kept in the SecretStore vault '$Vault' (scripts\secrets.ps1)"
        } else { $line }
    }
    # .env is rewritten only after every secret is stored; UTF-8 without BOM so compose still reads it
    [IO.File]::WriteAllLines($envPath, [string[]]$out, (New-Object Text.UTF8Encoding $false))
    Ok '.env now holds settings only'
}

function Add-MissingSecrets {
    foreach ($k in $Generated) {
        if (Test-Secret $k) { Ok "$k present" } else { Set-Secret -Vault $Vault -Name $k -Secret (New-RandomSecret); Ok "generated $k" }
    }
    if (-not (Test-Secret 'TELEGRAM_BOT_TOKEN')) { Warn 'TELEGRAM_BOT_TOKEN not set (only needed for --profile telegram): .\scripts\secrets.ps1 set TELEGRAM_BOT_TOKEN' }
}

function Set-GatewayToken($runtime) {
    if ($Runtimes -notcontains $runtime) { throw "Runtime must be one of: $($Runtimes -join ', ')" }
    $policy = Join-Path $root 'policy\tool-policy.yaml'
    $token = New-RandomSecret
    $hash = -join ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($token)) |
                   ForEach-Object { $_.ToString('x2') })
    $text = [IO.File]::ReadAllText($policy)
    $pattern = "(?ms)(^  $([regex]::Escape($runtime)):\s*(?:#[^\r\n]*)?\r?\n(?:    [^\r\n]*\r?\n)*?    token_sha256:\s*)""[0-9a-f]*"""
    if ($text -notmatch $pattern) { throw "No token_sha256 line for runtime '$runtime' in $policy" }
    $text = [regex]::Replace($text, $pattern, { param($m) $m.Groups[1].Value + '"' + $hash + '"' }, 1)
    Set-Secret -Vault $Vault -Name ("TOOL_GATEWAY_TOKEN_" + $runtime.ToUpper()) -Secret $token
    [IO.File]::WriteAllText($policy, $text, (New-Object Text.UTF8Encoding $false))
    Ok "TOOL_GATEWAY_TOKEN_$($runtime.ToUpper()) stored in the vault; its hash is in policy\tool-policy.yaml"
    Ok 'the gateway reloads the policy by itself; recreate the runtime that uses the token (telegram: restart-telegram.cmd)'
}

switch ($Action) {
    'init'   { Initialize-Vault; Move-EnvSecrets; Add-MissingSecrets }
    'ensure' { Initialize-Vault; Add-MissingSecrets }
    'list'   { Initialize-SecretModules; Get-SecretInfo -Vault $Vault | Format-Table Name, Type -AutoSize }
    'gateway-token' { Initialize-SecretModules; Set-GatewayToken $Name }
    'get'    {
        # For the .cmd launchers only: a gateway token, written into a pipe (for /f), never onto a screen.
        if ($Name -notmatch '^TOOL_GATEWAY_TOKEN_[A-Z]+$') { throw 'get only serves TOOL_GATEWAY_TOKEN_<RUNTIME>' }
        if (-not [Console]::IsOutputRedirected) { throw 'get only writes into a pipe, not to the screen' }
        Initialize-SecretModules
        $v = Get-Secret -Vault $Vault -Name $Name -AsPlainText -ErrorAction SilentlyContinue
        if (-not $v) { [Console]::Error.WriteLine("$Name missing or vault locked: .\scripts\secrets.ps1 gateway-token <runtime>"); exit 1 }
        [Console]::Out.Write($v)
    }
    'set'    {
        if ($Secrets -notcontains $Name) { throw "Name must be one of: $($Secrets -join ', ')" }
        Initialize-SecretModules
        $s = Read-Host "New value for $Name (hidden)" -AsSecureString
        if ($s.Length -eq 0) { throw 'Empty value, nothing changed.' }
        Set-Secret -Vault $Vault -Name $Name -SecureStringSecret $s
        Ok "$Name stored. Recreate the service that uses it, e.g. restart-telegram.cmd"
    }
}
