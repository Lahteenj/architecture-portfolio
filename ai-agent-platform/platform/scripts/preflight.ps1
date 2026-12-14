<#
  Preflight for jari-stack. Safe to re-run.
  - checks Docker, host networking, subnet clashes, port clashes
  - finds the Docker volume that holds your Ollama models
  - creates .env (settings only), the log folders, and missing secrets in the SecretStore vault
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

function Ok($m)   { Write-Host "  [ok]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [warn] $m" -ForegroundColor Yellow }
function Info($m) { Write-Host "  $m" }

Write-Host "`n== Docker" -ForegroundColor Cyan
docker info --format '{{.ServerVersion}}' *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker is not running. Start Docker Desktop first.' }
Ok "Docker engine $(docker info --format '{{.ServerVersion}}')"
Info 'Zeek needs host networking: Docker Desktop > Settings > Resources > Network > Enable host networking.'

Write-Host "`n== Log folders" -ForegroundColor Cyan
foreach ($d in 'logs/zeek/core','logs/zeek/edge','logs/zeek/egress','logs/squid') {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}
Ok 'logs/zeek/{core,edge,egress}, logs/squid'
New-Item -ItemType Directory -Force -Path (Join-Path $env:USERPROFILE 'mcp-audit') | Out-Null
Ok 'agent audit folder: %USERPROFILE%\mcp-audit'

Write-Host "`n== .env and secrets" -ForegroundColor Cyan
function New-Secret { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b) -replace '[+/=]','' }
if (-not (Test-Path .env)) { Copy-Item .env.example .env; Ok 'created .env from .env.example' }
& (Join-Path $PSScriptRoot 'secrets.ps1') ensure    # secrets live in the SecretStore vault, not in .env

Write-Host "`n== Ollama models volume" -ForegroundColor Cyan
$cands = docker volume ls --format '{{.Name}}' | Where-Object { $_ -match 'ollama' }
if (-not $cands) {
    Warn 'No volume with "ollama" in its name. Creating empty volume "ollama" (models must be pulled again).'
    docker volume create ollama | Out-Null
} else {
    foreach ($v in $cands) {
        $size = docker run --rm -v "${v}:/v:ro" alpine sh -c 'du -sh /v 2>/dev/null | cut -f1'
        Info "$v  ->  $size"
    }
    $best = $cands | Select-Object -First 1
    if (@($cands).Count -gt 1) { Warn "Several candidates. Set OLLAMA_MODELS_VOLUME in .env to the big one." }
    if ((Get-Content .env -Raw) -match '(?m)^OLLAMA_MODELS_VOLUME=ollama\s*$' -and $best -ne 'ollama') {
        (Get-Content .env -Raw) -replace '(?m)^OLLAMA_MODELS_VOLUME=.*$', "OLLAMA_MODELS_VOLUME=$best" | Set-Content .env -NoNewline
        Ok "OLLAMA_MODELS_VOLUME=$best"
    }
}

Write-Host "`n== Conflicts" -ForegroundColor Cyan
foreach ($p in 11434,3000,5678,8811) {
    $c = docker ps --filter "publish=$p" --format '{{.Names}}'
    if ($c) { Warn "port $p already used by container '$c'. Stop it before 'docker compose up' (e.g. your old ollama)." }
}
foreach ($n in 'edge-proxy','signal-api','signal-bridge','telegram-bridge','ollama','open-webui','n8n','egress-proxy','zeek-core','zeek-edge','zeek-egress','mcp-gateway') {
    $owner = docker ps -a --filter "name=^/$n$" --format '{{.Label "com.docker.compose.project"}}'
    if ($null -ne $owner -and $owner -ne 'jari-stack') {
        $proj = if ($owner) { "compose project '$owner'" } else { 'a standalone container' }
        Warn "container name '$n' is taken by $proj  ->  docker stop $n; docker rm $n   (volumes are kept)"
    }
}
$nets = docker network ls -q | ForEach-Object { docker network inspect $_ --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' }
$clash = $nets | Where-Object { $_ -match '172\.30\.(10|20|30)\.' -and $_ -notmatch '^ai-(core|edge|egress) ' }
if ($clash) { Warn "subnet clash: $clash" } else { Ok 'subnets 172.30.10/20/30.0/24 are free' }

$stray = docker ps -a --filter 'ancestor=jari-mcp:latest' --filter 'status=exited' --format '{{.Names}}'
if ($stray) { Warn "stopped leftovers from jari-mcp: $($stray -join ', ')  ->  docker rm $($stray -join ' ')" }

Write-Host "`nNext:  docker compose up -d      (add --profile gateway for the MCP Gateway)`n" -ForegroundColor Cyan
