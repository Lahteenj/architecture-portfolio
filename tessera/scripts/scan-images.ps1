<#
  Scan the images of all running containers (plus jari-mcp:latest) with Trivy and write JSON reports
  to ..\scans, where Tessera reads them (read-only).

  The scanner runs here, on the host, NOT inside Tessera: it needs the vulnerability database from
  the internet and read access to images. It mounts docker.sock read-only for that; run it by hand
  (or from Task Scheduler) - it is not a long-running service.

  .\scripts\scan-images.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'scans'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$trivy = 'aquasec/trivy:latest'
docker volume create tessera-trivy-cache | Out-Null

$images = @(docker ps --format '{{.Image}}') + @('jari-mcp:latest') |
    Where-Object { $_ -and $_ -notmatch '^sha256:' } | Sort-Object -Unique
foreach ($img in $images) {
    docker image inspect $img *> $null
    if ($LASTEXITCODE -ne 0) { continue }
    $file = ($img -replace '[^A-Za-z0-9._-]', '_') + '.json'
    Write-Host "scanning $img" -ForegroundColor Cyan
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro -v tessera-trivy-cache:/root/.cache `
        -v "${out}:/out" $trivy image --quiet --scanners vuln --format json --output "/out/$file" $img
    if ($LASTEXITCODE -ne 0) { Write-Host "  failed: $img" -ForegroundColor Yellow }
}
Write-Host "`nReports in $out. Tessera picks them up on the next refresh." -ForegroundColor Green
