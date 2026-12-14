<#
  Export Azure workloads for Tessera's onboarding view. Uses YOUR az login; a Reader role is enough.
  Nothing is changed in Azure. Output goes to ..\inventory (git-ignored: it contains subscription ids).

  az login                       # once, interactively (MFA)
  .\scripts\export-azure.ps1     # all subscriptions you can read
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'inventory'
New-Item -ItemType Directory -Force -Path $out | Out-Null
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'Azure CLI (az) not found: https://aka.ms/installazurecli' }
$subs = az account list --query "[?state=='Enabled'].id" -o tsv
if (-not $subs) { throw 'No subscriptions: run  az login  first.' }
$vms = @(); $res = @()
foreach ($s in $subs) {
    Write-Host "subscription $s" -ForegroundColor Cyan
    $vms += (az vm list -d --subscription $s -o json | ConvertFrom-Json)
    $res += (az resource list --subscription $s -o json | ConvertFrom-Json)
}
ConvertTo-Json -InputObject @($vms) -Depth 20 | Set-Content -Encoding utf8 (Join-Path $out 'azure-vms.json')
ConvertTo-Json -InputObject @($res) -Depth 20 | Set-Content -Encoding utf8 (Join-Path $out 'azure-resources.json')
Write-Host ("{0} VMs, {1} resources exported to {2}" -f $vms.Count, $res.Count, $out) -ForegroundColor Green
