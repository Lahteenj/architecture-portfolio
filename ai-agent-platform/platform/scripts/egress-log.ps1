<#
  What left (or tried to leave) the platform, by domain. From the Squid egress proxy.

  .\scripts\egress-log.ps1            # last 30 requests
  .\scripts\egress-log.ps1 -Denied    # blocked attempts: candidates for allowlist.txt, or something suspicious
  .\scripts\egress-log.ps1 -Follow
#>
param([int]$Last = 30, [switch]$Denied, [switch]$Follow)
. "$PSScriptRoot\ipmap.ps1"
$log = Join-Path (Split-Path $PSScriptRoot -Parent) 'logs/squid/access.log'
if (-not (Test-Path $log)) { Write-Warning 'No access.log yet.'; return }

function Convert-Line($l) {
    try { $r = $l | ConvertFrom-Json } catch { return }
    [pscustomobject]@{
        Time   = $r.ts.Substring(11)
        Client = Resolve-JariIp $r.client
        Result = $r.result
        Status = $r.status
        Target = $r.url
        KB     = [math]::Round($r.bytes / 1KB, 1)
    }
}

if ($Follow) {
    Get-Content $log -Tail 0 -Wait | ForEach-Object { Convert-Line $_ | Format-Table -HideTableHeaders }
    return
}
$rows = Get-Content $log | ForEach-Object { Convert-Line $_ }
if ($Denied) { $rows = $rows | Where-Object { $_.Result -match 'DENIED' } }
$rows | Select-Object -Last $Last | Format-Table -AutoSize
