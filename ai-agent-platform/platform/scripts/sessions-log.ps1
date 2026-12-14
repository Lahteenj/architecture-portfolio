<#
  HISTORY of TCP sessions, recorded by Zeek (conn.log) on each bridge.

  .\scripts\sessions-log.ps1                     # last 30 sessions, all bridges
  .\scripts\sessions-log.ps1 -Bridge egress      # only traffic leaving via the proxy
  .\scripts\sessions-log.ps1 -Summary            # who talks to whom: counts + bytes
  .\scripts\sessions-log.ps1 -Follow             # stream new sessions as they close
#>
param(
    [ValidateSet('all','core','edge','egress')][string]$Bridge = 'all',
    [int]$Last = 30,
    [switch]$Summary,
    [switch]$Follow
)
. "$PSScriptRoot\ipmap.ps1"
$root = Split-Path $PSScriptRoot -Parent
$bridges = if ($Bridge -eq 'all') { 'core','edge','egress' } else { @($Bridge) }
$files = $bridges | ForEach-Object { Join-Path $root "logs/zeek/$_/conn.log" } | Where-Object { Test-Path $_ }
if (-not $files) { Write-Warning 'No conn.log yet. Is the stack up? Zeek writes a session when it closes.'; return }

function Convert-Conn($line, $bridgeName) {
    try { $c = $line | ConvertFrom-Json } catch { return }
    if ($c.proto -eq 'icmp' -and $c.'id.resp_h' -like 'ff02:*') { return }   # IPv6 multicast housekeeping noise
    [pscustomobject]@{
        Time    = [DateTimeOffset]::FromUnixTimeMilliseconds([long]($c.ts * 1000)).LocalDateTime.ToString('HH:mm:ss')
        Bridge  = $bridgeName
        From    = Resolve-JariIp $c.'id.orig_h'
        To      = "$(Resolve-JariIp $c.'id.resp_h'):$($c.'id.resp_p')"
        Proto   = $c.proto
        Service = $c.service
        State   = $c.conn_state      # SF = normal close, S0 = no answer, REJ = refused
        Sec     = if ($c.duration) { [math]::Round($c.duration, 2) } else { 0 }
        BytesOut = [long]$c.orig_bytes
        BytesIn  = [long]$c.resp_bytes
    }
}

if ($Follow) {
    $f = $files | Select-Object -First 1
    Write-Host "Following $f (Ctrl+C to stop)" -ForegroundColor Cyan
    Get-Content $f -Tail 0 -Wait | ForEach-Object { Convert-Conn $_ (Split-Path (Split-Path $f) -Leaf) | Format-Table -HideTableHeaders }
    return
}

$rows = foreach ($f in $files) {
    $b = Split-Path (Split-Path $f) -Leaf
    Get-Content $f | Where-Object { $_ -like '{*' } | ForEach-Object { Convert-Conn $_ $b }
}

if ($Summary) {
    $rows | Group-Object From, To | ForEach-Object {
        [pscustomobject]@{
            From     = $_.Group[0].From
            To       = $_.Group[0].To
            Sessions = $_.Count
            BytesOut = ($_.Group | Measure-Object BytesOut -Sum).Sum
            BytesIn  = ($_.Group | Measure-Object BytesIn -Sum).Sum
        }
    } | Sort-Object Sessions -Descending | Format-Table -AutoSize
} else {
    $rows | Sort-Object Time | Select-Object -Last $Last | Format-Table -AutoSize
}
