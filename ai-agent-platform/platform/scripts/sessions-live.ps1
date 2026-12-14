<#
  LIVE view of TCP sessions.

  .\scripts\sessions-live.ps1                 # all tracked TCP sessions on the jari-stack bridges (conntrack)
  .\scripts\sessions-live.ps1 -Watch          # refresh every 2 s
  .\scripts\sessions-live.ps1 -Container n8n  # sockets inside one container (ss -tnp in its namespace)
#>
param(
    [string]$Container,
    [switch]$Watch,
    [int]$Interval = 2
)
. "$PSScriptRoot\ipmap.ps1"
$tool = 'nicolaka/netshoot:latest'

function Show-Container {
    # columns: State Recv-Q Send-Q Local Peer
    docker run --rm --network "container:$Container" $tool ss -tnH state all |
        ForEach-Object {
            $f = ($_ -split '\s+') | Where-Object { $_ }
            if ($f.Count -ge 5) {
                $l = $f[3] -replace ':\d+$',''; $r = $f[4] -replace ':\d+$',''
                [pscustomobject]@{
                    State  = $f[0]
                    Local  = $f[3] -replace [regex]::Escape($l), (Resolve-JariIp $l)
                    Remote = $f[4] -replace [regex]::Escape($r), (Resolve-JariIp $r)
                }
            }
        } | Format-Table -AutoSize
}

function Show-Conntrack {
    $rx = 'tcp\s+\d+\s+(\d+)\s+(\S+)\s+src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)'
    docker run --rm --net host --cap-add NET_ADMIN $tool conntrack -L -p tcp 2>$null |
        Where-Object { $_ -match '172\.30\.' } |
        ForEach-Object {
            if ($_ -match $rx) {
                [pscustomobject]@{
                    State = $Matches[2]
                    From  = "$(Resolve-JariIp $Matches[3]):$($Matches[5])"
                    To    = "$(Resolve-JariIp $Matches[4]):$($Matches[6])"
                    TTL   = [int]$Matches[1]
                }
            }
        } | Sort-Object State, To | Format-Table -AutoSize
}

do {
    if ($Watch) { Clear-Host; Write-Host "jari-stack TCP sessions  $(Get-Date -Format T)   (Ctrl+C to stop)`n" -ForegroundColor Cyan }
    if ($Container) { Show-Container } else { Show-Conntrack }
    if ($Watch) { Start-Sleep $Interval }
} while ($Watch)
