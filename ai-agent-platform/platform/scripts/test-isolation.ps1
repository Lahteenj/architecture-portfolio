<#
  Proves the network design works. Run after 'docker compose up -d'.
  1. Direct internet from an app container must FAIL (ai-core has no route out)
  2. Proxy to a non-allowlisted domain must be DENIED (Squid 403 on CONNECT)
  3. Proxy to an allowlisted domain must WORK
  4. Container-to-container (open-webui -> ollama) must WORK
  5. Host -> services through edge-proxy must WORK
#>
$py = @'
import sys, urllib.request
url, mode = sys.argv[1], sys.argv[2]
h = urllib.request.ProxyHandler({} if mode == "direct" else {"http": "http://egress-proxy:3128", "https": "http://egress-proxy:3128"})
try:
    r = urllib.request.build_opener(h).open(url, timeout=6)
    print("OPEN", r.status)
except urllib.error.HTTPError as e:
    print("HTTP", e.code)
except urllib.error.URLError as e:
    print("FAIL", str(e.reason)[:60])
except Exception as e:
    print("FAIL", type(e).__name__, str(e)[:60])
'@

$results = @()
function Report($name, $out, $pass) {
    $script:results += $pass
    $color = if ($pass) { 'Green' } else { 'Red' }
    Write-Host ("  [{0}] {1,-40} -> {2}" -f ($(if ($pass) {'PASS'} else {'FAIL'})), $name, $out) -ForegroundColor $color
}
function Probe($name, $url, $mode, $expect) {
    # script goes in on stdin: avoids Windows PowerShell mangling quotes in native arguments
    $out = ($py | docker exec -i open-webui python3 - $url $mode 2>&1 | Select-Object -Last 1)
    Report $name $out ($out -match $expect)
}
function HostProbe($name, $url) {
    try { $r = Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 6; Report $name "HTTP $($r.StatusCode)" ($r.StatusCode -lt 400) }
    catch { Report $name "ERROR $($_.Exception.Message)" $false }
}

# Open WebUI needs 30-90 s after start; wait for its healthcheck instead of reporting a false 502
$deadline = (Get-Date).AddSeconds(120)
while ((docker inspect -f '{{.State.Health.Status}}' open-webui 2>$null) -eq 'starting' -and (Get-Date) -lt $deadline) {
    Write-Host "  waiting for open-webui to become healthy..." -ForegroundColor DarkGray; Start-Sleep 5
}

Write-Host "`njari-stack isolation tests" -ForegroundColor Cyan
Probe 'direct internet (should fail)'       'https://example.com'            'direct' '^FAIL(?!.*403)'
Probe 'proxy, not allowlisted (should 403)' 'https://example.com'            'proxy'  '403'
Probe 'proxy, allowlisted (should open)'    'https://registry.ollama.ai/v2/' 'proxy'  '^(OPEN|HTTP 40[0-9])'
Probe 'internal: open-webui -> ollama'      'http://ollama:11434/api/tags'   'direct' '^OPEN 200'
HostProbe 'host -> edge -> open-webui'      'http://127.0.0.1:3000/health'
HostProbe 'host -> edge -> ollama'          'http://127.0.0.1:11434/api/tags'
HostProbe 'host -> edge -> n8n'             'http://127.0.0.1:5678/healthz'

$ok = ($results | Where-Object { $_ }).Count
Write-Host "`n  $ok / $($results.Count) passed" -ForegroundColor $(if ($ok -eq $results.Count) {'Green'} else {'Yellow'})
Write-Host "  Evidence:  .\scripts\egress-log.ps1 -Denied    .\scripts\sessions-log.ps1 -Summary`n"
