# Shared IP -> name map (static IPs from compose.yaml). Dot-sourced by the other scripts.
$Global:JariIpMap = @{
    '172.30.10.2'  = 'edge-proxy'
    '172.30.10.5'  = 'egress-proxy'
    '172.30.10.10' = 'ollama'
    '172.30.10.20' = 'open-webui'
    '172.30.10.30' = 'n8n'
    '172.30.10.40' = 'mcp-gateway'
    '172.30.10.45' = 'tool-gateway'
    '172.30.10.60' = 'signal-api'
    '172.30.10.61' = 'signal-bridge'
    '172.30.10.62' = 'telegram-bridge'
    '172.30.10.70' = 'tessera'
    '172.30.20.1'  = 'host(browser)'
    '172.30.20.128' = 'host(browser)'   # gateway address after ip_range was added
    '172.30.20.2'  = 'edge-proxy'
    '172.30.30.1'  = 'internet-gw'
    '172.30.30.5'  = 'egress-proxy'
    '172.30.40.10' = 'ollama(sandbox)'
    '172.30.40.20' = 'claw-agent'
}

function Resolve-JariIp([string]$ip) {
    if ($Global:JariIpMap.ContainsKey($ip)) { return $Global:JariIpMap[$ip] }
    if ($ip -match '^172\.30\.10\.(\d+)$' -and [int]$Matches[1] -ge 128) { return "dyn:$ip" }  # e.g. jari-mcp started by Claude
    return $ip
}
