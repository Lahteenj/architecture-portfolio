# Checks the sandbox boundary directly, without asking the model. Run from PowerShell:
#   Get-Content -Raw verify-sandbox.sh | docker compose run --rm -T --entrypoint sh claw-agent -s
echo "1 user:        $(id)"
touch /app/x 2>/dev/null && echo "2 code dir:    WRITABLE (bad)" || echo "2 code dir:    read-only (good)"
touch /work/ok 2>/dev/null && echo "3 /work:       writable scratch (good)" || echo "3 /work:       not writable"
python - <<'PY'
import urllib.request
def probe(label, url, want_ok):
    try:
        urllib.request.urlopen(url, timeout=5).read(200)
        print(f"{label} reachable" + ("  (good)" if want_ok else "  (BAD)"))
    except Exception as e:
        print(f"{label} blocked: {type(e).__name__}" + ("  (BAD)" if want_ok else "  (good)"))
probe("4 internet:   ", "https://example.com", False)
probe("5 LAN llama:  ", "http://192.0.2.10:8080/v1/models", False)
probe("6 open-webui: ", "http://open-webui:8080", False)
probe("7 ollama:     ", "http://ollama:11434/api/version", True)
PY
exit 0
