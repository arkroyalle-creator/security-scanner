#!/usr/bin/env bash
set -euo pipefail

OLLAMA_BASE_URL="${OLLAMA_BASE_URL:-http://host.docker.internal:11434}"
OLLAMA_MODEL="${OLLAMA_MODEL:-qwen2.5:7b-instruct}"

echo "Checking Ollama connectivity from worker-scanner -> ${OLLAMA_BASE_URL}/api/tags (model: ${OLLAMA_MODEL})..."

docker compose exec -T worker-scanner python3 - "${OLLAMA_BASE_URL}" "${OLLAMA_MODEL}" <<'PY'
import json
import sys
import urllib.error
import urllib.request

base_url = sys.argv[1].rstrip("/")
target_model = sys.argv[2].strip()
target_base = target_model.split(":", 1)[0].lower()
tags_url = f"{base_url}/api/tags"

try:
    with urllib.request.urlopen(tags_url, timeout=3.0) as resp:
        status = resp.status
        body = json.loads(resp.read().decode("utf-8"))
except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
    print(f"ERROR: Unable to reach Ollama at {tags_url}: {exc}", file=sys.stderr)
    print("Hint: Ensure Ollama is running on the host and listening on 0.0.0.0:11434.", file=sys.stderr)
    sys.exit(1)

if status != 200 or not isinstance(body, dict):
    print(f"ERROR: Unexpected response from {tags_url} (HTTP {status}).", file=sys.stderr)
    sys.exit(1)

models = [
    str(item.get("name") or item.get("model") or "")
    for item in body.get("models", [])
    if isinstance(item, dict)
]
print(f"Reachable! Installed models ({len(models)}): {', '.join(models) if models else '(none)'}")

matched = any(
    m.lower() == target_model.lower()
    or m.lower() == f"{target_model.lower()}:latest"
    or m.lower() == target_base
    for m in models
)
if not matched:
    print(f"WARNING: Target model '{target_model}' not found in /api/tags.", file=sys.stderr)
    print(f"Run on host: ollama pull {target_model}", file=sys.stderr)
    sys.exit(2)

print(f"OK: Ollama is ready with model '{target_model}'.")
PY
