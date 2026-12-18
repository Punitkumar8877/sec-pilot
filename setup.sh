#!/usr/bin/env bash
# SecPilot setup for macOS / Linux
set -euo pipefail
cd "$(dirname "$0")"
PY=$(command -v python3 || command -v python)
"$PY" -m venv .venv
.venv/bin/python -m pip install --upgrade pip -q
.venv/bin/python -m pip install -e . -q
# point Claude Code's MCP config at this venv
VENV_PY="$(pwd)/.venv/bin/python"
cat > .mcp.json <<JSON
{
  "mcpServers": {
    "secpilot": { "command": "$VENV_PY", "args": ["-m", "secpilot", "mcp"], "env": {} }
  }
}
JSON
echo
echo "✅ SecPilot installed."
echo "   Optional deeper scanners:  .venv/bin/pip install semgrep bandit pip-audit"
echo "   Next: edit scope.yaml (add domains/IPs you own), then open this folder in VS Code."
echo "   Try:  .venv/bin/python -m secpilot scan examples/vulnerable-demo"
