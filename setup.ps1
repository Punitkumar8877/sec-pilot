# SecPilot setup for Windows (PowerShell):  powershell -ExecutionPolicy Bypass -File .\setup.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
py -3 -m venv .venv 2>$null; if ($LASTEXITCODE -ne 0) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install --upgrade pip -q
.\.venv\Scripts\python.exe -m pip install -e . -q
$venvPy = (Resolve-Path .\.venv\Scripts\python.exe).Path -replace '\\', '\\'
@"
{
  "mcpServers": {
    "secpilot": { "command": "$venvPy", "args": ["-m", "secpilot", "mcp"], "env": {} }
  }
}
"@ | Set-Content -Encoding UTF8 .mcp.json
# VS Code: use the Windows venv path
(Get-Content .vscode\settings.json) -replace '\.venv/bin/python', '.venv/Scripts/python.exe' | Set-Content .vscode\settings.json
Write-Host "`n✅ SecPilot installed."
Write-Host "   Optional deeper scanners:  .\.venv\Scripts\pip install semgrep bandit pip-audit"
Write-Host "   Next: edit scope.yaml (add domains/IPs you own), then open this folder in VS Code."
Write-Host "   Try:  .\.venv\Scripts\python -m secpilot scan examples\vulnerable-demo"
