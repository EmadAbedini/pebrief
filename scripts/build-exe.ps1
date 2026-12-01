$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

python -m pip install -e ".[dev]"
python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --name pebrief `
    --console `
    --collect-all pefile `
    --collect-all signify `
    pebrief.py

Write-Host "Built dist\pebrief.exe"
Write-Host "External tools are NOT bundled. Run: pebrief setup"
