$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$workDir = Join-Path $env:TEMP "portwatch_pyi_build"
if (Test-Path $workDir) {
  Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "[*] Building standalone PortWatch executable (portwatch.exe)..."
python -m PyInstaller --noconfirm --clean --onefile `
  --name portwatch `
  --workpath $workDir `
  --paths "src" `
  --add-data "src\portwatch\web;portwatch\web" `
  --hidden-import "uvicorn.logging" `
  --hidden-import "uvicorn.loops" `
  --hidden-import "uvicorn.loops.auto" `
  --hidden-import "uvicorn.protocols" `
  --hidden-import "uvicorn.protocols.http" `
  --hidden-import "uvicorn.protocols.http.auto" `
  --hidden-import "uvicorn.protocols.websockets" `
  --hidden-import "uvicorn.protocols.websockets.auto" `
  --hidden-import "uvicorn.lifespan" `
  --hidden-import "uvicorn.lifespan.on" `
  --hidden-import "sqlalchemy.dialects.sqlite" `
  "main.py"

if ($LASTEXITCODE -ne 0) {
  throw "PyInstaller failed with exit code $LASTEXITCODE."
}

$exePath = Join-Path $PSScriptRoot "dist\portwatch.exe"
if (-not (Test-Path $exePath)) {
  throw "Build failed: $exePath not found."
}

$hash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLower()
"$hash  portwatch.exe" | Set-Content -Path "$exePath.sha256" -Encoding ASCII

Write-Host "[+] Build complete: $exePath"
Write-Host "[+] SHA-256: $hash"
