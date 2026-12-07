[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $venvPython)) {
    throw "Jarvis is not bootstrapped. Run scripts\bootstrap.ps1 -WithDevTools first."
}

Push-Location $repoRoot
try {
    & $venvPython -m pip install -e "${repoRoot}[desktop]"
    if ($LASTEXITCODE -ne 0) {
        throw "Desktop dependencies failed to install (exit code $LASTEXITCODE)."
    }
    & $venvPython -m PyInstaller --noconfirm --clean desktop/JARVIS.spec
    if ($LASTEXITCODE -ne 0) {
        throw "Desktop packaging failed (exit code $LASTEXITCODE)."
    }
    $executable = Join-Path $repoRoot "dist\JARVIS\JARVIS.exe"
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
        throw "Desktop packaging completed without producing JARVIS.exe."
    }
    $internalDirectory = Join-Path $repoRoot "dist\JARVIS\_internal"
    $distInfoDirectories = @(
        Get-ChildItem -LiteralPath $internalDirectory -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like "jarvis_local-*.dist-info" -or $_.Name -like "jarvis-local-*.dist-info" }
    )
    $metadataFiles = @(
        $distInfoDirectories |
            ForEach-Object { Join-Path $_.FullName "METADATA" } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    )
    if ($metadataFiles.Count -eq 0) {
        throw "Desktop packaging completed without bundling jarvis-local dist-info metadata."
    }
    Write-Host "Desktop app ready: $executable"
} finally {
    Pop-Location
}
