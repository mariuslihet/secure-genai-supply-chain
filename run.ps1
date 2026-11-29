param([switch]$Demo, [switch]$Test, [switch]$Setup, [int]$Port = 8765)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$taskPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if ($Setup) {
    if (-not (Test-Path -LiteralPath $taskPython)) {
        python -m venv .venv
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
    & $taskPython -m pip install -r requirements.lock
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
if (-not (Test-Path -LiteralPath $taskPython)) { throw 'Create .venv with Python 3.12+ or run .\run.ps1 -Setup first.' }
if ($Test -or $Demo) {
    $testBase = Join-Path ([System.IO.Path]::GetTempPath()) ('sgsc-test-' + [guid]::NewGuid().ToString('N'))
    & $taskPython -m pytest -q -p no:cacheprovider --basetemp $testBase
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    $dashboardNodeCommand = Get-Command node -ErrorAction SilentlyContinue
    if ($dashboardNodeCommand) {
        $dashboardNode = $dashboardNodeCommand.Source
    } else {
        $pythonBase = & $taskPython -c 'import sys; print(sys.base_prefix)'
        $dashboardNode = Join-Path (Split-Path $pythonBase) 'node\bin\node.exe'
        if (-not (Test-Path -LiteralPath $dashboardNode)) { throw 'Node.js is required for dashboard logic tests.' }
    }
    & $dashboardNode --test tests/dashboard.test.mjs
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
if ($Demo) {
    & $taskPython scripts/demo.py --port $Port
    exit $LASTEXITCODE
}
if (-not $Test -and -not $Setup) { & $taskPython -m sgsc --help }
