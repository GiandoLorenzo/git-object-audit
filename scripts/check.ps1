# Run from any directory. Pass -Python with the path to your preferred interpreter.
[CmdletBinding()]
param([string]$Python = 'python')

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $Root
try {
    & git --version
    if ($LASTEXITCODE -ne 0) { throw 'Git is required on PATH.' }
    & $Python --version
    if ($LASTEXITCODE -ne 0) { throw 'Python is required.' }
    & $Python -B -m unittest discover -v
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    & $Python -B demo.py
    if ($LASTEXITCODE -ne 0) { throw 'The demo did not produce the expected results.' }
} finally {
    Pop-Location
}
