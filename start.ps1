$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
$runtimePython = Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
if ($pythonCommand) {
    & $pythonCommand.Source server.py
} elseif (Test-Path -LiteralPath $runtimePython) {
    & $runtimePython server.py
} else {
    throw 'Install Python 3.12+ and the dependencies in requirements.txt, then run python server.py.'
}
