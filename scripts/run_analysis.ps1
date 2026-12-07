# Phase 2 offline CLI, using the existing D: environment. No installs/training.
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
    throw "Project Python environment not found: $pythonPath"
}
$taskTempPath = Join-Path $projectRoot 'work\analysis-temp'
New-Item -ItemType Directory -Path $taskTempPath -Force | Out-Null
$env:TEMP = $taskTempPath
$env:TMP = $taskTempPath
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:PIP_CACHE_DIR = Join-Path $projectRoot 'work\pip-cache'
$env:OMP_NUM_THREADS = '2'
$env:OPENBLAS_NUM_THREADS = '2'
$env:MKL_NUM_THREADS = '2'
$env:NUMEXPR_NUM_THREADS = '2'
& $pythonPath -B (Join-Path $PSScriptRoot 'analyze_file.py') @args
exit $LASTEXITCODE
