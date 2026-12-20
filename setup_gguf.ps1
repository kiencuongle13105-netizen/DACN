$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (!(Test-Path ".venv-gguf\Scripts\python.exe")) {
    python -m venv .venv-gguf
    if ($LASTEXITCODE -ne 0) { throw "venv failed" }
}
$py = ".\.venv-gguf\Scripts\python.exe"
& $py -m pip install --no-cache-dir --only-binary=llama-cpp-python --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Install failed; check CPU wheel and Python version" }
& $py -m pip check
if ($LASTEXITCODE -ne 0) { throw "Dependency check failed" }
& $py main.py --check
if ($LASTEXITCODE -ne 0) { throw "Config check failed" }
Write-Host "Copy the converted trained GGUF into AI_Training_Week7\models before run_gguf.ps1."
