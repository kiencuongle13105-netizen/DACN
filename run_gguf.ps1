$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

$py = ".\.venv-gguf\Scripts\python.exe"

$base = ".\AI_Training_Week7\models\qwen2.5-1.5b-instruct-q4_k_m.gguf"

$lora = ".\AI_Training_Week7\models\DACN-LoRA-V3-F16.gguf"

foreach ($file in @($py, $base, $lora)) {
    if (!(Test-Path $file)) {
        throw "Missing required file: $file"
    }
}

$cfg = Get-Content ".\config\agent.json" -Raw |
    ConvertFrom-Json

if ($cfg.response_mode -ne "SIMULATION_ONLY") {
    throw "Only SIMULATION_ONLY is supported"
}

Write-Host "Starting DACN EDR Agent" -ForegroundColor Cyan
Write-Host "Embedded Q4 + trained LoRA"
Write-Host "Response mode: SIMULATION_ONLY"

& $py main.py --config config/agent.json

if ($LASTEXITCODE -ne 0) {
    throw "EDR Agent failed"
}
