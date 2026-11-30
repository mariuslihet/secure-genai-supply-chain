param([switch]$Install, [int]$Port = 11434)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$aiRoot = Join-Path $projectRoot '.local-ai'
$runtimeRoot = Join-Path $aiRoot 'ollama'
$executable = Join-Path $runtimeRoot 'ollama.exe'
$model = Join-Path $aiRoot 'qwen2.5-3b-instruct-q4_k_m.gguf'
if ($Install) {
    New-Item -ItemType Directory -Force $aiRoot | Out-Null
    $ProgressPreference = 'SilentlyContinue'
    if (-not (Test-Path -LiteralPath $executable)) {
        $archive = Join-Path $aiRoot 'ollama.zip'
        Invoke-WebRequest 'https://github.com/ollama/ollama/releases/download/v0.40.19/ollama-windows-amd64.zip' -OutFile $archive
        if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '0114b9f103d783b96f14390cf7f11d0fa360040b3ee9941f370fdee503cca308') { throw 'AI runtime checksum mismatch' }
        Expand-Archive -LiteralPath $archive -DestinationPath $runtimeRoot -Force
    }
    if (-not (Test-Path -LiteralPath $model)) {
        Invoke-WebRequest 'https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf' -OutFile $model
    }
    if ((Get-FileHash $model -Algorithm SHA256).Hash.ToLowerInvariant() -ne '626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d') { throw 'AI model checksum mismatch' }
}
if (-not (Test-Path -LiteralPath $executable) -or -not (Test-Path -LiteralPath $model)) {
    throw 'Install local AI dependencies first with scripts/start_ai.ps1 -Install'
}
$env:OLLAMA_HOST = "127.0.0.1:$Port"
$env:OLLAMA_MODELS = Join-Path $aiRoot 'ollama-models'
$env:OLLAMA_NO_CLOUD = '1'
$ready = $false
try {
    $null = Invoke-RestMethod "http://127.0.0.1:$Port/api/tags" -TimeoutSec 3
    $ready = $true
} catch { }
if (-not $ready) {
    $process = Start-Process -FilePath $executable -ArgumentList @('serve') -WorkingDirectory $runtimeRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $aiRoot 'ollama.stdout.log') -RedirectStandardError (Join-Path $aiRoot 'ollama.stderr.log')
    $process.Id | Set-Content (Join-Path $aiRoot 'ollama.pid')
    Write-Output "Local AI starting on http://127.0.0.1:$Port with process ID $($process.Id)."
}
# Importing the local GGUF waits for server readiness. No model is downloaded here.
$tags = @()
if ($ready) { $tags = (Invoke-RestMethod "http://127.0.0.1:$Port/api/tags" -TimeoutSec 3).models.name }
if ($tags -notcontains 'qwen2.5-3b-instruct:latest') {
    $modelFile = Join-Path $aiRoot 'Modelfile'
    "FROM ./qwen2.5-3b-instruct-q4_k_m.gguf`nPARAMETER num_ctx 8192" | Set-Content $modelFile
    & $executable create qwen2.5-3b-instruct -f $modelFile
    if ($LASTEXITCODE -ne 0) { throw 'Model import failed. Inspect .local-ai/ollama.stderr.log' }
}
Write-Output 'Check readiness with python -m sgsc ai-status. Server logs are in .local-ai.'
Write-Output 'For a custom port, set SGSC_AI_URL in the shell that launches the dashboard.'
