# ============================================================================
#  C4pt0r ROB RUN - Script de publicacao (uso do DESENVOLVEDOR)
#
#  Uso:  powershell -ExecutionPolicy Bypass -File publicar.ps1 [-Version 1.0.1]
#
#  Faz:
#    1. Compila o Scout (cl via vcvars64)
#    2. Monta o ZIP do cliente (so o necessario)
#    3. Gera C4pt0r-Update.zip + version.txt
#    4. Faz push pro repo publico de updates (c4pt0r-robrun-updates)
# ============================================================================
param(
    [string]$Version = '',
    [switch]$NoPush
)

$ErrorActionPreference = 'Stop'
$Root      = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistDir   = Join-Path $Root 'dist'
$ScoutDir  = Join-Path $Root 'scout'
$OutDir    = Join-Path $DistDir 'out'
$StageDir  = Join-Path $OutDir 'stage'
$RepoDir   = Join-Path $DistDir 'updates-repo'
$VcVars    = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$UpdatesGit = 'https://github.com/daflones/c4pt0r-robrun-updates.git'

# --- Versao ------------------------------------------------------------------
$verFile = Join-Path $DistDir 'version.txt'
if (-not $Version) {
    $cur = (Get-Content $verFile -Raw).Trim()
    $Version = Read-Host "Versao atual: $cur - nova versao (Enter = mesma)"
    if (-not $Version) { $Version = $cur }
}
Set-Content $verFile $Version
Write-Host "[C4pt0r] Publicando versao $Version" -ForegroundColor Cyan

# --- 1. Build do Scout --------------------------------------------------------
Write-Host '[1/4] Compilando C4pt0r-Scout...' -ForegroundColor Yellow
$buildBat = Join-Path $ScoutDir '_pubbuild.bat'
Set-Content $buildBat "@echo off`r`ncall `"$VcVars`" >nul`r`ncl /nologo /EHsc /O2 /std:c++20 /W3 /Fe:C4pt0r-Scout.exe main.cpp"
Push-Location $ScoutDir
cmd /c $buildBat | Out-Null
$buildOk = ($LASTEXITCODE -eq 0) -and (Test-Path (Join-Path $ScoutDir 'C4pt0r-Scout.exe'))
Pop-Location
if (-not $buildOk) { throw 'Build do Scout falhou.' }

# --- 2. Montar pacote ----------------------------------------------------------
Write-Host '[2/4] Montando pacote do cliente...' -ForegroundColor Yellow
if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
New-Item -ItemType Directory -Path $StageDir | Out-Null

Copy-Item (Join-Path $ScoutDir 'C4pt0r-Scout.exe') $StageDir
Copy-Item (Join-Path $ScoutDir 'build.bat')        $StageDir -ErrorAction SilentlyContinue
Copy-Item (Join-Path $DistDir  'Instalar-C4pt0r.bat') $StageDir
Copy-Item (Join-Path $DistDir  'Atualizar.bat')       $StageDir
Copy-Item (Join-Path $DistDir  'updater.ps1')         $StageDir
Copy-Item (Join-Path $DistDir  'LEIA-ME.txt')         $StageDir
Copy-Item $verFile (Join-Path $StageDir 'version.txt')

$clientZip = Join-Path $OutDir "C4pt0r-ROB-RUN-v$Version.zip"
$updateZip = Join-Path $OutDir 'C4pt0r-Update.zip'
foreach ($z in @($clientZip, $updateZip)) {
    if (Test-Path $z) { Remove-Item $z -Force }
    Compress-Archive -Path "$StageDir\*" -DestinationPath $z -Force
}
Write-Host "  ZIP do cliente: $clientZip" -ForegroundColor Green

# --- 3/4. Push pro repo de updates ---------------------------------------------
if ($NoPush) {
    Write-Host '[3/4] -NoPush: pulando envio pro repo de updates.' -ForegroundColor Yellow
} else {
    Write-Host '[3/4] Enviando update pro repo publico...' -ForegroundColor Yellow
    if (-not (Test-Path (Join-Path $RepoDir '.git'))) {
        if (Test-Path $RepoDir) { Remove-Item $RepoDir -Recurse -Force }
        git clone $UpdatesGit $RepoDir | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  [ERRO] Nao consegui clonar $UpdatesGit" -ForegroundColor Red
            Write-Host '  Crie o repo publico "c4pt0r-robrun-updates" no GitHub antes.' -ForegroundColor Red
            throw 'Repo de updates inexistente.'
        }
    }
    Copy-Item $updateZip (Join-Path $RepoDir 'C4pt0r-Update.zip') -Force
    Set-Content (Join-Path $RepoDir 'version.txt') $Version

    Push-Location $RepoDir
    git add -A
    git commit -m "release v$Version" | Out-Null
    git push origin HEAD
    $pushOk = ($LASTEXITCODE -eq 0)
    Pop-Location
    if (-not $pushOk) { throw 'Push pro repo de updates falhou.' }
    Write-Host '  Update publicado!' -ForegroundColor Green
}

# --- 4/4. Resumo ----------------------------------------------------------------
Write-Host '[4/4] Pronto!' -ForegroundColor Cyan
Write-Host ''
Write-Host "  Distribua apenas este arquivo aos clientes:" -ForegroundColor White
Write-Host "    $clientZip" -ForegroundColor White
Write-Host ''
