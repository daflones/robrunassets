@echo off
rem ============================================================
rem  C4pt0r ROB RUN - Instalador
rem  Cria atalhos na Area de Trabalho para o Scout e o Atualizador.
rem  Rode DEPOIS de extrair o pacote, na pasta onde ficou o Scout.
rem ============================================================
title C4pt0r ROB RUN - Instalador
cd /d "%~dp0"

set "SCOUT=%~dp0C4pt0r-Scout.exe"
set "UPDATE=%~dp0Atualizar.bat"
set "DESKTOP=%USERPROFILE%\Desktop"

if not exist "%SCOUT%" (
    echo [ERRO] C4pt0r-Scout.exe nao encontrado nesta pasta.
    echo Extraia o pacote completo antes de rodar o instalador.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$s1 = $ws.CreateShortcut('%DESKTOP%\C4pt0r Scout.lnk');" ^
  "$s1.TargetPath = '%SCOUT%';" ^
  "$s1.WorkingDirectory = '%~dp0';" ^
  "$s1.IconLocation = '%SCOUT%,0';" ^
  "$s1.Description = 'C4pt0r Scout - captura ao vivo do ROB RUN';" ^
  "$s1.Save();" ^
  "$s2 = $ws.CreateShortcut('%DESKTOP%\C4pt0r Atualizar.lnk');" ^
  "$s2.TargetPath = '%UPDATE%';" ^
  "$s2.WorkingDirectory = '%~dp0';" ^
  "$s2.IconLocation = '%UPDATE%,0';" ^
  "$s2.Description = 'C4pt0r - Atualizador automatico';" ^
  "$s2.Save();"

if exist "%UPDATE%" (
    echo [OK] Atalhos criados na Area de Trabalho:
    echo       - C4pt0r Scout
    echo       - C4pt0r Atualizar
) else (
    echo [OK] Atalho criado: C4pt0r Scout
    echo [..]  Atualizar.bat nao encontrado - so o Scout foi linkado.
)
echo.
pause
