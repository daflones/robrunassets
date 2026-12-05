@echo off
rem Build C4pt0r Scout — self-contained (locates VS BuildTools vcvars64)
cd /d "%~dp0"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    echo [ERRO] vcvars64.bat nao encontrado. Instale o workload "Desenvolvimento para C++".
    pause
    exit /b 1
)
call "%VCVARS%" >nul
cl /nologo /EHsc /O2 /std:c++20 /W3 /Fe:C4pt0r-Scout.exe main.cpp
if errorlevel 1 (echo BUILD FAILED & pause & exit /b 1)
echo.
echo Built C4pt0r-Scout.exe — run as administrator with ROB RUN open.
pause
