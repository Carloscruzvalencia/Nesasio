@echo off
setlocal
set "PYW="
for /f "delims=" %%I in ('where pythonw.exe 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW for /f "delims=" %%I in ('where python.exe 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW (
    echo [ERROR] Python was not found in PATH / No se encontro Python instalado en el sistema.
    pause
    exit /b 1
)
set "APP_DIR=%~dp0"
set "APP_SCRIPT=%~dp0app\auditor_gui.py"
net session >nul 2>&1
if %errorlevel%==0 (
    start "" "%PYW%" -B "%APP_SCRIPT%" %*
    exit /b 0
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:PYW -ArgumentList ('-B \"' + $env:APP_SCRIPT + '\"') -WorkingDirectory $env:APP_DIR -Verb RunAs" >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges (UAC) are required / Se requieren permisos de Administrador (UAC).
    pause
    exit /b 1
)
exit /b 0
