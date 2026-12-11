@echo off
setlocal
set "PYW="
for /f "delims=" %%I in ('where pythonw.exe 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW for /f "delims=" %%I in ('where python.exe 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW (
    echo [ERROR] No se encontro Python instalado en el sistema.
    pause
    exit /b 1
)
start "" "%PYW%" -B "%~dp0app\auditor_gui.py"
