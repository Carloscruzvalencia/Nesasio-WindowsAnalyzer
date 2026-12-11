@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath 'pythonw.exe' -ArgumentList '-B', '\"%~dp0app\auditor_gui.py\"' -Verb RunAs"
    exit /b
)
start "" pythonw.exe -B "%~dp0app\auditor_gui.py"
