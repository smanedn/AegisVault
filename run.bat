@echo off
REM Run AegisVault with its default configuration on Windows (no PowerShell ExecutionPolicy needed).
setlocal
set "REPO_ROOT=%~dp0"

where python >nul 2>nul
if %errorlevel%==0 (
    python "%REPO_ROOT%run.py" %*
    exit /b %errorlevel%
)

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 "%REPO_ROOT%run.py" %*
    exit /b %errorlevel%
)

echo Error: Python 3.11+ was not found on PATH. 1>&2
exit /b 1
