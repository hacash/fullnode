@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
    python -B release\main.py %*
) else (
    py -3 -B release\main.py %*
)
exit /b %errorlevel%
