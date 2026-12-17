@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    py -3.12 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>nul
    if %errorlevel%==0 (
        py -3.12 run.py
        goto done
    )
)

python run.py

:done
if errorlevel 1 pause
endlocal
