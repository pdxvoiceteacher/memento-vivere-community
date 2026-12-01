@echo off
setlocal
if not exist "%~dp0.venv\Scripts\python.exe" (
    echo Local environment not found. Follow docs\LOCAL_WINDOWS_APP.md.
    pause
    exit /b 1
)
"%~dp0.venv\Scripts\python.exe" -I -B "%~dp0scripts\start_local.py"
set "result=%errorlevel%"
if not "%result%"=="0" (
    echo The local editor stopped. Review the message above. No security policy was changed.
    pause
)
exit /b %result%
