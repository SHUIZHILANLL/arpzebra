@echo off
setlocal
set "DIR=%~dp0arpzebra"
set "LAUNCH=%DIR%\launch.py"

rem ---------- 1. locate Python 3.10+ (skips Store stubs and old versions) ----------
set "PY="
for /f "delims=" %%i in ('where python 2^>nul') do (
    if not defined PY call :probe "%%i"
)
if not defined PY (
    for /f "delims=" %%i in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do (
        if not defined PY call :probe "%%i"
    )
)
if not defined PY call :probe "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY call :probe "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY call :probe "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY call :probe "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if not defined PY (
    echo [X] Python 3.10+ not found.
    echo     Install from https://www.python.org/ and tick "Add python.exe to PATH".
    pause
    exit /b 1
)

rem ---------- 2. hand off to the launcher ----------
rem   launch.py does the rest:
rem     already running? / self-elevate / stop stale instances /
rem     install deps / start / open browser / restore ARP on exit
rem   args:  --restart  --no-browser  --status
"%PY%" "%LAUNCH%" %*
exit /b %ERRORLEVEL%

:probe
rem %1 = candidate python.exe; keep it only if it really runs and is >= 3.10
"%~1" -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY=%~1"
exit /b 0
