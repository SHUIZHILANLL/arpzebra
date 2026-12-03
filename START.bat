@echo off
setlocal EnableDelayedExpansion

set "DIR=%~dp0arpzebra"
set "URL=http://127.0.0.1:5005/v3"
set "PORT=5005"

rem ---------- 1. already running? ----------
netstat -ano | findstr ":%PORT%" | findstr "LISTENING" >nul 2>&1
if not errorlevel 1 (
    echo [i] Service already running on port %PORT%
    echo [i] Opening browser...
    start "" "%URL%"
    timeout /t 2 >nul
    exit /b 0
)

rem ---------- 2. need admin? self-elevate ----------
net session >nul 2>&1
if errorlevel 1 (
    echo [i] Requesting administrator privileges...
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b 0
)

rem ---------- 3. locate python ----------
set "PY="
for /f "delims=" %%i in ('where python 2^>nul') do (
    if not defined PY set "PY=%%i"
)
if not defined PY (
    if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
        set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    )
)
if not defined PY (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    )
)
if not defined PY (
    echo [X] Python not found.
    echo     Install Python 3.10+ from https://python.org
    echo     or add it to PATH.
    pause
    exit /b 1
)

rem ---------- 4. check files ----------
if not exist "%DIR%\arzebra_v3.py" (
    echo [X] arzebra_v3.py not found in:
    echo     %DIR%
    echo     Make sure START.bat sits next to the arpzebra folder.
    pause
    exit /b 1
)

rem ---------- 5. check deps ----------
"%PY%" -c "import scapy, flask" >nul 2>&1
if errorlevel 1 (
    echo [i] Installing dependencies...
    "%PY%" -m pip install -r "%~dp0requirements.txt" -q
    if errorlevel 1 (
        echo [X] pip install failed
        pause
        exit /b 1
    )
)

rem ---------- 6. start ----------
cd /d "%DIR%"

echo ============================================================
echo   arpZebra  -  ARP + DNS MITM Toolkit
echo ------------------------------------------------------------
echo   Web UI : %URL%
echo   Python : %PY%
echo   Dir    : %DIR%
echo   Port   : %PORT%
echo ------------------------------------------------------------
echo   Browser opens automatically in 4 seconds
echo   Press Ctrl+C to stop the service
echo ============================================================
echo.

start "" /b powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 4; Start-Process '%URL%'"

"%PY%" arzebra_v3.py

echo.
echo ============================================================
echo   Service stopped
echo ============================================================
pause
