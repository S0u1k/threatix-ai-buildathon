@echo off
setlocal enabledelayedexpansion

title THREATIX AI - One-Click Launcher

set "NO_BROWSER=0"
set "NO_PAUSE=0"
for %%A in (%*) do (
    if /I "%%~A"=="--no-browser" set "NO_BROWSER=1"
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
)

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

set "BACKEND_DIR=%PROJECT_ROOT%\backend"
set "FRONTEND_DIR=%PROJECT_ROOT%\frontend"
set "PID_FILE=%PROJECT_ROOT%\.cybershield_pids.json"
set "BACKEND_FAIL_LOG=%BACKEND_DIR%\backend_startup.log"
set "FRONTEND_FAIL_LOG=%FRONTEND_DIR%\frontend_startup.log"

:: -----------------------------------------------------------------------------
:: Render Color-Coded THREATIX AI Terminal Header (ANSI w/ Graceful Fallback)
:: -----------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$e = [char]27;" ^
  "$vt = $false;" ^
  "try { if ($Host.UI.SupportsVirtualTerminal) { $vt = $true } } catch {};" ^
  "$sep = '===============================================================================';" ^
  "if ($vt) {" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m  _____ _                    _   _        _    ___ ' + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m |_   _| |__  _ __ ___  __ _| |_(_)_  __ / \  |_ _|' + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m   | | | ''_ \| ''__/ _ \/ _` | __| \ \/ // _ \  | | ' + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m   | | | | | | | |  __/ (_| | |_| |>  </ ___ \ | | ' + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m   |_| |_| |_|_|  \___|\__,_|\__|_/_/\_\/   \_\___|' + $e + '[0m');" ^
  "  Write-Host '';" ^
  "  Write-Host ($e + '[1;35m                         THREATIX AI' + $e + '[0m');" ^
  "  Write-Host ($e + '[37m                  Don''t Trust. Verify First.' + $e + '[0m');" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "} else {" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "  Write-Host '  _____ _                    _   _        _    ___ ' -ForegroundColor Magenta;" ^
  "  Write-Host ' |_   _| |__  _ __ ___  __ _| |_(_)_  __ / \  |_ _|' -ForegroundColor Magenta;" ^
  "  Write-Host '   | | | ''_ \| ''__/ _ \/ _` | __| \ \/ // _ \  | | ' -ForegroundColor Magenta;" ^
  "  Write-Host '   | | | | | | | |  __/ (_| | |_| |>  </ ___ \ | | ' -ForegroundColor Magenta;" ^
  "  Write-Host '   |_| |_| |_|_|  \___|\__,_|\__|_/_/\_\/   \_\___|' -ForegroundColor Magenta;" ^
  "  Write-Host '';" ^
  "  Write-Host '                         THREATIX AI' -ForegroundColor Magenta;" ^
  "  Write-Host '                  Don''t Trust. Verify First.' -ForegroundColor Gray;" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "}"

echo.

:: -----------------------------------------------------------------------------
:: 1. Validate Project Directories
:: -----------------------------------------------------------------------------
if not exist "%BACKEND_DIR%\app\main.py" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Backend entrypoint not found: %BACKEND_DIR%\app\main.py' -ForegroundColor Red; Write-Host 'Please run start.bat from the Threatix AI project root folder.' -ForegroundColor Yellow"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if not exist "%FRONTEND_DIR%\package.json" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Frontend package.json not found: %FRONTEND_DIR%\package.json' -ForegroundColor Red; Write-Host 'Please run start.bat from the Threatix AI project root folder.' -ForegroundColor Yellow"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

:: -----------------------------------------------------------------------------
:: 2. Detect Python Environment and Verify Backend Dependencies
:: -----------------------------------------------------------------------------
set "PYTHON_EXE="
set "VENV_ACTIVATE="

if exist "%BACKEND_DIR%\venv\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\venv\Scripts\python.exe"
    set "VENV_ACTIVATE=%BACKEND_DIR%\venv\Scripts\activate.bat"
    echo [INFO] Using backend virtual environment: "%BACKEND_DIR%\venv"
    goto :PYTHON_FOUND
)

if exist "%BACKEND_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
    set "VENV_ACTIVATE=%BACKEND_DIR%\.venv\Scripts\activate.bat"
    echo [INFO] Using backend virtual environment: "%BACKEND_DIR%\.venv"
    goto :PYTHON_FOUND
)

if exist "%PROJECT_ROOT%\venv\Scripts\python.exe" (
    set "PYTHON_EXE=%PROJECT_ROOT%\venv\Scripts\python.exe"
    set "VENV_ACTIVATE=%PROJECT_ROOT%\venv\Scripts\activate.bat"
    echo [INFO] Using project virtual environment: "%PROJECT_ROOT%\venv"
    goto :PYTHON_FOUND
)

if exist "%PROJECT_ROOT%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%PROJECT_ROOT%\.venv\Scripts\python.exe"
    set "VENV_ACTIVATE=%PROJECT_ROOT%\.venv\Scripts\activate.bat"
    echo [INFO] Using project virtual environment: "%PROJECT_ROOT%\.venv"
    goto :PYTHON_FOUND
)

if exist "%BACKEND_DIR%\env\Scripts\python.exe" (
    set "PYTHON_EXE=%BACKEND_DIR%\env\Scripts\python.exe"
    set "VENV_ACTIVATE=%BACKEND_DIR%\env\Scripts\activate.bat"
    echo [INFO] Using backend virtual environment: "%BACKEND_DIR%\env"
    goto :PYTHON_FOUND
)

for /f "delims=" %%P in ('where python 2^>nul') do (
    echo %%P | findstr /I "WindowsApps" >nul
    if errorlevel 1 (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
)

if not defined PYTHON_EXE (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Python executable was not found in PATH or project virtualenvs.' -ForegroundColor Red; Write-Host 'Install Python 3.11+ and add it to PATH.' -ForegroundColor Yellow"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)
echo [INFO] Using system Python: "%PYTHON_EXE%"

:PYTHON_FOUND
echo [INFO] Verifying backend dependencies and syntax...
if exist "%BACKEND_FAIL_LOG%" del /f /q "%BACKEND_FAIL_LOG%" >nul 2>&1
"%PYTHON_EXE%" -c "import sys, uvicorn; sys.path.insert(0, r'%BACKEND_DIR%'); from app.main import app" 2>"%BACKEND_FAIL_LOG%"
if errorlevel 1 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Backend Python import or dependency check failed.' -ForegroundColor Red; Write-Host 'Inspect backend log: %BACKEND_FAIL_LOG%' -ForegroundColor Yellow"
    echo   cd /d "%BACKEND_DIR%"
    echo   "%PYTHON_EXE%" -m pip install -r requirements.txt
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)
if exist "%BACKEND_FAIL_LOG%" del /f /q "%BACKEND_FAIL_LOG%" >nul 2>&1
echo [OK] Backend dependencies and syntax verified.

:: -----------------------------------------------------------------------------
:: 3. Verify Node.js, npm, and Frontend Dependencies
:: -----------------------------------------------------------------------------
where node >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Node.js is not installed or not found in PATH.' -ForegroundColor Red"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

where npm.cmd >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] npm.cmd is not installed or not found in PATH.' -ForegroundColor Red"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if not exist "%FRONTEND_DIR%\node_modules" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[ERROR] Frontend dependencies are not installed (node_modules missing).' -ForegroundColor Red; Write-Host 'Run: cd /d %FRONTEND_DIR% && npm install' -ForegroundColor Yellow"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)
echo [OK] Frontend dependencies verified.
echo.

:: -----------------------------------------------------------------------------
:: 4. Launch Backend & Frontend Safely via PowerShell (with PID Tracking)
:: -----------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference = 'Stop';" ^
  "$e = [char]27;" ^
  "$vt = $false; try { if ($Host.UI.SupportsVirtualTerminal) { $vt = $true } } catch {};" ^
  "function Show-Msg([string]$tag, [string]$msg, [string]$ansi, [ConsoleColor]$fg) {" ^
  "  if ($vt) { Write-Host ($e + '[' + $ansi + 'm' + $tag + $e + '[0m ' + $msg) }" ^
  "  else { Write-Host ($tag + ' ') -ForegroundColor $fg -NoNewline; Write-Host $msg }" ^
  "}" ^
  "$root = '%PROJECT_ROOT%';" ^
  "$backendDir = '%BACKEND_DIR%';" ^
  "$frontendDir = '%FRONTEND_DIR%';" ^
  "$pythonExe = '%PYTHON_EXE%';" ^
  "$venvActivate = '%VENV_ACTIVATE%';" ^
  "$pidFile = '%PID_FILE%';" ^
  "$bLog = '%BACKEND_FAIL_LOG%';" ^
  "$fLog = '%FRONTEND_FAIL_LOG%';" ^
  "" ^
  "function Test-PortOpen([int]$port) {" ^
  "  try { $c = New-Object System.Net.Sockets.TcpClient; $ar = $c.BeginConnect('127.0.0.1', $port, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(400); if ($ok -and $c.Connected) { $c.EndConnect($ar); $c.Close(); return $true }; $c.Close() } catch {};" ^
  "  return $false;" ^
  "}" ^
  "function Test-HttpOk([string]$url) {" ^
  "  try { $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2; return ($r.StatusCode -eq 200) } catch { return $false }" ^
  "}" ^
  "" ^
  "$pids = @{ project_root = $root; backend_dir = $backendDir; frontend_dir = $frontendDir; backend_cmd_pid = $null; frontend_cmd_pid = $null };" ^
  "if (Test-Path $pidFile) { try { $prev = Get-Content $pidFile -Raw | ConvertFrom-Json; $pids.backend_cmd_pid = $prev.backend_cmd_pid; $pids.frontend_cmd_pid = $prev.frontend_cmd_pid } catch {} }" ^
  "" ^
  "$needBackend = $true;" ^
  "if (Test-PortOpen 8000) {" ^
  "  if (Test-HttpOk 'http://127.0.0.1:8000/api/v1/health') {" ^
  "    Show-Msg '[INFO]' 'Threatix AI Backend is already running on http://127.0.0.1:8000. Skipping duplicate launch.' '96' 'Cyan';" ^
  "    $needBackend = $false;" ^
  "  } else {" ^
  "    Show-Msg '[ERROR]' 'Port 8000 is already occupied by another process.' '91' 'Red';" ^
  "    Show-Msg '[WARNING]' 'Close the conflicting process or run end.bat before starting.' '93' 'Yellow';" ^
  "    exit 2;" ^
  "  }" ^
  "}" ^
  "" ^
  "$needFrontend = $true;" ^
  "if (Test-PortOpen 5173) {" ^
  "  if (Test-HttpOk 'http://127.0.0.1:5173/') {" ^
  "    Show-Msg '[INFO]' 'Threatix AI Frontend is already running on http://127.0.0.1:5173. Skipping duplicate launch.' '96' 'Cyan';" ^
  "    $needFrontend = $false;" ^
  "  } else {" ^
  "    Show-Msg '[ERROR]' 'Port 5173 is already occupied by another process.' '91' 'Red';" ^
  "    Show-Msg '[WARNING]' 'Close the conflicting process or run end.bat before starting.' '93' 'Yellow';" ^
  "    exit 3;" ^
  "  }" ^
  "}" ^
  "" ^
  "if ($needBackend) {" ^
  "  Show-Msg '[INFO]' 'Launching Threatix AI Backend (http://127.0.0.1:8000)...' '96' 'Cyan';" ^
  "  $bBanner = 'title THREATIX AI - Backend Server (Port 8000) & echo =============================================================================== & echo                     THREATIX AI - BACKEND SERVER [127.0.0.1:8000] & echo                     API Docs: http://127.0.0.1:8000/docs & echo ===============================================================================';" ^
  "  $q = [char]34;" ^
  "  $uvArgs = ' -m uvicorn app.main:app --app-dir ' + $q + $backendDir + $q + ' --host 127.0.0.1 --port 8000 --reload --reload-dir app --reload-dir threat_intel';" ^
  "  if ($venvActivate -ne '') {" ^
  "    $bCmd = $bBanner + ' & call ' + $q + $venvActivate + $q + ' & python' + $uvArgs;" ^
  "  } else {" ^
  "    $bCmd = $bBanner + ' & ' + $q + $pythonExe + $q + $uvArgs;" ^
  "  }" ^
  "  $bProc = Start-Process -FilePath 'cmd.exe' -WorkingDirectory $backendDir -ArgumentList @('/k', $bCmd) -WindowStyle Normal -PassThru;" ^
  "  $pids.backend_cmd_pid = $bProc.Id;" ^
  "}" ^
  "" ^
  "if ($needFrontend) {" ^
  "  Show-Msg '[INFO]' 'Launching Threatix AI Frontend (http://127.0.0.1:5173)...' '96' 'Cyan';" ^
  "  $fBanner = 'title THREATIX AI - Frontend Server (Port 5173) & echo =============================================================================== & echo                     THREATIX AI - FRONTEND SERVER [127.0.0.1:5173] & echo                     Web UI: http://127.0.0.1:5173 & echo ===============================================================================';" ^
  "  $fCmd = $fBanner + ' & npm.cmd run dev -- --host 127.0.0.1 --port 5173';" ^
  "  $fProc = Start-Process -FilePath 'cmd.exe' -WorkingDirectory $frontendDir -ArgumentList @('/k', $fCmd) -WindowStyle Normal -PassThru;" ^
  "  $pids.frontend_cmd_pid = $fProc.Id;" ^
  "}" ^
  "" ^
  "$pids | ConvertTo-Json | Set-Content -Path $pidFile -Encoding ASCII;" ^
  "" ^
  "Show-Msg '[INFO]' 'Waiting for Backend and Frontend readiness checks...' '96' 'Cyan';" ^
  "$backendReady = $false; $frontendReady = $false;" ^
  "for ($i = 0; $i -lt 25; $i++) {" ^
  "  if (-not $backendReady) { $backendReady = Test-HttpOk 'http://127.0.0.1:8000/api/v1/health' }" ^
  "  if (-not $frontendReady) { $frontendReady = Test-HttpOk 'http://127.0.0.1:5173/' }" ^
  "  if ($backendReady -and $frontendReady) { break }" ^
  "  Start-Sleep -Milliseconds 800;" ^
  "}" ^
  "" ^
  "if (-not $backendReady) {" ^
  "  Show-Msg '[ERROR]' 'Backend did not respond with HTTP 200 on http://127.0.0.1:8000/api/v1/health.' '91' 'Red';" ^
  "  Show-Msg '[WARNING]' ('Check the open \"THREATIX AI - Backend Server\" terminal window for startup errors. Log dir: ' + $backendDir) '93' 'Yellow';" ^
  "  exit 4;" ^
  "}" ^
  "if (-not $frontendReady) {" ^
  "  Show-Msg '[ERROR]' 'Frontend did not respond with HTTP 200 on http://127.0.0.1:5173/.' '91' 'Red';" ^
  "  Show-Msg '[WARNING]' ('Check the open \"THREATIX AI - Frontend Server\" terminal window for Vite errors. Log dir: ' + $frontendDir) '93' 'Yellow';" ^
  "  exit 5;" ^
  "}" ^
  "Show-Msg '[SUCCESS]' 'All Threatix AI services are verified and ready.' '92' 'Green';"

if errorlevel 1 (
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Host '[FAILED] Threatix AI failed to start cleanly.' -ForegroundColor Red"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if "%NO_BROWSER%"=="0" (
    echo [INFO] Opening Threatix AI in your default browser...
    start "" "http://127.0.0.1:5173"
)

:: -----------------------------------------------------------------------------
:: 5. Display Color-Coded URL Summary & Terminal Readability Note
:: -----------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$e = [char]27;" ^
  "$vt = $false; try { if ($Host.UI.SupportsVirtualTerminal) { $vt = $true } } catch {};" ^
  "$sep = '===============================================================================';" ^
  "Write-Host '';" ^
  "if ($vt) {" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m                         THREATIX AI IS RUNNING' + $e + '[0m');" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "  Write-Host '';" ^
  "  Write-Host ($e + '[92m[STATUS]    All services are ready.' + $e + '[0m');" ^
  "  Write-Host '';" ^
  "  Write-Host ($e + '[93m[FRONTEND]  http://127.0.0.1:5173' + $e + '[0m');" ^
  "  Write-Host ($e + '[96m[BACKEND]   http://127.0.0.1:8000' + $e + '[0m');" ^
  "  Write-Host ($e + '[92m[API DOCS]  http://127.0.0.1:8000/docs' + $e + '[0m');" ^
  "  Write-Host ($e + '[94m[REDOC]     http://127.0.0.1:8000/redoc' + $e + '[0m');" ^
  "  Write-Host '';" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "} else {" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "  Write-Host '                         THREATIX AI IS RUNNING' -ForegroundColor Magenta;" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "  Write-Host '';" ^
  "  Write-Host '[STATUS]    All services are ready.' -ForegroundColor Green;" ^
  "  Write-Host '';" ^
  "  Write-Host '[FRONTEND]  http://127.0.0.1:5173' -ForegroundColor Yellow;" ^
  "  Write-Host '[BACKEND]   http://127.0.0.1:8000' -ForegroundColor Cyan;" ^
  "  Write-Host '[API DOCS]  http://127.0.0.1:8000/docs' -ForegroundColor Green;" ^
  "  Write-Host '[REDOC]     http://127.0.0.1:8000/redoc' -ForegroundColor Blue;" ^
  "  Write-Host '';" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "}"
echo   Keep both server windows open while using Threatix AI.
echo   Double-click end.bat to stop both servers safely.
echo   Tip: Set Windows Terminal / Console font size to at least 12pt for optimal clarity.
echo.
if "%NO_PAUSE%"=="0" pause
exit /b 0
