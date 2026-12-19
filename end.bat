@echo off
setlocal enabledelayedexpansion

title THREATIX AI - Safe Shutdown

set "NO_PAUSE=0"
for %%A in (%*) do (
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
)

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

set "BACKEND_DIR=%PROJECT_ROOT%\backend"
set "FRONTEND_DIR=%PROJECT_ROOT%\frontend"
set "PID_FILE=%PROJECT_ROOT%\.cybershield_pids.json"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference = 'SilentlyContinue';" ^
  "$e = [char]27;" ^
  "$vt = $false; try { if ($Host.UI.SupportsVirtualTerminal) { $vt = $true } } catch {};" ^
  "$sep = '===============================================================================';" ^
  "function Show-Msg([string]$tag, [string]$msg, [string]$ansi, [ConsoleColor]$fg) {" ^
  "  if ($vt) { Write-Host ($e + '[' + $ansi + 'm' + $tag + $e + '[0m ' + $msg) }" ^
  "  else { Write-Host ($tag + ' ') -ForegroundColor $fg -NoNewline; Write-Host $msg }" ^
  "}" ^
  "if ($vt) {" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "  Write-Host ($e + '[1;35m                         THREATIX AI' + $e + '[0m');" ^
  "  Write-Host ($e + '[37m                       SERVER SHUTDOWN' + $e + '[0m');" ^
  "  Write-Host ($e + '[90m' + $sep + $e + '[0m');" ^
  "} else {" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "  Write-Host '                         THREATIX AI' -ForegroundColor Magenta;" ^
  "  Write-Host '                       SERVER SHUTDOWN' -ForegroundColor Gray;" ^
  "  Write-Host $sep -ForegroundColor DarkGray;" ^
  "}" ^
  "Write-Host '';" ^
  "" ^
  "$root = '%PROJECT_ROOT%';" ^
  "$backendDir = '%BACKEND_DIR%';" ^
  "$frontendDir = '%FRONTEND_DIR%';" ^
  "$pidFile = '%PID_FILE%';" ^
  "$stoppedCount = 0;" ^
  "$killedPids = New-Object 'System.Collections.Generic.HashSet[int]';" ^
  "" ^
  "function Stop-TreeSafely([int]$targetPid, [string]$label) {" ^
  "  if ($targetPid -le 4 -or $killedPids.Contains($targetPid)) { return }" ^
  "  $proc = Get-Process -Id $targetPid;" ^
  "  if ($null -eq $proc) { return }" ^
  "  Show-Msg '[INFO]' (\"Stopping \" + $label + \" (PID \" + $targetPid + \")...\") '96' 'Cyan';" ^
  "  & taskkill.exe /PID $targetPid /T /F | Out-Null;" ^
  "  [void]$killedPids.Add($targetPid);" ^
  "  $script:stoppedCount++;" ^
  "}" ^
  "" ^
  "if (Test-Path $pidFile) {" ^
  "  try {" ^
  "    $data = Get-Content $pidFile -Raw | ConvertFrom-Json;" ^
  "    if ($data.backend_cmd_pid) { Stop-TreeSafely ([int]$data.backend_cmd_pid) 'Threatix AI backend' }" ^
  "    if ($data.frontend_cmd_pid) { Stop-TreeSafely ([int]$data.frontend_cmd_pid) 'Threatix AI frontend' }" ^
  "  } catch {" ^
  "    Show-Msg '[WARNING]' 'Could not parse PID tracking file; checking project listeners on ports 8000 and 5173.' '93' 'Yellow';" ^
  "  }" ^
  "} else {" ^
  "  Show-Msg '[INFO]' 'No PID tracking file found. Checking project-owned listeners on ports 8000 and 5173...' '96' 'Cyan';" ^
  "}" ^
  "" ^
  "Start-Sleep -Milliseconds 500;" ^
  "" ^
  "$netLines = netstat -ano | Select-String '127\.0\.0\.1:(8000|5173)\s+.*LISTENING';" ^
  "foreach ($line in $netLines) {" ^
  "  $parts = ($line.ToString().Trim() -split '\s+');" ^
  "  if ($parts.Length -ge 5 -and ($parts[-1] -match '^\d+$')) {" ^
  "    $lPid = [int]$parts[-1];" ^
  "    if ($lPid -gt 4 -and -not $killedPids.Contains($lPid)) {" ^
  "      $cim = Get-CimInstance Win32_Process -Filter \"ProcessId = $lPid\";" ^
  "      if ($cim -and $cim.CommandLine) {" ^
  "        $cmdLine = $cim.CommandLine;" ^
  "        $isProjectProc = ($cmdLine -like \"*$root*\");" ^
  "        if ($isProjectProc) {" ^
  "          $svcLabel = if ($parts[1] -like '*:8000') { 'Threatix AI backend listener' } else { 'Threatix AI frontend listener' };" ^
  "          Stop-TreeSafely $lPid $svcLabel;" ^
  "        } else {" ^
  "          Show-Msg '[WARNING]' (\"Port listener PID \" + $lPid + \" (\" + $cim.Name + \") does not belong to Threatix AI. Skipping.\") '93' 'Yellow';" ^
  "        }" ^
  "      }" ^
  "    }" ^
  "  }" ^
  "}" ^
  "" ^
  "if (Test-Path $pidFile) {" ^
  "  Remove-Item -Path $pidFile -Force;" ^
  "  Show-Msg '[INFO]' 'Removed temporary PID tracking file.' '96' 'Cyan';" ^
  "}" ^
  "" ^
  "$stillListening = @();" ^
  "for ($w = 0; $w -lt 6; $w++) {" ^
  "  $stillListening = @(netstat -ano | Select-String '127\.0\.0\.1:(8000|5173)\s+.*LISTENING');" ^
  "  if ($stillListening.Count -eq 0) { break }" ^
  "  Start-Sleep -Milliseconds 400;" ^
  "}" ^
  "" ^
  "$projectStillListening = @();" ^
  "foreach ($sLine in $stillListening) {" ^
  "  $sParts = ($sLine.ToString().Trim() -split '\s+');" ^
  "  if ($sParts.Length -ge 5 -and ($sParts[-1] -match '^\d+$')) {" ^
  "    $sCim = Get-CimInstance Win32_Process -Filter \"ProcessId = $($sParts[-1])\";" ^
  "    if ($sCim -and $sCim.CommandLine -and ($sCim.CommandLine -like \"*$root*\")) {" ^
  "      $projectStillListening += $sLine;" ^
  "    }" ^
  "  }" ^
  "}" ^
  "" ^
  "Write-Host '';" ^
  "if ($projectStillListening.Count -gt 0) {" ^
  "  Show-Msg '[ERROR]' 'One or more Threatix AI processes are still running on port 8000 or 5173.' '91' 'Red';" ^
  "  exit 1;" ^
  "} elseif ($stoppedCount -eq 0 -and $stillListening.Count -eq 0) {" ^
  "  Show-Msg '[INFO]' 'No active Threatix AI services were running.' '96' 'Cyan';" ^
  "} elseif ($stillListening.Count -eq 0) {" ^
  "  Show-Msg '[SUCCESS]' 'All Threatix AI services stopped. Ports 8000 and 5173 are free.' '92' 'Green';" ^
  "} else {" ^
  "  Show-Msg '[SUCCESS]' 'All Threatix AI services stopped (non-project listeners on port 8000/5173 left untouched).' '92' 'Green';" ^
  "}" ^
  "Write-Host '';" ^
  "if ($vt) { Write-Host ($e + '[90m' + $sep + $e + '[0m') } else { Write-Host $sep -ForegroundColor DarkGray }"

echo   Unrelated Python and Node.js processes were not touched.
echo.
if "%NO_PAUSE%"=="0" pause
exit /b 0
