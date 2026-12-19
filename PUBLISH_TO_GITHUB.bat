@echo off
setlocal enabledelayedexpansion

title Threatix AI - One-Click GitHub Publisher

set "NO_PAUSE=0"
set "PS_ARGS="
for %%A in (%*) do (
    if /I "%%~A"=="--no-pause" (
        set "NO_PAUSE=1"
    ) else if /I "%%~A"=="--dry-run" (
        set "PS_ARGS=!PS_ARGS! -DryRun"
    ) else if /I "%%~A"=="-DryRun" (
        set "PS_ARGS=!PS_ARGS! -DryRun"
    ) else (
        set "PS_ARGS=!PS_ARGS! %%~A"
    )
)

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"
set "PS_SCRIPT=%PROJECT_ROOT%\scripts\publish_to_github.ps1"

if not exist "%PS_SCRIPT%" (
    echo [ERROR] Supporting publisher script not found: "%PS_SCRIPT%"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" %PS_ARGS%
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%NO_PAUSE%"=="0" pause
exit /b %EXIT_CODE%
