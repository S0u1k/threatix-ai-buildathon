@echo off
title THREATIX AI - Backend Server (Port 8000)
cd /d "%~dp0"

set "PY_EXE=%~1"
if "%PY_EXE%"=="" set "PY_EXE=python"

echo ===============================================================================
echo                    THREATIX AI - FASTAPI BACKEND SERVER
echo                    Listening on : http://127.0.0.1:8000
echo                    API Docs     : http://127.0.0.1:8000/docs
echo                    Press CTRL+C to stop the server.
echo ===============================================================================
echo.

"%PY_EXE%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app --reload-dir threat_intel
if errorlevel 1 (
    echo.
    echo [ERROR] Threatix AI backend server terminated with an error.
    pause
)
