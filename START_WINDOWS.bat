@echo off
title Ghost Paper - Docker Server Launcher
echo ============================================================
echo   GHOST PAPER (VertechX 14.0) - Full-Stack Docker Launcher
echo ============================================================
echo.
docker --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Docker Desktop is not installed or not running.
    echo Please install Docker Desktop from https://www.docker.com/products/docker-desktop/
    echo Start Docker Desktop, then double-click this file again.
    pause
    exit /b 1
)
echo Starting Ghost Paper Backend (FastAPI + SQLite) and Frontend (Nginx)...
docker compose up --build -d
if %errorlevel% neq 0 (
    echo [ERROR] Failed to start Docker containers. Make sure Docker Desktop is running.
    pause
    exit /b 1
)
echo.
echo [SUCCESS] Ghost Paper is running!
echo Opening http://localhost:8080 in your browser...
start http://localhost:8080
echo.
echo API Documentation is also live at: http://localhost:8000/docs
echo To stop the server later, run: docker compose down
pause
