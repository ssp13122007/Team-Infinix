#!/usr/bin/env bash
set -e

echo "============================================================"
echo "  GHOST PAPER (VertechX 14.0) - Full-Stack Docker Launcher"
echo "============================================================"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker is not installed. Download Docker Desktop from:"
  echo "  https://www.docker.com/products/docker-desktop/"
  exit 1
fi

echo "Building and starting Backend (FastAPI + SQLite) and Frontend (Nginx)..."
docker compose up --build -d

echo ""
echo "[SUCCESS] Ghost Paper is live!"
echo "  Web App : http://localhost:8080"
echo "  API Docs: http://localhost:8000/docs"
echo ""
echo "To stop later, run: docker compose down"

if command -v open >/dev/null 2>&1; then
  open http://localhost:8080
elif command -v xdg-open >/dev/null 2>&1; then
  xdg-open http://localhost:8080
fi
