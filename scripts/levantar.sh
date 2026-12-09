#!/bin/sh
# Levanta el entorno de laboratorio finvia-staging.internal
set -e
cd "$(dirname "$0")/../entorno"
docker compose up --build -d
docker compose ps
echo "Portal/API en http://localhost:8080 (login de demo precargado)"
