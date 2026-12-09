#!/bin/sh
# Ejecuta todos los ataques de la Fase 1 (Equipo Rojo) contra el entorno autorizado
set -e
cd "$(dirname "$0")/../entorno"
docker compose --profile rojo run --rm atacante ./run_all.sh
echo "Evidencias en fase1-red/evidencias/"
