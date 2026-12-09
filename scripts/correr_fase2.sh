#!/bin/sh
# Ejecuta la detección del SIEM (Fase 2) en lote sobre el log acumulado
set -e
cd "$(dirname "$0")/../entorno"
docker compose run --rm siem python detector.py --once
