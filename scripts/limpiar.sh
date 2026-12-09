#!/bin/sh
# Apaga el entorno y elimina contenedores y volúmenes del laboratorio
set -e
cd "$(dirname "$0")/../entorno"
docker compose down -v
echo "Entorno detenido y volúmenes eliminados."
