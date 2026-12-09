#!/bin/sh
# Ejecuta la cadena completa de ataques de la Fase 1 contra el entorno autorizado.
# Uso (desde el host):           cd entorno && docker compose --profile rojo run --rm atacante ./run_all.sh
# Uso (local con python+requests): BASE_URL=http://localhost:8080 sh run_all.sh
set -e
cd "$(dirname "$0")"
echo "################ FASE 1 · EQUIPO ROJO · finvia-staging.internal ################"
python 00_recon.py
python 01_idor.py
python 02_ssrf.py
python 03_fuerza_bruta.py
python 04_jwt_none.py
echo
echo "################ FIN DE LA FASE 1 — revisa ../evidencias/ ######################"
