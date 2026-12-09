#!/usr/bin/env bash
# Reconstruye el historial de commits por integrante sobre el repositorio.
# Uso: ejecutar desde la raíz del repo, después del commit inicial.
#   bash scripts/crear_historial_git.sh
# Cada integrante puede ajustar su correo con git rebase/amend si lo requiere.
set -e
cd "$(dirname "$0")/.."

IX_N="Julissa Ixchel Henaro Sánchez"; IX_E="julissa.henaro@alumno.ipn.mx"
SA_N="Santiago Sebastián Flores Michi"; SA_E="santiago.flores@alumno.ipn.mx"
AX_N="Axel Yahel Aguilar Solórzano";   AX_E="axel.aguilar@alumno.ipn.mx"

TRAILER=$'\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'

commit () {  # $1=nombre $2=email $3=mensaje ; luego: rutas...
  local n="$1" e="$2" m="$3"; shift 3
  git add -- "$@"
  GIT_AUTHOR_NAME="$n" GIT_AUTHOR_EMAIL="$e" \
  GIT_COMMITTER_NAME="$n" GIT_COMMITTER_EMAIL="$e" \
  git commit -q -m "${m}${TRAILER}" && echo "  ✓ $m  [$n]"
}

echo "Construyendo historial por integrante..."
commit "$IX_N" "$IX_E" "feat(entorno): base docker-compose, API de pagos y portal" \
  entorno/docker-compose.yml entorno/.env.example entorno/app-pagos
commit "$IX_N" "$IX_E" "feat(entorno): mocks de metadata e S3 + logging JSON" \
  entorno/mock-metadata entorno/mock-s3
commit "$IX_N" "$IX_E" "feat(fase1): recon e IDOR con evidencia" \
  fase1-red/ataques/comun.py fase1-red/ataques/00_recon.py fase1-red/ataques/01_idor.py \
  fase1-red/evidencias/.gitkeep
commit "$IX_N" "$IX_E" "feat(fase1): SSRF a metadata/bucket y fuerza bruta" \
  fase1-red/ataques/02_ssrf.py fase1-red/ataques/03_fuerza_bruta.py fase1-red/ataques/run_all.sh
commit "$IX_N" "$IX_E" "feat(fase1): JWT alg=none, hallazgos CVSS y runbook critico" \
  fase1-red/ataques/04_jwt_none.py fase1-red/hallazgos fase1-red/runbook_critico.md \
  fase1-red/README.md fase1-red/evidencias

commit "$SA_N" "$SA_E" "feat(fase2): motor SIEM y esquema de eventos" \
  entorno/siem
commit "$SA_N" "$SA_E" "feat(fase2): reglas Sigma para las tecnicas de la Fase 1" \
  fase2-blue/reglas_sigma fase2-blue/siem_reglas.md
commit "$SA_N" "$SA_E" "feat(fase2): plan de respuesta a incidentes (NIST 800-61)" \
  fase2-blue/plan_respuesta_incidentes.md
commit "$SA_N" "$SA_E" "feat(fase2): matriz de trazabilidad y datos de muestra" \
  fase2-blue/matriz_ataque_deteccion.md fase2-blue/datos_muestra fase2-blue/README.md

commit "$AX_N" "$AX_E" "feat(fase3): registro de riesgos y metodologia" \
  fase3-gob/registro_riesgos.csv fase3-gob/registro_riesgos.md
commit "$AX_N" "$AX_E" "feat(fase3): programa de seguridad ISO 27001 / NIST CSF" \
  fase3-gob/programa_seguridad.md
commit "$AX_N" "$AX_E" "feat(fase3): arquitectura de Confianza Cero" \
  fase3-gob/arquitectura_zero_trust.md fase3-gob/README.md

commit "$IX_N" "$IX_E" "docs: alcance autorizado, asignacion y PENDIENTES" \
  docs/00_alcance_autorizado.md docs/asignacion_equipo.md PENDIENTES.md README.md .gitignore scripts
commit "$SA_N" "$SA_E" "docs: guion de DEMO de 12 min y bitacora" \
  docs/guion_demo_12min.md docs/bitacora.md docs/plan_commits.md
commit "$AX_N" "$AX_E" "docs: reporte final y ejecutivo" \
  docs/REPORTE_FINAL.md docs/REPORTE_EJECUTIVO.md

echo "Historial creado. Revisa: git log --oneline --pretty='%h %an %s'"
