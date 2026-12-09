# Fase 1 — Equipo Rojo (Pentest)

**Responsable:** Henaro Sánchez Julissa Ixchel · **Equipo 10 · 6CV1 · ESCOM-IPN**
**Entorno:** `finvia-staging.internal` (laboratorio autorizado, ver `../docs/00_alcance_autorizado.md`)
**Metodología:** PTES + OWASP WSTG v4.2 · **Severidad:** CVSS v3.1 · **TTP:** MITRE ATT&CK

## Objetivo
Evaluar la postura de seguridad del entorno de staging de Finvia mediante una
prueba de penetración de **caja gris** (usuario registrado), recorriendo
reconocimiento → explotación → post-explotación, documentando hallazgos con
severidad y mapeo a ATT&CK, y dejando **al menos una vulnerabilidad crítica
reproducible** con evidencia (`runbook_critico.md`).

## Cómo reproducir los ataques
Desde la raíz del repo, con el entorno levantado (`cd entorno && docker compose up --build -d`):

```bash
# Opción A — contenedor atacante (no instala nada en tu host)
cd entorno
docker compose --profile rojo run --rm atacante ./run_all.sh

# Opción B — local (requiere python3 + requests)
cd fase1-red/ataques
BASE_URL=http://localhost:8080 \
META_URL=http://metadata.finvia.internal \
S3_URL=http://mock-s3:9000 \
sh run_all.sh
```

Las evidencias (JSON con marca de tiempo) se guardan en `evidencias/`.

## Scripts (`ataques/`)
| Script | Técnica | Hallazgo | ATT&CK |
|---|---|---|---|
| `00_recon.py` | Reconocimiento de superficie | — | TA0043 |
| `01_idor.py` | IDOR / acceso a datos ajenos | FINV-002 | T1190, T1087 |
| `02_ssrf.py` | SSRF → metadata IAM + bucket | FINV-001, FINV-006 | T1552.005, T1530 |
| `03_fuerza_bruta.py` | Fuerza bruta de login | FINV-003 | T1110.001 |
| `04_jwt_none.py` | Forja JWT alg=none + escalada | FINV-004, FINV-005 | T1550, T1078 |

## Hallazgos (`hallazgos/`)
Resumen y severidades en [`hallazgos/tabla_hallazgos.md`](hallazgos/tabla_hallazgos.md).

| ID | Hallazgo | CVSS | Severidad |
|---|---|---|---|
| FINV-001 | SSRF en prueba de webhooks | 8.5 | Alta |
| FINV-002 | IDOR en usuarios y cuentas | 6.5 | Media |
| FINV-003 | Login sin límite de intentos | 9.1 | **Crítica** |
| FINV-004 | JWT con secreto débil y `alg=none` | 9.1 | **Crítica** |
| FINV-005 | Autorización rota en endpoint admin | 7.1 | Alta |
| FINV-006 | Bucket S3 público con secretos | 7.5 | Alta |

> **Vulnerabilidad crítica reproducible en vivo:** la cadena SSRF→credenciales
> IAM→bucket interno está documentada paso a paso en
> [`runbook_critico.md`](runbook_critico.md).
