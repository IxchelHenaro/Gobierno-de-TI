# FINV-002 — IDOR en usuarios y cuentas

| Campo | Valor |
|---|---|
| **Severidad** | Media — **CVSS v3.1 = 6.5** (impacto regulatorio Alto) |
| **Vector** | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP** | A01:2021 — Broken Access Control (WSTG-ATHZ-04) |
| **MITRE ATT&CK** | T1190 (Exploit Public-Facing App), T1087 (Account Discovery) |
| **Ubicación** | `GET /api/usuarios/<id>`, `GET /api/cuentas/<id>/transacciones` |
| **Estado** | Confirmado y reproducido |

## Descripción
Los endpoints entregan el recurso solicitado **a cualquier usuario autenticado**
sin verificar que el objeto pertenezca al solicitante (*Insecure Direct Object
Reference*). El identificador es secuencial y predecible, lo que permite
enumerar a todos los clientes.

## Impacto
Como clienta de bajo privilegio (Ana, `sub=1`) se obtuvieron:
- Datos de **todos los usuarios**, incluidos correo, rol y `api_key` (también la
  del usuario administrador `soporte@finvia.mx`).
- **CLABEs, saldos y movimientos** de cuentas ajenas.

Exposición masiva de datos personales y financieros de clientes — material
sensible bajo **CNBV / Banxico / Ley FinTech**. Aunque CVSS la ubica en Media
(solo confidencialidad), su impacto de negocio y de cumplimiento es alto.

## Reproducción (resumen)
```bash
TOKEN=$(curl -s -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ana.torres@cliente.finvia.mx","password":"Primavera2024"}' | jq -r .token)
for id in 1 2 3 99; do curl -s localhost:8080/api/usuarios/$id -H "Authorization: Bearer $TOKEN"; echo; done
```
Script: `../ataques/01_idor.py` · Evidencia: `../evidencias/*_idor_FINV-002.json`.

## Causa raíz
Ausencia de control de acceso a nivel de objeto (object-level authorization).

## Remediación (≤ 180 días; priorizar por exposición de PII)
- Verificar propiedad en cada acceso: `recurso.usuario_id == actor.sub` (o RBAC/ABAC).
- No exponer `api_key` en respuestas; usar identificadores opacos (UUID) en vez de secuenciales.
- Registrar y alertar accesos a recursos ajenos (ya implementado en Fase 2).

## Controles relacionados
ISO/IEC 27001:2022 Anexo A: **A.8.3** (restricción de acceso a la información),
**A.5.15** (control de acceso), **A.8.26**. NIST CSF: **PR.AC-4**, **PR.DS-5**.
