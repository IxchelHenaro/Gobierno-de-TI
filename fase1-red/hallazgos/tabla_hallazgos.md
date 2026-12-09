# Tabla de hallazgos — Fase 1 (Pentest Finvia staging)

Severidad según **CVSS v3.1** (calculada, no estimada). OWASP Top 10 2021 y
mapeo **MITRE ATT&CK**. El plazo de remediación aplica el apetito de riesgo de
Finvia: **≤ 90 días para riesgos críticos y altos**.

| ID | Título | CVSS | Sev. | Vector CVSS v3.1 | OWASP | ATT&CK | Plazo |
|----|--------|:---:|:---:|------------------|-------|--------|:---:|
| **FINV-004** | JWT con secreto débil y aceptación de `alg=none` | **9.1** | Crítica | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | A02, A07 | T1550, T1078 | ≤ 90 d |
| **FINV-003** | `/api/auth/login` sin límite de intentos | **9.1** | Crítica | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | A07 | T1110.001 | ≤ 90 d |
| **FINV-001** | SSRF en `/api/webhooks/probar` → metadata/bucket | **8.5** | Alta | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` | A10 | T1552.005, T1530 | ≤ 90 d |
| **FINV-006** | Bucket `finvia-staging-assets` público con secretos | **7.5** | Alta | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | A05 | T1530 | ≤ 90 d |
| **FINV-005** | Autorización rota en `/api/admin/export` (confía en claim `rol`) | **7.1** | Alta | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` | A01 | T1078 | ≤ 90 d |
| **FINV-002** | IDOR en `/api/usuarios/<id>` y `/api/cuentas/<id>/transacciones` | **6.5** | Media | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | A01 | T1190, T1087 | ≤ 180 d |

## Notas de priorización
- **FINV-003 y FINV-004** son críticas: permiten tomar control de la cuenta de
  administrador **sin credenciales legítimas** (fuerza bruta de una contraseña
  adivinable o forja directa de un JWT). Encabezan la remediación.
- **FINV-001 (SSRF)** tiene puntaje 8.5 pero su **impacto de negocio es crítico**:
  expone credenciales de nube (IAM) y secretos del bucket, habilitando
  compromiso del entorno. Es la vulnerabilidad elegida para el runbook en vivo.
- **FINV-002 (IDOR)** se clasifica Media por CVSS (solo confidencialidad), pero
  su impacto regulatorio es alto: expone datos personales y financieros de
  clientes (relevante para CNBV y la Ley FinTech).

## Cadena de ataque observada (resumen)
`Usuario cliente (Ana)` → **IDOR** (enumera clientes y la cuenta admin) →
**SSRF** (roba credenciales IAM y lee `config/app.env` con `JWT_SECRET=finvia`) →
**JWT forjado / fuerza bruta** (rol admin) → **export administrativo completo**.
El SIEM de la Fase 2 detecta cada eslabón (ver `../../fase2-blue/matriz_ataque_deteccion.md`).
