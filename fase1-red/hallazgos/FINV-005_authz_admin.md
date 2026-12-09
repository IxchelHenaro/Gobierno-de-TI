# FINV-005 — Autorización rota en el endpoint administrativo

| Campo | Valor |
|---|---|
| **Severidad** | Alta — **CVSS v3.1 = 7.1** |
| **Vector** | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` |
| **OWASP** | A01:2021 — Broken Access Control |
| **MITRE ATT&CK** | T1078 (Valid Accounts), T1548 (Abuse Elevation Control) |
| **Ubicación** | `GET /api/admin/export` → `entorno/app-pagos/app.py` (`admin_export`) |
| **Estado** | Confirmado y reproducido |

## Descripción
La única barrera del endpoint administrativo es el claim `rol` presente **dentro
del propio JWT** que entrega el cliente. No hay verificación del lado del
servidor contra la base de datos ni validación de que el token sea legítimo para
ese privilegio. Como el token es forjable (FINV-004b), la autorización es nula.

## Impacto
Exfiltración del export completo del entorno (usuarios con `api_key`, cuentas con
CLABE y saldos). Es el eslabón que convierte un token forjado en acceso de datos
administrativos.

## Reproducción
Idéntica a FINV-004: con un JWT forjado `rol=admin`, `GET /api/admin/export`
responde `200` con todos los datos. Script `../ataques/04_jwt_none.py`.

## Causa raíz
Decisión de autorización basada en datos controlados por el cliente, sin
verificación del lado servidor ("confianza en el claim").

## Remediación (≤ 90 días)
- Resolver el rol **del lado del servidor** a partir del `sub` verificado contra la BD.
- Autorización centralizada (RBAC) y principio de **mínimo privilegio**.
- Segunda verificación (MFA/step-up) para operaciones administrativas sensibles.

## Controles relacionados
ISO/IEC 27001:2022 Anexo A: **A.5.15** (control de acceso), **A.8.3**, **A.8.2**
(derechos de acceso privilegiado). NIST CSF: **PR.AC-4**, **PR.AC-6**.
