# FINV-003 — Autenticación sin límite de intentos (fuerza bruta)

| Campo | Valor |
|---|---|
| **Severidad** | **Crítica — CVSS v3.1 = 9.1** |
| **Vector** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| **OWASP** | A07:2021 — Identification & Authentication Failures (WSTG-ATHN-03) |
| **MITRE ATT&CK** | T1110.001 (Password Guessing), T1110.004 (Credential Stuffing) |
| **Ubicación** | `POST /api/auth/login` → `entorno/app-pagos/app.py` (`login`) |
| **Estado** | Confirmado y reproducido |

## Descripción
El endpoint de autenticación **no aplica ningún control anti-automatización**:
sin contador de intentos, sin bloqueo temporal, sin backoff exponencial, sin
CAPTCHA y sin MFA. Se agrava porque las contraseñas se almacenan con **SHA-1 sin
sal** y existe una cuenta administradora con contraseña adivinable (`Finvia123`).

## Impacto
Un atacante sin credenciales previas puede probar diccionarios a alta velocidad.
En la prueba se obtuvo la contraseña del **administrador en 8 intentos y 0.02 s**,
sin ningún bloqueo. Resultado: toma de control de la cuenta con privilegios
elevados (confidencialidad e integridad altas).

## Reproducción (resumen)
```bash
for pw in admin password 123456 Finvia2026 finvia Admin123 Soporte1 Finvia123; do
  curl -s -o /dev/null -w "%{http_code} $pw\n" -X POST localhost:8080/api/auth/login \
    -H 'Content-Type: application/json' -d "{\"email\":\"soporte@finvia.mx\",\"password\":\"$pw\"}"
done
```
Script: `../ataques/03_fuerza_bruta.py` · Evidencia: `../evidencias/*_fuerza_bruta_FINV-003.json`.

## Causa raíz
Falta de controles de tasa y de robustez de credenciales en el flujo de login.

## Remediación (≤ 90 días)
- **Rate limiting** por IP y por cuenta + bloqueo progresivo tras N fallos.
- **MFA** obligatoria para cuentas administrativas; política de contraseñas robusta.
- Hash moderno con sal (**bcrypt/argon2id**); rotar credenciales comprometidas.
- Alertar ráfagas de fallos y logins exitosos tras ráfaga (implementado en Fase 2).

## Controles relacionados
ISO/IEC 27001:2022 Anexo A: **A.8.5** (autenticación segura), **A.5.17**
(información de autenticación), **A.8.24** (uso de criptografía). NIST CSF:
**PR.AC-1**, **PR.AC-7**, **DE.CM-1**.
